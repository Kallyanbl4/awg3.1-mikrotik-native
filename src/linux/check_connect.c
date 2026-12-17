#define NC_LINUX_INTERNAL
#include "io.h"
#include <inttypes.h>

typedef struct {
    uint8_t tx[NC_LINUX_WIRE_MAX], rx[NC_LINUX_WIRE_MAX], ip[NC_LINUX_WIRE_MAX];
    size_t pending_len;
    nc_kind pending_kind;
    bool pending, icmp, complete;
    uint64_t attempts, handshake_ms;
} nc_check_state;

static bool unreachable(int error) {
    return error==ECONNREFUSED || error==EHOSTUNREACH || error==ENETUNREACH;
}
static const char *engine_error(nc_status status) {
    return status==NC_CRYPTO ? "crypto" : status==NC_NOMEM ? "memory" : "engine";
}
static bool fatal(nc_status status) {
    return status==NC_CRYPTO || status==NC_NOMEM || status==NC_SYS || status==NC_INVALID;
}
static void clear_pending(nc_check_state *state) {
    nc_wipe(state->tx,state->pending_len);
    state->pending=false; state->pending_len=0; state->pending_kind=0;
}
/* As in the owner loop, the same output span survives every AGAIN. Connected
 * ICMP send errors count as network loss: consuming the datagram preserves the
 * ordinary engine retry timer and avoids spinning on an always-ready POLLOUT. */
static const char *transmit(int fd,nc_engine *engine,nc_check_state *state,nc_time now,
                            bool writable) {
    if (state->pending && !writable) return NULL;
    for (unsigned actions=0;actions<8;++actions) {
        if (!state->pending) {
            nc_buf wire={state->tx,sizeof state->tx,0}; nc_kind kind=0;
            nc_status status=nc_engine_next(engine,now,&wire,&kind);
            if (status==NC_EMPTY) return NULL;
            if (status==NC_AGAIN) return NULL;
            if (status!=NC_OK) {
                if (fatal(status)) return engine_error(status);
                continue;
            }
            state->pending=true; state->pending_len=wire.len; state->pending_kind=kind;
        }
        ssize_t sent=send(fd,state->tx,state->pending_len,MSG_NOSIGNAL);
        int error=sent<0 ? errno : EIO;
        bool icmp=sent<0 && unreachable(error);
        if (sent==(ssize_t)state->pending_len || icmp) {
            if (icmp) state->icmp=true;
            nc_kind kind=state->pending_kind;
            nc_engine_sent(engine,NC_OK,now);
            if (kind==NC_INIT && state->attempts<UINT64_MAX) ++state->attempts;
            clear_pending(state);
            if (state->complete && kind==NC_TRANSPORT) return NULL;
            continue;
        }
        if (sent<0 && (error==EAGAIN || error==EWOULDBLOCK || error==EINTR)) {
            nc_engine_sent(engine,NC_AGAIN,now);
            return NULL;
        }
        nc_engine_sent(engine,NC_SYS,now); clear_pending(state);
        return "send";
    }
    return NULL;
}
static const char *receive_packets(int fd,nc_engine *engine,nc_check_state *state,
                                   nc_endpoint peer,nc_time now,uint64_t started) {
    for (unsigned packets=0;packets<32;++packets) {
        struct sockaddr_in source={0}; struct iovec vector={state->rx,sizeof state->rx};
        struct msghdr message={.msg_name=&source,.msg_namelen=sizeof source,
                              .msg_iov=&vector,.msg_iovlen=1};
        ssize_t received=recvmsg(fd,&message,MSG_DONTWAIT);
        if (received<0) {
            int error=errno;
            if (unreachable(error)) { state->icmp=true; continue; }
            if (error==EAGAIN || error==EWOULDBLOCK || error==EINTR) return NULL;
            return "receive";
        }
        size_t len=(size_t)received;
        if (len>sizeof state->rx) len=sizeof state->rx;
        nc_status status=NC_DROP; nc_rx_result result={0};
        nc_buf ip={state->ip,sizeof state->ip,0};
        if (!(message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) && message.msg_namelen==sizeof source &&
            source.sin_family==AF_INET && source.sin_port==htons(peer.port) &&
            !memcmp(&source.sin_addr,peer.ipv4,4))
            status=nc_engine_receive(engine,(nc_span){state->rx,len},peer,now,&ip,&result);
        nc_wipe(state->rx,len); nc_wipe(state->ip,ip.len);
        if (fatal(status) && status!=NC_INVALID) return engine_error(status);
        if (status==NC_OK && result.handshake_complete) {
            state->complete=true; state->handshake_ms=now.mono_ms-started;
            return NULL;
        }
    }
    return NULL;
}
static const char *receive_signals(int fd,bool *received) {
    *received=false;
    /* Standard signals coalesce; drain both pending kinds before unmasking. */
    for (unsigned i=0;i<8;++i) {
        struct signalfd_siginfo info;
        ssize_t count=read(fd,&info,sizeof info);
        if (count==(ssize_t)sizeof info) {
            if (info.ssi_signo==SIGINT || info.ssi_signo==SIGTERM) *received=true;
            continue;
        }
        if (count<0 && errno==EINTR) continue;
        if (count<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return NULL;
        return "signal";
    }
    return NULL;
}

int nc_check_connect(const nc_settings *settings,unsigned timeout_sec,FILE *out) {
    if (!out) return 3;
    const char *reason="timeout"; int code=3,udp=-1,signal_fd=-1;
    nc_crypto *crypto=NULL; nc_engine *engine=NULL; nc_check_state *state=NULL;
    nc_time now={0},started={0}; bool masked=false; sigset_t set,old;
    nc_settings resolved={0}; bool have_resolved=false;
    if (!settings || !timeout_sec || timeout_sec>120) { reason="arguments"; goto done; }
    resolved=*settings; have_resolved=true;
    if (resolved.endpoint_host[0] &&
        (resolved.endpoint.ipv4[0]|resolved.endpoint.ipv4[1]|resolved.endpoint.ipv4[2]|resolved.endpoint.ipv4[3])==0) {
        if (nc_dns_resolve_ipv4(resolved.endpoint_host,resolved.endpoint.ipv4)!=NC_OK) {
            reason="dns_resolve"; goto done;
        }
    }
    if (nc_clock_read(&started)!=NC_OK) { reason="clock"; goto done; }
    now=started;
    sigemptyset(&set); sigaddset(&set,SIGINT); sigaddset(&set,SIGTERM);
    if (sigprocmask(SIG_BLOCK,&set,&old)<0) { reason="signal_mask"; goto done; }
    masked=true;
    signal_fd=signalfd(-1,&set,SFD_NONBLOCK|SFD_CLOEXEC);
    if (signal_fd<0) { reason="signal"; goto done; }
    nc_status status=nc_crypto_new(&crypto);
    if (status!=NC_OK) { reason=engine_error(status); goto done; }
    if (resolved.endpoint_ports.lo && resolved.endpoint_ports.hi>resolved.endpoint_ports.lo) {
        uint32_t picked=0;
        status=nc_pick_range(crypto,resolved.endpoint_ports,&picked);
        if (status!=NC_OK) { reason=engine_error(status); goto done; }
        resolved.endpoint.port=(uint16_t)picked;
    }
    state=calloc(1,sizeof *state);
    if (!state) { reason="memory"; goto done; }
    status=nc_engine_new(crypto,&resolved,now,&engine);
    if (status!=NC_OK) { reason=engine_error(status); goto done; }
    if (nc_udp_check_open(&resolved,&udp,&reason)!=NC_OK) goto done;
    status=nc_engine_connect(engine,now);
    if (status!=NC_OK) { reason=engine_error(status); goto done; }
    uint64_t duration=(uint64_t)timeout_sec*1000;
    uint64_t finish=started.mono_ms>UINT64_MAX-1-duration ? UINT64_MAX-1 : started.mono_ms+duration;
    short ready=0; bool writable=true;
    for (;;) {
        nc_time fresh;
        if (nc_clock_read(&fresh)!=NC_OK || fresh.mono_ms<now.mono_ms) { reason="clock"; break; }
        now=fresh; nc_engine_tick(engine,now);
        bool interrupted=false;
        const char *signal_failure=receive_signals(signal_fd,&interrupted);
        if (signal_failure || interrupted) { reason="signal"; break; }
        if (now.mono_ms>=finish) {
            if (state->complete) code=0;
            else reason=state->icmp ? "icmp_unreachable" : "timeout";
            break;
        }
        if (ready&(POLLIN|POLLERR)) {
            const char *failure=receive_packets(udp,engine,state,resolved.endpoint,now,started.mono_ms);
            if (failure) { reason=failure; break; }
        }
        if (ready&(POLLHUP|POLLNVAL)) { reason="socket"; break; }
        /* Once authenticated, try the engine's keepalive synchronously. UDP
         * backpressure cannot invalidate the completed handshake. */
        const char *failure=transmit(udp,engine,state,now,writable || state->complete);
        if (failure) {
            /* Authentication already proves connectivity. The final keepalive
             * is best effort; local send failure cannot undo that evidence. */
            if (state->complete && !strcmp(failure,"send")) code=0;
            else reason=failure;
            break;
        }
        if (state->complete) { code=0; break; }
        uint64_t deadline=nc_engine_deadline(engine);
        if (deadline>finish) deadline=finish;
        uint64_t delay=deadline>now.mono_ms ? deadline-now.mono_ms : 0;
        int timeout=delay>(uint64_t)INT_MAX ? INT_MAX : (int)delay;
        struct pollfd fds[2]={{.fd=udp,.events=(short)(POLLIN|(state->pending ? POLLOUT : 0))},
                              {.fd=signal_fd,.events=POLLIN}};
        int polled=poll(fds,2,timeout);
        if (polled<0) {
            if (errno==EINTR) { ready=0; writable=false; continue; }
            reason="poll"; break;
        }
        if (fds[1].revents&(POLLERR|POLLHUP|POLLNVAL)) { reason="signal"; break; }
        ready=fds[0].revents; writable=(ready&POLLOUT)!=0;
    }
done:
    if (engine && state && state->pending) nc_engine_sent(engine,NC_SYS,now);
    if (udp>=0 && close(udp)<0) { code=3; reason="close"; }
    nc_engine_free(engine); nc_crypto_free(crypto);
    if (signal_fd>=0) {
        bool interrupted=false;
        if (receive_signals(signal_fd,&interrupted) || interrupted) { code=3; reason="signal"; }
        if (close(signal_fd)<0) { code=3; reason="signal"; }
    }
    if (masked && sigprocmask(SIG_SETMASK,&old,NULL)<0) { code=3; reason="signal_mask"; }
    uint64_t attempts=state ? state->attempts : 0;
    if (!code)
        fprintf(out,"check_connect result=ok handshake_ms=%" PRIu64 " attempts=%" PRIu64 "\n",
                state->handshake_ms,attempts);
    else
        fprintf(out,"check_connect result=fail reason=%s attempts=%" PRIu64 " hint=%s\n",reason,attempts,
                !strcmp(reason,"timeout") || !strcmp(reason,"icmp_unreachable") ?
                "check_endpoint,firewall,keys,awg_params" : "check_configuration,retry");
    if (state) { nc_wipe(state,sizeof *state); free(state); }
    if (have_resolved) nc_wipe(&resolved,sizeof resolved);
    return code;
}
