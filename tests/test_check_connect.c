#include "engine_support.h"
#include "linux_syscalls.h"
#include "../src/linux/io.h"
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static nc_time real_time(void) {
    struct timespec mono,wall;
    NC_ASSERT(clock_gettime(CLOCK_MONOTONIC,&mono)==0 && clock_gettime(CLOCK_REALTIME,&wall)==0);
    return (nc_time){(uint64_t)mono.tv_sec*1000+(uint64_t)mono.tv_nsec/1000000,
        (uint64_t)wall.tv_sec,(uint32_t)wall.tv_nsec};
}
static void pair_settings(nc_settings *client,nc_settings *server,bool obfuscated) {
    nc_crypto *crypto=NULL; nc_wg_fixture a,b;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_test_wg_fixture(crypto,false,false,&a); nc_test_wg_fixture(crypto,false,true,&b);
    nc_test_settings(client); nc_test_settings(server);
    memcpy(client->sk,a.sk,32); memcpy(client->server_pk,a.server_pk,32); memcpy(client->psk,a.psk,32);
    memcpy(server->sk,b.sk,32); memcpy(server->server_pk,b.server_pk,32); memcpy(server->psk,b.psk,32);
    server->addresses[0]=client->allowed[0]; server->allowed[0]=client->addresses[0];
    if (obfuscated) {
        for (unsigned i=0;i<4;++i) {
            client->h[i]=server->h[i]=(nc_range){100+100*i,150+100*i};
            client->s[i]=server->s[i]=(uint16_t)(12+i);
        }
        client->jc=server->jc=3; client->jmin=server->jmin=17; client->jmax=server->jmax=31;
        client->cpa=server->cpa=(nc_range){3,17};
        client->header_protection=server->header_protection=true;
        for (unsigned i=0;i<32;++i) client->hp_key[i]=server->hp_key[i]=(uint8_t)(i+1);
    }
    nc_wipe(&a,sizeof a); nc_wipe(&b,sizeof b); nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_crypto_live());
}
static int captured(const nc_settings *settings,unsigned timeout,char *log,size_t capacity) {
    FILE *capture=tmpfile(); NC_ASSERT(capture);
    int result=nc_check_connect(settings,timeout,capture);
    NC_ASSERT(fflush(capture)==0); rewind(capture);
    size_t n=fread(log,1,capacity-1,capture); log[n]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && fclose(capture)==0);
    NC_ASSERT(n && log[n-1]=='\n' && strchr(log,'\n')==log+n-1);
    NC_ASSERT(!strstr(log,"127.0.0.1") && !strstr(log,"51820") &&
        !strstr(log,"PrivateKey") && !strstr(log,"[Interface]") && !strstr(log,"Endpoint"));
    NC_ASSERT(!nc_test_open_fds() && !nc_test_owner_live() && !nc_test_crypto_live());
    return result;
}
static unsigned attempts(const char *log) {
    const char *p=strstr(log,"attempts="); unsigned value=0; int used=0;
    NC_ASSERT(p && sscanf(p,"attempts=%u%n",&value,&used)==1 && used>0);
    NC_ASSERT(p[used]==' ' || p[used]=='\n'); return value;
}
static void no_working_network(void) {
    NC_ASSERT(nc_test_calls("open-tun")==0 && nc_test_calls("ioctl")==0 &&
        nc_test_calls("netlink")==0 && nc_test_calls("rps-open")==0 && nc_test_calls("dir-open")==0 &&
        nc_test_calls("pthread_create")==0);
    NC_ASSERT(nc_test_affinity_snapshot(NULL,0)==0 && !nc_test_rx_worker_fault_hits());
    unsigned udp=0,df=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *call=&nc_test_journal[i];
        if (!strcmp(call->name,"socket")) { NC_ASSERT(call->arg==AF_INET); ++udp; }
        if (!strcmp(call->name,"setsockopt") && call->flags==IPPROTO_IP && call->arg==IP_MTU_DISCOVER) {
            NC_ASSERT(call->oif==IP_PMTUDISC_DONT); ++df;
        }
        if (!strcmp(call->name,"open")) NC_ASSERT(false);
    }
    NC_ASSERT(udp==1 && df==1 && nc_test_calls("bind")==1 && nc_test_calls("connect")==1 &&
        nc_test_calls("getsockname")==1);
}
static int loopback_socket(nc_settings *client) {
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,IPPROTO_UDP);
    if (fd<0 && (errno==EPERM || errno==EACCES)) { nc_test_skip("host_denies_udp_socket"); return -1; }
    NC_ASSERT(fd>=0);
    struct sockaddr_in address={.sin_family=AF_INET,.sin_addr={htonl(INADDR_LOOPBACK)}};
    NC_ASSERT(bind(fd,(const void *)&address,sizeof address)==0);
    socklen_t length=sizeof address; NC_ASSERT(getsockname(fd,(void *)&address,&length)==0);
    memcpy(client->endpoint.ipv4,&address.sin_addr,4); client->endpoint.port=ntohs(address.sin_port);
    return fd;
}
static void server_process(int fd,const nc_settings *settings) {
    nc_crypto *crypto=NULL; nc_engine *engine=NULL; nc_time now=real_time();
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,settings,now,&engine)==NC_OK);
    uint64_t end=now.mono_ms+5000; bool confirmed=false;
    uint8_t wire[65507],plain[65507],outgoing[65507];
    while ((now=real_time()).mono_ms<end && !confirmed) {
        struct pollfd ready={fd,POLLIN,0}; int n=poll(&ready,1,50);
        NC_ASSERT(n>=0 || errno==EINTR); if (n<=0) continue;
        struct sockaddr_in peer={0}; socklen_t length=sizeof peer;
        ssize_t size=recvfrom(fd,wire,sizeof wire,0,(void *)&peer,&length);
        if (size<0) { NC_ASSERT(errno==EAGAIN || errno==EINTR); continue; }
        now=real_time(); nc_engine_tick(engine,now);
        nc_endpoint source={.port=ntohs(peer.sin_port)}; memcpy(source.ipv4,&peer.sin_addr,4);
        nc_buf ip={plain,sizeof plain,0}; nc_rx_result result;
        nc_status status=nc_engine_receive(engine,(nc_span){wire,(size_t)size},source,now,&ip,&result);
        if (status==NC_OK && result.handshake_complete) { NC_ASSERT(!ip.len); confirmed=true; }
        if (status!=NC_OK && status!=NC_AGAIN && status!=NC_DROP && status!=NC_INVALID) NC_ASSERT(false);
        for (unsigned action=0;action<8;++action) {
            nc_buf packet={outgoing,sizeof outgoing,0}; nc_kind kind;
            status=nc_engine_next(engine,now,&packet,&kind); if (status==NC_AGAIN || status==NC_EMPTY) break;
            NC_ASSERT(status==NC_OK);
            NC_ASSERT(sendto(fd,packet.data,packet.len,0,(const void *)&peer,sizeof peer)==(ssize_t)packet.len);
            nc_engine_sent(engine,NC_OK,now);
        }
    }
    nc_engine_free(engine); nc_crypto_free(crypto); NC_ASSERT(confirmed && !nc_test_owner_live() && !nc_test_crypto_live());
    NC_ASSERT(close(fd)==0); _exit(0);
}
static void real_udp_handshake_and_keepalive(void) {
    nc_test_linux_reset(); nc_settings client,server; pair_settings(&client,&server,true);
    int fd=loopback_socket(&client);
    if (fd<0) { nc_wipe(&client,sizeof client); nc_wipe(&server,sizeof server); return; }
    pid_t child=fork(); NC_ASSERT(child>=0);
    if (!child) server_process(fd,&server);
    NC_ASSERT(close(fd)==0); nc_test_real_udp(true);
    char log[512]; NC_ASSERT(captured(&client,3,log,sizeof log)==0);
    unsigned ms=UINT_MAX,count=0; int used=0;
    NC_ASSERT(sscanf(log,"check_connect result=ok handshake_ms=%u attempts=%u%n",&ms,&count,&used)==2 &&
        log[used]=='\n' && !log[used+1] && ms<3000 && count>=1);
    int status=0; NC_ASSERT(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
    no_working_network(); nc_test_real_udp(false);
    nc_wipe(&client,sizeof client); nc_wipe(&server,sizeof server);
}
static void silent_real_udp_obeys_timeout(void) {
    nc_test_linux_reset(); nc_settings client; nc_test_settings(&client); int fd=loopback_socket(&client);
    if (fd<0) { nc_wipe(&client,sizeof client); return; }
    nc_test_real_udp(true); nc_time before=real_time(); char log[512];
    NC_ASSERT(captured(&client,1,log,sizeof log)==3);
    uint64_t elapsed=real_time().mono_ms-before.mono_ms;
    NC_ASSERT(elapsed>=900 && elapsed<3000 && strstr(log,"result=fail reason=timeout ") && attempts(log)==1);
    no_working_network(); nc_test_real_udp(false); NC_ASSERT(close(fd)==0); nc_wipe(&client,sizeof client);
}
static void timeout_uses_engine_retries(void) {
    nc_test_linux_reset(); nc_test_poll_script(UINT_MAX,NULL);
    nc_settings settings; nc_test_settings(&settings); char log[512];
    NC_ASSERT(captured(&settings,7,log,sizeof log)==3 && strstr(log,"result=fail reason=timeout ") && attempts(log)>1);
    NC_ASSERT(strstr(log,"hint=") && !strstr(log,"wrong_key") && !strstr(log,"port_closed"));
    no_working_network(); nc_wipe(&settings,sizeof settings);
}
static void icmp_once(unsigned call) { nc_test_poll_fault(call==1 ? POLLERR : 0); }
static void icmp_is_reported_at_timeout(void) {
    const int errors[]={ECONNREFUSED,EHOSTUNREACH,ENETUNREACH};
    for (unsigned i=0;i<sizeof errors/sizeof errors[0];++i) {
        nc_test_linux_reset(); nc_test_poll_script(UINT_MAX,icmp_once);
        nc_test_syscall_fail("recvmsg",errors[i],1);
        nc_settings settings; nc_test_settings(&settings); char log[512];
        NC_ASSERT(captured(&settings,7,log,sizeof log)==3 &&
            strstr(log,"result=fail reason=icmp_unreachable ") && attempts(log)>1);
        no_working_network(); nc_wipe(&settings,sizeof settings);
    }
}
static nc_engine *mock_server;
static nc_settings mock_client;
static size_t mock_position;
static bool mock_confirmed;
static bool mock_noise;
static void answer_sent(unsigned unused) {
    (void)unused;
    uint8_t plain[2048],wire[2048]; nc_time now;
    struct timespec mono,wall;
    NC_ASSERT(nc_test_clock_gettime(CLOCK_MONOTONIC,&mono)==0 && nc_test_clock_gettime(CLOCK_REALTIME,&wall)==0);
    now=(nc_time){(uint64_t)mono.tv_sec*1000+(uint64_t)mono.tv_nsec/1000000,(uint64_t)wall.tv_sec,(uint32_t)wall.tv_nsec};
    nc_engine_tick(mock_server,now);
    size_t limit=nc_test_journal_count;
    for (;mock_position<limit;++mock_position) {
        const nc_test_call *call=&nc_test_journal[mock_position]; if (strcmp(call->name,"send") || call->arg<0) continue;
        NC_ASSERT(call->len<=sizeof call->data); nc_buf ip={plain,sizeof plain,0}; nc_rx_result result;
        nc_status status=nc_engine_receive(mock_server,(nc_span){call->data,call->len},nc_test_source,now,&ip,&result);
        NC_ASSERT(status==NC_OK); if (result.handshake_complete) { NC_ASSERT(!ip.len); mock_confirmed=true; }
        for (unsigned action=0;action<8;++action) {
            nc_buf packet={wire,sizeof wire,0}; nc_kind kind;
            status=nc_engine_next(mock_server,now,&packet,&kind); if (status==NC_AGAIN || status==NC_EMPTY) break;
            NC_ASSERT(status==NC_OK && kind==NC_RESPONSE);
            if (mock_noise) {
                const uint8_t malformed[]={0xff,0,1};
                nc_test_rx((nc_span){malformed,sizeof malformed},mock_client.endpoint,0);
                NC_ASSERT(packet.len>20); wire[20]^=1;
                nc_test_rx((nc_span){wire,packet.len},mock_client.endpoint,0); wire[20]^=1;
            }
            nc_test_rx((nc_span){wire,packet.len},mock_client.endpoint,0); nc_engine_sent(mock_server,NC_OK,now);
        }
    }
}
static void mock_probe(unsigned mode) {
    nc_test_linux_reset(); nc_settings server; pair_settings(&mock_client,&server,false);
    nc_crypto *crypto=NULL; NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    NC_ASSERT(nc_engine_new(crypto,&server,(nc_time){1000,1700000000,0},&mock_server)==NC_OK);
    mock_position=0; mock_confirmed=false; mock_noise=mode==1; nc_test_poll_script(UINT_MAX,answer_sent);
    if (!mode) nc_test_syscall_fail("recvmsg",ECONNREFUSED,1);
    if (mode==2 || mode==3) nc_test_syscall_fail("send",mode==2 ? EAGAIN : ECONNREFUSED,1);
    if (mode==4 || mode==5) nc_test_syscall_fail("send",mode==4 ? EIO : EAGAIN,2);
    char log[512]; FILE *capture=tmpfile(); NC_ASSERT(capture);
    NC_ASSERT(nc_check_connect(&mock_client,mode==3 ? 7 : 3,capture)==0);
    answer_sent(0); NC_ASSERT(mock_confirmed==(mode!=4 && mode!=5));
    NC_ASSERT(fflush(capture)==0); rewind(capture); size_t n=fread(log,1,sizeof log-1,capture); log[n]=0;
    NC_ASSERT(feof(capture) && fclose(capture)==0 && strstr(log,"result=ok ") && attempts(log)==(mode==3 ? 2u : 1u) &&
        !strstr(log,"reason=") && !strstr(log,"127.0.0.1") && !strstr(log,"51820"));
    if (mode==2) {
        const nc_test_call *first=NULL,*second=NULL;
        for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"send")) {
            if (!first) first=&nc_test_journal[i]; else { second=&nc_test_journal[i]; break; }
        }
        NC_ASSERT(first && second && first->arg==-EAGAIN && second->arg==0 && first->len==second->len &&
            first->len<=sizeof first->data && !memcmp(first->data,second->data,first->len));
    }
    if (mode==3) {
        bool waited=false;
        for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"poll") &&
            nc_test_journal[i].arg>=5000 && nc_test_journal[i].arg<=5333) waited=true;
        NC_ASSERT(waited);
    }
    if (mode==5) NC_ASSERT(nc_test_calls("poll")==1);
    nc_engine_free(mock_server); mock_server=NULL; nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds() && !nc_test_owner_live() && !nc_test_crypto_live());
    no_working_network(); nc_wipe(&mock_client,sizeof mock_client); nc_wipe(&server,sizeof server);
}
static void authenticated_response_overrides_icmp(void) { mock_probe(0); }
static void invalid_packets_before_authenticated_response(void) { mock_probe(1); }
static void send_again_retains_output(void) { mock_probe(2); }
static void send_icmp_waits_for_engine_retry(void) { mock_probe(3); }
static void authenticated_success_survives_keepalive_error(void) { mock_probe(4); }
static void authenticated_success_does_not_wait_for_keepalive(void) { mock_probe(5); }
static int signal_to_send;
static void signal_at_poll(unsigned call) { if (call==1) NC_ASSERT(kill(getpid(),signal_to_send)==0); }
static void actual_signals_stop_and_restore_mask(void) {
    const int signals[]={SIGTERM,SIGINT};
    for (unsigned i=0;i<sizeof signals/sizeof signals[0];++i) {
        nc_test_linux_reset(); nc_settings client; nc_test_settings(&client); int fd=loopback_socket(&client);
        if (fd<0) { nc_wipe(&client,sizeof client); return; }
        sigset_t before,after; NC_ASSERT(sigprocmask(SIG_SETMASK,NULL,&before)==0);
        signal_to_send=signals[i]; nc_test_real_udp(true); nc_test_poll_script(UINT_MAX,signal_at_poll);
        char log[512]; uint64_t started=real_time().mono_ms;
        NC_ASSERT(captured(&client,3,log,sizeof log)==3 && strstr(log,"result=fail reason=signal ") &&
            real_time().mono_ms-started<2000);
        NC_ASSERT(sigprocmask(SIG_SETMASK,NULL,&after)==0);
        NC_ASSERT(sigismember(&before,SIGINT)==sigismember(&after,SIGINT) &&
            sigismember(&before,SIGTERM)==sigismember(&after,SIGTERM));
        no_working_network(); nc_test_real_udp(false); NC_ASSERT(close(fd)==0); nc_wipe(&client,sizeof client);
    }
}
static void signal_shutdown_without_network_setup(void) {
    nc_test_linux_reset(); nc_test_poll_script(0,NULL);
    nc_settings settings; nc_test_settings(&settings); char log[512];
    NC_ASSERT(captured(&settings,3,log,sizeof log)==3 && strstr(log,"result=fail reason=signal ") && attempts(log)==1);
    no_working_network();
    NC_ASSERT(nc_test_journal_count && !strcmp(nc_test_journal[nc_test_journal_count-1].name,"sigprocmask") &&
        nc_test_journal[nc_test_journal_count-1].flags==0);
    nc_wipe(&settings,sizeof settings);
}
static void failures_release_resources(void) {
    const char *failures[]={"socket","setsockopt","bind","connect","getsockname","signalfd","clock_gettime","poll"};
    for (unsigned i=0;i<sizeof failures/sizeof failures[0];++i) {
        nc_test_linux_reset(); nc_test_poll_script(UINT_MAX,NULL); nc_test_syscall_fail(failures[i],EIO,1);
        nc_settings settings; nc_test_settings(&settings); char log[512];
        NC_ASSERT(captured(&settings,1,log,sizeof log)==3 && strstr(log,"result=fail reason=") && !strstr(log,"reason=timeout"));
        nc_wipe(&settings,sizeof settings);
    }
}
static void udp_socket_preserves_df_and_listen_port(void) {
    const uint16_t ports[]={0,33333};
    for (unsigned p=0;p<sizeof ports/sizeof ports[0];++p) {
        nc_test_linux_reset(); nc_test_poll_script(0,NULL);
        nc_settings settings; nc_test_settings(&settings); settings.listen_port=ports[p]; char log[512];
        NC_ASSERT(captured(&settings,3,log,sizeof log)==3 && strstr(log,"reason=signal "));
        no_working_network();
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *call=&nc_test_journal[i];
            if (!strcmp(call->name,"bind")) NC_ASSERT(call->arg==ports[p]);
            if (!strcmp(call->name,"connect")) NC_ASSERT(call->endpoint.port==settings.endpoint.port &&
                !memcmp(call->endpoint.ipv4,settings.endpoint.ipv4,4));
            if (!strcmp(call->name,"socket")) NC_ASSERT((call->flags&SOCK_NONBLOCK) && (call->flags&SOCK_CLOEXEC));
        }
        nc_wipe(&settings,sizeof settings);
    }
}
static nc_status cc_dns_ok(const char *host,uint8_t out[4]) {
    if (strcmp(host,"vpn.example.invalid")) return NC_SYS;
    out[0]=127; out[1]=0; out[2]=0; out[3]=1;
    return NC_OK;
}
static nc_status cc_dns_fail(const char *host,uint8_t out[4]) {
    (void)host; (void)out; return NC_SYS;
}
static void check_connect_dns_resolve_and_failure(void) {
    nc_test_linux_reset(); nc_test_poll_script(0,NULL);
    nc_settings settings; nc_test_settings(&settings);
    memset(settings.endpoint.ipv4,0,4);
    strcpy(settings.endpoint_host,"vpn.example.invalid");
    char log[512];
    nc_test_set_dns_resolver(cc_dns_fail);
    NC_ASSERT(captured(&settings,3,log,sizeof log)==3 && strstr(log,"result=fail reason=dns_resolve "));
    nc_test_set_dns_resolver(cc_dns_ok);
    nc_test_linux_reset(); nc_test_poll_script(0,NULL);
    NC_ASSERT(captured(&settings,3,log,sizeof log)==3 && strstr(log,"reason=signal "));
    bool saw_connect=false;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        if (!strcmp(nc_test_journal[i].name,"connect")) {
            saw_connect=true;
            NC_ASSERT(!memcmp(nc_test_journal[i].endpoint.ipv4,"\x7f\0\0\x01",4));
        }
    }
    NC_ASSERT(saw_connect);
    nc_test_set_dns_resolver(NULL);
    nc_wipe(&settings,sizeof settings);
}
const nc_test_case nc_check_connect_tests[]={
    {"check-connect","dns-resolve-and-failure",check_connect_dns_resolve_and_failure},
    {"check-connect","real-udp-handshake-keepalive-obfuscation",real_udp_handshake_and_keepalive},
    {"check-connect","silent-real-udp-timeout",silent_real_udp_obeys_timeout},
    {"check-connect","timeout-engine-retries",timeout_uses_engine_retries},
    {"check-connect","icmp-at-timeout-with-retries",icmp_is_reported_at_timeout},
    {"check-connect","authenticated-response-overrides-icmp",authenticated_response_overrides_icmp},
    {"check-connect","invalid-packets-before-authenticated-response",invalid_packets_before_authenticated_response},
    {"check-connect","send-again-retains-output",send_again_retains_output},
    {"check-connect","send-icmp-engine-retry",send_icmp_waits_for_engine_retry},
    {"check-connect","authenticated-success-keepalive-error",authenticated_success_survives_keepalive_error},
    {"check-connect","authenticated-success-keepalive-again-no-wait",authenticated_success_does_not_wait_for_keepalive},
    {"check-connect","actual-signals-and-mask-restore",actual_signals_stop_and_restore_mask},
    {"check-connect","signal-shutdown-without-network-setup",signal_shutdown_without_network_setup},
    {"check-connect","setup-failures-release-resources",failures_release_resources},
    {"check-connect","udp-df0-and-configured-listen-port",udp_socket_preserves_df_and_listen_port},
};
const size_t nc_check_connect_test_count=sizeof nc_check_connect_tests/sizeof nc_check_connect_tests[0];
