/* Drive the real writer, including a blocked GSO send. The sole adapter
 * validates the nohook destination and removes it for a connected socketpair.
 * Plain and GSO frames share a single FIFO, so reordering is observable. */
#define _GNU_SOURCE
#include <sys/socket.h>
static ssize_t stream_sendmsg(int,const struct msghdr *,int);
#define sendmsg stream_sendmsg
#include "../../src/linux/tun_writer.c"
#undef sendmsg

enum { MTU=1420, ROUNDS=4, IFINDEX=73 };
static atomic_bool blocked;

static ssize_t stream_sendmsg(int fd,const struct msghdr *message,int flags) {
    const struct sockaddr_ll *dst=message->msg_name;
    if (!dst || message->msg_namelen!=sizeof *dst || dst->sll_family!=AF_PACKET ||
        dst->sll_protocol!=htons(ETH_P_IP) || dst->sll_ifindex!=IFINDEX ||
        flags!=MSG_DONTWAIT || message->msg_iovlen<5 || message->msg_iovlen>19) {
        errno=EPROTO;return -1;
    }
    struct msghdr local=*message;local.msg_name=NULL;local.msg_namelen=0;
    ssize_t n=sendmsg(fd,&local,flags);
    if (n<0 && errno==EAGAIN) atomic_store(&blocked,true);
    return n;
}

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr,"FAIL packet_stream line=%d errno=%d\n",__LINE__,errno);exit(1); \
} } while (0)

static unsigned fill(int fd) {
    uint8_t filler[1024]={0};
    for (unsigned n=0;n<4096;++n) {
        ssize_t sent=write(fd,filler,sizeof filler);
        if (sent<0 && errno==EAGAIN && n) return n;
        CHECK(sent==(ssize_t)sizeof filler);
    }
    CHECK(false);return 0;
}

static void drain(int fd,unsigned count) {
    uint8_t buffer[1025];
    for (unsigned i=0;i<count;++i) CHECK(read(fd,buffer,sizeof buffer)==1024);
}

static void collect(nc_tun_writer *w,int fd) {
    for (;;) {
        /* Observe head before recv: the final send precedes idle publication. */
        bool idle=nc_tun_writer_idle(w);
        uint8_t frame[8*MTU+64];
        ssize_t n=recv(fd,frame,sizeof frame,MSG_TRUNC);
        if (n<0 && errno==EAGAIN) {
            if (idle) return;
            CHECK(!nc_tun_writer_error(w));
            (void)poll(NULL,0,1);continue;
        }
        CHECK(n>0 && (size_t)n<=sizeof frame);
        uint16_t size=htons((uint16_t)n);
        CHECK(fwrite(&size,sizeof size,1,stdout)==1 && fwrite(frame,(size_t)n,1,stdout)==1);
    }
}

int main(int argc,char **argv) {
    bool multiflow=argc==2 && !strcmp(argv[1],"--multiflow");
    CHECK(argc==1 || multiflow);
    const unsigned burst=multiflow ? 48u : 56u;
    alarm(6);
    sigset_t mask;sigemptyset(&mask);sigaddset(&mask,SIGINT);sigaddset(&mask,SIGTERM);
    CHECK(!pthread_sigmask(SIG_BLOCK,&mask,NULL));
    int tun[2],packet[2];
    CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,tun));
    CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,packet));
    nc_tun_packet_path path={.source_mac={2,0,0,0,7,1},.gateway_mac={2,0,0,0,7,2},
        .mtu=MTU,.ifindex=IFINDEX,.destination_count=1,.destinations={{192,0,2,2}}};
    nc_tun_packet_path_init(&path);
    path.packet_fd=path.gso_fd=packet[0];path.nohook=true;
    path.gso_tcp=multiflow ? 16 : 8;path.gso_flows=multiflow ? 4 : 1;
    path.gso_psh=true;path.gso_busy=50;
    CHECK(nc_tun_packet_path_arm(&path));
    nc_tun_writer *w=NULL;
    CHECK(!nc_tun_writer_create(MTU,&w) && !nc_tun_writer_set_packet_path(w,&path));
    CHECK(!nc_tun_writer_set_resume(w,8) && !nc_tun_writer_start(w,tun[0]));
    for (unsigned round=0;round<ROUNDS;++round) {
        /* A deliberately ineligible marker stalls TUN until the entire burst
         * is published. Its successor always starts a fresh packet prefix. */
        unsigned markers=fill(tun[0]);
        unsigned pressure=(round==1 || round==2) ? fill(packet[0]) : 0;
        atomic_store(&blocked,false);
        atomic_store(&path.gso_busy_allowed,round!=3);
        uint8_t marker=0xff;
        CHECK(!nc_tun_writer_enqueue(w,&marker,1) && !nc_tun_writer_kick(w));
        while (!atomic_load(&w->write_blocked)) (void)poll(NULL,0,1);
        for (unsigned i=0;i<burst;++i) {
            uint16_t size;uint8_t ip[MTU];
            CHECK(fread(&size,sizeof size,1,stdin)==1);
            size=ntohs(size);CHECK(size && size<=MTU && fread(ip,size,1,stdin)==1);
            CHECK(!nc_tun_writer_enqueue(w,ip,size));
        }
        CHECK(!nc_tun_writer_kick(w) && nc_tun_writer_depth(w)==burst+1);
        drain(tun[1],markers);
        struct pollfd ready={tun[1],POLLIN,0};
        CHECK(poll(&ready,1,1500)==1 && recv(tun[1],&marker,1,MSG_TRUNC)==1 && marker==0xff);
        if (pressure) {
            while (!atomic_load(&blocked)) (void)poll(NULL,0,1);
            /* Retry the identical GSO group, then on the next pass close
             * the busy gate while the worker is waiting for POLLOUT. */
            if (round==2) atomic_store(&path.gso_busy_allowed,false);
            drain(packet[1],pressure);
        }
        collect(w,packet[1]);
        CHECK(read(tun[1],&marker,1)<0 && errno==EAGAIN);
    }
    CHECK(getchar()==EOF && !ferror(stdin) && !fflush(stdout));
    CHECK(!nc_tun_writer_stop(w) && !nc_tun_writer_error(w));
    nc_tun_writer_stats stats;
    CHECK(!nc_tun_writer_statistics(w,&stats) && !nc_tun_writer_destroy(w));
    CHECK(stats.enqueued==ROUNDS*(burst+1) && stats.delivered==stats.enqueued);
    CHECK(stats.tun_packet_frames==ROUNDS*burst && stats.tun_packet_fallback==ROUNDS);
    if (multiflow) {
        CHECK(stats.tun_packet_gso.frames==6 && stats.tun_packet_gso.max_segments==2);
        CHECK(stats.tun_packet_gso.segments==12 && stats.tun_gso_segments==12);
        CHECK(stats.tun_packet_batches>=14 && !stats.tun_packet_writev_frames);
        CHECK(stats.tun_packet_gso.busy_skips && stats.tun_packet_gso.refuse_flow>=32);
    } else {
        CHECK(stats.tun_packet_gso.frames==14 && stats.tun_packet_gso.max_segments==8);
        CHECK(stats.tun_packet_gso.segments==88 && stats.tun_gso_segments==88);
        CHECK(stats.tun_packet_batches && stats.tun_packet_writev_frames && stats.tun_packet_gso.busy_skips);
    }
    CHECK(!stats.tun_packet_gso.send_errors && !atomic_load(&path.gso_disabled) && nc_tun_packet_path_ready(&path));
    for (unsigned i=0;i<2;++i) {close(tun[i]);close(packet[i]);}
    return 0;
}
