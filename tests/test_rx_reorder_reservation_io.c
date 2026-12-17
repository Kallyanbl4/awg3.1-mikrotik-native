#include "support.h"
#include "engine_support.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include "../src/engine_internal.h"
#undef poll

extern nc_status nc_test_linux_receive_udp(nc_linux *,nc_engine *,nc_time);

#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
/* Only the TUN workers use native nonblocking pipes. All UDP input and Linux
 * setup still pass through syscall doubles, without network access. */
typedef struct {
    nc_crypto *crypto;
    nc_engine *sender,*receiver;
    nc_linux *io;
    nc_time now;
    sigset_t old_signals;
    int pipes[2][2];
    unsigned writers;
    uint8_t wire[8][1600],plain[8][50];
    size_t lengths[8],plain_lengths[8];
} reservation_fixture;
static void filled(const uint8_t *data,size_t length,uint8_t value) {
    for (size_t i=0;i<length;++i) NC_ASSERT(data[i]==value);
}
static void reservation_open(reservation_fixture *f,unsigned writers) {
    *f=(reservation_fixture){.now={1000,1700000000,0},.writers=writers};
    nc_test_linux_reset();nc_test_diag_clock(f->now.mono_ms*1000000,0);
    NC_ASSERT(nc_crypto_new(&f->crypto)==NC_OK);
    nc_settings a,b;nc_test_pair(f->crypto,&a,&b,&f->sender,&f->receiver,f->now);
    nc_test_exchange(f->sender,f->receiver,f->now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},
        .router_gateway4={4,{172,31,32,1}},.disable_udp_service_diagnostics=true,
        .udp_connect=true,.udp_syscall_cheap=true,.rx_reorder=NC_RX_REORDER_HOLD,
        .tun_writer_mode=NC_TUN_WRITER_THREAD,.tun_writers=writers,.tun_spill_depth=writers==2 ? 1 : 0};
    NC_ASSERT(nc_linux_open(&b,&p,&f->io)==NC_OK && f->io);
    sigset_t signals;sigemptyset(&signals);sigaddset(&signals,SIGTERM);sigaddset(&signals,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&signals,&f->old_signals));
    for (unsigned i=0;i<writers;++i) {
        NC_ASSERT(!pipe2(f->pipes[i],O_NONBLOCK|O_CLOEXEC));
        NC_ASSERT(!nc_tun_writer_start(i ? f->io->tun_writer2 : f->io->tun_writer,f->pipes[i][1]));
    }
}
static void reservation_encrypt(reservation_fixture *f,unsigned index,unsigned protocol,size_t length) {
    NC_ASSERT(index<8 && (length==40 || length==50));
    uint8_t *packet=f->plain[index];memset(packet,0,50);
    packet[0]=0x45;packet[3]=(uint8_t)length;packet[8]=64;packet[9]=(uint8_t)protocol;
    memcpy(packet+12,"\x0a\x0a\x1f\x03\x0a\x0a\x1f\x01",8);
    packet[20]=0x12;packet[21]=(uint8_t)index;packet[23]=80;
    packet[32]=0x50;packet[33]=0x10;packet[49]=(uint8_t)index;
    if (protocol==17) {packet[24]=0;packet[25]=(uint8_t)(length-20);}
    f->plain_lengths[index]=length;
    nc_engine_tick(f->sender,f->now);
    NC_ASSERT(nc_engine_enqueue(f->sender,(nc_span){packet,length},f->now)==NC_OK);
    nc_buf out={f->wire[index],sizeof f->wire[index],0};nc_kind kind;
    NC_ASSERT(nc_engine_next(f->sender,f->now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    f->lengths[index]=out.len;nc_engine_sent(f->sender,NC_OK,f->now);
}
static void reservation_arrival(reservation_fixture *f,unsigned index) {
    NC_ASSERT(index<8 && f->lengths[index]);
    nc_test_rx((nc_span){f->wire[index],f->lengths[index]},nc_test_source,0);
}
static void reservation_receive(reservation_fixture *f) {
    NC_ASSERT(nc_test_linux_receive_udp(f->io,f->receiver,f->now)==NC_OK);
    NC_ASSERT(!f->io->tunnel.tun_pending_reorder && !f->io->tunnel.tun_pending_len && !f->io->tunnel.engine_rx_rejects);
}
static void reservation_drain(reservation_fixture *f,unsigned writer,uint8_t *bytes,size_t length) {
    nc_tun_writer *w=writer ? f->io->tun_writer2 : f->io->tun_writer;
    size_t received=0;
    for (unsigned turn=0;turn<2000 && (received<length || !nc_tun_writer_idle(w));++turn) {
        struct pollfd ready={f->pipes[writer][0],POLLIN,0};
        int status=poll(&ready,1,1);NC_ASSERT(status>=0);
        if (status && received<length) {
            ssize_t count=syscall(SYS_read,f->pipes[writer][0],bytes+received,length-received);
            NC_ASSERT(count>0);received+=(size_t)count;
        }
    }
    NC_ASSERT(received==length && nc_tun_writer_idle(w) && !nc_tun_writer_error(w));
    uint8_t extra;errno=0;
    NC_ASSERT(syscall(SYS_read,f->pipes[writer][0],&extra,1)<0 && errno==EAGAIN);
}
static void reservation_close(reservation_fixture *f,uint64_t first,uint64_t second) {
    nc_test_wipe_hook(NULL);
    for (unsigned i=0;i<f->writers;++i) {
        nc_tun_writer *w=i ? f->io->tun_writer2 : f->io->tun_writer;
        NC_ASSERT(!nc_tun_writer_stop(w));
        nc_tun_writer_stats stats;NC_ASSERT(!nc_tun_writer_statistics(w,&stats));
        NC_ASSERT(stats.enqueued==(i ? second : first) && stats.delivered==stats.enqueued &&
            !stats.failed && !stats.cancelled);
    }
    nc_linux_close(f->io);nc_engine_free(f->sender);nc_engine_free(f->receiver);nc_crypto_free(f->crypto);
    for (unsigned i=0;i<f->writers;++i)
        NC_ASSERT(!syscall(SYS_close,f->pipes[i][0]) && !syscall(SYS_close,f->pipes[i][1]));
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&f->old_signals,NULL) && !nc_test_open_fds());
}
/* Observe the live speculative reservation after authentication and before
 * receive_udp_impl evaluates its hold/epoch copy conditions. */
static reservation_fixture *watched;
static nc_tun_writer *watched_writer;
static unsigned reservation_observations;
static void observe_reservation(void *data,size_t length) {
    uintptr_t at=(uintptr_t)data,base=(uintptr_t)watched->io->tunnel.udp_rx.from;
    if (!length || at<base || at-base>=sizeof watched->io->tunnel.udp_rx.from ||
        !watched->io->tunnel.udp_rx.lease.owner) return;
    nc_buf probe={0};errno=0;
    NC_ASSERT(nc_tun_writer_try_reserve(watched_writer,&probe)<0 && errno==EBUSY && !probe.data);
    ++reservation_observations;
}
static void watch_reservation(reservation_fixture *f,nc_tun_writer *writer) {
    watched=f;watched_writer=writer;reservation_observations=0;nc_test_wipe_hook(observe_reservation);
}
static void finish_watch(void) {
    nc_test_wipe_hook(NULL);NC_ASSERT(reservation_observations>0);watched=NULL;watched_writer=NULL;
}
static void assert_reorder_erased(const nc_rx_reorder *r) {
    NC_ASSERT(!r->count && !r->blocked);
    for (unsigned i=0;i<NC_RX_REORDER_MAX_DEPTH;++i) {
        NC_ASSERT(!r->slots[i].len && !r->slots[i].counter && !r->slots[i].arrival_us);
        filled(r->data[i],50,0);
    }
}
static void ahead_non_tcp_commits_reserved_decode_without_owner_copy(void) {
    for (unsigned control=0;control<2;++control) {
        reservation_fixture f;reservation_open(&f,1);
        reservation_encrypt(&f,0,6,50);reservation_encrypt(&f,1,6,50);
        reservation_encrypt(&f,2,control ? 6 : 17,control ? 40 : 50);
        reservation_arrival(&f,0);reservation_receive(&f);
        uint8_t actual[150];reservation_drain(&f,0,actual,50);NC_ASSERT(!memcmp(actual,f.plain[0],50));
        memset(f.io->ip,0xa5,sizeof f.io->ip);
        watch_reservation(&f,f.io->tun_writer);reservation_arrival(&f,2);reservation_receive(&f);finish_watch();
        filled(f.io->ip,sizeof f.io->ip,0xa5);
        NC_ASSERT(!f.io->tunnel.rx_reorder->count && !f.io->tunnel.rx_reorder->stats.held &&
            f.io->tunnel.rx_reorder->stats.non_tcp==1 && f.io->tunnel.rx_reorder->next_expected==2 && f.io->tunnel.rx_reorder->seen==2);
        reservation_drain(&f,0,actual,f.plain_lengths[2]);NC_ASSERT(!memcmp(actual,f.plain[2],f.plain_lengths[2]));
        reservation_arrival(&f,1);reservation_receive(&f);
        reservation_drain(&f,0,actual,50);NC_ASSERT(!memcmp(actual,f.plain[1],50));
        NC_ASSERT(f.io->tunnel.rx_reorder->next_expected==4 && !f.io->tunnel.rx_reorder->seen);
        reservation_close(&f,3,0);
    }
}
static void ahead_tcp_copies_returns_and_erases_unpublished_reservation(void) {
    reservation_fixture f;reservation_open(&f,1);
    for (unsigned i=0;i<3;++i) reservation_encrypt(&f,i,6,50);
    reservation_arrival(&f,0);reservation_receive(&f);uint8_t actual[100];reservation_drain(&f,0,actual,50);
    nc_buf before={0};NC_ASSERT(!nc_tun_writer_try_reserve(f.io->tun_writer,&before));
    uint8_t *reserved_address=before.data;NC_ASSERT(!nc_tun_writer_release(f.io->tun_writer,0));
    memset(f.io->ip,0xa5,sizeof f.io->ip);
    watch_reservation(&f,f.io->tun_writer);reservation_arrival(&f,2);reservation_receive(&f);finish_watch();
    NC_ASSERT(f.io->tunnel.rx_reorder->count==1 && f.io->tunnel.rx_reorder->stats.held==1 && nc_tun_writer_idle(f.io->tun_writer));
    filled(f.io->ip,50,0);filled(f.io->ip+50,sizeof f.io->ip-50,0xa5);
    nc_buf after={0};NC_ASSERT(!nc_tun_writer_try_reserve(f.io->tun_writer,&after) && after.data==reserved_address);
    filled(after.data,50,0);NC_ASSERT(!nc_tun_writer_release(f.io->tun_writer,0));
    NC_ASSERT(f.io->tunnel.rx_reorder->slots[0].len==50 && !memcmp(f.io->tunnel.rx_reorder->data[0],f.plain[2],50));
    reservation_arrival(&f,1);reservation_receive(&f);reservation_drain(&f,0,actual,sizeof actual);
    NC_ASSERT(!memcmp(actual,f.plain[1],50) && !memcmp(actual+50,f.plain[2],50));
    assert_reorder_erased(f.io->tunnel.rx_reorder);reservation_close(&f,3,0);
}
static void epoch_flush_returns_live_current_reservation_before_fifo_enqueue(void) {
    reservation_fixture f;reservation_open(&f,1);
    for (unsigned i=0;i<3;++i) reservation_encrypt(&f,i,6,50);
    f.now.mono_ms+=6000;f.now.unix_sec+=6;nc_engine_rebind(f.sender);nc_test_exchange(f.sender,f.receiver,f.now);
    nc_test_diag_clock(f.now.mono_ms*1000000,0);
    reservation_encrypt(&f,3,6,50);
    /* Accept old-key records after the rekey, then switch back to the current
     * key at the same service time: held slots cannot expire before the offer. */
    reservation_arrival(&f,0);reservation_arrival(&f,2);reservation_receive(&f);
    NC_ASSERT(f.io->tunnel.rx_reorder->count==1);uint64_t epoch=f.io->tunnel.rx_reorder->epoch;
    uint8_t actual[100];reservation_drain(&f,0,actual,50);NC_ASSERT(!memcmp(actual,f.plain[0],50));
    memset(f.io->ip,0xa5,sizeof f.io->ip);
    watch_reservation(&f,f.io->tun_writer);reservation_arrival(&f,3);reservation_receive(&f);finish_watch();
    NC_ASSERT(f.io->tunnel.rx_reorder->epoch==epoch+1 && f.io->tunnel.rx_reorder->stats.released[NC_RO_EPOCH]==1 &&
        !f.io->tunnel.rx_reorder->stats.released[NC_RO_DEADLINE]);
    filled(f.io->ip,50,0);filled(f.io->ip+50,sizeof f.io->ip-50,0xa5);
    reservation_drain(&f,0,actual,sizeof actual);
    NC_ASSERT(!memcmp(actual,f.plain[2],50) && !memcmp(actual+50,f.plain[3],50));
    nc_buf available={0};NC_ASSERT(!nc_tun_writer_try_reserve(f.io->tun_writer,&available));
    filled(available.data,50,0);NC_ASSERT(!nc_tun_writer_release(f.io->tun_writer,0));
    assert_reorder_erased(f.io->tunnel.rx_reorder);reservation_close(&f,3,0);
}
static void two_writers_release_tcp_in_order_while_udp_spills(void) {
    reservation_fixture f;reservation_open(&f,2);
    for (unsigned i=0;i<4;++i) reservation_encrypt(&f,i,i==3 ? 17 : 6,50);
    /* Fill writer one's pipe before admission, making its depth stable while
     * writer two remains free. No scheduling assumption selects the spill. */
    uint8_t padding[4096];memset(padding,0xaa,sizeof padding);size_t filled_length=0;
    for (;;) {
        ssize_t n=syscall(SYS_write,f.pipes[0][1],padding,sizeof padding);
        if (n<0) {NC_ASSERT(errno==EAGAIN);break;}NC_ASSERT(n>0);filled_length+=(size_t)n;
    }
    NC_ASSERT(filled_length>0);
    reservation_arrival(&f,0);reservation_arrival(&f,2);reservation_receive(&f);
    NC_ASSERT(f.io->tunnel.rx_reorder->count==1 && nc_tun_writer_depth(f.io->tun_writer)==1);
    reservation_arrival(&f,3);reservation_receive(&f);
    uint8_t udp[50];reservation_drain(&f,1,udp,sizeof udp);NC_ASSERT(!memcmp(udp,f.plain[3],50));
    NC_ASSERT(f.io->tunnel.rx_reorder->count==1 && nc_tun_writer_depth(f.io->tun_writer)==1 && f.io->tun_spill_packets==1);
    reservation_arrival(&f,1);reservation_receive(&f);
    NC_ASSERT(!f.io->tunnel.rx_reorder->count && f.io->tunnel.rx_reorder->stats.released[NC_RO_GAP]==1 &&
        nc_tun_writer_depth(f.io->tun_writer)==3);
    /* Remove only our padding; TCP can start writing as space becomes free. */
    size_t removed=0;
    while (removed<filled_length) {
        size_t left=filled_length-removed;if (left>sizeof padding) left=sizeof padding;
        ssize_t n=syscall(SYS_read,f.pipes[0][0],padding,left);NC_ASSERT(n>0);
        filled(padding,(size_t)n,0xaa);removed+=(size_t)n;
    }
    uint8_t tcp[150];reservation_drain(&f,0,tcp,sizeof tcp);
    for (unsigned i=0;i<3;++i) NC_ASSERT(!memcmp(tcp+50*i,f.plain[i],50));
    assert_reorder_erased(f.io->tunnel.rx_reorder);reservation_close(&f,3,1);
}
#else
static void reservation_profile_disabled(void) {nc_test_skip("writer reservations are disabled in this diagnostic build");}
#endif

#define TEST(name) {"rx_reorder_io",#name,name}
const nc_test_case nc_rx_reorder_reservation_io_tests[]={
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    TEST(ahead_non_tcp_commits_reserved_decode_without_owner_copy),
    TEST(ahead_tcp_copies_returns_and_erases_unpublished_reservation),
    TEST(epoch_flush_returns_live_current_reservation_before_fifo_enqueue),
    TEST(two_writers_release_tcp_in_order_while_udp_spills),
#else
    TEST(reservation_profile_disabled),
#endif
};
const size_t nc_rx_reorder_reservation_io_test_count=sizeof nc_rx_reorder_reservation_io_tests/sizeof nc_rx_reorder_reservation_io_tests[0];
