#include "support.h"
#include "engine_support.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include "../src/engine_internal.h"
#undef poll

extern nc_status nc_test_linux_receive_udp(nc_linux *,nc_engine *,nc_time);
extern nc_status nc_test_linux_retry_tun(nc_linux *);
extern nc_status nc_test_linux_reorder_continue(nc_linux *,nc_time);
extern nc_status nc_test_linux_receive_udp_multi(nc_linux *,size_t,nc_time);
extern nc_status nc_test_linux_retry_tun_multi(nc_linux *,size_t);

/* Encrypted engine output, delivered through the production Linux receive
 * service. The fixture captures only synthetic one-byte packet markers. */
typedef struct {
    nc_crypto *crypto;
    nc_engine *sender,*receiver;
    nc_linux *io;
    nc_time now;
    uint8_t wire[12][1600];
    size_t lengths[12];
} reorder_io_fixture;
static unsigned delivered[32],delivery_count;
static void record_delivery(nc_span packet) {
    NC_ASSERT((packet.len==40 || packet.len==50) && delivery_count<32);
    delivered[delivery_count++]=packet.data[packet.len==40 ? 21 : 49];
}
static void packet_bytes(uint8_t packet[50],unsigned marker) {
    memset(packet,0,50);packet[0]=0x45;packet[3]=50;packet[8]=64;packet[9]=6;
    memcpy(packet+12,"\x0a\x0a\x1f\x03\x0a\x0a\x1f\x01",8);
    packet[20]=0x12;packet[21]=0x34;packet[23]=80;
    uint32_t sequence=100+10*marker;
    for (unsigned i=0;i<4;++i) packet[24+i]=(uint8_t)(sequence>>(24-8*i));
    packet[32]=0x50;packet[33]=0x10;packet[49]=(uint8_t)marker;
}
static void fixture_open_delivery(reorder_io_fixture *f,nc_rx_reorder_mode mode,unsigned distance,
        nc_tun_writer_mode writer_mode,unsigned idle_inline) {
    *f=(reorder_io_fixture){.now={1000,1700000000,0}};
    nc_test_linux_reset();delivery_count=0;memset(delivered,0,sizeof delivered);
    nc_test_diag_clock(f->now.mono_ms*1000000,0);
    NC_ASSERT(nc_crypto_new(&f->crypto)==NC_OK);
    nc_settings sender_settings,receiver_settings;
    nc_test_pair(f->crypto,&sender_settings,&receiver_settings,&f->sender,&f->receiver,f->now);
    nc_test_exchange(f->sender,f->receiver,f->now);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},
        .router_gateway4={4,{172,31,32,1}},.disable_udp_service_diagnostics=true,
        .udp_connect=true,.udp_syscall_cheap=true,.rx_reorder=mode,
        .rx_reorder_distance=distance,.tun_writer_mode=writer_mode,.tun_writer_idle_inline=idle_inline};
    NC_ASSERT(nc_linux_open(&receiver_settings,&plan,&f->io)==NC_OK && f->io);
    nc_test_tun_write_hook(record_delivery);
}
static void fixture_open_options(reorder_io_fixture *f,nc_rx_reorder_mode mode,unsigned distance,bool writer) {
    fixture_open_delivery(f,mode,distance,writer ? NC_TUN_WRITER_THREAD : NC_TUN_WRITER_INLINE,writer ? 1500u : 0);
}
static void fixture_open(reorder_io_fixture *f,nc_rx_reorder_mode mode,unsigned distance) {
    fixture_open_options(f,mode,distance,false);
}
static void fixture_encrypt(reorder_io_fixture *f,unsigned index,nc_span packet) {
    NC_ASSERT(index<12);
    nc_engine_tick(f->sender,f->now);
    NC_ASSERT(nc_engine_enqueue(f->sender,packet,f->now)==NC_OK);
    nc_buf wire={f->wire[index],sizeof f->wire[index],0};nc_kind kind;
    NC_ASSERT(nc_engine_next(f->sender,f->now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
    f->lengths[index]=wire.len;nc_engine_sent(f->sender,NC_OK,f->now);
}
static void fixture_generate_protocol(reorder_io_fixture *f,unsigned count,unsigned protocol) {
    NC_ASSERT(count<=12);
    for (unsigned i=0;i<count;++i) {
        uint8_t packet[50];packet_bytes(packet,i);packet[9]=(uint8_t)protocol;
        if (protocol==17) {packet[24]=0;packet[25]=30;}
        fixture_encrypt(f,i,(nc_span){packet,sizeof packet});
    }
}
static void fixture_generate(reorder_io_fixture *f,unsigned count) { fixture_generate_protocol(f,count,6); }
static void fixture_arrival(reorder_io_fixture *f,unsigned index) {
    NC_ASSERT(index<12 && f->lengths[index]);
    nc_test_rx((nc_span){f->wire[index],f->lengths[index]},nc_test_source,0);
}
static void fixture_receive(reorder_io_fixture *f) {
    NC_ASSERT(nc_test_linux_receive_udp(f->io,f->receiver,f->now)==NC_OK);
}
static void fixture_close(reorder_io_fixture *f) {
    nc_test_tun_write_hook(NULL);nc_test_tun_attempt_hook(NULL);
    nc_linux_close(f->io);nc_engine_free(f->sender);nc_engine_free(f->receiver);nc_crypto_free(f->crypto);
    NC_ASSERT(!nc_test_open_fds());
}
static void expect_delivery(const unsigned *expected,unsigned count) {
    NC_ASSERT(delivery_count==count);
    for (unsigned i=0;i<count;++i) NC_ASSERT(delivered[i]==expected[i]);
}
static int fixture_run(reorder_io_fixture *f,char *log,size_t capacity) {
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture && saved);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(f->io,f->receiver);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(saved),STDERR_FILENO)>=0 && !fclose(saved));
    rewind(capture);size_t length=fread(log,1,capacity-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));return result;
}

static void encrypted_adjacent_swap_restores_tun_order(void) {
    for (unsigned enabled=0;enabled<2;++enabled) {
        reorder_io_fixture f;fixture_open(&f,enabled ? NC_RX_REORDER_SERVICE : NC_RX_REORDER_OFF,0);
        fixture_generate(&f,3);fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_arrival(&f,1);
        size_t first_call=nc_test_journal_count;fixture_receive(&f);
        const unsigned enabled_order[]={0,1,2},disabled_order[]={0,2,1};
        expect_delivery(enabled ? enabled_order : disabled_order,3);
        NC_ASSERT(!f.io->tunnel.tun_pending_len && !f.io->tunnel.engine_rx_rejects);
        if (enabled) NC_ASSERT(f.io->tunnel.rx_reorder && !f.io->tunnel.rx_reorder->count &&
            f.io->tunnel.rx_reorder->stats.held==1 && f.io->tunnel.rx_reorder->stats.released[NC_RO_GAP]==1);
        else {
            NC_ASSERT(!f.io->tunnel.rx_reorder && !f.io->tunnel.rx_reorder_mode);
            /* The read double records both generic read and UDP attribution
             * for each of the four original reads, then three TUN writes.
             * There is no reorder clock or extra readiness query. */
            NC_ASSERT(nc_test_journal_count-first_call==11);
            for (unsigned i=0;i<11;++i) {
                const char *expected=i<8 ? (i%2 ? "udp-read" : "read") : "tun-write";
                NC_ASSERT(!strcmp(nc_test_journal[first_call+i].name,expected));
            }
        }
        fixture_close(&f);
    }
}
static void encrypted_payloadless_tcp_bypasses_without_counter_hole(void) {
    const uint8_t flags[]={0x10,0x02,0x01,0x04}; /* ACK, SYN, FIN, RST. */
    const nc_rx_reorder_mode modes[]={NC_RX_REORDER_OFF,NC_RX_REORDER_SERVICE,NC_RX_REORDER_HOLD};
    for (unsigned mode=0;mode<sizeof modes/sizeof modes[0];++mode)
        for (unsigned flag=0;flag<sizeof flags/sizeof flags[0];++flag) {
            reorder_io_fixture f;fixture_open(&f,modes[mode],0);
            for (unsigned i=0;i<4;++i) {
                uint8_t packet[50];packet_bytes(packet,i);size_t length=sizeof packet;
                if (i==2) {
                    length=40;packet[3]=(uint8_t)length;
                    packet[21]=(uint8_t)i;packet[33]=flags[flag];
                }
                fixture_encrypt(&f,i,(nc_span){packet,length});
            }
            fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_receive(&f);
            const unsigned immediate[]={0,2};expect_delivery(immediate,2);
            /* The setup exchange has already consumed transport counter 0. */
            if (mode) NC_ASSERT(f.io->tunnel.rx_reorder && !f.io->tunnel.rx_reorder->count &&
                f.io->tunnel.rx_reorder->next_expected==2 && f.io->tunnel.rx_reorder->seen==2 &&
                f.io->tunnel.rx_reorder->stats.non_tcp==1 && !f.io->tunnel.rx_reorder->stats.held);
            else NC_ASSERT(!f.io->tunnel.rx_reorder);
            fixture_arrival(&f,3);fixture_arrival(&f,1);fixture_receive(&f);
            const unsigned enabled[]={0,2,1,3},disabled[]={0,2,3,1};
            expect_delivery(mode ? enabled : disabled,4);
            NC_ASSERT(!f.io->tunnel.tun_pending_len && !f.io->tunnel.engine_rx_rejects);
            if (mode) NC_ASSERT(!f.io->tunnel.rx_reorder->count && !f.io->tunnel.rx_reorder->seen &&
                f.io->tunnel.rx_reorder->next_expected==5 && f.io->tunnel.rx_reorder->stats.held==1 &&
                f.io->tunnel.rx_reorder->stats.released[NC_RO_GAP]==1 && f.io->tunnel.rx_reorder->stats.non_tcp==1);
            fixture_close(&f);
        }
}
static void service_budget_does_not_claim_socket_exhaustion(void) {
    reorder_io_fixture f;fixture_open(&f,NC_RX_REORDER_SERVICE,32);fixture_generate(&f,10);
    fixture_arrival(&f,0);for (unsigned i=2;i<10;++i) fixture_arrival(&f,i);
    fixture_receive(&f);
    NC_ASSERT(delivery_count==1 && delivered[0]==0 && f.io->tunnel.rx_reorder->count==7 &&
        !f.io->tunnel.rx_reorder->stats.released[NC_RO_SERVICE]);
    fixture_receive(&f);
    const unsigned expected[]={0,2,3,4,5,6,7,8,9};expect_delivery(expected,9);
    NC_ASSERT(!f.io->tunnel.rx_reorder->count && f.io->tunnel.rx_reorder->stats.released[NC_RO_SERVICE]==8);
    fixture_close(&f);
}
static void hold_spans_services_until_gap_closes(void) {
    reorder_io_fixture f;fixture_open(&f,NC_RX_REORDER_HOLD,0);fixture_generate(&f,3);
    fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_receive(&f);
    NC_ASSERT(delivery_count==1 && f.io->tunnel.rx_reorder->count==1 &&
        !f.io->tunnel.rx_reorder->stats.released[NC_RO_SERVICE] && !f.io->tunnel.tun_pending_len);
    fixture_arrival(&f,1);fixture_receive(&f);
    const unsigned expected[]={0,1,2};expect_delivery(expected,3);
    NC_ASSERT(!f.io->tunnel.rx_reorder->count && f.io->tunnel.rx_reorder->stats.released[NC_RO_GAP]==1);
    fixture_close(&f);
}

static bool deadline_poll_seen;
static void deadline_poll(unsigned turn) {
    if (turn!=1) return;
    const nc_test_call *call=&nc_test_journal[nc_test_journal_count-1];
    NC_ASSERT(!strcmp(call->name,"poll") && call->arg==1);
    deadline_poll_seen=true;
}
static void hold_deadline_enters_loop_wait_and_releases(void) {
    reorder_io_fixture f;fixture_open(&f,NC_RX_REORDER_HOLD,0);fixture_generate(&f,3);
    fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_receive(&f);
    NC_ASSERT(f.io->tunnel.rx_reorder->count==1 && delivery_count==1);
    nc_test_clock(f.now);deadline_poll_seen=false;nc_test_poll_script(1,deadline_poll);
    char log[65536];NC_ASSERT(!fixture_run(&f,log,sizeof log) && deadline_poll_seen);
    const unsigned expected[]={0,2};expect_delivery(expected,2);
    NC_ASSERT(!f.io->tunnel.rx_reorder->count && f.io->tunnel.rx_reorder->stats.released[NC_RO_DEADLINE]==1);
    NC_ASSERT(strstr(log,"io_diag rx_reorder ") && !strstr(log,"io_diag_tick_reorder"));
    fixture_close(&f);
}

static unsigned attempt_count;
static void block_second_attempt(nc_span packet) {
    NC_ASSERT(packet.len==50);
    if (++attempt_count==2) nc_test_tun_again_once();
}
static void blocked_flush_stops_udp_authentication_until_retry(void) {
    reorder_io_fixture f;fixture_open(&f,NC_RX_REORDER_SERVICE,0);fixture_generate(&f,5);
    fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_arrival(&f,3);
    attempt_count=0;nc_test_tun_attempt_hook(block_second_attempt);fixture_receive(&f);
    NC_ASSERT(delivery_count==1 && f.io->tunnel.rx_reorder->count==2 && f.io->tunnel.rx_reorder->blocked);
    fixture_arrival(&f,4);nc_stats before,after;nc_engine_stats(f.receiver,&before);
    nc_test_tun_again_once();fixture_receive(&f);nc_engine_stats(f.receiver,&after);
    NC_ASSERT(after.rx==before.rx && delivery_count==1 && f.io->tunnel.rx_reorder->count==2);
    nc_test_tun_attempt_hook(NULL);
    /* A new service resumes the retained flush before borrowing its input. */
    fixture_receive(&f);
    const unsigned expected[]={0,2,3,4};expect_delivery(expected,4);
    NC_ASSERT(!f.io->tunnel.rx_reorder->blocked && !f.io->tunnel.rx_reorder->count && !f.io->tunnel.tun_pending_len);
    fixture_close(&f);
}

static void assert_slots_erased(const nc_rx_reorder *r) {
    NC_ASSERT(!r->count && !r->blocked);
    for (unsigned i=0;i<NC_RX_REORDER_MAX_DEPTH;++i) {
        NC_ASSERT(!r->slots[i].len);
        for (unsigned j=0;j<50;++j) NC_ASSERT(!r->data[i][j]);
    }
}
static void rebind_and_pending_cleanup_erase_held_plaintext(void) {
    for (unsigned rebind=0;rebind<2;++rebind) {
        reorder_io_fixture f;fixture_open(&f,NC_RX_REORDER_HOLD,0);fixture_generate(&f,3);
        fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_receive(&f);
        NC_ASSERT(f.io->tunnel.rx_reorder->count==1);uint64_t generation=f.io->tunnel.generation;
        if (rebind) NC_ASSERT(nc_udp_rebind(f.io,&f.io->tunnel)==NC_OK && f.io->tunnel.generation==generation+1);
        else nc_linux_pending_clear(f.io);
        assert_slots_erased(f.io->tunnel.rx_reorder);NC_ASSERT(delivery_count==1);
        fixture_close(&f);
    }
}

static void stopped_loop_erases_hold_without_output_when_disabled(void) {
    for (unsigned enabled=0;enabled<2;++enabled) {
        reorder_io_fixture f;fixture_open(&f,enabled ? NC_RX_REORDER_HOLD : NC_RX_REORDER_OFF,0);
        fixture_generate(&f,3);fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_receive(&f);
        nc_test_poll_script(0,NULL);char log[65536];NC_ASSERT(!fixture_run(&f,log,sizeof log));
        if (enabled) {assert_slots_erased(f.io->tunnel.rx_reorder);NC_ASSERT(strstr(log,"io_diag rx_reorder "));}
        else NC_ASSERT(!strstr(log," ro_") && !strstr(log,"rx_reorder") && !f.io->tunnel.rx_reorder);
        fixture_close(&f);
    }
}

static bool held_tail_blocked;
static void block_first_held_tail(nc_span packet) {
    if (!held_tail_blocked && packet.len==50 && packet.data[49]==2) {
        held_tail_blocked=true;nc_test_tun_again_once();
    }
}
static void hold_deadline_waits_for_pending_gap_closer(void) {
    reorder_io_fixture f;fixture_open(&f,NC_RX_REORDER_HOLD,0);fixture_generate(&f,4);
    fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_arrival(&f,3);fixture_receive(&f);
    fixture_arrival(&f,1);nc_test_syscall_fail("write",EINTR,1);fixture_receive(&f);
    NC_ASSERT(f.io->tunnel.tun_pending_reorder && f.io->tunnel.tun_pending_len==50 &&
        f.io->tunnel.tun_pending[49]==1 && f.io->tunnel.rx_reorder->count==2 && !f.io->tunnel.rx_reorder->blocked);
    nc_test_syscall_fail(NULL,0,0);++f.now.mono_ms;
    NC_ASSERT(nc_rx_reorder_deadline_ms(f.io->tunnel.rx_reorder)<=f.now.mono_ms);
    NC_ASSERT(nc_test_linux_reorder_continue(f.io,f.now)==NC_OK);
    const unsigned pending[]={0};expect_delivery(pending,1);
    NC_ASSERT(f.io->tunnel.tun_pending_reorder && f.io->tunnel.tun_pending_len==50 &&
        f.io->tunnel.tun_pending[49]==1 && f.io->tunnel.rx_reorder->count==2 &&
        f.io->tunnel.rx_reorder->next_expected==2 && !f.io->tunnel.rx_reorder->blocked &&
        !f.io->tunnel.rx_reorder->stats.released[NC_RO_DEADLINE]);
    for (unsigned row=0;row<2;++row) {
        NC_ASSERT(f.io->tunnel.rx_reorder->slots[row].len==50 && f.io->tunnel.rx_reorder->data[row][49]==row+2);
    }
    NC_ASSERT(nc_test_linux_retry_tun(f.io)==NC_OK);
    const unsigned expected[]={0,1,2,3};expect_delivery(expected,4);
    NC_ASSERT(!f.io->tunnel.tun_pending_reorder && !f.io->tunnel.tun_pending_len &&
        !f.io->tunnel.rx_reorder_retry_data && f.io->tunnel.tun_pending_target==NC_TUN_PENDING_NONE &&
        f.io->tunnel.rx_reorder->stats.released[NC_RO_GAP]==2 &&
        !f.io->tunnel.rx_reorder->stats.released[NC_RO_DEADLINE]);
    assert_slots_erased(f.io->tunnel.rx_reorder);
    for (unsigned i=0;i<50;++i) NC_ASSERT(!f.io->tunnel.tun_pending[i]);
    fixture_close(&f);
}
static void keepalive_pending_across_epoch_flush_again_resumes_receive(void) {
    const nc_rx_reorder_mode modes[]={NC_RX_REORDER_SERVICE,NC_RX_REORDER_HOLD};
    for (unsigned mode=0;mode<sizeof modes/sizeof modes[0];++mode) {
        reorder_io_fixture f;fixture_open(&f,modes[mode],0);fixture_generate(&f,3);
        /* Prepare a new key pair before delivering the old epoch's wires, so
         * both epochs arrive in one service without aging the held slot. */
        f.now.mono_ms+=6000;f.now.unix_sec+=6;nc_engine_rebind(f.sender);
        nc_test_exchange(f.sender,f.receiver,f.now);
        nc_test_diag_clock(f.now.mono_ms*1000000,0);
        f.sender->want_keepalive=true;
        nc_buf wire={f.wire[3],sizeof f.wire[3],0};nc_kind kind;
        NC_ASSERT(nc_engine_next(f.sender,f.now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
        f.lengths[3]=wire.len;nc_engine_sent(f.sender,NC_OK,f.now);
        uint8_t packet[50];packet_bytes(packet,4);fixture_encrypt(&f,4,(nc_span){packet,sizeof packet});
        fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_arrival(&f,3);
        held_tail_blocked=false;nc_test_tun_attempt_hook(block_first_held_tail);fixture_receive(&f);
        NC_ASSERT(held_tail_blocked && delivery_count==1 && delivered[0]==0 &&
            f.io->tunnel.tun_pending_reorder && !f.io->tunnel.tun_pending_len &&
            f.io->tunnel.tun_pending_rx.transport && f.io->tunnel.tun_pending_rx.keepalive &&
            f.io->tunnel.tun_pending_rx.epoch>f.io->tunnel.rx_reorder->epoch &&
            f.io->tunnel.rx_reorder->blocked && f.io->tunnel.rx_reorder->reason==NC_RO_EPOCH &&
            f.io->tunnel.rx_reorder->count==1 && !f.io->tunnel.rx_reorder->stats.keepalive);
        uint64_t epoch=f.io->tunnel.tun_pending_rx.epoch;nc_stats before,after;
        fixture_arrival(&f,4);nc_engine_stats(f.receiver,&before);
        /* Both reorder_continue and the pending retry can attempt this tail
         * during the same service; keep backpressure through both attempts. */
        nc_test_syscall_fail("write",EAGAIN,0);fixture_receive(&f);nc_engine_stats(f.receiver,&after);
        NC_ASSERT(after.rx==before.rx && delivery_count==1 &&
            f.io->tunnel.tun_pending_reorder && !f.io->tunnel.tun_pending_len && f.io->tunnel.rx_reorder->blocked &&
            f.io->tunnel.rx_reorder->count==1 && !f.io->tunnel.rx_reorder->stats.keepalive);
        nc_test_syscall_fail(NULL,0,0);nc_test_tun_attempt_hook(NULL);
        fixture_receive(&f);nc_engine_stats(f.receiver,&after);
        const unsigned expected[]={0,2,4};expect_delivery(expected,3);
        NC_ASSERT(after.rx==before.rx+1 && !f.io->tunnel.engine_rx_rejects &&
            !f.io->tunnel.tun_pending_reorder && !f.io->tunnel.tun_pending_len &&
            !f.io->tunnel.tun_pending_rx.transport && !f.io->tunnel.tun_pending_rx.keepalive &&
            !f.io->tunnel.tun_pending_rx.epoch && !f.io->tunnel.tun_pending_rx.counter &&
            !f.io->tunnel.rx_reorder_retry_data && f.io->tunnel.rx_reorder_retry_target==NC_TUN_PENDING_NONE &&
            f.io->tunnel.rx_reorder->epoch==epoch && f.io->tunnel.rx_reorder->next_expected==3 &&
            f.io->tunnel.rx_reorder->stats.keepalive==1 && f.io->tunnel.rx_reorder->stats.released[NC_RO_EPOCH]==1);
        assert_slots_erased(f.io->tunnel.rx_reorder);fixture_close(&f);
    }
}
static void pending_gap_closer_keeps_blocked_tail_destination(void) {
    reorder_io_fixture f;fixture_open(&f,NC_RX_REORDER_HOLD,0);fixture_generate(&f,4);
    fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_arrival(&f,3);fixture_receive(&f);
    NC_ASSERT(delivery_count==1 && f.io->tunnel.rx_reorder->count==2);
    fixture_arrival(&f,1);nc_test_syscall_fail("write",EINTR,1);fixture_receive(&f);
    NC_ASSERT(f.io->tunnel.tun_pending_reorder && f.io->tunnel.tun_pending_len==50 &&
        f.io->tunnel.tun_pending_target==NC_TUN_PENDING_INLINE && f.io->tunnel.tun_pending[49]==1);
    nc_test_syscall_fail(NULL,0,0);held_tail_blocked=false;
    nc_test_tun_attempt_hook(block_first_held_tail);
    NC_ASSERT(nc_test_linux_retry_tun(f.io)==NC_OK && held_tail_blocked);
    const unsigned partial[]={0,1};expect_delivery(partial,2);
    NC_ASSERT(!f.io->tunnel.tun_pending_reorder && !f.io->tunnel.tun_pending_len && f.io->tunnel.rx_reorder->blocked &&
        f.io->tunnel.rx_reorder->count==2 && f.io->tunnel.tun_pending_target==NC_TUN_PENDING_INLINE &&
        f.io->tunnel.rx_reorder_retry_target==NC_TUN_PENDING_INLINE && f.io->tunnel.rx_reorder_retry_data);
    for (unsigned i=0;i<50;++i) NC_ASSERT(!f.io->tunnel.tun_pending[i]);
    nc_test_tun_attempt_hook(NULL);NC_ASSERT(nc_test_linux_reorder_continue(f.io,f.now)==NC_OK);
    const unsigned expected[]={0,1,2,3};expect_delivery(expected,4);
    NC_ASSERT(!f.io->tunnel.rx_reorder->blocked && !f.io->tunnel.rx_reorder->count &&
        !f.io->tunnel.rx_reorder_retry_data && f.io->tunnel.rx_reorder_retry_target==NC_TUN_PENDING_NONE);
    fixture_close(&f);
}

static void drained_packet8_barrier_retry_keeps_new_destination(void) {
    reorder_io_fixture f;fixture_open(&f,NC_RX_REORDER_HOLD,0);fixture_generate(&f,3);
    fixture_arrival(&f,0);fixture_arrival(&f,2);fixture_receive(&f);
    NC_ASSERT(f.io->tunnel.rx_reorder->count==1 && delivery_count==1);
    ++f.now.mono_ms;nc_test_tun_again_once();
    NC_ASSERT(nc_test_linux_reorder_continue(f.io,f.now)==NC_OK && f.io->tunnel.rx_reorder->blocked &&
        f.io->tunnel.rx_reorder_retry_data && f.io->tunnel.rx_reorder_retry_target==NC_TUN_PENDING_INLINE);
    /* Reproduce the state after a packet8 barrier drains between callbacks.
     * The slot and its blocked flush are real; an empty packet8 has the same
     * zero-count observation as NULL, avoiding raw sockets in this fixture. */
    NC_ASSERT(!f.io->packet8);
    const uint8_t *retained=f.io->tunnel.rx_reorder_retry_data;
    f.io->tunnel.rx_reorder_retry_target=f.io->tunnel.tun_pending_target=NC_TUN_PENDING_AFTER_PACKET8;
    nc_test_tun_again_once();
    NC_ASSERT(nc_test_linux_reorder_continue(f.io,f.now)==NC_OK && f.io->tunnel.rx_reorder->blocked &&
        f.io->tunnel.rx_reorder->count==1 && delivery_count==1 &&
        f.io->tunnel.rx_reorder_retry_data==retained &&
        f.io->tunnel.rx_reorder_retry_target==NC_TUN_PENDING_INLINE && f.io->tunnel.tun_pending_target==NC_TUN_PENDING_INLINE);
    NC_ASSERT(nc_test_linux_reorder_continue(f.io,f.now)==NC_OK);
    const unsigned expected[]={0,2};expect_delivery(expected,2);
    NC_ASSERT(!f.io->tunnel.rx_reorder->blocked && !f.io->tunnel.rx_reorder->count &&
        !f.io->tunnel.rx_reorder_retry_data && f.io->tunnel.rx_reorder_retry_target==NC_TUN_PENDING_NONE);
    fixture_close(&f);
}

#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
static void interrupted_hybrid_udp_retains_inline_after_queue_becomes_busy(void) {
    reorder_io_fixture f;fixture_open_delivery(&f,NC_RX_REORDER_HOLD,0,NC_TUN_WRITER_UDP_HYBRID,0);
    fixture_generate_protocol(&f,1,17);
    int descriptors[2];NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    NC_ASSERT(!nc_tun_writer_start(f.io->tun_writer,descriptors[1]) && nc_tun_writer_idle(f.io->tun_writer));
    fixture_arrival(&f,0);nc_test_syscall_fail("write",EINTR,1);fixture_receive(&f);
    NC_ASSERT(!delivery_count && f.io->tunnel.tun_pending_reorder && f.io->tunnel.tun_pending_len==50 &&
        f.io->tunnel.tun_pending_target==NC_TUN_PENDING_INLINE && f.io->tunnel.rx_reorder_retry_target==NC_TUN_PENDING_INLINE &&
        f.io->tunnel.rx_reorder_retry_data==f.io->tunnel.tun_pending && nc_test_tun_writes()==1);
    uint8_t sentinel[50];packet_bytes(sentinel,9);
    /* Queue a later sentinel without waking the consumer. Re-evaluating the
     * hybrid policy would now change this pending IP's destination to FIFO. */
    NC_ASSERT(!nc_tun_writer_enqueue(f.io->tun_writer,sentinel,sizeof sentinel) &&
        !nc_tun_writer_idle(f.io->tun_writer));
    nc_test_syscall_fail(NULL,0,0);
    NC_ASSERT(nc_test_linux_retry_tun(f.io)==NC_OK && !f.io->tunnel.tun_pending_reorder && !f.io->tunnel.tun_pending_len &&
        nc_test_tun_writes()==2 && delivery_count==1 && delivered[0]==0 &&
        !f.io->tunnel.rx_reorder_retry_data && f.io->tunnel.rx_reorder_retry_target==NC_TUN_PENDING_NONE);
    NC_ASSERT(!nc_tun_writer_stop(f.io->tun_writer));
    nc_tun_writer_stats stats;NC_ASSERT(!nc_tun_writer_statistics(f.io->tun_writer,&stats) &&
        stats.enqueued==1 && stats.delivered+stats.cancelled==1 && !stats.failed);
    for (unsigned i=0;i<50;++i) NC_ASSERT(!f.io->tunnel.tun_pending[i]);
    fixture_close(&f);NC_ASSERT(!syscall(SYS_close,descriptors[0]) && !syscall(SYS_close,descriptors[1]));
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
}

static void held_tcp_disables_owner_inline_and_returns_writer_reservation(void) {
    reorder_io_fixture f;fixture_open_options(&f,NC_RX_REORDER_HOLD,0,true);fixture_generate(&f,3);
    int descriptors[2];NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    NC_ASSERT(!nc_tun_writer_start(f.io->tun_writer,descriptors[1]) && nc_tun_writer_idle(f.io->tun_writer));
    fixture_arrival(&f,0);fixture_receive(&f);
    uint64_t inline_before=f.io->tun_idle_inline_packets;
    fixture_arrival(&f,2);fixture_receive(&f);
    NC_ASSERT(f.io->tunnel.rx_reorder->count==1 && !nc_rx_reorder_inline_allowed(f.io->tunnel.rx_reorder));
    /* Every reservation is unpublished until commit. The ahead TCP's copy
     * must have returned its slot, even while its reorder slot remains live. */
    nc_buf reservation={0};NC_ASSERT(!nc_tun_writer_try_reserve(f.io->tun_writer,&reservation));
    NC_ASSERT(!nc_tun_writer_release(f.io->tun_writer,0));
    fixture_arrival(&f,1);fixture_receive(&f);
    NC_ASSERT(!f.io->tunnel.rx_reorder->count && f.io->tun_idle_inline_packets==inline_before);
    size_t expected=(3-(size_t)inline_before)*50,received=0;uint8_t actual[150];
    for (unsigned i=0;i<2000 && (received<expected || !nc_tun_writer_idle(f.io->tun_writer));++i) {
        struct pollfd ready={descriptors[0],POLLIN,0};int status=poll(&ready,1,1);
        NC_ASSERT(status>=0);
        if (status && received<expected) {
            ssize_t count=syscall(SYS_read,descriptors[0],actual+received,expected-received);
            NC_ASSERT(count>0);received+=(size_t)count;
        }
    }
    NC_ASSERT(received==expected && nc_tun_writer_idle(f.io->tun_writer));
    NC_ASSERT(actual[expected-100+49]==1 && actual[expected-50+49]==2);
    NC_ASSERT(!nc_tun_writer_stop(f.io->tun_writer));
    nc_tun_writer_stats stats;NC_ASSERT(!nc_tun_writer_statistics(f.io->tun_writer,&stats) &&
        stats.enqueued==3-inline_before && stats.delivered==stats.enqueued && !stats.cancelled);
    fixture_close(&f);NC_ASSERT(!syscall(SYS_close,descriptors[0]) && !syscall(SYS_close,descriptors[1]));
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
}
#endif

/* These are two independent receive epochs over socket-local arenas. Each
 * engine also supplies the other socket's ciphertext, so both counters can
 * deliberately start at the same value without sharing reorder state. */
typedef struct {
    nc_crypto *crypto;nc_engine *engines[2];nc_linux *io;nc_time now;
    nc_settings settings[2]; /* Borrowed by the group for its whole lifetime. */
    uint8_t wires[2][12][1600];size_t lengths[2][12];
} multi_reorder_fixture;
static void multi_reorder_open(multi_reorder_fixture *f) {
    *f=(multi_reorder_fixture){.now={1000,1700000000,0}};
    nc_test_linux_reset();delivery_count=0;memset(delivered,0,sizeof delivered);
    NC_ASSERT(nc_crypto_new(&f->crypto)==NC_OK);nc_settings a,b;
    nc_test_pair(f->crypto,&a,&b,&f->engines[0],&f->engines[1],f->now);
    for (unsigned i=0;i<2;++i) nc_engine_free(f->engines[i]);
    a.allowed[0]=b.allowed[0]=(nc_cidr){4,{0},0};
    NC_ASSERT(nc_engine_new(f->crypto,&a,f->now,&f->engines[0])==NC_OK &&
        nc_engine_new(f->crypto,&b,f->now,&f->engines[1])==NC_OK);
    nc_test_exchange(f->engines[0],f->engines[1],f->now);
    for (unsigned i=0;i<2;++i) nc_test_engine_counter(f->engines[i],1);
    f->settings[0]=a;f->settings[1]=b;
    const nc_settings *settings[]={&f->settings[0],&f->settings[1]};
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,9},32}},
        .router_gateway4={4,{172,31,32,1}},.disable_udp_service_diagnostics=true,
        .udp_connect=true,.udp_syscall_cheap=true,.rx_reorder=NC_RX_REORDER_SERVICE,.rx_reorder_distance=32};
    NC_ASSERT(nc_linux_open_group(settings,2,&plan,&f->io)==NC_OK &&
        nc_linux_set_engines(f->io,f->engines,2)==NC_OK);
    NC_ASSERT(f->io->tunnel.rx_reorder && nc_linux_tunnel_at(f->io,1)->rx_reorder &&
        f->io->tunnel.rx_reorder!=nc_linux_tunnel_at(f->io,1)->rx_reorder);
    nc_test_tun_write_hook(record_delivery);
}
static void multi_reorder_generate(multi_reorder_fixture *f,unsigned id,unsigned count) {
    NC_ASSERT(id<2 && count<=12);
    for (unsigned i=0;i<count;++i) {
        uint8_t packet[50];packet_bytes(packet,id*16+i);
        if (!id) {packet[15]=1;packet[19]=3;}
        nc_engine *sender=f->engines[1-id];nc_engine_tick(sender,f->now);
        NC_ASSERT(nc_engine_enqueue(sender,(nc_span){packet,sizeof packet},f->now)==NC_OK);
        nc_buf wire={f->wires[id][i],sizeof f->wires[id][i],0};nc_kind kind;
        NC_ASSERT(nc_engine_next(sender,f->now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
        f->lengths[id][i]=wire.len;nc_engine_sent(sender,NC_OK,f->now);
    }
}
static void multi_reorder_arrival(multi_reorder_fixture *f,unsigned id,unsigned index) {
    NC_ASSERT(id<2 && index<12 && f->lengths[id][index]);
    nc_test_rx((nc_span){f->wires[id][index],f->lengths[id][index]},nc_test_source,0);
}
static void multi_reorder_receive(multi_reorder_fixture *f,unsigned id) {
    NC_ASSERT(nc_test_linux_receive_udp_multi(f->io,id,f->now)==NC_OK);
}
static void multi_reorder_close(multi_reorder_fixture *f) {
    nc_test_tun_write_hook(NULL);nc_test_tun_attempt_hook(NULL);nc_linux_close(f->io);
    for (unsigned i=0;i<2;++i) nc_engine_free(f->engines[i]);
    nc_crypto_free(f->crypto);NC_ASSERT(!nc_test_open_fds());
}
static void multi_equal_epochs_and_counters_reorder_independently(void) {
    multi_reorder_fixture f;multi_reorder_open(&f);
    for (unsigned id=0;id<2;++id) {
        multi_reorder_generate(&f,id,3);
        multi_reorder_arrival(&f,id,0);multi_reorder_arrival(&f,id,2);multi_reorder_arrival(&f,id,1);
        multi_reorder_receive(&f,id);
    }
    const unsigned expected[]={0,1,2,16,17,18};expect_delivery(expected,6);
    nc_rx_reorder *a=f.io->tunnel.rx_reorder,*b=nc_linux_tunnel_at(f.io,1)->rx_reorder;
    NC_ASSERT(a->epoch==b->epoch && a->next_expected==b->next_expected && a->next_expected==4);
    for (unsigned id=0;id<2;++id) {
        nc_linux_tunnel *t=nc_linux_tunnel_at(f.io,id);
        NC_ASSERT(t->rx_reorder->stats.held==1 && t->rx_reorder->stats.released[NC_RO_GAP]==1 &&
            !t->rx_reorder->stats.released[NC_RO_SERVICE] && !t->engine_rx_rejects);
        assert_slots_erased(t->rx_reorder);
    }
    multi_reorder_close(&f);
}
static void multi_service_end_flushes_only_its_tunnel(void) {
    multi_reorder_fixture f;multi_reorder_open(&f);multi_reorder_generate(&f,0,3);multi_reorder_generate(&f,1,10);
    multi_reorder_arrival(&f,1,0);for (unsigned i=2;i<9;++i) multi_reorder_arrival(&f,1,i);
    multi_reorder_receive(&f,1);
    nc_rx_reorder *a=f.io->tunnel.rx_reorder,*b=nc_linux_tunnel_at(f.io,1)->rx_reorder;
    NC_ASSERT(delivery_count==1 && delivered[0]==16 && b->count==7 && !b->stats.released[NC_RO_SERVICE]);
    multi_reorder_arrival(&f,0,0);multi_reorder_arrival(&f,0,2);multi_reorder_receive(&f,0);
    NC_ASSERT(delivery_count==3 && a->stats.released[NC_RO_SERVICE]==1 && !a->count && b->count==7 &&
        !b->stats.released[NC_RO_SERVICE]);
    multi_reorder_receive(&f,1);
    const unsigned expected[]={16,0,2,18,19,20,21,22,23,24};expect_delivery(expected,10);
    NC_ASSERT(!b->count && b->stats.released[NC_RO_SERVICE]==7);
    multi_reorder_close(&f);
}
static void multi_full_prefill_yield_is_not_service_end(void) {
    multi_reorder_fixture f;multi_reorder_open(&f);
    multi_reorder_generate(&f,0,3);multi_reorder_generate(&f,1,3);
    multi_reorder_arrival(&f,0,0);multi_reorder_receive(&f,0);
    nc_linux_tunnel *a=&f.io->tunnel,*b=nc_linux_tunnel_at(f.io,1);
    /* One free contiguous metadata window, filled exactly: refill yields
     * without reading EAGAIN. Its trailing marker must retain the TCP hole. */
    a->udp_rx.next=a->udp_rx.count=NC_LINUX_RX_RECORDS-1;
    multi_reorder_arrival(&f,0,2);multi_reorder_receive(&f,0);
    NC_ASSERT(delivery_count==1 && a->rx_reorder->count==1 && !a->udp_rx.drained &&
        !a->rx_reorder->stats.released[NC_RO_SERVICE]);
    multi_reorder_arrival(&f,1,0);multi_reorder_arrival(&f,1,2);multi_reorder_receive(&f,1);
    NC_ASSERT(delivery_count==3 && !b->rx_reorder->count && b->rx_reorder->stats.released[NC_RO_SERVICE]==1 &&
        a->rx_reorder->count==1 && !a->rx_reorder->stats.released[NC_RO_SERVICE]);
    multi_reorder_receive(&f,0);
    const unsigned expected[]={0,16,18,2};expect_delivery(expected,4);
    NC_ASSERT(!a->rx_reorder->count && a->rx_reorder->stats.released[NC_RO_SERVICE]==1);
    multi_reorder_close(&f);
}
static void multi_again_retains_retry_and_plaintext_in_its_tunnel(void) {
    for (unsigned held=0;held<2;++held) {
        multi_reorder_fixture f;multi_reorder_open(&f);
        multi_reorder_generate(&f,0,3);multi_reorder_generate(&f,1,3);
        nc_linux_tunnel *a=&f.io->tunnel,*b=nc_linux_tunnel_at(f.io,1);
        multi_reorder_arrival(&f,0,0);
        if (held) {
            multi_reorder_arrival(&f,0,2);attempt_count=0;nc_test_tun_attempt_hook(block_second_attempt);
        } else nc_test_tun_again_once();
        multi_reorder_receive(&f,0);nc_test_tun_attempt_hook(NULL);
        NC_ASSERT((held ? a->rx_reorder->blocked : a->tun_pending_reorder) && a->rx_reorder_retry_data &&
            a->rx_reorder_retry_target==NC_TUN_PENDING_INLINE);
        const uint8_t *retry=a->rx_reorder_retry_data;
        NC_ASSERT(retry[49]==(held ? 2 : 0) && (held ? !a->tun_pending_reorder : a->tun_pending_len==50));
        multi_reorder_arrival(&f,1,0);multi_reorder_arrival(&f,1,2);multi_reorder_arrival(&f,1,1);
        multi_reorder_receive(&f,1);
        NC_ASSERT(a->rx_reorder_retry_data==retry && retry[49]==(held ? 2 : 0) && !b->rx_reorder_retry_data &&
            !b->tun_pending_reorder && !b->rx_reorder->count && b->rx_reorder->stats.released[NC_RO_GAP]==1);
        nc_test_tun_again_once();multi_reorder_receive(&f,0);
        NC_ASSERT(a->rx_reorder_retry_data==retry && (held ? a->rx_reorder->blocked : a->tun_pending_reorder));
        if (held) multi_reorder_receive(&f,0);
        else NC_ASSERT(nc_test_linux_retry_tun_multi(f.io,0)==NC_OK);
        NC_ASSERT(!a->rx_reorder_retry_data && !a->rx_reorder->count && !a->tun_pending_reorder &&
            !a->tun_pending_len && a->tun_pending_target==NC_TUN_PENDING_NONE);
        const unsigned plain[]={16,17,18,0},buffered[]={0,16,17,18,2};
        expect_delivery(held ? buffered : plain,held ? 5 : 4);multi_reorder_close(&f);
    }
}
static multi_reorder_fixture *multi_running;
static bool multi_zero_wait;
static void multi_service_poll(unsigned turn) {
    const nc_test_call *call=&nc_test_journal[nc_test_journal_count-1];
    NC_ASSERT(!strcmp(call->name,"poll"));
    if (turn==1) {NC_ASSERT(call->arg==0);multi_zero_wait=true;}
    if (turn==2) {
        nc_rx_reorder *r=nc_linux_tunnel_at(multi_running->io,1)->rx_reorder;
        NC_ASSERT(!r->count && r->stats.released[NC_RO_SERVICE]==7);
    }
}
static void multi_loop_revisits_open_service_and_clears_all_tunnels(void) {
    multi_reorder_fixture f;multi_reorder_open(&f);multi_reorder_generate(&f,1,10);
    multi_reorder_arrival(&f,1,0);for (unsigned i=2;i<9;++i) multi_reorder_arrival(&f,1,i);
    multi_reorder_receive(&f,1);nc_linux_tunnel *b=nc_linux_tunnel_at(f.io,1);
    NC_ASSERT(b->rx_reorder->count==7);
    /* Remove the arena marker to require the reorder service scheduling path. */
    b->udp_rx.terminal=NC_OK;multi_zero_wait=false;multi_running=&f;
    nc_test_clock(f.now);nc_test_poll_ready(0,0);nc_test_poll_script(2,multi_service_poll);
    reorder_io_fixture runner={.io=f.io,.receiver=f.engines[0]};char log[65536];
    NC_ASSERT(!fixture_run(&runner,log,sizeof log) && multi_zero_wait);
    NC_ASSERT(strstr(log,"tunnel id=1 tn_ro_held=7") && !strstr(log,"io_diag rx_reorder "));
    for (unsigned id=0;id<2;++id) {
        nc_linux_tunnel *t=nc_linux_tunnel_at(f.io,id);assert_slots_erased(t->rx_reorder);
        NC_ASSERT(!t->rx_reorder_retry_data && !t->tun_pending_reorder && !t->tun_pending_len && !t->engine);
    }
    multi_running=NULL;multi_reorder_close(&f);
}

const nc_test_case nc_rx_reorder_io_tests[]={
    {"rx_reorder_io","multi_equal_epochs_counters",multi_equal_epochs_and_counters_reorder_independently},
    {"rx_reorder_io","multi_service_end_isolation",multi_service_end_flushes_only_its_tunnel},
    {"rx_reorder_io","multi_full_prefill_yield",multi_full_prefill_yield_is_not_service_end},
    {"rx_reorder_io","multi_again_retry_isolation",multi_again_retains_retry_and_plaintext_in_its_tunnel},
    {"rx_reorder_io","multi_loop_service_revisit_cleanup",multi_loop_revisits_open_service_and_clears_all_tunnels},
    {"rx_reorder_io","encrypted_adjacent_swap",encrypted_adjacent_swap_restores_tun_order},
    {"rx_reorder_io","encrypted_payloadless_tcp_bypass",encrypted_payloadless_tcp_bypasses_without_counter_hole},
    {"rx_reorder_io","service_budget",service_budget_does_not_claim_socket_exhaustion},
    {"rx_reorder_io","hold_across_services",hold_spans_services_until_gap_closes},
    {"rx_reorder_io","hold_loop_deadline",hold_deadline_enters_loop_wait_and_releases},
    {"rx_reorder_io","blocked_flush_gates_udp",blocked_flush_stops_udp_authentication_until_retry},
    {"rx_reorder_io","generation_and_clear_wipe",rebind_and_pending_cleanup_erase_held_plaintext},
    {"rx_reorder_io","stop_wipe_and_disabled_output",stopped_loop_erases_hold_without_output_when_disabled},
    {"rx_reorder_io","hold_deadline_waits_for_pending_gap_closer",hold_deadline_waits_for_pending_gap_closer},
    {"rx_reorder_io","keepalive_pending_epoch_flush_again",keepalive_pending_across_epoch_flush_again_resumes_receive},
    {"rx_reorder_io","pending_gap_closer_retains_tail_target",pending_gap_closer_keeps_blocked_tail_destination},
    {"rx_reorder_io","drained_packet8_keeps_new_retry_target",drained_packet8_barrier_retry_keeps_new_destination},
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    {"rx_reorder_io","hybrid_eintr_retains_inline_target",interrupted_hybrid_udp_retains_inline_after_queue_becomes_busy},
    {"rx_reorder_io","held_vetoes_inline_and_releases_reservation",held_tcp_disables_owner_inline_and_returns_writer_reservation},
#endif
};
const size_t nc_rx_reorder_io_test_count=sizeof nc_rx_reorder_io_tests/sizeof nc_rx_reorder_io_tests[0];
