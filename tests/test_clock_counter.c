#include "engine_support.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include "../src/wg/core.h"
#include <setjmp.h>
#undef sigprocmask

static uint64_t counter_value;
static unsigned counter_reads;
static uint64_t counter_read(void) { ++counter_reads; return counter_value; }
static uint64_t counter_sigill(void) { ++counter_reads; raise(SIGILL); return 0; }
static void counter_fixture(void) {
    nc_test_linux_reset(); counter_value=1000000; counter_reads=0;
    nc_test_clock_counter_reader(counter_read);
}
static void counter_pair(uint64_t mono_ns,uint64_t unix_ns) {
    nc_test_clock_timespec((struct timespec){(time_t)(mono_ns/1000000000u),(long)(mono_ns%1000000000u)},
        (struct timespec){(time_t)(unix_ns/1000000000u),(long)(unix_ns%1000000000u)});
}
static void counter_calibrate(nc_clock_cache *cache,nc_time *now,uint64_t hz) {
    NC_ASSERT(nc_clock_counter_enable(cache)==NC_OK && counter_reads==1);
    counter_pair(UINT64_C(100000000000),UINT64_C(1700000000000000000));
    NC_ASSERT(nc_clock_tick(cache,now)==NC_OK && !cache->counter_hz);
    counter_value+=hz/2;
    counter_pair(UINT64_C(100500000000),UINT64_C(1700000000500000000));
    NC_ASSERT(nc_clock_tick(cache,now)==NC_OK && cache->counter_enabled && cache->counter_hz==hz);
}
static bool unix_at_least(nc_time a,nc_time b) {
    return a.unix_sec>b.unix_sec || (a.unix_sec==b.unix_sec && a.unix_nsec>=b.unix_nsec);
}
static void counter_calibration_uses_syscalls_until_half_second(void) {
    counter_fixture(); nc_clock_cache cache={0}; nc_time now={0};
    NC_ASSERT(nc_clock_counter_enable(&cache)==NC_OK);
    NC_ASSERT(counter_reads==1 && !nc_test_calls("clock_gettime"));
    counter_pair(UINT64_C(100000000000),UINT64_C(1700000000000000000));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && !cache.counter_hz && now.mono_ms==100000);
    counter_value+=24999999;
    counter_pair(UINT64_C(100499999999),UINT64_C(1700000000499999999));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && !cache.counter_hz && now.mono_ms==100499);
    NC_ASSERT(nc_test_calls("clock_gettime")==4);
    ++counter_value;
    counter_pair(UINT64_C(100500000000),UINT64_C(1700000000500000000));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && cache.counter_hz==50000000 && now.mono_ms==100500);
    NC_ASSERT(nc_test_calls("clock_gettime")==6 && counter_reads==4);
    nc_test_clock_counter_reader(NULL);
}
static void counter_interpolates_without_syscalls_and_refreshes_each_second(void) {
    counter_fixture(); nc_clock_cache cache={0}; nc_time now={0}; counter_calibrate(&cache,&now,50000000);
    unsigned clocks=nc_test_calls("clock_gettime");
    counter_value+=12500000;
    counter_pair(0,0); /* Fast samples must not consult either fake kernel clock. */
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==100750 &&
        now.unix_sec==1700000000 && now.unix_nsec==750000000);
    counter_value+=37499999;
    nc_time before=now;
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101499 &&
        now.unix_sec==1700000001 && now.unix_nsec==499999980 && unix_at_least(now,before));
    NC_ASSERT(nc_test_calls("clock_gettime")==clocks);
    ++counter_value;
    counter_pair(UINT64_C(101500000000),UINT64_C(1699999900000000007));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101500 &&
        now.unix_sec==1699999900 && now.unix_nsec==7 && cache.counter_hz==50000000);
    NC_ASSERT(nc_test_calls("clock_gettime")==clocks+2);
    counter_value+=50000000;
    counter_pair(UINT64_C(102500000000),UINT64_C(1699999901000000007));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==102500 &&
        nc_test_calls("clock_gettime")==clocks+4);
    nc_test_clock_counter_reader(NULL);
}
static void counter_rounding_and_unix_carry_never_go_back_between_references(void) {
    counter_fixture(); nc_clock_cache cache={0}; nc_time now={0}; counter_calibrate(&cache,&now,33333334);
    unsigned clocks=nc_test_calls("clock_gettime");
    for (unsigned i=0;i<1000;++i) {
        counter_value+=10000; nc_time before=now;
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms>=before.mono_ms && unix_at_least(now,before));
        NC_ASSERT(now.unix_nsec<1000000000u);
    }
    NC_ASSERT(nc_test_calls("clock_gettime")==clocks);
    nc_test_clock_counter_reader(NULL);
}
static void counter_reference_clamps_monotonic_extrapolation(void) {
    counter_fixture(); nc_clock_cache cache={0}; nc_time now={0}; counter_calibrate(&cache,&now,50000000);
    counter_value+=49999950;
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101499);
    ++counter_value;
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101499);
    /* A slightly fast estimate has already issued a later millisecond. */
    counter_value+=49;
    counter_pair(UINT64_C(101498000000),UINT64_C(1699999900000000000));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101499 && cache.counter_enabled);
    uint64_t at_reference=counter_value;
    counter_value+=1000;
    nc_time before=now;
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101499 && unix_at_least(now,before));
    counter_value=at_reference+100000;
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms>=101499);
    nc_test_clock_counter_reader(NULL);
}
static void counter_invalid_frequencies_disable_for_lifetime(void) {
    const uint64_t frequencies[]={0,999998,1000000002};
    for (size_t i=0;i<sizeof frequencies/sizeof frequencies[0];++i) {
        counter_fixture(); nc_clock_cache cache={0}; nc_time now={0};
        NC_ASSERT(nc_clock_counter_enable(&cache)==NC_OK);
        counter_pair(UINT64_C(100000000000),UINT64_C(1700000000000000000));
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK);
        counter_value+=frequencies[i]/2;
        counter_pair(UINT64_C(100500000000),UINT64_C(1700000000500000000));
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && !cache.counter_enabled && cache.counter_fallbacks==1);
        unsigned reads=counter_reads,clocks=nc_test_calls("clock_gettime");
        counter_value=0;
        counter_pair(UINT64_C(100600000000),UINT64_C(1700000000600000000));
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==100600 &&
            counter_reads==reads && nc_test_calls("clock_gettime")==clocks+1 && cache.counter_fallbacks==1);
        NC_ASSERT(nc_clock_counter_enable(&cache)==NC_INVALID);
    }
    nc_test_clock_counter_reader(NULL);
}
static void counter_frequency_range_endpoints_and_long_calibration(void) {
    const uint64_t hz[]={1000000,1000000000};
    for (size_t i=0;i<2;++i) {
        counter_fixture(); nc_clock_cache cache={0}; nc_time now={0}; counter_calibrate(&cache,&now,hz[i]);
        counter_value+=hz[i]/4;
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==100750 &&
            now.unix_sec==1700000000 && now.unix_nsec==750000000);
    }
    counter_fixture(); nc_clock_cache cache={0}; nc_time now={0};
    NC_ASSERT(nc_clock_counter_enable(&cache)==NC_OK);
    counter_pair(UINT64_C(100000000000),UINT64_C(1700000000000000000));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK);
    /* 1000 s at 1 GHz would overflow a naive dc*1e9 frequency formula. */
    counter_value+=UINT64_C(1000000000000);
    counter_pair(UINT64_C(1100000000000),UINT64_C(1700001000000000000));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && cache.counter_hz==1000000000 && !cache.counter_fallbacks);
    nc_test_clock_counter_reader(NULL);
}
static void counter_backwards_disables_during_calibration_and_afterwards(void) {
    for (unsigned initialized=0;initialized<3;++initialized) {
        counter_fixture(); nc_clock_cache cache={0}; nc_time now={0};
        if (initialized==2) counter_calibrate(&cache,&now,50000000);
        else {
            NC_ASSERT(nc_clock_counter_enable(&cache)==NC_OK);
            counter_pair(UINT64_C(100000000000),UINT64_C(1700000000000000000));
            if (initialized==1) NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK);
        }
        --counter_value;
        counter_pair(UINT64_C(100600000000),UINT64_C(1700000000600000000));
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && !cache.counter_enabled && cache.counter_fallbacks==1);
        unsigned reads=counter_reads;
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && counter_reads==reads && cache.counter_fallbacks==1);
    }
    nc_test_clock_counter_reader(NULL);
}
static void counter_fallback_clamps_last_issued_monotonic_value(void) {
    counter_fixture(); nc_clock_cache cache={0}; nc_time now={0}; counter_calibrate(&cache,&now,50000000);
    counter_value+=40000000;
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101300);
    --counter_value;
    counter_pair(UINT64_C(101299000000),UINT64_C(1700000001299000000));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101300 && !cache.counter_enabled);
    counter_pair(UINT64_C(101299500000),UINT64_C(1700000001299500000));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101300);
    counter_pair(UINT64_C(101301000000),UINT64_C(1700000001301000000));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101301);
    nc_test_clock_counter_reader(NULL);
}
static void counter_reference_syscall_failures_preserve_cache_and_output(void) {
    for (unsigned calibrated=0;calibrated<2;++calibrated) for (unsigned failure=1;failure<=2;++failure) {
        counter_fixture(); nc_clock_cache cache={0}; nc_time now={7,8,9};
        if (calibrated) { counter_calibrate(&cache,&now,50000000); counter_value+=50000000; }
        else NC_ASSERT(nc_clock_counter_enable(&cache)==NC_OK);
        counter_pair(UINT64_C(101500000000),UINT64_C(1700000001500000000));
        nc_clock_cache before=cache; nc_time previous=now;
        nc_test_syscall_fail("clock_gettime",EIO,failure);
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_SYS && errno==EIO && !memcmp(&cache,&before,sizeof cache));
        NC_ASSERT(now.mono_ms==previous.mono_ms && now.unix_sec==previous.unix_sec && now.unix_nsec==previous.unix_nsec);
    }
    nc_test_clock_counter_reader(NULL);
}
static void old_sigill_handler(int signal_number) { (void)signal_number; }
static void counter_sigill_probe_fails_and_restores_handler_and_mask(void) {
    struct sigaction original,custom={0},before,after;
    custom.sa_handler=old_sigill_handler; custom.sa_flags=SA_RESTART;
    sigemptyset(&custom.sa_mask); sigaddset(&custom.sa_mask,SIGUSR1);
    NC_ASSERT(!sigaction(SIGILL,&custom,&original) && !sigaction(SIGILL,NULL,&before));
    sigset_t mask_before,mask_after;
    NC_ASSERT(!sigprocmask(SIG_SETMASK,NULL,&mask_before));
    for (unsigned trap=0;trap<2;++trap) {
        counter_fixture(); nc_clock_cache cache={0},saved=cache;
        nc_test_clock_counter_reader(trap ? counter_sigill : counter_read);
        nc_status result=nc_clock_counter_enable(&cache);
        NC_ASSERT(result==(trap ? NC_SYS : NC_OK) && counter_reads==1);
        if (trap) NC_ASSERT(errno==ENOTSUP && !memcmp(&cache,&saved,sizeof cache));
        NC_ASSERT(!sigaction(SIGILL,NULL,&after) && after.sa_handler==before.sa_handler &&
            after.sa_flags==before.sa_flags && sigismember(&after.sa_mask,SIGUSR1)==1);
        NC_ASSERT(!sigprocmask(SIG_SETMASK,NULL,&mask_after));
        for (int s=1;s<NSIG;++s) NC_ASSERT(sigismember(&mask_before,s)==sigismember(&mask_after,s));
    }
    NC_ASSERT(!sigaction(SIGILL,&original,NULL));
    NC_ASSERT(nc_clock_counter_enable(NULL)==NC_INVALID);
    nc_test_clock_counter_reader(NULL);
}
static void counter_sigill_refuses_loop_start_before_clocks_or_workers(void) {
    for (unsigned threaded=0;threaded<2;++threaded) {
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        if (threaded) continue;
#endif
        counter_fixture(); nc_settings settings; nc_test_settings(&settings); settings.listen_port=0;
        nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
            .router_gateway4={4,{172,31,32,1}},.clock_counter=true,.disable_udp_service_diagnostics=true};
        if (threaded) { plan.tun_writer_mode=NC_TUN_WRITER_THREAD; plan.udp_sender_mode=NC_UDP_SENDER_THREAD; }
        else plan.udp_rx_reader=NC_UDP_RX_THREAD;
        nc_linux *io=NULL; nc_crypto *crypto=NULL; nc_engine *engine=NULL;
        NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && nc_crypto_new(&crypto)==NC_OK &&
            nc_engine_new(crypto,&settings,(nc_time){1000,1700000000,0},&engine)==NC_OK);
        nc_test_rx_worker_fail(NC_TEST_RX_CREATE,EIO);
        nc_test_clock_counter_reader(counter_sigill);
        unsigned clocks=nc_test_calls("clock_gettime");
        FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w"); NC_ASSERT(capture && saved);
        NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
        int result=nc_linux_run(io,engine);
        NC_ASSERT(!fflush(stderr) && dup2(fileno(saved),STDERR_FILENO)>=0 && !fclose(saved));
        rewind(capture); char log[16384]; size_t n=fread(log,1,sizeof log-1,capture); log[n]=0;
        NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
        NC_ASSERT(result==1 && strstr(log,"error field=clock_counter line=0 code=") && strstr(log,"reason=unavailable"));
        NC_ASSERT(counter_reads==1 && nc_test_calls("clock_gettime")==clocks && !nc_test_rx_worker_fault_hits());
        NC_ASSERT((!io->tunnel.rx_worker || nc_rx_worker_joined(io->tunnel.rx_worker)) && nc_tun_writer_joined(io->tun_writer) &&
            nc_udp_sender_joined(io->udp_sender) && !nc_rx_worker_stack_size(io->tunnel.rx_worker));
        nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io);
        NC_ASSERT(!nc_test_open_fds() && !nc_test_crypto_live());
    }
    nc_test_clock_counter_reader(NULL);
}
static void counter_tai64n_and_real_handshakes_keep_increasing(void) {
    counter_fixture(); nc_clock_cache cache={0}; nc_time now={0}; counter_calibrate(&cache,&now,50000000);
    unsigned clocks=nc_test_calls("clock_gettime");
    nc_crypto *crypto=NULL; nc_wg *a=NULL,*b=NULL; nc_wg_fixture fa,fb;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_test_wg_fixture(crypto,false,false,&fa); nc_test_wg_fixture(crypto,false,true,&fb);
    NC_ASSERT(nc_wg_new(crypto,fa.sk,fa.server_pk,fa.psk,&a)==NC_OK &&
        nc_wg_new(crypto,fb.sk,fb.server_pk,fb.psk,&b)==NC_OK);
    uint8_t bytes[148],previous[12]={0},timestamp[12]; nc_buf wire={bytes,sizeof bytes,0};
    for (unsigned i=0;i<3;++i) {
        counter_value+=1250000;
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && nc_core_timestamp(now,timestamp)==NC_OK);
        NC_ASSERT(memcmp(previous,timestamp,sizeof timestamp)<0);
        NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,now,&wire)==NC_OK &&
            nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,wire.len},nc_test_source,now,false,false)==NC_OK);
        NC_ASSERT(!memcmp(b->greatest_timestamp,timestamp,sizeof timestamp));
        memcpy(previous,timestamp,sizeof timestamp);
    }
    NC_ASSERT(nc_test_calls("clock_gettime")==clocks);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(crypto); NC_ASSERT(!nc_test_crypto_live());
    nc_test_clock_counter_reader(NULL);
}
/* Poll boundaries use one extra raw read. A tick reuses the clock sample;
 * fast passes retain their busy time until the next real poll. */
static void busy_window(nc_linux *io,nc_clock_cache *cache,nc_time *now,unsigned busy_us) {
    unsigned reads=counter_reads;
    counter_value+=busy_us;nc_tun_idle_busy_poll(io,cache);
    NC_ASSERT(counter_reads==reads+1);
    counter_value+=10000-busy_us;NC_ASSERT(nc_clock_tick(cache,now)==NC_OK);
    nc_tun_idle_busy_tick(io,cache);NC_ASSERT(counter_reads==reads+2);
}
static void counter_busy_windows_ewma_and_reused_reads(void) {
    for(unsigned tcp_only=0;tcp_only<2;++tcp_only) {
        counter_fixture();nc_clock_cache cache={0};nc_time now={0};counter_calibrate(&cache,&now,1000000);
        nc_linux *io=calloc(1,sizeof *io);NC_ASSERT(io);
        io->tun_writer_idle_busy=tcp_only ? 0 : 40;io->tun_writer_idle_busy_tcp=tcp_only ? 40 : 0;
        nc_tun_idle_busy_tick(io,&cache);NC_ASSERT(io->tun_idle_busy_pct_last==100);
        unsigned clocks=nc_test_calls("clock_gettime"),reads=counter_reads;
        const unsigned load[]={2000,9000,9000,2000,2000},expected[]={20,55,72,46,33};
        for(unsigned i=0;i<5;++i) {
            busy_window(io,&cache,&now,load[i]);NC_ASSERT(io->tun_idle_busy_pct_last==expected[i]);
            NC_ASSERT((tcp_only ? nc_tun_idle_busy_tcp_allowed(io) : nc_tun_idle_busy_allowed(io))==(expected[i]<40));
            NC_ASSERT(nc_test_calls("clock_gettime")==clocks && counter_reads==reads+2*(i+1));
        }
        free(io);nc_test_clock_counter_reader(NULL);
    }
}
static void counter_busy_fast_passes_count_as_work(void) {
    counter_fixture();nc_clock_cache cache={0};nc_time now={0};counter_calibrate(&cache,&now,1000000);
    nc_linux *io=calloc(1,sizeof *io);NC_ASSERT(io);io->tun_writer_idle_busy=60;nc_tun_idle_busy_tick(io,&cache);
    unsigned clocks=nc_test_calls("clock_gettime"),reads=counter_reads;
    counter_value+=1000;NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK);nc_tun_idle_busy_tick(io,&cache);
    counter_value+=2000;NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK);nc_tun_idle_busy_tick(io,&cache);
    NC_ASSERT(io->tun_idle_busy_pct_last==100 && counter_reads==reads+2);
    counter_value+=2000;nc_tun_idle_busy_poll(io,&cache);
    counter_value+=5000;NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK);nc_tun_idle_busy_tick(io,&cache);
    NC_ASSERT(io->tun_idle_busy_pct_last==50 && counter_reads==reads+4 && nc_test_calls("clock_gettime")==clocks);
    /* A long run with no poll must also refresh the estimate toward 100%. */
    counter_value+=10000;NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK);nc_tun_idle_busy_tick(io,&cache);
    NC_ASSERT(io->tun_idle_busy_pct_last==75 && counter_reads==reads+5 && nc_test_calls("clock_gettime")==clocks);
    free(io);nc_test_clock_counter_reader(NULL);
}
static void counter_busy_cold_start_and_fault_veto(void) {
    for(unsigned tcp_only=0;tcp_only<2;++tcp_only)for(unsigned fault=0;fault<2;++fault) {
        counter_fixture();nc_clock_cache cache={0};nc_time now={0};
        nc_linux *io=calloc(1,sizeof *io);NC_ASSERT(io);io->tun_writer_idle_busy=tcp_only ? 0 : 40;io->tun_writer_idle_busy_tcp=tcp_only ? 40 : 0;
        NC_ASSERT(nc_clock_counter_enable(&cache)==NC_OK);
        counter_pair(UINT64_C(100000000000),UINT64_C(1700000000000000000));
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK);nc_tun_idle_busy_tick(io,&cache);
        NC_ASSERT(io->tun_idle_busy_pct_last==100 &&
            !(tcp_only ? nc_tun_idle_busy_tcp_allowed(io) : nc_tun_idle_busy_allowed(io)));
        counter_value+=1000;nc_tun_idle_busy_poll(io,&cache);NC_ASSERT(io->tun_idle_busy_pct_last==100 &&
            !(tcp_only ? nc_tun_idle_busy_tcp_allowed(io) : nc_tun_idle_busy_allowed(io)));
        counter_value+=499000;counter_pair(UINT64_C(100500000000),UINT64_C(1700000000500000000));
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && cache.counter_hz==1000000);nc_tun_idle_busy_tick(io,&cache);
        NC_ASSERT(io->tun_idle_busy_pct_last==100 &&
            !(tcp_only ? nc_tun_idle_busy_tcp_allowed(io) : nc_tun_idle_busy_allowed(io)));
        busy_window(io,&cache,&now,2000);NC_ASSERT(io->tun_idle_busy_pct_last==20 &&
            (tcp_only ? nc_tun_idle_busy_tcp_allowed(io) : nc_tun_idle_busy_allowed(io)));
        --counter_value;
        if(fault) nc_tun_idle_busy_poll(io,&cache);
        else {
            counter_pair(UINT64_C(100511000000),UINT64_C(1700000000511000000));
            NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && !cache.counter_enabled);nc_tun_idle_busy_tick(io,&cache);
        }
        NC_ASSERT(io->tun_idle_busy_pct_last==100 &&
            !(tcp_only ? nc_tun_idle_busy_tcp_allowed(io) : nc_tun_idle_busy_allowed(io)));
        unsigned reads=counter_reads;nc_tun_idle_busy_poll(io,&cache);
        NC_ASSERT(io->tun_idle_busy_pct_last==100 && counter_reads==reads);
        free(io);
    }
    nc_test_clock_counter_reader(NULL);
}
static void counter_busy_disabled_has_no_reads_or_state_changes(void) {
    counter_fixture();nc_clock_cache cache={0};nc_time now={0};counter_calibrate(&cache,&now,1000000);
    nc_linux *io=calloc(1,sizeof *io),*before=calloc(1,sizeof *before);NC_ASSERT(io && before);
    io->tun_idle_busy_pct_last=17;memcpy(before,io,sizeof *io);nc_clock_cache saved=cache;
    unsigned reads=counter_reads,clocks=nc_test_calls("clock_gettime");
    counter_value+=100000;nc_tun_idle_busy_poll(io,&cache);nc_tun_idle_busy_tick(io,&cache);
    NC_ASSERT(counter_reads==reads && nc_test_calls("clock_gettime")==clocks &&
        !memcmp(&cache,&saved,sizeof cache) && !memcmp(io,before,sizeof *io));
    free(before);free(io);nc_test_clock_counter_reader(NULL);
}
static void counter_busy_fractional_threshold_uses_unrounded_estimate(void) {
    const unsigned busy_us[]={3950,4050},expected[]={39,40};
    for(unsigned test=0;test<2;++test) {
        counter_fixture();nc_clock_cache cache={0};nc_time now={0};counter_calibrate(&cache,&now,1000000);
        nc_linux *io=calloc(1,sizeof *io);NC_ASSERT(io);io->tun_writer_idle_busy=40;nc_tun_idle_busy_tick(io,&cache);
        busy_window(io,&cache,&now,busy_us[test]);
        NC_ASSERT(io->tun_idle_busy_pct_last==expected[test] && nc_tun_idle_busy_allowed(io)==(test==0));
        free(io);
    }
    nc_test_clock_counter_reader(NULL);
}
static void counter_busy_huge_spans_keep_percentage_bounded(void) {
    const uint64_t huge=UINT64_C(1)<<62;
    for(unsigned test=0;test<2;++test) {
        counter_fixture();nc_clock_cache cache={0};nc_time now={0};counter_calibrate(&cache,&now,1000000);
        nc_linux *io=calloc(1,sizeof *io);NC_ASSERT(io);io->tun_writer_idle_busy=40;nc_tun_idle_busy_tick(io,&cache);
        unsigned reads=counter_reads,clocks=nc_test_calls("clock_gettime");
        /* Both busy*25600 and total*25600 would overflow without scaling.
         * Do not ask the protocol clock to extrapolate across artificial years. */
        counter_value+=test ? huge : 2000;nc_tun_idle_busy_poll(io,&cache);
        if(test)NC_ASSERT(io->tun_idle_busy_pct_last==100 && !nc_tun_idle_busy_allowed(io));
        counter_value+=huge;cache.counter_previous=counter_value;nc_tun_idle_busy_tick(io,&cache);
        NC_ASSERT(io->tun_idle_busy_pct_last==(test ? 50u : 0u) &&
            nc_tun_idle_busy_allowed(io)==!test && counter_reads==reads+1 && nc_test_calls("clock_gettime")==clocks);
        free(io);
    }
    nc_test_clock_counter_reader(NULL);
}
static void diagnostic_samples_one_clock_without_mutating_protocol_time(void) {
    counter_fixture();nc_clock_cache cache={0};nc_time now={0};
    counter_calibrate(&cache,&now,50000000);
    nc_clock_cache saved=cache;unsigned reads=counter_reads;
    unsigned clocks=nc_test_calls("clock_gettime"),diag_clocks=nc_test_calls("diag_clock_gettime");
    counter_value+=6172;uint64_t us=0;errno=EAGAIN;
    NC_ASSERT(nc_clock_diag_us(&cache,&us) && us==100500123 && errno==EAGAIN);
    NC_ASSERT(counter_reads==reads+1 && nc_test_calls("clock_gettime")==clocks &&
        nc_test_calls("diag_clock_gettime")==diag_clocks && !memcmp(&cache,&saved,sizeof cache));
    /* Seconds and the anchor's fractional part may carry together. */
    counter_value=cache.counter_anchor+75000000;
    NC_ASSERT(nc_clock_diag_us(&cache,&us) && us==102000000);
    cache.mono_nsec=999;counter_value=cache.counter_anchor+1;
    NC_ASSERT(nc_clock_diag_us(&cache,&us) && us==100000001);
    cache=saved;
    counter_value=cache.counter_previous-1;us=17;
    NC_ASSERT(!nc_clock_diag_us(&cache,&us) && us==17 && !memcmp(&cache,&saved,sizeof cache));
    cache.mono_sec=UINT64_MAX;
    counter_value=cache.counter_previous;
    NC_ASSERT(!nc_clock_diag_us(&cache,&us) && us==17);
    reads=counter_reads;nc_test_diag_clock(UINT64_C(123456789),0);
    NC_ASSERT(nc_clock_diag_us(NULL,&us) && us==123456 && counter_reads==reads &&
        nc_test_calls("diag_clock_gettime")==diag_clocks+1);
    /* Cold calibration and a disabled counter use exactly one monotonic read. */
    cache=(nc_clock_cache){.counter_enabled=true};saved=cache;
    NC_ASSERT(nc_clock_diag_us(&cache,&us) && us==123456 && counter_reads==reads &&
        nc_test_calls("diag_clock_gettime")==diag_clocks+2 && !memcmp(&cache,&saved,sizeof cache));
    nc_test_syscall_fail("diag_clock_gettime",EIO,1);us=19;errno=EAGAIN;
    NC_ASSERT(!nc_clock_diag_us(NULL,&us) && us==19 && errno==EAGAIN);
    nc_test_syscall_fail(NULL,0,0);nc_test_clock_counter_reader(NULL);
}
const nc_test_case nc_clock_counter_tests[]={
    {"clock_counter","diagnostic_samples_one_clock_without_mutating_protocol_time",diagnostic_samples_one_clock_without_mutating_protocol_time},
    {"clock_counter","busy_fractional_threshold_uses_unrounded_estimate",counter_busy_fractional_threshold_uses_unrounded_estimate},
    {"clock_counter","busy_huge_spans_keep_percentage_bounded",counter_busy_huge_spans_keep_percentage_bounded},
    {"clock_counter","busy_windows_ewma_and_reused_reads",counter_busy_windows_ewma_and_reused_reads},
    {"clock_counter","busy_fast_passes_count_as_work",counter_busy_fast_passes_count_as_work},
    {"clock_counter","busy_cold_start_and_fault_veto",counter_busy_cold_start_and_fault_veto},
    {"clock_counter","busy_disabled_has_no_reads_or_state_changes",counter_busy_disabled_has_no_reads_or_state_changes},
    {"clock_counter","calibration_uses_syscalls_until_half_second",counter_calibration_uses_syscalls_until_half_second},
    {"clock_counter","interpolates_without_syscalls_and_refreshes_each_second",counter_interpolates_without_syscalls_and_refreshes_each_second},
    {"clock_counter","rounding_and_unix_carry_never_go_back_between_references",counter_rounding_and_unix_carry_never_go_back_between_references},
    {"clock_counter","reference_clamps_monotonic_extrapolation",counter_reference_clamps_monotonic_extrapolation},
    {"clock_counter","invalid_frequencies_disable_for_lifetime",counter_invalid_frequencies_disable_for_lifetime},
    {"clock_counter","frequency_range_endpoints_and_long_calibration",counter_frequency_range_endpoints_and_long_calibration},
    {"clock_counter","backwards_disables_during_calibration_and_afterwards",counter_backwards_disables_during_calibration_and_afterwards},
    {"clock_counter","fallback_clamps_last_issued_monotonic_value",counter_fallback_clamps_last_issued_monotonic_value},
    {"clock_counter","reference_syscall_failures_preserve_cache_and_output",counter_reference_syscall_failures_preserve_cache_and_output},
    {"clock_counter","sigill_probe_fails_and_restores_handler_and_mask",counter_sigill_probe_fails_and_restores_handler_and_mask},
    {"clock_counter","sigill_refuses_loop_start_before_clocks_or_workers",counter_sigill_refuses_loop_start_before_clocks_or_workers},
    {"clock_counter","tai64n_and_real_handshakes_keep_increasing",counter_tai64n_and_real_handshakes_keep_increasing},
};
const size_t nc_clock_counter_test_count=sizeof nc_clock_counter_tests/sizeof nc_clock_counter_tests[0];
