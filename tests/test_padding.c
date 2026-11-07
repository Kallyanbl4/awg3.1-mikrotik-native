#include "nc/padding.h"
#include "crypto_faults.h"
#include "support.h"
#include "fixtures.h"

static nc_crypto *create(void) { nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK); return c; }
static void destroy(nc_crypto *c) { nc_crypto_free(c); NC_ASSERT(!nc_test_crypto_live()); }

static void test_cpa_uses_available_space_before_trailers(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    nc_settings s = {0}; s.cpa = (nc_range){64,64}; s.random_trailers = true;
    s.s[3] = 16; s.mtu = 1280; size_t extra = SIZE_MAX;
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){80},20,&extra) == NC_OK);
    NC_ASSERT(extra == 12); /* 80 - S4(16) - transport(32) - IP(20) */
    nc_crypto_free(c);
}
static void test_choices_zero_priority_mtu_edges(void) {
    nc_crypto *c = create(); nc_settings s; nc_test_settings(&s); s.s[3] = 16; size_t n;
    const struct { size_t len; uint16_t mtu; size_t want; } edges[] = {
        {0,1280,0},{1,1280,15},{20,1280,12},{1278,1279,1},{1279,1279,0},{1279,1280,1},{1280,1280,0},
    };
    for (size_t i = 0; i < sizeof edges/sizeof edges[0]; ++i) {
        s.mtu = edges[i].mtu;
        NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},edges[i].len,&n) == NC_OK && n == edges[i].want);
    }
    s.mtu = 1280; s.cpa = (nc_range){0,64}; s.random_trailers = true;
    const uint8_t tape[] = {0,0,0,0,64,0,0,0,32,0,0,0};
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},20,&n) == NC_OK && n == 0);
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},20,&n) == NC_OK && n == 64);
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){80},20,&n) == NC_OK && n == 12);
    for (unsigned rt = 0; rt < 2; ++rt) {
        s.random_trailers = rt;
        for (uint32_t add = 1; add <= 65535; add = add == 1 ? 65535 : 65536) {
            s.cpa = (nc_range){add,add};
            NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},20,&n) == NC_OK && n == (add == 1 ? 1 : 432));
            NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){68},20,&n) == NC_OK && !n);
            NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){67},20,&n) == NC_OK && !n);
        }
    }
    destroy(c);
}
static void test_half_open_trailer_and_checked_rng(void) {
    nc_crypto *c = create(); size_t n = 99;
    const uint8_t tape[] = {0,0,0,0,3,0,0,0,255,255,255,255,2,0,0,0};
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){80},76,&n) == NC_OK && !n);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){80},76,&n) == NC_OK && n == 3);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){80},77,&n) == NC_OK && n == 2);
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_trailer_size(c,false,(nc_udp_window){500},148,&n) == NC_OK && !n);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){148},148,&n) == NC_OK && !n);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){147},148,&n) == NC_OK && !n);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){149},148,&n) == NC_OK && !n);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){500},148,&n) == NC_CRYPTO && !n);
    nc_settings s; nc_test_settings(&s); s.cpa = (nc_range){0,64};
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},20,&n) == NC_CRYPTO && !n);
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){51},20,&n) == NC_OK && !n);
    /* CPA samples then clamps even on equality; a failed RNG is not success. */
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){52},20,&n) == NC_CRYPTO && !n);
    s.cpa = (nc_range){0,0}; s.random_trailers = true; nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},20,&n) == NC_CRYPTO && !n);
    nc_test_crypto_fault(c,NC_CRYPTO,0); destroy(c);
}
static void test_window_asymmetric_monotonic_saturating(void) {
    nc_udp_window tx = {NC_UDP_WINDOW_INITIAL}, rx = tx;
    NC_ASSERT(tx.bytes == 500);
    nc_window_tx(&tx,16,452); nc_window_rx(&rx,16,452);
    NC_ASSERT(tx.bytes == 500 && rx.bytes == 500);
    nc_window_tx(&tx,16,453); nc_window_rx(&rx,16,453);
    NC_ASSERT(tx.bytes == 501 && rx.bytes == 500);
    nc_window_rx(&rx,16,469); NC_ASSERT(rx.bytes == 501);
    nc_window_rx(&rx,16,1000); NC_ASSERT(rx.bytes == 1032);
    nc_window_tx(&tx,16,0); nc_window_rx(&rx,16,0);
    NC_ASSERT(tx.bytes == 501 && rx.bytes == 1032);
    nc_window_tx(&tx,65535,SIZE_MAX); nc_window_rx(&rx,65535,SIZE_MAX);
    NC_ASSERT(tx.bytes == 65507 && rx.bytes == 65507);
    nc_window_tx(&tx,0,1); nc_window_rx(&rx,0,1);
    NC_ASSERT(tx.bytes == 65507 && rx.bytes == 65507);
    tx.bytes = UINT32_MAX; nc_window_tx(&tx,0,0); NC_ASSERT(tx.bytes == 65507);
    nc_window_tx(NULL,0,0); nc_window_rx(NULL,0,0);
}
static void test_bounds_and_invalid_api(void) {
    nc_crypto *c = create(); nc_settings s; nc_test_settings(&s); size_t n = 99;
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},SIZE_MAX,&n) == NC_LIMIT && !n);
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},1281,&n) == NC_LIMIT && !n);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){500},SIZE_MAX,&n) == NC_LIMIT && !n);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){65507},65507,&n) == NC_OK && !n);
    NC_ASSERT(nc_trailer_size(c,true,(nc_udp_window){65508},64,&n) == NC_INVALID && !n);
    NC_ASSERT(nc_padding_size(NULL,&s,(nc_udp_window){500},20,&n) == NC_INVALID && !n);
    NC_ASSERT(nc_padding_size(c,NULL,(nc_udp_window){500},20,&n) == NC_INVALID && !n);
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},20,NULL) == NC_INVALID);
    NC_ASSERT(nc_trailer_size(NULL,false,(nc_udp_window){500},64,&n) == NC_INVALID && !n);
    NC_ASSERT(nc_trailer_size(c,false,(nc_udp_window){500},64,NULL) == NC_INVALID);
    s.cpa = (nc_range){2,1}; NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},20,&n) == NC_INVALID && !n);
    s.cpa = (nc_range){0,65536}; NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},20,&n) == NC_INVALID && !n);
    s.cpa = (nc_range){0,0}; s.mtu = 65535; s.s[3] = 65535;
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){65507},20,&n) == NC_LIMIT && !n);
    s.mtu = 65475; s.s[3] = 0;
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){65507},65474,&n) == NC_OK && n == 1);
    s.cpa = (nc_range){65535,65535};
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){65507},65474,&n) == NC_OK && n == 1);
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){65507},0,&n) == NC_OK && n == 65475);
    destroy(c);
}
static void test_random_support_distribution(void) {
    nc_crypto *c = create(); nc_settings s; nc_test_settings(&s); s.cpa = (nc_range){0,3};
    for (unsigned mode = 0; mode < 3; ++mode) {
        unsigned buckets[4] = {0}; s.cpa = mode ? (nc_range){0,0} : (nc_range){0,3}; s.random_trailers = mode == 1;
        for (unsigned i = 0; i < 4096; ++i) {
            size_t n;
            nc_status status = mode == 2 ? nc_trailer_size(c,true,(nc_udp_window){152},148,&n) :
                nc_padding_size(c,&s,(nc_udp_window){56},20,&n);
            NC_ASSERT(status == NC_OK && n < 4); ++buckets[n];
        }
        for (unsigned i = 0; i < 4; ++i) NC_ASSERT(buckets[i] > 750 && buckets[i] < 1300);
    }
    destroy(c);
}

/* Exact support bounds come from controlled Go entropy endpoints, not C.
 * Real CSPRNG samples need only share support, never Go's random sequence. */
static void test_go_choices_and_window_trace(void) {
    nc_crypto *c = create(); nc_settings s; nc_test_settings(&s);
    for (size_t i = 0; i < nc_fixture_padding_task10_choices_input_window_count; ++i) {
        s.s[3] = (uint16_t)nc_fixture_padding_task10_choices_input_s4[i];
        s.mtu = (uint16_t)nc_fixture_padding_task10_choices_input_mtu[i];
        s.cpa = (nc_range){(uint32_t)nc_fixture_padding_task10_choices_input_cpa_lo[i],
                          (uint32_t)nc_fixture_padding_task10_choices_input_cpa_hi[i]};
        s.random_trailers = nc_fixture_padding_task10_choices_input_trailers[i];
        nc_udp_window w = {(uint32_t)nc_fixture_padding_task10_choices_input_window[i]};
        for (unsigned sample = 0; sample < 32; ++sample) {
            size_t n;
            NC_ASSERT(nc_padding_size(c,&s,w,nc_fixture_padding_task10_choices_input_ip_len[i],&n) == NC_OK);
            NC_ASSERT(n >= nc_fixture_padding_task10_choices_expected_lo[i] && n <= nc_fixture_padding_task10_choices_expected_hi[i]);
        }
    }
    for (size_t i = 0; i < nc_fixture_trailers_task10_choices_input_window_count; ++i) {
        nc_udp_window w = {(uint32_t)nc_fixture_trailers_task10_choices_input_window[i]};
        for (unsigned sample = 0; sample < 32; ++sample) {
            size_t n;
            NC_ASSERT(nc_trailer_size(c,nc_fixture_trailers_task10_choices_input_enabled[i],w,
                                     nc_fixture_trailers_task10_choices_input_base[i],&n) == NC_OK);
            NC_ASSERT(n >= nc_fixture_trailers_task10_choices_expected_lo[i] && n <= nc_fixture_trailers_task10_choices_expected_hi[i]);
        }
    }
    nc_udp_window w = {NC_UDP_WINDOW_INITIAL};
    NC_ASSERT(w.bytes == nc_fixture_padding_task10_window_expected_initial);
    for (size_t i = 0; i < nc_fixture_padding_task10_window_input_tx_count; ++i) {
        uint16_t s4 = (uint16_t)nc_fixture_padding_task10_window_input_s4[i];
        size_t len = nc_fixture_padding_task10_window_input_length[i];
        if (nc_fixture_padding_task10_window_input_tx[i]) nc_window_tx(&w,s4,len);
        else nc_window_rx(&w,s4,len);
        NC_ASSERT(w.bytes == nc_fixture_padding_task10_window_expected_window[i]);
    }
    destroy(c);
}

const nc_test_case nc_padding_tests[] = {
    {"padding","cpa_uses_available_space_before_trailers",test_cpa_uses_available_space_before_trailers},
    {"padding","choices_zero_priority_mtu_edges",test_choices_zero_priority_mtu_edges},
    {"padding","half_open_trailer_and_checked_rng",test_half_open_trailer_and_checked_rng},
    {"padding","window_asymmetric_monotonic_saturating",test_window_asymmetric_monotonic_saturating},
    {"padding","bounds_and_invalid_api",test_bounds_and_invalid_api},
    {"padding","random_support_distribution",test_random_support_distribution},
    {"padding","go_choices_and_window_trace",test_go_choices_and_window_trace},
};
const size_t nc_padding_test_count = sizeof nc_padding_tests/sizeof nc_padding_tests[0];
