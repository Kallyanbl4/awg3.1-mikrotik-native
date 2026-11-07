#include "nc/prelude.h"
#include "crypto_faults.h"
#include "fixtures.h"
#include "support.h"
#include <stdlib.h>
#include <string.h>

static nc_crypto *create(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK); return c;
}
static nc_cps *compile(const char *text) {
    nc_cps *p = NULL;
    NC_ASSERT(nc_cps_compile((nc_span){(const uint8_t *)text,strlen(text)},&p) == NC_OK && p);
    return p;
}
static void destroy(nc_crypto *c, nc_settings *s) {
    for (unsigned i = 0; i < 5; ++i) nc_cps_free((nc_cps *)s->cps[i]);
    nc_crypto_free(c);
    NC_ASSERT(!nc_test_crypto_live() && !nc_test_parser_live());
}
static void same_cursor(nc_prelude a, nc_prelude b) {
    NC_ASSERT(a.next_i == b.next_i && a.junk_sent == b.junk_sent);
    NC_ASSERT(a.pending == b.pending && a.done == b.done);
}
static void bytes_are(const uint8_t *p, size_t n, uint8_t v) {
    for (size_t i = 0; i < n; ++i) NC_ASSERT(p[i] == v);
}

/* Test-only network boundary: retain output on AGAIN; successful sends record
 * actual emitted bytes. The initiation marker models the future engine, not WG. */
typedef struct { uint8_t trace[16]; size_t count; bool blocked_i3, blocked_init; } sender;
static nc_status send_packet(sender *send, nc_span packet) {
    NC_ASSERT(packet.len);
    if (packet.data[0] == 0x33 && !send->blocked_i3) {
        send->blocked_i3 = true; return NC_AGAIN;
    }
    if (packet.data[0] == 0xee && !send->blocked_init) {
        send->blocked_init = true; return NC_AGAIN;
    }
    NC_ASSERT(send->count < sizeof send->trace);
    send->trace[send->count++] = packet.data[0];
    return NC_OK;
}

/* Catches missing-I break, regenerating pending I3, early commit/initiation,
 * duplicate initiation, and transport interleaving in the caller model. */
static void test_sparse_order_delayed_commit_trace(void) {
    nc_settings s; nc_test_settings(&s);
    s.cps[0] = compile("<b 11>"); s.cps[2] = compile("<b 33><r 2>"); s.cps[4] = compile("<b 55>");
    s.jc = 2; s.jmin = s.jmax = 3;
    nc_crypto *c = create();
    const uint8_t tape[] = {0xa1,0xa2,0xbb,0xb1,0xb2,0xcc,0xc1,0xc2};
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    nc_prelude p; nc_prelude_start(&p); sender send = {0};
    uint8_t scratch[8]; nc_buf out = {scratch,sizeof scratch,99};
    nc_span pending = {0}; bool have_pending = false, init_pending = false, init_sent = false;
    unsigned init_generated = 0, polls = 0;
    while (!init_sent && polls++ < 4) {
        unsigned actions = 0;
        while (actions < 8 && !init_sent) {
            if (!have_pending) {
                nc_status status = nc_prelude_next(&p,&s,c,(nc_time){0},&out);
                if (status == NC_EMPTY) {
                    NC_ASSERT(p.done && !p.pending && send.count == 5);
                    ++init_generated; scratch[0] = 0xee; out.len = 1; init_pending = true;
                } else NC_ASSERT(status == NC_OK && p.pending && !p.done);
                pending = (nc_span){out.data,out.len}; have_pending = true;
            }
            nc_prelude before = p;
            ++actions;
            nc_status sent = send_packet(&send,pending);
            if (sent == NC_AGAIN) {
                uint8_t retained[8]; memcpy(retained,pending.data,pending.len);
                size_t retained_len = pending.len;
                NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){999,999,999},&out) ==
                          (init_pending ? NC_EMPTY : NC_AGAIN));
                NC_ASSERT(!out.len && pending.len == retained_len);
                NC_ASSERT(pending.data == scratch && !memcmp(pending.data,retained,pending.len));
                same_cursor(p,before);
                if (!init_pending) {
                    const uint8_t expected[] = {0x33,0xa1,0xa2};
                    NC_ASSERT(pending.len == sizeof expected && !memcmp(pending.data,expected,sizeof expected));
                    NC_ASSERT(p.next_i == 2 && p.junk_sent == 0 && p.pending && !p.done);
                }
                break;
            }
            NC_ASSERT(sent == NC_OK);
            if (init_pending) init_sent = true;
            else nc_prelude_commit(&p);
            have_pending = false;
        }
        NC_ASSERT(actions <= 8);
    }
    NC_ASSERT(init_sent && init_generated == 1 && polls == 3);
    const uint8_t transport[] = {0xf4};
    NC_ASSERT(send_packet(&send,(nc_span){transport,sizeof transport}) == NC_OK);
    const uint8_t expected[] = {0x11,0x33,0x55,0xbb,0xcc,0xee,0xf4};
    NC_ASSERT(send.count == sizeof expected && !memcmp(send.trace,expected,sizeof expected));
    NC_ASSERT(p.junk_sent == 2 && p.next_i == 5 && p.done && !p.pending);
    destroy(c,&s);
}

/* NC_OK/len0 is a datagram item, not ready; commit exactly once per item. */
static void test_zero_items_and_idempotent_commit(void) {
    nc_settings s; nc_test_settings(&s);
    s.cps[1] = compile("<r 0><rc 0><rd 0>"); s.cps[4] = compile("<r 0>");
    s.jc = 3; s.jmin = s.jmax = 0;
    nc_crypto *c = create(); nc_test_crypto_fault(c,NC_CRYPTO,1);
    nc_prelude p; nc_prelude_start(&p); nc_buf out = {NULL,0,99};
    nc_prelude before = p; nc_prelude_commit(&p); same_cursor(p,before);
    for (unsigned item = 0; item < 5; ++item) {
        NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && !out.len);
        NC_ASSERT(p.pending && !p.done && p.junk_sent == (item < 2 ? 0 : item-2));
        before = p;
        NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_AGAIN && !out.len);
        same_cursor(p,before);
        nc_prelude_commit(&p); NC_ASSERT(!p.pending);
        before = p; nc_prelude_commit(&p); same_cursor(p,before);
    }
    NC_ASSERT(p.junk_sent == 3);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && !out.len && p.done);
    before = p;
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && !out.len);
    nc_prelude_commit(&p); same_cursor(p,before);
    nc_test_crypto_fault(c,NC_CRYPTO,0); destroy(c,&s);
}

static void test_every_slot_and_empty_start(void) {
    nc_settings s; nc_test_settings(&s); nc_crypto *c = create();
    uint8_t scratch[1]; nc_buf out = {scratch,sizeof scratch,99}; nc_prelude p;
    nc_prelude_start(&p);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && p.done && !out.len);
    for (unsigned slot = 0; slot < 5; ++slot) {
        s.cps[slot] = compile("<b ab>"); nc_prelude_start(&p);
        NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK);
        NC_ASSERT(out.len == 1 && scratch[0] == 0xab && p.next_i == slot);
        nc_prelude_commit(&p);
        NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && p.done);
        nc_cps_free((nc_cps *)s.cps[slot]); s.cps[slot] = NULL;
    }
    destroy(c,&s);
}

/* Low/high choice and rejection tape catch inclusive Jmax and modulo bias. */
static void test_half_open_junk_lengths(void) {
    nc_settings s; nc_test_settings(&s); s.jc = 3; s.jmin = 80; s.jmax = 84;
    nc_crypto *c = create();
    uint8_t tape[4+80+4+83+4+81]; size_t at = 0;
    const uint8_t lo[] = {0,0,0,0}, hi[] = {3,0,0,0}, mid[] = {1,0,0,0};
    memcpy(tape+at,lo,4); at += 4; memset(tape+at,0xa1,80); at += 80;
    memcpy(tape+at,hi,4); at += 4; memset(tape+at,0xb2,83); at += 83;
    memcpy(tape+at,mid,4); at += 4; memset(tape+at,0xc3,81); at += 81;
    NC_ASSERT(at == sizeof tape && nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    nc_prelude p; nc_prelude_start(&p); uint8_t scratch[86];
    const size_t lengths[] = {80,83,81}; const uint8_t fills[] = {0xa1,0xb2,0xc3};
    for (unsigned i = 0; i < 3; ++i) {
        memset(scratch,0xa5,sizeof scratch); nc_buf out = {scratch+1,84,99};
        NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && out.len == lengths[i]);
        bytes_are(out.data,out.len,fills[i]);
        NC_ASSERT(scratch[0] == 0xa5 && scratch[out.len+1] == 0xa5);
        nc_prelude_commit(&p);
    }
    nc_buf out = {scratch,sizeof scratch,99};
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && p.junk_sent == 3);
    s.jc = 1; s.jmin = 2; s.jmax = 5;
    const uint8_t reject[] = {255,255,255,255, 2,0,0,0, 1,2,3,4};
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){reject,sizeof reject}) == NC_OK);
    nc_prelude_start(&p);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && out.len == 4);
    NC_ASSERT(!memcmp(scratch,"\x01\x02\x03\x04",4));
    nc_prelude_commit(&p); destroy(c,&s);
}

static void test_go_junk_properties(void) {
    static const struct { uint32_t min,max; size_t lo,hi; } cases[] = {
        {nc_fixture_junk_0_0_input_jmin,nc_fixture_junk_0_0_input_jmax,
         nc_fixture_junk_0_0_expected_length_bounds_0,nc_fixture_junk_0_0_expected_length_bounds_1},
        {nc_fixture_junk_80_80_input_jmin,nc_fixture_junk_80_80_input_jmax,
         nc_fixture_junk_80_80_expected_length_bounds_0,nc_fixture_junk_80_80_expected_length_bounds_1},
        {nc_fixture_junk_80_84_input_jmin,nc_fixture_junk_80_84_input_jmax,
         nc_fixture_junk_80_84_expected_length_bounds_0,nc_fixture_junk_80_84_expected_length_bounds_1},
    };
    nc_crypto *c = create(); nc_settings s; nc_test_settings(&s);
    uint8_t scratch[84]; nc_buf out = {scratch,sizeof scratch,99};
    for (size_t i = 0; i < sizeof cases/sizeof cases[0]; ++i) {
        s.jc = 16; s.jmin = cases[i].min; s.jmax = cases[i].max;
        nc_prelude p; nc_prelude_start(&p);
        for (unsigned item = 0; item < 16; ++item) {
            NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && p.pending);
            NC_ASSERT(out.len >= cases[i].lo && out.len <= cases[i].hi);
            nc_prelude_commit(&p);
        }
        NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && p.junk_sent == 16);
    }
    destroy(c,&s);
}

/* No Jc-sized allocation/creation loop; one packet per call, even at len0.
 * A synthetic tail cursor covers the overflow boundary without 2^32 calls. */
static void test_huge_count_first8_and_tail(void) {
    nc_settings s; nc_test_settings(&s); s.jc = UINT32_MAX; s.jmin = s.jmax = 1;
    nc_crypto *c = create(); const uint8_t tape[] = {1,2,3,4,5,6,7,8,9};
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    nc_test_parser_fault(1); nc_crypto_counts before = nc_test_crypto_counts();
    nc_prelude p; nc_prelude_start(&p); uint8_t scratch[1]; nc_buf out = {scratch,1,99};
    for (unsigned i = 0; i < 8; ++i) {
        NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK);
        NC_ASSERT(out.len == 1 && out.data == scratch && scratch[0] == i+1);
        NC_ASSERT(p.junk_sent == i && !p.done);
        nc_prelude_commit(&p);
    }
    NC_ASSERT(p.junk_sent == 8 && !p.done && !nc_test_parser_live());
    nc_crypto_counts after = nc_test_crypto_counts();
    NC_ASSERT(before.openssl_allocations == after.openssl_allocations && before.fetches == after.fetches);
    p.junk_sent = UINT32_MAX-1;
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && scratch[0] == 9);
    nc_prelude_commit(&p); NC_ASSERT(p.junk_sent == UINT32_MAX);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && p.done);
    nc_prelude_commit(&p); NC_ASSERT(p.junk_sent == UINT32_MAX);
    s.jmin = s.jmax = 0; nc_prelude_start(&p);
    for (unsigned i = 0; i < 8; ++i) {
        NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && !out.len);
        nc_prelude_commit(&p); NC_ASSERT(p.junk_sent == i+1 && !p.done);
    }
    nc_test_parser_fault(0); destroy(c,&s);
}

/* Engine scheduling model: receive/timers between 8-action batches, and only
 * one initiation before the queued transport. No sleeps or I/O in the codec. */
static void test_bounded_poll_schedule(void) {
    nc_settings s; nc_test_settings(&s); s.jc = 17; s.jmin = s.jmax = 1;
    nc_crypto *c = create(); uint8_t tape[17];
    for (unsigned i = 0; i < 17; ++i) tape[i] = (uint8_t)(i+1);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    nc_prelude p; nc_prelude_start(&p); uint8_t scratch[1], trace[64];
    nc_buf out = {scratch,1,99}; size_t count = 0; unsigned polls = 0, init = 0;
    while (!init && polls++ < 3) {
        unsigned actions = 0;
        while (actions < 8 && !init) {
            nc_status status = nc_prelude_next(&p,&s,c,(nc_time){0},&out);
            if (status == NC_EMPTY) { trace[count++] = 0xee; ++init; }
            else {
                NC_ASSERT(status == NC_OK && out.len == 1);
                trace[count++] = out.data[0]; nc_prelude_commit(&p);
            }
            ++actions;
        }
        trace[count++] = 0xf0; trace[count++] = 0xf1; /* receive, timers */
    }
    trace[count++] = 0xf4; /* transport after successful initiation */
    const uint8_t expected[] = {
        1,2,3,4,5,6,7,8,0xf0,0xf1,9,10,11,12,13,14,15,16,0xf0,0xf1,
        17,0xee,0xf0,0xf1,0xf4,
    };
    NC_ASSERT(count == sizeof expected && !memcmp(trace,expected,sizeof expected));
    NC_ASSERT(init == 1 && polls == 3 && p.junk_sent == 17 && p.done);
    destroy(c,&s);
}

static void test_failures_preserve_cursor_and_abort(void) {
    nc_settings s; nc_test_settings(&s); s.cps[2] = compile("<b ab><r 2><b cd>");
    nc_crypto *c = create(); const uint8_t tape[] = {1,2,3,4,5,6};
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    uint8_t scratch[8]; memset(scratch,0xa5,sizeof scratch); nc_buf out = {scratch+1,6,99};
    nc_prelude p; nc_prelude_start(&p); nc_prelude before = p;
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_CRYPTO && !out.len);
    same_cursor(p,before); bytes_are(scratch+1,4,0);
    NC_ASSERT(scratch[0] == 0xa5 && scratch[5] == 0xa5);
    out.cap = 3; memset(scratch,0xa5,sizeof scratch);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_LIMIT && !out.len);
    same_cursor(p,before); bytes_are(scratch,sizeof scratch,0xa5);
    out.cap = 6;
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && out.len == 4);
    NC_ASSERT(!memcmp(out.data,"\xab\x01\x02\xcd",4)); nc_prelude_commit(&p);
    nc_cps_free((nc_cps *)s.cps[2]); s.cps[2] = NULL;
    s.jc = 1; s.jmin = s.jmax = 3; nc_prelude_start(&p); before = p;
    nc_test_crypto_fault(c,NC_CRYPTO,1); memset(scratch,0xa5,sizeof scratch);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_CRYPTO && !out.len);
    same_cursor(p,before); bytes_are(scratch+1,3,0);
    NC_ASSERT(scratch[0] == 0xa5 && scratch[4] == 0xa5);
    s.jmin = 2; s.jmax = 5; nc_test_crypto_fault(c,NC_CRYPTO,1);
    memset(scratch,0xa5,sizeof scratch);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_CRYPTO && !out.len);
    same_cursor(p,before); bytes_are(scratch,sizeof scratch,0xa5); /* length not selected */
    s.jmin = s.jmax = 7;
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_LIMIT && !out.len);
    same_cursor(p,before); bytes_are(scratch,sizeof scratch,0xa5);
    nc_test_crypto_fault(c,NC_CRYPTO,0); s.jmin = s.jmax = 3;
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && out.len == 3);
    NC_ASSERT(!memcmp(out.data,"\x03\x04\x05",3)); nc_prelude_commit(&p);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && p.done);
    nc_test_crypto_fault(c,NC_CRYPTO,0); destroy(c,&s);
}

static void test_singleton_half_open_and_udp_limit(void) {
    nc_settings s; nc_test_settings(&s); s.jc = 2; s.jmin = 0; s.jmax = 1;
    nc_crypto *c = create(); nc_test_crypto_fault(c,NC_CRYPTO,1);
    nc_prelude p; nc_prelude_start(&p); nc_buf out = {NULL,0,99};
    for (unsigned i = 0; i < 2; ++i) {
        NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && !out.len);
        nc_prelude_commit(&p);
    }
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && p.junk_sent == 2);
    nc_test_crypto_fault(c,NC_CRYPTO,0);
    uint8_t *tape = malloc(65507), *scratch = malloc(65509); NC_ASSERT(tape && scratch);
    memset(tape,0x39,65507); memset(scratch,0xa5,65509);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,65507}) == NC_OK);
    s.jc = 1; s.jmin = s.jmax = 65507; nc_prelude_start(&p);
    out = (nc_buf){scratch+1,65506,99}; nc_prelude before = p;
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_LIMIT && !out.len);
    same_cursor(p,before); bytes_are(scratch,65509,0xa5);
    out.cap = 65507;
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK && out.len == 65507);
    bytes_are(out.data,out.len,0x39);
    NC_ASSERT(scratch[0] == 0xa5 && scratch[65508] == 0xa5);
    nc_prelude_commit(&p);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY && p.junk_sent == 1);
    destroy(c,&s); free(scratch); free(tape);
}

static void test_restart_fresh_random_and_equal_no_draw(void) {
    nc_settings s; nc_test_settings(&s); s.cps[4] = compile("<r 2>");
    s.jc = 1; s.jmin = s.jmax = 2;
    nc_crypto *c = create(); const uint8_t tape[] = {1,2,3,4,5,6,7,8};
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    nc_prelude p; nc_prelude_start(&p); uint8_t scratch[2]; nc_buf out = {scratch,2,99};
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK);
    NC_ASSERT(scratch[0] == 1 && scratch[1] == 2);
    /* Cancel a pending attempt, then reset all state; do not recycle bytes. */
    nc_prelude_start(&p); NC_ASSERT(!p.pending && !p.done && !p.junk_sent && !p.next_i);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK);
    NC_ASSERT(scratch[0] == 3 && scratch[1] == 4); nc_prelude_commit(&p);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK);
    NC_ASSERT(scratch[0] == 5 && scratch[1] == 6); nc_prelude_commit(&p);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_EMPTY);
    nc_prelude_start(&p);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_OK);
    NC_ASSERT(scratch[0] == 7 && scratch[1] == 8); nc_prelude_commit(&p);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_CRYPTO && !p.pending && !p.done);
    destroy(c,&s);
}

static void test_invalid_arguments(void) {
    nc_settings s; nc_test_settings(&s); nc_crypto *c = create();
    nc_prelude p; nc_prelude_start(&p); nc_prelude before = p;
    uint8_t scratch[1] = {0xa5}; nc_buf out = {scratch,1,99};
    NC_ASSERT(nc_prelude_next(NULL,&s,c,(nc_time){0},&out) == NC_INVALID && !out.len);
    NC_ASSERT(nc_prelude_next(&p,NULL,c,(nc_time){0},&out) == NC_INVALID && !out.len);
    NC_ASSERT(nc_prelude_next(&p,&s,NULL,(nc_time){0},&out) == NC_INVALID && !out.len);
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},NULL) == NC_INVALID);
    out = (nc_buf){NULL,1,99};
    NC_ASSERT(nc_prelude_next(&p,&s,c,(nc_time){0},&out) == NC_INVALID && !out.len);
    same_cursor(p,before); NC_ASSERT(scratch[0] == 0xa5);
    nc_prelude_start(NULL); nc_prelude_commit(NULL); destroy(c,&s);
}

const nc_test_case nc_prelude_tests[] = {
    {"prelude","sparse_order_delayed_commit_trace",test_sparse_order_delayed_commit_trace},
    {"prelude","zero_items_and_idempotent_commit",test_zero_items_and_idempotent_commit},
    {"prelude","every_slot_and_empty_start",test_every_slot_and_empty_start},
    {"prelude","half_open_junk_lengths",test_half_open_junk_lengths},
    {"prelude","go_junk_properties",test_go_junk_properties},
    {"prelude","huge_count_first8_and_tail",test_huge_count_first8_and_tail},
    {"prelude","bounded_poll_schedule",test_bounded_poll_schedule},
    {"prelude","failures_preserve_cursor_and_abort",test_failures_preserve_cursor_and_abort},
    {"prelude","singleton_half_open_and_udp_limit",test_singleton_half_open_and_udp_limit},
    {"prelude","restart_fresh_random_and_equal_no_draw",test_restart_fresh_random_and_equal_no_draw},
    {"prelude","invalid_arguments",test_invalid_arguments},
};
const size_t nc_prelude_test_count = sizeof nc_prelude_tests/sizeof nc_prelude_tests[0];
