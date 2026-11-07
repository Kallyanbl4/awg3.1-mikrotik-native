#include "nc/replay.h"
#include "../src/replay_internal.h"
#include "fixtures.h"
#include "support.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const uint64_t limit = UINT64_MAX - UINT64_C(8192);

/* Frozen pre-transaction algorithm, adapted from the same pinned Go RFC6479
 * implementation (license in src/replay.c). This reference owns a snapshot;
 * it never calls the new prepare/commit path. Go fixtures supply decisions. */
static bool snapshot_reference(nc_replay *r, uint64_t counter, uint64_t bound) {
    if (counter>=bound) return false;
    uint64_t block=counter>>6;
    if (counter>r->last) {
        uint64_t current=r->last>>6, diff=block-current;
        if (diff>128) diff=128;
        for (uint64_t i=current+1;i<=current+diff;++i) r->ring[i&127]=0;
        r->last=counter;
    } else if (r->last-counter>8128) return false;
    block&=127;
    uint64_t bit=UINT64_C(1)<<(counter&63), old=r->ring[block];
    r->ring[block]=old|bit;
    return old!=r->ring[block];
}
/* Breaks on prepare mutation, stale bits in a cleared target, lost commit,
 * or a rejected update retaining any bytes. Abandoning an update is discard. */
static bool transaction_step(nc_replay *r, uint64_t counter, uint64_t bound) {
    nc_replay before=*r, expected=*r;
    bool want=snapshot_reference(&expected,counter,bound);
    nc_replay_update update; memset(&update,0xa5,sizeof update);
    bool got=nc_replay_prepare(r,counter,bound,&update);
    NC_ASSERT(got==want && !memcmp(r,&before,sizeof before));
    if (got) {
        /* Reprepare after discard, proving no bit was consumed. */
        nc_replay_update retry;
        NC_ASSERT(nc_replay_prepare(r,counter,bound,&retry));
        NC_ASSERT(!memcmp(r,&before,sizeof before));
        nc_replay_commit(r,&retry);
    } else {
        const uint8_t zero[sizeof update]={0};
        NC_ASSERT(!memcmp(&update,zero,sizeof update));
    }
    NC_ASSERT(!memcmp(r,&expected,sizeof expected));
    return got;
}
static void test_transaction_clear_boundaries(void) {
    NC_ASSERT(sizeof(nc_replay_update)<=64);
    const uint64_t starts[]={0,63,64,8128,8191,(UINT64_C(1)<<32)+63,
        (UINT64_C(1)<<63)+63,UINT64_MAX-20000};
    const uint64_t jumps[]={1,63,64,65,127*64,128*64,129*64,UINT64_C(1)<<32};
    for (size_t i=0;i<sizeof starts/sizeof *starts;++i)
      for (size_t j=0;j<sizeof jumps/sizeof *jumps;++j) {
        nc_replay r; memset(&r,0xff,sizeof r); r.last=starts[i];
        /* A valid window cannot have already accepted future bits in the
         * current block; preserve that invariant in this populated fixture. */
        r.ring[(r.last>>6)&127]=UINT64_MAX>>(63-(r.last&63));
        if (UINT64_MAX-r.last<=jumps[j]) continue;
        uint64_t counter=r.last+jumps[j];
        (void)transaction_step(&r,counter,UINT64_MAX);
        (void)transaction_step(&r,counter,UINT64_MAX); /* Duplicate. */
        if (counter>=8129) {
            (void)transaction_step(&r,counter-8128,UINT64_MAX);
            (void)transaction_step(&r,counter-8129,UINT64_MAX);
        }
        (void)transaction_step(&r,counter,counter); /* Custom bound. */
      }
    /* Every partial/full ring clear starting immediately before wrap. All old
     * target bits are set, so omitting target=0 would reject a fresh counter. */
    for (uint64_t blocks=1;blocks<=129;++blocks) {
        nc_replay r; memset(&r,0xff,sizeof r); r.last=126*64+63;
        NC_ASSERT(transaction_step(&r,r.last+blocks*64,UINT64_MAX));
    }
    nc_replay r={0};
    const uint64_t counters[]={0,0,63,64,8192,64,63,UINT64_MAX-1,UINT64_MAX};
    for (size_t i=0;i<sizeof counters/sizeof *counters;++i)
        (void)transaction_step(&r,counters[i],UINT64_MAX);
    (void)transaction_step(&r,0,0);
    nc_replay_reset(&r); NC_ASSERT(transaction_step(&r,0,1));
    NC_ASSERT(!transaction_step(&r,1,1));
}

void test_replay_large_jump(void) {
    nc_replay r = {0}; const uint64_t limit = UINT64_MAX - 8192;
    NC_ASSERT(nc_replay_accept(&r, 0, limit));
    NC_ASSERT(!nc_replay_accept(&r, 0, limit));
    const uint64_t jump = (UINT64_C(1) << 32) + 17;
    NC_ASSERT(nc_replay_accept(&r, jump, limit));
    NC_ASSERT(nc_replay_accept(&r, jump - 8128, limit));
    NC_ASSERT(!nc_replay_accept(&r, jump - 8129, limit));
    NC_ASSERT(!nc_replay_accept(&r, limit, limit));
}

static void trace(nc_replay *r, const uint64_t *counters, const bool *accepted,
                  size_t count, uint64_t bound) {
    nc_replay transactional=*r;
    for (size_t i = 0; i < count; ++i) {
        bool got = nc_replay_accept(r, counters[i], bound);
        NC_ASSERT(transaction_step(&transactional,counters[i],bound)==got);
        NC_ASSERT(!memcmp(r,&transactional,sizeof *r));
        if (got != accepted[i])
            fprintf(stderr, "trace[%zu] counter=%" PRIu64 " got=%d want=%d\n",
                    i, counters[i], got, accepted[i]);
        NC_ASSERT(got == accepted[i]);
    }
}

static void test_go_traces(void) {
#define TRACE(n) {nc_fixture_##n##_input_counters, nc_fixture_##n##_expected_accepted, \
    nc_fixture_##n##_input_counters_count, nc_fixture_##n##_expected_accepted_count, nc_fixture_##n##_input_limit}
    const struct { const uint64_t *counters; const bool *accepted; size_t count, wants; uint64_t bound; } cases[] = {
        TRACE(replay_reorder), TRACE(replay_reorder132), TRACE(replay_window),
        TRACE(replay_jump32), TRACE(replay_limit), TRACE(replay_ring_clear), TRACE(replay_boundaries),
    };
#undef TRACE
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        nc_replay r = {0};
        NC_ASSERT(cases[i].count == cases[i].wants && cases[i].bound == limit);
        trace(&r, cases[i].counters, cases[i].accepted, cases[i].count, cases[i].bound);
    }
}

static void test_go_reset_traces(void) {
#define RESET(n) {nc_fixture_##n##_input_before, nc_fixture_##n##_input_after, nc_fixture_##n##_expected_accepted, \
    nc_fixture_##n##_input_before_count, nc_fixture_##n##_input_after_count, nc_fixture_##n##_expected_accepted_count}
    const struct { const uint64_t *before, *after; const bool *accepted; size_t before_count, count, wants; } cases[] = {
        RESET(replay_reset), RESET(replay_reset_stale),
    };
#undef RESET
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        nc_replay r = {0};
        for (size_t j = 0; j < cases[i].before_count; ++j)
            (void)nc_replay_accept(&r, cases[i].before[j], limit);
        nc_replay_reset(&r);
        NC_ASSERT(cases[i].count == cases[i].wants);
        trace(&r, cases[i].after, cases[i].accepted, cases[i].count, limit);
    }
}

static void test_reset_full_ring(void) {
    nc_replay r = {0};
    for (unsigned pass = 0; pass < 3; ++pass) {
        nc_replay_reset(&r);
        for (uint64_t c = 0; c < 8192; ++c) {
            NC_ASSERT(nc_replay_accept(&r, c, limit));
            NC_ASSERT(!nc_replay_accept(&r, c, limit));
        }
    }
}

static void same_state(const nc_replay *a, const nc_replay *b) {
    NC_ASSERT(a->last == b->last && !memcmp(a->ring, b->ring, sizeof a->ring));
}

static void test_limit_no_mutation(void) {
    nc_replay r = {0};
    const uint64_t valid[] = {0, 63, 64, 4096, (UINT64_C(1) << 32) + 17};
    for (size_t i = 0; i < sizeof valid / sizeof valid[0]; ++i)
        NC_ASSERT(nc_replay_accept(&r, valid[i], limit));
    const nc_replay before = r;
    const uint64_t invalid[] = {limit, limit + 1, UINT64_MAX};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        NC_ASSERT(!nc_replay_accept(&r, invalid[i], limit));
        same_state(&r, &before);
    }
    NC_ASSERT(!nc_replay_accept(&r, 0, 0));
    same_state(&r, &before);
    NC_ASSERT(nc_replay_accept(&r, before.last - 1, limit));
}

static void test_uint64_and_custom_limits(void) {
    nc_replay r = {0};
    NC_ASSERT(!nc_replay_accept(&r, UINT64_MAX, UINT64_MAX));
    NC_ASSERT(nc_replay_accept(&r, UINT64_MAX - 1, UINT64_MAX));
    NC_ASSERT(nc_replay_accept(&r, UINT64_MAX - 1 - 8128, UINT64_MAX));
    NC_ASSERT(!nc_replay_accept(&r, UINT64_MAX - 1 - 8129, UINT64_MAX));
    NC_ASSERT(!nc_replay_accept(&r, UINT64_MAX - 1, UINT64_MAX));
    nc_replay_reset(&r);
    NC_ASSERT(!nc_replay_accept(&r, 0, 0));
    NC_ASSERT(nc_replay_accept(&r, 0, 1));
    NC_ASSERT(!nc_replay_accept(&r, 0, 1));
    NC_ASSERT(!nc_replay_accept(&r, 1, 1));
}

/* Algorithm 1 generates only inputs. Same unsigned xorshift64 (13/7/17)
 * modulo 2^64 as the Go overlay; no replay/expected logic lives here. */
typedef struct { uint64_t rng, frontier, previous; } replay_inputs;

static uint64_t behind(const replay_inputs *g, uint64_t distance) {
    return distance > g->frontier ? 0 : g->frontier - distance;
}

static uint64_t next_input(replay_inputs *g, uint64_t i) {
    if (i % 1000 == 0) {
        const uint64_t bases[] = {0, (UINT64_C(1) << 32) + 17,
                                 (UINT64_C(1) << 63) + 63, limit - 1000000};
        g->frontier = bases[(i / 1000) % 4];
    }
    g->rng ^= g->rng << 13;
    g->rng ^= g->rng >> 7;
    g->rng ^= g->rng << 17;
    uint64_t counter = 0;
    switch (i % 20) {
    case 0: g->frontier += 64 + (g->rng & 63); counter = g->frontier; break;
    case 1: counter = g->frontier; break;
    case 2: counter = g->frontier + 3; break;
    case 3: counter = g->frontier + 1; break;
    case 4: g->frontier += 3; counter = g->frontier; break;
    case 5: counter = behind(g, g->rng % 8129); break;
    case 6: case 11: counter = behind(g, 8128); break;
    case 7: case 12: counter = behind(g, 8129); break;
    case 8: counter = limit; break;
    case 9: counter = UINT64_MAX; break;
    case 10: g->frontier += 8192 + (g->rng & 63); counter = g->frontier; break;
    case 13: counter = g->frontier & ~UINT64_C(63); break;
    case 14: g->frontier = (g->frontier | 63) + 1; counter = g->frontier - 1; break;
    case 15: counter = g->frontier; break;
    case 16:
        if (g->frontier < limit - (UINT64_C(1) << 32) - 1024)
            g->frontier += (UINT64_C(1) << 32) + (g->rng & 1023);
        counter = g->frontier; break;
    case 17: counter = behind(g, g->rng % 8192); break;
    case 18: counter = g->previous; break;
    case 19: counter = limit + 1; break;
    }
    g->previous = counter;
    return counter;
}

static void test_go_seeded_100000(void) {
    nc_replay r = {0}, transactional={0};
    replay_inputs g = {.rng = nc_fixture_replay_seeded_input_seed};
    const uint64_t count = nc_fixture_replay_seeded_input_count;
    const nc_span bits = nc_fixture_replay_seeded_expected_accepted_bits;
    NC_ASSERT(nc_fixture_replay_seeded_input_algorithm == 1);
    NC_ASSERT(nc_fixture_replay_seeded_input_reset_interval == 1000);
    NC_ASSERT(nc_fixture_replay_seeded_input_limit == limit && count == 100000);
    NC_ASSERT(bits.len == (count + 7) / 8);
    uint64_t accepted = 0, overlimit = 0;
    for (uint64_t i = 0; i < count; ++i) {
        if (i % 1000 == 0) { nc_replay_reset(&r); nc_replay_reset(&transactional); }
        const uint64_t counter = next_input(&g, i);
        const nc_replay before = r;
        /* Go-exported bits: byte i/8, bit i%8 (least significant first). */
        bool want = ((bits.data[i / 8] >> (i % 8)) & 1) != 0;
        bool got = nc_replay_accept(&r, counter, limit);
        NC_ASSERT(transaction_step(&transactional,counter,limit)==want);
        NC_ASSERT(!memcmp(&r,&transactional,sizeof r));
        if (got != want)
            fprintf(stderr, "seeded[%" PRIu64 "] counter=%" PRIu64 " got=%d want=%d\n", i, counter, got, want);
        NC_ASSERT(got == want);
        if (!got) same_state(&r, &before);
        accepted += got;
        overlimit += counter >= limit;
    }
    NC_ASSERT(accepted == nc_fixture_replay_seeded_expected_accepted_count);
    NC_ASSERT(count - accepted == nc_fixture_replay_seeded_expected_rejected_count);
    NC_ASSERT(accepted >= 30000 && count - accepted >= 30000);
    printf("Replay Go bitset: %" PRIu64 " counters; accepted=%" PRIu64 " rejected=%" PRIu64
           " overlimit=%" PRIu64 " resets=100\n", count, accepted, count - accepted, overlimit);
}

const nc_test_case nc_replay_tests[] = {
    {"replay", "transaction-clear-boundaries", test_transaction_clear_boundaries},
    {"replay", "large_jump", test_replay_large_jump},
    {"replay", "go_traces", test_go_traces},
    {"replay", "go_reset_traces", test_go_reset_traces},
    {"replay", "reset_full_ring", test_reset_full_ring},
    {"replay", "limit_no_mutation", test_limit_no_mutation},
    {"replay", "uint64_and_custom_limits", test_uint64_and_custom_limits},
    {"replay", "go_seeded_100000", test_go_seeded_100000},
};
const size_t nc_replay_test_count = sizeof nc_replay_tests / sizeof nc_replay_tests[0];
