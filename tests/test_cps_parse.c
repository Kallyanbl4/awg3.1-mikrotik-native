#include "nc/cps.h"
#include "support.h"
#include <stdlib.h>
#include <string.h>

static nc_span span(const char *s) { return (nc_span){(const uint8_t *)s, strlen(s)}; }

static void test_cps_tag_lengths(void) {
    static const struct { const char *text; size_t len; } cases[] = {
        {"<b 0x000100002112a442><rc 12><r 80><t>",104},
        {"<rd 4>",4}, {"<b abCD>",2}, {"<t>",4},
        {" <rc 1>\t<rd 2>\n<r 3> ",6}, {"<r 65507>",65507},
        {"<r 0><rc 0><rd 0>",0}, {"",0}, {" \t\r\n",0},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        nc_cps *p = NULL;
        NC_ASSERT(nc_cps_compile(span(cases[i].text), &p) == NC_OK);
        NC_ASSERT(nc_cps_length(p) == cases[i].len);
        NC_ASSERT(p || !cases[i].len);
        nc_cps_free(p);
    }
    nc_cps_free(NULL);
    NC_ASSERT(nc_cps_length(NULL) == 0);
}

static void test_cps_rejects_malformed(void) {
    static const char *cases[] = {
        "<b>", "<b 0x>", "<b 0x0>", "<b 0xgg>", "<b 0Xaa>",
        "<b 00 ff>", "<t 4>", "<r>", "<r -1>", "<r +1>",
        "<r 4294967296>", "<r 999999999999999999999>", "<r 1 2>",
        "<rc 1x>", "<rd 1-2>", "<>", "<<t>>", "<t", "t>",
        "text<t>", "<t>text", "<d>", "<ds 12>", "<dz 4>", "<R 1>",
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        nc_cps *p = (nc_cps *)(uintptr_t)1;
        NC_ASSERT(nc_cps_compile(span(cases[i]), &p) == NC_INVALID);
        NC_ASSERT(p == NULL);
    }
    const uint8_t nul[] = {'<','t','>',0,'<','t','>'};
    nc_cps *p = NULL;
    NC_ASSERT(nc_cps_compile((nc_span){nul,sizeof nul}, &p) == NC_INVALID && !p);
    NC_ASSERT(nc_cps_compile((nc_span){NULL,1}, &p) == NC_INVALID && !p);
    NC_ASSERT(nc_cps_compile(span("<t>"), NULL) == NC_INVALID);
}

static void test_cps_capacity_and_ownership(void) {
    nc_cps *p = NULL;
    NC_ASSERT(nc_cps_compile(span("<r 65508>"), &p) == NC_LIMIT && !p);
    NC_ASSERT(nc_cps_compile(span("<r 65504><t>"), &p) == NC_LIMIT && !p);
    char text[] = "<b 0x010203><t>";
    NC_ASSERT(nc_cps_compile(span(text), &p) == NC_OK && p);
    memset(text, 'x', sizeof text);
    NC_ASSERT(nc_cps_length(p) == 7);
    nc_span literals = nc_test_cps_literals(p);
    NC_ASSERT(literals.len == 3 && !memcmp(literals.data,"\x01\x02\x03",3));
    nc_cps_free(p);
    char *large = malloc(65537);
    NC_ASSERT(large);
    memset(large, ' ', 65537);
    NC_ASSERT(nc_cps_compile((nc_span){(uint8_t *)large,65537}, &p) == NC_LIMIT && !p);
    /* Zero-output tags must not cause output-proportional AST to grow. */
    for (size_t i = 0; i < 65532; i += 6) memcpy(large + i, "<r 0> ", 6);
    NC_ASSERT(nc_cps_compile((nc_span){(uint8_t *)large,65532}, &p) == NC_OK);
    NC_ASSERT(nc_cps_length(p) == 0);
    nc_cps_free(p);
    free(large);
}

static void test_cps_allocation_failure(void) {
    nc_test_parser_fault(1);
    nc_cps *p = (nc_cps *)(uintptr_t)1;
    NC_ASSERT(nc_cps_compile(span("<b 010203><t>"),&p) == NC_NOMEM && !p);
    NC_ASSERT(!nc_test_parser_live());
    nc_test_parser_fault(0);
    NC_ASSERT(nc_cps_compile(span("<b 010203><t>"),&p) == NC_OK && p);
    NC_ASSERT(nc_test_parser_live() == 1);
    nc_cps_free(p);
    NC_ASSERT(!nc_test_parser_live());
}

static void test_zero_sized_chain_remains_configured(void) {
    nc_cps *p = NULL;
    NC_ASSERT(nc_cps_compile(span("<r 0><rc 0><rd 0>"),&p) == NC_OK && p);
    NC_ASSERT(nc_cps_length(p) == 0 && nc_test_cps_literals(p).len == 0);
    nc_cps_free(p);
    NC_ASSERT(!nc_test_parser_live());
    NC_ASSERT(nc_cps_compile(span(" \t\n"),&p) == NC_OK && !p);
}

const nc_test_case nc_cps_parse_tests[] = {
    {"cps-parse","tag_lengths",test_cps_tag_lengths},
    {"cps-parse","rejects_malformed",test_cps_rejects_malformed},
    {"cps-parse","capacity_and_ownership",test_cps_capacity_and_ownership},
    {"cps-parse","allocation_failure",test_cps_allocation_failure},
    {"cps-parse","zero_sized_chain_remains_configured",test_zero_sized_chain_remains_configured},
};
const size_t nc_cps_parse_test_count = sizeof nc_cps_parse_tests / sizeof nc_cps_parse_tests[0];
