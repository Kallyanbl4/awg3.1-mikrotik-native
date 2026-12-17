#include "nc/config.h"
#include "crypto_faults.h"
#include "fixtures.h"
#include "fixtures.h" /* Generated INI corpus must tolerate repeated includes. */
#include "support.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SK "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
#define PK "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08="
#define ZERO "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
#define IFACE "[Interface]\nPrivateKey=" SK "\nAddress=10.10.31.3/32\n"
#define PEER "[Peer]\nPublicKey=" PK "\nAllowedIPs=10.10.31.1/32\nEndpoint=127.0.0.1:51820\n"
static nc_span span(const char *s) { return (nc_span){(const uint8_t *)s,strlen(s)}; }
static nc_config *parse(nc_span s) {
    nc_config *c = NULL;
    nc_config_error err = {0};
    NC_ASSERT(nc_config_parse(s, &c, &err) == NC_OK && c);
    NC_ASSERT(!err.line && !err.field && !err.reason);
    return c;
}
static void refusal(const char *s, nc_status status, size_t line,
                    const char *field, const char *reason) {
    nc_config *c = (nc_config *)(uintptr_t)1;
    nc_config_error err = {0};
    NC_ASSERT(nc_config_parse(span(s), &c, &err) == status);
    NC_ASSERT(!c && err.line == line);
    NC_ASSERT(err.field && !strcmp(err.field,field));
    NC_ASSERT(err.reason && !strcmp(err.reason,reason));
}
static nc_config *extras(const char *s) {
    char text[8192];
    int n = snprintf(text,sizeof text,IFACE "%s" PEER,s);
    NC_ASSERT(n >= 0 && (size_t)n < sizeof text);
    return parse(span(text));
}
static void reject_extra(const char *s, nc_status status, const char *field, const char *reason) {
    char text[8192];
    int n = snprintf(text,sizeof text,IFACE "%s" PEER,s);
    NC_ASSERT(n >= 0 && (size_t)n < sizeof text);
    refusal(text,status,4,field,reason);
}

void test_config_bad_range_does_not_publish_object(void) {
    const char *ini = "[Interface]\nContentPaddingAddition=64-0\n";
    nc_config *c = NULL; nc_config_error err = {0};
    NC_ASSERT(nc_config_parse((nc_span){(const uint8_t *)ini, strlen(ini)}, &c, &err) == NC_INVALID);
    NC_ASSERT(c == NULL && err.line == 2);
    nc_range r = {7, 7};
    NC_ASSERT(nc_range_parse((nc_span){(const uint8_t *)"4294967296", 10}, UINT32_MAX, &r) == NC_INVALID);
    NC_ASSERT(r.lo == 7 && r.hi == 7);
}

static void test_range_matrix(void) {
    static const struct { const char *s; uint32_t max, lo, hi; } good[] = {
        {"0",0,0,0},{"0-0",UINT16_MAX,0,0},{"0-65535",UINT16_MAX,0,65535},
        {"65535",UINT16_MAX,65535,65535}, {"4294967295",UINT32_MAX,UINT32_MAX,UINT32_MAX},
        {"0-4294967295",UINT32_MAX,0,UINT32_MAX},{"001-002",2,1,2},
    };
    for (size_t i = 0; i < sizeof good / sizeof good[0]; ++i) {
        nc_range r = {7,7};
        NC_ASSERT(nc_range_parse(span(good[i].s),good[i].max,&r) == NC_OK);
        NC_ASSERT(r.lo == good[i].lo && r.hi == good[i].hi);
    }
    const char *bad[] = {"", "-1", "+1", " 1", "1 ", "1 -2", "1- 2", "2-1",
        "1-", "-", "1-2-3", "0x1", "1\n", "4294967296", "18446744073709551616"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        nc_range r = {7,7};
        NC_ASSERT(nc_range_parse(span(bad[i]),UINT32_MAX,&r) == NC_INVALID);
        NC_ASSERT(r.lo == 7 && r.hi == 7);
    }
    nc_range r = {7,7};
    NC_ASSERT(nc_range_parse(span("65536"),UINT16_MAX,&r) == NC_INVALID && r.lo == 7);
    NC_ASSERT(nc_range_parse((nc_span){NULL,1},10,&r) == NC_INVALID);
    NC_ASSERT(nc_range_parse(span("0"),10,NULL) == NC_INVALID);
}

static void test_picker_boundaries_and_errors(void) {
    nc_crypto *c = NULL;
    NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    uint8_t tape[12];
    nc_store_le32(tape,0); nc_store_le32(tape + 4,UINT32_MAX); nc_store_le32(tape + 8,2);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    uint32_t out = 77;
    NC_ASSERT(nc_pick_range(c,(nc_range){0,UINT32_MAX},&out) == NC_OK && out == 0);
    NC_ASSERT(nc_pick_range(c,(nc_range){0,UINT32_MAX},&out) == NC_OK && out == UINT32_MAX);
    NC_ASSERT(nc_pick_range(c,(nc_range){10,12},&out) == NC_OK && out == 12);
    /* Rejection sampling must discard top remainder, never modulo-bias it. */
    nc_store_le32(tape,UINT32_MAX); nc_store_le32(tape + 4,0);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,8}) == NC_OK);
    NC_ASSERT(nc_pick_range(c,(nc_range){10,12},&out) == NC_OK && out == 10);
    nc_store_le32(tape,UINT32_MAX);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,4}) == NC_OK);
    out = 77;
    NC_ASSERT(nc_pick_range(c,(nc_range){10,12},&out) == NC_CRYPTO && out == 77);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){NULL,0}) == NC_OK);
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_pick_range(c,(nc_range){5,6},&out) == NC_CRYPTO && out == 77);
    NC_ASSERT(nc_pick_range(NULL,(nc_range){5,5},&out) == NC_OK && out == 5);
    out = 77;
    NC_ASSERT(nc_pick_range(c,(nc_range){2,1},&out) == NC_INVALID && out == 77);
    NC_ASSERT(nc_pick_range(NULL,(nc_range){1,2},&out) == NC_INVALID && out == 77);
    NC_ASSERT(nc_pick_range(c,(nc_range){0,0},NULL) == NC_INVALID);
    nc_crypto_free(c);
    NC_ASSERT(!nc_test_crypto_live());
}

static void test_plain_defaults_and_owned_view(void) {
    uint8_t *input = malloc(nc_test_ini_plain_wg.len);
    NC_ASSERT(input);
    memcpy(input,nc_test_ini_plain_wg.data,nc_test_ini_plain_wg.len);
    nc_config *c = parse((nc_span){input,nc_test_ini_plain_wg.len});
    NC_ASSERT(!memcmp(input,nc_test_ini_plain_wg.data,nc_test_ini_plain_wg.len));
    memset(input,0,nc_test_ini_plain_wg.len); free(input);
    nc_settings want;
    nc_test_settings(&want);
    const nc_settings *s = nc_config_view(c);
    NC_ASSERT(s && !memcmp(s->sk,want.sk,32) && !memcmp(s->server_pk,want.server_pk,32));
    NC_ASSERT(s->mtu == 1280 && s->address_count == 1 && s->allowed_count == 1);
    NC_ASSERT(s->addresses[0].family == 4 && s->addresses[0].prefix == 32);
    NC_ASSERT(!memcmp(s->addresses[0].addr,"\x0a\x0a\x1f\x03",4));
    NC_ASSERT(!memcmp(s->allowed[0].addr,"\x0a\x0a\x1f\x01",4));
    NC_ASSERT(s->endpoint.port == 51820 && !memcmp(s->endpoint.ipv4,"\x7f\0\0\x01",4));
    NC_ASSERT(!s->listen_port && !s->persistent_keepalive && !s->header_protection);
    NC_ASSERT(!s->random_trailers && !s->disable_cookies && !s->jc && !s->jmin && !s->jmax);
    NC_ASSERT(s->cpa.lo == 0 && s->cpa.hi == 0);
    for (size_t i = 0; i < 32; ++i) NC_ASSERT(!s->psk[i] && !s->hp_key[i]);
    for (size_t i = 0; i < 4; ++i) NC_ASSERT(!s->s[i] && s->h[i].lo == i+1 && s->h[i].hi == i+1);
    for (size_t i = 0; i < NC_TIMER_COUNT; ++i) NC_ASSERT(!s->timers[i].lo && !s->timers[i].hi);
    for (size_t i = 0; i < 5; ++i) NC_ASSERT(!s->cps[i]);
    nc_config_free(c); nc_config_free(NULL);
    NC_ASSERT(!nc_config_view(NULL));
    c = parse(span(PEER IFACE)); nc_config_free(c);
}

static void test_awg_profiles_preserve_all_fields(void) {
    nc_config *c = parse(nc_test_ini_awg2);
    const nc_settings *s = nc_config_view(c);
    NC_ASSERT(s->jc == UINT32_MAX && !s->jmin && s->jmax == 65507);
    NC_ASSERT(s->s[0] == 97 && s->s[1] == 71 && s->s[2] == 41 && s->s[3] == 16);
    NC_ASSERT(s->h[0].lo == 0 && s->h[0].hi == 0 && s->h[1].lo == 10 && s->h[1].hi == 20);
    NC_ASSERT(s->h[2].lo == 30 && s->h[3].hi == 50);
    NC_ASSERT(s->address_count == 2 && s->allowed_count == 2 && s->addresses[1].family == 6);
    NC_ASSERT(s->addresses[1].prefix == 128 && s->addresses[1].addr[0] == 0xfd && s->addresses[1].addr[15] == 3);
    NC_ASSERT(s->allowed[1].addr[15] == 1 && s->endpoint.port == 65535 && s->listen_port == 65535);
    NC_ASSERT(s->persistent_keepalive == 25 && s->psk[0] == 2);
    NC_ASSERT(s->cps[0] && !s->cps[1] && s->cps[2] && !s->cps[3] && !s->cps[4]);
    NC_ASSERT(nc_cps_length(s->cps[0]) == 104 && nc_cps_length(s->cps[2]) == 4);
    nc_config_free(c);
    c = parse(nc_test_ini_awg31); s = nc_config_view(c);
    NC_ASSERT(s->header_protection && s->hp_key[0] == 3 && s->random_trailers && s->disable_cookies);
    NC_ASSERT(s->jc == 3 && s->jmin == 64 && s->jmax == 64 && s->persistent_keepalive == 65535);
    NC_ASSERT(s->listen_port == 51821 && s->s[0] == 12 && s->s[3] == 15);
    for (size_t i = 0; i < 4; ++i) NC_ASSERT(s->h[i].lo == (i+1)*100 && s->h[i].hi == (i+1)*100+1);
    NC_ASSERT(s->cpa.lo == 0 && s->cpa.hi == 65535);
    const nc_range timers[] = {{0,120},{5,7},{180,200},{10,11},{18,20}};
    for (size_t i = 0; i < NC_TIMER_COUNT; ++i)
        NC_ASSERT(s->timers[i].lo == timers[i].lo && s->timers[i].hi == timers[i].hi);
    const size_t lengths[] = {2,4,0,7,9};
    for (size_t i = 0; i < 5; ++i) NC_ASSERT(s->cps[i] && nc_cps_length(s->cps[i]) == lengths[i]);
    nc_config_free(c);
}

static void test_structure_missing_duplicate_unknown(void) {
    refusal("",NC_INVALID,0,"Interface","missing");
    refusal("[Interface]\n",NC_INVALID,0,"Peer","missing");
    refusal("[Interface]\n" PEER,NC_INVALID,0,"PrivateKey","missing");
    refusal("[Interface]\nPrivateKey=" SK "\n" PEER,NC_INVALID,0,"Address","missing");
    refusal(IFACE "[Peer]\nAllowedIPs=10.0.0.1/32\nEndpoint=127.0.0.1:1\n",NC_INVALID,0,"PublicKey","missing");
    refusal(IFACE "[Peer]\nPublicKey=" PK "\nEndpoint=127.0.0.1:1\n",NC_INVALID,0,"AllowedIPs","missing");
    refusal(IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=0.0.0.0/0\n",NC_INVALID,0,"Endpoint","missing");
    refusal(IFACE PEER "[Peer]\n",NC_INVALID,8,"Peer","duplicate");
    refusal(IFACE PEER "[Interface]\n",NC_INVALID,8,"Interface","duplicate");
    refusal("PrivateKey=" SK "\n",NC_INVALID,1,"section","missing");
    refusal("[SecretValueSection]\n",NC_INVALID,1,"section","unknown");
    reject_extra("UnknownSecretKey=NeverPrintThisValue\n",NC_INVALID,"key","unknown");
    reject_extra("PublicKey=" PK "\n",NC_INVALID,"PublicKey","section");
    reject_extra("PrivateKey=" SK "\n",NC_INVALID,"PrivateKey","duplicate");
    reject_extra("AdvancedSecurity=on\n",NC_INVALID,"key","unknown");
    reject_extra("MTU 1280\n",NC_INVALID,"line","syntax");
    const char *hooks[] = {"PostUp=x\n","PostDown=x\n","PreUp=x\n","PreDown=x\n","ShellHook=x\n"};
    for (size_t i = 0; i < 5; ++i) reject_extra(hooks[i],NC_INVALID,"key","unknown");
    refusal(IFACE PEER "PrivateKey=" SK "\n",NC_INVALID,8,"PrivateKey","section");
    refusal(IFACE PEER "Endpoint=127.0.0.1:1\n",NC_INVALID,8,"Endpoint","duplicate");
}

static void test_scalar_range_and_boolean_refusals(void) {
    static const struct { const char *text, *field; } cases[] = {
        {"MTU=65536\n","MTU"},{"ListenPort=65536\n","ListenPort"},
        {"S1=65536\n","S1"},{"S2=-1\n","S2"},{"S3=1-2\n","S3"},
        {"S4=+1\n","S4"},{"Jc=4294967296\n","Jc"},
        {"Jmin=65508\n","Jmin"},{"Jmax=65508\n","Jmax"},
        {"H1=4294967296\n","H1"},{"H2=20-10\n","H2"},
        {"ContentPaddingAddition=65536\n","ContentPaddingAddition"},
        {"RekeyAfterTime=65536\n","RekeyAfterTime"},{"RekeyTimeout=10-0\n","RekeyTimeout"},
        {"RejectAfterTime=-1\n","RejectAfterTime"},{"KeepaliveTimeout=1 -2\n","KeepaliveTimeout"},
        {"MaxHandshakeAttempts=65536\n","MaxHandshakeAttempts"},
        {"RandomTrailers=yes\n","RandomTrailers"},{"DisableCookies=TRUE\n","DisableCookies"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i)
        reject_extra(cases[i].text,NC_INVALID,cases[i].field,"invalid");
    refusal(IFACE PEER "PersistentKeepalive=65536\n",NC_INVALID,8,"PersistentKeepalive","invalid");
    refusal(IFACE PEER "PersistentKeepalive=20-25\n",NC_INVALID,8,"PersistentKeepalive","invalid");
    const char *bools[] = {"off","on","false","true"};
    for (size_t i = 0; i < 4; ++i) {
        char b[256];
        snprintf(b,sizeof b,"RandomTrailers=%s\nDisableCookies=%s\n",bools[i],bools[i]);
        nc_config *c = extras(b); const nc_settings *s = nc_config_view(c);
        NC_ASSERT(s->random_trailers == (i%2 != 0) && s->disable_cookies == (i%2 != 0));
        nc_config_free(c);
    }
    nc_config *c = extras("ContentPaddingAddition=65535\nRekeyAfterTime=65535\nRekeyTimeout=0-7\nRejectAfterTime=0\nKeepaliveTimeout=0-10\nMaxHandshakeAttempts=0-18\n");
    const nc_settings *s = nc_config_view(c);
    NC_ASSERT(s->cpa.lo == 65535 && s->timers[0].hi == 65535 && s->timers[1].hi == 7);
    NC_ASSERT(!s->timers[2].lo && !s->timers[2].hi && s->timers[3].hi == 10 && s->timers[4].hi == 18);
    nc_config_free(c);
}

static void test_keys_hp_h_and_junk_validation(void) {
    const char *bad[] = {"x", "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA?=", "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=",
        "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA AA=", ZERO};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        char text[512]; snprintf(text,sizeof text,"[Interface]\nPrivateKey=%s\n",bad[i]);
        refusal(text,NC_INVALID,2,"PrivateKey","invalid");
    }
    refusal(IFACE "[Peer]\nPublicKey=x\n",NC_INVALID,5,"PublicKey","invalid");
    reject_extra("HeaderProtectionKey=x\n",NC_INVALID,"HeaderProtectionKey","invalid");
    refusal(IFACE PEER "PresharedKey=x\n",NC_INVALID,8,"PresharedKey","invalid");
    nc_config *c = extras("HeaderProtectionKey=" ZERO "\nH1=0\nJc=1\nJmin=0\nJmax=0\n");
    NC_ASSERT(!nc_config_view(c)->header_protection && nc_config_view(c)->h[0].hi == 0);
    nc_config_free(c);
    c = extras("H1=0-1\nJc=0\nJmin=50\nJmax=0\n"); nc_config_free(c);
    reject_extra("H1=1-2\n",NC_INVALID,"H1","overlap");
    reject_extra("H1=0-4294967295\n",NC_INVALID,"H1","overlap");
    reject_extra("HeaderProtectionKey=" SK "\n",NC_INVALID,"S1","hp_nonce");
    c = extras("HeaderProtectionKey=" SK "\nS1=12\nS2=12\nS3=12\nS4=12\n");
    NC_ASSERT(nc_config_view(c)->header_protection); nc_config_free(c);
    for (size_t i = 0; i < 4; ++i) {
        unsigned s[4] = {12,12,12,12}; s[i] = 11;
        char text[1024], name[] = "S1"; name[1] += (char)i;
        snprintf(text,sizeof text,IFACE "HeaderProtectionKey=" SK "\nS1=%u\nS2=%u\nS3=%u\nS4=%u\n" PEER,s[0],s[1],s[2],s[3]);
        refusal(text,NC_INVALID,5+i,name,"hp_nonce");
    }
    c = parse(span(IFACE PEER "PresharedKey=" ZERO "\n"));
    for (size_t i = 0; i < 32; ++i) NC_ASSERT(!nc_config_view(c)->psk[i]);
    nc_config_free(c);
    refusal(IFACE "Jc=1\nJmin=65\nJmax=64\n" PEER,NC_INVALID,5,"Jmin","range");
    reject_extra("I1=<b 00><r -1>\n",NC_INVALID,"I1","invalid");
    reject_extra("I1=<r 65508>\n",NC_LIMIT,"I1","limit");
    refusal(IFACE "I1=<b 00>\nI3=<t>\n" PEER "Unknown=x\n",NC_INVALID,10,"key","unknown");
}

static void test_endpoint_cidr_mtu(void) {
    const char *endpoints[] = {
        "127.0.0.1:0","127.0.0.1:65536","256.0.0.1:1","127.0.0.1:-1","127.0.0.1:1:2","127.0.0.1","127.0.0.1:1x",
        "127.0.0.1:0-10","127.0.0.1:100-50","127.0.0.1:1-65536","127.0.0.1:1-","127.0.0.1:-10",
        "12345:1","127.0.0.999:51820",".example.com:51820","example..com:51820","-bad.example:51820",
        "bad-.example:51820","bad_host.example:51820","example.com..:51820",".:51820",":51820"
    };
    for (size_t i = 0; i < sizeof endpoints / sizeof endpoints[0]; ++i) {
        char text[1024]; snprintf(text,sizeof text,IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=0.0.0.0/0\nEndpoint=%s\n",endpoints[i]);
        refusal(text,NC_INVALID,7,"Endpoint","invalid");
    }
    /* Strict DNS hostnames and port ranges parse without network I/O. */
    {
        nc_config *hc = parse(span(IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=0.0.0.0/0\nEndpoint=vpn-01.example.invalid:51820-51900\n"));
        const nc_settings *hs = nc_config_view(hc);
        NC_ASSERT(!strcmp(hs->endpoint_host,"vpn-01.example.invalid"));
        NC_ASSERT(!hs->endpoint.ipv4[0] && !hs->endpoint.ipv4[1] && !hs->endpoint.ipv4[2] && !hs->endpoint.ipv4[3]);
        NC_ASSERT(hs->endpoint.port == 51820 && hs->endpoint_ports.lo == 51820 && hs->endpoint_ports.hi == 51900);
        NC_ASSERT(nc_config_set_endpoint(hc,(nc_endpoint){{203,0,113,7},51850}) == NC_OK);
        NC_ASSERT(hs->endpoint.port == 51850 && hs->endpoint.ipv4[0] == 203 && hs->endpoint.ipv4[3] == 7);
        NC_ASSERT(nc_config_set_endpoint(hc,(nc_endpoint){{203,0,113,7},51901}) == NC_INVALID);
        NC_ASSERT(nc_config_set_endpoint(hc,(nc_endpoint){{0,0,0,0},51850}) == NC_INVALID);
        nc_config_free(hc);
        nc_config *rc = parse(span(IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.10:40000-40100\n"));
        const nc_settings *rs = nc_config_view(rc);
        NC_ASSERT(!rs->endpoint_host[0] && rs->endpoint.ipv4[0] == 203 && rs->endpoint.ipv4[3] == 10);
        NC_ASSERT(rs->endpoint.port == 40000 && rs->endpoint_ports.lo == 40000 && rs->endpoint_ports.hi == 40100);
        nc_config_free(rc);
        nc_config *fqdn = parse(span(IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=0.0.0.0/0\nEndpoint=localhost.:1\n"));
        NC_ASSERT(!strcmp(nc_config_view(fqdn)->endpoint_host,"localhost.") && nc_config_view(fqdn)->endpoint.port == 1);
        nc_config_free(fqdn);
        /* Reject 64-byte label and 254-byte hostname. */
        char long_label[70]; memset(long_label,'a',64); long_label[64]=0;
        char text[1024]; snprintf(text,sizeof text,IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=0.0.0.0/0\nEndpoint=%s.com:51820\n",long_label);
        refusal(text,NC_INVALID,7,"Endpoint","invalid");
        char long_host[260]; size_t p=0;
        for (int k=0;k<5;++k) { if (k) long_host[p++]='.'; memset(long_host+p,'a',50); p+=50; }
        long_host[p]=0; /* 254 chars */
        snprintf(text,sizeof text,IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=0.0.0.0/0\nEndpoint=%s:51820\n",long_host);
        refusal(text,NC_INVALID,7,"Endpoint","invalid");
    }
    refusal(IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=::/0\nEndpoint=[::1]:1\n",NC_INVALID,7,"Endpoint","unsupported");
    const char *cidrs[] = {"1.2.3.4","1.2.3.4/33","1.2.3.4/-1","1.2.3.256/24","::1/129",":::1/128","::1/+1","1.2.3.4/24,","1.2.3.4/24,,::1/128","hostname/32"};
    for (size_t i = 0; i < sizeof cidrs / sizeof cidrs[0]; ++i) {
        char text[1024]; snprintf(text,sizeof text,IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=%s\nEndpoint=127.0.0.1:1\n",cidrs[i]);
        refusal(text,NC_INVALID,6,"AllowedIPs","invalid");
    }
    reject_extra("MTU=67\n",NC_INVALID,"MTU","minimum");
    nc_config *c = extras("MTU=68\n"); nc_config_free(c);
    c = extras("MTU=65475\n"); nc_config_free(c);
    reject_extra("MTU=65476\n",NC_LIMIT,"MTU","udp_capacity");
    refusal(IFACE "S4=1\nMTU=65475\n" PEER,NC_LIMIT,5,"MTU","udp_capacity");
    refusal("[Interface]\nPrivateKey=" SK "\nAddress=::1/128\nMTU=1279\n" PEER,NC_INVALID,4,"MTU","minimum");
    refusal(IFACE "MTU=1279\n[Peer]\nPublicKey=" PK "\nAllowedIPs=::/0\nEndpoint=127.0.0.1:1\n",NC_INVALID,4,"MTU","minimum");
    const char *names[] = {"S1","S2","S3"};
    const unsigned maxima[] = {65359,65415,65443};
    for (size_t i = 0; i < 3; ++i) {
        char setting[64]; snprintf(setting,sizeof setting,"%s=%u\n",names[i],maxima[i]);
        c = extras(setting); nc_config_free(c);
        snprintf(setting,sizeof setting,"%s=%u\n",names[i],maxima[i]+1);
        reject_extra(setting,NC_LIMIT,names[i],"udp_capacity");
    }
}

static void test_resource_limits_and_line_syntax(void) {
    char text[8192], list[2048];
    for (size_t count = 8; count <= 9; ++count) {
        list[0] = 0;
        for (size_t i = 0; i < count; ++i) strcat(list,i ? ",10.0.0.1/32" : "10.0.0.1/32");
        snprintf(text,sizeof text,"[Interface]\nPrivateKey=" SK "\nAddress=%s\n" PEER,list);
        if (count == 8) { nc_config *c = parse(span(text)); NC_ASSERT(nc_config_view(c)->address_count == 8); nc_config_free(c); }
        else refusal(text,NC_LIMIT,3,"Address","limit");
    }
    for (size_t count = 64; count <= 65; ++count) {
        list[0] = 0;
        for (size_t i = 0; i < count; ++i) strcat(list,i ? ",::1/128" : "::1/128");
        snprintf(text,sizeof text,IFACE "[Peer]\nPublicKey=" PK "\nAllowedIPs=%s\nEndpoint=127.0.0.1:1\n",list);
        if (count == 64) { nc_config *c = parse(span(text)); NC_ASSERT(nc_config_view(c)->allowed_count == 64); nc_config_free(c); }
        else refusal(text,NC_LIMIT,6,"AllowedIPs","limit");
    }
    char *large = malloc(65537); NC_ASSERT(large);
    size_t base = strlen(IFACE PEER); memcpy(large,IFACE PEER,base);
    for (size_t i = base; i < 65536; ++i) large[i] = (i-base)%2 ? '\n' : '#';
    nc_config *c = parse((nc_span){(uint8_t *)large,65536}); nc_config_free(c);
    nc_config_error err = {0};
    NC_ASSERT(nc_config_parse((nc_span){(uint8_t *)large,65537},&c,&err) == NC_LIMIT && !c);
    NC_ASSERT(!strcmp(err.field,"file") && !strcmp(err.reason,"limit"));
    memset(large,'x',4097); large[0] = '#';
    NC_ASSERT(nc_config_parse((nc_span){(uint8_t *)large,4097},&c,&err) == NC_LIMIT && !c && err.line == 1);
    large[4096] = '\n'; memcpy(large + 4097,IFACE PEER,base);
    c = parse((nc_span){(uint8_t *)large,4097+base}); nc_config_free(c);
    free(large);
    c = parse(span(" \t[Interface]\r\n PrivateKey = " SK " \r\nAddress = 10.10.31.3/32\r\n; comment\r\n" PEER));
    nc_config_free(c);
    const uint8_t nul[] = {'[','I',0,']','\n'};
    NC_ASSERT(nc_config_parse((nc_span){nul,sizeof nul},&c,&err) == NC_INVALID && !c);
    NC_ASSERT(nc_config_parse((nc_span){NULL,1},&c,&err) == NC_INVALID && !c);
    NC_ASSERT(nc_config_parse(span(IFACE PEER),NULL,&err) == NC_INVALID);
    NC_ASSERT(nc_config_parse(span(IFACE PEER),&c,NULL) == NC_OK && c); nc_config_free(c);
}

static void test_allocation_failures_wipe_owned_state(void) {
    /* config, text, I1..I5; zero-output I3 retains only a header, no nodes. */
    for (size_t nth = 1; nth <= 7; ++nth) {
        nc_test_parser_fault(nth);
        nc_config *c = (nc_config *)(uintptr_t)1;
        nc_config_error err = {0};
        NC_ASSERT(nc_config_parse(nc_test_ini_awg31,&c,&err) == NC_NOMEM);
        NC_ASSERT(!c && err.field && !strcmp(err.reason,"nomem"));
        NC_ASSERT(!nc_test_parser_live());
    }
    nc_test_parser_fault(0);
    nc_config *c = parse(nc_test_ini_awg31);
    NC_ASSERT(nc_test_parser_live() == 6); /* text already wiped/freed */
    nc_config_free(c);
    NC_ASSERT(!nc_test_parser_live());
    refusal(IFACE "I1=<b 0102>\nI3=<b 0304>\nH1=1-2\n" PEER,NC_INVALID,6,"H1","overlap");
    NC_ASSERT(!nc_test_parser_live());
}

const nc_test_case nc_config_tests[] = {
    {"config","bad_range_does_not_publish_object",test_config_bad_range_does_not_publish_object},
    {"config","range_matrix",test_range_matrix},
    {"config","picker_boundaries_and_errors",test_picker_boundaries_and_errors},
    {"config","plain_defaults_and_owned_view",test_plain_defaults_and_owned_view},
    {"config","awg_profiles_preserve_all_fields",test_awg_profiles_preserve_all_fields},
    {"config","structure_missing_duplicate_unknown",test_structure_missing_duplicate_unknown},
    {"config","scalar_range_and_boolean_refusals",test_scalar_range_and_boolean_refusals},
    {"config","keys_hp_h_and_junk_validation",test_keys_hp_h_and_junk_validation},
    {"config","endpoint_cidr_mtu",test_endpoint_cidr_mtu},
    {"config","resource_limits_and_line_syntax",test_resource_limits_and_line_syntax},
    {"config","allocation_failures_wipe_owned_state",test_allocation_failures_wipe_owned_state},
};
const size_t nc_config_test_count = sizeof nc_config_tests / sizeof nc_config_tests[0];
