#include "support.h"
#include "fixtures.h"
#include "config_line_fixtures.h"
#include "config_vpn_fixtures.h"
#include "linux_syscalls.h"
#include "crypto_faults.h"
#include "engine_support.h"
#include "../src/linux/io.h"
#include "../src/config_line.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/rtnetlink.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>
extern int nc_test_cli_plan(int argc,char **argv,FILE *err,nc_netplan *out);
static void execute(char **argv,int argc,int expected) {
    char *out=NULL,*err=NULL; size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen); NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute(argc,argv,o,e)==expected); fclose(o); fclose(e);
    const char *secrets[]={"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","AwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="};
    for (size_t i=0;i<3;++i) NC_ASSERT(!strstr(out,secrets[i]) && !strstr(err,secrets[i]));
    NC_ASSERT(!nc_test_calls("socket") && !nc_test_calls("open-tun") && !nc_test_calls("netlink") && !nc_test_open_fds());
    if (expected) NC_ASSERT(strstr(err,"code=") && strstr(err,"field=") && strstr(err,"line="));
    free(out); free(err);
}
static void invalid_cli_does_not_log_values(void) {
    nc_test_linux_reset(); char *argv[]={"nc","--bogus","AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}; execute(argv,3,2);
    char *route[]={"nc","--config","synthetic","--check-config","--route","0.0.0.0/0","--router-gateway","172.31.32.1"};
    nc_test_config_input(nc_test_ini_plain_wg); execute(route,8,2);
}
static void router_egress_requires_exact_ipv4_source_and_single_profile(void) {
    static const char config[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/32\nMTU=1280\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.11:51820\n";
    char *args[]={"nc","--check-config","--config","synthetic","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--router-egress-source","10.10.31.3/32",
        "--tun-writer","udp-packet8"};
    for (unsigned mode=0;mode<6;++mode) {
        nc_test_linux_reset();
        nc_test_config_input((nc_span){(const uint8_t *)config,sizeof config-1});
        args[2]=mode==5 ? "--profile" : "--config";
        args[9]=mode==1 ? "10.10.31.4/32" : mode==2 ? "10.10.31.3/24" :
            mode==3 ? "fd00:31::3/128" : "10.10.31.3/32";
        execute(args,mode==4 ? 12 : 10,mode==0 ? 0 : 2);
    }
}
static void router_egress_ignores_the_address_prefix(void) {
    /* Real configs often say /24. Only the host matters: a /32 route is installed either way. */
    static const char config[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/24\nDNS=1.1.1.1, 8.8.8.8\nJc=8\nJmin=50\nJmax=1000\nS1=112\nS2=78\nS3=35\nS4=0\n"
        "H1=563829471-563830471\nH2=1472938165-1472939165\nH3=891274536-891275536\nH4=1738295064-1738296064\n"
        "I1=<b 0xc700000001><rc 8><t><r 100>\nI2=<b 0xcf00000001><r 4><t><rc 12><r 80>\n"
        "I3=<b 0x00010000><b 0x2112a442><r 12><r 50>\nI4=<b 0xd700000001><rc 6><t><r 120>\n"
        "I5=<b 0xff00000001><r 8><t><rc 16><r 60>\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.11:51820\nPersistentKeepalive=25\n";
    char *args[]={"nc","--check-config","--config","synthetic","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--router-egress-source","10.10.31.3/32"};
    for (unsigned mode=0;mode<2;++mode) {
        nc_test_linux_reset();
        nc_test_config_input((nc_span){(const uint8_t *)config,sizeof config-1});
        args[9]=mode ? "10.10.31.4/32" : "10.10.31.3/32";
        execute(args,10,mode ? 2 : 0);
    }
}
static void check_config_and_version_have_no_io(void) {
    nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
    char *argv[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32","--router-gateway","172.31.32.1"}; execute(argv,8,0);
    nc_test_linux_reset(); char *version[]={"nc","--version"}; execute(version,2,0);
}
static void crypto_startup_line_matches_runtime_target(void) {
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);nc_test_poll_script(0,NULL);
    char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
    char *out=NULL,*err=NULL;size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute(sizeof args/sizeof *args,args,o,e)==0);
    NC_ASSERT(!fclose(o) && !fclose(e));
#if defined(__arm__) && defined(__ARM_ARCH) && __ARM_ARCH == 7
    char expected[120];int length=snprintf(expected,sizeof expected,"crypto armv7_neon=%u\n",(unsigned)nc_crypto_armv7_neon());
    NC_ASSERT(length>0 && length<120 && elen==(size_t)length && !strcmp(err,expected));
    const char *override=getenv("OPENSSL_armcap");
    if (override && !strcmp(override,"0")) NC_ASSERT(!nc_crypto_armv7_neon());
#else
    /* amd64/arm64 preserve their startup output: this row is ARMv7-only. */
    NC_ASSERT(!elen && !strstr(out,"armv7_neon") && !strstr(err,"armv7_neon"));
#endif
    NC_ASSERT(!olen && !nc_test_open_fds());free(out);free(err);
}
static void rejected_hooks_never_log_secret(void) {
    nc_test_linux_reset(); static const uint8_t text[]="[Interface]\nPostUp=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
    nc_test_config_input((nc_span){text,sizeof text-1});
    char *argv[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32","--router-gateway","172.31.32.1"}; execute(argv,8,2);
}
static void stdin_delivery_does_not_open_config_or_network(void) {
    nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
    char *argv[]={"nc","--config","-","--check-config","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
    execute(argv,8,0); NC_ASSERT(!nc_test_calls("open"));
}
static void config_diagnostic_at(char **argv,int argc,nc_status status,
                                 const char *field,size_t line,const char *reason,const char *forbidden) {
    char *out=NULL,*err=NULL; size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen); NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute(argc,argv,o,e)==2); fclose(o); fclose(e);
    char expected[160];
    int n=snprintf(expected,sizeof expected,"error field=%s line=%zu code=%d reason=%s\n",field,line,(int)status,reason);
    NC_ASSERT(n>0 && (size_t)n<sizeof expected && !strcmp(err,expected) && !olen);
    if (forbidden && *forbidden) NC_ASSERT(!strstr(err,forbidden));
    NC_ASSERT(!nc_test_calls("socket") && !nc_test_calls("open-tun") && !nc_test_calls("netlink") && !nc_test_open_fds());
    free(out); free(err);
}
static void config_diagnostic(char **argv,int argc,nc_status status,
                              const char *field,const char *reason,const char *forbidden) {
    config_diagnostic_at(argv,argc,status,field,0,reason,forbidden);
}
/* putenv keeps caller-owned storage so the wiped bytes can be inspected after
 * unsetenv without depending on libc's lifetime for setenv allocations. */
static char *config_environment(const char *name,const char *value,size_t len) {
    size_t n=strlen(name); char *entry=malloc(n+len+2); NC_ASSERT(entry);
    memcpy(entry,name,n); entry[n]='='; memcpy(entry+n+1,value,len); entry[n+len+1]=0;
    NC_ASSERT(!putenv(entry)); return entry;
}
static void assert_environment_wiped(char *entry,const char *name,size_t len) {
    NC_ASSERT(!getenv(name));
    size_t offset=strlen(name)+1;
    for (size_t i=0;i<=len;++i) NC_ASSERT(!entry[offset+i]);
    free(entry);
}
static void plan_output(char **args,int count,int code,const char *expected) {
    char *out=NULL,*err=NULL;size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute(count,args,o,e)==code);fclose(o);fclose(e);
    NC_ASSERT(!elen && !strcmp(out,expected));
    const char *secrets[]={"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","AwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=","PrivateKey","HeaderProtectionKey","PresharedKey",
        "[Interface]","awg1:","vpn://"};
    for (size_t i=0;i<sizeof secrets/sizeof secrets[0];++i)
        NC_ASSERT(!strstr(out,secrets[i]) && !strstr(err,secrets[i]));
    /* The only permitted syscalls read the selected config source. No socket,
     * TUN, netlink, clock, crypto setup, or filesystem mutation is allowed. */
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *call=&nc_test_journal[i];
        NC_ASSERT(!strcmp(call->name,"open") || !strcmp(call->name,"read") || !strcmp(call->name,"close"));
        if (!strcmp(call->name,"open")) NC_ASSERT((call->flags&O_ACCMODE)==O_RDONLY);
    }
    NC_ASSERT(!nc_test_open_fds());free(out);free(err);
}
static void print_plan_reports_exact_public_values_and_real_default_mtu(void) {
    const char *mtus[]={"MTU=1420\n","","MTU=1280\n",""};
    const char *allowed[]={"10.0.0.0/8, 0.0.0.0/0","::/0, 10.0.0.0/8","0.0.0.0/1, 128.0.0.0/1","1.2.3.4/0"};
    const char *expected[]={
        "config_plan address=10.8.1.5/32 endpoint=203.0.113.10:51820 mtu=1420 allowed_default=1\n",
        "config_plan address=10.8.1.5/32 endpoint=203.0.113.10:51820 mtu=1280 allowed_default=0\n",
        "config_plan address=10.8.1.5/32 endpoint=203.0.113.10:51820 mtu=1280 allowed_default=0\n",
        "config_plan address=10.8.1.5/32 endpoint=203.0.113.10:51820 mtu=1280 allowed_default=0\n"};
    for (size_t i=0;i<sizeof allowed/sizeof allowed[0];++i) {
        char text[1024];int n=snprintf(text,sizeof text,
            "[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress=10.8.1.5/32\n%s"
            "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
            "PresharedKey=AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAllowedIPs=%s\nEndpoint=203.0.113.10:51820\n",
            mtus[i],allowed[i]);
        NC_ASSERT(n>0 && (size_t)n<sizeof text);nc_test_linux_reset();
        nc_test_config_input((nc_span){(const uint8_t *)text,(size_t)n});
        char *args[]={"nc","--config","synthetic","--check-config","--print-plan"};
        plan_output(args,5,0,expected[i]);NC_ASSERT(nc_test_calls("open")==1);
    }
    /* Header protection and CPS parsing still run without leaking fields. */
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
    char *args[]={"nc","--config","-","--print-plan","--check-config"};
    plan_output(args,5,0,"config_plan address=10.10.31.3/32 endpoint=127.0.0.1:51820 mtu=1280 allowed_default=0\n");
    NC_ASSERT(!nc_test_calls("open"));
}
static void print_plan_all_formats_and_transports_have_no_network_or_write_io(void) {
    const char *inputs[]={nc_config_line_minimal_text,nc_config_line_minimal_line,
        nc_config_vpn_compressed_awg_line,nc_config_vpn_raw_awg_line,
        nc_config_vpn_compressed_wireguard_line,nc_config_vpn_raw_wireguard_line};
    const char *name="NC_T033_CONFIG";
    for (size_t i=0;i<sizeof inputs/sizeof inputs[0];++i) for (unsigned source=0;source<3;++source) {
        size_t len=strlen(inputs[i]);nc_test_linux_reset();char *entry=NULL;
        if (source==2) entry=config_environment(name,inputs[i],len);
        else nc_test_config_input((nc_span){(const uint8_t *)inputs[i],len});
        char *args[]={"nc",source==2 ? "--config-env" : "--config",
            source==2 ? (char *)name : source==1 ? "-" : "synthetic","--check-config","--print-plan"};
        plan_output(args,5,0,"config_plan address=10.10.31.3/32 endpoint=127.0.0.1:51820 mtu=1280 allowed_default=0\n");
        NC_ASSERT(nc_test_calls("open")==!source);
        if (entry) { NC_ASSERT(!nc_test_journal_count);assert_environment_wiped(entry,name,len); }
    }
}
static void print_plan_rejects_multiple_addresses_and_ipv6_without_netplan(void) {
    const char *addresses[]={"10.8.1.5/32, 10.8.1.6/32","10.8.1.5/32, fd00::5/128","fd00::5/128"};
    for (size_t i=0;i<sizeof addresses/sizeof addresses[0];++i) {
        char text[512];int n=snprintf(text,sizeof text,
            "[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress=%s\n"
            "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
            "AllowedIPs=0.0.0.0/0, ::/0\nEndpoint=203.0.113.10:51820\n",addresses[i]);
        NC_ASSERT(n>0 && (size_t)n<sizeof text);nc_test_linux_reset();
        nc_test_config_input((nc_span){(const uint8_t *)text,(size_t)n});
        char *args[]={"nc","--config","-","--check-config","--print-plan"};
        plan_output(args,5,3,"config_plan error=unsupported_address\n");NC_ASSERT(!nc_test_calls("open"));
    }
}
static void print_plan_requires_check_config_and_rejects_conflicts_before_io(void) {
    const char *bad[][5]={{"--print-plan"},{"--print-plan","--check-connect"},
        {"--check-connect","--print-plan"},{"--check-config","--print-plan","--print-plan"},
        {"--check-config","--print-plan","--check-connect"},
        {"--check-connect","--check-config","--print-plan"},{"--check-config","--print-plan=1"}};
    for (size_t i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[10]={"nc","--config","synthetic"};int count=3;
        for (size_t j=0;j<5 && bad[i][j];++j) args[count++]=(char *)bad[i][j];
        execute(args,count,2);NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--check-config","--print-plan"};
    static const uint8_t text[]="[Interface]\nPostUp=T033_PRIVATE_MARKER\n";
    nc_test_config_input((nc_span){text,sizeof text-1});
    config_diagnostic_at(args,5,NC_INVALID,"key",2,"unknown","T033_PRIVATE_MARKER");
}
static void config_env_check_config_decodes_and_removes_secret(void) {
    const char *name="NC_T029_CONFIG";
    for (size_t i=0;i<nc_config_line_fixture_count;++i) {
        nc_test_linux_reset();
        const char *line=nc_config_line_fixtures[i].line; size_t len=strlen(line);
        char *entry=config_environment(name,line,len);
        char *argv[]={"nc","--config-env",(char *)name,"--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--router-gateway6","fd00:32::1"};
        execute(argv,10,0); NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
        assert_environment_wiped(entry,name,len);
    }
}
static void config_env_missing_empty_and_invalid_value_are_private(void) {
    const char *name="NC_T029_CONFIG";
    char *argv[]={"nc","--config-env",(char *)name,"--check-config"};
    nc_test_linux_reset(); NC_ASSERT(!unsetenv(name));
    config_diagnostic(argv,4,NC_INVALID,"config_env","missing",NULL);
    const char *values[]={"","T029_PRIVATE_TEXT_MARKER","awg1:="};
    const char *reasons[]={"empty","prefix","base64_padding"};
    for (size_t i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset(); size_t len=strlen(values[i]); char *entry=config_environment(name,values[i],len);
        config_diagnostic(argv,4,NC_INVALID,"config_env",reasons[i],values[i]);
        assert_environment_wiped(entry,name,len);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
    }
    nc_test_linux_reset(); size_t len=NC_CONFIG_LINE_MAX+1u;
    char *large=malloc(len); NC_ASSERT(large); memset(large,'A',len);
    char *entry=config_environment(name,large,len); free(large);
    config_diagnostic(argv,4,NC_LIMIT,"config_env","line_limit","AAAA");
    assert_environment_wiped(entry,name,len);
}
static void config_env_name_and_source_are_strict_before_io(void) {
    const char *names[]={"","lower","1START","A-B","A=B","A B","A/B","\xc0"};
    for (size_t i=0;i<sizeof names/sizeof names[0];++i) {
        nc_test_linux_reset(); char *argv[]={"nc","--config-env",(char *)names[i],"--check-config"};
        config_diagnostic(argv,4,NC_INVALID,"config_env","name",NULL); NC_ASSERT(!nc_test_journal_count);
    }
    char name[66]; memset(name,'Z',sizeof name); name[65]=0;
    nc_test_linux_reset(); char *argv[]={"nc","--config-env",name,"--check-config"};
    config_diagnostic(argv,4,NC_INVALID,"config_env","name",NULL);
    name[64]=0; NC_ASSERT(!unsetenv(name));
    config_diagnostic(argv,4,NC_INVALID,"config_env","missing",NULL);
    name[0]='_'; name[1]='0'; name[2]=0; NC_ASSERT(!unsetenv(name));
    config_diagnostic(argv,4,NC_INVALID,"config_env","missing",NULL);
    char *missing[]={"nc","--config-env"};
    config_diagnostic(missing,2,NC_INVALID,"config_env","required",NULL);
    for (unsigned mode=0;mode<3;++mode) {
        nc_test_linux_reset();
        char *args[]={"nc",mode==0 ? "--config" : "--config-env","NC_T029_CONFIG",
            mode==1 ? "--config" : "--config-env","NC_T029_CONFIG","--check-config"};
        config_diagnostic(args,6,NC_INVALID,mode==1 ? "config" : "config_env","source_conflict",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();
    char *profile[]={"nc","--check-config","--profile","synthetic","--config-env","NC_T029_CONFIG"};
    config_diagnostic(profile,6,NC_INVALID,"argv","option",NULL); NC_ASSERT(!nc_test_journal_count);
}
static void config_line_file_and_stdin_allow_only_one_line_ending(void) {
    const char *line=nc_config_line_minimal_line; size_t len=strlen(line);
    uint8_t *input=malloc(len+3); NC_ASSERT(input); memcpy(input,line,len);
    const char *endings[]={"","\n","\r\n"};
    for (unsigned stdin_mode=0;stdin_mode<2;++stdin_mode) {
        for (unsigned ending=0;ending<3;++ending) {
            nc_test_linux_reset(); size_t suffix=strlen(endings[ending]); memcpy(input+len,endings[ending],suffix);
            nc_test_config_input((nc_span){input,len+suffix});
            char *argv[]={"nc","--config",stdin_mode ? "-" : "synthetic","--check-config",
                "--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
            execute(argv,8,0); NC_ASSERT(nc_test_calls("open")==!stdin_mode);
        }
        nc_test_linux_reset(); memcpy(input+len,"\n\n",2); nc_test_config_input((nc_span){input,len+2});
        char *argv[]={"nc","--config",stdin_mode ? "-" : "synthetic","--check-config"};
        config_diagnostic(argv,4,NC_INVALID,"config_line","base64_character",line);
    }
    free(input);
}
static void config_line_and_plaintext_keep_the_existing_parser_limits(void) {
    nc_test_linux_reset();
    uint8_t *text=malloc(NC_CONFIG_TEXT_MAX+1u); NC_ASSERT(text); memset(text,'#',NC_CONFIG_TEXT_MAX+1u);
    nc_test_config_input((nc_span){text,NC_CONFIG_TEXT_MAX+1u});
    char *argv[]={"nc","--config","synthetic","--check-config"};
    config_diagnostic(argv,4,NC_LIMIT,"file","limit",NULL); free(text);
    /* A valid CRC covers this literal hook. Decoding must still invoke the
     * original parser and reject it, without logging the decoded value. */
    static const char hook_line[]="awg1:QzE0v7gktMA2xMDIMt7D3987PtjVOcg1hAsAfAvfSg";
    nc_test_linux_reset(); nc_test_config_input((nc_span){(const uint8_t *)hook_line,sizeof hook_line-1});
    config_diagnostic_at(argv,4,NC_INVALID,"key",2,"unknown","T029_HOOK_SECRET");
}
static void check_connect_cli_rejects_invalid_before_config(void) {
    const char *bad[][6]={
        {"--check-connect","--check-connect"},
        {"--check-connect-timeout"}, {"--check-connect-timeout",""},
        {"--check-connect-timeout","0"}, {"--check-connect-timeout","121"},
        {"--check-connect-timeout","-1"}, {"--check-connect-timeout","+1"},
        {"--check-connect-timeout","1.0"}, {"--check-connect-timeout","1x"},
        {"--check-connect-timeout"," 1"}, {"--check-connect-timeout","1 "},
        {"--check-connect-timeout","4294967296"}, {"--check-connect-timeout=1"},
        {"--check-connect-timeout","1","--check-connect-timeout","1"},
        {"--check-connect-timeout","20","--check-connect-timeout","120"},
    };
    for (size_t i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[12]={"nc","--config","synthetic","--check-connect"};int n=4;
        for (size_t j=0;j<6 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();char *standalone[]={"nc","--config","synthetic","--check-connect-timeout","1"};
    config_diagnostic(standalone,5,NC_INVALID,"check_connect_timeout","check_connect_required",NULL);
    NC_ASSERT(!nc_test_journal_count);
    nc_test_linux_reset();char *missing[]={"nc","--check-connect"};
    config_diagnostic(missing,2,NC_INVALID,"config","required",NULL);NC_ASSERT(!nc_test_journal_count);
}
static void check_connect_cli_rejects_all_runtime_selectors_in_both_orders(void) {
    const char *options[][3]={
        {"--check-config"}, {"--route","10.10.31.1/32"},
        {"--router-gateway","172.31.32.1"}, {"--router-gateway6","fd00:32::1"},
        {"--router-egress-source","10.10.31.3/32"}, {"--drop-caps"},
        {"--tun-writer","inline"}, {"--tun-writers","1"}, {"--tun-writer-resume","1"},
        {"--tun-writer-overflow","inline"}, {"--tun-spill-depth","32"},
        {"--tun-offload","tcp"}, {"--tun-txqueuelen","64"},
        {"--tun-rps","1"}, {"--udp-rps","1"},
        {"--udp-sender","inline"}, {"--udp-gso","off"}, {"--udp-connect"},
        {"--udp-syscall","default"}, {"--clock-source","syscall"},
        {"--cpu-affinity","owner=0"}, {"--cpu-affinity","auto"},
        {"--cpu-affinity","auto-owner"}, {"--cpu-affinity","auto-owner-excl"}, {"--cpu-sender","0"},
        {"--cpu-affinity","auto-pack"}, {"--cpu-pin","owner=0"},
        {"--thread-nice","owner=0"},
        {"--thread-sched","writer=idle"},
        {"--udp-service-diag","full"}, {"--udp-flow-audit","10.10.31.1:5201"},
        {"--udp-rx-reader","inline"}, {"--udp-rx-layout","compact"},
        {"--udp-rx-budget","8"}, {"--udp-rx-extra","0"}, {"--loop-wait","poll"},
        {"--status-interval","0"}, {"--status-interval","60"},
#ifdef NC_MATCHED_WINDOW_DIAG
        {"--matched-window","203.0.113.11:51820,198.51.100.1,00112233445566778899aabbccddeeff"},
#endif
        {"--profile","synthetic"}, {"--version"}
    };
    for (size_t i=0;i<sizeof options/sizeof options[0];++i) for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();char *args[10]={"nc","--config","synthetic"};int n=3;
        if (!order) args[n++]="--check-connect";
        for (size_t j=0;j<3 && options[i][j];++j) args[n++]=(char *)options[i][j];
        if (order) args[n++]="--check-connect";
        execute(args,n,2);NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();char *profile[]={"nc","--profile","synthetic","--check-connect"};
    execute(profile,4,2);NC_ASSERT(!nc_test_journal_count);
}
static void assert_probe_timeout(char **args,int count,unsigned timeout) {
    char *out=NULL,*err=NULL;size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute(count,args,o,e)==3);fclose(o);fclose(e);
    NC_ASSERT(!elen && strstr(out,"check_connect result=fail reason=timeout attempts="));
    NC_ASSERT(olen && out[olen-1]=='\n' && strchr(out,'\n')==out+olen-1);
    unsigned attempts=0;NC_ASSERT(sscanf(out,"check_connect result=fail reason=timeout attempts=%u",&attempts)==1 && attempts);
    const char *private_values[]={"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "AwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "127.0.0.1", "203.0.113.11", "51820", "[Interface]", "awg1:"};
    for (size_t i=0;i<sizeof private_values/sizeof private_values[0];++i)
        NC_ASSERT(!strstr(out,private_values[i]) && !strstr(err,private_values[i]));
    nc_time now={0};NC_ASSERT(nc_clock_read(&now)==NC_OK);
    NC_ASSERT(now.mono_ms>=1000u+(uint64_t)timeout*1000u && now.mono_ms<=1002u+(uint64_t)timeout*1000u);
    NC_ASSERT(!nc_test_calls("open-tun") && !nc_test_calls("netlink") && !nc_test_open_fds() && !nc_test_owner_live());
    free(out);free(err);
}
static void check_connect_cli_accepts_default_and_timeout_bounds_without_routes(void) {
    const char *values[]={"1","20","120"};
    for (unsigned i=0;i<4;++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);nc_test_poll_script(100000,NULL);
        char *args[]={"nc","--config","synthetic","--check-connect","--check-connect-timeout",(char *)values[i%3]};
        assert_probe_timeout(args,i==3 ? 4 : 6,i==3 ? 20 : i==0 ? 1 : i==1 ? 20 : 120);
        NC_ASSERT(nc_test_calls("open")==1);
    }
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);nc_test_poll_script(100000,NULL);
    char *reordered[]={"nc","--check-connect-timeout","1","--check-connect","--config","-"};
    assert_probe_timeout(reordered,6,1);NC_ASSERT(!nc_test_calls("open"));
}
static void check_connect_cli_config_env_is_strict_and_secret_is_removed(void) {
    const char *name="NC_T030_CONFIG",*line=nc_config_line_minimal_line;size_t len=strlen(line);
    nc_test_linux_reset();nc_test_poll_script(100000,NULL);
    char *entry=config_environment(name,line,len);
    char *args[]={"nc","--config-env",(char *)name,"--check-connect","--check-connect-timeout","1"};
    assert_probe_timeout(args,6,1);NC_ASSERT(!nc_test_calls("open"));assert_environment_wiped(entry,name,len);
    nc_test_linux_reset();config_diagnostic(args,6,NC_INVALID,"config_env","missing",NULL);
    static const uint8_t hooks[]="[Interface]\nPostUp=T030_PRIVATE_HOOK\n";
    nc_test_linux_reset();nc_test_config_input((nc_span){hooks,sizeof hooks-1});
    char *invalid[]={"nc","--config","synthetic","--check-connect"};
    config_diagnostic_at(invalid,4,NC_INVALID,"key",2,"unknown","T030_PRIVATE_HOOK");
}
static void crypto_and_engine_failure_precede_linux_mutation(void) {
    char *argv[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
    nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31); nc_test_crypto_fault(NULL,NC_CRYPTO,1);
    execute(argv,7,2); nc_test_crypto_fault(NULL,NC_CRYPTO,0);
    nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31); nc_test_owner_fault(1);
    execute(argv,7,2); nc_test_owner_fault(0); NC_ASSERT(!nc_test_owner_live());
}
static void shutdown_mask_covers_startup_and_route_cleanup(void) {
    for (unsigned failure=0;failure<2;++failure) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31); nc_test_poll_script(0,NULL);
        if (failure) nc_test_ack_at(2,4);
        char *argv[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
        char *out=NULL,*err=NULL; size_t olen=0,elen=0;
        FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen); NC_ASSERT(o && e);
        NC_ASSERT(nc_cli_execute(7,argv,o,e)==(failure ? 2 : 0)); fclose(o); fclose(e); free(out); free(err);
        bool blocked=false,saw_io=false,restored=false; size_t last_close=0,last_restore=0;
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i];
            if (!strcmp(r->name,"sigprocmask")) { blocked=r->flags==3; if (!r->flags) { restored=true; last_restore=i; } }
            if (!strcmp(r->name,"socket") || !strcmp(r->name,"open-tun") || !strcmp(r->name,"netlink")) {
                NC_ASSERT(blocked); saw_io=true;
            }
            if (!strcmp(r->name,"close")) last_close=i;
        }
        NC_ASSERT(saw_io && restored && last_restore>last_close && !nc_test_open_fds());
    }
}
#define CAP_BIT(cap) (UINT64_C(1)<<(cap))
enum { TEST_NEW_CAP = 42, CAPS_LOG_CAPACITY = 32768 };
static const char caps_config_prefix[]=
    "[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
    "Address=10.10.31.3/32\nMTU=1280\n";
static const char caps_config_peer[]=
    "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
    "AllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.11:51820\n";
static const char caps_log_prefix[]="io_diag caps_dropped=1 caps_kept=";
static const nc_test_caps_state caps_initial={
    .effective=CAP_BIT(CAP_SETPCAP)|CAP_BIT(CAP_NET_ADMIN)|CAP_BIT(CAP_NET_BIND_SERVICE)|
        CAP_BIT(CAP_NET_RAW)|CAP_BIT(CAP_SYS_NICE)|CAP_BIT(TEST_NEW_CAP),
    .permitted=CAP_BIT(CAP_SETPCAP)|CAP_BIT(CAP_NET_ADMIN)|CAP_BIT(CAP_NET_BIND_SERVICE)|
        CAP_BIT(CAP_NET_RAW)|CAP_BIT(CAP_SYS_NICE)|CAP_BIT(TEST_NEW_CAP),
    .inheritable=CAP_BIT(CAP_NET_ADMIN)|CAP_BIT(CAP_NET_RAW)|CAP_BIT(TEST_NEW_CAP),
    .bounding=CAP_BIT(CAP_SETPCAP)|CAP_BIT(CAP_NET_ADMIN)|CAP_BIT(CAP_NET_BIND_SERVICE)|
        CAP_BIT(CAP_NET_RAW)|CAP_BIT(CAP_SYS_NICE)|CAP_BIT(TEST_NEW_CAP),
    .ambient=CAP_BIT(CAP_NET_ADMIN)|CAP_BIT(CAP_NET_RAW),
    .last=TEST_NEW_CAP,.dumpable=1
};
static void run_caps_cli(char **args,int count,int expected,char log[CAPS_LOG_CAPACITY]) {
    char *out=NULL;size_t out_len=0;
    int fd=memfd_create("nc-test-caps-log",MFD_CLOEXEC);
    FILE *capture=fd>=0 ? fdopen(fd,"w+") : NULL;
    FILE *output=open_memstream(&out,&out_len);
    int original=dup(STDERR_FILENO);
    NC_ASSERT(capture && output && original>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fd,STDERR_FILENO)==STDERR_FILENO);
    int result=nc_cli_execute(count,args,output,stderr);
    NC_ASSERT(!fflush(stderr) && dup2(original,STDERR_FILENO)==STDERR_FILENO && !close(original));
    rewind(capture);
    size_t length=fread(log,1,CAPS_LOG_CAPACITY-1,capture);
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture) && !fclose(output));
    log[length]=0;
    NC_ASSERT(result==expected && !out_len && !nc_test_open_fds() && !nc_test_owner_live());
    free(out);
}
static void caps_input(char config[512],unsigned port) {
    int n=snprintf(config,512,"%sListenPort=%u\n%s",caps_config_prefix,port,caps_config_peer);
    NC_ASSERT(n>0 && n<512);
    nc_test_config_input((nc_span){(const uint8_t *)config,(size_t)n});
}
static size_t caps_call(size_t index,const char *name,int operation,unsigned arg,unsigned subarg) {
    for (;index<nc_test_journal_count;++index) {
        const nc_test_call *r=&nc_test_journal[index];
        if (strcmp(r->name,"prctl") && strcmp(r->name,"capget") && strcmp(r->name,"capset")) continue;
        NC_ASSERT(!strcmp(r->name,name));
        if (!strcmp(name,"prctl")) NC_ASSERT(r->arg==operation && r->oif==arg && r->flags==subarg);
        return index+1;
    }
    NC_ASSERT(false);
    return 0;
}
static void drop_caps_filters_all_sets_before_poll(void) {
    const uint64_t admin=CAP_BIT(CAP_NET_ADMIN), bind=CAP_BIT(CAP_NET_BIND_SERVICE), nice=CAP_BIT(CAP_SYS_NICE);
    nc_test_linux_reset();
    nc_test_caps_state initial=caps_initial;
    /* Required but initially non-effective. The flag cannot activate it. */
    initial.effective&=~bind;
    nc_test_caps_config(initial,false);
    char config[512],log[CAPS_LOG_CAPACITY];caps_input(config,53);
    char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--thread-nice","owner=-1","--drop-caps"};
    run_caps_cli(args,sizeof args/sizeof *args,0,log);
    const char *row=strstr(log,caps_log_prefix);
    const char expected[]="io_diag caps_dropped=1 caps_kept=net_admin,net_bind_service,sys_nice\n";
    NC_ASSERT(row && !strncmp(row,expected,sizeof expected-1) && !strstr(row+1,caps_log_prefix));
    nc_test_caps_state after=nc_test_caps_snapshot();
    NC_ASSERT(after.effective==(admin|nice) && after.permitted==(admin|bind|nice) &&
        after.inheritable==admin && after.bounding==after.permitted && !after.ambient &&
        after.no_new_privs && !after.dumpable);
    size_t index=caps_call(0,"capget",0,0,0),first=index-1;
    for (unsigned cap=0;cap<=TEST_NEW_CAP+1;++cap) {
        index=caps_call(index,"prctl",PR_CAPBSET_READ,cap,0);
        if ((initial.bounding&~after.bounding)&CAP_BIT(cap))
            index=caps_call(index,"prctl",PR_CAPBSET_DROP,cap,0);
    }
    index=caps_call(index,"capset",0,0,0);
    index=caps_call(index,"prctl",PR_SET_NO_NEW_PRIVS,1,0);
    index=caps_call(index,"prctl",PR_SET_DUMPABLE,0,0);
    index=caps_call(index,"prctl",PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0);
    bool setup=false,ready=false;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"netlink") && r->arg==RTM_NEWROUTE) {NC_ASSERT(i<first);setup=true;}
        if (!strcmp(r->name,"signalfd")) {NC_ASSERT(i>=index);ready=true;}
        if (i>=index) NC_ASSERT(strcmp(r->name,"prctl") && strcmp(r->name,"capset"));
    }
    NC_ASSERT(setup && ready);
}
static void drop_caps_accounts_for_direct_tx_restart_priority(void) {
    for (unsigned mode=0;mode<3;++mode) {
        nc_test_linux_reset();nc_test_caps_config(caps_initial,false);
        char config[512],log[CAPS_LOG_CAPACITY];caps_input(config,0);
        char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--drop-caps","--thread-nice",mode==1 ? "owner=0" : "owner=5",
            "--tx-encrypt-workers","1"};
        run_caps_cli(args,mode==2 ? 10 : 12,0,log);
        /* Restoring 0 from an inherited 5 requires a priority raise. */
        NC_ASSERT(!!(nc_test_caps_snapshot().effective&CAP_BIT(CAP_SYS_NICE))==(mode==0));
    }
}
static void drop_caps_respects_initial_caps_and_port_threshold(void) {
    static const struct { unsigned port; const char *threshold; bool keep_bind; } cases[]={
        {0,"1024\n",false},{53,"0\n",false},{1024,"1024\n",false},
        {2048,"4096\n",true},{51821,NULL,true}
    };
    char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--drop-caps"};
    for (size_t i=0;i<sizeof cases/sizeof *cases;++i) {
        nc_test_linux_reset();nc_test_caps_config(caps_initial,false);
        nc_test_forwarding("ip_unprivileged_port_start",cases[i].threshold);
        char config[512],log[CAPS_LOG_CAPACITY];caps_input(config,cases[i].port);
        run_caps_cli(args,sizeof args/sizeof *args,0,log);
        uint64_t expected=CAP_BIT(CAP_NET_ADMIN)|(cases[i].keep_bind ? CAP_BIT(CAP_NET_BIND_SERVICE) : 0);
        NC_ASSERT(nc_test_caps_snapshot().effective==expected);
    }
    for (unsigned mode=0;mode<3;++mode) {
        nc_test_linux_reset();
        /* Preserve an already-allowed B bit without using CAP_SETPCAP,
         * and never promote it to the credential sets. */
        nc_test_caps_state initial={.last=CAP_AUDIT_READ,.dumpable=1};
        if (mode<2) initial.bounding=CAP_BIT(CAP_NET_ADMIN);
        if (mode==0) {
            initial.effective=initial.permitted=CAP_BIT(CAP_SETPCAP);
            initial.bounding|=initial.effective;
        }
        nc_test_caps_config(initial,false);
        char config[512],log[CAPS_LOG_CAPACITY];caps_input(config,53);
        run_caps_cli(args,sizeof args/sizeof *args,0,log);
        NC_ASSERT(strstr(log,"io_diag caps_dropped=1 caps_kept=none\n"));
        nc_test_caps_state after=nc_test_caps_snapshot();
        NC_ASSERT(!after.effective && !after.permitted && !after.inheritable &&
            after.bounding==(initial.bounding&CAP_BIT(CAP_NET_ADMIN)) &&
            !after.ambient && after.no_new_privs && !after.dumpable && nc_test_calls("capset")==1);
    }
}
static void drop_caps_aborts_on_every_step_failure(void) {
    const struct { const char *step;int error;unsigned call; } faults[]={
        {"capget",EIO,1},{"capbset_read",EIO,1},{"capbset_read",EINVAL,1},
        {"capbset_read",EINVAL,CAP_AUDIT_READ+1},{"capbset_drop",EIO,1},
        {"capbset_drop",EIO,2},{"capbset_drop",EPERM,0},{"capset",EIO,1},
        {"no_new_privs",EIO,1},{"dumpable",EIO,1},{"ambient_clear",EIO,1}
    };
    char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--drop-caps"};
    for (size_t i=0;i<sizeof faults/sizeof *faults;++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        nc_test_caps_state initial=caps_initial;
        if (faults[i].call) nc_test_syscall_fail(faults[i].step,faults[i].error,faults[i].call);
        else initial.effective&=~CAP_BIT(CAP_SETPCAP);
        nc_test_caps_config(initial,true);
        char log[CAPS_LOG_CAPACITY],diagnostic[160];
        run_caps_cli(args,sizeof args/sizeof *args,2,log);
        int length=snprintf(diagnostic,sizeof diagnostic,"error field=drop_caps line=0 code=%d reason=%s errno=%d\n",
            (int)NC_SYS,faults[i].step,faults[i].error);
        NC_ASSERT(length>0 && (size_t)length<sizeof diagnostic && strstr(log,diagnostic) &&
            !strstr(log,caps_log_prefix) && !strstr(log,"route_cleanup") && !nc_test_calls("signalfd"));
        size_t deleted=0;
        for (size_t j=0;j<nc_test_journal_count;++j)
            deleted+=!strcmp(nc_test_journal[j].name,"netlink") && nc_test_journal[j].arg==RTM_DELROUTE;
        NC_ASSERT(deleted>0 && !nc_test_calls("poll"));
    }
}
static void drop_caps_preserves_udp_rebind_and_egress_cleanup(void) {
    nc_test_linux_reset();nc_test_caps_config(caps_initial,true);
    nc_test_rcvbuf_limits(360448,2097152,0);nc_test_poll_script(2,NULL);
    nc_test_syscall_fail("sendto",EBADF,1);
    uint8_t ip[24];nc_test_ip4(ip,true);nc_test_tun_rx((nc_span){ip,sizeof ip});
    char config[512],log[CAPS_LOG_CAPACITY];caps_input(config,0);
    char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--router-egress-source","10.10.31.3/32","--drop-caps"};
    run_caps_cli(args,sizeof args/sizeof *args,0,log);
    NC_ASSERT(strstr(log,"io_diag caps_dropped=1 caps_kept=net_admin\n") &&
        strstr(log,"io_diag udp_rcvbuf_ok=1 udp_rcvbuf=2097152 ") &&
        !strstr(log,"field=UDP_RCVBUF") && !strstr(log,"field=UDP_rebind") && !strstr(log,"_cleanup"));
    unsigned deleted=0,rules=0,force_after=0,force_before=0;bool hardened=false;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"prctl") && r->arg==PR_CAP_AMBIENT) hardened=true;
        if (!strcmp(r->name,"setsockopt") && r->arg==SO_RCVBUFFORCE && r->flags==SOL_SOCKET) {
            if (hardened) ++force_after;
            else ++force_before;
        }
        if (!strcmp(r->name,"netlink") && (r->arg==RTM_DELROUTE || r->arg==RTM_DELRULE)) {
            NC_ASSERT(hardened);
            if (r->arg==RTM_DELROUTE) ++deleted;
            else ++rules;
        }
    }
    /* The standard rule layout owns both lookup and guard rules, plus
     * the two main-table host routes and the private-table default. */
    NC_ASSERT(force_before==1 && force_after==1 && deleted==3 && rules==2);
}
static void drop_caps_is_opt_in_and_preserves_the_legacy_journal(void) {
    char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--drop-caps"};
    char legacy[CAPS_LOG_CAPACITY],hardened[CAPS_LOG_CAPACITY];
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
    nc_test_caps_config(caps_initial,false);
    run_caps_cli(args,sizeof args/sizeof *args-1,0,legacy);
    NC_ASSERT(!nc_test_calls("capget") && !nc_test_calls("capset") && !nc_test_calls("prctl") &&
        !strstr(legacy,caps_log_prefix));
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
    nc_test_caps_config(caps_initial,false);
    run_caps_cli(args,sizeof args/sizeof *args,0,hardened);
    char *row=strstr(hardened,caps_log_prefix);
    NC_ASSERT(row && (row==hardened || row[-1]=='\n'));
    char *end=strchr(row,'\n'); NC_ASSERT(end && !strstr(end,caps_log_prefix));
    memmove(row,end+1,strlen(end+1)+1);
    NC_ASSERT(!strcmp(legacy,hardened));
}
static const char caps_second[]="[Interface]\nPrivateKey=EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.32.3/32\nMTU=1280\nListenPort=53\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.11:51820\n";
static void drop_caps_covers_the_whole_tunnel_group(void) {
    char *args[]={"nc","--config","synthetic","--config","synthetic-second",
        "--route","10.10.31.1/32","--router-gateway","172.31.32.1","--drop-caps"};
    for (unsigned failure=0;failure<2;++failure) {
        nc_test_linux_reset();nc_test_caps_config(caps_initial,true);
        char config[512],log[CAPS_LOG_CAPACITY];caps_input(config,0);
        nc_test_second_config_input((nc_span){(const uint8_t *)caps_second,sizeof caps_second-1});
        if (failure) nc_test_syscall_fail("capset",EPERM,1);
        run_caps_cli(args,sizeof args/sizeof *args,failure ? 2 : 0,log);
        NC_ASSERT(nc_test_calls("capget")==1 && nc_test_calls("capset")==1 && !nc_test_parser_live());
        size_t capget=caps_call(0,"capget",0,0,0)-1;
        size_t created=0,deleted=0;bool bound_second=false,hardened=false,ready=false;
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i];
            if (!strcmp(r->name,"bind") && r->arg==53) {NC_ASSERT(i<capget);bound_second=true;}
            if (!strcmp(r->name,"prctl") && r->arg==PR_CAP_AMBIENT) hardened=true;
            if (!strcmp(r->name,"signalfd")) {NC_ASSERT(hardened);ready=true;}
            if (strcmp(r->name,"netlink")) continue;
            if (r->arg==RTM_NEWROUTE) {NC_ASSERT(i<capget);++created;}
            if (r->arg==RTM_DELROUTE) {NC_ASSERT(i>capget);++deleted;}
        }
        NC_ASSERT(bound_second && created==3 && deleted==created);
        if (failure) {
            NC_ASSERT(strstr(log,"error field=drop_caps ") && strstr(log,"reason=capset ") &&
                !strstr(log,caps_log_prefix) && !ready);
        } else {
            NC_ASSERT(ready && strstr(log,"io_diag caps_dropped=1 caps_kept=net_admin,net_bind_service\n") &&
                nc_test_caps_snapshot().effective==(CAP_BIT(CAP_NET_ADMIN)|CAP_BIT(CAP_NET_BIND_SERVICE)));
        }
    }
}
/* A late failure consumes the descriptor on Linux. Do not retry close, lose
 * the failure after a clean SIGTERM, or skip the remaining group cleanup. */
static void shutdown_close_error_reaches_cli_after_signal(void) {
    char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1",
        "--config","synthetic-second"};
    const char *faults[]={"signal-close","netlink-close","tun-close","udp-close","udp-close"};
    const char *fields[]={"signal_close","netlink_close","TUN_close","UDP_close","UDP_close"};
    for (unsigned count=1;count<=2;++count) for (unsigned i=0;i<3+count;++i) {
        nc_test_linux_reset();
        char config[512],log[CAPS_LOG_CAPACITY];caps_input(config,0);
        if (count==2) nc_test_second_config_input((nc_span){(const uint8_t *)caps_second,sizeof caps_second-1});
        nc_test_syscall_fail(faults[i],EIO,i==4 ? 2 : 1);
        run_caps_cli(args,count==1 ? 7 : 9,1,log);
        NC_ASSERT(nc_test_calls("signalfd")==1 && !nc_test_parser_live());
        NC_ASSERT(strstr(log,fields[i]) && !strstr(log,"error field=LinuxIO "));
        NC_ASSERT((strstr(log,"error field=loop ")!=NULL)==(i==0));
        unsigned created=0,deleted=0;
        for (size_t n=0;n<nc_test_journal_count;++n) {
            const nc_test_call *r=&nc_test_journal[n];
            if (strcmp(r->name,"netlink")) continue;
            created+=r->arg==RTM_NEWROUTE;
            deleted+=r->arg==RTM_DELROUTE;
        }
        NC_ASSERT(created==count+1 && deleted==created);
    }
}
static void loop_startup_clock_error_has_cli_diagnostic(void) {
    nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
    /* Main reads both clocks first; fail the loop's first monotonic read. */
    nc_test_syscall_fail("clock_gettime",EIO,3);
    char *argv[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
    char *out=NULL,*err=NULL; size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen); NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute(7,argv,o,e)==1); fclose(o); fclose(e);
    NC_ASSERT(strstr(err,"error field=loop line=0 code=") && strstr(err,"reason=runtime"));
    NC_ASSERT(!nc_test_open_fds()); free(out); free(err);
}
/* Rejecting a supported selector, accepting duplicates, or reading the config
 * before validating all selectors breaks these user-facing guarantees. */
static void udp_observation_cli_validates_before_config_io(void) {
    for (unsigned mode=0;mode<2;++mode) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--udp-service-diag",mode ? "off" : "full",
            "--udp-flow-audit","10.10.31.1:5201"};
        execute(args,12,0);
    }
    const char *bad[][4]={
        {"--udp-service-diag",NULL,NULL,NULL}, {"--udp-service-diag","bad",NULL,NULL},
        {"--udp-service-diag","off","--udp-service-diag","full"},
        {"--udp-flow-audit",NULL,NULL,NULL}, {"--udp-flow-audit","::1:5201",NULL,NULL},
        {"--udp-flow-audit","10.10.31.1:0",NULL,NULL}, {"--udp-flow-audit","10.10.31.1:65536",NULL,NULL},
        {"--udp-flow-audit","10.10.31.1:+5",NULL,NULL}, {"--udp-flow-audit","10.10.31.1:5x",NULL,NULL},
        {"--udp-flow-audit","10.10.31.1:5201","--udp-flow-audit","10.10.31.1:5202"}
    };
    for (size_t i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset(); char *args[8]={"nc","--config","synthetic"}; int n=3;
        for (unsigned j=0;j<4 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2); NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
    }
}
/* Rejecting a documented budget or admitting a typo/duplicate changes the
 * runtime policy before Linux startup, so parse every selector before I/O. */
static void udp_rx_budget_cli_accepts_exact_modes_and_rejects_invalid(void) {
    const char *modes[]={"adaptive","8","16","32"};
    for (unsigned i=0;i<4;++i) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--udp-rx-budget",(char *)modes[i]};
        execute(args,10,0);
    }
    const char *bad[][4]={
        {NULL}, {"0"}, {"1"}, {"7"}, {"9"}, {"64"}, {"+8"}, {"08"}, {"8x"}, {"ADAPTIVE"}, {""},
        {"adaptive","--udp-rx-budget","8"}, {"16","--udp-rx-budget","16"}
    };
    for (size_t i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset(); char *args[8]={"nc","--config","synthetic","--udp-rx-budget"}; int n=4;
        for (unsigned j=0;j<4 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2); NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
    }
}
/* A supported layout must reach config validation; typos and duplicate
 * selectors must fail before the config is opened or Linux I/O begins. */
static void udp_rx_layout_cli_accepts_exact_modes_and_rejects_invalid(void) {
    const char *modes[]={"compact","split2k"};
    for (unsigned i=0;i<2;++i) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--udp-rx-layout",(char *)modes[i],"--udp-rx-budget","adaptive"};
        execute(args,12,0);
    }
    const char *bad[][4]={
        {NULL}, {""}, {"split"}, {"split2K"}, {"COMPACT"}, {"2048"},
        {"compact","--udp-rx-layout","split2k"}, {"split2k","--udp-rx-layout","split2k"}
    };
    for (size_t i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset(); char *args[8]={"nc","--config","synthetic","--udp-rx-layout"}; int n=4;
        for (unsigned j=0;j<4 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2); NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
    }
}
/* Reader selection is validated without creating Linux resources; an exact
 * supported mode must not be rejected or interpreted as another option. */
static void udp_rx_reader_cli_accepts_exact_modes_and_rejects_invalid(void) {
    const char *modes[]={"inline","thread"};
    for (unsigned i=0;i<2;++i) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--udp-rx-reader",(char *)modes[i],
            "--udp-rx-layout","split2k","--udp-rx-budget","adaptive"};
        execute(args,14,0);
    }
    const char *bad[][4]={
        {NULL}, {""}, {"worker"}, {"threads"}, {"INLINE"}, {"Thread"},
        {"inline","--udp-rx-reader","thread"}, {"thread","--udp-rx-reader","thread"}
    };
    for (size_t i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset(); char *args[8]={"nc","--config","synthetic","--udp-rx-reader"}; int n=4;
        for (unsigned j=0;j<4 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2); NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
    }
}
static void udp_rx_reader_cli_accepts_cheap_sender_writer_queues_and_pins(void) {
    for (unsigned cheap=0;cheap<2;++cheap) for (unsigned sender=0;sender<2;++sender)
        for (unsigned writers=0;writers<=2;++writers) for (unsigned queues=0;queues<2;++queues)
            for (unsigned order=0;order<2;++order) {
        if (!writers && queues) continue;
        nc_test_linux_reset();
        char *args[72]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--udp-connect","--cpu-pin","owner=3"};int n=11;
        if (!order) {args[n++]="--udp-rx-reader";args[n++]="thread";}
        args[n++]="--cpu-pin";args[n++]=order ? "rx=2" : "rx=1";
        args[n++]="--udp-syscall";args[n++]=cheap ? "cheap" : "default";
        args[n++]="--udp-service-diag";args[n++]="off";
#if defined(__arm__) || defined(__aarch64__)
        args[n++]="--clock-source";args[n++]="counter";
#endif
        if (sender) {
            args[n++]="--udp-sender";args[n++]="thread";
            args[n++]="--udp-gso";args[n++]="on";
            args[n++]="--cpu-pin";args[n++]="sender=0";
        }
        if (writers) {
            args[n++]="--tun-writer";args[n++]="thread";
            args[n++]="--cpu-pin";args[n++]="writer=0";
            if (writers==2) {
                args[n++]="--tun-writers";args[n++]="2";
                args[n++]="--cpu-pin";args[n++]="writer2=2";
            }
            if (queues) {
                args[n++]="--tun-writer-resume";args[n++]="8";
                args[n++]="--tun-writer-overflow";args[n++]="inline";
                args[n++]="--tun-writer-idle-inline";args[n++]="1500";
                args[n++]="--tun-writer-path";args[n++]="packet";
            }
        }
        if (order) {args[n++]="--udp-rx-reader";args[n++]="thread";}
        bool accepted=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        accepted=!writers && !sender;
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        accepted=writers!=2;
#endif
        nc_netplan p={0};char *message=NULL;size_t len=0;FILE *err=open_memstream(&message,&len);NC_ASSERT(err);
        NC_ASSERT(nc_test_cli_plan(n,args,err,&p)==(accepted ? 0 : 2));
        NC_ASSERT(!fclose(err) && !nc_test_journal_count);
        if (accepted) {
            NC_ASSERT(!len && p.udp_rx_reader==NC_UDP_RX_THREAD && p.udp_syscall_cheap==(cheap!=0));
            NC_ASSERT(p.udp_connect && p.cpu_affinity && p.cpu_owner==3 && p.cpu_rx_set && p.cpu_rx==(order ? 2u : 1u));
            NC_ASSERT(p.udp_sender_mode==(sender ? NC_UDP_SENDER_THREAD : NC_UDP_SENDER_INLINE));
            NC_ASSERT(p.udp_gso==(sender!=0) && p.tun_writer_mode==(writers ? NC_TUN_WRITER_THREAD : NC_TUN_WRITER_INLINE));
            if (queues) NC_ASSERT(p.tun_writer_path==NC_TUN_WRITER_PATH_PACKET && p.tun_writer_resume==8 &&
                p.tun_writer_idle_inline==1500 && p.tun_writer_overflow==NC_TUN_OVERFLOW_INLINE);
            nc_settings settings;nc_test_settings(&settings);NC_ASSERT(nc_netplan_validate(&settings,&p)==NC_OK);
        }
        free(message);nc_test_config_input(nc_test_ini_awg31);execute(args,n,accepted ? 0 : 2);
        NC_ASSERT(nc_test_calls("open")== (accepted ? 1u : 0u) && !nc_test_affinity_snapshot(NULL,0));
    }
}
static void tun_writer_cli_accepts_exact_modes_and_rejects_invalid(void) {
    const char *good[][7]={
        {NULL},{"--tun-writer","inline"},{"--tun-writer","thread"},{"--tun-writer","udp-thread"},
        {"--tun-writer","udp-hybrid"}, {"--tun-writer","udp-hybrid","--udp-rx-reader","inline"},
        {"--tun-writer","udp-adaptive"}, {"--tun-writer","udp-adaptive","--udp-rx-reader","inline"},
        {"--tun-writer","thread","--udp-rx-reader","inline"},
        {"--tun-writer","udp-thread","--udp-rx-reader","inline"},
        {"--tun-writer","inline","--udp-rx-reader","thread"},
        {"--tun-writer","inline","--udp-flow-audit","10.22.33.44:5060"},
        {"--udp-rx-reader","thread","--udp-flow-audit","10.22.33.44:5060","--tun-writer","inline"}
    };
    for (size_t i=0;i<sizeof good/sizeof good[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[16]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        for (unsigned j=0;j<7 && good[i][j];++j) args[n++]=(char *)good[i][j];
        execute(args,n,0);NC_ASSERT(nc_test_calls("open")==1 && nc_test_calls("read")>=1);
    }
    const char *bad[][5]={
        {"--tun-writer"},{"--tun-writer",""},{"--tun-writer","INLINE"},{"--tun-writer","Thread"},
        {"--tun-writer","worker"},{"--tun-writer"," thread"},{"--tun-writer=thread"},
        {"--tun-writer","inline","--tun-writer","inline"},
        {"--tun-writer","thread","--tun-writer","thread"},
        {"--tun-writer","inline","--tun-writer","thread"},
        {"--tun-writer","thread","--tun-writer","inline"},
        {"--tun-writer","udp-thread","--tun-writer","udp-thread"},
        {"--tun-writer","inline","--tun-writer","udp-thread"},
        {"--tun-writer","udp-thread","--tun-writer","thread"},
        {"--tun-writer=udp-thread"},{"--tun-writer","UDP-THREAD"},
        {"--tun-writer","thread","--udp-flow-audit","10.22.33.44:5060"},
        {"--udp-flow-audit","10.22.33.44:5060","--tun-writer","thread"},
        {"--tun-writer","udp-thread","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--tun-writer","udp-thread"},
        {"--tun-writer","udp-thread","--udp-flow-audit","10.22.33.44:5060"},
        {"--udp-flow-audit","10.22.33.44:5060","--tun-writer","udp-thread"},
        {"--tun-writer","udp-hybrid","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-hybrid","--udp-flow-audit","10.22.33.44:5060"},
        {"--udp-flow-audit","10.22.33.44:5060","--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-hybrid","--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-thread","--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-hybrid","--tun-writer","inline"},
        {"--tun-writer","UDP-HYBRID"},{"--tun-writer","udp-hybrid "},{"--tun-writer=udp-hybrid"},
        {"--tun-writer","udp-adaptive","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--tun-writer","udp-adaptive"},
        {"--tun-writer","udp-adaptive","--udp-flow-audit","10.22.33.44:5060"},
        {"--udp-flow-audit","10.22.33.44:5060","--tun-writer","udp-adaptive"},
        {"--tun-writer","udp-adaptive","--tun-writer","udp-adaptive"},
        {"--tun-writer","udp-hybrid","--tun-writer","udp-adaptive"},
        {"--tun-writer","udp-adaptive","--tun-writer","inline"},
        {"--tun-writer","UDP-ADAPTIVE"},{"--tun-writer","udp-adaptive "},{"--tun-writer=udp-adaptive"}
    };
    for (size_t i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[10]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<5 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
    }
}
/* Explicit UDP writer selectors must reach normal configuration validation;
 * the parent CLI rejects it as an unknown mode before reading configuration. */
static void udp_tun_writer_cli_reaches_config_validation(void) {
    const char *modes[]={"udp-thread","udp-hybrid","udp-adaptive"};
    for (unsigned i=0;i<sizeof modes/sizeof modes[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--tun-writer",(char *)modes[i],
            "--udp-rx-reader","inline","--udp-rx-budget","8","--udp-rx-layout","split2k"};
        execute(args,16,0);
        NC_ASSERT(nc_test_calls("open")==1 && nc_test_calls("read")>=1);
    }
}
static void tun_offload_cli_accepts_tcp_in_either_selector_order(void) {
    const char *modes[]={"udp-thread","udp-adaptive"};
    for (unsigned mode=0;mode<2;++mode) for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1",
            order ? "--tun-offload" : "--tun-writer",order ? "tcp" : (char *)modes[mode],
            order ? "--tun-writer" : "--tun-offload",order ? (char *)modes[mode] : "tcp"};
        execute(args,sizeof args/sizeof *args,0);
        NC_ASSERT(nc_test_calls("open")==1 && nc_test_calls("read")>=1);
    }
}
static void tun_txqueuelen_cli_accepts_decimal_bounds_without_network_io(void) {
    static const char second[]="[Interface]\nPrivateKey=EA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress=10.10.32.3/32\nMTU=1280\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.12:51820\n";
    const char *values[]={"64","65","1024","16383","16384","00064"};
    for (unsigned i=0;i<sizeof values/sizeof values[0];++i) for (unsigned profile=0;profile<2;++profile) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[18]={"nc","--check-config",profile ? "--profile" : "--config","synthetic",
            "--route","10.10.31.1/32","--router-gateway","172.31.32.1",
            "--tun-txqueuelen",(char *)values[i]};int n=10;
        if (profile) {
            nc_test_second_config_input((nc_span){(const uint8_t *)second,sizeof second-1});
            args[n++]="--profile";args[n++]="synthetic-second";
            args[n++]="--route";args[n++]="10.10.32.1/32";
            args[n++]="--router-gateway";args[n++]="172.31.32.1";
            args[n++]="--tun-txqueuelen";args[n++]=(char *)values[i];
        }
        execute(args,n,0);
        NC_ASSERT(nc_test_calls("open")==1+profile && nc_test_calls("read")>=1+profile && !nc_test_calls("ioctl"));
    }
}
static void tun_txqueuelen_cli_rejects_invalid_values_before_config(void) {
    const char *bad[]={"","0","63","16385","4294967296","99999999999999999999999999999999",
        "-64","+64","64x","0x40","64.0"," 64","64 ","64\n"};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0]+2;++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--tun-txqueuelen",NULL,"--tun-txqueuelen","1024"};
        int n=5;
        if (i<sizeof bad/sizeof bad[0]) args[4]=(char *)bad[i];
        else if (i==sizeof bad/sizeof bad[0]) n=4;
        else { args[4]="64"; n=7; }
        char *out=NULL,*err=NULL;size_t olen=0,elen=0;
        FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
        NC_ASSERT(nc_cli_execute(n,args,o,e)==2);fclose(o);fclose(e);
        NC_ASSERT(strstr(err,"field=tun_txqueuelen") && strstr(err,"reason="));
        NC_ASSERT(!nc_test_journal_count && !nc_test_open_fds());
        free(out);free(err);
    }
    nc_test_linux_reset();char *equals[]={"nc","--config","synthetic","--tun-txqueuelen=64"};
    execute(equals,sizeof equals/sizeof *equals,2);NC_ASSERT(!nc_test_journal_count);
}
static void rps_cli_accepts_hex_masks_without_network_io(void) {
    const char *flags[]={"--tun-rps","--udp-rps"};
    const char *values[]={"1","2","a","f","A","F","00000001","80000000","ffffffff","ABCDEF01"};
    for (unsigned f=0;f<2;++f) for (unsigned i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1",(char *)flags[f],(char *)values[i]};
        execute(args,sizeof args/sizeof *args,0);
        NC_ASSERT(nc_test_calls("open")==1 && nc_test_calls("read")>=1 && !nc_test_calls("ioctl"));
    }
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
    char *both[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--tun-rps","2","--udp-rps","a"};
    execute(both,sizeof both/sizeof *both,0);
    NC_ASSERT(nc_test_calls("open")==1 && nc_test_calls("read")>=1 && !nc_test_calls("ioctl"));
}
static void rps_cli_passes_both_masks_to_startup_and_final_diagnostics(void) {
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);nc_test_poll_script(0,NULL);
    const char *interfaces[]={".","..","lo","ncawg0","veth-rps0"};
    nc_test_net_interfaces(interfaces,sizeof interfaces/sizeof *interfaces);
    char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--tun-rps","2","--udp-rps","a"};
    FILE *capture=tmpfile(),*out=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");
    NC_ASSERT(capture && out && saved);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_cli_execute(sizeof args/sizeof *args,args,out,capture);
    NC_ASSERT(fflush(stderr)==0 && fflush(capture)==0 && dup2(fileno(saved),STDERR_FILENO)>=0 && fclose(saved)==0);
    char log[65536];rewind(capture);size_t n=fread(log,1,sizeof log-1,capture);log[n]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && fclose(capture)==0 && fclose(out)==0 && result==0);
    unsigned opens[2]={0},writes[2]={0};
    const char *paths[]={"/sys/class/net/ncawg0/queues/rx-0/rps_cpus",
        "/sys/class/net/veth-rps0/queues/rx-0/rps_cpus"};
    const char *masks[]={"2\n","a\n"};
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *call=&nc_test_journal[i];
        if (!strcmp(call->name,"rps-open")) {
            NC_ASSERT(call->arg>=0 && call->arg<2);unsigned index=(unsigned)call->arg;
            ++opens[index];NC_ASSERT(!strcmp((const char *)call->data,paths[index]));
        } else if (!strcmp(call->name,"rps-write")) {
            NC_ASSERT(call->arg>=0 && call->arg<2);unsigned index=(unsigned)call->arg;
            ++writes[index];NC_ASSERT(call->len==2 && !memcmp(call->data,masks[index],2));
        }
    }
    NC_ASSERT(opens[0]==2 && opens[1]==2 && writes[0]==1 && writes[1]==1);
    const char *diag=strstr(log,"io_diag affinity_writer2_cpu=");NC_ASSERT(diag); /* second summary row */
    const char *reported=strstr(diag," tun_rps_mask=2 udp_rps_mask=a ");
    NC_ASSERT(reported && reported<strchr(diag,'\n'));
    NC_ASSERT(!strstr(log,"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    NC_ASSERT(!nc_test_open_fds() && !nc_test_open_dirs());
}
static void rps_cli_rejects_invalid_masks_before_config(void) {
    const char *flags[]={"--tun-rps","--udp-rps"};
    const char *fields[]={"field=tun_rps","field=udp_rps"};
    const char *bad[]={"","0","00000000","000000001","100000000","fffffffff","0x2","0X2",
        "-2","+2","2g","g","a,b","a_b"," a","a ","a\n","1.0","\xff",
        "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="};
    for (unsigned f=0;f<2;++f) for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic",(char *)flags[f],(char *)bad[i]};
        char *out=NULL,*err=NULL;size_t olen=0,elen=0;
        FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
        NC_ASSERT(nc_cli_execute(sizeof args/sizeof *args,args,o,e)==2);fclose(o);fclose(e);
        NC_ASSERT(strstr(err,fields[f]) && strstr(err,"reason=range"));
        NC_ASSERT(!strstr(err,"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        NC_ASSERT(!nc_test_journal_count && !nc_test_open_fds());free(out);free(err);
    }
}
static void rps_cli_rejects_missing_masks_and_duplicate_flags(void) {
    const char *flags[]={"--tun-rps","--udp-rps"};
    const char *fields[]={"field=tun_rps","field=udp_rps"};
    for (unsigned f=0;f<2;++f) for (unsigned duplicate=0;duplicate<3;++duplicate) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic",(char *)flags[f],"1",(char *)flags[f],"2"};
        char *out=NULL,*err=NULL;size_t olen=0,elen=0;
        FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
        int count=duplicate ? (duplicate==1 ? 7 : 6) : 4;
        NC_ASSERT(nc_cli_execute(count,args,o,e)==2);fclose(o);fclose(e);
        NC_ASSERT(strstr(err,fields[f]) && strstr(err,duplicate ? "reason=duplicate" : "reason=required"));
        NC_ASSERT(!nc_test_journal_count && !nc_test_open_fds());free(out);free(err);
    }
    nc_test_linux_reset();char *equals[]={"nc","--config","synthetic","--tun-rps=2"};
    execute(equals,sizeof equals/sizeof *equals,2);NC_ASSERT(!nc_test_journal_count);
    nc_test_linux_reset();equals[3]="--udp-rps=a";
    execute(equals,sizeof equals/sizeof *equals,2);NC_ASSERT(!nc_test_journal_count);
}
static void tun_offload_cli_rejects_malformed_or_duplicate_before_config(void) {
    const char *bad[][8]={{"--tun-offload"},{"--tun-offload",""},{"--tun-offload","TCP"},
        {"--tun-offload","udp"},{"--tun-offload","off"},{"--tun-offload","none"},
        {"--tun-offload"," tcp"},{"--tun-offload","tcp "},{"--tun-offload=tcp"},
        {"--tun-writer","udp-thread","--tun-offload","tcp","--tun-offload","tcp"},
        {"--tun-offload","tcp","--tun-offload","tcp","--tun-writer","udp-adaptive"},
        {"--tun-writer","udp-thread","--tun-offload"}};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[12]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<8 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void tun_offload_cli_rejects_every_unsupported_writer_before_config(void) {
    const char *modes[]={NULL,"inline","thread","udp-hybrid","udp-packet8"};
    for (unsigned mode=0;mode<sizeof modes/sizeof modes[0];++mode) for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();char *args[8]={"nc","--config","synthetic"};int n=3;
        if (modes[mode] && !order) { args[n++]="--tun-writer";args[n++]=(char *)modes[mode]; }
        args[n++]="--tun-offload";args[n++]="tcp";
        if (modes[mode] && order) { args[n++]="--tun-writer";args[n++]=(char *)modes[mode]; }
        char *out=NULL,*err=NULL;size_t olen=0,elen=0;
        FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
        NC_ASSERT(nc_cli_execute(n,args,o,e)==2);fclose(o);fclose(e);
        NC_ASSERT(strstr(err,"field=tun_offload") && strstr(err,"reason=incompatible_writer"));
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
        free(out);free(err);
    }
}
/* A selector accepted only after config parsing risks opening a supplied path
 * for an impossible policy; every malformed/incompatible form is pre-I/O. */
static void udp_rx_extra_cli_exact_single_use_and_preconfig_compatibility(void) {
    const char *valid[][8]={{"--udp-rx-extra","0"},{"--udp-rx-extra","8","--tun-writer","udp-thread"},
        {"--tun-writer","udp-thread","--udp-rx-budget","8","--udp-rx-extra","8"},
        {"--udp-rx-extra","0","--udp-rx-budget","adaptive"},
        {"--tun-writer","udp-hybrid","--udp-rx-extra","8"},
        {"--udp-rx-extra","8","--udp-rx-budget","8","--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-adaptive","--udp-rx-extra","8"},
        {"--udp-rx-extra","8","--udp-rx-budget","8","--tun-writer","udp-adaptive"}};
    for (unsigned i=0;i<sizeof valid/sizeof valid[0];++i) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
        char *args[18]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32","--router-gateway","172.31.32.1"}; int n=8;
        for (unsigned j=0;j<8 && valid[i][j];++j) args[n++]=(char *)valid[i][j];
        execute(args,n,0);
    }
    const char *bad[][8]={{"--udp-rx-extra"},{"--udp-rx-extra",""},{"--udp-rx-extra","+8"},{"--udp-rx-extra","08"},
        {"--udp-rx-extra","16"},{"--udp-rx-extra","true"},{"--udp-rx-extra","off"},{"--udp-rx-extra=8"},
        {"--udp-rx-extra","8x"},{"--udp-rx-extra","0","--udp-rx-extra","0"},
        {"--udp-rx-extra","8","--udp-rx-extra","8"},{"--udp-rx-extra","8"},
        {"--udp-rx-extra","8","--tun-writer","inline"},{"--udp-rx-extra","8","--tun-writer","thread"},
        {"--udp-rx-extra","8","--tun-writer","udp-thread","--udp-rx-budget","16"},
        {"--udp-rx-budget","32","--tun-writer","udp-thread","--udp-rx-extra","8"},
        {"--tun-writer","udp-thread","--udp-rx-extra","8","--udp-rx-budget","adaptive"},
        {"--udp-rx-reader","thread","--udp-rx-extra","8","--tun-writer","udp-thread"},
        {"--udp-rx-extra","8","--tun-writer","udp-adaptive","--udp-rx-budget","16"},
        {"--udp-rx-budget","32","--tun-writer","udp-adaptive","--udp-rx-extra","8"},
        {"--tun-writer","udp-adaptive","--udp-rx-extra","8","--udp-rx-budget","adaptive"},
        {"--udp-rx-reader","thread","--udp-rx-extra","8","--tun-writer","udp-adaptive"}};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset(); char *args[12]={"nc","--config","synthetic"}; int n=3;
        for (unsigned j=0;j<8 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2); NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void matched_window_cli_admits_one_explicit_selector_only_when_compiled(void) {
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
    char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--tun-writer","udp-thread","--matched-window",
        "10.10.31.1:45209,10.10.31.3,0102030405060708090a0b0c0d0e0f10"};
#ifdef NC_MATCHED_WINDOW_DIAG
    execute(args,12,0);
#else
    execute(args,12,2);NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
#endif
}
static void matched_window_cli_rejects_invalid_before_config_io(void) {
    const char *bad[]={"", "10.10.31.1:0,10.10.31.3,0102030405060708090a0b0c0d0e0f10",
        "10.10.31.1:45209,10.10.31.3,secret", "10.10.31.1:45209,10.10.31.3,0102030405060708090A0B0C0D0E0F10",
        "10.10.31.1:45209,10.10.31.3,00000000000000000000000000000000",
        "10.10.31.1:45209,10.10.31.1,0102030405060708090a0b0c0d0e0f10"};
    for (unsigned i=0;i<sizeof bad/sizeof *bad;++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--tun-writer","udp-thread","--matched-window",(char *)bad[i]};
        execute(args,7,2);NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
    const char *valid="10.10.31.1:45209,10.10.31.3,0102030405060708090a0b0c0d0e0f10";
    const char *bad_tail[][4]={{"--matched-window",valid,NULL,NULL},{"--udp-rx-reader","thread",NULL,NULL},
        {"--tun-writer","inline",NULL,NULL},{"--tun-writer","thread",NULL,NULL},
        {"--tun-writer","udp-hybrid",NULL,NULL},{"--tun-writer","udp-adaptive",NULL,NULL},
        {"--udp-flow-audit","10.10.31.1:45209",NULL,NULL}};
    for (unsigned i=0;i<sizeof bad_tail/sizeof *bad_tail;++i) {
        nc_test_linux_reset();char *args[12]={"nc","--config","synthetic","--matched-window",(char *)valid};int n=5;
        for (unsigned j=0;j<4 && bad_tail[i][j];++j)args[n++]=(char *)bad_tail[i][j];
        execute(args,n,2);NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void packet8_cli_accepts_exact_selector_without_network_readiness(void) {
    const char *tail[][10]={{"--tun-writer","udp-packet8"},
        {"--tun-writer","udp-packet8","--udp-rx-reader","inline","--udp-rx-layout","split2k","--udp-rx-budget","8","--udp-rx-extra","8"}};
    for(unsigned i=0;i<2;++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[20]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};int n=8;
        for(unsigned j=0;j<10 && tail[i][j];++j)args[n++]=(char *)tail[i][j];
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,n,2);NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
#else
        execute(args,n,0);NC_ASSERT(nc_test_calls("open")==1 && nc_test_calls("read")>=1);
#endif
    }
}
static void packet8_cli_rejects_incompatible_or_malformed_before_config(void) {
    const char *tail[][8]={{"--tun-writer","UDP-PACKET8"},{"--tun-writer","udp-packet8 "},{"--tun-writer=udp-packet8"},
        {"--tun-writer","udp-packet8","--tun-writer","udp-packet8"},
        {"--tun-writer","udp-packet8","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--tun-writer","udp-packet8"},
        {"--tun-writer","udp-packet8","--udp-flow-audit","10.22.33.44:5060"},
        {"--tun-writer","udp-packet8","--udp-rx-extra","8","--udp-rx-budget","adaptive"},
        {"--tun-writer","udp-packet8","--udp-rx-extra","8","--udp-rx-budget","16"},
        {"--tun-writer","udp-packet8","--matched-window","10.10.31.1:45209,10.10.31.3,0102030405060708090a0b0c0d0e0f10"}};
    for(unsigned i=0;i<sizeof tail/sizeof *tail;++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);char *args[16]={"nc","--config","synthetic"};int n=3;
        for(unsigned j=0;j<8 && tail[i][j];++j)args[n++]=(char *)tail[i][j];
        execute(args,n,2);NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}

static void multi_profile_preflight(void) {
    static const char first[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/32,fd00:31::3/128\nMTU=1280\nListenPort=51820\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0,::/0\nEndpoint=203.0.113.11:51820\n";
    static const char second_format[]="[Interface]\nPrivateKey=%sAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.32.3/%s,fd00:32::3/128\nMTU=1280\nListenPort=%s\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0,::/0\nEndpoint=203.0.113.12:51820\n";
    char *argv[]={"nc","--check-config","--profile","synthetic",
        "--route","10.10.31.1/32","--route","fd00:31::1/128",
        "--router-gateway","172.31.32.1","--router-gateway6","fd00:30::1",
        "--profile","synthetic-second",
        "--route","10.10.32.1/32","--route","fd00:32::1/128",
        "--router-gateway","172.31.32.1","--router-gateway6","fd00:30::1"};
    for (unsigned which=0;which<7;++which) {
        char second[512];
        snprintf(second,sizeof second,second_format,which==6 ? "Ag" : "EA",which==4 ? "24" : "32",
                 which==3 ? "51820" : "0");
        argv[15]=which==1 ? argv[5] : which==2 ? "203.0.113.11/32" : "10.10.32.1/32";
        argv[17]=which==5 ? argv[7] : "fd00:32::1/128";
        nc_test_linux_reset();
        nc_test_config_input((nc_span){(const uint8_t *)first,sizeof first-1});
        nc_test_second_config_input((nc_span){(const uint8_t *)second,strlen(second)});
        execute(argv,sizeof argv/sizeof *argv,which==0 ? 0 : 2);
        NC_ASSERT(nc_test_calls("open")==2 && !nc_test_parser_live());
    }

    /* A failure in the second profile rejects the actual runtime entry point
     * before any socket, TUN or netlink operation for the first one. */
    nc_test_linux_reset();
    nc_test_config_input((nc_span){(const uint8_t *)first,sizeof first-1});
    argv[1]="nc";
    execute(argv+1,sizeof argv/sizeof *argv-1,2);
    NC_ASSERT(nc_test_calls("open")==2 && !nc_test_parser_live());
}
static void cpu_affinity_cli_accepts_bounded_owner_and_existing_workers(void) {
    const char *tails[][6]={{"owner=0",NULL}, {"owner=63",NULL},
        {"owner=1,writer=2","--tun-writer","thread",NULL},
        {"writer=63,owner=0","--tun-writer","udp-thread",NULL},
        {"owner=2,rx=3","--udp-rx-reader","thread",NULL},
        {"rx=0,owner=63","--udp-rx-reader","thread",NULL}};
    for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        if (i==2 || i==3) continue;
#endif
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[16]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--cpu-affinity"};int n=9;
        for(unsigned j=0;tails[i][j];++j)args[n++]=(char *)tails[i][j];
        execute(args,n,0);
        NC_ASSERT(nc_test_affinity_snapshot(NULL,0)==0);
    }
}
static void cpu_affinity_cli_rejects_malformed_values_before_config(void) {
    const char *bad[]={"","owner=","owner=64","owner=999999999999999999999999999999",
        "owner=-1","owner=+1","owner=01","owner= 1","owner=1 ","owner=1x",
        "writer=1","rx=1","Owner=1","owner=0,other=1","owner=1,owner=2",
        "owner=1,writer=2,writer=3","owner=1,rx=2,rx=3","owner=1,",",owner=1",
        "owner=1,,rx=2","owner=1,rx=64","owner=1,writer=64","owner=1,rx=",
        "owner=1,writer=","owner=1\n"};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0]+2;++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--cpu-affinity",NULL,"--cpu-affinity","owner=0"};
        int n=5;
        if(i<sizeof bad/sizeof bad[0])args[4]=(char *)bad[i];
        else if(i==sizeof bad/sizeof bad[0])n=4;
        else {args[4]="owner=0";n=7;}
        char *out=NULL,*err=NULL;size_t olen=0,elen=0;
        FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
        NC_ASSERT(nc_cli_execute(n,args,o,e)==2);fclose(o);fclose(e);
        NC_ASSERT(strstr(err,"field=cpu_affinity") && strstr(err,"reason="));
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("socket") && !nc_test_open_fds());
        free(out);free(err);
    }
}
static void cpu_affinity_cli_requires_worker_modes_in_netplan(void) {
    const char *selectors[]={"owner=0,writer=1","owner=0,rx=1"};
    for(unsigned i=0;i<2;++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--cpu-affinity",(char *)selectors[i]};
        execute(args,10,2);
        NC_ASSERT(nc_test_calls("open")==1);
    }
    /* An active worker without its own key would inherit the owner's one-CPU mask. */
    const char *modes[][2]={{"--tun-writer","thread"},{"--udp-rx-reader","thread"}};
    for(unsigned i=0;i<2;++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--cpu-affinity","owner=0",
            (char *)modes[i][0],(char *)modes[i][1]};
        execute(args,12,2);
        NC_ASSERT(nc_test_calls("open")==1);
    }
}
static void cpu_pin_cli_rejects_invalid_values_and_duplicate_roles_before_config(void) {
    const char *bad[]={"","owner=","owner=01","owner=64","owner=999","owner=-1","owner=+1",
        "owner= 1","owner=1 "," owner=1","owner =1","owner=1\n","owner=1\t","owner=1x",
        "owner=0,writer=1","owner=0,","owner=0=1",",owner=0","Owner=0","other=0",
        "owner","writer=01","writer2=64","sender=","rx=64"};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--cpu-pin",(char *)bad[i]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"cpu_affinity","selector",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    const char *roles[]={"owner=0","writer=1","writer2=2","sender=3","rx=0"};
    for (unsigned i=0;i<sizeof roles/sizeof roles[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--cpu-pin",(char *)roles[i],
            "--cpu-pin",(char *)roles[i]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"cpu_affinity","selector",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();char *missing[]={"nc","--config","synthetic","--cpu-pin"};
    config_diagnostic(missing,sizeof missing/sizeof missing[0],NC_INVALID,"cpu_affinity","required",NULL);
    NC_ASSERT(!nc_test_journal_count);
}
static void cpu_pin_cli_rejects_mixed_selectors_in_both_orders_before_config(void) {
    const char *selectors[]={"owner=0","auto","auto-pack","auto-owner","auto-owner-excl"};
    for (unsigned i=0;i<sizeof selectors/sizeof selectors[0];++i) for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic",
            order ? "--cpu-pin" : "--cpu-affinity",order ? "owner=1" : (char *)selectors[i],
            order ? "--cpu-affinity" : "--cpu-pin",order ? (char *)selectors[i] : "owner=1"};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"cpu_affinity",order ? "duplicate" : "selector",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic",
            order ? "--cpu-pin" : "--cpu-sender",order ? "owner=1" : "0",
            order ? "--cpu-sender" : "--cpu-pin",order ? "0" : "owner=1"};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"cpu_affinity","selector",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void cpu_pin_cli_matches_explicit_plan_and_accepts_role_order_and_bounds(void) {
    const char *selectors[]={"owner=63","owner=0,rx=63","owner=3,writer=0,sender=0",
        "owner=3,writer=0,writer2=0,sender=0"};
    const char *tails[][16]={
        {"--cpu-pin","owner=63"},
        {"--cpu-pin","rx=63","--udp-rx-reader","thread","--cpu-pin","owner=0"},
        {"--cpu-pin","sender=0","--cpu-pin","writer=0","--cpu-pin","owner=3",
            "--tun-writer","thread","--udp-sender","thread"},
        {"--cpu-pin","writer2=0","--cpu-pin","sender=0","--cpu-pin","owner=3",
            "--cpu-pin","writer=0","--tun-writer","thread","--udp-sender","thread","--tun-writers","2"}
    };
    for (unsigned i=0;i<sizeof selectors/sizeof selectors[0];++i) {
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        if (i>=2) continue;
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        if (i==3) continue;
#endif
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *pins[32]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int pin_count=8;
        char *explicit_args[32]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--cpu-affinity",(char *)selectors[i]};int explicit_count=10;
        for (unsigned j=0;j<16 && tails[i][j];j+=2) {
            pins[pin_count++]=(char *)tails[i][j];pins[pin_count++]=(char *)tails[i][j+1];
            if (strcmp(tails[i][j],"--cpu-pin")) {
                explicit_args[explicit_count++]=(char *)tails[i][j];
                explicit_args[explicit_count++]=(char *)tails[i][j+1];
            }
        }
        nc_netplan pin_plan={0},explicit_plan={0};char *err=NULL;size_t len=0;
        FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
        NC_ASSERT(!nc_test_cli_plan(pin_count,pins,e,&pin_plan));
        NC_ASSERT(!nc_test_cli_plan(explicit_count,explicit_args,e,&explicit_plan));
        NC_ASSERT(!fclose(e) && !len && !nc_test_journal_count);free(err);
        NC_ASSERT(pin_plan.cpu_affinity && !pin_plan.cpu_affinity_auto && !pin_plan.cpu_affinity_pack);
        NC_ASSERT(pin_plan.cpu_affinity==explicit_plan.cpu_affinity && pin_plan.cpu_owner==explicit_plan.cpu_owner);
        NC_ASSERT(pin_plan.cpu_writer_set==explicit_plan.cpu_writer_set && pin_plan.cpu_writer==explicit_plan.cpu_writer);
        NC_ASSERT(pin_plan.cpu_writer2_set==explicit_plan.cpu_writer2_set && pin_plan.cpu_writer2==explicit_plan.cpu_writer2);
        NC_ASSERT(pin_plan.cpu_sender_set==explicit_plan.cpu_sender_set && pin_plan.cpu_sender==explicit_plan.cpu_sender);
        NC_ASSERT(pin_plan.cpu_rx_set==explicit_plan.cpu_rx_set && pin_plan.cpu_rx==explicit_plan.cpu_rx);
        NC_ASSERT(pin_plan.tun_writer_mode==explicit_plan.tun_writer_mode && pin_plan.tun_writers==explicit_plan.tun_writers &&
            pin_plan.udp_sender_mode==explicit_plan.udp_sender_mode && pin_plan.udp_rx_reader==explicit_plan.udp_rx_reader);
        nc_settings settings;nc_test_settings(&settings);
        NC_ASSERT(nc_netplan_validate(&settings,&pin_plan)==NC_OK && nc_netplan_validate(&settings,&explicit_plan)==NC_OK);
        execute(pins,pin_count,0);NC_ASSERT(nc_test_calls("open")==1 && !nc_test_affinity_snapshot(NULL,0));
    }
}
static void cpu_pin_cli_requires_owner_and_every_active_worker(void) {
    const char *ownerless[]={"writer=0","writer2=0","sender=0","rx=0"};
    for (unsigned i=0;i<sizeof ownerless/sizeof ownerless[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--cpu-pin",(char *)ownerless[i]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"cpu_affinity","selector",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    const char *tails[][8]={
        {"--tun-writer","thread"}, {"--udp-rx-reader","thread"}, {"--udp-sender","thread"},
        {"--tun-writer","thread","--tun-writers","2","--cpu-pin","writer=0"},
        {"--cpu-pin","writer=0"}, {"--cpu-pin","rx=0"}
    };
    for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[24]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--cpu-pin","owner=3"};int n=10;
        for (unsigned j=0;j<8 && tails[i][j];++j) args[n++]=(char *)tails[i][j];
        execute(args,n,2);
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        NC_ASSERT(nc_test_calls("open")==((i==0 || i==2 || i==3) ? 0u : 1u));
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        NC_ASSERT(nc_test_calls("open")== (i==3 ? 0u : 1u));
#else
        NC_ASSERT(nc_test_calls("open")==1);
#endif
        NC_ASSERT(!nc_test_calls("socket") && !nc_test_affinity_snapshot(NULL,0));
    }
    nc_test_linux_reset();char *writer2[]={"nc","--config","synthetic","--cpu-pin","owner=3",
        "--cpu-pin","writer2=0","--tun-writer","thread"};
    config_diagnostic(writer2,sizeof writer2/sizeof writer2[0],NC_INVALID,"cpu_affinity","writer2_requires_two_writers",NULL);
    NC_ASSERT(!nc_test_journal_count);
}
static void thread_nice_cli_accepts_roles_bounds_and_affinity_modes(void) {
    const char *tails[][14]={
        {"--thread-nice","owner=0"},
        {"--thread-nice","owner=19"},
        {"--thread-nice","writer=0","--tun-writer","thread"},
        {"--tun-writer","udp-thread","--thread-nice","writer=19"},
        {"--thread-nice","writer=5","--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-adaptive","--thread-nice","writer=10"},
        {"--thread-nice","writer=5","--tun-writer","udp-packet8"},
        {"--thread-nice","writer2=0","--tun-writer","thread","--tun-writers","2"},
        {"--tun-writers","2","--tun-writer","thread","--thread-nice","writer2=19"},
        {"--thread-nice","sender=0","--udp-sender","thread"},
        {"--udp-sender","thread","--thread-nice","sender=19"},
        {"--thread-nice","sender=19,writer2=0,writer=10,owner=5","--tun-writer","thread",
            "--tun-writers","2","--udp-sender","thread"},
        {"--thread-nice","owner=5,writer=5,writer2=5,sender=5","--tun-writer","thread",
            "--tun-writers","2","--udp-sender","thread","--cpu-affinity","auto","--udp-connect"},
        {"--cpu-affinity","owner=0,writer=1,writer2=2,sender=3","--tun-writer","thread",
            "--tun-writers","2","--udp-sender","thread","--thread-nice","owner=0,writer=0,writer2=19,sender=19"},
        {"--thread-nice","writer=5","--tun-writer","thread","--thread-nice","writer2=5",
            "--tun-writers","2","--thread-nice","owner=1,sender=2","--udp-sender","thread"},
        {"--thread-nice","owner=-10"},
        {"--thread-nice","owner=-1"},
        {"--thread-nice","owner=-5","--cpu-affinity","auto-owner","--udp-connect"},
        {"--thread-nice","owner=-5","--cpu-affinity","auto-owner-excl","--udp-connect"},
        {"--thread-nice","writer=-10","--tun-writer","thread"},
        {"--thread-nice","writer=-1","--tun-writer","udp-thread"},
        {"--thread-nice","writer2=-10","--tun-writer","thread","--tun-writers","2"},
        {"--thread-nice","writer2=-1","--tun-writer","thread","--tun-writers","2"},
        {"--thread-nice","sender=-10","--udp-sender","thread"},
        {"--thread-nice","sender=-1","--udp-sender","thread"},
        {"--thread-nice","owner=-5","--thread-nice","writer=-10,writer2=-1,sender=19",
            "--tun-writer","thread","--tun-writers","2","--udp-sender","thread"}
    };
    for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        if (i>=2) continue;
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        if (i==7 || i==8 || i>=11) continue;
#endif
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[24]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        for (unsigned j=0;j<14 && tails[i][j];++j) args[n++]=(char *)tails[i][j];
        execute(args,n,0);
        NC_ASSERT(nc_test_calls("open")==1 && nc_test_affinity_snapshot(NULL,0)==0);
    }
}
static void thread_nice_cli_rejects_malformed_selectors_before_config(void) {
    const char *bad[]={"","owner","owner=","writer=","writer2=","sender=",
        "other=5","rx=5","Owner=5","owner=20","writer=20","writer2=20","sender=20",
        "owner=-11","writer=-11","writer2=-11","sender=-11","owner=--1","owner=-",
        "owner=-01","owner=-0","owner=-00","owner=+1","writer=+1","writer2=+1","sender=+1","owner=01",
        "owner=- 1","owner=\t-1","owner=-1 ","owner=-1\n","owner=-9999999999999999999999",
        "owner= 1","owner=1 ","owner=1x","owner=1\n","owner=9999999999999999999999",
        "owner=1,owner=2","writer=1,writer=2","writer2=1,writer2=2","sender=1,sender=2",
        "owner=1,",",owner=1","owner=1,,writer=2","owner=1,unknown=2","owner=1,writer="};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0]+4;++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--thread-nice",NULL,"--thread-nice","owner=0"};
        int n=5;const char *reason="selector";
        size_t count=sizeof bad/sizeof bad[0];
        if (i<count) args[4]=(char *)bad[i];
        else if (i==count) {n=4;reason="required";}
        /* The flag repeats, but a role may not repeat across flags. */
        else if (i==count+1) {args[4]="owner=0";n=7;}
        else if (i==count+2) {args[4]="writer=1,owner=3";n=7;}
        else {args[4]="writer=1";n=6;reason="required";}
        config_diagnostic(args,n,NC_INVALID,"thread_nice",reason,NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void thread_nice_cli_requires_existing_workers_before_config(void) {
    const char *bad[][8]={
        {"--thread-nice","writer=5"},
        {"--thread-nice","writer=5","--tun-writer","inline"},
        {"--tun-writer","inline","--thread-nice","writer=5"},
        {"--thread-nice","writer2=5"},
        {"--thread-nice","writer2=5","--tun-writer","thread"},
        {"--tun-writer","thread","--tun-writers","1","--thread-nice","writer2=5"},
        {"--thread-nice","sender=5"},
        {"--thread-nice","sender=5","--udp-sender","inline"},
        {"--udp-sender","inline","--thread-nice","sender=5"}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[12]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<8 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        const char *reason=i<3 ? "writer_requires_thread" : i<6 ? "writer2_requires_two_writers" : "sender_requires_thread";
        config_diagnostic(args,n,NC_INVALID,"thread_nice",reason,NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void thread_sched_cli_accepts_roles_lists_and_repeated_flags(void) {
    const char *tails[][20]={
        {"--thread-sched","writer=idle","--tun-writer","thread"},
        {"--tun-writer","udp-thread","--thread-sched","writer=idle"},
        {"--thread-sched","writer=idle","--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-adaptive","--thread-sched","writer=idle"},
        {"--thread-sched","writer=idle","--tun-writer","udp-packet8"},
        {"--thread-sched","writer2=idle","--tun-writer","thread","--tun-writers","2"},
        {"--udp-sender","thread","--thread-sched","sender=idle"},
        {"--thread-sched","rx=idle","--udp-rx-reader","thread"},
        {"--thread-sched","rx=idle,sender=idle,writer2=idle,writer=idle","--tun-writer","thread",
            "--tun-writers","2","--udp-sender","thread","--udp-rx-reader","thread"},
        {"--thread-sched","writer=idle","--thread-sched","writer2=idle","--thread-sched","sender=idle,rx=idle",
            "--tun-writers","2","--tun-writer","thread","--udp-sender","thread","--udp-rx-reader","thread"},
        {"--thread-nice","owner=-5,sender=5","--thread-sched","writer=idle","--tun-writer","thread",
            "--udp-sender","thread","--udp-connect","--cpu-affinity","auto"},
        {"--cpu-pin","owner=3","--cpu-pin","writer=0","--tun-writer","thread","--thread-sched","writer=idle"}
    };
    const unsigned masks[]={1,1,1,1,1,2,4,8,15,15,1,1};
    for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        if (i==5 || i==8 || i==9) continue;
#endif
        nc_test_linux_reset();
        char *args[28]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        for (unsigned j=0;j<20 && tails[i][j];++j) args[n++]=(char *)tails[i][j];
        FILE *err=tmpfile();NC_ASSERT(err);nc_netplan plan;
        NC_ASSERT(!nc_test_cli_plan(n,args,err,&plan) && !fclose(err));
        unsigned mask=(unsigned)plan.sched_writer_idle | (unsigned)plan.sched_writer2_idle<<1 |
            (unsigned)plan.sched_sender_idle<<2 | (unsigned)plan.sched_rx_idle<<3;
        NC_ASSERT(mask==masks[i] && !nc_test_journal_count);
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        nc_test_config_input(nc_test_ini_awg31);execute(args,n,0);
        NC_ASSERT(nc_test_calls("open")==1);
#endif
    }
}
static void thread_sched_cli_rejects_bad_selectors_before_config(void) {
    const char *bad[]={"","writer","writer=","writer2=","sender=","rx=","owner=idle","Owner=idle",
        "other=idle","writer=other","writer2=5","sender=Idle","rx=IDLE","writer= idle","writer=idle ",
        "writer=idle\n","writer=idle=idle",",writer=idle","writer=idle,","writer=idle,,rx=idle",
        "writer=idle,writer=idle","writer2=idle,writer2=idle","sender=idle,sender=idle","rx=idle,rx=idle",
        "writer=idle,unknown=idle","writer=idle,rx="};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0]+1;++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--thread-sched",NULL};
        bool missing=i==sizeof bad/sizeof bad[0];
        if (!missing) args[4]=(char *)bad[i];
        config_diagnostic(args,missing ? 4 : 5,NC_INVALID,"thread_sched",missing ? "required" : "selector",NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
    const char *roles[]={"writer=idle","writer2=idle","sender=idle","rx=idle"};
    for (unsigned i=0;i<4;++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--thread-sched",(char *)roles[i],
            "--thread-sched",(char *)roles[i]};
        config_diagnostic(args,7,NC_INVALID,"thread_sched","selector",NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
    nc_test_linux_reset();char *overlap[]={"nc","--config","synthetic","--thread-sched","writer=idle,rx=idle",
        "--thread-sched","sender=idle,rx=idle"};
    config_diagnostic(overlap,7,NC_INVALID,"thread_sched","selector",NULL);
    NC_ASSERT(!nc_test_journal_count);
}
static void thread_sched_cli_requires_workers_and_rejects_nice_overlap(void) {
    const char *bad[][8]={
        {"--thread-sched","writer=idle"},
        {"--thread-sched","writer=idle","--tun-writer","inline"},
        {"--tun-writer","inline","--thread-sched","writer=idle"},
        {"--thread-sched","writer2=idle"},
        {"--thread-sched","writer2=idle","--tun-writer","thread"},
        {"--tun-writer","thread","--tun-writers","1","--thread-sched","writer2=idle"},
        {"--thread-sched","sender=idle"},
        {"--thread-sched","sender=idle","--udp-sender","inline"},
        {"--udp-sender","inline","--thread-sched","sender=idle"},
        {"--thread-sched","rx=idle"},
        {"--thread-sched","rx=idle","--udp-rx-reader","inline"},
        {"--udp-rx-reader","inline","--thread-sched","rx=idle"}
    };
    const char *reasons[]={"writer_requires_thread","writer2_requires_two_writers","sender_requires_thread","rx_requires_thread"};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[12]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<8 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        config_diagnostic(args,n,NC_INVALID,"thread_sched",reasons[i/3],NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
    const char *idle[]={"writer=idle","writer2=idle","sender=idle"};
    const char *nice[]={"writer=5","writer2=-1","sender=0"};
    for (unsigned role=0;role<3;++role) for (unsigned order=0;order<2;++order) {
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        if (role==1) continue;
#endif
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic","--tun-writer","thread","--udp-sender","thread"};int n=7;
        if (role==1) {args[n++]="--tun-writers";args[n++]="2";}
        args[n++]=order ? "--thread-nice" : "--thread-sched";args[n++]=(char *)(order ? nice[role] : idle[role]);
        args[n++]=order ? "--thread-sched" : "--thread-nice";args[n++]=(char *)(order ? idle[role] : nice[role]);
        config_diagnostic(args,n,NC_INVALID,"thread_sched","nice_conflict",NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void diag_idle_burner_cli_accepts_bounds_affinity_and_flag_order(void) {
    nc_test_linux_reset();
    char *defaults[]={"nc","--config","synthetic"};nc_netplan plan;
    FILE *err=tmpfile();NC_ASSERT(err);
    NC_ASSERT(!nc_test_cli_plan(sizeof defaults/sizeof defaults[0],defaults,err,&plan));
    NC_ASSERT(!plan.diag_idle_burner && !plan.diag_idle_burner_cpu && !fclose(err));
    const char *placements[][4]={
        {"--cpu-pin","owner=3"},
        {"--cpu-affinity","owner=0"},
        {"--cpu-affinity","auto","--udp-connect"},
        {"--cpu-affinity","auto-pack","--udp-connect"},
        {"--cpu-affinity","auto-owner","--udp-connect"},
        {"--cpu-affinity","auto-owner-excl","--udp-connect"}
    };
    for (unsigned placement=0;placement<sizeof placements/sizeof placements[0];++placement)
        for (unsigned order=0;order<2;++order) {
            nc_test_linux_reset();
            char *args[16]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
                "--router-gateway","172.31.32.1"};int n=8;
            if (!order) {args[n++]="--diag-idle-burner";args[n++]="0";}
            for (unsigned j=0;j<4 && placements[placement][j];++j)
                args[n++]=(char *)placements[placement][j];
            if (order) {args[n++]="--diag-idle-burner";args[n++]="63";}
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
            config_diagnostic(args,n,NC_INVALID,"diag_idle_burner","diagnostic_unavailable",NULL);
            NC_ASSERT(!nc_test_journal_count);
#else
            err=tmpfile();NC_ASSERT(err);
            NC_ASSERT(!nc_test_cli_plan(n,args,err,&plan) && !fclose(err));
            NC_ASSERT(plan.diag_idle_burner && plan.diag_idle_burner_cpu==(order ? 63u : 0u));
            NC_ASSERT(!nc_test_journal_count);
            nc_test_config_input(nc_test_ini_awg31);execute(args,n,0);
            NC_ASSERT(nc_test_calls("open")==1 && !nc_test_affinity_snapshot(NULL,0));
            NC_ASSERT(!nc_test_calls("pthread_create") && !nc_test_sched_snapshot(NULL,0));
#endif
        }
}
static void diag_idle_burner_cli_rejects_invalid_missing_and_repeated_values(void) {
    const char *bad[]={"","64","65","9999999999999999999999","00","01","063",
        "-1","+1","1x"," 1","1 ","1\n","1\t","0,1","CPU=1"};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0]+1;++i) {
        nc_test_linux_reset();
        bool missing=i==sizeof bad/sizeof bad[0];
        char *args[]={"nc","--config","synthetic","--diag-idle-burner",missing ? NULL : (char *)bad[i]};
        config_diagnostic(args,missing ? 4 : 5,NC_INVALID,"diag_idle_burner",missing ? "required" : "range",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    for (unsigned cpu=0;cpu<2;++cpu) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--diag-idle-burner",cpu ? "63" : "0",
            "--diag-idle-burner","1"};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"diag_idle_burner","duplicate",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void diag_idle_burner_cli_requires_affinity_and_rejects_probe(void) {
    nc_test_linux_reset();
    char *missing[]={"nc","--config","synthetic","--diag-idle-burner","1"};
    config_diagnostic(missing,sizeof missing/sizeof missing[0],NC_INVALID,"diag_idle_burner","affinity_required",NULL);
    NC_ASSERT(!nc_test_journal_count);
    for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic",order ? "--check-connect" : "--diag-idle-burner",
            order ? "--diag-idle-burner" : "0",order ? "0" : "--check-connect"};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"check_connect","incompatible_option",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void udp_connect_cli_accepts_supported_readers_and_writers(void) {
    const char *tails[][10]={
        {"--udp-connect"},
        {"--udp-connect","--udp-rx-reader","inline"},
        {"--udp-rx-reader","thread","--udp-connect"},
        {"--udp-connect","--tun-writer","inline"},
        {"--udp-connect","--tun-writer","thread"},
        {"--udp-connect","--tun-writer","udp-thread"},
        {"--tun-writer","udp-hybrid","--udp-connect"},
        {"--udp-connect","--tun-writer","udp-adaptive"},
        {"--udp-connect","--cpu-affinity","owner=0"},
        {"--udp-connect","--cpu-affinity","owner=0,rx=1","--udp-rx-reader","thread"},
        {"--udp-connect","--cpu-affinity","owner=0,writer=1","--tun-writer","udp-thread"},
        {"--udp-connect","--tun-writer","udp-thread","--udp-rx-extra","8","--udp-rx-layout","split2k"}
    };
    for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        if ((i>=4 && i<=7) || i>=10) continue;
#endif
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[20]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        for (unsigned j=0;j<10 && tails[i][j];++j) args[n++]=(char *)tails[i][j];
        execute(args,n,0);
        NC_ASSERT(nc_test_calls("open")==1 && !nc_test_calls("connect") && nc_test_affinity_snapshot(NULL,0)==0);
    }
}
static void cpu_affinity_auto_cli_accepts_all_supported_writer_modes(void) {
    const char *modes[]={NULL,"inline","thread","udp-thread","udp-hybrid","udp-adaptive"};
    const char *selectors[]={"auto","auto-pack"};
    for (unsigned selector=0;selector<2;++selector) for (unsigned i=0;i<sizeof modes/sizeof modes[0];++i) {
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        if (i>=2) continue;
#endif
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[16]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--cpu-affinity",(char *)selectors[selector],"--udp-connect",
            "--udp-rx-reader","inline","--tun-writer",(char *)modes[i]};
        execute(args,i ? 15 : 13,0);
        NC_ASSERT(nc_test_calls("open")==1 && !nc_test_calls("connect") && nc_test_affinity_snapshot(NULL,0)==0);
    }
    /* Option order does not determine the compatibility result. */
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
    char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--udp-connect","--cpu-affinity","auto"};
    execute(args,sizeof args/sizeof args[0],0);
}
static void cpu_affinity_pack_cli_accepts_nice_and_inline_sender_tuning(void) {
    for (unsigned writers=0;writers<=2;++writers) {
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        continue;
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        if (writers==2) continue;
#endif
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[36]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--cpu-affinity","auto-pack","--udp-connect",
            "--udp-sender","thread","--udp-sender-inline","8","--udp-syscall","cheap",
            "--thread-nice","owner=5","--thread-nice","sender=5"};int n=21;
        if (writers) {
            args[n++]="--tun-writer";args[n++]="thread";
            args[n++]="--thread-nice";args[n++]="writer=5";
        }
        if (writers==2) {
            args[n++]="--tun-writers";args[n++]="2";
            args[n++]="--thread-nice";args[n++]="writer2=5";
        }
        execute(args,n,0);NC_ASSERT(nc_test_calls("open")==1 && !nc_test_affinity_snapshot(NULL,0));
    }
}
static void cpu_affinity_pack_cli_rejects_conflicts_and_malformed_before_config(void) {
    const char *bad[][12]={
        {"--cpu-affinity","auto-pack"},
        {"--cpu-affinity","auto-pack","--udp-connect","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--udp-connect","--cpu-affinity","auto-pack"},
        {"--cpu-affinity","auto-pack,owner=1","--udp-connect"},
        {"--cpu-affinity","owner=1,auto-pack","--udp-connect"},
        {"--cpu-affinity","auto-pack,writer=1","--udp-connect"},
        {"--cpu-affinity","auto-pack,rx=1","--udp-connect"},
        {"--cpu-affinity","AUTO-PACK","--udp-connect"},
        {"--cpu-affinity","auto-pack ","--udp-connect"},
        {"--cpu-affinity"," auto-pack","--udp-connect"},
        {"--cpu-affinity","auto-pack","--cpu-affinity","auto-pack","--udp-connect"},
        {"--cpu-affinity","auto-pack","--cpu-affinity","auto","--udp-connect"},
        {"--cpu-affinity","auto","--cpu-affinity","auto-pack","--udp-connect"},
        {"--cpu-affinity","auto-pack","--cpu-affinity","owner=1","--udp-connect"},
        {"--cpu-affinity","owner=1","--cpu-affinity","auto-pack","--udp-connect"},
        {"--cpu-affinity","auto-pack","--cpu-sender","2","--udp-connect","--udp-sender","thread"},
        {"--cpu-sender","2","--cpu-affinity","auto-pack","--udp-connect","--udp-sender","thread"},
        {"--cpu-affinity","auto-pack","--udp-connect","--tun-writer","udp-packet8"}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<12 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);NC_ASSERT(!nc_test_journal_count && !nc_test_affinity_snapshot(NULL,0));
    }
}
static void connected_auto_cli_rejects_malformed_or_incompatible_before_config(void) {
    const char *bad[][10]={
        {"--udp-connect","--udp-connect"},{"--udp-connect=true"},{"--udp-connect","false"},
        {"--udp-connect","--tun-writer","udp-packet8"},
        {"--tun-writer","udp-packet8","--udp-connect"},
        {"--cpu-affinity","auto"},
        {"--cpu-affinity","auto","--udp-connect","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--udp-connect","--cpu-affinity","auto"},
        {"--cpu-affinity","auto,owner=1","--udp-connect"},
        {"--cpu-affinity","owner=1,auto","--udp-connect"},
        {"--cpu-affinity","auto,writer=1","--udp-connect"},
        {"--cpu-affinity","auto,rx=1","--udp-connect"},
        {"--cpu-affinity","AUTO","--udp-connect"},
        {"--cpu-affinity","auto ","--udp-connect"},
        {"--cpu-affinity"," auto","--udp-connect"},
        {"--cpu-affinity","auto","--cpu-affinity","auto","--udp-connect"},
        {"--cpu-affinity","auto","--cpu-affinity","owner=1","--udp-connect"},
        {"--cpu-affinity","owner=1","--cpu-affinity","auto","--udp-connect"},
        {"--cpu-affinity","auto","--udp-connect","--tun-writer","udp-packet8"}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<10 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count &&
                  nc_test_affinity_snapshot(NULL,0)==0);
    }
}
static void cpu_affinity_owner_cli_accepts_writer_modes_and_tuning(void) {
    const char *selectors[]={"auto-owner","auto-owner-excl"};
    const char *modes[]={NULL,"inline","thread","udp-thread","udp-hybrid","udp-adaptive"};
    for (unsigned selector=0;selector<2;++selector) {
        for (unsigned mode=0;mode<sizeof modes/sizeof modes[0];++mode) {
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
            if (mode>=2) continue;
#endif
            nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
            char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
                "--router-gateway","172.31.32.1","--cpu-affinity",(char *)selectors[selector],
                "--udp-connect","--udp-rx-reader","inline","--thread-nice","owner=5",
                "--tun-writer",(char *)modes[mode]};
            execute(args,mode ? 17 : 15,0);
            NC_ASSERT(nc_test_calls("open")==1 && !nc_test_calls("connect") &&
                      nc_test_affinity_snapshot(NULL,0)==0);
        }
        /* Both selectors also admit a pair of writers, nice values for every
         * live role, and the owner's inline send allowance. */
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--tun-writer","thread","--tun-writers","2",
            "--udp-sender","thread","--udp-sender-inline","2","--udp-connect","--udp-syscall","cheap",
            "--thread-nice","owner=5,writer=5,writer2=5,sender=5","--cpu-affinity",(char *)selectors[selector]};
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(!nc_test_calls("open"));
#else
        execute(args,sizeof args/sizeof args[0],0);NC_ASSERT(nc_test_calls("open")==1);
#endif
        NC_ASSERT(!nc_test_calls("connect") && nc_test_affinity_snapshot(NULL,0)==0);
    }
}
static void cpu_affinity_owner_cli_rejects_conflicts_before_config(void) {
    const char *selectors[]={"auto-owner","auto-owner-excl"};
    const char *bad[][12]={
        {"--cpu-affinity","SELECTOR"},
        {"--cpu-affinity","SELECTOR","--udp-connect","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--udp-connect","--cpu-affinity","SELECTOR"},
        {"--cpu-affinity","SELECTOR","--cpu-affinity","SELECTOR","--udp-connect"},
        {"--cpu-affinity","SELECTOR","--cpu-affinity","auto","--udp-connect"},
        {"--cpu-affinity","auto","--cpu-affinity","SELECTOR","--udp-connect"},
        {"--cpu-affinity","SELECTOR","--cpu-affinity","owner=1","--udp-connect"},
        {"--cpu-affinity","owner=1","--cpu-affinity","SELECTOR","--udp-connect"},
        {"--cpu-affinity","SELECTOR","--cpu-sender","2","--udp-connect","--udp-sender","thread"},
        {"--cpu-sender","2","--cpu-affinity","SELECTOR","--udp-connect","--udp-sender","thread"},
        {"--cpu-affinity","SELECTOR","--udp-connect","--tun-writer","udp-packet8"}
    };
    for (unsigned selector=0;selector<2;++selector) for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<12 && bad[i][j];++j)
            args[n++]=(char *)(!strcmp(bad[i][j],"SELECTOR") ? selectors[selector] : bad[i][j]);
        execute(args,n,2);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count &&
                  nc_test_affinity_snapshot(NULL,0)==0);
    }
    const char *malformed[]={"auto-owner,owner=1","owner=1,auto-owner","auto-owner,writer=1",
        "auto-owner,writer2=1","auto-owner,sender=1","auto-owner,rx=1","AUTO-OWNER","auto-owner "," auto-owner",
        "auto-owner-excl,owner=1","owner=1,auto-owner-excl","auto-owner-excl,writer=1",
        "auto-owner-excl,writer2=1","auto-owner-excl,sender=1","auto-owner-excl,rx=1",
        "AUTO-OWNER-EXCL","auto-owner-excl "," auto-owner-excl","auto-owner-excl-extra"};
    for (unsigned i=0;i<sizeof malformed/sizeof malformed[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--cpu-affinity",(char *)malformed[i],"--udp-connect"};
        execute(args,sizeof args/sizeof args[0],2);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count &&
                  nc_test_affinity_snapshot(NULL,0)==0);
    }
}
static void loop_wait_cli_accepts_modes_and_worker_combinations(void) {
    const char *tails[][10]={
        {NULL},
        {"--tun-writer","thread"},
        {"--udp-sender","thread"},
        {"--udp-connect"},
        {"--udp-connect","--cpu-affinity","auto"},
        {"--tun-writer","thread","--udp-sender","thread","--udp-connect","--cpu-affinity","auto"},
        {"--tun-writer","udp-thread","--udp-connect","--cpu-affinity","auto"}
    };
    for (unsigned mode=0;mode<2;++mode) for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[22]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--loop-wait",mode ? "epoll" : "poll"};int n=10;
        for (unsigned j=0;j<10 && tails[i][j];++j) args[n++]=(char *)tails[i][j];
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        bool rejected=mode || i==1 || i==2 || i==5 || i==6;
        execute(args,n,rejected ? 2 : 0);NC_ASSERT(nc_test_calls("open")==(!rejected ? 1u : 0u));
#else
        execute(args,n,0);NC_ASSERT(nc_test_calls("open")==1);
#endif
        NC_ASSERT(!nc_test_calls("epoll_create1") && !nc_test_calls("epoll_ctl") &&
                  !nc_test_calls("epoll_wait") && nc_test_affinity_snapshot(NULL,0)==0);
    }
}
static void loop_wait_cli_rejects_invalid_before_config_io(void) {
    const char *bad[][4]={
        {"--loop-wait"},{"--loop-wait",""},{"--loop-wait","POLL"},
        {"--loop-wait","EPOLL"},{"--loop-wait","epoll "},{"--loop-wait","select"},
        {"--loop-wait=epoll"},
        {"--loop-wait","poll","--loop-wait","poll"},
        {"--loop-wait","poll","--loop-wait","epoll"},
        {"--loop-wait","epoll","--loop-wait","poll"},
        {"--loop-wait","epoll","--loop-wait","epoll"}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[8]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<4 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);NC_ASSERT(!nc_test_journal_count);
    }
}
static void loop_wait_netplan_preserves_poll_and_rejects_invalid_before_io(void) {
    _Static_assert(NC_LOOP_WAIT_POLL==0,"zero-initialized plans keep poll");
    nc_settings s;nc_test_settings(&s);
    nc_netplan p={.tun_routes={{4,{10,10,31,1},32}},.route_count=1,
        .router_gateway4={4,{172,31,32,1}}};
    NC_ASSERT(p.loop_wait_mode==NC_LOOP_WAIT_POLL && nc_netplan_validate(&s,&p)==NC_OK);
    p.loop_wait_mode=NC_LOOP_WAIT_EPOLL;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#else
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
#endif
    const nc_loop_wait_mode bad[]={(nc_loop_wait_mode)-1,(nc_loop_wait_mode)2};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();p.loop_wait_mode=bad[i];nc_linux *io=NULL;
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID && nc_linux_open(&s,&p,&io)==NC_INVALID);
        NC_ASSERT(!io && !nc_test_journal_count);
    }
}
static void udp_sender_cli_accepts_explicit_modes_gso_and_cpu_selectors(void) {
    const char *tails[][12]={
        {"--udp-sender","inline"},
        {"--udp-sender","thread"},
        {"--udp-sender","thread","--tun-writer","inline","--udp-gso","off"},
        {"--udp-sender","thread","--tun-writer","thread","--udp-gso","on"},
        {"--udp-gso","on","--tun-writer","udp-thread","--udp-sender","thread"},
        {"--tun-writer","udp-hybrid","--udp-sender","thread"},
        {"--tun-writer","udp-adaptive","--udp-gso","on","--udp-sender","thread"},
        {"--udp-sender","thread","--udp-connect","--cpu-affinity","auto"},
        {"--udp-sender","thread","--cpu-affinity","owner=0,sender=63"},
        {"--cpu-sender","2","--udp-sender","thread","--cpu-affinity","owner=0"},
        {"--cpu-affinity","owner=0","--cpu-sender","1","--udp-sender","thread"},
        {"--tun-writer","udp-thread","--cpu-affinity","owner=0,writer=1,sender=2","--udp-sender","thread"},
        {"--udp-sender","thread","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--udp-sender","thread"}
    };
    for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[22]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        for (unsigned j=0;j<12 && tails[i][j];++j) args[n++]=(char *)tails[i][j];
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,n,i ? 2 : 0);
        NC_ASSERT(nc_test_calls("open")==(!i ? 1u : 0u));
#else
        execute(args,n,0);NC_ASSERT(nc_test_calls("open")==1);
#endif
        NC_ASSERT(nc_test_affinity_snapshot(NULL,0)==0);
    }
}
static void udp_sender_inline_cli_accepts_range_and_any_flag_order(void) {
    const char *values[]={"0","1","2","3","4","5","6","7","8","00","08"};
    for (unsigned value=0;value<sizeof values/sizeof values[0];++value)
        for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1",
            order ? "--udp-sender" : "--udp-sender-inline",order ? "thread" : (char *)values[value],
            "--udp-connect","--udp-syscall","cheap",
            order ? "--udp-sender-inline" : "--udp-sender",order ? (char *)values[value] : "thread"};
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(!nc_test_calls("open"));
#else
        execute(args,sizeof args/sizeof args[0],0);NC_ASSERT(nc_test_calls("open")==1);
#endif
    }
}
static void udp_sender_inline_cli_rejects_malformed_before_config(void) {
    const char *values[]={"","9","10","4294967296","99999999999999999999999999",
        "-1","+1","1 "," 1","1x","1.0","0x1","1\n"};
    for (unsigned i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--udp-sender","thread","--udp-connect",
            "--udp-syscall","cheap","--udp-sender-inline",(char *)values[i]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"udp_sender_inline","range",values[i]);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
    nc_test_linux_reset();
    char *missing[]={"nc","--config","synthetic","--udp-sender-inline"};
    config_diagnostic(missing,sizeof missing/sizeof missing[0],NC_INVALID,"udp_sender_inline","required",NULL);
    NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    nc_test_linux_reset();
    char *equals[]={"nc","--config","synthetic","--udp-sender-inline=2"};
    execute(equals,sizeof equals/sizeof equals[0],2);
    NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    const char *duplicates[][2]={{"0","0"},{"0","8"},{"2","2"},{"8","1"}};
    for (unsigned i=0;i<sizeof duplicates/sizeof duplicates[0];++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--udp-sender","thread","--udp-connect",
            "--udp-syscall","cheap","--udp-sender-inline",(char *)duplicates[i][0],
            "--udp-sender-inline",(char *)duplicates[i][1]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"udp_sender_inline","duplicate",NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void udp_sender_inline_cli_requires_all_dependencies_even_for_zero(void) {
    const char *values[]={"0","2","8"};
    for (unsigned value=0;value<sizeof values/sizeof values[0];++value)
        for (unsigned mask=0;mask<7;++mask) {
        nc_test_linux_reset();char *args[12]={"nc","--config","synthetic",
            "--udp-sender-inline",(char *)values[value]};int n=5;
        if (mask&1) {args[n++]="--udp-sender";args[n++]="thread";}
        if (mask&2) args[n++]="--udp-connect";
        if (mask&4) {args[n++]="--udp-syscall";args[n++]="cheap";}
        config_diagnostic(args,n,NC_INVALID,"udp_sender_inline","requires_sender_thread_connected_cheap",NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
    const char *bad[][5]={{"--udp-sender","inline","--udp-connect","--udp-syscall","cheap"},
        {"--udp-sender","thread","--udp-connect","--udp-syscall","default"}};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[10]={"nc","--config","synthetic","--udp-sender-inline","0"};
        for (unsigned j=0;j<5;++j) args[5+j]=(char *)bad[i][j];
        config_diagnostic(args,10,NC_INVALID,"udp_sender_inline","requires_sender_thread_connected_cheap",NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void udp_sender_cli_rejects_invalid_flags_before_config_io(void) {
    const char *bad[][12]={
        {"--udp-sender"},{"--udp-sender",""},{"--udp-sender","THREAD"},{"--udp-sender","thread "},
        {"--udp-sender=thread"},{"--udp-sender","inline","--udp-sender","inline"},
        {"--udp-sender","thread","--udp-sender","thread"},
        {"--udp-gso"},{"--udp-gso",""},{"--udp-gso","ON"},{"--udp-gso","1"},{"--udp-gso=on"},
        {"--udp-gso","off"},{"--udp-gso","on"},{"--udp-sender","inline","--udp-gso","on"},
        {"--udp-sender","thread","--udp-gso","off","--udp-gso","on"},
        {"--udp-sender","thread","--udp-gso","on","--udp-gso","on"},
        {"--udp-sender","thread","--tun-writer","udp-packet8"},
        {"--tun-writer","udp-packet8","--udp-sender","thread"},
        {"--udp-sender","thread","--udp-flow-audit","10.22.33.44:5060"},
        {"--udp-flow-audit","10.22.33.44:5060","--udp-sender","thread"},
        {"--udp-sender","thread","--tun-writer","udp-thread","--matched-window",
            "10.10.31.1:45209,10.10.31.3,0102030405060708090a0b0c0d0e0f10"},
        {"--cpu-sender"},{"--cpu-sender",""},{"--cpu-sender","64"},{"--cpu-sender","01"},
        {"--cpu-sender","+1"},{"--cpu-sender","-1"},{"--cpu-sender","1 "},{"--cpu-sender","1x"},
        {"--cpu-sender","1","--udp-sender","thread"},
        {"--cpu-sender","1","--cpu-affinity","owner=0"},
        {"--cpu-affinity","owner=0,sender=1"},
        {"--cpu-affinity","owner=0,sender=64","--udp-sender","thread"},
        {"--cpu-affinity","owner=0,sender=1,sender=2","--udp-sender","thread"},
        {"--cpu-affinity","owner=0,sender=1","--cpu-sender","2","--udp-sender","thread"},
        {"--cpu-sender","2","--cpu-affinity","owner=0,sender=1","--udp-sender","thread"},
        {"--cpu-sender","1","--cpu-sender","2","--cpu-affinity","owner=0","--udp-sender","thread"},
        {"--cpu-affinity","auto","--cpu-sender","2","--udp-connect","--udp-sender","thread"},
        {"--cpu-sender","2","--cpu-affinity","auto","--udp-connect","--udp-sender","thread"}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[18]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<12 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void udp_rx_ring_cli_bounds_and_dependencies(void) {
    const char *values[]={"256","512","1024","2048","4096"};
    for (unsigned i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--udp-connect","--udp-syscall","cheap","--udp-rx-ring",(char *)values[i]};
        char *message=NULL;size_t length=0;FILE *err=open_memstream(&message,&length);NC_ASSERT(err);
        nc_netplan p;NC_ASSERT(nc_test_cli_plan(8,args,err,&p)==0 && p.udp_rx_ring_frames==(256u<<i));
        NC_ASSERT(!fclose(err) && !length && !nc_test_journal_count);free(message);
    }
    const char *bad[][10]={
        {"--udp-rx-ring"},{"--udp-rx-ring",""},{"--udp-rx-ring","0"},{"--udp-rx-ring","128"},
        {"--udp-rx-ring","257"},{"--udp-rx-ring","8192"},{"--udp-rx-ring","-256"},
        {"--udp-rx-ring","+256"},{"--udp-rx-ring","0256"},{"--udp-rx-ring","256x"},
        {"--udp-rx-ring","256","--udp-rx-ring","256"},
        {"--udp-rx-ring","256"},
        {"--udp-connect","--udp-rx-ring","256"},
        {"--udp-syscall","cheap","--udp-rx-ring","256"},
        {"--udp-connect","--udp-syscall","cheap","--udp-rx-reader","thread","--udp-rx-ring","256"},
        {"--udp-connect","--udp-syscall","cheap","--tun-writer","udp-packet8","--udp-rx-ring","256"},
        {"--udp-connect","--udp-syscall","mmsg","--udp-rx-ring","256"}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<10 && bad[i][j];++j)args[n++]=(char *)bad[i][j];
        char *message=NULL;size_t length=0;FILE *err=open_memstream(&message,&length);NC_ASSERT(err);
        nc_netplan p;NC_ASSERT(nc_test_cli_plan(n,args,err,&p)==2);NC_ASSERT(!fclose(err));
        const char *reason=i==0 ? "reason=required" : i<10 ? "reason=range" : i==10 ? "reason=duplicate" :
            "reason=requires_connected_cheap_inline_without_packet8";
        NC_ASSERT(strstr(message,"field=udp_rx_ring") && strstr(message,reason) && !nc_test_journal_count);free(message);
    }
}
static void cheap_syscall_and_clock_cli_validate_before_config(void) {
    const char *bad[][10]={
        {"--udp-syscall"}, {"--udp-syscall",""}, {"--udp-syscall","Cheap"},
        {"--udp-syscall","read"}, {"--udp-syscall","default ",NULL},
        {"--udp-syscall","default","--udp-syscall","default"},
        {"--udp-syscall","default","--udp-syscall","cheap","--udp-connect"},
        {"--udp-connect","--udp-syscall","cheap","--udp-syscall","default"},
        {"--udp-syscall","cheap"},
        {"--udp-syscall","mmsg"},
        {"--udp-syscall","mmsg","--udp-connect","--udp-rx-layout","split2k"},
        {"--udp-syscall","mmsg","--udp-connect","--tun-writer","udp-packet8"},
        {"--udp-syscall","mmsg","--udp-connect","--udp-flow-audit","10.10.31.1:5201"},
        {"--udp-syscall","cheap","--udp-connect","--udp-rx-layout","split2k"},
        {"--udp-rx-layout","split2k","--udp-connect","--udp-syscall","cheap"},
        {"--udp-syscall","cheap","--udp-connect","--tun-writer","udp-packet8"},
        {"--tun-writer","udp-packet8","--udp-connect","--udp-syscall","cheap"},
        {"--udp-syscall","cheap","--udp-connect","--udp-flow-audit","10.10.31.1:5201"},
        {"--udp-flow-audit","10.10.31.1:5201","--udp-connect","--udp-syscall","cheap"},
        {"--clock-source"}, {"--clock-source",""}, {"--clock-source","Counter"},
        {"--clock-source","vdso"}, {"--clock-source","syscall "},
        {"--clock-source","syscall","--clock-source","syscall"},
        {"--clock-source","syscall","--clock-source","counter"},
#if defined(__arm__) || defined(__aarch64__)
        {"--clock-source","counter","--clock-source","counter"},
        {"--clock-source","counter","--clock-source","syscall"},
#endif
    };
    for (size_t i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<10 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
#if !defined(__arm__) && !defined(__aarch64__)
    nc_test_linux_reset();
    char *args[]={"nc","--config","synthetic","--clock-source","counter"};
    char *out=NULL,*err=NULL;size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute(sizeof args/sizeof *args,args,o,e)==2);fclose(o);fclose(e);
    NC_ASSERT(strstr(err,"field=clock_source") && strstr(err,"reason=unsupported") &&
              !nc_test_journal_count);
    free(out);free(err);
#endif
}
static void cheap_syscall_and_clock_cli_accept_modes_and_sender_combination(void) {
    const char *tails[][20]={
        {"--udp-syscall","default"},
        {"--clock-source","syscall"},
        {"--udp-syscall","default","--udp-rx-reader","thread","--udp-rx-layout","split2k"},
        {"--udp-syscall","default","--udp-flow-audit","10.10.31.1:5201"},
        {"--udp-connect","--udp-syscall","cheap"},
        {"--udp-syscall","cheap","--udp-rx-reader","inline","--udp-rx-layout","compact","--udp-connect"},
        {"--udp-syscall","cheap","--tun-writer","thread","--udp-sender","thread","--udp-gso","on",
         "--udp-service-diag","off","--loop-wait","epoll","--udp-connect","--cpu-affinity","auto",
         "--clock-source","syscall"},
        {"--udp-syscall","cheap","--udp-connect","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--udp-connect","--udp-syscall","cheap"},
        {"--udp-connect","--udp-syscall","mmsg"},
        {"--udp-syscall","mmsg","--udp-connect","--udp-rx-reader","thread"},
#if defined(__arm__) || defined(__aarch64__)
        {"--clock-source","counter"},
#endif
    };
    for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[32]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        for (unsigned j=0;j<20 && tails[i][j];++j) args[n++]=(char *)tails[i][j];
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,n,i==6 ? 2 : 0);
        NC_ASSERT(nc_test_calls("open")== (i==6 ? 0u : 1u));
#else
        execute(args,n,0);NC_ASSERT(nc_test_calls("open")==1);
#endif
    }
}
static void cheap_syscall_final_diag_preserves_numeric_format(void) {
    for (unsigned cheap=0;cheap<2;++cheap) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);nc_test_poll_script(0,NULL);
        char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--udp-connect","--udp-syscall","cheap"};
        FILE *capture=tmpfile(),*out=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");
        NC_ASSERT(capture && out && saved);
        NC_ASSERT(fflush(stderr)==0 && dup2(fileno(capture),STDERR_FILENO)>=0);
        int result=nc_cli_execute(cheap ? 10 : 7,args,out,capture);
        NC_ASSERT(fflush(stderr)==0 && fflush(capture)==0 && dup2(fileno(saved),STDERR_FILENO)>=0 && fclose(saved)==0);
        char log[65536];rewind(capture);size_t n=fread(log,1,sizeof log-1,capture);log[n]=0;
        NC_ASSERT(!ferror(capture) && feof(capture) && fclose(capture)==0 && fclose(out)==0 && result==0);
        const char *diag=strstr(log,"io_diag udp_gso_enabled=");NC_ASSERT(diag); /* third summary row */
        const char *fields=strstr(diag,cheap ? " udp_syscall_cheap=1 clock_counter=0 clock_counter_hz=0 clock_counter_fallbacks=0" :
            " udp_syscall_cheap=0 clock_counter=0 clock_counter_hz=0 clock_counter_fallbacks=0");
        NC_ASSERT(fields && fields<strchr(diag,'\n') && !strstr(fields+1," udp_syscall_cheap="));
        NC_ASSERT(!nc_test_open_fds());
    }
}
static void udp_sender_manual_affinity_requires_explicit_sender_cpu(void) {
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
    char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--udp-sender","thread","--cpu-affinity","owner=0"};
    execute(args,sizeof args/sizeof args[0],2);
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    NC_ASSERT(!nc_test_calls("open"));
#else
    NC_ASSERT(nc_test_calls("open")==1);
#endif
}
static void tun_writer_path_cli_defaults_and_explicit_tun(void) {
    for (unsigned explicit=0;explicit<2;++explicit) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--tun-writer-path","tun"};
        nc_netplan p={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
        NC_ASSERT(nc_test_cli_plan(explicit ? 5 : 3,args,e,&p)==0);
        NC_ASSERT(!fclose(e) && !len && !nc_test_journal_count);
        NC_ASSERT(p.tun_writer_path==NC_TUN_WRITER_PATH_TUN && p.tun_writer_mode==NC_TUN_WRITER_INLINE);
        free(err);
    }
}
static void tun_writer_gso_tcp_cli_accepts_values_and_orders(void) {
    const char *values[]={"4","8","16"};const unsigned expected[]={4,8,16};
    for (unsigned value=0;value<3;++value) for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic",
            order ? "--tun-writer" : "--tun-writer-gso-tcp",order ? "thread" : (char *)values[value],
            "--tun-writer-path","packet",
            order ? "--tun-writer-gso-tcp" : "--tun-writer",order ? (char *)values[value] : "thread"};
        nc_netplan p={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
        NC_ASSERT(nc_test_cli_plan(9,args,e,&p)==0);
        NC_ASSERT(!fclose(e) && !len && !nc_test_journal_count);free(err);
        NC_ASSERT(p.tun_writer_gso_tcp==expected[value] && p.tun_writer_path==NC_TUN_WRITER_PATH_PACKET &&
            p.tun_writer_mode==NC_TUN_WRITER_THREAD && !p.tun_writer_gso_psh);
    }
}
static void tun_writer_gso_psh_cli_accepts_values_and_orders(void) {
    const char *values[]={"4","8","16"};const unsigned expected[]={4,8,16};
    for (unsigned value=0;value<3;++value) for (unsigned order=0;order<2;++order)
        for (unsigned flows=0;flows<2;++flows) {
        nc_test_linux_reset();char *args[13]={"nc","--config","synthetic"};int n=3;
        if (!order) args[n++]="--tun-writer-gso-psh";
        args[n++]="--tun-writer-gso-tcp";args[n++]=(char *)values[value];
        args[n++]="--tun-writer";args[n++]="thread";
        args[n++]="--tun-writer-path";args[n++]="packet";
        if (flows) {args[n++]="--tun-writer-gso-flows";args[n++]="4";}
        if (order) args[n++]="--tun-writer-gso-psh";
        nc_netplan p={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
        NC_ASSERT(!nc_test_cli_plan(n,args,e,&p) && !fclose(e) && !len && !nc_test_journal_count);free(err);
        NC_ASSERT(p.tun_writer_gso_psh && p.tun_writer_gso_tcp==expected[value] &&
            p.tun_writer_mode==NC_TUN_WRITER_THREAD && p.tun_writer_path==NC_TUN_WRITER_PATH_PACKET &&
            p.tun_writer_gso_flows==(flows ? 4u : 0u));
    }
}
static void tun_writer_gso_psh_cli_rejects_before_config(void) {
    nc_test_linux_reset();char *dependency[]={"nc","--config","synthetic","--tun-writer-gso-psh"};
    config_diagnostic(dependency,4,NC_INVALID,"tun_writer_gso_psh","gso_tcp_required",NULL);
    NC_ASSERT(!nc_test_journal_count);
    nc_test_linux_reset();char *duplicate[]={"nc","--config","synthetic","--tun-writer-gso-psh","--tun-writer-gso-psh"};
    config_diagnostic(duplicate,5,NC_INVALID,"tun_writer_gso_psh","duplicate",NULL);
    NC_ASSERT(!nc_test_journal_count);
    nc_test_linux_reset();char *value[]={"nc","--config","synthetic","--tun-writer-gso-psh","1"};
    config_diagnostic(value,5,NC_INVALID,"argv","option",NULL);
    NC_ASSERT(!nc_test_journal_count);
    nc_test_linux_reset();char *equals[]={"nc","--config","synthetic","--tun-writer-gso-psh=1"};
    config_diagnostic(equals,4,NC_INVALID,"argv","option",NULL);
    NC_ASSERT(!nc_test_journal_count);
}
static void tun_writer_gso_psh_netplan_requires_tcp_before_io(void) {
    nc_settings s;nc_test_settings(&s);
    nc_netplan p={.tun_routes={{4,{10,10,31,1},32}},.route_count=1,
        .router_gateway4={4,{172,31,32,1}},.tun_writer_mode=NC_TUN_WRITER_THREAD,
        .tun_writer_path=NC_TUN_WRITER_PATH_PACKET};
    NC_ASSERT(!p.tun_writer_gso_psh);
    p.tun_writer_gso_psh=true;nc_test_linux_reset();nc_linux *io=NULL;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID && nc_linux_open(&s,&p,&io)==NC_INVALID);
    NC_ASSERT(!io && !nc_test_journal_count);
    p.tun_writer_gso_tcp=8;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#else
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
#endif
}
static void tun_writer_gso_options_cli_values_and_dependencies(void) {
    const char *options[]={"--tun-writer-gso-flows","--tun-writer-gso-busy"};
    const char *fields[]={"tun_writer_gso_flows","tun_writer_gso_busy"};
    for (unsigned option=0;option<2;++option) {
        const char *bad[]={"","0","-1","+1","01","100","9 ","x"};
        for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
            nc_test_linux_reset();char *args[]={"nc","--config","synthetic",(char *)options[option],(char *)bad[i]};
            config_diagnostic(args,5,NC_INVALID,fields[option],"range",NULL);
        }
        nc_test_linux_reset();char *missing[]={"nc","--config","synthetic",(char *)options[option]};
        config_diagnostic(missing,4,NC_INVALID,fields[option],"required",NULL);
        nc_test_linux_reset();char *duplicate[]={"nc","--config","synthetic",(char *)options[option],"1",(char *)options[option],"1"};
        config_diagnostic(duplicate,7,NC_INVALID,fields[option],"duplicate",NULL);
        nc_test_linux_reset();char *dependency[]={"nc","--config","synthetic",(char *)options[option],"1"};
        config_diagnostic(dependency,5,NC_INVALID,fields[option],"gso_tcp_required",NULL);
    }
    nc_test_linux_reset();char *no_clock[]={"nc","--config","synthetic","--tun-writer","thread",
        "--tun-writer-path","packet","--tun-writer-gso-tcp","8","--tun-writer-gso-busy","60"};
    config_diagnostic(no_clock,11,NC_INVALID,"tun_writer_gso_busy","counter_required",NULL);
    nc_test_linux_reset();char *no_path[]={"nc","--config","synthetic","--tun-packet-nohook"};
    config_diagnostic(no_path,4,NC_INVALID,"tun_packet_nohook","packet_required",NULL);
    nc_test_linux_reset();char *repeat[]={"nc","--config","synthetic","--tun-packet-nohook","--tun-packet-nohook"};
    config_diagnostic(repeat,5,NC_INVALID,"tun_packet_nohook","duplicate",NULL);
    for (unsigned flows=1;flows<=8;++flows) for (unsigned reverse=0;reverse<2;++reverse) {
        char count[2]={(char)('0'+flows),0};
        char *args[]={"nc","--config","synthetic","--tun-writer","thread","--tun-writer-path","packet",
            reverse ? "--tun-writer-gso-flows" : "--tun-writer-gso-tcp",reverse ? count : "8",
            reverse ? "--tun-writer-gso-tcp" : "--tun-writer-gso-flows",reverse ? "8" : count,
            "--tun-packet-nohook","--clock-source","counter","--tun-writer-gso-busy",flows==1 ? "1" : "99"};
        nc_test_linux_reset();nc_netplan plan={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
#if defined(__arm__) || defined(__aarch64__)
        const int argc=16;
#else
        const int argc=12;
#endif
        NC_ASSERT(!nc_test_cli_plan(argc,args,e,&plan) && !fclose(e) && !len && !nc_test_journal_count);free(err);
        NC_ASSERT(plan.tun_writer_gso_flows==flows && plan.tun_writer_gso_tcp==8 && plan.tun_packet_nohook);
#if defined(__arm__) || defined(__aarch64__)
        NC_ASSERT(plan.tun_writer_gso_busy==(flows==1 ? 1u : 99u) && plan.clock_counter);
#else
        NC_ASSERT(!plan.tun_writer_gso_busy && !plan.clock_counter);
        config_diagnostic(args,16,NC_INVALID,"clock_source","unsupported",NULL);
#endif
    }
    nc_test_linux_reset();char *nine[]={"nc","--config","synthetic","--tun-writer-gso-flows","9"};
    config_diagnostic(nine,5,NC_INVALID,"tun_writer_gso_flows","range",NULL);
    nc_test_linux_reset();char *plain[]={"nc","--config","synthetic","--tun-writer","thread","--tun-writer-path","packet","--tun-packet-nohook"};
    nc_netplan plan={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
    NC_ASSERT(!nc_test_cli_plan(8,plain,e,&plan) && !fclose(e) && !len && plan.tun_packet_nohook && !plan.tun_writer_gso_tcp && !plan.tun_writer_tx_ring);free(err);
    nc_test_linux_reset();char *txr_no_path[]={"nc","--config","synthetic","--tun-writer-tx-ring"};
    config_diagnostic(txr_no_path,4,NC_INVALID,"tun_writer_tx_ring","packet_required",NULL);
    nc_test_linux_reset();char *txr_repeat[]={"nc","--config","synthetic","--tun-writer-tx-ring","--tun-writer-tx-ring"};
    config_diagnostic(txr_repeat,5,NC_INVALID,"tun_writer_tx_ring","duplicate",NULL);
    nc_test_linux_reset();char *txr_ok[]={"nc","--config","synthetic","--tun-writer","thread","--tun-writer-path","packet","--tun-writer-tx-ring"};
    plan=(nc_netplan){0};err=NULL;len=0;e=open_memstream(&err,&len);NC_ASSERT(e);
    NC_ASSERT(!nc_test_cli_plan(8,txr_ok,e,&plan) && !fclose(e) && !len && plan.tun_writer_tx_ring && plan.tun_writer_path==NC_TUN_WRITER_PATH_PACKET);free(err);
    nc_test_linux_reset();char *rxgso_dup[]={"nc","--config","synthetic","--tun-rx-gso","--tun-rx-gso"};
    config_diagnostic(rxgso_dup,5,NC_INVALID,"tun_rx_gso","duplicate",NULL);
    nc_test_linux_reset();char *rxgso_off[]={"nc","--config","synthetic","--tun-writer","udp-thread","--tun-offload","tcp","--tun-rx-gso"};
    config_diagnostic(rxgso_off,8,NC_INVALID,"tun_rx_gso","incompatible_offload",NULL);
    nc_test_linux_reset();char *rxgso_p8[]={"nc","--config","synthetic","--tun-writer","udp-packet8","--tun-rx-gso"};
    config_diagnostic(rxgso_p8,6,NC_INVALID,"tun_rx_gso","incompatible_writer",NULL);
    nc_test_linux_reset();char *rxgso_ok[]={"nc","--config","synthetic","--tun-writer","thread","--tun-writer-path","packet","--tun-writer-tx-ring","--tun-rx-gso"};
    plan=(nc_netplan){0};err=NULL;len=0;e=open_memstream(&err,&len);NC_ASSERT(e);
    NC_ASSERT(!nc_test_cli_plan(9,rxgso_ok,e,&plan) && !fclose(e) && !len && plan.tun_rx_gso && plan.tun_writer_tx_ring);free(err);
}
static void tun_writer_gso_drop_cli_values_defaults_and_dependencies(void) {
    const char *values[]={"50","300","1000","5000"};
    const unsigned expected[]={50,300,1000,5000};
    for (unsigned value=0;value<4;++value) for (unsigned reverse=0;reverse<2;++reverse) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--tun-writer","thread","--tun-writer-path","packet",
            reverse ? "--tun-writer-gso-drop-ms" : "--tun-writer-gso-tcp",reverse ? (char *)values[value] : "8",
            reverse ? "--tun-writer-gso-tcp" : "--tun-writer-gso-drop-ms",reverse ? "8" : (char *)values[value]};
        nc_netplan plan={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
        NC_ASSERT(!nc_test_cli_plan(11,args,e,&plan) && !fclose(e) && !len && !nc_test_journal_count);
        NC_ASSERT(plan.tun_writer_gso_drop_ms==expected[value] && plan.tun_writer_gso_tcp==8 &&
            !plan.tun_writer_gso_busy && !plan.clock_counter);free(err);
    }
    nc_test_linux_reset();char *plain[]={"nc","--config","synthetic","--tun-writer","thread",
        "--tun-writer-path","packet","--tun-writer-gso-tcp","8"};
    nc_netplan plan={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
    NC_ASSERT(!nc_test_cli_plan(9,plain,e,&plan) && !fclose(e) && !len && !plan.tun_writer_gso_drop_ms);
    NC_ASSERT(!nc_test_journal_count);free(err);
    const char *bad[]={"","0","49","5001","-50","+50","050","50 ","x","4294967296","99999999999999999999"};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--tun-writer-gso-drop-ms",(char *)bad[i]};
        config_diagnostic(args,5,NC_INVALID,"tun_writer_gso_drop_ms","range",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();char *missing[]={"nc","--config","synthetic","--tun-writer-gso-drop-ms"};
    config_diagnostic(missing,4,NC_INVALID,"tun_writer_gso_drop_ms","required",NULL);
    nc_test_linux_reset();char *duplicate[]={"nc","--config","synthetic","--tun-writer-gso-drop-ms","50",
        "--tun-writer-gso-drop-ms","300"};
    config_diagnostic(duplicate,7,NC_INVALID,"tun_writer_gso_drop_ms","duplicate",NULL);
    nc_test_linux_reset();char *dependency[]={"nc","--config","synthetic","--tun-writer-gso-drop-ms","300"};
    config_diagnostic(dependency,5,NC_INVALID,"tun_writer_gso_drop_ms","gso_tcp_required",NULL);
    NC_ASSERT(!nc_test_journal_count);
#if defined(__arm__) || defined(__aarch64__)
    nc_test_linux_reset();char *both[]={"nc","--config","synthetic","--tun-writer","thread",
        "--tun-writer-path","packet","--tun-writer-gso-tcp","8","--tun-writer-gso-busy","50",
        "--clock-source","counter","--tun-writer-gso-drop-ms","300"};
    err=NULL;len=0;e=open_memstream(&err,&len);NC_ASSERT(e);
    NC_ASSERT(!nc_test_cli_plan(15,both,e,&plan) && !fclose(e) && !len && !nc_test_journal_count);
    NC_ASSERT(plan.tun_writer_gso_drop_ms==300 && plan.tun_writer_gso_busy==50 && plan.clock_counter);free(err);
#endif
}
static void tun_writer_gso_tcp_cli_rejects_before_config(void) {
    const char *bad[]={"","0","1","2","3","5","7","9","15","17","32","04","8 ","-4","+4","tcp"};
    for (unsigned value=0;value<sizeof bad/sizeof bad[0];++value) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--tun-writer-gso-tcp",(char *)bad[value]};
        config_diagnostic(args,5,NC_INVALID,"tun_writer_gso_tcp","range",NULL);
        NC_ASSERT(!nc_test_calls("open"));
    }
    nc_test_linux_reset();char *missing[]={"nc","--config","synthetic","--tun-writer-gso-tcp"};
    config_diagnostic(missing,4,NC_INVALID,"tun_writer_gso_tcp","required",NULL);
    nc_test_linux_reset();char *duplicate[]={"nc","--config","synthetic","--tun-writer-gso-tcp","8","--tun-writer-gso-tcp","16"};
    config_diagnostic(duplicate,7,NC_INVALID,"tun_writer_gso_tcp","duplicate",NULL);
    for (unsigned order=0;order<2;++order) for (unsigned variant=0;variant<3;++variant) {
        nc_test_linux_reset();char *args[12]={"nc","--config","synthetic"};int n=3;
        if (!order) {args[n++]="--tun-writer-gso-tcp";args[n++]="8";}
        if (variant!=0) {args[n++]="--tun-writer";args[n++]="thread";}
        if (variant!=1) {args[n++]="--tun-writer-path";args[n++]="packet";}
        if (variant==2) {args[n++]="--tun-offload";args[n++]="tcp";}
        if (order) {args[n++]="--tun-writer-gso-tcp";args[n++]="8";}
        config_diagnostic(args,n,NC_INVALID,"tun_writer_gso_tcp",
            variant==0 ? "thread_required" : variant==1 ? "packet_required" : "incompatible_offload",NULL);
        NC_ASSERT(!nc_test_calls("open"));
    }
}
static void tun_writer_path_cli_rejects_invalid_before_config(void) {
    const char *bad[]={"","PACKET","Packet","packet "," tun","raw","0"};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--tun-writer-path",(char *)bad[i]};
        config_diagnostic(args,5,NC_INVALID,"tun_writer_path","mode",NULL);
        NC_ASSERT(!nc_test_calls("open"));
    }
    nc_test_linux_reset();
    char *missing[]={"nc","--config","synthetic","--tun-writer-path"};
    config_diagnostic(missing,4,NC_INVALID,"tun_writer_path","required",NULL);
    const char *values[]={"tun","packet"};
    for (unsigned i=0;i<2;++i) {
        nc_test_linux_reset();
        char *duplicate[]={"nc","--config","synthetic","--tun-writer-path",(char *)values[i],
            "--tun-writer-path","tun"};
        config_diagnostic(duplicate,7,NC_INVALID,"tun_writer_path","duplicate",NULL);
    }
    nc_test_linux_reset();
    char *equals[]={"nc","--config","synthetic","--tun-writer-path=packet"};
    config_diagnostic(equals,4,NC_INVALID,"argv","option",NULL);
}
static void tun_writer_path_cli_checks_dependencies_in_both_orders(void) {
    const char *modes[]={NULL,"inline","udp-thread","udp-hybrid","udp-adaptive","udp-packet8"};
    for (unsigned mode=0;mode<sizeof modes/sizeof modes[0];++mode) for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();
        char *args[10]={"nc","--config","synthetic"};int n=3;
        if (!order) {args[n++]="--tun-writer-path";args[n++]="packet";}
        if (modes[mode]) {args[n++]="--tun-writer";args[n++]=(char *)modes[mode];}
        if (order) {args[n++]="--tun-writer-path";args[n++]="packet";}
        config_diagnostic(args,n,NC_INVALID,"tun_writer_path","thread_required",NULL);
        NC_ASSERT(!nc_test_calls("open"));
    }
    for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();
        char *args[12]={"nc","--config","synthetic","--tun-writer","thread"};int n=5;
        if (!order) {args[n++]="--tun-writer-path";args[n++]="packet";}
        args[n++]="--tun-offload";args[n++]="tcp";
        if (order) {args[n++]="--tun-writer-path";args[n++]="packet";}
        config_diagnostic(args,n,NC_INVALID,"tun_writer_path","incompatible_offload",NULL);
        NC_ASSERT(!nc_test_calls("open"));
    }
}
static void tun_writer_path_cli_accepts_queue_and_sender_combination(void) {
    for (unsigned egress=0;egress<2;++egress) for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();
        char *args[40]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        /* The S1 stand always runs the client in egress mode. */
        if (egress) {args[n++]="--router-egress-source";args[n++]="10.10.31.9/32";}
        if (!order) {args[n++]="--tun-writer-path";args[n++]="packet";}
        const char *flags[]={"--tun-writer","thread","--tun-writers","2","--tun-writer-resume","8",
            "--tun-writer-overflow","inline","--tun-writer-idle-inline","1500","--tun-spill-depth","16",
            "--udp-sender","thread","--udp-gso","on","--udp-connect","--udp-syscall","cheap"};
        for (unsigned i=0;i<sizeof flags/sizeof flags[0];++i) args[n++]=(char *)flags[i];
        if (order) {args[n++]="--tun-writer-path";args[n++]="packet";}
        bool accepted=true;
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        accepted=false;
#endif
        nc_netplan p={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
        NC_ASSERT(nc_test_cli_plan(n,args,e,&p)==(accepted ? 0 : 2));
        NC_ASSERT(!fclose(e) && !nc_test_journal_count);free(err);
        if (accepted) {
            NC_ASSERT(p.tun_writer_path==NC_TUN_WRITER_PATH_PACKET && p.tun_writer_mode==NC_TUN_WRITER_THREAD);
            NC_ASSERT(p.tun_writers==2 && p.tun_writer_resume==8 && p.tun_writer_idle_inline==1500);
            NC_ASSERT(p.tun_writer_overflow==NC_TUN_OVERFLOW_INLINE && p.tun_spill_depth==16);
            NC_ASSERT(p.udp_sender_mode==NC_UDP_SENDER_THREAD && p.udp_gso && p.udp_connect && p.udp_syscall_cheap);
        }
        /* The synthetic profile is not an egress profile; egress is checked at plan level. */
        if (!egress) {
            nc_test_config_input(nc_test_ini_awg31);execute(args,n,accepted ? 0 : 2);
            NC_ASSERT(nc_test_calls("open")== (accepted ? 1u : 0u));
        }
    }
}
static void tun_writer_idle_inline_cli_accepts_range_and_any_flag_order(void) {
    const char *values[]={"0","1","9","10","511","512","1499","1500"};
    const unsigned expected[]={0,1,9,10,511,512,1499,1500};
    for (unsigned value=0;value<sizeof values/sizeof values[0];++value)
        for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1",
            order ? "--tun-writer" : "--tun-writer-idle-inline",order ? "thread" : (char *)values[value],
            order ? "--tun-writer-idle-inline" : "--tun-writer",order ? (char *)values[value] : "thread"};
        bool accepted=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        accepted=false;
#endif
        nc_netplan p={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
        NC_ASSERT(nc_test_cli_plan(sizeof args/sizeof args[0],args,e,&p)==(accepted ? 0 : 2));
        NC_ASSERT(!fclose(e) && !nc_test_journal_count);free(err);
        if (accepted) NC_ASSERT(p.tun_writer_idle_inline==expected[value] && p.tun_writer_mode==NC_TUN_WRITER_THREAD &&
            p.tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_ANY);
        nc_test_config_input(nc_test_ini_awg31);execute(args,sizeof args/sizeof args[0],accepted ? 0 : 2);
        NC_ASSERT(nc_test_calls("open")== (accepted ? 1u : 0u));
    }
}
static void tun_writer_idle_inline_cli_rejects_malformed_before_config(void) {
    const char *values[]={"","1501","4294967296","99999999999999999999999999",
        "00","01","0512","01500","-1","+1","1 "," 1","1x","1.0","0x1","1\n"};
    for (unsigned i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--tun-writer","thread",
            "--tun-writer-idle-inline",(char *)values[i]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"tun_writer_idle_inline","range",values[i]);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
    nc_test_linux_reset();
    char *missing[]={"nc","--config","synthetic","--tun-writer-idle-inline"};
    config_diagnostic(missing,sizeof missing/sizeof missing[0],NC_INVALID,"tun_writer_idle_inline","required",NULL);
    NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    nc_test_linux_reset();
    char *equals[]={"nc","--config","synthetic","--tun-writer-idle-inline=512"};
    execute(equals,sizeof equals/sizeof equals[0],2);
    NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    const char *duplicates[][2]={{"0","0"},{"0","1500"},{"512","512"},{"1500","1"}};
    for (unsigned i=0;i<sizeof duplicates/sizeof duplicates[0];++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--tun-writer","thread",
            "--tun-writer-idle-inline",(char *)duplicates[i][0],
            "--tun-writer-idle-inline",(char *)duplicates[i][1]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"tun_writer_idle_inline","duplicate",NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void tun_writer_idle_inline_cli_requires_plain_thread_even_for_zero(void) {
    const char *values[]={"0","512","1500"};
    const char *modes[]={NULL,"inline","udp-thread","udp-hybrid","udp-adaptive","udp-packet8","thread"};
    for (unsigned value=0;value<sizeof values/sizeof values[0];++value)
        for (unsigned mode=0;mode<sizeof modes/sizeof modes[0];++mode) for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();char *args[11]={"nc","--config","synthetic"};int n=3;
        if (!order) {args[n++]="--tun-writer-idle-inline";args[n++]=(char *)values[value];}
        if (modes[mode]) {args[n++]="--tun-writer";args[n++]=(char *)modes[mode];}
        if (mode==6) {args[n++]="--tun-offload";args[n++]="tcp";}
        if (order) {args[n++]="--tun-writer-idle-inline";args[n++]=(char *)values[value];}
        config_diagnostic(args,n,NC_INVALID,"tun_writer_idle_inline",mode==6 ? "incompatible_offload" : "thread_required",NULL);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void tun_writer_idle_inline_cli_accepts_queue_and_sender_combination(void) {
    for (unsigned options=0;options<4;++options) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[36]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--tun-writer","thread","--tun-writers","2",
            "--udp-sender","thread","--udp-gso","on","--udp-service-diag","off","--udp-syscall","cheap",
            "--tun-writer-resume","8","--udp-connect","--cpu-affinity","auto",
            "--tun-writer-idle-inline","1500"};int n=27;
        if (options&1) {args[n++]="--tun-writer-overflow";args[n++]="inline";}
        if (options&2) {args[n++]="--tun-spill-depth";args[n++]="16";}
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,n,2);NC_ASSERT(!nc_test_calls("open"));
#elif defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        execute(args,n,2);NC_ASSERT(nc_test_calls("open")==1);
#else
        execute(args,n,0);NC_ASSERT(nc_test_calls("open")==1);
#endif
    }
}
static void tun_writer_idle_inline_proto_cli_accepts_modes_and_any_flag_order(void) {
    const char *values[]={"any","udp"};
    const nc_tun_idle_inline_proto expected[]={NC_TUN_IDLE_INLINE_ANY,NC_TUN_IDLE_INLINE_UDP};
    const unsigned orders[][3]={{0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}};
    for (unsigned value=0;value<2;++value) for (unsigned order=0;order<6;++order) {
        nc_test_linux_reset();
        char *args[14]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        const char *options[][2]={{"--tun-writer","thread"},{"--tun-writer-idle-inline","1500"},
            {"--tun-writer-idle-inline-proto",values[value]}};
        for (unsigned i=0;i<3;++i) {
            args[n++]=(char *)options[orders[order][i]][0];args[n++]=(char *)options[orders[order][i]][1];
        }
        bool accepted=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        accepted=false;
#endif
        nc_netplan p={0};char *message=NULL;size_t len=0;FILE *err=open_memstream(&message,&len);NC_ASSERT(err);
        NC_ASSERT(nc_test_cli_plan(n,args,err,&p)==(accepted ? 0 : 2));
        NC_ASSERT(!fclose(err) && !nc_test_journal_count);free(message);
        if (accepted) NC_ASSERT(p.tun_writer_idle_inline==1500 && p.tun_writer_idle_inline_proto==expected[value]);
        nc_test_config_input(nc_test_ini_awg31);execute(args,n,accepted ? 0 : 2);
        NC_ASSERT(nc_test_calls("open")== (accepted ? 1u : 0u));
    }
}
static void tun_writer_idle_inline_proto_cli_rejects_malformed_before_config(void) {
    const char *values[]={"","tcp","UDP","ANY"," udp","udp ","any\n","udp|any","0"};
    for (unsigned i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--tun-writer-idle-inline-proto",(char *)values[i]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"tun_writer_idle_inline_proto","mode",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();char *missing[]={"nc","--config","synthetic","--tun-writer-idle-inline-proto"};
    config_diagnostic(missing,sizeof missing/sizeof missing[0],NC_INVALID,"tun_writer_idle_inline_proto","required",NULL);
    NC_ASSERT(!nc_test_journal_count);
    nc_test_linux_reset();char *equals[]={"nc","--config","synthetic","--tun-writer-idle-inline-proto=udp"};
    config_diagnostic(equals,sizeof equals/sizeof equals[0],NC_INVALID,"argv","option",NULL);
    NC_ASSERT(!nc_test_journal_count);
    const char *duplicates[][2]={{"any","any"},{"any","udp"},{"udp","any"},{"udp","udp"}};
    for (unsigned i=0;i<4;++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic",
            "--tun-writer-idle-inline-proto",(char *)duplicates[i][0],
            "--tun-writer-idle-inline-proto",(char *)duplicates[i][1]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"tun_writer_idle_inline_proto","duplicate",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void tun_writer_idle_inline_proto_cli_requires_nonzero_idle_in_any_order(void) {
    const char *values[]={"any","udp"};
    for (unsigned value=0;value<2;++value) for (unsigned idle=0;idle<2;++idle)
        for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();char *args[9]={"nc","--config","synthetic","--tun-writer","thread"};int n=5;
        if (!order) {args[n++]="--tun-writer-idle-inline-proto";args[n++]=(char *)values[value];}
        if (idle) {args[n++]="--tun-writer-idle-inline";args[n++]="0";}
        if (order) {args[n++]="--tun-writer-idle-inline-proto";args[n++]=(char *)values[value];}
        config_diagnostic(args,n,NC_INVALID,"tun_writer_idle_inline_proto","idle_inline_required",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void tun_writer_idle_busy_cli_rejects_malformed_before_config(void) {
    const char *values[]={"","0","00","01","040","100","4294967296","99999999999999999999999999",
        "-1","+1","1 "," 1","1x","1.0","0x1","1\n"};
    for (unsigned i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--tun-writer-idle-busy",(char *)values[i]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"tun_writer_idle_busy","range",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();char *missing[]={"nc","--config","synthetic","--tun-writer-idle-busy"};
    config_diagnostic(missing,sizeof missing/sizeof missing[0],NC_INVALID,"tun_writer_idle_busy","required",NULL);
    NC_ASSERT(!nc_test_journal_count);
    nc_test_linux_reset();char *equals[]={"nc","--config","synthetic","--tun-writer-idle-busy=40"};
    config_diagnostic(equals,sizeof equals/sizeof equals[0],NC_INVALID,"argv","option",NULL);
    NC_ASSERT(!nc_test_journal_count);
    const char *duplicates[][2]={{"1","1"},{"40","60"},{"99","1"}};
    for (unsigned i=0;i<sizeof duplicates/sizeof duplicates[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic",
            "--tun-writer-idle-busy",(char *)duplicates[i][0],"--tun-writer-idle-busy",(char *)duplicates[i][1]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"tun_writer_idle_busy","duplicate",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void tun_writer_idle_busy_cli_requires_nonzero_idle_and_counter_in_any_order(void) {
    const char *values[]={"1","9","10","40","60","98","99"};
    for (unsigned value=0;value<sizeof values/sizeof values[0];++value)
        for (unsigned idle=0;idle<3;++idle) for (unsigned clock=0;clock<2;++clock)
            for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic","--tun-writer","thread"};int n=5;
        if (!order) {args[n++]="--tun-writer-idle-busy";args[n++]=(char *)values[value];}
        if (idle) {args[n++]="--tun-writer-idle-inline";args[n++]=idle==1 ? "0" : "1500";}
        if (clock) {args[n++]="--clock-source";args[n++]="syscall";}
        if (order) {args[n++]="--tun-writer-idle-busy";args[n++]=(char *)values[value];}
        config_diagnostic(args,n,NC_INVALID,"tun_writer_idle_busy",idle==2 ? "counter_required" : "idle_inline_required",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void tun_writer_idle_busy_cli_preserves_default_and_counter_target_checks(void) {
    nc_test_linux_reset();char *defaults[]={"nc","--config","synthetic","--tun-writer","thread",
        "--tun-writer-idle-inline","1500"};
    nc_netplan p={0};char *message=NULL;size_t len=0;FILE *err=open_memstream(&message,&len);NC_ASSERT(err);
    bool accepted=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    accepted=false;
#endif
    NC_ASSERT(nc_test_cli_plan(sizeof defaults/sizeof defaults[0],defaults,err,&p)==(accepted ? 0 : 2));
    NC_ASSERT(!fclose(err) && !nc_test_journal_count);free(message);
    if (accepted) NC_ASSERT(!p.tun_writer_idle_busy && p.tun_writer_idle_inline==1500 && !p.clock_counter);
    const char *values[]={"1","40","60","99"};
    const unsigned expected[]={1,40,60,99};
    const unsigned orders[][3]={{0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}};
    for (unsigned value=0;value<sizeof values/sizeof values[0];++value)
        for (unsigned order=0;order<sizeof orders/sizeof orders[0];++order) {
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic","--tun-writer","thread"};int n=5;
        const char *options[][2]={{"--tun-writer-idle-busy",values[value]},
            {"--tun-writer-idle-inline","1500"},{"--clock-source","counter"}};
        for (unsigned i=0;i<3;++i) {
            args[n++]=(char *)options[orders[order][i]][0];args[n++]=(char *)options[orders[order][i]][1];
        }
        message=NULL;len=0;err=open_memstream(&message,&len);NC_ASSERT(err);p=(nc_netplan){0};
#if defined(__arm__) || defined(__aarch64__)
        NC_ASSERT(nc_test_cli_plan(n,args,err,&p)==(accepted ? 0 : 2));
        if (accepted) NC_ASSERT(p.tun_writer_idle_busy==expected[value] && p.tun_writer_idle_inline==1500 && p.clock_counter);
#else
        (void)expected;
        NC_ASSERT(nc_test_cli_plan(n,args,err,&p)==2);
#endif
        NC_ASSERT(!fclose(err) && !nc_test_journal_count);
#if !defined(__arm__) && !defined(__aarch64__)
        NC_ASSERT(strstr(message,"field=clock_source") && strstr(message,"reason=unsupported"));
#endif
        free(message);
    }
}
static void tun_writer_idle_busy_tcp_cli_rejects_malformed_before_config(void) {
    const char *values[]={"","0","00","01","040","100","4294967296","99999999999999999999999999",
        "-1","+1","1 "," 1","1x","1.0","0x1","1\n"};
    for (unsigned i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--tun-writer-idle-busy-tcp",(char *)values[i]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"tun_writer_idle_busy_tcp","range",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();char *missing[]={"nc","--config","synthetic","--tun-writer-idle-busy-tcp"};
    config_diagnostic(missing,sizeof missing/sizeof missing[0],NC_INVALID,"tun_writer_idle_busy_tcp","required",NULL);
    NC_ASSERT(!nc_test_journal_count);
    nc_test_linux_reset();char *equals[]={"nc","--config","synthetic","--tun-writer-idle-busy-tcp=40"};
    config_diagnostic(equals,sizeof equals/sizeof equals[0],NC_INVALID,"argv","option",NULL);
    NC_ASSERT(!nc_test_journal_count);
    const char *duplicates[][2]={{"1","1"},{"40","60"},{"99","1"}};
    for (unsigned i=0;i<sizeof duplicates/sizeof duplicates[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic",
            "--tun-writer-idle-busy-tcp",(char *)duplicates[i][0],"--tun-writer-idle-busy-tcp",(char *)duplicates[i][1]};
        config_diagnostic(args,sizeof args/sizeof args[0],NC_INVALID,"tun_writer_idle_busy_tcp","duplicate",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void tun_writer_idle_busy_tcp_cli_requires_nonzero_idle_and_counter_in_any_order(void) {
    const char *values[]={"1","9","10","40","60","98","99"};
    for (unsigned value=0;value<sizeof values/sizeof values[0];++value)
        for (unsigned idle=0;idle<3;++idle) for (unsigned clock=0;clock<2;++clock)
            for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic","--tun-writer","thread"};int n=5;
        if (!order) {args[n++]="--tun-writer-idle-busy-tcp";args[n++]=(char *)values[value];}
        if (idle) {args[n++]="--tun-writer-idle-inline";args[n++]=idle==1 ? "0" : "1500";}
        if (clock) {args[n++]="--clock-source";args[n++]="syscall";}
        if (order) {args[n++]="--tun-writer-idle-busy-tcp";args[n++]=(char *)values[value];}
        config_diagnostic(args,n,NC_INVALID,"tun_writer_idle_busy_tcp",idle==2 ? "counter_required" : "idle_inline_required",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void tun_writer_idle_busy_tcp_cli_preserves_default_and_counter_target_checks(void) {
    nc_test_linux_reset();char *defaults[]={"nc","--config","synthetic","--tun-writer","thread",
        "--tun-writer-idle-inline","1500"};
    nc_netplan p={0};char *message=NULL;size_t len=0;FILE *err=open_memstream(&message,&len);NC_ASSERT(err);
    bool accepted=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    accepted=false;
#endif
    NC_ASSERT(nc_test_cli_plan(sizeof defaults/sizeof defaults[0],defaults,err,&p)==(accepted ? 0 : 2));
    NC_ASSERT(!fclose(err) && !nc_test_journal_count);free(message);
    if (accepted) NC_ASSERT(!p.tun_writer_idle_busy_tcp && p.tun_writer_idle_inline==1500 && !p.clock_counter);
    const char *values[]={"1","40","55","99"};
    const unsigned expected[]={1,40,55,99};
    const unsigned orders[][3]={{0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}};
    for (unsigned value=0;value<sizeof values/sizeof values[0];++value)
        for (unsigned order=0;order<sizeof orders/sizeof orders[0];++order)
            for (unsigned both=0;both<2;++both) for (unsigned proto=0;proto<2;++proto) {
        nc_test_linux_reset();char *args[16]={"nc","--config","synthetic","--tun-writer","thread"};int n=5;
        if (both) {args[n++]="--tun-writer-idle-busy";args[n++]="60";}
        if (proto) {args[n++]="--tun-writer-idle-inline-proto";args[n++]="any";}
        const char *options[][2]={{"--tun-writer-idle-busy-tcp",values[value]},
            {"--tun-writer-idle-inline","1500"},{"--clock-source","counter"}};
        for (unsigned i=0;i<3;++i) {
            args[n++]=(char *)options[orders[order][i]][0];args[n++]=(char *)options[orders[order][i]][1];
        }
        message=NULL;len=0;err=open_memstream(&message,&len);NC_ASSERT(err);p=(nc_netplan){0};
#if defined(__arm__) || defined(__aarch64__)
        NC_ASSERT(nc_test_cli_plan(n,args,err,&p)==(accepted ? 0 : 2));
        if (accepted) NC_ASSERT(p.tun_writer_idle_busy_tcp==expected[value] &&
            p.tun_writer_idle_busy==(both ? 60u : 0u) && p.tun_writer_idle_inline==1500 &&
            p.tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_ANY && p.clock_counter);
#else
        (void)expected;
        NC_ASSERT(nc_test_cli_plan(n,args,err,&p)==2);
#endif
        NC_ASSERT(!fclose(err) && !nc_test_journal_count);
#if !defined(__arm__) && !defined(__aarch64__)
        NC_ASSERT(strstr(message,"field=clock_source") && strstr(message,"reason=unsupported"));
#endif
        free(message);
    }
}
static void tun_writer_idle_busy_tcp_cli_rejects_udp_proto_in_any_order(void) {
    const unsigned orders[][3]={{0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}};
    for (unsigned order=0;order<sizeof orders/sizeof orders[0];++order) {
        nc_test_linux_reset();char *args[11]={"nc","--config","synthetic","--tun-writer","thread"};int n=5;
        const char *options[][2]={{"--tun-writer-idle-busy-tcp","40"},
            {"--tun-writer-idle-inline","1500"},{"--tun-writer-idle-inline-proto","udp"}};
        for (unsigned i=0;i<3;++i) {
            args[n++]=(char *)options[orders[order][i]][0];args[n++]=(char *)options[orders[order][i]][1];
        }
        config_diagnostic(args,n,NC_INVALID,"tun_writer_idle_busy_tcp","incompatible_proto_udp",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void tun_queue_cli_defaults_and_explicit_plan(void) {
    const char *tails[][10]={
        {NULL},
        {"--tun-writer-overflow","inline","--tun-writer","thread"},
        {"--tun-writer","thread","--tun-writers","2","--tun-writer-overflow","inline"},
        {"--tun-spill-depth","1","--tun-writers","2","--tun-writer","thread"},
        {"--tun-writer","thread","--tun-writers","2","--tun-spill-depth","63"},
        {"--tun-writer-overflow","inline","--tun-spill-depth","16","--tun-writers","2","--tun-writer","thread"}
    };
    for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
        nc_test_linux_reset();
        char *args[20]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        for (unsigned j=0;j<10 && tails[i][j];++j) args[n++]=(char *)tails[i][j];
        bool accepted=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        accepted=i==0;
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        accepted=i<2;
#endif
        nc_netplan p={0};char *err=NULL;size_t len=0;FILE *e=open_memstream(&err,&len);NC_ASSERT(e);
        NC_ASSERT(nc_test_cli_plan(n,args,e,&p)==(accepted ? 0 : 2));
        NC_ASSERT(!fclose(e) && !nc_test_journal_count);free(err);
        if (accepted) {
            NC_ASSERT(!p.tun_writer_idle_inline);
            NC_ASSERT(p.tun_writer_overflow==((i==1 || i==2 || i==5) ? NC_TUN_OVERFLOW_INLINE : NC_TUN_OVERFLOW_WAIT));
            NC_ASSERT(p.tun_spill_depth==(i==3 ? 1u : i==4 ? 63u : i==5 ? 16u : 0u));
        }
        nc_test_config_input(nc_test_ini_awg31);execute(args,n,accepted ? 0 : 2);
        NC_ASSERT(nc_test_calls("open")== (accepted ? 1u : 0u));
    }
}
static void tun_queue_cli_rejects_invalid_before_config(void) {
    const char *bad[][10]={
        {"--tun-writer-overflow"},{"--tun-writer-overflow",""},{"--tun-writer-overflow","wait"},
        {"--tun-writer-overflow","INLINE"},{"--tun-writer-overflow","inline "},
        {"--tun-writer-overflow=inline"},
        {"--tun-writer-overflow","inline","--tun-writer-overflow","inline"},
        {"--tun-writer-overflow","inline"},
        {"--tun-writer","inline","--tun-writer-overflow","inline"},
        {"--tun-writer-overflow","inline","--tun-writer","inline"},
        {"--tun-writer","udp-thread","--tun-writer-overflow","inline"},
        {"--tun-writer-overflow","inline","--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-adaptive","--tun-writer-overflow","inline"},
        {"--tun-writer-overflow","inline","--tun-writer","udp-packet8"},
        {"--tun-writer","thread","--tun-writer-overflow","inline","--tun-offload","tcp"},
        {"--tun-offload","tcp","--tun-writer-overflow","inline","--tun-writer","thread"},
        {"--tun-spill-depth"},{"--tun-spill-depth",""},{"--tun-spill-depth","0"},
        {"--tun-spill-depth","64"},{"--tun-spill-depth","4294967296"},
        {"--tun-spill-depth","01"},{"--tun-spill-depth","032"},{"--tun-spill-depth","-1"},
        {"--tun-spill-depth","+1"},{"--tun-spill-depth","1 "},{"--tun-spill-depth"," 1"},
        {"--tun-spill-depth","1x"},{"--tun-spill-depth","1.0"},{"--tun-spill-depth=8"},
        {"--tun-spill-depth","8","--tun-spill-depth","8"},
        {"--tun-writer","thread","--tun-writers","2","--tun-spill-depth","8","--tun-spill-depth","16"},
        {"--tun-spill-depth","32"},
        {"--tun-writer","thread","--tun-spill-depth","8"},
        {"--tun-spill-depth","16","--tun-writer","thread","--tun-writers","1"},
        {"--tun-writers","2","--tun-spill-depth","8","--tun-writer","udp-thread"},
        {"--tun-writer","thread","--tun-writers","2","--tun-spill-depth","8","--tun-offload","tcp"}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[14]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<10 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void tun_queue_cli_accepts_sender_cheap_auto_combination(void) {
    const char *depths[]={"1","8","16","32","63"};
    for (unsigned i=0;i<sizeof depths/sizeof depths[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--tun-writer","thread","--tun-writers","2",
            "--udp-sender","thread","--udp-gso","on","--udp-service-diag","off","--udp-syscall","cheap",
            "--tun-writer-resume","8","--udp-connect","--cpu-affinity","auto",
            "--tun-writer-overflow","inline","--tun-spill-depth",(char *)depths[i]};
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(!nc_test_calls("open"));
#elif defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(nc_test_calls("open")==1);
#else
        execute(args,sizeof args/sizeof args[0],0);NC_ASSERT(nc_test_calls("open")==1);
#endif
    }
}
static void tun_writer_resume_cli_accepts_bounds_and_writer_modes(void) {
    const char *values[]={"1","8","32"};
    const char *modes[]={"thread","udp-thread","udp-hybrid","udp-adaptive"};
    for (unsigned value=0;value<3;++value) for (unsigned mode=0;mode<4;++mode)
        for (unsigned order=0;order<2;++order) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1",
            order ? "--tun-writer-resume" : "--tun-writer",order ? (char *)values[value] : (char *)modes[mode],
            order ? "--tun-writer" : "--tun-writer-resume",order ? (char *)modes[mode] : (char *)values[value]};
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(!nc_test_calls("open"));
#elif defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        execute(args,sizeof args/sizeof args[0],value ? 2 : 0);NC_ASSERT(nc_test_calls("open")==1);
#else
        execute(args,sizeof args/sizeof args[0],0);NC_ASSERT(nc_test_calls("open")==1);
#endif
    }
}
static void tun_writer_resume_cli_rejects_invalid_before_config(void) {
    const char *bad[][6]={
        {"--tun-writer-resume"}, {"--tun-writer-resume",""},
        {"--tun-writer-resume","0"}, {"--tun-writer-resume","33"},
        {"--tun-writer-resume","4294967296"}, {"--tun-writer-resume","-1"},
        {"--tun-writer-resume","+1"}, {"--tun-writer-resume","1 "},
        {"--tun-writer-resume"," 1"}, {"--tun-writer-resume","1x"},
        {"--tun-writer-resume","1.0"}, {"--tun-writer-resume=8"},
        {"--tun-writer-resume","1","--tun-writer-resume","1"},
        {"--tun-writer-resume","8","--tun-writer-resume","32"},
        {"--tun-writer-resume","1"},
        {"--tun-writer","inline","--tun-writer-resume","8"},
        {"--tun-writer-resume","1","--tun-writer","inline"},
        {"--tun-writer","udp-packet8","--tun-writer-resume","8"},
        {"--tun-writer-resume","1","--tun-writer","udp-packet8"},
        {"--tun-writer","udp-thread","--tun-offload","tcp","--tun-writer-resume","8"},
        {"--tun-writer-resume","1","--tun-offload","tcp","--tun-writer","udp-thread"},
        {"--tun-offload","tcp","--tun-writer-resume","32","--tun-writer","udp-adaptive"}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[10]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<6 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void tun_writer_resume_cli_accepts_sender_cheap_auto_combination(void) {
    const char *values[]={"1","8","32"};
    for (unsigned i=0;i<3;++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--tun-writer","thread","--tun-writer-resume",(char *)values[i],
            "--udp-sender","thread","--udp-gso","on","--udp-service-diag","off","--udp-syscall","cheap",
            "--clock-source",
#if defined(__arm__) || defined(__aarch64__)
            "counter",
#else
            "syscall",
#endif
            "--udp-connect","--cpu-affinity","auto"};
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(!nc_test_calls("open"));
#elif defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        execute(args,sizeof args/sizeof args[0],i ? 2 : 0);NC_ASSERT(nc_test_calls("open")==1);
#else
        execute(args,sizeof args/sizeof args[0],0);NC_ASSERT(nc_test_calls("open")==1);
#endif
    }
}
static void tun_writers_cli_accepts_single_and_thread_pair(void) {
    const char *tails[][6]={
        {"--tun-writers","1"},
        {"--tun-writers","1","--tun-writer","thread"},
        {"--tun-writer","udp-thread","--tun-writers","1"},
        {"--tun-writer","udp-hybrid","--tun-writers","1"},
        {"--tun-writer","udp-adaptive","--tun-writers","1"},
        {"--tun-writer","udp-packet8","--tun-writers","1"},
        {"--tun-writer","thread","--tun-writers","2"},
        {"--tun-writers","2","--tun-writer","thread"}
    };
    for (unsigned i=0;i<sizeof tails/sizeof tails[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[16]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1"};int n=8;
        for (unsigned j=0;tails[i][j];++j) args[n++]=(char *)tails[i][j];
        bool accepted=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        accepted=i==0;
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        accepted=i<6;
#endif
        execute(args,n,accepted ? 0 : 2);
        NC_ASSERT(nc_test_calls("open")== (accepted ? 1u : 0u));
    }
}
static void tun_writers_cli_rejects_invalid_before_config(void) {
    const char *bad[][8]={
        {"--tun-writers"},{"--tun-writers",""},{"--tun-writers","0"},
        {"--tun-writers","3"},{"--tun-writers","-1"},{"--tun-writers","+2"},
        {"--tun-writers","02"},{"--tun-writers","2 "},{"--tun-writers"," 2"},
        {"--tun-writers","2x"},{"--tun-writers","4294967296"},{"--tun-writers=2"},
        {"--tun-writers","1","--tun-writers","1"},
        {"--tun-writer","thread","--tun-writers","2","--tun-writers","1"},
        {"--tun-writers","2"},
        {"--tun-writers","2","--tun-writer","inline"},
        {"--tun-writer","udp-thread","--tun-writers","2"},
        {"--tun-writers","2","--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-adaptive","--tun-writers","2"},
        {"--tun-writers","2","--tun-writer","udp-packet8"},
        {"--tun-writer","thread","--tun-writers","2","--tun-offload","tcp"},
        {"--tun-offload","tcp","--tun-writers","2","--tun-writer","thread"}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[12]={"nc","--config","synthetic"};int n=3;
        for (unsigned j=0;j<8 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read") && !nc_test_journal_count);
    }
}
static void tun_writers_cli_accepts_sender_cheap_auto_combination(void) {
    nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
    char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--tun-writers","2","--tun-writer","thread",
        "--udp-sender","thread","--udp-gso","on","--udp-service-diag","off","--udp-syscall","cheap",
        "--clock-source",
#if defined(__arm__) || defined(__aarch64__)
        "counter",
#else
        "syscall",
#endif
        "--tun-writer-resume","8","--udp-connect","--cpu-affinity","auto"};
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(!nc_test_calls("open"));
#elif defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
    execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(nc_test_calls("open")==1);
#else
    execute(args,sizeof args/sizeof args[0],0);NC_ASSERT(nc_test_calls("open")==1);
#endif
}
static void writer2_affinity_cli_requires_two_writers_and_bounded_cpu(void) {
    const char *valid[]={"owner=0,writer=1,writer2=2","writer2=63,writer=1,owner=0"};
    for (unsigned i=0;i<sizeof valid/sizeof valid[0];++i) {
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--tun-writer","thread","--tun-writers","2",
            "--cpu-affinity",(char *)valid[i]};
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(!nc_test_calls("open"));
#else
        execute(args,sizeof args/sizeof args[0],0);NC_ASSERT(nc_test_calls("open")==1);
#endif
    }
    const char *bad[]={"owner=0,writer=1,writer2=", "owner=0,writer=1,writer2=64",
        "owner=0,writer=1,writer2=-1", "owner=0,writer=1,writer2=+1",
        "owner=0,writer=1,writer2=01", "owner=0,writer=1,writer2=2,writer2=3",
        "auto,writer2=2"};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--cpu-affinity",(char *)bad[i],
            "--tun-writer","thread","--tun-writers","2"};
        execute(args,sizeof args/sizeof args[0],2);NC_ASSERT(!nc_test_journal_count);
    }
    for (unsigned explicit_single=0;explicit_single<2;++explicit_single) {
        nc_test_linux_reset();char *args[]={"nc","--config","synthetic","--cpu-affinity",(char *)valid[0],
            "--tun-writer","thread","--tun-writers","1"};
        execute(args,explicit_single ? 9 : 7,2);NC_ASSERT(!nc_test_journal_count);
    }
}
static void vpn_config_file_stdin_and_environment_decode_privately(void) {
    const char *name="NC_T032_CONFIG";
    for (size_t i=0;i<nc_config_vpn_fixture_count;++i) {
        const char *line=nc_config_vpn_fixtures[i].line; size_t len=strlen(line);
        nc_test_linux_reset(); char *entry=config_environment(name,line,len);
        char *args[]={"nc","--config-env",(char *)name,"--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--router-gateway6","fd00:32::1"};
        execute(args,10,0); assert_environment_wiped(entry,name,len);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
        /* Exercise file/stdin with both qCompress and plain JSON transport. */
        if (i<4) for (unsigned stdin_mode=0;stdin_mode<2;++stdin_mode) {
            const char *endings[]={"","\n","\r\n"};
            uint8_t *input=malloc(len+2); NC_ASSERT(input); memcpy(input,line,len);
            for (size_t ending=0;ending<3;++ending) {
                size_t suffix=strlen(endings[ending]); memcpy(input+len,endings[ending],suffix);
                nc_test_linux_reset(); nc_test_config_input((nc_span){input,len+suffix});
                char *argv[]={"nc","--config",stdin_mode ? "-" : "synthetic","--check-config",
                    "--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
                execute(argv,8,0); NC_ASSERT(nc_test_calls("open")==!stdin_mode);
            }
            free(input);
        }
    }
    for (size_t i=0;i<nc_config_vpn_failure_count;++i) {
        const nc_config_vpn_failure *failure=&nc_config_vpn_failures[i];
        if (strcmp(failure->reason,"server_access")) continue;
        nc_test_linux_reset(); size_t len=strlen(failure->line);
        char *entry=config_environment(name,failure->line,len);
        char *args[]={"nc","--config-env",(char *)name,"--check-config"};
        config_diagnostic(args,4,failure->status,"config_env","server_access",failure->line);
        assert_environment_wiped(entry,name,len);
        NC_ASSERT(!nc_test_calls("open") && !nc_test_calls("read"));
    }
}
static void status_interval_cli_accepts_disabled_and_bounds(void) {
    const char *values[]={"0","60","86400"};
    for (size_t i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_plain_wg);
        char *args[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--status-interval",(char *)values[i]};
        execute(args,10,0);
    }
}
static void status_interval_cli_rejects_invalid_before_config(void) {
    const char *values[]={"","-1","+60","1","59","86401","999999999999999999999999",
        "60s","60 "," 60","1.5"};
    for (size_t i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset();
        char *args[]={"nc","--config","synthetic","--status-interval",(char *)values[i]};
        config_diagnostic(args,5,NC_INVALID,"status_interval","range",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset(); char *missing[]={"nc","--status-interval"};
    config_diagnostic(missing,2,NC_INVALID,"status_interval","required",NULL);
    NC_ASSERT(!nc_test_journal_count);
    const char *first[]={"0","60","86400"};
    for (size_t i=0;i<sizeof first/sizeof first[0];++i) {
        nc_test_linux_reset();
        char *duplicate[]={"nc","--status-interval",(char *)first[i],"--status-interval","60"};
        config_diagnostic(duplicate,5,NC_INVALID,"status_interval","duplicate",NULL);
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void wave2_tun_writer_and_zero_copy_cli_bounds_and_dependencies(void) {
    /* Valid combinations populate exact netplan fields without config/network I/O. */
    const char *caps[]={"64","128","256"};
    const unsigned cap_vals[]={64u,128u,256u};
    for (unsigned i=0;i<3;++i) {
        nc_test_linux_reset();
        nc_netplan plan={0};
        char *err=NULL; size_t elen=0;
        FILE *e=open_memstream(&err,&elen); NC_ASSERT(e);
        char *args[]={"nc","--config","synthetic","--tun-writer","thread",
            "--tun-writer-capacity",(char *)caps[i],"--tun-writer-kick-coalesce",
            "--tun-writer-resume","8","--tun-writers","2",
            "--rx-decrypt-workers","2","--rx-decrypt-zero-copy"};
        NC_ASSERT(nc_test_cli_plan(sizeof args/sizeof *args,args,e,&plan)==0);
        fclose(e); free(err);
        NC_ASSERT(plan.tun_writer_capacity==cap_vals[i] && plan.tun_writer_kick_coalesce &&
            plan.rx_decrypt_zero_copy && plan.tun_writer_resume==8 && plan.tun_writers==2 &&
            plan.rx_decrypt_workers==2);
    }
    /* Reject invalid values, duplicates, missing args and missing dependencies before config I/O. */
    const char *bad[][12]={
        {"--tun-writer","thread","--tun-writer-capacity"},
        {"--tun-writer","thread","--tun-writer-capacity","0"},
        {"--tun-writer","thread","--tun-writer-capacity","32"},
        {"--tun-writer","thread","--tun-writer-capacity","100"},
        {"--tun-writer","thread","--tun-writer-capacity","512"},
        {"--tun-writer","thread","--tun-writer-capacity","128","--tun-writer-capacity","256"},
        {"--tun-writer-capacity","128"},
        {"--tun-writer","inline","--tun-writer-capacity","128"},
        {"--tun-writer-kick-coalesce"},
        {"--tun-writer","inline","--tun-writer-kick-coalesce"},
        {"--tun-writer","thread","--tun-writer-kick-coalesce","--tun-writer-kick-coalesce"},
        {"--rx-decrypt-zero-copy"},
        {"--tun-writer","thread","--rx-decrypt-zero-copy"},
        {"--rx-decrypt-workers","1","--rx-decrypt-zero-copy"},
        {"--tun-writer","udp-thread","--rx-decrypt-workers","1","--rx-decrypt-zero-copy"},
        {"--tun-writer","thread","--rx-decrypt-workers","1","--rx-decrypt-zero-copy","--rx-decrypt-zero-copy"},
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();
        char *args[16]={"nc","--config","synthetic"}; int n=3;
        for (unsigned j=0;j<12 && bad[i][j];++j) args[n++]=(char *)bad[i][j];
        execute(args,n,2);
        NC_ASSERT(!nc_test_journal_count);
    }
    /* Netplan validation also enforces the same invariants directly. */
    nc_settings s; nc_test_settings(&s);
    nc_netplan base={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}},.tun_writer_mode=NC_TUN_WRITER_THREAD,
        .rx_decrypt_workers=1,.tun_writer_capacity=256,.tun_writer_kick_coalesce=true,
        .rx_decrypt_zero_copy=true};
    NC_ASSERT(nc_netplan_validate(&s,&base)==NC_OK);
    nc_netplan p=base; p.tun_writer_capacity=96; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p=base; p.tun_writer_mode=NC_TUN_WRITER_INLINE; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p=base; p.rx_decrypt_workers=0; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p=base; p.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static nc_status cli_dns_target(const char *host,uint8_t out[4]) {
    if (!strcmp(host,"vpn.example.invalid")) {
        out[0]=203; out[1]=0; out[2]=113; out[3]=44;
        return NC_OK;
    }
    if (!strcmp(host,"collide.example.invalid")) {
        out[0]=10; out[1]=10; out[2]=31; out[3]=1;
        return NC_OK;
    }
    return NC_SYS;
}
static unsigned cli_dns_calls;
static nc_status cli_dns_counting(const char *host,uint8_t out[4]) {
    ++cli_dns_calls;
    return cli_dns_target(host,out);
}
static void antiblock_cli_parses_flags_validates_bounds_and_rejects_conflicts(void) {
    nc_netplan plan;
    char *ok[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1",
        "--port-rotate-interval","30","--port-rotate-mb","1","--port-rotate-soft",
        "--fallback-config","synthetic-second","--fallback-after","5"};
    char *err_buf=NULL; size_t err_len=0; FILE *e=open_memstream(&err_buf,&err_len); NC_ASSERT(e);
    NC_ASSERT(nc_test_cli_plan((int)(sizeof ok/sizeof *ok),ok,e,&plan)==0);
    fclose(e); NC_ASSERT(!err_len); free(err_buf);
    NC_ASSERT(plan.port_rotate_interval_s==30 && plan.port_rotate_mb==1 && plan.port_rotate_soft &&
              plan.fallback_after_s==5);

    /* Default fallback_after=30 when --fallback-config is given without --fallback-after. */
    char *def[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1",
        "--fallback-config","synthetic-second"};
    err_buf=NULL; err_len=0; e=open_memstream(&err_buf,&err_len); NC_ASSERT(e);
    NC_ASSERT(nc_test_cli_plan((int)(sizeof def/sizeof *def),def,e,&plan)==0);
    fclose(e); NC_ASSERT(!err_len); free(err_buf);
    NC_ASSERT(plan.fallback_after_s==30);

    const char *bad[][12]={
        {"--port-rotate-interval"},
        {"--port-rotate-interval","29"},
        {"--port-rotate-interval","86401"},
        {"--port-rotate-interval","30","--port-rotate-interval","60"},
        {"--port-rotate-mb"},
        {"--port-rotate-mb","0"},
        {"--port-rotate-mb","1048577"},
        {"--port-rotate-mb","10","--port-rotate-mb","20"},
        {"--port-rotate-soft"},
        {"--port-rotate-interval","60","--port-rotate-soft","--port-rotate-soft"},
        {"--fallback-config"},
        {"--fallback-config","-"},
        {"--fallback-after","30"},
        {"--fallback-config","synthetic-second","--fallback-after","4"},
        {"--fallback-config","synthetic-second","--fallback-after","601"},
        {"--fallback-config","synthetic-second","--fallback-after","10","--fallback-after","20"},
        {"--fallback-config","synthetic-second","--check-config","--print-plan"},
        {"--fallback-config","synthetic-second","--check-connect"},
        {"--port-rotate-interval","60","--check-connect"},
        {"--config","synthetic-second","--fallback-config","synthetic-third"},
    };
    for (size_t i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_test_linux_reset();
        char *args[16]={"nc","--config","synthetic"}; int count=3;
        for (size_t j=0;j<12 && bad[i][j];++j) args[count++]=(char *)bad[i][j];
        execute(args,count,2);
    }
    /* Reject 8th --fallback-config (limit is 7). */
    nc_test_linux_reset();
    char *too_many[]={"nc","--config","synthetic",
        "--fallback-config","f1","--fallback-config","f2","--fallback-config","f3",
        "--fallback-config","f4","--fallback-config","f5","--fallback-config","f6",
        "--fallback-config","f7","--fallback-config","f8"};
    execute(too_many,(int)(sizeof too_many/sizeof *too_many),2);
}
static void dns_endpoint_offline_check_config_print_plan_and_startup_failure(void) {
    static const char dns_cfg[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/32\nMTU=1280\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=vpn.example.invalid:51820-51900\n";
    static const char bad_dns_cfg[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/32\nMTU=1280\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=missing.example.invalid:51820\n";
    static const char collide_cfg[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/32\nMTU=1280\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=collide.example.invalid:51820\n";

    /* Pure offline --check-config performs zero DNS lookups. */
    nc_test_linux_reset(); cli_dns_calls=0; nc_test_set_dns_resolver(cli_dns_counting);
    nc_test_config_input((nc_span){(const uint8_t *)dns_cfg,sizeof dns_cfg-1});
    char *chk[]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--port-rotate-interval","60","--port-rotate-soft"};
    execute(chk,(int)(sizeof chk/sizeof *chk),0);
    NC_ASSERT(cli_dns_calls==0);

    /* --check-config --print-plan resolves hostname to numeric IPv4:lo. */
    nc_test_linux_reset(); cli_dns_calls=0;
    nc_test_config_input((nc_span){(const uint8_t *)dns_cfg,sizeof dns_cfg-1});
    char *pp[]={"nc","--config","synthetic","--check-config","--print-plan"};
    plan_output(pp,5,0,"config_plan address=10.10.31.3/32 endpoint=203.0.113.44:51820 mtu=1280 allowed_default=1\n");
    NC_ASSERT(cli_dns_calls==1);

    /* --print-plan reports explicit dns_resolve failure. */
    nc_test_linux_reset(); cli_dns_calls=0;
    nc_test_config_input((nc_span){(const uint8_t *)bad_dns_cfg,sizeof bad_dns_cfg-1});
    config_diagnostic(pp,5,NC_SYS,"Endpoint","dns_resolve","missing.example.invalid");
    NC_ASSERT(cli_dns_calls==1);

    /* Runtime startup resolves DNS, picks port in range, and rejects failure/collision before TUN/netlink. */
    nc_test_linux_reset(); cli_dns_calls=0;
    nc_test_config_input((nc_span){(const uint8_t *)bad_dns_cfg,sizeof bad_dns_cfg-1});
    char *run[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
    config_diagnostic(run,7,NC_SYS,"Endpoint","dns_resolve","missing.example.invalid");
    NC_ASSERT(cli_dns_calls==1);

    nc_test_linux_reset(); cli_dns_calls=0;
    nc_test_config_input((nc_span){(const uint8_t *)collide_cfg,sizeof collide_cfg-1});
    config_diagnostic(run,7,NC_INVALID,"netplan","routed_plan","collide.example.invalid");
    NC_ASSERT(cli_dns_calls==1);

    nc_test_linux_reset(); cli_dns_calls=0; nc_test_poll_script(0,NULL);
    nc_test_config_input((nc_span){(const uint8_t *)dns_cfg,sizeof dns_cfg-1});
    char *run_conn[]={"nc","--config","synthetic","--route","10.10.31.1/32",
        "--router-gateway","172.31.32.1","--udp-connect"};
    char *out=NULL,*err=NULL; size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen); NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute(8,run_conn,o,e)==0);
    fclose(o); fclose(e);
    bool connected=false;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        if (!strcmp(nc_test_journal[i].name,"connect")) {
            connected=true;
            NC_ASSERT(nc_test_journal[i].endpoint.ipv4[0]==203 && nc_test_journal[i].endpoint.ipv4[3]==44);
            NC_ASSERT(nc_test_journal[i].endpoint.port>=51820 && nc_test_journal[i].endpoint.port<=51900);
        }
    }
    NC_ASSERT(connected && cli_dns_calls==1 && !nc_test_open_fds());
    free(out); free(err);
    nc_test_set_dns_resolver(NULL);
}
static void fallback_cli_loads_multiple_configs_and_keeps_privileged_bind_cap(void) {
    static const char p0[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/32\nMTU=1280\nS1=10\nH1=100\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.10:51820\n";
    static const char p1[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/32\nMTU=1280\nListenPort=443\nS1=20\nH1=200\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.11:443\n";
    static const char p2[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/32\nMTU=1280\nS1=30\nH1=300\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.12:8440-8450\n";
    static const char p_bad_key[]="[Interface]\nPrivateKey=AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=10.10.31.3/32\nMTU=1280\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.11:443\n";

    nc_test_linux_reset();
    nc_test_config_input((nc_span){(const uint8_t *)p0,sizeof p0-1});
    nc_test_second_config_input((nc_span){(const uint8_t *)p1,sizeof p1-1});
    nc_test_third_config_input((nc_span){(const uint8_t *)p2,sizeof p2-1});
    char *chk[]={"nc","--config","synthetic","--fallback-config","synthetic-second",
        "--fallback-config","synthetic-third","--fallback-after","15",
        "--port-rotate-interval","60","--check-config",
        "--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
    execute(chk,(int)(sizeof chk/sizeof *chk),0);

    /* Reject identity mismatch across fallback chain. */
    nc_test_linux_reset();
    nc_test_config_input((nc_span){(const uint8_t *)p0,sizeof p0-1});
    nc_test_second_config_input((nc_span){(const uint8_t *)p_bad_key,sizeof p_bad_key-1});
    char *chk_bad[]={"nc","--config","synthetic","--fallback-config","synthetic-second",
        "--check-config","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
    config_diagnostic(chk_bad,(int)(sizeof chk_bad/sizeof *chk_bad),NC_INVALID,"netplan","routed_plan",NULL);

    /* --drop-caps preserves CAP_NET_BIND_SERVICE when a fallback uses privileged ListenPort=443. */
    nc_test_linux_reset(); nc_test_poll_script(0,NULL);
    nc_test_caps_config(caps_initial,false);
    nc_test_config_input((nc_span){(const uint8_t *)p0,sizeof p0-1});
    nc_test_second_config_input((nc_span){(const uint8_t *)p1,sizeof p1-1});
    char *drop[]={"nc","--config","synthetic","--fallback-config","synthetic-second",
        "--drop-caps","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
    char *out=NULL,*err=NULL; size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen); NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute((int)(sizeof drop/sizeof *drop),drop,o,e)==0);
    fclose(o); fclose(e);
    NC_ASSERT(strstr(err,"io_diag caps_dropped=1 caps_kept=net_admin,net_bind_service\n"));
    nc_test_caps_state snap=nc_test_caps_snapshot();
    NC_ASSERT((snap.effective & CAP_BIT(CAP_NET_BIND_SERVICE))!=0);
    NC_ASSERT((snap.effective & CAP_BIT(CAP_NET_RAW))==0);
    NC_ASSERT(!nc_test_open_fds());
    free(out); free(err);
}
const nc_test_case nc_cli_tests[]={
    {"cli","antiblock_cli_parses_flags_validates_bounds_and_rejects_conflicts",antiblock_cli_parses_flags_validates_bounds_and_rejects_conflicts},
    {"cli","dns_endpoint_offline_check_config_print_plan_and_startup_failure",dns_endpoint_offline_check_config_print_plan_and_startup_failure},
    {"cli","fallback_cli_loads_multiple_configs_and_keeps_privileged_bind_cap",fallback_cli_loads_multiple_configs_and_keeps_privileged_bind_cap},
    {"cli","wave2_tun_writer_and_zero_copy_cli_bounds_and_dependencies",wave2_tun_writer_and_zero_copy_cli_bounds_and_dependencies},
    {"cli","drop_caps_filters_all_sets_before_poll",drop_caps_filters_all_sets_before_poll},
    {"cli","drop_caps_accounts_for_direct_tx_restart_priority",drop_caps_accounts_for_direct_tx_restart_priority},
    {"cli","drop_caps_respects_initial_caps_and_port_threshold",drop_caps_respects_initial_caps_and_port_threshold},
    {"cli","drop_caps_aborts_on_every_step_failure",drop_caps_aborts_on_every_step_failure},
    {"cli","drop_caps_preserves_udp_rebind_and_egress_cleanup",drop_caps_preserves_udp_rebind_and_egress_cleanup},
    {"cli","drop_caps_is_opt_in_and_preserves_the_legacy_journal",drop_caps_is_opt_in_and_preserves_the_legacy_journal},
    {"cli","drop_caps_covers_the_whole_tunnel_group",drop_caps_covers_the_whole_tunnel_group},
    {"cli","udp_rx_reader_cli_accepts_cheap_sender_writer_queues_and_pins",udp_rx_reader_cli_accepts_cheap_sender_writer_queues_and_pins},
    {"cli","udp_rx_ring_cli_bounds_and_dependencies",udp_rx_ring_cli_bounds_and_dependencies},
    {"cli","tun_writer_path_cli_defaults_and_explicit_tun",tun_writer_path_cli_defaults_and_explicit_tun},
    {"cli","tun_writer_gso_tcp_cli_accepts_values_and_orders",tun_writer_gso_tcp_cli_accepts_values_and_orders},
    {"cli","tun_writer_gso_tcp_cli_rejects_before_config",tun_writer_gso_tcp_cli_rejects_before_config},
    {"cli","tun_writer_gso_psh_cli_accepts_values_and_orders",tun_writer_gso_psh_cli_accepts_values_and_orders},
    {"cli","tun_writer_gso_psh_cli_rejects_before_config",tun_writer_gso_psh_cli_rejects_before_config},
    {"cli","tun_writer_gso_psh_netplan_requires_tcp_before_io",tun_writer_gso_psh_netplan_requires_tcp_before_io},
    {"cli","tun_writer_gso_options_cli_values_and_dependencies",tun_writer_gso_options_cli_values_and_dependencies},
    {"cli","tun_writer_gso_drop_cli_values_defaults_and_dependencies",tun_writer_gso_drop_cli_values_defaults_and_dependencies},
    {"cli","tun_writer_path_cli_rejects_invalid_before_config",tun_writer_path_cli_rejects_invalid_before_config},
    {"cli","tun_writer_path_cli_checks_dependencies_in_both_orders",tun_writer_path_cli_checks_dependencies_in_both_orders},
    {"cli","tun_writer_path_cli_accepts_queue_and_sender_combination",tun_writer_path_cli_accepts_queue_and_sender_combination},
    {"cli","cpu_pin_cli_rejects_invalid_values_and_duplicate_roles_before_config",cpu_pin_cli_rejects_invalid_values_and_duplicate_roles_before_config},
    {"cli","cpu_pin_cli_rejects_mixed_selectors_in_both_orders_before_config",cpu_pin_cli_rejects_mixed_selectors_in_both_orders_before_config},
    {"cli","cpu_pin_cli_matches_explicit_plan_and_accepts_role_order_and_bounds",cpu_pin_cli_matches_explicit_plan_and_accepts_role_order_and_bounds},
    {"cli","cpu_pin_cli_requires_owner_and_every_active_worker",cpu_pin_cli_requires_owner_and_every_active_worker},
    {"cli","cpu_affinity_pack_cli_accepts_nice_and_inline_sender_tuning",cpu_affinity_pack_cli_accepts_nice_and_inline_sender_tuning},
    {"cli","cpu_affinity_pack_cli_rejects_conflicts_and_malformed_before_config",cpu_affinity_pack_cli_rejects_conflicts_and_malformed_before_config},
    {"cli","crypto_startup_line_matches_runtime_target",crypto_startup_line_matches_runtime_target},
    {"cli","print_plan_reports_exact_public_values_and_real_default_mtu",print_plan_reports_exact_public_values_and_real_default_mtu},
    {"cli","print_plan_all_formats_and_transports_have_no_network_or_write_io",print_plan_all_formats_and_transports_have_no_network_or_write_io},
    {"cli","print_plan_rejects_multiple_addresses_and_ipv6_without_netplan",print_plan_rejects_multiple_addresses_and_ipv6_without_netplan},
    {"cli","print_plan_requires_check_config_and_rejects_conflicts_before_io",print_plan_requires_check_config_and_rejects_conflicts_before_io},
    {"cli","vpn_config_file_stdin_and_environment_decode_privately",vpn_config_file_stdin_and_environment_decode_privately},
    {"cli","status_interval_cli_accepts_disabled_and_bounds",status_interval_cli_accepts_disabled_and_bounds},
    {"cli","status_interval_cli_rejects_invalid_before_config",status_interval_cli_rejects_invalid_before_config},
    {"cli","check_connect_cli_rejects_invalid_before_config",check_connect_cli_rejects_invalid_before_config},
    {"cli","check_connect_cli_rejects_all_runtime_selectors_in_both_orders",check_connect_cli_rejects_all_runtime_selectors_in_both_orders},
    {"cli","check_connect_cli_accepts_default_and_timeout_bounds_without_routes",check_connect_cli_accepts_default_and_timeout_bounds_without_routes},
    {"cli","check_connect_cli_config_env_is_strict_and_secret_is_removed",check_connect_cli_config_env_is_strict_and_secret_is_removed},
    {"cli","config_env_check_config_decodes_and_removes_secret",config_env_check_config_decodes_and_removes_secret},
    {"cli","config_env_missing_empty_and_invalid_value_are_private",config_env_missing_empty_and_invalid_value_are_private},
    {"cli","config_env_name_and_source_are_strict_before_io",config_env_name_and_source_are_strict_before_io},
    {"cli","config_line_file_and_stdin_allow_only_one_line_ending",config_line_file_and_stdin_allow_only_one_line_ending},
    {"cli","config_line_and_plaintext_keep_the_existing_parser_limits",config_line_and_plaintext_keep_the_existing_parser_limits},
    {"cli","tun_writers_cli_accepts_single_and_thread_pair",tun_writers_cli_accepts_single_and_thread_pair},
    {"cli","tun_writers_cli_rejects_invalid_before_config",tun_writers_cli_rejects_invalid_before_config},
    {"cli","tun_writers_cli_accepts_sender_cheap_auto_combination",tun_writers_cli_accepts_sender_cheap_auto_combination},
    {"cli","writer2_affinity_cli_requires_two_writers_and_bounded_cpu",writer2_affinity_cli_requires_two_writers_and_bounded_cpu},
    {"cli","tun_writer_resume_cli_accepts_bounds_and_writer_modes",tun_writer_resume_cli_accepts_bounds_and_writer_modes},
    {"cli","tun_queue_cli_defaults_and_explicit_plan",tun_queue_cli_defaults_and_explicit_plan},
    {"cli","tun_writer_idle_inline_cli_accepts_range_and_any_flag_order",tun_writer_idle_inline_cli_accepts_range_and_any_flag_order},
    {"cli","tun_writer_idle_inline_cli_rejects_malformed_before_config",tun_writer_idle_inline_cli_rejects_malformed_before_config},
    {"cli","tun_writer_idle_inline_cli_requires_plain_thread_even_for_zero",tun_writer_idle_inline_cli_requires_plain_thread_even_for_zero},
    {"cli","tun_writer_idle_inline_cli_accepts_queue_and_sender_combination",tun_writer_idle_inline_cli_accepts_queue_and_sender_combination},
    {"cli","tun_writer_idle_inline_proto_cli_accepts_modes_and_any_flag_order",tun_writer_idle_inline_proto_cli_accepts_modes_and_any_flag_order},
    {"cli","tun_writer_idle_inline_proto_cli_rejects_malformed_before_config",tun_writer_idle_inline_proto_cli_rejects_malformed_before_config},
    {"cli","tun_writer_idle_inline_proto_cli_requires_nonzero_idle_in_any_order",tun_writer_idle_inline_proto_cli_requires_nonzero_idle_in_any_order},
    {"cli","tun_writer_idle_busy_cli_rejects_malformed_before_config",tun_writer_idle_busy_cli_rejects_malformed_before_config},
    {"cli","tun_writer_idle_busy_cli_requires_nonzero_idle_and_counter_in_any_order",tun_writer_idle_busy_cli_requires_nonzero_idle_and_counter_in_any_order},
    {"cli","tun_writer_idle_busy_cli_preserves_default_and_counter_target_checks",tun_writer_idle_busy_cli_preserves_default_and_counter_target_checks},
    {"cli","tun_writer_idle_busy_tcp_cli_rejects_malformed_before_config",tun_writer_idle_busy_tcp_cli_rejects_malformed_before_config},
    {"cli","tun_writer_idle_busy_tcp_cli_requires_nonzero_idle_and_counter_in_any_order",tun_writer_idle_busy_tcp_cli_requires_nonzero_idle_and_counter_in_any_order},
    {"cli","tun_writer_idle_busy_tcp_cli_preserves_default_and_counter_target_checks",tun_writer_idle_busy_tcp_cli_preserves_default_and_counter_target_checks},
    {"cli","tun_writer_idle_busy_tcp_cli_rejects_udp_proto_in_any_order",tun_writer_idle_busy_tcp_cli_rejects_udp_proto_in_any_order},
    {"cli","tun_queue_cli_rejects_invalid_before_config",tun_queue_cli_rejects_invalid_before_config},
    {"cli","tun_queue_cli_accepts_sender_cheap_auto_combination",tun_queue_cli_accepts_sender_cheap_auto_combination},
    {"cli","tun_writer_resume_cli_rejects_invalid_before_config",tun_writer_resume_cli_rejects_invalid_before_config},
    {"cli","tun_writer_resume_cli_accepts_sender_cheap_auto_combination",tun_writer_resume_cli_accepts_sender_cheap_auto_combination},
    {"cli","cheap_syscall_and_clock_cli_validate_before_config",cheap_syscall_and_clock_cli_validate_before_config},
    {"cli","cheap_syscall_and_clock_cli_accept_modes_and_sender_combination",cheap_syscall_and_clock_cli_accept_modes_and_sender_combination},
    {"cli","cheap_syscall_final_diag_preserves_numeric_format",cheap_syscall_final_diag_preserves_numeric_format},
    {"cli","loop_wait_cli_accepts_modes_and_worker_combinations",loop_wait_cli_accepts_modes_and_worker_combinations},
    {"cli","loop_wait_cli_rejects_invalid_before_config_io",loop_wait_cli_rejects_invalid_before_config_io},
    {"cli","loop_wait_netplan_preserves_poll_and_rejects_invalid_before_io",loop_wait_netplan_preserves_poll_and_rejects_invalid_before_io},
    {"cli","rps_cli_accepts_hex_masks_without_network_io",rps_cli_accepts_hex_masks_without_network_io},
    {"cli","rps_cli_passes_both_masks_to_startup_and_final_diagnostics",rps_cli_passes_both_masks_to_startup_and_final_diagnostics},
    {"cli","rps_cli_rejects_invalid_masks_before_config",rps_cli_rejects_invalid_masks_before_config},
    {"cli","rps_cli_rejects_missing_masks_and_duplicate_flags",rps_cli_rejects_missing_masks_and_duplicate_flags},
    {"cli","udp_sender_cli_accepts_explicit_modes_gso_and_cpu_selectors",udp_sender_cli_accepts_explicit_modes_gso_and_cpu_selectors},
    {"cli","udp_sender_inline_cli_accepts_range_and_any_flag_order",udp_sender_inline_cli_accepts_range_and_any_flag_order},
    {"cli","udp_sender_inline_cli_rejects_malformed_before_config",udp_sender_inline_cli_rejects_malformed_before_config},
    {"cli","udp_sender_inline_cli_requires_all_dependencies_even_for_zero",udp_sender_inline_cli_requires_all_dependencies_even_for_zero},
    {"cli","udp_sender_cli_rejects_invalid_flags_before_config_io",udp_sender_cli_rejects_invalid_flags_before_config_io},
    {"cli","udp_sender_manual_affinity_requires_explicit_sender_cpu",udp_sender_manual_affinity_requires_explicit_sender_cpu},
    {"cli","tun_txqueuelen_cli_accepts_decimal_bounds_without_network_io",tun_txqueuelen_cli_accepts_decimal_bounds_without_network_io},
    {"cli","tun_txqueuelen_cli_rejects_invalid_values_before_config",tun_txqueuelen_cli_rejects_invalid_values_before_config},
    {"cli","udp_connect_cli_accepts_supported_readers_and_writers",udp_connect_cli_accepts_supported_readers_and_writers},
    {"cli","cpu_affinity_auto_cli_accepts_all_supported_writer_modes",cpu_affinity_auto_cli_accepts_all_supported_writer_modes},
    {"cli","connected_auto_cli_rejects_malformed_or_incompatible_before_config",connected_auto_cli_rejects_malformed_or_incompatible_before_config},
    {"cli","cpu_affinity_owner_cli_accepts_writer_modes_and_tuning",cpu_affinity_owner_cli_accepts_writer_modes_and_tuning},
    {"cli","cpu_affinity_owner_cli_rejects_conflicts_before_config",cpu_affinity_owner_cli_rejects_conflicts_before_config},
    {"cli","cpu_affinity_cli_accepts_bounded_owner_and_existing_workers",cpu_affinity_cli_accepts_bounded_owner_and_existing_workers},
    {"cli","cpu_affinity_cli_rejects_malformed_values_before_config",cpu_affinity_cli_rejects_malformed_values_before_config},
    {"cli","cpu_affinity_cli_requires_worker_modes_in_netplan",cpu_affinity_cli_requires_worker_modes_in_netplan},
    {"cli","thread_nice_cli_accepts_roles_bounds_and_affinity_modes",thread_nice_cli_accepts_roles_bounds_and_affinity_modes},
    {"cli","thread_nice_cli_rejects_malformed_selectors_before_config",thread_nice_cli_rejects_malformed_selectors_before_config},
    {"cli","thread_nice_cli_requires_existing_workers_before_config",thread_nice_cli_requires_existing_workers_before_config},
    {"cli","thread_sched_cli_accepts_roles_lists_and_repeated_flags",thread_sched_cli_accepts_roles_lists_and_repeated_flags},
    {"cli","thread_sched_cli_rejects_bad_selectors_before_config",thread_sched_cli_rejects_bad_selectors_before_config},
    {"cli","thread_sched_cli_requires_workers_and_rejects_nice_overlap",thread_sched_cli_requires_workers_and_rejects_nice_overlap},
    {"cli","diag_idle_burner_cli_accepts_bounds_affinity_and_flag_order",diag_idle_burner_cli_accepts_bounds_affinity_and_flag_order},
    {"cli","diag_idle_burner_cli_rejects_invalid_missing_and_repeated_values",diag_idle_burner_cli_rejects_invalid_missing_and_repeated_values},
    {"cli","diag_idle_burner_cli_requires_affinity_and_rejects_probe",diag_idle_burner_cli_requires_affinity_and_rejects_probe},
    {"cli","router_egress_ignores_the_address_prefix",router_egress_ignores_the_address_prefix},
    {"cli","router_egress_requires_exact_ipv4_source_and_single_profile",router_egress_requires_exact_ipv4_source_and_single_profile},
    {"cli","multi_profile_preflight",multi_profile_preflight},
    {"cli","packet8_cli_accepts_exact_selector_without_network_readiness",packet8_cli_accepts_exact_selector_without_network_readiness},
    {"cli","packet8_cli_rejects_incompatible_or_malformed_before_config",packet8_cli_rejects_incompatible_or_malformed_before_config},
    {"cli","matched_window_cli_admits_one_explicit_selector_only_when_compiled",matched_window_cli_admits_one_explicit_selector_only_when_compiled},
    {"cli","matched_window_cli_rejects_invalid_before_config_io",matched_window_cli_rejects_invalid_before_config_io},
    {"cli","udp_rx_extra_cli_exact_single_use_and_preconfig_compatibility",udp_rx_extra_cli_exact_single_use_and_preconfig_compatibility},
    {"cli","udp_tun_writer_cli_reaches_config_validation",udp_tun_writer_cli_reaches_config_validation},
    {"cli","tun_offload_cli_accepts_tcp_in_either_selector_order",tun_offload_cli_accepts_tcp_in_either_selector_order},
    {"cli","tun_offload_cli_rejects_malformed_or_duplicate_before_config",tun_offload_cli_rejects_malformed_or_duplicate_before_config},
    {"cli","tun_offload_cli_rejects_every_unsupported_writer_before_config",tun_offload_cli_rejects_every_unsupported_writer_before_config},
    {"cli","tun_writer_cli_accepts_exact_modes_and_rejects_invalid",tun_writer_cli_accepts_exact_modes_and_rejects_invalid},
    {"cli","udp_rx_reader_cli_accepts_exact_modes_and_rejects_invalid",udp_rx_reader_cli_accepts_exact_modes_and_rejects_invalid},
    {"cli","udp_rx_layout_cli_accepts_exact_modes_and_rejects_invalid",udp_rx_layout_cli_accepts_exact_modes_and_rejects_invalid},
    {"cli","udp_rx_budget_cli_accepts_exact_modes_and_rejects_invalid",udp_rx_budget_cli_accepts_exact_modes_and_rejects_invalid},
    {"cli","udp_observation_cli_validates_before_config_io",udp_observation_cli_validates_before_config_io},
    {"cli","invalid_cli_does_not_log_values",invalid_cli_does_not_log_values},
    {"cli","check_config_and_version_have_no_io",check_config_and_version_have_no_io},
    {"cli","rejected_hooks_never_log_secret",rejected_hooks_never_log_secret},
    {"cli","stdin_delivery_does_not_open_config_or_network",stdin_delivery_does_not_open_config_or_network},
    {"cli","crypto_and_engine_failure_precede_linux_mutation",crypto_and_engine_failure_precede_linux_mutation},
    {"cli","shutdown_mask_covers_startup_and_route_cleanup",shutdown_mask_covers_startup_and_route_cleanup},
    {"cli","shutdown_close_error_reaches_cli_after_signal",shutdown_close_error_reaches_cli_after_signal},
    {"cli","loop_startup_clock_error_has_cli_diagnostic",loop_startup_clock_error_has_cli_diagnostic},
};
const size_t nc_cli_test_count=sizeof nc_cli_tests/sizeof nc_cli_tests[0];
