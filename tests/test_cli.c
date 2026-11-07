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
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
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
        {"--router-egress-source","10.10.31.3/32"},
        {"--tun-writer","inline"}, {"--tun-writers","1"}, {"--tun-writer-resume","1"},
        {"--tun-offload","tcp"}, {"--tun-txqueuelen","64"},
        {"--tun-rps","1"}, {"--udp-rps","1"},
        {"--udp-sender","inline"}, {"--udp-gso","off"}, {"--udp-connect"},
        {"--udp-syscall","default"}, {"--clock-source","syscall"},
        {"--cpu-affinity","owner=0"}, {"--cpu-affinity","auto"}, {"--cpu-sender","0"},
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
        {"--tun-writer","thread","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--tun-writer","thread"},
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
    const char *diag=strstr(log,"io_diag io_drops=");NC_ASSERT(diag);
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
    for (unsigned i=0;i<sizeof modes/sizeof modes[0];++i) {
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        if (i>=2) continue;
#endif
        nc_test_linux_reset();nc_test_config_input(nc_test_ini_awg31);
        char *args[16]={"nc","--config","synthetic","--check-config","--route","10.10.31.1/32",
            "--router-gateway","172.31.32.1","--cpu-affinity","auto","--udp-connect",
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
        {"--tun-writer","udp-thread","--cpu-affinity","owner=0,writer=1,sender=2","--udp-sender","thread"}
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
        {"--udp-sender","thread","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--udp-sender","thread"},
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
static void cheap_syscall_and_clock_cli_validate_before_config(void) {
    const char *bad[][10]={
        {"--udp-syscall"}, {"--udp-syscall",""}, {"--udp-syscall","Cheap"},
        {"--udp-syscall","read"}, {"--udp-syscall","default ",NULL},
        {"--udp-syscall","default","--udp-syscall","default"},
        {"--udp-syscall","default","--udp-syscall","cheap","--udp-connect"},
        {"--udp-connect","--udp-syscall","cheap","--udp-syscall","default"},
        {"--udp-syscall","cheap"},
        {"--udp-syscall","cheap","--udp-connect","--udp-rx-reader","thread"},
        {"--udp-rx-reader","thread","--udp-connect","--udp-syscall","cheap"},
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
#ifdef __arm__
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
#ifndef __arm__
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
#ifdef __arm__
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
        const char *diag=strstr(log,"io_diag io_drops=");NC_ASSERT(diag);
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
#ifdef __arm__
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
#ifdef __arm__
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
const nc_test_case nc_cli_tests[]={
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
    {"cli","udp_sender_cli_rejects_invalid_flags_before_config_io",udp_sender_cli_rejects_invalid_flags_before_config_io},
    {"cli","udp_sender_manual_affinity_requires_explicit_sender_cpu",udp_sender_manual_affinity_requires_explicit_sender_cpu},
    {"cli","tun_txqueuelen_cli_accepts_decimal_bounds_without_network_io",tun_txqueuelen_cli_accepts_decimal_bounds_without_network_io},
    {"cli","tun_txqueuelen_cli_rejects_invalid_values_before_config",tun_txqueuelen_cli_rejects_invalid_values_before_config},
    {"cli","udp_connect_cli_accepts_supported_readers_and_writers",udp_connect_cli_accepts_supported_readers_and_writers},
    {"cli","cpu_affinity_auto_cli_accepts_all_supported_writer_modes",cpu_affinity_auto_cli_accepts_all_supported_writer_modes},
    {"cli","connected_auto_cli_rejects_malformed_or_incompatible_before_config",connected_auto_cli_rejects_malformed_or_incompatible_before_config},
    {"cli","cpu_affinity_cli_accepts_bounded_owner_and_existing_workers",cpu_affinity_cli_accepts_bounded_owner_and_existing_workers},
    {"cli","cpu_affinity_cli_rejects_malformed_values_before_config",cpu_affinity_cli_rejects_malformed_values_before_config},
    {"cli","cpu_affinity_cli_requires_worker_modes_in_netplan",cpu_affinity_cli_requires_worker_modes_in_netplan},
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
    {"cli","loop_startup_clock_error_has_cli_diagnostic",loop_startup_clock_error_has_cli_diagnostic},
};
const size_t nc_cli_test_count=sizeof nc_cli_tests/sizeof nc_cli_tests[0];
