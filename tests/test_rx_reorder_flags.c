#include "support.h"
#include "linux_syscalls.h"
#include "../src/linux/io.h"
#include <stdlib.h>
#include <string.h>

extern int nc_test_cli_plan(int argc,char **argv,FILE *err,nc_netplan *out);

static nc_netplan parse(char **argv,int argc,int expected,const char *reason) {
    nc_test_linux_reset();
    char *message=NULL;size_t length=0;
    FILE *err=open_memstream(&message,&length);NC_ASSERT(err);
    nc_netplan plan={0};
    NC_ASSERT(nc_test_cli_plan(argc,argv,err,&plan)==expected);
    NC_ASSERT(!fclose(err));
    if (reason) NC_ASSERT(strstr(message,reason));
    else NC_ASSERT(!length);
    NC_ASSERT(!nc_test_journal_count && !nc_test_open_fds());
    free(message);return plan;
}

static void defaults_and_modes(void) {
    char *args[]={"nc","--config","synthetic","--rx-reorder","service"};
    nc_netplan p=parse(args,3,0,NULL);
    NC_ASSERT(p.rx_reorder==NC_RX_REORDER_OFF && !p.rx_reorder_ms &&
        !p.rx_reorder_depth && !p.rx_reorder_distance);
    p=parse(args,5,0,NULL);
    NC_ASSERT(p.rx_reorder==NC_RX_REORDER_SERVICE && !p.rx_reorder_ms &&
        !p.rx_reorder_depth && !p.rx_reorder_distance);
    args[4]="hold";p=parse(args,5,0,NULL);
    NC_ASSERT(p.rx_reorder==NC_RX_REORDER_HOLD);
}

static void valid_ranges_and_argument_order(void) {
    const char *values[][3]={{"1","8","2"},{"5","64","32"},{"3","32","8"}};
    const unsigned expected[][3]={{1,8,2},{5,64,32},{3,32,8}};
    for (unsigned value=0;value<3;++value) for (unsigned order=0;order<2;++order) {
        char *args[]={"nc","--config","synthetic","--rx-reorder","hold",
            "--rx-reorder-ms",(char *)values[value][0],
            "--rx-reorder-depth",(char *)values[value][1],
            "--rx-reorder-distance",(char *)values[value][2]};
        if (order) {
            args[3]="--rx-reorder-distance";args[4]=(char *)values[value][2];
            args[9]="--rx-reorder";args[10]="hold";
        }
        nc_netplan p=parse(args,11,0,NULL);
        NC_ASSERT(p.rx_reorder==NC_RX_REORDER_HOLD && p.rx_reorder_ms==expected[value][0] &&
            p.rx_reorder_depth==expected[value][1] && p.rx_reorder_distance==expected[value][2]);
    }
    char *service[]={"nc","--config","synthetic","--rx-reorder","service",
        "--rx-reorder-depth","64","--rx-reorder-distance","32"};
    nc_netplan p=parse(service,9,0,NULL);
    NC_ASSERT(p.rx_reorder==NC_RX_REORDER_SERVICE && p.rx_reorder_depth==64 &&
        p.rx_reorder_distance==32 && !p.rx_reorder_ms);
}

static void invalid_numbers_modes_and_dependencies(void) {
    const char *flags[]={"--rx-reorder-ms","--rx-reorder-depth","--rx-reorder-distance"};
    const char *valid[]={"1","32","8"};
    const char *invalid[]={"","0","-1","+1","01","1x"," 1","1 ","1\n",
        "4294967296","999999999999999999999999999"};
    for (unsigned flag=0;flag<3;++flag) {
        for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
            char *args[]={"nc","--config","synthetic","--rx-reorder","hold",
                (char *)flags[flag],(char *)invalid[i]};
            parse(args,7,2,"reason=range");
        }
        char *missing[]={"nc","--config","synthetic",(char *)flags[flag]};
        parse(missing,4,2,"reason=required");
        char *dependency[]={"nc","--config","synthetic",(char *)flags[flag],(char *)valid[flag]};
        parse(dependency,5,2,"reason=rx_reorder_required");
        char *duplicate[]={"nc","--config","synthetic","--rx-reorder","hold",
            (char *)flags[flag],(char *)valid[flag],(char *)flags[flag],(char *)valid[flag]};
        parse(duplicate,9,2,"reason=duplicate");
    }
    const char *out_of_range[][2]={{"6","9"},{"7","65"},{"1","33"}};
    for (unsigned flag=0;flag<3;++flag) for (unsigned value=0;value<2;++value) {
        char *args[]={"nc","--config","synthetic","--rx-reorder","hold",
            (char *)flags[flag],(char *)out_of_range[flag][value]};
        parse(args,7,2,"reason=range");
    }
    char *hold_required[]={"nc","--config","synthetic","--rx-reorder","service","--rx-reorder-ms","1"};
    parse(hold_required,7,2,"reason=hold_required");
    char *mode[]={"nc","--config","synthetic","--rx-reorder","off"};
    parse(mode,5,2,"reason=mode");parse(mode,4,2,"reason=required");
    char *duplicate[]={"nc","--config","synthetic","--rx-reorder","hold","--rx-reorder","service"};
    parse(duplicate,7,2,"reason=duplicate");
    char *probe[]={"nc","--config","synthetic","--check-connect","--rx-reorder","hold"};
    parse(probe,6,2,"reason=incompatible_option");
}

static nc_netplan valid_plan(nc_settings *settings) {
    nc_test_settings(settings);
    return (nc_netplan){.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}}};
}

static void plan_ranges_defaults_and_dependencies(void) {
    nc_settings settings;nc_netplan p=valid_plan(&settings);
    NC_ASSERT(nc_netplan_validate(&settings,&p)==NC_OK);
    const unsigned ms[]={0,1,5,6,UINT32_MAX};
    const unsigned depth[]={0,7,8,32,64,65,UINT32_MAX};
    const unsigned distance[]={0,1,2,8,32,33,UINT32_MAX};
    for (unsigned mode=0;mode<4;++mode) {
        p=valid_plan(&settings);p.rx_reorder=(nc_rx_reorder_mode)mode;
        NC_ASSERT(nc_netplan_validate(&settings,&p)==(mode<3 ? NC_OK : NC_INVALID));
        for (unsigned i=0;i<sizeof ms/sizeof ms[0];++i) {
            p.rx_reorder_ms=ms[i];
            bool good=mode<3 && (!ms[i] || (mode==NC_RX_REORDER_HOLD && ms[i]<=5));
            NC_ASSERT(nc_netplan_validate(&settings,&p)==(good ? NC_OK : NC_INVALID));
        }
        p.rx_reorder_ms=0;
        for (unsigned i=0;i<sizeof depth/sizeof depth[0];++i) {
            p.rx_reorder_depth=depth[i];
            bool good=mode<3 && (!depth[i] || (mode && depth[i]>=8 && depth[i]<=64));
            NC_ASSERT(nc_netplan_validate(&settings,&p)==(good ? NC_OK : NC_INVALID));
        }
        p.rx_reorder_depth=0;
        for (unsigned i=0;i<sizeof distance/sizeof distance[0];++i) {
            p.rx_reorder_distance=distance[i];
            bool good=mode<3 && (!distance[i] || (mode && distance[i]>=2 && distance[i]<=32));
            NC_ASSERT(nc_netplan_validate(&settings,&p)==(good ? NC_OK : NC_INVALID));
        }
    }
}

const nc_test_case nc_rx_reorder_flags_tests[]={
    {"rx_reorder_flags","defaults_and_modes",defaults_and_modes},
    {"rx_reorder_flags","valid_ranges_and_order",valid_ranges_and_argument_order},
    {"rx_reorder_flags","invalid_and_dependencies",invalid_numbers_modes_and_dependencies},
    {"rx_reorder_flags","plan_validation",plan_ranges_defaults_and_dependencies},
};
const size_t nc_rx_reorder_flags_test_count=sizeof nc_rx_reorder_flags_tests/sizeof nc_rx_reorder_flags_tests[0];
