#include "support.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include <inttypes.h>

static void maximum_field(const char *row,const char *name,size_t count) {
    char expected[256];size_t used=(size_t)snprintf(expected,sizeof expected," %s=",name);
    NC_ASSERT(used<sizeof expected);
    for (size_t i=0;i<count;++i) {
        int written=snprintf(expected+used,sizeof expected-used,"%s%" PRIu64,
            i ? "," : "",UINT64_MAX);
        NC_ASSERT(written>0 && (size_t)written<sizeof expected-used);
        used+=(size_t)written;
    }
    const char *field=strstr(row,expected);NC_ASSERT(field);
    NC_ASSERT(field[used]==' ' || !field[used]);
}

static char *split_row(char *row) {
    char *end=strchr(row,'\n');NC_ASSERT(end && (size_t)(end-row)+1<960);
    *end=0;return end+1;
}

static void maximum_rows_fit_routeros_log_without_losing_fields(void) {
    nc_linux *io=calloc(1,sizeof *io);NC_ASSERT(io);
    nc_tcp_writer_diag w={.frames=UINT64_MAX,.segments=UINT64_MAX,.end_batch=UINT64_MAX,
        .refuse_csum=UINT64_MAX,.refuse_size=UINT64_MAX,.refuse_window=UINT64_MAX,
        .busy_skips=UINT64_MAX,.packet_frames=UINT64_MAX,.gso_psh_inner=UINT64_MAX};
    for (unsigned i=0;i<6;++i) {
        w.hist[i]=w.flow[i]=w.batch[i]=UINT64_MAX;
        io->tunnel.tcp_rx_diag.service_hist[i]=UINT64_MAX;
        io->tunnel.wg_rx_diag.dist[i]=UINT64_MAX;
    }
    for (unsigned i=0;i<7;++i) io->tunnel.wg_rx_diag.delay[i]=UINT64_MAX;
    io->tunnel.wg_rx_diag.in_order=io->tunnel.wg_rx_diag.ahead=io->tunnel.wg_rx_diag.late=UINT64_MAX;
    io->tunnel.wg_rx_diag.same=io->tunnel.wg_rx_diag.late_tcp=io->tunnel.wg_rx_diag.late_tcp_old=UINT64_MAX;
    io->tunnel.wg_rx_diag.keepalive=io->tunnel.wg_rx_diag.epochs=UINT64_MAX;
    w.seq[0]=w.seq[1]=UINT64_MAX;
    io->tunnel.tcp_rx_diag.in_order=io->tunnel.tcp_rx_diag.gap=io->tunnel.tcp_rx_diag.old=UINT64_MAX;
    io->tunnel.tcp_rx_diag.overlap=io->tunnel.tcp_rx_diag.new_flow=UINT64_MAX;
    io->tun_idle_inline_tcp=io->tun_packet_owner_frames=io->tun_packet_frames=UINT64_MAX;
    for (unsigned mode=0;mode<4;++mode) {
        unsigned tick=mode%2;io->tun_writer_gso_psh=mode>=2;
        char *row=NULL;size_t length=0;FILE *stream=open_memstream(&row,&length);NC_ASSERT(stream);
        nc_test_tcp_diag_row(stream,io,&w,tick!=0,(nc_time){UINT64_MAX,UINT64_MAX,999999999},UINT64_MAX,true);
        NC_ASSERT(!fclose(stream) && row && length && row[length-1]=='\n');
        char *writer=split_row(row),*end=split_row(writer);NC_ASSERT(!*end);
        const char *wg_names[]={"wg_in","wg_ahead","wg_late","wg_same","wg_late_tcp",
            "wg_late_tcp_old","wg_keepalive","wg_epochs"};
        for (unsigned i=0;i<sizeof wg_names/sizeof wg_names[0];++i)
            maximum_field(row,wg_names[i],1);
        maximum_field(row,"wg_dist",6);maximum_field(row,"wg_delay",7);
        maximum_field(row,"order",5);
        maximum_field(writer,"frames",1);maximum_field(writer,"segments",1);
        maximum_field(writer,"hist",6);maximum_field(writer,"end_batch",1);
        maximum_field(writer,"flow",6);maximum_field(writer,"seq",2);
        maximum_field(writer,"refuse",4);
        if (io->tun_writer_gso_psh) maximum_field(writer,"gso_psh_inner",1);
        else NC_ASSERT(!strstr(writer,"gso_psh_inner="));
        NC_ASSERT(!strstr(row,"gso_psh_inner="));
        /* S1 (tools/screen/s1_summary.py, CLIENT_COUNTERS) rejects a journal
         * in which a final client counter or flag appears more than once. */
        const char *final[]={" handshakes="," rekeys="," udp_rx_drops="," tun_tx_dropped=",
            " tun_rx_dropped="," udp_rx_drops_ok="," tun_stats_ok="};
        for (unsigned i=0;i<sizeof final/sizeof final[0];++i)
            NC_ASSERT(!strstr(row,final[i]) && !strstr(writer,final[i]));
        if (tick) {
            const char prefix[]="io_diag_tick mono_ms=18446744073709551615 real_ms=18446744073709551615";
            NC_ASSERT(!strncmp(row,prefix,sizeof prefix-1));
            const char writer_prefix[]="io_diag_tick_writer mono_ms=18446744073709551615 real_ms=18446744073709551615";
            NC_ASSERT(!strncmp(writer,writer_prefix,sizeof writer_prefix-1));
            const char *names[]={"t_inline_tcp","t_owner_frames","t_packet_frames","t_udp_rx_drops"};
            for (unsigned i=0;i<sizeof names/sizeof names[0];++i) maximum_field(row,names[i],1);
            NC_ASSERT(strstr(row," t_udp_rx_drops_ok=1"));
        } else {
            const char prefix[]="io_diag tcp_diag ",writer_prefix[]="io_diag tcp_diag_writer ";
            NC_ASSERT(!strncmp(row,prefix,sizeof prefix-1));
            NC_ASSERT(!strncmp(writer,writer_prefix,sizeof writer_prefix-1));
            maximum_field(writer,"rx",6);maximum_field(writer,"batch",6);
        }
        free(row);
    }
    free(io);
}
static void tick_reuses_protocol_time_and_saturates_worker_totals(void) {
    nc_linux *io=calloc(1,sizeof *io);NC_ASSERT(io);
    io->tun_packet_frames=7;io->tun_packet_owner_frames=2;io->tun_idle_inline_tcp=3;
    nc_tcp_writer_diag w={.packet_frames=5};char *row=NULL;size_t length=0;
    FILE *stream=open_memstream(&row,&length);NC_ASSERT(stream);
    nc_test_tcp_diag_row(stream,io,&w,true,(nc_time){1234,1700000000,234567890},6,false);
    NC_ASSERT(!fclose(stream));
    NC_ASSERT(strstr(row,"mono_ms=1234 real_ms=1700000000234"));
    NC_ASSERT(strstr(row,"t_inline_tcp=3 t_owner_frames=2 t_packet_frames=12 t_udp_rx_drops=6 t_udp_rx_drops_ok=0\n"));
    free(row);free(io);
}
const nc_test_case nc_tcp_diag_output_tests[]={
    {"tcp_diag_output","maximum_rows_fit_routeros_log_without_losing_fields",maximum_rows_fit_routeros_log_without_losing_fields},
    {"tcp_diag_output","tick_reuses_protocol_time_and_saturates_worker_totals",tick_reuses_protocol_time_and_saturates_worker_totals},
};
const size_t nc_tcp_diag_output_test_count=sizeof nc_tcp_diag_output_tests/sizeof nc_tcp_diag_output_tests[0];
