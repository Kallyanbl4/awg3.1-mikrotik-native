#include "support.h"
extern const nc_test_case nc_multi_config_tests[];
extern const size_t nc_multi_config_test_count;
extern const nc_test_case nc_multi_io_tests[];
extern const size_t nc_multi_io_test_count;
extern const nc_test_case nc_multi_loop_tests[];
extern const size_t nc_multi_loop_test_count;
extern const nc_test_case nc_multi_report_tests[];
extern const size_t nc_multi_report_test_count;

extern const nc_test_case nc_rx_reorder_tests[],nc_rx_reorder_flags_tests[],nc_rx_reorder_io_tests[],nc_rx_reorder_reservation_io_tests[];
extern const size_t nc_rx_reorder_test_count,nc_rx_reorder_flags_test_count,nc_rx_reorder_io_test_count,nc_rx_reorder_reservation_io_test_count;
extern const nc_test_case nc_rx_decrypt_tests[];
extern const size_t nc_rx_decrypt_test_count;
extern const nc_test_case nc_tx_encrypt_tests[];
extern const size_t nc_tx_encrypt_test_count;
#include "crypto_faults.h"
#include <stdio.h>
#include <string.h>

extern const nc_test_case nc_crypto_base_tests[];
extern const size_t nc_crypto_base_test_count;
extern const nc_test_case nc_wipe_tests[];
extern const size_t nc_wipe_test_count;
extern const nc_test_case nc_aead_tests[], nc_cookie_aead_tests[], nc_header_stream_tests[];
extern const size_t nc_aead_test_count, nc_cookie_aead_test_count, nc_header_stream_test_count;
extern const nc_test_case nc_replay_tests[];
extern const size_t nc_replay_test_count;
extern const nc_test_case nc_noise_tests[], nc_wg_cookie_tests[];
extern const size_t nc_noise_test_count, nc_wg_cookie_test_count;
extern const nc_test_case nc_config_tests[], nc_cps_parse_tests[];
extern const size_t nc_config_test_count, nc_cps_parse_test_count;
extern const nc_test_case nc_config_line_tests[];
extern const size_t nc_config_line_test_count;
extern const nc_test_case nc_envelope_tests[];
extern const size_t nc_envelope_test_count;
extern const nc_test_case nc_cps_emit_tests[], nc_prelude_tests[];
extern const size_t nc_cps_emit_test_count, nc_prelude_test_count;
extern const nc_test_case nc_ip_tests[], nc_padding_tests[];
extern const size_t nc_ip_test_count, nc_padding_test_count;
extern const nc_test_case nc_engine_tests[], nc_scheduler_tests[], nc_queue_tests[], nc_state_failure_tests[];
extern const size_t nc_engine_test_count, nc_scheduler_test_count, nc_queue_test_count, nc_state_failure_test_count;
extern const nc_test_case nc_io_tests[], nc_netplan_tests[], nc_cli_tests[];
extern const size_t nc_io_test_count, nc_netplan_test_count, nc_cli_test_count;
extern const nc_test_case nc_supervisor_tests[];
extern const size_t nc_supervisor_test_count;
extern const nc_test_case nc_packet8_tests[], nc_packet8_path_tests[];
extern const size_t nc_packet8_test_count, nc_packet8_path_test_count;
extern const nc_test_case nc_udp_sender_tests[];
extern const size_t nc_udp_sender_test_count;
extern const nc_test_case nc_loop_wait_tests[];
extern const size_t nc_loop_wait_test_count;
extern const nc_test_case nc_clock_counter_tests[];
extern const size_t nc_clock_counter_test_count;
extern const nc_test_case nc_tun_writer2_io_tests[];
extern const size_t nc_tun_writer2_io_test_count;
extern const nc_test_case nc_check_connect_tests[];
extern const size_t nc_check_connect_test_count;

extern const nc_test_case nc_thread_cpu_tests[];
extern const size_t nc_thread_cpu_test_count;
extern const nc_test_case nc_tcp_writer_diag_tests[],nc_tcp_order_diag_tests[],nc_tcp_diag_flags_tests[],nc_tcp_diag_output_tests[];
extern const size_t nc_tcp_writer_diag_test_count,nc_tcp_order_diag_test_count,nc_tcp_diag_flags_test_count,nc_tcp_diag_output_test_count;

int main(int argc, char **argv) {
    nc_test_crypto_memory_start();
    const char *suite = NULL, *name = NULL;
    int all = 0;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--all") && !all) all = 1;
        else if (!strcmp(argv[i], "--suite") && !suite && i + 1 < argc) suite = argv[++i];
        else if (!strcmp(argv[i], "--case") && !name && i + 1 < argc) name = argv[++i];
        else {
            fprintf(stderr, "usage: nc-tests [--all | --suite NAME] [--case NAME]\n");
            return 2;
        }
    }
    if (all && (suite || name)) return 2;
    size_t selected = 0, passed = 0, skipped = 0;
    const struct { const nc_test_case *cases; size_t count; } suites[] = {
        {nc_multi_config_tests,nc_multi_config_test_count},
        {nc_multi_io_tests,nc_multi_io_test_count},
        {nc_multi_loop_tests,nc_multi_loop_test_count},
        {nc_multi_report_tests,nc_multi_report_test_count},
        {nc_rx_reorder_tests,nc_rx_reorder_test_count},
        {nc_rx_reorder_flags_tests,nc_rx_reorder_flags_test_count},
        {nc_rx_reorder_io_tests,nc_rx_reorder_io_test_count},
        {nc_rx_reorder_reservation_io_tests,nc_rx_reorder_reservation_io_test_count},
        {nc_rx_decrypt_tests,nc_rx_decrypt_test_count},
        {nc_tx_encrypt_tests,nc_tx_encrypt_test_count},
        {nc_tcp_writer_diag_tests,nc_tcp_writer_diag_test_count},
        {nc_tcp_order_diag_tests,nc_tcp_order_diag_test_count},
        {nc_tcp_diag_flags_tests,nc_tcp_diag_flags_test_count},
        {nc_tcp_diag_output_tests,nc_tcp_diag_output_test_count},
        {nc_thread_cpu_tests, nc_thread_cpu_test_count},
        {nc_base_tests, nc_base_test_count},
        {nc_wipe_tests, nc_wipe_test_count},
        {nc_crypto_base_tests, nc_crypto_base_test_count},
        {nc_aead_tests, nc_aead_test_count},
        {nc_cookie_aead_tests, nc_cookie_aead_test_count},
        {nc_header_stream_tests, nc_header_stream_test_count},
        {nc_replay_tests, nc_replay_test_count},
        {nc_noise_tests, nc_noise_test_count},
        {nc_wg_cookie_tests, nc_wg_cookie_test_count},
        {nc_config_tests, nc_config_test_count},
        {nc_config_line_tests, nc_config_line_test_count},
        {nc_cps_parse_tests, nc_cps_parse_test_count},
        {nc_envelope_tests, nc_envelope_test_count},
        {nc_cps_emit_tests, nc_cps_emit_test_count},
        {nc_prelude_tests, nc_prelude_test_count},
        {nc_ip_tests, nc_ip_test_count},
        {nc_padding_tests, nc_padding_test_count},
        {nc_engine_tests, nc_engine_test_count},
        {nc_scheduler_tests, nc_scheduler_test_count},
        {nc_queue_tests, nc_queue_test_count},
        {nc_state_failure_tests, nc_state_failure_test_count},
        {nc_io_tests, nc_io_test_count},
        {nc_tun_writer2_io_tests, nc_tun_writer2_io_test_count},
        {nc_clock_counter_tests, nc_clock_counter_test_count},
        {nc_loop_wait_tests, nc_loop_wait_test_count},
        {nc_udp_sender_tests, nc_udp_sender_test_count},
        {nc_packet8_tests, nc_packet8_test_count},
        {nc_packet8_path_tests, nc_packet8_path_test_count},
        {nc_netplan_tests, nc_netplan_test_count},
        {nc_cli_tests, nc_cli_test_count},
        {nc_check_connect_tests, nc_check_connect_test_count},
        {nc_supervisor_tests, nc_supervisor_test_count},
    };
    for (size_t s = 0; s < sizeof suites / sizeof suites[0]; ++s) {
        for (size_t i = 0; i < suites[s].count; ++i) {
            const nc_test_case *test = &suites[s].cases[i];
            if (suite && strcmp(suite, test->suite)) continue;
            if (name && strcmp(name, test->name)) continue;
            nc_test_skip(NULL);
            test->run();
            if (nc_test_skip_reason()) {
                printf("SKIP %s/%s reason=%s\n",test->suite,test->name,nc_test_skip_reason());
                ++skipped;
            } else {
                printf("PASS %s/%s\n", test->suite, test->name);
                ++passed;
            }
            fflush(stdout);
            ++selected;
        }
    }
    if (!selected) {
        fprintf(stderr, "error: no tests selected\n");
        return 2;
    }
    printf("PASS %zu tests\n", passed);
    if (skipped) printf("SKIP %zu tests\n",skipped);
    return 0;
}
