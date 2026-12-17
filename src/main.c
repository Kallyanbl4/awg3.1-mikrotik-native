#define NC_LINUX_INTERNAL
#include "linux/io.h"
#include "linux/supervisor.h"
#include "config_line.h"
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#ifdef NC_TESTING
#define fstat nc_test_fstat
#endif

#ifndef NC_BUILD_TARGET
#define NC_BUILD_TARGET "amd64-linux-musl"
#endif

static int diagnostic(FILE *err,const char *field,size_t line,nc_status code,const char *reason) {
    fprintf(err,"error field=%s line=%zu code=%d reason=%s\n",field,line,(int)code,reason); return 2;
}
static bool ipaddr(const char *value,unsigned family,nc_ipaddr *out) {
    nc_ipaddr a={.family=(uint8_t)family};
    if (inet_pton(family==4 ? AF_INET : AF_INET6,value,a.addr)!=1) return false;
    *out=a; return true;
}
static bool host_route(const char *value,nc_cidr *out) {
    size_t len=strlen(value); if (len>=64) return false;
    char text[64]; memcpy(text,value,len+1); char *slash=strchr(text,'/'); if (!slash) return false;
    *slash++=0; unsigned family=strchr(text,':') ? 6 : 4;
    if (strcmp(slash,family==4 ? "32" : "128")) return false;
    nc_ipaddr a; if (!ipaddr(text,family,&a)) return false;
    *out=(nc_cidr){.family=(uint8_t)family,.prefix=family==4 ? 32 : 128}; memcpy(out->addr,a.addr,16); return true;
}
static bool audit_source(const char *value,nc_endpoint *out) {
    char address[INET_ADDRSTRLEN]; const char *colon=strchr(value,':');
    if (!colon || colon==value || (size_t)(colon-value)>=sizeof address) return false;
    size_t len=(size_t)(colon-value); memcpy(address,value,len); address[len]=0;
    nc_endpoint source={0}; if (inet_pton(AF_INET,address,source.ipv4)!=1) return false;
    unsigned port=0; const char *p=colon+1; if (!*p) return false;
    for (;*p;++p) {
        if (*p<'0' || *p>'9' || port>(65535u-(unsigned)(*p-'0'))/10u) return false;
        port=port*10u+(unsigned)(*p-'0');
    }
    if (!port) return false;
    source.port=(uint16_t)port; *out=source; return true;
}
#ifdef NC_MATCHED_WINDOW_DIAG
static bool matched_selector(const char *value,nc_mw_config *out) {
    /* Nonsensitive custody token: exact lower-case hex, never a VPN key. */
    if (strlen(value)>=128) return false;
    char text[128];strcpy(text,value);
    char *local=strchr(text,',');if (!local) return false;*local++=0;
    char *token=strchr(local,',');if (!token) return false;*token++=0;
    if (strlen(token)!=32 || strchr(token,',')) return false;
    nc_endpoint remote={0};nc_mw_config c={.enabled=true};
    if (!audit_source(text,&remote) || inet_pton(AF_INET,local,c.local)!=1) return false;
    memcpy(c.remote,remote.ipv4,4);c.server_port=remote.port;
    unsigned present=0;
    for (unsigned i=0;i<16;++i) {
        unsigned byte=0;
        for (unsigned j=0;j<2;++j) {
            unsigned char ch=(unsigned char)token[i*2+j];
            unsigned digit=ch>='0' && ch<='9' ? ch-'0' : ch>='a' && ch<='f' ? ch-'a'+10u : 16u;
            if (digit>15) return false;
            byte=byte*16+digit;
        }
        c.token[i]=(uint8_t)byte;present|=byte;
    }
    if (!present || !c.remote[0] || c.remote[0]==127 || c.remote[0]>=224 ||
        !c.local[0] || c.local[0]==127 || c.local[0]>=224 || !memcmp(c.remote,c.local,4)) return false;
    *out=c;return true;
}
#endif
static bool cpu_selector(const char *value,nc_netplan *plan) {
    if (!strcmp(value,"auto")) { plan->cpu_affinity_auto=true; return true; }
    if (!strcmp(value,"auto-pack")) {
        plan->cpu_affinity_auto=true;plan->cpu_affinity_pack=true;return true;
    }
    if (!strcmp(value,"auto-owner") || !strcmp(value,"auto-owner-excl")) {
        plan->cpu_affinity_auto=true;plan->cpu_affinity_owner_only=true;
        plan->cpu_affinity_others_excl=!strcmp(value,"auto-owner-excl");return true;
    }
    bool owner=false,writer=false,writer2=false,rx=false,sender=plan->cpu_sender_set,decrypt=false,decrypt2=false,encrypt=false,encrypt2=false,encrypt3=false;
    if (!*value) return false;
    for (const char *part=value;*part;) {
        const char *end=strchr(part,','); if (!end) end=part+strlen(part);
        const char *number=NULL;unsigned *target=NULL;
        if ((size_t)(end-part)>6 && !memcmp(part,"owner=",6) && !owner) {
            number=part+6;target=&plan->cpu_owner;owner=true;
        } else if ((size_t)(end-part)>7 && !memcmp(part,"writer=",7) && !writer) {
            number=part+7;target=&plan->cpu_writer;writer=true;
        } else if ((size_t)(end-part)>8 && !memcmp(part,"writer2=",8) && !writer2) {
            number=part+8;target=&plan->cpu_writer2;writer2=true;
        } else if ((size_t)(end-part)>7 && !memcmp(part,"sender=",7) && !sender) {
            number=part+7;target=&plan->cpu_sender;sender=true;
        } else if ((size_t)(end-part)>3 && !memcmp(part,"rx=",3) && !rx) {
            number=part+3;target=&plan->cpu_rx;rx=true;
        } else if ((size_t)(end-part)>8 && !memcmp(part,"decrypt=",8) && !decrypt) {
            number=part+8;target=&plan->cpu_decrypt;decrypt=true;
        } else if ((size_t)(end-part)>9 && !memcmp(part,"decrypt2=",9) && !decrypt2) {
            number=part+9;target=&plan->cpu_decrypt2;decrypt2=true;
        } else if ((size_t)(end-part)>8 && !memcmp(part,"encrypt=",8) && !encrypt) {
            number=part+8;target=&plan->cpu_encrypt;encrypt=true;
        } else if ((size_t)(end-part)>9 && !memcmp(part,"encrypt2=",9) && !encrypt2) {
            number=part+9;target=&plan->cpu_encrypt2;encrypt2=true;
        } else if ((size_t)(end-part)>9 && !memcmp(part,"encrypt3=",9) && !encrypt3) {
            number=part+9;target=&plan->cpu_encrypt3;encrypt3=true;
        } else return false;
        if (end-number>2 || (*number=='0' && end-number!=1)) return false;
        unsigned cpu=0;
        for (const char *p=number;p<end;++p) {
            if (*p<'0' || *p>'9') return false;
            cpu=cpu*10u+(unsigned)(*p-'0');
        }
        if (cpu>63) return false;
        *target=cpu;
        if (!*end) break;
        part=end+1;if (!*part) return false;
    }
    if (!owner) return false;
    plan->cpu_affinity=true;plan->cpu_writer_set=writer;plan->cpu_writer2_set=writer2;
    plan->cpu_rx_set=rx;plan->cpu_sender_set=sender;
    plan->cpu_decrypt_set=decrypt;plan->cpu_decrypt2_set=decrypt2;
    plan->cpu_encrypt_set=encrypt;plan->cpu_encrypt2_set=encrypt2;plan->cpu_encrypt3_set=encrypt3;
    return true;
}
static bool cpu_number(const char *value,unsigned *out) {
    size_t length=strlen(value);
    if (!length || length>2 || (value[0]=='0' && length!=1)) return false;
    unsigned cpu=0;
    for (size_t i=0;i<length;++i) {
        if (value[i]<'0' || value[i]>'9') return false;
        cpu=cpu*10u+(unsigned)(value[i]-'0');
    }
    if (cpu>63) return false;
    *out=cpu;return true;
}
/* One role per flag: unlike the legacy selector, commas are never accepted. */
static bool cpu_pin_selector(const char *value,nc_netplan *plan,bool *owner) {
    const char *number=NULL;unsigned *target=NULL;bool *present=NULL;
    if (!strncmp(value,"owner=",6)) {
        number=value+6;target=&plan->cpu_owner;present=owner;
    } else if (!strncmp(value,"writer=",7)) {
        number=value+7;target=&plan->cpu_writer;present=&plan->cpu_writer_set;
    } else if (!strncmp(value,"writer2=",8)) {
        number=value+8;target=&plan->cpu_writer2;present=&plan->cpu_writer2_set;
    } else if (!strncmp(value,"sender=",7)) {
        number=value+7;target=&plan->cpu_sender;present=&plan->cpu_sender_set;
    } else if (!strncmp(value,"rx=",3)) {
        number=value+3;target=&plan->cpu_rx;present=&plan->cpu_rx_set;
    } else if (!strncmp(value,"decrypt=",8)) {
        number=value+8;target=&plan->cpu_decrypt;present=&plan->cpu_decrypt_set;
    } else if (!strncmp(value,"decrypt2=",9)) {
        number=value+9;target=&plan->cpu_decrypt2;present=&plan->cpu_decrypt2_set;
    } else if (!strncmp(value,"encrypt=",8)) {
        number=value+8;target=&plan->cpu_encrypt;present=&plan->cpu_encrypt_set;
    } else if (!strncmp(value,"encrypt2=",9)) {
        number=value+9;target=&plan->cpu_encrypt2;present=&plan->cpu_encrypt2_set;
    } else if (!strncmp(value,"encrypt3=",9)) {
        number=value+9;target=&plan->cpu_encrypt3;present=&plan->cpu_encrypt3_set;
    } else return false;
    unsigned cpu;
    if (*present || !cpu_number(number,&cpu)) return false;
    *target=cpu;*present=true;plan->cpu_affinity=true;return true;
}
static bool thread_nice_selector(const char *value,nc_netplan *plan) {
    if (!*value) return false;
    for (const char *part=value;*part;) {
        const char *end=strchr(part,','); if (!end) end=part+strlen(part);
        const char *number=NULL;int *target=NULL;bool *present=NULL;
        if ((size_t)(end-part)>6 && !memcmp(part,"owner=",6)) {
            number=part+6;target=&plan->nice_owner;present=&plan->nice_owner_set;
        } else if ((size_t)(end-part)>7 && !memcmp(part,"writer=",7)) {
            number=part+7;target=&plan->nice_writer;present=&plan->nice_writer_set;
        } else if ((size_t)(end-part)>8 && !memcmp(part,"writer2=",8)) {
            number=part+8;target=&plan->nice_writer2;present=&plan->nice_writer2_set;
        } else if ((size_t)(end-part)>7 && !memcmp(part,"sender=",7)) {
            number=part+7;target=&plan->nice_sender;present=&plan->nice_sender_set;
        } else return false;
        bool negative=*number=='-';
        if (negative) ++number;
        if (*present || number==end || end-number>2 ||
            (*number=='0' && (negative || end-number!=1))) return false;
        int nice=0;
        for (const char *p=number;p<end;++p) {
            if (*p<'0' || *p>'9') return false;
            nice=nice*10+(*p-'0');
        }
        if (nice>(negative ? 10 : 19)) return false;
        *target=negative ? -nice : nice;*present=true;
        if (!*end) break;
        part=end+1;if (!*part) return false;
    }
    return true;
}
static bool thread_sched_selector(const char *value,nc_netplan *plan) {
    if (!*value) return false;
    for (const char *part=value;*part;) {
        const char *end=strchr(part,',');if (!end) end=part+strlen(part);
        size_t length=(size_t)(end-part);bool *present=NULL;
        if (length==11 && !memcmp(part,"writer=idle",11)) present=&plan->sched_writer_idle;
        else if (length==12 && !memcmp(part,"writer2=idle",12)) present=&plan->sched_writer2_idle;
        else if (length==11 && !memcmp(part,"sender=idle",11)) present=&plan->sched_sender_idle;
        else if (length==7 && !memcmp(part,"rx=idle",7)) present=&plan->sched_rx_idle;
        else return false;
        if (*present) return false;
        *present=true;
        if (!*end) break;
        part=end+1;if (!*part) return false;
    }
    return true;
}
static bool tun_queue_length(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(16384u-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    if (n<64) return false;
    *out=n; return true;
}
static bool tun_writer_resume_slots(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(32u-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    if (!n) return false;
    *out=n;return true;
}
static bool tun_spill_depth_slots(const char *value,unsigned *out) {
    unsigned n=0;
    if (*value<'1' || *value>'9') return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(63u-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    *out=n;return true;
}
static bool tun_writer_idle_inline_bytes(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value || (*value=='0' && value[1])) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(1500u-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    *out=n;return true;
}
static bool tun_writer_idle_busy_pct(const char *value,unsigned *out) {
    unsigned n=0;
    if (*value<'1' || *value>'9') return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(99u-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    *out=n;return true;
}
static bool udp_sender_inline_packets(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9') return false;
        n=n*10u+(unsigned)(*p-'0');
        if (n>8) return false;
    }
    *out=n;return true;
}
static bool udp_rx_ring_frames(const char *value,unsigned *out) {
    unsigned n=0;
    if (*value<'1' || *value>'9') return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(4096u-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    if (n<256 || (n&(n-1))) return false;
    *out=n;return true;
}
static bool diag_interval_milliseconds(const char *value,unsigned *out) {
    unsigned n=0;
    if (*value<'1' || *value>'9') return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(60000u-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    if (n<1000) return false;
    *out=n;return true;
}
static bool rx_reorder_number(const char *value,unsigned minimum,unsigned maximum,unsigned *out) {
    unsigned n=0;
    if (*value<'1' || *value>'9') return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || (unsigned)(*p-'0')>maximum ||
            n>(maximum-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    if (n<minimum || n>maximum) return false;
    *out=n;return true;
}
static bool rx_decrypt_spin_iters(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value || (*value=='0' && value[1])) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(NC_RX_DECRYPT_MAX_SPIN-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    *out=n;return true;
}
static bool rx_decrypt_min_bytes_value(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value || (*value=='0' && value[1])) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(NC_RX_DECRYPT_MAX_MIN_BYTES-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    *out=n;return true;
}
static bool tx_encrypt_spin_iters(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value || (*value=='0' && value[1])) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(NC_TX_ENCRYPT_MAX_SPIN-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    *out=n;return true;
}
static bool tx_encrypt_min_bytes_value(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value || (*value=='0' && value[1])) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(NC_TX_ENCRYPT_MAX_MIN_BYTES-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    *out=n;return true;
}
static bool rps_mask(const char *value,uint32_t *out) {
    uint32_t mask=0;size_t digits=0;
    for (const char *p=value;*p;++p) {
        unsigned char ch=(unsigned char)*p;
        unsigned digit=ch>='0' && ch<='9' ? (unsigned)(ch-'0') :
            ch>='a' && ch<='f' ? ch-'a'+10u : ch>='A' && ch<='F' ? ch-'A'+10u : 16u;
        if (digits==8 || digit>15) return false;
        mask=(mask<<4)|digit;++digits;
    }
    if (!digits || !mask) return false;
    *out=mask;return true;
}
typedef struct {
    nc_netplan plan;
    const char *path;
    const char *paths[NC_LINUX_MAX_TUNNELS];
    size_t path_count;
    const char *fallback_paths[NC_FALLBACK_MAX-1];
    size_t fallback_path_count;
    bool defer_netplan;
    const char *env_name;
    nc_config *config;
    nc_config *fallback_configs[NC_FALLBACK_MAX-1];
    bool check, print_plan, check_connect, version, drop_caps;
    unsigned check_connect_timeout;
} nc_launch;

static void free_fallback_configs(nc_launch *launch) {
    for (size_t i=0;i<launch->fallback_path_count;++i) {
        nc_config_free(launch->fallback_configs[i]);
        launch->fallback_configs[i]=NULL;
    }
}

static bool check_timeout(const char *value,unsigned *out) {
    unsigned timeout=0;
    if (!*value) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || timeout>(120u-(unsigned)(*p-'0'))/10u) return false;
        timeout=timeout*10u+(unsigned)(*p-'0');
    }
    if (!timeout) return false;
    *out=timeout;return true;
}

static bool status_interval_seconds(const char *value,unsigned *out) {
    unsigned seconds=0;
    if (!*value) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || seconds>(86400u-(unsigned)(*p-'0'))/10u) return false;
        seconds=seconds*10u+(unsigned)(*p-'0');
    }
    if (seconds && seconds<60) return false;
    *out=seconds; return true;
}
static bool bounded_uint(const char *value,unsigned minimum,unsigned maximum,unsigned *out) {
    unsigned n=0;
    if (*value<'1' || *value>'9') return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || (unsigned)(*p-'0')>maximum ||
            n>(maximum-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    if (n<minimum || n>maximum) return false;
    *out=n; return true;
}

static bool config_env_name(const char *name) {
    size_t len=0;
    for (const unsigned char *p=(const unsigned char *)name;*p;++p) {
        if (len==64 || !((*p>='A' && *p<='Z') || *p=='_' ||
            (len && *p>='0' && *p<='9'))) return false;
        ++len;
    }
    return len!=0;
}

#ifdef NC_TESTING
/* Exercise ARM-only flag sets on the host without enabling or reading a
 * hardware clock. The default still follows this binary's actual target. */
static bool cli_test_counter_supported;
void nc_test_cli_counter_supported(bool supported) { cli_test_counter_supported=supported; }
#endif
static int parse_cli(int argc,char **argv,FILE *err,bool profile,nc_launch *launch) {
    const char *paths[NC_LINUX_MAX_TUNNELS]={0};size_t path_count=0;bool stdin_seen=false;
    const char *fallback_paths[NC_FALLBACK_MAX-1]={0};size_t fallback_path_count=0;
    bool port_rotate_interval=false,port_rotate_mb=false,port_rotate_soft=false,fallback_after=false;
    nc_netplan plan={.tun_writers=1,.tun_writer_resume=1}; const char *path=NULL,*env_name=NULL; bool check=false,version=false,service_diag=false,flow_audit=false,rx_budget=false,rx_extra=false,rx_layout=false,rx_reader=false,tun_writer=false,tun_writers=false,tun_writer_resume=false,udp_sender=false,udp_sender_inline=false,udp_gso=false,loop_wait=false,udp_syscall=false,clock_source=false;
    bool print_plan=false,check_connect=false,timeout_set=false,runtime_option=false,status_interval=false;unsigned timeout=20;
    bool cpu_pin=false,cpu_pin_owner=false,cpu_sender_option=false,drop_caps=false;
    bool rx_reorder=false,rx_reorder_ms=false,rx_reorder_depth=false,rx_reorder_distance=false,rx_decrypt_workers=false,rx_decrypt_spin=false,rx_decrypt_min_bytes=false,rx_decrypt_zero_copy=false;
    bool tx_encrypt_workers=false,tx_encrypt_spin=false,tx_encrypt_min_bytes=false;
    bool tun_writer_overflow=false,tun_spill_depth=false,tun_writer_idle_inline=false,tun_writer_idle_inline_proto=false,tun_writer_idle_busy=false,tun_writer_idle_busy_tcp=false,tun_writer_path=false,tun_writer_gso_tcp=false,tun_writer_gso_flows=false,tun_writer_gso_busy=false,tun_writer_gso_drop_ms=false,tun_writer_gso_psh=false,tun_packet_nohook=false,tun_writer_tx_ring=false,tun_rx_gso=false,udp_rx_ring=false,tun_writer_capacity=false,tun_writer_kick_coalesce=false;
    for (int i=1;i<argc;++i) {
        const char *a=argv[i];
        /* Track explicit options, including zero/default performance values:
         * a connection probe must never silently ignore a runtime selector. */
        if (strcmp(a,"--config") && strcmp(a,"--config-env") && strcmp(a,"--version") &&
            strcmp(a,"--check-config") && strcmp(a,"--check-connect") &&
            strcmp(a,"--check-connect-timeout")) runtime_option=true;
        if (!profile && !strcmp(a,"--version") && !version) version=true;
        else if (!profile && !strcmp(a,"--check-config") && !check) check=true;
        else if (!profile && !strcmp(a,"--drop-caps")) {
            if (drop_caps) return diagnostic(err,"drop_caps",0,NC_INVALID,"duplicate");
            drop_caps=true;
        }
        else if (!profile && !strcmp(a,"--print-plan")) {
            if (print_plan) return diagnostic(err,"print_plan",0,NC_INVALID,"duplicate");
            print_plan=true;
        }
        else if (!profile && !strcmp(a,"--check-connect")) {
            if (check_connect) return diagnostic(err,"check_connect",0,NC_INVALID,"duplicate");
            check_connect=true;
        } else if (!profile && !strcmp(a,"--check-connect-timeout")) {
            if (timeout_set) return diagnostic(err,"check_connect_timeout",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"check_connect_timeout",0,NC_INVALID,"required");
            if (!check_timeout(argv[++i],&timeout)) return diagnostic(err,"check_connect_timeout",0,NC_INVALID,"range");
            timeout_set=true;
        }
        else if (!strcmp(a,profile ? "--profile" : "--config")) {
            if (env_name || (profile && path)) return diagnostic(err,"config",0,NC_INVALID,"source_conflict");
            if (i+1>=argc) return diagnostic(err,"config",0,NC_INVALID,"required");
            if (path_count==NC_LINUX_MAX_TUNNELS) return diagnostic(err,"config",0,NC_INVALID,"tunnel_limit");
            const char *next=argv[++i];
            if (!strcmp(next,"-")) {
                if (stdin_seen) return diagnostic(err,"config",0,NC_INVALID,"stdin_once");
                stdin_seen=true;
            }
            paths[path_count++]=next;
            if (!path) path=next;
        } else if (!profile && !strcmp(a,"--config-env")) {
            if (path || env_name) return diagnostic(err,"config_env",0,NC_INVALID,"source_conflict");
            if (i+1>=argc) return diagnostic(err,"config_env",0,NC_INVALID,"required");
            env_name=argv[++i];
            if (!config_env_name(env_name)) return diagnostic(err,"config_env",0,NC_INVALID,"name");
        } else if (!strcmp(a,"--status-interval")) {
            if (status_interval) return diagnostic(err,"status_interval",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"status_interval",0,NC_INVALID,"required");
            if (!status_interval_seconds(argv[++i],&plan.status_interval))
                return diagnostic(err,"status_interval",0,NC_INVALID,"range");
            status_interval=true;
        }
        else if (!strcmp(a,"--route") && i+1<argc && plan.route_count<64) {
            if (!host_route(argv[++i],&plan.tun_routes[plan.route_count])) return diagnostic(err,"route",0,NC_INVALID,"host_route_required");
            ++plan.route_count;
        } else if (!strcmp(a,"--router-gateway") && i+1<argc && !plan.router_gateway4.family) {
            if (!ipaddr(argv[++i],4,&plan.router_gateway4)) return diagnostic(err,"router_gateway4",0,NC_INVALID,"address");
        } else if (!strcmp(a,"--router-gateway6") && i+1<argc && !plan.router_gateway6.family) {
            if (!ipaddr(argv[++i],6,&plan.router_gateway6)) return diagnostic(err,"router_gateway6",0,NC_INVALID,"address");
        } else if (!profile && !strcmp(a,"--router-egress-source") && i+1<argc && plan.router_egress_source_count<32) {
            nc_cidr source;
            if (!host_route(argv[++i],&source) || source.family!=4)
                return diagnostic(err,"router_egress_source",0,NC_INVALID,"ipv4_host_required");
            plan.router_egress_sources[plan.router_egress_source_count++]=source;
            if (!plan.router_egress_source.family) plan.router_egress_source=source;
        } else if (!strcmp(a,"--loop-wait")) {
            if (loop_wait) return diagnostic(err,"loop_wait",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"loop_wait",0,NC_INVALID,"required");
            const char *mode=argv[++i];
            if (!strcmp(mode,"poll")) plan.loop_wait_mode=NC_LOOP_WAIT_POLL;
            else if (!strcmp(mode,"epoll")) plan.loop_wait_mode=NC_LOOP_WAIT_EPOLL;
            else return diagnostic(err,"loop_wait",0,NC_INVALID,"mode");
            loop_wait=true;
        } else if (!strcmp(a,"--udp-syscall")) {
            if (udp_syscall) return diagnostic(err,"udp_syscall",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"udp_syscall",0,NC_INVALID,"required");
            const char *mode=argv[++i];
            if (!strcmp(mode,"cheap")) plan.udp_syscall_cheap=true;
            else if (!strcmp(mode,"mmsg")) { plan.udp_syscall_cheap=true; plan.udp_syscall_mmsg=true; }
            else if (strcmp(mode,"default")) return diagnostic(err,"udp_syscall",0,NC_INVALID,"mode");
            udp_syscall=true;
        } else if (!strcmp(a,"--clock-source")) {
            if (clock_source) return diagnostic(err,"clock_source",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"clock_source",0,NC_INVALID,"required");
            const char *mode=argv[++i];
            if (!strcmp(mode,"counter")) {
#if defined(__arm__) || defined(__aarch64__)
                plan.clock_counter=true;
#elif defined(NC_TESTING)
                if (!cli_test_counter_supported)
                    return diagnostic(err,"clock_source",0,NC_INVALID,"unsupported");
                plan.clock_counter=true;
#else
                return diagnostic(err,"clock_source",0,NC_INVALID,"unsupported");
#endif
            } else if (strcmp(mode,"syscall")) return diagnostic(err,"clock_source",0,NC_INVALID,"mode");
            clock_source=true;
        } else if (!strcmp(a,"--udp-connect") && !plan.udp_connect) {
            plan.udp_connect=true;
        } else if (!strcmp(a,"--cpu-sender")) {
            if (cpu_pin) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"selector");
            if (plan.cpu_sender_set) return diagnostic(err,"cpu_sender",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"cpu_sender",0,NC_INVALID,"required");
            if (!cpu_number(argv[++i],&plan.cpu_sender)) return diagnostic(err,"cpu_sender",0,NC_INVALID,"range");
            plan.cpu_sender_set=true;cpu_sender_option=true;
        } else if (!strcmp(a,"--udp-sender") && !udp_sender && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"inline")) plan.udp_sender_mode=NC_UDP_SENDER_INLINE;
            else if (!strcmp(mode,"thread")) plan.udp_sender_mode=NC_UDP_SENDER_THREAD;
            else return diagnostic(err,"udp_sender",0,NC_INVALID,"mode");
            udp_sender=true;
        } else if (!strcmp(a,"--udp-sender-inline")) {
            if (udp_sender_inline) return diagnostic(err,"udp_sender_inline",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"udp_sender_inline",0,NC_INVALID,"required");
            if (!udp_sender_inline_packets(argv[++i],&plan.udp_sender_inline))
                return diagnostic(err,"udp_sender_inline",0,NC_INVALID,"range");
            udp_sender_inline=true;
        } else if (!strcmp(a,"--udp-gso") && !udp_gso && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"on")) plan.udp_gso=true;
            else if (strcmp(mode,"off")) return diagnostic(err,"udp_gso",0,NC_INVALID,"mode");
            udp_gso=true;
        } else if (!strcmp(a,"--cpu-affinity")) {
            if (plan.cpu_affinity || plan.cpu_affinity_auto) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"required");
            if (!cpu_selector(argv[++i],&plan)) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"selector");
        } else if (!strcmp(a,"--cpu-pin")) {
            if ((!cpu_pin && (plan.cpu_affinity || plan.cpu_affinity_auto)) || cpu_sender_option)
                return diagnostic(err,"cpu_affinity",0,NC_INVALID,"selector");
            if (i+1>=argc) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"required");
            if (!cpu_pin_selector(argv[++i],&plan,&cpu_pin_owner))
                return diagnostic(err,"cpu_affinity",0,NC_INVALID,"selector");
            cpu_pin=true;
        } else if (!strcmp(a,"--thread-nice")) {
            /* Repeatable: RouterOS stores a container cmd as a list and splits it
             * at commas, so S1 passes one ROLE=N per flag. A role still appears
             * at most once across all flags (thread_nice_selector refuses it). */
            if (i+1>=argc) return diagnostic(err,"thread_nice",0,NC_INVALID,"required");
            if (!thread_nice_selector(argv[++i],&plan)) return diagnostic(err,"thread_nice",0,NC_INVALID,"selector");
        } else if (!strcmp(a,"--thread-sched")) {
            if (i+1>=argc) return diagnostic(err,"thread_sched",0,NC_INVALID,"required");
            if (!thread_sched_selector(argv[++i],&plan)) return diagnostic(err,"thread_sched",0,NC_INVALID,"selector");
        } else if (!strcmp(a,"--diag-idle-burner")) {
            if (plan.diag_idle_burner) return diagnostic(err,"diag_idle_burner",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"diag_idle_burner",0,NC_INVALID,"required");
            if (!cpu_number(argv[++i],&plan.diag_idle_burner_cpu))
                return diagnostic(err,"diag_idle_burner",0,NC_INVALID,"range");
            plan.diag_idle_burner=true;
        } else if (!strcmp(a,"--diag-tcp")) {
            if (plan.diag_tcp) return diagnostic(err,"diag_tcp",0,NC_INVALID,"duplicate");
            plan.diag_tcp=true;
        } else if (!strcmp(a,"--rx-reorder")) {
            if (rx_reorder) return diagnostic(err,"rx_reorder",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"rx_reorder",0,NC_INVALID,"required");
            const char *mode=argv[++i];
            if (!strcmp(mode,"service")) plan.rx_reorder=NC_RX_REORDER_SERVICE;
            else if (!strcmp(mode,"hold")) plan.rx_reorder=NC_RX_REORDER_HOLD;
            else return diagnostic(err,"rx_reorder",0,NC_INVALID,"mode");
            rx_reorder=true;
        } else if (!strcmp(a,"--rx-reorder-ms")) {
            if (rx_reorder_ms) return diagnostic(err,"rx_reorder_ms",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"rx_reorder_ms",0,NC_INVALID,"required");
            if (!rx_reorder_number(argv[++i],1,5,&plan.rx_reorder_ms))
                return diagnostic(err,"rx_reorder_ms",0,NC_INVALID,"range");
            rx_reorder_ms=true;
        } else if (!strcmp(a,"--rx-reorder-depth")) {
            if (rx_reorder_depth) return diagnostic(err,"rx_reorder_depth",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"rx_reorder_depth",0,NC_INVALID,"required");
            if (!rx_reorder_number(argv[++i],8,64,&plan.rx_reorder_depth))
                return diagnostic(err,"rx_reorder_depth",0,NC_INVALID,"range");
            rx_reorder_depth=true;
        } else if (!strcmp(a,"--rx-reorder-distance")) {
            if (rx_reorder_distance) return diagnostic(err,"rx_reorder_distance",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"rx_reorder_distance",0,NC_INVALID,"required");
            if (!rx_reorder_number(argv[++i],2,32,&plan.rx_reorder_distance))
                return diagnostic(err,"rx_reorder_distance",0,NC_INVALID,"range");
            rx_reorder_distance=true;
        } else if (!strcmp(a,"--rx-decrypt-workers")) {
            if (rx_decrypt_workers) return diagnostic(err,"rx_decrypt_workers",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"rx_decrypt_workers",0,NC_INVALID,"required");
            const char *count=argv[++i];
            if (!strcmp(count,"0")) plan.rx_decrypt_workers=0;
            else if (!strcmp(count,"1")) plan.rx_decrypt_workers=1;
            else if (!strcmp(count,"2")) plan.rx_decrypt_workers=2;
            else return diagnostic(err,"rx_decrypt_workers",0,NC_INVALID,"range");
            rx_decrypt_workers=true;
        } else if (!strcmp(a,"--rx-decrypt-spin")) {
            if (rx_decrypt_spin) return diagnostic(err,"rx_decrypt_spin",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"rx_decrypt_spin",0,NC_INVALID,"required");
            if (!rx_decrypt_spin_iters(argv[++i],&plan.rx_decrypt_spin))
                return diagnostic(err,"rx_decrypt_spin",0,NC_INVALID,"range");
            rx_decrypt_spin=true;
        } else if (!strcmp(a,"--rx-decrypt-min-bytes")) {
            if (rx_decrypt_min_bytes) return diagnostic(err,"rx_decrypt_min_bytes",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"rx_decrypt_min_bytes",0,NC_INVALID,"required");
            if (!rx_decrypt_min_bytes_value(argv[++i],&plan.rx_decrypt_min_bytes))
                return diagnostic(err,"rx_decrypt_min_bytes",0,NC_INVALID,"range");
            rx_decrypt_min_bytes=true;
        } else if (!strcmp(a,"--rx-decrypt-zero-copy")) {
            if (rx_decrypt_zero_copy) return diagnostic(err,"rx_decrypt_zero_copy",0,NC_INVALID,"duplicate");
            plan.rx_decrypt_zero_copy=rx_decrypt_zero_copy=true;
        } else if (!strcmp(a,"--tx-encrypt-workers")) {
            if (tx_encrypt_workers) return diagnostic(err,"tx_encrypt_workers",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tx_encrypt_workers",0,NC_INVALID,"required");
            const char *count=argv[++i];
            if (!strcmp(count,"0")) plan.tx_encrypt_workers=0;
            else if (!strcmp(count,"1")) plan.tx_encrypt_workers=1;
            else if (!strcmp(count,"2")) plan.tx_encrypt_workers=2;
            else if (!strcmp(count,"3")) plan.tx_encrypt_workers=3;
            else return diagnostic(err,"tx_encrypt_workers",0,NC_INVALID,"range");
            tx_encrypt_workers=true;
        } else if (!strcmp(a,"--tx-encrypt-spin")) {
            if (tx_encrypt_spin) return diagnostic(err,"tx_encrypt_spin",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tx_encrypt_spin",0,NC_INVALID,"required");
            if (!tx_encrypt_spin_iters(argv[++i],&plan.tx_encrypt_spin))
                return diagnostic(err,"tx_encrypt_spin",0,NC_INVALID,"range");
            tx_encrypt_spin=true;
        } else if (!strcmp(a,"--tx-encrypt-min-bytes")) {
            if (tx_encrypt_min_bytes) return diagnostic(err,"tx_encrypt_min_bytes",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tx_encrypt_min_bytes",0,NC_INVALID,"required");
            if (!tx_encrypt_min_bytes_value(argv[++i],&plan.tx_encrypt_min_bytes))
                return diagnostic(err,"tx_encrypt_min_bytes",0,NC_INVALID,"range");
            tx_encrypt_min_bytes=true;
        } else if (!strcmp(a,"--diag-interval-ms")) {
            if (plan.diag_interval_ms) return diagnostic(err,"diag_interval_ms",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"diag_interval_ms",0,NC_INVALID,"required");
            if (!diag_interval_milliseconds(argv[++i],&plan.diag_interval_ms))
                return diagnostic(err,"diag_interval_ms",0,NC_INVALID,"range");
        } else if (!strcmp(a,"--udp-service-diag") && !service_diag && i+1<argc) {
            const char *mode=argv[++i];
            if (strcmp(mode,"full") && strcmp(mode,"off")) return diagnostic(err,"udp_service_diag",0,NC_INVALID,"mode");
            plan.disable_udp_service_diagnostics=!strcmp(mode,"off"); service_diag=true;
        } else if (!strcmp(a,"--tun-writer") && !tun_writer && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"inline")) plan.tun_writer_mode=NC_TUN_WRITER_INLINE;
            else if (!strcmp(mode,"thread")) plan.tun_writer_mode=NC_TUN_WRITER_THREAD;
            else if (!strcmp(mode,"udp-thread")) plan.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD;
            else if (!strcmp(mode,"udp-hybrid")) plan.tun_writer_mode=NC_TUN_WRITER_UDP_HYBRID;
            else if (!strcmp(mode,"udp-adaptive")) plan.tun_writer_mode=NC_TUN_WRITER_UDP_ADAPTIVE;
            else if (!strcmp(mode,"udp-packet8")) plan.tun_writer_mode=NC_TUN_WRITER_UDP_PACKET8;
            else return diagnostic(err,"tun_writer",0,NC_INVALID,"mode");
            tun_writer=true;
        } else if (!strcmp(a,"--tun-writer-path")) {
            if (tun_writer_path) return diagnostic(err,"tun_writer_path",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_path",0,NC_INVALID,"required");
            const char *mode=argv[++i];
            if (!strcmp(mode,"tun")) plan.tun_writer_path=NC_TUN_WRITER_PATH_TUN;
            else if (!strcmp(mode,"packet")) plan.tun_writer_path=NC_TUN_WRITER_PATH_PACKET;
            else return diagnostic(err,"tun_writer_path",0,NC_INVALID,"mode");
            tun_writer_path=true;
        } else if (!strcmp(a,"--tun-writer-gso-tcp")) {
            if (tun_writer_gso_tcp) return diagnostic(err,"tun_writer_gso_tcp",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_gso_tcp",0,NC_INVALID,"required");
            const char *count=argv[++i];
            if (!strcmp(count,"4")) plan.tun_writer_gso_tcp=4;
            else if (!strcmp(count,"8")) plan.tun_writer_gso_tcp=8;
            else if (!strcmp(count,"16")) plan.tun_writer_gso_tcp=16;
            else return diagnostic(err,"tun_writer_gso_tcp",0,NC_INVALID,"range");
            tun_writer_gso_tcp=true;
        } else if (!strcmp(a,"--tun-writer-gso-flows")) {
            if (tun_writer_gso_flows) return diagnostic(err,"tun_writer_gso_flows",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_gso_flows",0,NC_INVALID,"required");
            const char *value=argv[++i];
            if (value[0]<'1' || value[0]>'8' || value[1])
                return diagnostic(err,"tun_writer_gso_flows",0,NC_INVALID,"range");
            plan.tun_writer_gso_flows=(unsigned)(value[0]-'0');tun_writer_gso_flows=true;
        } else if (!strcmp(a,"--tun-writer-gso-busy")) {
            if (tun_writer_gso_busy) return diagnostic(err,"tun_writer_gso_busy",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_gso_busy",0,NC_INVALID,"required");
            if (!tun_writer_idle_busy_pct(argv[++i],&plan.tun_writer_gso_busy))
                return diagnostic(err,"tun_writer_gso_busy",0,NC_INVALID,"range");
            tun_writer_gso_busy=true;
        } else if (!strcmp(a,"--tun-writer-gso-drop-ms")) {
            if (tun_writer_gso_drop_ms) return diagnostic(err,"tun_writer_gso_drop_ms",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_gso_drop_ms",0,NC_INVALID,"required");
            if (!rx_reorder_number(argv[++i],50,5000,&plan.tun_writer_gso_drop_ms))
                return diagnostic(err,"tun_writer_gso_drop_ms",0,NC_INVALID,"range");
            tun_writer_gso_drop_ms=true;
        } else if (!strcmp(a,"--tun-writer-gso-psh")) {
            if (tun_writer_gso_psh) return diagnostic(err,"tun_writer_gso_psh",0,NC_INVALID,"duplicate");
            plan.tun_writer_gso_psh=tun_writer_gso_psh=true;
        } else if (!strcmp(a,"--tun-packet-nohook")) {
            if (tun_packet_nohook) return diagnostic(err,"tun_packet_nohook",0,NC_INVALID,"duplicate");
            plan.tun_packet_nohook=tun_packet_nohook=true;
        } else if (!strcmp(a,"--tun-writer-tx-ring")) {
            if (tun_writer_tx_ring) return diagnostic(err,"tun_writer_tx_ring",0,NC_INVALID,"duplicate");
            plan.tun_writer_tx_ring=tun_writer_tx_ring=true;
        } else if (!strcmp(a,"--tun-rx-gso")) {
            if (tun_rx_gso) return diagnostic(err,"tun_rx_gso",0,NC_INVALID,"duplicate");
            plan.tun_rx_gso=tun_rx_gso=true;
        } else if (!strcmp(a,"--tun-writers")) {
            if (tun_writers) return diagnostic(err,"tun_writers",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writers",0,NC_INVALID,"required");
            const char *count=argv[++i];
            if (!strcmp(count,"1")) plan.tun_writers=1;
            else if (!strcmp(count,"2")) plan.tun_writers=2;
            else return diagnostic(err,"tun_writers",0,NC_INVALID,"range");
            tun_writers=true;
        } else if (!strcmp(a,"--tun-writer-resume")) {
            if (tun_writer_resume) return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"required");
            if (!tun_writer_resume_slots(argv[++i],&plan.tun_writer_resume))
                return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"range");
            tun_writer_resume=true;
        } else if (!strcmp(a,"--tun-writer-capacity")) {
            if (tun_writer_capacity) return diagnostic(err,"tun_writer_capacity",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_capacity",0,NC_INVALID,"required");
            const char *cap=argv[++i];
            if (!strcmp(cap,"64")) plan.tun_writer_capacity=64;
            else if (!strcmp(cap,"128")) plan.tun_writer_capacity=128;
            else if (!strcmp(cap,"256")) plan.tun_writer_capacity=256;
            else return diagnostic(err,"tun_writer_capacity",0,NC_INVALID,"range");
            tun_writer_capacity=true;
        } else if (!strcmp(a,"--tun-writer-kick-coalesce")) {
            if (tun_writer_kick_coalesce) return diagnostic(err,"tun_writer_kick_coalesce",0,NC_INVALID,"duplicate");
            plan.tun_writer_kick_coalesce=tun_writer_kick_coalesce=true;
        } else if (!strcmp(a,"--tun-writer-idle-inline")) {
            if (tun_writer_idle_inline) return diagnostic(err,"tun_writer_idle_inline",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_idle_inline",0,NC_INVALID,"required");
            if (!tun_writer_idle_inline_bytes(argv[++i],&plan.tun_writer_idle_inline))
                return diagnostic(err,"tun_writer_idle_inline",0,NC_INVALID,"range");
            tun_writer_idle_inline=true;
        } else if (!strcmp(a,"--tun-writer-idle-inline-proto")) {
            if (tun_writer_idle_inline_proto) return diagnostic(err,"tun_writer_idle_inline_proto",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_idle_inline_proto",0,NC_INVALID,"required");
            const char *mode=argv[++i];
            if (!strcmp(mode,"any")) plan.tun_writer_idle_inline_proto=NC_TUN_IDLE_INLINE_ANY;
            else if (!strcmp(mode,"udp")) plan.tun_writer_idle_inline_proto=NC_TUN_IDLE_INLINE_UDP;
            else return diagnostic(err,"tun_writer_idle_inline_proto",0,NC_INVALID,"mode");
            tun_writer_idle_inline_proto=true;
        } else if (!strcmp(a,"--tun-writer-idle-busy")) {
            if (tun_writer_idle_busy) return diagnostic(err,"tun_writer_idle_busy",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_idle_busy",0,NC_INVALID,"required");
            if (!tun_writer_idle_busy_pct(argv[++i],&plan.tun_writer_idle_busy))
                return diagnostic(err,"tun_writer_idle_busy",0,NC_INVALID,"range");
            tun_writer_idle_busy=true;
        } else if (!strcmp(a,"--tun-writer-idle-busy-tcp")) {
            if (tun_writer_idle_busy_tcp) return diagnostic(err,"tun_writer_idle_busy_tcp",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_idle_busy_tcp",0,NC_INVALID,"required");
            if (!tun_writer_idle_busy_pct(argv[++i],&plan.tun_writer_idle_busy_tcp))
                return diagnostic(err,"tun_writer_idle_busy_tcp",0,NC_INVALID,"range");
            tun_writer_idle_busy_tcp=true;
        } else if (!strcmp(a,"--tun-writer-overflow")) {
            if (tun_writer_overflow) return diagnostic(err,"tun_writer_overflow",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_overflow",0,NC_INVALID,"required");
            if (strcmp(argv[++i],"inline")) return diagnostic(err,"tun_writer_overflow",0,NC_INVALID,"mode");
            plan.tun_writer_overflow=NC_TUN_OVERFLOW_INLINE;tun_writer_overflow=true;
        } else if (!strcmp(a,"--tun-spill-depth")) {
            if (tun_spill_depth) return diagnostic(err,"tun_spill_depth",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_spill_depth",0,NC_INVALID,"required");
            if (!tun_spill_depth_slots(argv[++i],&plan.tun_spill_depth))
                return diagnostic(err,"tun_spill_depth",0,NC_INVALID,"range");
            tun_spill_depth=true;
        } else if (!strcmp(a,"--tun-offload")) {
            if (plan.tun_offload_tcp) return diagnostic(err,"tun_offload",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_offload",0,NC_INVALID,"required");
            if (strcmp(argv[++i],"tcp")) return diagnostic(err,"tun_offload",0,NC_INVALID,"mode");
            plan.tun_offload_tcp=true;
        } else if (!strcmp(a,"--tun-txqueuelen")) {
            if (plan.tun_txqueuelen) return diagnostic(err,"tun_txqueuelen",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_txqueuelen",0,NC_INVALID,"required");
            if (!tun_queue_length(argv[++i],&plan.tun_txqueuelen))
                return diagnostic(err,"tun_txqueuelen",0,NC_INVALID,"range");
        } else if (!strcmp(a,"--tun-rps") || !strcmp(a,"--udp-rps")) {
            bool tun=!strcmp(a,"--tun-rps");
            uint32_t *mask=tun ? &plan.tun_rps_mask : &plan.udp_rps_mask;
            const char *field=tun ? "tun_rps" : "udp_rps";
            if (*mask) return diagnostic(err,field,0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,field,0,NC_INVALID,"required");
            if (!rps_mask(argv[++i],mask)) return diagnostic(err,field,0,NC_INVALID,"range");
        } else if (!strcmp(a,"--udp-rx-ring")) {
            if (udp_rx_ring) return diagnostic(err,"udp_rx_ring",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"udp_rx_ring",0,NC_INVALID,"required");
            if (!udp_rx_ring_frames(argv[++i],&plan.udp_rx_ring_frames))
                return diagnostic(err,"udp_rx_ring",0,NC_INVALID,"range");
            udp_rx_ring=true;
        } else if (!strcmp(a,"--udp-rx-reader") && !rx_reader && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"inline")) plan.udp_rx_reader=NC_UDP_RX_INLINE;
            else if (!strcmp(mode,"thread")) plan.udp_rx_reader=NC_UDP_RX_THREAD;
            else return diagnostic(err,"udp_rx_reader",0,NC_INVALID,"mode");
            rx_reader=true;
        } else if (!strcmp(a,"--udp-rx-layout") && !rx_layout && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"compact")) plan.udp_rx_layout=NC_UDP_RX_COMPACT;
            else if (!strcmp(mode,"split2k")) plan.udp_rx_layout=NC_UDP_RX_SPLIT2K;
            else return diagnostic(err,"udp_rx_layout",0,NC_INVALID,"mode");
            rx_layout=true;
        } else if (!strcmp(a,"--udp-rx-budget") && !rx_budget && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"adaptive")) plan.udp_rx_budget=1;
            else if (!strcmp(mode,"8")) plan.udp_rx_budget=8;
            else if (!strcmp(mode,"16")) plan.udp_rx_budget=16;
            else if (!strcmp(mode,"32")) plan.udp_rx_budget=32;
            else return diagnostic(err,"udp_rx_budget",0,NC_INVALID,"mode");
            rx_budget=true;
        } else if (!strcmp(a,"--udp-rx-extra") && !rx_extra && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"0")) plan.udp_rx_extra=0;
            else if (!strcmp(mode,"8")) plan.udp_rx_extra=8;
            else return diagnostic(err,"udp_rx_extra",0,NC_INVALID,"mode");
            rx_extra=true;
#ifdef NC_MATCHED_WINDOW_DIAG
        } else if (!strcmp(a,"--matched-window") && !plan.matched_window.enabled && i+1<argc) {
            if (!matched_selector(argv[++i],&plan.matched_window)) return diagnostic(err,"matched_window",0,NC_INVALID,"selector");
#endif
        } else if (!strcmp(a,"--udp-flow-audit") && !flow_audit && i+1<argc) {
            if (!audit_source(argv[++i],&plan.udp_flow_audit_source)) return diagnostic(err,"udp_flow_audit",0,NC_INVALID,"source");
            flow_audit=true;
        } else if (!strcmp(a,"--port-rotate-interval")) {
            if (port_rotate_interval) return diagnostic(err,"port_rotate_interval",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"port_rotate_interval",0,NC_INVALID,"required");
            if (!bounded_uint(argv[++i],30u,86400u,&plan.port_rotate_interval_s))
                return diagnostic(err,"port_rotate_interval",0,NC_INVALID,"range");
            port_rotate_interval=true;
        } else if (!strcmp(a,"--port-rotate-mb")) {
            if (port_rotate_mb) return diagnostic(err,"port_rotate_mb",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"port_rotate_mb",0,NC_INVALID,"required");
            if (!bounded_uint(argv[++i],1u,1048576u,&plan.port_rotate_mb))
                return diagnostic(err,"port_rotate_mb",0,NC_INVALID,"range");
            port_rotate_mb=true;
        } else if (!strcmp(a,"--port-rotate-soft")) {
            if (port_rotate_soft) return diagnostic(err,"port_rotate_soft",0,NC_INVALID,"duplicate");
            plan.port_rotate_soft=true; port_rotate_soft=true;
        } else if (!strcmp(a,"--fallback-config")) {
            if (profile) return diagnostic(err,"fallback_config",0,NC_INVALID,"profile_unsupported");
            if (i+1>=argc) return diagnostic(err,"fallback_config",0,NC_INVALID,"required");
            if (fallback_path_count==NC_FALLBACK_MAX-1)
                return diagnostic(err,"fallback_config",0,NC_INVALID,"fallback_limit");
            const char *next=argv[++i];
            if (!strcmp(next,"-")) return diagnostic(err,"fallback_config",0,NC_INVALID,"file_required");
            fallback_paths[fallback_path_count++]=next;
        } else if (!strcmp(a,"--fallback-after")) {
            if (profile) return diagnostic(err,"fallback_after",0,NC_INVALID,"profile_unsupported");
            if (fallback_after) return diagnostic(err,"fallback_after",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"fallback_after",0,NC_INVALID,"required");
            if (!bounded_uint(argv[++i],5u,600u,&plan.fallback_after_s))
                return diagnostic(err,"fallback_after",0,NC_INVALID,"range");
            fallback_after=true;
        } else return diagnostic(err,"argv",0,NC_INVALID,"option");
    }
    if (version) {
        if (argc!=2) return diagnostic(err,"argv",0,NC_INVALID,"version_only");
        launch->version=true;
        return 0;
    }
    if (path_count>1) {
        if (print_plan) return diagnostic(err,"print_plan",0,NC_INVALID,"multi_unsupported");
        if (check_connect) return diagnostic(err,"check_connect",0,NC_INVALID,"multi_unsupported");
        if (plan.tun_writer_mode!=NC_TUN_WRITER_INLINE && plan.tun_writer_mode!=NC_TUN_WRITER_THREAD)
            return diagnostic(err,"tun_writer",0,NC_INVALID,"multi_unsupported");
        if (rx_reader) return diagnostic(err,"udp_rx_reader",0,NC_INVALID,"multi_unsupported");
        if (plan.udp_rx_ring_frames) return diagnostic(err,"udp_rx_ring",0,NC_INVALID,"multi_unsupported");
        if (plan.loop_wait_mode!=NC_LOOP_WAIT_POLL)
            return diagnostic(err,"loop_wait",0,NC_INVALID,"multi_unsupported");
        if (plan.rx_reorder==NC_RX_REORDER_HOLD)
            return diagnostic(err,"rx_reorder",0,NC_INVALID,"multi_unsupported");
        /* Each tunnel owns its RX/TX worker pools. Encrypt workers send on
         * their own tunnel's socket; the shared sender FIFO is not offered. */
        if (plan.tx_encrypt_workers && plan.udp_sender_mode==NC_UDP_SENDER_THREAD)
            return diagnostic(err,"tx_encrypt_workers",0,NC_INVALID,"multi_unsupported");
        if (plan.cpu_affinity_auto) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"multi_unsupported");
        if (plan.diag_tcp) return diagnostic(err,"diag_tcp",0,NC_INVALID,"multi_unsupported");
        if (plan.diag_interval_ms) return diagnostic(err,"diag_interval_ms",0,NC_INVALID,"multi_unsupported");
        if (plan.udp_flow_audit_source.port)
            return diagnostic(err,"udp_flow_audit",0,NC_INVALID,"multi_unsupported");
        if (fallback_path_count || fallback_after)
            return diagnostic(err,"fallback_config",0,NC_INVALID,"multi_unsupported");
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_UDP_NS_DIAG) || defined(NC_STARTUP_TRACE) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        return diagnostic(err,"diagnostics",0,NC_INVALID,"multi_unsupported");
#endif
    }
    if (path_count<=1 && plan.router_egress_source_count>1)
        return diagnostic(err,"argv",0,NC_INVALID,"option");
    if (timeout_set && !check_connect)
        return diagnostic(err,"check_connect_timeout",0,NC_INVALID,"check_connect_required");
    if (print_plan && !check)
        return diagnostic(err,"print_plan",0,NC_INVALID,"check_config_required");
    if (print_plan && (fallback_path_count || fallback_after))
        return diagnostic(err,"fallback_config",0,NC_INVALID,"print_plan_unsupported");
    if (plan.port_rotate_soft && !plan.port_rotate_interval_s && !plan.port_rotate_mb)
        return diagnostic(err,"port_rotate_soft",0,NC_INVALID,"port_rotate_required");
    if (fallback_after && !fallback_path_count)
        return diagnostic(err,"fallback_after",0,NC_INVALID,"fallback_config_required");
    if (fallback_path_count && !plan.fallback_after_s) plan.fallback_after_s=30u;
    if (check_connect && (check || runtime_option))
        return diagnostic(err,"check_connect",0,NC_INVALID,"incompatible_option");
    if (plan.diag_interval_ms && !plan.diag_tcp)
        return diagnostic(err,"diag_interval_ms",0,NC_INVALID,"diag_tcp_required");
    if ((rx_reorder_ms || rx_reorder_depth || rx_reorder_distance) && !rx_reorder)
        return diagnostic(err,"rx_reorder",0,NC_INVALID,"rx_reorder_required");
    if (rx_reorder_ms && plan.rx_reorder!=NC_RX_REORDER_HOLD)
        return diagnostic(err,"rx_reorder_ms",0,NC_INVALID,"hold_required");
    if (cpu_pin && !cpu_pin_owner) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"selector");
    if (plan.diag_idle_burner && !plan.cpu_affinity && !plan.cpu_affinity_auto)
        return diagnostic(err,"diag_idle_burner",0,NC_INVALID,"affinity_required");
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    if (plan.diag_idle_burner)
        return diagnostic(err,"diag_idle_burner",0,NC_INVALID,"diagnostic_unavailable");
    if (plan.rx_decrypt_workers)
        return diagnostic(err,"rx_decrypt_workers",0,NC_INVALID,"diagnostic_inline_required");
    if (plan.tx_encrypt_workers)
        return diagnostic(err,"tx_encrypt_workers",0,NC_INVALID,"diagnostic_inline_required");
    if (plan.loop_wait_mode==NC_LOOP_WAIT_EPOLL)
        return diagnostic(err,"loop_wait",0,NC_INVALID,"diagnostic_poll_required");
#endif
    if (plan.tun_writer_gso_flows && !plan.tun_writer_gso_tcp)
        return diagnostic(err,"tun_writer_gso_flows",0,NC_INVALID,"gso_tcp_required");
    if (plan.tun_writer_gso_psh && !plan.tun_writer_gso_tcp)
        return diagnostic(err,"tun_writer_gso_psh",0,NC_INVALID,"gso_tcp_required");
    if (plan.tun_writer_gso_drop_ms && !plan.tun_writer_gso_tcp)
        return diagnostic(err,"tun_writer_gso_drop_ms",0,NC_INVALID,"gso_tcp_required");
    if (plan.tun_writer_gso_busy) {
        if (!plan.tun_writer_gso_tcp)
            return diagnostic(err,"tun_writer_gso_busy",0,NC_INVALID,"gso_tcp_required");
        if (!plan.clock_counter)
            return diagnostic(err,"tun_writer_gso_busy",0,NC_INVALID,"counter_required");
    }
    if (plan.tun_packet_nohook && plan.tun_writer_path!=NC_TUN_WRITER_PATH_PACKET)
        return diagnostic(err,"tun_packet_nohook",0,NC_INVALID,"packet_required");
    if (plan.tun_writer_tx_ring && plan.tun_writer_path!=NC_TUN_WRITER_PATH_PACKET)
        return diagnostic(err,"tun_writer_tx_ring",0,NC_INVALID,"packet_required");
    if (plan.tun_rx_gso) {
        if (plan.tun_offload_tcp)
            return diagnostic(err,"tun_rx_gso",0,NC_INVALID,"incompatible_offload");
        if (plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)
            return diagnostic(err,"tun_rx_gso",0,NC_INVALID,"incompatible_writer");
    }
    if (plan.tun_writer_gso_tcp) {
        if (plan.tun_writer_mode!=NC_TUN_WRITER_THREAD)
            return diagnostic(err,"tun_writer_gso_tcp",0,NC_INVALID,"thread_required");
        if (plan.tun_writer_path!=NC_TUN_WRITER_PATH_PACKET)
            return diagnostic(err,"tun_writer_gso_tcp",0,NC_INVALID,"packet_required");
        if (plan.tun_offload_tcp)
            return diagnostic(err,"tun_writer_gso_tcp",0,NC_INVALID,"incompatible_offload");
    }
    if (plan.tun_writer_path==NC_TUN_WRITER_PATH_PACKET) {
        if (plan.tun_writer_mode!=NC_TUN_WRITER_THREAD)
            return diagnostic(err,"tun_writer_path",0,NC_INVALID,"thread_required");
        if (plan.tun_offload_tcp)
            return diagnostic(err,"tun_writer_path",0,NC_INVALID,"incompatible_offload");
    }
    if (plan.tun_writers==2) {
        if (plan.tun_writer_mode!=NC_TUN_WRITER_THREAD)
            return diagnostic(err,"tun_writers",0,NC_INVALID,"thread_required");
        if (plan.tun_offload_tcp)
            return diagnostic(err,"tun_writers",0,NC_INVALID,"incompatible_offload");
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        return diagnostic(err,"tun_writers",0,NC_INVALID,"diagnostic_single_writer_required");
#endif
    }
    if (plan.cpu_writer2_set && (!plan.cpu_affinity || plan.cpu_affinity_auto || plan.tun_writers!=2))
        return diagnostic(err,"cpu_affinity",0,NC_INVALID,"writer2_requires_two_writers");
    if (plan.cpu_decrypt_set && (!plan.cpu_affinity || plan.cpu_affinity_auto || plan.rx_decrypt_workers<1))
        return diagnostic(err,"cpu_affinity",0,NC_INVALID,"decrypt_requires_rx_decrypt_workers");
    if (plan.cpu_decrypt2_set && (!plan.cpu_affinity || plan.cpu_affinity_auto || plan.rx_decrypt_workers!=2))
        return diagnostic(err,"cpu_affinity",0,NC_INVALID,"decrypt2_requires_two_rx_decrypt_workers");
    if (rx_decrypt_spin && !plan.rx_decrypt_workers)
        return diagnostic(err,"rx_decrypt_spin",0,NC_INVALID,"requires_rx_decrypt_workers");
    if (rx_decrypt_min_bytes && !plan.rx_decrypt_workers)
        return diagnostic(err,"rx_decrypt_min_bytes",0,NC_INVALID,"requires_rx_decrypt_workers");
    if (plan.rx_decrypt_zero_copy) {
        if (!plan.rx_decrypt_workers)
            return diagnostic(err,"rx_decrypt_zero_copy",0,NC_INVALID,"requires_rx_decrypt_workers");
        if (plan.tun_writer_mode!=NC_TUN_WRITER_THREAD)
            return diagnostic(err,"rx_decrypt_zero_copy",0,NC_INVALID,"thread_required");
        if (plan.tun_offload_tcp)
            return diagnostic(err,"rx_decrypt_zero_copy",0,NC_INVALID,"incompatible_offload");
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        return diagnostic(err,"rx_decrypt_zero_copy",0,NC_INVALID,"diagnostic_unsupported");
#endif
    }
    if (plan.cpu_encrypt_set && (!plan.cpu_affinity || plan.cpu_affinity_auto || plan.tx_encrypt_workers<1))
        return diagnostic(err,"cpu_affinity",0,NC_INVALID,"encrypt_requires_tx_encrypt_workers");
    if (plan.cpu_encrypt2_set && (!plan.cpu_affinity || plan.cpu_affinity_auto || plan.tx_encrypt_workers<2))
        return diagnostic(err,"cpu_affinity",0,NC_INVALID,"encrypt2_requires_two_tx_encrypt_workers");
    if (plan.cpu_encrypt3_set && (!plan.cpu_affinity || plan.cpu_affinity_auto || plan.tx_encrypt_workers<3))
        return diagnostic(err,"cpu_affinity",0,NC_INVALID,"encrypt3_requires_three_tx_encrypt_workers");
    if (tx_encrypt_spin && !plan.tx_encrypt_workers)
        return diagnostic(err,"tx_encrypt_spin",0,NC_INVALID,"requires_tx_encrypt_workers");
    if (tx_encrypt_min_bytes && !plan.tx_encrypt_workers)
        return diagnostic(err,"tx_encrypt_min_bytes",0,NC_INVALID,"requires_tx_encrypt_workers");
    if (plan.nice_writer_set && plan.tun_writer_mode==NC_TUN_WRITER_INLINE)
        return diagnostic(err,"thread_nice",0,NC_INVALID,"writer_requires_thread");
    if (plan.nice_writer2_set && plan.tun_writers!=2)
        return diagnostic(err,"thread_nice",0,NC_INVALID,"writer2_requires_two_writers");
    if (plan.nice_sender_set && plan.udp_sender_mode!=NC_UDP_SENDER_THREAD)
        return diagnostic(err,"thread_nice",0,NC_INVALID,"sender_requires_thread");
    if ((plan.sched_writer_idle && plan.nice_writer_set) ||
        (plan.sched_writer2_idle && plan.nice_writer2_set) ||
        (plan.sched_sender_idle && plan.nice_sender_set))
        return diagnostic(err,"thread_sched",0,NC_INVALID,"nice_conflict");
    if (plan.sched_writer_idle && plan.tun_writer_mode==NC_TUN_WRITER_INLINE)
        return diagnostic(err,"thread_sched",0,NC_INVALID,"writer_requires_thread");
    if (plan.sched_writer2_idle && plan.tun_writers!=2)
        return diagnostic(err,"thread_sched",0,NC_INVALID,"writer2_requires_two_writers");
    if (plan.sched_sender_idle && plan.udp_sender_mode!=NC_UDP_SENDER_THREAD)
        return diagnostic(err,"thread_sched",0,NC_INVALID,"sender_requires_thread");
    if (plan.sched_rx_idle && plan.udp_rx_reader!=NC_UDP_RX_THREAD)
        return diagnostic(err,"thread_sched",0,NC_INVALID,"rx_requires_thread");
    if (tun_writer_resume) {
        if (plan.tun_writer_mode==NC_TUN_WRITER_INLINE)
            return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"thread_required");
        if (plan.tun_offload_tcp || plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)
            return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"incompatible_offload_or_packet8");
    }
    if (tun_writer_capacity && plan.tun_writer_mode==NC_TUN_WRITER_INLINE)
        return diagnostic(err,"tun_writer_capacity",0,NC_INVALID,"thread_required");
    if (tun_writer_kick_coalesce && plan.tun_writer_mode==NC_TUN_WRITER_INLINE)
        return diagnostic(err,"tun_writer_kick_coalesce",0,NC_INVALID,"thread_required");
    if (tun_writer_idle_inline) {
        if (plan.tun_writer_mode!=NC_TUN_WRITER_THREAD)
            return diagnostic(err,"tun_writer_idle_inline",0,NC_INVALID,"thread_required");
        if (plan.tun_offload_tcp)
            return diagnostic(err,"tun_writer_idle_inline",0,NC_INVALID,"incompatible_offload");
    }
    if (tun_writer_idle_inline_proto && !plan.tun_writer_idle_inline)
        return diagnostic(err,"tun_writer_idle_inline_proto",0,NC_INVALID,"idle_inline_required");
    if (tun_writer_idle_busy) {
        if (!plan.tun_writer_idle_inline)
            return diagnostic(err,"tun_writer_idle_busy",0,NC_INVALID,"idle_inline_required");
        if (!plan.clock_counter)
            return diagnostic(err,"tun_writer_idle_busy",0,NC_INVALID,"counter_required");
    }
    if (tun_writer_idle_busy_tcp) {
        if (!plan.tun_writer_idle_inline)
            return diagnostic(err,"tun_writer_idle_busy_tcp",0,NC_INVALID,"idle_inline_required");
        if (plan.tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_UDP)
            return diagnostic(err,"tun_writer_idle_busy_tcp",0,NC_INVALID,"incompatible_proto_udp");
        if (!plan.clock_counter)
            return diagnostic(err,"tun_writer_idle_busy_tcp",0,NC_INVALID,"counter_required");
    }
    if (tun_writer_overflow) {
        if (plan.tun_writer_mode!=NC_TUN_WRITER_THREAD)
            return diagnostic(err,"tun_writer_overflow",0,NC_INVALID,"thread_required");
        if (plan.tun_offload_tcp)
            return diagnostic(err,"tun_writer_overflow",0,NC_INVALID,"incompatible_offload");
    }
    if (tun_spill_depth && plan.tun_writers!=2)
        return diagnostic(err,"tun_spill_depth",0,NC_INVALID,"two_writers_required");
    if (udp_sender_inline && (plan.udp_sender_mode!=NC_UDP_SENDER_THREAD ||
        !plan.udp_connect || !plan.udp_syscall_cheap))
        return diagnostic(err,"udp_sender_inline",0,NC_INVALID,"requires_sender_thread_connected_cheap");
    if (plan.udp_rx_ring_frames && (!plan.udp_connect || !plan.udp_syscall_cheap ||
        plan.udp_syscall_mmsg ||
        plan.udp_rx_reader!=NC_UDP_RX_INLINE || plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8))
        return diagnostic(err,"udp_rx_ring",0,NC_INVALID,"requires_connected_cheap_inline_without_packet8");
    /* The reader uses the same compact, nonblocking read()/recvmmsg() refill as owner. */
    if ((plan.udp_syscall_cheap || plan.udp_syscall_mmsg) && (!plan.udp_connect ||
        plan.udp_rx_layout!=NC_UDP_RX_COMPACT || plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 ||
        plan.udp_flow_audit_source.port))
        return diagnostic(err,"udp_syscall",0,NC_INVALID,"requires_connected_inline_compact_without_audit_or_packet8");
    if (udp_gso && plan.udp_sender_mode!=NC_UDP_SENDER_THREAD && !plan.tx_encrypt_workers)
        return diagnostic(err,"udp_gso",0,NC_INVALID,"sender_thread_required");
    if (plan.cpu_sender_set && (!plan.cpu_affinity || plan.cpu_affinity_auto ||
        plan.udp_sender_mode!=NC_UDP_SENDER_THREAD))
        return diagnostic(err,"cpu_sender",0,NC_INVALID,"manual_sender_thread_required");
    if (plan.udp_sender_mode==NC_UDP_SENDER_THREAD) {
        /* TX owns its queue; RX owns the mutex-protected arena. Socket
         * replacement joins both workers before changing the shared fd. */
        if (plan.udp_flow_audit_source.port ||
            plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)
            return diagnostic(err,"udp_sender",0,NC_INVALID,"incompatible_reader_audit_or_packet8");
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        return diagnostic(err,"udp_sender",0,NC_INVALID,"diagnostic_inline_required");
#endif
    }
    if (plan.tun_offload_tcp && plan.tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD &&
        plan.tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE)
        return diagnostic(err,"tun_offload",0,NC_INVALID,"incompatible_writer");
    if (plan.udp_connect && plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)
        return diagnostic(err,"udp_connect",0,NC_INVALID,"incompatible_packet8");
    if (plan.cpu_affinity_auto && (!plan.udp_connect || plan.udp_rx_reader!=NC_UDP_RX_INLINE))
        return diagnostic(err,"cpu_affinity",0,NC_INVALID,"auto_requires_connected_inline_reader");
    if (plan.udp_rx_extra && ((plan.udp_rx_budget!=0 && plan.udp_rx_budget!=8) ||
        plan.udp_rx_reader!=NC_UDP_RX_INLINE || (plan.tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD &&
        plan.tun_writer_mode!=NC_TUN_WRITER_UDP_HYBRID && plan.tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE && plan.tun_writer_mode!=NC_TUN_WRITER_UDP_PACKET8)))
        return diagnostic(err,"udp_rx_extra",0,NC_INVALID,"incompatible_budget_reader_or_writer");
    if (plan.tun_writer_mode!=NC_TUN_WRITER_INLINE) {
        /* The owner reserves a plain writer slot before owner-only crypto;
         * ciphertext leases are released before delivery, outside RX lock.
         * UDP-specific writer modes retain their existing RX restriction. */
        if ((plan.udp_rx_reader!=NC_UDP_RX_INLINE && plan.tun_writer_mode!=NC_TUN_WRITER_THREAD) ||
            plan.udp_flow_audit_source.port)
            return diagnostic(err,"tun_writer",0,NC_INVALID,"incompatible_observer_or_reader");
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        return diagnostic(err,"tun_writer",0,NC_INVALID,"diagnostic_inline_required");
#endif
    }
#ifdef NC_MATCHED_WINDOW_DIAG
    if (plan.matched_window.enabled && (plan.udp_sender_mode!=NC_UDP_SENDER_INLINE ||
        plan.tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD ||
        plan.udp_rx_reader!=NC_UDP_RX_INLINE || plan.udp_flow_audit_source.port))
        return diagnostic(err,"matched_window",0,NC_INVALID,"incompatible_reader_writer_or_audit");
#endif
    if (!path && !env_name) return diagnostic(err,"config",0,NC_INVALID,"required");
    if (profile && !strcmp(path,"-")) return diagnostic(err,"profile",0,NC_INVALID,"file_required");
    *launch=(nc_launch){.plan=plan,.path=path,.env_name=env_name,.check=check,.print_plan=print_plan,
        .check_connect=check_connect,.check_connect_timeout=timeout,.drop_caps=drop_caps,
        .path_count=path_count,.fallback_path_count=fallback_path_count,.defer_netplan=path_count>1};
    memcpy(launch->paths,paths,sizeof paths);
    memcpy(launch->fallback_paths,fallback_paths,sizeof fallback_paths);
    return 0;
}

static int show_version(FILE *out) {
    fprintf(out,"amneziawg-native-c experimental target=%s backend=OpenSSL-4.0.3/libcrypto libsodium-1.0.22/cookies\n"
                    "openssl=af1775b60dfa141a4ad762585052cabeb9f37e9e\nlibsodium=77e1ce5d6dee871c49ef211222ba18ef0c486bda\n"
                    "wireguard-lwip=c54f20dbe76ac8b3411ad21e0ed7deea6f0cfd4d\nawg-go=b5928efb6ca19f0153958460c3d141f04abc5c2e\n",NC_BUILD_TARGET); return 0;
}

#ifdef NC_TESTING
/* Inspect the exact production CLI plan without reading a config or doing I/O. */
int nc_test_cli_plan(int argc,char **argv,FILE *err,nc_netplan *out) {
    nc_launch launch={0};int result=parse_cli(argc,argv,err,false,&launch);
    if (!result) *out=launch.plan;
    return result;
}
#endif
static int load_one_config(const char *path,const char *env_name,bool profile,bool print_plan,
        FILE *err,nc_config **out) {
    *out=NULL;
    nc_config *config=NULL; nc_config_error error={0,"file","read"};
    /* The extra bytes admit a maximum line plus CRLF and detect overflow.
     * The plaintext parser retains its independent 65536-byte limit. */
    const size_t capacity=NC_CONFIG_LINE_MAX+3u;
    uint8_t *bytes=malloc(capacity);
    nc_status status=NC_OK; size_t len=0;
    if (env_name) {
        error=(nc_config_error){0,"config_env","missing"};
        char *value=getenv(env_name);
        if (!value) status=NC_INVALID;
        else {
            len=strlen(value);
            if (bytes && len<=NC_CONFIG_LINE_MAX) memcpy(bytes,value,len);
            /* getenv may point into the original kernel-visible environment.
             * unsetenv alone only removes a pointer; wipe the value first. */
            nc_wipe(value,len);
            if (unsetenv(env_name)<0) { status=NC_SYS; error.reason="remove"; }
            else if (!bytes) { status=NC_NOMEM; error.reason="allocation"; }
            else if (!len) { status=NC_INVALID; error.reason="empty"; }
            else if (len>NC_CONFIG_LINE_MAX) { status=NC_LIMIT; error.reason="line_limit"; }
        }
    } else if (!bytes) { status=NC_NOMEM; error=(nc_config_error){0,"config","allocation"}; }
    else {
        bool stdin_config=!strcmp(path,"-");
        int fd=stdin_config ? STDIN_FILENO : open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|(profile ? O_NONBLOCK : 0));
        if (fd<0) status=NC_SYS;
        if (status==NC_OK && profile) {
            struct stat file;
            if (fstat(fd,&file)<0) status=NC_SYS;
            else if (!S_ISREG(file.st_mode)) status=NC_INVALID;
        }
        while (status==NC_OK && len<capacity) {
            ssize_t n=read(fd,bytes+len,capacity-len);
            if (n<0) { if (errno==EINTR) continue; status=NC_SYS; break; }
            if (!n) break;
            len+=(size_t)n;
        }
        if (fd>=0 && !stdin_config) close(fd);
    }
    if (status==NC_OK && ((env_name && !print_plan) || (len>=5 && !memcmp(bytes,"awg1:",5)) ||
        (len>=6 && !memcmp(bytes,"vpn://",6)))) {
        /* Only file/stdin transport permits one final line ending. */
        if (!env_name && len && bytes[len-1]=='\n') {
            --len; if (len && bytes[len-1]=='\r') --len;
        }
        uint8_t *text=malloc(NC_CONFIG_TEXT_MAX);
        if (!text) { status=NC_NOMEM; error.reason="allocation"; }
        else {
            nc_buf decoded={.data=text,.cap=NC_CONFIG_TEXT_MAX}; nc_config_line_error line_error={0};
            status=nc_config_line_decode((nc_span){bytes,len},&decoded,&line_error);
            if (status==NC_OK) status=nc_config_parse((nc_span){decoded.data,decoded.len},&config,&error);
            else error=(nc_config_error){0,env_name ? "config_env" : "config_line",line_error.reason};
            nc_wipe(text,NC_CONFIG_TEXT_MAX); free(text);
        }
    } else if (status==NC_OK) status=nc_config_parse((nc_span){bytes,len},&config,&error);
    if (bytes) { nc_wipe(bytes,capacity); free(bytes); }
    if (status!=NC_OK) return diagnostic(err,error.field,error.line,status,error.reason);
    *out=config;
    return 0;
}

static int load_config(nc_launch *launch,FILE *err,bool profile) {
    nc_config *config=NULL;
    int code=load_one_config(launch->path,launch->env_name,profile,launch->print_plan,err,&config);
    if (code) return code;
    if (launch->fallback_path_count) {
        launch->plan.fallback_profiles[0]=nc_config_view(config);
        for (size_t i=0;i<launch->fallback_path_count;++i) {
            code=load_one_config(launch->fallback_paths[i],NULL,false,false,err,&launch->fallback_configs[i]);
            if (code) {
                free_fallback_configs(launch);
                nc_config_free(config);
                return code;
            }
            launch->plan.fallback_profiles[i+1]=nc_config_view(launch->fallback_configs[i]);
        }
        launch->plan.fallback_count=launch->fallback_path_count+1;
    }
    /* The plan reporter is used before RouterOS knows the addresses needed
     * for a routed netplan. It still uses the complete strict config parser. */
    nc_status status=NC_OK;
    if (!launch->check_connect && !launch->print_plan && !launch->defer_netplan)
        status=nc_netplan_validate(nc_config_view(config),&launch->plan);
    if (status!=NC_OK) {
        free_fallback_configs(launch);
        nc_config_free(config);
        return diagnostic(err,"netplan",0,status,"routed_plan");
    }
    launch->config=config;
    return 0;
}

static int resolve_config_endpoint(nc_config *config,nc_crypto *crypto,bool pick_port,
        bool required_dns,FILE *err) {
    const nc_settings *s=nc_config_view(config);
    if (!s) return diagnostic(err,"Endpoint",0,NC_INVALID,"invalid");
    nc_endpoint ep=s->endpoint;
    bool changed=false;
    if (s->endpoint_host[0]) {
        nc_status status=nc_dns_resolve_ipv4(s->endpoint_host,ep.ipv4);
        if (status!=NC_OK) {
            if (required_dns) return diagnostic(err,"Endpoint",0,status,"dns_resolve");
            return 0;
        }
        changed=true;
    }
    if (pick_port && crypto && s->endpoint_ports.lo && s->endpoint_ports.hi>s->endpoint_ports.lo) {
        uint32_t picked=0;
        nc_status status=nc_pick_range(crypto,s->endpoint_ports,&picked);
        if (status!=NC_OK) return diagnostic(err,"Endpoint",0,status,"crypto");
        ep.port=(uint16_t)picked;
        changed=true;
    }
    if (changed) {
        nc_status status=nc_config_set_endpoint(config,ep);
        if (status!=NC_OK) return diagnostic(err,"Endpoint",0,status,"invalid");
    }
    return 0;
}

static int show_config_plan(const nc_settings *s,FILE *out) {
    if (s->address_count!=1 || s->addresses[0].family!=4) {
        fprintf(out,"config_plan error=unsupported_address\n");
        return 3;
    }
    bool allowed_default=false;
    static const uint8_t zero4[4]={0};
    for (size_t i=0;i<s->allowed_count;++i)
        if (s->allowed[i].family==4 && s->allowed[i].prefix==0 &&
            !memcmp(s->allowed[i].addr,zero4,sizeof zero4))
            allowed_default=true;
    const uint8_t *a=s->addresses[0].addr,*e=s->endpoint.ipv4;
    /* Only these public routing fields leave the process. The settings MTU
     * includes the parser's default and is the value used by Linux I/O. */
    fprintf(out,"config_plan address=%u.%u.%u.%u/%u endpoint=%u.%u.%u.%u:%u mtu=%u allowed_default=%u\n",
        (unsigned)a[0],(unsigned)a[1],(unsigned)a[2],(unsigned)a[3],(unsigned)s->addresses[0].prefix,
        (unsigned)e[0],(unsigned)e[1],(unsigned)e[2],(unsigned)e[3],(unsigned)s->endpoint.port,
        (unsigned)s->mtu,(unsigned)allowed_default);
    return 0;
}

static bool privileged_udp_port(uint16_t port) {
    int fd=open("/proc/sys/net/ipv4/ip_unprivileged_port_start",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return true;
    char text[16]; ssize_t n;
    do { n=read(fd,text,sizeof text-1); } while (n<0 && errno==EINTR);
    close(fd);
    /* A hidden or unreadable sysctl cannot establish that a fixed port is unprivileged. */
    if (n<=0 || n>=(ssize_t)sizeof text-1 || text[0]<'0' || text[0]>'9') return true;
    text[n]='\0'; char *end;
    unsigned long first=strtoul(text,&end,10);
    if (*end=='\n') ++end;
    return end!=text+n || first>UINT16_MAX || port<first;
}

static bool needs_sys_nice(const nc_netplan *p,const nc_linux *io) {
    if (!p->nice_owner_set && !p->nice_writer_set && !p->nice_writer2_set && !p->nice_sender_set) return false;
    int initial=io->nice_original;
    if (!p->nice_owner_set && nc_thread_nice_get(&initial)<0) return true;
    int owner=p->nice_owner_set ? p->nice_owner : initial;
    if (owner<initial || (p->nice_writer_set && p->nice_writer<initial) ||
        (p->nice_writer2_set && p->nice_writer2<initial)) return true;
    /* Replacement socket workers inherit the owner's current nice. */
    if (p->udp_rx_reader==NC_UDP_RX_THREAD && !p->sched_rx_idle && initial<owner) return true;
    if (p->tx_encrypt_workers && p->udp_sender_mode==NC_UDP_SENDER_INLINE && initial<owner) return true;
    int sender=p->nice_sender_set ? p->nice_sender : initial;
    return p->udp_sender_mode==NC_UDP_SENDER_THREAD && !p->sched_sender_idle &&
        (sender<initial || sender<owner);
}

#ifdef NC_TESTING
#define caps_prctl nc_test_caps_prctl
#define caps_get(h,d) nc_test_capget(h,d)
#define caps_set(h,d) nc_test_capset(h,d)
#else
#define caps_prctl prctl
#define caps_get(h,d) syscall(SYS_capget,h,d)
#define caps_set(h,d) syscall(SYS_capset,h,d)
#endif

static const char *drop_runtime_caps(const nc_netplan *p,nc_linux *io,FILE *err) {
    int saved=errno;
    struct __user_cap_header_struct header={.version=_LINUX_CAPABILITY_VERSION_3,.pid=0};
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3]={0};
    if (caps_get(&header,data)<0) return "capget";

    /* All runtime permissions below are in the low word of the Linux ABI. */
    uint32_t allowed=UINT32_C(1)<<CAP_NET_ADMIN;
    uint16_t lowest_fixed_port=0;
    for (size_t i=0;i<io->tunnel_count;++i) {
        nc_linux_tunnel *member=nc_linux_tunnel_at(io,i);
        uint16_t port=member->listen_port;
        if (port && (!lowest_fixed_port || port<lowest_fixed_port)) lowest_fixed_port=port;
        for (size_t f=0;f<member->fallback.count;++f) {
            uint16_t fport=member->fallback.profiles[f] ? member->fallback.profiles[f]->listen_port : 0;
            if (fport && (!lowest_fixed_port || fport<lowest_fixed_port)) lowest_fixed_port=fport;
        }
    }
    if (lowest_fixed_port && privileged_udp_port(lowest_fixed_port)) allowed|=UINT32_C(1)<<CAP_NET_BIND_SERVICE;
    if (needs_sys_nice(p,io)) allowed|=UINT32_C(1)<<CAP_SYS_NICE;

    /* Dropping CAP_SETPCAP from the bounding set leaves it effective until
     * capset. Query the running kernel so newer bounding bits are also removed. */
    for (unsigned long cap=0;;++cap) {
        int present=caps_prctl(PR_CAPBSET_READ,cap,0UL,0UL,0UL);
        if (present<0) {
            /* CAP_AUDIT_READ predates ambient capabilities. */
            if (errno==EINVAL && cap>CAP_AUDIT_READ) break;
            return "capbset_read";
        }
        if (present && !(cap<32 && (allowed & (UINT32_C(1)<<cap))) &&
            caps_prctl(PR_CAPBSET_DROP,cap,0UL,0UL,0UL)<0) return "capbset_drop";
    }
    data[0].effective&=allowed;
    data[0].permitted&=allowed;
    data[0].inheritable&=allowed;
    data[1]=(struct __user_cap_data_struct){0};
    if (caps_set(&header,data)<0) return "capset";
    if (caps_prctl(PR_SET_NO_NEW_PRIVS,1UL,0UL,0UL,0UL)<0) return "no_new_privs";
    if (caps_prctl(PR_SET_DUMPABLE,0UL,0UL,0UL,0UL)<0) return "dumpable";
    if (caps_prctl(PR_CAP_AMBIENT,(unsigned long)PR_CAP_AMBIENT_CLEAR_ALL,0UL,0UL,0UL)<0) return "ambient_clear";

    uint32_t keep=data[0].permitted;
    char kept[sizeof "net_admin,net_bind_service,sys_nice"]="";
    if (keep & (UINT32_C(1)<<CAP_NET_ADMIN)) strcat(kept,"net_admin");
    if (keep & (UINT32_C(1)<<CAP_NET_BIND_SERVICE)) strcat(kept,*kept ? ",net_bind_service" : "net_bind_service");
    if (keep & (UINT32_C(1)<<CAP_SYS_NICE)) strcat(kept,*kept ? ",sys_nice" : "sys_nice");
    fprintf(err,"io_diag caps_dropped=1 caps_kept=%s\n",*kept ? kept : "none");
    errno=saved;
    return NULL;
}

static int run_profile(nc_launch *launch,FILE *err,int ready_fd) {
    nc_config *config=launch->config;
    const nc_settings *s=nc_config_view(config);
    nc_status status;
#ifdef NC_STARTUP_TRACE
    nc_startup_trace startup_trace;nc_startup_trace_begin(&startup_trace);
#endif
    nc_crypto *crypto=NULL; nc_engine *engine=NULL; nc_linux *io=NULL; nc_time now={0}; const char *stage="crypto";
    status=nc_crypto_new(&crypto);
    if (status==NC_OK) {
        int rcode=resolve_config_endpoint(config,crypto,true,true,err);
        if (rcode) {
            nc_crypto_free(crypto); free_fallback_configs(launch); nc_config_free(config);
            return rcode;
        }
        for (size_t f=0;f<launch->fallback_path_count;++f)
            (void)resolve_config_endpoint(launch->fallback_configs[f],crypto,false,false,err);
        s=nc_config_view(config);
        if (nc_netplan_validate(s,&launch->plan)!=NC_OK) {
            nc_crypto_free(crypto); free_fallback_configs(launch); nc_config_free(config);
            return diagnostic(err,"netplan",0,NC_INVALID,"routed_plan");
        }
    }
#if defined(__arm__) && defined(__ARM_ARCH) && __ARM_ARCH == 7
    if (status==NC_OK) fprintf(err,"crypto armv7_neon=%u\n",(unsigned)nc_crypto_armv7_neon());
#endif
    if (status==NC_OK) { stage="clock"; status=nc_clock_read(&now); }
    if (status==NC_OK) { stage="engine"; status=nc_engine_new(crypto,s,now,&engine); }
    if (status==NC_OK && launch->plan.rx_decrypt_workers)
        status=nc_engine_set_rx_workers(engine,launch->plan.rx_decrypt_workers);
    if (status==NC_OK && launch->plan.tx_encrypt_workers)
        status=nc_engine_set_tx_workers(engine,launch->plan.tx_encrypt_workers);
#ifdef NC_STARTUP_TRACE
    nc_startup_trace_attach(engine,&startup_trace);
#endif
    sigset_t shutdown,oldmask; bool blocked=false;
    if (status==NC_OK) {
        /* Keep termination pending until the loop can consume it, including
         * the startup transaction; restore only after routes/keys are gone. */
        sigemptyset(&shutdown); sigaddset(&shutdown,SIGTERM); sigaddset(&shutdown,SIGINT); stage="signal";
        if (sigprocmask(SIG_BLOCK,&shutdown,&oldmask)<0) status=NC_SYS;
        else blocked=true;
    }
    if (status==NC_OK) { stage="LinuxIO"; status=nc_linux_open(s,&launch->plan,&io); }
#ifdef NC_STARTUP_TRACE
    if(status==NC_OK)nc_startup_trace_attach_linux(io,&startup_trace);
#endif
    /* Network setup is complete and no I/O worker exists yet. Any worker
     * started by the loop or a later rebind inherits the restricted state. */
    const char *caps_error=NULL;
    if (status==NC_OK && launch->drop_caps && (caps_error=drop_runtime_caps(&launch->plan,io,err))) status=NC_SYS;
    if (status==NC_OK && ready_fd>=0 && nc_profile_ready(ready_fd)<0) {
        stage="profile_readiness";
        status=NC_SYS;
    }
    int code;
    if (caps_error) {
        fprintf(err,"error field=drop_caps line=0 code=%d reason=%s errno=%d\n",(int)status,caps_error,errno);
        code=2;
    } else code=status==NC_OK ? nc_linux_run(io,engine) : diagnostic(err,stage,0,status,"startup");
    if (status==NC_OK && code) diagnostic(err,"loop",0,NC_SYS,"runtime");
    /* A failed join leaves the worker's owner/fds and the inherited shutdown
     * mask alive until process exit. Never report ordinary cleanup for it. */
    bool decrypt_joined=!io || nc_rx_decrypt_joined(io->tunnel.rx_decrypt);
    bool encrypt_joined=!io || nc_tx_encrypt_joined(io->tunnel.tx_encrypt);
    bool joined=nc_linux_workers_joined(io);
#ifdef NC_STARTUP_TRACE
    if(joined)(void)nc_startup_trace_report(err,&startup_trace);
#endif
    if (nc_linux_close(io)!=NC_OK && !code) code=1;
    if (decrypt_joined && encrypt_joined) { nc_engine_free(engine); nc_crypto_free(crypto); free_fallback_configs(launch); nc_config_free(config); }
    if (!joined) return diagnostic(err,"IO_worker_join",0,NC_SYS,"owner_retained");
    if (blocked && sigprocmask(SIG_SETMASK,&oldmask,NULL)<0) code=diagnostic(err,"signal",0,NC_SYS,"restore_mask");
    return code;
}
/* Configs, crypto and engines remain owned here until the common owner and
 * all borrowed worker resources have stopped. No group setup precedes parsing
 * and validation of every config. */
static int validate_group(nc_launch *members,size_t count,FILE *err);
static int run_group(nc_launch *launch,nc_launch *members,size_t count,FILE *err,bool *retained) {
    const nc_settings *settings[NC_LINUX_MAX_TUNNELS]={0};nc_crypto *crypto[NC_LINUX_MAX_TUNNELS]={0};nc_engine *engines[NC_LINUX_MAX_TUNNELS]={0};
    nc_linux *io=NULL;nc_time now={0};nc_status status=NC_OK;const char *stage="clock";
    for (size_t i=0;i<count;++i) settings[i]=nc_config_view(members[i].config);
    status=nc_clock_read(&now);
    for (size_t i=0;i<count && status==NC_OK;++i) {
        stage="crypto";status=nc_crypto_new(&crypto[i]);
        if (status==NC_OK) {
            int rcode=resolve_config_endpoint(members[i].config,crypto[i],true,true,err);
            if (rcode) {
                for (size_t j=i+1;j>0;--j) {
                    nc_engine_free(engines[j-1]); nc_crypto_free(crypto[j-1]);
                }
                return rcode;
            }
            settings[i]=nc_config_view(members[i].config);
        }
        if (status==NC_OK) { stage="engine";status=nc_engine_new(crypto[i],settings[i],now,&engines[i]); }
    }
    if (status==NC_OK) {
        int vcode=validate_group(members,count,err);
        if (vcode) {
            for (size_t j=count;j>0;--j) {
                nc_engine_free(engines[j-1]); nc_crypto_free(crypto[j-1]);
            }
            return vcode;
        }
    }
    sigset_t shutdown,oldmask;bool blocked=false;
    if (status==NC_OK) {
        sigemptyset(&shutdown);sigaddset(&shutdown,SIGTERM);sigaddset(&shutdown,SIGINT);stage="signal";
        if (sigprocmask(SIG_BLOCK,&shutdown,&oldmask)<0) status=NC_SYS;
        else blocked=true;
    }
    if (status==NC_OK) { stage="LinuxIO";status=nc_linux_open_group(settings,count,&launch->plan,&io); }
    if (status==NC_OK) { stage="engines";status=nc_linux_set_engines(io,engines,count); }
    const char *caps_error=NULL;
    if (status==NC_OK && launch->drop_caps && (caps_error=drop_runtime_caps(&launch->plan,io,err))) status=NC_SYS;
    int code;
    if (caps_error) {
        fprintf(err,"error field=drop_caps line=0 code=%d reason=%s errno=%d\n",(int)status,caps_error,errno);
        code=2;
    } else code=status==NC_OK ? nc_linux_run(io,engines[0]) : diagnostic(err,stage,0,status,"startup");
    if (status==NC_OK && code) diagnostic(err,"loop",0,NC_SYS,"runtime");
    bool joined=nc_linux_workers_joined(io);
    if (nc_linux_close(io)!=NC_OK && !code) code=1;
    if (!joined) { *retained=true;return diagnostic(err,"IO_worker_join",0,NC_SYS,"owner_retained"); }
    for (size_t i=count;i>0;--i) {
        nc_engine_free(engines[i-1]);nc_crypto_free(crypto[i-1]);
        nc_config_free(members[i-1].config);members[i-1].config=NULL;
    }
    if (blocked && sigprocmask(SIG_SETMASK,&oldmask,NULL)<0) code=diagnostic(err,"signal",0,NC_SYS,"restore_mask");
    return code;
}

static bool same_effective_key(const nc_settings *a,const nc_settings *b) {
    unsigned difference=(a->sk[0]^b->sk[0])&0xf8u;
    difference|=(a->sk[31]^b->sk[31])&0x3fu;
    return !difference && nc_equal((nc_span){a->sk+1,30},(nc_span){b->sk+1,30});
}

static int validate_group(nc_launch *members,size_t count,FILE *err) {
    const nc_settings *settings[NC_LINUX_MAX_TUNNELS]={0};
    for (size_t i=0;i<count;++i) settings[i]=nc_config_view(members[i].config);
    for (size_t i=0;i<count;++i) {
        const nc_settings *s=settings[i];
        if (s->mtu!=settings[0]->mtu) return diagnostic(err,"MTU",0,NC_INVALID,"multi_mismatch");
        for (size_t a=0;a<s->address_count;++a) {
            const nc_cidr *address=&s->addresses[a];
            if (address->prefix!=(address->family==4 ? 32 : 128))
                return diagnostic(err,"Address",0,NC_INVALID,"multi_host_required");
            for (size_t j=0;j<=i;++j)
                for (size_t b=0;b<settings[j]->address_count;++b) {
                    if (j==i && b>=a) break;
                    const nc_cidr *other=&settings[j]->addresses[b];
                    if (address->family==other->family &&
                        !memcmp(address->addr,other->addr,address->family==4 ? 4 : 16))
                        return diagnostic(err,"Address",0,NC_INVALID,"multi_collision");
                }
        }
        for (size_t j=0;j<i;++j) {
            if (s->listen_port && s->listen_port==settings[j]->listen_port)
                return diagnostic(err,"ListenPort",0,NC_INVALID,"multi_collision");
            if (same_effective_key(s,settings[j]))
                return diagnostic(err,"PrivateKey",0,NC_INVALID,"multi_identity_collision");
        }
    }
    nc_status status=nc_netplan_validate_group(settings,count,&members[0].plan);
    return status==NC_OK ? 0 : diagnostic(err,"netplan",0,status,"routed_plan");
}

static int execute_group(nc_launch *launch,FILE *out,FILE *err) {
    nc_launch members[NC_LINUX_MAX_TUNNELS]={0};size_t count=launch->path_count;int code=0;bool retained=false;
    for (size_t i=0;i<count && !code;++i) {
        members[i]=*launch;members[i].path=launch->paths[i];members[i].config=NULL;
        code=load_config(&members[i],err,false);
    }
    if (!code) code=validate_group(members,count,err);
    if (!code && launch->check) fprintf(out,"configuration group valid (no Linux I/O)\n");
    else if (!code) code=run_group(launch,members,count,err,&retained);
    /* On failed worker join run_group retained all borrowed configs until exit. */
    if (!retained)
        for (size_t i=0;i<count;++i) nc_config_free(members[i].config);
    return code;
}

static bool same_address(const nc_cidr *a,const nc_cidr *b) {
    return a->family==b->family && !memcmp(a->addr,b->addr,a->family==4 ? 4 : 16);
}

static const nc_cidr *owned_address(const nc_launch *profile,size_t index) {
    const nc_settings *settings=nc_config_view(profile->config);
    return index<settings->address_count ? &settings->addresses[index]
        : &profile->plan.tun_routes[index-settings->address_count];
}

static bool underlay_address(const nc_launch *profile,const nc_cidr *address) {
    const nc_settings *settings=nc_config_view(profile->config);
    const nc_ipaddr *gateway=address->family==4 ? &profile->plan.router_gateway4 : &profile->plan.router_gateway6;
    return (address->family==gateway->family &&
            !memcmp(address->addr,gateway->addr,address->family==4 ? 4 : 16)) ||
        (address->family==4 && !memcmp(address->addr,settings->endpoint.ipv4,4));
}

static bool same_identity(const nc_settings *a,const nc_settings *b) {
    /* X25519 ignores the low three and high two scalar bits. */
    unsigned scalar_difference=(a->sk[0]^b->sk[0])&0xf8u;
    scalar_difference|=(a->sk[31]^b->sk[31])&0x3fu;
    return !scalar_difference && nc_equal((nc_span){a->sk+1,30},(nc_span){b->sk+1,30}) &&
        !memcmp(a->server_pk,b->server_pk,sizeof a->server_pk);
}

static int validate_profiles(const nc_launch *profiles,size_t count,FILE *err) {
    for (size_t i=0;i<count;++i) {
        const nc_settings *settings=nc_config_view(profiles[i].config);
        size_t owned=settings->address_count+profiles[i].plan.route_count;
        for (size_t j=0;j<count;++j) {
            const nc_settings *other=nc_config_view(profiles[j].config);
            if (i>j && settings->listen_port && settings->listen_port==other->listen_port)
                return diagnostic(err,"ListenPort",0,NC_INVALID,"profile_collision");
            if (i>j && same_identity(settings,other))
                return diagnostic(err,"PublicKey",0,NC_INVALID,"profile_identity_collision");
            for (size_t a=0;a<owned;++a) {
                const nc_cidr *address=owned_address(&profiles[i],a);
                if (i==j && address->prefix!=(address->family==4 ? 32 : 128))
                    return diagnostic(err,"Address",0,NC_INVALID,"profile_host_required");
                if (underlay_address(&profiles[j],address))
                    return diagnostic(err,"route",0,NC_INVALID,"profile_underlay_collision");
                if (i<=j) continue;
                for (size_t b=0;b<other->address_count+profiles[j].plan.route_count;++b)
                    if (same_address(address,owned_address(&profiles[j],b)))
                        return diagnostic(err,"route",0,NC_INVALID,"profile_collision");
            }
        }
    }
    return 0;
}

typedef struct {
    nc_launch *profiles;
    size_t count;
    FILE *err;
} nc_profile_group;

static int profile_worker(size_t index,int ready_fd,void *context) {
    nc_profile_group *group=context;
    /* Children inherit the prevalidated snapshot, then discard all other
     * profiles before opening crypto and network resources. */
    for (size_t i=0;i<group->count;++i)
        if (i!=index) nc_config_free(group->profiles[i].config);
    return run_profile(&group->profiles[index],group->err,ready_fd);
}

static int execute_profiles(int argc,char **argv,FILE *out,FILE *err) {
    nc_launch profiles[NC_PROFILE_LIMIT]={0};
    bool check=!strcmp(argv[1],"--check-config");
    int start=check ? 2 : 1;
    size_t count=0;
    for (int i=start;i<argc;) {
        if (strcmp(argv[i],"--profile") || count==NC_PROFILE_LIMIT)
            return diagnostic(err,"profiles",0,NC_INVALID,"profile_count_or_option");
        int end=i+1;
        while (end<argc && strcmp(argv[end],"--profile")) ++end;
        /* parse_cli starts at argv[1], so the preceding argument is unused. */
        int code=parse_cli(end-i+1,argv+i-1,err,true,&profiles[count]);
        if (code) return code;
        ++count;
        i=end;
    }
    if (count<2) return diagnostic(err,"profiles",0,NC_INVALID,"at_least_two");
    int code=0;
    for (size_t i=0;i<count && !code;++i)
        code=load_config(&profiles[i],err,true);
    if (!code) code=validate_profiles(profiles,count,err);
    if (!code && check) fprintf(out,"profiles valid (no Linux I/O)\n");
    else if (!code) {
        nc_profile_group group={profiles,count,err};
        code=nc_supervise_profiles(count,profile_worker,&group,err);
    }
    for (size_t i=0;i<count;++i) nc_config_free(profiles[i].config);
    return code;
}

int nc_cli_execute(int argc,char **argv,FILE *out,FILE *err) {
    if (!out || !err) return 2;
    if (argc>1 && (!strcmp(argv[1],"--profile") ||
        (argc>2 && !strcmp(argv[1],"--check-config") && !strcmp(argv[2],"--profile"))))
        return execute_profiles(argc,argv,out,err);
    nc_launch launch={0};
    int code=parse_cli(argc,argv,err,false,&launch);
    if (code) return code;
    if (launch.version) return show_version(out);
    if (launch.path_count>1) return execute_group(&launch,out,err);
    code=load_config(&launch,err,false);
    if (code) return code;
    if (launch.check) {
        if (launch.print_plan) {
            if (nc_config_view(launch.config)->endpoint_host[0]) {
                code=resolve_config_endpoint(launch.config,NULL,false,true,err);
                if (code) { nc_config_free(launch.config); return code; }
            }
            code=show_config_plan(nc_config_view(launch.config),out);
            nc_config_free(launch.config);
            return code;
        }
        free_fallback_configs(&launch);
        nc_config_free(launch.config);
        fprintf(out,"configuration valid (no Linux I/O)\n");
        return 0;
    }
    if (launch.check_connect) {
        code=nc_check_connect(nc_config_view(launch.config),launch.check_connect_timeout,out);
        nc_config_free(launch.config);
        return code;
    }
    return run_profile(&launch,err,-1);
}
#ifndef NC_TESTING
int main(int argc,char **argv) { return nc_cli_execute(argc,argv,stdout,stderr); }
#endif
