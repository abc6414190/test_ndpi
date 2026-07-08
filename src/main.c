#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <ndpi_api.h>
#include <pcap/pcap.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SNAPLEN 65535
#define PCAP_TIMEOUT_MS 1000
#define FLOW_TABLE_SIZE 4096

#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_VLAN 0x8100
#define ETHERTYPE_QINQ 0x88A8
#define ETHERTYPE_VLAN_9100 0x9100

#define IPPROTO_TCP_NUM 6
#define IPPROTO_UDP_NUM 17

#ifndef DLT_LINUX_SLL
#define DLT_LINUX_SLL 113
#endif

#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2 276
#endif

struct eth_hdr {
    uint8_t dst[6];
    uint8_t src[6];
    uint16_t ethertype;
} __attribute__((packed));

struct ipv4_hdr {
    uint8_t version_ihl;
    uint8_t tos;
    uint16_t total_length;
    uint16_t id;
    uint16_t frag_off;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t saddr;
    uint32_t daddr;
} __attribute__((packed));

struct tcp_hdr_min {
    uint16_t sport;
    uint16_t dport;
    uint32_t seq;
    uint32_t ack;
    uint8_t offset_reserved;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
} __attribute__((packed));

struct udp_hdr_min {
    uint16_t sport;
    uint16_t dport;
    uint16_t len;
    uint16_t checksum;
} __attribute__((packed));

struct flow_key {
    uint32_t ip_a;
    uint32_t ip_b;
    uint16_t port_a;
    uint16_t port_b;
    uint8_t l4_proto;
};

struct packet_tuple {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t l4_proto;
};

struct flow_entry {
    uint64_t flow_id;
    struct flow_key key;
    struct ndpi_flow_struct *ndpi_flow;
    ndpi_protocol detected;
    uint64_t packets;
    uint64_t bytes;
    struct flow_entry *next;
};

struct app_ctx {
    pcap_t *pcap;
    FILE *csv;
    struct ndpi_detection_module_struct *ndpi;
    struct flow_entry *flows[FLOW_TABLE_SIZE];
    uint64_t next_flow_id;
    uint64_t packet_count;
    int datalink;
};

static volatile sig_atomic_t stop_capture = 0;
static pcap_t *g_pcap_handle = NULL;

static void on_signal(int sig) {
    (void)sig;
    stop_capture = 1;

    if (g_pcap_handle != NULL) {
        pcap_breakloop(g_pcap_handle);
    }
}

static uint16_t read_be16(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static int is_vlan_ethertype(uint16_t ethertype) {
    return ethertype == ETHERTYPE_VLAN ||
           ethertype == ETHERTYPE_QINQ ||
           ethertype == ETHERTYPE_VLAN_9100;
}

static uint64_t packet_time_ms(const struct pcap_pkthdr *h) {
    return ((uint64_t)h->ts.tv_sec * 1000ULL) +
           ((uint64_t)h->ts.tv_usec / 1000ULL);
}

static uint32_t hash_flow_key(const struct flow_key *k) {
    uint32_t h = 2166136261u;

#define HASH_U8(v)  do { h ^= (uint8_t)(v); h *= 16777619u; } while (0)
#define HASH_U16(v) do { HASH_U8((v) & 0xff); HASH_U8(((v) >> 8) & 0xff); } while (0)
#define HASH_U32(v) do { HASH_U16((v) & 0xffff); HASH_U16(((v) >> 16) & 0xffff); } while (0)

    HASH_U32(k->ip_a);
    HASH_U32(k->ip_b);
    HASH_U16(k->port_a);
    HASH_U16(k->port_b);
    HASH_U8(k->l4_proto);

#undef HASH_U8
#undef HASH_U16
#undef HASH_U32

    return h % FLOW_TABLE_SIZE;
}

static void canonicalize_tuple(const struct packet_tuple *t, struct flow_key *key) {
    memset(key, 0, sizeof(*key));

    int swap = 0;

    if (t->src_ip > t->dst_ip) {
        swap = 1;
    } else if (t->src_ip == t->dst_ip && t->src_port > t->dst_port) {
        swap = 1;
    }

    if (!swap) {
        key->ip_a = t->src_ip;
        key->ip_b = t->dst_ip;
        key->port_a = t->src_port;
        key->port_b = t->dst_port;
    } else {
        key->ip_a = t->dst_ip;
        key->ip_b = t->src_ip;
        key->port_a = t->dst_port;
        key->port_b = t->src_port;
    }

    key->l4_proto = t->l4_proto;
}

static int same_flow_key(const struct flow_key *a, const struct flow_key *b) {
    return a->ip_a == b->ip_a &&
           a->ip_b == b->ip_b &&
           a->port_a == b->port_a &&
           a->port_b == b->port_b &&
           a->l4_proto == b->l4_proto;
}

static struct flow_entry *find_or_create_flow(struct app_ctx *ctx,
                                              const struct packet_tuple *tuple) {
    struct flow_key key;
    canonicalize_tuple(tuple, &key);

    uint32_t idx = hash_flow_key(&key);

    for (struct flow_entry *f = ctx->flows[idx]; f != NULL; f = f->next) {
        if (same_flow_key(&f->key, &key)) {
            return f;
        }
    }

    struct flow_entry *f = calloc(1, sizeof(*f));
    if (!f) {
        fprintf(stderr, "[ERROR] calloc flow_entry failed\n");
        return NULL;
    }

    f->ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (!f->ndpi_flow) {
        fprintf(stderr, "[ERROR] ndpi_flow_malloc failed\n");
        free(f);
        return NULL;
    }

    memset(f->ndpi_flow, 0, SIZEOF_FLOW_STRUCT);

    f->flow_id = ctx->next_flow_id++;
    f->key = key;
    f->next = ctx->flows[idx];
    ctx->flows[idx] = f;

    return f;
}

static void ip_to_str(uint32_t ip, char *buf, size_t buflen) {
    struct in_addr addr;
    addr.s_addr = ip;

    if (!inet_ntop(AF_INET, &addr, buf, buflen)) {
        snprintf(buf, buflen, "0.0.0.0");
    }
}

static const char *l4_name(uint8_t proto) {
    if (proto == IPPROTO_TCP_NUM) {
        return "TCP";
    }

    if (proto == IPPROTO_UDP_NUM) {
        return "UDP";
    }

    return "OTHER";
}

static void csv_write_escaped(FILE *fp, const char *s) {
    if (s == NULL) {
        s = "";
    }

    fputc('"', fp);

    for (const char *p = s; *p != '\0'; p++) {
        if (*p == '"') {
            fputc('"', fp);
            fputc('"', fp);
        } else if (*p == '\n' || *p == '\r') {
            fputc(' ', fp);
        } else {
            fputc(*p, fp);
        }
    }

    fputc('"', fp);
}

static void write_csv_header(FILE *fp) {
    fprintf(fp,
            "packet_no,time_ms,flow_id,"
            "src_ip,src_port,dst_ip,dst_port,"
            "l4_proto,packet_len,flow_packets,flow_bytes,"
            "master_protocol,app_protocol,category\n");
    fflush(fp);
}

static int get_l3_offset_ipv4(const struct app_ctx *ctx,
                              const uint8_t *packet,
                              uint32_t caplen,
                              size_t *l3_offset) {
    if (ctx->datalink == DLT_EN10MB) {
        if (caplen < sizeof(struct eth_hdr)) {
            return 0;
        }

        uint16_t ethertype = read_be16(packet + 12);
        size_t offset = sizeof(struct eth_hdr);

        while (is_vlan_ethertype(ethertype)) {
            if (caplen < offset + 4) {
                return 0;
            }

            ethertype = read_be16(packet + offset + 2);
            offset += 4;
        }

        if (ethertype != ETHERTYPE_IPV4) {
            return 0;
        }

        *l3_offset = offset;
        return 1;
    }

    /*
     * Linux cooked capture v1.
     * Header length = 16 bytes.
     * Protocol field offset = 14 bytes.
     */
    if (ctx->datalink == DLT_LINUX_SLL) {
        if (caplen < 16) {
            return 0;
        }

        uint16_t protocol = read_be16(packet + 14);

        if (protocol != ETHERTYPE_IPV4) {
            return 0;
        }

        *l3_offset = 16;
        return 1;
    }

    /*
     * Linux cooked capture v2.
     * Header length = 20 bytes.
     * Protocol field offset = 0 bytes.
     */
    if (ctx->datalink == DLT_LINUX_SLL2) {
        if (caplen < 20) {
            return 0;
        }

        uint16_t protocol = read_be16(packet);

        if (protocol != ETHERTYPE_IPV4) {
            return 0;
        }

        *l3_offset = 20;
        return 1;
    }

    return 0;
}

static void handle_packet(uint8_t *user,
                          const struct pcap_pkthdr *h,
                          const uint8_t *packet) {
    struct app_ctx *ctx = (struct app_ctx *)user;
    ctx->packet_count++;

    size_t ip_offset = 0;

    if (!get_l3_offset_ipv4(ctx, packet, h->caplen, &ip_offset)) {
        return;
    }

    if (h->caplen < ip_offset + sizeof(struct ipv4_hdr)) {
        fprintf(stderr, "[WARN] packet too short for IPv4 header\n");
        return;
    }

    const struct ipv4_hdr *ip = (const struct ipv4_hdr *)(packet + ip_offset);

    uint8_t version = ip->version_ihl >> 4;
    uint8_t ihl = (ip->version_ihl & 0x0F) * 4;

    if (version != 4 || ihl < sizeof(struct ipv4_hdr)) {
        fprintf(stderr, "[WARN] invalid IPv4 header\n");
        return;
    }

    if (h->caplen < ip_offset + ihl) {
        fprintf(stderr, "[WARN] truncated IPv4 header\n");
        return;
    }

    uint16_t ip_total_len = ntohs(ip->total_length);

    if (ip_total_len < ihl) {
        fprintf(stderr, "[WARN] invalid IPv4 total length\n");
        return;
    }

    if (h->caplen < ip_offset + ip_total_len) {
        fprintf(stderr, "[WARN] truncated IPv4 packet, caplen=%u ip_total_len=%u\n",
                h->caplen, ip_total_len);
        return;
    }

    /*
     * Non-first IPv4 fragments do not contain TCP/UDP headers.
     */
    uint16_t frag_off = ntohs(ip->frag_off);
    uint16_t fragment_offset = frag_off & 0x1FFF;

    if (fragment_offset != 0) {
        return;
    }

    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    size_t l4_offset = ip_offset + ihl;

    if (ip->protocol == IPPROTO_TCP_NUM) {
        if (h->caplen < l4_offset + sizeof(struct tcp_hdr_min)) {
            fprintf(stderr, "[WARN] TCP packet too short\n");
            return;
        }

        const struct tcp_hdr_min *tcp =
            (const struct tcp_hdr_min *)(packet + l4_offset);

        src_port = ntohs(tcp->sport);
        dst_port = ntohs(tcp->dport);
    } else if (ip->protocol == IPPROTO_UDP_NUM) {
        if (h->caplen < l4_offset + sizeof(struct udp_hdr_min)) {
            fprintf(stderr, "[WARN] UDP packet too short\n");
            return;
        }

        const struct udp_hdr_min *udp =
            (const struct udp_hdr_min *)(packet + l4_offset);

        src_port = ntohs(udp->sport);
        dst_port = ntohs(udp->dport);
    } else {
        return;
    }

    struct packet_tuple tuple = {
        .src_ip = ip->saddr,
        .dst_ip = ip->daddr,
        .src_port = src_port,
        .dst_port = dst_port,
        .l4_proto = ip->protocol
    };

    struct flow_entry *flow = find_or_create_flow(ctx, &tuple);
    if (!flow) {
        return;
    }

    flow->packets++;
    flow->bytes += ip_total_len;

    uint64_t ts_ms = packet_time_ms(h);
    const uint8_t *l3_packet = packet + ip_offset;

    flow->detected = ndpi_detection_process_packet(
        ctx->ndpi,
        flow->ndpi_flow,
        l3_packet,
        ip_total_len,
        ts_ms,
        NULL
    );

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];

    ip_to_str(ip->saddr, src_ip, sizeof(src_ip));
    ip_to_str(ip->daddr, dst_ip, sizeof(dst_ip));

    const char *master_proto =
        ndpi_get_proto_name(ctx->ndpi, flow->detected.proto.master_protocol);

    const char *app_proto =
        ndpi_get_proto_name(ctx->ndpi, flow->detected.proto.app_protocol);

    const char *category =
        ndpi_category_get_name(ctx->ndpi, flow->detected.category);

    if (!master_proto) {
        master_proto = "Unknown";
    }

    if (!app_proto) {
        app_proto = "Unknown";
    }

    if (!category) {
        category = "Unknown";
    }

    printf("[pkt=%" PRIu64 " flow=%" PRIu64 "] "
           "%s:%u -> %s:%u %s len=%u ndpi=%s/%s category=%s\n",
           ctx->packet_count,
           flow->flow_id,
           src_ip,
           src_port,
           dst_ip,
           dst_port,
           l4_name(ip->protocol),
           ip_total_len,
           master_proto,
           app_proto,
           category);

    fprintf(ctx->csv,
            "%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",",
            ctx->packet_count,
            ts_ms,
            flow->flow_id);

    csv_write_escaped(ctx->csv, src_ip);
    fprintf(ctx->csv, ",%u,", src_port);

    csv_write_escaped(ctx->csv, dst_ip);
    fprintf(ctx->csv, ",%u,", dst_port);

    csv_write_escaped(ctx->csv, l4_name(ip->protocol));
    fprintf(ctx->csv, ",%u,%" PRIu64 ",%" PRIu64 ",",
            ip_total_len,
            flow->packets,
            flow->bytes);

    csv_write_escaped(ctx->csv, master_proto);
    fputc(',', ctx->csv);

    csv_write_escaped(ctx->csv, app_proto);
    fputc(',', ctx->csv);

    csv_write_escaped(ctx->csv, category);
    fputc('\n', ctx->csv);

    fflush(ctx->csv);
}

static void free_flows(struct app_ctx *ctx) {
    for (size_t i = 0; i < FLOW_TABLE_SIZE; i++) {
        struct flow_entry *f = ctx->flows[i];

        while (f) {
            struct flow_entry *next = f->next;

            if (f->ndpi_flow) {
                ndpi_flow_free(f->ndpi_flow);
            }

            free(f);
            f = next;
        }

        ctx->flows[i] = NULL;
    }
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  Live capture : sudo %s -i <interface> -o <output.csv>\n"
            "  Read pcap    : %s -r <file.pcap> -o <output.csv>\n"
            "\n"
            "Options:\n"
            "  -i <interface>    Capture from live interface, example: eth0, any\n"
            "  -r <file.pcap>    Read packets from pcap file\n"
            "  -o <output.csv>   CSV output file, default: output.csv\n"
            "  -f <filter>       BPF filter, default: \"ip and (tcp or udp)\"\n"
            "\n"
            "Examples:\n"
            "  sudo %s -i eth0 -o result.csv\n"
            "  sudo %s -i any -o result.csv\n"
            "  %s -r sample.pcap -o result.csv\n"
            "  sudo %s -i eth0 -o result.csv -f \"ip and tcp\"\n",
            prog, prog, prog, prog, prog, prog);
}

static int setup_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));

    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);

    /*
     * Do not set SA_RESTART.
     * This helps Ctrl+C interrupt blocking capture behavior.
     */
    if (sigaction(SIGINT, &sa, NULL) != 0) {
        perror("sigaction SIGINT");
        return -1;
    }

    if (sigaction(SIGTERM, &sa, NULL) != 0) {
        perror("sigaction SIGTERM");
        return -1;
    }

    return 0;
}

static int setup_ndpi(struct app_ctx *ctx) {
    ctx->ndpi = ndpi_init_detection_module(NULL);
    if (!ctx->ndpi) {
        fprintf(stderr, "[ERROR] ndpi_init_detection_module failed\n");
        return -1;
    }

    /*
     * nDPI 5.0+:
     * All protocols are enabled by default.
     * ndpi_set_protocol_detection_bitmask2() and NDPI_PROTOCOL_BITMASK
     * were removed, so do not call them here.
     */
    if (ndpi_finalize_initialization(ctx->ndpi) != 0) {
        fprintf(stderr, "[ERROR] ndpi_finalize_initialization failed\n");
        ndpi_exit_detection_module(ctx->ndpi);
        ctx->ndpi = NULL;
        return -1;
    }

    return 0;
}

int main(int argc, char **argv) {
    const char *iface = NULL;
    const char *pcap_file = NULL;
    const char *csv_file = "output.csv";
    const char *bpf_filter = "ip and (tcp or udp)";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            iface = argv[++i];
        } else if (strcmp(argv[i], "-r") == 0 && i + 1 < argc) {
            pcap_file = argv[++i];
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            csv_file = argv[++i];
        } else if (strcmp(argv[i], "-f") == 0 && i + 1 < argc) {
            bpf_filter = argv[++i];
        } else {
            usage(argv[0]);
            return 1;
        }
    }

    if ((iface == NULL && pcap_file == NULL) ||
        (iface != NULL && pcap_file != NULL)) {
        usage(argv[0]);
        return 1;
    }

    if (setup_signal_handlers() != 0) {
        return 1;
    }

    struct app_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.next_flow_id = 1;

    char errbuf[PCAP_ERRBUF_SIZE];
    memset(errbuf, 0, sizeof(errbuf));

    if (iface) {
        ctx.pcap = pcap_open_live(
            iface,
            SNAPLEN,
            1,
            PCAP_TIMEOUT_MS,
            errbuf
        );
    } else {
        ctx.pcap = pcap_open_offline(pcap_file, errbuf);
    }

    if (!ctx.pcap) {
        fprintf(stderr, "[ERROR] pcap open failed: %s\n", errbuf);
        return 1;
    }

    g_pcap_handle = ctx.pcap;

    ctx.datalink = pcap_datalink(ctx.pcap);

    const char *dlt_name = pcap_datalink_val_to_name(ctx.datalink);
    const char *dlt_desc = pcap_datalink_val_to_description(ctx.datalink);

    printf("PCAP datalink type: %d", ctx.datalink);

    if (dlt_name) {
        printf(" / %s", dlt_name);
    }

    if (dlt_desc) {
        printf(" / %s", dlt_desc);
    }

    printf("\n");

    if (ctx.datalink != DLT_EN10MB &&
        ctx.datalink != DLT_LINUX_SLL &&
        ctx.datalink != DLT_LINUX_SLL2) {
        fprintf(stderr,
                "[ERROR] Unsupported datalink type: %d\n"
                "Supported types: DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2\n",
                ctx.datalink);

        g_pcap_handle = NULL;
        pcap_close(ctx.pcap);
        return 1;
    }

    struct bpf_program fp;

    if (pcap_compile(ctx.pcap, &fp, bpf_filter, 1, PCAP_NETMASK_UNKNOWN) != 0) {
        fprintf(stderr, "[ERROR] pcap_compile failed: %s\n",
                pcap_geterr(ctx.pcap));

        g_pcap_handle = NULL;
        pcap_close(ctx.pcap);
        return 1;
    }

    if (pcap_setfilter(ctx.pcap, &fp) != 0) {
        fprintf(stderr, "[ERROR] pcap_setfilter failed: %s\n",
                pcap_geterr(ctx.pcap));

        pcap_freecode(&fp);
        g_pcap_handle = NULL;
        pcap_close(ctx.pcap);
        return 1;
    }

    pcap_freecode(&fp);

    /*
     * Important for WSL / live capture:
     * avoid blocking forever inside pcap_dispatch().
     */
    if (iface != NULL) {
        if (pcap_setnonblock(ctx.pcap, 1, errbuf) != 0) {
            fprintf(stderr, "[ERROR] pcap_setnonblock failed: %s\n", errbuf);

            g_pcap_handle = NULL;
            pcap_close(ctx.pcap);
            return 1;
        }
    }

    ctx.csv = fopen(csv_file, "w");
    if (!ctx.csv) {
        fprintf(stderr, "[ERROR] open csv failed: %s\n", strerror(errno));

        g_pcap_handle = NULL;
        pcap_close(ctx.pcap);
        return 1;
    }

    write_csv_header(ctx.csv);

    if (setup_ndpi(&ctx) != 0) {
        fclose(ctx.csv);
        g_pcap_handle = NULL;
        pcap_close(ctx.pcap);
        return 1;
    }

    printf("Capture started.\n");
    printf("CSV output : %s\n", csv_file);
    printf("BPF filter : %s\n", bpf_filter);

    if (iface) {
        printf("Interface  : %s\n", iface);
        printf("Press Ctrl+C to stop.\n");
    } else {
        printf("PCAP file  : %s\n", pcap_file);
    }

    while (!stop_capture) {
        int ret = pcap_dispatch(ctx.pcap, 64, handle_packet, (uint8_t *)&ctx);

        if (ret == PCAP_ERROR) {
            fprintf(stderr, "[ERROR] pcap_dispatch error: %s\n",
                    pcap_geterr(ctx.pcap));
            break;
        }

        if (ret == PCAP_ERROR_BREAK) {
            break;
        }

        /*
         * Offline pcap finished.
         */
        if (pcap_file != NULL && ret == 0) {
            break;
        }

        /*
         * Live capture + non-blocking mode:
         * ret == 0 means no packets currently available.
         */
        if (iface != NULL && ret == 0) {
            usleep(100 * 1000);
        }
    }

    printf("\nStopping.\n");
    printf("Packets seen by callback path: %" PRIu64 "\n", ctx.packet_count);

    free_flows(&ctx);

    if (ctx.ndpi) {
        ndpi_exit_detection_module(ctx.ndpi);
    }

    if (ctx.csv) {
        fclose(ctx.csv);
    }

    g_pcap_handle = NULL;

    if (ctx.pcap) {
        pcap_close(ctx.pcap);
    }

    return 0;
}