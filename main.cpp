#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <netinet/in.h>
#include <linux/types.h>
#include <linux/netfilter.h>
#include <errno.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <string.h>
#include <time.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <unordered_set>
#include <sys/sysinfo.h>

typedef struct {
    uint8_t  version_and_ihl;
    uint8_t  dscp_and_ecn;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_and_fragment_offset;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t sip_;
    uint32_t dip_;
} IpHdr;

typedef struct {
    u_int16_t th_sport;
    u_int16_t th_dport;
    u_int32_t th_seq;
    u_int32_t th_ack;
#if __BYTE_ORDER == __LITTLE_ENDIAN
    u_int8_t th_x2:4;
    u_int8_t th_off:4;
#endif
#if __BYTE_ORDER == __BIG_ENDIAN
    u_int8_t th_off:4;
    u_int8_t th_x2:4;
#endif
    u_int8_t th_flags;
#define TH_FIN  0x01
#define TH_SYN  0x02
#define TH_RST  0x04
#define TH_PUSH 0x08
#define TH_ACK  0x10
#define TH_URG  0x20
    u_int16_t th_win;
    u_int16_t th_sum;
    u_int16_t th_urp;
} TcpHdr;

static struct timespec _ts_start, _ts_stop;
static double _elapsed_sec;

#define START_TIME \
{ \
    clock_gettime(CLOCK_MONOTONIC, &_ts_start); \
}

#define STOP_TIME \
{ \
    clock_gettime(CLOCK_MONOTONIC, &_ts_stop); \
    _elapsed_sec = (_ts_stop.tv_sec  - _ts_start.tv_sec) \
                 + (_ts_stop.tv_nsec - _ts_start.tv_nsec) / 1e9; \
}

#define PRINT_TIME(str) \
{ \
    printf("[%s: %.5f s]\n\n", str, _elapsed_sec); \
}


void dump(unsigned char *buf, int size) {
    for (int i = 0; i < size; i++) {
        if (i != 0 && i % 16 == 0) printf("\n");
        printf("%02X ", buf[i]);
    }
    printf("\n");
}

static u_int32_t get_pkt_id(struct nfq_data *tb) {
    struct nfqnl_msg_packet_hdr *ph = nfq_get_msg_packet_hdr(tb);
    if (ph)
        return ntohl(ph->packet_id);
    return 0;
}

std::unordered_set<std::string> host_set;

static int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
              struct nfq_data *nfa, void *data) {

    u_int32_t id = get_pkt_id(nfa);
    unsigned char *pkt = NULL;
    int pkt_len = nfq_get_payload(nfa, &pkt);

    if (pkt_len < (int)sizeof(IpHdr))
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    IpHdr *ip = (IpHdr *)pkt;

    if (ip->protocol != 0x06)
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    uint8_t ihl = (ip->version_and_ihl & 0x0F) * 4;
    if (ihl < 20 || pkt_len < (int)(ihl + (int)sizeof(TcpHdr)))
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    TcpHdr *tcp = (TcpHdr *)(pkt + ihl);

    uint8_t tcp_hdr_len = tcp->th_off * 4;
    if (tcp_hdr_len < 20)
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    int http_offset = ihl + tcp_hdr_len;
    if (pkt_len <= http_offset)
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    const char *http    = (const char *)(pkt + http_offset);
    int         http_len = pkt_len - http_offset;

    if (ntohs(tcp->th_dport) != 80 || http_len < 3 || strncmp(http, "GET", 3) != 0)
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    const char *host_header = "Host: ";
    const char *site = (const char *)memmem(http, http_len, host_header, strlen(host_header));

    if (site == NULL)
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);

    START_TIME;

    const char *host_start = site + strlen(host_header);
    int remaining = http_len - (host_start - http);
    if (remaining <= 0) {
        STOP_TIME;
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
    }

    std::string site_str(host_start, remaining);
    std::istringstream ss(site_str);
    std::getline(ss, site_str, '\r');

    if (host_set.find(site_str) != host_set.end()) {
        printf("Block: %s\n", site_str.c_str());
        STOP_TIME;
        PRINT_TIME("Searching");
        return nfq_set_verdict(qh, id, NF_DROP, 0, NULL);
    }

    STOP_TIME;
    PRINT_TIME("Searching");

    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
}

void print_sysinfo(const char *label, struct sysinfo *sys, unsigned long *used_ram) {
    printf("\n[%s]\n", label);
    printf("  Uptime          : %ld s\n",  sys->uptime);
    printf("  Total RAM       : %lu bytes\n", sys->totalram);
    printf("  Free  RAM       : %lu bytes\n", sys->freeram);
    printf("  Shared RAM      : %lu bytes\n", sys->sharedram);
    printf("  Buffer RAM      : %lu bytes\n", sys->bufferram);
    printf("  Total Swap      : %lu bytes\n", sys->totalswap);
    printf("  Free  Swap      : %lu bytes\n", sys->freeswap);
    printf("  Processes       : %u\n",  sys->procs);
    printf("\n");
    *used_ram = sys->totalram - sys->freeram;
}

int main(int argc, char **argv) {
    struct nfq_handle   *h;
    struct nfq_q_handle *qh;
    int fd, rv;
    char buf[4096] __attribute__((aligned));

    struct sysinfo info;
    unsigned long before_ram = 0, after_ram = 0;

    sysinfo(&info);
    print_sysinfo("Before", &info, &before_ram);

    if (argc != 2) {
        printf("syntax : 1m-block <site list file>\n");
        printf("sample : 1m-block top-1m.csv\n");
        return 0;
    }

    START_TIME;

    std::fstream fp;
    fp.open(argv[1], std::ios::in);
    if (!fp) {
        printf("No such file: %s\n", argv[1]);
        return 1;
    }

    std::string line1, line2;
    while (std::getline(fp, line1, ',') && std::getline(fp, line2, '\n')) {
        if (!line2.empty())
            host_set.insert(line2);
    }
    fp.close();

    STOP_TIME;
    PRINT_TIME("Read and Load");

    printf("Loaded sites: %zu\n", host_set.size());

    sysinfo(&info);
    print_sysinfo("After", &info, &after_ram);
    printf("RAM used by host list: %lu bytes (%.2f MB)\n\n",
           after_ram - before_ram,
           (after_ram - before_ram) / 1024.0 / 1024.0);

    printf("Opening library handle...\n");
    h = nfq_open();
    if (!h) {
        fprintf(stderr, "error: nfq_open()\n");
        exit(1);
    }

    printf("Unbinding existing nf_queue handler for AF_INET...\n");
    if (nfq_unbind_pf(h, AF_INET) < 0) {
        fprintf(stderr, "error: nfq_unbind_pf()\n");
        exit(1);
    }

    printf("Binding nfnetlink_queue as nf_queue handler for AF_INET...\n");
    if (nfq_bind_pf(h, AF_INET) < 0) {
        fprintf(stderr, "error: nfq_bind_pf()\n");
        exit(1);
    }

    printf("Binding this socket to queue 0...\n");
    qh = nfq_create_queue(h, 0, &cb, NULL);
    if (!qh) {
        fprintf(stderr, "error: nfq_create_queue()\n");
        exit(1);
    }

    printf("Setting copy_packet mode...\n");
    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        fprintf(stderr, "error: can't set packet_copy mode\n");
        exit(1);
    }

    fd = nfq_fd(h);
    printf("Ready. Listening on queue 0...\n\n");

    for (;;) {
        rv = recv(fd, buf, sizeof(buf), 0);
        if (rv >= 0) {
            nfq_handle_packet(h, buf, rv);
            continue;
        }
        if (errno == ENOBUFS) {
            printf("Warning: losing packets (ENOBUFS)!\n");
            continue;
        }
        perror("recv failed");
        break;
    }

    printf("Unbinding from queue 0...\n");
    nfq_destroy_queue(qh);

#ifdef INSANE
    nfq_unbind_pf(h, AF_INET);
#endif

    printf("Closing library handle...\n");
    nfq_close(h);

    return 0;
}
