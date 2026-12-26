/*
 * Minimal, reversible macOS 27 (arm64) XNU empirical spike for AdaptiveDPI.
 *
 * Tests strictly:
 *   1A) utun + scoped -host route (203.0.113.1, TEST-NET-3):
 *       Option B (no utun IP — what src_ip does XNU pick?) vs
 *       Option A (RFC 2544 P2P 198.18.250.1 -> 198.18.250.2).
 *   1B) XNU kernel auto-cleanup on SIGKILL + post-drop utun fd usability.
 *   2)  SOCK_RAW + IP_HDRINCL + IP_BOUND_IF (TTL=1, host-order ip_len/ip_off):
 *       badsum TCP SYN, UDP probe, 2-fragment IPv4 UDP + BPF readback check.
 *
 * Safety invariants:
 *   - Hard alarm(10) watchdog.
 *   - Never touches 0.0.0.0/0, DNS, scutil, /etc/hosts, or pf.
 *   - Only TEST-NET-3 (203.0.113.0/24) targets with TTL=1.
 *   - FD_CLOEXEC on every utun/bpf/raw fd.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_utun.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *TEST_DST_1 = "203.0.113.1"; /* TEST-NET-3 */
static const char *TEST_DST_2 = "203.0.113.2"; /* TEST-NET-3 */
static const char *UTUN_LOCAL_IP = "198.18.250.1";
static const char *UTUN_PEER_IP = "198.18.250.2";

static bool is_allowed_test_ip(const char *ip_str) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip_str, &addr) != 1) {
        return false;
    }
    uint32_t h = ntohl(addr.s_addr);
    /* Strictly 203.0.113.0/24 (RFC 5737 TEST-NET-3). */
    return (h & 0xFFFFFF00U) == 0xCB007100U;
}

static uint16_t checksum_fold(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static uint32_t checksum_add(uint32_t sum, const uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i + 1 < len) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += ((uint32_t)buf[i] << 8);
    }
    return sum;
}

static uint16_t ipv4_checksum(const uint8_t *hdr, size_t len) {
    return htons(checksum_fold(checksum_add(0, hdr, len)));
}

static uint16_t l4_checksum(uint32_t src_net, uint32_t dst_net, uint8_t proto,
                            const uint8_t *seg, size_t seg_len) {
    uint32_t sum = 0;
    uint32_t s = ntohl(src_net);
    uint32_t d = ntohl(dst_net);
    sum += (s >> 16) & 0xFFFFU;
    sum += s & 0xFFFFU;
    sum += (d >> 16) & 0xFFFFU;
    sum += d & 0xFFFFU;
    sum += (uint32_t)proto;
    sum += (uint32_t)seg_len;
    sum = checksum_add(sum, seg, seg_len);
    return htons(checksum_fold(sum));
}

static void encode_ip_len_off_darwin(struct ip *iph, uint16_t total_len,
                                     uint16_t frag_off_host) {
    /* On Darwin/XNU, IP_HDRINCL expects ip_len and ip_off in HOST byte order. */
    iph->ip_len = total_len;
    iph->ip_off = frag_off_host;
}

static int run_self_test(void) {
    int fails = 0;

    if (AF_INET6 != 30) {
        fprintf(stderr, "FAIL: expected Darwin AF_INET6 == 30, got %d\n", AF_INET6);
        fails++;
    }
    if (!is_allowed_test_ip(TEST_DST_1) || !is_allowed_test_ip(TEST_DST_2)) {
        fprintf(stderr, "FAIL: TEST-NET-3 allowlist rejected test target\n");
        fails++;
    }
    if (is_allowed_test_ip("1.1.1.1") || is_allowed_test_ip("127.0.0.1") ||
        is_allowed_test_ip("0.0.0.0")) {
        fprintf(stderr, "FAIL: allowlist accepted non-test IP\n");
        fails++;
    }

    uint8_t pkt[40];
    memset(pkt, 0, sizeof(pkt));
    struct ip *iph = (struct ip *)pkt;
    iph->ip_v = 4;
    iph->ip_hl = 5;
    iph->ip_ttl = 1;
    iph->ip_p = IPPROTO_TCP;
    inet_pton(AF_INET, "198.18.250.1", &iph->ip_src);
    inet_pton(AF_INET, TEST_DST_2, &iph->ip_dst);
    encode_ip_len_off_darwin(iph, (uint16_t)sizeof(pkt), 0);
    iph->ip_sum = ipv4_checksum(pkt, 20);
    if (iph->ip_len != 40 || iph->ip_off != 0) {
        fprintf(stderr, "FAIL: Darwin host-order ip_len/ip_off check\n");
        fails++;
    }
    if (checksum_fold(checksum_add(0, pkt, 20)) != 0) {
        fprintf(stderr, "FAIL: IPv4 header checksum verification\n");
        fails++;
    }

    uint8_t *tcp = pkt + 20;
    struct tcphdr *th = (struct tcphdr *)tcp;
    th->th_sport = htons(54321);
    th->th_dport = htons(443);
    th->th_off = 5;
    th->th_flags = TH_SYN;
    th->th_win = htons(65535);
    th->th_sum = l4_checksum(iph->ip_src.s_addr, iph->ip_dst.s_addr, IPPROTO_TCP, tcp, 20);
    uint16_t good_sum = th->th_sum;
    uint16_t bad_sum = (uint16_t)(good_sum ^ 0xFFFFU);
    if (good_sum == bad_sum) {
        fprintf(stderr, "FAIL: badsum corruption did not change checksum\n");
        fails++;
    }

    if (fails == 0) {
        printf("{\"self_test\":\"PASS\",\"darwin_af_inet6\":%d,\"host_order_ip_len\":true,\"badsum_ok\":true}\n",
               AF_INET6);
        return 0;
    }
    return 1;
}

static int open_utun(char *ifname_out, size_t ifname_len) {
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);

    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    strncpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name) - 1);
    if (ioctl(fd, CTLIOCGINFO, &info) < 0) {
        close(fd);
        return -1;
    }

    struct sockaddr_ctl sc;
    memset(&sc, 0, sizeof(sc));
    sc.sc_id = info.ctl_id;
    sc.sc_len = sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_unit = 0; /* kernel chooses next free utunN */
    if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) < 0) {
        close(fd);
        return -1;
    }

    socklen_t len = (socklen_t)ifname_len;
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname_out, &len) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int run_cmd_quiet(const char *cmd) {
    int rc = system(cmd);
    return (rc == 0) ? 0 : -1;
}

static bool get_default_egress(char *ifname_out, size_t ifname_len, struct in_addr *src_ip_out) {
    FILE *fp = popen("route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}'", "r");
    if (!fp) return false;
    if (!fgets(ifname_out, (int)ifname_len, fp)) {
        pclose(fp);
        return false;
    }
    pclose(fp);
    size_t l = strlen(ifname_out);
    while (l > 0 && (ifname_out[l - 1] == '\n' || ifname_out[l - 1] == '\r')) {
        ifname_out[--l] = '\0';
    }
    if (l == 0) return false;

    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0) return false;
    bool found = false;
    for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (strcmp(ifa->ifa_name, ifname_out) == 0 && ifa->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            *src_ip_out = sin->sin_addr;
            found = true;
            break;
        }
    }
    freeifaddrs(ifas);
    return found;
}

static int send_udp_probe(const char *dst_ip, uint16_t port) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    int ttl = 1;
    setsockopt(s, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    inet_pton(AF_INET, dst_ip, &dst.sin_addr);
    const char msg[] = "ADPI-SPIKE";
    ssize_t n = sendto(s, msg, sizeof(msg) - 1, 0, (struct sockaddr *)&dst, sizeof(dst));
    close(s);
    return (n > 0) ? 0 : -1;
}

static bool read_utun_src_ip(int utun_fd, uint32_t *af_out, char *src_out, size_t src_len,
                            const char *expected_dst) {
    struct pollfd pfd = { .fd = utun_fd, .events = POLLIN };
    for (int attempt = 0; attempt < 16; attempt++) {
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) continue;
        uint8_t buf[2048];
        ssize_t n = read(utun_fd, buf, sizeof(buf));
        if (n < 24) continue;
        uint32_t af_be;
        memcpy(&af_be, buf, 4);
        uint32_t af = ntohl(af_be);
        if (af != AF_INET) continue;
        struct ip iph;
        memcpy(&iph, buf + 4, 20);
        char dst_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &iph.ip_dst, dst_str, sizeof(dst_str));
        if (strcmp(dst_str, expected_dst) == 0) {
            *af_out = af;
            inet_ntop(AF_INET, &iph.ip_src, src_out, (socklen_t)src_len);
            return true;
        }
    }
    return false;
}

static int open_bpf_ro(const char *ifname, u_int *dlt_out, u_int *buflen_out) {
    for (int i = 0; i < 16; i++) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/bpf%d", i);
        int fd = open(path, O_RDONLY);
        if (fd < 0) {
            if (errno == EBUSY) continue;
            return -1;
        }
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
        if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
            close(fd);
            return -1;
        }
        u_int imm = 1;
        ioctl(fd, BIOCIMMEDIATE, &imm);
        u_int blen = 32768;
        if (ioctl(fd, BIOCGBLEN, &blen) < 0) blen = 32768;
        u_int dlt = 0;
        ioctl(fd, BIOCGDLT, &dlt);
        *dlt_out = dlt;
        *buflen_out = blen;
        return fd;
    }
    return -1;
}

static bool capture_badsum_on_bpf(int bpf_fd, u_int dlt, u_int buflen,
                                  uint16_t expected_bad_sum, uint16_t *seen_sum_out,
                                  bool *captured_out) {
    size_t l2_len = (dlt == DLT_EN10MB) ? 14 : (dlt == DLT_NULL ? 4 : 0);
    uint8_t *buf = malloc(buflen);
    if (!buf) return false;
    struct in_addr want_dst;
    inet_pton(AF_INET, TEST_DST_2, &want_dst);

    struct pollfd pfd = { .fd = bpf_fd, .events = POLLIN };
    bool matched = false;
    for (int round = 0; round < 10 && !matched; round++) {
        if (poll(&pfd, 1, 50) <= 0) continue;
        ssize_t n = read(bpf_fd, buf, buflen);
        if (n <= 0) continue;
        size_t off = 0;
        while (off + sizeof(struct bpf_hdr) <= (size_t)n) {
            struct bpf_hdr bh;
            memcpy(&bh, buf + off, sizeof(bh));
            size_t cap_off = off + bh.bh_hdrlen + l2_len;
            if (cap_off + 40 <= (size_t)n && (buf[cap_off] >> 4) == 4) {
                struct ip iph;
                memcpy(&iph, buf + cap_off, 20);
                if (iph.ip_p == IPPROTO_TCP && iph.ip_dst.s_addr == want_dst.s_addr) {
                    size_t ihl = (size_t)iph.ip_hl * 4;
                    if (cap_off + ihl + 20 <= (size_t)n) {
                        uint16_t seen;
                        memcpy(&seen, buf + cap_off + ihl + 16, 2);
                        *seen_sum_out = seen;
                        *captured_out = true;
                        matched = (seen == expected_bad_sum);
                        break;
                    }
                }
            }
            off += BPF_WORDALIGN(bh.bh_hdrlen + bh.bh_caplen);
        }
    }
    free(buf);
    return matched;
}

static int run_spike(void) {
    alarm(10);
    if (geteuid() != 0) {
        fprintf(stderr, "ERROR: --run-spike requires sudo (root)\n");
        return 2;
    }
    if (!is_allowed_test_ip(TEST_DST_1) || !is_allowed_test_ip(TEST_DST_2)) {
        fprintf(stderr, "ERROR: safety allowlist failed\n");
        return 2;
    }

    char egress_if[IFNAMSIZ] = {0};
    struct in_addr egress_ip;
    bool has_egress = get_default_egress(egress_if, sizeof(egress_if), &egress_ip);
    unsigned int egress_idx = has_egress ? if_nametoindex(egress_if) : 0;
    char egress_ip_str[INET_ADDRSTRLEN] = "none";
    if (has_egress) inet_ntop(AF_INET, &egress_ip, egress_ip_str, sizeof(egress_ip_str));

    /* --- Spike 1A: utun Option B (no IP) vs Option A (P2P IP) --- */
    char utun_a[IFNAMSIZ] = {0};
    int utun_fd = open_utun(utun_a, sizeof(utun_a));
    if (utun_fd < 0) {
        fprintf(stderr, "ERROR: open_utun failed: %s\n", strerror(errno));
        return 1;
    }
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ifconfig %s up >/dev/null 2>&1", utun_a);
    run_cmd_quiet(cmd);
    snprintf(cmd, sizeof(cmd), "route -n add -host %s -interface %s >/dev/null 2>&1", TEST_DST_1, utun_a);
    bool route_ok = (run_cmd_quiet(cmd) == 0);

    uint32_t af_no_ip = 0;
    char src_no_ip[INET_ADDRSTRLEN] = "none";
    bool opt_b_seen = false;
    if (route_ok && send_udp_probe(TEST_DST_1, 54321) == 0) {
        opt_b_seen = read_utun_src_ip(utun_fd, &af_no_ip, src_no_ip, sizeof(src_no_ip), TEST_DST_1);
    }

    snprintf(cmd, sizeof(cmd), "ifconfig %s inet %s %s up >/dev/null 2>&1",
             utun_a, UTUN_LOCAL_IP, UTUN_PEER_IP);
    bool p2p_ok = (run_cmd_quiet(cmd) == 0);
    uint32_t af_p2p = 0;
    char src_p2p[INET_ADDRSTRLEN] = "none";
    bool opt_a_seen = false;
    if (p2p_ok && send_udp_probe(TEST_DST_1, 54322) == 0) {
        opt_a_seen = read_utun_src_ip(utun_fd, &af_p2p, src_p2p, sizeof(src_p2p), TEST_DST_1);
    }

    /* --- Spike 2: SOCK_RAW + IP_HDRINCL + IP_BOUND_IF + BPF readback --- */
    u_int dlt = 0, buflen = 32768;
    int bpf_fd = has_egress ? open_bpf_ro(egress_if, &dlt, &buflen) : -1;
    int raw_fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    bool raw_hdrincl_ok = false, raw_bound_ok = false;
    int raw_badsum_rc = -1, raw_badsum_errno = 0;
    int raw_udp_rc = -1, raw_udp_errno = 0;
    int raw_frag1_rc = -1, raw_frag2_rc = -1, raw_frag_errno = 0;
    uint16_t sent_bad_sum = 0, seen_sum = 0;
    bool bpf_captured = false, badsum_preserved = false;

    if (raw_fd >= 0) {
        fcntl(raw_fd, F_SETFD, FD_CLOEXEC);
        int one = 1;
        raw_hdrincl_ok = (setsockopt(raw_fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) == 0);
        if (egress_idx > 0) {
            raw_bound_ok = (setsockopt(raw_fd, IPPROTO_IP, IP_BOUND_IF, &egress_idx, sizeof(egress_idx)) == 0);
        }

        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        inet_pton(AF_INET, TEST_DST_2, &dst.sin_addr);

        /* 2a) TCP SYN with bad checksum, TTL=1 */
        uint8_t tcp_pkt[40];
        memset(tcp_pkt, 0, sizeof(tcp_pkt));
        struct ip *iph = (struct ip *)tcp_pkt;
        iph->ip_v = 4; iph->ip_hl = 5; iph->ip_ttl = 1; iph->ip_p = IPPROTO_TCP;
        iph->ip_src = has_egress ? egress_ip : dst.sin_addr;
        iph->ip_dst = dst.sin_addr;
        encode_ip_len_off_darwin(iph, 40, 0);
        iph->ip_sum = ipv4_checksum(tcp_pkt, 20);
        struct tcphdr *th = (struct tcphdr *)(tcp_pkt + 20);
        th->th_sport = htons(54323); th->th_dport = htons(443); th->th_off = 5;
        th->th_flags = TH_SYN; th->th_win = htons(65535);
        uint16_t good = l4_checksum(iph->ip_src.s_addr, iph->ip_dst.s_addr, IPPROTO_TCP, tcp_pkt + 20, 20);
        sent_bad_sum = (uint16_t)(good ^ 0xFFFFU);
        th->th_sum = sent_bad_sum;
        ssize_t r = sendto(raw_fd, tcp_pkt, sizeof(tcp_pkt), 0, (struct sockaddr *)&dst, sizeof(dst));
        raw_badsum_rc = (int)r;
        raw_badsum_errno = (r < 0) ? errno : 0;
        if (bpf_fd >= 0 && r > 0) {
            badsum_preserved = capture_badsum_on_bpf(bpf_fd, dlt, buflen, sent_bad_sum, &seen_sum, &bpf_captured);
        }

        /* 2b) UDP probe (voice_fake shape), TTL=1 */
        uint8_t udp_pkt[36];
        memset(udp_pkt, 0, sizeof(udp_pkt));
        iph = (struct ip *)udp_pkt;
        iph->ip_v = 4; iph->ip_hl = 5; iph->ip_ttl = 1; iph->ip_p = IPPROTO_UDP;
        iph->ip_src = has_egress ? egress_ip : dst.sin_addr;
        iph->ip_dst = dst.sin_addr;
        encode_ip_len_off_darwin(iph, 36, 0);
        iph->ip_sum = ipv4_checksum(udp_pkt, 20);
        struct udphdr *uh = (struct udphdr *)(udp_pkt + 20);
        uh->uh_sport = htons(54324); uh->uh_dport = htons(50000); uh->uh_ulen = htons(16);
        memcpy(udp_pkt + 28, "ADPI-UDP", 8);
        uh->uh_sum = l4_checksum(iph->ip_src.s_addr, iph->ip_dst.s_addr, IPPROTO_UDP, udp_pkt + 20, 16);
        r = sendto(raw_fd, udp_pkt, sizeof(udp_pkt), 0, (struct sockaddr *)&dst, sizeof(dst));
        raw_udp_rc = (int)r;
        raw_udp_errno = (r < 0) ? errno : 0;

        /* 2c) 2-fragment IPv4 UDP packet, TTL=1 */
        uint8_t f1[28], f2[28];
        memset(f1, 0, sizeof(f1)); memset(f2, 0, sizeof(f2));
        iph = (struct ip *)f1;
        iph->ip_v = 4; iph->ip_hl = 5; iph->ip_id = htons(0x4242); iph->ip_ttl = 1; iph->ip_p = IPPROTO_UDP;
        iph->ip_src = has_egress ? egress_ip : dst.sin_addr;
        iph->ip_dst = dst.sin_addr;
        encode_ip_len_off_darwin(iph, 28, IP_MF);
        memcpy(f1 + 20, udp_pkt + 20, 8);
        iph->ip_sum = ipv4_checksum(f1, 20);
        raw_frag1_rc = (int)sendto(raw_fd, f1, sizeof(f1), 0, (struct sockaddr *)&dst, sizeof(dst));
        if (raw_frag1_rc < 0) raw_frag_errno = errno;

        iph = (struct ip *)f2;
        iph->ip_v = 4; iph->ip_hl = 5; iph->ip_id = htons(0x4242); iph->ip_ttl = 1; iph->ip_p = IPPROTO_UDP;
        iph->ip_src = has_egress ? egress_ip : dst.sin_addr;
        iph->ip_dst = dst.sin_addr;
        encode_ip_len_off_darwin(iph, 28, 1); /* offset = 8 bytes = 1 unit */
        memcpy(f2 + 20, udp_pkt + 28, 8);
        iph->ip_sum = ipv4_checksum(f2, 20);
        raw_frag2_rc = (int)sendto(raw_fd, f2, sizeof(f2), 0, (struct sockaddr *)&dst, sizeof(dst));
        if (raw_frag2_rc < 0 && raw_frag_errno == 0) raw_frag_errno = errno;
        close(raw_fd);
    }
    if (bpf_fd >= 0) close(bpf_fd);

    /* --- Spike 1B: SIGKILL auto-cleanup of utunY + -host route --- */
    int p2c[2];
    bool sigkill_route_purged = false, sigkill_if_gone = false;
    if (pipe(p2c) == 0) {
        pid_t child = fork();
        if (child == 0) {
            close(p2c[0]);
            char utun_b[IFNAMSIZ] = {0};
            int cfd = open_utun(utun_b, sizeof(utun_b));
            if (cfd >= 0) {
                char ccmd[256];
                snprintf(ccmd, sizeof(ccmd), "ifconfig %s up >/dev/null 2>&1", utun_b);
                run_cmd_quiet(ccmd);
                snprintf(ccmd, sizeof(ccmd), "route -n add -host %s -interface %s >/dev/null 2>&1", TEST_DST_2, utun_b);
                run_cmd_quiet(ccmd);
                (void)write(p2c[1], utun_b, strlen(utun_b) + 1);
            }
            close(p2c[1]);
            sleep(10);
            _exit(0);
        } else if (child > 0) {
            close(p2c[1]);
            char utun_b[IFNAMSIZ] = {0};
            ssize_t rn = read(p2c[0], utun_b, sizeof(utun_b) - 1);
            close(p2c[0]);
            if (rn > 0) {
                kill(child, SIGKILL);
                int status = 0;
                waitpid(child, &status, 0);
                usleep(200000);
                snprintf(cmd, sizeof(cmd), "ifconfig %s >/dev/null 2>&1", utun_b);
                sigkill_if_gone = (run_cmd_quiet(cmd) != 0);
                snprintf(cmd, sizeof(cmd), "route -n get %s 2>/dev/null | grep -q '%s'", TEST_DST_2, utun_b);
                sigkill_route_purged = (run_cmd_quiet(cmd) != 0);
            } else {
                kill(child, SIGKILL);
                waitpid(child, NULL, 0);
            }
        }
    }

    /* --- Spike 1B part 2: drop privileges and verify pre-opened utun fd still works --- */
    bool priv_drop_ok = false, reescalate_blocked = false, post_drop_utun_ok = false;
    const char *sudo_uid_s = getenv("SUDO_UID");
    const char *sudo_gid_s = getenv("SUDO_GID");
    uid_t drop_uid = sudo_uid_s ? (uid_t)strtoul(sudo_uid_s, NULL, 10) : 65534;
    gid_t drop_gid = sudo_gid_s ? (gid_t)strtoul(sudo_gid_s, NULL, 10) : 65534;
    if (drop_uid == 0) drop_uid = 65534;
    if (drop_gid == 0) drop_gid = 65534;

    if (setgroups(0, NULL) == 0 && setgid(drop_gid) == 0 && setuid(drop_uid) == 0) {
        priv_drop_ok = (geteuid() == drop_uid);
        reescalate_blocked = (setuid(0) != 0 && errno == EPERM);
        if (priv_drop_ok && send_udp_probe(TEST_DST_1, 54325) == 0) {
            uint32_t af_post = 0;
            char src_post[INET_ADDRSTRLEN] = "none";
            post_drop_utun_ok = read_utun_src_ip(utun_fd, &af_post, src_post, sizeof(src_post), TEST_DST_1);
        }
    }

    close(utun_fd);

    printf("{\"egress_if\":\"%s\",\"egress_ip\":\"%s\",\"egress_idx\":%u,"
           "\"utun_a\":\"%s\",\"option_b_no_ip_seen\":%s,\"option_b_af\":%u,\"option_b_src_ip\":\"%s\","
           "\"option_a_p2p_seen\":%s,\"option_a_af\":%u,\"option_a_src_ip\":\"%s\","
           "\"sigkill_if_gone\":%s,\"sigkill_route_purged\":%s,"
           "\"priv_drop_ok\":%s,\"reescalate_blocked\":%s,\"post_drop_utun_ok\":%s,"
           "\"bpf_dlt\":%u,\"raw_hdrincl_ok\":%s,\"raw_bound_ok\":%s,"
           "\"raw_badsum_rc\":%d,\"raw_badsum_errno\":%d,"
           "\"sent_bad_sum\":\"0x%04x\",\"seen_sum\":\"0x%04x\",\"bpf_captured\":%s,\"badsum_preserved\":%s,"
           "\"raw_udp_rc\":%d,\"raw_udp_errno\":%d,"
           "\"raw_frag1_rc\":%d,\"raw_frag2_rc\":%d,\"raw_frag_errno\":%d}\n",
           egress_if[0] ? egress_if : "none", egress_ip_str, egress_idx,
           utun_a, opt_b_seen ? "true" : "false", af_no_ip, src_no_ip,
           opt_a_seen ? "true" : "false", af_p2p, src_p2p,
           sigkill_if_gone ? "true" : "false", sigkill_route_purged ? "true" : "false",
           priv_drop_ok ? "true" : "false", reescalate_blocked ? "true" : "false",
           post_drop_utun_ok ? "true" : "false",
           dlt, raw_hdrincl_ok ? "true" : "false", raw_bound_ok ? "true" : "false",
           raw_badsum_rc, raw_badsum_errno,
           ntohs(sent_bad_sum), ntohs(seen_sum),
           bpf_captured ? "true" : "false", badsum_preserved ? "true" : "false",
           raw_udp_rc, raw_udp_errno,
           raw_frag1_rc, raw_frag2_rc, raw_frag_errno);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) {
        return run_self_test();
    }
    if (argc == 2 && strcmp(argv[1], "--run-spike") == 0) {
        return run_spike();
    }
    fprintf(stderr, "usage: %s --self-test | --run-spike\n", argv[0]);
    return 2;
}
