/* tun_test (w28-v): /dev/net/tun and the policy routing a VPN needs. Run as root (sudo) in
 * the Ubuntu chroot (iproute2):
 *   - TUNGETFEATURES; TUNSETIFF (tun%d, names, IFF_MULTI_QUEUE refused, EBUSY); TUNGETIFF
 *   - non-blocking read (EAGAIN), poll; a UDP packet the stack sends comes out of the fd;
 *     an ICMP echo written in is answered; a UDP packet written in reaches a socket
 *   - a blocking read in a thread is woken by a packet
 *   - wireguard-go's up/down probe: a 0-byte write is EINVAL up, EIO down
 *   - IFF_VNET_HDR: TUNSETOFFLOAD (TSO yes, USO no), the 10-byte header on reads; a TCP
 *     connection through the fd with a 4000-byte GSO write cut into segments
 *   - TUNSETPERSIST / TUNSETOWNER: the interface stays, its owner may attach, others not;
 *     a user cannot make one
 *   - tap: SIOCGIFHWADDR, ARP answered
 *   - ip link del while open: reads fail (EBADFD)
 *   - ip rule / numbered tables: wg-quick's full tunnel sends unmarked packets to the
 *     tunnel and SO_MARK'ed ones by the card
 *   - a tun made in a new network namespace is only there
 * Prints "PASS ..." / "FAIL ..." and "tun_test: N passed, M failed"; exit 1 on a failure.
 * Build: gcc -O1 -w -pthread tests/linux/tun_test.c -o esp/bin/tun_test.elf */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef TUN_F_USO4
#define TUN_F_USO4 0x20
#endif

static int passed, failed;

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    fflush(stdout);
    if (ok) passed++; else failed++;
}

static int run(const char *cmd, char *out, size_t n) {
    char full[1024];
    snprintf(full, sizeof full, "%s 2>&1", cmd);
    FILE *p = popen(full, "r");
    if (!p) return -1;
    size_t k = fread(out, 1, n - 1, p);
    out[k] = 0;
    int st = pclose(p);
    printf("$ %s -> %d\n%s", cmd, WIFEXITED(st) ? WEXITSTATUS(st) : -1, out);
    if (k && out[k - 1] != '\n') printf("\n");
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int sh(const char *cmd) {
    char o[4096];
    return run(cmd, o, sizeof o);
}

/* ---- checksums and packets ---- */
static uint32_t sum(uint32_t acc, const uint8_t *d, size_t n) {
    for (size_t i = 0; i + 1 < n; i += 2) acc += (d[i] << 8) | d[i + 1];
    if (n & 1) acc += d[n - 1] << 8;
    return acc;
}
static uint16_t fold(uint32_t a) {
    while (a >> 16) a = (a & 0xffff) + (a >> 16);
    return a;
}
static uint32_t pseudo(const uint8_t *src, const uint8_t *dst, int proto, size_t len) {
    uint32_t a = sum(0, src, 4);
    a = sum(a, dst, 4);
    return a + proto + len;
}
/* An IPv4 packet in `p` with `payload` (len n); its length. */
static size_t ip4(uint8_t *p, const uint8_t *src, const uint8_t *dst, int proto, const uint8_t *payload, size_t n) {
    memset(p, 0, 20);
    p[0] = 0x45;
    p[2] = (20 + n) >> 8;
    p[3] = (20 + n) & 0xff;
    p[5] = 1;
    p[6] = 0x40;
    p[8] = 64;
    p[9] = proto;
    memcpy(p + 12, src, 4);
    memcpy(p + 16, dst, 4);
    uint16_t c = ~fold(sum(0, p, 20));
    p[10] = c >> 8;
    p[11] = c & 0xff;
    memcpy(p + 20, payload, n);
    return 20 + n;
}
static size_t udp4(uint8_t *p, const uint8_t *src, const uint8_t *dst, int sport, int dport, const char *data) {
    uint8_t u[1600];
    size_t n = strlen(data);
    u[0] = sport >> 8; u[1] = sport; u[2] = dport >> 8; u[3] = dport;
    u[4] = (8 + n) >> 8; u[5] = 8 + n; u[6] = u[7] = 0;
    memcpy(u + 8, data, n);
    uint16_t c = ~fold(sum(pseudo(src, dst, 17, 8 + n), u, 8 + n));
    u[6] = c >> 8; u[7] = c;
    return ip4(p, src, dst, 17, u, 8 + n);
}
/* A TCP segment (no options) from src:sport to dst:dport; its length. */
static size_t tcp4(uint8_t *p, const uint8_t *src, const uint8_t *dst, int sport, int dport, uint32_t seq, uint32_t ack, int flags, const uint8_t *data, size_t n, int csum) {
    uint8_t t[70000];
    memset(t, 0, 20);
    t[0] = sport >> 8; t[1] = sport; t[2] = dport >> 8; t[3] = dport;
    t[4] = seq >> 24; t[5] = seq >> 16; t[6] = seq >> 8; t[7] = seq;
    t[8] = ack >> 24; t[9] = ack >> 16; t[10] = ack >> 8; t[11] = ack;
    t[12] = 5 << 4;
    t[13] = flags;
    t[14] = 0xff; t[15] = 0xff;
    memcpy(t + 20, data, n);
    uint16_t c = csum ? ~fold(sum(pseudo(src, dst, 6, 20 + n), t, 20 + n)) : fold(pseudo(src, dst, 6, 20 + n));
    t[16] = c >> 8; t[17] = c;
    return ip4(p, src, dst, 6, t, 20 + n);
}

static const uint8_t ME[4] = {10, 201, 0, 1}, PEER[4] = {10, 201, 0, 2};

static int tun_open(const char *name, int flags, char *got) {
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct ifreq r;
    memset(&r, 0, sizeof r);
    strncpy(r.ifr_name, name, IFNAMSIZ - 1);
    r.ifr_flags = flags;
    if (ioctl(fd, TUNSETIFF, &r) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (got) strcpy(got, r.ifr_name);
    return fd;
}

static void set_nonblock(int fd, int on) {
    int f = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, on ? f | O_NONBLOCK : f & ~O_NONBLOCK);
}

/* Reads packets from `fd` (non-blocking, up to `ms`) until one with IP protocol `proto` (and
 * destination port `port` for UDP/TCP, 0 any) comes; its length (0: none). `off`: bytes
 * before the IP header. */
static ssize_t read_for(int fd, uint8_t *buf, size_t cap, int proto, int port, int off, int ms) {
    for (int waited = 0; waited <= ms; waited += 10) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 10) <= 0) continue;
        ssize_t n = read(fd, buf, cap);
        if (n <= 0) continue;
        uint8_t *ip = buf + off;
        if (n < off + 20 || (ip[0] >> 4) != 4 || ip[9] != proto) continue;
        int ihl = (ip[0] & 15) * 4;
        if (port && ((ip[ihl + 2] << 8) | ip[ihl + 3]) != port) continue;
        return n;
    }
    return 0;
}

static int g_fd;
static ssize_t g_read;
static void *reader(void *a) {
    uint8_t b[2048];
    g_read = read(g_fd, b, sizeof b);
    return 0;
}

static void basics(void) {
    char name[IFNAMSIZ];
    int fd = open("/dev/net/tun", O_RDWR);
    check(fd >= 0, "open /dev/net/tun");
    unsigned feat = 0;
    check(fd >= 0 && ioctl(fd, TUNGETFEATURES, &feat) == 0 && (feat & (IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_VNET_HDR)) == (IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_VNET_HDR), "TUNGETFEATURES: TUN, TAP, NO_PI, VNET_HDR");
    struct ifreq r;
    memset(&r, 0, sizeof r);
    r.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE;
    check(ioctl(fd, TUNSETIFF, &r) < 0 && errno == EINVAL, "IFF_MULTI_QUEUE: EINVAL");
    close(fd);
    struct stat;
    fd = tun_open("ttun%d", IFF_TUN | IFF_NO_PI, name);
    check(fd >= 0 && !strncmp(name, "ttun", 4), "TUNSETIFF ttun%d");
    printf("  name %s\n", name);
    memset(&r, 0, sizeof r);
    check(ioctl(fd, TUNGETIFF, &r) == 0 && !strcmp(r.ifr_name, name) && (r.ifr_flags & (IFF_TUN | IFF_NO_PI)) == (IFF_TUN | IFF_NO_PI), "TUNGETIFF");
    check(tun_open(name, IFF_TUN | IFF_NO_PI, 0) == -EBUSY, "a second attach: EBUSY");
    char cmd[256], o[4096];
    snprintf(cmd, sizeof cmd, "ip link show %s", name);
    run(cmd, o, sizeof o);
    check(strstr(o, "POINTOPOINT") && strstr(o, "link/none"), "ip link: POINTOPOINT, link/none");
    snprintf(cmd, sizeof cmd, "ip -d link show %s", name);
    run(cmd, o, sizeof o);
    check(strstr(o, "tun") != 0, "ip -d link: tun");
    /* wireguard-go's probe while down: EIO */
    errno = 0;
    check(write(fd, "", 0) < 0 && errno == EIO, "0-byte write while down: EIO");
    snprintf(cmd, sizeof cmd, "ip addr add 10.201.0.1/24 dev %s && ip link set %s mtu 1400 up", name, name);
    check(sh(cmd) == 0, "ip addr add, mtu, up");
    errno = 0;
    check(write(fd, "", 0) < 0 && errno == EINVAL, "0-byte write while up: EINVAL");
    snprintf(cmd, sizeof cmd, "ip link show %s", name);
    run(cmd, o, sizeof o);
    check(strstr(o, "mtu 1400") && strstr(o, "LOWER_UP"), "up, mtu 1400, LOWER_UP");
    snprintf(cmd, sizeof cmd, "ip route get 10.201.0.2");
    run(cmd, o, sizeof o);
    check(strstr(o, name) != 0, "ip route get 10.201.0.2: by the tun");

    /* nothing waits */
    set_nonblock(fd, 1);
    uint8_t buf[70000];
    errno = 0;
    check(read(fd, buf, sizeof buf) < 0 && errno == EAGAIN, "non-blocking read: EAGAIN");
    struct pollfd p = {fd, POLLIN | POLLOUT, 0};
    check(poll(&p, 1, 0) == 1 && (p.revents & POLLOUT) && !(p.revents & POLLIN), "poll: writable, not readable");

    /* a UDP packet the stack sends comes out */
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {AF_INET, htons(9999)};
    memcpy(&to.sin_addr, PEER, 4);
    sendto(u, "through the tun", 15, 0, (void *)&to, sizeof to);
    ssize_t n = read_for(fd, buf, sizeof buf, 17, 9999, 0, 2000);
    check(n == 20 + 8 + 15 && !memcmp(buf + 28, "through the tun", 15) && !memcmp(buf + 12, ME, 4) && !memcmp(buf + 16, PEER, 4), "a UDP packet sent to 10.201.0.2 is read from the fd");
    /* an echo request written in is answered */
    uint8_t icmp[16] = {8, 0, 0, 0, 0x12, 0x34, 0, 1, 'p', 'i', 'n', 'g', '!', '!', '!', '!'};
    uint16_t c = ~fold(sum(0, icmp, 16));
    icmp[2] = c >> 8; icmp[3] = c;
    uint8_t pk[2048];
    size_t pl = ip4(pk, PEER, ME, 1, icmp, 16);
    check(write(fd, pk, pl) == (ssize_t)pl, "write an echo request");
    n = read_for(fd, buf, sizeof buf, 1, 0, 0, 2000);
    check(n == 36 && buf[20] == 0 && !memcmp(buf + 28, "ping!!!!", 8) && !memcmp(buf + 16, PEER, 4), "the echo reply is read");
    /* a UDP packet written in reaches a socket */
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in me = {AF_INET, htons(7777)};
    memcpy(&me.sin_addr, ME, 4);
    bind(s, (void *)&me, sizeof me);
    pl = udp4(pk, PEER, ME, 5555, 7777, "hello in");
    write(fd, pk, pl);
    char rb[64] = {0};
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    struct timeval tv = {2, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    n = recvfrom(s, rb, sizeof rb, 0, (void *)&from, &fl);
    check(n == 8 && !strcmp(rb, "hello in") && ntohs(from.sin_port) == 5555 && !memcmp(&from.sin_addr, PEER, 4), "a UDP packet written in reaches a socket");
    /* a bad packet: EINVAL? (Linux takes it and drops it: the write succeeds) */
    pk[10] ^= 0xff;
    check(write(fd, pk, pl) == (ssize_t)pl, "a packet with a bad checksum is taken (and dropped)");
    /* blocking read in a thread, woken by a packet */
    set_nonblock(fd, 0);
    g_fd = fd;
    g_read = -2;
    pthread_t th;
    pthread_create(&th, 0, reader, 0);
    usleep(300000);
    check(g_read == -2, "a blocking read waits");
    sendto(u, "wake", 4, 0, (void *)&to, sizeof to);
    for (int i = 0; i < 200 && g_read == -2; i++) usleep(10000);
    check(g_read == 32, "the blocking read is woken by a packet");
    pthread_join(th, 0);
    /* PI header (no IFF_NO_PI) */
    int fd2 = tun_open("ttpi0", IFF_TUN, 0);
    check(fd2 >= 0 && sh("ip addr add 10.202.0.1/24 dev ttpi0 && ip link set ttpi0 up") == 0, "a tun with packet information");
    struct sockaddr_in to2 = {AF_INET, htons(9998)};
    to2.sin_addr.s_addr = inet_addr("10.202.0.2");
    sendto(u, "pi", 2, 0, (void *)&to2, sizeof to2);
    set_nonblock(fd2, 1);
    n = read_for(fd2, buf, sizeof buf, 17, 9998, 4, 2000);
    check(n == 4 + 30 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0x08 && buf[3] == 0, "its reads start with flags 0, protocol 0x0800");
    close(fd2);
    run("ip link show ttpi0", o, sizeof o);
    check(strstr(o, "ttpi0:") == 0, "closed: the interface is gone");
    /* ip link del while open: EBADFD */
    snprintf(cmd, sizeof cmd, "ip link del %s", name);
    check(sh(cmd) == 0, "ip link del of an open tun");
    errno = 0;
    n = read(fd, buf, sizeof buf);
    check(n < 0 && errno == EBADFD, "then reads fail: EBADFD");
    p.fd = fd;
    p.events = POLLIN;
    check(poll(&p, 1, 0) == 1 && (p.revents & POLLERR), "and poll says POLLERR");
    close(fd);
    close(u);
    close(s);
}

static void vnet_and_tcp(void) {
    char name[IFNAMSIZ];
    int fd = tun_open("tvh0", IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, name);
    check(fd >= 0, "TUNSETIFF IFF_VNET_HDR");
    int hs = 0;
    check(ioctl(fd, TUNGETVNETHDRSZ, &hs) == 0 && hs == 10, "TUNGETVNETHDRSZ 10");
    check(ioctl(fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6) == 0, "TUNSETOFFLOAD CSUM|TSO4|TSO6");
    errno = 0;
    check(ioctl(fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4) < 0 && errno == EINVAL, "TUNSETOFFLOAD with USO4: EINVAL");
    ioctl(fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6);
    sh("ip addr add 10.203.0.1/24 dev tvh0 && ip link set tvh0 up");
    set_nonblock(fd, 1);
    const uint8_t me[4] = {10, 203, 0, 1}, peer[4] = {10, 203, 0, 2};
    int l = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {AF_INET, htons(8080)};
    memcpy(&a.sin_addr, me, 4);
    check(bind(l, (void *)&a, sizeof a) == 0 && listen(l, 4) == 0, "listen on 10.203.0.1:8080");
    static uint8_t buf[70000], pk[70000];
    /* SYN in (with a zero virtio header) */
    memset(pk, 0, 10);
    size_t pl = tcp4(pk + 10, peer, me, 40000, 8080, 1000, 0, 0x02, 0, 0, 1);
    check(write(fd, pk, 10 + pl) == (ssize_t)(10 + pl), "write a SYN");
    ssize_t n = read_for(fd, buf, sizeof buf, 6, 40000, 10, 2000);
    int ok = n >= 10 + 40 && (buf[10 + 33] & 0x12) == 0x12;
    check(ok, "the SYN-ACK is read (after a 10-byte virtio header)");
    check(n > 0 && buf[0] == 0 && buf[1] == 0, "the header says no offload");
    if (!ok) { close(l); close(fd); return; }
    uint32_t sseq = (buf[10 + 24] << 24) | (buf[10 + 25] << 16) | (buf[10 + 26] << 8) | buf[10 + 27];
    pl = tcp4(pk + 10, peer, me, 40000, 8080, 1001, sseq + 1, 0x10, 0, 0, 1);
    write(fd, pk, 10 + pl);
    int c = accept(l, 0, 0);
    check(c >= 0, "accepted");
    /* one GSO write of 4000 bytes, segment size 1300, partial checksum */
    static uint8_t data[4000];
    for (int i = 0; i < 4000; i++) data[i] = i * 7;
    pl = tcp4(pk + 10, peer, me, 40000, 8080, 1001, sseq + 1, 0x18, data, 4000, 0);
    uint8_t vh[10] = {1 /* NEEDS_CSUM */, 1 /* GSO_TCPV4 */, 40, 0, 1300 & 0xff, 1300 >> 8, 20, 0, 16, 0};
    memcpy(pk, vh, 10);
    check(write(fd, pk, 10 + pl) == (ssize_t)(10 + pl), "a 4000-byte GSO write");
    static uint8_t got[4000];
    size_t have = 0;
    struct timeval tv = {3, 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while (have < 4000) {
        ssize_t k = recv(c, got + have, 4000 - have, 0);
        if (k <= 0) break;
        have += k;
    }
    check(have == 4000 && !memcmp(got, data, 4000), "all 4000 bytes reach the accepted socket in order");
    /* and the ACKs come out */
    n = read_for(fd, buf, sizeof buf, 6, 40000, 10, 1000);
    check(n > 0, "the stack's ACK is read");
    close(c);
    close(l);
    close(fd);
}

static void persist_and_users(void) {
    char o[4096];
    int fd = tun_open("tper0", IFF_TUN | IFF_NO_PI, 0);
    check(fd >= 0 && ioctl(fd, TUNSETOWNER, 65534) == 0 && ioctl(fd, TUNSETPERSIST, 1) == 0, "TUNSETOWNER nobody, TUNSETPERSIST 1");
    close(fd);
    run("ip link show tper0", o, sizeof o);
    check(strstr(o, "tper0:") != 0, "closed: the persistent interface stays");
    pid_t pid = fork();
    if (pid == 0) {
        if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(9);
        int a = tun_open("tper0", IFF_TUN | IFF_NO_PI, 0);
        int b = tun_open("tusr0", IFF_TUN | IFF_NO_PI, 0);
        _exit((a >= 0 ? 0 : 1) | (b == -EPERM ? 0 : 2));
    }
    int st = 0;
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && !(WEXITSTATUS(st) & 1), "its owner (nobody) may attach");
    check(WIFEXITED(st) && !(WEXITSTATUS(st) & 2) && WEXITSTATUS(st) != 9, "nobody cannot make a new one: EPERM");
    pid = fork();
    if (pid == 0) {
        if (setresgid(1, 1, 1) || setresuid(1, 1, 1)) _exit(9);
        _exit(tun_open("tper0", IFF_TUN | IFF_NO_PI, 0) == -EPERM ? 0 : 1);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "another user may not attach: EPERM");
    fd = tun_open("tper0", IFF_TUN | IFF_NO_PI, 0);
    check(fd >= 0 && ioctl(fd, TUNSETPERSIST, 0) == 0, "root attaches, TUNSETPERSIST 0");
    close(fd);
    run("ip link show tper0", o, sizeof o);
    check(strstr(o, "tper0:") == 0, "then closed: gone");
    /* ip tuntap (TUNSETPERSIST through iproute2) */
    check(sh("ip tuntap add dev ttap9 mode tap") == 0, "ip tuntap add mode tap");
    run("ip -d link show ttap9", o, sizeof o);
    check(strstr(o, "link/ether") != 0, "the tap has an Ethernet address");
    check(sh("ip link del ttap9") == 0, "ip link del ttap9");
}

static void tap(void) {
    char name[IFNAMSIZ];
    int fd = tun_open("ttap0", IFF_TAP | IFF_NO_PI, name);
    check(fd >= 0, "TUNSETIFF IFF_TAP");
    struct ifreq r;
    memset(&r, 0, sizeof r);
    check(ioctl(fd, SIOCGIFHWADDR, &r) == 0 && r.ifr_hwaddr.sa_family == ARPHRD_ETHER, "SIOCGIFHWADDR: Ethernet");
    uint8_t mac[6];
    memcpy(mac, r.ifr_hwaddr.sa_data, 6);
    sh("ip addr add 10.204.0.1/24 dev ttap0 && ip link set ttap0 up");
    set_nonblock(fd, 1);
    uint8_t f[64] = {0}, buf[2048];
    uint8_t pm[6] = {0x52, 0x54, 0, 9, 9, 9};
    memset(f, 0xff, 6);
    memcpy(f + 6, pm, 6);
    f[12] = 8; f[13] = 6;
    uint8_t arp[28] = {0, 1, 8, 0, 6, 4, 0, 1};
    memcpy(arp + 8, pm, 6);
    arp[14] = 10; arp[15] = 204; arp[16] = 0; arp[17] = 2;
    arp[24] = 10; arp[25] = 204; arp[26] = 0; arp[27] = 1;
    memcpy(f + 14, arp, 28);
    write(fd, f, 42);
    ssize_t n = 0;
    for (int i = 0; i < 200; i++) {
        n = read(fd, buf, sizeof buf);
        if (n >= 42 && buf[12] == 8 && buf[13] == 6) break;
        usleep(10000);
    }
    check(n >= 42 && buf[21] == 2 && !memcmp(buf, pm, 6) && !memcmp(buf + 22, mac, 6), "an ARP request for 10.204.0.1 is answered with the tap's MAC");
    close(fd);
    int t = tun_open("ttunh", IFF_TUN | IFF_NO_PI, 0);
    memset(&r, 0, sizeof r);
    check(t >= 0 && ioctl(t, SIOCGIFHWADDR, &r) == 0 && r.ifr_hwaddr.sa_family == ARPHRD_NONE, "SIOCGIFHWADDR on a tun: ARPHRD_NONE");
    close(t);
}

static void policy(void) {
    char o[8192];
    int fd = tun_open("twg0", IFF_TUN | IFF_NO_PI, 0);
    check(fd >= 0 && sh("ip -4 address add 10.205.0.2/32 dev twg0 && ip link set mtu 1420 up dev twg0") == 0, "twg0 up");
    /* wg-quick's full tunnel (fwmark 51820, table 51820) */
    check(sh("ip -4 route add 0.0.0.0/0 dev twg0 table 51820") == 0, "ip route add default dev twg0 table 51820");
    run("ip -4 route show table 51820", o, sizeof o);
    check(strstr(o, "default dev twg0") != 0, "ip route show table 51820");
    run("ip -4 route show table main", o, sizeof o);
    check(strstr(o, "default dev twg0") == 0, "its default route is not in the main table");
    check(sh("ip -4 rule add not fwmark 51820 table 51820 && ip -4 rule add table main suppress_prefixlength 0") == 0, "ip rule add (wg-quick's two rules)");
    run("ip -4 rule show", o, sizeof o);
    check(strstr(o, "not from all fwmark 0xca6c lookup 51820") && strstr(o, "lookup main suppress_prefixlength 0") && strstr(o, "32766:\tfrom all lookup main"), "ip rule show");
    run("ip -6 rule show", o, sizeof o);
    check(sh("ip -6 rule add not fwmark 51820 table 51820") == 0, "an IPv6 rule is taken (and dropped)");
    run("ip route get 198.51.100.7", o, sizeof o);
    check(strstr(o, "dev twg0") != 0, "ip route get 198.51.100.7: twg0");
    run("ip route get 198.51.100.7 mark 51820", o, sizeof o);
    check(strstr(o, "twg0") == 0, "ip route get ... mark 51820: not twg0");
    set_nonblock(fd, 1);
    uint8_t buf[2048];
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {AF_INET, htons(9997)};
    to.sin_addr.s_addr = inet_addr("198.51.100.7");
    sendto(u, "full", 4, 0, (void *)&to, sizeof to);
    ssize_t n = read_for(fd, buf, sizeof buf, 17, 9997, 0, 2000);
    check(n == 32 && buf[12] == 10 && buf[13] == 205, "an unmarked packet to the internet goes into the tunnel, from 10.205.0.2");
    int m = socket(AF_INET, SOCK_DGRAM, 0);
    int mark = 51820;
    check(setsockopt(m, SOL_SOCKET, SO_MARK, &mark, sizeof mark) == 0, "SO_MARK 51820");
    to.sin_port = htons(9996);
    sendto(m, "card", 4, 0, (void *)&to, sizeof to);
    n = read_for(fd, buf, sizeof buf, 17, 9996, 0, 1000);
    check(n == 0, "the marked packet does not (it leaves by the card)");
    /* the LAN (the main table's /24) is not tunnelled */
    to.sin_addr.s_addr = inet_addr("10.0.2.2");
    to.sin_port = htons(9995);
    sendto(u, "lan", 3, 0, (void *)&to, sizeof to);
    n = read_for(fd, buf, sizeof buf, 17, 9995, 0, 1000);
    check(n == 0, "suppress_prefixlength 0: the LAN's route is kept");
    check(sh("ip -4 rule delete table 51820 && ip -4 rule delete table main suppress_prefixlength 0") == 0, "ip rule delete (wg-quick's teardown)");
    run("ip -4 rule show", o, sizeof o);
    check(strstr(o, "51820") == 0 && strstr(o, "suppress") == 0, "rules back to the defaults");
    /* OpenVPN's def1 */
    check(sh("ip route add 0.0.0.0/1 dev twg0 && ip route add 128.0.0.0/1 dev twg0") == 0, "def1 routes 0/1 and 128/1");
    run("ip route get 198.51.100.7", o, sizeof o);
    check(strstr(o, "dev twg0") != 0, "def1: the internet through the tun");
    run("ip route get 10.0.2.2", o, sizeof o);
    check(strstr(o, "dev eth0") != 0, "def1: the card's subnet by the card");
    sh("ip route del 0.0.0.0/1 dev twg0; ip route del 128.0.0.0/1 dev twg0");
    close(fd);
    run("ip -4 route show table 51820", o, sizeof o);
    check(strstr(o, "twg0") == 0, "closed: its routes went with it");
    close(u);
    close(m);
}

static void netns(void) {
    pid_t pid = fork();
    if (pid == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(10);
        int fd = tun_open("tns0", IFF_TUN | IFF_NO_PI, 0);
        if (fd < 0) _exit(11);
        if (if_nametoindex("tns0") == 0) _exit(12);
        if (system("ip addr add 10.206.0.1/24 dev tns0 && ip link set lo up && ip link set tns0 up") != 0) _exit(13);
        set_nonblock(fd, 1);
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in to = {AF_INET, htons(9994)};
        to.sin_addr.s_addr = inet_addr("10.206.0.2");
        sendto(u, "ns", 2, 0, (void *)&to, sizeof to);
        uint8_t buf[2048];
        if (read_for(fd, buf, sizeof buf, 17, 9994, 0, 2000) != 30) _exit(14);
        /* tell the parent, wait for it to look */
        printf("  child: tns0 works in its namespace\n");
        fflush(stdout);
        sleep(2);
        _exit(0);
    }
    usleep(1000000);
    check(if_nametoindex("tns0") == 0, "a tun of another namespace is not in the first one");
    int st = 0;
    waitpid(pid, &st, 0);
    char what[160];
    snprintf(what, sizeof what, "a tun made, addressed and used in a new network namespace (child exit %d: 0 ok, 10 unshare, 11 open, 12 if_nametoindex, 13 ip, 14 no packet)", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, what);
}

/* Review 1: a VPN peer cannot reach the loopback (K3); a crafted GSO write by an
 * unprivileged user's namespace does not take lx-net down (K1). */
static void hardening(void) {
    const uint8_t me[4] = {10, 207, 0, 1}, peer[4] = {10, 207, 0, 2}, lo[4] = {127, 0, 0, 1};
    int fd = tun_open("thard0", IFF_TUN | IFF_NO_PI, 0);
    check(fd >= 0 && sh("ip addr add 10.207.0.1/24 dev thard0 && ip link set thard0 up") == 0, "thard0 up");
    set_nonblock(fd, 1);
    int one = 1;
    int l1 = socket(AF_INET, SOCK_STREAM, 0), l2 = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(l1, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(l2, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a1 = {AF_INET, htons(8099)}, a2 = {AF_INET, htons(8098)};
    a1.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(l1, (void *)&a1, sizeof a1);
    bind(l2, (void *)&a2, sizeof a2);
    listen(l1, 4);
    listen(l2, 4);
    static uint8_t buf[70000], pk[2048];
    size_t pl = tcp4(pk, peer, lo, 41000, 8099, 5000, 0, 0x02, 0, 0, 1);
    write(fd, pk, pl);
    check(read_for(fd, buf, sizeof buf, 6, 41000, 0, 1000) == 0, "K3: a SYN from the tunnel to 127.0.0.1:8099 gets no answer");
    pl = tcp4(pk, lo, me, 41001, 8098, 5000, 0, 0x02, 0, 0, 1);
    write(fd, pk, pl);
    check(read_for(fd, buf, sizeof buf, 6, 41001, 0, 1000) == 0, "K3: a SYN from the tunnel with source 127.0.0.1 is dropped");
    pl = tcp4(pk, peer, me, 41002, 8098, 5000, 0, 0x02, 0, 0, 1);
    write(fd, pk, pl);
    check(read_for(fd, buf, sizeof buf, 6, 41002, 0, 2000) > 0, "K3: the same SYN to the tunnel's own address is answered");
    close(l1);
    close(l2);
    close(fd);
    /* K1 */
    pid_t pid = fork();
    if (pid == 0) {
        if (setgid(65534) || setuid(65534)) _exit(10);
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) _exit(11);
        /* as unshare -Urn: root in the new user namespace is the caller */
        static const char *maps[3][2] = {{"/proc/self/setgroups", "deny"}, {"/proc/self/uid_map", "0 65534 1"}, {"/proc/self/gid_map", "0 65534 1"}};
        for (int i = 0; i < 3; i++) {
            int m = open(maps[i][0], O_WRONLY);
            if (m < 0 || write(m, maps[i][1], strlen(maps[i][1])) < 0) printf("  child: %s: %s\n", maps[i][0], strerror(errno));
            if (m >= 0) close(m);
        }
        int t = tun_open("tk1", IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 0);
        if (t < 0) { printf("  child: tun_open: %s\n", strerror(-t)); fflush(stdout); _exit(12); }
        ioctl(t, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4);
        /* up by SIOCSIFFLAGS (no exec: the capabilities of this process are what counts) */
        int sk = socket(AF_INET, SOCK_DGRAM, 0);
        struct ifreq ur;
        memset(&ur, 0, sizeof ur);
        strcpy(ur.ifr_name, "tk1");
        ur.ifr_flags = IFF_UP;
        if (sk < 0 || ioctl(sk, SIOCSIFFLAGS, &ur) != 0) { printf("  child: SIOCSIFFLAGS: %s\n", strerror(errno)); fflush(stdout); _exit(13); }
        close(sk);
        if (system("grep CapEff /proc/self/status; ip link set tk1 up && echo '  child: ip link set up (after exec): ok'") != 0) printf("  child: note: ip link set up after exec refused\n");
        static uint8_t g[66000];
        memset(g, 0, sizeof g);
        g[0] = 1;  /* NEEDS_CSUM */
        g[1] = 1;  /* GSO TCPV4 */
        g[4] = 1; g[5] = 0;  /* gso_size 1: the second half 1 byte past the headers */
        uint8_t *ip = g + 10;
        ip[0] = 0x45; ip[9] = 6;
        ip[2] = 0xff; ip[3] = 0xff;
        ip[12] = 10; ip[15] = 1; ip[16] = 10; ip[19] = 2;
        ip[20 + 12] = 0;  /* TCP data offset 0 */
        ssize_t w = write(t, g, 61441);  /* one past the window to net-server */
        printf("  child: the crafted write -> %zd (%s)\n", w, w < 0 ? strerror(errno) : "taken");
        /* review 2, V2: root of a user namespace is not root of the host's Bluetooth */
        int hs = socket(31 /* AF_BLUETOOTH */, SOCK_RAW | SOCK_CLOEXEC, 1 /* BTPROTO_HCI */);
        int v2 = 0;
        if (hs < 0) {
            printf("  child: V2: no Bluetooth socket (%s)\n", strerror(errno));
            v2 = errno == EPERM ? 0 : 21;
        } else {
            int r = ioctl(hs, 0x400448ca /* HCIDEVDOWN */, 0);
            printf("  child: V2: HCIDEVDOWN -> %d (%s)\n", r, r < 0 ? strerror(errno) : "done");
            v2 = (r < 0 && errno == EPERM) ? 0 : 20;
            close(hs);
        }
        fflush(stdout);
        _exit(v2);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    printf("  child exit %d (0 ok, 10 setuid, 11 unshare, 12 open, 13 ip)\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    usleep(300000);
    int f = open("/dev/net/tun", O_RDWR);
    unsigned feat = 0;
    int ce = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    check((ce == 0 || ce == 20 || ce == 21) && f >= 0 && ioctl(f, TUNGETFEATURES, &feat) == 0, "K1: after a crafted GSO write (TCP data offset 0) from a user's namespace, lx-net still answers");
    if (ce == 21) printf("  note: V2 not checked (no Bluetooth sockets here)\n");
    else check(ce == 0, "V2: HCIDEVDOWN from root of a user namespace: EPERM");
    if (f >= 0) close(f);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (geteuid() != 0) {
        printf("tun_test: run as root\n");
        return 2;
    }
    basics();
    vnet_and_tcp();
    persist_and_users();
    tap();
    policy();
    netns();
    hardening();
    printf("tun_test: %d passed, %d failed\n", passed, failed);
    return failed != 0;
}
