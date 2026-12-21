/* netroute_test (w23-r): routing with two cards. Needs a VM with eth0 (e1000, QEMU user
 * network 10.0.2.0/24) and usb0 (QEMU usb-net, a second user network 10.0.3.0/24), run as
 * root (sudo). Phases:
 *   pre   routes and DHCP defaults, `ip route add/get/del` via usb0, counters per card,
 *         SO_BINDTODEVICE / IP_UNICAST_IF / `ping -I` / `curl --interface`, getsockname's
 *         source, `ip neigh`, /proc/net/{dev,route,arp}, errors (bad gateway, non-root)
 *   down  eth0's cable is out (QMP set_link): the default route is usb0's, eth0's linkdown
 *   up    cable back: eth0's default again
 *   keep  (review 1) a via-only route, a replaced DHCP default, one of two equal-prefix
 *         routes deleted; then the runner restarts net-server (`service restart net-server`)
 *   kept  the same routes are back after the restart; cleaned up
 * Prints "PASS ..." / "FAIL ..." and "netroute <phase>: N passed, M failed"; exit 1 on a
 * failure.
 * Build: gcc -O1 -w -pthread tests/linux/netroute_test.c -o esp/bin/netroute.elf */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int passed, failed;

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    fflush(stdout);
    if (ok) passed++; else failed++;
}

/* Runs `cmd` (stderr too), its output in `out`; the exit status. */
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

/* Transmitted packets of `dev` in /proc/net/dev (-1: no such line). */
static long long txp(const char *dev) {
    FILE *f = fopen("/proc/net/dev", "r");
    if (!f) return -1;
    char l[512];
    long long r = -1;
    while (fgets(l, sizeof l, f)) {
        char name[32];
        unsigned long long v[16];
        char *c = strchr(l, ':');
        if (!c) continue;
        *c = 0;
        if (sscanf(l, " %31s", name) != 1 || strcmp(name, dev)) continue;
        if (sscanf(c + 1, "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]) == 10)
            r = (long long)v[9];
    }
    fclose(f);
    return r;
}

static struct sockaddr_in sin_of(const char *ip, int port) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

/* `n` UDP datagrams to ip:9 from a socket bound to `dev` (NULL: none; how: 0
 * SO_BINDTODEVICE, 1 IP_UNICAST_IF); 0 or -errno of the first failure. */
static int burst(const char *dev, int how, const char *ip, int n) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (dev && how == 0 && setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, dev, strlen(dev) + 1)) { int e = -errno; close(s); return e; }
    if (dev && how == 1) {
        unsigned idx = htonl(if_nametoindex(dev));
        if (setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, &idx, 4)) { int e = -errno; close(s); return e; }
    }
    struct sockaddr_in a = sin_of(ip, 9);
    for (int i = 0; i < n; i++)
        if (sendto(s, "hydra", 5, 0, (void *)&a, sizeof a) < 0) { int e = -errno; close(s); return e; }
    close(s);
    usleep(300000);
    return 0;
}

/* The source address a socket of `type` bound to `dev` (NULL: none) gets for ip:port. */
static void source_for(int type, const char *dev, const char *ip, int port, char *out) {
    strcpy(out, "?");
    int s = socket(AF_INET, type | (type == SOCK_STREAM ? SOCK_NONBLOCK : 0), 0);
    if (dev) setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, dev, strlen(dev) + 1);
    struct sockaddr_in a = sin_of(ip, port), me;
    socklen_t l = sizeof me;
    if (connect(s, (void *)&a, sizeof a) && errno != EINPROGRESS) { sprintf(out, "connect errno %d", errno); close(s); return; }
    if (!getsockname(s, (void *)&me, &l)) inet_ntop(AF_INET, &me.sin_addr, out, 32);
    usleep(300000);
    close(s);
}

static void pre(void) {
    char o[8192], src[64];
    check(txp("eth0") >= 0 && txp("usb0") >= 0, "/proc/net/dev lists eth0 and usb0");
    run("ip -4 route", o, sizeof o);
    check(strstr(o, "default via 10.0.2.2 dev eth0 proto dhcp src 10.0.2.15 metric 100") != 0, "eth0's DHCP default route, metric 100");
    check(strstr(o, "default via 10.0.3.2 dev usb0 proto dhcp src 10.0.3.15 metric 101") != 0, "usb0's DHCP default route, metric 101");
    check(strstr(o, "10.0.3.0/24 dev usb0 proto kernel scope link src 10.0.3.15") != 0, "usb0's subnet route");
    check(run("ip route add 1.0.0.1/32 via 10.0.3.2 dev usb0", o, sizeof o) == 0, "ip route add 1.0.0.1/32 via 10.0.3.2 dev usb0");
    run("ip route get 1.0.0.1", o, sizeof o);
    check(strstr(o, "1.0.0.1 via 10.0.3.2 dev usb0 src 10.0.3.15") != 0, "ip route get 1.0.0.1: via usb0");
    run("ip route get 8.8.8.8", o, sizeof o);
    check(strstr(o, "via 10.0.2.2 dev eth0 src 10.0.2.15") != 0, "ip route get 8.8.8.8: via eth0");
    run("ip route get fibmatch 1.0.0.1", o, sizeof o);
    check(strstr(o, "1.0.0.1 via 10.0.3.2 dev usb0") != 0, "ip route get fibmatch 1.0.0.1");
    check(run("ip route add 1.0.0.1/32 via 10.0.3.2 dev usb0", o, sizeof o) != 0 && strstr(o, "File exists"), "the same route again: File exists");

    long long u0 = txp("usb0"), e0 = txp("eth0");
    check(burst(NULL, 0, "1.0.0.1", 20) == 0, "20 datagrams to 1.0.0.1");
    long long du = txp("usb0") - u0, de = txp("eth0") - e0;
    printf("  usb0 +%lld eth0 +%lld\n", du, de);
    check(du >= 20 && de < 20, "they left by usb0 (its counter), not eth0");

    u0 = txp("usb0"); e0 = txp("eth0");
    check(burst("usb0", 0, "9.9.9.9", 20) == 0, "SO_BINDTODEVICE usb0: 20 datagrams to 9.9.9.9");
    du = txp("usb0") - u0; de = txp("eth0") - e0;
    printf("  usb0 +%lld eth0 +%lld\n", du, de);
    check(du >= 20 && de < 20, "SO_BINDTODEVICE usb0: they left by usb0");

    u0 = txp("usb0"); e0 = txp("eth0");
    check(burst("usb0", 1, "9.9.9.9", 20) == 0, "IP_UNICAST_IF usb0: 20 datagrams");
    du = txp("usb0") - u0; de = txp("eth0") - e0;
    printf("  usb0 +%lld eth0 +%lld\n", du, de);
    check(du >= 20 && de < 20, "IP_UNICAST_IF usb0: they left by usb0");

    e0 = txp("eth0"); u0 = txp("usb0");
    check(burst(NULL, 0, "9.9.9.9", 20) == 0, "unbound: 20 datagrams to 9.9.9.9");
    du = txp("usb0") - u0; de = txp("eth0") - e0;
    check(de >= 20 && du < 20, "unbound: they left by eth0 (the default route)");

    source_for(SOCK_DGRAM, "usb0", "9.9.9.9", 9, src);
    check(!strcmp(src, "10.0.3.15"), "UDP bound to usb0: getsockname after connect is 10.0.3.15");
    source_for(SOCK_DGRAM, NULL, "9.9.9.9", 9, src);
    check(!strcmp(src, "10.0.2.15"), "UDP unbound: getsockname after connect is 10.0.2.15");
    u0 = txp("usb0");
    source_for(SOCK_STREAM, "usb0", "10.0.3.2", 9, src);
    check(!strcmp(src, "10.0.3.15") && txp("usb0") > u0, "TCP bound to usb0: source 10.0.3.15, the SYN left by usb0");

    {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        char name[IFNAMSIZ] = {0};
        socklen_t l = sizeof name;
        int r1 = setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "nosuch0", 8);
        int e1 = errno;
        setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "usb0", 5);
        getsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, name, &l);
        check(r1 < 0 && e1 == ENODEV && !strcmp(name, "usb0") && l == 5, "SO_BINDTODEVICE: ENODEV for no such device; getsockopt gives the name");
        close(s);
    }

    u0 = txp("usb0");
    check(run("ping -I usb0 -c 2 -W 3 10.0.3.2", o, sizeof o) == 0, "ping -I usb0 10.0.3.2");
    check(txp("usb0") - u0 >= 2, "ping -I usb0: the echoes left by usb0");
    u0 = txp("usb0"); e0 = txp("eth0");
    run("ping -I usb0 -c 2 -W 2 9.9.9.9", o, sizeof o);
    check(txp("usb0") - u0 >= 2 && txp("eth0") - e0 < 2, "ping -I usb0 9.9.9.9: by usb0, not eth0");
    if (run("command -v curl", o, sizeof o) == 0) {
        u0 = txp("usb0");
        run("curl --interface usb0 -s -m 3 -o /dev/null http://10.0.3.2:9/", o, sizeof o);
        check(txp("usb0") > u0, "curl --interface usb0: by usb0");
    }

    run("ip neigh show dev usb0", o, sizeof o);
    check(strstr(o, "10.0.3.2 lladdr") != 0, "ip neigh show dev usb0: the gateway");
    run("ip neigh", o, sizeof o);
    check(strstr(o, "dev eth0") && strstr(o, "dev usb0"), "ip neigh: both cards' entries");

    check(run("ip route add 1.0.0.2/32 via 10.0.2.2 dev usb0", o, sizeof o) != 0, "a gateway outside usb0's subnet is refused");
    check(run("ip route add 1.0.0.3/32 via 10.0.3.2 dev usb0 metric 50 src 10.0.3.15", o, sizeof o) == 0, "ip route add ... metric 50 src 10.0.3.15");
    run("ip route show 1.0.0.3", o, sizeof o);
    /* (iproute2 does not print "proto boot") */
    check(strstr(o, "1.0.0.3 via 10.0.3.2 dev usb0 src 10.0.3.15 metric 50") != 0, "ip route shows it with metric and source");
    check(run("ip route replace 1.0.0.3/32 via 10.0.2.2 dev eth0 metric 50", o, sizeof o) == 0, "ip route replace to eth0");
    run("ip route get 1.0.0.3", o, sizeof o);
    check(strstr(o, "dev eth0") != 0, "the replaced route goes by eth0");
    check(run("ip route del 1.0.0.3/32", o, sizeof o) == 0, "ip route del 1.0.0.3/32");
    check(run("ip route add blackhole 10.99.0.0/16", o, sizeof o) == 0, "ip route add blackhole 10.99.0.0/16");
    check(run("ip route get 10.99.1.1", o, sizeof o) != 0, "ip route get into the blackhole fails");
    check(run("ip route add unreachable 10.98.0.0/16", o, sizeof o) == 0, "ip route add unreachable 10.98.0.0/16");
    {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in a = sin_of("10.98.0.1", 9);
        int r = sendto(s, "x", 1, 0, (void *)&a, sizeof a);
        check(r < 0 && errno == EHOSTUNREACH, "a datagram into the unreachable route: EHOSTUNREACH");
        close(s);
    }
    check(run("ip route del blackhole 10.99.0.0/16 && ip route del unreachable 10.98.0.0/16", o, sizeof o) == 0, "both deleted");
    check(run("setpriv --reuid=1000 --regid=1000 --clear-groups ip route add 1.0.0.4/32 dev usb0", o, sizeof o) != 0 && strstr(o, "Operation not permitted"), "a user without CAP_NET_ADMIN: Operation not permitted");

    run("cat /proc/net/route", o, sizeof o);
    check(strstr(o, "usb0\t01000001\t0203000A\t0007") != 0, "/proc/net/route: the host route via usb0");
    run("cat /proc/net/arp", o, sizeof o);
    check(strstr(o, "usb0") != 0, "/proc/net/arp: usb0's entries");
    run("ip -s link show usb0", o, sizeof o);
    check(strstr(o, "TX:") != 0, "ip -s link show usb0 (IFLA_STATS64)");
    check(run("ip -6 route", o, sizeof o) == 0, "ip -6 route answers");

    check(run("ip route del 1.0.0.1/32", o, sizeof o) == 0, "ip route del 1.0.0.1/32");
    run("ip route get 1.0.0.1", o, sizeof o);
    check(strstr(o, "dev eth0") != 0, "1.0.0.1 goes by eth0 again");
    check(run("ip route del 1.0.0.1/32", o, sizeof o) != 0 && strstr(o, "No such process"), "deleting it again: No such process");
}

static void down(void) {
    char o[8192];
    run("ip -4 route", o, sizeof o);
    check(strstr(o, "default via 10.0.2.2 dev eth0 proto dhcp src 10.0.2.15 metric 100 linkdown") != 0, "eth0's default route is linkdown");
    run("ip route get 8.8.8.8", o, sizeof o);
    check(strstr(o, "dev usb0") != 0, "cable out: 8.8.8.8 goes by usb0");
    long long u0 = txp("usb0");
    burst(NULL, 0, "9.9.9.9", 10);
    check(txp("usb0") - u0 >= 10, "cable out: datagrams leave by usb0");
}

static void up(void) {
    char o[8192];
    run("ip route get 8.8.8.8", o, sizeof o);
    check(strstr(o, "dev eth0") != 0, "cable in: 8.8.8.8 goes by eth0 again");
    run("ip -4 route", o, sizeof o);
    check(strstr(o, "linkdown") == 0, "no route is linkdown");
}

/* Review 1: routes that must come back as they were after a net-server restart. */
static void keep(void) {
    char o[8192];
    check(run("ip route add 1.0.0.9/32 via 10.0.3.2", o, sizeof o) == 0, "ip route add 1.0.0.9/32 via 10.0.3.2 (no dev)");
    check(run("ip route replace default via 10.0.3.2 dev usb0 metric 100", o, sizeof o) == 0, "ip route replace default ... dev usb0 metric 100");
    check(run("ip route add 10.77.0.0/16 via 10.0.2.2 metric 10 && ip route add 10.77.0.0/16 via 10.0.3.2 metric 20", o, sizeof o) == 0, "two routes of 10.77.0.0/16, metrics 10 and 20");
    check(run("ip route del 10.77.0.0/16", o, sizeof o) == 0, "ip route del 10.77.0.0/16 (the metric 10 one)");
    run("ip -4 route", o, sizeof o);
    check(strstr(o, "10.77.0.0/16 via 10.0.3.2 dev usb0") && !strstr(o, "metric 10 "), "the metric 20 one is left");
    /* review 2: a replace among two routes of one key replaces the first */
    check(run("ip route add 10.88.0.0/16 via 10.0.2.2 metric 5 && ip route prepend 10.88.0.0/16 via 10.0.3.2 metric 5 && ip route replace 10.88.0.0/16 via 10.0.2.3 metric 5", o, sizeof o) == 0, "add, prepend, replace of 10.88.0.0/16 metric 5");
    run("ip -4 route", o, sizeof o);
    check(strstr(o, "10.88.0.0/16 via 10.0.2.3 dev eth0 metric 5") && strstr(o, "10.88.0.0/16 via 10.0.2.2 dev eth0 metric 5") && !strstr(o, "10.88.0.0/16 via 10.0.3.2"), "the prepended one was replaced");
}

static void kept(void) {
    char o[8192];
    run("ip -4 route", o, sizeof o);
    check(strstr(o, "1.0.0.9 via 10.0.3.2 dev usb0") != 0, "after the restart: 1.0.0.9 via usb0");
    check(strstr(o, "default via 10.0.3.2 dev usb0 metric 100") != 0 && !strstr(o, "default via 10.0.2.2 dev eth0 proto dhcp src 10.0.2.15 metric 100"), "after the restart: the replaced default route stays replaced");
    check(strstr(o, "10.77.0.0/16 via 10.0.3.2 dev usb0 metric 20") != 0 && !strstr(o, "10.77.0.0/16 via 10.0.2.2"), "after the restart: only the metric 20 route of 10.77.0.0/16");
    check(strstr(o, "10.88.0.0/16 via 10.0.2.3 dev eth0 metric 5") && strstr(o, "10.88.0.0/16 via 10.0.2.2 dev eth0 metric 5") && !strstr(o, "10.88.0.0/16 via 10.0.3.2"), "after the restart: both routes of 10.88.0.0/16 as they were");
    run("ip route get 8.8.8.8", o, sizeof o);
    check(strstr(o, "dev usb0") != 0, "after the restart: 8.8.8.8 by usb0 (the replaced default)");
    check(run("ip route del 1.0.0.9/32 && ip route del 10.77.0.0/16 && ip route del 10.88.0.0/16 && ip route del 10.88.0.0/16 && ip route del default via 10.0.3.2 dev usb0 metric 100", o, sizeof o) == 0, "clean up");
    run("ip route get 8.8.8.8", o, sizeof o);
    check(strstr(o, "dev eth0") != 0, "the DHCP default route is back: eth0");
}

int main(int argc, char **argv) {
    const char *phase = argc > 1 ? argv[1] : "pre";
    setvbuf(stdout, 0, _IOLBF, 0);
    if (!strcmp(phase, "pre")) pre();
    else if (!strcmp(phase, "down")) down();
    else if (!strcmp(phase, "up")) up();
    else if (!strcmp(phase, "keep")) keep();
    else if (!strcmp(phase, "kept")) kept();
    printf("netroute %s: %d passed, %d failed\n", phase, passed, failed);
    return failed != 0;
}
