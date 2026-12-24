// w27-m: multicast sockets as Linux has them: the multicast socket options' defaults,
// values and error numbers (IP_ADD_MEMBERSHIP / IP_DROP_MEMBERSHIP with ip_mreq and
// ip_mreqn, MCAST_JOIN_GROUP, IP_MULTICAST_IF/TTL/LOOP/ALL, IPV6_JOIN_GROUP/LEAVE_GROUP,
// IPV6_MULTICAST_IF/HOPS/LOOP/ALL), port sharing on 5353 as avahi-daemon and other mDNS
// programs use it (SO_REUSEADDR, SO_REUSEPORT, IPv4 + IPv6-only sockets on one port),
// multicast loopback to every joined socket (IP_PKTINFO, IP_TTL / IPV6_PKTINFO,
// IPV6_HOPLIMIT control messages, the sender's link-local source), IP_MULTICAST_ALL,
// broadcast (SO_BROADCAST), SIOCGIFTXQLEN.
//
// Each case prints one line "ok   NAME: RESULT" or "FAIL NAME: RESULT (Linux: EXPECTED)".
// The expected results are a run of this program under Linux (WSL2, as root; the network
// card: the first one up with IPv4, multicast and an IPv6 link-local address);
// `./mcast -p` prints the results only (no expectations), for comparing a new kernel.
// Port 5353 is used when it is free (no mDNS daemon running), else 5399 (the results are
// the same; the line "port" says which).
// Build: gcc -O1 -w -o mcast mcast_test.c
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int fails, cases, probe;

static const char *expect[][2] = {
#include "mcast_expect.h"
    {NULL, NULL}};

static const char *expected(const char *name) {
    for (int i = 0; expect[i][0]; i++)
        if (!strcmp(expect[i][0], name)) return expect[i][1];
    return NULL;
}

static void res(const char *name, const char *fmt, ...) {
    char got[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(got, sizeof got, fmt, ap);
    va_end(ap);
    cases++;
    if (probe) {
        printf("    {\"%s\", \"%s\"},\n", name, got);
        return;
    }
    const char *e = expected(name);
    int ok = e && !strcmp(e, got);
    if (!ok) fails++;
    if (ok)
        printf("ok   %s: %s\n", name, got);
    else
        printf("FAIL %s: %s (Linux: %s)\n", name, got, e ? e : "?");
}

static char rvbuf[16][64];
static int rvi;
static const char *en(int e) {
    char *b = rvbuf[rvi++ % 16];
    switch (e) {
    case EINVAL: return "EINVAL";
    case EADDRINUSE: return "EADDRINUSE";
    case EADDRNOTAVAIL: return "EADDRNOTAVAIL";
    case ENOBUFS: return "ENOBUFS";
    case EPROTO: return "EPROTO";
    case ENOPROTOOPT: return "ENOPROTOOPT";
    case ENODEV: return "ENODEV";
    case EAGAIN: return "EAGAIN";
    case EACCES: return "EACCES";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case ENETUNREACH: return "ENETUNREACH";
    case EFAULT: return "EFAULT";
    default: snprintf(b, 64, "errno%d", e); return b;
    }
}
static const char *rv(long r) {
    if (r < 0) return en(errno);
    char *b = rvbuf[rvi++ % 16];
    snprintf(b, 64, "%ld", r);
    return b;
}

// Results of expressions evaluated in order (a call's arguments are not)
#define PAIR(x, y) ({ const char *_x = (x); const char *_y = (y); char *_b = rvbuf[rvi++ % 16]; snprintf(_b, 64, "%s %s", _x, _y); (const char *)_b; })
#define TRIPLE(x, y, z) ({ const char *_x = (x); const char *_y = (y); const char *_z = (z); char *_b = rvbuf[rvi++ % 16]; snprintf(_b, 64, "%s %s %s", _x, _y, _z); (const char *)_b; })

static int ifindex;           // the card's
static struct in_addr ifaddr; // its IPv4 address
static struct in6_addr ifll;  // its link-local address
static int port = 5353;

static int udp4(void) { return socket(AF_INET, SOCK_DGRAM, 0); }
static int udp6(int v6only) {
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof v6only);
    return s;
}
static void setint(int s, int lvl, int name, int v) { setsockopt(s, lvl, name, &v, sizeof v); }
static int bind4(int s, const char *ip, int p) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(p)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return bind(s, (struct sockaddr *)&a, sizeof a);
}
static int bind6(int s, int p) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(p), .sin6_addr = IN6ADDR_ANY_INIT};
    return bind(s, (struct sockaddr *)&a, sizeof a);
}
static const char *getint(int s, int lvl, int name) {
    int v = -7;
    socklen_t l = sizeof v;
    if (getsockopt(s, lvl, name, &v, &l) < 0) return en(errno);
    char *b = rvbuf[rvi++ % 16];
    snprintf(b, 64, "%d/%d", v, (int)l);
    return b;
}
static const char *setr(int s, int lvl, int name, const void *v, socklen_t l) { return rv(setsockopt(s, lvl, name, v, l)); }
static const char *seti(int s, int lvl, int name, int v) { return setr(s, lvl, name, &v, sizeof v); }

static struct ip_mreqn mreqn(const char *g, int index) {
    struct ip_mreqn m = {.imr_ifindex = index};
    inet_pton(AF_INET, g, &m.imr_multiaddr);
    return m;
}
static const char *join4(int s, const char *g) {
    struct ip_mreqn m = mreqn(g, ifindex);
    return setr(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
}
static const char *join6(int s, const char *g, int opt) {
    struct ipv6_mreq m = {.ipv6mr_interface = ifindex};
    inet_pton(AF_INET6, g, &m.ipv6mr_multiaddr);
    return setr(s, IPPROTO_IPV6, opt, &m, sizeof m);
}

// A datagram to group g (IPv4) from socket s
static long send4(int s, const char *g, int p, const char *msg) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(p)};
    inet_pton(AF_INET, g, &a.sin_addr);
    return sendto(s, msg, strlen(msg), 0, (struct sockaddr *)&a, sizeof a);
}
static long send6(int s, const char *g, int p, const char *msg) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(p), .sin6_scope_id = ifindex};
    inet_pton(AF_INET6, g, &a.sin6_addr);
    return sendto(s, msg, strlen(msg), 0, (struct sockaddr *)&a, sizeof a);
}

// Waits up to ms for s to be readable: "1" or "0"
static int readable(int s, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    return poll(&p, 1, ms) == 1;
}

// One datagram: its text, or the errno (non-blocking after a short wait)
static const char *got(int s) {
    readable(s, 300);
    char *b = rvbuf[rvi++ % 16];
    int n = recv(s, b, 63, MSG_DONTWAIT);
    if (n < 0) return en(errno);
    b[n] = 0;
    return b;
}

// Drains s
static void drain(int s) {
    char b[2048];
    while (readable(s, 50) && recv(s, b, sizeof b, MSG_DONTWAIT) > 0) {}
}

// recvmsg with control messages: "TEXT pktinfo(...) ttl=N" (IPv4) or the IPv6 ones
static const char *recv_ctl(int s, int v6, int ctlsize) {
    readable(s, 300);
    char data[64], ctl[256];
    struct sockaddr_storage from;
    struct iovec iov = {data, sizeof data - 1};
    struct msghdr m = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = ctlsize};
    int n = recvmsg(s, &m, MSG_DONTWAIT);
    if (n < 0) return en(errno);
    data[n] = 0;
    char *b = rvbuf[rvi++ % 16];
    int o = snprintf(b, 64, "%s", data);
    if (m.msg_flags & MSG_CTRUNC) o += snprintf(b + o, 64 - o, " ctrunc");
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo *p = (void *)CMSG_DATA(c);
            o += snprintf(b + o, 64 - o, " pi(if%s,spec%s,dst%s)", p->ipi_ifindex == ifindex ? "=card" : "?", p->ipi_spec_dst.s_addr == ifaddr.s_addr ? "=card" : "?",
                          p->ipi_addr.s_addr == htonl(0xe00000fb) ? "=mdns" : (p->ipi_addr.s_addr == 0xffffffff ? "=bcast" : "?"));
        } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL) {
            o += snprintf(b + o, 64 - o, " ttl=%d", *(int *)CMSG_DATA(c));
        } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
            struct in6_pktinfo *p = (void *)CMSG_DATA(c);
            o += snprintf(b + o, 64 - o, " pi6(if%s,dst%s)", (int)p->ipi6_ifindex == ifindex ? "=card" : "?", p->ipi6_addr.s6_addr[0] == 0xff && p->ipi6_addr.s6_addr[15] == 0xfb ? "=mdns" : "?");
        } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT) {
            o += snprintf(b + o, 64 - o, " hops=%d", *(int *)CMSG_DATA(c));
        } else {
            o += snprintf(b + o, 64 - o, " c%d/%d", c->cmsg_level, c->cmsg_type);
        }
        if (o >= 63) break;
    }
    if (v6 && from.ss_family == AF_INET6) {
        struct sockaddr_in6 *f = (void *)&from;
        snprintf(b + o, 64 - o, " from%s", !memcmp(&f->sin6_addr, &ifll, 16) && (int)f->sin6_scope_id == ifindex ? "=ll" : "?");
    }
    return b;
}

static void find_card(void) {
    struct ifaddrs *ifs, *i;
    getifaddrs(&ifs);
    char name[IFNAMSIZ] = "";
    for (i = ifs; i; i = i->ifa_next)
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && !(i->ifa_flags & IFF_LOOPBACK) && (i->ifa_flags & IFF_UP) && (i->ifa_flags & IFF_MULTICAST)) {
            strcpy(name, i->ifa_name);
            ifaddr = ((struct sockaddr_in *)i->ifa_addr)->sin_addr;
            break;
        }
    for (i = ifs; i; i = i->ifa_next)
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET6 && !strcmp(i->ifa_name, name) && IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr))
            ifll = ((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr;
    freeifaddrs(ifs);
    ifindex = if_nametoindex(name);
    printf("// card %s index %d\n", name, ifindex);
}

int main(int argc, char **argv) {
    probe = argc > 1 && !strcmp(argv[1], "-p");
    alarm(120);
    find_card();
    {
        int t = udp4();
        if (bind4(t, "0.0.0.0", 5353) < 0) port = 5399;
        close(t);
        printf("// port %d\n", port);
    }
    res("card", "%s", ifindex > 0 && ifaddr.s_addr ? "found" : "none");

    // ---- defaults
    int s = udp4();
    res("def.ttl", "%s", getint(s, IPPROTO_IP, IP_MULTICAST_TTL));
    res("def.loop", "%s", getint(s, IPPROTO_IP, IP_MULTICAST_LOOP));
    res("def.all", "%s", getint(s, IPPROTO_IP, IP_MULTICAST_ALL));
    res("def.if", "%s", getint(s, IPPROTO_IP, IP_MULTICAST_IF));
    res("def.membership_get", "%s", getint(s, IPPROTO_IP, IP_ADD_MEMBERSHIP));
    int s6 = udp6(1);
    res("def6.hops", "%s", getint(s6, IPPROTO_IPV6, IPV6_MULTICAST_HOPS));
    res("def6.loop", "%s", getint(s6, IPPROTO_IPV6, IPV6_MULTICAST_LOOP));
    res("def6.all", "%s", getint(s6, IPPROTO_IPV6, IPV6_MULTICAST_ALL));
    res("def6.if", "%s", getint(s6, IPPROTO_IPV6, IPV6_MULTICAST_IF));
    res("def6.v4opt_on_v6", "%s", getint(s6, IPPROTO_IP, IP_MULTICAST_TTL));

    // ---- values and errors
    res("ttl.set200", "%s", seti(s, IPPROTO_IP, IP_MULTICAST_TTL, 200));
    res("ttl.get200", "%s", getint(s, IPPROTO_IP, IP_MULTICAST_TTL));
    res("ttl.set256", "%s", seti(s, IPPROTO_IP, IP_MULTICAST_TTL, 256));
    res("ttl.set-1", "%s", seti(s, IPPROTO_IP, IP_MULTICAST_TTL, -1));
    res("ttl.get-1", "%s", getint(s, IPPROTO_IP, IP_MULTICAST_TTL));
    res("ttl.set-2", "%s", seti(s, IPPROTO_IP, IP_MULTICAST_TTL, -2));
    res("loop.set5", "%s", seti(s, IPPROTO_IP, IP_MULTICAST_LOOP, 5));
    res("loop.get5", "%s", getint(s, IPPROTO_IP, IP_MULTICAST_LOOP));
    res("loop.set0", "%s", seti(s, IPPROTO_IP, IP_MULTICAST_LOOP, 0));
    res("loop.get0", "%s", getint(s, IPPROTO_IP, IP_MULTICAST_LOOP));
    res("all.set0", "%s", seti(s, IPPROTO_IP, IP_MULTICAST_ALL, 0));
    res("all.get0", "%s", getint(s, IPPROTO_IP, IP_MULTICAST_ALL));
    {
        struct in_addr a;
        inet_pton(AF_INET, "10.99.99.99", &a);
        res("if.unknown_addr", "%s", setr(s, IPPROTO_IP, IP_MULTICAST_IF, &a, sizeof a));
        res("if.card_addr", "%s", setr(s, IPPROTO_IP, IP_MULTICAST_IF, &ifaddr, sizeof ifaddr));
        struct in_addr back = {0};
        socklen_t l = sizeof back;
        getsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &back, &l);
        res("if.card_addr_get", "%s/%d", back.s_addr == ifaddr.s_addr ? "card" : "?", (int)l);
        struct ip_mreqn m = mreqn("0.0.0.0", ifindex);
        res("if.mreqn_index", "%s", setr(s, IPPROTO_IP, IP_MULTICAST_IF, &m, sizeof m));
        m.imr_ifindex = 999;
        res("if.mreqn_bad_index", "%s", setr(s, IPPROTO_IP, IP_MULTICAST_IF, &m, sizeof m));
        res("if.short", "%s", setr(s, IPPROTO_IP, IP_MULTICAST_IF, &a, 3));
        struct in_addr any = {0};
        res("if.any", "%s", setr(s, IPPROTO_IP, IP_MULTICAST_IF, &any, sizeof any));
    }
    res("join.short", "%s", ({ struct ip_mreqn m = mreqn("224.0.0.251", ifindex); setr(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, 7); }));
    res("join.unicast", "%s", join4(s, "10.1.2.3"));
    res("join.ok", "%s", join4(s, "224.0.0.251"));
    res("join.again", "%s", join4(s, "224.0.0.251"));
    {
        struct ip_mreq m = {0};
        inet_pton(AF_INET, "224.0.0.251", &m.imr_multiaddr);
        m.imr_interface = ifaddr;
        res("join.mreq_by_addr_again", "%s", setr(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m));
        inet_pton(AF_INET, "239.7.7.7", &m.imr_multiaddr);
        res("join.mreq_by_addr", "%s", setr(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m));
        res("drop.mreq_by_addr", "%s", setr(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &m, sizeof m));
        inet_pton(AF_INET, "10.99.99.99", &m.imr_interface);
        res("join.mreq_unknown_addr", "%s", setr(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m));
    }
    res("join.bad_index", "%s", ({ struct ip_mreqn m = mreqn("239.1.1.1", 999); setr(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m); }));
    res("drop.notjoined", "%s", ({ struct ip_mreqn m = mreqn("239.1.1.2", ifindex); setr(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &m, sizeof m); }));
    res("drop.ok", "%s", ({ struct ip_mreqn m = mreqn("224.0.0.251", ifindex); setr(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &m, sizeof m); }));
    res("drop.again", "%s", ({ struct ip_mreqn m = mreqn("224.0.0.251", ifindex); setr(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &m, sizeof m); }));
    {
        char g[32];
        const char *last = "";
        int n = 0;
        for (int i = 0; i < 25; i++) {
            snprintf(g, sizeof g, "239.2.0.%d", i + 1);
            last = join4(s, g);
            if (strcmp(last, "0")) break;
            n++;
        }
        res("join.limit", "%d then %s", n, last);
    }
    {
        int t = socket(AF_INET, SOCK_STREAM, 0);
        res("tcp.join", "%s", join4(t, "224.0.0.251"));
        res("tcp.ttl", "%s", seti(t, IPPROTO_IP, IP_MULTICAST_TTL, 5));
        res("tcp.if", "%s", setr(t, IPPROTO_IP, IP_MULTICAST_IF, &ifaddr, sizeof ifaddr));
        res("tcp.loop", "%s", seti(t, IPPROTO_IP, IP_MULTICAST_LOOP, 0));
        close(t);
    }
    {
        struct group_req g = {.gr_interface = ifindex};
        struct sockaddr_in *a = (void *)&g.gr_group;
        a->sin_family = AF_INET;
        inet_pton(AF_INET, "239.3.3.3", &a->sin_addr);
        int u = udp4();
        res("mcast_join.v4", "%s", setr(u, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g));
        res("mcast_join.v4_again", "%s", setr(u, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g));
        res("mcast_leave.v4", "%s", setr(u, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof g));
        res("mcast_join.short", "%s", setr(u, IPPROTO_IP, MCAST_JOIN_GROUP, &g, 100));
        struct sockaddr_in6 *a6 = (void *)&g.gr_group;
        memset(a6, 0, sizeof *a6);
        a6->sin6_family = AF_INET6;
        inet_pton(AF_INET6, "ff02::fb", &a6->sin6_addr);
        res("mcast_join.v6_at_ip", "%s", setr(u, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g));
        res("mcast_join.v6_on_v4sock", "%s", setr(u, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g));
        int v = udp6(1);
        res("mcast_join.v6", "%s", setr(v, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g));
        a->sin_family = AF_INET;
        inet_pton(AF_INET, "239.3.3.4", &a->sin_addr);
        res("mcast_join.v4_at_ipv6", "%s", setr(v, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g));
        res("mcast_join.v4_on_v6sock", "%s", setr(v, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g));
        close(u);
        close(v);
    }
    // IPv6
    res("v6.hops255", "%s", seti(s6, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, 255));
    res("v6.hops256", "%s", seti(s6, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, 256));
    res("v6.hops-1", "%s", seti(s6, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, -1));
    res("v6.hops_get", "%s", getint(s6, IPPROTO_IPV6, IPV6_MULTICAST_HOPS));
    res("v6.loop2", "%s", seti(s6, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, 2));
    res("v6.loop0", "%s", seti(s6, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, 0));
    res("v6.loop_get", "%s", getint(s6, IPPROTO_IPV6, IPV6_MULTICAST_LOOP));
    res("v6.if_bad", "%s", seti(s6, IPPROTO_IPV6, IPV6_MULTICAST_IF, 999));
    res("v6.if_card", "%s", seti(s6, IPPROTO_IPV6, IPV6_MULTICAST_IF, ifindex));
    res("v6.if_get", "%s", ({ const char *r = getint(s6, IPPROTO_IPV6, IPV6_MULTICAST_IF); char *b = rvbuf[rvi++ % 16]; snprintf(b, 64, "%s", atoi(r) == ifindex ? "card" : r); b; }));
    res("v6.join_ok", "%s", join6(s6, "ff02::fb", IPV6_ADD_MEMBERSHIP));
    res("v6.join_again", "%s", join6(s6, "ff02::fb", IPV6_ADD_MEMBERSHIP));
    res("v6.join_unicast", "%s", join6(s6, "fe80::1", IPV6_ADD_MEMBERSHIP));
    res("v6.drop_ok", "%s", join6(s6, "ff02::fb", IPV6_DROP_MEMBERSHIP));
    res("v6.drop_again", "%s", join6(s6, "ff02::fb", IPV6_DROP_MEMBERSHIP));
    res("v6.join_short", "%s", ({ struct ipv6_mreq m = {.ipv6mr_interface = ifindex}; inet_pton(AF_INET6, "ff02::fb", &m.ipv6mr_multiaddr); setr(s6, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &m, 19); }));
    res("v6.join_on_v4sock", "%s", join6(s, "ff02::fb", IPV6_ADD_MEMBERSHIP));
    res("v6.join4_on_v6sock", "%s", join4(s6, "239.4.4.4"));
    {
        int t = socket(AF_INET6, SOCK_STREAM, 0);
        res("tcp6.join", "%s", join6(t, "ff02::fb", IPV6_ADD_MEMBERSHIP));
        res("tcp6.hops", "%s", seti(t, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, 5));
        res("tcp6.loop", "%s", seti(t, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, 0));
        res("tcp6.if", "%s", seti(t, IPPROTO_IPV6, IPV6_MULTICAST_IF, ifindex));
        close(t);
    }
    close(s);
    close(s6);

    // ---- port sharing
    {
        int a = udp4(), b = udp4();
        res("bind.plain_plain", "%s", PAIR(rv(bind4(a, "0.0.0.0", port)), rv(bind4(b, "0.0.0.0", port))));
        close(a), close(b);
        a = udp4(), b = udp4();
        setint(a, SOL_SOCKET, SO_REUSEADDR, 1);
        setint(b, SOL_SOCKET, SO_REUSEADDR, 1);
        res("bind.reuseaddr_both", "%s", PAIR(rv(bind4(a, "0.0.0.0", port)), rv(bind4(b, "0.0.0.0", port))));
        int c = udp4();
        res("bind.reuseaddr_then_plain", "%s", rv(bind4(c, "0.0.0.0", port)));
        close(a), close(b), close(c);
        a = udp4(), b = udp4();
        setint(a, SOL_SOCKET, SO_REUSEADDR, 1);
        res("bind.reuseaddr_one", "%s", PAIR(rv(bind4(a, "0.0.0.0", port)), rv(bind4(b, "0.0.0.0", port))));
        close(a), close(b);
        a = udp4(), b = udp4();
        setint(a, SOL_SOCKET, SO_REUSEPORT, 1);
        setint(b, SOL_SOCKET, SO_REUSEPORT, 1);
        res("bind.reuseport_both", "%s", PAIR(rv(bind4(a, "0.0.0.0", port)), rv(bind4(b, "0.0.0.0", port))));
        close(a), close(b);
        a = udp4(), b = udp6(1);
        res("bind.v4_v6only", "%s", PAIR(rv(bind4(a, "0.0.0.0", port)), rv(bind6(b, port))));
        close(a), close(b);
        a = udp4(), b = udp6(0);
        res("bind.v4_dual", "%s", PAIR(rv(bind4(a, "0.0.0.0", port)), rv(bind6(b, port))));
        close(a), close(b);
        a = udp4(), b = udp4();
        res("bind.loopback_any", "%s", PAIR(rv(bind4(a, "127.0.0.1", port)), rv(bind4(b, "0.0.0.0", port))));
        close(a), close(b);
        a = udp4(), b = udp4();
        setint(a, SOL_SOCKET, SO_REUSEADDR, 1);
        setint(b, SOL_SOCKET, SO_REUSEADDR, 1);
        res("bind.group_and_any_reuse", "%s", PAIR(rv(bind4(a, "224.0.0.251", port)), rv(bind4(b, "0.0.0.0", port))));
        close(a), close(b);
        // avahi-daemon's order: bind first, SO_REUSEADDR afterwards
        a = udp4(), b = udp4();
        {
            const char *r1 = rv(bind4(a, "0.0.0.0", port));
            setint(a, SOL_SOCKET, SO_REUSEADDR, 1);
            setint(b, SOL_SOCKET, SO_REUSEADDR, 1);
            res("bind.reuseaddr_after", "%s", PAIR(r1, rv(bind4(b, "0.0.0.0", port))));
        }
        close(a), close(b);
        a = udp4();
        res("bind.twice", "%s", PAIR(rv(bind4(a, "0.0.0.0", 0)), rv(bind4(a, "0.0.0.0", port))));
        close(a);
    }

    // ---- avahi's sockets: IPv4 and IPv6-only on one port, joined, loopback
    int r4 = udp4(), r4b = udp4(), r6 = udp6(1), snd = udp4();
    setint(r4, SOL_SOCKET, SO_REUSEADDR, 1);
    setint(r4b, SOL_SOCKET, SO_REUSEADDR, 1);
    setint(r6, SOL_SOCKET, SO_REUSEADDR, 1);
    res("avahi.bind", "%s", TRIPLE(rv(bind4(r4, "0.0.0.0", port)), rv(bind4(r4b, "0.0.0.0", port)), rv(bind6(r6, port))));
    res("avahi.join4", "%s", PAIR(join4(r4, "224.0.0.251"), join4(r4b, "224.0.0.251")));
    res("avahi.join6", "%s", join6(r6, "ff02::fb", IPV6_ADD_MEMBERSHIP));
    setint(r4, IPPROTO_IP, IP_PKTINFO, 1);
    setint(r4, IPPROTO_IP, IP_RECVTTL, 1);
    setint(r6, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
    setint(r6, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, 1);
    usleep(200000);
    drain(r4), drain(r4b), drain(r6);
    setsockopt(snd, IPPROTO_IP, IP_MULTICAST_IF, &ifaddr, sizeof ifaddr);
    res("loop.send", "%s", rv(send4(snd, "224.0.0.251", port, "hello")));
    res("loop.r4", "%s", recv_ctl(r4, 0, 256));
    res("loop.r4b", "%s", got(r4b));
    res("loop.r4_once", "%s", got(r4));
    res("loop.r6_no_v4", "%s", got(r6));
    // the TTL of the group's datagrams
    setint(snd, IPPROTO_IP, IP_MULTICAST_TTL, 255);
    send4(snd, "224.0.0.251", port, "ttl255");
    res("loop.ttl255", "%s", recv_ctl(r4, 0, 256));
    drain(r4b);
    // a control buffer too small for both
    send4(snd, "224.0.0.251", port, "small");
    res("loop.ctrunc", "%s", recv_ctl(r4, 0, CMSG_SPACE(sizeof(struct in_pktinfo))));
    drain(r4b);
    // no loopback
    setint(snd, IPPROTO_IP, IP_MULTICAST_LOOP, 0);
    send4(snd, "224.0.0.251", port, "noloop");
    res("loop.off", "%s", got(r4));
    drain(r4b);
    setint(snd, IPPROTO_IP, IP_MULTICAST_LOOP, 1);
    setint(snd, IPPROTO_IP, IP_MULTICAST_TTL, 1);
    // IP_MULTICAST_ALL: a socket on the port that did not join
    {
        int nj = udp4(), nj0 = udp4();
        setint(nj, SOL_SOCKET, SO_REUSEADDR, 1);
        setint(nj0, SOL_SOCKET, SO_REUSEADDR, 1);
        setint(nj0, IPPROTO_IP, IP_MULTICAST_ALL, 0);
        bind4(nj, "0.0.0.0", port);
        bind4(nj0, "0.0.0.0", port);
        send4(snd, "224.0.0.251", port, "all");
        res("all.unjoined_on", "%s", got(nj));
        res("all.unjoined_off", "%s", got(nj0));
        res("all.joined", "%s", got(r4));
        drain(r4b);
        // a group nobody joined
        send4(snd, "239.9.9.9", port, "none");
        res("all.not_joined_group", "%s", got(nj));
        close(nj), close(nj0);
    }
    // a socket bound to the group address itself, and one bound to the card's address
    {
        int g = udp4(), u = udp4();
        setint(g, SOL_SOCKET, SO_REUSEADDR, 1);
        setint(u, SOL_SOCKET, SO_REUSEADDR, 1);
        bind4(g, "224.0.0.251", port);
        bind4(u, inet_ntoa(ifaddr), port);
        send4(snd, "224.0.0.251", port, "bound");
        res("bound.group", "%s", got(g));
        res("bound.unicast", "%s", got(u));
        drain(r4), drain(r4b);
        close(g), close(u);
    }
    // IPv6: to ff02::fb on the card, from the card's link-local address
    {
        int s6b = udp6(1);
        setint(s6b, IPPROTO_IPV6, IPV6_MULTICAST_IF, ifindex);
        drain(r6);
        res("loop6.send", "%s", rv(send6(s6b, "ff02::fb", port, "hello6")));
        res("loop6.r6", "%s", recv_ctl(r6, 1, 256));
        res("loop6.r4_no_v6", "%s", got(r4));
        setint(s6b, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, 255);
        send6(s6b, "ff02::fb", port, "hops255");
        res("loop6.hops255", "%s", recv_ctl(r6, 1, 256));
        // (review 2: an IPV6_HOPLIMIT control message of 0 is a hop limit of 0, -1 the socket's)
        for (int hl = 0; hl >= -1; hl--) {
            char cb[CMSG_SPACE(sizeof(int))] = {0};
            struct sockaddr_in6 to = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_scope_id = ifindex};
            inet_pton(AF_INET6, "ff02::fb", &to.sin6_addr);
            struct iovec iov = {hl == 0 ? "cmsg0" : "cmsg-1", hl == 0 ? 5 : 6};
            struct msghdr m = {.msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
            struct cmsghdr *c = CMSG_FIRSTHDR(&m);
            c->cmsg_level = IPPROTO_IPV6;
            c->cmsg_type = IPV6_HOPLIMIT;
            c->cmsg_len = CMSG_LEN(sizeof(int));
            *(int *)CMSG_DATA(c) = hl;
            int sr = sendmsg(s6b, &m, 0);
            res(hl == 0 ? "loop6.cmsg_hops0" : "loop6.cmsg_hops-1", "%s %s", rv(sr), recv_ctl(r6, 1, 256));
        }
        setint(s6b, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, 0);
        send6(s6b, "ff02::fb", port, "noloop6");
        res("loop6.off", "%s", got(r6));
        close(s6b);
    }
    // a reply to a link-local source (a unicast IPv6 datagram on the link: to ourselves)
    {
        int a = udp6(1), b = udp6(1);
        bind6(a, 0);
        struct sockaddr_in6 me = {.sin6_family = AF_INET6, .sin6_addr = ifll, .sin6_scope_id = ifindex};
        socklen_t l = sizeof me;
        struct sockaddr_in6 got6;
        getsockname(a, (struct sockaddr *)&got6, &l);
        me.sin6_port = got6.sin6_port;
        res("ll.send", "%s", rv(sendto(b, "ll", 2, 0, (struct sockaddr *)&me, sizeof me)));
        res("ll.recv", "%s", got(a));
        close(a), close(b);
    }
    close(r4), close(r4b), close(r6);

    // ---- sendmsg with IP_PKTINFO (avahi picks the interface per datagram)
    {
        int r = udp4(), t = udp4();
        setint(r, SOL_SOCKET, SO_REUSEADDR, 1);
        bind4(r, "0.0.0.0", port);
        join4(r, "224.0.0.251");
        usleep(100000);
        drain(r);
        char cbuf[CMSG_SPACE(sizeof(struct in_pktinfo))] = {0};
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port)};
        inet_pton(AF_INET, "224.0.0.251", &to.sin_addr);
        struct iovec iov = {"pkt", 3};
        struct msghdr m = {.msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = IPPROTO_IP;
        c->cmsg_type = IP_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
        ((struct in_pktinfo *)CMSG_DATA(c))->ipi_ifindex = ifindex;
        res("sendmsg.pktinfo", "%s", rv(sendmsg(t, &m, 0)));
        res("sendmsg.pktinfo_recv", "%s", got(r));
        // (review 1: a source that is not ours: no spoofing)
        inet_pton(AF_INET, "192.0.2.77", &((struct in_pktinfo *)CMSG_DATA(c))->ipi_spec_dst);
        res("sendmsg.pktinfo_foreign_src", "%s", rv(sendmsg(t, &m, 0)));
        {
            struct sockaddr_in lo = {.sin_family = AF_INET, .sin_port = htons(port)};
            inet_pton(AF_INET, "127.0.0.1", &lo.sin_addr);
            struct msghdr m2 = m;
            m2.msg_name = &lo;
            ((struct in_pktinfo *)CMSG_DATA(c))->ipi_ifindex = 0;
            res("sendmsg.pktinfo_foreign_src_unicast", "%s", rv(sendmsg(t, &m2, 0)));
            ((struct in_pktinfo *)CMSG_DATA(c))->ipi_ifindex = ifindex;
        }
        ((struct in_pktinfo *)CMSG_DATA(c))->ipi_spec_dst.s_addr = 0;
        drain(r);
        {
            // (review 1: a second control message whose length runs past the buffer)
            char big[64] = {0};
            struct cmsghdr *c1 = (struct cmsghdr *)big;
            c1->cmsg_level = IPPROTO_IP;
            c1->cmsg_type = IP_TTL;
            c1->cmsg_len = CMSG_LEN(sizeof(int));
            *(int *)CMSG_DATA(c1) = 5;
            struct cmsghdr *c2 = (struct cmsghdr *)(big + CMSG_SPACE(sizeof(int)));
            c2->cmsg_level = IPPROTO_IP;
            c2->cmsg_type = IP_TTL;
            c2->cmsg_len = (size_t)0xFFFFFFFFFFFFFFF0ull;
            struct msghdr m3 = m;
            m3.msg_control = big;
            m3.msg_controllen = sizeof big;
            res("sendmsg.cmsg_len_wraps", "%s", rv(sendmsg(t, &m3, 0)));
        }
        c->cmsg_len = CMSG_LEN(8);
        res("sendmsg.pktinfo_short", "%s", rv(sendmsg(t, &m, 0)));
        c->cmsg_type = IP_TTL;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        *(int *)CMSG_DATA(c) = 0;
        m.msg_controllen = CMSG_SPACE(sizeof(int));
        res("sendmsg.ttl0", "%s", rv(sendmsg(t, &m, 0)));
        drain(r);
        close(r), close(t);
    }

    // ---- broadcast
    {
        int r = udp4(), t = udp4();
        setint(r, SOL_SOCKET, SO_REUSEADDR, 1);
        bind4(r, "0.0.0.0", port + 1);
        res("bcast.no_so_broadcast", "%s", rv(send4(t, "255.255.255.255", port + 1, "b")));
        setint(t, SOL_SOCKET, SO_BROADCAST, 1);
        res("bcast.send", "%s", rv(send4(t, "255.255.255.255", port + 1, "bcast")));
        res("bcast.recv", "%s", got(r));
        close(r), close(t);
    }

    // ---- SIOCGIFTXQLEN
    {
        int u = udp4();
        struct ifreq q = {0};
        strcpy(q.ifr_name, "lo");
        const char *r = rv(ioctl(u, SIOCGIFTXQLEN, &q));
        res("txqlen.lo", "%s %d", r, q.ifr_qlen);
        if_indextoname(ifindex, q.ifr_name);
        q.ifr_qlen = -5;
        r = rv(ioctl(u, SIOCGIFTXQLEN, &q));
        res("txqlen.card", "%s %s", r, q.ifr_qlen > 0 ? "positive" : "?");
        strcpy(q.ifr_name, "nosuch0");
        res("txqlen.nosuch", "%s", rv(ioctl(u, SIOCGIFTXQLEN, &q)));
        close(u);
    }

    if (probe) {
        printf("// %d cases\n", cases);
        return 0;
    }
    printf("mcast: %d cases, %d failed: %s\n", cases, fails, fails ? "FAIL" : "PASS");
    return fails != 0;
}
