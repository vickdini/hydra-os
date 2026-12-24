/*
 * fxnetns: Linux network namespaces with stacks of their own (microkernel wave 13, Group FX;
 * decision 46). As root in the Ubuntu root:
 *
 *   fxnetns [many]   (many: also 300 namespaces against the stack cap)
 *
 * A child unshares its network namespace: its own loopback (a TCP transfer over 127.0.0.1),
 * no route to the first namespace's network, a link dump shows only lo. The parent makes a
 * veth pair with RTM_NEWLINK (kind veth, the peer in the child's namespace by IFLA_NET_NS_PID:
 * what `ip link add A type veth peer name B netns PID` sends), both sides address and raise
 * their end (RTM_NEWADDR, RTM_NEWLINK IFF_UP), then the parent connects to a server in the
 * namespace over the pair (and measures the rate), the route dump in the namespace shows the
 * link's subnet, and RTM_DELLINK removes the pair. With iproute2 installed, `ip` is used for
 * the same steps instead (FXNETNS_IP=1). Prints "ok NAME" / "FAIL NAME ..."; last line
 * "FXNETNS-DONE fails=N". Build: gcc -O1 -w -o fxnetns.elf fxnetns_test.c
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;

static void check(const char *name, int ok, const char *detail)
{
    if (ok)
        printf("ok %s\n", name);
    else {
        printf("FAIL %s [%s] (errno %d)\n", name, detail ? detail : "", errno);
        fails++;
    }
    fflush(stdout);
}

/* ---- netlink ---- */

struct req {
    char b[1024];
    int len;
};

static void start(struct req *r, int type, int flags, const void *body, int blen)
{
    memset(r, 0, sizeof *r);
    struct nlmsghdr *h = (struct nlmsghdr *)r->b;
    h->nlmsg_type = type;
    h->nlmsg_flags = NLM_F_REQUEST | flags;
    h->nlmsg_seq = 1;
    memcpy(r->b + 16, body, blen);
    r->len = 16 + NLMSG_ALIGN(blen);
}

/* Adds an attribute; returns its offset (for nesting). */
static int add(struct req *r, int type, const void *data, int dlen)
{
    int at = r->len;
    struct rtattr *a = (struct rtattr *)(r->b + at);
    a->rta_type = type;
    a->rta_len = 4 + dlen;
    if (dlen)
        memcpy(r->b + at + 4, data, dlen);
    r->len += RTA_ALIGN(4 + dlen);
    return at;
}

static void end_nest(struct req *r, int at)
{
    ((struct rtattr *)(r->b + at))->rta_len = r->len - at;
}

static char reply[65536];

/* Sends r; the error of the answer (0: acknowledged), or the length of a data answer. */
static int talk(struct req *r)
{
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (s < 0)
        return -errno;
    ((struct nlmsghdr *)r->b)->nlmsg_len = r->len;
    if (send(s, r->b, r->len, 0) != r->len) {
        close(s);
        return -errno;
    }
    int n = recv(s, reply, sizeof reply, 0);
    close(s);
    if (n < 16)
        return -EIO;
    struct nlmsghdr *h = (struct nlmsghdr *)reply;
    if (h->nlmsg_type == NLMSG_ERROR)
        return *(int *)(reply + 16);
    return n;
}

/* The index of link `name` (RTM_GETLINK by IFLA_IFNAME), or a negative errno. */
static int link_index(const char *name)
{
    struct req r;
    struct ifinfomsg ifi = { 0 };
    start(&r, RTM_GETLINK, 0, &ifi, sizeof ifi);
    add(&r, IFLA_IFNAME, name, strlen(name) + 1);
    int n = talk(&r);
    if (n <= 0)
        return n < 0 ? n : -ENODEV;
    return ((struct ifinfomsg *)(reply + 16))->ifi_index;
}

/* The names of all links (RTM_GETLINK dump), space-separated. */
static void link_names(char *out, int cap)
{
    struct req r;
    struct ifinfomsg ifi = { 0 };
    start(&r, RTM_GETLINK, NLM_F_DUMP, &ifi, sizeof ifi);
    out[0] = 0;
    int n = talk(&r);
    for (int off = 0; n > 0 && off + 16 <= n;) {
        struct nlmsghdr *h = (struct nlmsghdr *)(reply + off);
        if (h->nlmsg_type != RTM_NEWLINK || h->nlmsg_len < 32)
            break;
        struct rtattr *a = (struct rtattr *)(reply + off + 32);
        int left = h->nlmsg_len - 32;
        for (; RTA_OK(a, left); a = RTA_NEXT(a, left))
            if (a->rta_type == IFLA_IFNAME && (int)strlen(out) + 20 < cap) {
                strcat(out, (char *)RTA_DATA(a));
                strcat(out, " ");
            }
        off += NLMSG_ALIGN(h->nlmsg_len);
    }
}

/* The route dump as "dst/len" items. */
static void route_list(char *out, int cap)
{
    struct req r;
    struct rtmsg rt = { .rtm_family = AF_INET };
    start(&r, RTM_GETROUTE, NLM_F_DUMP, &rt, sizeof rt);
    out[0] = 0;
    int n = talk(&r);
    for (int off = 0; n > 0 && off + 16 <= n;) {
        struct nlmsghdr *h = (struct nlmsghdr *)(reply + off);
        if (h->nlmsg_type != RTM_NEWROUTE)
            break;
        struct rtmsg *m = (struct rtmsg *)(reply + off + 16);
        struct rtattr *a = (struct rtattr *)(reply + off + 16 + NLMSG_ALIGN(sizeof *m));
        int left = h->nlmsg_len - 16 - NLMSG_ALIGN(sizeof *m);
        char dst[32] = "default";
        for (; RTA_OK(a, left); a = RTA_NEXT(a, left))
            if (a->rta_type == RTA_DST)
                inet_ntop(AF_INET, RTA_DATA(a), dst, sizeof dst);
        if ((int)strlen(out) + 40 < cap) {
            char item[48];
            snprintf(item, sizeof item, "%s/%d ", dst, m->rtm_dst_len);
            strcat(out, item);
        }
        off += NLMSG_ALIGN(h->nlmsg_len);
    }
}

static int veth_add(const char *a, const char *b, int peer_pid)
{
    struct req r;
    struct ifinfomsg ifi = { 0 };
    start(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, &ifi, sizeof ifi);
    add(&r, IFLA_IFNAME, a, strlen(a) + 1);
    int li = add(&r, IFLA_LINKINFO, NULL, 0);
    add(&r, IFLA_INFO_KIND, "veth", 5);
    int data = add(&r, IFLA_INFO_DATA, NULL, 0);
    int peer = add(&r, VETH_INFO_PEER, NULL, 0);
    struct ifinfomsg pi = { 0 };
    memcpy(r.b + r.len, &pi, sizeof pi);
    r.len += sizeof pi;
    add(&r, IFLA_IFNAME, b, strlen(b) + 1);
    add(&r, IFLA_NET_NS_PID, &peer_pid, 4);
    end_nest(&r, peer);
    end_nest(&r, data);
    end_nest(&r, li);
    return talk(&r);
}

static int link_up(int index)
{
    struct req r;
    struct ifinfomsg ifi = { .ifi_index = index, .ifi_flags = IFF_UP, .ifi_change = IFF_UP };
    start(&r, RTM_NEWLINK, NLM_F_ACK, &ifi, sizeof ifi);
    return talk(&r);
}

static int link_del(int index)
{
    struct req r;
    struct ifinfomsg ifi = { .ifi_index = index };
    start(&r, RTM_DELLINK, NLM_F_ACK, &ifi, sizeof ifi);
    return talk(&r);
}

static int addr_add(int index, const char *ip, int prefix)
{
    struct req r;
    struct ifaddrmsg ifa = { .ifa_family = AF_INET, .ifa_prefixlen = prefix, .ifa_index = index };
    start(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_ACK, &ifa, sizeof ifa);
    struct in_addr in;
    inet_pton(AF_INET, ip, &in);
    add(&r, IFA_LOCAL, &in, 4);
    add(&r, IFA_ADDRESS, &in, 4);
    return talk(&r);
}

/* ---- sockets ---- */

static double now(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec / 1e6;
}

static int listen_on(const char *ip, int port)
{
    int l = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, ip, &a.sin_addr);
    if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 4) != 0)
        return -1;
    return l;
}

static int connect_to(const char *ip, int port)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, ip, &a.sin_addr);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        int e = errno;
        close(s);
        errno = e;
        return -1;
    }
    return s;
}

#define MB 8

/* ---- (review) many namespaces: the stack cap holds, namespace 0 keeps its speed, the
 * stacks go when their namespaces do ---- */

/* 2000 UDP round trips over 127.0.0.1 in the caller's namespace: microseconds each. */
static double udp_rtt(void)
{
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    socklen_t l = sizeof sa;
    bind(a, (struct sockaddr *)&sa, sizeof sa);
    getsockname(a, (struct sockaddr *)&sa, &l);
    struct sockaddr_in sb = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &sb.sin_addr);
    bind(b, (struct sockaddr *)&sb, sizeof sb);
    l = sizeof sb;
    getsockname(b, (struct sockaddr *)&sb, &l);
    char c = 'x';
    double t0 = now();
    for (int i = 0; i < 2000; i++) {
        sendto(b, &c, 1, 0, (struct sockaddr *)&sa, sizeof sa);
        recv(a, &c, 1, 0);
        sendto(a, &c, 1, 0, (struct sockaddr *)&sb, sizeof sb);
        recv(b, &c, 1, 0);
    }
    double t = now() - t0;
    close(a);
    close(b);
    return t * 1e6 / 2000;
}

/* A child in a namespace of its own with one bound socket: writes 'O', 'E' (ENOBUFS) or
 * 'X', then waits for SIGKILL. */
static pid_t parked(int w)
{
    pid_t c = fork();
    if (c == 0) {
        char r = 'X';
        if (unshare(CLONE_NEWNET) == 0) {
            int s = socket(AF_INET, SOCK_DGRAM, 0);
            struct sockaddr_in sa = { .sin_family = AF_INET };
            inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
            if (s >= 0 && bind(s, (struct sockaddr *)&sa, sizeof sa) == 0)
                r = 'O';
            else if (errno == ENOBUFS)
                r = 'E';
        }
        write(w, &r, 1);
        pause();
        _exit(0);
    }
    return c;
}

#define MANY 300

static void many(void)
{
    double before = udp_rtt();
    int p[2];
    pipe(p);
    static pid_t kids[MANY];
    int ok = 0, nobufs = 0, other = 0;
    for (int i = 0; i < MANY; i++) {
        kids[i] = parked(p[1]);
        char r = 0;
        read(p[0], &r, 1);
        ok += r == 'O';
        nobufs += r == 'E';
        other += r == 'X';
        if (i % 50 == 49) {
            printf("many: %d made (%d/%d/%d)\n", i + 1, ok, nobufs, other);
            fflush(stdout);
        }
    }
    double during = udp_rtt();
    printf("many namespaces: %d with a stack, %d refused (ENOBUFS), %d other; namespace 0 UDP round trip %.1f us before, %.1f us with them parked\n", ok, nobufs, other, before, during);
    char d[64];
    snprintf(d, sizeof d, "%d/%d/%d", ok, nobufs, other);
    check("the stack cap holds (some namespaces refused, none failed otherwise)", nobufs > 0 && other == 0 && ok >= 200 && ok < MANY, d);
    check("namespace 0 keeps its speed with the stacks parked (less than 3x)", during < before * 3 + 20, d);
    for (int i = 0; i < MANY; i++)
        kill(kids[i], SIGKILL);
    for (int i = 0; i < MANY; i++)
        waitpid(kids[i], NULL, 0);
    sleep(2);
    pid_t c = parked(p[1]);
    char r = 0;
    read(p[0], &r, 1);
    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
    check("the stacks went with their namespaces (a new one gets a stack again)", r == 'O', "");
    close(p[0]);
    close(p[1]);
}

int main(int argc, char **argv)
{
    int with_many = argc > 1 && strcmp(argv[1], "many") == 0; /* (300 namespaces: minutes) */
    int to_child[2], to_parent[2];
    char names[1024], buf[64];
    pipe(to_child);
    pipe(to_parent);
    int old = link_index("fxv0");
    if (old > 0)
        link_del(old);
    pid_t c = fork();
    if (c == 0) {
        char ch;
        if (unshare(CLONE_NEWNET) != 0) {
            printf("FAIL unshare(CLONE_NEWNET) (errno %d)\n", errno);
            write(to_parent[1], "E", 1);
            _exit(1);
        }
        /* the namespace's own loopback */
        int l = listen_on("127.0.0.1", 9100);
        int s = connect_to("127.0.0.1", 9100);
        int a = l >= 0 ? accept(l, NULL, NULL) : -1;
        memset(buf, 0, sizeof buf);
        int lo_ok = s >= 0 && a >= 0 && write(s, "lo-ok", 5) == 5 && read(a, buf, 5) == 5 && strcmp(buf, "lo-ok") == 0;
        close(s);
        close(a);
        close(l);
        check("a TCP connection over the namespace's own loopback", lo_ok, buf);
        int h = connect_to("10.0.2.2", 80);
        check("no route to the first namespace's network (ENETUNREACH)", h < 0 && errno == ENETUNREACH, "");
        link_names(names, sizeof names);
        check("link dump in the namespace: lo only", strcmp(names, "lo ") == 0, names);
        write(to_parent[1], "R", 1);
        read(to_child[0], &ch, 1); /* the veth end is here now */
        int idx = link_index("fxv1");
        check("the peer end arrived in the namespace", idx > 0, "");
        check("RTM_NEWADDR 10.79.0.2/24 and IFF_UP on it", addr_add(idx, "10.79.0.2", 24) == 0 && link_up(idx) == 0, "");
        link_names(names, sizeof names);
        check("link dump in the namespace: lo and fxv1", strstr(names, "lo") && strstr(names, "fxv1") && !strstr(names, "fxv0"), names);
        route_list(names, sizeof names);
        check("route dump in the namespace: the link's subnet", strstr(names, "10.79.0.0/24") != NULL, names);
        int l2 = listen_on("10.79.0.2", 9101);
        check("listen on the veth address", l2 >= 0, "");
        write(to_parent[1], "S", 1);
        for (int k = 0; k < 2 && l2 >= 0; k++) {
            int a2 = accept(l2, NULL, NULL);
            if (a2 < 0)
                break;
            if (k == 0) {
                write(a2, "hello from the namespace\n", 25);
            } else {
                static char big[65536];
                memset(big, 'x', sizeof big);
                for (int i = 0; i < MB * 16; i++)
                    if (write(a2, big, sizeof big) != sizeof big)
                        break;
            }
            close(a2);
        }
        /* (w27-m review 2: the parent deletes a second pair while we still hold the
         * namespace: its peer end here goes with it) */
        read(to_child[0], &ch, 1);
        check("RTM_DELLINK of a pair takes its peer in this namespace", link_index("fxv3") < 0, "");
        fflush(stdout);
        _exit(fails);
    }
    char ch = 0;
    read(to_parent[0], &ch, 1);
    if (ch != 'R') {
        check("child namespace ready", 0, "");
        waitpid(c, NULL, 0);
        printf("FXNETNS-DONE fails=%d\n", fails);
        return 1;
    }
    int r = veth_add("fxv0", "fxv1", c);
    snprintf(buf, sizeof buf, "%d", r);
    check("RTM_NEWLINK veth fxv0, peer fxv1 in the child's namespace (IFLA_NET_NS_PID)", r == 0, buf);
    int idx = link_index("fxv0");
    check("RTM_NEWADDR 10.79.0.1/24 and IFF_UP on fxv0", idx > 0 && addr_add(idx, "10.79.0.1", 24) == 0 && link_up(idx) == 0, "");
    link_names(names, sizeof names);
    check("the first namespace has fxv0, not its peer", strstr(names, "fxv0") && !strstr(names, "fxv1"), names);
    write(to_child[1], "G", 1);
    read(to_parent[0], &ch, 1);
    int s = connect_to("10.79.0.2", 9101);
    memset(buf, 0, sizeof buf);
    int n = s >= 0 ? read(s, buf, sizeof buf - 1) : -1;
    close(s);
    check("connect from the first namespace to a server in the new one over veth", n > 0 && strstr(buf, "hello from the namespace"), buf);
    s = connect_to("10.79.0.2", 9101);
    long got = 0;
    double t0 = now();
    static char big[65536];
    while (s >= 0 && (n = read(s, big, sizeof big)) > 0)
        got += n;
    double t = now() - t0;
    close(s);
    check("bulk transfer over veth", got == (long)MB << 20, "");
    printf("rate veth %.1f MB/s (%d MB)\n", t > 0 ? got / 1048576.0 / t : 0, MB);
    /* (w27-m review 2: DELLINK itself, while the child's namespace is held: a second pair
     * whose peer is there must be gone at once) */
    r = veth_add("fxv2", "fxv3", c);
    int idx2 = link_index("fxv2");
    int del2 = idx2 > 0 ? link_del(idx2) : -1;
    snprintf(buf, sizeof buf, "add=%d idx=%d del=%d", r, idx2, del2);
    check("RTM_DELLINK fxv2 (its namespace held): done at once", r == 0 && idx2 > 0 && del2 == 0 && link_index("fxv2") < 0, buf);
    write(to_child[1], "Q", 1);
    int st = -1;
    waitpid(c, &st, 0);
    check("namespace side passed", WIFEXITED(st) && WEXITSTATUS(st) == 0, "");
    /* (w27-m review 1: the child's namespace goes asynchronously after its last process,
     * and with it the veth pair, as on Linux: the pair may be gone already (ENODEV) or
     * going; it must be gone within a second) */
    int del = link_del(idx);
    int gone = 0;
    for (int i = 0; i < 20 && !(gone = link_index("fxv0") < 0); i++)
        usleep(50000);
    snprintf(buf, sizeof buf, "del=%d", del);
    check("RTM_DELLINK fxv0", (del == 0 || del == -ENODEV) && gone, buf);
    if (with_many)
        many();
    printf("FXNETNS-DONE fails=%d\n", fails);
    return fails != 0;
}
