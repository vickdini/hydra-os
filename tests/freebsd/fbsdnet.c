/*
 * fbsdnet: FreeBSD sockets as Hydra's lx-net and lx-ipc serve them to FreeBSD programs
 * (wave 12, Group FN). Prints "ok NAME" / "FAIL NAME ..."; last line FBSDNET-DONE <failures>.
 *
 * Covers: getifaddrs (sysctl NET_RT_IFLIST(L): lo0 and the card with AF_LINK and AF_INET),
 * TCP over the loopback (sockaddr_in with sin_len in and out: bind, getsockname, connect,
 * accept4 with SOCK_CLOEXEC, getpeername), SO_REUSEADDR/SO_RCVBUF/SO_TYPE/SO_NOSIGPIPE,
 * FIONREAD/FIONBIO, MSG_PEEK and MSG_DONTWAIT (EAGAIN is 35), a refused non-blocking connect
 * (EINPROGRESS 36, SO_ERROR = ECONNREFUSED 61), UDP sendmsg/recvmsg with names (FreeBSD's
 * 48-byte msghdr, MSG_TRUNC 0x10), getaddrinfo("localhost") with AI_ADDRCONFIG, EPIPE without
 * SIGPIPE under SO_NOSIGPIPE, Unix sockets with sun_len (bind, connect, getsockname) and
 * SCM_RIGHTS over a socketpair.
 *
 * Build: tools/personality/build-fbsdnet.sh (clang-15 --target=x86_64-unknown-freebsd15.1)
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/filio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails;
#define CHECK(name, cond, ...) do { if (cond) printf("ok %s\n", name); \
    else { fails++; printf("FAIL %s: ", name); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void t_ifaddrs(void)
{
    struct ifaddrs *ifa, *i;
    int r = getifaddrs(&ifa);
    CHECK("getifaddrs", r == 0, "errno %d", errno);
    if (r != 0)
        return;
    int lo_link = 0, lo_inet = 0, other_inet = 0;
    for (i = ifa; i; i = i->ifa_next) {
        if (!i->ifa_addr)
            continue;
        char buf[64] = "";
        if (i->ifa_addr->sa_family == AF_INET)
            inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_addr)->sin_addr, buf, sizeof buf);
        printf("  %s family %d %s flags %#x\n", i->ifa_name, i->ifa_addr->sa_family, buf, i->ifa_flags);
        if (!strcmp(i->ifa_name, "lo0") && i->ifa_addr->sa_family == AF_LINK)
            lo_link = 1;
        if (!strcmp(i->ifa_name, "lo0") && i->ifa_addr->sa_family == AF_INET && !strcmp(buf, "127.0.0.1"))
            lo_inet = (i->ifa_flags & IFF_LOOPBACK) != 0;
        if (strcmp(i->ifa_name, "lo0") && i->ifa_addr->sa_family == AF_INET)
            other_inet = 1;
    }
    freeifaddrs(ifa);
    CHECK("getifaddrs lo0 link + 127.0.0.1", lo_link && lo_inet, "link %d inet %d", lo_link, lo_inet);
    printf("info non-loopback IPv4 address: %s\n", other_inet ? "yes" : "no");
}

static void t_tcp(void)
{
    int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK("socket SOCK_CLOEXEC", l >= 0 && (fcntl(l, F_GETFD) & FD_CLOEXEC), "fd %d errno %d", l, errno);
    int one = 1;
    CHECK("SO_REUSEADDR", setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0, "errno %d", errno);
    int v = 0;
    socklen_t vl = sizeof v;
    CHECK("SO_TYPE", getsockopt(l, SOL_SOCKET, SO_TYPE, &v, &vl) == 0 && v == SOCK_STREAM, "v %d errno %d", v, errno);
    struct sockaddr_in a = { .sin_len = sizeof a, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    CHECK("bind 127.0.0.1:0", bind(l, (struct sockaddr *)&a, sizeof a) == 0, "errno %d", errno);
    struct sockaddr_in got;
    socklen_t gl = sizeof got;
    memset(&got, 0xee, sizeof got);
    CHECK("getsockname sin_len/family/port", getsockname(l, (struct sockaddr *)&got, &gl) == 0 && gl == sizeof got &&
          got.sin_len == sizeof got && got.sin_family == AF_INET && got.sin_port != 0,
          "len %u sin_len %u family %u", gl, got.sin_len, got.sin_family);
    CHECK("listen", listen(l, 4) == 0, "errno %d", errno);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK("connect", connect(c, (struct sockaddr *)&got, sizeof got) == 0, "errno %d", errno);
    struct sockaddr_in peer;
    socklen_t pl = sizeof peer;
    int s = accept4(l, (struct sockaddr *)&peer, &pl, SOCK_CLOEXEC | SOCK_NONBLOCK);
    CHECK("accept4 CLOEXEC|NONBLOCK, peer sin_len", s >= 0 && peer.sin_len == sizeof peer && peer.sin_family == AF_INET &&
          (fcntl(s, F_GETFD) & FD_CLOEXEC) && (fcntl(s, F_GETFL) & O_NONBLOCK),
          "fd %d errno %d sin_len %u", s, errno, peer.sin_len);
    char b[16];
    ssize_t n = recv(s, b, sizeof b, 0);
    CHECK("non-blocking recv: EAGAIN 35", n == -1 && errno == EAGAIN && EAGAIN == 35, "n %zd errno %d", n, errno);
    send(c, "hello", 5, 0);
    struct pollfd pf = { s, POLLIN, 0 };
    poll(&pf, 1, 2000);
    int avail = -1;
    CHECK("FIONREAD", ioctl(s, FIONREAD, &avail) == 0 && avail == 5, "avail %d errno %d", avail, errno);
    n = recv(s, b, sizeof b, MSG_PEEK);
    CHECK("MSG_PEEK", n == 5, "n %zd errno %d", n, errno);
    n = recv(s, b, sizeof b, 0);
    CHECK("recv after peek", n == 5 && !memcmp(b, "hello", 5), "n %zd", n);
    int off = 0;
    CHECK("FIONBIO off", ioctl(s, FIONBIO, &off) == 0 && !(fcntl(s, F_GETFL) & O_NONBLOCK), "errno %d", errno);
    n = recv(c, b, sizeof b, MSG_DONTWAIT);
    CHECK("MSG_DONTWAIT: EAGAIN", n == -1 && errno == EAGAIN, "n %zd errno %d", n, errno);
    struct sockaddr_in pp;
    socklen_t ppl = sizeof pp;
    CHECK("getpeername", getpeername(c, (struct sockaddr *)&pp, &ppl) == 0 && pp.sin_len == sizeof pp && pp.sin_port == got.sin_port,
          "errno %d", errno);
    int nd = 1;
    CHECK("TCP_NODELAY", setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof nd) == 0, "errno %d", errno);
    CHECK("SO_NOSIGPIPE", setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one) == 0, "errno %d", errno);
    close(s);
    close(l);
    /* the peer is gone: EPIPE (or ECONNRESET), no SIGPIPE */
    usleep(100000);
    ssize_t w = 0;
    int i, e = 0;
    for (i = 0; i < 10 && w >= 0; i++) {
        w = send(c, "x", 1, 0);
        e = errno;
        usleep(50000);
    }
    /* reaching this line at all means no SIGPIPE killed us */
    CHECK("sends to a closed peer under SO_NOSIGPIPE: no SIGPIPE", 1, "");
    printf("info sends to a closed peer: last %zd errno %d after %d\n", w, w < 0 ? e : 0, i);
    close(c);

    /* a refused non-blocking connect: EINPROGRESS, then SO_ERROR ECONNREFUSED (61) */
    int r = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in z = { .sin_len = sizeof z, .sin_family = AF_INET, .sin_port = htons(1), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int cr = connect(r, (struct sockaddr *)&z, sizeof z);
    int e1 = errno;
    struct pollfd pw = { r, POLLOUT, 0 };
    poll(&pw, 1, 2000);
    int err = 0;
    socklen_t el = sizeof err;
    getsockopt(r, SOL_SOCKET, SO_ERROR, &err, &el);
    CHECK("refused connect: SO_ERROR ECONNREFUSED 61", (cr == -1 && (e1 == EINPROGRESS || e1 == ECONNREFUSED)) && (err == 61 || e1 == ECONNREFUSED),
          "cr %d errno %d so_error %d", cr, e1, err);
    close(r);
}

static void t_udp(void)
{
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = { .sin_len = sizeof sa, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bind(a, (struct sockaddr *)&sa, sizeof sa);
    socklen_t l = sizeof sa;
    getsockname(a, (struct sockaddr *)&sa, &l);
    struct iovec iv = { "datagram!", 9 };
    struct msghdr m = { .msg_name = &sa, .msg_namelen = sizeof sa, .msg_iov = &iv, .msg_iovlen = 1 };
    CHECK("sendmsg with a name", sendmsg(b, &m, 0) == 9, "errno %d", errno);
    char buf[4];
    struct sockaddr_in from;
    memset(&from, 0, sizeof from);
    struct iovec ri = { buf, sizeof buf };
    struct msghdr rm = { .msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &ri, .msg_iovlen = 1 };
    ssize_t n = recvmsg(a, &rm, 0);
    CHECK("recvmsg: name with sin_len, MSG_TRUNC", n == 4 && rm.msg_namelen == sizeof from && from.sin_len == sizeof from &&
          from.sin_family == AF_INET && (rm.msg_flags & MSG_TRUNC) && MSG_TRUNC == 0x10,
          "n %zd namelen %u sin_len %u flags %#x", n, rm.msg_namelen, from.sin_len, rm.msg_flags);
    sendto(b, "xy", 2, 0, (struct sockaddr *)&sa, sizeof sa);
    struct sockaddr_in f2;
    socklen_t f2l = sizeof f2;
    n = recvfrom(a, buf, sizeof buf, 0, (struct sockaddr *)&f2, &f2l);
    CHECK("sendto/recvfrom", n == 2 && f2l == sizeof f2 && f2.sin_len == sizeof f2, "n %zd len %u", n, f2l);
    close(a);
    close(b);
}

static int want_dns;

static void t_gai(void)
{
    struct addrinfo h = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_flags = AI_ADDRCONFIG }, *res = NULL;
    int r = getaddrinfo("localhost", "80", &h, &res);
    CHECK("getaddrinfo localhost AI_ADDRCONFIG", r == 0 && res, "r %d (%s)", r, gai_strerror(r));
    if (res)
        freeaddrinfo(res);
    struct addrinfo h2 = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICHOST }, *r2 = NULL;
    r = getaddrinfo("10.0.2.2", "80", &h2, &r2);
    CHECK("getaddrinfo numeric", r == 0 && r2 && r2->ai_addr->sa_len == sizeof(struct sockaddr_in), "r %d", r);
    if (r2)
        freeaddrinfo(r2);
    /* DNS (information, with argument "dns": needs the internet through QEMU's resolver) */
    if (!want_dns)
        return;
    int fams[3] = { AF_UNSPEC, AF_INET, AF_INET6 };
    for (int k = 0; k < 6; k++) {
        struct addrinfo h3 = { .ai_family = fams[k % 3], .ai_socktype = SOCK_STREAM, .ai_flags = k >= 3 ? AI_ADDRCONFIG : 0 }, *r3 = NULL;
        r = getaddrinfo("example.com", "80", &h3, &r3);
        printf("info getaddrinfo example.com family %d flags %#x: %d (%s)\n", h3.ai_family, h3.ai_flags, r, r ? gai_strerror(r) : "ok");
        if (r3)
            freeaddrinfo(r3);
    }
    struct hostent *he = gethostbyname("example.com");
    printf("info gethostbyname example.com: %s (h_errno %d)\n", he ? "ok" : "failed", h_errno);
}

static void t_unix(void)
{
    const char *path = "/tmp/fbsdnet.sock";
    unlink(path);
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    strcpy(a.sun_path, path);
    a.sun_len = SUN_LEN(&a);
    CHECK("unix bind (sun_len)", bind(l, (struct sockaddr *)&a, SUN_LEN(&a)) == 0, "errno %d", errno);
    listen(l, 2);
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK("unix connect", connect(c, (struct sockaddr *)&a, SUN_LEN(&a)) == 0, "errno %d", errno);
    int s = accept(l, NULL, NULL);
    struct sockaddr_un g;
    socklen_t gl = sizeof g;
    memset(&g, 0, sizeof g);
    CHECK("unix getsockname: sun_len, family, path", getsockname(l, (struct sockaddr *)&g, &gl) == 0 && g.sun_family == AF_UNIX &&
          !strcmp(g.sun_path, path) && g.sun_len >= 2,
          "errno %d family %u len %u path %s", errno, g.sun_family, g.sun_len, g.sun_path);
    write(c, "u", 1);
    char ch = 0;
    CHECK("unix stream data", read(s, &ch, 1) == 1 && ch == 'u', "ch %c", ch);
    close(s);
    close(c);
    close(l);
    unlink(path);

    /* SCM_RIGHTS over a socketpair: a pipe's read end */
    int sv[2], p[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    pipe(p);
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof cbuf);
    struct iovec iv = { "f", 1 };
    struct msghdr m = { .msg_iov = &iv, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf };
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &p[0], sizeof(int));
    CHECK("sendmsg SCM_RIGHTS", sendmsg(sv[0], &m, 0) == 1, "errno %d", errno);
    char rb[4], rc[CMSG_SPACE(sizeof(int))];
    struct iovec ri = { rb, sizeof rb };
    struct msghdr rm = { .msg_iov = &ri, .msg_iovlen = 1, .msg_control = rc, .msg_controllen = sizeof rc };
    ssize_t n = recvmsg(sv[1], &rm, 0);
    struct cmsghdr *rcm = CMSG_FIRSTHDR(&rm);
    int fd = -1;
    if (rcm && rcm->cmsg_level == SOL_SOCKET && rcm->cmsg_type == SCM_RIGHTS)
        memcpy(&fd, CMSG_DATA(rcm), sizeof fd);
    write(p[1], "z", 1);
    char z = 0;
    CHECK("recvmsg SCM_RIGHTS: a working descriptor", n == 1 && fd >= 0 && read(fd, &z, 1) == 1 && z == 'z',
          "n %zd fd %d controllen %u level %d type %d", n, fd, rm.msg_controllen, rcm ? rcm->cmsg_level : -1, rcm ? rcm->cmsg_type : -1);
}

int main(int argc, char **argv)
{
    want_dns = argc > 1 && !strcmp(argv[1], "dns");
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_DFL);
    t_ifaddrs();
    t_tcp();
    t_udp();
    t_gai();
    t_unix();
    printf("FBSDNET-DONE %d\n", fails);
    return fails != 0;
}
