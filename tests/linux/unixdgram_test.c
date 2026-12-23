// w26-n: AF_UNIX SOCK_DGRAM as Linux has it: unconnected sends (sendto/sendmsg with a path
// or an abstract name), a bound receiver with many senders, connect() as the default peer,
// socketpair(SOCK_DGRAM), SCM_CREDENTIALS (SO_PASSCRED, the sender's claims) and
// SCM_RIGHTS on datagrams, message boundaries, the error numbers (ENOENT, ECONNREFUSED,
// EPROTOTYPE, EACCES, EPERM, EAGAIN, EMSGSIZE, ENOTCONN, EPIPE), MSG_PEEK / MSG_TRUNC /
// MSG_DONTWAIT, SO_SNDBUF / SO_RCVBUF, FIONREAD, poll and epoll readiness, the receive queue
// limit (net.unix.max_dgram_qlen), autobind, a blocked sender woken by the reader.
//
// Each case prints one line "ok   NAME: RESULT" or "FAIL NAME: RESULT (Linux: EXPECTED)".
// The expected results are a run of this program under Linux (WSL2 kernel 5.15, as root):
// `./unixdgram -p` prints the results only (no expectations), for comparing a new kernel.
// Run as root (it drops to uid 65534 in children for the permission cases); a run as uid
// 65534 compares with unixdgram_expect_nobody.h (Linux's results as nobody) first.
// Build: gcc -O1 -w -o unixdgram unixdgram_test.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <grp.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sched.h>

static int fails, cases, probe;
static char dir[64];

// Linux's results (WSL2 5.15, root), by case name
static const char *expect[][2] = {
#include "unixdgram_expect.h"
    {NULL, NULL}};

// w26-n review 1: Linux's results of a run as uid 65534 (`su nobody`), the cases whose
// result differs from root's (permissions, claims, the setup a child cannot make)
static const char *expect_nobody[][2] = {
#include "unixdgram_expect_nobody.h"
    {NULL, NULL}};

static const char *expected(const char *name) {
    if (geteuid() != 0)
        for (int i = 0; expect_nobody[i][0]; i++)
            if (!strcmp(expect_nobody[i][0], name)) return expect_nobody[i][1];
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
    } else {
        const char *e = expected(name);
        int ok = e && !strcmp(e, got);
        if (!ok) fails++;
        if (ok)
            printf("ok   %s: %s\n", name, got);
        else
            printf("FAIL %s: %s (Linux: %s)\n", name, got, e ? e : "?");
    }
    fflush(stdout);
}

static const char *en(int e) {
    static char b[8][24];
    static int k;
    char *s = b[k++ % 8];
    switch (e) {
    case 0: return "0";
    case ENOENT: return "ENOENT";
    case EACCES: return "EACCES";
    case EPERM: return "EPERM";
    case EAGAIN: return "EAGAIN";
    case EMSGSIZE: return "EMSGSIZE";
    case ENOTCONN: return "ENOTCONN";
    case ECONNREFUSED: return "ECONNREFUSED";
    case ECONNRESET: return "ECONNRESET";
    case EPROTOTYPE: return "EPROTOTYPE";
    case EPIPE: return "EPIPE";
    case EINVAL: return "EINVAL";
    case EISCONN: return "EISCONN";
    case EADDRINUSE: return "EADDRINUSE";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case EBADF: return "EBADF";
    case ENOTSOCK: return "ENOTSOCK";
    case EDESTADDRREQ: return "EDESTADDRREQ";
    case ENOBUFS: return "ENOBUFS";
    case EFAULT: return "EFAULT";
    }
    snprintf(s, 24, "errno%d", e);
    return s;
}

// The result of a call: its value or its errno's name
static const char *rv(long r) {
    static char b[8][32];
    static int k;
    if (r < 0) return en(errno);
    char *s = b[k++ % 8];
    snprintf(s, 32, "%ld", r);
    return s;
}

static socklen_t mkaddr(struct sockaddr_un *a, const char *name) {
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    if (name[0] == '@') {
        // abstract: no NUL counted
        size_t n = strlen(name + 1);
        memcpy(a->sun_path + 1, name + 1, n);
        return offsetof(struct sockaddr_un, sun_path) + 1 + n;
    }
    snprintf(a->sun_path, sizeof a->sun_path, "%s/%s", dir, name);
    return offsetof(struct sockaddr_un, sun_path) + strlen(a->sun_path) + 1;
}

static char abs_name[64];
static const char *abstract(const char *tag) {
    static char b[4][64];
    static int k;
    char *s = b[k++ % 4];
    snprintf(s, 64, "@%s-%s", abs_name, tag);
    return s;
}

static int dgram(void) { return socket(AF_UNIX, SOCK_DGRAM, 0); }

static int bound(const char *name) {
    int s = dgram();
    struct sockaddr_un a;
    socklen_t l = mkaddr(&a, name);
    if (bind(s, (struct sockaddr *)&a, l) < 0) {
        printf("FAIL setup: bind %s: %s\n", name, strerror(errno));
        fails++;
    }
    return s;
}

static long sendto_name(int s, const void *b, size_t n, int flags, const char *name) {
    struct sockaddr_un a;
    socklen_t l = mkaddr(&a, name);
    return sendto(s, b, n, flags, (struct sockaddr *)&a, l);
}

// Shown name of a sockaddr_un: "-" none (len 0), "{}" family only, "@x" abstract (relative to
// the test's prefix), "P:name" a path below the test directory
static const char *shown(struct sockaddr_un *a, socklen_t l) {
    static char b[4][128];
    static int k;
    char *s = b[k++ % 4];
    if (l == 0) return "-";
    if (l <= offsetof(struct sockaddr_un, sun_path)) {
        snprintf(s, 128, "{}len%d", (int)l);
        return s;
    }
    size_t n = l - offsetof(struct sockaddr_un, sun_path);
    if (a->sun_path[0] == 0) {
        char nm[110] = {0};
        memcpy(nm, a->sun_path + 1, n - 1);
        size_t pl = strlen(abs_name);
        if (!strncmp(nm, abs_name, pl))
            snprintf(s, 128, "@%s/len%d", nm + pl + 1, (int)l);
        else
            snprintf(s, 128, "@autobind%s/len%d", (n - 1 == 5 && strspn(nm, "0123456789abcdef") == 5) ? "5hex" : nm, (int)l);
        return s;
    }
    size_t dl = strlen(dir);
    if (!strncmp(a->sun_path, dir, dl))
        snprintf(s, 128, "P:%s/len%d", a->sun_path + dl + 1, (int)l);
    else
        snprintf(s, 128, "P?%s", a->sun_path);
    return s;
}

static const char *recv_from(int s, int flags) {
    static char b[4][200];
    static int k;
    char *o = b[k++ % 4];
    char buf[64];
    struct sockaddr_un a;
    socklen_t l = sizeof a;
    memset(&a, 0x55, sizeof a);
    long n = recvfrom(s, buf, sizeof buf - 1, flags, (struct sockaddr *)&a, &l);
    if (n < 0) return en(errno);
    buf[n] = 0;
    snprintf(o, 200, "%ld:%s from %s", n, buf, shown(&a, l));
    return o;
}

static void on_alarm(int s) {
    (void)s;
    printf("FAIL timeout: a call never returned (after %d cases)\n", cases);
    fflush(stdout);
    _exit(2);
}

static volatile int sigpipes;
static void on_pipe(int s) { (void)s; sigpipes++; }

static int poll1(int fd, short ev) {
    struct pollfd p = {fd, ev, 0};
    int r = poll(&p, 1, 0);
    return r < 0 ? -1 : p.revents;
}

static const char *pollbits(int fd, short ev) {
    static char b[4][64];
    static int k;
    char *s = b[k++ % 4];
    int r = poll1(fd, ev);
    s[0] = 0;
    if (r < 0) return "poll-error";
    if (r & POLLIN) strcat(s, "IN|");
    if (r & POLLOUT) strcat(s, "OUT|");
    if (r & POLLHUP) strcat(s, "HUP|");
    if (r & POLLERR) strcat(s, "ERR|");
    if (r & POLLRDHUP) strcat(s, "RDHUP|");
    if (!s[0]) return "none";
    s[strlen(s) - 1] = 0;
    return s;
}

// Sends one byte with an SCM_CREDENTIALS claim
static long send_cred(int s, const char *name, pid_t pid, uid_t uid, gid_t gid) {
    char byte = 'c';
    struct iovec iov = {&byte, 1};
    union { char buf[CMSG_SPACE(sizeof(struct ucred))]; struct cmsghdr al; } u;
    struct sockaddr_un a;
    socklen_t l = name ? mkaddr(&a, name) : 0;
    struct msghdr m = {0};
    m.msg_name = name ? &a : NULL;
    m.msg_namelen = l;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = sizeof u.buf;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_CREDENTIALS;
    c->cmsg_len = CMSG_LEN(sizeof(struct ucred));
    struct ucred cr = {pid, uid, gid};
    memcpy(CMSG_DATA(c), &cr, sizeof cr);
    return sendmsg(s, &m, 0);
}

// Receives one datagram with its credentials: "n pid=self|P uid=U gid=G" (P relative)
static const char *recv_cred(int s, pid_t self) {
    static char o[4][128];
    static int k;
    char *r = o[k++ % 4];
    char buf[16];
    struct iovec iov = {buf, sizeof buf};
    union { char buf[256]; struct cmsghdr al; } u;
    struct msghdr m = {0};
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = sizeof u.buf;
    long n = recvmsg(s, &m, MSG_DONTWAIT);
    if (n < 0) return en(errno);
    int found = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS) {
            struct ucred cr;
            memcpy(&cr, CMSG_DATA(c), sizeof cr);
            char p[24];
            if (cr.pid == self)
                strcpy(p, "self");
            else if (cr.pid == 1)
                strcpy(p, "1");
            else if (cr.pid == getppid())
                strcpy(p, "parent");
            else
                snprintf(p, sizeof p, "other");
            snprintf(r, 128, "%ld pid=%s uid=%d gid=%d", n, p, (int)cr.uid, (int)cr.gid);
            found = 1;
        }
    }
    if (!found) snprintf(r, 128, "%ld nocred", n);
    return r;
}

static void drain(int s) {
    char b[256];
    while (recv(s, b, sizeof b, MSG_DONTWAIT) >= 0) {}
}

// Child as uid 65534 (gid 65534): runs `f`, its exit code is the errno (0 success)
static int as_nobody(int (*f)(void *), void *arg) {
    pid_t p = fork();
    if (p == 0) {
        if (setgroups(0, NULL) < 0 && errno != EPERM) _exit(200);
        if (setresgid(65534, 65534, 65534) < 0 || setresuid(65534, 65534, 65534) < 0) _exit(201);
        _exit(f(arg));
    }
    int st;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 255;
}

static int send_r(void *name) {
    int s = dgram();
    return sendto_name(s, "n", 1, 0, (const char *)name) == 1 ? 0 : errno;
}

static int connect_r(void *name) {
    int s = dgram();
    struct sockaddr_un a;
    socklen_t l = mkaddr(&a, (const char *)name);
    return connect(s, (struct sockaddr *)&a, l) == 0 ? 0 : errno;
}

struct credarg { const char *name; pid_t pid; uid_t uid; gid_t gid; };
static int cred_r(void *p) {
    struct credarg *c = p;
    int s = dgram();
    return send_cred(s, c->name, c->pid ? c->pid : getpid(), c->uid, c->gid) == 1 ? 0 : errno;
}

// w26-n review 1 helpers

// sendmsg (not sendto) of one byte to `name`
static long sendmsg_name(int s, const char *name) {
    char byte = 'm';
    struct iovec iov = {&byte, 1};
    struct sockaddr_un a;
    socklen_t l = mkaddr(&a, name);
    struct msghdr m = {0};
    m.msg_name = &a;
    m.msg_namelen = l;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    return sendmsg(s, &m, 0);
}

static int sendmsg_r(void *name) {
    int s = dgram();
    return sendmsg_name(s, (const char *)name) == 1 ? 0 : errno;
}

// A child with real uid 65534, effective 65533, saved 65532 (no capabilities): sends to
// `name` plain (SO_PASSCRED shows the real IDs) and with claims of each of its IDs and of
// another; its exit code packs the claims' results (bit i: claim i refused)
static int realuid_child(const char *name) {
    pid_t p = fork();
    if (p == 0) {
        if (setgroups(0, NULL) < 0) _exit(200);
        if (setresgid(65534, 65533, 65532) < 0 || setresuid(65534, 65533, 65532) < 0) _exit(201);
        int s = dgram();
        if (sendto_name(s, "p", 1, 0, name) != 1) _exit(202);
        int bits = 0;
        uid_t claims[4] = {65534, 65533, 65532, 1234};
        for (int i = 0; i < 4; i++)
            if (send_cred(s, name, getpid(), claims[i], 65534) != 1) bits |= 1 << i;
        _exit(bits);
    }
    int st;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 255;
}

// A Landlocked child (every file system right of ABI 1 handled, no rule): sendto and
// sendmsg to path `name`; exit code: 100 no Landlock, else bit 0 sendto failed, bit 1
// sendmsg failed, bit 2 an open of the directory refused (Landlock in force)
static int landlock_r(void *name) {
    struct { uint64_t fs; } attr = {(1ULL << 13) - 1};
    int rs = syscall(444, &attr, sizeof attr, 0);
    if (rs < 0) return 100;
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (syscall(446, rs, 0) < 0) return 101;
    int bits = 0;
    int s = dgram();
    if (sendto_name(s, "l", 1, 0, (const char *)name) != 1) bits |= 1;
    if (sendmsg_name(s, (const char *)name) != 1) bits |= 2;
    if (open(dir, O_RDONLY | O_DIRECTORY) < 0) bits |= 4;
    return bits;
}

int main(int argc, char **argv) {
    probe = argc > 1 && !strcmp(argv[1], "-p");
    signal(SIGPIPE, on_pipe);
    signal(SIGALRM, on_alarm);
    alarm(240);
    snprintf(dir, sizeof dir, "/tmp/udg.%07d", (int)getpid());
    snprintf(abs_name, sizeof abs_name, "udg%07d", (int)getpid());
    mkdir(dir, 0755);
    chmod(dir, 0755);
    pid_t self = getpid();
    if (probe) printf("// unixdgram -p (uid %d)\n", (int)geteuid());

    // ---- a bound receiver, unbound and bound senders, path and abstract names
    int r = bound("r.sock");
    int s1 = dgram();
    int s2 = bound("s2.sock");
    int s3 = dgram();
    {
        struct sockaddr_un a;
        socklen_t l = mkaddr(&a, abstract("s3"));
        bind(s3, (struct sockaddr *)&a, l);
    }
    res("sendto.unbound", "%s", rv(sendto_name(s1, "one", 3, 0, "r.sock")));
    res("sendto.bound", "%s", rv(sendto_name(s2, "two!", 4, 0, "r.sock")));
    res("sendto.abstract_sender", "%s", rv(sendto_name(s3, "3", 1, 0, "r.sock")));
    res("sendto.empty", "%s", rv(sendto_name(s1, "", 0, 0, "r.sock")));
    res("fionread", "%s", ({ int v = -1; ioctl(r, FIONREAD, &v) < 0 ? en(errno) : rv(v); }));
    res("poll.r_in", "%s", pollbits(r, POLLIN | POLLOUT));
    res("poll.s1_out", "%s", pollbits(s1, POLLIN | POLLOUT));
    res("recv.1", "%s", recv_from(r, 0));
    res("recv.2", "%s", recv_from(r, 0));
    res("recv.3", "%s", recv_from(r, 0));
    res("recv.empty_dgram", "%s", recv_from(r, 0));
    res("recv.dontwait_empty", "%s", recv_from(r, MSG_DONTWAIT));
    res("poll.r_empty", "%s", pollbits(r, POLLIN | POLLOUT));

    // abstract receiver
    int ra = dgram();
    {
        struct sockaddr_un a;
        socklen_t l = mkaddr(&a, abstract("ra"));
        res("bind.abstract", "%s", rv(bind(ra, (struct sockaddr *)&a, l)));
        int dup = dgram();
        res("bind.abstract_inuse", "%s", rv(bind(dup, (struct sockaddr *)&a, l)));
        close(dup);
    }
    res("sendto.to_abstract", "%s", rv(sendto_name(s2, "abs", 3, 0, abstract("ra"))));
    res("recv.abstract", "%s", recv_from(ra, MSG_DONTWAIT));
    {
        struct sockaddr_un a;
        socklen_t l = sizeof a;
        getsockname(ra, (struct sockaddr *)&a, &l);
        res("getsockname.abstract", "%s", shown(&a, l));
        l = sizeof a;
        getsockname(s1, (struct sockaddr *)&a, &l);
        res("getsockname.unbound", "%s", shown(&a, l));
        l = sizeof a;
        getsockname(r, (struct sockaddr *)&a, &l);
        res("getsockname.path", "%s", shown(&a, l));
        l = sizeof a;
        res("getpeername.unconnected", "%s", rv(getpeername(r, (struct sockaddr *)&a, &l)));
    }

    // ---- errors finding the receiver
    res("sendto.noent", "%s", rv(sendto_name(s1, "x", 1, 0, "nothing.sock")));
    {
        char p[128];
        snprintf(p, sizeof p, "%s/file", dir);
        close(open(p, O_CREAT | O_WRONLY, 0666));
        res("sendto.regular_file", "%s", rv(sendto_name(s1, "x", 1, 0, "file")));
        int gone = bound("gone.sock");
        close(gone);
        res("sendto.closed_socket_node", "%s", rv(sendto_name(s1, "x", 1, 0, "gone.sock")));
    }
    res("sendto.abstract_none", "%s", rv(sendto_name(s1, "x", 1, 0, abstract("none"))));
    {
        int st = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        socklen_t l = mkaddr(&a, "stream.sock");
        bind(st, (struct sockaddr *)&a, l);
        listen(st, 4);
        res("sendto.stream_listener", "%s", rv(sendto_name(s1, "x", 1, 0, "stream.sock")));
        int d = dgram();
        res("connect.dgram_to_stream", "%s", rv(connect(d, (struct sockaddr *)&a, l)));
        close(d);
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        l = mkaddr(&a, "r.sock");
        res("connect.stream_to_dgram", "%s", rv(connect(c, (struct sockaddr *)&a, l)));
        close(c);
        // a stream socket's sendto with an address
        int c2 = socket(AF_UNIX, SOCK_STREAM, 0);
        res("stream.sendto_unconnected", "%s", rv(sendto_name(c2, "x", 1, MSG_NOSIGNAL, "stream.sock")));
        l = mkaddr(&a, "stream.sock");
        connect(c2, (struct sockaddr *)&a, l);
        res("stream.sendto_connected", "%s", rv(sendto_name(c2, "x", 1, MSG_NOSIGNAL, "stream.sock")));
        close(c2);
        close(st);
    }
    {
        struct sockaddr_un a = {0};
        a.sun_family = AF_INET;
        res("sendto.bad_family", "%s", rv(sendto(s1, "x", 1, 0, (struct sockaddr *)&a, sizeof a)));
        a.sun_family = AF_UNIX;
        res("sendto.short_addr", "%s", rv(sendto(s1, "x", 1, 0, (struct sockaddr *)&a, 1)));
        res("sendto.family_only", "%s", rv(sendto(s1, "x", 1, 0, (struct sockaddr *)&a, 2)));
    }
    // a path not NUL-terminated (addrlen exactly up to the name)
    {
        struct sockaddr_un a;
        socklen_t l = mkaddr(&a, "r.sock") - 1;
        res("sendto.no_nul", "%s", rv(sendto(s1, "nn", 2, 0, (struct sockaddr *)&a, l)));
        res("recv.no_nul", "%s", recv_from(r, MSG_DONTWAIT));
    }
    res("send.unconnected", "%s", rv(send(s1, "x", 1, 0)));
    res("write.unconnected", "%s", rv(write(s1, "x", 1)));

    // ---- permissions on the socket node
    {
        char p[128];
        snprintf(p, sizeof p, "%s/r.sock", dir);
        chmod(p, 0755);
        res("perm.sendto_no_write", "%s", en(as_nobody(send_r, "r.sock")));
        res("perm.connect_no_write", "%s", en(as_nobody(connect_r, "r.sock")));
        chmod(p, 0777);
        // (review 1: sendmsg finds the node as sendto does)
        chmod(p, 0755);
        res("perm.sendmsg_no_write", "%s", en(as_nobody(sendmsg_r, "r.sock")));
        chmod(p, 0777);
        res("perm.sendto_write", "%s", en(as_nobody(send_r, "r.sock")));
        drain(r);
        // a directory on the way without search permission
        char d2[128], p2[128];
        snprintf(d2, sizeof d2, "%s/closed", dir);
        mkdir(d2, 0700);
        int rc = bound("closed/r.sock");
        snprintf(p2, sizeof p2, "%s/closed/r.sock", dir);
        chmod(p2, 0777);
        res("perm.sendto_dir_no_search", "%s", en(as_nobody(send_r, "closed/r.sock")));
        close(rc);
    }

    // ---- sizes
    {
        int v = 0;
        socklen_t l = sizeof v;
        getsockopt(s1, SOL_SOCKET, SO_SNDBUF, &v, &l);
        res("sndbuf.default", "%d", v);
        l = sizeof v;
        getsockopt(r, SOL_SOCKET, SO_RCVBUF, &v, &l);
        res("rcvbuf.default", "%d", v);
        int big = v;
        (void)big;
        static char huge[300000];
        res("emsgsize.300000", "%s", rv(sendto_name(s1, huge, sizeof huge, 0, "r.sock")));
        l = sizeof v;
        getsockopt(s1, SOL_SOCKET, SO_SNDBUF, &v, &l);
        res("emsgsize.sndbuf-31", "%s", rv(sendto_name(s1, huge, v - 31, MSG_DONTWAIT, "r.sock")));
        res("emsgsize.sndbuf-32", "%s", rv(sendto_name(s1, huge, v - 32, MSG_DONTWAIT, "r.sock")));
        res("fionread.big", "%s", ({ int q = -1; ioctl(r, FIONREAD, &q) < 0 ? en(errno) : rv(q); }));
        drain(r);
        int x = dgram();
        v = 10000;
        setsockopt(x, SOL_SOCKET, SO_SNDBUF, &v, sizeof v);
        l = sizeof v;
        getsockopt(x, SOL_SOCKET, SO_SNDBUF, &v, &l);
        res("sndbuf.set10000", "%d", v);
        res("emsgsize.small_sndbuf", "%s", rv(sendto_name(x, huge, 19969, 0, "r.sock")));
        res("emsgsize.small_sndbuf_ok", "%s", rv(sendto_name(x, huge, 19968, 0, "r.sock")));
        drain(r);
        v = 1;
        setsockopt(x, SOL_SOCKET, SO_SNDBUF, &v, sizeof v);
        l = sizeof v;
        getsockopt(x, SOL_SOCKET, SO_SNDBUF, &v, &l);
        res("sndbuf.set1", "%d", v);
        v = 1;
        setsockopt(x, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
        l = sizeof v;
        getsockopt(x, SOL_SOCKET, SO_RCVBUF, &v, &l);
        res("rcvbuf.set1", "%d", v);
        close(x);
    }

    // ---- MSG_PEEK, MSG_TRUNC, short buffers, zero-length reads
    {
        sendto_name(s1, "hello", 5, 0, "r.sock");
        char b[8];
        long n = recv(r, b, sizeof b, MSG_PEEK);
        res("peek", "%ld:%.5s", n, b);
        n = recv(r, b, 2, MSG_PEEK | MSG_TRUNC);
        res("peek.trunc", "%ld", n);
        struct iovec iov = {b, 2};
        struct msghdr m = {0};
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        n = recvmsg(r, &m, 0);
        res("recvmsg.short", "%ld:%.2s flags=%s", n, b, (m.msg_flags & MSG_TRUNC) ? "TRUNC" : "0");
        res("recv.after_short", "%s", recv_from(r, MSG_DONTWAIT));
        sendto_name(s1, "abcdef", 6, 0, "r.sock");
        n = recv(r, b, 3, MSG_TRUNC);
        res("recv.trunc_flag", "%ld", n);
        sendto_name(s1, "zz", 2, 0, "r.sock");
        n = recv(r, b, 0, 0);
        res("recv.zero_len", "%ld", n);
        res("recv.after_zero", "%s", recv_from(r, MSG_DONTWAIT));
        sendto_name(s1, "rd", 2, 0, "r.sock");
        n = read(r, b, sizeof b);
        res("read.dgram", "%ld", n);
    }

    // ---- recvmsg: the sender's name, SCM_CREDENTIALS
    {
        int one = 1;
        setsockopt(r, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
        sendto_name(s1, "c", 1, 0, "r.sock");
        res("cred.plain", "%s", recv_cred(r, self));
        res("cred.claim_self", "%s", rv(send_cred(s1, "r.sock", self, getuid(), getgid())));
        res("cred.claim_self_recv", "%s", recv_cred(r, self));
        res("cred.claim_pid1_root", "%s", rv(send_cred(s1, "r.sock", 1, 0, 0)));
        res("cred.claim_pid1_root_recv", "%s", recv_cred(r, self));
        res("cred.claim_uid_root", "%s", rv(send_cred(s1, "r.sock", self, 1234, 4321)));
        res("cred.claim_uid_root_recv", "%s", recv_cred(r, self));
        struct credarg c1 = {"r.sock", 1, 65534, 65534};
        res("cred.nobody_claim_pid1", "%s", en(as_nobody(cred_r, &c1)));
        struct credarg c2 = {"r.sock", 0, 0, 0};
        res("cred.nobody_claim_root", "%s", en(as_nobody(cred_r, &c2)));
        struct credarg c3 = {"r.sock", 0, 65534, 65534};
        res("cred.nobody_claim_self", "%s", en(as_nobody(cred_r, &c3)));
        res("cred.nobody_recv", "%s", recv_cred(r, self));
        drain(r);
        // the sender with SO_PASSCRED, unbound: autobound
        int pc = dgram();
        setsockopt(pc, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
        sendto_name(pc, "a", 1, 0, "r.sock");
        res("autobind.passcred_sender", "%s", recv_from(r, MSG_DONTWAIT));
        close(pc);
        // (review 1: a sender whose real, effective and saved IDs differ, no capabilities:
        // SO_PASSCRED shows the real ones; it may claim any of its own, not another)
        drain(r);
        res("cred.realuid_claims", "refused=%d", realuid_child("r.sock"));
        res("cred.realuid_plain", "%s", recv_cred(r, self));
        res("cred.realuid_claim_real", "%s", recv_cred(r, self));
        res("cred.realuid_claim_eff", "%s", recv_cred(r, self));
        res("cred.realuid_claim_saved", "%s", recv_cred(r, self));
        res("cred.realuid_none_more", "%s", recv_cred(r, self));
        int zero = 0;
        setsockopt(r, SOL_SOCKET, SO_PASSCRED, &zero, sizeof zero);
        sendto_name(s1, "c", 1, 0, "r.sock");
        res("cred.off", "%s", recv_cred(r, self));
    }

    // ---- autobind by bind(addrlen = 2)
    {
        int ab = dgram();
        struct sockaddr_un a = {.sun_family = AF_UNIX};
        res("autobind.bind", "%s", rv(bind(ab, (struct sockaddr *)&a, 2)));
        socklen_t l = sizeof a;
        getsockname(ab, (struct sockaddr *)&a, &l);
        res("autobind.name", "%s", shown(&a, l));
        res("autobind.sendto_it", "%s", rv(sendto(s1, "q", 1, 0, (struct sockaddr *)&a, l)));
        res("autobind.recv", "%s", recv_from(ab, MSG_DONTWAIT));
        close(ab);
    }

    // ---- SCM_RIGHTS on an unconnected datagram
    {
        int p[2];
        pipe(p);
        char byte = 'f';
        struct iovec iov = {&byte, 1};
        union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr al; } u;
        struct sockaddr_un a;
        socklen_t l = mkaddr(&a, abstract("ra"));
        struct msghdr m = {0};
        m.msg_name = &a;
        m.msg_namelen = l;
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = u.buf;
        m.msg_controllen = sizeof u.buf;
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &p[1], sizeof(int));
        res("rights.send", "%s", rv(sendmsg(s1, &m, 0)));
        close(p[1]);
        char rb;
        union { char buf[64]; struct cmsghdr al; } u2;
        struct sockaddr_un from;
        struct iovec iov2 = {&rb, 1};
        struct msghdr m2 = {0};
        m2.msg_name = &from;
        m2.msg_namelen = sizeof from;
        m2.msg_iov = &iov2;
        m2.msg_iovlen = 1;
        m2.msg_control = u2.buf;
        m2.msg_controllen = sizeof u2.buf;
        long n = recvmsg(ra, &m2, MSG_DONTWAIT);
        int fd = -1;
        for (struct cmsghdr *x = CMSG_FIRSTHDR(&m2); x; x = CMSG_NXTHDR(&m2, x))
            if (x->cmsg_level == SOL_SOCKET && x->cmsg_type == SCM_RIGHTS) memcpy(&fd, CMSG_DATA(x), sizeof fd);
        int w = fd >= 0 && write(fd, "P", 1) == 1;
        char got = 0;
        if (fd >= 0) close(fd);
        read(p[0], &got, 1);
        res("rights.recv", "%ld from %s fd=%s pipe=%c", n, shown(&from, m2.msg_namelen), fd >= 0 ? "yes" : "no", w ? got : '-');
        close(p[0]);
    }

    // ---- connect: the default peer, who may send to whom
    {
        int c = dgram();
        struct sockaddr_un a;
        socklen_t l = mkaddr(&a, "r.sock");
        res("connect.dgram", "%s", rv(connect(c, (struct sockaddr *)&a, l)));
        struct sockaddr_un pa;
        socklen_t pl = sizeof pa;
        getpeername(c, (struct sockaddr *)&pa, &pl);
        res("connect.getpeername", "%s", shown(&pa, pl));
        res("connect.send", "%s", rv(send(c, "cs", 2, 0)));
        res("connect.write", "%s", rv(write(c, "cw", 2)));
        res("connect.recv1", "%s", recv_from(r, MSG_DONTWAIT));
        res("connect.recv2", "%s", recv_from(r, MSG_DONTWAIT));
        res("connect.sendto_other", "%s", rv(sendto_name(c, "o", 1, 0, abstract("ra"))));
        res("connect.recv_other", "%s", recv_from(ra, MSG_DONTWAIT));
        res("connect.noent", "%s", rv(({ int d = dgram(); struct sockaddr_un b; socklen_t bl = mkaddr(&b, "nothing.sock"); int x = connect(d, (struct sockaddr *)&b, bl); int e = errno; close(d); errno = e; x; })));
        // r connected to a third socket: others may not send to it
        int t = bound("t.sock");
        l = mkaddr(&a, "t.sock");
        res("connect.r_to_t", "%s", rv(connect(r, (struct sockaddr *)&a, l)));
        res("eperm.not_its_peer", "%s", rv(sendto_name(s1, "e", 1, 0, "r.sock")));
        res("eperm.connected_not_peer", "%s", rv(send(c, "e", 1, 0)));
        res("eperm.peer_may", "%s", rv(sendto_name(t, "t", 1, 0, "r.sock")));
        res("eperm.recv", "%s", recv_from(r, MSG_DONTWAIT));
        // AF_UNSPEC: dissolved
        struct sockaddr un = {.sa_family = AF_UNSPEC};
        res("connect.unspec", "%s", rv(connect(r, &un, sizeof un)));
        res("connect.unspec_send", "%s", rv(send(r, "x", 1, 0)));
        res("connect.after_unspec_others_may", "%s", rv(sendto_name(s1, "u", 1, 0, "r.sock")));
        drain(r);
        // reconnect to another
        res("connect.again", "%s", rv(connect(c, (struct sockaddr *)&a, l)));
        res("connect.again_send", "%s", rv(send(c, "ag", 2, 0)));
        res("connect.again_recv", "%s", recv_from(t, MSG_DONTWAIT));
        // the peer closes
        close(t);
        res("peer_closed.send", "%s", rv(send(c, "x", 1, 0)));
        res("peer_closed.send2", "%s", rv(send(c, "x", 1, 0)));
        res("peer_closed.poll", "%s", pollbits(c, POLLIN | POLLOUT));
        close(c);
    }

    // ---- socketpair
    {
        int sv[2];
        res("socketpair", "%s", rv(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)));
        send(sv[0], "ab", 2, 0);
        send(sv[0], "cde", 3, 0);
        res("pair.recv1", "%s", recv_from(sv[1], MSG_DONTWAIT));
        res("pair.recv2", "%s", recv_from(sv[1], MSG_DONTWAIT));
        struct sockaddr_un a;
        socklen_t l = sizeof a;
        res("pair.getpeername", "%s", rv(getpeername(sv[0], (struct sockaddr *)&a, &l)));
        res("pair.getpeername_name", "%s", shown(&a, l));
        struct ucred cr;
        l = sizeof cr;
        getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &cr, &l);
        res("pair.peercred", "pid=%s uid=%d", cr.pid == self ? "self" : "other", (int)cr.uid);
        res("pair.sendto_other", "%s", rv(sendto_name(sv[0], "po", 2, 0, abstract("ra"))));
        res("pair.recv_other", "%s", recv_from(ra, MSG_DONTWAIT));
        res("pair.other_to_pair", "%s", rv(({ struct sockaddr_un b; socklen_t bl = sizeof b; getsockname(sv[1], (struct sockaddr *)&b, &bl); sendto(s1, "x", 1, 0, (struct sockaddr *)&b, bl); })));
        send(sv[1], "back", 4, 0);
        res("pair.poll_both", "%s %s", pollbits(sv[0], POLLIN | POLLOUT), pollbits(sv[1], POLLIN | POLLOUT));
        close(sv[1]);
        res("pair.closed_poll", "%s", pollbits(sv[0], POLLIN | POLLOUT));
        res("pair.closed_recv_queued", "%s", recv_from(sv[0], MSG_DONTWAIT));
        res("pair.closed_recv", "%s", recv_from(sv[0], MSG_DONTWAIT));
        res("pair.closed_send", "%s", rv(send(sv[0], "x", 1, MSG_DONTWAIT)));
        res("pair.closed_send2", "%s", rv(send(sv[0], "x", 1, MSG_DONTWAIT)));
        close(sv[0]);
        // the queue limit does not apply between two connected to each other
        socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
        int n = 0;
        while (n < 5000 && send(sv[0], "q", 1, MSG_DONTWAIT) == 1) n++;
        res("pair.fill_1byte", "%s", n > 100 ? "more than 100" : rv(n));
        res("pair.fill_errno", "%s", n < 5000 ? en(errno) : "none");
        close(sv[0]);
        close(sv[1]);
        socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
        shutdown(sv[0], SHUT_WR);
        sigpipes = 0;
        res("pair.shut_wr_send", "%s", rv(send(sv[0], "x", 1, 0)));
        res("pair.shut_wr_sigpipe", "%d", sigpipes);
        res("pair.shut_wr_peer_poll", "%s", pollbits(sv[1], POLLIN | POLLOUT));
        res("pair.shut_wr_peer_send", "%s", rv(send(sv[1], "y", 1, MSG_DONTWAIT)));
        res("pair.shut_wr_self_recv", "%s", recv_from(sv[0], MSG_DONTWAIT));
        close(sv[0]);
        close(sv[1]);
    }

    // ---- shutdown on an unconnected receiver
    {
        int q = bound("q.sock");
        res("shutdown.unconnected", "%s", rv(shutdown(q, SHUT_RD)));
        res("shutdown.recv", "%s", recv_from(q, MSG_DONTWAIT));
        sigpipes = 0;
        res("shutdown.sendto_it", "%s", rv(sendto_name(s1, "x", 1, 0, "q.sock")));
        res("shutdown.sigpipe", "%d", sigpipes);
        res("shutdown.poll", "%s", pollbits(q, POLLIN | POLLOUT));
        int w = dgram();
        shutdown(w, SHUT_WR);
        sigpipes = 0;
        res("shutdown.wr_sendto", "%s", rv(sendto_name(w, "x", 1, 0, "r.sock")));
        res("shutdown.wr_sigpipe", "%d", sigpipes);
        res("shutdown.bad_how", "%s", rv(shutdown(w, 7)));
        close(w);
        close(q);
    }

    // ---- the receive queue limit
    {
        int lim = -1;
        FILE *f = fopen("/proc/sys/net/unix/max_dgram_qlen", "r");
        if (f) {
            fscanf(f, "%d", &lim);
            fclose(f);
        }
        res("qlen.sysctl_readable", "%s", lim >= 0 ? "yes" : "no");
        int q = bound("full.sock");
        int w = dgram();
        // (the largest send buffer, 554 small datagrams: the queue limit comes first also
        // with Ubuntu's 512)
        int big = 1 << 20;
        setsockopt(w, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
        int n = 0;
        while (n < 100000 && sendto_name(w, "q", 1, MSG_DONTWAIT, "full.sock") == 1) n++;
        int e = errno;
        res("qlen.fill", "%s", n == lim + 1 ? "max_dgram_qlen+1" : rv(n));
        res("qlen.fill_errno", "%s", en(e));
        int w2 = dgram();
        res("qlen.other_sender", "%s", rv(sendto_name(w2, "q", 1, MSG_DONTWAIT, "full.sock")));
        // a connected sender: not writable while the receiver is full
        struct sockaddr_un a;
        socklen_t l = mkaddr(&a, "full.sock");
        connect(w2, (struct sockaddr *)&a, l);
        res("qlen.connected_poll_full", "%s", pollbits(w2, POLLOUT));
        // (an unconnected sender with little in flight: writable whatever its receiver
        // holds; `w` itself may hold a quarter of its buffer by now with a long queue)
        int w3 = dgram();
        sendto_name(w3, "q", 1, MSG_DONTWAIT, "full.sock");
        res("qlen.unconnected_poll_full", "%s", pollbits(w3, POLLOUT));
        close(w3);
        int ep = epoll_create1(0);
        struct epoll_event ev = {.events = EPOLLOUT | EPOLLET, .data.u32 = 7};
        epoll_ctl(ep, EPOLL_CTL_ADD, w2, &ev);
        struct epoll_event out;
        res("qlen.epoll_full", "%d", epoll_wait(ep, &out, 1, 0));
        char b[4];
        recv(q, b, 1, 0);
        res("qlen.connected_poll_after_read", "%s", pollbits(w2, POLLOUT));
        res("qlen.epoll_after_read", "%d", epoll_wait(ep, &out, 1, 100));
        res("qlen.send_after_read", "%s", rv(send(w2, "q", 1, MSG_DONTWAIT)));
        res("qlen.send_full_again", "%s", rv(send(w2, "q", 1, MSG_DONTWAIT)));
        close(ep);
        // a blocking sender waits until the reader takes one
        pid_t p = fork();
        if (p == 0) {
            struct timespec ts = {0, 300 * 1000 * 1000};
            nanosleep(&ts, NULL);
            char c;
            recv(q, &c, 1, 0);
            _exit(0);
        }
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        long sr = sendto_name(w, "B", 1, 0, "full.sock");
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        res("qlen.blocked_sender", "%s waited=%s", rv(sr), ms >= 200 ? "yes" : "no");
        waitpid(p, NULL, 0);
        // the receiver closes: a blocked sender fails
        drain(q);
        n = 0;
        while (n < 100000 && sendto_name(w, "q", 1, MSG_DONTWAIT, "full.sock") == 1) n++;
        p = fork();
        if (p == 0) {
            struct timespec ts = {0, 300 * 1000 * 1000};
            nanosleep(&ts, NULL);
            _exit(0);
        }
        // (the receiver goes when this process closes it while the sender waits: done from
        // a thread-less trick: the child holds no copy, so close here after a delay in a
        // second child that sends)
        pid_t s = fork();
        if (s == 0) {
            close(q);
            long x = sendto_name(w, "Z", 1, 0, "full.sock");
            _exit(x == 1 ? 0 : errno);
        }
        struct timespec ts = {0, 300 * 1000 * 1000};
        nanosleep(&ts, NULL);
        close(q);
        char qp[128];
        snprintf(qp, sizeof qp, "%s/full.sock", dir);
        int st;
        waitpid(s, &st, 0);
        res("qlen.blocked_sender_receiver_closed", "%s", WIFEXITED(st) ? en(WEXITSTATUS(st)) : "killed");
        waitpid(p, NULL, 0);
        close(w);
        close(w2);
    }

    // ---- many senders, one receiver (processes)
    {
        int q = bound("many.sock");
        int kids = 8, each = 50;
        for (int k = 0; k < kids; k++) {
            if (fork() == 0) {
                int s = dgram();
                for (int i = 0; i < each; i++) {
                    char m[16];
                    int len = snprintf(m, sizeof m, "%d:%d", k, i);
                    if (sendto_name(s, m, len, 0, "many.sock") != len) _exit(1);
                }
                _exit(0);
            }
        }
        int got = 0, bad = 0, last[8];
        for (int k = 0; k < 8; k++) last[k] = -1;
        while (got < kids * each) {
            char b[16];
            long n = recv(q, b, sizeof b - 1, 0);
            if (n <= 0) { bad++; break; }
            b[n] = 0;
            int k, i;
            if (sscanf(b, "%d:%d", &k, &i) != 2 || k < 0 || k >= kids || i != last[k] + 1) bad++;
            else last[k] = i;
            got++;
        }
        int ok = 1;
        for (int k = 0; k < kids; k++) {
            int st;
            wait(&st);
            if (!WIFEXITED(st) || WEXITSTATUS(st)) ok = 0;
        }
        res("many.senders", "%d got, %d out of order, senders %s", got, bad, ok ? "ok" : "failed");
        close(q);
    }

    // ---- sendmmsg to two receivers, recvmmsg
    {
        int qa = bound("ma.sock"), qb = bound("mb.sock");
        struct sockaddr_un a1, a2;
        socklen_t l1 = mkaddr(&a1, "ma.sock"), l2 = mkaddr(&a2, "mb.sock");
        struct iovec v1 = {"m1", 2}, v2 = {"m22", 3};
        struct mmsghdr mm[2] = {0};
        mm[0].msg_hdr.msg_name = &a1;
        mm[0].msg_hdr.msg_namelen = l1;
        mm[0].msg_hdr.msg_iov = &v1;
        mm[0].msg_hdr.msg_iovlen = 1;
        mm[1].msg_hdr.msg_name = &a2;
        mm[1].msg_hdr.msg_namelen = l2;
        mm[1].msg_hdr.msg_iov = &v2;
        mm[1].msg_hdr.msg_iovlen = 1;
        long mr = sendmmsg(s2, mm, 2, 0);
        res("sendmmsg", "%s lens %u %u", rv(mr), mm[0].msg_len, mm[1].msg_len);
        res("sendmmsg.recv_a", "%s", recv_from(qa, MSG_DONTWAIT));
        res("sendmmsg.recv_b", "%s", recv_from(qb, MSG_DONTWAIT));
        sendto_name(s2, "x1", 2, 0, "ma.sock");
        sendto_name(s2, "x22", 3, 0, "ma.sock");
        char b1[8], b2[8];
        struct sockaddr_un f1, f2;
        struct iovec r1 = {b1, 8}, r2 = {b2, 8};
        struct mmsghdr rm[2] = {0};
        rm[0].msg_hdr.msg_name = &f1;
        rm[0].msg_hdr.msg_namelen = sizeof f1;
        rm[0].msg_hdr.msg_iov = &r1;
        rm[0].msg_hdr.msg_iovlen = 1;
        rm[1].msg_hdr.msg_name = &f2;
        rm[1].msg_hdr.msg_namelen = sizeof f2;
        rm[1].msg_hdr.msg_iov = &r2;
        rm[1].msg_hdr.msg_iovlen = 1;
        int n = recvmmsg(qa, rm, 2, MSG_DONTWAIT, NULL);
        // (Linux takes both; one at a time is allowed too: the rest stays queued)
        if (n == 1) n += recvmmsg(qa, rm + 1, 1, MSG_DONTWAIT, NULL) == 1;
        res("recvmmsg", "%d lens %u %u from %s", n, rm[0].msg_len, rm[1].msg_len, shown(&f1, rm[0].msg_hdr.msg_namelen));
        close(qa);
        close(qb);
    }

    // ---- the receiver's node removed: the name is gone, the socket still receives through
    // a connected peer
    {
        int q = bound("rm.sock");
        int c = dgram();
        struct sockaddr_un a;
        socklen_t l = mkaddr(&a, "rm.sock");
        connect(c, (struct sockaddr *)&a, l);
        unlink(a.sun_path);
        res("unlinked.sendto", "%s", rv(sendto_name(s1, "x", 1, 0, "rm.sock")));
        res("unlinked.connected_send", "%s", rv(send(c, "y", 1, 0)));
        res("unlinked.recv", "%s", recv_from(q, MSG_DONTWAIT));
        // a new socket bound to the same path is another receiver
        int q2 = bound("rm.sock");
        res("rebound.sendto", "%s", rv(sendto_name(s1, "z", 1, 0, "rm.sock")));
        res("rebound.recv_new", "%s", recv_from(q2, MSG_DONTWAIT));
        res("rebound.recv_old", "%s", recv_from(q, MSG_DONTWAIT));
        close(q);
        close(q2);
        close(c);
    }

    // ---- the sender closed before the datagram is read: its name is still given
    {
        int q = bound("late.sock");
        int s = bound("late_s.sock");
        sendto_name(s, "L", 1, 0, "late.sock");
        close(s);
        res("sender_closed.recv", "%s", recv_from(q, MSG_DONTWAIT));
        close(q);
    }

    // ---- review 1: a path name is its node: a new node that took the number of an unlinked
    // one (ZFS hands numbers out again) is not the old socket's (Linux: ECONNREFUSED)
    {
        int old = bound("reuse_a.sock");
        char pa[128], pb[160];
        snprintf(pa, sizeof pa, "%s/reuse_a.sock", dir);
        struct stat sa;
        stat(pa, &sa);
        unlink(pa);
        res("reuse.old_path", "%s", rv(sendto_name(s1, "o", 1, 0, "reuse_a.sock")));
        long last = 0;
        int same = 0;
        for (int i = 0; i < 64; i++) {
            snprintf(pb, sizeof pb, "%s/reuse_b%d.sock", dir, i);
            if (mknod(pb, S_IFSOCK | 0777, 0) < 0) break;
            struct stat sb;
            stat(pb, &sb);
            char nb[32];
            snprintf(nb, sizeof nb, "reuse_b%d.sock", i);
            last = sendto_name(s1, "n", 1, 0, nb);
            if (last >= 0 || errno != ECONNREFUSED) break;
            same += sb.st_ino == sa.st_ino;
        }
        res("reuse.new_nodes", "%s", rv(last));
        // (whether a number came again is the file system's: not compared)
        if (!probe) printf("     (reuse: %d of the new nodes took the old number)\n", same);
        res("reuse.old_socket_empty", "%s", recv_from(old, MSG_DONTWAIT));
        close(old);
    }

    // ---- review 1: socket nodes on a tmpfs (another mount) reach no socket of the pool
    {
        pid_t p = fork();
        if (p == 0) {
            char m[128], q[160];
            snprintf(m, sizeof m, "%s/mnt", dir);
            mkdir(m, 0755);
            if (unshare(CLONE_NEWNS) < 0 || mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 || mount("tmpfs", m, "tmpfs", 0, "size=1m") < 0) _exit(100);
            int s = dgram(), refused = 0;
            for (int i = 0; i < 32; i++) {
                snprintf(q, sizeof q, "%s/n%d", m, i);
                if (mknod(q, S_IFSOCK | 0777, 0) < 0) _exit(101);
                char nm[32];
                snprintf(nm, sizeof nm, "mnt/n%d", i);
                refused += sendto_name(s, "t", 1, 0, nm) < 0 && errno == ECONNREFUSED;
            }
            int t = bound("mnt/live.sock");
            long ok = sendto_name(s, "t", 1, 0, "mnt/live.sock");
            char b[4];
            _exit(refused == 32 && ok == 1 && recv(t, b, sizeof b, MSG_DONTWAIT) == 1 ? 0 : 102);
        }
        int st;
        waitpid(p, &st, 0);
        res("tmpfs.nodes_refused_live_ok", "%d", WIFEXITED(st) ? WEXITSTATUS(st) : 255);
        drain(r);
    }

    // ---- review 1: Landlock (Linux's) does not restrict sends to path sockets: sendto and
    // sendmsg alike
    {
        res("landlock.sendto_sendmsg", "bits=%d", as_nobody(landlock_r, "r.sock"));
        res("landlock.received", "%s", recv_from(r, MSG_DONTWAIT));
        res("landlock.received2", "%s", recv_from(r, MSG_DONTWAIT));
    }

    // ---- review 1: a flood of datagrams from unprivileged users (review 2: three, together
    // past what all unprivileged datagrams may take on Hydra; many senders, receivers that
    // never read) leaves connections working: a stream pair and a new connection carry
    // their bytes, a root datagram gets through
    {
        char fd2[128];
        snprintf(fd2, sizeof fd2, "%s/flood", dir);
        mkdir(fd2, 0777);
        chmod(fd2, 0777);
        int pfd[2];
        pipe(pfd);
        pid_t fp[3];
        for (int u = 0; u < 3; u++) {
        uid_t id = 65534 - u;
        pid_t p = fork();
        fp[u] = p;
        if (p == 0) {
            close(pfd[0]);
            struct rlimit rl = {4096, 4096};
            setrlimit(RLIMIT_NOFILE, &rl);
            if (setgroups(0, NULL) < 0 || setresgid(id, id, id) < 0 || setresuid(id, id, id) < 0) _exit(201);
            int rcv[64];
            char nm[64];
            for (int i = 0; i < 64; i++) {
                snprintf(nm, sizeof nm, "flood/u%d_r%d.sock", u, i);
                rcv[i] = bound(nm);
            }
            static char big[200000];
            long sent = 0;
            for (int k = 0; k < 1500; k++) {
                int s = dgram();
                if (s < 0) break;
                int one = 425984;
                setsockopt(s, SOL_SOCKET, SO_SNDBUF, &one, sizeof one);
                snprintf(nm, sizeof nm, "flood/u%d_r%d.sock", u, k % 64);
                for (int j = 0; j < 4; j++) {
                    long n = sendto_name(s, big, j == 0 ? 200000 : 4096, MSG_DONTWAIT, nm);
                    if (n < 0) break;
                    sent += n;
                }
            }
            write(pfd[1], "x", 1);
            pause();
            _exit(0);
        }
        }
        close(pfd[1]);
        char x;
        for (int u = 0; u < 3; u++)
            read(pfd[0], &x, 1);
        close(pfd[0]);
        // a stream pair carries 1 MiB
        int sp[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
        static char chunk[65536];
        long moved = 0;
        for (int i = 0; i < 16; i++) {
            long w = send(sp[0], chunk, sizeof chunk, MSG_DONTWAIT);
            if (w <= 0) break;
            long got = 0;
            while (got < w) {
                long n = recv(sp[1], chunk, sizeof chunk, 0);
                if (n <= 0) break;
                got += n;
            }
            moved += got;
        }
        res("flood.stream_pair", "%s", moved == 16 * 65536 ? "1MiB" : rv(moved));
        // a new connection to a listener
        int l = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        socklen_t al = mkaddr(&a, "flood_l.sock");
        bind(l, (struct sockaddr *)&a, al);
        listen(l, 4);
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        long cr = connect(c, (struct sockaddr *)&a, al);
        int acc = accept(l, NULL, NULL);
        long w = send(c, "dbus", 4, 0);
        char b4[8] = {0};
        long rn = acc >= 0 ? recv(acc, b4, sizeof b4, 0) : -1;
        res("flood.stream_connect", "connect=%s send=%s recv=%s", rv(cr), rv(w), rv(rn));
        // a root datagram to a root receiver
        int fr = bound("flood_root.sock");
        res("flood.root_dgram", "%s", rv(sendto_name(s1, "R", 1, MSG_DONTWAIT, "flood_root.sock")));
        res("flood.root_dgram_recv", "%s", recv_from(fr, MSG_DONTWAIT));
        close(fr);
        close(acc);
        close(c);
        close(l);
        close(sp[0]);
        close(sp[1]);
        for (int u = 0; u < 3; u++) {
            kill(fp[u], SIGKILL);
            waitpid(fp[u], NULL, 0);
        }
    }

    // ---- /proc/net/unix lists a bound datagram socket
    {
        int q = bound("listed.sock");
        FILE *f = fopen("/proc/net/unix", "r");
        char line[512];
        int found = 0;
        while (f && fgets(line, sizeof line, f))
            if (strstr(line, "listed.sock")) {
                unsigned long num;
                unsigned rc, proto, flags, type, st;
                if (sscanf(line, "%lx: %x %x %x %x %x", &num, &rc, &proto, &flags, &type, &st) == 6) found = type * 10 + st;
            }
        if (f) fclose(f);
        res("procnet.listed", "type*10+st=%d", found);
        close(q);
    }

    close(r);
    close(s1);
    close(s2);
    close(s3);
    close(ra);
    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    system(cmd);
    if (!probe) printf("%s: %d cases, %d failed\n", fails ? "FAILED" : "PASSED", cases, fails);
    return fails ? 1 : 0;
}
