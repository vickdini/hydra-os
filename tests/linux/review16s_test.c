// wave16 GS review round 1: checks of the fixes, the same on Linux and on Hydra.
//   gcc -O1 -w -pthread -o rev16s review16s_test.c   (run as root: it makes namespaces)
// Each check prints "ok <name>" or "FAIL <name> ..."; the last line is REV16S-OK or
// REV16S-FAIL <count>.
//  1. after unshare(USER|NET), CAP_NET_ADMIN does not reach the first namespace's links
//     (RTM_NEWLINK veth with IFLA_NET_NS_PID 1: EPERM), but does reach its own (lo up)
//  2. a socket made before unshare(USER|NET) cannot bind a port below 1024; one made after can
//  3. dup2 to the top of the hard RLIMIT_NOFILE, fork, close; poll with nfds above the
//     limit is EINVAL; select with a huge nfds still answers
//  5. (round 2) the same as 1/2 under a seccomp filter (the kernel's ordinary call path):
//     lo comes up, a low port binds, SO_MARK (CAP_NET_ADMIN) is set, in its own namespace
//  6. (round 2) netlink ports are per protocol: a routing and a uevent socket both get the
//     pid, a second routing socket another port
//  7. (round 2) /proc/sysvipc/shm shows the creator as the reader's PID namespace numbers it
//  4. in a PID namespace: wait4 answers the child's number there, SO_PEERCRED and
//     SCM_CREDENTIALS show the peer's number there, /proc/thread-self is pid/task/tid there
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(name, cond, ...)                         \
    do {                                               \
        if (cond) {                                    \
            printf("ok %s\n", name);                   \
        } else {                                       \
            printf("FAIL %s: ", name);                 \
            printf(__VA_ARGS__);                       \
            printf("\n");                              \
            fails++;                                   \
        }                                              \
        fflush(stdout);                                \
    } while (0)

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        if (write(fd, text, strlen(text)) < 0) {
        }
        close(fd);
    }
}

// Maps root of a new user namespace to the caller's ids (as bubblewrap does).
static int enter_userns(int extra) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | extra) != 0)
        return -errno;
    char b[64];
    write_file("/proc/self/setgroups", "deny");
    snprintf(b, sizeof b, "0 %u 1", uid);
    write_file("/proc/self/uid_map", b);
    snprintf(b, sizeof b, "0 %u 1", gid);
    write_file("/proc/self/gid_map", b);
    return 0;
}

static void put_attr(struct nlmsghdr *h, int type, const void *data, int len) {
    struct rtattr *a = (struct rtattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    if (len)
        memcpy(RTA_DATA(a), data, len);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}

static struct rtattr *nest_start(struct nlmsghdr *h, int type) {
    struct rtattr *a = (struct rtattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    put_attr(h, type, NULL, 0);
    return a;
}

static void nest_end(struct nlmsghdr *h, struct rtattr *a) {
    a->rta_len = (char *)h + h->nlmsg_len - (char *)a;
}

// One routing request; the answer's error (0: done).
static int rtnl_ask(int s, struct nlmsghdr *h) {
    struct sockaddr_nl to = {.nl_family = AF_NETLINK};
    if (sendto(s, h, h->nlmsg_len, 0, (struct sockaddr *)&to, sizeof to) < 0)
        return -errno;
    char buf[4096];
    int n = recv(s, buf, sizeof buf, 0);
    if (n < 0)
        return -errno;
    struct nlmsghdr *r = (struct nlmsghdr *)buf;
    if (r->nlmsg_type == NLMSG_ERROR)
        return ((struct nlmsgerr *)NLMSG_DATA(r))->error;
    return 0;
}

// RTM_NEWLINK veth `name` (peer `peer`), the first end in the namespace of process `pid`
// (0: the caller's).
static int make_veth(int s, const char *name, const char *peer, int pid) {
    char buf[1024] = {0};
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    h->nlmsg_type = RTM_NEWLINK;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    h->nlmsg_seq = 1;
    put_attr(h, IFLA_IFNAME, name, strlen(name) + 1);
    if (pid)
        put_attr(h, IFLA_NET_NS_PID, &pid, 4);
    struct rtattr *li = nest_start(h, IFLA_LINKINFO);
    put_attr(h, IFLA_INFO_KIND, "veth", 5);
    struct rtattr *data = nest_start(h, IFLA_INFO_DATA);
    struct rtattr *p = nest_start(h, VETH_INFO_PEER);
    h->nlmsg_len += sizeof(struct ifinfomsg);
    put_attr(h, IFLA_IFNAME, peer, strlen(peer) + 1);
    nest_end(h, p);
    nest_end(h, data);
    nest_end(h, li);
    return rtnl_ask(s, h);
}

static int del_link(int s, const char *name) {
    char buf[256] = {0};
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    h->nlmsg_type = RTM_DELLINK;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    put_attr(h, IFLA_IFNAME, name, strlen(name) + 1);
    return rtnl_ask(s, h);
}

static int bind_port(int s, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    return bind(s, (struct sockaddr *)&a, sizeof a) == 0 ? 0 : -errno;
}

// ---- 1 and 2: in a child, so the test's own namespaces stay as they were ----
static int net_child(void) {
    int before = socket(AF_INET, SOCK_STREAM, 0);
    int r = enter_userns(CLONE_NEWNET);
    if (r) {
        printf("FAIL unshare: %d\n", r);
        return 1;
    }
    int rt = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    r = make_veth(rt, "rv16a", "rv16b", 1);
    CHECK("netns_newlink_into_first_ns_eperm", r == -EPERM, "veth into pid 1's namespace: %d", r);
    if (r == 0) {
        // (the hole was open: take the link away again)
        int dummy = del_link(rt, "rv16a");
        (void)dummy;
    }
    r = make_veth(rt, "rv16c", "rv16d", getpid());
    CHECK("netns_newlink_own_ns_ok", r == 0 || r == -EOPNOTSUPP, "veth in its own namespace: %d", r);
    if (r == 0)
        del_link(rt, "rv16c");
    r = bind_port(before, 81);
    CHECK("netns_old_socket_bind_low_port_eacces", r == -EACCES, "bind :81 on a first-namespace socket: %d", r);
    int after = socket(AF_INET, SOCK_STREAM, 0);
    r = bind_port(after, 81);
    CHECK("netns_own_socket_bind_low_port_ok", r == 0, "bind :81 in its own namespace: %d", r);
    return fails;
}

// ---- 5: under a seccomp filter (allow everything), in a child ----
static int seccomp_child(void) {
    struct sock_filter f[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
    struct sock_fprog prog = {1, f};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        printf("FAIL seccomp_install: %d\n", errno);
        return 1;
    }
    int r = enter_userns(CLONE_NEWNET);
    if (r) {
        printf("FAIL seccomp_unshare: %d\n", r);
        return 1;
    }
    int rt = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    char buf[256] = {0};
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    h->nlmsg_type = RTM_NEWLINK;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    struct ifinfomsg *ifi = NLMSG_DATA(h);
    ifi->ifi_family = AF_UNSPEC;
    ifi->ifi_index = if_nametoindex("lo");
    ifi->ifi_flags = IFF_UP;
    ifi->ifi_change = IFF_UP;
    r = rtnl_ask(rt, h);
    CHECK("seccomp_netns_lo_up", r == 0, "lo up: %d", r);
    int s2 = socket(AF_INET, SOCK_STREAM, 0);
    r = bind_port(s2, 81);
    CHECK("seccomp_netns_bind_low_port", r == 0, "bind :81: %d", r);
    int mark = 7;
    r = setsockopt(s2, SOL_SOCKET, SO_MARK, &mark, sizeof mark);
    CHECK("seccomp_netns_so_mark", r == 0, "SO_MARK: %d errno %d", r, errno);
    return fails;
}

// ---- 6 ----
static unsigned nl_port(int proto) {
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, proto);
    struct sockaddr_nl a = {.nl_family = AF_NETLINK};
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) != 0)
        return 0;
    socklen_t l = sizeof a;
    getsockname(s, (struct sockaddr *)&a, &l);
    return a.nl_pid;
}

static void netlink_ports(void) {
    unsigned me = getpid();
    unsigned r1 = nl_port(NETLINK_ROUTE);
    unsigned u1 = nl_port(NETLINK_KOBJECT_UEVENT);
    unsigned r2 = nl_port(NETLINK_ROUTE);
    CHECK("netlink_route_port_is_pid", r1 == me, "route port %u, pid %u", r1, me);
    CHECK("netlink_uevent_port_is_pid", u1 == me, "uevent port %u, pid %u", u1, me);
    CHECK("netlink_second_route_port_other", r2 != 0 && r2 != me, "second route port %u", r2);
}

// ---- 3 ----
static void fd_checks(void) {
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    struct rlimit want = {rl.rlim_max, rl.rlim_max};
    int r = setrlimit(RLIMIT_NOFILE, &want);
    CHECK("nofile_raise_soft_to_hard", r == 0, "setrlimit to %lu: %d", (unsigned long)rl.rlim_max, errno);
    int top = (int)rl.rlim_max - 1;
    r = dup2(0, top);
    CHECK("dup2_top_of_hard_limit", r == top, "dup2(0, %d): %d errno %d", top, r, errno);
    pid_t c = fork();
    if (c == 0)
        _exit(fcntl(top, F_GETFD) >= 0 ? 0 : 3);
    int st = -1;
    waitpid(c, &st, 0);
    CHECK("fork_keeps_top_descriptor", WIFEXITED(st) && WEXITSTATUS(st) == 0, "child status %x", st);
    // lowest free still the low end
    int low = dup(0);
    CHECK("dup_still_lowest", low >= 0 && low < 64, "dup: %d", low);
    close(low);
    close(top);
    // poll: nfds above RLIMIT_NOFILE
    struct rlimit small = {256, rl.rlim_max};
    setrlimit(RLIMIT_NOFILE, &small);
    static struct pollfd many[512];
    for (int i = 0; i < 512; i++)
        many[i].fd = -1;
    r = poll(many, 512, 0);
    CHECK("poll_nfds_above_limit_einval", r == -1 && errno == EINVAL, "poll(512 entries) with limit 256: %d errno %d", r, errno);
    r = poll(many, 200, 0);
    CHECK("poll_nfds_below_limit_ok", r == 0, "poll(200 entries): %d errno %d", r, errno);
    setrlimit(RLIMIT_NOFILE, &rl);
    // select: a huge nfds (the sets are read only up to the table)
    int p[2];
    if (pipe(p) != 0) {
        CHECK("pipe", 0, "pipe: %d", errno);
        return;
    }
    write(p[1], "x", 1);
    fd_set *rs = calloc(1, (1 << 20) / 8);
    FD_SET(p[0], rs);
    struct timeval tv = {0, 0};
    r = select(1 << 16, rs, NULL, NULL, &tv);
    CHECK("select_large_nfds", r == 1 && FD_ISSET(p[0], rs), "select(65536): %d errno %d", r, errno);
    free(rs);
    close(p[0]);
    close(p[1]);
}

// ---- 4 ----
static int pidns_child(void) {
    // (the init of the namespace: pid 1)
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    pid_t c = fork();
    if (c == 0) {
        int one = 1;
        setsockopt(sv[1], SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
        // (Linux attaches credentials when the receiver asks for them at send time)
        char ready = 'r';
        write(sv[1], &ready, 1);
        struct ucred u;
        socklen_t l = sizeof u;
        getsockopt(sv[1], SOL_SOCKET, SO_PEERCRED, &u, &l);
        // the peer is the init: 1
        int ok = u.pid == 1;
        char b;
        struct iovec io = {&b, 1};
        char ctl[CMSG_SPACE(sizeof(struct ucred))];
        struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof ctl};
        int got = recvmsg(sv[1], &m, 0);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
        int cred_ok = got == 1 && cm && cm->cmsg_type == SCM_CREDENTIALS && ((struct ucred *)CMSG_DATA(cm))->pid == 1;
        _exit((ok ? 0 : 1) | (cred_ok ? 0 : 2));
    }
    char x = 'x';
    read(sv[0], &x, 1);
    write(sv[0], &x, 1);
    int st = -1;
    pid_t w = waitpid(c, &st, 0);
    CHECK("pidns_wait_answers_own_number", w == c && c == 2, "fork %d, wait %d", c, w);
    CHECK("pidns_so_peercred_own_number", WIFEXITED(st) && !(WEXITSTATUS(st) & 1), "child status %x", st);
    CHECK("pidns_scm_credentials_own_number", WIFEXITED(st) && !(WEXITSTATUS(st) & 2), "child status %x", st);
    // /proc/thread-self: <pid>/task/<tid> as the namespace numbers them
    char want[64], got[64] = {0};
    snprintf(want, sizeof want, "%d/task/%ld", getpid(), (long)syscall(SYS_gettid));
    int n = readlink("/proc/thread-self", got, sizeof got - 1);
    CHECK("pidns_thread_self", n > 0 && strcmp(got, want) == 0, "readlink %s, want %s", n > 0 ? got : "(none)", want);
    // 7: /proc/sysvipc/shm's cpid as this namespace numbers the creator (this init: 1)
    int id = shmget(IPC_PRIVATE, 4096, 0600 | IPC_CREAT);
    int cpid = -1;
    FILE *f = fopen("/proc/sysvipc/shm", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof line, f)) {
            int key, shmid, perms, cp;
            unsigned long size;
            if (sscanf(line, "%d %d %o %lu %d", &key, &shmid, &perms, &size, &cp) == 5 && shmid == id)
                cpid = cp;
        }
        fclose(f);
    }
    CHECK("pidns_sysvipc_shm_cpid", cpid == getpid(), "shm %d cpid %d, pid %d", id, cpid, getpid());
    if (id >= 0)
        shmctl(id, IPC_RMID, NULL);
    return fails;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    pid_t c = fork();
    if (c == 0)
        _exit(net_child());
    int st = -1;
    waitpid(c, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        fails++;
    c = fork();
    if (c == 0)
        _exit(seccomp_child());
    waitpid(c, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        fails++;
    netlink_ports();
    fd_checks();
    // a PID namespace with /proc of its own (and a user namespace for root's rights there)
    c = fork();
    if (c == 0) {
        int r = enter_userns(CLONE_NEWPID | CLONE_NEWNS);
        if (r) {
            printf("FAIL unshare pid: %d\n", r);
            _exit(1);
        }
        pid_t init = fork();
        if (init == 0) {
            mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
            int m = mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
            if (m != 0)
                printf("note: mount /proc: %d\n", errno);
            _exit(pidns_child());
        }
        int s2 = -1;
        waitpid(init, &s2, 0);
        _exit(WIFEXITED(s2) ? WEXITSTATUS(s2) : 9);
    }
    waitpid(c, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        fails++;
    if (fails)
        printf("REV16S-FAIL %d\n", fails);
    else
        printf("REV16S-OK\n");
    return fails != 0;
}
