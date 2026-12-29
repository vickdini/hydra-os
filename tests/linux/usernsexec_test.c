// w29-a: capabilities of a user namespace's root across execve (capabilities(7),
// user_namespaces(7)). A process that made a user namespace and mapped its own uid to 0
// there runs a new program: the program holds every capability inside the namespace
// (permitted = bounding set, effective = permitted, as for root anywhere) and can do the
// namespace-scoped privileged things: mount a tmpfs in a new mount namespace, set the host
// name of a new UTS namespace, bring up lo in a new network namespace, start a PID
// namespace. Also the related rules: an identity map (the namespace's uid 0 unmapped) or
// no map at all gives no capabilities after execve; no_new_privs keeps a namespace root
// from regaining capabilities it dropped; a set-user-ID-root program is not honoured when
// root is not mapped; /proc/self/status Cap* lines; capabilities of a namespace never
// reach things the namespace does not own (the host name of the initial UTS namespace, a
// mount namespace made outside it).
// Review 1 (negative cases): what a namespace's root must not reach after execve: another
// user's process's limits, its own hard limits upwards, real-time scheduling, a negative
// nice value, memory locks past RLIMIT_MEMLOCK, RLIMIT_NPROC, UEFI variables, the host's
// mount/UTS namespaces through a pidfd or a /proc/<pid>/ns file of a host process.
//
// Run as root (it makes root-owned set-ID and file-capability copies of itself, then
// drops to an unprivileged uid for each case):  sudo ./usernsexec [uid]
// Build: gcc -O1 -w -o usernsexec.elf usernsexec_test.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define TMPFS_MAGIC 0x01021994
#define FULL_CAPS 0x1ffffffffffULL
#define CAP_BIT(n) (1ULL << (n))

static int fails;
#define CHECK(c, ...) do { if (c) printf("ok   " __VA_ARGS__); else { fails++; printf("FAIL " __VA_ARGS__); } printf("\n"); fflush(stdout); } while (0)

static const char *DIR_ = "/tmp/w29ux";
static char SELF[128], SUID[128], FCAP[128];
static uid_t U = 1000;
static gid_t G = 1000;

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    int n = write(fd, text, strlen(text));
    close(fd);
    return n == (int)strlen(text) ? 0 : -1;
}

static int copy_file(const char *from, const char *to, mode_t mode) {
    int in = open(from, O_RDONLY), out = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0700);
    if (in < 0 || out < 0) return -1;
    char buf[65536];
    int n;
    while ((n = read(in, buf, sizeof buf)) > 0)
        if (write(out, buf, n) != n) return -1;
    close(in);
    close(out);
    return chmod(to, mode);
}

// A Cap* line of /proc/self/status (-1: missing)
static long long status_cap(const char *name) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long long v = -1;
    size_t n = strlen(name);
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, name, n) && line[n] == ':') v = strtoll(line + n + 1, 0, 16);
    fclose(f);
    return v;
}

static unsigned long long capget_set(int which) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return 0;
    if (which == 0) return d[0].effective | ((unsigned long long)d[1].effective << 32);
    return d[0].permitted | ((unsigned long long)d[1].permitted << 32);
}

static int drop_all_caps(void) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    memset(d, 0, sizeof d);
    return syscall(SYS_capset, &h, d);
}

// mode: 0 = "0 U 1" (root inside), 1 = "U U 1" (identity, root unmapped), 2 = no maps
static int enter_userns(int mode) {
    if (unshare(CLONE_NEWUSER)) return -1;
    if (mode == 2) return 0;
    char buf[64];
    if (write_file("/proc/self/setgroups", "deny")) return -2;
    snprintf(buf, sizeof buf, "%u %u 1\n", mode == 0 ? 0 : U, U);
    if (write_file("/proc/self/uid_map", buf)) return -3;
    snprintf(buf, sizeof buf, "%u %u 1\n", mode == 0 ? 0 : G, G);
    if (write_file("/proc/self/gid_map", buf)) return -4;
    return 0;
}

static void become_user(void) {
    if (setgroups(0, 0) || setgid(G) || setuid(U)) {
        printf("FAIL cannot drop to %u/%u: %s\n", U, G, strerror(errno));
        _exit(100);
    }
    // (a change of ids makes the process not dumpable: its /proc/self files would stay
    // root's, and the maps could not be written)
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
}

// Runs `prog inner CASE` and waits; the inner program's failures add to ours
static void exec_inner(const char *prog, const char *what) {
    fflush(stdout);
    char *argv[] = {(char *)"usernsexec", (char *)"inner", (char *)what, 0};
    execv(prog, argv);
    printf("FAIL execv %s: %s\n", prog, strerror(errno));
    _exit(101);
}

static void run_case(const char *name, void (*fn)(void)) {
    printf("-- %s\n", name);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        fails = 0;
        fn();
        _exit(fails ? 1 : 0);
    }
    int st = 0;
    waitpid(p, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fails++;
        printf("FAIL case %s: status %#x\n", name, st);
    }
}

// ---- after execve: what the new program holds -------------------------------------

static int lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, "lo");
    if (ioctl(s, SIOCGIFFLAGS, &ifr)) { close(s); return -2; }
    ifr.ifr_flags |= IFF_UP;
    int r = ioctl(s, SIOCSIFFLAGS, &ifr) ? -errno : 0;
    if (r == 0 && (ioctl(s, SIOCGIFFLAGS, &ifr) || !(ifr.ifr_flags & IFF_UP))) r = -3;
    close(s);
    return r;
}

static int loopback_talks(void) {
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t l = sizeof sa;
    if (bind(a, (void *)&sa, sizeof sa) || getsockname(a, (void *)&sa, &l)) return -1;
    if (sendto(b, "w29", 3, 0, (void *)&sa, sizeof sa) != 3) return -2;
    struct timeval tv = {3, 0};
    setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char buf[8];
    int n = recv(a, buf, sizeof buf, 0);
    close(a);
    close(b);
    return n == 3 ? 0 : -3;
}

static void inner_root(void) {
    CHECK(getuid() == 0 && geteuid() == 0, "after execve: uid 0 inside (%d/%d)", getuid(), geteuid());
    CHECK(capget_set(0) == FULL_CAPS && capget_set(1) == FULL_CAPS, "after execve: capget effective/permitted full (%#llx/%#llx)", capget_set(0), capget_set(1));
    CHECK(status_cap("CapEff") == (long long)FULL_CAPS && status_cap("CapPrm") == (long long)FULL_CAPS, "status CapEff/CapPrm full (%llx/%llx)", status_cap("CapEff"), status_cap("CapPrm"));
    CHECK(status_cap("CapBnd") == (long long)FULL_CAPS && status_cap("CapInh") == 0 && status_cap("CapAmb") == 0, "status CapBnd full, CapInh/CapAmb 0");
    // Namespace-scoped privileged operations
    CHECK(unshare(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWNET | CLONE_NEWIPC) == 0, "unshare mnt+uts+net+ipc after execve (%s)", strerror(errno));
    CHECK(mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "make / private (%s)", strerror(errno));
    char mp[128];
    snprintf(mp, sizeof mp, "%s/mnt", DIR_);
    int m = mount("tmpfs", mp, "tmpfs", 0, "mode=0755");
    CHECK(m == 0, "mount tmpfs in the new mount namespace (%s)", m ? strerror(errno) : "0");
    struct statfs sf;
    CHECK(m == 0 && statfs(mp, &sf) == 0 && sf.f_type == TMPFS_MAGIC, "statfs says tmpfs (%#lx)", m == 0 ? (long)sf.f_type : 0L);
    char f[160];
    snprintf(f, sizeof f, "%s/x", mp);
    int fd = open(f, O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0, "file in the tmpfs");
    if (fd >= 0) close(fd);
    CHECK(m != 0 || umount(mp) == 0, "umount the tmpfs (%s)", strerror(errno));
    CHECK(sethostname("w29a-inside", 11) == 0, "sethostname in the new UTS namespace (%s)", strerror(errno));
    struct utsname u;
    uname(&u);
    CHECK(!strcmp(u.nodename, "w29a-inside"), "uname shows it (%s)", u.nodename);
    int r = lo_up();
    CHECK(r == 0, "lo up in the new network namespace (%d)", r);
    CHECK(r != 0 || loopback_talks() == 0, "UDP over lo in the new network namespace");
    // Chromium's zygote: a PID namespace per child, from inside the namespace (in a child
    // of ours: once its init is gone a PID namespace takes no new processes)
    pid_t p = fork();
    if (p == 0) {
        if (unshare(CLONE_NEWPID)) _exit(10);
        pid_t q = fork();
        if (q == 0) _exit(getpid() == 1 ? 0 : 11);
        int s2 = -1;
        waitpid(q, &s2, 0);
        _exit(q > 0 && WIFEXITED(s2) ? WEXITSTATUS(s2) : 12);
    }
    int st = -1;
    waitpid(p, &st, 0);
    CHECK(p > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0, "unshare(CLONE_NEWPID): the child is pid 1 there (%d)", WEXITSTATUS(st));
    // Chromium's chroot to /proc/self/fdinfo needs CAP_SYS_CHROOT here
    // (in a child: the second execve below needs the file system)
    p = fork();
    if (p == 0) _exit(chroot("/proc/self/fdinfo/") == 0 ? 0 : errno);
    st = -1;
    waitpid(p, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "chroot to /proc/self/fdinfo/ works (%d)", WEXITSTATUS(st));
}

// (and a second execve: still root inside)
static void inner_root_again(void) {
    CHECK(status_cap("CapEff") == (long long)FULL_CAPS, "second execve: CapEff full (%llx)", status_cap("CapEff"));
    CHECK(unshare(CLONE_NEWUTS) == 0 && sethostname("w29a-two", 8) == 0, "second execve: sethostname in a new UTS namespace");
}

static void inner_none(const char *why) {
    CHECK(capget_set(0) == 0 && capget_set(1) == 0, "%s: no capabilities after execve (%#llx/%#llx)", why, capget_set(0), capget_set(1));
    CHECK(status_cap("CapEff") == 0 && status_cap("CapPrm") == 0, "%s: status CapEff/CapPrm 0", why);
    errno = 0;
    CHECK(unshare(CLONE_NEWUTS) != 0 && errno == EPERM, "%s: unshare(CLONE_NEWUTS) EPERM (%s)", why, strerror(errno));
    errno = 0;
    CHECK(sethostname("w29a-bad", 8) != 0 && errno == EPERM, "%s: sethostname EPERM (%s)", why, strerror(errno));
}

static void inner_suid_root_mapped_ns(void) {
    // set-user-ID root from inside a namespace where root (uid 0 of the system) is not
    // mapped: the bit is ignored; the caller stays the namespace's root
    CHECK(geteuid() == 0 && getuid() == 0, "suid program inside: ids unchanged, ns root (%d/%d)", getuid(), geteuid());
    CHECK(status_cap("CapEff") == (long long)FULL_CAPS, "suid program inside: ns root keeps its namespace capabilities");
}

static void inner_suid_identity(void) {
    CHECK(geteuid() == U && getuid() == U, "suid-root program in an identity-mapped namespace: euid stays %u (%d)", U, geteuid());
    CHECK(status_cap("CapEff") == 0, "suid-root program there: no capabilities (%llx)", status_cap("CapEff"));
}

static void inner_suid_plain(void) {
    CHECK(geteuid() == 0 && getuid() == U, "suid-root program without a namespace: euid 0 (%d/%d)", getuid(), geteuid());
    CHECK(status_cap("CapEff") == (long long)FULL_CAPS, "suid-root program: CapEff full (%llx)", status_cap("CapEff"));
}

static void inner_fcap_identity(void) {
    // A v2 security.capability (root id 0, which owns every namespace above): honoured,
    // as capabilities of the namespace the program runs in (Linux's rootid_owns_currentns)
    long long prm = status_cap("CapPrm"), eff = status_cap("CapEff");
    CHECK(prm == (long long)CAP_BIT(CAP_NET_RAW) && eff == prm, "file caps cap_net_raw+ep inside a namespace: CapPrm/CapEff %llx/%llx", prm, eff);
    errno = 0;
    CHECK(sethostname("w29a-bad", 8) != 0 && errno == EPERM, "file caps: still no CAP_SYS_ADMIN");
}

static void inner_fcap_nnp(void) {
    CHECK(status_cap("CapPrm") == 0, "file caps with no_new_privs: not gained (%llx)", status_cap("CapPrm"));
}

static void inner_regained(void) {
    CHECK(status_cap("CapEff") == (long long)FULL_CAPS, "ns root dropped its caps, execve without no_new_privs: full again (%llx)", status_cap("CapEff"));
}

static void inner_nnp_dropped(void) {
    CHECK(status_cap("CapPrm") == 0 && status_cap("CapEff") == 0, "ns root dropped its caps, execve with no_new_privs: none (%llx/%llx)", status_cap("CapPrm"), status_cap("CapEff"));
}

// A namespace's root and the machine's resources (review 1): none of them, as Linux's
// `capable()` checks in the initial user namespace
static void inner_machine(void) {
    CHECK(status_cap("CapEff") == (long long)FULL_CAPS, "ns root after execve: CapEff full (%llx)", status_cap("CapEff"));
    // prlimit of a process of another user (the test's root process)
    const char *rp = getenv("W29UX_ROOTPID");
    pid_t root_pid = rp ? atoi(rp) : 1;
    struct rlimit zero = {0, 0}, old;
    errno = 0;
    int r = prlimit(root_pid, RLIMIT_CORE, &zero, 0);
    CHECK(r != 0 && errno == EPERM, "prlimit(root's process %d, RLIMIT_CORE, 0): EPERM (%s)", root_pid, r ? strerror(errno) : "set");
    errno = 0;
    r = prlimit(root_pid, RLIMIT_NOFILE, 0, &old);
    CHECK(r != 0 && errno == EPERM, "prlimit(root's process, read): EPERM (%s)", r ? strerror(errno) : "read");
    // its own hard limit: lowered, then up again
    struct rlimit lim;
    getrlimit(RLIMIT_NOFILE, &lim);
    struct rlimit low = {lim.rlim_cur < 512 ? lim.rlim_cur : 512, 512};
    CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0, "lower own RLIMIT_NOFILE hard limit to 512");
    struct rlimit up = {512, 513};
    errno = 0;
    r = setrlimit(RLIMIT_NOFILE, &up);
    CHECK(r != 0 && errno == EPERM, "raise own hard limit 512 -> 513: EPERM (%s)", r ? strerror(errno) : "raised");
    errno = 0;
    r = prlimit(0, RLIMIT_NOFILE, &up, 0);
    CHECK(r != 0 && errno == EPERM, "prlimit(self) raise hard limit: EPERM (%s)", r ? strerror(errno) : "raised");
    // real-time scheduling and a negative nice value
    struct sched_param sp = {99};
    errno = 0;
    r = sched_setscheduler(0, SCHED_FIFO, &sp);
    CHECK(r != 0 && errno == EPERM, "sched_setscheduler(SCHED_FIFO 99): EPERM (%s)", r ? strerror(errno) : "granted");
    if (r == 0) { struct sched_param z = {0}; sched_setscheduler(0, SCHED_OTHER, &z); }
    errno = 0;
    r = setpriority(PRIO_PROCESS, 0, -1);
    CHECK(r != 0 && (errno == EACCES || errno == EPERM), "setpriority(nice -1): EACCES/EPERM (%s)", r ? strerror(errno) : "granted");
    // memory locks past RLIMIT_MEMLOCK 0
    struct rlimit nolock = {0, 0};
    CHECK(setrlimit(RLIMIT_MEMLOCK, &nolock) == 0, "RLIMIT_MEMLOCK 0");
    void *pg = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    errno = 0;
    r = mlock(pg, 4096);
    CHECK(r != 0 && (errno == EPERM || errno == ENOMEM), "mlock with RLIMIT_MEMLOCK 0: EPERM/ENOMEM (%s)", r ? strerror(errno) : "locked");
    if (r == 0) munlock(pg, 4096);
    // RLIMIT_NPROC 1 (this process is one): fork refused (in a child, so the limit stays there)
    pid_t c = fork();
    if (c == 0) {
        struct rlimit one = {1, 1};
        setrlimit(RLIMIT_NPROC, &one);
        errno = 0;
        pid_t g = fork();
        if (g == 0) _exit(0);
        if (g > 0) waitpid(g, 0, 0);
        _exit(g < 0 && errno == EAGAIN ? 0 : 1);
    }
    int st = -1;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "RLIMIT_NPROC 1: fork refused with EAGAIN");
    // UEFI variables (where the machine has them)
    if (access("/sys/firmware/efi/efivars", F_OK) == 0) {
        errno = 0;
        int fd = open("/sys/firmware/efi/efivars/W29aTest-8be4df61-93ca-11d2-aa0d-00e098032b8c", O_WRONLY | O_CREAT, 0644);
        CHECK(fd < 0, "create a UEFI variable: refused (%s)", fd < 0 ? strerror(errno) : "created");
        if (fd >= 0) { close(fd); unlink("/sys/firmware/efi/efivars/W29aTest-8be4df61-93ca-11d2-aa0d-00e098032b8c"); }
    } else {
        printf("ok   (no efivars here: UEFI variable case skipped)\n");
    }
    // the host's namespaces through a process of the same user outside the namespace
    const char *pp = getenv("W29UX_PEER");
    pid_t peer = pp ? atoi(pp) : 0;
    char hn[65] = {0};
    gethostname(hn, 64);
    int pfd = (int)syscall(434, peer, 0); // pidfd_open
    CHECK(pfd >= 0, "pidfd_open(peer %d) (%s)", peer, pfd >= 0 ? "ok" : strerror(errno));
    if (pfd >= 0) {
        errno = 0;
        r = setns(pfd, CLONE_NEWNS);
        CHECK(r != 0 && (errno == EPERM || errno == EACCES), "setns(pidfd of a host process, CLONE_NEWNS): EPERM (%s)", r ? strerror(errno) : "joined");
        errno = 0;
        r = setns(pfd, CLONE_NEWUTS);
        CHECK(r != 0 && (errno == EPERM || errno == EACCES), "setns(pidfd, CLONE_NEWUTS): EPERM (%s)", r ? strerror(errno) : "joined");
        errno = 0;
        r = setns(pfd, CLONE_NEWIPC | CLONE_NEWCGROUP);
        CHECK(r != 0 && (errno == EPERM || errno == EACCES), "setns(pidfd, CLONE_NEWIPC|CLONE_NEWCGROUP): EPERM (%s)", r ? strerror(errno) : "joined");
        close(pfd);
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/mnt", peer);
    int nfd = open(path, O_RDONLY);
    if (nfd >= 0) {
        errno = 0;
        r = setns(nfd, CLONE_NEWNS);
        CHECK(r != 0 && errno == EPERM, "setns(/proc/peer/ns/mnt): EPERM (%s)", r ? strerror(errno) : "joined");
        close(nfd);
    } else {
        CHECK(errno == EACCES || errno == EPERM, "open /proc/peer/ns/mnt: refused (%s)", strerror(errno));
    }
    errno = 0;
    r = sethostname("w29a-leak", 9);
    CHECK(r != 0 && errno == EPERM, "sethostname (still the host's UTS namespace): EPERM (%s)", r ? strerror(errno) : "changed");
    if (r == 0) sethostname(hn, strlen(hn));
}

static void inner_nnp_kept(void) {
    CHECK(status_cap("CapEff") == (long long)FULL_CAPS, "ns root with no_new_privs, caps not dropped: kept over execve (%llx)", status_cap("CapEff"));
}

static int inner(const char *what) {
    if (!strcmp(what, "root")) {
        inner_root();
        if (fails == 0) {
            // Again: the program it runs is still the namespace's root
            pid_t p = fork();
            if (p == 0) exec_inner(SELF, "root2");
            int st = -1;
            waitpid(p, &st, 0);
            CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "second-level execve case");
        }
    } else if (!strcmp(what, "root2")) inner_root_again();
    else if (!strcmp(what, "identity")) inner_none("identity map");
    else if (!strcmp(what, "nomap")) {
        CHECK(getuid() == 65534, "no map: uid 65534 (%d)", getuid());
        inner_none("no map");
    } else if (!strcmp(what, "suid-ns")) inner_suid_root_mapped_ns();
    else if (!strcmp(what, "suid-id")) inner_suid_identity();
    else if (!strcmp(what, "suid-plain")) inner_suid_plain();
    else if (!strcmp(what, "fcap-id")) inner_fcap_identity();
    else if (!strcmp(what, "fcap-nnp")) inner_fcap_nnp();
    else if (!strcmp(what, "regained")) inner_regained();
    else if (!strcmp(what, "nnp-dropped")) inner_nnp_dropped();
    else if (!strcmp(what, "nnp-kept")) inner_nnp_kept();
    else if (!strcmp(what, "machine")) inner_machine();
    else {
        printf("FAIL unknown inner case %s\n", what);
        return 2;
    }
    return fails ? 1 : 0;
}

// ---- the cases (each in a child that dropped to U) --------------------------------

static void c_root(void) {
    become_user();
    CHECK(enter_userns(0) == 0, "unshare(CLONE_NEWUSER) + map 0 -> %u", U);
    CHECK(status_cap("CapEff") == (long long)FULL_CAPS, "before execve: CapEff full");
    exec_inner(SELF, "root");
}
static void c_identity(void) { become_user(); CHECK(enter_userns(1) == 0, "identity map %u -> %u", U, U); exec_inner(SELF, "identity"); }
static void c_nomap(void) { become_user(); CHECK(enter_userns(2) == 0, "user namespace without maps"); exec_inner(SELF, "nomap"); }
static void c_suid_ns(void) { become_user(); CHECK(enter_userns(0) == 0, "map 0 -> U"); exec_inner(SUID, "suid-ns"); }
static void c_suid_id(void) { become_user(); CHECK(enter_userns(1) == 0, "identity map"); exec_inner(SUID, "suid-id"); }
static void c_suid_plain(void) { become_user(); exec_inner(SUID, "suid-plain"); }
static void c_fcap_id(void) { become_user(); CHECK(enter_userns(1) == 0, "identity map"); exec_inner(FCAP, "fcap-id"); }
static void c_fcap_nnp(void) {
    become_user();
    CHECK(enter_userns(1) == 0, "identity map");
    // (the namespace's maker holds every capability there until it drops them: a file
    // capability it still holds is no gain, and no_new_privs keeps it)
    CHECK(drop_all_caps() == 0 && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "capset: drop all, no_new_privs");
    exec_inner(FCAP, "fcap-nnp");
}
static void c_regained(void) { become_user(); CHECK(enter_userns(0) == 0, "map 0 -> U"); CHECK(drop_all_caps() == 0, "capset: drop all"); exec_inner(SELF, "regained"); }
static void c_nnp_dropped(void) {
    become_user();
    CHECK(enter_userns(0) == 0, "map 0 -> U");
    CHECK(drop_all_caps() == 0 && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "capset: drop all, no_new_privs");
    exec_inner(SELF, "nnp-dropped");
}
static void c_nnp_kept(void) {
    become_user();
    CHECK(enter_userns(0) == 0, "map 0 -> U");
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "no_new_privs");
    exec_inner(SELF, "nnp-kept");
}

// Review 1: a namespace's root after execve and the machine's resources (inner_machine).
// A peer (same user, outside the namespace) gives it a host process to aim at.
static void c_machine(void) {
    become_user();
    pid_t peer = fork();
    if (peer == 0) {
        pause();
        _exit(0);
    }
    char env[32];
    snprintf(env, sizeof env, "%d", peer);
    setenv("W29UX_PEER", env, 1);
    CHECK(enter_userns(0) == 0, "map 0 -> U");
    pid_t c = fork();
    if (c == 0) exec_inner(SELF, "machine");
    int st = -1;
    waitpid(c, &st, 0);
    kill(peer, SIGKILL);
    waitpid(peer, 0, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "machine-resource cases");
}

// Review 1: rejoining namespaces the user namespace does not own. Root makes a mount
// namespace, then the user namespace; a peer in the same user namespace (ptrace access
// holds) stays in root's mount namespace and in the initial UTS and IPC namespaces; the
// case process makes its own, then tries to go back through the peer's pidfd and its
// /proc/<pid>/ns files: EPERM (Linux: CAP_SYS_ADMIN over the namespace's owner).
static void c_rejoin(void) {
    CHECK(unshare(CLONE_NEWNS) == 0 && mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "root: own mount namespace");
    become_user();
    CHECK(enter_userns(0) == 0, "map 0 -> U");
    pid_t peer = fork();
    if (peer == 0) {
        pause();
        _exit(0);
    }
    usleep(100000);
    int pfd = (int)syscall(434, peer, 0); // pidfd_open
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/mnt", peer);
    int mfd = open(path, O_RDONLY);
    snprintf(path, sizeof path, "/proc/%d/ns/uts", peer);
    int ufd = open(path, O_RDONLY);
    CHECK(pfd >= 0, "pidfd of the peer (same user namespace) (%s)", pfd >= 0 ? "ok" : strerror(errno));
    // (Linux opens the peer's ns files too; Hydra refuses the open to a caller whose
    // capabilities hold only in its namespace, stricter than Linux: then only the pidfd
    // route is tried)
    printf("ok   (peer's ns files: mnt %s, uts %s)\n", mfd >= 0 ? "opened" : "refused", ufd >= 0 ? "opened" : "refused");
    CHECK(unshare(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC) == 0, "own mount, UTS, IPC namespaces");
    int r;
    if (pfd >= 0) {
        errno = 0;
        r = setns(pfd, CLONE_NEWNS);
        CHECK(r != 0 && errno == EPERM, "setns(peer pidfd, CLONE_NEWNS) back into root's mount namespace: EPERM (%s)", r ? strerror(errno) : "joined");
        errno = 0;
        r = setns(pfd, CLONE_NEWUTS);
        CHECK(r != 0 && errno == EPERM, "setns(peer pidfd, CLONE_NEWUTS) into the initial UTS namespace: EPERM (%s)", r ? strerror(errno) : "joined");
        errno = 0;
        r = setns(pfd, CLONE_NEWIPC);
        CHECK(r != 0 && errno == EPERM, "setns(peer pidfd, CLONE_NEWIPC): EPERM (%s)", r ? strerror(errno) : "joined");
    }
    if (mfd >= 0) {
        errno = 0;
        r = setns(mfd, CLONE_NEWNS);
        CHECK(r != 0 && errno == EPERM, "setns(/proc/peer/ns/mnt): EPERM (%s)", r ? strerror(errno) : "joined");
    }
    if (ufd >= 0) {
        errno = 0;
        r = setns(ufd, CLONE_NEWUTS);
        CHECK(r != 0 && errno == EPERM, "setns(/proc/peer/ns/uts): EPERM (%s)", r ? strerror(errno) : "joined");
    }
    // (a namespace it made itself it may rejoin: its own mount namespace through a child)
    pid_t kid = fork();
    if (kid == 0) {
        pause();
        _exit(0);
    }
    usleep(100000);
    int kfd = (int)syscall(434, kid, 0); // pidfd_open
    errno = 0;
    CHECK(kfd >= 0 && unshare(CLONE_NEWNS) == 0 && setns(kfd, CLONE_NEWNS) == 0, "setns(pidfd) back into a mount namespace it made: allowed (%s)", errno ? strerror(errno) : "ok");
    kill(kid, SIGKILL);
    waitpid(kid, 0, 0);
    kill(peer, SIGKILL);
    waitpid(peer, 0, 0);
}

// Review 2: an unprivileged process in the initial namespaces and a same-user process in a
// mount namespace of its own (a service with User= and a private mount namespace): a
// CLONE_NEWUSER that changes nothing (its own user namespace) is no way in: setns(pidfd,
// CLONE_NEWUSER|CLONE_NEWNS) EINVAL (Linux's userns_install), CLONE_NEWNS alone EPERM.
static void c_noop_newuser(void) {
    pid_t peer = fork();
    if (peer == 0) {
        if (unshare(CLONE_NEWNS) || mount(0, "/", 0, MS_REC | MS_PRIVATE, 0)) _exit(3);
        become_user();
        pause();
        _exit(0);
    }
    usleep(200000);
    become_user();
    char mine[64] = {0}, theirs[64] = {0}, path[64], after[64] = {0};
    readlink("/proc/self/ns/mnt", mine, sizeof mine - 1);
    snprintf(path, sizeof path, "/proc/%d/ns/mnt", peer);
    readlink(path, theirs, sizeof theirs - 1);
    CHECK(strcmp(mine, theirs) != 0, "peer in another mount namespace (%s vs %s)", mine, theirs);
    int pfd = (int)syscall(434, peer, 0); // pidfd_open
    CHECK(pfd >= 0, "pidfd_open(peer) (%s)", pfd >= 0 ? "ok" : strerror(errno));
    if (pfd >= 0) {
        errno = 0;
        int r = setns(pfd, CLONE_NEWUSER | CLONE_NEWNS);
        CHECK(r != 0 && errno == EINVAL, "setns(pidfd, CLONE_NEWUSER|CLONE_NEWNS) into its own user namespace: EINVAL (%s)", r ? strerror(errno) : "joined");
        errno = 0;
        r = setns(pfd, CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWIPC);
        CHECK(r != 0 && errno == EINVAL, "setns(pidfd, CLONE_NEWUSER|CLONE_NEWUTS|CLONE_NEWIPC): EINVAL (%s)", r ? strerror(errno) : "joined");
        errno = 0;
        r = setns(pfd, CLONE_NEWNS);
        CHECK(r != 0 && errno == EPERM, "setns(pidfd, CLONE_NEWNS) without CAP_SYS_ADMIN: EPERM (%s)", r ? strerror(errno) : "joined");
        close(pfd);
    }
    readlink("/proc/self/ns/mnt", after, sizeof after - 1);
    CHECK(!strcmp(mine, after), "still in its own mount namespace (%s)", after);
    kill(peer, SIGKILL);
    waitpid(peer, 0, 0);
}

// Review 2: clone(CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNS) (bwrap, rootless containers,
// Chromium's zygote); its maker joins all three (nsenter -t P -U -m -p), and a child it
// forks then is PID 2 in the new PID namespace.
static void c_nsenter_clone(void) {
    become_user();
    pid_t c = (pid_t)syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | SIGCHLD, 0, 0, 0, 0);
    if (c == 0) {
        char buf[64];
        write_file("/proc/self/setgroups", "deny");
        snprintf(buf, sizeof buf, "0 %u 1\n", U);
        write_file("/proc/self/uid_map", buf);
        snprintf(buf, sizeof buf, "0 %u 1\n", G);
        write_file("/proc/self/gid_map", buf);
        pause();
        _exit(0);
    }
    CHECK(c > 0, "clone(CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNS) (%s)", c > 0 ? "ok" : strerror(errno));
    if (c <= 0) return;
    usleep(300000);
    int pfd = (int)syscall(434, c, 0); // pidfd_open
    errno = 0;
    int r = pfd >= 0 ? setns(pfd, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID) : -1;
    CHECK(r == 0, "setns(pidfd, CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID) by its maker (%s)", r ? strerror(errno) : "joined");
    if (r == 0) {
        char a[64] = {0}, b[64] = {0}, path[64];
        readlink("/proc/self/ns/mnt", a, sizeof a - 1);
        snprintf(path, sizeof path, "/proc/%d/ns/mnt", c);
        readlink(path, b, sizeof b - 1);
        CHECK(!strcmp(a, b) || b[0] == 0, "in its mount namespace (%s)", a);
        int p[2];
        pipe(p);
        pid_t g = fork();
        if (g == 0) {
            int me = getpid();
            write(p[1], &me, sizeof me);
            _exit(0);
        }
        int got = -1;
        read(p[0], &got, sizeof got);
        waitpid(g, 0, 0);
        CHECK(got == 2, "a child forked now is PID 2 in the new PID namespace (%d)", got);
    }
    kill(c, SIGKILL);
    waitpid(c, 0, 0);
}

// Capabilities of a user namespace reach nothing it does not own (no execve needed)
static void c_not_owned(void) {
    char before[65] = {0};
    gethostname(before, 64);
    // A mount namespace made by root, outside the user namespace made later
    CHECK(unshare(CLONE_NEWNS) == 0 && mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "root: own mount namespace");
    become_user();
    CHECK(enter_userns(0) == 0, "map 0 -> U");
    errno = 0;
    char mp[128];
    snprintf(mp, sizeof mp, "%s/mnt", DIR_);
    int m = mount("tmpfs", mp, "tmpfs", 0, 0);
    CHECK(m != 0 && errno == EPERM, "tmpfs in a mount namespace the user namespace does not own: EPERM (%s)", m ? strerror(errno) : "mounted");
    if (m == 0) umount(mp);
    errno = 0;
    int h = sethostname("w29a-leak", 9);
    CHECK(h != 0 && errno == EPERM, "sethostname of the initial UTS namespace: EPERM (%s)", h ? strerror(errno) : "changed");
    if (h == 0) sethostname(before, strlen(before));
    int fd = open("/proc/sys/kernel/hostname", O_WRONLY);
    errno = 0;
    int w = fd >= 0 ? (int)write(fd, "w29a-leak", 9) : -1;
    CHECK(w < 0, "write /proc/sys/kernel/hostname of the initial namespace: refused (%s)", w < 0 ? strerror(errno) : "written");
    if (fd >= 0) close(fd);
    if (w > 0) sethostname(before, strlen(before));
}

static void c_status_plain(void) {
    CHECK(status_cap("CapEff") == (long long)FULL_CAPS && status_cap("CapBnd") == (long long)FULL_CAPS, "root: status CapEff/CapBnd full");
    become_user();
    CHECK(status_cap("CapEff") == 0 && status_cap("CapPrm") == 0 && status_cap("CapBnd") == (long long)FULL_CAPS, "user: CapEff/CapPrm 0, CapBnd full");
    // capget of another process (getpcaps): the root parent's sets
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, getppid()};
    struct __user_cap_data_struct d[2];
    int r = syscall(SYS_capget, &h, d);
    unsigned long long e = d[0].effective | ((unsigned long long)d[1].effective << 32);
    CHECK(r == 0 && e == FULL_CAPS, "capget(parent pid): root's effective set (%d, %#llx)", r, e);
    h.version = _LINUX_CAPABILITY_VERSION_3;
    h.pid = 0x3ffffff0;
    errno = 0;
    CHECK(syscall(SYS_capget, &h, d) != 0 && errno == ESRCH, "capget(no such pid): ESRCH (%s)", strerror(errno));
}

int main(int argc, char **argv) {
    snprintf(SELF, sizeof SELF, "%s/self", DIR_);
    snprintf(SUID, sizeof SUID, "%s/suid", DIR_);
    snprintf(FCAP, sizeof FCAP, "%s/fcap", DIR_);
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc >= 3 && !strcmp(argv[1], "inner")) {
        const char *u = getenv("W29UX_UID");
        if (u) U = G = atoi(u);
        return inner(argv[2]);
    }
    if (argc >= 2) U = G = atoi(argv[1]);
    if (getuid() != 0) {
        printf("FAIL run as root (sudo ./usernsexec)\n");
        return 2;
    }
    char env[32];
    snprintf(env, sizeof env, "%u", U);
    setenv("W29UX_UID", env, 1);
    snprintf(env, sizeof env, "%d", getpid());
    setenv("W29UX_ROOTPID", env, 1);
    char hn[65] = {0};
    gethostname(hn, 64);
    mkdir(DIR_, 0755);
    chmod(DIR_, 0755);
    char mp[128];
    snprintf(mp, sizeof mp, "%s/mnt", DIR_);
    mkdir(mp, 0777);
    chmod(mp, 0777);
    CHECK(copy_file("/proc/self/exe", SELF, 0755) == 0, "copy of the test in %s", DIR_);
    CHECK(copy_file("/proc/self/exe", SUID, 04755) == 0, "set-user-ID-root copy");
    struct stat st;
    CHECK(stat(SUID, &st) == 0 && (st.st_mode & 04000) && st.st_uid == 0, "suid copy mode %o uid %d", st.st_mode & 07777, st.st_uid);
    CHECK(copy_file("/proc/self/exe", FCAP, 0755) == 0, "file-capability copy");
    // v2 security.capability: magic|effective, permitted lo/hi, inheritable lo/hi
    struct { unsigned magic, p0, i0, p1, i1; } vc = {0x02000000 | 1, 1u << CAP_NET_RAW, 0, 0, 0};
    int fx = setxattr(FCAP, "security.capability", &vc, sizeof vc, 0);
    CHECK(fx == 0, "setxattr security.capability cap_net_raw+ep (%s)", fx ? strerror(errno) : "0");

    run_case("status lines", c_status_plain);
    run_case("root inside, execve", c_root);
    run_case("identity map, execve", c_identity);
    run_case("no map, execve", c_nomap);
    run_case("suid-root program, root inside", c_suid_ns);
    run_case("suid-root program, identity map", c_suid_id);
    run_case("suid-root program, no namespace", c_suid_plain);
    if (fx == 0) {
        run_case("file caps, identity map", c_fcap_id);
        run_case("file caps, identity map, no_new_privs", c_fcap_nnp);
    }
    run_case("dropped caps, execve", c_regained);
    run_case("dropped caps + no_new_privs, execve", c_nnp_dropped);
    run_case("no_new_privs, caps kept, execve", c_nnp_kept);
    run_case("not owned", c_not_owned);
    run_case("machine resources from a namespace's root", c_machine);
    run_case("rejoining namespaces made outside", c_rejoin);
    run_case("no-op CLONE_NEWUSER in setns", c_noop_newuser);
    run_case("nsenter into clone(NEWUSER|NEWPID|NEWNS)", c_nsenter_clone);

    char now[65] = {0};
    gethostname(now, 64);
    CHECK(!strcmp(now, hn), "host name unchanged (%s)", now);
    unlink(SELF);
    unlink(SUID);
    unlink(FCAP);
    rmdir(mp);
    rmdir(DIR_);
    printf("%s: %d failure(s)\n", fails ? "USERNSEXEC FAIL" : "USERNSEXEC PASS", fails);
    return fails ? 1 : 0;
}
