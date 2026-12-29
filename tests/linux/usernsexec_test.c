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
#include <sys/prctl.h>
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
