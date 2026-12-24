// seccomp test: ERRNO / TRAP (SIGSYS siginfo + ucontext result) / argument matching /
// stacking / fork inheritance / TSYNC / strict mode / KILL_PROCESS / validation.
// w27-c: TRACE without a tracer (ENOSYS), LOG, KILL_THREAD (the thread only), no loosening
// by a later ALLOW filter, no_new_privs for good, execve inheritance, Seccomp_filters.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (c) printf("ok   " __VA_ARGS__); else { fails++; printf("FAIL " __VA_ARGS__); } printf("\n"); } while (0)

#define LD_NR BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))
#define LD_ARCH BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch))
#define LD_ARG0 BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]))
#define RET(v) BPF_STMT(BPF_RET | BPF_K, (v))

static long install(struct sock_filter *f, unsigned short n, unsigned flags) {
    struct sock_fprog p = {n, f};
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &p);
}

static volatile int sig_nr, sig_code, sig_arch, sig_errno;
static void on_sigsys(int s, siginfo_t *si, void *ctx) {
    (void)s;
    sig_nr = si->si_syscall;
    sig_code = si->si_code;
    sig_arch = si->si_arch;
    sig_errno = si->si_errno;
    ((ucontext_t *)ctx)->uc_mcontext.gregs[REG_RAX] = 4242;
}

static volatile int go, thread_result;
static void *worker(void *a) {
    (void)a;
    while (!go) usleep(1000);
    long r = syscall(SYS_getpgrp);
    thread_result = r < 0 ? errno : 0;
    return 0;
}

static void *kill_thread_worker(void *a) {
    if (a) usleep(200000); // (K9 case: the main thread exits first)
    struct sock_filter f[] = {LD_NR, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
                              RET(SECCOMP_RET_KILL_THREAD), RET(SECCOMP_RET_ALLOW)};
    struct sock_fprog p = {4, f};
    syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p);
    syscall(SYS_getpid);
    thread_result = 1; // never reached
    return 0;
}

static int status_field(const char *name) {
    FILE *fp = fopen("/proc/self/status", "r");
    char line[256];
    int v = -1;
    size_t n = strlen(name);
    while (fp && fgets(line, sizeof line, fp))
        if (!strncmp(line, name, n)) v = atoi(line + n);
    if (fp) fclose(fp);
    return v;
}

static int child_sig(void (*fn)(void)) {
    pid_t c = fork();
    if (c == 0) { fn(); _exit(0); }
    int st = 0;
    waitpid(c, &st, 0);
    return WIFSIGNALED(st) ? WTERMSIG(st) : -WEXITSTATUS(st);
}
static void strict_child(void) {
    prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
    if (write(1, "", 0)) {}
    syscall(SYS_getpid);
}
static void kill_child(void) {
    struct sock_filter f[] = {LD_NR, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
                              RET(SECCOMP_RET_KILL_PROCESS), RET(SECCOMP_RET_ALLOW)};
    install(f, 4, 0);
    syscall(SYS_getpid);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "exec-child")) {
        // after execve: the filters stay (getppid still EIO), no_new_privs too
        errno = 0;
        syscall(SYS_getppid);
        int e = errno;
        return (e == EIO && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 && prctl(PR_GET_SECCOMP) == 2) ? 0 : 10 + e;
    }
    CHECK(prctl(PR_GET_SECCOMP) == 0, "PR_GET_SECCOMP initially 0");
    CHECK(child_sig(strict_child) == SIGKILL, "strict mode kills on getpid");
    struct sock_filter allow[] = {RET(SECCOMP_RET_ALLOW)};
    errno = 0;
    if (getuid() != 0)
        CHECK(install(allow, 1, 0) == -1 && errno == EACCES, "filter without no_new_privs -> EACCES");
    // w27-c: Firefox's and Chromium's support probes, unprivileged and without
    // no_new_privs (a child that drops root): EFAULT, not EACCES
    pid_t pc = fork();
    if (pc == 0) {
        if (getuid() == 0 && setuid(65534) != 0) _exit(9);
        errno = 0;
        int r1 = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, 0) == -1 && errno == EFAULT;
        errno = 0;
        int r2 = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, 0) == -1 && errno == EFAULT;
        errno = 0;
        int r3 = install(allow, 1, 0) == -1 && errno == EACCES;
        _exit(r1 && r2 && r3 ? 0 : 1 + r1 + 2 * r2 + 4 * r3);
    }
    int pst = 0;
    waitpid(pc, &pst, 0);
    CHECK(WIFEXITED(pst) && WEXITSTATUS(pst) == 0, "unprivileged probes: NULL filter -> EFAULT, real filter -> EACCES (status %#x)", pst);
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "PR_SET_NO_NEW_PRIVS");
    CHECK(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1, "PR_GET_NO_NEW_PRIVS == 1");

    struct sock_filter bad[] = {BPF_JUMP(BPF_JMP | BPF_JA, 5, 0, 0), RET(SECCOMP_RET_ALLOW)};
    errno = 0;
    CHECK(install(bad, 2, 0) == -1 && errno == EINVAL, "out-of-range jump rejected");
    struct sock_filter misaligned[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 2), RET(SECCOMP_RET_ALLOW)};
    errno = 0;
    CHECK(install(misaligned, 2, 0) == -1 && errno == EINVAL, "misaligned load rejected");
    unsigned act = SECCOMP_RET_TRAP;
    CHECK(syscall(SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &act) == 0, "TRAP action available");

    pthread_t th;
    pthread_create(&th, 0, worker, 0);

    struct sigaction sa = {0};
    sa.sa_sigaction = on_sigsys;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSYS, &sa, 0);

    struct sock_filter f1[] = {
        LD_ARCH,
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        RET(SECCOMP_RET_KILL_PROCESS),
        LD_NR,
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        RET(SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
        RET(SECCOMP_RET_TRAP | 0x42),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_dup, 0, 3),
        LD_ARG0,
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 999, 0, 1),
        RET(SECCOMP_RET_ERRNO | 77),
        RET(SECCOMP_RET_ALLOW),
    };
    CHECK(install(f1, sizeof f1 / sizeof *f1, 0) == 0, "install filter");
    CHECK(prctl(PR_GET_SECCOMP) == 2, "PR_GET_SECCOMP == 2");

    errno = 0;
    CHECK(syscall(SYS_getppid) == -1 && errno == EPERM, "getppid -> EPERM (errno %d)", errno);
    long u = syscall(SYS_getuid);
    CHECK(u == 4242, "getuid trapped, handler result %ld", u);
    CHECK(sig_nr == SYS_getuid && sig_code == 1 && sig_arch == (int)AUDIT_ARCH_X86_64 && sig_errno == 0x42,
          "siginfo: syscall %d code %d arch %#x errno %#x", sig_nr, sig_code, sig_arch, sig_errno);
    errno = 0;
    CHECK(syscall(SYS_dup, 999) == -1 && errno == 77, "dup(999) -> errno 77 (%d)", errno);
    int d = dup(0);
    CHECK(d >= 0, "dup(0) allowed");
    close(d);

    struct sock_filter f2[] = {LD_NR, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
                               RET(SECCOMP_RET_ERRNO | EIO), RET(SECCOMP_RET_ALLOW)};
    CHECK(install(f2, 4, 0) == 0, "stack second filter");
    errno = 0;
    syscall(SYS_getppid);
    CHECK(errno == EIO, "newest filter wins ties (errno %d)", errno);

    pid_t c = fork();
    if (c == 0) {
        errno = 0;
        syscall(SYS_getppid);
        _exit(errno == EIO ? 0 : 1);
    }
    int st;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child inherits filters");

    struct sock_filter f3[] = {LD_NR, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpgrp, 0, 1),
                               RET(SECCOMP_RET_ERRNO | EACCES), RET(SECCOMP_RET_ALLOW)};
    CHECK(install(f3, 4, SECCOMP_FILTER_FLAG_TSYNC) == 0, "TSYNC filter");
    go = 1;
    pthread_join(th, 0);
    CHECK(thread_result == EACCES, "other thread filtered by TSYNC (errno %d)", thread_result);

    FILE *fp = fopen("/proc/self/status", "r");
    char line[256];
    int seen = 0;
    while (fp && fgets(line, sizeof line, fp))
        if (!strncmp(line, "Seccomp:", 8)) seen = atoi(line + 8);
    if (fp) fclose(fp);
    CHECK(seen == 2, "/proc/self/status Seccomp: %d", seen);

    // w27-c begin
    CHECK(status_field("Seccomp_filters:") == 3, "Seccomp_filters: %d", status_field("Seccomp_filters:"));
    CHECK(status_field("NoNewPrivs:") == 1, "NoNewPrivs: 1");
    errno = 0;
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0) == -1 && errno == EINVAL, "no_new_privs cannot be cleared");
    // an ALLOW-everything filter on top loosens nothing
    CHECK(install(allow, 1, 0) == 0, "allow-all filter on top");
    errno = 0;
    syscall(SYS_getppid);
    CHECK(errno == EIO, "earlier filter still applies (errno %d)", errno);
    // TRACE with no tracer fails the call with ENOSYS; LOG allows it
    struct sock_filter f4[] = {LD_NR, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getsid, 0, 1),
                               RET(SECCOMP_RET_TRACE | 5),
                               BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpgid, 0, 1),
                               RET(SECCOMP_RET_LOG), RET(SECCOMP_RET_ALLOW)};
    CHECK(install(f4, 6, 0) == 0, "TRACE/LOG filter");
    errno = 0;
    CHECK(syscall(SYS_getsid, 0) == -1 && errno == ENOSYS, "TRACE without a tracer -> ENOSYS (errno %d)", errno);
    CHECK(syscall(SYS_getpgid, 0) >= 0, "LOG -> allowed");
    // KILL_THREAD in a second thread ends that thread only
    thread_result = 0;
    pthread_t kt;
    pthread_create(&kt, 0, kill_thread_worker, 0);
    pthread_join(kt, 0);
    CHECK(thread_result == 0 && getpid() > 0, "KILL_THREAD ended the thread, the process lives");
    // w27-c review 1 (K9): two threads killed at once, the main thread gone before: the
    // process ends by SIGSYS, never with a normal status
    pid_t kc = fork();
    if (kc == 0) {
        pthread_t a, b;
        pthread_create(&a, 0, kill_thread_worker, (void *)1);
        pthread_create(&b, 0, kill_thread_worker, (void *)1);
        pthread_exit(0);
    }
    int kst = 0;
    waitpid(kc, &kst, 0);
    // (Linux itself is racy here: two threads that see each other alive both do_exit and the
    // leader's status 0 shows; Hydra decides under its process table lock: SIGSYS)
    FILE *vf = fopen("/proc/version", "r");
    char vb[256] = "";
    if (vf) { if (!fgets(vb, sizeof vb, vf)) vb[0] = 0; fclose(vf); }
    if (strstr(vb, "hydra"))
        CHECK(WIFSIGNALED(kst) && WTERMSIG(kst) == SIGSYS, "the last KILL_THREAD takes the process by SIGSYS (status %#x)", kst);
    else
        CHECK((WIFSIGNALED(kst) && WTERMSIG(kst) == SIGSYS) || kst == 0, "two KILL_THREADs end the process (status %#x)", kst);
    // execve keeps the filters
    pid_t ec = fork();
    if (ec == 0) {
        execl("/proc/self/exe", argv[0], "exec-child", (char *)0);
        _exit(99);
    }
    waitpid(ec, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "execve keeps the filters (status %#x)", st);
    // w27-c end

    CHECK(child_sig(kill_child) == SIGSYS, "KILL_PROCESS -> SIGSYS");

    printf(fails ? "SECCOMP TEST FAILED (%d)\n" : "SECCOMP TEST PASSED\n", fails);
    return fails != 0;
}
