// wave16 GS: PID namespace numbering as bubblewrap, pressure-vessel and Chromium's zygote
// see it. In a new user + PID + mount namespace: init is 1, its children 2, 3, ...;
// getpid/getppid/gettid, fork's and clone's return values, CLONE_PARENT_SETTID (pthread),
// wait4/waitid, kill/tgkill/pthread_kill, si_pid, a PI mutex, getpgid/setpgid and a fresh
// /proc agree; outside processes are not in /proc; the outer parent sees system IDs.
// Build: gcc -O1 -w -pthread -o pidview pidview_test.c
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (c) { printf("ok   "); } else { printf("FAIL "); fails++; } printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static volatile pid_t got_si_pid = -1;
static void on_usr1(int s, siginfo_t *si, void *u) { got_si_pid = si->si_pid; }

static pid_t thread_tid;
static pthread_mutex_t pi;
static volatile int thread_go;
static void *thread_main(void *a) {
    thread_tid = syscall(SYS_gettid);
    pthread_mutex_lock(&pi);
    thread_go = 1;
    usleep(200000);
    pthread_mutex_unlock(&pi);
    while (thread_go != 2) usleep(1000);
    return 0;
}

static int write_file(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return -1;
    int n = write(fd, s, strlen(s));
    close(fd);
    return n < 0 ? -1 : 0;
}

// Numeric entries of /proc, at most n
static int proc_pids(int *out, int n) {
    DIR *d = opendir("/proc");
    if (!d) return -1;
    int k = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        char *end;
        long v = strtol(e->d_name, &end, 10);
        if (*end == 0 && v > 0 && k < n) out[k++] = v;
    }
    closedir(d);
    return k;
}

static int status_field(const char *path, const char *key, char *out, int n) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[256];
    int found = -1;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, key, strlen(key))) {
            snprintf(out, n, "%s", line + strlen(key));
            out[strcspn(out, "\n")] = 0;
            found = 0;
        }
    }
    fclose(f);
    return found;
}

// Runs as the namespace's init
static int init_main(void) {
    CHECK(getpid() == 1, "init: getpid %d", getpid());
    CHECK(getppid() == 0, "init: getppid %d", getppid());
    CHECK(syscall(SYS_gettid) == 1, "init: gettid %ld", syscall(SYS_gettid));
    // A fresh /proc for this namespace (as bwrap --proc)
    int mounted = mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, 0) == 0;
    CHECK(mounted, "mount a new /proc (%s)", mounted ? "ok" : strerror(errno));

    struct sigaction sa = {0};
    sa.sa_sigaction = on_usr1;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGUSR1, &sa, 0);
    // Children: 2, then 3 (no gaps from outside); 2's thread takes the next number
    int p[2];
    if (pipe(p)) return 1;
    pid_t a = fork();
    if (a == 0) {
        int r = 0;
        if (getpid() != 2) r |= 1;
        if (getppid() != 1) r |= 2;
        if (syscall(SYS_gettid) != 2) r |= 4;
        // /proc/self and status as the namespace shows them
        char buf[64] = {0};
        if (readlink("/proc/self", buf, sizeof buf - 1) < 0 || strcmp(buf, "2")) r |= 8;
        char f[64];
        if (status_field("/proc/self/status", "NSpid:\t", f, sizeof f) || strcmp(f, "2")) r |= 16;
        if (status_field("/proc/self/status", "PPid:\t", f, sizeof f) || strcmp(f, "1")) r |= 32;
        // si_pid of a signal to init comes from 2
        kill(1, SIGUSR1);
        // A thread: its tid, pthread_kill (CLONE_PARENT_SETTID word), a PI mutex across threads
        pthread_mutexattr_t ma;
        pthread_mutexattr_init(&ma);
        pthread_mutexattr_setprotocol(&ma, PTHREAD_PRIO_INHERIT);
        pthread_mutex_init(&pi, &ma);
        pthread_t th;
        pthread_create(&th, 0, thread_main, 0);
        while (!thread_go) usleep(1000);
        if (thread_tid < 3 || thread_tid > 9 || thread_tid == syscall(SYS_gettid)) r |= 64;
        if (pthread_kill(th, 0) != 0) r |= 128;
        if (syscall(SYS_tgkill, getpid(), thread_tid, 0) != 0) r |= 256;
        int lr = pthread_mutex_lock(&pi);    // contended: the thread holds it (PI word = 3)
        if (lr != 0) r |= 512;
        pthread_mutex_unlock(&pi);
        thread_go = 2;
        pthread_join(th, 0);
        // /proc/2/task lists 2 and (while it lived) 3; now the thread is gone
        // Process groups: setpgid(0,0) makes group 2
        if (setpgid(0, 0) != 0 || getpgid(0) != 2 || getpgrp() != 2) r |= 1024;
        if (getsid(0) != 0 && getsid(0) > 10) r |= 2048; // a session outside shows as 0
        _exit(r);
    }
    pid_t b = fork();
    if (b == 0) {
        // The outside: no system-wide numbers name anything here
        pause();
        _exit(0);
    }
    CHECK(a == 2, "init: first child is %d", a);
    CHECK(b == 3, "init: second child is %d", b);
    int st;
    pid_t w = waitpid(a, &st, 0);
    CHECK(w == 2, "init: waitpid returns %d", w);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child 2's own checks (bits %#x)", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    for (int i = 0; i < 100 && got_si_pid < 0; i++) usleep(10000);
    CHECK(got_si_pid == 2, "init: si_pid of the child's SIGUSR1 is %d", got_si_pid);
    int ids[64];
    int n = proc_pids(ids, 64);
    int bad = 0;
    for (int i = 0; i < n; i++)
        if (ids[i] != 1 && ids[i] != 3) bad++;
    CHECK(n == 2 && !bad, "init: /proc lists only the namespace (%d entries, %d strangers)", n, bad);
    CHECK(kill(3, 0) == 0, "init: kill(3, 0)");
    CHECK(kill(4, 0) == -1 && errno == ESRCH, "init: kill(4, 0) is ESRCH");
    siginfo_t si = {0};
    kill(b, SIGTERM);
    int wr = waitid(P_PID, 3, &si, WEXITED);
    CHECK(wr == 0 && si.si_pid == 3, "init: waitid(P_PID 3) si_pid %d", si.si_pid);
    // Next numbers keep going up
    pid_t c = fork();
    if (c == 0) _exit(getpid() > 3 && getpid() < 10 ? 0 : 1);
    waitpid(c, &st, 0);
    CHECK(c > 3 && c < 10 && WIFEXITED(st) && WEXITSTATUS(st) == 0, "init: third child is %d (after 2's thread)", c);
    return fails;
}

int main(void) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    int ready[2];
    if (pipe(ready)) return 1;
    pid_t c = syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | SIGCHLD, 0, 0, 0, 0);
    if (c < 0) {
        printf("FAIL clone: %s\nPIDVIEW TEST FAILED\n", strerror(errno));
        return 1;
    }
    if (c == 0) {
        char ch;
        close(ready[1]);
        if (read(ready[0], &ch, 1) != 1) _exit(99);
        mount(0, "/", 0, MS_REC | MS_PRIVATE, 0);
        _exit(init_main() ? 1 : 0);
    }
    // Map the child's IDs (as unshare -r)
    char path[64], map[64];
    snprintf(path, sizeof path, "/proc/%d/setgroups", c);
    write_file(path, "deny");
    snprintf(path, sizeof path, "/proc/%d/uid_map", c);
    snprintf(map, sizeof map, "0 %d 1", uid);
    write_file(path, map);
    snprintf(path, sizeof path, "/proc/%d/gid_map", c);
    snprintf(map, sizeof map, "0 %d 1", gid);
    write_file(path, map);
    if (write(ready[1], "g", 1)) {}
    // The outside: the child's NSpid shows both numbers
    char f[64];
    snprintf(path, sizeof path, "/proc/%d/status", c);
    int ok = status_field(path, "NSpid:\t", f, sizeof f) == 0;
    char want[64];
    snprintf(want, sizeof want, "%d\t1", c);
    CHECK(ok && !strcmp(f, want), "outside: NSpid of init is '%s'", ok ? f : "?");
    int st;
    pid_t w = waitpid(c, &st, 0);
    CHECK(w == c, "outside: waitpid returns the system-wide %d", w);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "inside checks (status %#x)", st);
    printf(fails ? "PIDVIEW TEST FAILED (%d)\n" : "PIDVIEW TEST PASSED\n", fails);
    return fails != 0;
}
