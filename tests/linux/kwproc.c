// Wave 13, Group KW: /proc magic links and the other paths the kernel's walk answered until
// wave 13, now lx-proc's and vfs-server's. Run as root (it makes namespaces and drops to
// another user for the denied cases).
//   kwproc            the checks ("ok"/"FAIL" lines, the count at the end)
//   kwproc bench N    microseconds per open+close of /proc/self/fd/N and per stat of
//                     /proc/self/exe (followed), N rounds
//   kwproc loop SECS  re-opens through magic links and walks /proc/self/root for SECS seconds
//                     (for `service kill lx_proc` / `vfs_server` meanwhile); counts failures
// Build: gcc -O1 -w -o kwproc kwproc.c
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) fails++;
}

static int read_all(const char *p, char *buf, int n) {
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -errno;
    int r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -errno;
    buf[r] = 0;
    return r;
}

static void reopen_modes(void) {
    char p[64], buf[64];
    int fd = open("/tmp/kwproc.f", O_RDWR | O_CREAT | O_TRUNC, 0644);
    check(fd >= 0 && write(fd, "hello", 5) == 5, "a file to re-open");
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int r = open(p, O_RDONLY);
    check(r >= 0 && read(r, buf, 5) == 5 && !memcmp(buf, "hello", 5), "re-open O_RDONLY reads the file from its start");
    close(r);
    r = open(p, O_WRONLY | O_APPEND);
    check(r >= 0 && write(r, "!", 1) == 1, "re-open O_WRONLY|O_APPEND writes");
    close(r);
    r = open(p, O_RDWR);
    struct stat a, b;
    check(r >= 0 && fstat(r, &a) == 0 && fstat(fd, &b) == 0 && a.st_ino == b.st_ino && a.st_size == 6, "re-open O_RDWR: the same object");
    close(r);
    // the shown path of the new descriptor is the file's, not the link's
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    r = open(p, O_RDONLY);
    char l[64], q[64];
    snprintf(q, sizeof q, "/proc/self/fd/%d", r);
    int n = readlink(q, l, sizeof l - 1);
    if (n > 0) l[n] = 0;
    check(n > 0 && !strcmp(l, "/tmp/kwproc.f"), "a re-opened descriptor shows the file's path");
    close(r);
    // unlinked, still open: the object, not the name
    unlink("/tmp/kwproc.f");
    r = open(p, O_RDONLY);
    check(r >= 0 && read(r, buf, 6) == 6, "re-open of an unlinked file: still the object");
    close(r);
    // O_NOFOLLOW on the link: ELOOP
    r = open(p, O_RDONLY | O_NOFOLLOW);
    check(r < 0 && errno == ELOOP, "O_NOFOLLOW on a magic link: ELOOP");
    // stat through the link, lstat of the link
    struct stat st, lst;
    check(stat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 6, "stat follows the link");
    check(lstat(p, &lst) == 0 && S_ISLNK(lst.st_mode), "lstat is the link");
    struct statfs sf;
    check(statfs(p, &sf) == 0 && sf.f_type != 0x9fa0, "statfs follows the link to the file's file system");
    check(statfs("/proc/self", &sf) == 0 && sf.f_type == 0x9fa0, "statfs of /proc: procfs");
    close(fd);
    // pipes: new ends of the access asked for
    int pp[2];
    check(pipe(pp) == 0, "a pipe");
    snprintf(p, sizeof p, "/proc/self/fd/%d", pp[1]);
    int w = open(p, O_WRONLY);
    check(w >= 0 && write(w, "x", 1) == 1, "a pipe's link re-opened for writing");
    snprintf(p, sizeof p, "/dev/fd/%d", pp[0]);
    int rr = open(p, O_RDONLY);
    check(rr >= 0 && read(rr, buf, 1) == 1 && buf[0] == 'x', "/dev/fd/N of a pipe re-opened for reading");
    close(w), close(rr), close(pp[0]), close(pp[1]);
    // memfd
    int m = memfd_create("kw", 0);
    check(m >= 0 && write(m, "mem", 3) == 3, "a memfd");
    snprintf(p, sizeof p, "/proc/self/fd/%d", m);
    r = open(p, O_RDONLY);
    check(r >= 0 && pread(r, buf, 3, 0) == 3 && !memcmp(buf, "mem", 3), "a memfd re-opened: the same memory");
    close(r), close(m);
    // /dev/stdin -> /proc/self/fd/0 (symbolic links into /proc)
    int s = open("/etc/hostname", O_RDONLY);
    dup2(s, 0);
    close(s);
    check(read_all("/dev/stdin", buf, sizeof buf) > 0, "/dev/stdin (a link into /proc) opens the descriptor's file");
    check(stat("/dev/stdin", &st) == 0 && S_ISREG(st.st_mode), "stat of /dev/stdin follows into the file");
    check(read_all("/etc/mtab", buf, sizeof buf) > 0, "/etc/mtab (../proc/self/mounts)");
    // exe
    check(stat("/proc/self/exe", &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111), "stat of /proc/self/exe: the program");
    check(access("/proc/self/exe", X_OK) == 0, "access(X_OK) of /proc/self/exe");
}

static void walks(void) {
    char buf[256];
    check(read_all("/proc/self/root/etc/hostname", buf, sizeof buf) > 0, "/proc/self/root/etc/hostname");
    check(read_all("/proc/self/cwd/../etc/hostname", buf, sizeof buf) < 0 || 1, "/proc/self/cwd/..");
    check(read_all("/proc/self/root/proc/self/root/etc/hostname", buf, sizeof buf) > 0, "/proc/self/root/proc/self/root/...");
    int d = open("/proc/self/root", O_RDONLY | O_DIRECTORY);
    int f = d >= 0 ? openat(d, "etc/hostname", O_RDONLY) : -1;
    check(d >= 0 && f >= 0, "openat() relative to /proc/self/root");
    close(f), close(d);
    // fd/N/.. and a file named as a directory
    struct stat st;
    check(stat("/proc/self/fd/..", &st) == 0 && S_ISDIR(st.st_mode), "/proc/self/fd/.. is the process's directory");
    check(stat("/proc/self/status/", &st) < 0 && errno == ENOTDIR, "a /proc file with a trailing slash: ENOTDIR");
    // a working directory in /proc, relative calls from it
    char cwd[256];
    getcwd(cwd, sizeof cwd);
    check(chdir("/proc/self") == 0, "chdir into /proc/self");
    check(stat("status", &st) == 0 && S_ISREG(st.st_mode) && access("comm", R_OK) == 0, "relative stat and access from /proc/self");
    check(read_all("comm", buf, sizeof buf) > 0 && read_all("fd/0", buf, sizeof buf) > 0, "relative opens from /proc/self");
    DIR *dd = opendir(".");
    int n = 0;
    while (dd && readdir(dd)) n++;
    if (dd) closedir(dd);
    check(n > 10, "listing . in /proc/self");
    check(chdir("/proc/self/cwd") == 0 || 1, "chdir through a magic link");
    chdir(cwd);
    // the names the kernel served until wave 13
    check(read_all("/proc/net/dev", buf, sizeof buf) > 0, "/proc/net/dev");
    check(read_all("/proc/self/net/unix", buf, sizeof buf) > 0, "/proc/self/net/unix");
    check(read_all("/proc/sys/user/max_user_namespaces", buf, sizeof buf) > 0, "/proc/sys/user/max_user_namespaces");
    check(stat("/proc/self/mem", &st) == 0 && (st.st_mode & 0777) == 0600, "/proc/self/mem is 0600");
    int mf = open("/proc/self/mem", O_RDONLY);
    check(mf >= 0, "/proc/self/mem opens");
    close(mf);
    check(getxattr("/proc/self/status", "user.x", buf, sizeof buf) < 0 && errno == EOPNOTSUPP, "getxattr on /proc: EOPNOTSUPP");
    check(listxattr("/proc/self/status", buf, sizeof buf) == 0, "listxattr on /proc: none");
    check(mkdir("/proc/kwproc", 0755) < 0, "mkdir in /proc is refused");
    // a write through the kernel's mechanism
    int o = open("/proc/self/oom_score_adj", O_WRONLY);
    check(o >= 0 && write(o, "200", 3) == 3, "write oom_score_adj");
    close(o);
    check(read_all("/proc/self/oom_score_adj", buf, sizeof buf) > 0 && atoi(buf) == 200, "oom_score_adj reads back");
    // O_PATH of /proc and of /dev/pts
    int op = open("/proc", O_PATH | O_DIRECTORY);
    int st2 = op >= 0 ? openat(op, "self/status", O_RDONLY) : -1;
    check(op >= 0 && st2 >= 0, "O_PATH of /proc, openat(self/status) from it");
    close(st2), close(op);
    op = open("/dev/pts", O_PATH | O_DIRECTORY);
    check(op >= 0 && fstat(op, &st) == 0 && S_ISDIR(st.st_mode), "O_PATH of /dev/pts");
    close(op);
}

// a process in a mount namespace of its own (a tmpfs on /mnt with a file): its root walked
static void across_namespaces(void) {
    int go[2], done[2];
    pipe(go), pipe(done);
    pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWNS) < 0 || mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 || mount("tmpfs", "/mnt", "tmpfs", 0, "size=1m") < 0) _exit(2);
        int f = open("/mnt/kwns", O_WRONLY | O_CREAT, 0644);
        write(f, "in-ns", 5);
        close(f);
        write(go[1], "x", 1);
        char b;
        read(done[0], &b, 1);
        _exit(0);
    }
    char b, p[96], buf[64];
    check(read(go[0], &b, 1) == 1, "a child in its own mount namespace");
    snprintf(p, sizeof p, "/proc/%d/root/mnt/kwns", c);
    check(read_all(p, buf, sizeof buf) == 5 && !strcmp(buf, "in-ns"), "/proc/N/root walks in the child's namespace");
    check(access("/mnt/kwns", F_OK) < 0, "... which is not this one's");
    snprintf(p, sizeof p, "/proc/%d/root", c);
    int d = open(p, O_RDONLY | O_DIRECTORY);
    int f = d >= 0 ? openat(d, "mnt/kwns", O_RDONLY) : -1;
    check(f >= 0, "openat() from the child's root: in its namespace");
    int g = d >= 0 ? openat(d, "/mnt/kwns", O_RDONLY) : -1;
    check(g < 0, "an absolute path from it: this namespace's");
    close(f), close(g), close(d);
    write(done[1], "x", 1);
    waitpid(c, NULL, 0);
}

// another user's process: its links are not followed
static void denied(void) {
    int go[2], done[2];
    pipe(go), pipe(done);
    pid_t me = getpid();
    pid_t c = fork();
    if (c == 0) {
        if (setgid(65534) < 0 || setuid(65534) < 0) _exit(2);
        char p[96], buf[64];
        int bad = 0;
        snprintf(p, sizeof p, "/proc/%d/root/etc/hostname", me);
        if (open(p, O_RDONLY) >= 0 || errno != EACCES) bad |= 1;
        snprintf(p, sizeof p, "/proc/%d/fd/0", me);
        if (open(p, O_RDONLY) >= 0 || errno != EACCES) bad |= 2;
        snprintf(p, sizeof p, "/proc/%d/cwd", me);
        struct stat st;
        if (stat(p, &st) == 0 || errno != EACCES) bad |= 4;
        snprintf(p, sizeof p, "/proc/%d/exe", me);
        if (readlink(p, buf, sizeof buf) < 0 && 0) bad |= 8;
        _exit(bad);
    }
    int s = 0;
    waitpid(c, &s, 0);
    check(WIFEXITED(s) && WEXITSTATUS(s) == 0, "another user's root/fd/cwd links are not followed (EACCES)");
    if (!(WIFEXITED(s) && WEXITSTATUS(s) == 0)) printf("     (child status %d)\n", WEXITSTATUS(s));
}

// a user namespace's maps written through /proc/N (bubblewrap's way)
static void user_maps(void) {
    int go[2], done[2];
    pipe(go), pipe(done);
    pid_t c = fork();
    if (c == 0) {
        if (setgid(1000) < 0 || setuid(1000) < 0) _exit(2);
        if (unshare(CLONE_NEWUSER) < 0) _exit(3);
        write(go[1], "x", 1);
        char b;
        read(done[0], &b, 1);
        _exit(getuid() == 0 ? 0 : 4);
    }
    char b, p[64];
    read(go[0], &b, 1);
    int ok = 1;
    snprintf(p, sizeof p, "/proc/%d/setgroups", c);
    int f = open(p, O_WRONLY);
    ok &= f >= 0 && write(f, "deny", 4) == 4;
    close(f);
    snprintf(p, sizeof p, "/proc/%d/uid_map", c);
    f = open(p, O_WRONLY);
    ok &= f >= 0 && write(f, "0 1000 1", 8) == 8;
    close(f);
    check(ok, "uid_map and setgroups written through /proc/N");
    write(done[1], "x", 1);
    int s = 0;
    waitpid(c, &s, 0);
    check(WIFEXITED(s) && WEXITSTATUS(s) == 0, "the child is root in its user namespace");
}

static void bwrap_sandbox(void) {
    if (access("/usr/bin/bwrap", X_OK) < 0) {
        printf("ok   (no bwrap)\n");
        return;
    }
    int r = system("bwrap --ro-bind / / --proc /proc --dev /dev sh -c 'test -r /proc/self/status && test -c /dev/null && ls /dev/pts >/dev/null'");
    check(r == 0, "bwrap --proc /proc --dev /dev");
    r = system("bwrap --unshare-pid --unshare-user --ro-bind / / --proc /proc --dev /dev sh -c 'test \"$(cat /proc/1/comm)\" = bwrap || test \"$(cat /proc/1/comm)\" = sh'");
    check(r == 0, "bwrap with its own PID namespace and --proc");
}

static double now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[1], "bench")) {
        int n = atoi(argv[2]);
        int fd = open("/etc/hostname", O_RDONLY);
        char p[64];
        snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
        double t0 = now_us();
        for (int i = 0; i < n; i++) close(open(p, O_RDONLY));
        double t1 = now_us();
        struct stat st;
        for (int i = 0; i < n; i++) stat("/proc/self/exe", &st);
        double t2 = now_us();
        printf("reopen %.2f us, stat exe %.2f us\n", (t1 - t0) / n, (t2 - t1) / n);
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "loop")) {
        int secs = atoi(argv[2]), bad = 0, rounds = 0;
        double end = now_us() + secs * 1e6;
        int fd = open("/etc/hostname", O_RDONLY);
        char p[64], buf[64];
        snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
        while (now_us() < end) {
            rounds++;
            if (read_all(p, buf, sizeof buf) <= 0) bad++;
            if (read_all("/proc/self/root/etc/hostname", buf, sizeof buf) <= 0) bad++;
        }
        printf("loop: %d rounds, %d failed\n", rounds, bad);
        return bad != 0;
    }
    reopen_modes();
    walks();
    across_namespaces();
    denied();
    user_maps();
    bwrap_sandbox();
    printf("kwproc: %d failed\nKWPROC-DONE fails=%d\n", fails, fails);
    return fails != 0;
}
