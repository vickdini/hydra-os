// wave 16 group S: /proc/self/fd as Chromium's zygote sees it (sandbox/linux/services/proc_util.cc
// HasOpenDirectory): a process made with clone(CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET) that did
// NOT mount a new /proc opens "/proc/", then "self/fd/" relative to it, and fstatat()s every
// entry (following the magic link). Every kind of descriptor must stat: files, directories,
// pipes, sockets, eventfd, memfd, epoll. Run outside too (the same checks), as the control.
// Prints "PROCFD NS TEST PASSED" at the end.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
static int execd; // the exec'd child (see main)

static void ok(int c, const char *what) {
    printf("%s %s\n", c ? "ok  " : "FAIL", what);
    if (!c) fails++;
}

// Opens one descriptor of every kind (left open on purpose).
static void open_kinds(void) {
    int p[2], s[2];
    if (pipe(p)) perror("pipe");
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, s)) perror("socketpair");
    if (eventfd(0, 0) < 0) perror("eventfd");
    if (memfd_create("pv", 0) < 0) perror("memfd");
    if (epoll_create1(0) < 0) perror("epoll");
    if (open("/tmp", O_RDONLY | O_DIRECTORY) < 0) perror("dir");
    if (socket(AF_INET, SOCK_DGRAM, 0) < 0) perror("udp");
    // a removed shared-memory file (Chromium's /dev/shm/.org.chromium.Chromium.*) and a
    // removed /tmp file, an O_PATH descriptor, the /dev/shm directory, /dev/null
    int f = open("/dev/shm/.pfns-test", O_RDWR | O_CREAT | O_EXCL, 0600);
    if (f < 0) perror("shm"); else unlink("/dev/shm/.pfns-test");
    f = open("/tmp/.pfns-test", O_RDWR | O_CREAT | O_EXCL, 0600);
    if (f < 0) perror("tmp"); else unlink("/tmp/.pfns-test");
    if (open("/usr/bin/env", O_PATH) < 0) perror("opath");
    if (open("/dev/shm", O_RDONLY | O_DIRECTORY) < 0) perror("shmdir");
    if (open("/dev/null", O_RDWR) < 0) perror("null");
}

// Chromium's credentials.cc ChrootToSafeEmptyDir: a helper sharing the file system context
// (CLONE_FS) chroots to /proc/self/fdinfo/; the caller's root changes with it.
static int chroot_helper(void *a) {
    (void)a;
    if (chroot("/proc/self/fdinfo/") != 0 || chdir("/") != 0) _exit(1);
    _exit(0);
}

static int chroot_to_fdinfo(void) {
    static char st[64 * 1024];
    pid_t p = clone(chroot_helper, st + sizeof st, CLONE_FS | SIGCHLD, NULL);
    if (p < 0) return -1;
    int s = 0;
    if (waitpid(p, &s, 0) != p) return -1;
    return WIFEXITED(s) && WEXITSTATUS(s) == 0 ? 0 : -1;
}

static int walk_fds(const char *who, int proc_fd, int self_fd);

// proc_util.cc's walk; returns the number of entries that did not stat.
static int walk(const char *who) {
    char m[160];
    int proc_fd = open("/proc/", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    snprintf(m, sizeof m, "%s: open /proc/ (%s)", who, proc_fd < 0 ? strerror(errno) : "ok");
    ok(proc_fd >= 0, m);
    if (proc_fd < 0) return 1;
    int self_fd = openat(proc_fd, "self/fd/", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    snprintf(m, sizeof m, "%s: openat(/proc, self/fd/) (%s)", who, self_fd < 0 ? strerror(errno) : "ok");
    ok(self_fd >= 0, m);
    if (self_fd < 0) return 1;
    char lk[64];
    ssize_t n = readlinkat(proc_fd, "self", lk, sizeof lk - 1);
    if (n > 0) { lk[n] = 0; printf("     %s: /proc/self -> %s (getpid %d)\n", who, lk, getpid()); }
    int bad = walk_fds(who, proc_fd, self_fd);
    if (strcmp(who, "inside") == 0 && !execd) {
        // then as the zygote does: chroot away, and walk again through the same descriptors
        char m2[160];
        int r = chroot_to_fdinfo();
        snprintf(m2, sizeof m2, "%s: chroot to /proc/self/fdinfo/ by a CLONE_FS helper", who);
        ok(r == 0, m2);
        if (r == 0) bad += walk_fds("inside, chrooted", proc_fd, self_fd);
    }
    return bad;
}

static int walk_fds(const char *who, int proc_fd, int self_fd) {
    char m[160];
    (void)proc_fd;
    int dd = dup(self_fd);
    lseek(dd, 0, SEEK_SET);
    DIR *d = fdopendir(dd);
    int bad = 0, seen = 0;
    struct dirent *de;
    while (d && (de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        seen++;
        struct stat st;
        char t[200] = "";
        ssize_t l = readlinkat(self_fd, de->d_name, t, sizeof t - 1);
        if (l > 0) t[l] = 0;
        int r = fstatat(self_fd, de->d_name, &st, 0);
        if (r) {
            bad++;
            printf("FAIL %s: fstatat(fd/%s -> %s): %s\n", who, de->d_name, t, strerror(errno));
            fails++;
        } else {
            printf("     %s: fd/%s -> %s mode %o\n", who, de->d_name, t, st.st_mode & S_IFMT);
        }
    }
    if (d) closedir(d);
    snprintf(m, sizeof m, "%s: every fd entry stats (%d seen, %d bad)", who, seen, bad);
    ok(bad == 0 && seen >= 13, m);
    return bad;
}

static char self_exe[256];

static int child(void *arg) {
    // the second run execs itself first, as Chromium's zygote is exec'd after its clone
    if (arg) {
        execl(self_exe, self_exe, "--inside", (char *)NULL);
        perror("execl");
        return 1;
    }
    char m[64];
    snprintf(m, sizeof m, "inside: getpid is 1 (%d)", getpid());
    ok(getpid() == 1, m);
    walk("inside");
    fflush(stdout);
    return fails ? 1 : 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc > 1 && !strcmp(argv[1], "--inside")) {
        execd = 1; // (no ID maps were written: execve dropped the namespace's capabilities)
        int r = child(NULL);
        printf("%s\n", r ? "EXEC'D CHILD FAILED" : "exec'd child ok");
        return r;
    }
    ssize_t n = readlink("/proc/self/exe", self_exe, sizeof self_exe - 1);
    if (n > 0) self_exe[n] = 0;
    open_kinds();
    walk("outside");
    static char stack[256 * 1024];
    pid_t pid = clone(child, stack + sizeof stack, CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | SIGCHLD, NULL);
    ok(pid > 0, "clone(NEWUSER|NEWPID|NEWNET)");
    if (pid > 0) {
        int st = 0;
        waitpid(pid, &st, 0);
        ok(WIFEXITED(st) && WEXITSTATUS(st) == 0, "inside checks");
    }
    pid = clone(child, stack + sizeof stack, CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | SIGCHLD, (void *)1);
    ok(pid > 0, "clone + execve(NEWUSER|NEWPID|NEWNET)");
    if (pid > 0) {
        int st = 0;
        waitpid(pid, &st, 0);
        ok(WIFEXITED(st) && WEXITSTATUS(st) == 0, "inside checks after execve");
    }
    puts(fails ? "PROCFD NS TEST FAILED" : "PROCFD NS TEST PASSED");
    return fails ? 1 : 0;
}
