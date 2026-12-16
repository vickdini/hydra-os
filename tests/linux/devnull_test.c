// wave17 17-C: /dev/null (and /dev/zero, /dev/full) opened for writing in every way programs
// do it: open() with O_WRONLY, O_RDWR, O_APPEND, O_CREAT|O_TRUNC (Python's open(p, "w"),
// fopen "w", creat()), openat, then write and fstat on the descriptor; dup2 onto stdout;
// reopening through /proc/self/fd/N and /dev/fd/N; shell redirections (>, >>, 2>, &>,
// noclobber) from bash and dash. Each descriptor must stay a character device 1:3 (1:5, 1:7)
// that takes the bytes, and fstat of it reports the node stat(path) reports (device and
// inode). Was: fstat gave the by-name numbers (device 1, inode 1 for all memory devices)
// while stat of the path gave the pool node's, so bash's noclobber check (it compares the
// two) refused `set -C; echo x > /dev/null` with "cannot overwrite existing file". (16-D's
// Python EBADF, os.fstat(open("/dev/null","w").fileno()), was the temporary file object
// closing its descriptor before fstat: EBADF on Linux too; checked here the right way.)
// Build: gcc -O1 -w -o devnull devnull_test.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) fails++;
}

// The descriptor is device maj:min, takes a write of 5 bytes (or ENOSPC for /dev/full) and
// reads as the device does
static const char *node = "/dev/null";
static int usable(int fd, unsigned maj, unsigned min, int can_read, char *why, size_t n) {
    struct stat st, ps, st2;
    if (fd < 0) { snprintf(why, n, "open: %s", strerror(errno)); return 0; }
    if (fstat(fd, &st) != 0) { snprintf(why, n, "fstat: %s", strerror(errno)); return 0; }
    // the descriptor is the node: what stat of the path and newfstatat(fd, "", AT_EMPTY_PATH) report
    if (stat(node, &ps) != 0 || ps.st_dev != st.st_dev || ps.st_ino != st.st_ino || ps.st_rdev != st.st_rdev) {
        snprintf(why, n, "fstat %lx:%lu is not stat(%s) %lx:%lu", (long)st.st_dev, (long)st.st_ino, node, (long)ps.st_dev, (long)ps.st_ino);
        return 0;
    }
    if (syscall(SYS_newfstatat, fd, "", &st2, AT_EMPTY_PATH) != 0 || st2.st_ino != st.st_ino || st2.st_dev != st.st_dev) {
        snprintf(why, n, "newfstatat(fd, \"\", AT_EMPTY_PATH): %s", strerror(errno));
        return 0;
    }
    struct statx sx;
    if (statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx) != 0 || sx.stx_ino != st.st_ino || makedev(sx.stx_dev_major, sx.stx_dev_minor) != st.st_dev) {
        snprintf(why, n, "statx(fd, \"\", AT_EMPTY_PATH): %s", strerror(errno));
        return 0;
    }
    if (!S_ISCHR(st.st_mode) || major(st.st_rdev) != maj || minor(st.st_rdev) != min) {
        snprintf(why, n, "fstat: mode %o rdev %u:%u", st.st_mode, major(st.st_rdev), minor(st.st_rdev));
        return 0;
    }
    errno = 0;
    ssize_t w = write(fd, "hello", 5);
    int acc = fcntl(fd, F_GETFL) & O_ACCMODE;
    if (acc == O_RDONLY ? !(w < 0 && errno == EBADF) : min == 7 ? !(w < 0 && errno == ENOSPC) : w != 5) {
        snprintf(why, n, "write: %zd (%s)", w, strerror(errno));
        return 0;
    }
    if (can_read) {
        char b[4] = {1, 1, 1, 1};
        ssize_t r = read(fd, b, 4);
        int want = min == 3 ? 0 : 4;
        if (r != want || (want && b[0] != 0)) {
            snprintf(why, n, "read: %zd (%s)", r, strerror(errno));
            return 0;
        }
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0) { snprintf(why, n, "F_GETFL: %s", strerror(errno)); return 0; }
    why[0] = 0;
    return 1;
}

static void open_case(const char *path, unsigned min, int flags, const char *name) {
    char why[160], what[256];
    node = path;
    int fd = open(path, flags, 0666);
    int ok = usable(fd, 1, min, (flags & O_ACCMODE) != O_WRONLY, why, sizeof why);
    snprintf(what, sizeof what, "open(%s, %s) %s", path, name, why);
    check(ok, what);
    if (fd >= 0) close(fd);
}

// Exit status of `sh -c cmd`
static int sh(const char *shell, const char *cmd) {
    pid_t p = fork();
    if (p == 0) {
        execl(shell, shell, "-c", cmd, (char *)NULL);
        _exit(127);
    }
    int st;
    if (waitpid(p, &st, 0) != p) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

int main(void) {
    char why[160], what[256];
    static const struct { int flags; const char *name; } F[] = {
        {O_WRONLY, "O_WRONLY"},
        {O_RDWR, "O_RDWR"},
        {O_WRONLY | O_APPEND, "O_WRONLY|O_APPEND"},
        {O_WRONLY | O_CREAT | O_TRUNC, "O_WRONLY|O_CREAT|O_TRUNC"},
        {O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, "O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC"},
        {O_WRONLY | O_CREAT | O_APPEND, "O_WRONLY|O_CREAT|O_APPEND"},
        {O_RDWR | O_CREAT, "O_RDWR|O_CREAT"},
        {O_RDWR | O_CREAT | O_TRUNC, "O_RDWR|O_CREAT|O_TRUNC"},
        {O_WRONLY | O_TRUNC, "O_WRONLY|O_TRUNC"},
        {O_WRONLY | O_NONBLOCK, "O_WRONLY|O_NONBLOCK"},
        {O_WRONLY | O_NOCTTY | O_CREAT, "O_WRONLY|O_NOCTTY|O_CREAT"},
    };
    for (size_t i = 0; i < sizeof F / sizeof F[0]; i++) open_case("/dev/null", 3, F[i].flags, F[i].name);
    open_case("/dev/zero", 5, O_RDWR | O_CREAT | O_TRUNC, "O_RDWR|O_CREAT|O_TRUNC");
    open_case("/dev/full", 7, O_WRONLY | O_CREAT | O_TRUNC, "O_WRONLY|O_CREAT|O_TRUNC");
    open_case("/dev/null", 3, O_RDONLY, "O_RDONLY");
    node = "/dev/null";
    // Two memory devices are two files (they were one: device 1, inode 1)
    struct stat a, b;
    check(stat("/dev/null", &a) == 0 && stat("/dev/zero", &b) == 0 && (a.st_dev != b.st_dev || a.st_ino != b.st_ino),
          "/dev/null and /dev/zero are different files");

    // O_CREAT|O_EXCL on an existing node: EEXIST, as on Linux
    errno = 0;
    int fd = open("/dev/null", O_WRONLY | O_CREAT | O_EXCL, 0666);
    check(fd < 0 && errno == EEXIST, "open(/dev/null, O_CREAT|O_EXCL) is EEXIST");
    if (fd >= 0) close(fd);

    // creat(), openat(), fopen("w")
    fd = creat("/dev/null", 0666);
    int ok = usable(fd, 1, 3, 0, why, sizeof why);
    snprintf(what, sizeof what, "creat(/dev/null) %s", why);
    check(ok, what);
    if (fd >= 0) close(fd);
    fd = openat(AT_FDCWD, "/dev/null", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    ok = usable(fd, 1, 3, 0, why, sizeof why);
    snprintf(what, sizeof what, "openat(AT_FDCWD, /dev/null, O_CREAT|O_TRUNC) %s", why);
    check(ok, what);
    if (fd >= 0) close(fd);
    int dev = open("/dev", O_RDONLY | O_DIRECTORY);
    fd = openat(dev, "null", O_WRONLY | O_CREAT | O_TRUNC, 0666);
    ok = usable(fd, 1, 3, 0, why, sizeof why);
    snprintf(what, sizeof what, "openat(/dev, null, O_CREAT|O_TRUNC) %s", why);
    check(ok, what);
    if (fd >= 0) close(fd);
    if (dev >= 0) close(dev);
    FILE *f = fopen("/dev/null", "w");
    check(f && fprintf(f, "hello\n") == 6 && fflush(f) == 0 && fclose(f) == 0, "fopen(/dev/null, w) + fprintf + fclose");
    f = fopen("/dev/null", "a+");
    check(f && fputs("x", f) >= 0 && fclose(f) == 0, "fopen(/dev/null, a+)");

    // dup2 onto stdout, then write through 1
    int keep = dup(1);
    fd = open("/dev/null", O_WRONLY | O_CREAT | O_TRUNC, 0666);
    int d2 = fd >= 0 ? dup2(fd, 1) : -1;
    ssize_t w = d2 == 1 ? write(1, "should vanish\n", 14) : -1;
    struct stat st;
    int fs = fstat(1, &st);
    dup2(keep, 1);
    close(keep);
    if (fd >= 0) close(fd);
    check(d2 == 1 && w == 14 && fs == 0 && S_ISCHR(st.st_mode), "dup2(/dev/null O_CREAT, 1) + write + fstat");

    // Reopened through /proc/self/fd/N and /dev/fd/N
    int base[2] = {open("/dev/null", O_RDONLY), open("/dev/null", O_WRONLY | O_CREAT | O_TRUNC, 0666)};
    for (int b = 0; b < 2; b++) {
        const char *fmt[2] = {"/proc/self/fd/%d", "/dev/fd/%d"};
        for (int k = 0; k < 2; k++) {
            char p[64];
            snprintf(p, sizeof p, fmt[k], base[b]);
            int fl[2] = {O_WRONLY, O_WRONLY | O_CREAT | O_TRUNC};
            for (int j = 0; j < 2; j++) {
                fd = open(p, fl[j], 0666);
                ok = usable(fd, 1, 3, 0, why, sizeof why);
                snprintf(what, sizeof what, "open(%s of a %s /dev/null, %s) %s", fmt[k], b ? "O_CREAT" : "read-only",
                         j ? "O_WRONLY|O_CREAT|O_TRUNC" : "O_WRONLY", why);
                check(ok, what);
                if (fd >= 0) close(fd);
            }
        }
    }
    for (int b = 0; b < 2; b++)
        if (base[b] >= 0) close(base[b]);

    // Shell redirections
    static const char *const shells[] = {"/bin/bash", "/bin/dash", "/bin/sh"};
    static const char *const cmds[] = {
        "echo x > /dev/null",
        "echo x >> /dev/null",
        "ls /nonexistent-17c 2>/dev/null; true",
        "echo x 1>/dev/null 2>&1",
        "exec 3>/dev/null; echo x >&3; exec 3>&-",
        "exec 4<>/dev/null; echo x >&4",
        "set -C; echo x > /dev/null",
        "echo x | tee /dev/null > /dev/null",
        "cat /dev/null > /dev/null",
    };
    for (size_t s = 0; s < 3; s++) {
        if (access(shells[s], X_OK) != 0) {
            printf("skip %s (not installed)\n", shells[s]);
            continue;
        }
        for (size_t c = 0; c < sizeof cmds / sizeof cmds[0]; c++) {
            int rc = sh(shells[s], cmds[c]);
            snprintf(what, sizeof what, "%s -c '%s' rc=%d", shells[s], cmds[c], rc);
            check(rc == 0, what);
        }
    }
    if (access("/bin/bash", X_OK) == 0) {
        int rc = sh("/bin/bash", "echo x &> /dev/null && echo x >| /dev/null");
        check(rc == 0, "bash &> and >| /dev/null");
    }
    if (access("/usr/bin/python3", X_OK) == 0) {
        int rc = sh("/bin/sh", "/usr/bin/python3 -c 'import os;f=open(\"/dev/null\",\"w\");f.write(\"x\");f.close();"
                               "g=open(\"/dev/null\",\"wb\");s=os.fstat(g.fileno());t=os.stat(\"/dev/null\");"
                               "assert (s.st_dev,s.st_ino)==(t.st_dev,t.st_ino),(s,t)'");
        check(rc == 0, "python3 open(/dev/null, w) + write + fstat");
    }

    printf(fails ? "DEVNULL FAIL (%d)\n" : "DEVNULL PASS\n", fails);
    return fails ? 1 : 0;
}
