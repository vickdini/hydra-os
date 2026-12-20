// pcstorm: correctness of the kernel's path cache (wave 22, group 22-C): every change made
// by a process must be seen by its next stat/access/readlink, and by another process that
// heard of it (through a pipe), whatever was cached before. Run as root and as a user, with
// the cache on and off: "PCSTORM ok" and exit 0, or the first differences and exit 1.
// usage: pcstorm [dir] [rounds]
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
static const char *base = "/tmp/pcstorm";

#define CHECK(cond, ...) do { if (!(cond)) { fails++; if (fails < 30) { printf("FAIL %s:%d: ", __func__, __LINE__); printf(__VA_ARGS__); printf(" (errno %d)\n", errno); fflush(stdout); } } } while (0)

static int st_ok(const char *p, struct stat *st) { return stat(p, st) == 0; }
static int gone(const char *p) { struct stat st; errno = 0; return stat(p, &st) != 0 && errno == ENOENT; }
static int lgone(const char *p) { struct stat st; errno = 0; return lstat(p, &st) != 0 && errno == ENOENT; }

static void P(char *out, const char *name) { snprintf(out, 512, "%s/%s", base, name); }

// Warms the cache for `p` (several stats), so a stale entry would be seen.
static void warm(const char *p) { struct stat st; for (int i = 0; i < 3; i++) { stat(p, &st); lstat(p, &st); access(p, F_OK); } }

static void sequential(int round) {
    char f[512], g[512], h[512], l[512], d[512], e[512], dx[512], ex[512], m[512];
    P(f, "f"); P(g, "g"); P(h, "h"); P(l, "l"); P(d, "d"); P(e, "e"); P(dx, "d/x"); P(ex, "e/x"); P(m, "missing");
    struct stat st, st2;
    // negative entry, then create
    warm(m);
    CHECK(gone(m), "missing exists");
    int fd = open(m, O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0, "create missing");
    close(fd);
    CHECK(st_ok(m, &st), "created file not seen");
    CHECK(access(m, F_OK) == 0, "access of created file");
    unlink(m);
    CHECK(gone(m), "unlinked file still seen");
    // size and mode changes
    fd = open(f, O_CREAT | O_RDWR | O_TRUNC, 0644);
    warm(f);
    CHECK(st_ok(f, &st) && st.st_size == 0, "size 0");
    char buf[100];
    memset(buf, 'x', sizeof buf);
    write(fd, buf, sizeof buf);
    fsync(fd);
    CHECK(st_ok(f, &st) && st.st_size == 100, "size after write %ld", (long)st.st_size);
    ftruncate(fd, 7);
    CHECK(st_ok(f, &st) && st.st_size == 7, "size after ftruncate %ld", (long)st.st_size);
    close(fd);
    truncate(f, 3);
    CHECK(st_ok(f, &st) && st.st_size == 3, "size after truncate %ld", (long)st.st_size);
    chmod(f, 0600);
    CHECK(st_ok(f, &st) && (st.st_mode & 0777) == 0600, "mode after chmod %o", st.st_mode & 0777);
    struct timespec ts[2] = {{1000000, 0}, {2000000, 5}};
    utimensat(AT_FDCWD, f, ts, 0);
    CHECK(st_ok(f, &st) && st.st_mtime == 2000000, "mtime after utimensat %ld", (long)st.st_mtime);
    // rename keeps the object
    ino_t ino = st.st_ino;
    warm(g);
    CHECK(rename(f, g) == 0, "rename f g");
    CHECK(gone(f), "old name after rename");
    CHECK(st_ok(g, &st) && st.st_ino == ino, "new name after rename");
    // hard link
    warm(h);
    CHECK(link(g, h) == 0, "link");
    CHECK(st_ok(g, &st) && st.st_nlink == 2, "nlink 2 (%ld)", (long)st.st_nlink);
    CHECK(st_ok(h, &st) && st.st_nlink == 2 && st.st_ino == ino, "link's nlink");
    unlink(g);
    CHECK(gone(g), "unlinked name");
    CHECK(st_ok(h, &st) && st.st_nlink == 1, "nlink 1 after unlink (%ld)", (long)st.st_nlink);
    // symbolic links
    warm(l);
    CHECK(symlink(h, l) == 0, "symlink");
    CHECK(st_ok(l, &st) && st.st_ino == ino, "stat through link");
    CHECK(lstat(l, &st2) == 0 && S_ISLNK(st2.st_mode), "lstat link");
    char t[512];
    ssize_t n = readlink(l, t, sizeof t);
    CHECK(n == (ssize_t)strlen(h) && !memcmp(t, h, n), "readlink");
    warm(l);
    unlink(l);
    CHECK(lgone(l), "removed link");
    symlink("/etc/hostname", l);
    CHECK(st_ok(l, &st) && st.st_ino != ino, "relinked");
    n = readlink(l, t, sizeof t);
    CHECK(n == 13 && !memcmp(t, "/etc/hostname", 13), "readlink after relink");
    unlink(l);
    unlink(h);
    // directories renamed with what is below
    mkdir(d, 0755);
    fd = open(dx, O_CREAT | O_WRONLY, 0644);
    close(fd);
    warm(dx);
    warm(ex);
    CHECK(rename(d, e) == 0, "rename dir");
    CHECK(gone(dx), "old path below a renamed dir");
    CHECK(st_ok(ex, &st), "new path below a renamed dir");
    // relative and directory-descriptor walks
    chdir(base);
    CHECK(stat("e/x", &st) == 0, "relative");
    int dfd = open(e, O_RDONLY | O_DIRECTORY);
    CHECK(fstatat(dfd, "x", &st, 0) == 0, "fstatat");
    unlink(ex);
    CHECK(fstatat(dfd, "x", &st, 0) != 0 && errno == ENOENT, "fstatat after unlink");
    CHECK(stat("e/x", &st) != 0 && errno == ENOENT, "relative after unlink");
    close(dfd);
    chdir("/");
    rmdir(e);
    CHECK(gone(e), "rmdir");
    // a file in place of a directory
    fd = open(d, O_CREAT | O_WRONLY, 0644);
    close(fd);
    warm(dx);
    CHECK(stat(dx, &st) != 0 && errno == ENOTDIR, "ENOTDIR under a file (%d)", errno);
    char tr[600];
    snprintf(tr, sizeof tr, "%s/", d);
    CHECK(stat(tr, &st) != 0 && errno == ENOTDIR, "trailing slash on a file");
    unlink(d);
    // permissions (a user only)
    if (geteuid() != 0) {
        mkdir(d, 0755);
        fd = open(dx, O_CREAT | O_WRONLY, 0644);
        close(fd);
        warm(dx);
        chmod(d, 0600);
        CHECK(stat(dx, &st) != 0 && errno == EACCES, "search permission taken away");
        chmod(d, 0755);
        CHECK(stat(dx, &st) == 0, "search permission given back");
        chmod(dx, 0200);
        CHECK(access(dx, R_OK) != 0 && errno == EACCES, "access R after chmod");
        chmod(dx, 0644);
        CHECK(access(dx, R_OK) == 0, "access R back");
        unlink(dx);
        rmdir(d);
    }
    (void)round;
}

// Each worker renames its own files and checks at once; the readers stat the same names all
// the time (filling the cache with what may already be old).
static void worker(int id, int rounds) {
    char a[512], b[512], nm[64];
    for (int i = 0; i < rounds; i++) {
        snprintf(nm, sizeof nm, "w%d_%d_a", id, i % 7);
        P(a, nm);
        snprintf(nm, sizeof nm, "w%d_%d_b", id, i % 7);
        P(b, nm);
        struct stat st;
        int fd = open(a, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) { CHECK(0, "create %s", a); continue; }
        close(fd);
        CHECK(stat(a, &st) == 0, "worker %d: created %s not seen", id, a);
        CHECK(rename(a, b) == 0, "rename");
        CHECK(gone(a), "worker %d: %s after rename", id, a);
        CHECK(stat(b, &st) == 0, "worker %d: %s after rename", id, b);
        CHECK(unlink(b) == 0, "unlink");
        CHECK(gone(b), "worker %d: %s after unlink", id, b);
    }
}

static void reader(int nworkers, volatile int *stop) {
    char p[512], nm[64];
    struct stat st;
    unsigned x = getpid();
    while (!*stop) {
        x = x * 1103515245 + 12345;
        snprintf(nm, sizeof nm, "w%u_%u_%c", (x >> 8) % nworkers, (x >> 16) % 7, (x & 1) ? 'a' : 'b');
        P(p, nm);
        stat(p, &st);
        if (getppid() == 1) break;
    }
}

// Two processes: one changes, then tells the other through a pipe, which must see it.
static void pingpong(int rounds) {
    int p1[2], p2[2];
    pipe(p1);
    pipe(p2);
    char a[512];
    P(a, "pp");
    pid_t c = fork();
    if (c == 0) {
        char x;
        struct stat st;
        for (int i = 0; i < rounds; i++) {
            warm(a);
            if (read(p1[0], &x, 1) != 1) break;
            int exists = stat(a, &st) == 0;
            if (exists != (x == '1')) { printf("FAIL pingpong round %d: child sees %d, parent made %c\n", i, exists, x); fflush(stdout); _exit(1); }
            write(p2[1], &x, 1);
        }
        _exit(0);
    }
    char x;
    for (int i = 0; i < rounds; i++) {
        if (i % 2 == 0) { int fd = open(a, O_CREAT | O_WRONLY, 0644); close(fd); x = '1'; }
        else { unlink(a); x = '0'; }
        write(p1[1], &x, 1);
        if (read(p2[0], &x, 1) != 1) break;
    }
    close(p1[1]);
    int s;
    waitpid(c, &s, 0);
    CHECK(WIFEXITED(s) && WEXITSTATUS(s) == 0, "pingpong child");
    unlink(a);
}

int main(int argc, char **argv) {
    if (argc > 1) base = argv[1];
    int rounds = argc > 2 ? atoi(argv[2]) : 200;
    mkdir(base, 0777);
    chmod(base, 0777);
    for (int r = 0; r < 3; r++) sequential(r);
    printf("PCSTORM sequential: %d failures\n", fails);
    fflush(stdout);
    pingpong(rounds);
    printf("PCSTORM pingpong: %d failures\n", fails);
    fflush(stdout);
    // (information: a MAP_SHARED|MAP_ANONYMOUS page written by the parent after fork)
    {
        volatile int *sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        pid_t c = fork();
        if (c == 0) {
            for (int i = 0; i < 2000 && !*sh; i++) usleep(1000);
            _exit(*sh ? 0 : 1);
        }
        usleep(10000);
        *sh = 1;
        int s;
        waitpid(c, &s, 0);
        printf("PCSTORM shared page after fork: %s\n", WIFEXITED(s) && WEXITSTATUS(s) == 0 ? "shared" : "NOT SHARED");
        fflush(stdout);
    }
    int nw = 4;
    volatile int *stop = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t rd[2], wk[4];
    for (int i = 0; i < 2; i++) if ((rd[i] = fork()) == 0) { reader(nw, stop); _exit(0); }
    for (int i = 0; i < nw; i++) if ((wk[i] = fork()) == 0) { fails = 0; worker(i, rounds); _exit(fails ? 1 : 0); }
    int bad = 0, s;
    for (int i = 0; i < nw; i++) { waitpid(wk[i], &s, 0); if (!WIFEXITED(s) || WEXITSTATUS(s)) bad++; }
    *stop = 1;
    // (the readers are stopped for sure: a shared page not shared would keep them going)
    for (int i = 0; i < 2; i++) { kill(rd[i], SIGKILL); waitpid(rd[i], &s, 0); }
    fails += bad;
    printf("PCSTORM storm: %d workers failed\n", bad);
    printf(fails ? "PCSTORM FAILED %d\n" : "PCSTORM ok\n", fails);
    return fails ? 1 : 0;
}
