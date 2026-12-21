// plusstorm: readdir-plus (wave 23, group 23-D): directory listings fill the kernel's path
// cache with each entry's name and attributes. While workers rename, unlink, create, link,
// chmod, write and make or remove subdirectories in one directory, listers read it again and
// again (getdents64, then fstatat of every entry, as `ls -l`, `find` and file managers do).
// After each storm every name must answer as the file service says: fstatat (which the cache
// may answer) against open(O_PATH) + fstat (which it never answers), for every name of the
// final listing and for every name the workers used. Run with `linux pcache plus on` and
// `off`: "PLUSSTORM ok" and exit 0, or the differences and exit 1.
// usage: plusstorm [dir] [rounds] [seconds per round]
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NAMES 48
#define WORKERS 3
#define LISTERS 3

static int fails;
static char base[256] = "/tmp/plusstorm";

#define CHECK(cond, ...) do { if (!(cond)) { fails++; if (fails < 40) { printf("FAIL %s:%d: ", __func__, __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } } while (0)

static void name_of(int i, char *out) {
    // short names, and some long ones (past the cache's 48 bytes: never kept by name)
    if (i % 11 == 10)
        snprintf(out, 128, "long-name-%02d-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", i);
    else
        snprintf(out, 128, "n%02d", i);
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

// One worker: random changes for `secs` seconds.
static void worker(int dfd, int id, double secs) {
    srand(getpid() * 7919 + id);
    char a[128], b[128];
    char buf[300];
    memset(buf, 'w', sizeof buf);
    double end = now() + secs;
    while (now() < end) {
        name_of(rand() % NAMES, a);
        name_of(rand() % NAMES, b);
        switch (rand() % 10) {
        case 0: case 1: renameat(dfd, a, dfd, b); break;
        case 2: unlinkat(dfd, a, 0); break;
        case 3: {
            int fd = openat(dfd, a, O_CREAT | O_WRONLY, 0644);
            if (fd >= 0) close(fd);
            break;
        }
        case 4: linkat(dfd, a, dfd, b, 0); break;
        case 5: fchmodat(dfd, a, 0600 + rand() % 0100, 0); break;
        case 6: {
            int fd = openat(dfd, a, O_WRONLY | O_APPEND | O_NOFOLLOW);
            if (fd >= 0) {
                write(fd, buf, 1 + rand() % sizeof buf);
                close(fd);
            }
            break;
        }
        case 7: mkdirat(dfd, a, 0755) == 0 || unlinkat(dfd, a, AT_REMOVEDIR); break;
        case 8: symlinkat(rand() % 2 ? b : "../elsewhere", dfd, a); break;
        default: {
            int fd = openat(dfd, a, O_WRONLY | O_TRUNC | O_NOFOLLOW);
            if (fd >= 0) close(fd);
            break;
        }
        }
    }
    _exit(0);
}

// One lister: getdents64 and fstatat of every entry, as long as `secs`.
static void lister(const char *dir, double secs) {
    char buf[4096];
    double end = now() + secs;
    long lists = 0;
    while (now() < end) {
        int fd = open(dir, O_RDONLY | O_DIRECTORY);
        if (fd < 0) _exit(2);
        for (;;) {
            // (a small buffer: several requests per listing, cookies in between)
            long n = syscall(SYS_getdents64, fd, buf, 600);
            if (n <= 0) break;
            for (long off = 0; off < n;) {
                unsigned short reclen = *(unsigned short *)(buf + off + 16);
                const char *name = buf + off + 19;
                off += reclen;
                struct stat st;
                fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW);
            }
        }
        close(fd);
        lists++;
    }
    _exit(0);
}

// What the file service says of `name` in `dfd`, without the path cache: open(O_PATH) and
// fstat of the descriptor. 0 or -errno.
static int truth(int dfd, const char *name, struct stat *st) {
    int fd = openat(dfd, name, O_PATH | O_NOFOLLOW);
    if (fd < 0) return -errno;
    int r = fstat(fd, st) == 0 ? 0 : -errno;
    close(fd);
    return r;
}

// fstatat (the cache may answer) against the truth, for `name`.
static void compare(int dfd, const char *name, int round) {
    struct stat c, t;
    errno = 0;
    int rc = fstatat(dfd, name, &c, AT_SYMLINK_NOFOLLOW) == 0 ? 0 : -errno;
    int rt = truth(dfd, name, &t);
    CHECK(rc == rt, "round %d %s: fstatat %d, file service %d", round, name, rc, rt);
    if (rc || rt) return;
    CHECK(c.st_ino == t.st_ino, "round %d %s: ino %lu, file service %lu", round, name, (unsigned long)c.st_ino, (unsigned long)t.st_ino);
    CHECK(c.st_mode == t.st_mode, "round %d %s: mode %o, file service %o", round, name, c.st_mode, t.st_mode);
    CHECK(c.st_nlink == t.st_nlink, "round %d %s: nlink %lu, file service %lu", round, name, (unsigned long)c.st_nlink, (unsigned long)t.st_nlink);
    CHECK(c.st_size == t.st_size, "round %d %s: size %ld, file service %ld", round, name, (long)c.st_size, (long)t.st_size);
    CHECK(c.st_mtim.tv_sec == t.st_mtim.tv_sec && c.st_mtim.tv_nsec == t.st_mtim.tv_nsec, "round %d %s: mtime differs", round, name);
    CHECK(c.st_ctim.tv_sec == t.st_ctim.tv_sec && c.st_ctim.tv_nsec == t.st_ctim.tv_nsec, "round %d %s: ctime differs", round, name);
    if (S_ISLNK(c.st_mode)) {
        char x[256], y[256];
        ssize_t a = readlinkat(dfd, name, x, sizeof x);
        int fd = openat(dfd, name, O_PATH | O_NOFOLLOW);
        ssize_t b = fd >= 0 ? readlinkat(fd, "", y, sizeof y) : -1;
        if (fd >= 0) close(fd);
        // (only where the descriptor's own target can be read)
        if (b >= 0) CHECK(a == b && memcmp(x, y, a) == 0, "round %d %s: link target differs", round, name);
    }
}

static void clear_dir(int dfd) {
    char a[128];
    for (int i = 0; i < NAMES; i++) {
        name_of(i, a);
        if (unlinkat(dfd, a, 0) != 0) unlinkat(dfd, a, AT_REMOVEDIR);
    }
}

int main(int argc, char **argv) {
    if (argc > 1) snprintf(base, sizeof base, "%s", argv[1]);
    int rounds = argc > 2 ? atoi(argv[2]) : 20;
    double secs = argc > 3 ? atof(argv[3]) : 1.5;
    setvbuf(stdout, NULL, _IOLBF, 0);
    mkdir(base, 0755);
    int dfd = open(base, O_RDONLY | O_DIRECTORY);
    if (dfd < 0) { perror(base); return 2; }
    clear_dir(dfd);
    long checked = 0;
    for (int round = 0; round < rounds; round++) {
        pid_t pids[WORKERS + LISTERS];
        int np = 0;
        for (int w = 0; w < WORKERS; w++) {
            pid_t p = fork();
            if (p == 0) worker(dfd, w, secs);
            pids[np++] = p;
        }
        for (int l = 0; l < LISTERS; l++) {
            pid_t p = fork();
            if (p == 0) lister(base, secs + 0.05 * l);
            pids[np++] = p;
        }
        for (int i = 0; i < np; i++) waitpid(pids[i], NULL, 0);
        // Everything stopped: the cache must say what the service says, for the names of a
        // fresh listing (filled by it just now) and for every name used
        DIR *d = fdopendir(dup(dfd));
        rewinddir(d);
        struct dirent *e;
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            compare(dfd, e->d_name, round);
            checked++;
        }
        closedir(d);
        char a[128];
        for (int i = 0; i < NAMES; i++) {
            name_of(i, a);
            compare(dfd, a, round);
            checked++;
        }
        // a name the listing filled must also go when removed now (no listing in between)
        for (int i = 0; i < NAMES; i += 5) {
            name_of(i, a);
            struct stat st;
            if (fstatat(dfd, a, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                if (S_ISDIR(st.st_mode)) unlinkat(dfd, a, AT_REMOVEDIR); else unlinkat(dfd, a, 0);
                errno = 0;
                int r = fstatat(dfd, a, &st, AT_SYMLINK_NOFOLLOW);
                CHECK(r != 0 && errno == ENOENT || (S_ISDIR(st.st_mode)), "round %d %s: still there after its removal", round, a);
            }
        }
    }
    clear_dir(dfd);
    if (fails) {
        printf("PLUSSTORM FAILED: %d differences (%ld names checked)\n", fails, checked);
        return 1;
    }
    printf("PLUSSTORM ok: %d rounds, %ld names checked\n", rounds, checked);
    return 0;
}
