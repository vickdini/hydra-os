// statbench: warm cost of the path calls (wave 22, group 22-C, the path/attribute cache).
// Prints microseconds per call (median of 5 rounds) for the stat family, open+close,
// access, readlink, inotify_add_watch, and the forwarding baselines (getppid: the kernel
// alone; LX_NULL_NR: a round trip to linux-server; LX_VFS_WALK_NR: vfs-server's bare walk).
// usage: statbench [iterations] [threads]
// With threads > 1 every thread runs the stat loop at once (SMP scaling of the path).
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define LX_NULL_NR 0x6710
#define LX_VFS_WALK_NR 0x6714

static int N = 2000;

static double now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static int cmpd(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

#define BENCH(name, body) do { \
    double r[5]; \
    for (int k = 0; k < 5; k++) { \
        double t0 = now_us(); \
        for (int i = 0; i < N; i++) { body; } \
        r[k] = (now_us() - t0) / N; \
    } \
    qsort(r, 5, sizeof r[0], cmpd); \
    printf("SB %-34s %8.2f us/op (min %.2f max %.2f)\n", name, r[2], r[0], r[4]); \
    fflush(stdout); \
} while (0)

static const char *deep = "/usr/share/locale/de/LC_MESSAGES";
static volatile int go;

static void *stat_thread(void *arg) {
    double *out = arg;
    struct stat st;
    while (!go) ;
    double t0 = now_us();
    for (int i = 0; i < N; i++) stat(deep, &st);
    *out = (now_us() - t0) / N;
    return NULL;
}

// statbench tree DIR [watch]: what `inotifywait -r` does (readdir every directory, lstat every
// entry, a watch on every directory), with the time per kind of call
static double t_open, t_dents, t_stat, t_watch, t_max_stat;
static long n_open, n_dents, n_stat, n_watch, n_slow;
static int tree_in = -1;

static void tree(const char *dir, int depth) {
    char p[4096];
    double t0 = now_us();
    int fd = open(dir, O_RDONLY | O_DIRECTORY);
    t_open += now_us() - t0; n_open++;
    if (fd < 0) return;
    if (tree_in >= 0) {
        t0 = now_us();
        inotify_add_watch(tree_in, dir, IN_MODIFY | IN_CREATE | IN_DELETE | IN_MOVE);
        t_watch += now_us() - t0; n_watch++;
    }
    char buf[32768];
    char (*subs)[256] = NULL;
    int nsub = 0, capsub = 0;
    for (;;) {
        t0 = now_us();
        long n = syscall(SYS_getdents64, fd, buf, sizeof buf);
        t_dents += now_us() - t0; n_dents++;
        if (n <= 0) break;
        for (long off = 0; off < n;) {
            unsigned short reclen = *(unsigned short *)(buf + off + 16);
            const char *name = buf + off + 19;
            off += reclen;
            if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
            snprintf(p, sizeof p, "%s/%s", dir, name);
            struct stat st;
            t0 = now_us();
            int r = lstat(p, &st);
            double d = now_us() - t0;
            t_stat += d; n_stat++;
            if (d > t_max_stat) t_max_stat = d;
            if (d > 1000) n_slow++;
            if (r == 0 && S_ISDIR(st.st_mode)) {
                if (nsub == capsub) { capsub = capsub ? capsub * 2 : 16; subs = realloc(subs, capsub * 256); }
                snprintf(subs[nsub++], 256, "%s", name);
            }
        }
    }
    close(fd);
    for (int i = 0; i < nsub; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, subs[i]);
        tree(p, depth + 1);
    }
    free(subs);
}

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[1], "tree")) {
        if (argc > 3) tree_in = inotify_init1(0);
        double t0 = now_us();
        tree(argv[2], 0);
        printf("SB tree %s%s: %.3f s; open %ld %.0f ms; getdents %ld %.0f ms; lstat %ld %.0f ms (max %.1f ms, %ld over 1 ms); watch %ld %.0f ms\n",
               argv[2], tree_in >= 0 ? " +watch" : "", (now_us() - t0) / 1e6, n_open, t_open / 1e3, n_dents, t_dents / 1e3,
               n_stat, t_stat / 1e3, t_max_stat / 1e3, n_slow, n_watch, t_watch / 1e3);
        return 0;
    }
    // statbench sh 'cmd' 'cmd'...: the wall time of each shell command (find, inotifywait -r,
    // git status...), its output thrown away unless it is the last line
    if (argc > 1 && !strcmp(argv[1], "sh")) {
        for (int i = 2; i < argc; i++) {
            double t0 = now_us();
            int rc = system(argv[i]);
            printf("SB sh %.3f s rc=%d: %s\n", (now_us() - t0) / 1e6, rc, argv[i]);
            fflush(stdout);
        }
        return 0;
    }
    // statbench paths P...: stat of each path (where the path cache answers and where not)
    if (argc > 2 && !strcmp(argv[1], "paths")) {
        struct stat st;
        for (int j = 2; j < argc; j++) {
            char name[64];
            const char *path = argv[j];
            snprintf(name, sizeof name, "stat %.56s", path);
            BENCH(name, stat(path, &st));
        }
        return 0;
    }
    // statbench miss N: the cost of a first lookup (a path-cache miss and its fill): N new
    // files three directories down, each lstat-ed once, then again (hits)
    if (argc > 2 && !strcmp(argv[1], "miss")) {
        int n = atoi(argv[2]);
        char d[128], p[256];
        snprintf(d, sizeof d, "/tmp/sbm%d", (int)getpid());
        mkdir(d, 0755);
        strcat(d, "/a"); mkdir(d, 0755);
        strcat(d, "/b"); mkdir(d, 0755);
        for (int i = 0; i < n; i++) {
            snprintf(p, sizeof p, "%s/file%05d", d, i);
            close(open(p, O_WRONLY | O_CREAT, 0644));
        }
        struct stat st;
        for (int pass = 0; pass < 2; pass++) {
            double t0 = now_us();
            for (int i = 0; i < n; i++) {
                snprintf(p, sizeof p, "%s/file%05d", d, i);
                lstat(p, &st);
            }
            printf("SB miss %s: %.2f us/op over %d new files\n", pass ? "again (hits)" : "first", (now_us() - t0) / n, n);
        }
        fflush(stdout);
        return 0;
    }
    if (argc > 1) N = atoi(argv[1]);
    int threads = argc > 2 ? atoi(argv[2]) : 1;
    struct stat st;
    struct statx sx;
    char buf[256];
    char outw[256];

    if (threads > 1) {
        pthread_t t[64];
        double d[64];
        for (int i = 0; i < threads && i < 64; i++) pthread_create(&t[i], NULL, stat_thread, &d[i]);
        go = 1;
        double sum = 0;
        for (int i = 0; i < threads && i < 64; i++) { pthread_join(t[i], NULL); sum += d[i]; }
        printf("SB stat deep x%d threads: %.2f us/op per thread\n", threads, sum / threads);
        return 0;
    }

    mkdir("/tmp/sbdir", 0755);
    int fd0 = open("/tmp/sbdir/f", O_RDWR | O_CREAT, 0644);
    close(fd0);
    symlink("/tmp/sbdir/f", "/tmp/sbdir/l");

    BENCH("getppid", syscall(SYS_getppid));
    BENCH("lx null (linux-server)", syscall(LX_NULL_NR, 0, 0, 0));
    BENCH("vfs walk /usr (bare)", syscall(LX_VFS_WALK_NR, -100, "/usr", 0, outw));
    BENCH("vfs walk deep (bare)", syscall(LX_VFS_WALK_NR, -100, deep, 0, outw));
    BENCH("stat /", stat("/", &st));
    BENCH("stat /usr", stat("/usr", &st));
    BENCH("stat deep (5)", stat(deep, &st));
    BENCH("lstat deep", lstat(deep, &st));
    BENCH("statx deep", statx(AT_FDCWD, deep, 0, STATX_BASIC_STATS, &sx));
    BENCH("stat missing", stat("/usr/share/nonexistent", &st));
    BENCH("stat /tmp/sbdir/l (link)", stat("/tmp/sbdir/l", &st));
    chdir("/usr/share");
    BENCH("stat rel locale/de", stat("locale/de", &st));
    int dfd = open("/usr/share/locale", O_RDONLY | O_DIRECTORY);
    BENCH("fstatat dirfd de/LC_MESSAGES", fstatat(dfd, "de/LC_MESSAGES", &st, 0));
    BENCH("fstat (handle)", fstat(dfd, &st));
    BENCH("fstatat AT_EMPTY_PATH", fstatat(dfd, "", &st, AT_EMPTY_PATH));
    BENCH("access deep R_OK", access(deep, R_OK));
    BENCH("readlink", readlink("/tmp/sbdir/l", buf, sizeof buf));
    BENCH("open+close file", { int f = open("/tmp/sbdir/f", O_RDONLY); close(f); });
    BENCH("open+close /etc/passwd", { int f = open("/etc/passwd", O_RDONLY); close(f); });
    BENCH("open+close dir", { int f = open(deep, O_RDONLY | O_DIRECTORY); close(f); });
    BENCH("open+close O_PATH", { int f = open(deep, O_PATH); close(f); });
    BENCH("open missing", open("/usr/share/nonexistent", O_RDONLY));
    int in = inotify_init1(0);
    BENCH("inotify_add_watch same", inotify_add_watch(in, deep, IN_MODIFY | IN_CREATE));
    close(in);
    return 0;
}
