// w30-n: page-fault counts (proc(5) /proc/PID/stat fields 10-13 minflt, cminflt, majflt,
// cmajflt; getrusage(2) ru_minflt, ru_majflt). Before w30-n Hydra reported 0 for all of
// them. A program that touches N new anonymous pages must see at least N minor faults (in
// its stat line, its thread's /proc/self/task/TID/stat, getrusage RUSAGE_SELF and
// RUSAGE_THREAD); after a child that touched N pages was waited for, the parent's cminflt
// and RUSAGE_CHILDREN's ru_minflt must have grown by at least N. Major faults: a file
// mapping read with the page cache emptied (posix_fadvise DONTNEED) is reported, not required.
// Build: gcc -O1 -w -pthread -o faultcount.elf faultcount_test.c
// Prints "FAULTCOUNT PASS: 0 failure(s)" or FAIL lines.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define N 256
static int fails;

#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } else { printf("ok: " __VA_ARGS__); printf("\n"); } } while (0)

// fields 10..13 of a stat line (after the ")" of the command name)
static int stat_faults(const char *path, unsigned long long f[4]) {
    char buf[4096];
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    char *p = strrchr(buf, ')');
    if (!p)
        return -1;
    // after ")": state(3) ppid(4) pgrp(5) session(6) tty(7) tpgid(8) flags(9) minflt(10) cminflt(11) majflt(12) cmajflt(13)
    char st;
    int ppid, pgrp, sess, tty, tpgid;
    unsigned flags;
    if (sscanf(p + 2, "%c %d %d %d %d %d %u %llu %llu %llu %llu", &st, &ppid, &pgrp, &sess, &tty, &tpgid, &flags, &f[0], &f[1], &f[2], &f[3]) != 11)
        return -1;
    return 0;
}

static void touch(size_t pages) {
    char *m = mmap(0, pages * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) {
        perror("mmap");
        exit(2);
    }
    for (size_t i = 0; i < pages; i++)
        m[i * 4096] = 1;
}

static unsigned long long thread_min_before, thread_min_after;
static void *thr(void *a) {
    char path[64];
    unsigned long long f[4];
    snprintf(path, sizeof path, "/proc/self/task/%ld/stat", (long)syscall(SYS_gettid));
    stat_faults(path, f);
    thread_min_before = f[0];
    struct rusage ru;
    getrusage(RUSAGE_THREAD, &ru);
    long t0 = ru.ru_minflt;
    touch(N);
    stat_faults(path, f);
    thread_min_after = f[0];
    getrusage(RUSAGE_THREAD, &ru);
    CHECK(ru.ru_minflt - t0 >= N, "RUSAGE_THREAD ru_minflt grew by %ld (>= %d)", ru.ru_minflt - t0, N);
    return 0;
}

int main(void) {
    unsigned long long a[4], b[4];
    struct rusage r0, r1;
    CHECK(stat_faults("/proc/self/stat", a) == 0, "/proc/self/stat parsed");
    getrusage(RUSAGE_SELF, &r0);
    touch(N);
    stat_faults("/proc/self/stat", b);
    getrusage(RUSAGE_SELF, &r1);
    printf("minflt %llu -> %llu, majflt %llu -> %llu; ru_minflt %ld -> %ld\n", a[0], b[0], a[2], b[2], r0.ru_minflt, r1.ru_minflt);
    CHECK(a[0] > 0, "minflt is not 0 at the start (%llu: the program's own start faulted)", a[0]);
    CHECK(b[0] - a[0] >= N, "minflt grew by %llu after touching %d new pages", b[0] - a[0], N);
    CHECK(b[0] - a[0] < 4 * N + 200, "minflt grew by no absurd amount (%llu)", b[0] - a[0]);
    CHECK(r1.ru_minflt - r0.ru_minflt >= N, "RUSAGE_SELF ru_minflt grew by %ld", r1.ru_minflt - r0.ru_minflt);

    // a thread's own counts
    pthread_t t;
    pthread_create(&t, 0, thr, 0);
    pthread_join(t, 0);
    CHECK(thread_min_after - thread_min_before >= N, "/proc/self/task/TID/stat minflt grew by %llu", thread_min_after - thread_min_before);
    // the process keeps the exited thread's faults
    unsigned long long c[4];
    stat_faults("/proc/self/stat", c);
    CHECK(c[0] - b[0] >= N, "the process's minflt keeps its exited thread's (%llu more)", c[0] - b[0]);

    // a waited-for child's faults
    struct rusage rc0, rc1;
    getrusage(RUSAGE_CHILDREN, &rc0);
    pid_t p = fork();
    if (p == 0) {
        touch(2 * N);
        _exit(0);
    }
    int stv;
    waitpid(p, &stv, 0);
    unsigned long long d[4];
    stat_faults("/proc/self/stat", d);
    getrusage(RUSAGE_CHILDREN, &rc1);
    printf("cminflt %llu -> %llu; RUSAGE_CHILDREN ru_minflt %ld -> %ld\n", c[1], d[1], rc0.ru_minflt, rc1.ru_minflt);
    CHECK(d[1] - c[1] >= 2 * N, "cminflt grew by %llu after the child touched %d pages", d[1] - c[1], 2 * N);
    CHECK(rc1.ru_minflt - rc0.ru_minflt >= 2 * N, "RUSAGE_CHILDREN ru_minflt grew by %ld", rc1.ru_minflt - rc0.ru_minflt);

    // major faults (informational: whether the page cache gives the pages back is the system's)
    char name[] = "/tmp/faultcountXXXXXX";
    int fd = mkstemp(name);
    if (fd >= 0) {
        static char blk[65536];
        memset(blk, 7, sizeof blk);
        for (int i = 0; i < 32; i++)
            write(fd, blk, sizeof blk);
        fsync(fd);
        posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
        unsigned long long e[4], g[4];
        stat_faults("/proc/self/stat", e);
        volatile char *m = mmap(0, 32 * 65536, PROT_READ, MAP_PRIVATE, fd, 0);
        if (m != MAP_FAILED) {
            unsigned s = 0;
            for (int i = 0; i < 32 * 16; i++)
                s += m[i * 4096];
        }
        stat_faults("/proc/self/stat", g);
        printf("info: file mapping of 512 pages: minflt +%llu, majflt +%llu\n", g[0] - e[0], g[2] - e[2]);
        close(fd);
        unlink(name);
    }
    printf("FAULTCOUNT %s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
