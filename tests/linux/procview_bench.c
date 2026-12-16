// wave17 G17-A: the process view's cost on the two hottest questions: 1,000,000 getppid()
// (an outward ID) and 1,000,000 kill(getpid(), 0) (an inward ID), timed with
// CLOCK_MONOTONIC. Prints "VIEWBENCH getppid=<ns/call> kill0=<ns/call>".
// Build: gcc -O2 -static -o viewbench procview_bench.c
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static long long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

int main(int argc, char **argv) {
    const long n = 1000000;
    long sink = 0;
    long long t0 = now_ns();
    for (long i = 0; i < n; i++) sink += syscall(SYS_getppid);
    long long t1 = now_ns();
    pid_t me = syscall(SYS_getpid);
    int bad = 0;
    for (long i = 0; i < n; i++) bad |= syscall(SYS_kill, me, 0) != 0;
    long long t2 = now_ns();
    printf("VIEWBENCH getppid=%lld kill0=%lld total_ms=%lld bad=%d sink=%ld\n", (t1 - t0) / n, (t2 - t1) / n, (t2 - t0) / 1000000, bad, sink & 1);
    return bad;
}
