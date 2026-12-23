/* w26-p review 1: timers on the wall clock and CLOCK_BOOTTIME across a sleep (S3).
 * Usage: w26p-clock SECONDS. Arms, all for the wall time T = now + SECONDS:
 *   nanosleep  clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, T)
 *   ptimer     timer_create(CLOCK_REALTIME) + timer_settime(TIMER_ABSTIME, T)
 *   timerfd    timerfd(CLOCK_REALTIME) + TFD_TIMER_ABSTIME T
 *   boottime   timerfd(CLOCK_BOOTTIME), relative SECONDS (counts the time asleep)
 *   monotonic  timerfd(CLOCK_MONOTONIC), relative SECONDS (does not: fires later by the
 *              time asleep; for comparison)
 *   cancel     timerfd(CLOCK_REALTIME) far ahead with TFD_TIMER_CANCEL_ON_SET: the wake
 *              sets the clock, the read gets ECANCELED
 * and prints one line per timer: W26PCLK NAME wall=S.mmm late_ms=N (N: after T), plus the
 * CLOCK_BOOTTIME - CLOCK_MONOTONIC difference at the start and the end.
 * Built static (tests/sleep/vm-sleep.sh clock). */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

static struct timespec T;
static long secs;

static double wall(void) {
    struct timespec n;
    clock_gettime(CLOCK_REALTIME, &n);
    return n.tv_sec + n.tv_nsec / 1e9;
}

static void report(const char *name, const char *extra) {
    double w = wall(), t = T.tv_sec + T.tv_nsec / 1e9;
    printf("W26PCLK %s wall=%.3f late_ms=%ld%s%s\n", name, w, (long)((w - t) * 1000), extra ? " " : "", extra ? extra : "");
    fflush(stdout);
}

static void *nanosleeper(void *a) {
    (void)a;
    int r;
    while ((r = clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &T, NULL)) == EINTR)
        ;
    report("nanosleep", r ? strerror(r) : NULL);
    return NULL;
}

static void *ptimer(void *a) {
    (void)a;
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGRTMIN);
    struct sigevent ev = {0};
    ev.sigev_notify = SIGEV_THREAD_ID;
    ev.sigev_signo = SIGRTMIN;
    ev._sigev_un._tid = gettid();
    timer_t id;
    if (timer_create(CLOCK_REALTIME, &ev, &id)) {
        report("ptimer", strerror(errno));
        return NULL;
    }
    struct itimerspec it = {.it_value = T};
    timer_settime(id, TIMER_ABSTIME, &it, NULL);
    int sig;
    sigwait(&s, &sig);
    report("ptimer", NULL);
    return NULL;
}

struct tfd {
    const char *name;
    int clock, flags;
    struct timespec value;
};

static void *tfd(void *a) {
    struct tfd *t = a;
    int fd = timerfd_create(t->clock, 0);
    struct itimerspec it = {.it_value = t->value};
    if (fd < 0 || timerfd_settime(fd, t->flags, &it, NULL)) {
        report(t->name, strerror(errno));
        return NULL;
    }
    uint64_t n;
    ssize_t r = read(fd, &n, sizeof n);
    report(t->name, r < 0 ? strerror(errno) : NULL);
    return NULL;
}

static long long boot_minus_mono(void) {
    struct timespec b, m;
    clock_gettime(CLOCK_BOOTTIME, &b);
    clock_gettime(CLOCK_MONOTONIC, &m);
    return (b.tv_sec - m.tv_sec) * 1000LL + (b.tv_nsec - m.tv_nsec) / 1000000;
}

int main(int argc, char **argv) {
    secs = argc > 1 ? atol(argv[1]) : 45;
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &s, NULL);
    clock_gettime(CLOCK_REALTIME, &T);
    T.tv_sec += secs;
    printf("W26PCLK armed T=%ld.%03ld boottime-monotonic=%lld ms\n", (long)T.tv_sec, T.tv_nsec / 1000000, boot_minus_mono());
    fflush(stdout);
    static struct tfd tf[4];
    tf[0] = (struct tfd){"timerfd", CLOCK_REALTIME, TFD_TIMER_ABSTIME, T};
    tf[1] = (struct tfd){"boottime", CLOCK_BOOTTIME, 0, {secs, 0}};
    tf[2] = (struct tfd){"monotonic", CLOCK_MONOTONIC, 0, {secs, 0}};
    tf[3] = (struct tfd){"cancel", CLOCK_REALTIME, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, {T.tv_sec + 100000, 0}};
    pthread_t th[6];
    pthread_create(&th[0], NULL, nanosleeper, NULL);
    pthread_create(&th[1], NULL, ptimer, NULL);
    for (int i = 0; i < 4; i++)
        pthread_create(&th[2 + i], NULL, tfd, &tf[i]);
    for (int i = 0; i < 5; i++)
        pthread_join(th[i], NULL);
    /* the cancel watch: ECANCELED once the clock was set (a wake), else given up */
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += argc > 2 ? atol(argv[2]) : 20;
    if (pthread_timedjoin_np(th[5], NULL, &until))
        report("cancel", "not-canceled");
    printf("W26PCLK done boottime-monotonic=%lld ms\n", boot_minus_mono());
    fflush(stdout);
    return 0;
}
