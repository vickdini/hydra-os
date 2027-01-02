/* w31-q: /dev/ntsync (Steam stage S4), against the rules of Linux's
 * Documentation/userspace-api/ntsync.rst (written from the documentation, not from Linux's
 * selftest).
 *
 *   ntsync_test            all checks; last line "NTSYNC PASS" or "NTSYNC FAIL (n)"
 *   ntsync_test bench [S]  S seconds (default 3): event ping-pong between two threads, a
 *                          semaphore handed round 8 threads, a futex ping-pong for comparison
 *
 * Build: gcc -O1 -w -pthread -o ntsync_test.elf ntsync_test.c (needs linux/ntsync.h).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/ntsync.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __func__, __LINE__); printf(__VA_ARGS__); printf(" (errno %d %s)\n", errno, strerror(errno)); } } while (0)

static uint64_t now_ns(clockid_t c) {
    struct timespec ts;
    clock_gettime(c, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static int dev;

static int mk_sem(int d, unsigned count, unsigned max) {
    struct ntsync_sem_args a = { .count = count, .max = max };
    return ioctl(d, NTSYNC_IOC_CREATE_SEM, &a);
}
static int mk_mutex(int d, unsigned owner, unsigned count) {
    struct ntsync_mutex_args a = { .owner = owner, .count = count };
    return ioctl(d, NTSYNC_IOC_CREATE_MUTEX, &a);
}
static int mk_event(int d, int manual, int signaled) {
    struct ntsync_event_args a = { .manual = manual, .signaled = signaled };
    return ioctl(d, NTSYNC_IOC_CREATE_EVENT, &a);
}

/* A wait: returns ioctl's result, *index set. timeout_ns relative (UINT64_MAX: none). */
static int do_wait(int d, int all, const int *fds, unsigned n, unsigned owner, int alert, uint64_t rel_ns, unsigned *index) {
    struct ntsync_wait_args a;
    memset(&a, 0, sizeof a);
    a.timeout = rel_ns == UINT64_MAX ? UINT64_MAX : now_ns(CLOCK_MONOTONIC) + rel_ns;
    a.objs = (uintptr_t)fds;
    a.count = n;
    a.owner = owner;
    a.alert = alert;
    a.index = 0xdead;
    int r = ioctl(d, all ? NTSYNC_IOC_WAIT_ALL : NTSYNC_IOC_WAIT_ANY, &a);
    if (index)
        *index = a.index;
    return r;
}

static unsigned sem_count(int s) {
    struct ntsync_sem_args a = { 0 };
    ioctl(s, NTSYNC_IOC_SEM_READ, &a);
    return a.count;
}
static int ev_state(int e) {
    struct ntsync_event_args a = { 0 };
    ioctl(e, NTSYNC_IOC_EVENT_READ, &a);
    return a.signaled;
}

static void t_device(void) {
    struct stat st;
    CHECK(stat("/dev/ntsync", &st) == 0, "stat /dev/ntsync");
    CHECK(S_ISCHR(st.st_mode) && (st.st_mode & 0777) == 0666, "mode %o", st.st_mode);
    int fd = mk_sem(dev, 0, 1);
    CHECK(fd >= 0, "create");
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC, "object descriptors are close-on-exec");
    char link[64] = { 0 };
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    readlink(p, link, sizeof link - 1);
    CHECK(strstr(link, "ntsync") != NULL, "link %s", link);
    CHECK(ioctl(fd, 0x1234, 0) < 0 && errno == ENOTTY, "unknown request");
    CHECK(ioctl(fd, NTSYNC_IOC_EVENT_SET, &(unsigned){ 0 }) < 0 && errno == EINVAL, "event op on a semaphore");
    close(fd);
}

static void t_sem(void) {
    CHECK(mk_sem(dev, 3, 2) < 0 && errno == EINVAL, "count > max");
    int s = mk_sem(dev, 1, 2);
    unsigned v = 2, idx;
    CHECK(ioctl(s, NTSYNC_IOC_SEM_RELEASE, &v) < 0 && errno == EOVERFLOW, "overflow");
    CHECK(sem_count(s) == 1, "unchanged after EOVERFLOW");
    v = 1;
    CHECK(ioctl(s, NTSYNC_IOC_SEM_RELEASE, &v) == 0 && v == 1, "release returns previous %u", v);
    CHECK(do_wait(dev, 0, &s, 1, 1, 0, 0, &idx) == 0 && idx == 0, "take 1");
    CHECK(do_wait(dev, 0, &s, 1, 1, 0, 0, &idx) == 0, "take 2");
    uint64_t t0 = now_ns(CLOCK_MONOTONIC);
    CHECK(do_wait(dev, 0, &s, 1, 1, 0, 20000000, &idx) < 0 && errno == ETIMEDOUT, "timeout");
    uint64_t dt = now_ns(CLOCK_MONOTONIC) - t0;
    CHECK(dt >= 20000000 && dt < 500000000, "timed out after %llu ns", (unsigned long long)dt);
    /* realtime clock */
    struct ntsync_wait_args a = { 0 };
    a.timeout = now_ns(CLOCK_REALTIME) + 10000000;
    a.objs = (uintptr_t)&s;
    a.count = 1;
    a.owner = 1;
    a.flags = NTSYNC_WAIT_REALTIME;
    t0 = now_ns(CLOCK_MONOTONIC);
    CHECK(ioctl(dev, NTSYNC_IOC_WAIT_ANY, &a) < 0 && errno == ETIMEDOUT, "realtime timeout");
    dt = now_ns(CLOCK_MONOTONIC) - t0;
    CHECK(dt >= 5000000 && dt < 500000000, "realtime waited %llu ns", (unsigned long long)dt);
    a.flags = 2;
    CHECK(ioctl(dev, NTSYNC_IOC_WAIT_ANY, &a) < 0 && errno == EINVAL, "unknown flag");
    a.flags = 0;
    a.pad = 1;
    CHECK(ioctl(dev, NTSYNC_IOC_WAIT_ANY, &a) < 0 && errno == EINVAL, "pad");
    a.pad = 0;
    a.owner = 0;
    CHECK(ioctl(dev, NTSYNC_IOC_WAIT_ANY, &a) < 0 && errno == EINVAL, "owner 0");
    a.owner = 1;
    a.count = NTSYNC_MAX_WAIT_COUNT + 1;
    CHECK(ioctl(dev, NTSYNC_IOC_WAIT_ANY, &a) < 0 && errno == EINVAL, "count 65");
    int bad = 0; /* stdin: not an ntsync object */
    CHECK(do_wait(dev, 0, &bad, 1, 1, 0, 0, &idx) < 0 && errno == EINVAL, "not an object");
    int other = open("/dev/ntsync", O_RDWR);
    int os = mk_sem(other, 1, 1);
    CHECK(do_wait(dev, 0, &os, 1, 1, 0, 0, &idx) < 0 && errno == EINVAL, "object of another instance");
    CHECK(do_wait(other, 0, &os, 1, 1, 0, 0, &idx) == 0, "its own instance");
    close(os);
    close(other);
    struct ntsync_sem_args r = { 0 };
    CHECK(ioctl(s, NTSYNC_IOC_SEM_READ, &r) == 0 && r.count == 0 && r.max == 2, "read %u/%u", r.count, r.max);
    close(s);
}

static void t_mutex(void) {
    CHECK(mk_mutex(dev, 0, 1) < 0 && errno == EINVAL, "owner 0 count 1");
    CHECK(mk_mutex(dev, 1, 0) < 0 && errno == EINVAL, "owner 1 count 0");
    int m = mk_mutex(dev, 0, 0);
    unsigned idx;
    CHECK(do_wait(dev, 0, &m, 1, 5, 0, 0, &idx) == 0, "acquire");
    CHECK(do_wait(dev, 0, &m, 1, 5, 0, 0, &idx) == 0, "recursive");
    CHECK(do_wait(dev, 0, &m, 1, 6, 0, 0, &idx) < 0 && errno == ETIMEDOUT, "other owner");
    struct ntsync_mutex_args a = { .owner = 6 };
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_UNLOCK, &a) < 0 && errno == EPERM, "unlock by other");
    a.owner = 0;
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_UNLOCK, &a) < 0 && errno == EINVAL, "unlock owner 0");
    a.owner = 5;
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_UNLOCK, &a) == 0 && a.count == 2, "unlock prev %u", a.count);
    struct ntsync_mutex_args rd = { 0 };
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_READ, &rd) == 0 && rd.owner == 5 && rd.count == 1, "read %u/%u", rd.owner, rd.count);
    unsigned o = 6;
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_KILL, &o) < 0 && errno == EPERM, "kill by other");
    o = 5;
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_KILL, &o) == 0, "kill");
    rd.owner = rd.count = 77;
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_READ, &rd) < 0 && errno == EOWNERDEAD && rd.owner == 0 && rd.count == 0, "read abandoned %u/%u", rd.owner, rd.count);
    int s = mk_sem(dev, 0, 1);
    int objs[2] = { s, m };
    CHECK(do_wait(dev, 0, objs, 2, 6, 0, 0, &idx) < 0 && errno == EOWNERDEAD && idx == 1, "acquire abandoned: idx %u", idx);
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_READ, &rd) == 0 && rd.owner == 6 && rd.count == 1, "now owned %u/%u", rd.owner, rd.count);
    close(s);
    close(m);
}

static void t_event(void) {
    int a = mk_event(dev, 0, 1), m = mk_event(dev, 1, 0);
    unsigned prev, idx;
    CHECK(do_wait(dev, 0, &a, 1, 1, 0, 0, &idx) == 0, "auto signaled");
    CHECK(ev_state(a) == 0, "auto reset by the wait");
    CHECK(ioctl(m, NTSYNC_IOC_EVENT_SET, &prev) == 0 && prev == 0, "set prev");
    CHECK(do_wait(dev, 0, &m, 1, 1, 0, 0, &idx) == 0 && ev_state(m) == 1, "manual stays");
    CHECK(ioctl(m, NTSYNC_IOC_EVENT_RESET, &prev) == 0 && prev == 1, "reset prev");
    CHECK(ioctl(m, NTSYNC_IOC_EVENT_PULSE, &prev) == 0 && prev == 0 && ev_state(m) == 0, "pulse with nobody");
    struct ntsync_event_args r = { 9, 9 };
    CHECK(ioctl(m, NTSYNC_IOC_EVENT_READ, &r) == 0 && r.manual == 1 && r.signaled == 0, "read");
    /* alert */
    int s = mk_sem(dev, 0, 1), al = mk_event(dev, 0, 1);
    CHECK(do_wait(dev, 0, &s, 1, 1, al, 0, &idx) == 0 && idx == 1, "alert ends wait-any: idx %u", idx);
    CHECK(ev_state(al) == 0, "auto alert consumed");
    CHECK(do_wait(dev, 0, &s, 1, 1, s, 0, &idx) < 0 && errno == EINVAL, "alert must be an event");
    close(s);
    close(al);
    close(a);
    close(m);
}

/* ---- threads ---- */

struct waitarg {
    int all, n, fds[4], alert;
    unsigned owner, idx;
    int ret, err;
    uint64_t rel;
};

static void *waiter(void *p) {
    struct waitarg *w = p;
    w->ret = do_wait(dev, w->all, w->fds, w->n, w->owner, w->alert, w->rel, &w->idx);
    w->err = errno;
    return NULL;
}

static void t_wait_all(void) {
    int s = mk_sem(dev, 0, 2), e = mk_event(dev, 1, 0), m = mk_mutex(dev, 0, 0);
    int dup2fds[2] = { s, s };
    unsigned idx;
    CHECK(do_wait(dev, 1, dup2fds, 2, 1, 0, 0, &idx) < 0 && errno == EINVAL, "duplicate");
    CHECK(do_wait(dev, 1, &e, 1, 1, e, 0, &idx) < 0 && errno == EINVAL, "object as alert");
    struct waitarg w = { .all = 1, .n = 3, .fds = { s, e, m }, .owner = 9, .rel = 5000000000ull };
    pthread_t t;
    pthread_create(&t, NULL, waiter, &w);
    usleep(50000);
    unsigned v = 1;
    ioctl(s, NTSYNC_IOC_SEM_RELEASE, &v);
    usleep(20000);
    CHECK(sem_count(s) == 1, "nothing taken while the event is unsignaled");
    /* a second thread takes the mutex and then the semaphore */
    CHECK(do_wait(dev, 0, &m, 1, 3, 0, 0, &idx) == 0, "other takes the mutex");
    ioctl(e, NTSYNC_IOC_EVENT_SET, &v);
    usleep(20000);
    CHECK(sem_count(s) == 1, "still nothing taken (mutex held)");
    CHECK(do_wait(dev, 0, &s, 1, 3, 0, 0, &idx) == 0, "other takes the semaphore");
    struct ntsync_mutex_args ma = { .owner = 3 };
    ioctl(m, NTSYNC_IOC_MUTEX_UNLOCK, &ma);
    usleep(20000);
    struct ntsync_mutex_args rd = { 0 };
    ioctl(m, NTSYNC_IOC_MUTEX_READ, &rd);
    CHECK(rd.owner == 0, "mutex not taken without the semaphore (owner %u)", rd.owner);
    v = 1;
    ioctl(s, NTSYNC_IOC_SEM_RELEASE, &v);
    pthread_join(t, NULL);
    CHECK(w.ret == 0 && w.idx == 0, "wait-all done ret %d idx %u err %d", w.ret, w.idx, w.err);
    ioctl(m, NTSYNC_IOC_MUTEX_READ, &rd);
    CHECK(sem_count(s) == 0 && rd.owner == 9 && ev_state(e) == 1, "all taken at once");
    /* alert on a wait-all */
    int al = mk_event(dev, 0, 0);
    struct waitarg w2 = { .all = 1, .n = 1, .fds = { s }, .alert = al, .owner = 9, .rel = 5000000000ull };
    pthread_create(&t, NULL, waiter, &w2);
    usleep(30000);
    ioctl(al, NTSYNC_IOC_EVENT_SET, &v);
    pthread_join(t, NULL);
    CHECK(w2.ret == 0 && w2.idx == 1, "alert: ret %d idx %u", w2.ret, w2.idx);
    close(al);
    close(s);
    close(e);
    close(m);
}

static void t_abandon_thread_exit(void) {
    int m = mk_mutex(dev, 0, 0);
    struct waitarg own = { .n = 1, .fds = { m }, .owner = 41, .rel = 0 };
    pthread_t t;
    pthread_create(&t, NULL, waiter, &own);
    pthread_join(t, NULL); /* the owner thread exits holding it */
    CHECK(own.ret == 0, "owner acquired");
    struct waitarg w = { .n = 1, .fds = { m }, .owner = 42, .rel = 5000000000ull };
    pthread_create(&t, NULL, waiter, &w);
    usleep(30000);
    unsigned o = 41; /* what wineserver does when it sees the thread die */
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_KILL, &o) == 0, "kill");
    pthread_join(t, NULL);
    CHECK(w.ret < 0 && w.err == EOWNERDEAD && w.idx == 0, "waiter gets it abandoned: ret %d err %d", w.ret, w.err);
    close(m);
}

static void t_pulse_threads(void) {
    int m = mk_event(dev, 1, 0), a = mk_event(dev, 0, 0);
    struct waitarg w[4];
    pthread_t t[4];
    for (int i = 0; i < 4; i++) {
        w[i] = (struct waitarg){ .n = 1, .fds = { i < 2 ? m : a }, .owner = 1, .rel = 300000000 };
        pthread_create(&t[i], NULL, waiter, &w[i]);
    }
    usleep(50000);
    unsigned prev;
    ioctl(m, NTSYNC_IOC_EVENT_PULSE, &prev);
    ioctl(a, NTSYNC_IOC_EVENT_PULSE, &prev);
    for (int i = 0; i < 4; i++)
        pthread_join(t[i], NULL);
    int ok_m = (w[0].ret == 0) + (w[1].ret == 0), ok_a = (w[2].ret == 0) + (w[3].ret == 0);
    CHECK(ok_m == 2, "manual pulse wakes both (%d)", ok_m);
    CHECK(ok_a == 1, "auto pulse wakes one (%d)", ok_a);
    CHECK(ev_state(m) == 0 && ev_state(a) == 0, "both unsignaled after");
    close(m);
    close(a);
}

/* dining philosophers with wait-all on two mutexes */
#define NPHIL 5
static int forks[NPHIL];
static volatile int held[NPHIL];
static int phil_bad;
static void *phil(void *p) {
    int i = (int)(intptr_t)p;
    int two[2] = { forks[i], forks[(i + 1) % NPHIL] };
    unsigned idx;
    for (int r = 0; r < 400; r++) {
        if (do_wait(dev, 1, two, 2, 100 + i, 0, UINT64_MAX, &idx) != 0) {
            __atomic_add_fetch(&phil_bad, 1, __ATOMIC_SEQ_CST);
            return NULL;
        }
        for (int k = 0; k < 2; k++)
            if (__atomic_fetch_add(&held[(i + k) % NPHIL], 1, __ATOMIC_SEQ_CST) != 0)
                __atomic_add_fetch(&phil_bad, 1, __ATOMIC_SEQ_CST);
        for (int k = 0; k < 2; k++)
            __atomic_fetch_sub(&held[(i + k) % NPHIL], 1, __ATOMIC_SEQ_CST);
        for (int k = 0; k < 2; k++) {
            struct ntsync_mutex_args a = { .owner = 100 + i };
            ioctl(two[k], NTSYNC_IOC_MUTEX_UNLOCK, &a);
        }
    }
    return NULL;
}

static void t_philosophers(void) {
    pthread_t t[NPHIL];
    for (int i = 0; i < NPHIL; i++)
        forks[i] = mk_mutex(dev, 0, 0);
    for (int i = 0; i < NPHIL; i++)
        pthread_create(&t[i], NULL, phil, (void *)(intptr_t)i);
    for (int i = 0; i < NPHIL; i++)
        pthread_join(t[i], NULL);
    CHECK(phil_bad == 0, "wait-all exclusivity violated %d times", phil_bad);
    for (int i = 0; i < NPHIL; i++) {
        struct ntsync_mutex_args rd = { 9, 9 };
        ioctl(forks[i], NTSYNC_IOC_MUTEX_READ, &rd);
        CHECK(rd.owner == 0 && rd.count == 0, "fork %d left %u/%u", i, rd.owner, rd.count);
        close(forks[i]);
    }
}

/* producers and timed consumers on a semaphore: nothing lost */
static int psem;
static volatile int pstop;
static long taken;
static void *consumer(void *p) {
    unsigned idx;
    while (!pstop)
        if (do_wait(dev, 0, &psem, 1, 1 + (int)(intptr_t)p, 0, 1000000, &idx) == 0)
            __atomic_add_fetch(&taken, 1, __ATOMIC_SEQ_CST);
    return NULL;
}
static void t_conserve(void) {
    psem = mk_sem(dev, 0, 100000);
    pthread_t t[6];
    for (int i = 0; i < 6; i++)
        pthread_create(&t[i], NULL, consumer, (void *)(intptr_t)i);
    long posted = 0;
    for (int i = 0; i < 3000; i++) {
        unsigned v = 1 + i % 3;
        if (ioctl(psem, NTSYNC_IOC_SEM_RELEASE, &v) == 0)
            posted += 1 + i % 3;
        if (i % 50 == 0)
            usleep(100);
    }
    for (int i = 0; i < 2000 && sem_count(psem); i++)
        usleep(1000);
    pstop = 1;
    for (int i = 0; i < 6; i++)
        pthread_join(t[i], NULL);
    CHECK(taken == posted && sem_count(psem) == 0, "posted %ld taken %ld left %u", posted, taken, sem_count(psem));
    close(psem);
}

/* signals: EINTR without SA_RESTART; restarted with it */
static void on_alarm(int s) { (void)s; }
static void t_signals(void) {
    int e = mk_event(dev, 0, 0);
    struct sigaction sa = { 0 };
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);
    timer_t tm;
    struct sigevent sev = { .sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM };
    timer_create(CLOCK_MONOTONIC, &sev, &tm);
    struct itimerspec its = { .it_value = { 0, 50000000 } };
    timer_settime(tm, 0, &its, NULL);
    unsigned idx;
    uint64_t t0 = now_ns(CLOCK_MONOTONIC);
    int r = do_wait(dev, 0, &e, 1, 1, 0, 3000000000ull, &idx);
    CHECK(r < 0 && errno == EINTR, "EINTR without SA_RESTART (r %d)", r);
    CHECK(now_ns(CLOCK_MONOTONIC) - t0 < 1000000000ull, "ended at the signal");
    sa.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &sa, NULL);
    timer_settime(tm, 0, &its, NULL);
    t0 = now_ns(CLOCK_MONOTONIC);
    r = do_wait(dev, 0, &e, 1, 1, 0, 300000000ull, &idx);
    uint64_t dt = now_ns(CLOCK_MONOTONIC) - t0;
    CHECK(r < 0 && errno == ETIMEDOUT && dt >= 300000000ull, "restarted to its own timeout (r %d dt %llu)", r, (unsigned long long)dt);
    timer_delete(tm);
    signal(SIGALRM, SIG_DFL);
    close(e);
}

/* descriptors shared across fork (wineserver hands them out by SCM_RIGHTS) */
static void t_fork(void) {
    int e = mk_event(dev, 0, 0);
    pid_t c = fork();
    if (c == 0) {
        unsigned idx;
        int r = do_wait(dev, 0, &e, 1, 2, 0, 5000000000ull, &idx);
        _exit(r == 0 ? 0 : 1);
    }
    usleep(50000);
    unsigned v;
    ioctl(e, NTSYNC_IOC_EVENT_SET, &v);
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child's wait ended by the parent (st %x)", st);
    CHECK(ev_state(e) == 0, "the child consumed it");
    close(e);
}

/* A process killed while it sleeps in a wait leaves it (w31-q review): a later set/unlock goes
 * to the next waiter, not to the dead one; and its descriptors go, so the instance closes
 * (the kernel log says "[ntsync] instance N (pid P) closed"). */
static void t_killed_waiter(void) {
    int d2 = open("/dev/ntsync", O_RDWR | O_CLOEXEC);
    CHECK(d2 >= 0, "second instance");
    if (d2 < 0)
        return;
    int e = mk_event(d2, 0, 0), m = mk_mutex(d2, 1, 1);
    pid_t a = fork();
    if (a == 0) {
        int two[1] = { e };
        do_wait(d2, 0, two, 1, 7, 0, 20000000000ull, NULL);
        _exit(3);
    }
    pid_t a2 = fork();
    if (a2 == 0) {
        do_wait(d2, 0, &m, 1, 7, 0, 20000000000ull, NULL);
        _exit(3);
    }
    usleep(200000);
    kill(a, SIGKILL);
    kill(a2, SIGKILL);
    int st = 0;
    waitpid(a, &st, 0);
    CHECK(WIFSIGNALED(st), "first waiter killed (st %x)", st);
    waitpid(a2, &st, 0);
    CHECK(WIFSIGNALED(st), "mutex waiter killed (st %x)", st);
    /* the event goes to a live waiter */
    pid_t b = fork();
    if (b == 0) {
        int r = do_wait(d2, 0, &e, 1, 8, 0, 5000000000ull, NULL);
        _exit(r == 0 ? 0 : 1);
    }
    usleep(100000);
    unsigned v;
    ioctl(e, NTSYNC_IOC_EVENT_SET, &v);
    waitpid(b, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "a live waiter got the event after the killed one (st %x)", st);
    /* the mutex is not handed to the dead waiter */
    struct ntsync_mutex_args ma = { .owner = 1 };
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_UNLOCK, &ma) == 0, "unlock");
    struct ntsync_mutex_args rd = { .owner = 0 };
    ioctl(m, NTSYNC_IOC_MUTEX_READ, &rd);
    CHECK(rd.owner == 0 && rd.count == 0, "mutex free after the unlock, not owned by the dead waiter (%u/%u)", rd.owner, rd.count);
    close(e);
    close(m);
    close(d2);
}

/* The same with the waiter a second thread (w31-q review 2): SIGKILL of a single-threaded
 * process wakes its sleeper through the signal; a thread that its process's exit_group (or
 * an execve's de_thread) retires gets no signal, only the retire, which must wake it to unwind. */
struct tw { int d, obj; unsigned owner; };
static void *tw_wait(void *p) {
    struct tw *w = p;
    do_wait(w->d, 0, &w->obj, 1, w->owner, 0, 20000000000ull, NULL);
    _exit(3); /* not reached: the exit/exec below ends the thread first */
    return NULL;
}
static pid_t thread_waiter(int d, int obj, unsigned owner, int exec) {
    pid_t c = fork();
    if (c == 0) {
        static struct tw w;
        w.d = d; w.obj = obj; w.owner = owner;
        pthread_t t;
        pthread_create(&t, NULL, tw_wait, &w);
        usleep(200000);
        if (exec) {
            char *av[] = { "ntsync_test", "exit0", NULL };
            execv("/proc/self/exe", av);
            _exit(4);
        }
        _exit(0);
    }
    return c;
}
static void t_retired_thread_waiter(void) {
    int d2 = open("/dev/ntsync", O_RDWR | O_CLOEXEC);
    CHECK(d2 >= 0, "third instance");
    if (d2 < 0)
        return;
    int e = mk_event(d2, 0, 0), m = mk_mutex(d2, 1, 1);
    int st = 0;
    pid_t a = thread_waiter(d2, e, 7, 0);
    waitpid(a, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "exit_group with a thread in an event wait (st %x)", st);
    a = thread_waiter(d2, m, 7, 0);
    waitpid(a, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "exit_group with a thread in a mutex wait (st %x)", st);
    a = thread_waiter(d2, e, 9, 1);
    waitpid(a, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "execve with a thread in an event wait (st %x)", st);
    pid_t b = fork();
    if (b == 0) {
        int r = do_wait(d2, 0, &e, 1, 8, 0, 5000000000ull, NULL);
        _exit(r == 0 ? 0 : 1);
    }
    usleep(100000);
    unsigned v;
    ioctl(e, NTSYNC_IOC_EVENT_SET, &v);
    waitpid(b, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "a live waiter got the event after the retired threads (st %x)", st);
    struct ntsync_mutex_args ma = { .owner = 1 };
    CHECK(ioctl(m, NTSYNC_IOC_MUTEX_UNLOCK, &ma) == 0, "unlock");
    struct ntsync_mutex_args rd = { .owner = 0 };
    ioctl(m, NTSYNC_IOC_MUTEX_READ, &rd);
    CHECK(rd.owner == 0 && rd.count == 0, "mutex free after the unlock, not owned by the retired thread (%u/%u)", rd.owner, rd.count);
    close(e);
    close(m);
    close(d2);
}

/* ---- bench ---- */

static volatile int bstop;
static int be1, be2;
static long rounds;
static void *pong(void *p) {
    (void)p;
    unsigned idx, v;
    while (!bstop) {
        if (do_wait(dev, 0, &be1, 1, 2, 0, 100000000, &idx) != 0)
            continue;
        ioctl(be2, NTSYNC_IOC_EVENT_SET, &v);
    }
    return NULL;
}
static int fx1, fx2;
static void fwait(int *f) {
    while (__atomic_exchange_n(f, 0, __ATOMIC_ACQUIRE) == 0)
        syscall(SYS_futex, f, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
}
static void fwake(int *f) {
    __atomic_store_n(f, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, f, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
}
static void *fpong(void *p) {
    (void)p;
    while (!bstop) {
        fwait(&fx1);
        fwake(&fx2);
    }
    return NULL;
}
static int rsem;
static long rtaken, rtimeouts, rerrs;
static void *ring(void *p) {
    unsigned idx, v = 1;
    while (!bstop) {
        int r = do_wait(dev, 0, &rsem, 1, 10 + (int)(intptr_t)p, 0, 100000000, &idx);
        if (r == 0) {
            __atomic_add_fetch(&rtaken, 1, __ATOMIC_RELAXED);
            v = 1; /* in: the addend, out: the previous count */
            if (ioctl(rsem, NTSYNC_IOC_SEM_RELEASE, &v) != 0)
                __atomic_add_fetch(&rerrs, 1, __ATOMIC_RELAXED);
        } else if (errno == ETIMEDOUT)
            __atomic_add_fetch(&rtimeouts, 1, __ATOMIC_RELAXED);
        else
            __atomic_add_fetch(&rerrs, 1, __ATOMIC_RELAXED);
    }
    return NULL;
}

static void ring_bench(int n, int secs) {
    pthread_t rt[16];
    bstop = 0;
    rtaken = rtimeouts = rerrs = 0;
    rsem = mk_sem(dev, 1, 1);
    for (int i = 0; i < n; i++)
        pthread_create(&rt[i], NULL, ring, (void *)(intptr_t)i);
    sleep(secs);
    bstop = 1;
    for (int i = 0; i < n; i++)
        pthread_join(rt[i], NULL);
    printf("BENCH ntsync semaphore among %d threads: %ld hand-overs/s (%ld timeouts, %ld errors, count %u)\n", n, rtaken / secs, rtimeouts, rerrs, sem_count(rsem));
    close(rsem);
}

static int bench(int secs) {
    pthread_t t;
    unsigned v, idx;
    be1 = mk_event(dev, 0, 0);
    be2 = mk_event(dev, 0, 0);
    pthread_create(&t, NULL, pong, NULL);
    uint64_t end = now_ns(CLOCK_MONOTONIC) + secs * 1000000000ull;
    while (now_ns(CLOCK_MONOTONIC) < end) {
        ioctl(be1, NTSYNC_IOC_EVENT_SET, &v);
        if (do_wait(dev, 0, &be2, 1, 1, 0, 1000000000, &idx) == 0)
            rounds++;
    }
    bstop = 1;
    ioctl(be1, NTSYNC_IOC_EVENT_SET, &v);
    pthread_join(t, NULL);
    printf("BENCH ntsync event ping-pong: %ld round trips/s\n", rounds / secs);
    ring_bench(2, secs);
    ring_bench(4, secs);
    ring_bench(8, secs);
    bstop = 0;
    long fr = 0;
    pthread_create(&t, NULL, fpong, NULL);
    end = now_ns(CLOCK_MONOTONIC) + secs * 1000000000ull;
    while (now_ns(CLOCK_MONOTONIC) < end) {
        fwake(&fx1);
        fwait(&fx2);
        fr++;
    }
    bstop = 1;
    fwake(&fx1);
    pthread_join(t, NULL);
    printf("BENCH futex ping-pong: %ld round trips/s\n", fr / secs);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    dev = open("/dev/ntsync", O_RDWR | O_CLOEXEC);
    if (dev < 0) {
        printf("FAIL open /dev/ntsync: %s\nNTSYNC FAIL (1)\n", strerror(errno));
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "exit0"))
        return 0;
    if (argc > 1 && !strcmp(argv[1], "bench"))
        return bench(argc > 2 ? atoi(argv[2]) : 3);
    t_device();
    t_sem();
    t_mutex();
    t_event();
    t_wait_all();
    t_abandon_thread_exit();
    t_pulse_threads();
    t_philosophers();
    t_conserve();
    t_signals();
    t_fork();
    t_killed_waiter();
    t_retired_thread_waiter();
    if (fails) {
        printf("NTSYNC FAIL (%d)\n", fails);
        return 1;
    }
    printf("NTSYNC PASS\n");
    return 0;
}
