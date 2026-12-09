/*
 * Hydra OS (wave15 GO): signals in a threaded macOS program.
 *
 * Two worker threads spin in an assembly loop holding known values in r12 and r13. The
 * main thread blocks SIGALRM and SIGINT; worker A leaves only SIGALRM (and SIGUSR1)
 * unblocked, worker B only SIGINT. A process-directed SIGALRM (setitimer) must run its
 * handler on A, a process-directed SIGINT (kill(getpid())) on B, a thread-directed SIGUSR1
 * (pthread_kill) on A. Each handler checks the interrupted registers in its ucontext (rip
 * in the loop, r12/r13 the known values); after sigreturn the loop still has them.
 * Prints "MACSIGNALS PASS". Built with tools/personality/build-mac-hello.sh.
 */
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <sys/ucontext.h>
#include <unistd.h>

#define MAGIC12 0x1122334455667788ULL
#define MAGIC13 0x0badc0dedeadbeefULL

extern char spin_start[], spin_end[];

struct rec {
    volatile int hit;
    pthread_t thread;
    uint64_t rip, r12, r13;
};

static struct rec recs[32];
static volatile int stop;
static int failures;

struct spin_result {
    uint64_t r12, r13;
};

static void check(int ok, const char *what, uint64_t a, uint64_t b)
{
    printf("%s %s: %#llx %#llx\n", ok ? "ok  " : "FAIL", what, (unsigned long long)a, (unsigned long long)b);
    if (!ok)
        failures++;
}

static void handler(int sig, siginfo_t *si, void *ctx)
{
    ucontext_t *uc = ctx;
    struct rec *r = &recs[sig & 31];
    (void)si;
    r->thread = pthread_self();
    r->rip = uc->uc_mcontext->__ss.__rip;
    r->r12 = uc->uc_mcontext->__ss.__r12;
    r->r13 = uc->uc_mcontext->__ss.__r13;
    r->hit++;
}

__attribute__((noinline)) static struct spin_result spin(volatile int *flag)
{
    struct spin_result res;
    __asm__ volatile(
        "movabsq $0x1122334455667788, %%r12\n\t"
        "movabsq $0x0badc0dedeadbeef, %%r13\n\t"
        ".globl _spin_start\n"
        "_spin_start:\n\t"
        "1: pause\n\t"
        "cmpl $0, (%2)\n\t"
        "je 1b\n"
        ".globl _spin_end\n"
        "_spin_end:\n\t"
        "movq %%r12, %0\n\t"
        "movq %%r13, %1\n\t"
        : "=r"(res.r12), "=r"(res.r13)
        : "r"(flag)
        : "r12", "r13", "memory", "cc");
    return res;
}

struct worker {
    pthread_t t;
    int unblock[2];
    struct spin_result res;
    volatile int ready;
};

static void *work(void *arg)
{
    struct worker *w = arg;
    sigset_t s;
    sigfillset(&s);
    pthread_sigmask(SIG_BLOCK, &s, NULL);
    sigemptyset(&s);
    for (int i = 0; i < 2; i++)
        if (w->unblock[i])
            sigaddset(&s, w->unblock[i]);
    pthread_sigmask(SIG_UNBLOCK, &s, NULL);
    w->ready = 1;
    w->res = spin(&stop);
    return NULL;
}

static int wait_hit(int sig)
{
    for (int i = 0; i < 300 && !recs[sig].hit; i++)
        usleep(10 * 1000);
    return recs[sig].hit;
}

static void check_rec(int sig, const char *name, pthread_t want)
{
    char what[96];
    struct rec *r = &recs[sig];
    snprintf(what, sizeof what, "%s delivered", name);
    check(wait_hit(sig) == 1, what, r->hit, 1);
    snprintf(what, sizeof what, "%s on the right thread", name);
    check(pthread_equal(r->thread, want), what, (uint64_t)(uintptr_t)r->thread, (uint64_t)(uintptr_t)want);
    snprintf(what, sizeof what, "%s rip in the loop", name);
    check(r->rip >= (uint64_t)(uintptr_t)spin_start && r->rip <= (uint64_t)(uintptr_t)spin_end, what, r->rip, (uint64_t)(uintptr_t)spin_start);
    snprintf(what, sizeof what, "%s r12 r13", name);
    check(r->r12 == MAGIC12 && r->r13 == MAGIC13, what, r->r12, r->r13);
}

int main(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);

    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    sigaddset(&s, SIGINT);
    sigaddset(&s, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &s, NULL);

    static struct worker a = {.unblock = {SIGALRM, SIGUSR1}}, b = {.unblock = {SIGINT, 0}};
    pthread_create(&a.t, NULL, work, &a);
    pthread_create(&b.t, NULL, work, &b);
    while (!a.ready || !b.ready)
        usleep(1000);
    usleep(20 * 1000);

    struct itimerval it = {{0, 0}, {0, 50 * 1000}};
    setitimer(ITIMER_REAL, &it, NULL);
    check_rec(SIGALRM, "SIGALRM (process)", a.t);

    kill(getpid(), SIGINT);
    check_rec(SIGINT, "SIGINT (process)", b.t);

    pthread_kill(a.t, SIGUSR1);
    check_rec(SIGUSR1, "SIGUSR1 (thread)", a.t);

    stop = 1;
    pthread_join(a.t, NULL);
    pthread_join(b.t, NULL);
    check(a.res.r12 == MAGIC12 && a.res.r13 == MAGIC13, "A's registers after sigreturn", a.res.r12, a.res.r13);
    check(b.res.r12 == MAGIC12 && b.res.r13 == MAGIC13, "B's registers after sigreturn", b.res.r12, b.res.r13);

    if (failures == 0)
        printf("MACSIGNALS PASS\n");
    else
        printf("MACSIGNALS FAIL (%d)\n", failures);
    return failures != 0;
}
