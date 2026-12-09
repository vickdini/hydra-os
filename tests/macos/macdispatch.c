/*
 * Hydra OS (wave15 GO): libdispatch's global queues on workqueue threads.
 *
 * dispatch_group_async_f on the global queues of every QoS class, dispatch_group_wait,
 * dispatch_apply_f, dispatch_group_notify_f with a dispatch semaphore, and a second burst
 * after the workers parked (they are reused). Prints "MACDISPATCH PASS" when every check
 * holds. Built with tools/personality/build-mac-hello.sh (EXTRA=macdispatch).
 */
#include <dispatch/dispatch.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define ITEMS 400
#define MAXT 256

static atomic_long sum;
static atomic_int done[ITEMS + 1];
static atomic_int nthreads;
static pthread_t seen[MAXT];
static pthread_mutex_t seen_lock = PTHREAD_MUTEX_INITIALIZER;
static int failures;

static void check(int ok, const char *what, long a, long b)
{
    printf("%s %s: %ld %ld\n", ok ? "ok  " : "FAIL", what, a, b);
    if (!ok)
        failures++;
}

static void note_thread(void)
{
    pthread_t me = pthread_self();
    pthread_mutex_lock(&seen_lock);
    int n = atomic_load(&nthreads);
    for (int i = 0; i < n; i++)
        if (pthread_equal(seen[i], me)) {
            pthread_mutex_unlock(&seen_lock);
            return;
        }
    if (n < MAXT) {
        seen[n] = me;
        atomic_store(&nthreads, n + 1);
    }
    pthread_mutex_unlock(&seen_lock);
}

static void work(void *ctx)
{
    long v = (long)(intptr_t)ctx;
    note_thread();
    /* a little work so several workers are asked for */
    volatile long x = 0;
    for (int i = 0; i < 20000; i++)
        x += i;
    atomic_fetch_add(&sum, v);
    atomic_fetch_add(&done[v], 1);
}

static long apply_hits[64];

static void apply_one(void *ctx, size_t i)
{
    (void)ctx;
    note_thread();
    apply_hits[i] = (long)i * 2;
}

static void notified(void *ctx)
{
    note_thread();
    dispatch_semaphore_signal((dispatch_semaphore_t)ctx);
}

static long expected(int n)
{
    return (long)n * (n + 1) / 2;
}

int main(void)
{
    const long classes[] = {QOS_CLASS_USER_INTERACTIVE, QOS_CLASS_USER_INITIATED, QOS_CLASS_DEFAULT, QOS_CLASS_UTILITY, QOS_CLASS_BACKGROUND};
    dispatch_group_t g = dispatch_group_create();
    for (int i = 1; i <= ITEMS; i++) {
        dispatch_queue_t q = dispatch_get_global_queue(classes[i % 5], 0);
        dispatch_group_async_f(g, q, (void *)(intptr_t)i, work);
    }
    long r = dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 20LL * NSEC_PER_SEC));
    check(r == 0, "group wait", r, 0);
    check(atomic_load(&sum) == expected(ITEMS), "sum of the items", atomic_load(&sum), expected(ITEMS));
    int first = atomic_load(&nthreads);
    check(first >= 1, "worker threads used", first, 0);

    /* dispatch_apply spreads over the workers */
    dispatch_apply_f(64, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), NULL, apply_one);
    long bad = 0;
    for (int i = 0; i < 64; i++)
        if (apply_hits[i] != i * 2)
            bad++;
    check(bad == 0, "dispatch_apply", bad, 0);

    /* group notify on a global queue, waited on with a dispatch semaphore */
    dispatch_semaphore_t s = dispatch_semaphore_create(0);
    dispatch_group_notify_f(g, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), s, notified);
    r = dispatch_semaphore_wait(s, dispatch_time(DISPATCH_TIME_NOW, 10LL * NSEC_PER_SEC));
    check(r == 0, "group notify", r, 0);

    /* the workers park; a second burst reuses them */
    usleep(200 * 1000);
    int before = atomic_load(&nthreads);
    atomic_store(&sum, 0);
    for (int i = 1; i <= 100; i++)
        dispatch_group_async_f(g, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), (void *)(intptr_t)i, work);
    r = dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 20LL * NSEC_PER_SEC));
    check(r == 0, "second burst wait", r, 0);
    check(atomic_load(&sum) == expected(100), "second burst", atomic_load(&sum), expected(100));
    for (int i = 1; i <= ITEMS; i++)
        if (atomic_load(&done[i]) != (i <= 100 ? 2 : 1))
            printf("item %d ran %d times\n", i, atomic_load(&done[i]));
    int after = atomic_load(&nthreads);
    printf("threads: %d after the first burst, %d before the second, %d after\n", first, before, after);
    check(after <= 64 + 1, "thread count within the limit", after, 64);

    dispatch_release(s);
    dispatch_release(g);
    if (failures == 0)
        printf("MACDISPATCH PASS\n");
    else
        printf("MACDISPATCH FAIL (%d)\n", failures);
    return failures != 0;
}
