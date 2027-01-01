/* w31-q: Windows synchronization objects under Wine/Proton on Hydra (Steam stage S4): what
 * ntsync (or fsync, or wineserver) has to get right, then how fast it is.
 * GPL-3.0-only, part of Hydra.
 *
 * Checks: an abandoned mutex (its owner thread exits holding it: WAIT_ABANDONED), an atomic
 * WaitForMultipleObjects(bWaitAll) on a semaphore and an event, a manual PulseEvent with two
 * waiters, an alertable wait ended by a user APC (WAIT_IO_COMPLETION), timeouts.
 * Throughput (S seconds each): an event ping-pong between two threads, a semaphore handed
 * round 8 threads, a contended mutex among 8 threads, wait-all "philosophers" (5 threads, 2
 * mutexes each), T threads each in its own event ping-pong (default 16).
 * Last line: "SYNCTEST PASS|FAIL <bits>-bit" after lines "SYNCTEST: <name> <N>/s".
 * Usage: synctest.exe [seconds] [threads]
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("SYNCTEST FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static volatile LONG stop;
static double secs = 2;

static DWORD WINAPI take_and_exit(void *p) {
    WaitForSingleObject((HANDLE)p, INFINITE);
    return 0; /* exits holding the mutex */
}

static void CALLBACK apc(ULONG_PTR p) {
    *(volatile LONG *)p = 1;
}

struct pw {
    HANDLE e;
    volatile LONG woke;
};
static DWORD WINAPI pulse_waiter(void *p) {
    struct pw *w = p;
    if (WaitForSingleObject(w->e, 3000) == WAIT_OBJECT_0)
        InterlockedIncrement(&w->woke);
    return 0;
}

static DWORD WINAPI alertable(void *p) {
    HANDLE e = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD r = WaitForSingleObjectEx(e, 5000, TRUE);
    CloseHandle(e);
    return r;
}

static void checks(void) {
    /* abandoned mutex */
    HANDLE m = CreateMutexA(NULL, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, take_and_exit, m, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    DWORD r = WaitForSingleObject(m, 1000);
    CHECK(r == WAIT_ABANDONED, "abandoned mutex: %lu", r);
    CHECK(ReleaseMutex(m), "release after abandonment");
    CloseHandle(m);
    /* wait-all takes both at once */
    HANDLE s = CreateSemaphoreA(NULL, 1, 5, NULL), e = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE two[2] = { s, e };
    r = WaitForMultipleObjects(2, two, TRUE, 50);
    CHECK(r == WAIT_TIMEOUT, "wait-all with the event unsignaled: %lu", r);
    LONG prev = -1;
    ReleaseSemaphore(s, 0 + 1, &prev);
    CHECK(prev == 1, "nothing was taken by the timed-out wait-all (count %ld)", prev);
    WaitForSingleObject(s, 0);
    SetEvent(e);
    r = WaitForMultipleObjects(2, two, TRUE, 1000);
    CHECK(r == WAIT_OBJECT_0, "wait-all: %lu", r);
    CHECK(WaitForSingleObject(s, 0) == WAIT_TIMEOUT && WaitForSingleObject(e, 0) == WAIT_TIMEOUT, "both were taken");
    CloseHandle(s);
    CloseHandle(e);
    /* manual pulse wakes both waiters, leaves the event unsignaled */
    struct pw w = { CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE th[2];
    for (int i = 0; i < 2; i++)
        th[i] = CreateThread(NULL, 0, pulse_waiter, &w, 0, NULL);
    Sleep(200);
    PulseEvent(w.e);
    WaitForMultipleObjects(2, th, TRUE, 5000);
    /* Proton's fsync (PROTON_NO_NTSYNC=1) makes PulseEvent a set and a reset, which waiters
       may miss: a known limit of esync/fsync (their READMEs), noted and not counted */
    char fs[8] = "", nn[8] = "";
    GetEnvironmentVariableA("WINEFSYNC", fs, sizeof(fs));
    GetEnvironmentVariableA("PROTON_NO_NTSYNC", nn, sizeof(nn));
    if (w.woke != 2 && fs[0] == '1' && nn[0] == '1')
        printf("SYNCTEST NOTE: manual pulse woke %ld (fsync: PulseEvent is set+reset, a known limit)\n", w.woke);
    else
        CHECK(w.woke == 2, "manual pulse woke %ld", w.woke);
    CHECK(WaitForSingleObject(w.e, 0) == WAIT_TIMEOUT, "unsignaled after the pulse");
    for (int i = 0; i < 2; i++)
        CloseHandle(th[i]);
    CloseHandle(w.e);
    /* alertable wait ended by a user APC */
    volatile LONG ran = 0;
    t = CreateThread(NULL, 0, alertable, NULL, 0, NULL);
    Sleep(100);
    QueueUserAPC(apc, t, (ULONG_PTR)&ran);
    WaitForSingleObject(t, 6000);
    DWORD code = 0;
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    CHECK(code == WAIT_IO_COMPLETION && ran, "alertable wait: %lu, apc ran %ld", code, ran);
    /* timeout */
    e = CreateEventA(NULL, FALSE, FALSE, NULL);
    /* (measured with the performance counter: GetTickCount comes from the shared user
       data page, which the wineserver updates and which may lag under load) */
    LARGE_INTEGER f, q0, q1;
    QueryPerformanceFrequency(&f);
    DWORD t0 = GetTickCount();
    QueryPerformanceCounter(&q0);
    r = WaitForSingleObject(e, 100);
    QueryPerformanceCounter(&q1);
    DWORD dt = (DWORD)((q1.QuadPart - q0.QuadPart) * 1000 / f.QuadPart);
    DWORD dtick = GetTickCount() - t0;
    CHECK(r == WAIT_TIMEOUT && dt >= 90 && dt < 1000, "timeout %lu after %lu ms (GetTickCount %lu ms)", r, dt, dtick);
    CloseHandle(e);
}

/* ---- throughput ---- */

struct pp {
    HANDLE a, b;
    volatile LONG64 n;
};
static DWORD WINAPI pong(void *p) {
    struct pp *x = p;
    while (!stop) {
        if (WaitForSingleObject(x->a, 100) == WAIT_OBJECT_0) {
            x->n++;
            SetEvent(x->b);
        }
    }
    return 0;
}
static DWORD WINAPI ping(void *p) {
    struct pp *x = p;
    while (!stop) {
        SetEvent(x->a);
        WaitForSingleObject(x->b, 100);
    }
    return 0;
}

static HANDLE ring_sem, cs_mutex, forks[5];
static volatile LONG64 ring_n, mutex_n, phil_n, shared;
static volatile LONG phil_bad;
static DWORD WINAPI ring(void *p) {
    while (!stop)
        if (WaitForSingleObject(ring_sem, 100) == WAIT_OBJECT_0) {
            InterlockedIncrement64(&ring_n);
            ReleaseSemaphore(ring_sem, 1, NULL);
        }
    return 0;
}
static DWORD WINAPI mutexer(void *p) {
    while (!stop)
        if (WaitForSingleObject(cs_mutex, 100) == WAIT_OBJECT_0) {
            shared++;
            mutex_n++;
            ReleaseMutex(cs_mutex);
        }
    return 0;
}
static volatile LONG held[5];
static DWORD WINAPI phil(void *p) {
    int i = (int)(INT_PTR)p;
    HANDLE two[2] = { forks[i], forks[(i + 1) % 5] };
    while (!stop) {
        if (WaitForMultipleObjects(2, two, TRUE, 100) != WAIT_OBJECT_0)
            continue;
        for (int k = 0; k < 2; k++)
            if (InterlockedIncrement(&held[(i + k) % 5]) != 1)
                InterlockedIncrement(&phil_bad);
        for (int k = 0; k < 2; k++)
            InterlockedDecrement(&held[(i + k) % 5]);
        InterlockedIncrement64(&phil_n);
        ReleaseMutex(two[0]);
        ReleaseMutex(two[1]);
    }
    return 0;
}

static void run(const char *name, int n, LPTHREAD_START_ROUTINE fn, void **args, volatile LONG64 *counter, int per) {
    HANDLE *t = malloc(sizeof(HANDLE) * n);
    stop = 0;
    LONG64 before = counter ? *counter : 0;
    for (int i = 0; i < n; i++)
        t[i] = CreateThread(NULL, 0, fn, args ? args[i] : (void *)(INT_PTR)i, 0, NULL);
    Sleep((DWORD)(secs * 1000));
    stop = 1;
    for (int i = 0; i < n; i++) {
        WaitForSingleObject(t[i], INFINITE);
        CloseHandle(t[i]);
    }
    free(t);
    if (counter)
        printf("SYNCTEST: %s %.0f/s\n", name, (*counter - before) / secs);
    (void)per;
}

int main(int argc, char **argv) {
    /* Proton's steam.exe starts a program on a new console: S4_OUT names a file for the
     * result lines instead (s4-test.sh) */
    const char *s4out = getenv("S4_OUT");
    if (s4out && *s4out) freopen(s4out, "a", stdout);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1)
        secs = atof(argv[1]);
    int nt = argc > 2 ? atoi(argv[2]) : 16;
    checks();
    /* one event ping-pong */
    struct pp x = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), 0 };
    void *a2[2] = { &x, &x };
    LPTHREAD_START_ROUTINE both[2] = { pong, ping };
    {
        HANDLE t[2];
        stop = 0;
        for (int i = 0; i < 2; i++)
            t[i] = CreateThread(NULL, 0, both[i], a2[i], 0, NULL);
        Sleep((DWORD)(secs * 1000));
        stop = 1;
        WaitForMultipleObjects(2, t, TRUE, INFINITE);
        printf("SYNCTEST: event-ping-pong %.0f/s\n", x.n / secs);
    }
    ring_sem = CreateSemaphoreA(NULL, 1, 1, NULL);
    run("semaphore-ring-8", 8, ring, NULL, &ring_n, 0);
    cs_mutex = CreateMutexA(NULL, FALSE, NULL);
    run("mutex-8", 8, mutexer, NULL, &mutex_n, 0);
    CHECK(shared == mutex_n, "mutex exclusion: %lld vs %lld", (long long)shared, (long long)mutex_n);
    for (int i = 0; i < 5; i++)
        forks[i] = CreateMutexA(NULL, FALSE, NULL);
    run("wait-all-philosophers-5", 5, phil, NULL, &phil_n, 0);
    CHECK(phil_bad == 0, "wait-all exclusion broken %ld times", phil_bad);
    /* nt threads in nt/2 ping-pong pairs */
    int pairs = nt / 2 > 0 ? nt / 2 : 1;
    struct pp *xs = calloc(pairs, sizeof *xs);
    HANDLE *t = malloc(sizeof(HANDLE) * pairs * 2);
    stop = 0;
    for (int i = 0; i < pairs; i++) {
        xs[i].a = CreateEventA(NULL, FALSE, FALSE, NULL);
        xs[i].b = CreateEventA(NULL, FALSE, FALSE, NULL);
        t[2 * i] = CreateThread(NULL, 0, pong, &xs[i], 0, NULL);
        t[2 * i + 1] = CreateThread(NULL, 0, ping, &xs[i], 0, NULL);
    }
    Sleep((DWORD)(secs * 1000));
    stop = 1;
    LONG64 sum = 0;
    for (int i = 0; i < pairs * 2; i++)
        WaitForSingleObject(t[i], INFINITE);
    for (int i = 0; i < pairs; i++)
        sum += xs[i].n;
    printf("SYNCTEST: %d-threads-ping-pong %.0f/s\n", pairs * 2, sum / secs);
    printf("SYNCTEST %s %d-bit\n", fails ? "FAIL" : "PASS", (int)sizeof(void *) * 8);
    return fails ? 1 : 0;
}
