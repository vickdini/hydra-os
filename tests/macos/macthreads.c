/* macthreads (wave15 GN): a dynamically linked macOS program for stage 2 step 1's kernel
 * calls: pthread_create/join (bsdthread_register/create/terminate), mutexes and condition
 * variables, nanosleep (__semwait_signal), kqueue with EVFILT_USER and EVFILT_TIMER through
 * kevent, kevent64 and kevent_qos's layouts, and proc_pidinfo/proc_pidpath (proc_info).
 * Prints "macthreads: PASS" or the first failure ("FAIL: ...") and exits non-zero then. */
#include <errno.h>
#include <libproc.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* kevent_qos and its record are private in the SDK (XNU's sys/event.h, PRIVATE): */
#ifndef KEVENT_FLAG_IMMEDIATE
#define KEVENT_FLAG_IMMEDIATE 0x001
#endif
#ifndef KEVENT_FLAG_ERROR_EVENTS
#define KEVENT_FLAG_ERROR_EVENTS 0x002
#endif
struct kevent_qos_s {
	uint64_t ident;
	int16_t filter;
	uint16_t flags;
	int32_t qos;
	uint64_t udata;
	uint32_t fflags;
	uint32_t xflags;
	int64_t data;
	uint64_t ext[4];
};
extern int kevent_qos(int kq, const struct kevent_qos_s *changelist, int nchanges,
                      struct kevent_qos_s *eventlist, int nevents, void *data_out,
                      size_t *data_available, unsigned int flags);

#define NTHREADS 4
#define ROUNDS 2000

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static long counter;
static int done_threads;
static int failures;

#define CHECK(c, ...) do { if (!(c)) { printf("FAIL: " __VA_ARGS__); printf("\n"); failures++; } } while (0)

static void *worker(void *arg)
{
	long id = (long)arg;
	for (int i = 0; i < ROUNDS; i++) {
		pthread_mutex_lock(&lock);
		counter++;
		pthread_mutex_unlock(&lock);
	}
	pthread_mutex_lock(&lock);
	done_threads++;
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&lock);
	return (void *)(id * 10);
}

static void test_threads(void)
{
	pthread_t t[NTHREADS];
	for (long i = 0; i < NTHREADS; i++)
		CHECK(pthread_create(&t[i], NULL, worker, (void *)i) == 0, "pthread_create %ld", i);
	pthread_mutex_lock(&lock);
	while (done_threads < NTHREADS)
		pthread_cond_wait(&cond, &lock);
	pthread_mutex_unlock(&lock);
	for (long i = 0; i < NTHREADS; i++) {
		void *r = NULL;
		CHECK(pthread_join(t[i], &r) == 0, "pthread_join %ld", i);
		CHECK((long)r == i * 10, "thread %ld returned %ld", i, (long)r);
	}
	CHECK(counter == (long)NTHREADS * ROUNDS, "counter %ld, want %d", counter, NTHREADS * ROUNDS);
	/* pthread_self's TSD is the thread's own (%gs base) */
	CHECK(pthread_self() != NULL, "pthread_self");
	printf("threads: %d x %d increments, counter %ld\n", NTHREADS, ROUNDS, counter);
}

static uint64_t now_ns(void)
{
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (uint64_t)tv.tv_sec * 1000000000ull + (uint64_t)tv.tv_usec * 1000ull;
}

static void test_sleep(void)
{
	struct timespec ts = { 0, 50 * 1000 * 1000 };
	uint64_t a = now_ns();
	CHECK(nanosleep(&ts, NULL) == 0, "nanosleep errno %d", errno);
	uint64_t d = now_ns() - a;
	CHECK(d >= 40ull * 1000 * 1000 && d < 2000ull * 1000 * 1000, "nanosleep 50 ms took %llu ns", (unsigned long long)d);
	printf("nanosleep: 50 ms took %llu ms\n", (unsigned long long)(d / 1000000));
}

static void test_kqueue(void)
{
	int kq = kqueue();
	CHECK(kq >= 0, "kqueue errno %d", errno);
	if (kq < 0)
		return;
	/* EVFILT_USER through struct kevent */
	struct kevent ch, ev;
	EV_SET(&ch, 42, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, (void *)0x1234);
	CHECK(kevent(kq, &ch, 1, NULL, 0, NULL) == 0, "kevent add user errno %d", errno);
	EV_SET(&ch, 42, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
	CHECK(kevent(kq, &ch, 1, NULL, 0, NULL) == 0, "kevent trigger errno %d", errno);
	struct timespec zero = { 0, 0 };
	int n = kevent(kq, NULL, 0, &ev, 1, &zero);
	CHECK(n == 1 && ev.ident == 42 && ev.filter == EVFILT_USER && ev.udata == (void *)0x1234,
	      "kevent user: n=%d ident=%lu filter=%d udata=%p", n, (unsigned long)ev.ident, ev.filter, ev.udata);
	/* EVFILT_TIMER through kevent64_s (20 ms one-shot) */
	struct kevent64_s c64, e64;
	EV_SET64(&c64, 7, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, 20, 0x55, 0xA, 0xB);
	uint64_t a = now_ns();
	struct timespec two = { 2, 0 };
	n = kevent64(kq, &c64, 1, &e64, 1, 0, &two);
	uint64_t d = now_ns() - a;
	CHECK(n == 1 && e64.ident == 7 && e64.filter == EVFILT_TIMER && e64.udata == 0x55,
	      "kevent64 timer: n=%d ident=%llu filter=%d", n, (unsigned long long)e64.ident, e64.filter);
	CHECK(d >= 10ull * 1000 * 1000, "timer fired after %llu ns", (unsigned long long)d);
	/* kevent_qos_s: an unknown filter gives an EV_ERROR record */
	struct kevent_qos_s cq, eq;
	memset(&cq, 0, sizeof cq);
	cq.ident = 1;
	cq.filter = EVFILT_MACHPORT;
	cq.flags = EV_ADD;
	n = kevent_qos(kq, &cq, 1, &eq, 1, NULL, NULL, KEVENT_FLAG_ERROR_EVENTS);
	CHECK(n == 1 && (eq.flags & EV_ERROR) && eq.data != 0, "kevent_qos machport: n=%d flags=%#x data=%lld", n, eq.flags, (long long)eq.data);
	/* KEVENT_FLAG_IMMEDIATE: nothing pending, no wait */
	n = kevent_qos(kq, NULL, 0, &eq, 1, NULL, NULL, KEVENT_FLAG_IMMEDIATE);
	CHECK(n == 0, "kevent_qos immediate: n=%d", n);
	close(kq);
	printf("kqueue: user, timer (%llu ms), error records\n", (unsigned long long)(d / 1000000));
}

static void test_proc(void)
{
	struct proc_bsdinfo bi;
	int n = proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &bi, sizeof bi);
	CHECK(n == (int)sizeof bi, "proc_pidinfo TBSDINFO: %d (errno %d)", n, errno);
	if (n == (int)sizeof bi) {
		CHECK(bi.pbi_pid == (uint32_t)getpid(), "pbi_pid %u", bi.pbi_pid);
		CHECK(bi.pbi_ppid == (uint32_t)getppid(), "pbi_ppid %u", bi.pbi_ppid);
		CHECK(strcmp(bi.pbi_comm, "macthreads") == 0, "pbi_comm '%s'", bi.pbi_comm);
	}
	char path[PROC_PIDPATHINFO_MAXSIZE];
	n = proc_pidpath(getpid(), path, sizeof path);
	CHECK(n > 0 && strstr(path, "macthreads") != NULL, "proc_pidpath: %d '%s'", n, n > 0 ? path : "");
	printf("proc_info: pid %d comm %s path %s\n", getpid(), bi.pbi_comm, path);
}

int main(void)
{
	test_threads();
	test_sleep();
	test_kqueue();
	test_proc();
	if (failures) {
		printf("macthreads: %d failure(s)\n", failures);
		return 1;
	}
	printf("macthreads: PASS\n");
	return 0;
}
