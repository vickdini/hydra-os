// w30-k: a signal sent to a multithreaded process whose threads all block in system calls
// must act at once, as on Linux. (wave 29: a wireguard-go, a Go program with many threads,
// was still running 3 s after its SIGTERM.)
//
// The process under test has 9 threads besides the main one, each blocked in another call:
// read (empty pipe), futex (FUTEX_WAIT), nanosleep, poll (no descriptors), epoll_wait, recv
// (socketpair), accept (listening Unix socket), sigtimedwait (of SIGUSR2 only), read of a
// TUN device (as root, as wireguard-go's reader; else of a second pipe); the main
// thread waits in pthread_join. Cases (the parent measures from its kill to the reap):
//   term-dfl      SIGTERM at its default action: killed within 1 s
//   kill          SIGKILL: killed within 1 s
//   hand-T        SIGTERM has a handler (it calls _exit(7)) and is blocked in every thread
//                 but one, T (each of the nine calls in turn, as Go leaves signals to some
//                 threads): the process exits 7 within 1 s
//   hand-any      the handler, SIGTERM unblocked everywhere: exit 7 within 1 s
//   go-like       as the Go runtime: SA_ONSTACK|SA_RESTART|SA_SIGINFO handler on an
//                 alternate stack in every thread, which writes a byte into a pipe; a thread
//                 blocked in read of that pipe then calls exit_group(7): within 1 s
// Each case runs ROUNDS times (default 3). Last line: "SIGTHREADS PASS" or "SIGTHREADS FAIL n".
// usage: sigthreads [ROUNDS]   (as root for the TUN case: "tun: yes" in the first line)
// Build: gcc -O1 -w -pthread -o sigthreads sigthreads_test.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NCALLS 9
static const char *call_name[NCALLS] = {"read", "futex", "nanosleep", "poll", "epoll_wait", "recv", "accept", "sigtimedwait", "tun-read"};
static int tunfd = -1; // (root: a TUN device, as wireguard-go reads it; else a second pipe)
static int pfd2[2];

static int fails;
static int pfd[2], sp[2], lsock, ep, gopipe[2];
static int fword;
static int unblocked = -1; // the one thread that has SIGTERM unblocked (-1: all or none)
static int mode;           // 0 default action, 1 handler, 2 go-like
static pthread_barrier_t bar;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void msleep(int ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) < 0 && errno == EINTR) {
    }
}

static void on_term(int s) {
    (void)s;
    _exit(7);
}

static void on_term_go(int s, siginfo_t *si, void *uc) {
    (void)s, (void)si, (void)uc;
    char c = 1;
    write(gopipe[1], &c, 1);
}

static void *go_waiter(void *a) {
    (void)a;
    char c;
    while (read(gopipe[0], &c, 1) < 0 && errno == EINTR) {
    }
    syscall(SYS_exit_group, 7);
    return 0;
}

static void *blocker(void *a) {
    int k = (int)(long)a;
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGTERM);
    if (mode == 2) {
        static char stacks[NCALLS + 1][65536];
        stack_t st = {.ss_sp = stacks[k], .ss_size = sizeof stacks[k], .ss_flags = 0};
        sigaltstack(&st, 0);
    }
    pthread_sigmask(unblocked >= 0 && unblocked != k ? SIG_BLOCK : SIG_UNBLOCK, &s, 0);
    pthread_barrier_wait(&bar);
    char b[8];
    for (;;) {
        switch (k) {
        case 0:
            read(pfd[0], b, 1);
            break;
        case 1:
            syscall(SYS_futex, &fword, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
            break;
        case 2: {
            struct timespec t = {100, 0};
            nanosleep(&t, 0);
            break;
        }
        case 3:
            poll(0, 0, -1);
            break;
        case 4: {
            struct epoll_event e;
            epoll_wait(ep, &e, 1, -1);
            break;
        }
        case 5:
            recv(sp[0], b, 1, 0);
            break;
        case 6:
            accept(lsock, 0, 0);
            break;
        case 8:
            read(tunfd >= 0 ? tunfd : pfd2[0], b, sizeof b);
            break;
        case 7: {
            sigset_t w;
            sigemptyset(&w);
            sigaddset(&w, SIGUSR2);
            pthread_sigmask(SIG_BLOCK, &w, 0);
            sigwaitinfo(&w, 0);
            break;
        }
        }
    }
    return 0;
}

// The process under test; never returns
static void victim(int ready_fd) {
    pipe(pfd);
    pipe(pfd2);
    pipe(gopipe);
    tunfd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (tunfd >= 0) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof ifr);
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
        snprintf(ifr.ifr_name, IFNAMSIZ, "sigt%d", getpid() % 10000);
        if (ioctl(tunfd, TUNSETIFF, &ifr) < 0) {
            close(tunfd);
            tunfd = -1;
        }
    }
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
    lsock = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "sigthreads-%d", getpid()); // abstract
    bind(lsock, (struct sockaddr *)&a, sizeof(sa_family_t) + 1 + strlen(a.sun_path + 1));
    listen(lsock, 4);
    ep = epoll_create1(0);
    struct epoll_event e = {.events = EPOLLIN};
    epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &e);
    if (mode == 1) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_term;
        sigaction(SIGTERM, &sa, 0);
    } else if (mode == 2) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = on_term_go;
        sa.sa_flags = SA_ONSTACK | SA_RESTART | SA_SIGINFO;
        sigfillset(&sa.sa_mask);
        sigaction(SIGTERM, &sa, 0);
    }
    // the main thread: SIGTERM blocked when one thread is to take it
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGTERM);
    if (unblocked >= 0) {
        pthread_sigmask(SIG_BLOCK, &s, 0);
    }
    pthread_barrier_init(&bar, 0, NCALLS + 1);
    pthread_t t[NCALLS + 1];
    for (int k = 0; k < NCALLS; k++) {
        pthread_create(&t[k], 0, blocker, (void *)(long)k);
    }
    if (mode == 2) {
        // (its own read; SIGTERM blocked in it, as Go's signal-forwarding thread)
        sigset_t old;
        pthread_sigmask(SIG_BLOCK, &s, &old);
        pthread_create(&t[NCALLS], 0, go_waiter, 0);
        pthread_sigmask(SIG_SETMASK, &old, 0);
    }
    pthread_barrier_wait(&bar);
    write(ready_fd, "r", 1);
    close(ready_fd);
    pthread_join(t[0], 0);
    _exit(3);
}

static void run_case(const char *name, int m, int unb, int sig, int want_sig, int want_exit) {
    int rp[2];
    pipe(rp);
    mode = m;
    unblocked = unb;
    pid_t pid = fork();
    if (pid == 0) {
        close(rp[0]);
        victim(rp[1]);
    }
    close(rp[1]);
    char c;
    read(rp[0], &c, 1);
    close(rp[0]);
    msleep(200); // every thread in its call
    double t0 = now();
    kill(pid, sig);
    int st = 0;
    pid_t r = 0;
    while ((r = waitpid(pid, &st, WNOHANG)) == 0 && now() - t0 < 1.0) {
        msleep(5);
    }
    double dt = now() - t0;
    int ok = r == pid && (want_sig ? (WIFSIGNALED(st) && WTERMSIG(st) == want_sig) : (WIFEXITED(st) && WEXITSTATUS(st) == want_exit));
    printf("%s %s: %s (%.0f ms)\n", ok ? "ok  " : "FAIL", name, r == pid ? (ok ? "ended" : "ended wrongly") : "still running after 1 s", dt * 1000);
    if (!ok) {
        fails++;
        if (r != pid) {
            char cmd[128];
            snprintf(cmd, sizeof cmd, "cat /proc/%d/task/*/stat 2>/dev/null | cut -d' ' -f1-3,40-41 | head -12", pid);
            system(cmd);
            kill(pid, SIGKILL);
            waitpid(pid, &st, 0);
        }
    }
}

// wireguard-go's TUN reader: Go registers the non-blocking TUN fd with its netpoller
// (epoll, EPOLLIN|EPOLLOUT|EPOLLRDHUP|EPOLLET). Refused, Go reads it blocking in a thread,
// and device.Close then waits for ever for that read (the fd is closed only when it ends).
static void tun_epoll_case(void) {
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("skip tun-epoll: no /dev/net/tun (root needed)\n");
        return;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    snprintf(ifr.ifr_name, IFNAMSIZ, "sige%d", getpid() % 10000);
    int ok = ioctl(fd, TUNSETIFF, &ifr) == 0;
    ok = ok && fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0;
    int e = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, .data.fd = fd};
    int add = epoll_ctl(e, EPOLL_CTL_ADD, fd, &ev);
    int add_errno = errno;
    struct epoll_event out;
    int n = add == 0 ? epoll_wait(e, &out, 1, 100) : -1;
    char b[64];
    int r = read(fd, b, sizeof b);
    int r_errno = errno;
    int good = ok && add == 0 && n >= 0 && r < 0 && r_errno == EAGAIN;
    if (!good) {
        fails++;
    }
    printf("%s tun-epoll: TUNSETIFF+O_NONBLOCK %d, epoll_ctl ADD %d (errno %d), epoll_wait %d (events %#x), read %d (errno %d)\n",
           good ? "ok  " : "FAIL", ok, add, add ? add_errno : 0, n, n == 1 ? out.events : 0, r, r < 0 ? r_errno : 0);
    close(e);
    close(fd);
}

int main(int argc, char **argv) {
    int rounds = argc > 1 ? atoi(argv[1]) : 3;
    setvbuf(stdout, 0, _IOLBF, 0);
    int t = open("/dev/net/tun", O_RDWR);
    printf("sigthreads: tun: %s\n", t >= 0 ? "yes" : "no (a pipe instead)");
    if (t >= 0) {
        close(t);
    }
    tun_epoll_case();
    for (int i = 0; i < rounds; i++) {
        run_case("term-dfl", 0, -1, SIGTERM, SIGTERM, 0);
        run_case("kill", 0, -1, SIGKILL, SIGKILL, 0);
        for (int k = 0; k < NCALLS; k++) {
            char n[64];
            snprintf(n, sizeof n, "hand-%s", call_name[k]);
            run_case(n, 1, k, SIGTERM, 0, 7);
        }
        run_case("hand-any", 1, -1, SIGTERM, 0, 7);
        for (int k = 0; k < NCALLS; k++) {
            char n[64];
            snprintf(n, sizeof n, "go-like-%s", call_name[k]);
            run_case(n, 2, k, SIGTERM, 0, 7);
        }
    }
    if (fails) {
        printf("SIGTHREADS FAIL %d\n", fails);
        return 1;
    }
    printf("SIGTHREADS PASS\n");
    return 0;
}
