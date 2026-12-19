/* wakelost_test: a thread waiting in poll/ppoll/epoll_wait is woken by what makes one of its
 * descriptors ready (wave 19, group 19-A).
 *
 * KDE's Restart hung on the NUC: ksmserver waited ~2 minutes and went on the moment strace
 * attached (interrupting its waits): a wake-up was lost. Qt and GLib wake a thread's event
 * loop by writing to an eventfd it polls together with sockets. Here a waiter thread waits
 * (no timeout) on an eventfd, a socket and a pipe; a poker (another thread, or another
 * process over the socket) makes one ready and waits up to 2 s for the waiter's answer.
 *   wakelost_test [rounds]   prints "WAKELOST PASS" or "WAKELOST FAIL (n)"
 * Build: gcc -O1 -w -pthread wakelost_test.c -o wakelost
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { M_POLL, M_PPOLL, M_EPOLL, M_POLL_T };
static const char *mname[] = {"poll", "ppoll", "epoll_wait", "poll (5 s timeout)"};
enum { S_EVENTFD, S_SOCKET, S_PIPE, S_PROC };
static const char *sname[] = {"eventfd write by a thread", "socket send by a thread", "pipe write by a thread",
                              "socket send by another process"};

static int efd, sv[2], pp[2], ack, ep, mode, quit;
static int fails;

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void drain(void) {
    uint64_t v;
    char b[256];
    read(efd, &v, 8);
    recv(sv[0], b, sizeof b, MSG_DONTWAIT);
    read(pp[0], b, sizeof b);
}

static void *waiter(void *a) {
    struct pollfd p[3] = {{efd, POLLIN, 0}, {sv[0], POLLIN, 0}, {pp[0], POLLIN, 0}};
    struct epoll_event ev[3];
    for (;;) {
        int n;
        switch (mode) {
        case M_POLL: n = poll(p, 3, -1); break;
        case M_PPOLL: n = ppoll(p, 3, 0, 0); break;
        case M_EPOLL: n = epoll_wait(ep, ev, 3, -1); break;
        default: n = poll(p, 3, 5000); break;
        }
        if (n < 0 && errno == EINTR) continue;
        if (quit) return 0;
        if (n > 0) {
            drain();
            uint64_t one = 1;
            write(ack, &one, 8);
        }
    }
}

static void poke(int src, int child_fd) {
    uint64_t one = 1;
    switch (src) {
    case S_EVENTFD: write(efd, &one, 8); break;
    case S_SOCKET: send(sv[1], "x", 1, 0); break;
    case S_PIPE: write(pp[1], "x", 1); break;
    case S_PROC: write(child_fd, "x", 1); break; // the child sends on the socket
    }
}

// Timeouts: nothing becomes ready, the wait must end when its time is up (ksmserver's 10 s
// quit timer is a ppoll timeout). Each fd set and call, from `th` threads at once.
static int tfail;
struct targ { int set, call, ms; };
static void *timed(void *a) {
    struct targ *t = a;
    int e = eventfd(0, EFD_NONBLOCK), s2[2], p2[2];
    socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, s2);
    pipe2(p2, O_NONBLOCK);
    struct pollfd p[3] = {{s2[0], POLLIN, 0}, {e, POLLIN, 0}, {p2[0], POLLIN, 0}};
    int nfds = t->set == 0 ? 1 : t->set == 1 ? 3 : 0; // socket; eventfd+socket+pipe; none
    if (t->set == 3) { p[0].fd = e; nfds = 1; }        // eventfd alone
    int ep2 = epoll_create1(0);
    for (int i = 0; i < nfds; i++) {
        struct epoll_event ev = {.events = EPOLLIN, .data.fd = p[i].fd};
        epoll_ctl(ep2, EPOLL_CTL_ADD, p[i].fd, &ev);
    }
    for (int k = 0; k < 4; k++) {
        double t0 = now();
        struct timespec ts = {t->ms / 1000, (t->ms % 1000) * 1000000L};
        struct epoll_event ev;
        int n = t->call == 0 ? poll(p, nfds, t->ms) : t->call == 1 ? ppoll(p, nfds, &ts, 0) : epoll_wait(ep2, &ev, 1, t->ms);
        double dt = (now() - t0) * 1e3;
        if (n != 0 || dt < t->ms - 2 || dt > t->ms + 500) {
            __sync_fetch_and_add(&tfail, 1);
            printf("FAIL   %s, %d ms, set %d: returned %d after %.0f ms\n", t->call == 0 ? "poll" : t->call == 1 ? "ppoll" : "epoll_wait",
                   t->ms, t->set, n, dt);
        }
    }
    close(e); close(s2[0]); close(s2[1]); close(p2[0]); close(p2[1]); close(ep2);
    return 0;
}

static void timeouts(void) {
    static const int ms[] = {20, 150, 700};
    for (int th = 1; th <= 6; th += 5) {
        for (int call = 0; call < 3; call++) {
            int before = tfail;
            pthread_t t[6 * 4 * 3];
            struct targ a[6 * 4 * 3];
            int n = 0;
            for (int i = 0; i < th; i++)
                for (int set = 0; set < 4; set++)
                    for (int m = 0; m < 3; m++) {
                        a[n] = (struct targ){set, call, ms[m]};
                        pthread_create(&t[n], 0, timed, &a[n]);
                        n++;
                    }
            for (int i = 0; i < n; i++) pthread_join(t[i], 0);
            printf("%s %s timeouts (20/150/700 ms, 4 descriptor sets, %d threads each): %d late or early\n",
                   tfail > before ? "FAIL" : "ok  ", call == 0 ? "poll" : call == 1 ? "ppoll" : "epoll_wait", th, tfail - before);
            fflush(stdout);
        }
    }
    fails += tfail > 0;
}

int main(int argc, char **argv) {
    int rounds = argc > 1 ? atoi(argv[1]) : 3000;
    alarm(600);
    signal(SIGPIPE, SIG_IGN);
    for (mode = M_POLL; mode <= M_POLL_T; mode++) {
        for (int src = S_EVENTFD; src <= S_PROC; src++) {
            efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            ack = eventfd(0, EFD_CLOEXEC);
            socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv);
            pipe2(pp, O_NONBLOCK);
            ep = epoll_create1(0);
            int fds[3] = {efd, sv[0], pp[0]};
            for (int i = 0; i < 3; i++) {
                struct epoll_event e = {.events = EPOLLIN, .data.fd = fds[i]};
                epoll_ctl(ep, EPOLL_CTL_ADD, fds[i], &e);
            }
            // S_PROC: a child sends one byte on the socket for each byte it reads from a pipe
            int cp[2] = {-1, -1};
            pid_t child = -1;
            if (src == S_PROC) {
                pipe(cp);
                child = fork();
                if (child == 0) {
                    char c;
                    close(cp[1]);
                    while (read(cp[0], &c, 1) == 1) send(sv[1], "x", 1, 0);
                    _exit(0);
                }
                close(cp[0]);
            }
            quit = 0;
            pthread_t t;
            pthread_create(&t, 0, waiter, 0);
            int lost = 0, slow = 0;
            double worst = 0;
            for (int r = 0; r < rounds; r++) {
                if (r % 7 == 3) usleep(r % 3 ? 200 : 2000); // the waiter blocked, or not yet
                double t0 = now();
                poke(src, cp[1]);
                struct pollfd a = {ack, POLLIN, 0};
                int n = poll(&a, 1, 2000);
                double dt = now() - t0;
                if (n != 1) {
                    lost++;
                    // (wakes it the next time round, or for the end)
                    continue;
                }
                uint64_t v;
                read(ack, &v, 8);
                if (dt > worst) worst = dt;
                if (dt > 0.5) slow++;
            }
            quit = 1;
            uint64_t one = 1;
            write(efd, &one, 8);
            pthread_join(t, 0);
            if (child > 0) {
                close(cp[1]);
                waitpid(child, 0, 0);
            }
            int bad = lost || slow;
            fails += bad;
            printf("%s %s, %s: %d rounds, %d lost (no wake in 2 s), %d slow (> 0.5 s), worst %.1f ms\n", bad ? "FAIL" : "ok  ",
                   mname[mode], sname[src], rounds, lost, slow, worst * 1e3);
            fflush(stdout);
            close(efd); close(ack); close(sv[0]); close(sv[1]); close(pp[0]); close(pp[1]); close(ep);
        }
    }
    timeouts();
    printf(fails ? "WAKELOST FAIL (%d)\n" : "WAKELOST PASS\n", fails);
    return fails ? 1 : 0;
}
