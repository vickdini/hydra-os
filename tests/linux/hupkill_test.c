// wave19 19-A: the peer of a killed process's Unix stream socket sees the hang-up.
// On the NUC a killed X client (gpartedbin, SIGTERM from `timeout`) left its windows in
// Xwayland: Xwayland never saw its end of the connection close. Here a child holds one end
// of a socket pair (or a connected socket of a listening one) and is killed (SIGTERM,
// SIGKILL) while one of its threads waits in a call on that socket (recv, send to a full
// socket, poll, accept on another) or while it sits in a futex; the parent's poll and epoll
// (level and edge-triggered, as the X server's) must report POLLHUP/POLLIN, and read must
// return 0, within 3 seconds. Also a plain exit and a close.
// Build: gcc -O1 -w -pthread -o hupkill hupkill_test.c
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    fflush(stdout);
    if (!ok) fails++;
}

enum { W_RECV, W_SEND, W_POLL, W_FUTEX, W_EXIT, W_ACCEPT, W_THREADS };
static const char *wname[] = {"recv", "send (full)", "poll", "futex", "exit", "accept", "threads in recv"};
static int child_fd, child_lfd;

static void *recv_thread(void *a) {
    char b[64];
    recv(child_fd, b, sizeof b, 0);
    return 0;
}

static void child(int how) {
    char big[65536];
    memset(big, 'x', sizeof big);
    pthread_t t;
    switch (how) {
    case W_RECV:
        pthread_create(&t, 0, recv_thread, 0);
        pause();
        break;
    case W_THREADS:
        for (int i = 0; i < 4; i++) pthread_create(&t, 0, recv_thread, 0);
        pause();
        break;
    case W_SEND:
        for (;;) send(child_fd, big, sizeof big, 0);
    case W_POLL: {
        struct pollfd p = {child_fd, POLLIN, 0};
        poll(&p, 1, -1);
        break;
    }
    case W_FUTEX:
        pause();
        break;
    case W_EXIT:
        usleep(200000);
        _exit(0);
    case W_ACCEPT:
        pthread_create(&t, 0, recv_thread, 0);
        accept(child_lfd, 0, 0);
        break;
    }
    pause();
    _exit(0);
}

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

// One case: the child holds b (a's peer), waits as `how`, is killed by `sig` (0: exits)
static void one(int how, int sig, int named) {
    int sv[2], lfd = -1;
    char what[160];
    if (named) {
        // a listening socket and a connection to it (X's way), the child gets the accepted end
        struct sockaddr_un sa = {.sun_family = AF_UNIX};
        snprintf(sa.sun_path + 1, sizeof sa.sun_path - 1, "hupkill-%d-%d-%d", getpid(), how, sig);
        socklen_t len = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(sa.sun_path + 1);
        lfd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (bind(lfd, (struct sockaddr *)&sa, len) || listen(lfd, 4)) { check(0, "bind/listen"); return; }
        sv[0] = socket(AF_UNIX, SOCK_STREAM, 0);
        if (connect(sv[0], (struct sockaddr *)&sa, len)) { check(0, "connect"); return; }
        sv[1] = accept(lfd, 0, 0);
    } else if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) {
        check(0, "socketpair");
        return;
    }
    int ep = epoll_create1(0), epet = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLRDHUP};
    epoll_ctl(ep, EPOLL_CTL_ADD, sv[0], &ev);
    ev.events = EPOLLIN | EPOLLET;
    epoll_ctl(epet, EPOLL_CTL_ADD, sv[0], &ev);
    struct epoll_event got;
    epoll_wait(epet, &got, 1, 0); // (consumes nothing: no edge yet)
    pid_t pid = fork();
    if (pid == 0) {
        close(sv[0]);
        child_fd = sv[1];
        child_lfd = lfd;
        child(how);
    }
    close(sv[1]);
    if (lfd >= 0 && how != W_ACCEPT) close(lfd);
    usleep(300000); // the child is in its wait
    if (sig) kill(pid, sig);
    double t0 = now();
    // epoll first (edge-triggered, as the X server's client sockets), then poll and read
    int n = epoll_wait(epet, &got, 1, 3000);
    double dt = now() - t0;
    snprintf(what, sizeof what, "%s%s, %s: edge-triggered epoll reports the hang-up (%.2f s)", named ? "named, " : "", wname[how],
             sig == SIGKILL ? "SIGKILL" : sig == SIGTERM ? "SIGTERM" : "exits", dt);
    check(n == 1 && (got.events & (EPOLLIN | EPOLLHUP)), what);
    n = epoll_wait(ep, &got, 1, 1000);
    snprintf(what, sizeof what, "%s%s, %s: level epoll (EPOLLRDHUP|EPOLLIN)", named ? "named, " : "", wname[how], sig == SIGKILL ? "SIGKILL" : sig == SIGTERM ? "SIGTERM" : "exits");
    check(n == 1 && (got.events & (EPOLLIN | EPOLLRDHUP)), what);
    // (data the child sent makes the socket readable before the hang-up comes, which the
    // kill makes no faster on Linux either: looked for again for up to 3 s)
    struct pollfd p = {sv[0], POLLIN, 0};
    for (int i = 0; i < 30; i++) {
        n = poll(&p, 1, 1000);
        if (n != 1 || (p.revents & POLLHUP)) break;
        usleep(100000);
    }
    snprintf(what, sizeof what, "%s%s: poll POLLIN|POLLHUP (%#x)", named ? "named, " : "", wname[how], p.revents);
    check(n == 1 && (p.revents & POLLHUP), what);
    // whatever the child sent first, then end of file
    char b[65536];
    fcntl(sv[0], F_SETFL, O_NONBLOCK);
    long r;
    while ((r = read(sv[0], b, sizeof b)) > 0) {}
    check(r == 0, "  ... read returns 0");
    int st;
    waitpid(pid, &st, 0);
    close(sv[0]);
    close(ep);
    close(epet);
    if (lfd >= 0) close(lfd);
}

int main(int argc, char **argv) {
    alarm(240);
    // (a case to run alone, for debugging: hupkill HOW SIG NAMED)
    if (argc == 4) {
        one(atoi(argv[1]), atoi(argv[2]), atoi(argv[3]));
        printf(fails ? "HUPKILL FAIL (%d)\n" : "HUPKILL PASS\n", fails);
        return fails ? 1 : 0;
    }
    int sigs[] = {SIGTERM, SIGKILL};
    for (int s = 0; s < 2; s++) {
        for (int how = W_RECV; how <= W_THREADS; how++) {
            if (how == W_EXIT) continue;
            one(how, sigs[s], 0);
        }
        one(W_RECV, sigs[s], 1);
        one(W_ACCEPT, sigs[s], 1);
    }
    one(W_EXIT, 0, 0);
    one(W_EXIT, 0, 1);
    printf(fails ? "HUPKILL FAIL (%d)\n" : "HUPKILL PASS\n", fails);
    return fails ? 1 : 0;
}
