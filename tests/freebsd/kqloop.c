/*
 * kqloop: a long-running kqueue loop for kill tests (wave 12, 12-C). One kqueue waits on an
 * EVFILT_TIMER (100 ms) and EVFILT_READ of a pipe a child writes a byte into every 50 ms.
 * Every second it writes "ticks reads" into the file given as argv[1] (default /tmp/k.kq) and
 * prints any kevent error to stderr (and keeps going), so a watcher sees whether it still runs.
 *
 * Build: clang-15 --target=x86_64-unknown-freebsd15.1 --sysroot=$SYSROOT -fuse-ld=lld -O1 -o kqloop kqloop.c
 */
#include <sys/types.h>
#include <sys/event.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    const char *out = argc > 1 ? argv[1] : "/tmp/k.kq";
    int p[2];
    if (pipe(p) != 0) { perror("pipe"); return 1; }
    pid_t child = fork();
    if (child == 0) {
        close(p[0]);
        for (;;) {
            if (write(p[1], "x", 1) != 1) { fprintf(stderr, "kqloop child: write: %s\n", strerror(errno)); }
            usleep(50000);
        }
    }
    close(p[1]);
    int kq = kqueue();
    if (kq < 0) { perror("kqueue"); return 1; }
    struct kevent ch[2];
    EV_SET(&ch[0], 1, EVFILT_TIMER, EV_ADD, 0, 100, NULL);
    EV_SET(&ch[1], p[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, ch, 2, NULL, 0, NULL) != 0) { perror("kevent add"); return 1; }
    long ticks = 0, reads = 0, errs = 0;
    time_t last = 0;
    for (;;) {
        struct kevent ev[4];
        struct timespec to = { 2, 0 };
        int n = kevent(kq, NULL, 0, ev, 4, &to);
        if (n < 0) {
            errs++;
            fprintf(stderr, "kqloop: kevent: %s (errors %ld)\n", strerror(errno), errs);
            usleep(100000);
            continue;
        }
        if (n == 0) fprintf(stderr, "kqloop: 2 s without an event\n");
        for (int i = 0; i < n; i++) {
            if (ev[i].filter == EVFILT_TIMER) ticks += ev[i].data;
            else if (ev[i].filter == EVFILT_READ) {
                char buf[64];
                ssize_t r = read(p[0], buf, sizeof buf);
                if (r > 0) reads += r;
                else fprintf(stderr, "kqloop: read: %zd %s\n", r, r < 0 ? strerror(errno) : "eof");
            }
        }
        time_t now = time(NULL);
        if (now != last) {
            last = now;
            int fd = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
                char line[64];
                int len = snprintf(line, sizeof line, "%ld %ld %ld\n", ticks, reads, errs);
                write(fd, line, len);
                close(fd);
            } else {
                fprintf(stderr, "kqloop: open %s: %s\n", out, strerror(errno));
            }
        }
    }
}
