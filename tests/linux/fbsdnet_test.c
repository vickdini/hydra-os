/*
 * fbsdnet: FreeBSD kqueue and network programs in the FreeBSD root (microkernel wave 12,
 * Group FN): milestones 7 and 8 of docs/personality-design.md 4.6 that need no internet.
 *
 *   fbsdnet [DIR]    (as root: it chroots; DIR holds fbsdkq.elf and fbsdnetp.elf, default /tmp)
 *
 * Without a FreeBSD root at /freebsd every check is skipped ("SKIP").
 *   M7  /tmp/fbsdkq            kqueue: filters, flags, not inherited by fork  -> FBSDKQ-DONE 0
 *   M7  /usr/bin/tail -f       a file this program appends to (EVFILT_READ on a file)
 *   net /tmp/fbsdnet           FreeBSD sockets: getifaddrs, TCP/UDP, Unix, SCM_RIGHTS
 *                                                                          -> FBSDNET-DONE 0
 *   M8  /usr/bin/fetch         HTTP from a server this program runs on 127.0.0.1 (1 MiB,
 *                              compared byte for byte)
 * Prints "ok NAME" / "FAIL NAME ..."; last line "FBSDNET-DONE fails=N" (or "... skipped").
 * Build: gcc -O1 -w -o fbsdnet.elf fbsdnet_test.c
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ROOT "/freebsd"
static int fails;

/* Starts argv[0] inside ROOT, its stdout+stderr into a pipe; returns the pid, *fd the pipe. */
static pid_t start(char *const argv[], int *fd)
{
    int p[2];
    if (pipe(p) < 0)
        return -1;
    pid_t c = fork();
    if (c == 0) {
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        if (chroot(ROOT) < 0 || chdir("/") < 0) {
            perror("chroot");
            _exit(126);
        }
        char *envp[] = { "PATH=/sbin:/bin:/usr/sbin:/usr/bin", "HOME=/root", "TERM=dumb", NULL };
        execve(argv[0], argv, envp);
        fprintf(stderr, "execve %s: %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    close(p[1]);
    fcntl(p[0], F_SETFL, O_NONBLOCK);
    *fd = p[0];
    return c;
}

/* Reads what is there into out (at n), until `until` appears, EOF, or `ms` passed. */
static size_t drain(int fd, char *out, size_t n, size_t cap, const char *until, int ms)
{
    struct timespec t0, t;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        ssize_t r = read(fd, out + n, cap - 1 - n);
        if (r > 0) {
            n += r;
            if (n >= cap - 1)
                n = cap - 2;
            out[n] = 0;
            if (until && strstr(out, until))
                break;
            continue;
        }
        if (r == 0)
            break;
        clock_gettime(CLOCK_MONOTONIC, &t);
        if ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000 > ms)
            break;
        usleep(20000);
    }
    out[n] = 0;
    return n;
}

/* Runs argv[0] inside ROOT with a timeout (seconds); returns the wait status, or -1. */
static int run(char *const argv[], char *out, size_t cap, int timeout)
{
    int fd, st = -1;
    pid_t c = start(argv, &fd);
    if (c < 0)
        return -1;
    drain(fd, out, 0, cap, NULL, timeout * 1000);
    if (waitpid(c, &st, WNOHANG) == 0) {
        kill(c, SIGKILL);
        waitpid(c, &st, 0);
    }
    close(fd);
    return st;
}

static void check(const char *name, int ok, int st, const char *out)
{
    if (ok) {
        printf("ok %s\n", name);
    } else {
        fails++;
        printf("FAIL %s: status %#x; output:\n%s\n", name, st, out);
    }
}

static int copy(const char *from, const char *to)
{
    int in = open(from, O_RDONLY), out = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (in < 0 || out < 0)
        return -1;
    char buf[65536];
    ssize_t n;
    while ((n = read(in, buf, sizeof buf)) > 0)
        write(out, buf, n);
    close(in);
    close(out);
    return 0;
}

static void append(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0644);
    write(fd, s, strlen(s));
    close(fd);
}

#define BODY (1 << 20)
static unsigned char body_byte(size_t i) { return (unsigned char)(i * 131 + (i >> 9)); }

/* A one-shot HTTP/1.0 server on 127.0.0.1: answers one GET with BODY bytes. */
static pid_t http_server(int *port)
{
    int l = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (bind(l, (struct sockaddr *)&a, sizeof a) < 0 || listen(l, 4) < 0)
        return -1;
    socklen_t al = sizeof a;
    getsockname(l, (struct sockaddr *)&a, &al);
    *port = ntohs(a.sin_port);
    pid_t c = fork();
    if (c == 0) {
        alarm(60);
        int s = accept(l, NULL, NULL);
        char req[2048];
        ssize_t n = 0, r;
        while (n < (ssize_t)sizeof req - 1 && (r = read(s, req + n, sizeof req - 1 - n)) > 0) {
            n += r;
            req[n] = 0;
            if (strstr(req, "\r\n\r\n"))
                break;
        }
        char hdr[256];
        int h = snprintf(hdr, sizeof hdr, "HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", BODY);
        write(s, hdr, h);
        static unsigned char b[65536];
        for (size_t off = 0; off < BODY; off += sizeof b) {
            for (size_t i = 0; i < sizeof b; i++)
                b[i] = body_byte(off + i);
            size_t k = 0;
            while (k < sizeof b) {
                ssize_t w = write(s, b + k, sizeof b - k);
                if (w <= 0)
                    _exit(1);
                k += w;
            }
        }
        shutdown(s, SHUT_WR);
        sleep(1);
        _exit(0);
    }
    close(l);
    return c;
}

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : "/tmp";
    static char out[65536];
    char path[512];
    setvbuf(stdout, NULL, _IONBF, 0);
    if (access(ROOT "/libexec/ld-elf.so.1", X_OK) != 0) {
        printf("SKIP: no FreeBSD root at " ROOT " (tools/personality/install-freebsd-root.sh)\n");
        printf("FBSDNET-DONE skipped\n");
        return 0;
    }
    mkdir(ROOT "/tmp", 01777);
    snprintf(path, sizeof path, "%s/fbsdkq.elf", dir);
    copy(path, ROOT "/tmp/fbsdkq");
    snprintf(path, sizeof path, "%s/fbsdnetp.elf", dir);
    copy(path, ROOT "/tmp/fbsdnet");

    /* M7: kqueue */
    char *kq[] = { "/tmp/fbsdkq", NULL };
    int st = run(kq, out, sizeof out, 60);
    check("M7 fbsdkq (kqueue)", st == 0 && strstr(out, "FBSDKQ-DONE 0"), st, out);

    /* M7: tail -f follows a file */
    unlink(ROOT "/tmp/tailf.txt");
    append(ROOT "/tmp/tailf.txt", "first line\n");
    char *tf[] = { "/usr/bin/tail", "-f", "/tmp/tailf.txt", NULL };
    int fd;
    pid_t t = start(tf, &fd);
    size_t n = drain(fd, out, 0, sizeof out, "first line", 30000);
    append(ROOT "/tmp/tailf.txt", "appended later\n");
    n = drain(fd, out, n, sizeof out, "appended later", 15000);
    append(ROOT "/tmp/tailf.txt", "and once more\n");
    drain(fd, out, n, sizeof out, "and once more", 15000);
    int tail_ok = strstr(out, "first line") && strstr(out, "appended later") && strstr(out, "and once more");
    if (!tail_ok) {
        /* What the FreeBSD processes are doing (their state and wait channel) */
        char cmd[256];
        snprintf(cmd, sizeof cmd, "for p in /proc/[0-9]*; do e=$(readlink $p/exe 2>/dev/null); case \"$e\" in *tail*|*casper*) echo \"info $p $e $(cut -d' ' -f3 $p/stat) wchan=$(cat $p/wchan 2>/dev/null)\";; esac; done");
        system(cmd);
    }
    kill(t, SIGKILL);
    waitpid(t, &st, 0);
    close(fd);
    check("M7 tail -f follows appends", tail_ok, st, out);
    if (!tail_ok) {
        char *t1[] = { "/usr/bin/tail", "-n", "2", "/tmp/tailf.txt", NULL };
        int s1 = run(t1, out, sizeof out, 30);
        printf("info tail -n 2 (no -f): status %#x output: %s\n", s1, out);
    }

    /* FreeBSD sockets */
    char *nt[] = { "/tmp/fbsdnet", NULL };
    st = run(nt, out, sizeof out, 90);
    check("net fbsdnet (FreeBSD sockets)", st == 0 && strstr(out, "FBSDNET-DONE 0"), st, out);

    /* M8: fetch over HTTP from this program */
    int port = 0;
    pid_t srv = http_server(&port);
    char url[128];
    snprintf(url, sizeof url, "http://127.0.0.1:%d/big.bin", port);
    unlink(ROOT "/tmp/fetched.bin");
    char *fe[] = { "/usr/bin/fetch", "-q", "-o", "/tmp/fetched.bin", url, NULL };
    st = run(fe, out, sizeof out, 60);
    int same = 0;
    FILE *f = fopen(ROOT "/tmp/fetched.bin", "rb");
    if (f) {
        size_t i = 0;
        int c;
        same = 1;
        while ((c = fgetc(f)) != EOF) {
            if ((unsigned char)c != body_byte(i))
                same = 0;
            i++;
        }
        same = same && i == BODY;
        fclose(f);
    }
    check("M8 fetch http://127.0.0.1 (1 MiB, same bytes)", st == 0 && same, st, out);
    if (srv > 0) {
        kill(srv, SIGKILL);
        waitpid(srv, NULL, 0);
    }
    unlink(ROOT "/tmp/fetched.bin");

    printf("FBSDNET-DONE fails=%d\n", fails);
    return fails != 0;
}
