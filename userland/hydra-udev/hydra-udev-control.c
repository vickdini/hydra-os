/*
 * hydra-udev-control: udev's control socket, /run/udev/control, on Hydra (wave 19, 19-B).
 *
 * On Linux systemd-udevd listens there (AF_UNIX, SOCK_SEQPACKET) for `udevadm control`
 * (--reload, --ping, --exit, --log-level, --start/stop-exec-queue, --property,
 * --children-max) and for `udevadm settle`'s ping. Hydra has no udevd: the kernel writes the
 * device tree and the udev database itself (src/compat/linux/devices.rs) and announces the
 * uevents. Without a listener `udevadm control --reload` failed with "Connection refused",
 * and scripts run with `set -e` stopped there: udisks2-inhibit, which GParted runs, so
 * GParted never opened.
 *
 * This program answers that protocol (systemd's src/udev/udev-ctrl.c): each message is one
 * packet of struct udev_ctrl_msg_wire (version[16], magic 0xdead1dea, type, a 256-byte
 * value); the client ends with _UDEV_CTRL_END_MESSAGES (type 0) and waits until the server
 * closes the connection. Every request is taken and nothing else is needed: the rules that
 * matter to Hydra (udisks2-inhibit's UDISKS_IGNORE rule in /run/udev/rules.d) are read by
 * the kernel when the next "change" is asked for (`udevadm trigger`, which follows a reload).
 * --exit is not obeyed (the device tree is the kernel's: there is nothing to stop); the
 * connection is closed as for the others, so the caller does not wait. Only root's requests
 * are taken (the socket is 0600 root, as udevd's; peers of another user are cut off).
 *
 * The socket is made under another name and renamed over /run/udev/control, so the path
 * always exists (libudev takes its existence for "udev is running"). One instance: a second
 * start finds the first answering and exits. Every minute the path is checked and made
 * again if something replaced it.
 *
 * usage: hydra-udev-control [-v] [--check]
 *   -v       log each request to stderr
 *   --check  exit 0 if a server answers on /run/udev/control, 1 otherwise
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CONTROL "/run/udev/control"
#define CONTROL_NEW "/run/udev/.control.hydra-new"
#define UDEV_CTRL_MAGIC 0xdead1dea
#define MAX_CONN 32

struct udev_ctrl_msg_wire {
    char version[16];
    unsigned magic;
    int type;
    union {
        int intval;
        char buf[256];
    } value;
};

enum {
    END_MESSAGES,
    SET_LOG_LEVEL,
    STOP_EXEC_QUEUE,
    START_EXEC_QUEUE,
    RELOAD,
    SET_ENV,
    SET_CHILDREN_MAX,
    PING,
    EXIT,
};

static const char *names[] = {"end", "log-level", "stop-exec-queue", "start-exec-queue", "reload", "property", "children-max", "ping", "exit"};
static int verbose;

static void say(const char *fmt, ...) {
    if (!verbose)
        return;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "hydra-udev-control: ");
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static int addr(struct sockaddr_un *sa, const char *path) {
    memset(sa, 0, sizeof *sa);
    sa->sun_family = AF_UNIX;
    strncpy(sa->sun_path, path, sizeof sa->sun_path - 1);
    return (int)(offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1);
}

/* Whether a server answers on CONTROL (a ping, then the end, then its close). */
static int answered(void) {
    struct sockaddr_un sa;
    int len = addr(&sa, CONTROL);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    if (connect(fd, (struct sockaddr *)&sa, len) < 0) {
        close(fd);
        return 0;
    }
    struct udev_ctrl_msg_wire w;
    memset(&w, 0, sizeof w);
    strcpy(w.version, "udev-hydra");
    w.magic = UDEV_CTRL_MAGIC;
    w.type = PING;
    int ok = send(fd, &w, sizeof w, MSG_NOSIGNAL) == (ssize_t)sizeof w;
    w.type = END_MESSAGES;
    ok = ok && send(fd, &w, sizeof w, MSG_NOSIGNAL) == (ssize_t)sizeof w;
    if (ok) {
        struct pollfd p = {fd, POLLIN, 0};
        ok = poll(&p, 1, 5000) == 1;
    }
    close(fd);
    return ok;
}

/* Binds the listening socket under CONTROL_NEW and renames it over CONTROL; its inode. */
static int listen_socket(ino_t *ino) {
    struct sockaddr_un sa;
    int len = addr(&sa, CONTROL_NEW);
    mkdir("/run/udev", 0755);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    unlink(CONTROL_NEW);
    mode_t old = umask(0077);
    int r = bind(fd, (struct sockaddr *)&sa, len);
    umask(old);
    if (r < 0 || listen(fd, 64) < 0) {
        perror("hydra-udev-control: " CONTROL_NEW);
        close(fd);
        unlink(CONTROL_NEW);
        return -1;
    }
    chmod(CONTROL_NEW, 0600);
    struct stat st;
    if (stat(CONTROL_NEW, &st) < 0 || rename(CONTROL_NEW, CONTROL) < 0) {
        perror("hydra-udev-control: " CONTROL);
        close(fd);
        unlink(CONTROL_NEW);
        return -1;
    }
    *ino = st.st_ino;
    return fd;
}

/* Whether CONTROL is still our socket. */
static int still_ours(ino_t ino) {
    struct stat st;
    return stat(CONTROL, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_ino == ino;
}

/* Reads the packets waiting on connection `fd`; 0 when it is to be closed. */
static int serve(int fd) {
    for (;;) {
        struct udev_ctrl_msg_wire w;
        memset(&w, 0, sizeof w);
        ssize_t n = recv(fd, &w, sizeof w, MSG_DONTWAIT);
        if (n < 0)
            return errno == EAGAIN || errno == EINTR;
        if (n == 0)
            return 0;
        if ((size_t)n < offsetof(struct udev_ctrl_msg_wire, value) || w.magic != UDEV_CTRL_MAGIC) {
            say("a message of %d bytes without udev's magic, ignored", (int)n);
            continue;
        }
        if (w.type == END_MESSAGES)
            return 0; /* the client waits for this close */
        if (w.type > 0 && w.type <= EXIT) {
            w.value.buf[sizeof w.value.buf - 1] = 0;
            if (w.type == SET_ENV)
                say("%s %.200s", names[w.type], w.value.buf);
            else
                say("%s %d", names[w.type], w.value.intval);
        } else {
            say("unknown request %d, ignored", w.type);
        }
        /* udevd exits on --exit, which is the close its caller waits for (no end message
         * follows): closed here too, but this server stays */
        if (w.type == EXIT)
            return 0;
    }
}

int main(int argc, char **argv) {
    int check = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v"))
            verbose = 1;
        else if (!strcmp(argv[i], "--check"))
            check = 1;
        else {
            fprintf(stderr, "usage: hydra-udev-control [-v] [--check]\n");
            return 2;
        }
    }
    signal(SIGPIPE, SIG_IGN);
    if (check)
        return answered() ? 0 : 1;
    if (answered()) {
        say("already served");
        return 0;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "hydra-udev-control: root only\n");
        return 1;
    }
    setsid();
    ino_t ino = 0;
    int lfd = listen_socket(&ino);
    if (lfd < 0)
        return 1;
    say("listening on " CONTROL);
    struct pollfd p[MAX_CONN + 1];
    int nconn = 0;
    p[0].fd = lfd;
    p[0].events = POLLIN;
    struct timespec last;
    clock_gettime(CLOCK_MONOTONIC, &last);
    for (;;) {
        int r = poll(p, nconn + 1, 60000);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            perror("hydra-udev-control: poll");
            return 1;
        }
        /* (review 1: checked by time, so a busy socket is checked too) */
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - last.tv_sec >= 60) {
            last = now;
            if (!still_ours(ino)) {
                /* something replaced or removed the path: made again (the old connections stay) */
                close(lfd);
                lfd = listen_socket(&ino);
                if (lfd < 0)
                    return 1;
                p[0].fd = lfd;
                say(CONTROL " made again");
                continue;
            }
        }
        if (r == 0)
            continue;
        for (int i = 1; i <= nconn; i++) {
            if (!p[i].revents)
                continue;
            if ((p[i].revents & POLLIN) ? !serve(p[i].fd) : 1) {
                close(p[i].fd);
                p[i] = p[nconn];
                nconn--;
                i--;
            }
        }
        if (p[0].revents & POLLIN) {
            for (;;) {
                int c = accept4(lfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
                if (c < 0)
                    break;
                struct ucred cred = {0, (uid_t)-1, (gid_t)-1};
                socklen_t cl = sizeof cred;
                if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &cl) < 0) {
                    cred.uid = (uid_t)-1;
                }
                if (cred.uid != 0 || nconn == MAX_CONN) {
                    say("a connection refused (uid %d, or too many)", (int)cred.uid);
                    close(c);
                    continue;
                }
                nconn++;
                p[nconn].fd = c;
                p[nconn].events = POLLIN;
                p[nconn].revents = 0;
            }
        }
    }
}
