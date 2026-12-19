// w19-b: udev's control socket, synthetic uevents reached through /proc/self/fd, the host name.
// Run as root (sudo). Checks:
// - /run/udev/control is a socket that answers (hydra-udev-control): `udevadm control --ping`,
//   `--reload`, several options at once, `--exit` (the server stays), `udevadm settle` all rc 0
//   in a few seconds; the raw protocol (ping, end, the server's close); a non-root caller is
//   refused (as udevd's 0600 socket refuses it);
// - udisks2-inhibit runs its command (it is `set -e` and does `udevadm control --reload`: GParted
//   never opened) and removes its rule afterwards;
// - a device's uevent file opened O_PATH and then write-only through /proc/self/fd/N (systemd 259's
//   `udevadm trigger`) asks for a "change" event: one arrives on a uevent socket, and the file's
//   text is not overwritten;
// - the host name (uname) resolves (sudo's "unable to resolve host" after a start without the
//   desktop).
// Build: gcc -O1 -w -o udevctl udevctl_test.c
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) fails++;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

// rc of `cmd` (and its time in *secs)
static int run(const char *cmd, double *secs) {
    double t0 = now();
    int st = system(cmd);
    if (secs) *secs = now() - t0;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static void timed(const char *cmd, double limit) {
    double s;
    int rc = run(cmd, &s);
    char what[512];
    snprintf(what, sizeof what, "%s: rc %d in %.2f s (want 0, < %.0f s)", cmd, rc, s, limit);
    check(rc == 0 && s < limit, what);
}

struct wire {
    char version[16];
    unsigned magic;
    int type;
    union {
        int intval;
        char buf[256];
    } value;
};

// ping then end over the raw protocol; whether the server closed within 3 s
static int raw_ping(void) {
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    strcpy(sa.sun_path, "/run/udev/control");
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        printf("     connect: %s\n", strerror(errno));
        close(fd);
        return 0;
    }
    struct wire w;
    memset(&w, 0, sizeof w);
    strcpy(w.version, "udev-259");
    w.magic = 0xdead1dea;
    w.type = 7; // PING
    int ok = send(fd, &w, sizeof w, MSG_NOSIGNAL) == sizeof w;
    w.type = 0; // END_MESSAGES
    ok = ok && send(fd, &w, sizeof w, MSG_NOSIGNAL) == sizeof w;
    struct pollfd p = {fd, POLLIN, 0};
    ok = ok && poll(&p, 1, 3000) == 1;
    char b[8];
    ok = ok && recv(fd, b, sizeof b, MSG_DONTWAIT) == 0;
    close(fd);
    return ok;
}

// the first /sys/class/block/* device's uevent path (resolved), in buf
static int block_uevent(char *buf, size_t n) {
    DIR *d = opendir("/sys/class/block");
    if (!d) return 0;
    struct dirent *e;
    int found = 0;
    while (!found && (e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char p[512], r[PATH_MAX];
        snprintf(p, sizeof p, "/sys/class/block/%s", e->d_name);
        if (realpath(p, r) && strlen(r) + 8 < n) {
            snprintf(buf, n, "%s/uevent", r);
            found = 1;
        }
    }
    closedir(d);
    return found;
}

int main(void) {
    if (geteuid() != 0) {
        printf("FAIL run as root\n");
        return 1;
    }
    // ---- the control socket ----
    struct stat st;
    int sock = 0;
    for (int i = 0; i < 100 && !sock; i++) {
        sock = stat("/run/udev/control", &st) == 0 && S_ISSOCK(st.st_mode);
        if (!sock) usleep(100000);
    }
    check(sock, "/run/udev/control is a socket");
    check(sock && (st.st_mode & 0777) == 0600 && st.st_uid == 0, "  mode 0600, root's");
    check(raw_ping(), "raw protocol: ping, end, then the server closes");
    timed("udevadm control --ping", 5);
    timed("udevadm control --reload", 5);
    timed("udevadm control --reload --log-level=info --property=HYDRA_TEST=1 --stop-exec-queue --start-exec-queue --children-max=4", 5);
    timed("udevadm control --exit", 5);
    timed("udevadm control --ping", 5); // still served after --exit
    timed("udevadm settle -t 20", 5);
    check(run("setpriv --reuid=65534 --regid=65534 --clear-groups udevadm control --ping 2>/dev/null", NULL) != 0, "a non-root caller is refused");
    // ---- udisks2-inhibit (GParted's wrapper) ----
    if (access("/usr/libexec/udisks2/udisks2-inhibit", X_OK) == 0) {
        timed("/usr/libexec/udisks2/udisks2-inhibit /bin/sh -c 'test -f /run/udev/rules.d/90-udisks-inhibit.rules'", 15);
        check(access("/run/udev/rules.d/90-udisks-inhibit.rules", F_OK) != 0, "  its rule is gone afterwards");
    } else {
        printf("skip udisks2-inhibit (not installed)\n");
    }
    // ---- a uevent file reopened through /proc/self/fd ----
    char ue[600];
    if (block_uevent(ue, sizeof ue)) {
        char before[512] = {0}, after[512] = {0};
        int f = open(ue, O_RDONLY);
        read(f, before, sizeof before - 1);
        close(f);
        int nl = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
        struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = 1};
        int bound = nl >= 0 && bind(nl, (struct sockaddr *)&a, sizeof a) == 0;
        int path = open(ue, O_PATH | O_CLOEXEC);
        char via[64];
        snprintf(via, sizeof via, "/proc/self/fd/%d", path);
        int w = open(via, O_WRONLY | O_CLOEXEC | O_NOCTTY);
        int wrote = w >= 0 && write(w, "change", 6) == 6;
        if (w >= 0) close(w);
        close(path);
        int got = 0;
        double end = now() + 5;
        while (bound && !got && now() < end) {
            struct pollfd p = {nl, POLLIN, 0};
            if (poll(&p, 1, 500) != 1) continue;
            char m[8192];
            ssize_t n = recv(nl, m, sizeof m - 1, 0);
            if (n > 0) {
                m[n] = 0;
                got = strncmp(m, "change@", 7) == 0;
            }
        }
        if (nl >= 0) close(nl);
        f = open(ue, O_RDONLY);
        read(f, after, sizeof after - 1);
        close(f);
        char what[700];
        snprintf(what, sizeof what, "%s written through %s (O_PATH, then O_WRONLY)", ue, "/proc/self/fd/N");
        check(wrote, what);
        check(got, "  a \"change\" event came");
        check(strcmp(before, after) == 0 && strncmp(after, "MAJOR=", 6) == 0, "  the file's text is unchanged");
    } else {
        printf("skip uevent reopen (no block device)\n");
    }
    // ---- the host name resolves ----
    struct utsname u;
    uname(&u);
    struct addrinfo *ai = NULL, hints = {.ai_family = AF_UNSPEC};
    char what[200];
    snprintf(what, sizeof what, "the host name \"%s\" resolves (/etc/hosts)", u.nodename);
    check(getaddrinfo(u.nodename, NULL, &hints, &ai) == 0, what);
    if (ai) freeaddrinfo(ai);
    timed("sudo -n true 2>&1 | grep -q 'unable to resolve' && exit 1 || exit 0", 10);
    printf("%s udevctl: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
