// Process view (wave 17 G17-A) bugs seen from a PID namespace:
//  (b) a FUSE request's pid is the requester as the mounter's PID namespace numbers it
//      (0 when it is outside that namespace), not its system-wide ID, also once the
//      process that mounted has exited (fusermount3);
//  (c) /proc/<n>/fd/N and /proc/<n>/fd/N/... name the caller's own descriptors when <n> is
//      its own number in its namespace, and not when <n> is its system-wide ID;
//  (h) (review H1) pidfd_open takes the caller's view: a process outside its namespace is
//      ESRCH, and pidfd_open(1) names the namespace's init.
// Run as root. Build: gcc -O1 -w -static -o viewbugs viewbugs_test.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) fails++;
}

struct in_header { uint32_t len, opcode; uint64_t unique, nodeid; uint32_t uid, gid, pid; uint16_t extlen, pad; };
struct out_header { uint32_t len; int32_t error; uint64_t unique; };
struct attr {
    uint64_t ino, size, blocks, atime, mtime, ctime;
    uint32_t atimensec, mtimensec, ctimensec, mode, nlink, uid, gid, rdev, blksize, flags;
};
struct entry_out { uint64_t nodeid, generation, entry_valid, attr_valid; uint32_t entry_valid_nsec, attr_valid_nsec; struct attr attr; };
struct attr_out { uint64_t attr_valid; uint32_t attr_valid_nsec, dummy; struct attr attr; };

static int fd;

static void reply(uint64_t unique, int err, const void *body, size_t n) {
    struct out_header h = {sizeof h + (err ? 0 : n), err, unique};
    struct iovec v[2] = {{&h, sizeof h}, {(void *)body, err ? 0 : n}};
    writev(fd, v, err || !n ? 1 : 2);
}

static void fill(uint64_t node, struct attr *a) {
    memset(a, 0, sizeof *a);
    a->ino = node;
    a->mode = node == 1 ? S_IFDIR | 0755 : S_IFREG | 0444;
    a->nlink = 1;
    a->size = node == 1 ? 0 : 16;
    a->blksize = 4096;
}

// One file, "pid": reading it gives the pid of the READ request, as text
static void serve(void) {
    static char buf[1 << 20 | 4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) exit(0);
        struct in_header *h = (void *)buf;
        char *arg = buf + sizeof *h;
        switch (h->opcode) {
        case 26: { // INIT
            uint32_t out[6] = {7, 12, 128 * 1024, 0, 0, 1 << 16};
            reply(h->unique, 0, out, sizeof out);
            break;
        }
        case 1: // LOOKUP
            if (h->nodeid != 1 || strcmp(arg, "pid")) reply(h->unique, -ENOENT, 0, 0);
            else {
                struct entry_out e = {0};
                e.nodeid = 2;
                fill(2, &e.attr);
                reply(h->unique, 0, &e, sizeof e);
            }
            break;
        case 2: case 42: break;
        case 3: { // GETATTR
            struct attr_out a = {0};
            fill(h->nodeid, &a.attr);
            reply(h->unique, 0, &a, sizeof a);
            break;
        }
        case 14: case 27: { // OPEN, OPENDIR (direct I/O: every read asks)
            uint32_t out[4] = {0, 0, 1, 0};
            reply(h->unique, 0, out, sizeof out);
            break;
        }
        case 15: { // READ
            char t[16];
            memset(t, ' ', sizeof t);
            int k = snprintf(t, sizeof t, "%u", h->pid);
            t[k] = ' ';
            uint64_t off = *(uint64_t *)(arg + 8);
            reply(h->unique, 0, t + (off < 16 ? off : 16), off < 16 ? 16 - off : 0);
            break;
        }
        default: reply(h->unique, h->opcode == 18 || h->opcode == 25 || h->opcode == 29 ? 0 : -ENOSYS, 0, 0);
        }
    }
}

// The pid the daemon saw for a read of the file by the caller; -1: no answer
static long seen_pid(void) {
    char t[32] = {0};
    int f = open("/tmp/viewbugs.mnt/pid", O_RDONLY);
    if (f < 0) return -1;
    ssize_t n = read(f, t, sizeof t - 1);
    close(f);
    return n > 0 ? strtol(t, 0, 10) : -1;
}

static int is_enoent(int r) { return r < 0 && errno == ENOENT; }

// Init of the new namespace: mounts the file system, then answers through the pipes
static void mounter(int up, int down) {
    char c;
    pid_t sys;
    read(down, &sys, sizeof sys); // its own system-wide ID, from the parent
    int r = 0;
    // (c) its own descriptors by its own number, not by its system-wide one
    int f = open("/tmp/viewbugs.f", O_RDWR | O_CREAT | O_TRUNC, 0644);
    int dir = open("/tmp", O_RDONLY | O_DIRECTORY);
    char p[96];
    snprintf(p, sizeof p, "/proc/1/fd/%d", f);
    int g = open(p, O_RDONLY);
    if (g < 0) r |= 1 << 0;
    close(g);
    snprintf(p, sizeof p, "/proc/%d/fd/%d", sys, f);
    if (sys > 3 && !is_enoent(open(p, O_RDONLY))) r |= 1 << 1;
    snprintf(p, sizeof p, "/proc/1/fd/%d/viewbugs.f", dir);
    g = open(p, O_RDONLY);
    if (g < 0) r |= 1 << 2;
    close(g);
    snprintf(p, sizeof p, "/proc/%d/fd/%d/viewbugs.f", sys, dir);
    if (sys > 3 && !is_enoent(open(p, O_RDONLY))) r |= 1 << 3;
    char l[256];
    if (readlink("/proc/1/exe", l, sizeof l) <= 0) r |= 1 << 4;
    snprintf(p, sizeof p, "/proc/%d/exe", sys);
    ssize_t ln = readlink(p, l, sizeof l - 1);
    int le = errno;
    if (sys > 3 && !(ln < 0 && le == ENOENT)) {
        r |= 1 << 5;
        l[ln > 0 ? ln : 0] = 0;
        struct stat ps;
        char d[64];
        snprintf(d, sizeof d, "/proc/%d", sys);
        int sr = stat(d, &ps);
        printf("     (init: readlink %s = %zd \"%s\" errno %d; stat %s = %d errno %d)\n", p, ln, l, ln < 0 ? le : 0, d, sr, sr < 0 ? errno : 0);
    }

    // (b) the mounter's file system, asked by the mounter and by a child of it
    fd = open("/dev/fuse", O_RDWR);
    char opts[128];
    snprintf(opts, sizeof opts, "fd=%d,rootmode=40000,user_id=0,group_id=0", fd);
    // (review M2: a helper mounts and exits before any request, as fusermount3 does: the
    // pids stay those of the mounter's view)
    pid_t mk = fd < 0 ? -1 : fork();
    if (mk == 0) _exit(mount("viewbugs", "/tmp/viewbugs.mnt", "fuse.viewbugs", MS_NOSUID | MS_NODEV, opts) ? 1 : 0);
    int ms = -1;
    if (mk > 0) waitpid(mk, &ms, 0);
    if (fd < 0 || !WIFEXITED(ms) || WEXITSTATUS(ms) != 0) {
        write(up, &r, sizeof r);
        _exit(9);
    }
    pid_t d = fork();
    if (d == 0) serve();
    close(fd);
    if (seen_pid() != 1) r |= 1 << 6;
    int q[2];
    pipe(q);
    pid_t k = fork();
    if (k == 0) {
        long s = seen_pid();
        _exit(s == getpid() ? 0 : 1);
    }
    int st;
    waitpid(k, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) r |= 1 << 7;
    write(up, &r, sizeof r);
    read(down, &c, 1); // the parent has read it too
    umount2("/tmp/viewbugs.mnt", MNT_DETACH);
    kill(d, SIGKILL);
    waitpid(d, 0, 0);
    _exit(0);
}

static volatile sig_atomic_t got_usr1;
static void on_usr1(int s) { got_usr1 = 1; }

// (h) in a namespace of its own: bit 1 pidfd_open(outside) not ESRCH, 2 pidfd_open(1)
// failed, 4 its fdinfo's Pid is not 1, 8 the init got no signal through it
static int pidfd_in_ns(pid_t outside) {
    pid_t x = fork();
    if (x == 0) {
        if (unshare(CLONE_NEWPID)) _exit(64);
        pid_t i = fork();
        if (i == 0) {
            // the namespace's init: a handler for SIGUSR1, its child asks
            signal(SIGUSR1, on_usr1);
            pid_t c = fork();
            if (c == 0) {
                int r = 0;
                errno = 0;
                long o = syscall(SYS_pidfd_open, outside, 0);
                if (!(o < 0 && errno == ESRCH)) r |= 1;
                long f = syscall(SYS_pidfd_open, 1, 0);
                if (f < 0) _exit(r | 2 | 4 | 8);
                char path[64], buf[512];
                snprintf(path, sizeof path, "/proc/self/fdinfo/%ld", f);
                int d = open(path, O_RDONLY);
                ssize_t n = d < 0 ? -1 : read(d, buf, sizeof buf - 1);
                buf[n > 0 ? n : 0] = 0;
                if (!strstr(buf, "Pid:\t1\n")) r |= 4;
                if (syscall(SYS_pidfd_send_signal, f, SIGUSR1, NULL, 0)) r |= 8;
                _exit(r);
            }
            int st;
            waitpid(c, &st, 0);
            int r = WIFEXITED(st) ? WEXITSTATUS(st) : 32;
            for (int k = 0; k < 200 && !got_usr1 && !(r & 8); k++) usleep(10000);
            if (!got_usr1) r |= 8;
            _exit(r);
        }
        int st;
        waitpid(i, &st, 0);
        _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 32);
    }
    int st;
    waitpid(x, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 32;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int h = pidfd_in_ns(getpid());
    check(h < 16 && !(h & 1), "(h) pidfd_open of a process outside the caller's PID namespace: ESRCH");
    check(h < 16 && !(h & 2), "(h) pidfd_open(1) in a PID namespace");
    check(h < 16 && !(h & 4), "(h) ... its fdinfo says Pid 1");
    check(h < 16 && !(h & 8), "(h) ... a signal through it reaches the namespace's init");
    if (h) printf("     (pidfd_in_ns: %d)\n", h);
    mkdir("/tmp/viewbugs.mnt", 0755);
    if (unshare(CLONE_NEWPID)) {
        check(0, "unshare(CLONE_NEWPID)");
        return 1;
    }
    int up[2], down[2];
    pipe(up);
    pipe(down);
    pid_t m = fork();
    if (m == 0) mounter(up[1], down[0]);
    write(down[1], &m, sizeof m);
    int r = -1;
    check(read(up[0], &r, sizeof r) == sizeof r, "the namespace's init answers");
    check(!(r & 1), "(c) /proc/1/fd/N: init's own descriptor");
    check(!(r & 2), "(c) /proc/<system-wide ID>/fd/N inside the namespace: ENOENT");
    check(!(r & 4), "(c) /proc/1/fd/<dir>/name: a path through init's own descriptor");
    check(!(r & 8), "(c) /proc/<system-wide ID>/fd/<dir>/name inside the namespace: ENOENT");
    check(!(r & 16), "(c) readlink /proc/1/exe in the namespace");
    check(!(r & 32), "(c) readlink /proc/<system-wide ID>/exe inside the namespace: ENOENT");
    check(!(r & 64), "(b) FUSE request pid of the daemon's parent (init of its namespace): 1");
    check(!(r & 128), "(b) FUSE request pid of a child in the namespace: its number there");
    long s = seen_pid();
    check(s == 0, "(b) FUSE request pid of a process outside the mounter's namespace: 0");
    if (s != 0) printf("     (it saw %ld; this process is %d)\n", s, getpid());
    write(down[1], "x", 1);
    int st;
    waitpid(m, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "init exits");
    unlink("/tmp/viewbugs.f");
    rmdir("/tmp/viewbugs.mnt");
    printf("VIEWBUGS %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
