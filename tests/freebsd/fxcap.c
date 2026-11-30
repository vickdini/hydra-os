/*
 * fxcap: Capsicum checks for FreeBSD programs on Hydra (microkernel wave 13, Group FX).
 *
 *   fxcap [DIR]     (DIR: a writable scratch directory, default /tmp)
 *
 * Rights per descriptor (cap_rights_limit/get, dup, fork, SCM_RIGHTS, fcntl and ioctl lists,
 * openat below a limited directory and its inherited rights), capability mode (cap_enter,
 * cap_getmode; open, AT_FDCWD, absolute paths, "..", symbolic links out of the directory,
 * kill of another process, connect by address refused; the descriptors it holds still
 * work; pdfork/pdkill/pdwait). Prints "ok NAME" / "FAIL NAME ..."; last line
 * "FXCAP-DONE fails=N".
 * Build: clang-15 --target=x86_64-unknown-freebsd15.1 --sysroot=<root> -fuse-ld=lld -o fxcap fxcap.c
 *        (tools/personality/build-fxtests.sh)
 */
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/filio.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails;

static void check(const char *name, int ok, const char *fmt, long v)
{
    if (ok)
        printf("ok %s\n", name);
    else {
        printf("FAIL %s ", name);
        printf(fmt, v);
        printf(" (errno %d)\n", errno);
        fails++;
    }
    fflush(stdout);
}

/* Expects r == -1 with errno e. */
static void refused(const char *name, long r, int e)
{
    int got = errno;
    errno = got;
    check(name, r == -1 && got == e, "r=%ld", r);
}

static char dir[512];

static void path(char *out, const char *name)
{
    snprintf(out, 600, "%s/%s", dir, name);
}

/* The rights part: no capability mode */
static void rights(void)
{
    char p[600];
    cap_rights_t r, got;
    path(p, "f");
    int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
    check("open scratch file", fd >= 0, "fd=%ld", fd);
    check("write before limit", write(fd, "hello\n", 6) == 6, "%ld", 0);

    cap_rights_init(&r, CAP_READ, CAP_FSTAT, CAP_FCNTL, CAP_IOCTL);
    check("cap_rights_limit read+fstat+fcntl+ioctl", cap_rights_limit(fd, &r) == 0, "%ld", 0);
    errno = 0;
    refused("write without CAP_WRITE: ENOTCAPABLE", write(fd, "x", 1), ENOTCAPABLE);
    refused("lseek without CAP_SEEK: ENOTCAPABLE", lseek(fd, 0, SEEK_SET), ENOTCAPABLE);
    struct stat st;
    check("fstat with CAP_FSTAT", fstat(fd, &st) == 0 && st.st_size == 6, "size=%ld", (long)st.st_size);
    char b[8];
    check("pread without CAP_SEEK refused", pread(fd, b, 1, 0) == -1 && errno == ENOTCAPABLE, "%ld", 0);
    check("cap_rights_get", cap_rights_get(fd, &got) == 0 && cap_rights_is_set(&got, CAP_READ) && !cap_rights_is_set(&got, CAP_WRITE), "%ld", 0);
    cap_rights_init(&r, CAP_READ, CAP_WRITE);
    refused("cap_rights_limit cannot add rights", cap_rights_limit(fd, &r), ENOTCAPABLE);

    int d = dup(fd);
    refused("dup keeps the limit", write(d, "x", 1), ENOTCAPABLE);
    int d2 = dup2(fd, 40);
    refused("dup2 keeps the limit", write(d2, "x", 1), ENOTCAPABLE);
    int d3 = fcntl(fd, F_DUPFD, 50);
    refused("F_DUPFD keeps the limit", write(d3, "x", 1), ENOTCAPABLE);
    close(d2);
    int fresh = open(p, O_RDWR);
    check("a new descriptor in a reused slot has all rights", fresh >= 0 && write(fresh, "y", 1) == 1, "fd=%ld", fresh);
    close(fresh);

    /* fcntl list */
    check("cap_fcntls_limit GETFL", cap_fcntls_limit(fd, CAP_FCNTL_GETFL) == 0, "%ld", 0);
    check("F_GETFL allowed", fcntl(fd, F_GETFL) >= 0, "%ld", 0);
    refused("F_SETFL refused: ENOTCAPABLE", fcntl(fd, F_SETFL, O_NONBLOCK), ENOTCAPABLE);
    uint32_t fr = 0;
    check("cap_fcntls_get", cap_fcntls_get(fd, &fr) == 0 && fr == CAP_FCNTL_GETFL, "fr=%ld", fr);
    refused("cap_fcntls_limit cannot widen", cap_fcntls_limit(fd, CAP_FCNTL_ALL), ENOTCAPABLE);
    check("F_GETFD needs no right", fcntl(fd, F_GETFD) >= 0, "%ld", 0);

    /* ioctl list */
    unsigned long cmds[1] = { FIONREAD };
    check("cap_ioctls_limit FIONREAD", cap_ioctls_limit(fd, cmds, 1) == 0, "%ld", 0);
    int n = 0;
    check("FIONREAD allowed", ioctl(fd, FIONREAD, &n) == 0, "%ld", 0);
    int one = 1;
    refused("FIONBIO refused: ENOTCAPABLE", ioctl(fd, FIONBIO, &one), ENOTCAPABLE);
    unsigned long out[4];
    check("cap_ioctls_get = 1", cap_ioctls_get(fd, out, 4) == 1 && out[0] == FIONREAD, "%ld", 0);
    int plain = open(p, O_RDONLY);
    check("cap_ioctls_get of an unlimited descriptor: CAP_IOCTLS_ALL", cap_ioctls_get(plain, out, 4) == CAP_IOCTLS_ALL, "%ld", 0);
    close(plain);

    /* fork */
    pid_t c = fork();
    if (c == 0) {
        _exit(write(fd, "x", 1) == -1 && errno == ENOTCAPABLE ? 0 : 1);
    }
    int s = -1;
    waitpid(c, &s, 0);
    check("fork's child has the parent's limits", WIFEXITED(s) && WEXITSTATUS(s) == 0, "status=%ld", s);

    /* SCM_RIGHTS */
    int sv[2];
    check("socketpair", socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "%ld", 0);
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof cbuf);
    struct iovec io = { "m", 1 };
    struct msghdr m = { 0 };
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof cbuf;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    check("sendmsg SCM_RIGHTS", sendmsg(sv[0], &m, 0) == 1, "%ld", 0);
    char ch;
    io.iov_base = &ch;
    memset(cbuf, 0, sizeof cbuf);
    m.msg_controllen = sizeof cbuf;
    int rfd = -1;
    if (recvmsg(sv[1], &m, 0) == 1 && (cm = CMSG_FIRSTHDR(&m)) && cm->cmsg_type == SCM_RIGHTS)
        memcpy(&rfd, CMSG_DATA(cm), sizeof(int));
    check("recvmsg SCM_RIGHTS", rfd >= 0, "rfd=%ld", rfd);
    refused("a passed descriptor keeps its limits", write(rfd, "x", 1), ENOTCAPABLE);
    check("a passed descriptor keeps its rights", cap_rights_get(rfd, &got) == 0 && cap_rights_is_set(&got, CAP_FSTAT) && !cap_rights_is_set(&got, CAP_WRITE), "%ld", 0);
    close(rfd);
    close(sv[0]);
    close(sv[1]);
    close(fd);
    close(d);
    close(d3);

    /* a limited directory: lookups stay below it, new descriptors take its rights */
    path(p, "sub");
    mkdir(p, 0755);
    path(p, "sub/g");
    int g = open(p, O_RDWR | O_CREAT, 0644);
    write(g, "g\n", 2);
    close(g);
    path(p, "sub");
    int dfd = open(p, O_RDONLY | O_DIRECTORY);
    cap_rights_init(&r, CAP_LOOKUP, CAP_READ, CAP_FSTAT, CAP_FSTATAT);
    check("limit a directory to lookup+read+fstat", dfd >= 0 && cap_rights_limit(dfd, &r) == 0, "%ld", 0);
    int f2 = openat(dfd, "g", O_RDONLY);
    check("openat below the directory", f2 >= 0, "fd=%ld", f2);
    check("its rights are the directory's", cap_rights_get(f2, &got) == 0 && cap_rights_is_set(&got, CAP_LOOKUP) && !cap_rights_is_set(&got, CAP_WRITE), "%ld", 0);
    close(f2);
    refused("openat for writing without CAP_WRITE", openat(dfd, "g", O_WRONLY), ENOTCAPABLE);
    refused("openat .. above a limited directory", openat(dfd, "../f", O_RDONLY), ENOTCAPABLE);
    refused("openat of an absolute path below a limited directory", openat(dfd, "/etc/passwd", O_RDONLY), ENOTCAPABLE);
    check("fstatat below the directory", fstatat(dfd, "g", &st, 0) == 0 && st.st_size == 2, "%ld", 0);
    close(dfd);
}

/* Capability mode, in a child */
static const char *argv_linux;

static int capmode(void)
{
    char p[600];
    path(p, "sub");
    int dfd = open(p, O_RDONLY | O_DIRECTORY);
    path(p, "sub/lnk");
    unlink(p);
    symlink("/etc", p);
    path(p, "f");
    int fd = open(p, O_RDONLY);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    /* (review) a symlink loop below the directory; a Linux program to fexecve; a datagram
     * socket for sendmsg with an address */
    path(p, "sub/loop");
    unlink(p);
    symlink("loop", p);
    int lin = argv_linux ? open(argv_linux, O_RDONLY | O_EXEC) : -1;
    int us = socket(AF_INET, SOCK_DGRAM, 0);
    u_int mode = 7;
    check("cap_getmode before: 0", cap_getmode(&mode) == 0 && mode == 0, "mode=%ld", mode);
    check("cap_enter", cap_enter() == 0, "%ld", 0);
    check("cap_getmode after: 1", cap_getmode(&mode) == 0 && mode == 1, "mode=%ld", mode);
    check("cap_sandboxed", cap_sandboxed(), "%ld", 0);
    refused("open of a path: ECAPMODE", open("/etc/passwd", O_RDONLY), ECAPMODE);
    refused("openat from AT_FDCWD: ECAPMODE", openat(AT_FDCWD, "f", O_RDONLY), ECAPMODE);
    refused("openat of an absolute path: ENOTCAPABLE", openat(dfd, "/etc/passwd", O_RDONLY), ENOTCAPABLE);
    refused("openat ..: ENOTCAPABLE", openat(dfd, "../f", O_RDONLY), ENOTCAPABLE);
    refused("openat through a symlink out: ENOTCAPABLE", openat(dfd, "lnk/passwd", O_RDONLY), ENOTCAPABLE);
    int g = openat(dfd, "./g", O_RDONLY);
    check("openat below the directory works", g >= 0, "fd=%ld", g);
    char b[8] = { 0 };
    check("read of a held descriptor works", read(fd, b, 5) == 5 && memcmp(b + 1, "ello", 4) == 0, "%ld", 0);
    refused("kill of another process: ECAPMODE", kill(getppid(), 0), ECAPMODE);
    check("kill of itself works", kill(getpid(), 0) == 0, "%ld", 0);
    struct sockaddr_in sin = { 0 };
    sin.sin_len = sizeof sin;
    sin.sin_family = AF_INET;
    sin.sin_port = htons(9);
    sin.sin_addr.s_addr = htonl(0x7f000001);
    refused("connect by address: ECAPMODE", connect(s, (struct sockaddr *)&sin, sizeof sin), ECAPMODE);
    refused("bind by address: ECAPMODE", bind(s, (struct sockaddr *)&sin, sizeof sin), ECAPMODE);
    char ost[32];
    size_t len = sizeof ost;
    check("sysctl read works", sysctlbyname("kern.ostype", ost, &len, NULL, 0) == 0, "%ld", 0);
    int v = 1;
    refused("sysctl write: ECAPMODE", sysctlbyname("kern.hostname", NULL, NULL, "x", 1), ECAPMODE);
    (void)v;
    char cwd[256];
    check("getcwd refused", getcwd(cwd, sizeof cwd) == NULL, "%ld", 0);
    /* children inherit capability mode; process descriptors work */
    int pd = -1;
    pid_t c = pdfork(&pd, 0);
    if (c == 0) {
        u_int m2 = 0;
        cap_getmode(&m2);
        _exit(m2 == 1 && open("/etc/passwd", O_RDONLY) == -1 && errno == ECAPMODE ? 7 : 1);
    }
    check("pdfork in capability mode", c > 0 && pd >= 0, "pid=%ld", c);
    int st = -1;
    int w = pdwait(pd, &st, 0, NULL, NULL);
    check("pdwait: the child inherited capability mode", w == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 7, "status=%ld", st);
    pid_t c2 = pdfork(&pd, 0);
    if (c2 == 0) {
        pause();
        _exit(0);
    }
    check("pdkill", pdkill(pd, SIGKILL) == 0, "%ld", 0);
    st = -1;
    w = pdwait(pd, &st, 0, NULL, NULL);
    check("pdwait after pdkill", w == 0 && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "status=%ld", st);
    /* (review) */
    struct sockaddr_in to = { .sin_len = sizeof to, .sin_family = AF_INET, .sin_port = htons(9) };
    to.sin_addr.s_addr = htonl(0x7f000001);
    struct iovec io = { "x", 1 };
    struct msghdr mh = { 0 };
    mh.msg_name = &to;
    mh.msg_namelen = sizeof to;
    mh.msg_iov = &io;
    mh.msg_iovlen = 1;
    refused("sendmsg with an address: ECAPMODE", sendmsg(us, &mh, 0), ECAPMODE);
    errno = 0;
    long lr = openat(dfd, "loop", O_RDONLY);
    check("a symlink loop below the directory is refused (the walk's error, not a pass)", lr == -1 && errno == ELOOP, "r=%ld", lr);
    if (lin >= 0) {
        char *av[] = { "fxlinux", NULL };
        char *ev[] = { NULL };
        errno = 0;
        long fr = fexecve(lin, av, ev);
        check("fexecve of a Linux program refused", fr == -1, "r=%ld", fr);
    }
    return 0;
}

/* (review) the last close of a process descriptor kills the process, unless PD_DAEMON */
static void pdclose(void)
{
    for (int daemon = 0; daemon <= 1; daemon++) {
        int p[2];
        pipe(p);
        int pd = -1;
        pid_t c = pdfork(&pd, daemon ? PD_DAEMON : 0);
        if (c == 0) {
            close(p[0]);
            for (;;) {
                write(p[1], "x", 1);
                usleep(100000);
            }
        }
        close(p[1]);
        char b;
        read(p[0], &b, 1);
        close(pd);
        /* drain for 1.5 s: EOF means the child died */
        int eof = 0;
        for (int i = 0; i < 15 && !eof; i++) {
            struct pollfd pf = { p[0], POLLIN, 0 };
            if (poll(&pf, 1, 100) > 0 && read(p[0], &b, 1) == 0)
                eof = 1;
        }
        if (daemon) {
            check("PD_DAEMON: the child outlives its descriptor's close", !eof, "%ld", eof);
            kill(c, SIGKILL);
            waitpid(c, NULL, 0);
        } else {
            check("the last close of a process descriptor kills the child", eof, "%ld", eof);
        }
        close(p[0]);
    }
}

int main(int argc, char **argv)
{
    snprintf(dir, sizeof dir, "%s/fxcap.%d", argc > 1 ? argv[1] : "/tmp", (int)getpid());
    mkdir(dir, 0755);
    argv_linux = argc > 2 ? argv[2] : NULL;
    rights();
    pdclose();
    /* reopening a limited descriptor through /dev/fd/N must not widen it (review) */
    {
        char p2[600];
        path(p2, "ro");
        int fd = open(p2, O_RDWR | O_CREAT, 0644);
        cap_rights_t r;
        cap_rights_init(&r, CAP_READ, CAP_FSTAT);
        cap_rights_limit(fd, &r);
        char dev[32];
        snprintf(dev, sizeof dev, "/dev/fd/%d", fd);
        errno = 0;
        refused("open /dev/fd/N for writing when N is read-only: ENOTCAPABLE", open(dev, O_RDWR), ENOTCAPABLE);
        close(fd);
    }
    fflush(stdout);
    pid_t c = fork();
    if (c == 0) {
        capmode();
        fflush(stdout);
        _exit(fails);
    }
    int s = -1;
    waitpid(c, &s, 0);
    if (!WIFEXITED(s))
        check("capability-mode child ended", 0, "status=%ld", s);
    else
        fails += WEXITSTATUS(s);
    char cmd[700];
    snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    system(cmd);
    printf("FXCAP-DONE fails=%d\n", fails);
    return fails != 0;
}
