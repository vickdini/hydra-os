/*
 * fbsdrun: FreeBSD programs in the FreeBSD root (microkernel wave 12, Group FK): the
 * milestones of docs/personality-design.md 4.6 that the kernel side reaches.
 *
 *   fbsdrun [DIR]    (as root: it chroots; DIR holds fbrawsys and fbsdthr, default /tmp)
 *
 * The FreeBSD root is /freebsd of the Ubuntu root (tools/personality/install-freebsd-root.sh).
 * Without it every check is skipped ("SKIP"), so the suite passes on a pool that has none.
 * Each program runs in a child that chroots into /freebsd, with its output in a pipe:
 *   M1  /tmp/fbrawsys          (static, no C library: raw calls, carry flag)  -> RAWSYS-DONE
 *   M2  /rescue/echo hi        (static, FreeBSD's C library)                  -> "hi"
 *   M3  /bin/echo hi           (dynamic, through /libexec/ld-elf.so.1)        -> "hi"
 *   thr /tmp/fbsdthr           (libthr: threads, mutexes, condition variables, semaphores,
 *                               TLS, SA_SIGINFO + ucontext, sigaltstack, pthread_cancel)
 *                                                                          -> FBSDTHR-DONE 0
 *   M4 /bin/sh -c 'ls -l /; cat /etc/motd' (wave 12 stage 2, Group FS): sizes, owners and
 *      times of `ls -l` checked against the files' stat; /etc/motd as FreeBSD's rc makes it
 *   M5 /tmp/fbsdinfo (sysctl, stat, getdirentries, bidirectional pipes) and fbsdthr above
 *   tools: ps aux, top -b -d 1, df -h, id, uname -a, date +%s, and vi in a pseudo-terminal
 *      (insert a line, :wq, the file has it)
 * DIR also holds fbinfo (FreeBSD's fbsdinfo, the suite's fbinfo.elf) and (wave 13, Group FG)
 * fbsdshm.elf (tests/freebsd/fbsdshm.c: memfd/shm_open2/seals/SCM_RIGHTS/LOCAL_PEERCRED).
 * Prints "ok NAME" / "FAIL NAME ..."; last line "FBSDRUN-DONE fails=N" (or "... skipped").
 * Build: gcc -O1 -w -o fbsdrun.elf fbsdrun_test.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sched.h>
#include <setjmp.h>
#include <sys/mount.h>
#include <sys/sysmacros.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>

#define ROOT "/freebsd"
static int fails;
/* wave13 GFW: what fbsdwine said about GiB slot 2 (shown on the last line, in the suite's log) */
static const char *slot2 = "GiB slot 2 not checked";
/* wave13 GFG: when set, run() binds this directory onto ROOT/tmp/fgbind first, in a mount
 * namespace of the child's own (as the freebsd launcher binds /run/user/UID) */
static const char *bind_dir;

/* Runs argv[0] inside ROOT with a timeout; its stdout+stderr in out (NUL-terminated).
 * Returns the wait status, or -1. */
static int run(char *const argv[], char *out, size_t cap, int timeout)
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
        if (bind_dir && (unshare(CLONE_NEWNS) < 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 || mount(bind_dir, ROOT "/tmp/fgbind", NULL, MS_BIND, NULL) < 0)) {
            perror("bind");
            _exit(125);
        }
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
    size_t n = 0;
    time_t end = time(NULL) + timeout;
    fcntl(p[0], F_SETFL, O_NONBLOCK);
    int st = -1;
    for (;;) {
        ssize_t r = read(p[0], out + n, cap - 1 - n);
        if (r > 0) {
            n += r;
            if (n >= cap - 1)
                n = cap - 2;
            continue;
        }
        if (r == 0)
            break;
        if (time(NULL) > end) {
            kill(c, SIGKILL);
            break;
        }
        usleep(20000);
    }
    out[n] = 0;
    close(p[0]);
    waitpid(c, &st, 0);
    return st;
}

/* Runs argv inside ROOT on a new pseudo-terminal (24x80, TERM=xterm), types `keys` once
 * `ready` shows up in the output, and waits for the end; the output in out. */
static int run_pty(char *const argv[], const char *ready, const char *keys, char *out, size_t cap, int timeout)
{
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0 || grantpt(m) < 0 || unlockpt(m) < 0)
        return -1;
    char *sname = ptsname(m);
    struct winsize ws = { 24, 80, 0, 0 };
    ioctl(m, TIOCSWINSZ, &ws);
    pid_t c = fork();
    if (c == 0) {
        setsid();
        int s = open(sname, O_RDWR);
        if (s < 0)
            _exit(125);
        ioctl(s, TIOCSCTTY, 0);
        dup2(s, 0);
        dup2(s, 1);
        dup2(s, 2);
        if (s > 2)
            close(s);
        close(m);
        if (chroot(ROOT) < 0 || chdir("/") < 0)
            _exit(126);
        char *envp[] = { "PATH=/sbin:/bin:/usr/sbin:/usr/bin", "HOME=/root", "TERM=xterm", NULL };
        execve(argv[0], argv, envp);
        _exit(127);
    }
    fcntl(m, F_SETFL, O_NONBLOCK);
    size_t n = 0;
    int typed = 0, st = -1;
    out[0] = 0;
    time_t end = time(NULL) + timeout;
    for (;;) {
        ssize_t r = read(m, out + n, cap - 1 - n);
        if (r > 0) {
            n += r;
            if (n >= cap - 1)
                n = cap / 2; /* keep reading: the end matters */
            out[n] = 0;
        }
        if (!typed && strstr(out, ready)) {
            usleep(300000);
            write(m, keys, strlen(keys));
            typed = 1;
        }
        if (waitpid(c, &st, WNOHANG) == c)
            break;
        if (time(NULL) > end) {
            kill(c, SIGKILL);
            waitpid(c, &st, 0);
            break;
        }
        if (r <= 0)
            usleep(20000);
    }
    out[n] = 0;
    close(m);
    return st;
}

/* Squeezes runs of blanks in `in` into `out` (cap bytes). */
static void squeeze(const char *in, char *out, size_t cap)
{
    size_t k = 0;
    for (const char *p = in; *p && k < cap - 1; p++)
        if (!(*p == ' ' && k > 0 && out[k - 1] == ' '))
            out[k++] = *p;
    out[k] = 0;
}

/* Checks the `ls -l` line of file `path` (shown as `name`) in `out` against its stat: owner
 * root, group wheel, the size, the time as FreeBSD's ls prints it (UTC). */
static int ls_line_ok(const char *out, const char *path, const char *name)
{
    struct stat sb;
    if (lstat(path, &sb) < 0)
        return 0;
    char tbuf[32];
    struct tm tm;
    gmtime_r(&sb.st_mtime, &tm);
    time_t now = time(NULL);
    /* FreeBSD ls(1): SIXMONTHS = (365 / 2) * 86400 (182 days), recent if ftime + SIXMONTHS > now && ftime < now + SIXMONTHS */
    if (sb.st_mtime + (365 / 2) * 86400 > now && sb.st_mtime < now + (365 / 2) * 86400)
        strftime(tbuf, sizeof tbuf, "%b %e %H:%M", &tm);
    else
        strftime(tbuf, sizeof tbuf, "%b %e %Y", &tm);
    char want[160], wq[160];
    snprintf(want, sizeof want, " root wheel %lld %s %s\n", (long long)sb.st_size, tbuf, name);
    squeeze(want, wq, sizeof wq);
    static char sq[65536];
    squeeze(out, sq, sizeof sq);
    if (!strstr(sq, wq)) {
        printf("  (looked for \"%s\")\n", wq);
        return 0;
    }
    return 1;
}

static const char *desc(int st, char *b)
{
    if (st == -1)
        snprintf(b, 64, "not run");
    else if (WIFEXITED(st))
        snprintf(b, 64, "exit %d", WEXITSTATUS(st));
    else if (WIFSIGNALED(st))
        snprintf(b, 64, "signal %d", WTERMSIG(st));
    else
        snprintf(b, 64, "status %#x", st);
    return b;
}

static void check(const char *name, int ok, int st, const char *out)
{
    char b[64];
    if (ok) {
        printf("ok %s\n", name);
    } else {
        fails++;
        printf("FAIL %s: %s; output:\n%s\n", name, desc(st, b), out);
    }
}

/* wave13 GFW: whether rdfsbase, wrfsbase and wrgsbase all raise SIGILL in this process */
static sigjmp_buf fsgs_jb;
static void fsgs_ill(int s) { siglongjmp(fsgs_jb, 1); }
static int fsgs_one(int which)
{
    unsigned long v = 0;
    if (sigsetjmp(fsgs_jb, 1))
        return 1;
    if (which == 0)
        __asm__ volatile("rdfsbase %0" : "=r"(v));
    else if (which == 1)
        __asm__ volatile("rdfsbase %0\n\twrfsbase %0" : "=&r"(v));
    else
        __asm__ volatile("rdgsbase %0\n\twrgsbase %0" : "=&r"(v));
    return 0;
}
static int fsgs_traps(void)
{
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fsgs_ill;
    sigaction(SIGILL, &sa, &old);
    int r = fsgs_one(0) && fsgs_one(1) && fsgs_one(2);
    sigaction(SIGILL, &old, NULL);
    return r;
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

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : "/tmp";
    static char out[65536];
    char path[512];
    setvbuf(stdout, NULL, _IONBF, 0);
    if (access(ROOT "/libexec/ld-elf.so.1", X_OK) != 0) {
        printf("SKIP: no FreeBSD root at " ROOT " (tools/personality/install-freebsd-root.sh)\n");
        printf("FBSDRUN-DONE skipped\n");
        return 0;
    }
    mkdir(ROOT "/tmp", 01777);
    snprintf(path, sizeof path, "%s/fbrawsys", dir);
    copy(path, ROOT "/tmp/fbrawsys");
    snprintf(path, sizeof path, "%s/fbsdthr", dir);
    copy(path, ROOT "/tmp/fbsdthr");

    char *m1[] = { "/tmp/fbrawsys", NULL };
    int st = run(m1, out, sizeof out, 20);
    check("M1 rawsys (static, raw calls)", st == 0 && strstr(out, "RAWSYS-DONE"), st, out);

    char *m2[] = { "/rescue/echo", "hi", NULL };
    st = run(m2, out, sizeof out, 20);
    check("M2 /rescue/echo hi (static, libc)", st == 0 && strcmp(out, "hi\n") == 0, st, out);

    char *m3[] = { "/bin/echo", "hi", NULL };
    st = run(m3, out, sizeof out, 30);
    check("M3 /bin/echo hi (dynamic, rtld)", st == 0 && strcmp(out, "hi\n") == 0, st, out);

    char *th[] = { "/tmp/fbsdthr", NULL };
    st = run(th, out, sizeof out, 60);
    check("threads: fbsdthr (libthr)", st == 0 && strstr(out, "FBSDTHR-DONE 0"), st, out);
    if (st == 0 && strstr(out, "FBSDTHR-DONE 0"))
        printf("%s", out);

    /* wave12 GFS: milestones 4 and 5, the tools */
    /* /etc/motd as FreeBSD's rc.d/motd makes it at boot: /var/run/motd from the template */
    if (access(ROOT "/etc/motd", R_OK) != 0) {
        mkdir(ROOT "/var/run", 0755);
        copy(ROOT "/etc/motd.template", ROOT "/var/run/motd");
        chmod(ROOT "/var/run/motd", 0644);
        unlink(ROOT "/etc/motd");
        symlink("../var/run/motd", ROOT "/etc/motd");
    }
    char *m4[] = { "/bin/sh", "-c", "ls -l /; cat /etc/motd", NULL };
    st = run(m4, out, sizeof out, 30);
    static char motd[8192];
    int mf = open(ROOT "/etc/motd", O_RDONLY);
    ssize_t ml = mf >= 0 ? read(mf, motd, sizeof motd - 1) : -1;
    if (mf >= 0)
        close(mf);
    motd[ml > 0 ? ml : 0] = 0;
    int m4ok = st == 0 && ls_line_ok(out, ROOT "/COPYRIGHT", "COPYRIGHT") && strstr(out, "drwxr-xr-x") && ml > 0 && strstr(out, motd) && !strstr(out, "not implemented");
    check("M4 /bin/sh -c 'ls -l /; cat /etc/motd' (sizes, owners, times)", m4ok, st, out);

    snprintf(path, sizeof path, "%s/fbinfo", dir);
    copy(path, ROOT "/tmp/fbsdinfo");
    char *m5[] = { "/tmp/fbsdinfo", NULL };
    st = run(m5, out, sizeof out, 60);
    check("M5 fbsdinfo (sysctl, stat, getdirentries, bidirectional pipe)", st == 0 && strstr(out, "FBSDINFO-DONE 0"), st, out);

    char *ps[] = { "/bin/ps", "aux", NULL };
    st = run(ps, out, sizeof out, 30);
    char me[32];
    snprintf(me, sizeof me, " %d ", (int)getpid());
    check("ps aux", st == 0 && strstr(out, "USER") && strstr(out, "COMMAND") && strstr(out, me) && strstr(out, "/bin/ps aux"), st, out);

    char *top[] = { "/usr/bin/top", "-b", "-d", "1", NULL };
    st = run(top, out, sizeof out, 30);
    check("top -b -d 1", st == 0 && strstr(out, "load averages") && strstr(out, "processes:") && strstr(out, "Mem:") && strstr(out, "COMMAND"), st, out);

    char *df[] = { "/bin/df", "-h", NULL };
    st = run(df, out, sizeof out, 30);
    check("df -h", st == 0 && strstr(out, "Mounted on") && strstr(out, "%    /"), st, out);

    char *id[] = { "/usr/bin/id", NULL };
    st = run(id, out, sizeof out, 30);
    check("id", st == 0 && strstr(out, "uid=0(root) gid=0(wheel)"), st, out);

    char *un[] = { "/usr/bin/uname", "-a", NULL };
    st = run(un, out, sizeof out, 30);
    check("uname -a", st == 0 && strncmp(out, "FreeBSD ", 8) == 0 && strstr(out, "15.1-RELEASE") && strstr(out, "amd64"), st, out);

    char *dt[] = { "/bin/date", "+%s", NULL };
    st = run(dt, out, sizeof out, 30);
    long long t = atoll(out), tn = (long long)time(NULL);
    check("date +%s (the time within 10 s)", st == 0 && t > tn - 10 && t <= tn + 10, st, out);

    unlink(ROOT "/tmp/vitest.txt");
    char *vi[] = { "/usr/bin/vi", "/tmp/vitest.txt", NULL };
    st = run_pty(vi, "vitest.txt", "ihello from vi\033:wq\r", out, sizeof out, 40);
    int vf = open(ROOT "/tmp/vitest.txt", O_RDONLY);
    char vb[64];
    ssize_t vn = vf >= 0 ? read(vf, vb, sizeof vb - 1) : 0;
    vb[vn > 0 ? vn : 0] = 0;
    if (vf >= 0)
        close(vf);
    check("vi in a pseudo-terminal (insert, :wq)", st == 0 && strcmp(vb, "hello from vi\n") == 0, st, out);

    /* wave13 GFG: shared memory as Wayland clients use it (memfd, shm_open2, seals, named
     * objects, SCM_RIGHTS, LOCAL_PEERCRED): DIR/fbsdshm.elf (the suite copies it there) */
    snprintf(path, sizeof path, "%s/fbsdshm.elf", dir);
    if (copy(path, ROOT "/tmp/fbsdshm") == 0) {
        char *sh[] = { "/tmp/fbsdshm", NULL };
        st = run(sh, out, sizeof out, 60);
        check("fbsdshm (memfd, shm_open2, seals, SCM_RIGHTS, LOCAL_PEERCRED)", st == 0 && strstr(out, "FBSDSHM-DONE fails=0"), st, out);
        /* A Linux program's socket outside the FreeBSD root, reached through a bind mount
         * (as KWin's wayland-0 through /run/user/UID): the FreeBSD side connects with its
         * own sockaddr_un layout and checks LOCAL_PEERCRED; this side checks SO_PEERCRED */
        mkdir("/tmp/fgsock", 0755);
        mkdir(ROOT "/tmp/fgbind", 0755);
        unlink("/tmp/fgsock/s");
        int l = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un sa = { 0 };
        sa.sun_family = AF_UNIX;
        strcpy(sa.sun_path, "/tmp/fgsock/s");
        int ok = l >= 0 && bind(l, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(l, 1) == 0;
        pid_t srv = ok ? fork() : -1;
        if (srv == 0) {
            alarm(60);
            int a = accept(l, NULL, NULL);
            struct ucred uc;
            socklen_t ul = sizeof uc;
            char buf[16] = { 0 };
            if (a < 0 || getsockopt(a, SOL_SOCKET, SO_PEERCRED, &uc, &ul) < 0 || read(a, buf, 5) != 5 || strcmp(buf, "hello") != 0)
                _exit(2);
            write(a, uc.uid == geteuid() && uc.pid > 0 ? "ok" : "no", 2);
            _exit(uc.uid == geteuid() && uc.pid > 0 ? 0 : 3);
        }
        close(l);
        char *sb[] = { "/tmp/fbsdshm", "/tmp/fgbind/s", NULL };
        bind_dir = "/tmp/fgsock";
        st = ok ? run(sb, out, sizeof out, 60) : -1;
        bind_dir = NULL;
        int sst = -1;
        if (srv > 0)
            waitpid(srv, &sst, 0);
        check("fbsdshm: a Linux socket through a bind mount (FreeBSD sockaddr_un, peer credentials both ways)", st == 0 && strstr(out, "FBSDSHM-DONE fails=0") && WIFEXITED(sst) && WEXITSTATUS(sst) == 0, st, out);
        unlink("/tmp/fgsock/s");

        /* Hydra's DRM device with FreeBSD's ioctl encoding (display-server translates for
         * FreeBSD callers): the node as the freebsd root install makes it */
        mkdir(ROOT "/dev/dri", 0755);
        struct stat ds;
        if (stat("/dev/dri/card0", &ds) == 0 && stat(ROOT "/dev/dri/card0", &ds) != 0)
            mknod(ROOT "/dev/dri/card0", S_IFCHR | 0660, makedev(226, 0));
        if (stat(ROOT "/dev/dri/card0", &ds) == 0) {
            char *dr[] = { "/tmp/fbsdshm", "drm", NULL };
            st = run(dr, out, sizeof out, 60);
            check("fbsdshm drm (card0 with FreeBSD ioctl numbers: VERSION, GET_CAP, dumb buffer)", st == 0 && strstr(out, "FBSDSHM-DONE fails=0"), st, out);
        } else {
            printf("SKIP fbsdshm drm: no /dev/dri/card0\n");
        }
    } else {
        check("fbsdshm: no DIR/fbsdshm.elf (add fbsdshm to the suite's EXTRA_TESTS)", 0, -1, "");
    }

    /* wave13 GFW: what FreeBSD's Wine needs, without Wine: FreeBSD's selectors, the LDT
     * (sysarch I386_SET_LDT/GET_LDT), 32-bit code through an LDT selector, a signal in
     * 32-bit code resumed by sigreturn, wrfsbase, low MAP_FIXED/MAP_32BIT:
     * DIR/fbsdwine.elf (tests/freebsd/fbsdwine.c; the suite copies it there) */
    snprintf(path, sizeof path, "%s/fbsdwine.elf", dir);
    if (copy(path, ROOT "/tmp/fbsdwine") == 0) {
        char *fw[] = { "/tmp/fbsdwine", NULL };
        st = run(fw, out, sizeof out, 60);
        check("fbsdwine (FreeBSD selectors, LDT, 32-bit code, signal context in 32-bit code, wrfsbase, low mmap)", st == 0 && strstr(out, "FBSDWINE-DONE fails=0"), st, out);
        slot2 = strstr(out, "SLOT2 free") ? "GiB slot 2 free: WoW64 can run" : strstr(out, "SLOT2 the kernel") ? "GiB slot 2 is the kernel's: no WoW64 here" : "GiB slot 2 not reported";
        /* wave13 GFW review item 11: forged contexts to sigreturn are refused or sanitized */
        char *bc[] = { "/tmp/fbsdwine", "badctx", NULL };
        st = run(bc, out, sizeof out, 60);
        check("fbsdwine badctx (forged sigreturn contexts: refused or sanitized)", st == 0 && strstr(out, "BADCTX-DONE fails=0"), st, out);
        /* wave13 GFW review item 9: CR4.FSGSBASE is the FreeBSD task's only: after a FreeBSD
         * program used wrfsbase on a CPU, a Linux program there gets SIGILL for it (this
         * process, pinned to the same CPU), and so does a Linux program a FreeBSD one execs */
        snprintf(path, sizeof path, "%s/fsgsprobe.elf", dir);
        int probe = copy(path, ROOT "/tmp/fsgsprobe") == 0;
        unsigned a, b, c, d;
        __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(7), "c"(0));
        if (!(b & 1)) {
            printf("SKIP fsgsbase: the CPU has no FSGSBASE\n");
        } else {
            /* (Hydra does not pin tasks: the FreeBSD program and this one run where the
             * scheduler puts them, so it is done 30 times and the CPUs seen are counted;
             * every Linux probe must trap, on whichever CPU FreeBSD's ran before) */
            int runs = 0, trapped_all = 1, seen = 0, exec_ok = 1;
            for (int i = 0; i < 30; i++) {
                char *wf[] = { "/tmp/fbsdwine", "wrfs", NULL };
                st = run(wf, out, sizeof out, 30);
                if (st == 0 && strstr(out, "WRFS done"))
                    runs++;
                int cpu = sched_getcpu();
                if (cpu >= 0 && cpu < 32)
                    seen |= 1 << cpu;
                if (!fsgs_traps())
                    trapped_all = 0;
                if (probe && i % 5 == 0) {
                    char *we[] = { "/tmp/fbsdwine", "wrfs", "/tmp/fsgsprobe", NULL };
                    st = run(we, out, sizeof out, 30);
                    if (!(st == 0 && strstr(out, "WRFS done") && strstr(out, "FSGSPROBE ok")))
                        exec_ok = 0;
                }
            }
            char what[200];
            snprintf(what, sizeof what, "FSGSBASE off for Linux after FreeBSD's wrfsbase (30 rounds: FreeBSD's ran %d, every Linux probe trapped %d, CPUs seen %#x)", runs, trapped_all, seen);
            check(what, runs == 30 && trapped_all, 0, out);
            if (probe)
                check("FSGSBASE off in a Linux program a FreeBSD one execs (6 rounds)", exec_ok, st, out);
            if (!probe)
                check("fsgsbase: no DIR/fsgsprobe.elf (add fsgsprobe to the suite's EXTRA_TESTS)", 0, -1, "");
        }
    } else {
        check("fbsdwine: no DIR/fbsdwine.elf (add fbsdwine to the suite's EXTRA_TESTS)", 0, -1, "");
    }


    /* wave13 GFX begin: Capsicum (tests/freebsd/fxcap.c: rights, capability mode, process
     * descriptors) and base programs that enter capability mode through capsicum_helpers */
    snprintf(path, sizeof path, "%s/fxcap.elf", dir);
    if (copy(path, ROOT "/tmp/fxcap") == 0) {
        char lp[600];
        snprintf(lp, sizeof lp, "%s/fxescape.elf", dir);
        copy(lp, ROOT "/tmp/fxescape"); /* (a Linux program for fexecve in capability mode) */
        char *fx[] = { "/tmp/fxcap", "/tmp", "/tmp/fxescape", NULL };
        st = run(fx, out, sizeof out, 60);
        check("fxcap (Capsicum rights, capability mode, pdfork/pdwait)", st == 0 && strstr(out, "FXCAP-DONE fails=0"), st, out);
    } else {
        check("fxcap: no DIR/fxcap.elf (add fxcap to the suite's EXTRA_TESTS)", 0, -1, "");
    }
    {
        char *wc[] = { "/usr/bin/wc", "-l", "/etc/passwd", NULL };
        st = run(wc, out, sizeof out, 30);
        check("wc -l (enters capability mode)", st == 0 && strstr(out, "/etc/passwd") != NULL, st, out);
        char *ct[] = { "/bin/sh", "-c", "echo capsicum | /bin/cat", NULL };
        st = run(ct, out, sizeof out, 30);
        check("cat on a pipe (enters capability mode)", st == 0 && strstr(out, "capsicum") != NULL, st, out);
    }
    /* Jails (tests/freebsd/fxjail.c: jail -c, jexec, jls, ps inside, the jail's rules) */
    snprintf(path, sizeof path, "%s/fxjail.elf", dir);
    if (copy(path, ROOT "/tmp/fxjail") == 0) {
        char *fj[] = { "/tmp/fxjail", NULL };
        st = run(fj, out, sizeof out, 120);
        check("fxjail (jail -c, jexec, jls, ps inside, rules, jail -r)", st == 0 && strstr(out, "FXJAIL-DONE fails=0"), st, out);
    } else {
        check("fxjail: no DIR/fxjail.elf (add fxjail to the suite's EXTRA_TESTS)", 0, -1, "");
    }
    /* VNET jails (tests/freebsd/fxvnet.c: two jails over an epair, ping, fetch, the host) */
    snprintf(path, sizeof path, "%s/fxvnet.elf", dir);
    if (copy(path, ROOT "/tmp/fxvnet") == 0) {
        char *fv[] = { "/tmp/fxvnet", "2", NULL };
        st = run(fv, out, sizeof out, 180);
        check("fxvnet (VNET jails, epair, ping, fetch, host to jail)", st == 0 && strstr(out, "FXVNET-DONE fails=0"), st, out);
    } else {
        check("fxvnet: no DIR/fxvnet.elf (add fxvnet to the suite's EXTRA_TESTS)", 0, -1, "");
    }
    /* Linux network namespaces with stacks of their own (tests/linux/fxnetns_test.c, run
     * here as a Linux program: the suite's loop line is full) */
    snprintf(path, sizeof path, "%s/fxnetns.elf", dir);
    if (access(path, X_OK) == 0 || chmod(path, 0755) == 0) {
        char cmd[600];
        snprintf(cmd, sizeof cmd, "timeout 120 %s 2>&1", path);
        FILE *p = popen(cmd, "r");
        size_t n = p ? fread(out, 1, sizeof out - 1, p) : 0;
        out[n] = 0;
        st = p ? pclose(p) : -1;
        check("fxnetns (unshare -n: own loopback, veth pair to the host by netlink)", st == 0 && strstr(out, "FXNETNS-DONE fails=0"), st, out);
    } else {
        check("fxnetns: no DIR/fxnetns.elf (add fxnetns to the suite's EXTRA_TESTS)", 0, -1, "");
    }
    /* wave13 GKW: /proc magic links and the paths the kernel's walk answered until wave 13
     * (tests/linux/kwproc.c, a Linux program run here: the suite's loop line is full) */
    snprintf(path, sizeof path, "%s/kwproc.elf", dir);
    if (access(path, X_OK) == 0 || chmod(path, 0755) == 0) {
        char cmd[600];
        snprintf(cmd, sizeof cmd, "cd /tmp && timeout 180 %s 2>&1 | grep -a -E 'FAIL|KWPROC-DONE'", path);
        FILE *p = popen(cmd, "r");
        size_t n = p ? fread(out, 1, sizeof out - 1, p) : 0;
        out[n] = 0;
        st = p ? pclose(p) : -1;
        check("kwproc (magic links followed by lx-proc, /proc walks across namespaces, denied links, bwrap)", strstr(out, "KWPROC-DONE fails=0") != NULL, st, out);
    } else {
        check("kwproc: no DIR/kwproc.elf (add kwproc to the suite's EXTRA_TESTS)", 0, -1, "");
    }
    /* (review) a jailed root cannot reach outside: a static Linux program in a FreeBSD jail
     * (tests/linux/fxescape_test.c) tries open_by_handle_at on the host's root, chroot,
     * ptrace, process_vm_readv, pidfd_getfd, kill, setpriority, sched_getparam, prlimit on
     * this (host) process */
    snprintf(path, sizeof path, "%s/fxescape.elf", dir);
    if (copy(path, ROOT "/tmp/fxescape") == 0) {
        struct { unsigned int bytes; int type; unsigned char h[64]; } fh = { 64, 0 };
        int mnt = 0;
        char hex[200] = "";
        if (syscall(SYS_name_to_handle_at, AT_FDCWD, "/", &fh, &mnt, 0) == 0)
            for (unsigned i = 0; i < 8 + fh.bytes && i < 72; i++)
                sprintf(hex + 2 * i, "%02x", ((unsigned char *)&fh)[i]);
        char *jc[] = { "/usr/sbin/jail", "-c", "name=fxesc", "path=/", "persist", NULL };
        run(jc, out, sizeof out, 30);
        char pid[16];
        snprintf(pid, sizeof pid, "%d", (int)getpid());
        /* (wave17 G17-A review 2: this process's group's cgroup.procs, opened here and read in
         * the jail as descriptor 8: the text is made at the read, for the reader) */
        char grp[300] = "/";
        FILE *cf = fopen("/proc/self/cgroup", "r");
        if (cf) {
            char line[340];
            while (fgets(line, sizeof line, cf))
                if (!strncmp(line, "0::", 3)) {
                    line[strcspn(line, "\n")] = 0;
                    snprintf(grp, sizeof grp, "%s", line + 3);
                }
            fclose(cf);
        }
        char cgp[400];
        snprintf(cgp, sizeof cgp, "/sys/fs/cgroup%s/cgroup.procs", strcmp(grp, "/") ? grp : "");
        int cgfd = open(cgp, O_RDONLY);
        int cgm = cgfd >= 0;
        if (cgm && cgfd != 8) {
            dup2(cgfd, 8);
            close(cgfd);
        }
        if (!cgm)
            check("fxescape: open this group's cgroup.procs", 0, -1, cgp);
        char *je[] = { "/usr/sbin/jexec", "fxesc", "/tmp/fxescape", pid, hex[0] ? hex : "00", cgm ? "8" : NULL, NULL };
        /* (wave17 G17-A review: a pidfd of this process, opened outside the jail, goes in
         * as descriptor 9) */
        int pfd = syscall(434, getpid(), 0);
        if (pfd >= 0 && pfd != 9) {
            dup2(pfd, 9);
            close(pfd);
        } else if (pfd == 9) {
            fcntl(9, F_SETFD, 0);
        }
        st = run(je, out, sizeof out, 60);
        close(9);
        if (cgm)
            close(8);
        check("fxescape (a jailed root stays in its jail)", st == 0 && strstr(out, "FXESCAPE-DONE fails=0"), st, out);
        char *jr[] = { "/usr/sbin/jail", "-r", "fxesc", NULL };
        run(jr, out, sizeof out, 30);
    } else {
        check("fxescape: no DIR/fxescape.elf (add fxescape to the suite's EXTRA_TESTS)", 0, -1, "");
    }
    /* wave13 GFX end */

    /* wave13 GSA begin: cgroup v2 delegation and the systemd user-manager stand-in
     * (tests/linux/cgdeleg.c, a Linux program: the suite's loop line is full) */
    snprintf(path, sizeof path, "%s/cgdeleg.elf", dir);
    if (access(path, X_OK) == 0 || chmod(path, 0755) == 0) {
        char cmd[600];
        snprintf(cmd, sizeof cmd, "timeout 150 %s 2>&1", path);
        FILE *p = popen(cmd, "r");
        size_t n = p ? fread(out, 1, sizeof out - 1, p) : 0;
        out[n] = 0;
        st = p ? pclose(p) : -1;
        check("cgdeleg (cgroup delegation rules; hydra-systemd-user's scopes over busctl)", st == 0 && strstr(out, "CGDELEG-DONE fails=0"), st, out);
    } else {
        check("cgdeleg: no DIR/cgdeleg.elf (add cgdeleg to the suite's EXTRA_TESTS)", 0, -1, "");
    }
    /* wave13 GSA end */

    printf("FBSDRUN-DONE fails=%d (%s)\n", fails, slot2);
    return fails != 0;
}
