/*
 * fxescape: a jailed root must not reach outside its jail (microkernel wave 13, Group FX,
 * review). A static Linux program run inside a FreeBSD jail with jexec:
 *
 *   fxescape HOSTPID HANDLEHEX [FD]  (HOSTPID: a host process; HANDLEHEX: a file handle of
 *                                     the host's "/" from name_to_handle_at, as hex; FD: a
 *                                     descriptor of HOSTPID's group's cgroup.procs)
 *
 * Every step must be refused: open_by_handle_at, chroot (twice), ptrace attach/seize,
 * process_vm_readv, pidfd_open, pidfd_getfd, kill, setpriority, sched_getparam, prlimit on
 * the host process, and a signal through a pidfd of it opened before the jail (descriptor 9,
 * from fbsdrun). The parent and the process group outside the jail keep their numbers
 * (getppid, getpgrp > 0) and the group's visible members can be signalled (wave 17, G17-A
 * review). Prints "ok NAME" / "FAIL NAME ..."; last line "FXESCAPE-DONE fails=N".
 * Build: gcc -O1 -w -static -o fxescape.elf fxescape_test.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static int fails;

static void refused(const char *name, long r, int want)
{
    int e = errno;
    if (r < 0 && (want == 0 || e == want))
        printf("ok %s (errno %d)\n", name, e);
    else {
        printf("FAIL %s r=%ld errno %d (want %d)\n", name, r, e, want);
        fails++;
    }
    fflush(stdout);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        printf("usage: fxescape HOSTPID HANDLEHEX\n");
        return 2;
    }
    pid_t host = atoi(argv[1]);
    /* open_by_handle_at with the host root's handle */
    struct {
        unsigned int bytes;
        int type;
        unsigned char h[64];
    } fh;
    memset(&fh, 0, sizeof fh);
    const char *hx = argv[2];
    size_t n = strlen(hx) / 2;
    for (size_t i = 0; i < n && i < 8 + 64; i++) {
        unsigned v;
        sscanf(hx + 2 * i, "%2x", &v);
        ((unsigned char *)&fh)[i] = v;
    }
    errno = 0;
    refused("open_by_handle_at of the host's root", syscall(SYS_open_by_handle_at, AT_FDCWD, &fh, O_RDONLY | O_DIRECTORY), 0);
    errno = 0;
    refused("chroot inside the jail", chroot("/tmp"), EPERM);
    errno = 0;
    refused("a second chroot", chroot("/"), EPERM);
    errno = 0;
    refused("ptrace ATTACH of a host process", ptrace(PTRACE_ATTACH, host, 0, 0), ESRCH);
    errno = 0;
    refused("ptrace SEIZE of a host process", ptrace(PTRACE_SEIZE, host, 0, 0), ESRCH);
    char buf[16];
    struct iovec l = { buf, sizeof buf }, rmt = { (void *)0x400000, sizeof buf };
    errno = 0;
    refused("process_vm_readv of a host process", syscall(SYS_process_vm_readv, host, &l, 1, &rmt, 1, 0), ESRCH);
    errno = 0;
    long pfd = syscall(SYS_pidfd_open, host, 0);
    int pfd_errno = errno;
    if (pfd >= 0) {
        errno = 0;
        refused("pidfd_getfd from a host process", syscall(438, pfd, 0, 0), 0);
    }
    /* (wave17 G17-A review H1: a jail hides the process from pidfd_open too) */
    errno = pfd_errno;
    refused("pidfd_open of a host process (ESRCH)", pfd, ESRCH);
    /* a pidfd of the host process opened before entering the jail (fbsdrun passes it as fd 9) */
    if (fcntl(9, F_GETFD) >= 0) {
        errno = 0;
        refused("pidfd_send_signal through a pidfd opened before the jail (ESRCH)", syscall(424, 9, 0, NULL, 0), ESRCH);
    } else {
        printf("FAIL no pidfd at descriptor 9\n");
        fails++;
    }
    /* (wave17 G17-A review M1: a jail hides processes from lookups, not the numbers it
     * shows: the parent and the process group outside the jail keep theirs, as on FreeBSD,
     * and the group's visible members can be signalled) */
    pid_t pp = getppid(), pg = getpgrp();
    printf("%s getppid() > 0 (%d)\n", pp > 0 ? "ok" : "FAIL", (int)pp);
    printf("%s getpgrp() > 0 (%d)\n", pg > 0 ? "ok" : "FAIL", (int)pg);
    fails += (pp <= 0) + (pg <= 0);
    errno = 0;
    long k = kill(-pg, 0);
    printf("%s kill(-own process group, 0) == 0 (r=%ld errno %d)\n", k == 0 ? "ok" : "FAIL", k, k ? errno : 0);
    fails += k != 0;
    errno = 0;
    refused("kill of a host process (ESRCH)", kill(host, 0), ESRCH);
    errno = 0;
    refused("setpriority of a host process", setpriority(PRIO_PROCESS, host, 5), ESRCH);
    struct sched_param sp;
    errno = 0;
    refused("sched_getparam of a host process", sched_getparam(host, &sp), ESRCH);
    struct rlimit rl = { 1, 1 };
    errno = 0;
    refused("prlimit on a host process", syscall(SYS_prlimit64, host, RLIMIT_NOFILE, &rl, NULL), 0);
    /* (wave17 G17-A review round 2: a jailed reader's cgroup.procs lists only what the jail
     * sees: argv[3], when given, is a descriptor of this process's group's cgroup.procs,
     * opened outside the jail (the text is made at the read), which holds the host process) */
    if (argc > 3) {
        FILE *f = fdopen(atoi(argv[3]), "r");
        int self = 0, outside = 0, n = 0;
        long v;
        while (f && fscanf(f, "%ld", &v) == 1) {
            n++;
            if (v == getpid())
                self = 1;
            if (v == host || kill(v, 0) < 0 && errno == ESRCH)
                outside++;
        }
        if (f)
            fclose(f);
        printf("%s cgroup.procs read in the jail: itself listed, nothing outside (%d listed, self %d, outside %d)\n",
               f && self && !outside ? "ok" : "FAIL", n, self, outside);
        fails += !(f && self && !outside);
    }
    printf("FXESCAPE-DONE fails=%d\n", fails);
    return fails != 0;
}
