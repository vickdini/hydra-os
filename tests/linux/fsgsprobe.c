/*
 * fsgsprobe (wave 13, Group FW, review items 9 and IST): Linux-side probes.
 *   fsgsprobe            a Linux program must not have rdfsbase/wrfsbase/wrgsbase
 *                        (CR4.FSGSBASE is on only while a FreeBSD program runs): prints
 *                        "FSGSPROBE ok" when all three raise SIGILL
 *   fsgsprobe rsploop S  for S seconds: getpid by `syscall` with RSP set to a kernel-half
 *                        address just before it (an NMI or #MC in the entry's first
 *                        instructions must not use that stack): "RSPLOOP-DONE n"
 *   fsgsprobe dbloop S   for S seconds: a traced child writes a variable a hardware
 *                        watchpoint (DR0/DR7 through PTRACE_POKEUSER) covers, and passes it
 *                        to write(2), so #DB comes from user mode (SIGTRAP) and from the
 *                        kernel's copy (cleared there): "DBLOOP-DONE traps n ..."
 * Static, so a FreeBSD program can exec it inside the FreeBSD root (fbsdrun does).
 * Build: gcc -static -O1 -w -o fsgsprobe.elf fsgsprobe.c
 */
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>

static sigjmp_buf jb;
static void on_ill(int s) { siglongjmp(jb, 1); }

static int traps(int which)
{
    uint64_t v = 0;
    if (sigsetjmp(jb, 1))
        return 1;
    if (which == 0)
        __asm__ volatile("rdfsbase %0" : "=r"(v));
    else if (which == 1)
        __asm__ volatile("rdfsbase %0\n\twrfsbase %0" : "=&r"(v));
    else
        __asm__ volatile("rdgsbase %0\n\twrgsbase %0" : "=&r"(v));
    return 0;
}

static int rsploop(int secs)
{
    long n = 0;
    time_t end = time(NULL) + secs;
    while (time(NULL) < end) {
        for (int i = 0; i < 5000; i++) {
            long r;
            /* RSP kept in r12 (no stack use in between); getpid = 39 */
            __asm__ volatile("mov %%rsp, %%r12\n\t"
                             "movabs $0xffff800000100000, %%rsp\n\t"
                             "mov $39, %%eax\n\t"
                             "syscall\n\t"
                             "mov %%r12, %%rsp"
                             : "=a"(r)
                             :
                             : "r12", "rcx", "r11", "memory");
            n++;
        }
    }
    printf("RSPLOOP-DONE %ld\n", n);
    return 0;
}

static volatile uint64_t watched;

static int dbloop(int secs)
{
    pid_t c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        int fd = open("/dev/null", O_WRONLY);
        time_t end = time(NULL) + secs;
        long w = 0;
        while (time(NULL) < end) {
            watched++;                                     /* #DB from user mode */
            if (write(fd, (const void *)&watched, 8) == 8) /* the kernel reads it: #DB in the kernel */
                w++;
        }
        printf("DBLOOP-CHILD writes %ld\n", w);
        _exit(0);
    }
    int st;
    waitpid(c, &st, 0);
    long dr7 = 1 | (3L << 16) | (3L << 18); /* L0, read/write, 8 bytes */
    if (ptrace(PTRACE_POKEUSER, c, offsetof(struct user, u_debugreg[0]), (void *)&watched) < 0 ||
        ptrace(PTRACE_POKEUSER, c, offsetof(struct user, u_debugreg[7]), (void *)dr7) < 0) {
        printf("DBLOOP-DONE SKIP (no POKEUSER of the debug registers)\n");
        kill(c, SIGKILL);
        return 0;
    }
    long traps_seen = 0;
    ptrace(PTRACE_CONT, c, 0, 0);
    for (;;) {
        if (waitpid(c, &st, 0) < 0 || WIFEXITED(st) || WIFSIGNALED(st))
            break;
        int sig = WSTOPSIG(st);
        if (sig == SIGTRAP)
            traps_seen++;
        ptrace(PTRACE_CONT, c, 0, sig == SIGTRAP ? (void *)0 : (void *)(long)sig);
    }
    printf("DBLOOP-DONE traps %ld exit %d\n", traps_seen, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "rsploop"))
        return rsploop(atoi(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "dbloop"))
        return dbloop(atoi(argv[2]));
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_ill;
    sigaction(SIGILL, &sa, NULL);
    int a = traps(0), b = traps(1), c = traps(2);
    if (a && b && c)
        printf("FSGSPROBE ok\n");
    else
        printf("FSGSPROBE FAIL rdfsbase %s wrfsbase %s wrgsbase %s\n", a ? "trapped" : "ran", b ? "trapped" : "ran", c ? "trapped" : "ran");
    return !(a && b && c);
}
