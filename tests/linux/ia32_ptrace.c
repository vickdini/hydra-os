/*
 * ia32_ptrace (wave 16, group 16-I, review rounds 1-2): a 64-bit tracer with PTRACE_SYSCALL
 * over a 32-bit program (tests/linux/ia32_test.c) checks that the program's int $0x80
 * calls cannot get past it: either the tracer sees them (system-call stops, Linux: exit 43)
 * or they are refused (ENOSYS, Hydra part 1: exit 42).
 *   exec:  `IA32 ptchild` traced from its exec (PTRACE_TRACEME). A death by a signal of its
 *          own also passes there (a static program's start-up calls are refused first).
 *   attach: `IA32 ptsig` sets SIGUSR1/SIGUSR2 handlers, is attached (PTRACE_ATTACH), gets
 *          both signals: its handlers must return (sigreturn 119, rt_sigreturn 173 pass
 *          while traced), then the same getpid check; a death is a failure there.
 *   gcc -static -O1 -o ia32pt.elf tests/linux/ia32_ptrace.c
 *   ./ia32pt ./ia32s      prints "IA32PT PASS ..." or "IA32PT FAIL ..."
 */
#include <signal.h>
#include <stdio.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

/* Runs the tracee to its end; returns its exit code (128 + signal when killed). */
static int trace(pid_t c, int *stops, int attach) {
    int st, first = 1;
    *stops = 0;
    for (;;) {
        if (waitpid(c, &st, 0) != c)
            return -1;
        if (WIFEXITED(st) || WIFSIGNALED(st))
            break;
        int sig = WSTOPSIG(st);
        if (first) {
            ptrace(PTRACE_SETOPTIONS, c, 0, PTRACE_O_TRACESYSGOOD);
            first = 0;
            sig = 0;
            if (attach) {
                kill(c, SIGUSR1);
                kill(c, SIGUSR2);
            }
        } else if (sig == (SIGTRAP | 0x80)) {
            (*stops)++;
            sig = 0;
        } else if (sig == SIGTRAP || sig == SIGSTOP) {
            sig = 0; /* the exec; a late attach stop */
        }
        ptrace(PTRACE_SYSCALL, c, 0, sig);
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: ia32pt IA32-PROGRAM\n");
        return 2;
    }
    int stops, fails = 0;
    /* exec */
    pid_t c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        execl(argv[1], argv[1], "ptchild", (char *)0);
        _exit(99);
    }
    int code = trace(c, &stops, 0);
    /* execve's own stops are 2; the 32-bit getpid and exit add at least 3 more when seen */
    int ok = code == 42 || (code > 128 && code != 128 + SIGKILL) || (code == 43 && stops >= 5);
    printf("IA32PT exec %s: exit %d, %d system-call stops\n", ok ? "ok" : "FAIL", code, stops);
    fails += !ok;
    /* attach, with handlers */
    int p[2];
    pipe(p);
    c = fork();
    if (c == 0) {
        dup2(p[1], 1);
        close(p[0]);
        execl(argv[1], argv[1], "ptsig", (char *)0);
        _exit(99);
    }
    close(p[1]);
    char r = 0;
    if (read(p[0], &r, 1) != 1 || r != 'R') {
        printf("IA32PT attach FAIL: the program did not start\n");
        fails++;
    } else if (ptrace(PTRACE_ATTACH, c, 0, 0) != 0) {
        printf("IA32PT attach FAIL: PTRACE_ATTACH\n");
        kill(c, SIGKILL);
        fails++;
    } else {
        code = trace(c, &stops, 1);
        /* seen: getpid 2 stops, exit 1, the two sigreturns 4 */
        ok = code == 42 || (code == 43 && stops >= 3);
        printf("IA32PT attach %s: exit %d, %d system-call stops (a death here: a handler could not return)\n", ok ? "ok" : "FAIL", code, stops);
        fails += !ok;
    }
    printf("IA32PT %s (42: int $0x80 refused while traced; 43: ran and was seen)\n", fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
}
