/*
 * ia32_ptrace (wave 16, group 16-I, review round 1): a 64-bit tracer with PTRACE_SYSCALL
 * runs a 32-bit program (`IA32 ptchild`, tests/linux/ia32_test.c) and checks that the
 * program's int $0x80 calls cannot get past it: either the tracer sees them (system-call
 * stops, Linux: exit 43) or they are refused (ENOSYS, Hydra part 1: exit 42, or a death by
 * signal when a static program's start-up calls are refused before main).
 *   gcc -static -O1 -o ia32pt.elf tests/linux/ia32_ptrace.c
 *   ./ia32pt ./ia32s      prints "IA32PT PASS ..." or "IA32PT FAIL ..."
 */
#include <signal.h>
#include <stdio.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: ia32pt IA32-PROGRAM\n");
        return 2;
    }
    pid_t c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        execl(argv[1], argv[1], "ptchild", (char *)0);
        _exit(99);
    }
    int st, stops = 0, first = 1;
    for (;;) {
        if (waitpid(c, &st, 0) != c) {
            printf("IA32PT FAIL waitpid\n");
            return 1;
        }
        if (WIFEXITED(st) || WIFSIGNALED(st))
            break;
        int sig = WSTOPSIG(st);
        if (first) {
            ptrace(PTRACE_SETOPTIONS, c, 0, PTRACE_O_TRACESYSGOOD);
            first = 0;
            sig = 0;
        } else if (sig == (SIGTRAP | 0x80)) {
            stops++;
            sig = 0;
        } else if (sig == SIGTRAP) {
            sig = 0; /* the exec */
        }
        ptrace(PTRACE_SYSCALL, c, 0, sig);
    }
    int code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    /* execve's own stops are 2; the 32-bit getpid and exit add at least 3 more when seen.
     * Fail closed passes too: 42 (getpid refused) or a death by a signal of its own. */
    int ok = code == 42 || (code > 128 && code != 128 + SIGKILL) || (code == 43 && stops >= 5);
    printf("IA32PT %s exit %d, %d system-call stops (42 or a signal: int $0x80 refused while traced; 43: ran and was seen)\n", ok ? "PASS" : "FAIL", code, stops);
    return ok ? 0 : 1;
}
