// shanon_fork_test: MAP_SHARED|MAP_ANONYMOUS memory stays shared across fork (w22-c).
// Hydra gave each process its own zero page for a page first touched after the fork.
// Prints "SHANON ok" or "SHANON FAILED n".
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;

static void check(const char *what, int ok) {
    printf("SHANON %-48s %s\n", what, ok ? "ok" : "FAILED");
    fflush(stdout);
    if (!ok) fails++;
}

// The child waits up to 2 s for *p == want; exit 0 if it saw it
static int child_waits(volatile int *p, int want) {
    pid_t c = fork();
    if (c == 0) {
        for (int i = 0; i < 2000 && *p != want; i++) usleep(1000);
        _exit(*p == want ? 0 : 1);
    }
    return c;
}

static int ok_exit(pid_t c) {
    int s;
    waitpid(c, &s, 0);
    return WIFEXITED(s) && WEXITSTATUS(s) == 0;
}

int main(void) {
    long pg = sysconf(_SC_PAGESIZE);

    // 1. untouched before fork, the parent writes after
    volatile int *a = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t c = child_waits(a, 7);
    usleep(10000);
    *a = 7;
    check("untouched page, parent writes after fork", ok_exit(c));

    // 2. untouched before fork, the child writes; the parent sees it
    volatile int *b = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    c = fork();
    if (c == 0) { *b = 42; _exit(0); }
    ok_exit(c);
    check("untouched page, child writes", *b == 42);

    // 3. touched before fork
    volatile int *d = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    *d = 1;
    c = child_waits(d, 2);
    usleep(10000);
    *d = 2;
    check("touched page, parent writes after fork", ok_exit(c));

    // 4. a multi-page area split by mprotect; the far page untouched until after fork
    volatile char *e = mmap(NULL, 4 * pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    mprotect((void *)(e + pg), pg, PROT_READ);
    c = fork();
    if (c == 0) { e[3 * pg] = 9; e[0] = 8; _exit(0); }
    ok_exit(c);
    check("split area, pages written by the child", e[3 * pg] == 9 && e[0] == 8 && e[pg] == 0);

    // 5. a grandchild (fork of a fork) writes
    volatile int *f = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    c = fork();
    if (c == 0) {
        pid_t g = fork();
        if (g == 0) { *f = 5; _exit(0); }
        _exit(ok_exit(g) ? 0 : 1);
    }
    ok_exit(c);
    check("grandchild writes", *f == 5);

    // 6. MADV_DONTNEED keeps shared contents (Linux: shmem pages stay)
    volatile int *h = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    *h = 3;
    madvise((void *)h, pg, MADV_DONTNEED);
    check("MADV_DONTNEED keeps shared contents", *h == 3);

    // 7. private anonymous memory is still private after fork
    volatile int *p = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    c = fork();
    if (c == 0) { *p = 11; _exit(0); }
    ok_exit(c);
    check("private page stays private", *p == 0);

    // 8. /proc/self/maps names the area as Linux does
    char line[512], want[64];
    snprintf(want, sizeof want, "%lx-", (unsigned long)a);
    int named = 0;
    FILE *m = fopen("/proc/self/maps", "r");
    while (m && fgets(line, sizeof line, m))
        if (!strncmp(line, want, strlen(want)) && strstr(line, "/dev/zero")) named = 1;
    if (m) fclose(m);
    check("/proc/self/maps shows /dev/zero (deleted)", named);

    printf(fails ? "SHANON FAILED %d\n" : "SHANON ok\n", fails);
    return fails ? 1 : 0;
}
