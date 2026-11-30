/*
 * fsgsprobe (wave 13, Group FW, review item 9): a Linux program must not have
 * rdfsbase/wrfsbase/wrgsbase (CR4.FSGSBASE is on only while a FreeBSD program runs). Tries
 * each one; prints "FSGSPROBE ok" when all three raise SIGILL, "FSGSPROBE FAIL ..." otherwise.
 * Static, so a FreeBSD program can exec it inside the FreeBSD root (fbsdrun does).
 * Build: gcc -static -O1 -w -o fsgsprobe.elf fsgsprobe.c
 */
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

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

int main(void)
{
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
