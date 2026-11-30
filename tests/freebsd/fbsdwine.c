/* Group FW (wave 13): what FreeBSD's Wine needs from Hydra's FreeBSD front end, without Wine
 * (a suite test; tests/linux/fbsdrun_test.c runs it in the FreeBSD root).
 *
 *   fbsdwine        prints one line per check and "FBSDWINE-DONE fails=N"
 *
 * - FreeBSD's selector layout: %cs 0x43, %ss 0x3b, %ds 0x3b (Wine reads its 64-bit
 *   selectors from them and far-jumps to 0x33 for 32-bit code).
 * - sysarch(I386_SET_LDT) with LDT_AUTO_ALLOC and an explicit entry, I386_GET_LDT reading it
 *   back, a code segment refused, freeing an entry; the packed struct i386_ldt_args.
 * - 32-bit code: a far return to 0x33 into code below 4 GiB that loads %fs with the LDT
 *   selector, reads %fs:0 (the 32-bit "thread block") and comes back to 0x43 (Wine's WoW64
 *   switch), then the TLS base restored with sysarch(AMD64_SET_FSBASE).
 * - A signal in 32-bit code: ud2 there raises SIGILL; the handler (which must find its own
 *   TLS: errno, printf) sees mc_cs 0x33, mc_fs = the LDT selector and mc_fsbase = the
 *   segment's base; it skips the ud2 and sigreturn resumes the 32-bit code.
 * - rdfsbase/wrfsbase (when the CPU has them): allowed, and an FS base written with wrfsbase
 *   survives a sleep (a context switch).
 * - Low addresses: mmap MAP_FIXED|MAP_EXCL at 0x20000000, MAP_32BIT below 2 GiB.
 */
#include <sys/types.h>
#include <sys/mman.h>
#include <machine/sysarch.h>
#include <machine/segments.h>
#include <machine/ucontext.h>
#include <cpuid.h>
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static int fails;

static void check(const char *what, int ok, const char *detail)
{
    printf("%s %s%s%s\n", ok ? "ok  " : "FAIL", what, detail && *detail ? ": " : "", detail ? detail : "");
    if (!ok)
        fails++;
}

static uint16_t rd_cs(void) { uint16_t v; __asm__ volatile("mov %%cs, %0" : "=r"(v)); return v; }
static uint16_t rd_ss(void) { uint16_t v; __asm__ volatile("mov %%ss, %0" : "=r"(v)); return v; }
static uint16_t rd_ds(void) { uint16_t v; __asm__ volatile("mov %%ds, %0" : "=r"(v)); return v; }

/* A 32-bit read-write data descriptor (DPL 3, present), as Wine's ldt_make_fs32_entry */
static uint64_t data32(uint32_t base, uint32_t limit)
{
    uint64_t b = base, l = limit;
    return (l & 0xffff) | (b & 0xffffff) << 16 | (uint64_t)0x13 << 40 | (uint64_t)3 << 45 | (uint64_t)1 << 47 |
           ((l >> 16) & 0xf) << 48 | (uint64_t)1 << 54 | (b >> 24) << 56;
}

static int set_ldt(unsigned start, uint64_t *descs, unsigned num)
{
    struct i386_ldt_args a = { start, (struct user_segment_descriptor *)descs, num };
    return sysarch(I386_SET_LDT, &a);
}

static int get_ldt(unsigned start, uint64_t *descs, unsigned num)
{
    struct i386_ldt_args a = { start, (struct user_segment_descriptor *)descs, num };
    return sysarch(I386_GET_LDT, &a);
}

/* The low page: code (64-bit stubs and the 32-bit routine), a 32-bit stack, the "thread block" */
static uint8_t *low;
#define STUB64 0x000  /* 64-bit entry: (rdi = fs selector, rsi = &tls base) -> eax = fs:0 */
#define CODE32 0x100  /* 32-bit routine */
#define RET64 0x200   /* 64-bit landing after the far return */
#define TEB32 0x800   /* the 32-bit "thread block" (fs:0 reads its first word) */
#define STACK32 0xff0 /* 32-bit stack top */

static uint32_t (*call32)(uint64_t sel, uint64_t *tls);

static void build_stubs(int with_ud2)
{
    uint32_t L = (uint32_t)(uintptr_t)low;
    uint8_t *p;
    memset(low, 0xcc, 0x800);
    /* STUB64: push rbx; push rbp; push r12; mov r12, rsp; push rsi (the &tls on the 64-bit
     * stack); mov r12, rsp; mov esp, L+STACK32; mov eax, edi; push 0x33; push L+CODE32; retfq */
    p = low + STUB64;
    uint8_t s64[] = { 0x53, 0x55, 0x41, 0x54, 0x56, 0x49, 0x89, 0xe4, /* push rbx,rbp,r12,rsi; mov r12,rsp */
                      0xbc, 0, 0, 0, 0,                               /* mov esp, imm32 */
                      0x89, 0xf8,                                     /* mov eax, edi */
                      0x6a, 0x33,                                     /* push 0x33 */
                      0x68, 0, 0, 0, 0,                               /* push imm32 (sign-extended: < 2 GiB) */
                      0x48, 0xcb };                                   /* retfq */
    uint32_t st = L + STACK32, c32 = L + CODE32;
    memcpy(s64 + 9, &st, 4);
    memcpy(s64 + 18, &c32, 4);
    memcpy(p, s64, sizeof s64);
    /* CODE32: mov fs, ax; [ud2]; mov eax, fs:[0]; push 0x43; push L+RET64; retf */
    p = low + CODE32;
    uint8_t c[32];
    int n = 0;
    c[n++] = 0x8e; c[n++] = 0xe0;                           /* mov fs, ax */
    if (with_ud2) { c[n++] = 0x0f; c[n++] = 0x0b; }          /* ud2 */
    c[n++] = 0x64; c[n++] = 0xa1; memset(c + n, 0, 4); n += 4; /* mov eax, fs:[0] */
    c[n++] = 0x6a; c[n++] = 0x43;                           /* push 0x43 */
    c[n++] = 0x68; uint32_t r = L + RET64; memcpy(c + n, &r, 4); n += 4; /* push imm32 */
    c[n++] = 0xcb;                                          /* retf */
    memcpy(p, c, n);
    /* RET64: mov rsp, r12; mov ebx, eax (keep the result); pop rsi... the &tls is on the
     * 64-bit stack: [r12] = rsi. Restore the TLS base with sysarch(AMD64_SET_FSBASE, rsi)
     * before any C code runs (fs names the LDT entry now), then return eax. */
    p = low + RET64;
    uint8_t r64[] = { 0x4c, 0x89, 0xe4,       /* mov rsp, r12 */
                      0x89, 0xc3,             /* mov ebx, eax */
                      0x5e,                   /* pop rsi (&tls) */
                      0x31, 0xc9, 0x8e, 0xe1, /* xor ecx, ecx; mov fs, cx */
                      0xb8, 0xa5, 0, 0, 0,    /* mov eax, 165 (sysarch) */
                      0xbf, 0x81, 0, 0, 0,    /* mov edi, 129 (AMD64_SET_FSBASE) */
                      0x0f, 0x05,             /* syscall */
                      0x89, 0xd8,             /* mov eax, ebx */
                      0x41, 0x5c, 0x5d, 0x5b, /* pop r12, rbp, rbx */
                      0xc3 };                 /* ret */
    memcpy(p, r64, sizeof r64);
    call32 = (uint32_t (*)(uint64_t, uint64_t *))(void *)(low + STUB64);
}

static volatile int ill_seen;
static volatile unsigned long ill_cs, ill_fs, ill_fsbase, ill_ss;
static volatile int ill_errno_ok;

static void on_ill(int sig, siginfo_t *si, void *ucv)
{
    ucontext_t *uc = ucv;
    ill_seen++;
    ill_cs = uc->uc_mcontext.mc_cs;
    ill_ss = uc->uc_mcontext.mc_ss;
    ill_fs = uc->uc_mcontext.mc_fs;
    ill_fsbase = uc->uc_mcontext.mc_fsbase;
    /* the handler's C library must find its own thread (errno is in TLS) */
    errno = 1234;
    ill_errno_ok = errno == 1234;
    uc->uc_mcontext.mc_rip += 2; /* past the ud2 */
}

static uint64_t tls_base(void)
{
    uint64_t v = 0;
    sysarch(AMD64_GET_FSBASE, &v);
    return v;
}

/* ---- review modes (wave13 FW review items 9-11) ---- */

static int have_fsgsbase(void)
{
    unsigned a, b, c, dx;
    return __get_cpuid_count(7, 0, &a, &b, &c, &dx) && (b & 1);
}

/* `wrfs [LINUXPROG]`: wrfsbase (the base it has), then exit, or exec a Linux program (the
 * review's FreeBSD -> Linux exec case: the Linux program must not have FSGSBASE). */
static int mode_wrfs(int argc, char **argv)
{
    if (have_fsgsbase()) {
        uint64_t f;
        __asm__ volatile("rdfsbase %0\n\twrfsbase %0" : "=r"(f));
        printf("WRFS done fsbase %#llx\n", (unsigned long long)f);
    } else {
        printf("WRFS no FSGSBASE\n");
    }
    if (argc > 2) {
        char *av[] = { argv[2], NULL }, *ev[] = { NULL };
        execve(argv[2], av, ev);
        printf("WRFS exec %s: %s\n", argv[2], strerror(errno));
        return 1;
    }
    return 0;
}

/* `gsloop SECONDS`: the GS base at a kernel-half address (wrgsbase) while system calls, page
 * faults and timer ticks happen, for the NMI test (the harness sends NMIs meanwhile); the GS
 * base goes back to what it was at the end. Prints "GSLOOP-DONE n" when it survived. */
static int mode_gsloop(int argc, char **argv)
{
    int secs = argc > 2 ? atoi(argv[2]) : 20;
    if (!have_fsgsbase()) {
        printf("GSLOOP-DONE 0 (no FSGSBASE)\n");
        return 0;
    }
    char *pages = mmap(NULL, 64 << 20, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    uint64_t old, evil = 0xffff800000001000ull;
    long n = 0;
    time_t end = time(NULL) + secs;
    size_t at = 0;
    while (time(NULL) < end) {
        __asm__ volatile("rdgsbase %0\n\twrgsbase %1" : "=&r"(old) : "r"(evil));
        for (int i = 0; i < 2000; i++) {
            long r;
            /* getpid (20) by hand: no C library while GS is odd (it does not use GS, but keep it bare) */
            __asm__ volatile("syscall" : "=a"(r) : "a"(20) : "rcx", "r11", "rdx", "memory");
            pages[at] = 1; /* a new page now and then: a page fault */
            at = (at + 4096 * 3) % (64 << 20);
            for (volatile int k = 0; k < 2000; k++)
                ; /* time for timer ticks and NMIs in user mode too */
            n++;
        }
        __asm__ volatile("wrgsbase %0" : : "r"(old));
        if ((n & 0xffff) == 0)
            madvise(pages, 64 << 20, MADV_FREE);
    }
    printf("GSLOOP-DONE %ld\n", n);
    return 0;
}

/* `rsploop SECONDS`: getpid by `syscall` with RSP at a kernel-half address just before it
 * (an NMI or #MC in the entry's first instructions must not use that stack). */
static int mode_rsploop(int argc, char **argv)
{
    int secs = argc > 2 ? atoi(argv[2]) : 20;
    long n = 0;
    time_t end = time(NULL) + secs;
    while (time(NULL) < end) {
        for (int i = 0; i < 5000; i++) {
            long r;
            /* RSP kept in r12; getpid = 20 */
            __asm__ volatile("mov %%rsp, %%r12\n\t"
                             "movabs $0xffff800000100000, %%rsp\n\t"
                             "mov $20, %%eax\n\t"
                             "syscall\n\t"
                             "mov %%r12, %%rsp"
                             : "=a"(r)
                             :
                             : "r12", "rcx", "r11", "rdx", "memory");
            n++;
        }
    }
    printf("RSPLOOP-DONE %ld\n", n);
    return 0;
}

static volatile int flags_pass;

/* `badctx`: forged contexts given to sigreturn: refused (EINVAL) or sanitized, never a fault
 * in the kernel. Prints "BADCTX-DONE fails=N". */
static int mode_badctx(void)
{
    char d[160];
    ucontext_t uc;
    struct { const char *what; int field; uint64_t v; } cases[] = {
        { "mc_cs 0x23 (Linux's 32-bit code)", 0, 0x23 },
        { "mc_cs 0x08 (kernel code)", 0, 0x08 },
        { "mc_cs 0x87 (an LDT selector)", 0, 0x87 },
        { "mc_cs 0x1_0043 (junk above 16 bits)", 0, 0x10043 },
        { "mc_ss 0x10 (kernel data)", 1, 0x10 },
        { "mc_fsbase non-canonical", 2, 0x8000000000000000ull },
        { "mc_gsbase in the kernel half", 3, 0xffff800000001000ull },
        { "mc_flags unknown bit", 4, 0x100 },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        getcontext(&uc);
        switch (cases[i].field) {
        case 0: uc.uc_mcontext.mc_cs = cases[i].v; break;
        case 1: uc.uc_mcontext.mc_ss = cases[i].v; break;
        case 2: uc.uc_mcontext.mc_fsbase = cases[i].v; uc.uc_mcontext.mc_flags |= 2; break;
        case 3: uc.uc_mcontext.mc_gsbase = cases[i].v; uc.uc_mcontext.mc_flags |= 2; break;
        case 4: uc.uc_mcontext.mc_flags |= cases[i].v; break;
        }
        errno = 0;
        int r = sigreturn(&uc);
        snprintf(d, sizeof d, "rc %d errno %d", r, errno);
        check(cases[i].what, r == -1 && errno == EINVAL, d);
    }
    /* mc_ss naming an LDT entry deleted before the sigreturn */
    uint64_t desc = data32(0, 0xfffff);
    int idx = set_ldt(LDT_AUTO_ALLOC, &desc, 1);
    getcontext(&uc);
    uc.uc_mcontext.mc_ss = (uint64_t)(idx << 3 | 7);
    set_ldt(idx, NULL, 1);
    errno = 0;
    int r = sigreturn(&uc);
    snprintf(d, sizeof d, "entry %d rc %d errno %d", idx, r, errno);
    check("mc_ss naming a deleted LDT entry", idx >= 16 && r == -1 && errno == EINVAL, d);
    /* data selectors that cannot be loaded become null (mc_fs = kernel data) */
    flags_pass = 0;
    getcontext(&uc);
    if (flags_pass == 0) {
        flags_pass = 1;
        uc.uc_mcontext.mc_fs = 0x10;
        uc.uc_mcontext.mc_ds = 0x10;
        uc.uc_mcontext.mc_flags |= 1;
        uc.uc_mcontext.mc_rflags |= 0x4000 | 0x3000; /* NT, IOPL 3 */
        sigreturn(&uc);
        check("sanitized context taken", 0, "sigreturn returned");
    } else {
        uint64_t fl;
        uint16_t fs, ds;
        __asm__ volatile("pushfq; pop %0" : "=r"(fl));
        __asm__ volatile("mov %%fs, %0" : "=r"(fs));
        __asm__ volatile("mov %%ds, %0" : "=r"(ds));
        snprintf(d, sizeof d, "rflags %#llx fs %#x ds %#x", (unsigned long long)fl, fs, ds);
        check("NT and IOPL cleared, unloadable selectors null", (fl & 0x7000) == 0 && fs == 0 && ds == 0, d);
    }
    printf("BADCTX-DONE fails=%d\n", fails);
    return fails != 0;
}

int main(int argc, char **argv)
{
    char d[160];
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "wrfs"))
        return mode_wrfs(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "gsloop"))
        return mode_gsloop(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "rsploop"))
        return mode_rsploop(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "badctx"))
        return mode_badctx();

    snprintf(d, sizeof d, "cs %#x ss %#x ds %#x", rd_cs(), rd_ss(), rd_ds());
    check("FreeBSD's selectors (cs 0x43, ss 0x3b, ds 0x3b)", rd_cs() == 0x43 && rd_ss() == 0x3b && rd_ds() == 0x3b, d);
    check("struct i386_ldt_args packs descs at 4", offsetof(struct i386_ldt_args, descs) == 4 && sizeof(struct i386_ldt_args) == 16, "");

    /* Low addresses */
    void *fx = mmap((void *)0x20000000, 0x10000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED | MAP_EXCL, -1, 0);
    snprintf(d, sizeof d, "%p", fx);
    check("mmap MAP_FIXED|MAP_EXCL at 0x20000000", fx == (void *)0x20000000, d);
    void *fx2 = mmap((void *)0x20000000, 0x1000, PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_FIXED | MAP_EXCL, -1, 0);
    check("MAP_EXCL over a mapping fails", fx2 == MAP_FAILED, "");
    /* GiB slot 2 (2-3 GiB): Wine's WoW64 keeps its LDT copy in 2-4 GiB; reported, not a failure */
    void *s2 = mmap((void *)0xbfff0000, 0x10000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED | MAP_EXCL, -1, 0);
    printf("SLOT2 %s\n", s2 == (void *)0xbfff0000 ? "free (WoW64 can run)" : "the kernel's (no WoW64 on this machine)");
    if (s2 != MAP_FAILED)
        munmap(s2, 0x10000);
    low = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE | MAP_32BIT, -1, 0);
    snprintf(d, sizeof d, "%p", (void *)low);
    check("MAP_32BIT below 2 GiB", low != MAP_FAILED && (uintptr_t)low < 0x80000000u, d);
    if (low == MAP_FAILED) {
        printf("FBSDWINE-DONE fails=%d\n", fails);
        return 1;
    }

    /* The LDT */
    uint64_t teb_desc = data32((uint32_t)(uintptr_t)(low + TEB32), 0xfff);
    int idx = set_ldt(LDT_AUTO_ALLOC, &teb_desc, 1);
    snprintf(d, sizeof d, "entry %d errno %d", idx, idx < 0 ? errno : 0);
    check("I386_SET_LDT LDT_AUTO_ALLOC (from entry 16)", idx >= 16, d);
    uint64_t back[2] = { 0, 0 };
    int got = get_ldt(idx, back, 1);
    snprintf(d, sizeof d, "got %d %#llx want %#llx", got, (unsigned long long)back[0], (unsigned long long)teb_desc);
    check("I386_GET_LDT reads it back", got == 1 && back[0] == teb_desc, d);
    uint64_t other = data32(0x1000, 0xfff);
    int e40 = set_ldt(40, &other, 1);
    snprintf(d, sizeof d, "returned %d", e40);
    check("I386_SET_LDT at entry 40 returns 40", e40 == 40, d);
    check("I386_SET_LDT frees entry 40 (NULL descs)", set_ldt(40, NULL, 1) == 0 && get_ldt(40, back, 1) == 1 && back[0] == 0, "");
    uint64_t code = (data32(0, 0xfffff) & ~((uint64_t)0x1f << 40)) | (uint64_t)0x1b << 40;
    errno = 0;
    int rc = set_ldt(41, &code, 1);
    snprintf(d, sizeof d, "rc %d errno %d", rc, errno);
    check("a code segment in the LDT is refused (Hydra keeps the LDT to data)", rc == -1 && errno == EACCES, d);
    uint64_t sys = (uint64_t)9 << 40 | (uint64_t)1 << 47;
    errno = 0;
    rc = set_ldt(42, &sys, 1);
    check("a system descriptor is refused (EACCES)", rc == -1 && errno == EACCES, "");

    /* 32-bit code through the LDT selector */
    uint16_t sel = (uint16_t)(idx << 3 | 7);
    *(uint32_t *)(low + TEB32) = 0x7eb32;
    uint64_t tls = tls_base();
    build_stubs(0);
    uint32_t v = call32(sel, &tls);
    snprintf(d, sizeof d, "read %#x, TLS base %#llx after %#llx", v, (unsigned long long)tls_base(), (unsigned long long)tls);
    check("32-bit code (cs 0x33) reads %fs:0 through the LDT entry and comes back", v == 0x7eb32 && tls_base() == tls, d);

    /* A signal in 32-bit code, resumed by sigreturn */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_ill;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGILL, &sa, NULL);
    build_stubs(1);
    v = call32(sel, &tls);
    snprintf(d, sizeof d, "seen %d cs %#lx ss %#lx fs %#lx fsbase %#lx errno-in-handler %d read %#x", ill_seen, ill_cs, ill_ss, ill_fs, ill_fsbase,
             ill_errno_ok, v);
    check("SIGILL in 32-bit code: mc_cs 0x33, mc_fs, mc_fsbase, handler TLS, sigreturn back into 32-bit code",
          ill_seen == 1 && ill_cs == 0x33 && ill_ss == 0x3b && ill_fs == sel && ill_fsbase == (uintptr_t)(low + TEB32) && ill_errno_ok &&
              v == 0x7eb32,
          d);

    /* rdfsbase / wrfsbase */
    unsigned a, b, c, dx;
    if (__get_cpuid_count(7, 0, &a, &b, &c, &dx) && (b & 1)) {
        uint64_t f0, f1, f2;
        uint64_t probe = 0x123456789000ull;
        struct timespec ts = { 0, 30 * 1000 * 1000 };
        __asm__ volatile("rdfsbase %0" : "=r"(f0));
        /* wrfsbase a value, sleep (raw nanosleep: no TLS while the base is changed), read it, put the TLS base back */
        __asm__ volatile("wrfsbase %3\n\t"
                         "mov $240, %%eax\n\t"
                         "mov %4, %%rdi\n\t"
                         "xor %%esi, %%esi\n\t"
                         "syscall\n\t"
                         "rdfsbase %0\n\t"
                         "wrfsbase %2\n\t"
                         "rdfsbase %1\n\t"
                         : "=&r"(f1), "=&r"(f2)
                         : "r"(f0), "r"(probe), "r"(&ts)
                         : "rax", "rdi", "rsi", "rcx", "r11", "memory", "cc");
        snprintf(d, sizeof d, "tls %#llx read %#llx after sleep %#llx back %#llx", (unsigned long long)tls, (unsigned long long)f0,
                 (unsigned long long)f1, (unsigned long long)f2);
        check("rdfsbase/wrfsbase allowed; a written FS base survives a context switch", f0 == tls && f1 == probe && f2 == tls, d);
    } else {
        printf("SKIP rdfsbase/wrfsbase: the CPU has no FSGSBASE\n");
    }

    check("I386_SET_LDT frees the 32-bit entry", set_ldt(idx, NULL, 1) == 0, "");
    printf("FBSDWINE-DONE fails=%d\n", fails);
    return fails != 0;
}
