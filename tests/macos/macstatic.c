/*
 * macstatic: a static macOS/x86_64 program without libSystem that uses the calls whose
 * layouts differ from FreeBSD's and Linux's (wave 15 Group M, milestone b): open flags,
 * stat64/fstat64, getdirentries64, mmap's MAP_ANON, pipe's two results, fork's rdx, wait4,
 * sigaction with sa_tramp + the signal frame + sigreturn, sysctlbyname, the commpage, the
 * TLS base in %gs (machdep 3), Mach traps.
 *
 * Build: tools/personality/build-mac-gm.sh (clang 15, ld64.lld 15: -static -e start).
 * Prints one "ok"/"FAIL" line per check, then "MACSTATIC-DONE fails=N"; exit status N.
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

#define BSD(n)  (0x2000000L | (n))
#define MACH(n) (0x1000000L | (n))
#define MDEP(n) (0x3000000L | (n))

struct res { long val; long val2; int carry; };

static struct res sys6(long nr, long a, long b, long c, long d, long e, long f)
{
    long rax = nr, rdx = c;
    unsigned char cf;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall; setc %1"
                     : "+a"(rax), "=r"(cf), "+D"(a), "+S"(b), "+d"(rdx), "+r"(r10), "+r"(r8), "+r"(r9)
                     :
                     : "rcx", "r11", "memory", "cc");
    struct res r = { rax, rdx, cf };
    return r;
}
#define S0(n) sys6(n, 0, 0, 0, 0, 0, 0)
#define S1(n, a) sys6(n, (long)(a), 0, 0, 0, 0, 0)
#define S2(n, a, b) sys6(n, (long)(a), (long)(b), 0, 0, 0, 0)
#define S3(n, a, b, c) sys6(n, (long)(a), (long)(b), (long)(c), 0, 0, 0)
#define S4(n, a, b, c, d) sys6(n, (long)(a), (long)(b), (long)(c), (long)(d), 0, 0)

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static int seq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static void say(const char *s) { S3(BSD(4), 1, s, slen(s)); }
static void num(long v)
{
    char b[24]; int i = 23; b[i] = 0;
    int neg = v < 0; unsigned long u = neg ? -v : v;
    do { b[--i] = '0' + u % 10; u /= 10; } while (u);
    if (neg) b[--i] = '-';
    say(b + i);
}
static void __attribute__((noreturn)) die(int code) { for (;;) S1(BSD(1), code); }

static int fails;
static void check(int c, const char *what)
{
    say(c ? "ok   " : "FAIL ");
    say(what);
    say("\n");
    if (!c) fails++;
}

static u64 rd64(const void *p) { return *(const u64 *)p; }
static u32 rd32(const void *p) { return *(const u32 *)p; }
static u16 rd16(const void *p) { return *(const u16 *)p; }

/* --- signals --- */
static volatile int got_sig, got_code, got_pid;
static void handler(int sig, void *info, void *uctx)
{
    got_sig = sig;
    /* Review item 1: MXCSR's reserved bits set in the saved FXSAVE image (mcontext64 at
     * uc_mcontext64 +48; float state at +184, FXSAVE after 8 bytes, MXCSR at +24): sigreturn
     * must clear them (FXRSTOR would fault in the kernel) */
    u8 *mc = *(u8 **)((u8 *)uctx + 48);
    *(u32 *)(mc + 184 + 8 + 24) |= 0xFFFF0000u;
    got_code = (int)rd32((u8 *)info + 8);
    got_pid = (int)rd32((u8 *)info + 12);
}
/* _sigtramp(catcher, infostyle, sig, siginfo, uctx, token): call the handler, then sigreturn */
static void __attribute__((noreturn)) tramp(void (*catcher)(int, void *, void *), long infostyle, long sig, void *info, void *uctx, long token)
{
    catcher((int)sig, info, uctx);
    struct res r = S3(BSD(184), uctx, infostyle, token);
    say("FAIL sigreturn came back: "); num(r.val); say(r.carry ? " (carry)\n" : "\n");
    die(99);
}

static char buf[8192];
static u64 tls[4] = { 0, 0x5A5A1234, 0, 0 };

/* The entry: the kernel starts the thread with rsp at argc, 16-byte aligned (XNU's
 * LC_UNIXTHREAD layout); a C function expects rsp = 8 mod 16, as after a call. */
__asm__(".globl start\nstart:\n\tmov %rsp, %rdi\n\tand $-16, %rsp\n\tcall _cstart\n\thlt\n");
void __attribute__((noreturn, used)) cstart(void)
{
    struct res r;
    long pid = S0(BSD(20)).val;
    check(pid > 0, "getpid");

    /* open(O_RDWR|O_CREAT|O_TRUNC) = 0x602 (macOS numbers), write, lseek, read */
    const char *f = "/tmp/macstatic.txt";
    r = S3(BSD(5), f, 0x602, 0644);
    check(!r.carry && r.val >= 0, "open O_RDWR|O_CREAT|O_TRUNC");
    long fd = r.val;
    r = S3(BSD(4), fd, "hello, mach-o\n", 14);
    check(!r.carry && r.val == 14, "write");
    r = S3(BSD(199), fd, 0, 0);
    check(!r.carry && r.val == 0, "lseek");
    r = S3(BSD(3), fd, buf, 100);
    check(!r.carry && r.val == 14 && buf[7] == 'm', "read back");
    /* fstat64: st_size at 96, st_mode at 4 (16 bits), st_blksize at 112 */
    r = S2(BSD(339), fd, buf);
    check(!r.carry && rd64(buf + 96) == 14 && (rd16(buf + 4) & 0170000) == 0100000, "fstat64: size and mode in macOS's layout");
    S1(BSD(6), fd);
    /* O_EXCL on an existing file: EEXIST 17; open of a missing file: ENOENT 2 */
    r = S3(BSD(5), f, 0xA02, 0644);
    check(r.carry && r.val == 17, "open O_CREAT|O_EXCL: carry + EEXIST");
    r = S3(BSD(5), "/tmp/no/such", 0, 0);
    check(r.carry && r.val == 2, "open missing: carry + ENOENT");
    /* stat64 of a directory; lstat64 */
    r = S2(BSD(338), "/tmp", buf);
    check(!r.carry && (rd16(buf + 4) & 0170000) == 0040000, "stat64 /tmp: a directory");
    /* getdirentries64 on /tmp (O_DIRECTORY 0x100000): finds macstatic.txt */
    r = S3(BSD(5), "/tmp", 0x100000, 0);
    check(!r.carry, "open /tmp O_DIRECTORY");
    fd = r.val;
    long base = 0, found = 0, total = 0;
    for (;;) {
        r = S4(BSD(344), fd, buf, sizeof buf, &base);
        if (r.carry || r.val <= 0) break;
        total += r.val;
        for (long p = 0; p < r.val;) {
            u16 reclen = rd16(buf + p + 16), namlen = rd16(buf + p + 18);
            if (reclen < 24) { p = r.val; break; }
            if (namlen == 13 && seq(buf + p + 21, "macstatic.txt")) found = 1;
            p += reclen;
        }
    }
    check(!r.carry && total > 0 && found, "getdirentries64: macOS dirent64 records");
    S1(BSD(6), fd);
    S1(BSD(10), f); /* unlink */
    /* mmap(MAP_ANON|MAP_PRIVATE = 0x1002, fd -1) */
    r = sys6(BSD(197), 0, 65536, 3, 0x1002, -1, 0);
    check(!r.carry && r.val > 0, "mmap MAP_ANON");
    if (!r.carry) {
        char *m = (char *)r.val;
        m[0] = 1; m[65535] = 2;
        check(m[1] == 0 && m[65535] == 2, "mmap: zeroed, writable");
        r = S2(BSD(73), m, 65536);
        check(!r.carry, "munmap");
    }
    /* pipe: the two descriptors in rax and rdx */
    r = S0(BSD(42));
    check(!r.carry && r.val >= 0 && r.val2 > r.val, "pipe: two results (rax, rdx)");
    long rfd = r.val, wfd = r.val2;
    S3(BSD(4), wfd, "xyz", 3);
    r = S3(BSD(3), rfd, buf, 10);
    check(r.val == 3 && buf[2] == 'z', "pipe: data through");
    /* fork: the child sees rdx = 1 */
    r = S0(BSD(2));
    if (!r.carry && r.val2 == 1) die(7); /* the child */
    check(!r.carry && r.val > 0 && r.val2 == 0, "fork: parent gets the pid, rdx = 0");
    int st = 0;
    r = S4(BSD(7), r.val, &st, 0, 0);
    check(!r.carry && ((st >> 8) & 0xff) == 7 && (st & 0x7f) == 0, "wait4: the child's exit status 7");
    /* sigaction(SIGUSR1 = 30) with sa_tramp, SA_SIGINFO 0x40; kill(self) */
    struct { void *handler; void *tramp; u32 mask; int flags; } sa = { (void *)handler, (void *)tramp, 0, 0x40 };
    r = S3(BSD(46), 30, &sa, 0);
    check(!r.carry, "sigaction SIGUSR1 with sa_tramp");
    r = S2(BSD(37), pid, 30);
    check(!r.carry && got_sig == 30, "kill(self, SIGUSR1): handler ran with macOS's number, sigreturn came back");
    check(got_code == 0x10001 && got_pid == pid, "siginfo: SI_USER, si_pid");
    u32 mxcsr = 0;
    __asm__ volatile("stmxcsr %0" : "=m"(mxcsr));
    check((mxcsr >> 16) == 0, "sigreturn: MXCSR's reserved bits cleared (no kernel fault)");
    /* Review item 2: a kernel or non-canonical trampoline/handler: EINVAL */
    struct { void *handler; void *tramp; u32 mask; int flags; } bad = { (void *)handler, (void *)0xFFFF800000001000ul, 0, 0x40 };
    r = S3(BSD(46), 31, &bad, 0);
    check(r.carry && r.val == 22, "sigaction: kernel sa_tramp refused (EINVAL)");
    bad.tramp = (void *)tramp;
    bad.handler = (void *)0x8000000000001000ul;
    r = S3(BSD(46), 31, &bad, 0);
    check(r.carry && r.val == 22, "sigaction: non-canonical handler refused (EINVAL)");
    struct { void *handler; u32 mask; int flags; } old; /* the out layout: struct sigaction (no sa_tramp) */
    r = S3(BSD(46), 30, 0, &old);
    check(!r.carry && old.handler == (void *)handler && (old.flags & 0x40), "sigaction: the old action");
    /* sysctlbyname("kern.ostype") */
    long len = 64;
    r = sys6(BSD(274), (long)"kern.ostype", 11, (long)buf, (long)&len, 0, 0);
    check(!r.carry && seq(buf, "Darwin"), "sysctlbyname kern.ostype = Darwin");
    /* sysctl {CTL_HW 6, HW_NCPU 3} */
    int mib[2] = { 6, 3 }, ncpu = 0;
    len = 4;
    r = sys6(BSD(202), (long)mib, 2, (long)&ncpu, (long)&len, 0, 0);
    check(!r.carry && ncpu >= 1, "sysctl hw.ncpu");
    /* the commpage */
    const char *cp = (const char *)0x7FFFFFE00000UL;
    check(seq(cp, "commpage 64-bit") && rd32(cp + 0x68) != 0, "commpage: signature, nanotime generation");
    /* TLS: machdep 3 sets %gs's base */
    r = S1(MDEP(3), tls);
    u64 v;
    __asm__ volatile("movq %%gs:8, %0" : "=r"(v));
    check(v == 0x5A5A1234, "thread_fast_set_cthread_self: %gs reads the TLS block");
    /* Mach traps: task_self, reply port, host_self */
    long task = S0(MACH(28)).val, reply = S0(MACH(26)).val, host = S0(MACH(29)).val;
    check(task != 0 && reply != 0 && host != 0 && task != host, "Mach traps: task_self, mach_reply_port, host_self");
    /* an unknown BSD call: ENOSYS 78 + SIGSYS, ignored here (SIG_IGN = 1) */
    struct { void *handler; void *tramp; u32 mask; int flags; } ign = { (void *)1, 0, 0, 0 };
    S3(BSD(46), 12, &ign, 0);
    r = S0(BSD(8)); /* old creat: no such call on macOS */
    check(r.carry && r.val == 78, "nosys: carry + ENOSYS");

    say("MACSTATIC-DONE fails=");
    num(fails);
    say("\n");
    die(fails);
}
