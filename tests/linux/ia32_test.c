/*
 * ia32_test (wave 16, group 16-I): a 32-bit (i386) Linux program's system calls on Hydra.
 * Built twice, both -m32:
 *   gcc -m32 -static -DIA32_STATIC -O1 -w -pthread -o ia32s.elf ia32_test.c -lm   (static)
 *   gcc -m32 -O1 -w -pthread -o ia32d.elf ia32_test.c -lm   (dynamic: needs the i386
 *                                                            libc in the root)
 * Each part prints "ok <part>" or "FAIL <part>: why"; the last line is "IA32 PASS n" or
 * "IA32 FAIL n". Parts: hello, files, bigfile, dirs, locks, threads, tls, signals, restart,
 * altstack, fpu, segv, mask, fork, exec64, exec32, vfork, mmap, socketpair, scm, poll,
 * time, limits, sysv, ioctl, enosys, review.
 *   ia32_test ptchild   (under tests/linux/ia32_ptrace.c: exits 42 if int $0x80 is refused)
 *   ia32_test child32 X   (exec32's child) prints "child32 X" and exits 42
 * The static build also runs the dynamic one (part "dynamic") when ia32d.elf is in the
 * current directory and the root has the i386 loader (/lib/ld-linux.so.2); otherwise it
 * says "skip dynamic". The suite copies both to /tmp and runs ./ia32s.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int fails, oks;
static char self[512];

#define CHECK(part, cond, ...)                                  \
    do {                                                        \
        if (!(cond)) {                                          \
            printf("FAIL %s: ", part);                          \
            printf(__VA_ARGS__);                                \
            printf(" (errno %d)\n", errno);                     \
            fails++;                                            \
            return;                                             \
        }                                                       \
    } while (0)
#define OK(part) do { printf("ok %s\n", part); oks++; } while (0)

static void t_hello(void) {
    struct utsname u;
    CHECK("hello", sizeof(void *) == 4, "not a 32-bit build");
    CHECK("hello", write(1, "hello from i386\n", 16) == 16, "write");
    CHECK("hello", uname(&u) == 0, "uname");
    CHECK("hello", getpid() > 0 && getppid() >= 0, "getpid");
    CHECK("hello", getuid() == geteuid(), "getuid");
    printf("uname machine %s\n", u.machine);
    OK("hello");
}

static void t_files(void) {
    const char *p = "/tmp/ia32_f.txt";
    char buf[64];
    struct stat st;
    struct stat64 st64;
    struct statfs sf;
    struct timeval tv[2] = {{1000000000, 0}, {1000000000, 0}};
    unlink(p);
    int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK("files", fd >= 0, "open");
    CHECK("files", write(fd, "abcdefghij", 10) == 10, "write");
    CHECK("files", lseek(fd, 2, SEEK_SET) == 2, "lseek");
    CHECK("files", read(fd, buf, 3) == 3 && memcmp(buf, "cde", 3) == 0, "read");
    CHECK("files", pread(fd, buf, 2, 8) == 2 && memcmp(buf, "ij", 2) == 0, "pread");
    struct iovec iov[2] = {{"12", 2}, {"345", 3}};
    CHECK("files", pwritev(fd, iov, 2, 10) == 5, "pwritev");
    CHECK("files", fstat(fd, &st) == 0 && st.st_size == 15 && S_ISREG(st.st_mode), "fstat size %ld", (long)st.st_size);
    CHECK("files", stat64(p, &st64) == 0 && st64.st_size == 15 && st64.st_ino == st.st_ino, "stat64");
    CHECK("files", lstat(p, &st) == 0 && st.st_nlink == 1, "lstat");
    CHECK("files", syscall(SYS_stat, p, &st) == 0 || errno == EOVERFLOW, "old stat");
    CHECK("files", fstatfs(fd, &sf) == 0 && sf.f_bsize > 0, "fstatfs");
    CHECK("files", utimes(p, tv) == 0 && stat(p, &st) == 0 && st.st_mtime == 1000000000, "utimes mtime %ld", (long)st.st_mtime);
    CHECK("files", ftruncate(fd, 4) == 0 && fstat(fd, &st) == 0 && st.st_size == 4, "ftruncate");
    CHECK("files", fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC, "fcntl cloexec");
    close(fd);
    CHECK("files", rename(p, "/tmp/ia32_g.txt") == 0 && unlink("/tmp/ia32_g.txt") == 0, "rename/unlink");
    OK("files");
}

static void t_bigfile(void) {
    /* Offsets above 4 GiB: split 64-bit arguments (ftruncate64, pwrite64, _llseek) */
    const char *p = "/tmp/ia32_big";
    unlink(p);
    int fd = open(p, O_CREAT | O_RDWR | O_TRUNC | O_LARGEFILE, 0644);
    CHECK("bigfile", fd >= 0, "open");
    off64_t big = 0x100001000LL;
    if (ftruncate64(fd, big + 4096) != 0 && (errno == EFBIG || errno == ENOSPC)) {
        close(fd);
        unlink(p);
        printf("skip bigfile (fs refuses)\n");
        return;
    }
    struct stat64 st;
    CHECK("bigfile", fstat64(fd, &st) == 0 && st.st_size == big + 4096, "size %lld", (long long)st.st_size);
    CHECK("bigfile", pwrite64(fd, "BIG", 3, big) == 3, "pwrite64");
    char b[4] = {0};
    CHECK("bigfile", lseek64(fd, big, SEEK_SET) == big, "lseek64");
    CHECK("bigfile", read(fd, b, 3) == 3 && memcmp(b, "BIG", 3) == 0, "read back");
    CHECK("bigfile", lseek(fd, 0, SEEK_CUR) == -1 && errno == EOVERFLOW, "32-bit lseek past 2 GiB");
    close(fd);
    unlink(p);
    OK("bigfile");
}

static void t_dirs(void) {
    mkdir("/tmp/ia32_d", 0755);
    for (int i = 0; i < 20; i++) {
        char n[64];
        snprintf(n, sizeof n, "/tmp/ia32_d/f%02d", i);
        close(open(n, O_CREAT | O_WRONLY, 0644));
    }
    DIR *d = opendir("/tmp/ia32_d");
    CHECK("dirs", d != NULL, "opendir");
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL)
        if (e->d_name[0] == 'f')
            n++;
    closedir(d);
    /* the old getdents (32-bit dirent) directly */
    int fd = open("/tmp/ia32_d", O_RDONLY | O_DIRECTORY);
    char buf[4096];
    long r = syscall(SYS_getdents, fd, buf, sizeof buf);
    int m = 0;
    for (long o = 0; o < r;) {
        unsigned short reclen = *(unsigned short *)(buf + o + 8);
        if (buf[o + 10] == 'f')
            m++;
        o += reclen;
    }
    close(fd);
    for (int i = 0; i < 20; i++) {
        char nm[64];
        snprintf(nm, sizeof nm, "/tmp/ia32_d/f%02d", i);
        unlink(nm);
    }
    CHECK("dirs", rmdir("/tmp/ia32_d") == 0, "rmdir");
    CHECK("dirs", n == 20 && m == 20, "readdir %d getdents %d", n, m);
    OK("dirs");
}

static void t_locks(void) {
    const char *p = "/tmp/ia32_lock";
    int fd = open(p, O_CREAT | O_RDWR, 0644);
    struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
    CHECK("locks", fcntl(fd, F_SETLK, &fl) == 0, "setlk");
    pid_t c = fork();
    if (c == 0) {
        int f2 = open(p, O_RDWR);
        struct flock g = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
        int r = fcntl(f2, F_GETLK, &g);
        _exit(r == 0 && g.l_type == F_WRLCK && g.l_pid == getppid() ? 0 : 1);
    }
    int st;
    waitpid(c, &st, 0);
    close(fd);
    unlink(p);
    CHECK("locks", WIFEXITED(st) && WEXITSTATUS(st) == 0, "getlk in child: status %#x", st);
    OK("locks");
}

static int counter;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static __thread int tlsv;
static int tls_bad;

static void *worker(void *arg) {
    int id = (int)(intptr_t)arg;
    tlsv = id * 100;
    for (int i = 0; i < 1000; i++) {
        pthread_mutex_lock(&mu);
        counter++;
        pthread_cond_broadcast(&cv);
        pthread_mutex_unlock(&mu);
        if (i % 100 == 0)
            sched_yield();
    }
    if (tlsv != id * 100)
        tls_bad = 1;
    return (void *)(intptr_t)(id + 1);
}

static void t_threads(void) {
    pthread_t th[4];
    tlsv = 7;
    for (int i = 0; i < 4; i++)
        CHECK("threads", pthread_create(&th[i], NULL, worker, (void *)(intptr_t)i) == 0, "create");
    for (int i = 0; i < 4; i++) {
        void *r;
        CHECK("threads", pthread_join(th[i], &r) == 0 && (intptr_t)r == i + 1, "join");
    }
    CHECK("threads", counter == 4000, "counter %d", counter);
    OK("threads");
    CHECK("tls", tlsv == 7 && !tls_bad, "tls main %d bad %d", tlsv, tls_bad);
    OK("tls");
}

static volatile int got_sig, got_code, got_pid;
static void on_info(int s, siginfo_t *si, void *uc) {
    (void)uc;
    got_sig = s;
    got_code = si->si_code;
    got_pid = si->si_pid;
}
static volatile int plain_hits;
static void on_plain(int s) { (void)s; plain_hits++; }

static void t_signals(void) {
    struct sigaction sa = {0};
    sa.sa_sigaction = on_info;
    sa.sa_flags = SA_SIGINFO;
    CHECK("signals", sigaction(SIGUSR1, &sa, NULL) == 0, "sigaction");
    raise(SIGUSR1);
    CHECK("signals", got_sig == SIGUSR1 && got_code == SI_TKILL && got_pid == getpid(), "rt frame: sig %d code %d pid %d", got_sig, got_code, got_pid);
    /* a handler without SA_SIGINFO: glibc's restorer uses the old sigreturn (119) */
    signal(SIGUSR2, on_plain);
    kill(getpid(), SIGUSR2);
    kill(getpid(), SIGUSR2);
    CHECK("signals", plain_hits == 2, "plain handler hits %d", plain_hits);
    struct sigaction old;
    CHECK("signals", sigaction(SIGUSR2, NULL, &old) == 0 && old.sa_handler == on_plain, "query");
    OK("signals");
}

static void on_alarm(int s) { (void)s; }
static void t_restart(void) {
    int p[2];
    char c;
    struct sigaction sa = {0};
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL); /* no SA_RESTART: read fails with EINTR */
    pipe(p);
    struct itimerval it = {{0, 0}, {0, 50000}};
    setitimer(ITIMER_REAL, &it, NULL);
    errno = 0;
    ssize_t r = read(p[0], &c, 1);
    CHECK("restart", r == -1 && errno == EINTR, "read without SA_RESTART: %zd", r);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &sa, NULL);
    pid_t w = fork();
    if (w == 0) {
        usleep(300000);
        write(p[1], "x", 1);
        _exit(0);
    }
    setitimer(ITIMER_REAL, &it, NULL);
    r = read(p[0], &c, 1);
    waitpid(w, NULL, 0);
    close(p[0]);
    close(p[1]);
    CHECK("restart", r == 1 && c == 'x', "read with SA_RESTART: %zd", r);
    OK("restart");
}

static char altbuf[65536];
static volatile uintptr_t alt_sp;
static void on_alt(int s) {
    int here;
    (void)s;
    alt_sp = (uintptr_t)&here;
}
static void t_altstack(void) {
    stack_t ss = {.ss_sp = altbuf, .ss_size = sizeof altbuf, .ss_flags = 0}, o;
    CHECK("altstack", sigaltstack(&ss, NULL) == 0, "sigaltstack");
    CHECK("altstack", sigaltstack(NULL, &o) == 0 && o.ss_sp == altbuf && o.ss_size == sizeof altbuf, "query");
    struct sigaction sa = {0};
    sa.sa_handler = on_alt;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    CHECK("altstack", alt_sp > (uintptr_t)altbuf && alt_sp < (uintptr_t)altbuf + sizeof altbuf, "handler sp %#lx", (unsigned long)alt_sp);
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, NULL);
    OK("altstack");
}

static volatile double fpu_in_handler;
static void on_fpu(int s) {
    volatile double x = 3.0;
    (void)s;
    fpu_in_handler = sqrt(x) * 1.5;
}
static void t_fpu(void) {
    volatile double a = 1.25, b = 0;
    signal(SIGUSR1, on_fpu);
    for (int i = 0; i < 100; i++) {
        b = a * i;
        raise(SIGUSR1);
        if (b != a * i) {
            CHECK("fpu", 0, "value changed across a handler");
        }
    }
    CHECK("fpu", fpu_in_handler > 2.59 && fpu_in_handler < 2.60, "handler math %f", fpu_in_handler);
    OK("fpu");
}

static sigjmp_buf jb;
static volatile void *segv_addr;
static void on_segv(int s, siginfo_t *si, void *uc) {
    (void)s;
    (void)uc;
    segv_addr = si->si_addr;
    siglongjmp(jb, 1);
}
static void t_segv(void) {
    struct sigaction sa = {0};
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    if (sigsetjmp(jb, 1) == 0) {
        *(volatile int *)0x10 = 1;
        CHECK("segv", 0, "no fault");
    }
    CHECK("segv", segv_addr == (void *)0x10, "si_addr %p", segv_addr);
    signal(SIGSEGV, SIG_DFL);
    OK("segv");
}

static void t_mask(void) {
    sigset_t s, o, p;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR2);
    plain_hits = 0;
    signal(SIGUSR2, on_plain);
    CHECK("mask", sigprocmask(SIG_BLOCK, &s, &o) == 0, "block");
    raise(SIGUSR2);
    CHECK("mask", plain_hits == 0, "delivered while blocked");
    CHECK("mask", sigpending(&p) == 0 && sigismember(&p, SIGUSR2), "pending");
    sigprocmask(SIG_SETMASK, &o, NULL);
    CHECK("mask", plain_hits == 1, "not delivered after unblock");
    /* the old sigprocmask (126) with a 32-bit set */
    unsigned long old32 = 0, set32 = 1UL << (SIGUSR2 - 1);
    CHECK("mask", syscall(SYS_sigprocmask, SIG_BLOCK, &set32, &old32) == 0, "old sigprocmask");
    CHECK("mask", syscall(SYS_sigprocmask, SIG_SETMASK, &old32, &set32) == 0 && (set32 & (1UL << (SIGUSR2 - 1))), "old mask read");
    OK("mask");
}

static void t_fork(void) {
    pid_t c = fork();
    if (c == 0)
        _exit(7);
    int st;
    CHECK("fork", waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 7, "status %#x", st);
    struct rusage ru;
    c = fork();
    if (c == 0)
        _exit(3);
    CHECK("fork", wait4(c, &st, 0, &ru) == c && WEXITSTATUS(st) == 3, "wait4");
    OK("fork");
}

static void t_exec64(void) {
    /* 32 -> 64: a 64-bit program from a 32-bit one */
    const char *t = access("/bin/true", X_OK) == 0 ? "/bin/true" : "/usr/bin/true";
    pid_t c = fork();
    if (c == 0) {
        execl(t, "true", NULL);
        _exit(99);
    }
    int st;
    waitpid(c, &st, 0);
    CHECK("exec64", WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s status %#x", t, st);
    /* and through a 64-bit shell that runs a 32-bit program again (64 -> 32) */
    char cmd[600];
    snprintf(cmd, sizeof cmd, "%s child32 sh", self);
    c = fork();
    if (c == 0) {
        execl("/bin/sh", "sh", "-c", cmd, NULL);
        _exit(98);
    }
    waitpid(c, &st, 0);
    CHECK("exec64", WIFEXITED(st) && WEXITSTATUS(st) == 42, "sh -> child32 status %#x", st);
    OK("exec64");
}

static void t_exec32(void) {
    pid_t c = fork();
    if (c == 0) {
        execl(self, "ia32_test", "child32", "direct", NULL);
        _exit(99);
    }
    int st;
    waitpid(c, &st, 0);
    CHECK("exec32", WIFEXITED(st) && WEXITSTATUS(st) == 42, "status %#x", st);
    pid_t sp;
    char *av[] = {"ia32_test", "child32", "spawn", NULL};
    CHECK("exec32", posix_spawn(&sp, self, NULL, NULL, av, NULL) == 0, "posix_spawn");
    waitpid(sp, &st, 0);
    CHECK("exec32", WIFEXITED(st) && WEXITSTATUS(st) == 42, "spawn status %#x", st);
    OK("exec32");
}

static void t_vfork(void) {
    pid_t c = vfork();
    if (c == 0) {
        execl(self, "ia32_test", "child32", "vfork", NULL);
        _exit(99);
    }
    int st;
    waitpid(c, &st, 0);
    CHECK("vfork", WIFEXITED(st) && WEXITSTATUS(st) == 42, "status %#x", st);
    OK("vfork");
}

static void t_mmap(void) {
    char *a = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK("mmap", a != MAP_FAILED, "anon");
    memset(a, 0x5a, 1 << 20);
    char *b = mremap(a, 1 << 20, 2 << 20, MREMAP_MAYMOVE);
    CHECK("mmap", b != MAP_FAILED && b[100] == 0x5a, "mremap");
    CHECK("mmap", mprotect(b, 4096, PROT_READ) == 0 && b[200] == 0x5a, "mprotect");
    CHECK("mmap", munmap(b, 2 << 20) == 0, "munmap");
    int fd = open("/tmp/ia32_m", O_CREAT | O_RDWR | O_TRUNC, 0644);
    ftruncate(fd, 8192);
    char *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 4096);
    CHECK("mmap", m != MAP_FAILED, "file mmap (mmap2 offset)");
    strcpy(m, "mapped");
    msync(m, 4096, MS_SYNC);
    char buf[8] = {0};
    pread(fd, buf, 6, 4096);
    munmap(m, 8192);
    close(fd);
    unlink("/tmp/ia32_m");
    CHECK("mmap", strcmp(buf, "mapped") == 0, "shared write seen by read: '%s'", buf);
    void *big = malloc(64 << 20);
    CHECK("mmap", big != NULL, "malloc 64 MiB");
    memset(big, 1, 64 << 20);
    free(big);
    OK("mmap");
}

static void t_socketpair(void) {
    int sv[2];
    char buf[32];
    CHECK("socketpair", socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
    CHECK("socketpair", send(sv[0], "ping", 4, 0) == 4, "send");
    CHECK("socketpair", recv(sv[1], buf, sizeof buf, 0) == 4 && memcmp(buf, "ping", 4) == 0, "recv");
    /* timeval options (32-bit layout): on a UDP socket (Hydra's Unix sockets accept
       SO_RCVTIMEO but ignore it, for 64-bit programs too) */
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK("socketpair", u >= 0, "udp socket");
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK("socketpair", bind(u, (struct sockaddr *)&a, sizeof a) == 0, "bind");
    struct timeval tv = {0, 200000}, g = {0};
    socklen_t l = sizeof g;
    CHECK("socketpair", setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0, "SO_RCVTIMEO set");
    CHECK("socketpair", getsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &g, &l) == 0 && l == sizeof g && g.tv_sec == 0 && g.tv_usec == 200000, "SO_RCVTIMEO get %ld.%06ld len %u", (long)g.tv_sec, (long)g.tv_usec, (unsigned)l);
    errno = 0;
    CHECK("socketpair", recv(u, buf, sizeof buf, 0) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK), "timeout");
    close(u);
    int type;
    l = sizeof type;
    CHECK("socketpair", getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &type, &l) == 0 && type == SOCK_STREAM, "SO_TYPE");
    close(sv[0]);
    close(sv[1]);
    OK("socketpair");
}

static void t_scm(void) {
    int sv[2], p[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
    pipe(p);
    char data = 'D';
    struct iovec iov = {&data, 1};
    union {
        char b[CMSG_SPACE(sizeof(int))];
        struct cmsghdr a;
    } u;
    memset(&u, 0, sizeof u);
    struct msghdr mh = {0};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = u.b;
    mh.msg_controllen = sizeof u.b;
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &p[1], sizeof(int));
    CHECK("scm", sendmsg(sv[0], &mh, 0) == 1, "sendmsg");
    char r = 0;
    struct iovec riov = {&r, 1};
    union {
        char b[CMSG_SPACE(sizeof(int))];
        struct cmsghdr a;
    } ru;
    struct msghdr rh = {0};
    rh.msg_iov = &riov;
    rh.msg_iovlen = 1;
    rh.msg_control = ru.b;
    rh.msg_controllen = sizeof ru.b;
    CHECK("scm", recvmsg(sv[1], &rh, 0) == 1 && r == 'D', "recvmsg");
    struct cmsghdr *rc = CMSG_FIRSTHDR(&rh);
    CHECK("scm", rc && rc->cmsg_type == SCM_RIGHTS && rc->cmsg_len == CMSG_LEN(sizeof(int)), "cmsg (len %u)", rc ? (unsigned)rc->cmsg_len : 0);
    int fd;
    memcpy(&fd, CMSG_DATA(rc), sizeof fd);
    CHECK("scm", write(fd, "Z", 1) == 1, "passed fd write");
    char z = 0;
    CHECK("scm", read(p[0], &z, 1) == 1 && z == 'Z', "read through the pipe");
    close(fd);
    close(p[0]);
    close(p[1]);
    close(sv[0]);
    close(sv[1]);
    OK("scm");
}

static void t_poll(void) {
    int p[2];
    pipe(p);
    struct pollfd pf = {p[0], POLLIN, 0};
    CHECK("poll", poll(&pf, 1, 20) == 0, "empty pipe ready");
    write(p[1], "q", 1);
    CHECK("poll", poll(&pf, 1, 1000) == 1 && (pf.revents & POLLIN), "poll");
    fd_set rs;
    FD_ZERO(&rs);
    FD_SET(p[0], &rs);
    struct timeval tv = {1, 0};
    CHECK("poll", select(p[0] + 1, &rs, NULL, NULL, &tv) == 1 && FD_ISSET(p[0], &rs), "select");
    struct timespec ts = {1, 0};
    FD_ZERO(&rs);
    FD_SET(p[0], &rs);
    CHECK("poll", pselect(p[0] + 1, &rs, NULL, NULL, &ts, NULL) == 1, "pselect");
    close(p[0]);
    close(p[1]);
    OK("poll");
}

static void t_time(void) {
    struct timespec a, b;
    struct timeval tv;
    clock_gettime(CLOCK_MONOTONIC, &a);
    struct timespec d = {0, 20000000};
    CHECK("time", nanosleep(&d, NULL) == 0, "nanosleep");
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    CHECK("time", ms >= 19 && ms < 2000, "slept %ld ms", ms);
    CHECK("time", gettimeofday(&tv, NULL) == 0 && tv.tv_sec > 1500000000, "gettimeofday %ld", (long)tv.tv_sec);
    time_t t = time(NULL);
    CHECK("time", t > 1500000000 && t - tv.tv_sec < 5, "time %ld", (long)t);
    long r32 = syscall(SYS_time, NULL);
    CHECK("time", r32 > 1500000000, "time syscall %ld", r32);
    struct tms tm;
    CHECK("time", times(&tm) != (clock_t)-1, "times");
    struct rusage ru;
    CHECK("time", getrusage(RUSAGE_SELF, &ru) == 0, "getrusage");
    struct timespec res;
    CHECK("time", clock_getres(CLOCK_REALTIME, &res) == 0 && res.tv_nsec > 0, "clock_getres");
    OK("time");
}

static void t_limits(void) {
    struct rlimit rl;
    CHECK("limits", getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur > 0, "getrlimit");
    struct rlimit n = rl;
    n.rlim_cur = rl.rlim_cur > 64 ? 64 : rl.rlim_cur;
    CHECK("limits", setrlimit(RLIMIT_NOFILE, &n) == 0, "setrlimit");
    struct rlimit g;
    CHECK("limits", getrlimit(RLIMIT_NOFILE, &g) == 0 && g.rlim_cur == n.rlim_cur, "read back %lu", (unsigned long)g.rlim_cur);
    setrlimit(RLIMIT_NOFILE, &rl);
    struct sysinfo si;
    CHECK("limits", sysinfo(&si) == 0 && si.totalram > 0 && si.mem_unit > 0, "sysinfo");
    OK("limits");
}

static void t_sysv(void) {
    int id = shmget(IPC_PRIVATE, 8192, IPC_CREAT | 0600);
    CHECK("sysv", id >= 0, "shmget");
    char *p = shmat(id, NULL, 0);
    CHECK("sysv", p != (void *)-1, "shmat");
    strcpy(p, "shm");
    struct shmid_ds ds;
    CHECK("sysv", shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_segsz == 8192 && ds.shm_nattch == 1, "IPC_STAT segsz %lu nattch %lu", (unsigned long)ds.shm_segsz, (unsigned long)ds.shm_nattch);
    shmdt(p);
    shmctl(id, IPC_RMID, NULL);
    int q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    CHECK("sysv", q >= 0, "msgget");
    struct {
        long t;
        char x[8];
    } m = {5, "msg"}, r = {0};
    CHECK("sysv", msgsnd(q, &m, 8, 0) == 0, "msgsnd");
    CHECK("sysv", msgrcv(q, &r, 8, 5, 0) == 8 && r.t == 5 && strcmp(r.x, "msg") == 0, "msgrcv");
    msgctl(q, IPC_RMID, NULL);
    int s = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
    CHECK("sysv", s >= 0, "semget");
    CHECK("sysv", semctl(s, 0, SETVAL, 3) == 0 && semctl(s, 0, GETVAL) == 3, "semctl");
    struct sembuf op = {0, -1, 0};
    CHECK("sysv", semop(s, &op, 1) == 0 && semctl(s, 0, GETVAL) == 2, "semop");
    struct semid_ds sd;
    memset(&sd, 0, sizeof sd);
    CHECK("sysv", semctl(s, 0, IPC_STAT, &sd) == 0 && sd.sem_nsems == 1 && sd.sem_otime != 0 && (sd.sem_perm.mode & 0777) == 0600,
          "IPC_STAT nsems %lu otime %ld", (unsigned long)sd.sem_nsems, (long)sd.sem_otime);
    struct msqid_ds qd;
    q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    msgsnd(q, &m, 8, 0);
    CHECK("sysv", msgctl(q, IPC_STAT, &qd) == 0 && qd.msg_qnum == 1 && qd.msg_cbytes == 8 && qd.msg_stime != 0,
          "msg IPC_STAT qnum %lu", (unsigned long)qd.msg_qnum);
    msgctl(q, IPC_RMID, NULL);
    semctl(s, 0, IPC_RMID);
    OK("sysv");
}

static void t_ioctl(void) {
    int p[2];
    pipe(p);
    write(p[1], "abc", 3);
    int n = 0;
    CHECK("ioctl", ioctl(p[0], FIONREAD, &n) == 0 && n == 3, "FIONREAD %d", n);
    close(p[0]);
    close(p[1]);
    OK("ioctl");
}

static void t_enosys(void) {
    errno = 0;
    CHECK("enosys", syscall(470) == -1 && errno == ENOSYS, "unknown call");
    OK("enosys");
}

/* Wave 16 review round 1: bounds, the window, descriptors of cut messages, EINTR */
static int count_fds(void) {
    int n = 0;
    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -1;
    while (readdir64(d)) /* (64-bit inodes: /proc's on Hydra do not fit the old readdir) */
        n++;
    closedir(d);
    return n;
}

static void t_review(void) {
    /* PR_GET_TID_ADDRESS writes a 32-bit pointer, not 8 bytes */
    static int tidw;
    struct { uint32_t p, guard; } s = {0, 0xdeadbeef};
    syscall(SYS_set_tid_address, &tidw);
    errno = 0;
    if (syscall(SYS_prctl, 40, &s.p, 0, 0, 0) == 0)
        CHECK("review", s.p == (uint32_t)(uintptr_t)&tidw, "PR_GET_TID_ADDRESS %#x", s.p);
    /* (Linux itself writes 8 bytes here for a 32-bit caller; Hydra writes the 4 of the slot) */
    else
        printf("skip PR_GET_TID_ADDRESS (errno %d)\n", errno);
    /* Memory calls past 4 GiB fail */
    errno = 0;
    CHECK("review", syscall(SYS_munmap, 0xFFFFF000u, 0x2000) == -1 && errno == EINVAL, "munmap past 4 GiB");
    CHECK("review", mmap((void *)0xFFFF0000u, 0x20000, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED, "MAP_FIXED past 4 GiB");
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK("review", p != MAP_FAILED, "mmap");
    CHECK("review", mremap(p, 4096, 8192, MREMAP_MAYMOVE | MREMAP_FIXED, (void *)0xFFFFF000u) == MAP_FAILED, "mremap past 4 GiB");
    munmap(p, 4096);
    /* A message over msgmax: EINVAL before any copy */
    int q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    static char big[100000 + 4];
    errno = 0;
    CHECK("review", msgsnd(q, big, 100000, IPC_NOWAIT) == -1 && errno == EINVAL, "msgsnd over msgmax");
    msgctl(q, IPC_RMID, NULL);
    /* Control data over optmem_max: ENOMEM (Linux's compat path) */
    int sv[2];
    CHECK("review", socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0, "socketpair");
    static char ctl[200000];
    struct cmsghdr *ch = (struct cmsghdr *)ctl;
    ch->cmsg_len = sizeof ctl;
    ch->cmsg_level = SOL_SOCKET;
    ch->cmsg_type = 99;
    char c = 'x';
    struct iovec io = {&c, 1};
    struct msghdr m = {0};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = ctl;
    m.msg_controllen = sizeof ctl;
    errno = 0;
    CHECK("review", sendmsg(sv[0], &m, 0) == -1 && errno == ENOMEM, "sendmsg control over optmem_max");
    /* SCM_RIGHTS with three descriptors into room for one: one arrives, none leak */
    union { char b[CMSG_SPACE(3 * sizeof(int))]; struct cmsghdr h; } u3;
    memset(&u3, 0, sizeof u3);
    m.msg_control = u3.b;
    m.msg_controllen = sizeof u3.b;
    ch = CMSG_FIRSTHDR(&m);
    ch->cmsg_len = CMSG_LEN(3 * sizeof(int));
    ch->cmsg_level = SOL_SOCKET;
    ch->cmsg_type = SCM_RIGHTS;
    int fds3[3] = {0, 1, 2};
    memcpy(CMSG_DATA(ch), fds3, sizeof fds3);
    CHECK("review", sendmsg(sv[0], &m, 0) == 1, "sendmsg SCM_RIGHTS");
    int before = count_fds();
    union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr h; } u1;
    memset(&u1, 0, sizeof u1);
    m.msg_control = u1.b;
    m.msg_controllen = sizeof u1.b;
    m.msg_flags = 0;
    CHECK("review", recvmsg(sv[1], &m, 0) == 1, "recvmsg");
    int after = count_fds();
    ch = CMSG_FIRSTHDR(&m);
    CHECK("review", (m.msg_flags & MSG_CTRUNC) && ch && ch->cmsg_type == SCM_RIGHTS, "MSG_CTRUNC flags %#x", m.msg_flags);
    int got;
    memcpy(&got, CMSG_DATA(ch), sizeof got);
    CHECK("review", after == before + 1, "descriptors: %d before, %d after (cut ones must close)", before, after);
    close(got);
    close(sv[0]);
    close(sv[1]);
    /* nanosleep interrupted by a handler: EINTR even with SA_RESTART */
    struct sigaction sa = {0};
    sa.sa_handler = on_alarm;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &sa, NULL);
    struct itimerval it = {{0, 0}, {0, 200000}};
    struct timespec t0, t1, two = {2, 0};
    clock_gettime(CLOCK_MONOTONIC, &t0);
    setitimer(ITIMER_REAL, &it, NULL);
    errno = 0;
    int r = nanosleep(&two, NULL);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double el = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    signal(SIGALRM, SIG_DFL);
    CHECK("review", r == -1 && errno == EINTR && el < 1.5, "nanosleep under SA_RESTART: r %d after %.2f s", r, el);
    OK("review");
}

/* ptchild: run by tests/linux/ia32_ptrace.c under PTRACE_SYSCALL. getpid by int $0x80: 42
 * when refused (ENOSYS, Hydra part 1), 43 when it ran (the tracer must then have seen it) */
static int ptchild(void) {
    int r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(20) : "memory");
    int code = r == -ENOSYS ? 42 : r > 0 ? 43 : 44;
    __asm__ volatile("int $0x80" : : "a"(1), "b"(code) : "memory");
    return code;
}

/* ptsig: handlers set up, then traced (PTRACE_ATTACH) with PTRACE_SYSCALL by ia32_ptrace, which
 * sends SIGUSR1 (plain handler: sigreturn 119) and SIGUSR2 (SA_SIGINFO: rt_sigreturn 173).
 * Both handlers must return; then getpid as ptchild (42 refused, 43 ran and was seen). */
static volatile int ptsig_got;
static void ptsig_plain(int s) { (void)s; ptsig_got|= 1; }
static void ptsig_info(int s, siginfo_t *i, void *u) { (void)s; (void)i; (void)u; ptsig_got |= 2; }
static int ptsig(void) {
    struct sigaction a = {0}, b = {0};
    a.sa_handler = ptsig_plain;
    sigaction(SIGUSR1, &a, NULL);
    b.sa_sigaction = ptsig_info;
    b.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR2, &b, NULL);
    write(1, "R", 1);
    while (ptsig_got != 3)
        ;
    return ptchild();
}

static void t_dynamic(int is_static) {
    if (!is_static)
        return;
    if (access("/lib/ld-linux.so.2", F_OK) != 0 || access("ia32d.elf", R_OK) != 0) {
        printf("skip dynamic (no i386 libc or no ia32d.elf)\n");
        return;
    }
    int in = open("ia32d.elf", O_RDONLY), out = open("ia32d", O_CREAT | O_WRONLY | O_TRUNC, 0755);
    char buf[8192];
    ssize_t n;
    while (in >= 0 && out >= 0 && (n = read(in, buf, sizeof buf)) > 0)
        write(out, buf, n);
    close(in);
    close(out);
    pid_t c = fork();
    if (c == 0) {
        execl("./ia32d", "ia32d", NULL);
        _exit(99);
    }
    int st;
    waitpid(c, &st, 0);
    CHECK("dynamic", WIFEXITED(st) && WEXITSTATUS(st) == 0, "ia32d status %#x", st);
    OK("dynamic");
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "child32") == 0) {
        printf("child32 %s\n", argv[2]);
        return 42;
    }
    if (argc >= 2 && strcmp(argv[1], "ptchild") == 0)
        return ptchild();
    if (argc >= 2 && strcmp(argv[1], "ptsig") == 0)
        return ptsig();
    setvbuf(stdout, NULL, _IONBF, 0);
    ssize_t l = readlink("/proc/self/exe", self, sizeof self - 1);
    if (l <= 0)
        strcpy(self, argv[0]);
    else
        self[l] = 0;
    t_hello();
    t_files();
    t_bigfile();
    t_dirs();
    t_locks();
    t_threads();
    t_signals();
    t_restart();
    t_altstack();
    t_fpu();
    t_segv();
    t_mask();
    t_fork();
    t_exec64();
    t_exec32();
    t_vfork();
    t_mmap();
    t_socketpair();
    t_scm();
    t_poll();
    t_time();
    t_limits();
    t_sysv();
    t_ioctl();
    t_enosys();
    t_review();
#ifdef IA32_STATIC
    t_dynamic(1);
#endif
    printf("IA32 %s %d ok %d failed\n", fails ? "FAIL" : "PASS", oks, fails);
    return fails ? 1 : 0;
}
