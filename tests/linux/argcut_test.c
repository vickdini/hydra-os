// wave19 19-A: 32-bit system call arguments with garbage in the upper half of the register.
// Linux reads an `int`/`unsigned int` argument from the low 32 bits only (SYSCALL_DEFINE's
// casts); the x86-64 calling convention leaves the upper half of such a register undefined.
// Hydra read descriptors as 64-bit values: glycin (gdk-pixbuf's SVG loader) called
// ioctl(8, FIONBIO) with rdi = 0x9_0000_0008 and got EBADF, so every SVG icon in GTK programs
// failed ("IO error: Bad file descriptor (os error 9)", GParted's empty toolbar). Checked
// here with raw system calls: descriptors and commands with dirty upper halves on server
// objects (a Unix socket pair, a pipe) and kernel files, AT_FDCWD in the low half only, an
// ioctl request sign-extended as musl passes it, and the argument registers coming back
// unchanged (inline-assembly callers keep values in them). Then the SVG load itself, when
// Python's GdkPixbuf is installed.
// Build: gcc -O1 -w -o argcut argcut_test.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) fails++;
}

// A raw system call; *kept is 1 if every argument register came back unchanged
static long rawsys(long nr, unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3, int *kept) {
    register unsigned long r10 asm("r10") = a3;
    register unsigned long r8 asm("r8") = 0, r9 asm("r9") = 0; // (sendto's address: none)
    unsigned long o0 = a0, o1 = a1, o2 = a2, o3 = a3;
    unsigned long d0 = a0, d1 = a1, d2 = a2;
    long ret;
    asm volatile("syscall" : "=a"(ret), "+D"(d0), "+S"(d1), "+d"(d2), "+r"(r10), "+r"(r8), "+r"(r9) : "a"(nr) : "rcx", "r11", "memory");
    if (kept) *kept = d0 == o0 && d1 == o1 && d2 == o2 && r10 == o3;
    return ret;
}

#define DIRTY(fd) ((unsigned long)(unsigned)(fd) | 0x9ul << 32)

int main(void) {
    int kept, all_kept = 1;
    int sv[2];
    check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
    // glycin's call: ioctl(fd, FIONBIO, &1) with the pair loaded as one 64-bit word
    int one = 1;
    unsigned long pair;
    memcpy(&pair, sv, 8);
    long r = rawsys(SYS_ioctl, pair, FIONBIO, (unsigned long)&one, 0, &kept);
    all_kept &= kept;
    check(r == 0, "ioctl(socket | garbage << 32, FIONBIO)");
    check((fcntl(sv[0], F_GETFL) & O_NONBLOCK) != 0, "  ... and the socket is non-blocking");
    r = rawsys(SYS_fcntl, DIRTY(sv[1]), 0xdead00000000ul | F_GETFD, 0, 0, &kept);
    all_kept &= kept;
    check(r == FD_CLOEXEC, "fcntl(dirty fd, dirty F_GETFD) = FD_CLOEXEC");
    // write and read on the pair (the calls that go to the socket's service)
    r = rawsys(SYS_write, DIRTY(sv[0]), (unsigned long)"hello", 5, 0, &kept);
    all_kept &= kept;
    check(r == 5, "write(dirty socket)");
    char buf[16] = {0};
    r = rawsys(SYS_read, DIRTY(sv[1]), (unsigned long)buf, sizeof buf, 0, &kept);
    all_kept &= kept;
    check(r == 5 && memcmp(buf, "hello", 5) == 0, "read(dirty socket)");
    r = rawsys(SYS_sendto, DIRTY(sv[1]), (unsigned long)"abc", 3, 0xffff000000000000ul | MSG_DONTWAIT, &kept);
    all_kept &= kept;
    check(r == 3, "sendto(dirty socket, dirty flags)");
    r = rawsys(SYS_recvfrom, DIRTY(sv[0]), (unsigned long)buf, sizeof buf, 0x7700000000ul, &kept);
    all_kept &= kept;
    check(r == 3 && memcmp(buf, "abc", 3) == 0, "recvfrom(dirty socket)");
    // a pipe
    int p[2];
    check(pipe(p) == 0, "pipe");
    r = rawsys(SYS_write, DIRTY(p[1]), (unsigned long)"xy", 2, 0, &kept);
    all_kept &= kept;
    r = rawsys(SYS_read, DIRTY(p[0]), (unsigned long)buf, sizeof buf, 0, &kept);
    all_kept &= kept;
    check(r == 2 && buf[0] == 'x', "write/read(dirty pipe)");
    // a file: openat with AT_FDCWD in the low half only, fstat, lseek, dup2, close
    long fd = rawsys(SYS_openat, (unsigned)AT_FDCWD, (unsigned long)"/proc/self/cmdline", O_RDONLY | 0x5500000000ul, 0, &kept);
    all_kept &= kept;
    check(fd >= 0, "openat(AT_FDCWD in the low half, path, dirty flags)");
    if (fd >= 0) {
        r = rawsys(SYS_lseek, DIRTY(fd), 1, 0x100000000ul | SEEK_SET, 0, &kept);
        all_kept &= kept;
        check(r == 1, "lseek(dirty fd, 1, dirty SEEK_SET)");
        r = rawsys(SYS_dup2, DIRTY(fd), DIRTY(40), 0, 0, &kept);
        all_kept &= kept;
        check(r == 40, "dup2(dirty, dirty 40) = 40");
        r = rawsys(SYS_close, DIRTY(40), 0, 0, 0, &kept);
        all_kept &= kept;
        check(r == 0 && fcntl(40, F_GETFD) < 0 && errno == EBADF, "close(dirty 40) closes 40");
        close(fd);
    }
    // -1 stays -1: EBADF, however it is passed
    check(rawsys(SYS_close, 0xfffffffful, 0, 0, 0, 0) == -EBADF, "close(-1 in the low half) = EBADF");
    check(rawsys(SYS_close, ~0ul, 0, 0, 0, 0) == -EBADF, "close(-1) = EBADF");
    // musl's ioctl(int fd, int req, ...): TIOCGPTN sign-extended
    int m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (m >= 0) {
        unsigned n = 12345;
        r = rawsys(SYS_ioctl, m, (unsigned long)(long)(int)TIOCGPTN, (unsigned long)&n, 0, &kept);
        all_kept &= kept;
        check(r == 0 && n != 12345, "ioctl(ptmx, TIOCGPTN sign-extended)");
        close(m);
    } else {
        printf("skip TIOCGPTN (/dev/ptmx: %s)\n", strerror(errno));
    }
    // review 1: descriptor-making calls, signals, futexes, clocks
    int p2[2] = {-1, -1};
    r = rawsys(SYS_pipe2, (unsigned long)p2, 0x5ul << 32 | O_CLOEXEC, 0, 0, &kept);
    all_kept &= kept;
    check(r == 0 && (fcntl(p2[0], F_GETFD) & FD_CLOEXEC), "pipe2(fds, dirty O_CLOEXEC)");
    close(p2[0]); close(p2[1]);
    r = rawsys(SYS_eventfd2, 0x1ul << 32 | 3, 0x2ul << 32, 0, 0, &kept);
    all_kept &= kept;
    unsigned long long ev = 0;
    check(r >= 0 && read(r, &ev, 8) == 8 && ev == 3, "eventfd2(dirty count 3, dirty flags)");
    if (r >= 0) close(r);
    r = rawsys(SYS_kill, 0x7ul << 32 | (unsigned)getpid(), 0x7ul << 32, 0, 0, &kept);
    all_kept &= kept;
    check(r == 0, "kill(dirty own pid, dirty 0)");
    unsigned fw = 0;
    r = rawsys(SYS_futex, (unsigned long)&fw, 0x3ul << 32 | 1 /* FUTEX_WAKE */, 0x1ul << 32 | 1, 0, &kept);
    all_kept &= kept;
    check(r == 0, "futex(dirty FUTEX_WAKE, dirty 1)");
    struct timespec ts = {0, 0};
    r = rawsys(SYS_clock_gettime, 0x8ul << 32 | 1 /* CLOCK_MONOTONIC */, (unsigned long)&ts, 0, 0, &kept);
    all_kept &= kept;
    check(r == 0 && (ts.tv_sec || ts.tv_nsec), "clock_gettime(dirty CLOCK_MONOTONIC)");
    check(all_kept, "every argument register came back as it was passed");
    close(sv[0]);
    close(sv[1]);

    // The NUC's case end to end: an SVG icon through gdk-pixbuf (glycin's loader)
    if (access("/usr/bin/python3", X_OK) == 0 && access("/usr/share/icons/breeze/actions/24/edit-copy.svg", R_OK) == 0 &&
        system("/usr/bin/python3 -c 'import gi; gi.require_version(\"GdkPixbuf\",\"2.0\")' >/dev/null 2>&1") == 0) {
        int rc = system("/usr/bin/python3 -c 'import gi; gi.require_version(\"GdkPixbuf\",\"2.0\"); from gi.repository import GdkPixbuf; "
                        "p=GdkPixbuf.Pixbuf.new_from_file(\"/usr/share/icons/breeze/actions/24/edit-copy.svg\"); assert p.get_width()==24'");
        check(rc == 0, "GdkPixbuf loads breeze's edit-copy.svg");
    } else {
        printf("skip the SVG load (no python3-gi or breeze icons)\n");
    }

    printf(fails ? "ARGCUT FAIL (%d)\n" : "ARGCUT PASS\n", fails);
    return fails ? 1 : 0;
}
