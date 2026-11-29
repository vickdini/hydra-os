/*
 * fbsdshm: FreeBSD shared memory as Wayland clients use it (microkernel wave 13, Group FG).
 * Runs in the FreeBSD root (tests/linux/fbsdrun_test.c copies it to /freebsd/tmp/fbsdshm
 * and runs it as root):
 *   memfd_create (= shm_open2(SHM_ANON) in FreeBSD's libc) + ftruncate + mmap + fstat,
 *   seals (F_ADD_SEALS/F_GET_SEALS), shm_open(SHM_ANON) without sealing (F_SEAL_SEAL),
 *   named objects (O_CREAT/O_EXCL/O_TRUNC, two mappings share pages, shm_rename incl.
 *   NOREPLACE and EXCHANGE, shm_unlink, EACCES for another user), the path rules, passing
 *   the descriptor over a Unix socket (SCM_RIGHTS) to a child that writes into it, and
 *   LOCAL_PEERCRED on both ends.
 * Prints "ok NAME" / "FAIL NAME ..."; last line "FBSDSHM-DONE fails=N".
 * Build: tools/personality/build-fbsdfg.sh (clang-15, FreeBSD 15.1 sysroot).
 */
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ucred.h>
#include <sys/ioctl.h>
#include <stdint.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails;

static void check(const char *name, int ok, const char *fmt, long a, long b)
{
    if (ok) {
        printf("ok %s\n", name);
    } else {
        fails++;
        printf("FAIL %s: ", name);
        printf(fmt, a, b);
        printf(" (errno %d)\n", errno);
    }
}

static int send_fd(int s, int fd)
{
    char b = 'F';
    struct iovec iov = { &b, 1 };
    union { struct cmsghdr h; char buf[CMSG_SPACE(sizeof(int))]; } u;
    struct msghdr m = { 0 };
    memset(&u, 0, sizeof u);
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = sizeof u.buf;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    return sendmsg(s, &m, 0) == 1 ? 0 : -1;
}

static int recv_fd(int s)
{
    char b;
    struct iovec iov = { &b, 1 };
    union { struct cmsghdr h; char buf[CMSG_SPACE(sizeof(int))]; } u;
    struct msghdr m = { 0 };
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = sizeof u.buf;
    if (recvmsg(s, &m, 0) != 1)
        return -1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
        return -2;
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof fd);
    return fd;
}

/* fbsdshm PATH: connect to a Linux program's socket at PATH (fbsdrun binds it into the
 * FreeBSD root), with the SUN_LEN-style length FreeBSD programs pass (no NUL) */
static int peer(const char *path)
{
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, path, sizeof sa.sun_path - 1);
    sa.sun_len = SUN_LEN(&sa);
    int r = connect(s, (struct sockaddr *)&sa, SUN_LEN(&sa));
    check("connect through the bind (SUN_LEN, no NUL)", r == 0, "r %ld errno %ld", r, errno);
    struct xucred xc;
    socklen_t xl = sizeof xc;
    memset(&xc, 0xff, sizeof xc);
    r = getsockopt(s, SOL_LOCAL, LOCAL_PEERCRED, &xc, &xl);
    check("LOCAL_PEERCRED of the Linux server", r == 0 && xc.cr_uid == geteuid(), "r %ld uid %ld", r, (long)xc.cr_uid);
    char b[4] = { 0 };
    r = write(s, "hello", 5) == 5 && read(s, b, 2) == 2 ? 0 : -1;
    check("the Linux server saw our SO_PEERCRED", r == 0 && strcmp(b, "ok") == 0, "r %ld b0 %ld", r, b[0]);
    printf("FBSDSHM-DONE fails=%d\n", fails);
    return fails != 0;
}

/* fbsdshm drm: Hydra's DRM device with FreeBSD's ioctl encoding (sys/ioccom.h: IOC_IN and
 * IOC_OUT the other way round from Linux), as FreeBSD's libdrm sends it: VERSION, GET_CAP,
 * a dumb buffer made, mapped, written and destroyed. The structures are drm.h's. */
struct drm_version_ { int major, minor, patch; size_t name_len; char *name; size_t date_len; char *date; size_t desc_len; char *desc; };
struct drm_get_cap_ { uint64_t cap, value; };
struct drm_create_dumb_ { uint32_t height, width, bpp, flags, handle, pitch; uint64_t size; };
struct drm_map_dumb_ { uint32_t handle, pad; uint64_t offset; };
struct drm_destroy_dumb_ { uint32_t handle; };
static int drm(void)
{
    int fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    check("open /dev/dri/card0", fd >= 0, "fd %ld", fd, 0);
    if (fd < 0)
        goto out;
    char name[32] = { 0 }, date[32] = { 0 }, desc[64] = { 0 };
    struct drm_version_ v = { 0 };
    v.name_len = sizeof name - 1; v.name = name;
    v.date_len = sizeof date - 1; v.date = date;
    v.desc_len = sizeof desc - 1; v.desc = desc;
    int r = ioctl(fd, _IOWR('d', 0x00, struct drm_version_), &v);
    check("DRM_IOCTL_VERSION (_IOWR)", r == 0 && name[0], "r %ld errno %ld", r, errno);
    printf("drm driver %s %d.%d.%d (%s)\n", name, v.major, v.minor, v.patch, date);
    struct drm_get_cap_ cap = { 1 /* DRM_CAP_DUMB_BUFFER */, 0 };
    r = ioctl(fd, _IOWR('d', 0x0c, struct drm_get_cap_), &cap);
    check("DRM_IOCTL_GET_CAP dumb buffers", r == 0 && cap.value == 1, "r %ld value %ld", r, (long)cap.value);
    struct drm_create_dumb_ cd = { 64, 64, 32, 0, 0, 0, 0 };
    r = ioctl(fd, _IOWR('d', 0xB2, struct drm_create_dumb_), &cd);
    check("MODE_CREATE_DUMB 64x64x32", r == 0 && cd.handle && cd.pitch >= 256 && cd.size >= 16384, "r %ld handle %ld", r, cd.handle);
    struct drm_map_dumb_ md = { cd.handle, 0, 0 };
    r = ioctl(fd, _IOWR('d', 0xB3, struct drm_map_dumb_), &md);
    check("MODE_MAP_DUMB", r == 0, "r %ld errno %ld", r, errno);
    if (r == 0) {
        unsigned *px = mmap(NULL, cd.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, md.offset);
        check("mmap of the dumb buffer", px != MAP_FAILED, "p %lx errno %ld", (long)px, errno);
        if (px != MAP_FAILED) {
            for (unsigned i = 0; i < cd.size / 4; i++)
                px[i] = 0xff336699;
            check("dumb buffer written and read back", px[cd.size / 4 - 1] == 0xff336699, "%lx", px[0], 0);
            munmap(px, cd.size);
        }
    }
    struct drm_destroy_dumb_ dd = { cd.handle };
    r = ioctl(fd, _IOWR('d', 0xB4, struct drm_destroy_dumb_), &dd);
    check("MODE_DESTROY_DUMB", r == 0, "r %ld errno %ld", r, errno);
    r = ioctl(fd, _IOWR('d', 0xB4, struct drm_destroy_dumb_), &dd);
    check("destroyed handle ENOENT", r == -1 && errno == ENOENT, "r %ld errno %ld", r, errno);
    /* _IO('d', 0x1f) DROP_MASTER (no argument): IOC_VOID decoded; any answer but ENOTTY */
    r = ioctl(fd, _IO('d', 0x1f));
    check("_IO (IOC_VOID) command decoded", !(r == -1 && errno == ENOTTY), "r %ld errno %ld", r, errno);
    close(fd);
out:
    printf("FBSDSHM-DONE fails=%d\n", fails);
    return fails != 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && strcmp(argv[1], "drm") == 0)
        return drm();
    if (argc > 1)
        return peer(argv[1]);
    const size_t SZ = 65536;

    /* memfd_create: sealing allowed, ftruncate, mmap, fstat */
    int m = memfd_create("fg-test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    check("memfd_create", m >= 0, "fd %ld", m, 0);
    check("memfd O_CLOEXEC", m >= 0 && (fcntl(m, F_GETFD) & FD_CLOEXEC), "flags %ld", fcntl(m, F_GETFD), 0);
    int r = ftruncate(m, SZ);
    check("memfd ftruncate", r == 0, "r %ld", r, 0);
    struct stat st;
    r = fstat(m, &st);
    check("memfd fstat size and type", r == 0 && st.st_size == (off_t)SZ && S_ISREG(st.st_mode), "size %ld mode %lo", (long)st.st_size, (long)st.st_mode);
    unsigned char *p = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_SHARED, m, 0);
    check("memfd mmap", p != MAP_FAILED, "p %lx", (long)p, 0);
    if (p != MAP_FAILED) {
        for (size_t i = 0; i < SZ; i += 4096)
            p[i] = (unsigned char)(i >> 12);
        unsigned char b = 0;
        pread(m, &b, 1, 4096 * 3);
        check("memfd mapping and pread agree", b == 3, "b %ld", b, 0);
    }
    r = fcntl(m, F_GET_SEALS);
    check("memfd starts unsealed", r == 0, "seals %ld", r, 0);
    r = fcntl(m, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW);
    check("F_ADD_SEALS shrink|grow", r == 0, "r %ld", r, 0);
    r = fcntl(m, F_GET_SEALS);
    check("F_GET_SEALS", r == (F_SEAL_SHRINK | F_SEAL_GROW), "seals %ld", r, 0);
    r = ftruncate(m, SZ / 2);
    check("sealed: ftruncate smaller EPERM", r == -1 && errno == EPERM, "r %ld errno %ld", r, errno);

    /* shm_open(SHM_ANON) without SHM_ALLOW_SEALING: F_SEAL_SEAL */
    int a = shm_open(SHM_ANON, O_RDWR, 0600);
    check("shm_open SHM_ANON", a >= 0, "fd %ld", a, 0);
    r = fcntl(a, F_GET_SEALS);
    check("SHM_ANON sealed with F_SEAL_SEAL", r == F_SEAL_SEAL, "seals %ld", r, 0);
    r = fcntl(a, F_ADD_SEALS, F_SEAL_WRITE);
    check("F_SEAL_SEAL: F_ADD_SEALS EPERM", r == -1 && errno == EPERM, "r %ld errno %ld", r, errno);
    r = shm_open(SHM_ANON, O_RDONLY, 0600);
    check("SHM_ANON O_RDONLY EINVAL", r == -1 && errno == EINVAL, "r %ld errno %ld", r, errno);
    close(a);

    /* named objects */
    shm_unlink("/fg-test");
    shm_unlink("/fg-test2");
    int n1 = shm_open("/fg-test", O_RDWR | O_CREAT | O_EXCL, 0644);
    check("named create", n1 >= 0, "fd %ld", n1, 0);
    r = shm_open("/fg-test", O_RDWR | O_CREAT | O_EXCL, 0644);
    check("named O_EXCL EEXIST", r == -1 && errno == EEXIST, "r %ld errno %ld", r, errno);
    r = shm_open("fg-test", O_RDWR | O_CREAT, 0644);
    check("named without / EINVAL", r == -1 && errno == EINVAL, "r %ld errno %ld", r, errno);
    ftruncate(n1, 8192);
    int n2 = shm_open("/fg-test", O_RDWR, 0);
    check("named reopen", n2 >= 0, "fd %ld", n2, 0);
    unsigned char *q1 = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, n1, 0);
    unsigned char *q2 = mmap(NULL, 8192, PROT_READ, MAP_SHARED, n2, 0);
    if (q1 != MAP_FAILED && q2 != MAP_FAILED) {
        q1[5000] = 0x5a;
        check("named: two mappings share pages", q2[5000] == 0x5a, "q2 %ld", q2[5000], 0);
    } else {
        check("named mmap", 0, "q1 %lx", (long)q1, 0);
    }
    int ro = shm_open("/fg-test", O_RDONLY, 0);
    void *w = ro >= 0 ? mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0) : NULL;
    check("O_RDONLY object: shared writable mmap refused (EACCES)", ro >= 0 && w == MAP_FAILED && errno == EACCES, "ro %ld errno %ld", ro, errno);
    r = ro >= 0 ? ftruncate(ro, 4096) : 0;
    check("O_RDONLY object: ftruncate refused", r == -1, "r %ld errno %ld", r, errno);
    if (ro >= 0)
        close(ro);
    r = shm_rename("/fg-test", "/fg-none", SHM_RENAME_EXCHANGE);
    check("shm_rename EXCHANGE with a missing target ENOENT", r == -1 && errno == ENOENT, "r %ld errno %ld", r, errno);
    pid_t c = fork();
    if (c == 0) {
        if (setgid(65534) || setuid(65534))
            _exit(9);
        int x = shm_open("/fg-test", O_RDWR, 0);
        _exit(x == -1 && errno == EACCES ? 0 : 1);
    }
    int ws = -1;
    waitpid(c, &ws, 0);
    check("named: other user O_RDWR EACCES (mode 0644)", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "status %lx", ws, 0);
    r = shm_rename("/fg-test", "/fg-test2", 0);
    check("shm_rename", r == 0, "r %ld", r, 0);
    r = shm_open("/fg-test", O_RDWR, 0);
    check("old name gone ENOENT", r == -1 && errno == ENOENT, "r %ld errno %ld", r, errno);
    int n3 = shm_open("/fg-test", O_RDWR | O_CREAT, 0600);
    r = shm_rename("/fg-test", "/fg-test2", SHM_RENAME_NOREPLACE);
    check("shm_rename NOREPLACE EEXIST", r == -1 && errno == EEXIST, "r %ld errno %ld", r, errno);
    ftruncate(n3, 4096);
    r = shm_rename("/fg-test", "/fg-test2", SHM_RENAME_EXCHANGE);
    check("shm_rename EXCHANGE", r == 0, "r %ld", r, 0);
    int n4 = shm_open("/fg-test2", O_RDWR | O_TRUNC, 0);
    r = n4 >= 0 ? fstat(n4, &st) : -1;
    check("EXCHANGE swapped, O_TRUNC empties", r == 0 && st.st_size == 0 && fstat(n1, &st) == 0 && st.st_size == 8192, "size %ld r %ld", (long)st.st_size, r);
    r = shm_unlink("/fg-test2");
    int r2 = shm_unlink("/fg-test");
    check("shm_unlink", r == 0 && r2 == 0, "r %ld r2 %ld", r, r2);
    r = shm_unlink("/fg-test");
    check("shm_unlink again ENOENT", r == -1 && errno == ENOENT, "r %ld errno %ld", r, errno);
    if (q1 != MAP_FAILED)
        check("unlinked object still mapped", q1[5000] == 0x5a, "q1 %ld", q1[5000], 0);

    /* SCM_RIGHTS: the child maps the memfd it receives and writes into it */
    int sv[2];
    r = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    check("socketpair", r == 0, "r %ld", r, 0);
    struct xucred xc;
    socklen_t xl = sizeof xc;
    memset(&xc, 0xff, sizeof xc);
    r = getsockopt(sv[0], SOL_LOCAL, LOCAL_PEERCRED, &xc, &xl);
    check("LOCAL_PEERCRED on a socketpair", r == 0 && xc.cr_version == XUCRED_VERSION && xc.cr_uid == geteuid() && xl == sizeof xc, "r %ld uid %ld", r, (long)xc.cr_uid);
    c = fork();
    if (c == 0) {
        close(sv[0]);
        int fd = recv_fd(sv[1]);
        if (fd < 0)
            _exit(2);
        unsigned char *cp = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (cp == MAP_FAILED)
            _exit(3);
        if (cp[4096 * 5] != 5)
            _exit(4);
        memcpy(cp + 100, "from the child", 15);
        _exit(0);
    }
    close(sv[1]);
    r = send_fd(sv[0], m);
    check("sendmsg SCM_RIGHTS", r == 0, "r %ld", r, 0);
    ws = -1;
    waitpid(c, &ws, 0);
    check("child mapped the passed memfd", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "status %lx", ws, 0);
    if (p != MAP_FAILED)
        check("child's write visible", memcmp(p + 100, "from the child", 15) == 0, "%ld", 0, 0);

    /* a listening socket: LOCAL_PEERCRED on both ends (Wayland's clients and KWin ask) */
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sa = { 0 };
    sa.sun_family = AF_UNIX;
    strcpy(sa.sun_path, "/tmp/fbsdshm.sock");
    unlink(sa.sun_path);
    r = bind(l, (struct sockaddr *)&sa, sizeof sa);
    if (r == 0)
        r = listen(l, 1);
    int cl = socket(AF_UNIX, SOCK_STREAM, 0);
    if (r == 0)
        r = connect(cl, (struct sockaddr *)&sa, sizeof sa);
    int ac = r == 0 ? accept(l, NULL, NULL) : -1;
    check("bind/listen/connect/accept", r == 0 && ac >= 0, "r %ld ac %ld", r, ac);
    xl = sizeof xc;
    memset(&xc, 0xff, sizeof xc);
    r = getsockopt(cl, SOL_LOCAL, LOCAL_PEERCRED, &xc, &xl);
    check("LOCAL_PEERCRED client side", r == 0 && xc.cr_uid == geteuid() && xc.cr_ngroups >= 1, "r %ld uid %ld", r, (long)xc.cr_uid);
    xl = sizeof xc;
    memset(&xc, 0xff, sizeof xc);
    r = ac >= 0 ? getsockopt(ac, SOL_LOCAL, LOCAL_PEERCRED, &xc, &xl) : -1;
    check("LOCAL_PEERCRED server side", r == 0 && xc.cr_uid == geteuid(), "r %ld uid %ld", r, (long)xc.cr_uid);
    unlink(sa.sun_path);

    printf("FBSDSHM-DONE fails=%d\n", fails);
    return fails != 0;
}
