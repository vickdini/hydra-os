/* w25-s: /proc/sys/kernel/hostname and domainname (lx-proc's files, written through the
 * kernel's mechanism). Run as root (the suite runs it with sudo):
 *   gcc -O1 -w -o esp/bin/w25suts.elf tests/linux/w25s_uts_test.c && strip esp/bin/w25suts.elf
 * Prints "w25suts: N passed, M failed"; exit status 0 when all passed. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int pass, fail;
#define CHECK(c, ...)                                                                                                  \
    do {                                                                                                               \
        if (c)                                                                                                         \
            pass++;                                                                                                    \
        else {                                                                                                         \
            fail++;                                                                                                    \
            printf("FAIL %s:%d ", __FILE__, __LINE__);                                                                 \
            printf(__VA_ARGS__);                                                                                       \
            printf(" (errno %d)\n", errno);                                                                            \
        }                                                                                                              \
    } while (0)

static int rd(const char *p, char *b, size_t n) {
    int fd = open(p, O_RDONLY);
    if (fd < 0)
        return -errno;
    int r = read(fd, b, n - 1);
    int e = errno;
    close(fd);
    if (r < 0)
        return -e;
    b[r] = 0;
    return r;
}

static int wr(const char *p, const char *s, size_t n) {
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -errno;
    int r = write(fd, s, n);
    int e = errno;
    close(fd);
    return r < 0 ? -e : r;
}

/* runs f in a child; its exit status */
static int in_child(int (*f)(void)) {
    pid_t p = fork();
    if (p == 0)
        _exit(f());
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 255;
}

static int as_nobody(void) {
    if (setgid(65534) || setuid(65534))
        return 10;
    char b[128];
    if (rd("/proc/sys/kernel/hostname", b, sizeof b) <= 0)
        return 11;
    int r = wr("/proc/sys/kernel/hostname", "x\n", 2);
    return r == -EACCES ? 0 : 12;
}

static int without_cap(void) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d))
        return 20;
    d[0].effective &= ~(1u << CAP_SYS_ADMIN);
    if (syscall(SYS_capset, &h, d))
        return 21;
    /* (Hydra asks for CAP_SYS_ADMIN, as sethostname; Linux's sysctl only for euid 0) */
    int r = wr("/proc/sys/kernel/hostname", "w25s-uts\n", 9);
    char v[256] = "";
    rd("/proc/version", v, sizeof v);
    return r == -EPERM || (r == 9 && !strstr(v, "hydra")) ? 0 : 22;
}

static int in_new_uts(void) {
    if (unshare(CLONE_NEWUTS))
        return 30;
    if (wr("/proc/sys/kernel/hostname", "w25s-inner\n", 11) != 11)
        return 31;
    struct utsname u;
    uname(&u);
    return strcmp(u.nodename, "w25s-inner") ? 32 : 0;
}

int main(void) {
    struct utsname u;
    char b[256], want[200], old_host[128], old_dom[128];
    struct stat st;
    uname(&u);
    snprintf(old_host, sizeof old_host, "%s", u.nodename);
    snprintf(old_dom, sizeof old_dom, "%s", u.domainname);

    /* read: the UTS names and a newline */
    snprintf(want, sizeof want, "%s\n", u.nodename);
    CHECK(rd("/proc/sys/kernel/hostname", b, sizeof b) > 0 && !strcmp(b, want), "hostname reads '%s', uname '%s'", b, u.nodename);
    snprintf(want, sizeof want, "%s\n", u.domainname);
    CHECK(rd("/proc/sys/kernel/domainname", b, sizeof b) > 0 && !strcmp(b, want), "domainname reads '%s', uname '%s'", b, u.domainname);
    CHECK(stat("/proc/sys/kernel/hostname", &st) == 0 && (st.st_mode & 07777) == 0644 && S_ISREG(st.st_mode), "hostname mode %o", st.st_mode);
    int seen = 0;
    DIR *d = opendir("/proc/sys/kernel");
    for (struct dirent *e; d && (e = readdir(d));)
        seen += !strcmp(e->d_name, "hostname") + !strcmp(e->d_name, "domainname");
    if (d)
        closedir(d);
    CHECK(seen == 2, "sys/kernel lists hostname and domainname (%d)", seen);

    /* write as root: uname follows; one newline is dropped; 65 bytes are too long */
    CHECK(wr("/proc/sys/kernel/hostname", "w25s-uts\n", 9) == 9, "write hostname");
    uname(&u);
    CHECK(!strcmp(u.nodename, "w25s-uts"), "uname after the write: '%s'", u.nodename);
    CHECK(rd("/proc/sys/kernel/hostname", b, sizeof b) > 0 && !strcmp(b, "w25s-uts\n"), "read after the write: '%s'", b);
    CHECK(wr("/proc/sys/kernel/domainname", "w25s.example", 12) == 12, "write domainname");
    uname(&u);
    CHECK(!strcmp(u.domainname, "w25s.example"), "domainname after the write: '%s'", u.domainname);
    char longname[66];
    memset(longname, 'x', 65);
    CHECK(wr("/proc/sys/kernel/hostname", longname, 65) == 65, "65 bytes: taken");
    uname(&u);
    CHECK(strlen(u.nodename) == 64, "cut at 64 bytes: %zu", strlen(u.nodename));
    wr("/proc/sys/kernel/hostname", "w25s-uts\n", 9);

    /* others: not root (EACCES at open), root without CAP_SYS_ADMIN (EPERM) */
    CHECK(in_child(as_nobody) == 0, "nobody: reads, cannot open for writing");
    CHECK(in_child(without_cap) == 0, "no CAP_SYS_ADMIN: EPERM");
    /* a UTS namespace of its own: the parent's name stays */
    CHECK(in_child(in_new_uts) == 0, "a new UTS namespace takes its own name");
    uname(&u);
    CHECK(!strcmp(u.nodename, "w25s-uts"), "the parent's name stays: '%s'", u.nodename);

    /* put the names back */
    snprintf(b, sizeof b, "%s\n", old_host);
    wr("/proc/sys/kernel/hostname", b, strlen(b));
    snprintf(b, sizeof b, "%s\n", old_dom);
    wr("/proc/sys/kernel/domainname", b, strlen(b));
    uname(&u);
    CHECK(!strcmp(u.nodename, old_host) && !strcmp(u.domainname, old_dom), "names put back");
    printf("w25suts: %d passed, %d failed\n", pass, fail);
    return fail != 0;
}
