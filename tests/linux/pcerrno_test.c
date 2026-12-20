// pcerrno_test: the kernel's path cache answers with vfs-server's errno (w22-c review L3).
// Each call runs three times (a miss that fills, then hits) and must give the same answer
// every time; the checks vfs-server makes before its walk come first. Prints "PCERRNO ok".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails;

static void same(const char *what, int (*f)(void), int want_errno) {
    int e[3];
    for (int i = 0; i < 3; i++) {
        errno = 0;
        int r = f();
        e[i] = r < 0 ? errno : 0;
    }
    int ok = e[0] == e[1] && e[1] == e[2] && (want_errno < 0 || e[0] == want_errno);
    printf("PCERRNO %-44s %d %d %d %s\n", what, e[0], e[1], e[2], ok ? "ok" : "FAILED");
    if (!ok) fails++;
}

static char longp[512];
static int f_mode(void) { return access("/usr/bin", 8); }
static int f_mode_missing(void) { return access("/usr/no/such/thing", 8); }
static int f_mode2(void) { return faccessat(AT_FDCWD, "/usr/no/such", 0x10, 0); }
static int f_rl0(void) { char b[4]; return (int)readlink("/usr/no/such", b, 0); }
static int f_rl0b(void) { char b[4]; return (int)readlink("/usr/bin", b, 0); }
static int f_long(void) { struct stat st; return stat(longp, &st); }
static int f_long2(void) { return access(longp, 0); }
static int f_plain(void) { struct stat st; return stat("/usr/bin", &st); }

int main(void) {
    mkdir("/tmp/pce", 0755);
    mkdir("/tmp/pce/closed", 0);
    char comp[300];
    memset(comp, 'x', sizeof comp - 1);
    comp[sizeof comp - 1] = 0;
    snprintf(longp, sizeof longp, "/tmp/pce/closed/%s/f", comp);
    same("access mode 8", f_mode, EINVAL);
    same("access mode 8, missing path", f_mode_missing, EINVAL);
    same("faccessat mode 0x10, missing path", f_mode2, EINVAL);
    same("readlink size 0, missing path", f_rl0, EINVAL);
    same("readlink size 0, a directory", f_rl0b, EINVAL);
    // (vfs-server: ENAMETOOLONG, its check before the walk; Linux: EACCES. Only the same answer
    // on a miss and on hits is asked here)
    same("stat, long component behind mode 0 dir", f_long, -1);
    same("access, long component behind mode 0 dir", f_long2, -1);
    same("stat /usr/bin", f_plain, 0);
    rmdir("/tmp/pce/closed");
    printf(fails ? "PCERRNO FAILED %d\n" : "PCERRNO ok\n", fails);
    return fails ? 1 : 0;
}
