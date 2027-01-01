/* w31-q: O_PATH opens with flags Linux ignores (pressure-vessel's capsule-capture-libs opens
 * its provider's directories with O_RDWR | O_PATH | O_DIRECTORY through /proc/self/fd/N/...:
 * Hydra said EISDIR, Steam Linux Runtime 4 did not start).
 *   gcc -O1 -w -o opath_test.elf opath_test.c
 * Last line: OPATH PASS or OPATH FAIL.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (errno %d)\n", errno); } } while (0)

int main(void) {
    char d[] = "/tmp/opath_test.XXXXXX";
    CHECK(mkdtemp(d) != NULL, "mkdtemp");
    char sub[128], file[128];
    snprintf(sub, sizeof sub, "%s/lib", d);
    snprintf(file, sizeof file, "%s/lib/f", d);
    CHECK(mkdir(sub, 0755) == 0, "mkdir");
    int f = open(file, O_CREAT | O_WRONLY, 0644);
    CHECK(f >= 0, "create");
    close(f);

    /* the access mode is ignored with O_PATH: a directory opens */
    int a = open(sub, O_RDWR | O_PATH | O_DIRECTORY | O_CLOEXEC);
    CHECK(a >= 0, "open dir O_RDWR|O_PATH|O_DIRECTORY");
    int b = open(sub, O_WRONLY | O_PATH);
    CHECK(b >= 0, "open dir O_WRONLY|O_PATH");
    /* O_CREAT, O_TRUNC, O_EXCL are ignored too */
    int c = open(sub, O_RDWR | O_PATH | O_CREAT | O_TRUNC | O_EXCL, 0600);
    CHECK(c >= 0, "open dir O_PATH|O_CREAT|O_TRUNC|O_EXCL");
    /* through a directory descriptor's magic link, as pressure-vessel does */
    int root = open(d, O_PATH | O_DIRECTORY);
    CHECK(root >= 0, "open root O_PATH");
    char via[128];
    snprintf(via, sizeof via, "/proc/self/fd/%d/lib", root);
    int e = open(via, O_RDWR | O_CLOEXEC | O_PATH | O_DIRECTORY);
    CHECK(e >= 0, "open %s O_RDWR|O_PATH|O_DIRECTORY", via);
    int g = openat(root, "lib", O_RDWR | O_PATH | O_DIRECTORY);
    CHECK(g >= 0, "openat root lib O_RDWR|O_PATH");
    /* the descriptor is a path one: fcntl shows O_PATH, reading fails with EBADF */
    if (e >= 0) {
        int fl = fcntl(e, F_GETFL);
        CHECK(fl >= 0 && (fl & O_PATH) && (fl & O_ACCMODE) == O_RDONLY, "F_GETFL %o", fl);
        int x = openat(e, "f", O_RDONLY);
        CHECK(x >= 0, "openat via the O_PATH dir");
        if (x >= 0) close(x);
    }
    int h = open(file, O_RDWR | O_PATH);
    CHECK(h >= 0, "file O_RDWR|O_PATH");
    char ch;
    errno = 0;
    CHECK(h < 0 || (write(h, "x", 1) < 0 && errno == EBADF), "write on O_PATH gives EBADF");
    errno = 0;
    CHECK(h < 0 || (read(h, &ch, 1) < 0 && errno == EBADF), "read on O_PATH gives EBADF");
    /* without O_PATH a directory is not opened for writing */
    errno = 0;
    CHECK(open(sub, O_RDWR) < 0 && errno == EISDIR, "open dir O_RDWR: EISDIR");
    /* openat2 refuses the extra flags */
    struct open_how how = { .flags = O_RDWR | O_PATH | O_DIRECTORY };
    errno = 0;
    long r = syscall(SYS_openat2, AT_FDCWD, sub, &how, sizeof how);
    CHECK(r < 0 && errno == EINVAL, "openat2 O_PATH|O_RDWR: EINVAL (r %ld)", r);
    how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
    r = syscall(SYS_openat2, AT_FDCWD, sub, &how, sizeof how);
    CHECK(r >= 0, "openat2 O_PATH|O_DIRECTORY|O_CLOEXEC");

    unlink(file);
    rmdir(sub);
    rmdir(d);
    printf("OPATH %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
