/* fsreuse: create and delete many objects of every kind and check stat each time
 * (wave 12, Group CK). ZFS gives a freed object's number to the next new object, so a
 * cache keyed by object number must not show the old object's attributes.
 *
 *   fsreuse [dir] [rounds]    default /var/tmp/fsreuse.d, 300 rounds
 *
 * Kinds per round: open(O_CREAT), mkdir (with a file inside), mkfifo, symlink, a Unix
 * socket's bind, mknod (a regular file), O_TMPFILE + linkat, rename over an existing name,
 * and a file removed while open (its number is freed at the close). Each round uses other
 * permission bits, so an old object's attributes show. Prints "FSREUSE PASS ..." or the
 * first failures and "FSREUSE FAIL n". */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int fails, checks;
static long reused;
static ino_t seen[64];

static void fail(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (++fails <= 20) {
        printf("FAIL: ");
        vprintf(fmt, ap);
        printf("\n");
    }
    va_end(ap);
}

/* Counts numbers seen again among the last 64 objects (reuse happened) */
static void note(ino_t i) {
    for (int k = 0; k < 64; k++)
        if (seen[k] == i) {
            reused++;
            break;
        }
    memmove(seen + 1, seen, sizeof seen - sizeof *seen);
    seen[0] = i;
}

/* lstat `p` and check its type, permission bits and link count (-1: any) */
static ino_t check(const char *p, mode_t type, mode_t perm, int nlink, const char *what, int round) {
    struct stat st;
    checks++;
    if (lstat(p, &st) < 0) {
        fail("%s round %d: lstat %s: %s", what, round, p, strerror(errno));
        return 0;
    }
    if ((st.st_mode & S_IFMT) != type || (perm != (mode_t)-1 && (st.st_mode & 07777) != perm) || (nlink >= 0 && st.st_nlink != (nlink_t)nlink))
        fail("%s round %d: %s ino %lu mode %o nlink %lu, want type %o perm %o nlink %d", what, round, p, (unsigned long)st.st_ino, st.st_mode,
             (unsigned long)st.st_nlink, type, perm, nlink);
    note(st.st_ino);
    return st.st_ino;
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "/var/tmp/fsreuse.d";
    int rounds = argc > 2 ? atoi(argv[2]) : 300;
    umask(0);
    mkdir(dir, 0755);
    if (chdir(dir) < 0) {
        perror(dir);
        return 2;
    }
    char buf[256], t[64];
    for (int r = 0; r < rounds; r++) {
        mode_t perm = 0600 | (r % 8) << 3; /* other permission bits each round */
        /* 1: open(O_CREAT) */
        int fd = open("f", O_CREAT | O_EXCL | O_WRONLY, perm);
        if (fd < 0)
            fail("create round %d: %s", r, strerror(errno));
        else {
            struct stat st;
            fstat(fd, &st);
            checks++;
            if (!S_ISREG(st.st_mode) || st.st_size != 0 || (st.st_mode & 07777) != perm)
                fail("create round %d: fstat mode %o size %ld", r, st.st_mode, (long)st.st_size);
            close(fd);
            check("f", S_IFREG, perm, 1, "create", r);
            unlink("f");
        }
        /* 2: mkdir, a file inside */
        if (mkdir("d", perm | 0100) < 0) fail("mkdir round %d: %s", r, strerror(errno));
        check("d", S_IFDIR, perm | 0100, 2, "mkdir", r);
        if ((fd = open("d/x", O_CREAT | O_WRONLY, 0644)) >= 0) close(fd);
        check("d/x", S_IFREG, 0644, 1, "mkdir-inner", r);
        unlink("d/x");
        rmdir("d");
        /* 3: mkfifo */
        if (mkfifo("p", perm) < 0) fail("mkfifo round %d: %s", r, strerror(errno));
        check("p", S_IFIFO, perm, 1, "mkfifo", r);
        unlink("p");
        /* 4: symlink, a target of this round */
        snprintf(t, sizeof t, "target-%d", r);
        if (symlink(t, "l") < 0) fail("symlink round %d: %s", r, strerror(errno));
        check("l", S_IFLNK, 0777, 1, "symlink", r);
        ssize_t n = readlink("l", buf, sizeof buf - 1);
        buf[n < 0 ? 0 : n] = 0;
        checks++;
        if (strcmp(buf, t)) fail("symlink round %d: readlink %s, want %s", r, buf, t);
        unlink("l");
        /* 5: a Unix socket's node */
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a = {.sun_family = AF_UNIX};
        snprintf(a.sun_path, sizeof a.sun_path, "%s/s", dir);
        if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) fail("bind round %d: %s", r, strerror(errno));
        check("s", S_IFSOCK, (mode_t)-1, -1, "socket", r);
        close(s);
        unlink("s");
        /* 6: mknod (a regular file) */
        if (mknod("m", S_IFREG | perm, 0) < 0) fail("mknod round %d: %s", r, strerror(errno));
        check("m", S_IFREG, perm, 1, "mknod", r);
        unlink("m");
        /* 7: O_TMPFILE, then a name */
        fd = open(".", O_TMPFILE | O_WRONLY, perm);
        if (fd < 0)
            fail("O_TMPFILE round %d: %s", r, strerror(errno));
        else {
            struct stat st;
            fstat(fd, &st);
            checks++;
            if (!S_ISREG(st.st_mode) || st.st_nlink != 0 || (st.st_mode & 07777) != perm)
                fail("O_TMPFILE round %d: fstat mode %o nlink %lu", r, st.st_mode, (unsigned long)st.st_nlink);
            char fdp[64];
            snprintf(fdp, sizeof fdp, "/proc/self/fd/%d", fd);
            if (linkat(AT_FDCWD, fdp, AT_FDCWD, "t", AT_SYMLINK_FOLLOW) < 0)
                fail("linkat round %d: %s", r, strerror(errno));
            else {
                check("t", S_IFREG, perm, 1, "tmpfile", r);
                unlink("t");
            }
            close(fd);
        }
        /* 8: rename over an existing name */
        if ((fd = open("r1", O_CREAT | O_WRONLY, perm)) >= 0) close(fd);
        if ((fd = open("r2", O_CREAT | O_WRONLY, 0644)) >= 0) close(fd);
        ino_t i1 = check("r1", S_IFREG, perm, 1, "rename-src", r);
        if (rename("r1", "r2") < 0) fail("rename round %d: %s", r, strerror(errno));
        ino_t i2 = check("r2", S_IFREG, perm, 1, "rename", r);
        checks++;
        if (i1 != i2) fail("rename round %d: r2 is %lu, want %lu", r, (unsigned long)i2, (unsigned long)i1);
        unlink("r2");
        /* 9: removed while open (fstat after the unlink), the number freed at the close */
        if ((fd = open("o", O_CREAT | O_RDWR, perm)) >= 0) {
            unlink("o");
            struct stat st;
            fstat(fd, &st);
            checks++;
            if (st.st_nlink != 0) fail("open-unlinked round %d: nlink %lu", r, (unsigned long)st.st_nlink);
            /* (through the path walk too: the file service caches what it sees) */
            char fdp[64];
            snprintf(fdp, sizeof fdp, "/proc/self/fd/%d", fd);
            stat(fdp, &st);
            fstatat(fd, "", &st, AT_EMPTY_PATH);
            close(fd);
            /* its number is free now: the next objects may get it */
            if (mkdir("od", 0700 | (r % 8)) == 0) {
                check("od", S_IFDIR, 0700 | (r % 8), 2, "mkdir-after-close", r);
                rmdir("od");
            }
            if ((fd = open("of", O_CREAT | O_WRONLY, 0604)) >= 0) {
                close(fd);
                check("of", S_IFREG, 0604, 1, "create-after-close", r);
                unlink("of");
            }
        }
    }
    if (chdir("/") == 0) rmdir(dir);
    if (fails)
        printf("FSREUSE FAIL %d (%d checks, %ld reused numbers)\n", fails, checks, reused);
    else
        printf("FSREUSE PASS %d rounds, %d checks, %ld reused numbers\n", rounds, checks, reused);
    return fails != 0;
}
