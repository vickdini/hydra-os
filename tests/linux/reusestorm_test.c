// reusestorm (wave 24, group 24-O): an open by name must give a descriptor on a file that
// name had while the open ran, never on a later file that got the same object number.
// docs/path-cache-design.md 8.10 and 9: an open is a lookup in vfs-server, then the kernel's
// open reference (`FS_OPEN_REF`); a file unlinked between the two is freed, and zfs-server's
// free list (last in, first out) gives its number to the next file created.
//
// Every file this test makes starts with a header naming the one name it is ever given;
// the header is written before the file gets that name (a file is made under a temporary
// name, filled, then renamed over its name, which frees the file it replaces). Writers
// rename (and in some modes unlink) all the time; openers open a name and read the header:
// a header of another name, or none (a file still being filled under its temporary name),
// means the descriptor is on an object that never had the name: FAIL.
//
// Modes (each for SECONDS):
//   rd      open(O_RDONLY) + read; writers also unlink names (ENOENT is fine)
//   creat   open(O_RDWR|O_CREAT) of names that always exist (no unlinks: the open must
//           never create)
//   path    open(O_PATH), then the file through /proc/self/fd/N (O_RDONLY) + read
//   mmap    open + mmap + the header read from the mapping
//   openat2 openat2(dirfd, name, O_RDONLY, RESOLVE_NO_SYMLINKS) + read
//   exec    execve of the name (each file is a script that exits with its name's number)
//   fifo    (review 1) the names are FIFOs: a writer makes one under its temporary name, a
//           keeper process opens it O_RDWR and writes 10+i bytes into it, then it is renamed
//           over name i (the keeper of the FIFO it replaced is killed: that FIFO is freed);
//           openers open(O_RDONLY|O_NONBLOCK) and ask FIONREAD: a count other than 0 (a
//           FIFO whose keeper has not written yet) or 10+i is another name's FIFO: FAIL
//   all     every mode above in turn (the default)
// usage: reusestorm [dir] [seconds per mode] [mode]
// Prints "REUSESTORM <mode> opens=N wrong=W ..." per mode, then "REUSESTORM ok" (exit 0)
// or "REUSESTORM FAILED" (exit 1).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#define RESOLVE_NO_SYMLINKS 0x04

struct open_how_ {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

#define NAMES 3
#define WRITERS 3
#define OPENERS 4
#define HDR 64

static char base[256] = "/tmp/reusestorm";

// Counters shared by the processes (MAP_SHARED | MAP_ANONYMOUS).
struct shared {
    volatile long opens, wrong, empty, enoent, other, renames, unlinks, made;
    volatile long first_bad[4];
};
static struct shared *sh;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void name_of(int i, char *out) { snprintf(out, 32, "n%d", i); }

// The header (and the script) of a file meant for name `i`.
static int content(int i, long id, char *buf, size_t n) {
    memset(buf, '#', n);
    int k = snprintf(buf, n, "#!/bin/sh\n# RSHDR n%d %ld\nexit %d\n", i, id, 10 + i);
    buf[k] = '#';
    buf[HDR - 1] = '\n';
    return HDR;
}

// Which name a header was made for (-1: no header).
static int header_name(const char *buf, long n) {
    if (n < HDR) return -1;
    const char *p = memmem(buf, HDR, "# RSHDR n", 9);
    if (!p) return -1;
    return atoi(p + 9);
}

static void bad(int want, int got, long n) {
    long w = __sync_add_and_fetch(&sh->wrong, 1);
    if (w <= 8) {
        printf("FAIL: opened n%d, read %ld bytes, header of %s%d\n", want, n, got < 0 ? "(none) " : "n", got);
        fflush(stdout);
    }
}

// A writer: makes files under a temporary name and renames them over their names; with
// `unlinks`, sometimes removes a name instead.
static void writer(int dfd, int id, double secs, int unlinks) {
    srand(getpid() * 7919 + id);
    char tmp[32], name[32], buf[HDR + 200];
    snprintf(tmp, sizeof tmp, "t%d", id);
    double end = now() + secs;
    long seq = 0;
    while (now() < end) {
        int i = rand() % NAMES;
        name_of(i, name);
        if (unlinks && rand() % 4 == 0) {
            if (unlinkat(dfd, name, 0) == 0) __sync_add_and_fetch(&sh->unlinks, 1);
            continue;
        }
        unlinkat(dfd, tmp, 0);
        int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL, 0755);
        if (fd < 0) continue;
        __sync_add_and_fetch(&sh->made, 1);
        int n = content(i, (long)id << 40 | seq++, buf, sizeof buf);
        memset(buf + n, 'd', 200);
        if (write(fd, buf, n + 200) != n + 200) { close(fd); continue; }
        close(fd);
        if (renameat(dfd, tmp, dfd, name) == 0) __sync_add_and_fetch(&sh->renames, 1);
    }
    _exit(0);
}

// A FIFO writer (mode fifo): every FIFO it makes is kept open (and filled with 10+i bytes)
// by a keeper process of its own until the writer replaces the name again.
static void fifo_writer(int dfd, int id, double secs) {
    srand(getpid() * 7919 + id);
    char tmp[32], name[32];
    snprintf(tmp, sizeof tmp, "t%d", id);
    pid_t keeper[NAMES] = {0};
    double end = now() + secs;
    while (now() < end) {
        int i = rand() % NAMES;
        name_of(i, name);
        unlinkat(dfd, tmp, 0);
        if (mkfifoat(dfd, tmp, 0644) != 0) continue;
        __sync_add_and_fetch(&sh->made, 1);
        int sync[2];
        if (pipe(sync) != 0) continue;
        pid_t k = fork();
        if (k == 0) {
            close(sync[0]);
            int fd = openat(dfd, tmp, O_RDWR);
            char b[16];
            memset(b, 'f', sizeof b);
            char ok = fd >= 0 && write(fd, b, 10 + i) == 10 + i;
            write(sync[1], &ok, 1);
            close(sync[1]);
            for (;;) pause();
        }
        close(sync[1]);
        char ok = 0;
        if (k < 0 || read(sync[0], &ok, 1) != 1 || !ok) {
            close(sync[0]);
            if (k > 0) { kill(k, SIGKILL); waitpid(k, NULL, 0); }
            continue;
        }
        close(sync[0]);
        if (renameat(dfd, tmp, dfd, name) == 0) {
            __sync_add_and_fetch(&sh->renames, 1);
            if (keeper[i] > 0) { kill(keeper[i], SIGKILL); waitpid(keeper[i], NULL, 0); }
            keeper[i] = k;
        } else {
            kill(k, SIGKILL);
            waitpid(k, NULL, 0);
        }
    }
    for (int i = 0; i < NAMES; i++)
        if (keeper[i] > 0) { kill(keeper[i], SIGKILL); waitpid(keeper[i], NULL, 0); }
    _exit(0);
}

static int read_hdr(int fd, char *buf) {
    long n = pread(fd, buf, HDR, 0);
    return n < 0 ? 0 : (int)n;
}

// An opener in mode `m`.
static void opener(int dfd, const char *dir, int id, double secs, const char *m) {
    srand(getpid() * 31 + id);
    char name[32], path[300], buf[HDR + 8];
    double end = now() + secs;
    while (now() < end) {
        int i = rand() % NAMES;
        name_of(i, name);
        snprintf(path, sizeof path, "%s/%s", dir, name);
        int fd = -1;
        long n = 0;
        int got;
        if (!strcmp(m, "exec")) {
            pid_t p = fork();
            if (p == 0) {
                char *av[] = {path, NULL};
                char *ev[] = {NULL};
                execve(path, av, ev);
                _exit(errno == ENOENT ? 2 : errno == ETXTBSY ? 3 : errno == ENOEXEC ? 5 : 4);
            }
            int st = 0;
            waitpid(p, &st, 0);
            __sync_add_and_fetch(&sh->opens, 1);
            int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
            if (code == 2) __sync_add_and_fetch(&sh->enoent, 1);
            // (ETXTBSY: a file still open for writing, ENOEXEC: an empty one: only a file
            // being made under its temporary name is either)
            else if (code == 3 || code == 5) bad(i, -1, code);
            else if (code == 4 || code == 126 || code == 127) __sync_add_and_fetch(&sh->other, 1);
            else if (code != 10 + i) bad(i, code - 10, -1);
            continue;
        }
        if (!strcmp(m, "fifo")) {
            fd = openat(dfd, name, O_RDONLY | O_NONBLOCK);
            __sync_add_and_fetch(&sh->opens, 1);
            if (fd < 0) {
                // (ENOENT fails the mode: a rename over a name is atomic, the name always exists)
                long o = __sync_add_and_fetch(errno == ENOENT ? &sh->enoent : &sh->other, 1);
                if (o <= 4) { printf("note: fifo n%d: errno %d\n", i, errno); fflush(stdout); }
                continue;
            }
            int q = -1;
            if (ioctl(fd, FIONREAD, &q) != 0) __sync_add_and_fetch(&sh->other, 1);
            else if (q == 0) __sync_add_and_fetch(&sh->empty, 1);
            else if (q != 10 + i) bad(i, q - 10, q);
            close(fd);
            continue;
        }
        if (!strcmp(m, "rd") || !strcmp(m, "mmap")) {
            fd = openat(dfd, name, O_RDONLY);
        } else if (!strcmp(m, "creat")) {
            fd = openat(dfd, name, O_RDWR | O_CREAT, 0644);
        } else if (!strcmp(m, "openat2")) {
            struct open_how_ how = {O_RDONLY, 0, RESOLVE_NO_SYMLINKS};
            fd = syscall(SYS_openat2, dfd, name, &how, sizeof how);
        } else if (!strcmp(m, "path")) {
            int pf = openat(dfd, name, O_PATH);
            if (pf >= 0) {
                char pp[64];
                snprintf(pp, sizeof pp, "/proc/self/fd/%d", pf);
                fd = open(pp, O_RDONLY);
                if (fd < 0 && errno == ENOENT) errno = EIO; // (the O_PATH descriptor holds it)
                close(pf);
            }
        }
        __sync_add_and_fetch(&sh->opens, 1);
        if (fd < 0) {
            if (errno == ENOENT) __sync_add_and_fetch(&sh->enoent, 1);
            else {
                long o = __sync_add_and_fetch(&sh->other, 1);
                if (o <= 4) { printf("note: %s n%d: errno %d\n", m, i, errno); fflush(stdout); }
            }
            continue;
        }
        if (!strcmp(m, "mmap")) {
            char *p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
            if (p == MAP_FAILED) { __sync_add_and_fetch(&sh->other, 1); close(fd); continue; }
            struct stat st;
            fstat(fd, &st);
            n = st.st_size < HDR ? st.st_size : HDR;
            memcpy(buf, p, n);
            munmap(p, 4096);
        } else {
            n = read_hdr(fd, buf);
        }
        got = header_name(buf, n);
        if (got != i) {
            if (got < 0) __sync_add_and_fetch(&sh->empty, 1);
            bad(i, got, n);
            // (what the descriptor holds, what the name holds now, a second read)
            if (sh->wrong <= 8) {
                struct stat fs_, ns_;
                char b2[HDR + 8];
                int fo = fstat(fd, &fs_), no = fstatat(dfd, name, &ns_, 0);
                long n2 = strcmp(m, "mmap") ? read_hdr(fd, b2) : 0;
                printf("  detail: fd ino %ld nlink %ld size %ld; name ino %ld; reread header %d\n", fo ? -1L : (long)fs_.st_ino, fo ? -1L : (long)fs_.st_nlink,
                       fo ? -1L : (long)fs_.st_size, no ? -1L : (long)ns_.st_ino, n2 ? header_name(b2, n2) : -9);
                fflush(stdout);
            }
        }
        close(fd);
    }
    _exit(0);
}

static int run_mode(const char *m, double secs) {
    char dir[300];
    snprintf(dir, sizeof dir, "%s/%s", base, m);
    mkdir(base, 0755);
    mkdir(dir, 0755);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    if (dfd < 0) { printf("FAIL: no directory %s (errno %d)\n", dir, errno); return 1; }
    memset((void *)sh, 0, sizeof *sh);
    // Every name exists at the start (creat: always)
    char name[32], buf[HDR + 200];
    int fifo = !strcmp(m, "fifo");
    for (int i = 0; i < NAMES && fifo; i++) {
        // (FIFOs from the start; no keeper: empty until a writer replaces them)
        name_of(i, name);
        unlinkat(dfd, name, 0);
        mkfifoat(dfd, name, 0644);
    }
    for (int i = 0; i < NAMES && !fifo; i++) {
        name_of(i, name);
        int fd = openat(dfd, "t-init", O_WRONLY | O_CREAT | O_TRUNC, 0755);
        int n = content(i, -1, buf, sizeof buf);
        memset(buf + n, 'd', 200);
        write(fd, buf, n + 200);
        close(fd);
        renameat(dfd, "t-init", dfd, name);
    }
    int unlinks = !strcmp(m, "rd") || !strcmp(m, "openat2");
    int openers = !strcmp(m, "exec") ? 2 : OPENERS;
    pid_t kids[WRITERS + OPENERS];
    int k = 0;
    for (int w = 0; w < WRITERS; w++) {
        pid_t p = fork();
        if (p == 0) {
            if (fifo) fifo_writer(dfd, w, secs);
            writer(dfd, w, secs, unlinks);
        }
        kids[k++] = p;
    }
    for (int o = 0; o < openers; o++) {
        pid_t p = fork();
        if (p == 0) opener(dfd, dir, o, secs, m);
        kids[k++] = p;
    }
    for (int j = 0; j < k; j++) waitpid(kids[j], NULL, 0);
    printf("REUSESTORM %s opens=%ld wrong=%ld (no header %ld) enoent=%ld other=%ld; files made %ld, renames %ld, unlinks %ld\n", m, sh->opens, sh->wrong, sh->empty, sh->enoent,
           sh->other, sh->made, sh->renames, sh->unlinks);
    fflush(stdout);
    int bad_ = sh->wrong != 0 || sh->opens == 0;
    // creat: a name always exists, so the open never creates and never fails with ENOENT
    if ((!strcmp(m, "creat") || fifo) && sh->enoent != 0) bad_ = 1;
    close(dfd);
    return bad_;
}

int main(int argc, char **argv) {
    if (argc > 1) snprintf(base, sizeof base, "%s", argv[1]);
    double secs = argc > 2 ? atof(argv[2]) : 10;
    const char *mode = argc > 3 ? argv[3] : "all";
    sh = mmap(NULL, sizeof *sh, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) { printf("REUSESTORM FAILED: no shared memory\n"); return 1; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *all[] = {"rd", "creat", "path", "mmap", "openat2", "exec", "fifo"};
    int fails = 0;
    for (unsigned j = 0; j < sizeof all / sizeof all[0]; j++) {
        if (strcmp(mode, "all") && strcmp(mode, all[j])) continue;
        fails += run_mode(all[j], !strcmp(all[j], "exec") ? secs / 2 : secs);
    }
    if (fails) {
        printf("REUSESTORM FAILED: %d modes\n", fails);
        return 1;
    }
    printf("REUSESTORM ok\n");
    return 0;
}
