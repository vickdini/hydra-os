/* usbcopy (wave 18, group 18-B): a big file copied to a USB stick the way the desktop does it:
 * udisks2 mounts the stick (udisksctl, for FAT32 Hydra's mount.vfat helper and fusefat), the
 * file is written in 1 MiB pieces and synced, read back and compared, a folder is made and
 * removed in the stick's root while an inotify watch looks on (Dolphin's "New Folder" in a view
 * of the stick: does it show without a refresh?), and udisks2 unmounts it ("Safely remove").
 * Usage: usbcopy DEVICE MiB [DELAY]   (as root; DEVICE e.g. /dev/sdb1). The source,
 * /var/tmp/usbcopy.src, is made first (pseudo-random bytes); the copy starts DELAY seconds after
 * the program (or once the source is made), when the desktop is back on the screen and
 * tests/linux/usblat.c measures the pointer.
 * Prints "USBCOPY write N MiB in S s: X MiB/s", "USBCOPY read ...", "USBCOPY compare ok|DIFFERS",
 * "FSWATCH ..." lines, "USBCOPY unmount S s" and "USBCOPY OK" or "USBCOPY FAIL ...".
 * Build: gcc -O1 -w -o usbcopy usbcopy.c */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHUNK (1 << 20)
static char buf[CHUNK], back[CHUNK];

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void fill(uint64_t *s, char *p, size_t n) {
    for (size_t i = 0; i + 8 <= n; i += 8) {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        memcpy(p + i, s, 8);
    }
}

/* One run of a command; its output's first line into `out`. */
static int run(const char *cmd, char *out, size_t cap) {
    FILE *f = popen(cmd, "r");
    if (!f) return -1;
    out[0] = 0;
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        if (!out[0]) snprintf(out, cap, "%s", line);
        printf("usbcopy: %s", line);
    }
    return pclose(f);
}

/* The inotify check: another process makes DIR/NAME, then removes it. */
static int watch_check(const char *dir, const char *name) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    int fd = inotify_init1(IN_NONBLOCK);
    if (fd < 0 || inotify_add_watch(fd, dir, IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM) < 0) {
        printf("FSWATCH FAIL: watch %s: %s\n", dir, strerror(errno));
        return 0;
    }
    int ok = 1;
    for (int step = 0; step < 2; step++) {
        double t0 = now();
        pid_t c = fork();
        if (c == 0) _exit((step == 0 ? mkdir(path, 0755) : rmdir(path)) == 0 ? 0 : 1);
        int st = 0;
        waitpid(c, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st)) {
            printf("FSWATCH FAIL: %s %s failed\n", step ? "rmdir" : "mkdir", path);
            return 0;
        }
        unsigned want = step == 0 ? (IN_CREATE | IN_MOVED_TO) : (IN_DELETE | IN_MOVED_FROM);
        double ms = -1;
        char ev[8192] __attribute__((aligned(8)));
        while (ms < 0 && now() - t0 < 5.0) {
            struct pollfd p = {fd, POLLIN, 0};
            if (poll(&p, 1, 200) <= 0) continue;
            int n = read(fd, ev, sizeof ev);
            for (int i = 0; i < n;) {
                struct inotify_event *e = (struct inotify_event *)(ev + i);
                if ((e->mask & want) && e->len && !strcmp(e->name, name)) ms = (now() - t0) * 1000.0;
                i += sizeof *e + e->len;
            }
        }
        if (ms < 0) {
            printf("FSWATCH FAIL: no %s event for '%s' within 5 s\n", step ? "delete" : "create", name);
            ok = 0;
        } else {
            printf("FSWATCH %s '%s' after %.1f ms\n", step ? "delete" : "create", name, ms);
        }
    }
    close(fd);
    return ok;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("usage: usbcopy DEVICE MiB [DELAY]\n");
        return 2;
    }
    const char *dev = argv[1];
    long mib = atol(argv[2]);
    const char *src = "/var/tmp/usbcopy.src";
    setvbuf(stdout, 0, _IOLBF, 0);
    double start = now();
    uint64_t seed = 0x9E3779B97F4A7C15ull;
    int s = open(src, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (s < 0) {
        printf("USBCOPY FAIL: %s: %s\n", src, strerror(errno));
        return 1;
    }
    double t = now();
    for (long i = 0; i < mib; i++) {
        fill(&seed, buf, CHUNK);
        if (write(s, buf, CHUNK) != CHUNK) {
            printf("USBCOPY FAIL: writing %s: %s\n", src, strerror(errno));
            return 1;
        }
    }
    fsync(s);
    close(s);
    printf("usbcopy: source %ld MiB made in %.1f s\n", mib, now() - t);
    /* DELAY counts from the start (the source's making included) */
    double left = argc > 3 ? atoi(argv[3]) - (now() - start) : 0;
    if (left > 0) usleep((useconds_t)(left * 1e6));
    char cmd[512], out[1024], mnt[1024] = "";
    snprintf(cmd, sizeof cmd, "udisksctl mount --no-user-interaction -b %s 2>&1", dev);
    t = now();
    run(cmd, out, sizeof out);
    char *at = strstr(out, " at ");
    if (at) {
        snprintf(mnt, sizeof mnt, "%s", at + 4);
        mnt[strcspn(mnt, "\n")] = 0;
        size_t l = strlen(mnt);
        if (l && mnt[l - 1] == '.') mnt[l - 1] = 0;
    }
    if (!mnt[0]) {
        printf("USBCOPY FAIL: not mounted\n");
        return 1;
    }
    printf("USBCOPY mount %.1f s at %s\n", now() - t, mnt);
    char dst[2048];
    snprintf(dst, sizeof dst, "%s/usbcopy.bin", mnt);
    /* Write */
    s = open(src, O_RDONLY);
    int d = open(dst, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (s < 0 || d < 0) {
        printf("USBCOPY FAIL: open: %s\n", strerror(errno));
        return 1;
    }
    t = now();
    long done = 0;
    for (; done < mib; done++) {
        if (read(s, buf, CHUNK) != CHUNK) break;
        if (write(d, buf, CHUNK) != CHUNK) {
            printf("USBCOPY FAIL: write at %ld MiB: %s\n", done, strerror(errno));
            break;
        }
        if (done % 128 == 127) printf("usbcopy: %ld MiB after %.1f s\n", done + 1, now() - t);
    }
    fsync(d);
    close(d);
    close(s);
    double wt = now() - t;
    printf("USBCOPY write %ld MiB in %.1f s: %.2f MiB/s\n", done, wt, done / wt);
    /* Read back and compare */
    s = open(src, O_RDONLY);
    d = open(dst, O_RDONLY);
    int same = s >= 0 && d >= 0;
    long got = 0;
    t = now();
    while (same && got < mib) {
        if (read(s, buf, CHUNK) != CHUNK || read(d, back, CHUNK) != CHUNK) {
            same = 0;
            break;
        }
        same = !memcmp(buf, back, CHUNK);
        got++;
    }
    double rt = now() - t;
    printf("USBCOPY read %ld MiB in %.1f s: %.2f MiB/s\n", got, rt, got / rt);
    printf("USBCOPY compare %s\n", same && got == mib ? "ok" : "DIFFERS");
    close(s);
    close(d);
    int watched = watch_check(mnt, "New Folder");
    unlink(dst);
    snprintf(cmd, sizeof cmd, "udisksctl unmount --no-user-interaction -b %s 2>&1", dev);
    t = now();
    int um = run(cmd, out, sizeof out);
    printf("USBCOPY unmount %.1f s (%s)\n", now() - t, um == 0 ? "ok" : "failed");
    unlink(src);
    if (done == mib && same && got == mib && watched && um == 0)
        printf("USBCOPY OK\n");
    else
        printf("USBCOPY FAIL (written %ld, compare %d, watch %d, unmount %d)\n", done, same, watched, um);
    return 0;
}
