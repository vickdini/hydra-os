/* fatbench (wave 17, group 17-B): FAT through FUSE (fusefatfs, mount -t vfat) against the raw
 * block device, on a USB stick.
 * Usage: fatbench DISK PART MOUNTPOINT MiB   (as root; PART holds a FAT file system, DISK is its
 * disk: the raw write goes to DISK past PART's first 1.5 x MiB... see below)
 *   1. raw read of PART (MiB, 1 MiB reads)
 *   2. mount -t vfat PART MOUNTPOINT (uid/gid 1000, as udisks does), write MiB to a new file in
 *      1 MiB writes, fsync, close; unmount (the daemon's last writes included)
 *   3. mount again, read the file back in 1 MiB reads and compare; 64 KiB files: 100 written
 *      and read back (a copy of many small files)
 *   4. unmount; raw write of MiB to DISK at its last 2 x MiB (past the file system's used part)
 * Prints "FATBENCH raw-read X MiB/s fat-write X MiB/s fat-read X MiB/s small-write X files/s
 * small-read X files/s raw-write X MiB/s" and "FATBENCH OK" or "FATBENCH FAIL ...".
 * Build: gcc -O1 -w -o fatbench fatbench.c */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <linux/fs.h>

static char buf[1 << 20], back[1 << 20];

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void fill(char *b, size_t n, long seed) {
    unsigned x = (unsigned)seed * 2654435761u + 1;
    for (size_t i = 0; i < n; i += 4) {
        x = x * 1103515245u + 12345u;
        memcpy(b + i, &x, 4);
    }
}

static int sh(const char *cmd) {
    int r = system(cmd);
    if (r != 0) printf("fatbench: '%s': status %d\n", cmd, r);
    return r;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        printf("usage: fatbench DISK PART MOUNTPOINT MiB\n");
        return 2;
    }
    const char *disk = argv[1], *part = argv[2], *mnt = argv[3];
    long mib = atol(argv[4]);
    char cmd[512], path[512];
    double rr = 0, fw = 0, fr = 0, sw = 0, sr = 0, rw = 0;
    int ok = 1;

    /* 1. raw read */
    int fd = open(part, O_RDONLY);
    if (fd < 0) { printf("FATBENCH FAIL open %s: %s\n", part, strerror(errno)); return 1; }
    double t0 = now();
    for (long i = 0; i < mib; i++)
        if (pread(fd, buf, sizeof buf, (off_t)i << 20) != sizeof buf) { printf("FATBENCH FAIL raw read at %ld MiB\n", i); return 1; }
    rr = mib / (now() - t0);
    close(fd);

    /* 2. write through FUSE */
    mkdir(mnt, 0755);
    snprintf(cmd, sizeof cmd, "mount -t vfat -o uid=1000,gid=1000,umask=0022 %s %s", part, mnt);
    if (sh(cmd)) { printf("FATBENCH FAIL mount\n"); return 1; }
    snprintf(path, sizeof path, "%s/bench.bin", mnt);
    t0 = now();
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("FATBENCH FAIL create: %s\n", strerror(errno)); return 1; }
    for (long i = 0; i < mib; i++) {
        fill(buf, sizeof buf, i);
        if (write(fd, buf, sizeof buf) != sizeof buf) { printf("FATBENCH FAIL write at %ld MiB: %s\n", i, strerror(errno)); return 1; }
    }
    fsync(fd);
    close(fd);
    double tw = now() - t0;
    snprintf(cmd, sizeof cmd, "umount %s", mnt);
    t0 = now();
    sh(cmd);
    double tu = now() - t0;
    fw = mib / tw;
    printf("fatbench: write %.1f s, unmount %.1f s\n", tw, tu);

    /* 3. read back; small files */
    snprintf(cmd, sizeof cmd, "mount -t vfat -o uid=1000,gid=1000,umask=0022 %s %s", part, mnt);
    if (sh(cmd)) { printf("FATBENCH FAIL mount 2\n"); return 1; }
    t0 = now();
    fd = open(path, O_RDONLY);
    if (fd < 0) { printf("FATBENCH FAIL open: %s\n", strerror(errno)); return 1; }
    for (long i = 0; i < mib; i++) {
        size_t got = 0;
        while (got < sizeof back) {
            ssize_t r = read(fd, back + got, sizeof back - got);
            if (r <= 0) break;
            got += r;
        }
        fill(buf, sizeof buf, i);
        if (got != sizeof back || memcmp(buf, back, sizeof buf)) { printf("FATBENCH FAIL data differs at %ld MiB (%zu bytes)\n", i, got); ok = 0; break; }
    }
    close(fd);
    fr = mib / (now() - t0);
    snprintf(path, sizeof path, "%s/small", mnt);
    mkdir(path, 0755);
    t0 = now();
    for (int i = 0; i < 100; i++) {
        snprintf(path, sizeof path, "%s/small/f%03d.dat", mnt, i);
        fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        fill(buf, 65536, 1000 + i);
        if (fd < 0 || write(fd, buf, 65536) != 65536) { printf("FATBENCH FAIL small write %d\n", i); ok = 0; break; }
        close(fd);
    }
    sw = 100 / (now() - t0);
    t0 = now();
    for (int i = 0; i < 100; i++) {
        snprintf(path, sizeof path, "%s/small/f%03d.dat", mnt, i);
        fd = open(path, O_RDONLY);
        fill(buf, 65536, 1000 + i);
        if (fd < 0 || read(fd, back, 65536) != 65536 || memcmp(buf, back, 65536)) { printf("FATBENCH FAIL small read %d\n", i); ok = 0; break; }
        close(fd);
    }
    sr = 100 / (now() - t0);
    snprintf(cmd, sizeof cmd, "umount %s", mnt);
    sh(cmd);

    /* 4. raw write at the disk's end */
    fd = open(disk, O_WRONLY);
    unsigned long long size = 0;
    if (fd < 0 || ioctl(fd, BLKGETSIZE64, &size) || size < (unsigned long long)(4 * mib) << 20) {
        printf("FATBENCH FAIL raw write: %s\n", fd < 0 ? strerror(errno) : "disk too small");
        return 1;
    }
    off_t base = (off_t)(size - ((unsigned long long)(2 * mib) << 20)) & ~((off_t)(1 << 20) - 1);
    memset(buf, 0, sizeof buf);
    t0 = now();
    for (long i = 0; i < mib; i++)
        if (pwrite(fd, buf, sizeof buf, base + ((off_t)i << 20)) != sizeof buf) { printf("FATBENCH FAIL raw write at %ld MiB\n", i); return 1; }
    fsync(fd);
    rw = mib / (now() - t0);
    close(fd);

    printf("FATBENCH raw-read %.2f MiB/s fat-write %.2f MiB/s fat-read %.2f MiB/s small-write %.1f files/s small-read %.1f files/s raw-write %.2f MiB/s\n", rr, fw, fr, sw, sr, rw);
    printf(ok ? "FATBENCH OK\n" : "FATBENCH FAIL\n");
    return !ok;
}
