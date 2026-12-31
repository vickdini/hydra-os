/* w30-n review 3: a shared file mapping whose last unmap falls into a sleep's pool hold.
 *
 *   w30n-mmap write FILE SECS   map FILE (4 MiB) shared, store a round number at the start
 *                               of every page each 100 ms (no msync: nothing is written
 *                               meanwhile), after SECS store FINAL everywhere and unmap: the
 *                               kernel writes the pages back at that unmap; prints how long
 *                               the unmap took (a long one waited for the hold's release)
 *   w30n-mmap check FILE        read FILE with read(2): every page must start with FINAL
 *
 * The write-back's buffer is kernel memory; on the late higher-half path the kernel heap
 * sits at its low identity address, which the retry after a hold took for a user buffer
 * (EFAULT: the page was lost). */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define SIZE (4u << 20)
#define PAGE 4096u
#define FINAL 0x46494e414c303330ull /* "FINAL030" */

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    if (!strcmp(argv[1], "write") && argc >= 4) {
        int fd = open(argv[2], O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fd < 0 || ftruncate(fd, SIZE) || fsync(fd)) { perror("w30n-mmap: create"); return 1; }
        uint8_t *m = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) { perror("w30n-mmap: mmap"); return 1; }
        double end = now() + atof(argv[3]);
        uint64_t r = 0;
        while (now() < end) {
            r++;
            for (uint32_t o = 0; o < SIZE; o += PAGE) memcpy(m + o, &r, 8);
            usleep(100000);
        }
        uint64_t f = FINAL;
        for (uint32_t o = 0; o < SIZE; o += PAGE) memcpy(m + o, &f, 8);
        double t0 = now();
        munmap(m, SIZE);
        double ms = (now() - t0) * 1000;
        fsync(fd);
        close(fd);
        printf("W30M wrote rounds=%llu unmap_ms=%.0f\n", (unsigned long long)r, ms);
        return 0;
    }
    if (!strcmp(argv[1], "check")) {
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) { perror("w30n-mmap: open"); return 1; }
        static uint8_t b[SIZE];
        ssize_t n = 0, k;
        while (n < (ssize_t)SIZE && (k = read(fd, b + n, SIZE - n)) > 0) n += k;
        unsigned bad = 0, first = ~0u;
        uint64_t v0 = 0;
        for (uint32_t o = 0; o < SIZE; o += PAGE) {
            uint64_t v;
            memcpy(&v, b + o, 8);
            if (v != FINAL) { if (!bad++) { first = o / PAGE; v0 = v; } }
        }
        if (n != (ssize_t)SIZE) printf("W30M check BAD size=%zd\n", n);
        else if (bad) printf("W30M check BAD pages=%u first=%u value=%#llx\n", bad, first, (unsigned long long)v0);
        else printf("W30M check ok pages=%u\n", SIZE / PAGE);
        return bad || n != (ssize_t)SIZE;
    }
    return 2;
}
