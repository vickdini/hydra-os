/* diskio-test.c (Hydra 17-B): FatFs on an image file the way fusefatfs uses it (every request
 * opens, seeks, reads or writes, syncs and closes), to check apply.py's batched disk I/O in
 * diskio.c and count the device requests (pread/pwrite wrapped by the linker).
 * Built and run by diskio-test.sh against fusefat's source, patched and unpatched:
 *   diskio-test IMAGE      (an empty FAT32 file system; leaves big.bin, s00..s49 and d/ in it)
 * Prints "DISKIO reads N (small S) writes N (small S) bytes-read N bytes-written N" and
 * "DISKIO OK" or "DISKIO FAIL ...".
 *   diskio-test IMAGE fail (patched build, an image the first run left): the device's writes
 *   fail for a while; the write must fail, the next ones too (also once the device works
 *   again: the error is kept until the next mount), the files already there still read
 *   right. Prints "DISKIO FAILTEST OK" or "DISKIO FAIL ...". */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include "ff.h"
#include "fftable.h"

static long n_rd, n_wr, n_rd_small, n_wr_small, b_rd, b_wr;
static int fail_writes;
ssize_t __real_pread(int fd, void *buf, size_t n, off_t off);
ssize_t __real_pwrite(int fd, const void *buf, size_t n, off_t off);
ssize_t __wrap_pread(int fd, void *buf, size_t n, off_t off) {
	n_rd++; b_rd += n; if (n < 4096) n_rd_small++;
	return __real_pread(fd, buf, n, off);
}
ssize_t __wrap_pwrite(int fd, const void *buf, size_t n, off_t off) {
	n_wr++; b_wr += n; if (n < 4096) n_wr_small++;
	if (fail_writes) return -1;
	return __real_pwrite(fd, buf, n, off);
}

static unsigned char pat(const char *name, long i) {
	unsigned h = 0;
	for (const char *c = name; *c; c++) h = h * 31 + (unsigned char)*c;
	return (unsigned char)((i * 7 + (i >> 9) + h) & 0xff);
}

/* one fusefat-like write request */
static int wreq(const char *path, long off, long len) {
	static unsigned char buf[256 * 1024];
	FIL fp; UINT bw;
	for (long i = 0; i < len; i++) buf[i] = pat(path, off + i);
	if (f_open(&fp, path, FA_WRITE | FA_OPEN_ALWAYS) != FR_OK) return 1;
	int bad = f_lseek(&fp, off) != FR_OK || f_write(&fp, buf, len, &bw) != FR_OK || bw != len || f_sync(&fp) != FR_OK;
	return f_close(&fp) != FR_OK || bad;
}

/* one fusefat-like read request, checked */
static int rreq(const char *path, long off, long len) {
	static unsigned char buf[256 * 1024];
	FIL fp; UINT br;
	if (f_open(&fp, path, FA_READ) != FR_OK) return 1;
	int bad = f_lseek(&fp, off) != FR_OK || f_read(&fp, buf, len, &br) != FR_OK || br != len;
	f_close(&fp);
	for (long i = 0; !bad && i < len; i++) bad = buf[i] != pat(path, off + i);
	return bad;
}

int main(int argc, char **argv) {
	if (argc < 2) { fprintf(stderr, "usage: diskio-test IMAGE\n"); return 2; }
	FATFS *fs = &fftab_get(fftab_new(argv[1], 0))->fs;
	if (f_mount(fs, "", 1) != FR_OK) { printf("DISKIO FAIL mount\n"); return 1; }
	if (argc > 2 && !strcmp(argv[2], "fail")) {
		fail_writes = 1;
		if (!wreq("new1.bin", 0, 200000)) { printf("DISKIO FAIL a write to a failing device succeeded\n"); return 1; }
		fail_writes = 0;
		if (!wreq("new2.bin", 0, 1000)) { printf("DISKIO FAIL a write after a failed one succeeded\n"); return 1; }
		if (rreq("big.bin", 0, 128 * 1024) || rreq("s01", 0, 5300)) { printf("DISKIO FAIL reading after a failed write\n"); return 1; }
		printf("DISKIO FAILTEST OK\n");
		return 0;
	}
	const long big = 8L << 20, chunk = 128 * 1024;
	char name[32];
	for (long off = 0; off < big; off += chunk)
		if (wreq("big.bin", off, chunk)) { printf("DISKIO FAIL write big.bin at %ld\n", off); return 1; }
	f_mkdir("d");
	for (int i = 0; i < 50; i++) {
		snprintf(name, sizeof name, i % 2 ? "s%02d" : "d/s%02d", i);
		if (wreq(name, 0, 5000 + i * 300)) { printf("DISKIO FAIL write %s\n", name); return 1; }
	}
	/* rewrite in the middle of big.bin, unaligned, then remove a few small files */
	if (wreq("big.bin", 3 * chunk + 1000, 70000)) { printf("DISKIO FAIL rewrite\n"); return 1; }
	for (int i = 0; i < 10; i += 3) { snprintf(name, sizeof name, i % 2 ? "s%02d" : "d/s%02d", i); f_unlink(name); }
	for (long off = 0; off < big; off += chunk)
		if (rreq("big.bin", off, chunk)) { printf("DISKIO FAIL read big.bin at %ld\n", off); return 1; }
	for (int i = 0; i < 50; i++) {
		if (i < 10 && i % 3 == 0) continue;
		snprintf(name, sizeof name, i % 2 ? "s%02d" : "d/s%02d", i);
		if (rreq(name, 0, 5000 + i * 300)) { printf("DISKIO FAIL read %s\n", name); return 1; }
	}
	f_unmount("");
	printf("DISKIO reads %ld (small %ld) writes %ld (small %ld) bytes-read %ld bytes-written %ld\n",
		n_rd, n_rd_small, n_wr, n_wr_small, b_rd, b_wr);
	printf("DISKIO OK\n");
	return 0;
}
