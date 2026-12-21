#!/usr/bin/env python3
# Hydra (16-M): patches fusefatfs.c (package fusefat 0.3) so reading or writing a large file
# is linear instead of quadratic.
#
# fusefatfs opens the file, seeks, reads or writes, syncs and closes it again for every FUSE
# request (a global lock, no state between requests: safe, every write committed at once).
# The seek walks the FAT cluster chain from the file's first cluster each time, so a 1 GiB
# file read in 128 KiB requests follows ~2^35 chain links in all (hours through a USB stick).
#
# The patch keeps that model and remembers, per path, where the last read or write ended
# (FIL.fptr, the cluster FIL.clust holding the byte before it, the first cluster). The next
# request on the same path that starts at or after that point puts the remembered position
# into the freshly opened FIL, so FatFs's f_lseek goes on from that cluster (its "seek to
# the same or a following cluster" case) instead of from the start. A hint is used only
# when the file's first cluster still matches and the position is within the file; hints
# are dropped at open, create, truncate and unlink of the path, and all of them at rename
# and rmdir (paths move), so a hint never describes another chain.
#
# Hydra (17-B): diskio.c batches the disk I/O. FatFs reads and writes a file's data one
# cluster (4 KiB on most sticks) at a time and its FAT and directory one 512-byte sector at a
# time; through a USB stick every such request is a command of its own (and a sector smaller
# than the kernel's 4 KiB block is a read-modify-write there). The patch puts a layer between
# FatFs and the device (the original functions renamed raw_disk_*):
#  - contiguous writes are gathered (up to 1 MiB) and written as one; the gathered run goes
#    out before any write elsewhere, before a read that overlaps it, at FatFs's CTRL_SYNC
#    (every fusefat operation that changes something ends with one) and at exit;
#  - a data read that continues the previous one reads 512 KiB ahead;
#  - sector reads and writes smaller than 4 KiB go through a small cache of 4 KiB blocks, so
#    the FAT and directory sectors are read once and written as whole blocks.
# Every cached copy (and the gathered run) is updated by the writes, so reads see the newest
# data; the device is written in the original order (a run is written out before anything
# after it; a write into the gathered run changes data not written yet). A failed write is
# kept: CTRL_SYNC and every later write return it and disk_status says write-protected until
# the next mount, and the caches are dropped (review 1: before, the error went to whichever
# call flushed and the caches kept serving data the device never got). FatFs calls are
# serialized: fusefatfs holds one mutex (fff_mutex) around every operation. What is still
# gathered at the end is written by fff_destroy (after fuse_main returns, also on SIGTERM)
# before the drive's entry is freed (an atexit flush found it gone).
#
# Hydra (23-U, hydra4): the device is opened without O_SYNC. Every FUSE write request (32 KiB)
# ended with three synchronous device writes (file data, FAT sector, directory entry), each a
# USB command on its own: 2.7 MB/s onto a stick that takes 12. The kernel now gathers a USB
# disk's writes (src/fs/blockdev.rs: runs written at the latest a second later, at fsync and at
# the close), so the data goes out in 1 MiB pieces and the FAT and directory blocks once a
# second. fusefatfs gets an fsync handler (it had none: an fsync of a file on the stick did
# nothing beyond O_SYNC): the gathered run out, then fdatasync of the device; fff_destroy (the
# unmount) does the same. A stick pulled without "Safely remove" may lose the last second of
# writes, as with Linux's own vfat.
#
#   python3 apply.py SOURCE_DIR      (patches SOURCE_DIR/fusefatfs.c and diskio.c in place, once)
import sys, pathlib

DISKIO_MARK = "/* Hydra 17-B: batched disk I/O */"
DISKIO = DISKIO_MARK + r"""
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#if FF_MAX_SS != FF_MIN_SS
#error "Hydra's batched disk I/O assumes one sector size (FF_MAX_SS == FF_MIN_SS)"
#endif
#define HY_SS FF_MIN_SS
#define HY_BLK (4096 / HY_SS)      /* sectors in the kernel's 4 KiB block */
#define HY_NBLK 64                  /* cached blocks (metadata) */
#define HY_RA (512 * 1024 / HY_SS)  /* read-ahead, sectors */
#define HY_WB (1024 * 1024 / HY_SS) /* write gathering, sectors */

static BYTE hy_wbuf[HY_WB * HY_SS], hy_rbuf[HY_RA * HY_SS];
static LBA_t hy_wsec, hy_rsec, hy_rnext;
static UINT hy_wcnt, hy_rcnt;
static BYTE hy_wdrv, hy_rdrv, hy_atexit;
static struct hy_blk {
	int valid;
	BYTE drv;
	LBA_t sec;
	BYTE d[HY_BLK * HY_SS];
} hy_blks[HY_NBLK];
static unsigned int hy_bnext;
/* a failed write: kept and returned from then on (CTRL_SYNC, every write; disk_status says
   write-protected), the caches dropped (they held data that is not on the device) */
static DRESULT hy_err;

static int hy_overlap(LBA_t a, UINT an, LBA_t b, UINT bn) {
	return a < b + bn && b < a + an;
}

/* a write to the device; a failure is kept (hy_err) and every cached copy dropped */
static DRESULT hy_write(BYTE drv, const BYTE *buff, LBA_t sec, UINT cnt) {
	DRESULT r = raw_disk_write(drv, buff, sec, cnt);
	if (r != RES_OK) {
		hy_err = r;
		hy_wcnt = 0;
		hy_rcnt = 0;
		for (int i = 0; i < HY_NBLK; i++)
			hy_blks[i].valid = 0;
		fprintf(stderr, "fusefatfs: writing the device failed (sector %lu): no more writes until it is mounted again\n", (unsigned long)sec);
	}
	return r;
}

/* writes the gathered run out */
static DRESULT hy_flush(void) {
	if (hy_err)
		return hy_err;
	if (hy_wcnt == 0)
		return RES_OK;
	UINT n = hy_wcnt;
	hy_wcnt = 0;
	return hy_write(hy_wdrv, hy_wbuf, hy_wsec, n);
}

static void hy_exit(void) {
	hy_flush();
}

/* the gathered run out if it overlaps sectors [sec, sec + cnt) of drv */
static DRESULT hy_flush_over(BYTE drv, LBA_t sec, UINT cnt) {
	if (hy_wcnt && hy_wdrv == drv && hy_overlap(hy_wsec, hy_wcnt, sec, cnt))
		return hy_flush();
	return RES_OK;
}

/* the cached copies of sectors [sec, sec + cnt) get buff's data (the gathered run too:
   returns 1 when it holds all of them, nothing more to write then) */
static int hy_note(BYTE drv, const BYTE *buff, LBA_t sec, UINT cnt) {
	int held = 0;
	if (hy_wcnt && hy_wdrv == drv && hy_overlap(hy_wsec, hy_wcnt, sec, cnt)) {
		LBA_t a = sec > hy_wsec ? sec : hy_wsec;
		LBA_t e = sec + cnt < hy_wsec + hy_wcnt ? sec + cnt : hy_wsec + hy_wcnt;
		memcpy(hy_wbuf + (a - hy_wsec) * HY_SS, buff + (a - sec) * HY_SS, (e - a) * HY_SS);
		held = a == sec && e == sec + cnt;
	}
	if (hy_rcnt && hy_rdrv == drv && hy_overlap(hy_rsec, hy_rcnt, sec, cnt)) {
		LBA_t a = sec > hy_rsec ? sec : hy_rsec;
		LBA_t e = sec + cnt < hy_rsec + hy_rcnt ? sec + cnt : hy_rsec + hy_rcnt;
		memcpy(hy_rbuf + (a - hy_rsec) * HY_SS, buff + (a - sec) * HY_SS, (e - a) * HY_SS);
	}
	for (int i = 0; i < HY_NBLK; i++) {
		struct hy_blk *b = &hy_blks[i];
		if (b->valid && b->drv == drv && hy_overlap(b->sec, HY_BLK, sec, cnt)) {
			LBA_t a = sec > b->sec ? sec : b->sec;
			LBA_t e = sec + cnt < b->sec + HY_BLK ? sec + cnt : b->sec + HY_BLK;
			memcpy(b->d + (a - b->sec) * HY_SS, buff + (a - sec) * HY_SS, (e - a) * HY_SS);
		}
	}
	return held;
}

/* adds sectors [sec, sec + cnt) to the gathered run (written out first when not contiguous) */
static DRESULT hy_gather(BYTE drv, const BYTE *buff, LBA_t sec, UINT cnt) {
	if (hy_wcnt && (hy_wdrv != drv || sec != hy_wsec + hy_wcnt || hy_wcnt + cnt > HY_WB)) {
		DRESULT r = hy_flush();
		if (r != RES_OK)
			return r;
	}
	if (cnt >= HY_WB)
		return hy_write(drv, buff, sec, cnt);
	if (!hy_atexit) {
		hy_atexit = 1;
		atexit(hy_exit);
	}
	if (hy_wcnt == 0) {
		hy_wdrv = drv;
		hy_wsec = sec;
	}
	memcpy(hy_wbuf + hy_wcnt * HY_SS, buff, cnt * HY_SS);
	hy_wcnt += cnt;
	return RES_OK;
}

/* the cached 4 KiB block holding sector sec (read when missing), or NULL */
static struct hy_blk *hy_block(BYTE drv, LBA_t sec) {
	if (hy_err)
		return NULL;
	LBA_t base = sec - sec % HY_BLK;
	for (int i = 0; i < HY_NBLK; i++)
		if (hy_blks[i].valid && hy_blks[i].drv == drv && hy_blks[i].sec == base)
			return &hy_blks[i];
	if (hy_flush_over(drv, base, HY_BLK) != RES_OK)
		return NULL;
	struct hy_blk *b = &hy_blks[hy_bnext++ % HY_NBLK];
	b->valid = 0;
	if (raw_disk_read(drv, b->d, base, HY_BLK) != RES_OK)
		return NULL;
	b->valid = 1;
	b->drv = drv;
	b->sec = base;
	return b;
}

static int hy_small(LBA_t sec, UINT cnt) {
	return cnt < HY_BLK && sec / HY_BLK == (sec + cnt - 1) / HY_BLK;
}

DRESULT disk_read(BYTE pdrv, BYTE *buff, LBA_t sector, UINT count) {
	if (count == 0)
		return RES_OK;
	if (hy_small(sector, count)) {
		struct hy_blk *b = hy_block(pdrv, sector);
		if (b) {
			memcpy(buff, b->d + (sector - b->sec) * HY_SS, count * HY_SS);
			return RES_OK;
		}
	} else if (hy_rcnt && hy_rdrv == pdrv && sector >= hy_rsec && sector + count <= hy_rsec + hy_rcnt) {
		memcpy(buff, hy_rbuf + (sector - hy_rsec) * HY_SS, count * HY_SS);
		hy_rnext = sector + count;
		return RES_OK;
	} else if (hy_rdrv == pdrv && sector == hy_rnext && count < HY_RA) {
		hy_rnext = sector + count;
		hy_rcnt = 0;
		if (hy_flush_over(pdrv, sector, HY_RA) == RES_OK && raw_disk_read(pdrv, hy_rbuf, sector, HY_RA) == RES_OK) {
			hy_rsec = sector;
			hy_rcnt = HY_RA;
			memcpy(buff, hy_rbuf, count * HY_SS);
			return RES_OK;
		}
		/* (past the device's end: read just what was asked) */
	} else {
		hy_rdrv = pdrv;
		hy_rnext = sector + count;
	}
	DRESULT r = hy_flush_over(pdrv, sector, count);
	if (r != RES_OK)
		return r;
	return raw_disk_read(pdrv, buff, sector, count);
}

#if FF_FS_READONLY == 0
DRESULT disk_write(BYTE pdrv, const BYTE *buff, LBA_t sector, UINT count) {
	struct fftab *drv = fftab_get(pdrv);
	if (!drv)
		return RES_PARERR;
	if (drv->flags & FFFF_RDONLY)
		return RES_WRPRT;
	if (hy_err) {
		/* FatFs's sector window can never be written now: it forgets it (read again
		   when needed), or every later window move would try again and fail, reads too */
		if (buff == drv->fs.win) {
			drv->fs.wflag = 0;
			drv->fs.winsect = (LBA_t)0 - 1;
		}
		return hy_err;
	}
	if (count == 0)
		return RES_OK;
	if (hy_note(pdrv, buff, sector, count))
		return RES_OK;
	if (hy_small(sector, count)) {
		/* the whole block: no read-modify-write in the kernel */
		struct hy_blk *b = hy_block(pdrv, sector);
		if (b) {
			memcpy(b->d + (sector - b->sec) * HY_SS, buff, count * HY_SS);
			return hy_gather(pdrv, b->d, b->sec, HY_BLK);
		}
	}
	return hy_gather(pdrv, buff, sector, count);
}
#endif

/* Hydra 23-U: fsync and unmount: the gathered run out, then the device's own sync (the device
   is opened without O_SYNC: the kernel gathers its writes) */
DRESULT hy_fsync(BYTE pdrv) {
	DRESULT r = hy_flush();
	if (r != RES_OK)
		return r;
	struct fftab *drv = fftab_get(pdrv);
	if (drv && drv->fd >= 0 && fdatasync(drv->fd) != 0)
		return RES_ERROR;
	return RES_OK;
}

DSTATUS disk_status(BYTE pdrv) {
	return raw_disk_status(pdrv) | (hy_err ? STA_PROTECT : 0);
}

DRESULT disk_ioctl(BYTE pdrv, BYTE cmd, void *buff) {
	if (cmd == CTRL_SYNC) {
		DRESULT r = hy_flush();
		if (r != RES_OK)
			return r;
	}
	return raw_disk_ioctl(pdrv, cmd, buff);
}
"""


def patch_diskio(path):
    d = path.read_text(encoding="utf-8")
    if DISKIO_MARK in d:
        return False
    for ty, fn in (("DSTATUS", "disk_status"), ("DRESULT", "disk_read"), ("DRESULT", "disk_write"), ("DRESULT", "disk_ioctl")):
        old = f"{ty} {fn} ("
        if d.count(old) != 1:
            sys.exit(f"apply.py: expected 1 x {old!r} in diskio.c, found {d.count(old)}")
        d = d.replace(old, f"static {ty} raw_{fn} (")
    # 23-U: no O_SYNC (the kernel gathers the writes; fsync and unmount sync the device)
    old_o = "open(drv->path, O_SYNC|O_RDWR)"
    if d.count(old_o) != 1:
        sys.exit(f"apply.py: expected 1 x {old_o!r} in diskio.c, found {d.count(old_o)}")
    d = d.replace(old_o, "open(drv->path, O_RDWR)")
    i = d.find("DWORD get_fattime")
    if i < 0:
        sys.exit("apply.py: get_fattime not found in diskio.c")
    d = d[:i] + DISKIO + "\n" + d[i:]
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(d)
    return True


if patch_diskio(pathlib.Path(sys.argv[1]) / "diskio.c"):
    print("apply.py: diskio.c patched (batched disk I/O)")

# 17-B review 1: what diskio.c still gathers is written before the drive's entry goes
DESTROY_MARK = "/* Hydra 17-B: flush at the end */"
FSYNC = r"""/* Hydra 23-U: fsync */
static int fff_fsync(const char *path, int datasync, struct fuse_file_info *fi) {
	(void) path;
	(void) datasync;
	(void) fi;
	mutex_in();
	struct fuse_context *cntx = fuse_get_context();
	struct fftab *ffentry = cntx->private_data;
	DRESULT r = hy_fsync(ffentry->index);
	mutex_out_return(r == RES_OK ? 0 : -EIO);
}

"""
pd = pathlib.Path(sys.argv[1]) / "fusefatfs.c"
sd = pd.read_text(encoding="utf-8")
if DESTROY_MARK not in sd:
    old_d = "static void fff_destroy(struct fftab *ffentry) {\n"
    if sd.count(old_d) != 1:
        sys.exit(f"apply.py: expected 1 x {old_d!r} in fusefatfs.c")
    sd = sd.replace("#include <fftable.h>\n", "#include <fftable.h>\n#include <diskio.h>\n", 1)
    sd = sd.replace("#include <diskio.h>\n", "#include <diskio.h>\nDRESULT hy_fsync(BYTE pdrv); /* Hydra 23-U */\n", 1)
    sd = sd.replace(old_d, old_d + "\t" + DESTROY_MARK + "\n\tif (hy_fsync(ffentry->index) != RES_OK)\n\t\tfprintf(stderr, \"fusefatfs: the last writes did not reach the device\\n\");\n")
    # 23-U: an fsync handler (the gathered writes out, the device synced)
    old_r = "static int fff_read(const char *path, char *buf"
    old_t = "\t.release        = fff_release,\n"
    if sd.count(old_r) != 1 or sd.count(old_t) != 1:
        sys.exit("apply.py: fff_read or the .release entry not found once in fusefatfs.c")
    sd = sd.replace(old_r, FSYNC + old_r)
    sd = sd.replace(old_t, old_t + "\t.fsync          = fff_fsync,\n")
    with open(pd, "w", encoding="utf-8", newline="") as f:
        f.write(sd)
    print("apply.py: fusefatfs.c patched (flush at the end)")

p = pathlib.Path(sys.argv[1]) / "fusefatfs.c"
s = p.read_text(encoding="utf-8")
MARK = "/* Hydra 16-M: seek hints */"
if MARK in s:
    print("apply.py: fusefatfs.c already patched")
    sys.exit(0)

def sub(old, new, count=1):
    global s
    n = s.count(old)
    if n != count:
        sys.exit(f"apply.py: expected {count} x {old!r}, found {n}")
    s = s.replace(old, new)

HINTS = MARK + r"""
#define FFF_HINTS 16
static struct fff_hint {
	char *path;
	DWORD sclust;
	FSIZE_t fptr;
	DWORD clust;
} fff_hints[FFF_HINTS];
static unsigned int fff_hint_next;

static void hint_drop(const char *path) {
	for (int i = 0; i < FFF_HINTS; i++)
		if (fff_hints[i].path && strcmp(fff_hints[i].path, path) == 0) {
			free(fff_hints[i].path);
			fff_hints[i].path = NULL;
		}
}

static void hint_drop_all(void) {
	for (int i = 0; i < FFF_HINTS; i++) {
		free(fff_hints[i].path);
		fff_hints[i].path = NULL;
	}
}

/* fp freshly opened, before f_lseek(fp, offset) */
static void hint_use(FIL *fp, const char *path, FSIZE_t offset) {
	for (int i = 0; i < FFF_HINTS; i++) {
		struct fff_hint *h = &fff_hints[i];
		if (h->path && strcmp(h->path, path) == 0) {
			if (h->sclust == fp->obj.sclust && h->sclust != 0 && h->fptr > 0 &&
					h->fptr <= offset && h->fptr <= fp->obj.objsize && h->clust >= 2) {
				fp->fptr = h->fptr;
				fp->clust = h->clust;
			}
			return;
		}
	}
}

/* after a successful f_read/f_write on fp */
static void hint_save(FIL *fp, const char *path) {
	if (fp->fptr == 0 || fp->obj.sclust == 0 || fp->clust < 2)
		return;
	struct fff_hint *h = NULL;
	for (int i = 0; i < FFF_HINTS && !h; i++)
		if (fff_hints[i].path && strcmp(fff_hints[i].path, path) == 0)
			h = &fff_hints[i];
	if (!h) {
		char *c = strdup(path);
		if (!c)
			return;
		h = &fff_hints[fff_hint_next++ % FFF_HINTS];
		free(h->path);
		h->path = c;
	}
	h->sclust = fp->obj.sclust;
	h->fptr = fp->fptr;
	h->clust = fp->clust;
}
"""

sub("#define mutex_out_return(RETVAL) do {mutex_out(); return(RETVAL); } while (0)\n",
    "#define mutex_out_return(RETVAL) do {mutex_out(); return(RETVAL); } while (0)\n\n" + HINTS)

# read and write: use the hint before the seek, save it after the transfer
sub("\tfres = f_lseek(&fp, offset);\n", "\thint_use(&fp, fffpath, offset);\n\tfres = f_lseek(&fp, offset);\n", 2)
sub("\tfres = f_read(&fp, buf, size, &br);\n\tif (fres != FR_OK) goto err;\n",
    "\tfres = f_read(&fp, buf, size, &br);\n\tif (fres != FR_OK) goto err;\n\thint_save(&fp, fffpath);\n")
sub("\tfres = f_write(&fp, buf, size, &bw);\n\tif (fres != FR_OK) goto err;\n",
    "\tfres = f_write(&fp, buf, size, &bw);\n\tif (fres != FR_OK) goto err;\n\thint_save(&fp, fffpath);\n")

def insert_in(fn, anchor, text):
    """Inserts text before anchor inside function fn's body (up to the next top-level
    definition); fails when fn or the anchor in it is missing (another fusefat version)."""
    global s
    i = s.find(f"static int {fn}(")
    if i < 0:
        sys.exit(f"apply.py: function {fn} not found")
    end = s.find("\nstatic ", i + 1)
    end = len(s) if end < 0 else end
    j = s.find(anchor, i, end)
    if j < 0:
        sys.exit(f"apply.py: {anchor!r} not found in {fn}")
    s = s[:j] + text + s[j:]

# open (may truncate), create, truncate, unlink: this path's hint goes
for fn in ("fff_open", "fff_create", "fff_truncate"):
    insert_in(fn, "\tFIL fp;\n", "\thint_drop(fffpath);\n")
insert_in("fff_unlink", "\tFRESULT fres = f_unlink(fffpath);\n", "\thint_drop(fffpath);\n")
# rmdir and rename move or remove whole subtrees: every hint goes
insert_in("fff_rmdir", "\tFRESULT fres = f_unlink(fffpath);\n", "\thint_drop_all();\n")
insert_in("fff_rename", "\tFRESULT fres = f_rename(", "\thint_drop_all();\n")

with open(p, "w", encoding="utf-8", newline="") as f:
    f.write(s)
print("apply.py: fusefatfs.c patched (seek hints)")
