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
#   python3 apply.py SOURCE_DIR      (patches SOURCE_DIR/fusefatfs.c in place, once)
import sys, pathlib

p = pathlib.Path(sys.argv[1]) / "fusefatfs.c"
s = p.read_text(encoding="utf-8")
MARK = "/* Hydra 16-M: seek hints */"
if MARK in s:
    print("apply.py: already patched")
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
