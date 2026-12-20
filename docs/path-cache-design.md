# The kernel's path and attribute cache (wave 22, group 22-C)

Base: `host-unit-tests` af232e91. Problem: wave 21's probe (`docs/apps-probe.md` section 7)
measured `stat` at 15–28 µs and `open`+`close` at 140–207 µs against about 0.5 and 2 µs on
Linux, and slow recursive tree walks (`inotifywait -r`, `find`). This document has the
profile, the design, and what was built.

## 1. Profile (before)

Measured with `tests/linux/statbench.c` (`esp/bin/statbench.elf`), KVM in WSL, 2 and 4
CPUs, warm (each call 2,000 times, the median of five rounds), as root and as user 1000
(no difference: the access policies cost nothing measurable here).

| Call | µs | What it costs |
|---|---|---|
| `getppid` | 0.15 | the kernel alone |
| linux-server null call (`LX_NULL_NR`) | 2.83 | one forwarded round trip (direct switch there and back) |
| vfs-server bare walk of `/usr` / of a 5-component path | 4.4 / 5.8 | |
| `stat("/")` | 3.6 | forward + vfs-server's call frame |
| `stat("/usr")` | 4.0 | + 0.35 µs per component |
| `stat` of a 5-component path | 5.4 | |
| `stat` of a missing name | 4.3 | (negative entry in vfs-server's cache) |
| `stat` through a symbolic link | 6.1 | |
| `fstat` (a kernel handle) | 0.84 | no server |
| `access(R_OK)` | 5.2 | |
| `readlink` | 4.6 | |
| `open`+`close`, a file nobody has open | 28.5 | 9 µs `FS_OPEN_REF` + 8 µs `FS_RELEASE` round trips to zfs-server (both logged in its ZIL) + the walk + the kernel lock for the handle |
| `open`+`close` of `/etc/passwd` | 8.0 | the page cache holds a reference: no zfs-server request |
| `open`+`close`, a directory / `O_PATH` | 30 / 29 | as a file nobody has open |
| `inotify_add_watch` (same watch again) | 6.3 | |
| `stat`, 4 threads at once (4 CPUs) | 10.8–15 per thread | contention: one cache lock in vfs-server, its allocator, the forwarding |

Tree walks (`statbench tree`: what `inotifywait -r` does — `getdents64` on every directory,
`lstat` on every entry, a watch on every directory), `/usr/share` = 5,722 directories, 71,865
entries:

| Run | Total | open | getdents | lstat | watches |
|---|---|---|---|---|---|
| cold (first boot) | 9.7 s | 0.14 s | 4.7 s | 4.5 s | 0.23 s |
| warm, with watches | 1.5 s | 0.15 s | 0.38 s | 0.63 s | 0.24 s |
| warm, no watches | 1.1 s | 0.15 s | 0.30 s | 0.59 s | — |

- Cold, the time is zfs-server's: 53,255 `readdir` requests at 101 µs (the kernel's
  `getdents64` asks zfs-server for each batch) and the first `getattr` of each object.
  Those are disk reads (1,835 + 768 of them), not a path-cache matter.
- `find /usr/share -type d`: 6.9 s cold, 0.54 s warm. `ls -lR /usr/share`: 6.7 s.
- The 68.8 s of wave 21 for `inotifywait -r /usr/share` was not reproduced with the same
  calls in C (9.7 s cold); `inotifywait` and `strace` are not in the pool image. A watch
  costs 21 µs with 500 watches and 40 µs with 5,700: vfs-server rebuilt its whole inode
  map for the kernel at every new watch (fixed, section 5).
- The plain system-call path is fast; a path call costs one forwarded round trip (2.8 µs)
  plus vfs-server's work (0.7–2.5 µs), and an open/close pair two more round trips to
  zfs-server. Only a cache in the kernel can take the round trip away.

## 2. Where the cache lives: in the kernel, filled and emptied by vfs-server

| Option | For | Against |
|---|---|---|
| A. vfs-server's caches only (today) | no new mechanism | the 2.8 µs round trip stays; one lock for every CPU |
| B. vfs-server publishes its cache in shared memory, the kernel reads it | no fill calls | two writers (the kernel's own changes must also invalidate), lifetime tied to vfs-server's window, the kernel reading a ring-3 server's data structures |
| **C. a kernel table, filled by vfs-server, emptied by vfs-server and by the kernel's own changes** | one owner of the memory; the kernel invalidates its own changes at once; survives vfs-server's restarts (flushed) | one extra system call on a miss, one per invalidation |

**Chosen: C.** The kernel's table is a cache of vfs-server's answers, not a second VFS: the
kernel answers a call only when every step of its walk is in the table and is a "plain" step
(below); anything else goes to vfs-server as before, which keeps owning names, mounts,
permissions policy and every change. The decision that the VFS is its own service (decision
9) is kept: the kernel holds no state vfs-server does not give it, and with the cache off
(or empty) everything works as before.

## 3. The design

### 3.1 What is cached (`src/lx/pcache.rs`)

Three fixed-size, 8-way set-associative tables, allocated at boot (or when the cache is
first switched on). Their size follows the kernel heap: 4 MiB with a heap under 256 MiB, x2,
x4, and x8 (32 MiB) with a heap of 640 MiB or more (4 GB of memory or more: the VM and the
NUC). The small size thrashed on a tree walk of `/usr/share` (71,865 entries: more misses,
and so more fills, than hits; section 6). Sizes below are the small ones:

- **names**: `(directory object, name) -> object` or "no such name" (negative entries);
  names up to 48 bytes (longer names are simply not cached); 32,768 entries (262,144 at x8).
- **attributes**: `object -> Attr` (mode, links, owner, group, device, size, blocks, the three
  times, "has extended attributes"); 16,384 entries (131,072 at x8).
- **link targets**: `object -> target` up to 120 bytes; 1,024 entries (8,192 at x8).

8 ways rather than 4 (same memory): a simulated second sweep of a `/usr/share`-shaped tree
(`tests/host-w22-c`, `tree_sweep_fits_the_x8_tables`) missed 10% of its paths with 4 ways
and 2.5% with 8. A reader scans the ways of one set in place (word 0, then the key) and
copies only the entry found. Replacement: the same key, an empty or stale way (old epoch or
directory generation), else round robin.

Objects are pool object numbers of the root's own tree (mount 0). Replacement in a set: an
empty way, else round robin.

### 3.2 Who may use it, for which calls

The kernel tries the table on the lock-free path (`fileh::fast`) for `stat`, `lstat`,
`newfstatat`, `statx`, `access`, `faccessat`, `faccessat2`, `readlink`, `readlinkat`, when:

- the caller is a Linux program (FreeBSD's layouts go to vfs-server), in the initial mount
  namespace, with its root in the pool's root mount (`root_mnt == 0`): the pool root, or a
  chroot to a pool directory (`linux chroot /ubuntu`, the desktop's programs): absolute paths
  and absolute link targets start at the caller's root, and since `..` is never walked by
  the kernel the walk cannot leave it; a relative path from "the pool root" (cwd 0) of a
  chrooted caller is forwarded;
- no `LX_FS_FOREIGN`, `LX_FS_MOUNTS`, `LX_FS_LANDLOCK` (a landlocked caller's walk leaves
  hints in vfs-server); `access` also not under ABAC;
- a relative path starts at a working directory or a directory descriptor in mount 0;
- vfs-server is online.

Otherwise, or on any miss, the call is forwarded as before.

### 3.3 The kernel's walk

Component by component, as vfs-server's `walk.rs`, from the table only:

- every directory looked in needs search permission: by capability (`CAP_DAC_OVERRIDE`,
  `CAP_DAC_READ_SEARCH`, euid 0), else by the mode bits for the effective ids and groups; a
  directory with extended attributes whose ACL would have to be read, or (under ABAC) one
  not everyone may search, ends the attempt (forwarded);
- `.` is skipped (after the search check); `..` ends the attempt (forwarded);
- `proc` looked up in the caller's root ends the attempt (vfs-server sends it to the
  process service whatever pool directory has that name, and a root-0 caller may have
  cached `/ubuntu/proc`, the plain directory, under the same key);
- a symbolic link (every component but the last; the last unless `NOFOLLOW`; a trailing `/`
  follows) continues with its cached target (an absolute target restarts at the root), 40
  links at most (`ELOOP`);
- a missing name (negative entry) is `ENOENT`, a non-directory before the last component
  `ENOTDIR`, a trailing `/` on a non-directory `ENOTDIR`, a component over 255 bytes
  `ENAMETOOLONG`;
- the result: `struct stat`/`statx` encoded as vfs-server's `enc.rs` does (with its console
  fix-up), copied out with the fault-free user copy; `access` checks the final object as
  vfs-server's `access` (read and execute; write and `AT_EACCESS`-less checks with real ids
  are done the same way; a write check is forwarded: read-only mounts are vfs-server's);
  `readlink` copies the cached target.
- in-memory tmpfs files (`fs::tmem`: a regular file of size 0 whose data is the kernel's)
  are forwarded when the tmem filter says the object may be one.

Reading the path uses the fault-free string copy; a page not present yet forwards the call
(the ordinary path faults it in).

### 3.4 What a "plain" step is (vfs-server decides what it publishes)

vfs-server records the steps of a walk and sends them to the kernel only when the kernel
asked (it tried and missed: `LX_CALL_PCFILL` in the call's flags), only for callers in the
initial namespace with their root in the root mount, and only steps that the kernel's walk may
repeat without vfs-server:

- `dir` and the child are pool objects of mount 0 (no tmpfs, no FUSE object);
- no mount covers the child in the initial namespace (`enter` stayed on it);
- the name is not `.` or `..`, and not one another service may serve
  (`calls/served.rs::may_serve`: `devices`, `firmware`, `fs`, `pts`, `ptmx`, the cgroup
  files, numbers), and not `proc` at the root (`pseudo_at_root` never reaches a lookup);
- negative entries: a lookup that answered `ENOENT` in such a directory.

Attributes of every pool object the walk looked at, and link targets it read, are sent with
them. The steps go to the kernel in one system call at the end of the call
(`SYS_LX_OBJ` op `LX_FH_PCACHE`, sub-op `FILL`, a buffer of records).

### 3.5 Coherence

- **vfs-server's changes:** every place vfs-server forgets something in its own caches
  (`cache.rs`: `forget_name`, `forget_dir`, `forget_attr`, `forget_link`, `forget_object`,
  `forget_new`, `forget_names`, `forget_all`) tells the kernel the same (sub-ops `FORGET_*`),
  before the call that made the change answers. So a program that renamed, unlinked,
  chmodded or wrote sees the change in its next `stat`.
- **The kernel's own changes** (its ZFS client: writes and attribute changes through
  handles, links, renames, snapshots, `LX_FH_CHANGED`) invalidate the table where they
  invalidate the kernel's own attribute and name caches (`fs/zfs/mod.rs`: `forget_attr`,
  `forget_names`, `forget_all_attrs`).
- **Fills racing changes:** a global generation moves on at every invalidation; the kernel
  puts its low 32 bits in the call (`flags` bits 32..63) when it asks for a fill, and drops
  a fill made under an older generation (a change came while vfs-server walked: what it saw
  may be stale). Forgets work by key, so a fill that came in before a forget is removed by
  it. This is the same rule as vfs-server's own tickets (`Cache::begin`).
- **Forgetting a directory's names** is O(1): name entries carry the generation of their
  directory's slot in a 4,096-slot table (a collision only forgets more).
- **Mounts:** only initial-namespace callers use the table, and only for steps no mount
  covers; any change of the initial namespace's mount table (its generation) empties the
  table.
- **SMP:** readers take no lock: each set has a sequence word (odd while written); a reader
  copies the entry and retries when the word moved (then gives up: forwarded). Writers (fills
  and forgets) take one spin lock with interrupts off. Every field is an atomic word, so a
  torn read is detected, never undefined.
- **vfs-server restarts:** the table is emptied when vfs-server goes offline and is used
  only while it is online.

### 3.6 Permissions

Cached lookups never cache a permission decision: the search checks are made for each
caller from the cached attributes, as vfs-server's walk makes them. What the kernel cannot
decide from the mode bits alone (an ACL, an ABAC rule for a directory not everyone may
search, Landlock) it does not decide: the call is forwarded.

### 3.7 Multi-server routing

The table is keyed by pool object of the root tree, the objects vfs-server serves. Another
file server (a second pool, a network file system service) would get its own key space
(the mount index or a server id in the key) and fill/forget with its own sub-ops; mounts of
other servers are not "plain" steps, so today's table never answers across them.

### 3.8 What Linux's dcache does that this copies, and what it skips

- Copied: per-component entries keyed by (parent, name), negative entries, per-caller
  permission checks at each step from cached inode attributes, lock-free lookup with
  sequence counts (Linux's RCU walk), falling back to a slow walk when the fast one cannot
  decide (`-ECHILD` → ref-walk; here: forward).
- Skipped: reference counts and an inode cache that pins objects (entries here are hints,
  dropped at will), `..` (Linux keeps parent pointers; here forwarded), mount crossing and
  automounts (forwarded), per-superblock shrinkers (fixed size instead), d_revalidate for
  network file systems (FUSE is never cached), hashing by full path (Linux hashes per
  component too).

## 4. The switches

- `linux pcache off|on|stats|flush` (hydra-shell): the kernel's table off (empty, nothing
  answered, nothing filled) or on; `stats` prints hits, misses, fallbacks by reason, fills,
  fills dropped, forgets.
- Boot word `lx.pcache=off` (fw_cfg `opt/hydra/lx` or the boot entry).
- `linux pcache linger off|on` and `lx.linger=off`: the open-reference linger (section 5).

## 5. Other fixes from the profile

- **Open references linger.** The first open of an object asks zfs-server for an open
  reference (`FS_OPEN_REF`) and its last close gives it back (`FS_RELEASE`); both are ZIL
  records. The kernel now keeps the reference of the last 512 closed objects for up to 2 s
  (`fs/zfs/mod.rs`): an open again within that time asks nothing. An object vfs-server
  reports removed (`LX_FHC_GONE`), or that the kernel removes, gives its reference back at
  once, so the space of an unlinked file comes back as before.
- **inotify watches:** vfs-server's watched-inode map for the kernel is updated with the new
  watch's bit instead of being rebuilt from every watch at each new one (rebuilt only when
  a watch goes).

## 6. Results

See section 6 of the report in `NOTES.md` (w22-c) and the table below, filled in after the
measurements.
