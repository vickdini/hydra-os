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

Same machine and harness as section 1 (KVM, 4 CPUs, `linux chroot /ubuntu`, warm, median of
five rounds of 2,000), one boot with the cache on and one with `linux pcache off` (both with
the open-reference linger on), and the numbers of section 1 (before, base af232e91):

| Call | before | off | **on** | Linux (for scale) |
|---|---|---|---|---|
| `stat("/")` | 3.6 | 3.66 | **0.67** | ~0.3 |
| `stat("/usr")` | 4.0 | 4.12 | **0.87** | |
| `stat`, 5 components | 5.4 | 5.83 | **1.95** | ~0.5 |
| `lstat` / `statx`, 5 components | 5.3 / 5.35 | 5.79 / 6.03 | **1.93 / 2.13** | |
| `stat` of a missing name | 4.3 | 4.69 | **1.1–2.3** | |
| `stat` through a symbolic link | 6.1 | 7.01 | **2.0–3.8** | |
| relative `stat`, `fstatat` with a directory descriptor | 4.3 / 4.4 | 4.54 / 4.64 | **1.14 / 1.20** | |
| `fstatat(fd, "", AT_EMPTY_PATH)` | 3.35 | 3.44 | **0.61–0.98** | |
| `access(R_OK)` | 5.2 | 5.77 | **1.92** | |
| `readlink` | 4.6 | 5.11 | **1.54** | |
| `stat`, 5 components, 2 / 4 threads (per thread) | — / 10.8–15 | 10.55 / 15.75 | **2.56 / 2.27** | |
| `open`+`close`, a file nobody has open | 28.5 | 9.77 (linger) | 10.23 | ~1.5 |
| `open`+`close`, directory / `O_PATH` | 30 / 29 | 10.9 / 10.6 (linger) | 11.5 / 11.2 | |

(µs. "Linux" are typical bare-metal figures, not measured here. The `open` numbers are the
linger's, section 5: opens are not answered by the cache.)

Tree walk of `/usr/share` (5,722 directories, 71,865 entries, `statbench tree`, what
`inotifywait -r` does):

| Run | before | off | **on** |
|---|---|---|---|
| cold, with watches (first walk after boot) | 9.7 s | 7.9 s | 9.7 s |
| warm, with watches | 1.5 s | 1.17 s | **0.93 s** |
| warm, no watches | 1.1 s | 1.0 s | **0.81 s** |
| of which `lstat` (71,865), warm | 0.59–0.63 s | 0.52–0.54 s | **0.26 s** |

Cold, the time is zfs-server's (`readdir` and first `getattr` from the disk); cold figures
vary by ±20% between boots of the same kernel (7.9–11.3 s were seen). Shell commands
(second run, warm): `find /usr/share -type d` 0.54 (before) / 0.63 (off) / 0.67 s (on): it
reads directories and uses `d_type`, no `stat`; `ls -lR /usr/share` 6.7 / 4.9–5.4 / 5.9 s:
`ls` also asks for the extended attributes of every file (`getxattr`/`listxattr`, not
cached) and prints 120,000 lines through a pipe; `apt-get -s install hello` — / 1.8 / 2.1 s:
it opens, reads and maps package lists (not cached). These are within the boot-to-boot
spread; they do not get faster because what they wait for is not `stat`.

Counters after the walks (`linux pcache stats`): 433,176 hits, 78,763 misses (71,634 of them
the cold walk's last components), 1 forget of everything, 0 fills refused.

Not in the pool image, so not measured: `inotifywait -r` itself, `git status` (no `git`),
`apt-get install` over the network. Correctness under concurrency:
`tests/linux/pcstorm_test.c` (sequential coherence checks, a two-process ping-pong of
create/unlink, 4 workers renaming and unlinking while 2 readers `stat` the same names)
passes with the cache on and off.

KDE login (`tools/lxbench/kde.sh`, fresh boot, time from Enter at SDDM to the last changed
frame): cache and linger on 38.0 / 37.3 / 44.5 s, no kwin crash, 165,000–168,000 hits and
about 13,900 misses per login (92% answered by the kernel); both off (`lx.pcache=off`,
`lx.linger=off`) 33.8 / 37.5 s. No measurable gain: a login waits for other things than
`stat` (the spread between boots is ±4 s).

Bugs found on the way (fixed before these numbers): every chrooted caller (all of
Ubuntu's programs) was refused; the mount-table generation check refused every call before
the first fill, so nothing was ever filled; numeric directory names (icon sizes: 40,000 of
`/usr/share`'s paths) were never recorded because `/dev/pts/N` is served by tty-server for
some roots — now recorded unless the directory is a `pts` directory of its parent; the small
4-way tables thrashed on `/usr/share`.

## 7. Follow-up: the workload picture (lead's questions after the first report)

### 7.1 Why wave 21 saw `stat` at 15–28 µs and `open`+`close` at 140–207 µs

21-P's `statbench` and scripts are not in the repository (their worktree is gone), so their
exact run cannot be repeated. Each suspected cause was tried on its own (2 CPUs, KVM,
`statbench 2000`, µs per call, median of 5):

| Condition | `stat`, 5 components | `open`+`close` |
|---|---|---|
| cache off, no KDE (`linux chroot`) | 5.8–6.1 | 27.5–30.3 |
| cache off, KDE logged in (same boot, after login) | 5.8–6.0 | 42.8–44.5 |
| cache off, `linux prof on` | 9.5 | 38.4 |
| cache off, two CPU-bound loops on the two CPUs | 6.3 | **100** (48–143) |
| cache off, under `strace -f` | **212** | **403** |
| cache on, KDE logged in | 1.9–2.0 | 9.6–11.3 |
| cache on, two CPU-bound loops | 2.0–3.4 | 9.5 |
| cache on, under `strace -f` | 187 | 330 |

The chroot is no cause: every number above is from a chrooted caller (all of Ubuntu's
programs are), and the cache answers them since the chroot fix. Two CPUs are no cause
either: all of these runs have two. KDE alone adds nothing to `stat` and about 15 µs to
`open` (more objects open, so the linger finds less). Nothing short of `strace` comes near
15–28 µs for `stat`. A loaded machine comes near 140–207 µs for `open`: every `open` is two
zfs-server round trips (`open_ref`, `release`), and those queue behind busy CPUs. 21-P had
VS Code, Antigravity and other Electron apps open and watching their workspace while
measuring, which fits the `open` figure. The `stat` figure most likely came from a traced or
loaded run.

21-P's scenarios, rerun with KDE logged in (`inotify-tools` and `git` installed in the VM
overlay; 5,766 directories in `/usr/share` here, 6,427 in 21-P's larger overlay):

| Scenario | 21-P | cache off | cache on |
|---|---|---|---|
| `inotifywait -r /usr/share`, first run after login | 68.8 s | 10.8 s | 10.7 s |
| the same, second run | — | 5.25 s | **2.97 s** |
| `find /usr/share -type d`, first after login | 9.2 s | 6.2 s | 6.0 s |
| `find`, warm | — | 0.78–0.96 s | 0.84–0.88 s |
| `statbench tree /usr/share w` (what `inotifywait -r` does), warm | — | 1.65 s | **1.27 s** |
| `git status`, 5,156 tracked files, warm | — | 0.51–0.53 s | 0.53 s |
| `git add -A` of those files | — | 15.1 s | 16.7 s |
| `apt-get -s install hello`, first / second | — | 3.7 / 2.0 s | 3.5 / 1.9 s |

The 68.8 s were not reproduced: the same command takes 10.7 s on the first run here. The
part 22-C can explain is the watch map rebuilt at every new watch (section 5), about 0.2 s
at 6,000 watches, which is far from enough. The rest was most likely their busy machine
(see above), with more directories and a disk image 19 GB larger.

### 7.2 Where whole-workload time goes now (`linux prof`, cache on, no KDE)

The kernel profile counts calls that go the ordinary way; calls answered on the lock-free
path (cache hits, forwarded `stat` misses, `inotify_add_watch`) are not counted, but
`statbench tree` times each kind of call itself.

| Workload | Total | Where the time goes |
|---|---|---|
| `find /usr/share -type d`, first after boot | 7.1 s | `getdents64` 6.0 s (11,480 calls, 526 µs each: zfs-server `readdir` from a cold disk, 675 vectored reads at 6.5 ms) |
| `statbench tree /usr/share w`, directories warm, files never looked at | 4.5 s | `lstat` misses 3.8 s (71,865 × 53 µs: vfs-server asks zfs-server for each new name and its attributes; little disk), `getdents64` 0.30 s, `open` 0.08–0.15 s, watches 0.08 s |
| the same, everything warm | 0.75–0.81 s | `getdents64` 0.19–0.25 s, `lstat` 0.24 s (all hits), `open` 0.13 s, watches 0.06 s, the rest the program's own work |
| `git status`, 5,152 files, warm | 0.30 s (0.53 s in KDE) | file reads 0.14 s (the index and objects, 427 reads at 329 µs), `getdents64` 0.075 s, `openat` 0.035 s, `fstat` 0.03 s; its `lstat`s are hits |
| `apt-get -s install hello` | 2.5 s | page faults and file reads of the package lists: mapped-file pages from the pool 0.42 s, `read` 0.43 s, 42,000 faults 0.33 s; nothing path-related |

Ranked, with what each costs per call now:

1. **Directory reads** (`getdents64` → zfs-server `readdir`): 520 µs cold, 17–26 µs warm.
   The biggest cost for first runs of `find`, `inotifywait -r`, IDE indexers.
2. **First lookups** (path-cache misses that vfs-server must take to zfs-server: a name
   lookup and an attribute read, about 50 µs, made one at a time: vfs-server has a single
   request window to zfs-server (`zfs.rs` `TURN`) and zfs-server serves under one lock).
   This is the cost of every walk over files not seen since boot.
3. **Disk** (inside 1 and 2): vectored reads of 3–6.5 ms when cold.
4. **File reads and page faults** (apt, git): not path calls.
5. **`openat`**: 11–26 µs (opens are not cached; the linger saves the zfs-server round
   trips of a recently opened object).
6. **`inotify_add_watch`**: 11–16 µs.

Scheduler hand-offs are not a large item: most wake-ups reach a CPU in under 10 µs
(`wakeup -> ready`), and ready-to-running stays under 200 µs for 97% of switches in these runs.

A miss also pays for its fill: the kernel spends 3.4–4.3 µs per fill (about 11 records for
a 5-component path; `linux pcache stats` now shows "fill calls N, X ns each"). On a miss that
vfs-server can answer from its own cache, that is 18.8 µs against 13.6 µs with the cache
off (`statbench miss 3000`); on a cold miss (50+ µs) it is noise.

Small fixes made on the way (kernel, `src/compat/linux/vfs.rs` `getdents64`):

- The end of a directory was confirmed with a second `readdir` request after an empty
  answer. One `getdents64` in three made that extra round trip. An empty answer is now the
  end, and a non-empty answer that did not fit is `EINVAL`, as before. Requests per call went
  from 1.5 to 1.0 (34,793 for 23,178 calls before; 11,542 for 11,480 after).
- A handle opened as a directory no longer asks for the directory's attributes on every
  call.
- Fills write only entries that changed. The records for the directories at the start of
  the path are usually the same as what the table already holds; skipping them leaves those
  cache lines alone for readers on other CPUs.

Result: warm `statbench tree /usr/share w` takes 0.75–0.81 s, down from 0.93 s (and 1.5 s
before 22-C). Its `getdents64` part went from 0.38 s to 0.19–0.25 s.

### 7.3 Proposed next steps

| # | Step | Gains | Size (agent-days) |
|---|---|---|---|
| 1 | **readdir-plus into the path cache**: zfs-server returns each entry's attributes with a `readdir` (the dnodes of one directory are mostly in the same blocks), the kernel records the names and attributes it listed | The first `lstat` of every listed file becomes a hit: cold `inotifywait -r`, `find -newer`, `ls -l`, git's untracked scan, IDE indexers | 4–6 |
| 2 | **More than one vfs-server → zfs-server request at a time** (a window per worker instead of the one `TURN`), and read-only zfs-server requests (`lookup`, `getattr`, `readdir`) under a shared lock | Misses and directory reads of parallel programs stop waiting for each other; KDE login, `make -j`, IDEs | 6–10 |
| 3 | **Kernel-side `open`** of a cached plain path for `O_RDONLY`/`O_PATH`/`O_DIRECTORY` (using the linger's open reference when it holds one) | `open`+`close` from about 10 µs to 2–3 µs | 3–5 |
| 4 | **Cheaper misses**: the kernel tells vfs-server where its walk stopped, so the fill sends only the missing records, or the fill travels with the reply | Takes most of the 4 µs per miss away | 1 |
| 5 | **Forgets with the reply**: a KDE login sends about 9,500 forgets, each one a system call by vfs-server | Small (about 10 ms per login) | 1 |

Step 1 is the next one worth doing: it targets the largest cost left for real workloads
(first walks), and it reuses the fill path that is already there.

### 7.4 KDE login, alternating

`kderep`, one fresh boot each, alternating cache on (with linger) and cache off (`lx.pcache=off+lx.linger=off`), seconds from Enter to the last changed frame:

| Pair | on | off |
|---|---|---|
| 1 | 32.4 | 31.8 |
| 2 | 35.2 | 47.5 |
| 3 | 31.5 | 33.7 |

The cache costs no login time. The 47.5 s run was slowed by the host, not by its mode:
everything in it was slower, including work that involves no server (zero-page faults
14 µs each against 10 µs in all the other runs, disk requests 1.5 ms against 1.25 ms). The
cache's cost per login is about 13,000 fills at 3.4–4.1 µs (about 50 ms of kernel time),
13,000 record sets built by vfs-server (about 13 ms), and 9,000–9,600 forgets (about 10 ms).
Its gain is about 168,000 hits at 3–4 µs saved each (0.6 s of CPU), shared over two CPUs and
many processes that mostly wait for the disk: 6,100 mapped-file page reads at 0.85–1.1 ms
(5.2–6.6 s) and 3,600 disk reads at 1.25–1.5 ms (4.5–5.4 s). Neither the cost nor the gain
shows against a spread of ±2 s between boots (or ±8 s when the host is busy).

### 7.5 `MAP_SHARED|MAP_ANONYMOUS` after `fork` (fixed)

Root cause: `sys_mmap` made a shared anonymous mapping a plain anonymous area
(`Backing::Anon` with `shared = true`). `Mm::fork` shares only the pages that already have
a frame. A page touched first after the fork therefore faulted in a new zero frame
separately in parent and child, so the two never saw each other's writes. Pages written
before the fork were shared correctly, which is why most programs did not notice. Programs
that set up a shared page and fork before writing to it do notice: process-shared
mutexes and flags, PulseAudio-style rings, Chromium/Electron helpers, `pcstorm`.

Fix (`src/compat/linux/mm.rs`, about 20 lines): such a mapping is backed by its own memory
object (a `MemFd` of the mapping's size), as Linux's `shmem_zero_setup`. All processes then
map the object's pages; frames are still allocated on first touch. `/proc/<pid>/maps` names
it `/dev/zero (deleted)`, as Linux does. Linux behaviour that follows:

- `MADV_DONTNEED` keeps the contents.
- Growing the mapping with `mremap` gives SIGBUS past the original size.
- userfaultfd registration on it is refused (Linux needs `UFFD_FEATURE_MISSING_SHMEM` for
  shared memory).

Tests: `tests/linux/shanon_fork_test.c` (`esp/bin/shanon.elf`, 8 checks, prints
"SHANON ok") passes in the VM. Before the fix, `pcstorm` ran the same check as SHANON's
first one and printed "shared page after fork: NOT SHARED". Host test
`mm_syscalls::shared_anonymous_memory_stays_shared_across_fork` fails without the fix and
passes with it.

### 7.6 Review round 1 fixes

- **IN_OPEN with the incremental watch map** (after the merge with 22-S): a new watch whose
  mask has `IN_OPEN` now also sets `LX_NOTIFY_FAN` (and `FAN_ANY`), as the full `publish`
  does. A changed mask on an existing watch republishes the whole map, so `IN_OPEN` can come
  or go.
- **Lingering open references:**
  - The reference counts and the lingering table now change under one lock. Before, a last
    close racing an open on another CPU could lose one `FS_RELEASE`.
  - A release of an object whose reference already lingers gives that release back.
  - The 2 s is now a real expiry. A time-ordered queue is checked on every open and close,
    and `txgd` checks it every 5 s, so an idle system keeps nothing longer than about 7 s.
  - `rmdir` through vfs-server reports the directory gone, so its reference goes back at
    once.
  - Every pool commit (`sync`, shutdown, trial and admin commits) and every snapshot gives
    all lingering references back first. There is no export path in the kernel's client.
- **Path cache:**
  - `linux pcache flush/on/off` empty the tables 64 sets at a time, with interrupts off only
    for each piece; the epochs forget everything at once first.
  - Making the tables at run time (`linux pcache on` after `lx.pcache=off`) can fail: the
    cache then stays off and says so. It no longer panics.
  - `vfs_online` runs its forget with interrupts off, like the other writers.
  - A name record with child or directory `u64::MAX` is not kept, so it can never read back
    as a negative entry.
  - The checks vfs-server makes before its walk now make the kernel pass the call on, so the
    errno is the service's (`tests/linux/pcerrno_test.c`). These are an access mode beyond
    R/W/X, a `readlink` of size 0, and a component longer than 255 bytes anywhere in the
    path. On the last one, vfs-server says ENAMETOOLONG where Linux says EACCES behind an
    unsearchable directory; that difference was there before.
- **Not changed, documented:**
  - A change the kernel makes through its own client forgets here at once and again when
    vfs-server mirrors it. A name change by the kernel (`ino` 0) forgets all names, because
    the kernel does not know which directory changed. Such changes are rare next to
    vfs-server's own (most name changes go through vfs-server, which forgets one name or one
    directory), so the hit rate cost is small: KDE logins keep a 92% hit rate.
  - Growing a shared anonymous mapping with `mremap` gives SIGBUS past its original size, as
    on Linux (section 7.5).
  - A file unlinked while open lingers 2 to 7 s after its last close (the next open or
    close of anything after 2 s, or `txgd`'s 5 s tick, gives it back), although vfs-server
    already sent GONE for it at the unlink. Its space comes back that much later. It is not
    a leak: `sync` and the shutdown commit give every lingering reference back first.

### 7.7 Review round 2 fixes

- `fsync`, `fdatasync`, `syncfs` and `write_file_by_path` commit with the plain
  `ZfsClient::sync`, which keeps the linger. Before, each one gave back every lingering
  reference (up to 512 calls), which defeated the linger for dpkg and sqlite. Only the
  `sync` system call, the admin `FS_SYNC`, the watchdog-history commit and snapshots use
  `ZfsClient::sync_flush`.
- The shutdown commit (`power.rs`) uses `ZfsClient::sync_final`. It turns lingering off for
  good (`linger_stop`) before it gives every reference back, so a close between the flush
  and the commit releases at once and the commit frees unlinked files.
- A changed mask on an existing inotify watch only adds bits (`publish_watch`), as a new
  watch does. Before, it rebuilt the whole map, which made re-adds by `inotifywait -r` and
  Baloo quadratic again. A FAN bit left over from a dropped `IN_OPEN` costs a look until
  the next removal rebuilds the map.

## 8. Readdir-plus (wave 23, group 23-D)

Base: `host-unit-tests` 6e26e874. Step 1 of section 7.3: a directory listing brings each
entry's attributes along, and the kernel keeps the names and attributes in this cache, so
the `lstat`/`stat`/`statx`/`access` calls that follow a `getdents64` (`ls -l`, `find`,
`du`, `inotifywait -r`, Dolphin, IDE indexers) are hits instead of a vfs-server round trip
each, with a zfs-server round trip behind it on a first look.

### 8.1 Profile (before)

Base 6e26e874 (22-C's cache on), headless VM (KVM, 2 CPUs, 4 GB, the pool on the WSL
disk), fresh boot per scenario, `tools/lxbench/w23bench.sh` (statbench's `sb tree`: the
walk of `/usr/share` the way `find`/`inotifywait -r`/Dolphin's indexers do it, `openat` +
`getdents64` + `fstatat(AT_SYMLINK_NOFOLLOW)` of every entry, timed per call):

| `/usr/share`: 5,768 directories, 71,960 entries | cold (first walk after boot) | warm |
|---|---|---|
| whole walk | 8.82 s | 0.70 s |
| `getdents64` (11,572 calls) | 3,636 ms (314 us each) | 246 ms (21 us) |
| `fstatat` (71,960 calls) | 4,882 ms (68 us each; 273 over 1 ms, max 66 ms) | 238 ms (3.3 us: cache hits) |
| `openat` (5,768) | 156 ms | 128 ms |

A cold walk spends more time in the `lstat`s after the listings than in the listings: each
entry a miss of the kernel cache, a vfs-server walk step and a zfs-server `FS_GETATTR`
(whose dnode the listing's prefetch usually brought, but each a round trip through both
services: ~68 us). Warm, 22-C's cache already answers them (3.3 us): there readdir-plus can
win nothing but the misses after evictions. So the target is the first look at a tree: a
file manager opening a folder, `find`/`du` after boot, an indexer, `git status` on a cold
checkout.

### 8.2 Where the listing is: the kernel, not vfs-server

`getdents64` is answered by the kernel's own file code: it asks zfs-server for a batch of
entries (`FS_READDIR`) directly; vfs-server serves `getdents64` only when told to claim it
(`calls=...`, its `EXTRA` list: claiming it made a warm `find` twice as slow, wave 10). So
the listing is filled by the kernel itself, the same way the kernel's own changes
invalidate it (section 3.5), and not by vfs-server: vfs-server would have to list the
directory a second time, or the kernel to send it what it listed, both a round trip per
batch. The rules vfs-server applies to the steps it sends (section 3.4) are applied by the
kernel to the entries it lists (8.4). vfs-server keeps owning every name change, mount,
permission and policy decision; the cache stays a cache of the file service's answers.

### 8.3 The protocol: `FS_READDIR_PLUS`

A new zfs-server request (`src/fs/zfs/fsproto.rs`, shared by the kernel, zfs-server and
the host tests): `(dir, cookie, max, dirent bytes, flags) -> entries`. Each entry is
`FS_READDIR`'s (object, type, next cookie, name), then a word saying what follows, then the
object's attributes (`FS_GETATTR`'s record) and, for a symbolic link whose target lives in
its dnode (no data block read), the target (up to 255 bytes).

- **Bounded batches:** at most `max` entries (the caller's buffer / 24, as before), and
  only as many as the caller's `linux_dirent64` buffer takes (`dirent bytes`: zfs-server
  sums the record sizes and stops before the one that would not fit; the first always
  comes). Before, a 32 KiB buffer asked for 1,365 entries and the kernel dropped the ones
  that did not fit (about half with typical names) and asked for them again on the next
  call; now nothing is listed twice. And (review 1) only as many as the reply window
  carries: zfs-server caps `max` by the window and stops before the entry whose record
  (attributes included, link targets aside) would not fit, before it reads any attributes;
  so a 1 MiB `getdents64` buffer no longer has it list and read the dnodes of ~43,000
  entries under its lock to send ~1,000.
- **The shared buffer:** the reply is written into zfs-server's window as for every
  request (192 KiB before the event area). An entry is written whole or not at all
  (`Writer::plus_entry`); about 170 bytes an entry, so a full 32 KiB `getdents64` (at most
  about 800 names of 20 bytes) takes 140 KiB.
- **One moment:** the entries and their attributes are read under zfs-server's one lock in
  one request, so they are of one moment. `readdir` already prefetched the listing's dnodes
  in a few disk requests (they are mostly in the same blocks): the attributes cost no
  extra disk reads. They are read a dnode block at a time (`Dmu::peek_dnodes`), without
  entering zfs-server's dnode cache (8.8: a listing of a large tree would empty it).
- **Not logged:** a listing changes nothing (the intent log logs only requests that did).
- **Old servers:** a zfs-server that does not know the request answers `ENOSYS`; the kernel
  then lists the plain way from then on. Only the server's answer does: a FUSE directory
  gets the kernel's own `PLUS_NOT_HERE` (review 1) and is listed plainly that time only; the
  kernel reads no more entries than the reply's length can hold, whatever count it says.

### 8.4 Which entries are kept

The kernel's `getdents64` (`src/compat/linux/vfs.rs`) asks for attributes
(`lx::pcache::listing_begin`) when:

- the cache and readdir-plus are on and vfs-server is online;
- the descriptor is a directory of the initial namespace's pool tree (`mnt` 0), not opened
  through another process's root (`/proc/N/root`), not a FUSE directory, not `/proc`
  (lx-proc's listing) or `/dev/pts` (tty-server's);
- the listing position is below the **huge-directory limit**: entries past an eighth of
  the attribute table (16,384 entries with the 4 GB tables, 2,048 with the smallest; by
  directory position at about 32 bytes an entry; `linux pcache plus N` sets it) come
  without attributes, so one huge directory cannot push everything else out, and its
  listing costs zfs-server no more than before.

Of what came, after the caller got its records (`lx::pcache::listing_fill`), only the
entries the caller received are kept:

- every entry's **attributes** (also `.`: the directory itself, and `..`: its parent);
- **link targets** that came with the listing (inline links: most of them);
- the **name** -> object step, unless: the name is `.` or `..`, longer than 48 bytes, not a
  pool object; a FUSE mount of the initial namespace covers the child (the namespace's only
  mounts, section 3.4); or the name is one another service may serve
  (`fsproto::may_serve`/`served_under`: since review 1 one source in the shared
  `fsproto.rs` for the kernel and vfs-server's `calls/served.rs`, its `plain_for_all`
  included; a host test checks that `served.rs` keeps no list of its own) in this directory: control group interface files never, numbers and
  `ptmx` not in a directory that is its parent's `pts`, `pts` not in its parent's `dev`,
  `devices`/`firmware`/`fs` not in its parent's `sys` (two lookups per listing at most, as
  vfs-server's `plain_for_all`). `proc` in a caller's root is refused by the walk itself
  (3.3), whatever was kept.
- **No negative entries:** a listing does not say which names are missing in a way the
  name table can keep (it would need a "this directory is complete" mark that every create
  forgets); misses of missing names are filled by vfs-server as before.

### 8.5 Coherence

The listing is a fill like vfs-server's (section 3.5), with the same rules:

- The generation is read **before** the request (`listing_begin`); every record of the
  listing is dropped when a forget since then touched it (a name of this directory, the
  whole directory, the object's attributes, everything), and the whole listing is refused
  when more than 256 forgets came in between. A change the file service made while
  zfs-server read the directory, or after, therefore never leaves a stale entry: its forget
  either comes after the fill (and removes the entry) or before it (and drops the record).
  This holds for every change: vfs-server's (rename, unlink, create, link, chmod...) and the
  kernel's own (writes and truncations through descriptors, its own renames), because both
  forget only after zfs-server made the change.
- The mount table generation is read before the request too; a listing made while the
  initial namespace's table changed is refused, and one for a newer table empties the tables
  first, as a fill does. It is read again after the snapshot of FUSE mount points the fill
  checks names against (review 1): a mount made meanwhile refuses the listing.
- The fill takes 32 entries per hold of the writer lock, interrupts off only for each
  piece; a forget between two pieces is seen by the later ones (same ring).
- **Other clients:** zfs-server has two clients, the kernel and vfs-server, and both
  forget what they change. A listing of another namespace or another file server is not
  kept (8.4). Hard links share the object's attribute entry; a new link forgets it
  (vfs-server's `make.rs`). Object numbers reused after an unlink: the unlink forgets the
  object (attributes, link target, the names in it).
- **Permissions** stay per caller: a listing keeps facts (names, attributes), never a
  decision; the walk checks search permission on every directory for each caller from the
  cached attributes, and gives the call to vfs-server where the mode bits do not decide (an
  ACL, ABAC, Landlock). Listing a directory needs read permission there; a cached name lets
  another caller `stat` it only if that caller may search the directory, as on Linux.

### 8.6 Memory and cost limits

No new tables: the listing fills the existing ones (32 MiB with 4 GB of memory). The
huge-directory limit (8.4) bounds what one directory takes. Kernel cost per entry: three
records, each written only when it changed (a second listing of the same directory writes
nothing but the reads). zfs-server cost per entry: a 512-byte dnode decoded from a block
`readdir` already fetched (one block read per 8 dnodes); its dnode cache is left as it was.

### 8.7 The switches

- `linux pcache plus off|on` (hydra-shell): listings without / with attributes (off:
  exactly the listing of before, `FS_READDIR`). Boot word `lx.pcplus=off`.
- `linux pcache plus N`: entries of a directory that get attributes (0: the default, an
  eighth of the attribute table).
- `linux pcache off` switches the whole cache off, listings included.
- `linux pcache stats` has a readdir-plus part: listings, entries, records taken, listings
  refused, listings not tried, names not kept because another service may serve them, and
  the kernel time per listing.

### 8.8 Results

Same VM and method as 8.1; "base" = 6e26e874, "plus on" / "plus off" = this branch with
`linux pcache plus on` (default) / `off`. One fresh boot per row group; cold = first run,
warm = best of the next two.

| Workload | base cold | plus on cold | base warm | plus on warm | plus off warm |
|---|---|---|---|---|---|
| `sb tree /usr/share` (walk + lstat) | 8.82 s | **4.91 s** | 0.70 s | 0.72 s | 0.79 s |
| ... its `fstatat`s (71,960) | 4,882 ms | **316 ms** | 238 ms | 208 ms | 264 ms |
| ... its `getdents64`s (11,572) | 3,636 ms | 3,893 ms | 246 ms | 292 ms | 283 ms |
| `find /usr -printf '%s\n'` | 10.80 s | **6.14 s** | 1.05 s | 0.89 s | 1.19 s |
| `du -s /usr` | 11.00 s | **6.50 s** | 1.52 s | 1.45 s | 2.38 s |
| `inotifywait -r /usr/share` (minus its 1 s timeout) | 9.40 s | **5.14 s** | 0.79 s | 0.88 s | 0.76 s |
| `ls -lR /usr/share` | 12.08 s | 11.87 s | 4.03 s | 4.13 s | 4.32 s |
| `git status` (46,693 files) | 5.94 s | 5.22 s | 0.54 s | 0.58 s | 0.62 s |
| `find /usr/share -type d` (no stat) | - | - | 0.50 s | 0.57 s | 0.57 s |
| `ls -l /usr/share/icons/*/*` | 0.086 s | 0.099 s | 0.059 s | 0.058 s | 0.062 s |

- The first walk of a tree is 1.7-1.8x faster (`find`, `du`, `inotifywait -r`, the walk):
  the `lstat`s after the listings are hits (316 ms instead of 4.9 s); the listings
  themselves cost a little more (the dnodes are read and sent with them).
- Warm (everything already in the cache) is unchanged within noise: there was nothing to
  win, and the listing costs about 4 us more per `getdents64` (`find -type d`, which
  stats nothing, +0.07 s over 11,572 listings).
- `ls -lR`: uutils `ls -l` (Ubuntu 26.04's `ls`) calls `listxattr` of every entry by its
  *relative* name after the `statx`; those calls go to vfs-server either way and dominate
  (and fail with `ENOENT` relative to the working directory, a uutils quirk). Caching xattr
  lists was judged not worth a new table here.
- `git status` stats every file of its index by path (`lstat("a/b/c")`), mostly not after a
  listing of that directory; a cold run gains a little from the listings it makes for
  untracked files.
- The cold "plus off" runs of this branch (not in the table) were as slow as base or slower
  (host disk noise: `ls -lR` 16.8 s, `du` 18.2 s); warm "plus off" equals base.

**First version, warm regression (fixed):** the first build read each entry's attributes
in zfs-server with `getattr` (`get_dnode`): warm walks became 2.5x slower (`sb tree`
0.70 -> 1.77 s, `getdents64` 21 -> 112 us). Cause: zfs-server's dnode cache holds 65,536
dnodes and empties itself when full; `/usr` has more objects, so a listing of every entry
emptied it again and again, and each miss was a 4 KiB block read plus read-ahead for one
512-byte dnode. Readdir-plus now reads a listing's dnodes a block at a time
(`Dmu::peek_dnodes`: 8 per block, sorted, from the dnode cache when there, never entering
it), which made the listing ~4 us dearer instead of ~90 us.

KDE login (`tools/lxbench/kde.sh` steps, fresh boot each, alternating on/off; seconds from
the password's Enter until the screen settles): plus on 41.6 / 36.6 / 44.6 (median 41.6),
plus off 41.7 / 41.7 / 45.3 (median 41.7); no crash. A login lists ~1,900 directories
(~39,000 entries): not a stat-after-listing workload, so no measurable change, either way.

### 8.9 Tests

- Host: `tests/host-w22-c/src/tests_plus.rs` (listings make the walks that follow hits,
  attributes kept without names, forgets during a listing and between two pieces, too many
  forgets, another mount table, a directory larger than the tables, two listers racing
  renames/unlinks/creates of a model server, the served-name list against vfs-server's
  source, the wire format), `tests/host-w8-z/src/replay_tests.rs` (zfs-server's
  `FS_READDIR_PLUS` against `FS_READDIR` and `FS_GETATTR`, the dirent budget, paging,
  errors, nothing logged, dnodes read uncached after a restart and changed since the
  commit).
- VM: `tests/linux/plusstorm_test.c` (`esp/bin/plusstorm.elf`): three workers rename,
  unlink, create, link, chmod, append, make and remove directories and symbolic links in
  one directory while three listers list it and `fstatat` every entry; after each round
  every name is compared with what the file service says without the cache (`open(O_PATH)`
  and `fstat`). With readdir-plus on, off, and the cache off; as a user and as root. And
  22-C's `pcstorm`, `pcerrno`, `shanon` with readdir-plus on and off.
- `tests/host-w8-z`: `a_reused_object_number_of_a_symlink_is_not_written` (8.10).

### 8.10 Found on the way: a descriptor on a reused object number

The first plusstorm runs with readdir-plus on stopped zfs-server: `readlink` panicked on an
inline link target of 254 bytes in a 216-byte dnode bonus. Cause (not readdir-plus; it can
happen without it, readdir-plus only made the storm denser): `open` by name is two
requests, vfs-server's lookup and then the kernel's `FS_OPEN_REF` when it installs the
descriptor. A file unlinked by another process in between had no open reference yet, so
zfs-server freed it; its object number is the head of the (LIFO) free list, so the next
create got it, here a `symlinkat`; the new descriptor then appended 251 bytes to the link
(`write` checked only for directories). Fixed in zfs-server: `write` and a size `setattr` of
a symbolic link give `EINVAL` (nothing opens a link for writing), and `readlink` of an inline
target longer than the bonus gives `EIO` instead of panicking. **Still open:** the same race
with a regular file reusing the number (the descriptor then reads and writes the new file).
The fix is the dnode `generation` (already kept, bumped on every reuse) checked at
`FS_OPEN_REF`: vfs-server's open answer would carry it and zfs-server refuse a reference on
an object of another generation (`ENOENT`, as Linux where the unlink won); it changes the
handle install of vfs-server and the kernel (shared hot files): **open**, planned as a group
of its own (not part of 23-D). **Fixed in wave 24 (24-O): section 9.**

## 9. Open by name and object-number reuse (wave 24, group 24-O)

### 9.1 The race

An `open` by name is two steps in two processes: vfs-server's walk finds the object (a
lookup, often from its caches), then the kernel installs the descriptor and takes the
object's first open reference (`FS_OPEN_REF`). If another process unlinks the file in
between (or renames another file over it), the file has no open reference yet, so
zfs-server frees it. Its object number is the head of the LIFO free list, so the next
create gets the same number, and the new descriptor reads and writes the new file. The same
window exists for every path that names an object by number after a walk: `O_PATH`,
`O_CREAT` on an existing file, `openat2` (the kernel's own open), `execve`'s open of the
program and its ELF interpreter, and `mmap` of such a descriptor.

`tests/linux/reusestorm_test.c` (`/bin/reusestorm DIR SECS MODE`) shows it. Three writers
make files under a temporary name, each with a header naming the file it is meant for, and
rename them over 3 names (in `rd` and `openat2` mode they also unlink names). Four openers
open the names and check the header. Modes: `rd`, `creat` (`O_RDWR|O_CREAT`), `path`
(`O_PATH`, then a reopen through `/proc/self/fd`), `mmap`, `openat2`, `exec` (the files are
scripts that exit with their name's number). On Linux every mode has 0 wrong opens.

Base (`3e5bbecd` + test only, KVM, 2 CPUs, 10 s per mode): every mode FAILED.

| mode | opens | wrong | of them: no header |
|---|---|---|---|
| rd | 241,095 | 2,436 | 1,321 |
| creat | 119,068 | 2,020 | 964 |
| path | 54,962 | 352 | |
| mmap | 259 | 4 | |
| openat2 | 64,522 | 388 | |
| exec | 466 | 10 | |

### 9.2 The design: the generation the walk saw, checked with the first reference

Each dnode has a `generation`: 1 for a new number, one more each time a freed number is given
out again (`dmu::alloc_object`); `free_object` keeps it. The open carries the generation
the walk saw. The first reference checks it, and the check holds the object from then on.

Alternative considered: a combined `FS_OPEN_REF_AT(dir, name)` (lookup and reference in one
zfs-server request). It was not chosen. It would bypass vfs-server's caches and the kernel's
path cache on every open (the fast path is 9–10 µs). It does not fit opens that resolve
through mounts, symbolic links, FUSE or tmpfs. And it would not cover `execve` or the
kernel's own walk. The generation needs one extra word per message and no extra request.

- **zfs-server.** `FS_LOOKUP` answers the child's generation in the reply data
  (`zpl::lookup_gen`). `FS_OPEN_REF (ino, generation)`: a generation word other than 0 is
  checked first (`fsproto::gen_ok`, the low 32 bits, `GEN_MASK`). A free object or one of
  another generation gives `ESTALE`, and nothing changes. The answer is the object's
  generation, but only for the 16-byte request. The intent log replays a request by
  comparing its logged answer, and old 8-byte records answer 0. A refused `FS_OPEN_REF` is
  not logged (`durable.rs`: only `status >= 0` counts as a change).
- **The kernel's open references** (`fs/zfs/mod.rs`). `OPEN_REFS` is now `ino -> (count,
  generation)`, and the lingering table (22-C) keeps the generation of a reference it holds.
  `open_ref_gen(ino, want)`, under the window and the count's lock:
  - While a reference is held or lingering, its generation is known and cannot change (the
    object cannot be freed), so a mismatch is refused here with no request
    (`STALE_OPENS[0]`).
  - Otherwise the first reference asks zfs-server with `want`. An `ESTALE` rolls the count
    back (`STALE_OPENS[1]`). A success stores the answered generation.
  - Other errors keep the count, as before.
  - `open_ref(ino)` is `open_ref_gen(ino, 0)`, the "no check" form. The other callers use it
    unchanged: the page cache's `inode_object` (`mm.rs`), mount's handle (`mount.rs`) and
    fanotify's `OpenFile::new`. They name an object they already hold or just looked up
    themselves.
- **The handle** (`ipc/protocol.rs`). `LxFhDesc` gets an appended `gen` (`EMPTY`: 0).
  `OpenFile::new_checked(ino, gen, ..)` takes the checked reference before the description
  exists.
- **The `LX_CALL_FHANSWER` fast path** had no room for a generation: the redirect is
  `(redir_obj = ino < 2^45, tail = mnt | dir << 16)`. The 32 generation bits now ride in the
  free bits (`fh_gen_pack` / `fh_gen_unpack`): bits 0..18 in `redir_obj` 45..63, bits 19..31
  in `tail` 17..29. An older vfs-server's answer unpacks to generation 0 (no check). The
  kernel's `fh_answer` keeps `(tid, ino, generation)` in a per-CPU slot (`FH_GEN`). The
  ordinary path's `forward` and the lock-free path's stash (`FH_STASH` word 6) take it with
  interrupts off, so the code and its generation are of one answer. When the generation is
  lost (the thread moved CPU between the answer and the take), the call is made again.
- **Taken from the same observation as the name.** vfs-server's `Walker` records the last
  lookup's `(node, generation)`: from zfs-server's lookup reply or from the name-cache
  entry, which now carries the generation (`cache::put_name_gen` / `name_gen`). The
  attributes read right after must be of that object (`Backend::fresh`). If they are not
  (a cached name or attribute was older than the other, or the object was replaced between
  the two requests), the cache forgets the number and the walk looks the component up again
  (`walk::RESTEP_MAX` = 8, then `ENOENT`, see 9.5; `STALE_WALKS`). The open answers
  `gen_of(node, attr)`, which is 0 for FUSE objects (numbered by their daemon).
- **Made again.** A refused install comes back in two ways. Through `LX_FH_INSTALL`, it
  reaches vfs-server, which forgets the number and runs the open again
  (`open::open_stale_again`, 8 tries, then `ENOENT`, `STALE_INSTALLS`). Through the
  `FHANSWER` path, the kernel sends the call again with `LX_CALL_NOCACHE` (1 << 10: vfs-server
  walks without its caches; `fileh::forward_again`, 8 tries, then `ENOENT`). `ENOENT` is
  Linux's answer when the unlink wins.
- **The kernel's own open** (`openat2`, `lx.vfs=kernel`): `vfs::open_path` takes the
  generation from the `getattr` after its resolve, checks it with `new_checked`, and retries
  the refusal of that reference 8 times (only that one, 9.5). `O_TRUNC` now runs after the reference is taken, as on Linux.
- **The kernel's path cache** (22-C). A name entry's child word is `child | gen24 << 40`
  (children of 2^40 and above are not kept by name), and an attribute entry's word 10 holds
  gen24 at bits 40..63. A walk whose name entry and attribute entry disagree on the
  generation is a miss (`miss[5]`, the "generation" field of the stats line), so the fill
  brings both again. The fill records carry the generation (name +4 bytes, attributes +4
  bytes). 24 bits are enough here: a mismatch is only an extra miss, and the open itself
  checks 32 bits.
- **execve.** vfs-server's `exec` re-reads the object's generation after it has read the
  head (`xfile::exec_once`; a change means the walk runs again, 4 tries) and answers it
  (`LxVfsExecOut::gen`). linux-server appends the program's and the interpreter's
  generations after the plan's strings (`LX_EXEC_PLAN_GENS`). The kernel's `level_with`
  holds a checked reference (`GenHold`) while it reads the program, and its `read_in_root`
  holds one for the interpreter. The image's own page-cache references keep both
  afterwards. `ESTALE` makes `sys_execve` ask for a new plan (4 tries, then `ENOENT`).
- **Lingering references.** A lingering reference keeps the server's reference, so the
  number cannot be reused while it lingers. Its generation is kept with it, so a checked
  open of the wrong generation is refused without a request, and one of the right
  generation takes the lingering reference.
- **ZIL replay**, see zfs-server above: refused requests are not logged, and the answer word
  exists only for the 16-byte form.

**Residual window.** The kernel's own open path takes the generation from the `getattr` that
follows its resolve. Its resolve and that `getattr` are two requests, so a reuse between
them is not seen. This path is used by `openat2` and by the `lx.vfs=kernel` switch, not by
plain `open`. vfs-server's walk has no such window: its name and attributes are compared.
See 9.5 for why it stays.

### 9.3 Found on the way: a handle stash of another call

The lock-free path keeps a handle answer for the ordinary path in a per-CPU stash, matched
by thread, call number, path pointer, flags and tick (wave 9 GP2). If the thread moved to
another CPU between the lock-free path and the ordinary path, the stash stayed on the first
CPU. A later open by the same thread with the same path buffer and flags, back on that CPU
and within a tick, took it, for whatever name the buffer held by then. reusestorm's openers
reuse one name buffer, and the remaining wrong opens after 9.2 were all of this kind:
`fstat` of the descriptor showed a live linked file with a consistent header of another
name, never a reused number. Now the ordinary path also empties its thread's stashes on the
other CPUs (`fileh::sweep_stashes`). A mask of the CPUs that may hold a stash (`STASHED`)
keeps that to one load when there are none. A first version swept all 16 CPUs on every
forwarded call and cost about 0.1 µs per call. `fh_stash` writes its words with interrupts
off. The generation slots (`FH_GEN`) need no sweep: a slot left by an older answer of the
same thread and inode holds an older generation, so the check refuses it and the call is
made again. Host test (t30): `a_stash_left_on_another_cpu_is_never_taken_later`, which fails
without the sweep.

### 9.4 Results

reusestorm with the final image (KVM, 2 CPUs, 10 s per mode): every mode passes with 0 wrong
opens. Opens per mode: `rd` 236,768, `creat` 161,425, `path` 80,651, `mmap` 143,235,
`openat2` 66,033, `exec` 627, comparable to the base's. The counters show the check at
work: "opens of a reused object number refused: 5170 by the kernel's count, 3473 by the
file server; made again 8643, given up (ENOENT) 0" (`linux pcache stats`, `linux prof
show`). With 9.2 alone, before 9.3, 4 modes still had 14 to 88 wrong opens, and all of them
were stashes of another call. pcstorm passes on the same image.

statbench (µs per call, median of 6 to 9 runs over 2 to 3 boots of each image, KVM, 2 CPUs):

| call | base | 24-O |
|---|---|---|
| open+close file | 10.21 | 9.78 |
| open+close /etc/passwd | 8.98 | 8.66 |
| open+close dir | 11.89 | 11.02 |
| open+close O_PATH | 11.92 | 12.12 |
| open missing | 5.01 | 4.91 |
| stat deep (5) | 2.01 | 2.04 |
| lstat deep | 2.01 | 2.01 |
| stat /usr | 0.91 | 0.95 |
| fstatat AT_EMPTY_PATH | 0.61 | 0.66 |

There is no measurable slowdown: the differences are within the spread between boots.

Tests:
- Host tests:
  - `host-w8-z`: `an_open_of_a_reused_object_number_is_refused`, `a_normal_open_is_unaffected`,
    `a_generation_past_32_bits_is_checked_by_its_low_bits`.
  - `host-t33`: `opens_of_a_reused_object_number_are_refused` (the kernel's count, the
    server's check, the rollback, lingering references).
  - `host-w7-71`: `names_keep_the_generation_their_lookup_saw`,
    `a_replaced_object_is_looked_up_again`.
  - `host-w22-c`: `generations_kept_with_names_and_attributes`,
    `name_and_attributes_of_different_generations_miss`,
    `children_past_the_generation_field_are_not_kept_by_name`, and the record format in
    `parse_records`.
  - `host-t30`: `a_handle_answer_carries_32_bits_of_generation`,
    `install_refuses_a_handle_of_a_replaced_object`,
    `an_open_answered_with_a_replaced_object_is_asked_again_without_caches`,
    `a_stash_left_on_another_cpu_is_never_taken_later`.
  - `host-t29`: `a_planned_object_of_another_generation_is_not_run`.
- The VM suite has `reusestorm` (5 s per mode) after `plusstorm`.

### 9.5 Review 1

Six minor findings of the first review, fixed:

1. **The generation slot is taken first.** `forward_try` takes its `FH_GEN` slot right after
   it decodes the answer, before `fh_desc` copies the path from user memory. That copy may
   fault and move the thread to another CPU, which lost the slot and sent the call again
   with `LX_CALL_NOCACHE`, so fanotify, ABAC and inotify saw the open twice.
2. **The stash sweep reads before it writes.** `sweep_stashes` loads a CPU's stash owner and
   tries the `compare_exchange` only when it is the thread, so the other CPUs' lines are
   not taken exclusive on every forwarded call.
3. **The kernel's own open.** `open_path` makes the open again only for the refusal of its
   checked reference: `open_path_once` turns that `ESTALE` into an internal sentinel
   (`STALE_OPEN`, never a call's answer). An `ESTALE` of a FUSE daemon or of another
   request is the open's answer, unchanged. The generation still comes from the `getattr`
   after the resolve: carrying it out of the resolve would need the ZFS client's lookup
   cache (`fs/client.rs`) to keep generations. That file is another group's this wave. The
   window of 9.2 stays (`openat2` and `lx.vfs=kernel` only).
4. **Other calls that take an object by name.**
   - **FIFOs.** A FIFO's buffer lives in lx-ipc, which kept it by object number alone, so
     an open whose FIFO was replaced under its number could join another name's FIFO. Both
     paths now carry the generation: vfs-server's redirect to lx-ipc has it in the tail
     (`open.rs`, `gen_of`), and the kernel's `LX_KCALL_FIFO` has it in `args[2]`. lx-ipc
     keeps FIFOs by `(ino, generation)` (`pipe.rs`; the persisted record has the
     generation after the peer word, and older records read 0). A late open of a replaced
     FIFO joins the old FIFO's buffer while that is still open somewhere (as on Linux, where
     the open found the old inode), or else a buffer of its own; never the new FIFO's.
     reusestorm `fifo` checks this.
   - **chdir.** vfs-server's `enter` sends the generation in the descriptor. The kernel's
     `chdir_in` checks it with a reference it lets go at once (`open_ref_gen` and
     `release`): a working directory holds no reference, as before. A refusal makes
     vfs-server forget the number and answer `ENOENT`.
     Review 2: a refused chdir walks once more with the caches bypassed, as an open is made
     again, and answers `ENOENT` only if that directory is refused too. `fchdir` sends no
     generation: its descriptor holds the object, and an attribute cached from an older
     generation must not fail it. Cost, accepted: the check is a reference taken and given
     back. That costs nothing extra when the directory already has a held or lingering
     reference (22-C; the given-back one lingers, so a repeated chdir is local). Otherwise it
     costs one zfs-server request per newly entered directory. A check without a reference
     would be a request as well (a `getattr`). chdir is rare next to stat and open.
   - **Mount roots** (`mount.rs` `hold_roots`) take an unchecked reference to the root of
     the resolved source. A source replaced between its resolve and the mount is mounted as
     the new object. That is the same answer as a resolve made a moment later, and both
     the mount and the resolve are by root, so this is left unchecked.
   - **The page cache** (`mm.rs` `inode_object`) takes its reference for an object its
     callers already hold: an open descriptor, or the `GenHold` of `execve`. That object
     cannot be freed meanwhile, so it needs no check.
5. **No `ESTALE` from path calls.** When vfs-server's walk has looked a component up
   `RESTEP_MAX` times and found a replaced object every time, it answers `ENOENT`, as for a
   name unlinked meanwhile. stat, access and the other path calls must not answer `ESTALE`.
   Found while testing this: an object freed between the lookup and its `getattr` (a
   rename over the name) made the walk answer `ENOENT` for a name that always existed,
   because a rename is atomic. reusestorm saw this a few times per run in the modes without
   unlinks. The walk now looks the name up again in that case too (`Backend::gone`; the
   walker forgets the number, `STALE_WALKS`), within the same `RESTEP_MAX`. FUSE and tmpfs
   objects keep their answer.
6. **A bypassing walk repairs the cache.** A walk with `LX_CALL_NOCACHE` (the kernel refused
   the handle of the first answer) compares what zfs-server answers with vfs-server's name
   cache (`Cache::forget_if_stale`). An entry naming another object or generation, or a
   negative entry for a name that exists, is forgotten together with what was cached under
   the old object, and an attribute entry of another generation is forgotten too. A lost
   invalidation then costs one refusal, not one on every open of the name.

Tests: host-t30 `chdir_refuses_a_replaced_directory`; host-t26
`a_refused_reference_makes_the_open_again`; host-w7-71
`a_bypassing_walk_forgets_the_stale_entries_it_finds`, and
`a_replaced_object_is_looked_up_again` now expects `ENOENT` and covers an object that vanishes
before its `getattr`. lx-ipc's `pipe.rs` has no host
build; reusestorm's `fifo` mode covers it in the VM. Items 1 and 2 depend on a thread moving
CPU in the middle of a user copy, which the host harness cannot produce. They are covered
by reusestorm's counters.

reusestorm with the review-1 image (KVM, 2 CPUs, 10 s per mode): 0 wrong opens in every mode.
`fifo` made 452,534 opens (2,083 found a FIFO before its keeper wrote, which is allowed). The
rename-only modes (`creat`, `path`, `mmap`, `exec`, `fifo`) now see no `ENOENT` at all. Before
the `Backend::gone` fix, `path`, `mmap`, `exec` and `fifo` each saw 1 to 6. Counters: 5656
refused by the kernel's count and 3420 by the file server; made again 9077; given up 0.
pcstorm passes.
