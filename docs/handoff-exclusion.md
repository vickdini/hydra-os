# The driver-call exclusion and the tasks it lets through

Wave 17, group 17-E (pointer lag while Firefox starts). This note records what the
scheduler's hand-off exclusion protects, the lock audit behind it, the change that lets
the desktop's urgent tasks go first when it ends (step 1), and why letting them run
through it (step 2) is not safe yet.

## 1. The exclusion

A hand-off call (`ipc::service::call`, `CallMode::Handoff`) blocks its caller while only
the server runs. The caller may hold kernel locks while it waits. So, while any hand-off is
in progress, or any task holds a service window that is not quiet (`service::hold_window`,
from writing a request until the reply is read):

- `Scheduler::can_run`: no task resumes in kernel mode, and no Hydra service task runs at
  all, unless it takes part in the call (`handoff_participant`);
- `scheduler::wait_out_handoff`: system calls and user-mode faults of other tasks wait at
  their kernel entry (outside the kernel lock, interrupts on);
- Linux programs in user mode keep running (they hold no kernel locks).

The danger it prevents: the kernel runs under one lock (`arch::smp::bkl_enter`). Most kernel
locks are spin locks taken with a plain `lock()`. If a second task took a lock that a
blocked caller holds, it would spin while holding the kernel lock. The server's reply
(`SYS_SVC_REPLY`, the disk interrupt's wake-up) needs the kernel lock, so the machine would
hang. A second thread faulting in the same address space would also fail outright:
`vm::fault_lock` returns `None`, which is a panic.

The cost (17-D, `tools/ptrlat`): a file-system call lasts as long as its disk request
(median 20 ms, up to about 100 ms). The callers chain, so the input service, the display
service and the compositor's threads were held back for 0.3-1 s at a time while Firefox
started. During those freezes the CPUs were idle.

## 2. Audit: locks held across file-system and disk calls

These are the locks a task may hold while it is blocked in a hand-off to the file server
(`fs::zfs::ZfsServer::request`, `with_server`, `ZfsClient`) or to a disk driver
(`fs::blockdev`). The list comes from a code read on 2026-12-16 (w17-e). Locks that are
only taken and released between requests are not listed: `ATTRS`, name and link caches,
`OPEN_REFS`, ABAC and ACL caches, the mount tables, `blockdev::DISKS`. The mount code and
`msync` already call the server outside their locks. No call is made under the scheduler
lock.

| Lock | Held across the call by | Who else can take it |
|---|---|---|
| A process's `Mutex<Mm>` | page faults (`vm::handle_current_fault` → `fault_lock` → `get_page` → `read_uncached`); unmapping the last `MapHandle` of a dirty file (write-back in `Drop`); `mmap` `MAP_FIXED` replace, `mremap` | threads of the same process (faults use `try_lock`, then panic); `unmap_past` (truncation) locks every process's `Mm`, but only while it holds the file server's window |
| The descriptor table (`task.fds`) | close, dup2, close_range and close-on-exec dropping the last `OpenFile` (release, close-write events); `fileh` installs | threads of the process; services lock their clients' tables: `lx::obj::install`, `fileh` installs, vfs-server (see section 4) |
| An open file description (`Arc<Mutex<OpenFile>>`) | `read`/`write`/`lseek` on a pool file (`fs/fd.rs`) | processes that share it: fork, dup, descriptors passed over a socket |
| `mm::INODE_OBJECTS` (global) | `inode_object` around `ZfsClient::open_ref` | **anyone** reading, mapping or executing a pool file. **Fixed (w17-e):** `open_ref` now runs outside the table's lock |
| A file's page list (`InodeObject.pages`) | `get_page` holds it across `alloc_user_frame`. When memory is low, that runs `cache_shrink`, whose victims release their files through the server | anyone faulting or reading the same file (shared libraries) |
| Locks of any caller of `alloc_user_frame` | the same low-memory path (memfd, anonymous objects, `Mm` in anonymous faults, screen `INNER` at the first init) | depends on the lock |
| Service windows (`WINDOW_HOLDERS`) | from the first request of a client until it is done | waiters give up the kernel lock and spin, yield or sleep (safe) |

Calls to disk drivers from `fs::blockdev` hold only service windows. `compat/linux/blockdev`
and `devices` hold no lock across them.

Two cycles exist today, independent of this change. They involve tasks of any priority.
(1) Task A holds `INODE_OBJECTS` in `inode_object` and waits for the window, while task B
holds the window in a write and plain-locks `INODE_OBJECTS` in `cache_written` or
`cache_truncated`. The `inode_object` fix (w17-e) removes this one. (2) Task A holds an `Mm` in a fault and
waits for the window, while B holds the window in a truncation and locks every `Mm` in
`unmap_past`. This one needs a file that is mapped and truncated at the same moment. It is
left as is.

## 3. Step 1: urgent tasks first when the exclusion ends

`scheduler::call_ended`, `wait_out_handoff`, `smp::kick_urgent`.

- An urgent task is the input or display service (Realtime) or a Linux thread with a
  real-time policy (High: KWin's main and libinput threads, PipeWire). The other Hydra
  services are High too, but busy ones such as the network's would void every grace.
- When the exclusion really ends (no hand-off, no window held) after holding back an urgent
  task, a grace of up to 2 ms starts and a CPU is kicked at once. The kick is not deferred
  to the end of the system call, and it preempts a CPU if none is idle.
- During the grace, Linux tasks that are not urgent wait at their kernel entry, yielding
  their CPU, until no held-back urgent task is ready. They hold no kernel locks there.
- Window waiters inside the kernel are not held back. They may hold locks, so making them
  wait while an urgent task ran could deadlock. The caller of a call that just ended also
  still runs first, because it holds its locks.

- Bounds (review 1): a new grace starts no earlier than 8 ms after the last one's end, so
  urgent tasks' own chains of calls cost the others at most about 20 % of the time (the
  urgent kick still comes); a grace that ran out is ended at the next look, so kernel
  entries go back to the cheap check; only true kernel entries (`wait_out_handoff_entry`:
  system call, fault and `int 0x80` from user mode) wait during a grace, not the waits in
  the middle of a system call, where locks may be held; and the note that an urgent task was
  held back is cleared when that task is switched in by any route.

This bounds a freeze to the calls already under way, plus the window waiters that entered
earlier. It cannot shorten the calls themselves.

## 4. Step 2 (not done): let urgent tasks run past file-system calls

### What was tried

An exemption in `can_run` and `wait_out_handoff`. An urgent task could resume and enter the
kernel during other tasks' calls when:

- every hand-off in progress was to the file server or a disk driver;
- every window held was such a service's;
- none of the callers or holders belonged to the urgent task's process;
- no low-memory release was in progress;
- `INODE_OBJECTS` was no longer held across `open_ref` (the fix that was kept, see below).

### Why it is unsafe

The first test VM (KDE, Firefox not even started yet) hung at the SDDM greeter. Both CPUs
were stuck with interrupts off:

- CPU 1 was in `lx::obj::install` (a Linux service putting a new descriptor into a client's
  table). It held the kernel lock and spun on the client's `FdTable` lock (`fds.lock()`,
  `Arc<Mutex<FdTable>>` at offset 0x10).
- CPU 0 waited in `bkl_enter`.

The table's owner was an urgent task (the greeter's compositor). The exemption had let it
into the kernel during another task's file-system call. It closed a descriptor
(`with_current_fds_mut`, so the table was locked), and the last close released a pool file.
That needed the file server's window, which the other caller held, so it waited outside the
kernel lock **while still holding its table**. When the window came free, a Linux service
got in first, found the table locked and spun under the kernel lock. The compositor could
then never take the kernel lock back.

Two facts break the exemption's premise:

1. **Process locks are not private to the process.** Services lock their clients'
   descriptor tables: `lx::obj::install`, `lx::fileh` installs, vfs-server. The display
   service, which is itself urgent, puts DRM/dmabuf descriptors into the compositor's
   table. So "not my process" does not mean "not my locks".
2. **Any task that waits for a window may be holding locks.** It waits outside the kernel
   lock. When the window comes free, whoever enters the kernel first can contend for those
   locks. Today the exclusion makes that a narrow race (see below). The exemption turned it
   into the normal case, because urgent tasks now ran into windows that were held.

The same race exists today without step 2. Task W holds a lock (descriptor table, `Mm`)
and waits for a window held by task H. H lets go, and before W takes the kernel lock again,
a third task that waited at its kernel entry gets in and plain-locks W's lock. Both waiters
spin for the same event, so the window is short, but it is there.

### What a real fix needs

Any one of these is larger than this group's scope:

- **Locks that wait without the kernel lock.** For the locks a blocked caller may hold
  (`Mm`, `FdTable`, `OpenFile`, a file's page list), contenders would give up the kernel
  lock and yield instead of spinning. The window waiters would then also stop being a
  hazard. With that in place, the exclusion could shrink to the window itself.
- **No locks held while waiting for the disk.** The page fault path would read the file
  page without holding the `Mm` (as Linux drops `mmap_lock` and retries the fault after
  the I/O), and the close and release paths would drop the descriptor table before calling
  the server. The rest of the audit table would need the same treatment.
- **Window waiters counted as holders.** Other tasks would stay out until the waiter has
  had its turn. This closes the race above, but on its own it does not let the urgent tasks
  through.

### Kept from step 2

`mm::inode_object` now calls `open_ref` outside the global `INODE_OBJECTS` lock, and
re-checks the table afterwards. This removes cycle (1) of section 2, a deadlock that can
happen today. Everything else was reverted.

## 5. Measurements

KVM, 2 CPUs (the chroot's QEMU gatekeeper caps `-smp` at 2, as it did for 17-D's
measurements), 1920x1080, overlay of the main pool, 17-D's tools (`tools/ptrlat`,
`tests/linux/ptrrec.c`). "base" = w17-b + 17-D's diagnostics; "step 1" = step 1 + the
`inode_object` fix (048153e9). Pointer report -> cursor on screen, ms, p50 / p90 / p99 / max
(ranges over the runs); "freezes" = gaps of more than 100 ms between cursor position changes
(ptrlat's "cursor freezes ... over 100 ms").

| phase | base (3 runs) | step 1 (2 runs) |
|---|---|---|
| idle 30 s | 2.3-2.5 / 8-9 / 16-18 / 52-134; 0-1 freezes | 2.0-2.2 / 7.7-8.3 / 14-16 / 32-41; 0 |
| Firefox first start 60 s | 8.2-8.4 / 78-90 / 361-457 / 953-1019; 73-92 freezes | 6.5-6.7 / 62-66 / 364-373 / 955-965; 52-59 |
| page loads 40 s | 1.8-2.4 / 16 / 25-28 / 68-69; 0 | 1.8-2.2 / 16-18 / 27-53 / 81-83; 0 |
| scrolling 30 s | 2.1-2.5 / 18-19 / 52 / 60-62; 0 | 2.0-2.2 / 18 / 53 / 58-70; 0 |
| Firefox warm restart 60 s | 2.3-3.6 / 17-26 / 140-294 / 269-566; 10-13 | 2.8-2.9 / 18-19 / 174-206 / 453-492; 9 |

After review 1 (cooldown, expiry, entries only; 3 runs), Firefox first start: 6.2-7.5 /
60-86 / 289-425 / 753-950, 48 / 51 / 73 freezes (one run at the base level); the other
phases as before.

Step 1 helps the Firefox start somewhat (about 30 % fewer freezes over 100 ms, p90 down by a
fifth) but not the longest stalls: the window passes from one waiting caller to the next
without a gap, so the grace rarely starts (section 3), and those waiters cannot be held back
safely (section 4). Disk throughput in the console (1 GiB write + sync / read back / cold read
of libLLVM, MiB/s): base 37 / 42 / 32, step 1 40 / 44 / 42 (within noise).

KDE start (password Enter to a settled desktop, `tools/lxbench/kde.sh`; the first run of
each is after the other ISO, colder host cache): base 70.1 s / 42.3 s, step 1 58.2 s / 41.5 s.

## 6. Wave 18 (18-D): the lock rework, and who runs during disk calls

### What changed

- **Locks that wait without the kernel lock** (`sync::YieldLock`). The address space
  (`Mm`), descriptor table (`FdTable`), open file description (`OpenFile`) and a mapped
  file's page list (`InodeObject.pages`) use it. A waiter spins briefly (4096 tries), then
  gives up the BKL and yields (after 256 yields, sleeps 100 us at a time) until the lock is
  free. `fault_lock` waits for another thread's `Mm` the same way (it still panics on the
  task's own). Counters: `linux prof waits show` prints them.
- **No `Mm` held across file reads in faults.** `Mm::page_to_read` names the file page a
  fault needs; `vm::read_ahead_unlocked` reads it without the lock (into the file's cache),
  then the fault runs under the lock as before. Up to 3 tries, like Linux dropping
  `mmap_lock` and retrying. `prefault` does the same.
- **No descriptor table held across the last close's server call.** `OpenFile::drop` (Linux
  tasks) queues the release (`fs::fd::Released`: close events, `notify_close_write`, the
  file server's release) and the system call does it on its way out
  (`arch::syscall::release_closed_files`), with no lock held, like Linux's deferred
  `fput`. A block device's cache flush at its last close is queued the same way
  (`fs::fd::after_close`) and goes as a queued call (18-B's `blockdev::queued_io`).
- **Cycle 2 removed.** Truncation no longer unmaps the pages past the new end while it holds
  the file server's window: `cache_truncated` queues the unmap for the end of the system
  call (`mm::run_pending_zaps`).
- **Window waiters count as holders.** A task spinning for a service window that is not the
  file server's or a disk's (`ipc::service::SPIN_WAITERS`) holds back kernel entries the way
  a holder does, so nobody takes its locks from under it.
- **Who runs during file-system and disk calls** (`Scheduler::io_exempt`). While every call
  in progress is to the file server or a disk driver (`Handoff.io`), every window another
  task holds is theirs, and no low-memory release runs: the urgent tasks (input, display,
  real-time Linux threads such as KWin's main thread) and Hydra's services may run in
  kernel mode. Other Linux tasks still wait. `IO_EXEMPT_ON` turns it off;
  `IO_EXEMPT_ALL` lets every Linux task through (worse, see below); `IO_EXEMPT_SERVICES`
  off leaves only the urgent tasks.
- **Stray wakeups of hand-off callers.** A caller woken while its call is still on the
  scheduler's stack (an old wait-queue registration) blocks again. Before, it went on and
  left the call on the stack until its two-minute deadline, holding everyone back; the
  first suite run with deferred releases hung that way in `machello`
  (`[service] call to 0x20 ... no reply`, then `[handoff] expired`). Such wakeups are
  logged (`[handoff] stray wakeup`), and a hand-off that has lasted 30 s dumps the tasks.

### Review 1 corrections

- **Where deferred work runs** (H1, M1, M3, L3). Work deferred to a system call's end runs
  only in a task that takes no part in a driver call (`arch::syscall::run_deferred`):
  `unmap_past` locks every address space, and the caller of a driver call may hold one.
  The queued truncation unmappings also run in services: a truncation vfs-server reports
  (`LX_FH_CHANGED`) is unmapped at the end of that system call, before its reply lets the
  client go on (the suite's `vfschange` saw stale pages when only Linux tasks did it). A
  truncating task does not return before its own unmapping is done, by itself or by the
  task that took the queue (`mm::ZAPS_OWED`, `ZAP_RUN`). File releases do not run in
  services; an urgent task releases only its own files. After `close_retired` the releases
  of exited processes run at once.
- **No address space or descriptor table locked under the scheduler's lock** (H2). A clone
  makes the child's table and address space before taking it (`scheduler::clone_prepare`);
  the `CLONE_PARENT_SETTID` / `CLONE_CHILD_SETTID` writes into the creator's address space
  come after it (`finish_clone`), the child blocked until then. The other uses under the
  scheduler's lock touch a new, unshared address space (`spawn_user` and a fork's child) or
  run outside it (`close_retired`, `with_current_fds`).
- **Plain spin locks held around a `YieldLock`** (M2). A scan of the callers of
  `prefault_current`, `copy_in`/`copy_out`, `fds.lock()` and `mm.lock()` inside other
  guards found four: `io_uring` (`st` around `copy_in`), `userfaultfd` (`st` around
  `copy_out`) and `ipc::screen` (`INNER` around the display service's own `Mm`, twice). The
  first two can wait for the disk with `st` held when the user buffer is a file page not in
  memory; this was already so before (the fault waited the same way). A general counter is
  not possible without wrapping `spin::Mutex`.
- Review 2: a prepared clone's id writes are kept per creating thread
  (`Scheduler::settid_jobs`), so clones on other CPUs between `spawn_clone_prepared` and
  `finish_clone` neither take nor replace them (H-A); what a failed clone prepared is dropped
  after the scheduler's lock (L-C). A truncation a server makes while serving a driver call
  is owed by that call's caller (`Scheduler::handoff_caller_served_by`, M-B); entries of
  ended tasks go (`mm::forget_owed` when the task is reaped, M-A); only a task that owes an
  unmapping or finds the queue full runs it, and an urgent task only for its own (M-C).
- Faults stop retrying a page that cannot be read (past the file's end, L1).
- Runtime switch: `linux prof ioexempt on|off|all|urgent` (no argument shows it).

### What the measurements showed

KWin's main thread is High (its `CAP_SYS_NICE` file capability works; `ps` shows `TS`
because Hydra's `/proc` does not report the policy). The variants, Firefox first start
(phase 1 of `scratch/d/diag.sh`, one run each, cursor freezes over 100 ms / report to cursor
p90):

| variant | freezes > 100 ms | p90 ms |
|---|---|---|
| base (204e581c) | 73-75 | 72-76 |
| every Linux task runs during disk calls | 105-114 | 131-167 |
| only the urgent tasks | 71-73 | 62-69 |
| the urgent tasks and Hydra's services (kept) | 3 | 9.9 |

Letting every Linux task through made the cursor worse: Firefox's threads then compete with
the compositor for the CPUs and the kernel lock. Letting only KWin through changed nothing:
its calls (sockets, epoll, the display device) are served by Hydra's Linux services, which
the exclusion still held back. With the services running, the freezes are gone.

### Final numbers (after review 1)

KVM, 2 vCPUs, 1920x1080, `scratch/d/meas.sh`, base (204e581c) and new (97941292) interleaved,
3 runs each:

| phase | base | new |
|---|---|---|
| Firefox first start: freezes > 100 ms | 81 / 57 / 59 | 2 / 3 / 2 |
| report to cursor p90 / p99 ms | 91-65-67 / 237-169-208 | 10.4-9.5-8.9 / 28-33-24 |
| longest freeze ms | 450 / 273 / 390 | 130 / 215 / 178 |
| Firefox warm restart: freezes > 100 ms (longest) | 39 / 3 / 5 (691 / 283 / 206) | 2 / 2 / 1 (458 / 281 / 217) |
| KDE start, password to settled desktop (s) | 30.9 / 32.3 / 33.1 | 33.8 / 34.5 / 30.9 |

The target (no freeze over 100 ms while Firefox starts) is nearly met: 2-3 remain, the
longest about 0.2 s. KDE's start time is unchanged within the noise.

After review 2 (7a34bf0e), one pair on the same ISO with the runtime switch
(`linux prof ioexempt off` = the exclusion as before, `on` = the default), Firefox first
start: off 72 freezes over 100 ms (p90 76 ms, p99 205 ms, longest 376 ms), on 0 (p90 9.9 ms,
p99 23 ms, longest 97 ms). KDE start: 29.4 / 30.2 / 29.5 s.

