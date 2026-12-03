//! # Per-process I/O counters for `/proc/<pid>/io` (wave 13, Group 13-C)
//!
//! Linux's `/proc/<pid>/io` has `rchar`/`wchar` (bytes moved by the read and write family of
//! calls, whatever the descriptor), `syscr`/`syscw` (those calls, failed ones included),
//! `read_bytes`/`write_bytes` (what the call caused at the storage layer) and
//! `cancelled_write_bytes`. System Monitor's Read/Write columns are the rates of
//! `read_bytes`/`write_bytes`.
//!
//! On Hydra the file data lives in the pool (zfs-server), with no page cache of the kernel's
//! own to attribute storage reads to, so `read_bytes`/`write_bytes` count the bytes read
//! from and written to files in a file system (the kernel's `Vnode` descriptors: regular
//! files of the pool, tmpfs, FUSE), not pipes, sockets, terminals or devices.
//! `cancelled_write_bytes` stays 0.
//!
//! The counters are per thread (by thread id, in 16 locked tables so that threads on
//! different CPUs rarely meet); a thread that exits adds its counts to its process's entry
//! (the leader's id), and a process that ends adds its total to its parent's (Linux adds a
//! reaped child's I/O to the parent's). Reading a process sums its entry and its live
//! threads'. Only Linux callers are counted (FreeBSD programs' calls take another path).

use alloc::collections::BTreeMap;

/// One thread's (or one process's accumulated) counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Acct {
    /// Bytes the read family returned.
    pub rchar: u64,
    /// Bytes the write family took.
    pub wchar: u64,
    /// Read-family calls.
    pub syscr: u64,
    /// Write-family calls.
    pub syscw: u64,
    /// Bytes read from files in a file system.
    pub read_bytes: u64,
    /// Bytes written to files in a file system.
    pub write_bytes: u64,
}

impl Acct {
    /// `self` plus `o`.
    pub fn add(&mut self, o: &Acct) {
        self.rchar += o.rchar;
        self.wchar += o.wchar;
        self.syscr += o.syscr;
        self.syscw += o.syscw;
        self.read_bytes += o.read_bytes;
        self.write_bytes += o.write_bytes;
    }

    /// The text of `/proc/<pid>/io`.
    pub fn text(&self) -> alloc::string::String {
        alloc::format!(
            "rchar: {}\nwchar: {}\nsyscr: {}\nsyscw: {}\nread_bytes: {}\nwrite_bytes: {}\ncancelled_write_bytes: 0\n",
            self.rchar,
            self.wchar,
            self.syscr,
            self.syscw,
            self.read_bytes,
            self.write_bytes
        )
    }

    /// The words lx-proc gets (`LX_PX_IO`): rchar, wchar, syscr, syscw, read_bytes,
    /// write_bytes, cancelled_write_bytes.
    pub fn words(&self) -> [u64; 7] {
        [self.rchar, self.wchar, self.syscr, self.syscw, self.read_bytes, self.write_bytes, 0]
    }
}

/// Which side of the counters Linux call `nr` is: `Some(true)` the read family (`read`,
/// `pread64`, `readv`, `preadv`, `preadv2`), `Some(false)` the write family (`write`,
/// `pwrite64`, `writev`, `pwritev`, `pwritev2`), `None` neither. (`sendfile` and
/// `copy_file_range` count as both: see [`account`].)
pub fn family(nr: u64) -> Option<bool> {
    match nr {
        0 | 17 | 19 | 295 | 327 => Some(true),
        1 | 18 | 20 | 296 | 328 => Some(false),
        _ => None,
    }
}

/// Adds Linux call `nr`'s result `r` to `a`: the call counts (failed or not), positive
/// results count as bytes.
pub fn account(a: &mut Acct, nr: u64, r: i64) {
    let n = if r > 0 { r as u64 } else { 0 };
    match family(nr) {
        Some(true) => {
            a.syscr += 1;
            a.rchar += n;
        }
        Some(false) => {
            a.syscw += 1;
            a.wchar += n;
        }
        // sendfile, copy_file_range: a read and a write
        None if nr == 40 || nr == 326 => {
            a.syscr += 1;
            a.syscw += 1;
            a.rchar += n;
            a.wchar += n;
        }
        None => {}
    }
}

/// Whether call `nr` is one [`account`] counts (the dispatcher's quick test).
#[inline]
pub fn counted(nr: u64) -> bool {
    matches!(nr, 0 | 1 | 17..=20 | 40 | 295 | 296 | 326..=328)
}

/// Shards of the per-thread tables.
const SHARDS: usize = 16;

/// The counters by thread id, in [`SHARDS`] tables (a thread's shard: its id modulo).
pub struct Table {
    shards: [spin::Mutex<BTreeMap<u64, Acct>>; SHARDS],
}

impl Table {
    /// An empty table.
    pub const fn new() -> Self {
        Table { shards: [const { spin::Mutex::new(BTreeMap::new()) }; SHARDS] }
    }

    fn shard(&self, tid: u64) -> &spin::Mutex<BTreeMap<u64, Acct>> {
        &self.shards[(tid as usize) % SHARDS]
    }

    /// Changes thread `tid`'s counters with `f`.
    pub fn with(&self, tid: u64, f: impl FnOnce(&mut Acct)) {
        f(self.shard(tid).lock().entry(tid).or_default());
    }

    /// Thread `tid`'s counters (zero when it has none).
    pub fn get(&self, tid: u64) -> Acct {
        self.shard(tid).lock().get(&tid).copied().unwrap_or_default()
    }

    /// Takes thread `tid`'s counters out of the table.
    pub fn take(&self, tid: u64) -> Option<Acct> {
        self.shard(tid).lock().remove(&tid)
    }

    /// Thread `tid` of process `tgid` exited: its counts go to the process's entry (the
    /// leader's id; nothing to move for the leader itself).
    pub fn thread_exited(&self, tgid: u64, tid: u64) {
        if tid == tgid {
            return;
        }
        if let Some(a) = self.take(tid) {
            self.with(tgid, |p| p.add(&a));
        }
    }

    /// Process `pid` ended (its live threads `tids` folded in first): its total goes to
    /// parent `ppid` (0: nobody), its entry goes.
    pub fn process_ended(&self, pid: u64, tids: &[u64], ppid: u64) {
        let mut total = self.take(pid).unwrap_or_default();
        for &t in tids {
            if t != pid {
                if let Some(a) = self.take(t) {
                    total.add(&a);
                }
            }
        }
        if ppid != 0 && ppid != pid && total != Acct::default() {
            self.with(ppid, |p| p.add(&total));
        }
    }

    /// Process `pid`'s total: its entry and its live threads' (`tids`).
    pub fn total(&self, pid: u64, tids: &[u64]) -> Acct {
        let mut a = self.get(pid);
        for &t in tids {
            if t != pid {
                a.add(&self.get(t));
            }
        }
        a
    }

    /// Entries in all tables (tests and statistics).
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().len()).sum()
    }
}

/// The kernel's table.
#[cfg(target_os = "uefi")]
pub static TABLE: Table = Table::new();

/// Linux call `nr` of the running thread ended with `r` (the dispatcher, after every call).
#[cfg(target_os = "uefi")]
#[inline]
pub fn syscall_done(nr: u64, r: i64) {
    if !counted(nr) {
        return;
    }
    let tid = crate::task::CURRENT_TID.load(core::sync::atomic::Ordering::Relaxed);
    if tid != 0 {
        TABLE.with(tid, |a| account(a, nr, r));
    }
}

/// The running thread moved `n` bytes through a file in a file system (`read`: from it).
#[cfg(target_os = "uefi")]
pub fn file_bytes(read: bool, n: usize) {
    let tid = crate::task::CURRENT_TID.load(core::sync::atomic::Ordering::Relaxed);
    if tid != 0 && n != 0 {
        TABLE.with(tid, |a| if read { a.read_bytes += n as u64 } else { a.write_bytes += n as u64 });
    }
}

/// Host builds: nothing is counted.
#[cfg(not(target_os = "uefi"))]
#[inline]
pub fn syscall_done(_nr: u64, _r: i64) {}
