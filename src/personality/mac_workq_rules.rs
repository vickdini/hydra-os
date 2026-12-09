//! # Workqueue rules (wave15 GO): the pure part of [`super::mac_workq`]
//!
//! Requests and workers of one process ([`Pool`]), the upcall flags of a request, and a
//! worker's stack layout: no kernel calls, so the host tests (`tests/host-w15-o`) run it.

use alloc::collections::{BTreeMap, VecDeque};

use super::mac_layouts as ml;

/// Workers of one process at most.
pub const WQ_THREADS_MAX: u32 = 64;
/// Workers made for plain (not overcommit) requests at most: XNU's constrained pool.
pub const WQ_CONSTRAINED: u32 = 16;
/// Requests kept waiting at most (more are counted as one more of the same).
pub const PENDING_MAX: usize = 1024;
/// A worker parked this long ends.
pub const IDLE_NS: u64 = 5_000_000_000;

/// `PTH_DEFAULT_STACKSIZE`.
pub const STACK: u64 = 512 * 1024;
/// A page.
pub const PAGE: u64 = 4096;

// workq_kernreturn operations
/// `WQOPS_THREAD_RETURN`: park the worker.
pub const WQOPS_THREAD_RETURN: u64 = 0x004;
/// `WQOPS_QUEUE_NEWSPISUPP`.
pub const WQOPS_QUEUE_NEWSPISUPP: u64 = 0x010;
/// `WQOPS_QUEUE_REQTHREADS`: thread requests.
pub const WQOPS_QUEUE_REQTHREADS: u64 = 0x020;
/// `WQOPS_QUEUE_REQTHREADS2`.
pub const WQOPS_QUEUE_REQTHREADS2: u64 = 0x030;
/// `WQOPS_THREAD_KEVENT_RETURN`.
pub const WQOPS_THREAD_KEVENT_RETURN: u64 = 0x040;
/// `WQOPS_SET_EVENT_MANAGER_PRIORITY`.
pub const WQOPS_SET_EVENT_MANAGER_PRIORITY: u64 = 0x080;
/// `WQOPS_THREAD_WORKLOOP_RETURN`.
pub const WQOPS_THREAD_WORKLOOP_RETURN: u64 = 0x100;
/// `WQOPS_SHOULD_NARROW`.
pub const WQOPS_SHOULD_NARROW: u64 = 0x200;
/// `WQOPS_SETUP_DISPATCH`.
pub const WQOPS_SETUP_DISPATCH: u64 = 0x400;

// upcall flags (r8)
/// `WQ_FLAG_THREAD_PRIO_QOS`: the low bits are a `thread_qos_t`.
pub const FLAG_PRIO_QOS: u32 = 0x0000_4000;
/// `WQ_FLAG_THREAD_OVERCOMMIT`.
pub const FLAG_OVERCOMMIT: u32 = 0x0001_0000;
/// `WQ_FLAG_THREAD_REUSE`: a worker starting over (its `pthread_s` is set up).
pub const FLAG_REUSE: u32 = 0x0002_0000;
/// `WQ_FLAG_THREAD_NEWSPI`.
pub const FLAG_NEWSPI: u32 = 0x0004_0000;
/// `WQ_FLAG_THREAD_TSD_BASE_SET`: the kernel set `%gs`.
pub const FLAG_TSD_BASE_SET: u32 = 0x0020_0000;
/// `WORKQ_EXIT_THREAD_NKEVENT` (`r9`): the worker ends.
pub const EXIT_NKEVENT: u64 = u64::MAX;

/// `pthread_priority_t`'s overcommit flag.
pub const PP_OVERCOMMIT: u64 = 0x8000_0000;
/// `pthread_priority_t`'s QoS class bits (`1 << (qos - 1)` at bit 8).
pub const PP_QOS_MASK: u64 = 0x003F_FF00;
/// `THREAD_QOS_LEGACY` (`QOS_CLASS_DEFAULT`'s bucket): for a priority without a class.
pub const QOS_LEGACY: u32 = 4;

/// The upcall flags for a request of priority `pp`: its QoS bucket (a hint) and overcommit.
pub fn upcall_flags(pp: u64) -> u32 {
    let bits = (pp & PP_QOS_MASK) >> 8;
    let qos = if bits == 0 { QOS_LEGACY } else { (bits.trailing_zeros() + 1).min(6) };
    let over = if pp & PP_OVERCOMMIT != 0 { FLAG_OVERCOMMIT } else { 0 };
    FLAG_NEWSPI | FLAG_PRIO_QOS | qos | over
}

/// Where a worker's pieces are in its mapping at `base` (XNU's `workq_thread_get_addrs` on
/// x86-64: no `PTHREAD_T_OFFSET`): `(self, stack_bottom, stack_top)`.
pub fn worker_addrs(base: u64) -> (u64, u64, u64) {
    let me = base + PAGE + STACK;
    (me, base + PAGE, me & !15)
}

/// A worker's mapping size for `pthsize` bytes of `pthread_s` (`workq_thread_allocsize`).
pub fn worker_alloc(pthsize: u32) -> u64 {
    PAGE + STACK + (pthsize as u64 + PAGE - 1) / PAGE * PAGE
}

/// The registers a worker starts with (fresh or starting over).
pub fn worker_start(reg: &ml::Registration, base: u64, flags: u32, nkevents: u64) -> ml::ThreadStart {
    let (me, bottom, top) = worker_addrs(base);
    let gs = if reg.tsd_offset != 0 { me + reg.tsd_offset as u64 } else { 0 };
    let flags = if gs != 0 { flags | FLAG_TSD_BASE_SET } else { flags };
    ml::ThreadStart { rip: reg.wqthread, rsp: top, rdi: me, rdx: bottom, rcx: 0, r8: flags as u64, r9: nkevents, gs, port_slot: 0 }
}

/// The requests and workers of one process: the pure part, kept apart for the host tests.
#[derive(Debug, Default)]
pub struct Pool {
    /// Waiting requests (their upcall flags).
    pub pending: VecDeque<u32>,
    /// Workers (made, not ended).
    pub threads: u32,
    /// Of them, parked.
    pub idle: u32,
    /// Workers' thread ids and their stack mappings.
    pub workers: BTreeMap<u64, u64>,
}

impl Pool {
    /// Adds `n` requests with flags `flags`: how many workers to make now.
    pub fn request(&mut self, n: u32, flags: u32) -> u32 {
        for _ in 0..n {
            if self.pending.len() >= PENDING_MAX {
                break;
            }
            self.pending.push_back(flags);
        }
        let want = (self.pending.len() as u32).saturating_sub(self.idle);
        let cap = if flags & FLAG_OVERCOMMIT != 0 { WQ_THREADS_MAX } else { WQ_CONSTRAINED };
        let room = cap.saturating_sub(self.threads).min(WQ_THREADS_MAX.saturating_sub(self.threads));
        let make = want.min(room);
        self.threads += make;
        make
    }

    /// The request a worker takes: the highest QoS bucket first, overcommit before
    /// constrained in a bucket, the oldest of those.
    pub fn take(&mut self) -> Option<u32> {
        let key = |f: u32| ((f & 0xFFF), f & FLAG_OVERCOMMIT != 0);
        let best = self.pending.iter().enumerate().max_by(|a, b| key(*a.1).cmp(&key(*b.1)).then(b.0.cmp(&a.0)))?.0;
        self.pending.remove(best)
    }

    /// A worker that was to be made could not be.
    pub fn unmade(&mut self) {
        self.threads = self.threads.saturating_sub(1);
    }

    /// Worker `tid` ends.
    pub fn gone(&mut self, tid: u64) {
        if self.workers.remove(&tid).is_some() {
            self.threads = self.threads.saturating_sub(1);
        }
    }
}
