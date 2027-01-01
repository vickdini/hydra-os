//! Namespaces for the Linux personality (first for the Chromium and Firefox sandboxes; now
//! also containers, `unshare`/`nsenter`, per-app VPNs).
//!
//! - **User namespaces**: `clone`/`unshare` with `CLONE_NEWUSER` give the process a new
//!   namespace with every capability *inside* it ([`crate::task::tcb::Caps::in_userns`]):
//!   those capabilities pass only namespace-scoped checks (`chroot`, creating further
//!   namespaces, writing its own ID maps), never the system-wide ones. `/proc/<pid>/uid_map`,
//!   `gid_map` and `setgroups` work as on Linux for an unprivileged writer: one line
//!   mapping the creator's own ID, written once (`gid_map` only after `setgroups` is
//!   `deny`). `getuid` and friends report IDs as the namespace sees them (unmapped: 65534).
//!   An `execve` inside one keeps the root rules for the ID that maps to 0 there
//!   ([`exec_user_ns`], w29-a); a namespace's capabilities count only over the namespaces
//!   its user namespace (or one below it) owns ([`caps_over`], `NS_OWNER`).
//! - **Network namespaces** (wave13 GFX): each has a TCP/IP stack of its own in net-server
//!   (its loopback, sockets, ports, the `veth`/`epair` links it is given): a new one reaches
//!   nothing else until a link joins it to another (`docs/personality-design.md` 4.13).
//! - **PID namespaces**: the first process in a new one (its init) is PID 1 there, and
//!   every later task in it (process or thread) gets the next number of that namespace,
//!   and of each namespace above it (wave16 GS; wave17 G17-A: the process view,
//!   `lx::procview`): `getpid`, `gettid`, `clone`'s result and tid words,
//!   `wait4`/`waitid`, `kill`/`tgkill`, `si_pid`, process groups and `/proc` all use them. A process outside the namespace is 0 there (the
//!   init's parent) and is not in its `/proc`; the namespace dies with its init (every
//!   other member gets `SIGKILL`).
//! - **Mount namespaces**: vfs-server keeps a mount table per namespace ([`note_mntns`],
//!   [`live_mntns`]). **UTS**: a host and domain name per namespace (`extra.rs`). **IPC**:
//!   the namespace goes with each call to the IPC service ([`ipc_ns`]). **cgroup**: the
//!   namespace's root is its maker's group (`cgroup.rs` `ns_made`).
//! - `setns` ([`sys_setns`]) joins a namespace file or a pidfd's namespaces; the files are
//!   `/proc/<pid>/ns/*` ([`ns_link`]).
//!
//! Namespace state is per process ([`super::proc::Process::ns`]); a thread may hold its own
//! network namespace or file-system state (`THREAD_NET`, `THREAD_FS`).

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Mutex;

use crate::lx::proc::{self as mech, NsChange, NsKind};

/// New mount namespace.
pub const CLONE_NEWNS: u64 = 0x0002_0000;
/// New cgroup namespace.
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
/// New UTS (host name) namespace.
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
/// New IPC namespace.
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
/// New user namespace.
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
/// New PID namespace.
pub const CLONE_NEWPID: u64 = 0x2000_0000;
/// New network namespace.
pub const CLONE_NEWNET: u64 = 0x4000_0000;
/// Every namespace flag `clone` accepts.
pub const CLONE_NEW_ALL: u64 = CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_VM: u64 = 0x100;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_SYSVSEM: u64 = 0x0004_0000;

const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const EBADF: i64 = -9;
const ESRCH: i64 = -3;
const EUSERS: i64 = -87;

/// `CAP_SYS_ADMIN`, needed (in the caller's user namespace) for every other namespace type.
const CAP_SYS_ADMIN: u64 = 1 << 21;
/// User ID reported for a system ID with no mapping in the caller's namespace.
const OVERFLOW_ID: u32 = 65534;
/// Default `max_user_namespaces`.
const MAX_USER_NAMESPACES: u64 = 63621;
/// Limit of user namespaces reached.
const ENOSPC: i64 = -28;
/// Deepest nesting of user namespaces Linux allows.
const MAX_USER_DEPTH: u32 = 32;

/// Namespace inode numbers of the initial namespaces, as a Linux system shows them.
const INIT_IDS: [(&str, u64); 8] = [
    ("cgroup", 4026531835),
    ("ipc", 4026531839),
    ("mnt", 4026531841),
    ("net", 4026531840),
    ("pid", 4026531836),
    ("pid_for_children", 4026531836),
    ("user", 4026531837),
    ("uts", 4026531838),
];

/// The init processes of each PID namespace that has one, outermost first (namespace id ->
/// system PIDs; the last is the namespace's own init).
static PID_NS_INIT: Mutex<alloc::collections::BTreeMap<u64, alloc::vec::Vec<u64>>> = Mutex::new(alloc::collections::BTreeMap::new());

/// Next namespace inode number handed out.
static NEXT_ID: AtomicU64 = AtomicU64::new(4026532200);

pub(crate) fn new_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// One line of an ID map: `count` IDs from `inner` (in the namespace) map to `outer` (in
/// its parent).
#[derive(Clone, Copy)]
pub struct IdMap {
    inner: u32,
    outer: u32,
    count: u32,
}

/// A user namespace.
pub struct UserNs {
    /// Namespace inode number (`/proc/<pid>/ns/user`).
    pub(crate) id: u64,
    /// Effective user ID of the process that created it (in the system).
    owner_uid: u32,
    /// Effective group ID of the process that created it (in the system).
    owner_gid: u32,
    /// Nesting depth (1 for a child of the initial namespace).
    depth: u32,
    uid_map: Mutex<Option<IdMap>>,
    gid_map: Mutex<Option<IdMap>>,
    /// `setgroups` was set to `deny`.
    setgroups_deny: AtomicBool,
    /// `/proc/sys/user/max_user_namespaces` here: how many user namespaces may exist below.
    max_children: AtomicU64,
    /// User namespaces created below (at any depth).
    children: AtomicU64,
    parent: Option<Arc<UserNs>>,
}

impl Drop for UserNs {
    /// A namespace that is gone no longer counts against the limits above it (Linux's
    /// `dec_user_namespaces` when a namespace is freed).
    fn drop(&mut self) {
        let mut up = self.parent.clone();
        while let Some(a) = up {
            a.children.fetch_sub(1, Ordering::Relaxed);
            up = a.parent.clone();
        }
    }
}

/// A process's namespaces. `None`/0 means the initial namespace.
#[derive(Clone, Default)]
pub struct Ns {
    /// User namespace.
    pub user: Option<Arc<UserNs>>,
    /// PID namespace.
    pub pid: u64,
    /// System-wide PIDs of the init process of each PID namespace the process is in,
    /// outermost first (empty: the initial namespace only).
    pub pid_inits: alloc::vec::Vec<u64>,
    /// The PID namespace children are created in, after `unshare(CLONE_NEWPID)`.
    pub pid_for_children: Option<u64>,
    /// Network namespace.
    pub net: u64,
    /// Mount namespace.
    pub mnt: u64,
    /// IPC namespace.
    pub ipc: u64,
    /// UTS namespace.
    pub uts: u64,
    /// Cgroup namespace.
    pub cgroup: u64,
    // wave13 GFX begin: not a namespace, but inherited the same way (every child, kept by
    // execve, never left): the FreeBSD jail the process is in
    /// The jail (`crate::personality::fbsd_jail`; 0: none, the host).
    pub jail: u32,
    // wave13 GFX end
}

impl Ns {
    /// The namespaces a forked child starts in.
    ///
    /// # Arguments
    /// * `child` - The child's system-wide PID (the init of a PID namespace the parent
    ///   unshared, if it is the first child created in it).
    pub fn for_child(&self, child: u64) -> Ns {
        let mut ns = self.clone();
        if let Some(id) = self.pid_for_children {
            ns.pid = id;
            // The first child is the namespace's init; later ones join it (also after setns)
            let chain = PID_NS_INIT
                .lock()
                .entry(id)
                .or_insert_with(|| {
                    let mut c = self.pid_inits.clone();
                    c.push(child);
                    c
                })
                .clone();
            ns.pid_inits = chain;
        }
        ns.pid_for_children = None;
        ns
    }

    /// Inode number of namespace `kind` (`user`, `pid`, ...), for `/proc/<pid>/ns/<kind>`.
    fn id_of(&self, kind: &str) -> Option<u64> {
        let own = match kind {
            "user" => self.user.as_ref().map_or(0, |u| u.id),
            "pid" => self.pid,
            "pid_for_children" => self.pid_for_children.unwrap_or(self.pid),
            "net" => self.net,
            "mnt" => self.mnt,
            "ipc" => self.ipc,
            "uts" => self.uts,
            "cgroup" => self.cgroup,
            _ => return None,
        };
        let init = INIT_IDS.iter().find(|(k, _)| *k == kind)?.1;
        Some(if own == 0 { init } else { own })
    }
}

/// Namespaces of process `pid`.
///
/// w26-k: also of a thread (a thread id names the thread's process, with the thread's own
/// network namespace: `/proc/<pid>/task/<tid>/ns/net`), and of a pinned namespace set
/// ([`PIN_BASE`] and above: a bind mount of a namespace file keeps it).
pub(super) fn ns_of(pid: u64) -> Option<Ns> {
    // w26-k: an opened network namespace file: that namespace (the caller's others)
    if pid >= NETREF_BASE {
        let net = pid - NETREF_BASE;
        if !net_alive(net) {
            return None;
        }
        let mut ns = current_ns();
        ns.net = net;
        return Some(ns);
    }
    if pid >= PIN_BASE {
        return PINS.lock().get(&(pid - PIN_BASE)).map(|p| p.ns.clone());
    }
    let procs = super::proc::PROCS.lock();
    let (mut ns, is_process) = match procs.get(&pid) {
        Some(p) => (p.ns.clone(), true),
        None => (procs.values().find(|p| !p.zombie && p.has_thread(pid))?.ns.clone(), false),
    };
    drop(procs);
    if let Some(n) = thread_net_of(pid) {
        ns.net = n;
    }
    // (review 1: and its own mount namespace, `thread_mnt`; review 2: only for a thread named
    // as one: a process's number shows the process's, whatever its first thread joined)
    if !is_process {
        if let Ok(Some((m, _, _))) = thread_mnt(pid, true) {
            ns.mnt = m;
        }
    }
    Some(ns)
}

/// Namespaces of the calling process.
fn current_ns() -> Ns {
    ns_of(super::proc::current_ids().1).unwrap_or_default()
}

/// Whether the caller holds `CAP_SYS_ADMIN` in its own user namespace.
fn has_ns_admin() -> bool {
    crate::task::with_current_task_mut(|t| t.caps.effective & CAP_SYS_ADMIN != 0).unwrap_or(false)
}

/// Creates a user namespace under `parent` owned by the caller.
fn new_user_ns(parent: Option<Arc<UserNs>>) -> Result<Arc<UserNs>, i64> {
    let depth = parent.as_ref().map_or(0, |p| p.depth) + 1;
    if depth > MAX_USER_DEPTH {
        return Err(EUSERS);
    }
    // Every namespace above has a limit on how many may exist below it
    let mut up = parent.clone();
    while let Some(a) = up {
        if a.children.load(Ordering::Relaxed) >= a.max_children.load(Ordering::Relaxed) {
            return Err(ENOSPC);
        }
        up = a.parent.clone();
    }
    let mut up = parent.clone();
    while let Some(a) = up {
        a.children.fetch_add(1, Ordering::Relaxed);
        up = a.parent.clone();
    }
    let (euid, egid) = crate::task::with_current_task_mut(|t| (t.euid, t.egid)).unwrap_or((0, 0));
    Ok(Arc::new(UserNs {
        id: new_id(),
        owner_uid: euid,
        owner_gid: egid,
        depth,
        uid_map: Mutex::new(None),
        gid_map: Mutex::new(None),
        // Inherited, as on Linux: a denied parent denies its children too
        setgroups_deny: AtomicBool::new(parent.as_ref().is_some_and(|p| p.setgroups_deny.load(Ordering::Relaxed))),
        max_children: AtomicU64::new(parent.as_ref().map_or(MAX_USER_NAMESPACES, |p| p.max_children.load(Ordering::Relaxed))),
        children: AtomicU64::new(0),
        parent,
    }))
}

/// Checks the namespace flags of a `clone` before the child is created.
///
/// # Arguments
/// * `flags` - `clone` flags.
///
/// # Returns
/// `Ok(())`, or the errno `clone` fails with.
pub fn check_clone(flags: u64) -> Result<(), i64> {
    let ns = flags & CLONE_NEW_ALL;
    if ns == 0 {
        return Ok(());
    }
    if flags & CLONE_NEWUSER != 0 && flags & (CLONE_THREAD | CLONE_FS) != 0 {
        return Err(EINVAL);
    }
    if flags & CLONE_NEWPID != 0 && flags & CLONE_THREAD != 0 {
        return Err(EINVAL);
    }
    // Other namespace types need CAP_SYS_ADMIN, which a new user namespace provides
    if ns & !CLONE_NEWUSER != 0 && flags & CLONE_NEWUSER == 0 && !has_ns_admin() {
        return Err(EPERM);
    }
    Ok(())
}

/// Puts a new child process into the namespaces its `clone` flags ask for. The child has
/// already inherited the parent's ([`Ns::for_child`]).
///
/// # Arguments
/// * `child` - Child process (thread group) ID.
/// * `flags` - `clone` flags.
pub fn after_clone(child: u64, flags: u64) {
    if flags & CLONE_NEW_ALL == 0 || flags & CLONE_THREAD != 0 {
        return;
    }
    let parent_user = current_ns().user;
    let user = if flags & CLONE_NEWUSER != 0 {
        match new_user_ns(parent_user) {
            Ok(u) => Some(u),
            Err(_) => return,
        }
    } else {
        None
    };
    let parent = current_ns();
    let parent_mnt = parent.mnt;
    let mut child_mnt = 0;
    // (the child starts with the parent's namespaces: the plan is made from those;
    // wave16 GS: its new PID namespace was made before it could run, by `on_spawn`)
    let mut plan = plan_new(&parent, flags & !CLONE_NEWPID, false);
    note_owners(&plan, user.as_ref().or(parent.user.as_ref())); // w29-a
    if let Some(u) = user.clone() {
        plan.insert(0, NsChange::User(Some(u)));
    }
    let mut child_pid_ns = 0;
    if let Some(p) = super::proc::PROCS.lock().get_mut(&child) {
        mech::ns_apply(&mut p.ns, &plan);
        child_mnt = p.ns.mnt;
        child_pid_ns = p.ns.pid;
        if flags & CLONE_NEWNET != 0 {
            note_net_owner(p.ns.net, p.ns.user.clone()); // wave16 GS
        }
        // wave7 G7-3: posted with the process table held, so it is ordered with every
        // "gone" note (all are posted under this lock)
        if flags & CLONE_NEWNS != 0 {
            note_mntns(child_mnt, parent_mnt);
        }
    }
    // w29-a review 2: its new PID namespace (made by `on_spawn`, outside the plan) belongs to
    // the same user namespace as the rest (`nsenter -t P -U -m -p` of bwrap, rootless
    // containers, Chromium's zygote)
    if flags & CLONE_NEWPID != 0 && child_pid_ns != 0 {
        note_owners(&[NsChange::Id(NsKind::Pid, child_pid_ns)], user.as_ref().or(parent.user.as_ref()));
    }
    if flags & CLONE_NEWNS != 0 {
        // The child's own copy of the mount table
        let fds = crate::task::SCHEDULER.lock().with_process(child, |t| t.fds.clone());
        if let Some(fds) = fds {
            super::mount::copy_ns(parent_mnt, child_mnt, &fds);
        }
    }
    if user.is_some() {
        let id = crate::task::TaskId(child);
        crate::task::SCHEDULER.lock().with_task_mut(id, |t| t.caps.enter_userns());
    }
}

// wave16 GS begin
/// Gives a task `clone` just made its numbers in the PID namespaces it is in (called by
/// `spawn_clone` with the scheduler held, after its process entry exists and before it can
/// run): a new process asked to start a PID namespace becomes its init (1) first.
///
/// # Arguments
/// * `child` - The new task's system-wide id.
/// * `tgid` - Its process (`child` for a new process).
/// * `creator` - The process that called `clone`.
/// * `flags` - `clone` flags.
///
/// # Returns
/// The child as the creator's PID namespace shows it (`CLONE_PARENT_SETTID`, the return
/// value) and as its own shows it (`CLONE_CHILD_SETTID`).
pub fn on_spawn(child: u64, tgid: u64, creator: u64, flags: u64) -> (u64, u64) {
    let mut procs = super::proc::PROCS.lock();
    if flags & CLONE_NEWPID != 0 && flags & CLONE_THREAD == 0 {
        if let Some(p) = procs.get_mut(&child) {
            p.ns.pid = mech::ns_new_id();
            p.ns.pid_inits.push(child);
            PID_NS_INIT.lock().insert(p.ns.pid, p.ns.pid_inits.clone());
        }
    }
    let inits = procs.get(&tgid).map(|p| p.ns.pid_inits.clone()).unwrap_or_default();
    if inits.is_empty() {
        return (child, child);
    }
    crate::lx::procview_kernel::number_task(child, &inits, &procs);
    // (wave17 G17-A: outward for the creator)
    let theirs = crate::lx::procview::ProcView::of(&*procs, creator).outward(&*procs, child);
    drop(procs);
    (theirs, crate::lx::procview_kernel::own_number(child))
}
// wave16 GS end

/// Gives `ns` fresh namespaces of the non-user types in `flags`. With `unshare`, a new
/// PID namespace is for the caller's children only.
///
/// wave9 G7a: as changes for `lx::proc::ns_apply` (fresh ids from `lx::proc::ns_new_id`).
fn plan_new(ns: &Ns, flags: u64, unshare: bool) -> alloc::vec::Vec<NsChange> {
    let mut out = alloc::vec::Vec::new();
    if flags & CLONE_NEWPID != 0 {
        out.push(NsChange::Id(if unshare { NsKind::PidForChildren } else { NsKind::Pid }, mech::ns_new_id()));
    }
    for (flag, kind, old) in [
        (CLONE_NEWNET, NsKind::Net, ns.net),
        (CLONE_NEWNS, NsKind::Mnt, ns.mnt),
        (CLONE_NEWIPC, NsKind::Ipc, ns.ipc),
        (CLONE_NEWUTS, NsKind::Uts, ns.uts),
        (CLONE_NEWCGROUP, NsKind::Cgroup, ns.cgroup),
    ] {
        if flags & flag != 0 {
            let id = mech::ns_new_id();
            if flag == CLONE_NEWUTS {
                // A new UTS namespace starts with the old one's names
                super::extra::uts_copy(old, id);
            }
            if flag == CLONE_NEWCGROUP {
                // w27-c: rooted at the maker's group
                super::cgroup::ns_made(id);
            }
            out.push(NsChange::Id(kind, id));
        }
    }
    out
}

/// `unshare(2)`.
///
/// # Arguments
/// * `flags` - What to unshare (`CLONE_NEW*`, `CLONE_FS`, `CLONE_FILES`, ...).
///
/// # Returns
/// 0 on success, or a negative errno.
pub fn sys_unshare(flags: u64) -> i64 {
    let (tid, pid) = super::proc::current_ids();
    // wave10 G7b-1: lx-proc decided these very flags (it ran the permission check below,
    // then answered with a redirect to the kernel): that check is skipped. The mark is
    // taken first, so no early return leaves it behind.
    let approved = mech::take_approval_mark(tid, 272) == Some(flags);
    const ALLOWED: u64 = CLONE_NEW_ALL | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_VM | CLONE_THREAD | CLONE_SYSVSEM;
    if flags & !ALLOWED != 0 {
        return EINVAL;
    }
    let threads = super::proc::thread_ids_of(pid).len();
    // A new user namespace (and unsharing threads, signal handlers or memory) needs a
    // single-threaded process (wave10 G7b-1: checked here also when approved: a thread
    // may have been made since lx-proc looked)
    if threads > 1 && flags & (CLONE_NEWUSER | CLONE_THREAD | CLONE_SIGHAND | CLONE_VM) != 0 {
        return EINVAL;
    }
    // w26-k: a thread of a process with others leaves the shared root and working directory
    // (recorded: a mount namespace it joins then is its own, see `THREAD_FS`)
    // (review 2: a thread in a mount namespace of its own cannot make a new one alone yet:
    // EINVAL, rather than the whole process moving while the thread stays where it was)
    if flags & CLONE_NEWNS != 0 && threads > 1 && thread_mnt(tid, true).ok().flatten().is_some() {
        return EINVAL;
    }
    // w27-c (review 1, K1): a process that inherited a thread's own state (forked by a
    // chrooted thread) makes its new namespace as a process: from its descriptor table's root,
    // which must be that state's root (else EINVAL: the copy would start outside the chroot)
    let inherited = if flags & CLONE_NEWNS != 0 && threads == 1 { own_fs_of(tid) } else { None };
    if let Some((_, root, _, _, _)) = inherited {
        let fds_root = crate::task::SCHEDULER.lock().with_process(pid, |t| t.fds.clone()).map(|f| f.lock().root_ino);
        if fds_root != Some(root) {
            return EINVAL;
        }
    }
    // w27-c: as Linux, CLONE_NEWNS implies CLONE_FS: in a process with other threads only the
    // caller moves (Moby's `unshare.Go(CLONE_NEWNS, ...)` for `docker cp` moved all of dockerd)
    let flags = if flags & CLONE_NEWNS != 0 && threads > 1 { flags | CLONE_FS } else { flags };
    let ns_flags = flags & CLONE_NEW_ALL;
    // (review 1, K3: the permission check before anything changes: a failed unshare changes
    // nothing)
    if ns_flags != 0 && !approved && ns_flags & !CLONE_NEWUSER != 0 && ns_flags & CLONE_NEWUSER == 0 && !has_ns_admin() {
        return EPERM;
    }
    if flags & CLONE_FS != 0 && threads > 1 {
        let mut t = THREAD_FS.lock();
        t.entry(tid).or_insert(ThreadFs { mnt: 0, root: 0, root_mnt: 0, cwd: 0, cwd_mnt: 0 });
    }
    if ns_flags == 0 {
        return 0;
    }
    if inherited.is_some() {
        let left = {
            let mut t = THREAD_FS.lock();
            let left = t.remove(&tid).map_or(0, |e| e.mnt);
            thread_mnts_recount(&t);
            left
        };
        let _ = left; // (the process is in that namespace: `p.ns.mnt`, set at the fork)
    }
    let user = if ns_flags & CLONE_NEWUSER != 0 {
        match new_user_ns(current_ns().user) {
            Ok(u) => Some(u),
            Err(e) => return e,
        }
    } else {
        None
    };
    let mine = current_ns();
    let old_mnt = mine.mnt;
    let old_net = mine.net; // wave13 GFX
    let mut plan = plan_new(&mine, ns_flags, true);
    note_owners(&plan, user.as_ref().or(mine.user.as_ref())); // w29-a
    if let Some(u) = user.clone() {
        plan.insert(0, NsChange::User(Some(u)));
    }
    // w26-k: a thread of a process with others makes its own network namespace
    let thread_net = if ns_flags & CLONE_NEWNET != 0 { take_thread_net(&mut plan, pid, tid) } else { None };
    // w27-c: a thread with a file system state of its own (unshare(CLONE_FS), in this call or
    // before) makes a mount namespace for itself alone: Moby's chrootarchive (overlay2 layer
    // unpacking: LockOSThread, unshare(CLONE_FS|CLONE_NEWNS), pivot_root into the layer)
    // moved the whole daemon before, which then saw the layer as its root
    let thread_new_mnt = if ns_flags & CLONE_NEWNS != 0 && threads > 1 && THREAD_FS.lock().contains_key(&tid) {
        plan.iter().position(|c| matches!(c, NsChange::Id(NsKind::Mnt, _))).and_then(|i| match plan.remove(i) {
            NsChange::Id(_, id) => Some(id),
            _ => None,
        })
    } else {
        None
    };
    let new_mnt = mech::ns_set(pid, &plan).map_or(0, |ids| ids.mnt);
    if let Some(id) = thread_new_mnt {
        let fds = crate::task::SCHEDULER.lock().with_process(pid, |t| t.fds.clone());
        let Some(fds) = fds else { return ESRCH };
        {
            let _procs = super::proc::PROCS.lock();
            note_mntns(id, old_mnt);
        }
        let (root, root_mnt) = super::mount::copy_ns_for_thread(old_mnt, id, &fds);
        {
            let mut t = THREAD_FS.lock();
            if let Some(e) = t.get_mut(&tid) {
                (e.mnt, e.root, e.root_mnt, e.cwd, e.cwd_mnt) = (id, root, root_mnt, 0, 0);
            }
            thread_mnts_recount(&t);
        }
        super::ident_changed();
    }
    // wave17 G17-A: the cached process views (the identity cache) are stale after a PID
    // namespace change, for the caller's children (bumped after the change: a refill sees it)
    if ns_flags & CLONE_NEWPID != 0 {
        super::ident_changed();
    }
    if let Some(n) = thread_net {
        note_net_owner(n, current_ns().user); // (before the old one may go)
        set_thread_net(pid, tid, n); // w26-k
    } else if ns_flags & CLONE_NEWNET != 0 {
        net_maybe_gone(old_net); // wave13 GFX
        let me = current_ns();
        note_net_owner(me.net, me.user.clone()); // wave16 GS
    }
    // wave7 G7-3: vfs-server copies the table; the old namespace may be empty now (both
    // posted with the process table held: ordered with every other namespace note)
    if ns_flags & CLONE_NEWNS != 0 && thread_new_mnt.is_none() {
        let procs = super::proc::PROCS.lock();
        note_mntns(new_mnt, old_mnt);
        gone_if_empty(&procs, old_mnt);
    }
    if ns_flags & CLONE_NEWNS != 0 && thread_new_mnt.is_none() {
        let fds = crate::task::SCHEDULER.lock().with_process(pid, |t| t.fds.clone());
        if let Some(fds) = fds {
            keep_opath_ns(&fds, old_mnt); // w26-k (before the copy changes the root's mount)
            super::mount::copy_ns(old_mnt, new_mnt, &fds);
        }
    }
    if user.is_some() {
        crate::task::with_current_task_mut(|t| t.caps.enter_userns());
    }
    0
}

/// Maps a system ID into user namespace `ns` (through every namespace above it).
fn map_down(ns: &UserNs, id: u32, gid: bool) -> Option<u32> {
    let above = match &ns.parent {
        Some(p) => map_down(p, id, gid)?,
        None => id,
    };
    let map = (if gid { &ns.gid_map } else { &ns.uid_map }).lock().as_ref().copied()?;
    let offset = above.checked_sub(map.outer)?;
    (offset < map.count).then(|| map.inner + offset)
}

// w29-a begin: execve inside a user namespace, and the owners of the other namespaces
/// Maps ID `inner` of user namespace `ns` up to the system (through every namespace above
/// it); `None` if a level does not map it.
fn map_up(ns: &UserNs, inner: u32, gid: bool) -> Option<u32> {
    let map = (if gid { &ns.gid_map } else { &ns.uid_map }).lock().as_ref().copied()?;
    let offset = inner.checked_sub(map.inner)?;
    if offset >= map.count {
        return None;
    }
    let outer = map.outer + offset;
    match &ns.parent {
        Some(p) => map_up(p, outer, gid),
        None => Some(outer),
    }
}

/// What `execve` needs to know about the caller's user namespace (capabilities(7): the
/// rules for root are those of the namespace's uid 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecUserNs {
    /// The caller is in a user namespace below the initial one.
    pub inside: bool,
    /// The system uid that is uid 0 of that namespace (`Some(0)` in the initial one;
    /// `None`: uid 0 is not mapped there, nobody is root).
    pub root: Option<u32>,
}

/// [`ExecUserNs`] of the calling process.
pub fn exec_user_ns() -> ExecUserNs {
    match current_ns().user {
        Some(u) => ExecUserNs { inside: true, root: map_up(&u, 0, false) },
        None => ExecUserNs { inside: false, root: Some(0) },
    }
}

/// Whether system user (`gid == false`) or group ID `id` has a mapping in the calling
/// process's user namespace (always in the initial one). A set-user/group-ID program whose
/// owner is not mapped there runs without the change (Linux's `bprm_fill_uid`).
pub fn id_mapped_current(id: u32, gid: bool) -> bool {
    match current_ns().user {
        Some(ns) => map_down(&ns, id, gid).is_some(),
        None => true,
    }
}

/// The user namespace that owns each mount, UTS, IPC and cgroup namespace made inside a
/// user namespace (absent: the initial user namespace owns it). Weak: a record does not
/// keep a user namespace alive (nor its count against `max_user_namespaces`); one whose
/// owner is gone has no member left that could use it.
static NS_OWNER: Mutex<alloc::collections::BTreeMap<u64, alloc::sync::Weak<UserNs>>> = Mutex::new(alloc::collections::BTreeMap::new());

/// Records `owner` as the owner of the new mount, UTS, IPC, cgroup and PID namespaces in `plan`,
/// for [`caps_over`].
fn note_owners(plan: &[NsChange], owner: Option<&Arc<UserNs>>) {
    let Some(owner) = owner else { return };
    let mut t = NS_OWNER.lock();
    if t.len() >= 256 {
        t.retain(|_, w| w.strong_count() > 0);
    }
    for c in plan {
        if let NsChange::Id(NsKind::Mnt | NsKind::Uts | NsKind::Ipc | NsKind::Cgroup | NsKind::Pid | NsKind::PidForChildren, id) = c {
            if *id != 0 {
                t.insert(*id, Arc::downgrade(owner));
            }
        }
    }
}

/// Whether the user namespace `owner` of a namespace is `me` or lies above it.
fn owns(owner: Arc<UserNs>, me: &UserNs) -> bool {
    let mut cur = Some(owner);
    while let Some(u) = cur {
        if u.id == me.id {
            return true;
        }
        cur = u.parent.clone();
    }
    false
}

/// The effective capabilities task `tid` (0: the caller) holds over namespace `id` (a mount,
/// UTS, IPC or cgroup namespace; 0: the initial one): all of them for capabilities of the
/// initial user namespace; for capabilities valid inside a user namespace only, all of
/// them when that user namespace, or one above it, owns `id` (Linux's
/// `ns_capable(ns->user_ns, ...)`), else none.
pub fn caps_over(tid: u64, id: u64) -> u64 {
    let read = |t: &mut crate::task::Task| (t.caps.effective, t.caps.in_userns, t.tgid);
    let got = if tid == 0 { crate::task::with_current_task_mut(read) } else { crate::task::SCHEDULER.lock().with_task_mut(crate::task::TaskId(tid), read) };
    let Some((effective, in_userns, pid)) = got else { return 0 };
    if !in_userns {
        return effective;
    }
    if id == 0 {
        return 0;
    }
    let Some(me) = ns_of(pid).and_then(|n| n.user) else { return 0 };
    let owner = NS_OWNER.lock().get(&id).and_then(|w| w.upgrade());
    match owner {
        Some(o) if owns(o.clone(), &me) => effective,
        _ => 0,
    }
}

/// w29-a review 1: whether the caller may join namespace `id` (mount, UTS, IPC, cgroup or
/// PID; 0: an initial one) of a process whose namespaces are `theirs`: CAP_SYS_ADMIN over
/// the user namespace that owns it, as Linux's `*ns_install` (`ns_capable(ns->user_ns,
/// CAP_SYS_ADMIN)`). With `joins_user` (the same setns also enters `theirs`'s user
/// namespace) the caller's capabilities are those of the new one: all of them, there.
/// Checked whatever lx-proc decided (review 2: its approval is no capability).
fn may_join_owned(id: u64, theirs: &Ns, joins_user: bool) -> bool {
    let Some((effective, in_userns)) = crate::task::with_current_task_mut(|t| (t.caps.effective, t.caps.in_userns)) else { return false };
    let (user, effective, in_userns) = if joins_user { (theirs.user.clone(), u64::MAX, theirs.user.is_some()) } else { (current_ns().user, effective, in_userns) };
    if effective & CAP_SYS_ADMIN == 0 {
        return false;
    }
    // (capabilities of the initial user namespace hold over every one)
    let Some(me) = user.filter(|_| in_userns) else { return true };
    if id == 0 {
        return false;
    }
    let owner = NS_OWNER.lock().get(&id).and_then(|w| w.upgrade());
    matches!(owner, Some(o) if owns(o.clone(), &me))
}
// w29-a end

/// A system user (`gid == false`) or group ID as the calling process's user namespace sees
/// it: unmapped IDs read as 65534.
///
/// # Arguments
/// * `id` - System-wide ID.
/// * `gid` - Whether `id` is a group ID.
///
/// # Returns
/// The ID inside the caller's namespace.
pub fn id_for_caller(id: u32, gid: bool) -> u32 {
    match current_ns().user {
        Some(ns) => map_down(&ns, id, gid).unwrap_or(OVERFLOW_ID),
        None => id,
    }
}

/// `/proc/sys/user/max_user_namespaces` of the caller's user namespace, as text.
pub fn max_user_namespaces_text() -> String {
    let v = current_ns().user.map_or(MAX_USER_NAMESPACES, |u| u.max_children.load(Ordering::Relaxed));
    alloc::format!("{}\n", v)
}

/// Writes `/proc/sys/user/max_user_namespaces` of the caller's user namespace
/// (`CAP_SYS_RESOURCE` there).
///
/// # Returns
/// Bytes accepted, or a negative errno.
pub fn set_max_user_namespaces(buf: &[u8]) -> i64 {
    let Ok(v) = core::str::from_utf8(buf).unwrap_or("").trim().parse::<u64>() else { return EINVAL };
    if !crate::task::with_current_task_mut(|t| t.caps.effective & (1 << 24) != 0).unwrap_or(false) {
        return EPERM;
    }
    match current_ns().user {
        Some(u) => u.max_children.store(v, Ordering::Relaxed),
        None => return EPERM, // the initial namespace's limit is fixed
    }
    buf.len() as i64
}

/// The calling process's IPC namespace (0: the initial one), which scopes System V IPC.
pub fn ipc_ns() -> u64 {
    current_ns().ipc
}

/// Whether the calling process is in a network namespace of its own (which has no
/// network).
pub fn net_isolated() -> bool {
    net_id() != 0
}

/// wave13 GFX: the calling process's network namespace (0: the first one): the stack
/// net-server answers its sockets from.
pub fn net_id() -> u64 {
    // w26-k: the calling thread's own, if it has one
    let (tid, _) = super::proc::current_ids();
    thread_net_of(tid).unwrap_or_else(|| current_ns().net)
}

/// wave13 GFX (review): network namespace `ns` lost a process (exit, `unshare`, `setns`) or
/// its jail: with no live process in it and no jail holding it, lx-net is told (it has
/// net-server drop the namespace's stack and give its links back to the first namespace).
pub fn net_maybe_gone(ns: u64) {
    if ns == 0 {
        return;
    }
    let empty = !super::proc::PROCS.lock().values().any(|p| !p.zombie && p.ns.net == ns);
    if empty && !crate::personality::fbsd_jail::holds_net(ns) && !net_held_extra(ns) {
        NET_OWNER.lock().remove(&ns); // wave16 GS
        note_netns_gone(ns);
    }
}

// wave16 GS begin: capabilities in a network namespace a user namespace owns
/// The user namespace that owns each network namespace made inside one (Linux: the creator's
/// user namespace, the new one for `CLONE_NEWUSER | CLONE_NEWNET`); a namespace made in the
/// initial user namespace is not listed.
static NET_OWNER: Mutex<alloc::collections::BTreeMap<u64, Arc<UserNs>>> = Mutex::new(alloc::collections::BTreeMap::new());

/// The network capabilities (`CAP_NET_BIND_SERVICE`, `CAP_NET_BROADCAST`, `CAP_NET_ADMIN`,
/// `CAP_NET_RAW`).
pub const NET_CAPS: u64 = (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13);

/// Notes that network namespace `net` was made by a process in user namespace `user`.
fn note_net_owner(net: u64, user: Option<Arc<UserNs>>) {
    if let (true, Some(u)) = (net != 0, user) {
        NET_OWNER.lock().insert(net, u);
    }
}

/// The network capabilities a process holds over its own network namespace `net` through its
/// user namespace `user` (Linux's `ns_capable(net->user_ns, ...)`): a process whose
/// capabilities hold only inside its user namespace (`in_userns`) has its effective network
/// capabilities there when that user namespace, or one above it, made the network namespace
/// (bubblewrap's `--unshare-net` sets up its loopback so). 0 otherwise.
pub fn net_caps_in_own(net: u64, user: Option<&Arc<UserNs>>, effective: u64, in_userns: bool) -> u64 {
    net_caps_in(net, user, effective, in_userns, true).unwrap_or(0)
}

/// [`net_caps_in_own`] without waiting for the owners' table (`None`: another holder has
/// it), for the lock-free call path.
pub fn net_caps_in_own_try(net: u64, user: Option<&Arc<UserNs>>, effective: u64, in_userns: bool) -> Option<u64> {
    net_caps_in(net, user, effective, in_userns, false)
}

fn net_caps_in(net: u64, user: Option<&Arc<UserNs>>, effective: u64, in_userns: bool, wait: bool) -> Option<u64> {
    if !in_userns || net == 0 || effective & NET_CAPS == 0 {
        return Some(0);
    }
    let Some(me) = user else { return Some(0) };
    let owner = if wait { NET_OWNER.lock().get(&net).cloned() } else { NET_OWNER.try_lock()?.get(&net).cloned() };
    let Some(owner) = owner else { return Some(0) };
    let mut cur = Some(owner);
    while let Some(u) = cur {
        if u.id == me.id {
            return Some(effective & NET_CAPS);
        }
        cur = u.parent.clone();
    }
    Some(0)
}

/// w26-k (review 1): whether the calling thread may join network namespace `net` (of
/// namespace set `theirs`; `joins_user`: it joins `theirs`'s user namespace in the same
/// call, so holds every capability there): `CAP_SYS_ADMIN` over the user namespace that owns
/// `net` (Linux's `netns_install`: `ns_capable(net->user_ns, CAP_SYS_ADMIN)`).
fn may_join_net(net: u64, theirs: &Ns, joins_user: bool) -> bool {
    let Some((effective, in_userns)) = crate::task::with_current_task_mut(|t| (t.caps.effective, t.caps.in_userns)) else { return false };
    let (user, effective, in_userns) = if joins_user { (theirs.user.clone(), u64::MAX, theirs.user.is_some()) } else { (current_ns().user, effective, in_userns) };
    if effective & CAP_SYS_ADMIN == 0 {
        return false;
    }
    // (capabilities of the initial user namespace hold over every one)
    let Some(me) = user.filter(|_| in_userns) else { return true };
    // (one made in the initial user namespace, the first one among them, is out of reach)
    let Some(owner) = NET_OWNER.lock().get(&net).cloned() else { return false };
    let mut cur = Some(owner);
    while let Some(u) = cur {
        if u.id == me.id {
            return true;
        }
        cur = u.parent.clone();
    }
    false
}

/// [`net_caps_in_own`] of the calling thread.
pub fn net_caps_current() -> u64 {
    let Some((effective, in_userns)) = crate::task::with_current_task_mut(|t| (t.caps.effective, t.caps.in_userns)) else { return 0 };
    if !in_userns {
        return 0;
    }
    let ns = current_ns();
    net_caps_in_own(net_id(), ns.user.as_ref(), effective, in_userns) // w26-k: the thread's
}
// wave16 GS end

/// Tells lx-net that network namespace `ns` is gone.
pub fn note_netns_gone(ns: u64) {
    ip_forward_gone(ns); // w26-k
    let h = crate::lx::svc::host_of(crate::ipc::protocol::LXS_NET);
    if h != 0 {
        crate::lx::note_to(h, crate::ipc::protocol::LX_NOTE_NETNS, ns, 0, 0);
    }
}

/// Whether `rest` (a path after `/proc/`) is one of the namespace files of a process:
/// `<pid>/uid_map`, `gid_map`, `setgroups`, or `ns/<kind>`.
pub fn is_ns_file(rest: &str) -> bool {
    let Some((who, file)) = rest.split_once('/') else { return false };
    // w26-k: a thread's (`<pid>/task/<tid>/ns/<kind>`)
    let file = match file.strip_prefix("task/").and_then(|r| r.split_once('/')) {
        Some((t, f)) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) && f.starts_with("ns/") => f,
        _ => file,
    };
    let numeric = !who.is_empty() && who.bytes().all(|b| b.is_ascii_digit());
    (who == "self" || who == "thread-self" || numeric)
        && (matches!(file, "uid_map" | "gid_map" | "setgroups")
            || file.strip_prefix("ns/").is_some_and(|k| INIT_IDS.iter().any(|(n, _)| *n == k)))
}

/// Process ID and file name of a namespace file path (after `/proc/`).
fn split(rest: &str) -> Option<(u64, &str)> {
    let (who, file) = rest.split_once('/')?;
    // w26-k: a pinned namespace set (its own number, in no PID namespace)
    if let Some(n) = who.parse::<u64>().ok().filter(|&n| n >= PIN_BASE) {
        return Some((n, file));
    }
    // w26-k: a thread's files (`task/<tid>/...`): the thread id (see [`ns_of`]), when the
    // thread is the process's
    if let Some((t, f)) = file.strip_prefix("task/").and_then(|r| r.split_once('/')) {
        let (pid, _) = split_who(who)?;
        let view = crate::lx::procview::ProcView::current();
        let tid = view.inward_with(|| super::proc::PROCS.lock(), t.parse().ok()?).unwrap_or(crate::lx::procview::NO_PID);
        let mine = super::proc::PROCS.lock().get(&pid).is_some_and(|p| p.has_thread(tid));
        return Some((if mine { tid } else { crate::lx::procview::NO_PID }, f));
    }
    let (pid, thread_self) = split_who(who)?;
    // (w26-k: `thread-self` is the calling thread)
    Some((if thread_self { super::proc::current_ids().0 } else { pid }, file))
}

/// w26-k: the process a `/proc/<who>` name names (and whether it was `thread-self`).
fn split_who(who: &str) -> Option<(u64, bool)> {
    let pid = match who {
        "self" | "thread-self" => super::proc::current_ids().1,
        // (wave17 G17-A: inward: one outside the caller's view is no process: ESRCH)
        n => {
            let view = crate::lx::procview::ProcView::current();
            view.inward_with(|| super::proc::PROCS.lock(), n.parse().ok()?).unwrap_or(crate::lx::procview::NO_PID)
        }
    };
    Some((pid, who == "thread-self"))
}

/// Target of `/proc/<pid>/ns/<kind>` (`user:[4026531837]`).
///
/// # Arguments
/// * `rest` - Path after `/proc/`.
///
/// # Returns
/// The link text, or `None` if the path is not a namespace link of a live process.
pub fn ns_link(rest: &str) -> Option<String> {
    let (pid, file) = split(rest)?;
    ns_link_of(pid, file.strip_prefix("ns/")?)
}

// wave11 GP begin: the namespace facts of a process named by its system-wide ID (lx-proc's
// `/proc/<pid>/ns/*`, `uid_map`, ... through `lx::procx`)
/// The inode number `/proc/<pid>/ns/<kind>` shows for process `pid` (`None`: no such
/// process or kind, or a PID namespace for children whose init does not exist yet).
pub fn ns_ino_of(pid: u64, kind: &str) -> Option<u64> {
    let ns = ns_of(pid)?;
    // A PID namespace for children has no name until its init exists (as on Linux)
    if kind == "pid_for_children" {
        if let Some(id) = ns.pid_for_children {
            PID_NS_INIT.lock().get(&id)?;
        }
    }
    ns.id_of(kind)
}

/// The text of `/proc/<pid>/ns/<kind>` for process `pid` (`user:[4026531837]`).
pub fn ns_link_of(pid: u64, kind: &str) -> Option<String> {
    let id = ns_ino_of(pid, kind)?;
    let shown = if kind == "pid_for_children" { "pid" } else { kind };
    Some(alloc::format!("{}:[{}]", shown, id))
}

/// System user (`gid == false`) or group ID `id` as process `pid`'s user namespace sees it
/// (unmapped: 65534); `id` itself for a process of the initial user namespace.
pub fn id_seen_by(pid: u64, id: u32, gid: bool) -> u32 {
    match ns_of(pid).and_then(|n| n.user) {
        Some(ns) => map_down(&ns, id, gid).unwrap_or(OVERFLOW_ID),
        None => id,
    }
}
// wave11 GP end

/// Contents of `/proc/<pid>/uid_map`, `gid_map` or `setgroups`.
///
/// # Arguments
/// * `rest` - Path after `/proc/`.
///
/// # Returns
/// The file text (empty for a process that no longer exists).
pub fn read_file(rest: &str) -> String {
    let Some((pid, file)) = split(rest) else { return String::new() };
    read_file_of(pid, file)
}

/// wave11 GP: [`read_file`] for process `pid` (system-wide ID) and `file` (`uid_map`,
/// `gid_map`, `setgroups`).
pub fn read_file_of(pid: u64, file: &str) -> String {
    let Some(ns) = ns_of(pid) else { return String::new() };
    let line = |m: IdMap| alloc::format!("{:>10} {:>10} {:>10}\n", m.inner, m.outer, m.count);
    match (file, ns.user) {
        ("setgroups", Some(u)) if u.setgroups_deny.load(Ordering::Relaxed) => String::from("deny\n"),
        ("setgroups", _) => String::from("allow\n"),
        (_, None) => line(IdMap { inner: 0, outer: 0, count: u32::MAX }),
        ("uid_map", Some(u)) => u.uid_map.lock().map(line).unwrap_or_default(),
        (_, Some(u)) => u.gid_map.lock().map(line).unwrap_or_default(),
    }
}

/// Writes `/proc/<pid>/uid_map`, `gid_map` or `setgroups`.
///
/// # Arguments
/// * `rest` - Path after `/proc/`.
/// * `buf` - Bytes written.
///
/// # Returns
/// Bytes accepted, or a negative errno.
pub fn write_file(rest: &str, buf: &[u8]) -> i64 {
    let Some((pid, file)) = split(rest) else { return EINVAL };
    write_pid_file(pid, file, buf)
}

/// wave13 GKW: [`write_file`] for process `pid` (system-wide ID) and `file` (`uid_map`,
/// `gid_map`, `setgroups`): the write of a snapshot lx-proc opened (`lx::procsnap`).
pub fn write_pid_file(pid: u64, file: &str, buf: &[u8]) -> i64 {
    let Some(user) = ns_of(pid).and_then(|n| n.user) else { return EPERM };
    let text = core::str::from_utf8(buf).unwrap_or("").trim();
    let (euid, egid, privileged) = crate::task::with_current_task_mut(|t| {
        (t.euid, t.egid, t.caps.has(crate::task::tcb::Caps::SETUID) && t.caps.has(crate::task::tcb::Caps::SETGID))
    })
    .unwrap_or((u32::MAX, u32::MAX, false));
    // wave13 GKW (review): the capabilities count only in the parent of the namespace whose
    // map is written (Linux's `ns_capable(ns->parent, ...)`): the writer's own user namespace
    // must be that parent (the first one: no namespace of its own)
    let in_parent = {
        let own = current_ns().user;
        match (&own, &user.parent) {
            (None, None) => true,
            (Some(o), Some(p)) => Arc::ptr_eq(o, p),
            _ => false,
        }
    };
    let privileged = privileged && in_parent;
    if file == "setgroups" {
        let deny = match text {
            "deny" => true,
            "allow" => false,
            _ => return EINVAL,
        };
        // Fixed once the group map is written
        if user.gid_map.lock().is_some() || (!privileged && euid != user.owner_uid) {
            return EPERM;
        }
        user.setgroups_deny.store(deny, Ordering::Relaxed);
        return buf.len() as i64;
    }
    let gid = file == "gid_map";
    let mut fields = text.split_ascii_whitespace().map(|f| f.parse::<u32>());
    let (Some(Ok(inner)), Some(Ok(outer)), Some(Ok(count)), None) = (fields.next(), fields.next(), fields.next(), fields.next()) else {
        return EINVAL;
    };
    if count == 0 || inner.checked_add(count - 1).is_none() || outer.checked_add(count - 1).is_none() {
        return EINVAL;
    }
    // Unprivileged: one ID, the creator's own (groups only once setgroups is denied). The
    // outer IDs are the parent namespace's: the creator's, as that namespace sees them
    let in_parent = |id: u32, g: bool| match &user.parent {
        Some(p) => map_down(p, id, g),
        None => Some(id),
    };
    let own = if gid {
        in_parent(user.owner_gid, true) == Some(outer) && euid == user.owner_uid && egid == user.owner_gid
    } else {
        in_parent(user.owner_uid, false) == Some(outer) && euid == user.owner_uid
    };
    let unprivileged_ok = count == 1 && own && (!gid || user.setgroups_deny.load(Ordering::Relaxed));
    if !unprivileged_ok && !privileged {
        return EPERM;
    }
    let mut slot = if gid { user.gid_map.lock() } else { user.uid_map.lock() };
    if slot.is_some() {
        return EPERM;
    }
    *slot = Some(IdMap { inner, outer, count });
    // getuid and the others answer through the map now (their cached answers are stale)
    super::ident_changed();
    buf.len() as i64
}

/// The `CLONE_NEW*` flag of a namespace file kind.
fn flag_of(kind: &str) -> Option<u64> {
    Some(match kind {
        "mnt" => CLONE_NEWNS,
        "cgroup" => CLONE_NEWCGROUP,
        "uts" => CLONE_NEWUTS,
        "ipc" => CLONE_NEWIPC,
        "user" => CLONE_NEWUSER,
        "pid" | "pid_for_children" => CLONE_NEWPID,
        "net" => CLONE_NEWNET,
        _ => return None,
    })
}

/// Whether user namespace `inner` lies inside `outer` (`None`: the initial namespace).
fn user_ns_within(inner: &Option<Arc<UserNs>>, outer: &Option<Arc<UserNs>>) -> bool {
    let mut cur = inner.clone();
    loop {
        match (&cur, outer) {
            (None, None) => return true,
            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => return true,
            (None, Some(_)) => return false,
            (Some(a), _) => cur = a.parent.clone(),
        }
    }
}

// wave10 G8-1 begin: the ptrace rule's "capabilities count over the target"

/// How process `target`'s user namespace stands to process `caller`'s (whose effective
/// user is `euid`), on a process table the caller holds: (it is the caller's or lies below
/// it, it is the caller's own, it lies below and the caller's user made it or one between
/// them: Linux's `ns_capable` owner rule). `None` when `target` is gone.
pub fn user_rel_in(procs: &alloc::collections::BTreeMap<u64, alloc::boxed::Box<super::proc::Process>>, target: u64, caller: u64, euid: u32) -> Option<(bool, bool, bool)> {
    let t = procs.get(&target)?;
    let mine = procs.get(&caller).and_then(|p| p.ns.user.clone());
    let same = match (&t.ns.user, &mine) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    };
    let within = user_ns_within(&t.ns.user, &mine);
    let mut owned = false;
    if within && !same {
        let mut cur = t.ns.user.clone();
        while let Some(ns) = cur {
            let parent_is_mine = match (&ns.parent, &mine) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            };
            if parent_is_mine {
                owned = ns.owner_uid == euid;
                break;
            }
            cur = ns.parent.clone();
        }
    }
    Some((within, same, owned))
}

// wave10 G8-1 end

// wave10 G7b-1 begin: what lx-proc's setns/unshare rules need (`LXP_NS_FD`, `LXP_NS_GET`)
/// The process and the namespace kinds `setns(fd, nstype)` names in descriptor table `fds`:
/// a pidfd's process (`nstype` the kinds), or a `/proc/<pid>/ns/*` file's.
pub fn ns_fd_target(fds: &crate::fs::FdTable, fd: u64, nstype: u64) -> Result<(u64, u64), i64> {
    if let Some(pid) = super::pidfd::pid_in(fds, fd) {
        if nstype == 0 || nstype & !CLONE_NEW_ALL != 0 {
            return Err(EINVAL);
        }
        return Ok((pid, nstype));
    }
    let path = match fds.get(fd as usize) {
        Some(crate::fs::FileDescriptor::File { path, .. }) => path.clone(),
        Some(_) => return Err(EINVAL),
        None => return Err(EBADF),
    };
    let Some((pid, file)) = path.strip_prefix("/proc/").and_then(split) else { return Err(EINVAL) };
    let Some(flag) = file.strip_prefix("ns/").and_then(flag_of) else { return Err(EINVAL) };
    if nstype != 0 && nstype != flag {
        return Err(EINVAL);
    }
    Ok((pid, flag))
}

/// What `setns`/`unshare`'s rules ask about process `target` against process `caller`
/// (`LXP_NS_GET`'s words): its ids (user, pid, pid_for_children, net, mnt, ipc, uts,
/// cgroup), its user namespace's owner (0: the initial one), bit 0 "its user namespace lies
/// within the caller's" | bit 1 "it is the caller's", its PID namespace against the
/// caller's (0 the same, 1 below, 2 neither), its live threads, `setgroups` denied.
pub fn ns_facts(target: u64, caller: u64) -> Option<[u64; 14]> {
    let theirs = ns_of(target)?;
    let mine = ns_of(caller).unwrap_or_default();
    let ids = mech::NsIds::of(&theirs);
    let same = match (&theirs.user, &mine.user) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    };
    let within = user_ns_within(&theirs.user, &mine.user);
    let pid_rel = if theirs.pid == mine.pid {
        0
    } else if theirs.pid_inits.len() > mine.pid_inits.len() && theirs.pid_inits.starts_with(&mine.pid_inits) {
        1
    } else {
        2
    };
    let deny = theirs.user.as_ref().is_some_and(|u| u.setgroups_deny.load(Ordering::Relaxed));
    Some([
        ids.user,
        ids.pid,
        ids.pid_for_children,
        ids.net,
        ids.mnt,
        ids.ipc,
        ids.uts,
        ids.cgroup,
        theirs.user.as_ref().map_or(0, |u| u.owner_uid as u64),
        within as u64 | (same as u64) << 1,
        pid_rel,
        super::proc::thread_ids_of(target).len() as u64,
        deny as u64,
        theirs.jail as u64, // wave13 GFX: its FreeBSD jail (0: none)
    ])
}
// wave10 G7b-1 end

/// `setns(2)`: joins the namespaces of a `/proc/<pid>/ns/*` file or of a pidfd's process.
///
/// # Arguments
/// * `fd` - Namespace file or pidfd.
/// * `nstype` - For a namespace file: 0 or its `CLONE_NEW*` flag; for a pidfd: the
///   namespaces to join.
///
/// # Returns
/// 0 on success, or a negative errno.
pub fn sys_setns(fd: u64, nstype: u64) -> i64 {
    // wave10 G7b-1: lx-proc's approval, taken first (no early return leaves it behind)
    let (tid, me) = super::proc::current_ids();
    let mark = mech::take_approval_mark(tid, 308);
    // wave10 G7b-1: the descriptor's target, shared with lx-proc's `LXP_NS_FD`
    // (w29-a review 2: whether it is a pidfd from the same look at the table that gave the
    // target: a dup2 in between cannot skip the check below)
    let (target, kinds, by_pidfd) = match crate::task::with_current_fds_mut(|fds| ns_fd_target(fds, fd, nstype).map(|(t, k)| (t, k, super::pidfd::pid_in(fds, fd).is_some()))) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // w29-a review 1: a pidfd names a process, not a namespace file: the ptrace read check
    // a /proc/<pid>/ns open makes is made here (Linux's `validate_nsset`:
    // PTRACE_MODE_READ_REALCREDS), also when lx-proc approved
    if by_pidfd {
        use crate::lx::ptrace_rules::{MODE_READ, MODE_REALCREDS};
        if let Err(e) = crate::lx::trace::may_access_mode(target, MODE_READ | MODE_REALCREDS) {
            return e;
        }
    }
    let Some(theirs) = ns_of(target) else { return ESRCH };
    let mine = current_ns();
    // wave10 G7b-1: lx-proc decided the checks below up to the PID rule for exactly this
    // target, these kinds and the target's namespaces as they were (the key): only then are
    // they skipped. A descriptor changed meanwhile (another thread's dup2) names something
    // else, and the kernel's own checks run.
    let ids = mech::NsIds::of(&theirs);
    let key = mech::rules::setns_key(target, kinds, &[ids.user, ids.pid, ids.pid_for_children, ids.net, ids.mnt, ids.ipc, ids.uts, ids.cgroup]);
    let approved = mark == Some(key);
    // (the single-thread rule of a user namespace change is checked again: a thread may
    // have been made since lx-proc looked)
    let user_differs = !match (&theirs.user, &mine.user) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    };
    if approved && kinds & CLONE_NEWUSER != 0 && user_differs && super::proc::thread_ids_of(me).len() > 1 {
        return EINVAL;
    }
    // w29-a review 2: joining the user namespace one is already in is refused (EINVAL, Linux's
    // `userns_install`), also together with other kinds and also when lx-proc approved: a
    // CLONE_NEWUSER that changes nothing must not stand in for CAP_SYS_ADMIN
    if kinds & CLONE_NEWUSER != 0 && !user_differs {
        return EINVAL;
    }
    if kinds & CLONE_NEWUSER != 0 && !approved {
        let same = match (&theirs.user, &mine.user) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        };
        if same {
            // Joining the namespace one is already in is refused (above)
            return EINVAL;
        } else {
            if super::proc::thread_ids_of(me).len() > 1 {
                return EINVAL;
            }
            // CAP_SYS_ADMIN in the target: it lies below ours and we own it or are privileged
            let euid = crate::task::with_current_task_mut(|t| t.euid).unwrap_or(u32::MAX);
            let owner = theirs.user.as_ref().map_or(0, |u| u.owner_uid);
            if !user_ns_within(&theirs.user, &mine.user) || !(owner == euid || has_ns_admin()) {
                return EPERM;
            }
        }
    }
    if !approved && kinds & !CLONE_NEWUSER != 0 && !has_ns_admin() && kinds & CLONE_NEWUSER == 0 {
        return EPERM;
    }
    // w26-k (review 1): a network namespace is joined only with CAP_SYS_ADMIN over the user
    // namespace that owns it (Linux's `netns_install`), also when lx-proc approved: a user
    // namespace's root that kept a descriptor of the host's namespace may not go back there
    if kinds & CLONE_NEWNET != 0 && theirs.net != net_id() && !may_join_net(theirs.net, &theirs, kinds & CLONE_NEWUSER != 0 && user_differs) {
        return EPERM;
    }
    // w29-a review 1: the other kinds likewise, by their owners (`NS_OWNER`): a user
    // namespace's root holding a descriptor (or pidfd) of a namespace made outside it may
    // not join it
    let joins_user = kinds & CLONE_NEWUSER != 0 && user_differs;
    for (flag, id, cur) in [
        (CLONE_NEWNS, theirs.mnt, mine.mnt),
        (CLONE_NEWIPC, theirs.ipc, mine.ipc),
        (CLONE_NEWUTS, theirs.uts, mine.uts),
        (CLONE_NEWCGROUP, theirs.cgroup, mine.cgroup),
        (CLONE_NEWPID, theirs.pid, mine.pid),
    ] {
        if kinds & flag != 0 && id != cur && !may_join_owned(id, &theirs, joins_user) {
            return EPERM;
        }
    }
    // A PID namespace is joined for children only, and only one at or below the caller's
    let pid_for_children = if kinds & CLONE_NEWPID != 0 {
        if theirs.pid == mine.pid {
            Some(None)
        } else if theirs.pid_inits.len() > mine.pid_inits.len() && theirs.pid_inits.starts_with(&mine.pid_inits) {
            PID_NS_INIT.lock().entry(theirs.pid).or_insert_with(|| theirs.pid_inits.clone());
            Some(Some(theirs.pid))
        } else {
            return EINVAL;
        }
    } else {
        None
    };
    // w26-k: a thread with a file system state of its own (unshare(CLONE_FS)) joins a mount
    // namespace alone (runc's mount-source thread, Go's LockOSThread + setns helpers): the
    // process stays where it is, the thread's path calls go to the namespace joined, from its
    // root (`thread_mnt`; review 1: before, they stayed in the process's). Weaker than Linux:
    // the thread's working directory and root are that namespace's root until it leaves
    // (a `chdir` or `chroot` of it changes the process's), and the kernel's own walks (not
    // the file service's) start at the process's root.
    let thread_mnt = kinds & CLONE_NEWNS != 0 && super::proc::thread_ids_of(me).len() > 1 && THREAD_FS.lock().contains_key(&tid) && {
        // (the namespace's root: the target's)
        let root = if theirs.mnt == mine.mnt {
            None
        } else {
            // (review 2: the scheduler's lock goes before the table's is taken)
            let fds = crate::task::SCHEDULER.lock().with_process(target, |t| t.fds.clone());
            match fds {
                Some(f) => {
                    let g = f.lock();
                    Some((g.root_ino, g.root_mnt as usize))
                }
                None => return ESRCH,
            }
        };
        let left = {
            let mut t = THREAD_FS.lock();
            let left = match t.get_mut(&tid) {
                Some(e) => {
                    let left = e.mnt;
                    (e.mnt, e.root, e.root_mnt) = match root {
                        Some((r, m)) => (theirs.mnt, r, m),
                        None => (0, 0, 0),
                    };
                    (e.cwd, e.cwd_mnt) = (0, 0);
                    left
                }
                None => 0,
            };
            thread_mnts_recount(&t);
            left
        };
        super::ident_changed();
        if left != 0 && left != theirs.mnt {
            mntns_left(left);
        }
        true
    };
    let kinds = if thread_mnt { kinds & !CLONE_NEWNS } else { kinds };
    // w27-c (review 1, K1): a process that inherited a thread's own state leaves it when it
    // joins a mount namespace as a whole (setns resets root and cwd to the target's, as Linux)
    if kinds & CLONE_NEWNS != 0 && THREAD_MNTS.load(Ordering::Relaxed) != 0 {
        let mut t = THREAD_FS.lock();
        if t.get(&tid).is_some_and(|e| e.mnt != 0) && super::proc::thread_ids_of(me).len() <= 1 {
            t.remove(&tid);
            thread_mnts_recount(&t);
        }
    }
    let target_fds = if kinds & CLONE_NEWNS != 0 && theirs.mnt != mine.mnt {
        match crate::task::SCHEDULER.lock().with_process(target, |t| t.fds.clone()) {
            Some(f) => Some(f),
            None => return ESRCH,
        }
    } else {
        None
    };
    let user_changed = kinds & CLONE_NEWUSER != 0
        && !matches!((&theirs.user, &mine.user), (Some(a), Some(b)) if Arc::ptr_eq(a, b))
        && !(theirs.user.is_none() && mine.user.is_none());
    let mut plan = alloc::vec::Vec::new();
    if user_changed {
        plan.push(NsChange::User(theirs.user.clone()));
    }
    if let Some(target) = pid_for_children {
        plan.push(NsChange::Id(NsKind::PidForChildren, target.unwrap_or(0)));
    }
    for (flag, kind, value) in [
        (CLONE_NEWNET, NsKind::Net, theirs.net),
        (CLONE_NEWNS, NsKind::Mnt, theirs.mnt),
        (CLONE_NEWIPC, NsKind::Ipc, theirs.ipc),
        (CLONE_NEWUTS, NsKind::Uts, theirs.uts),
        (CLONE_NEWCGROUP, NsKind::Cgroup, theirs.cgroup),
    ] {
        if kinds & flag != 0 {
            plan.push(NsChange::Id(kind, value));
        }
    }
    // w26-k: a thread of a process with others joins a network namespace alone
    let thread_net = if kinds & CLONE_NEWNET != 0 { take_thread_net(&mut plan, me, tid) } else { None };
    let old_net = mine.net;
    mech::ns_set(me, &plan);
    if let Some(n) = thread_net {
        set_thread_net(me, tid, n);
    } else if kinds & CLONE_NEWNET != 0 && old_net != theirs.net {
        net_maybe_gone(old_net);
    }
    // wave17 G17-A: the cached process views (the identity cache) are stale after a PID
    // namespace change (bumped after the change: a refill sees it)
    if kinds & CLONE_NEWPID != 0 {
        super::ident_changed();
    }
    // wave7 G7-3: the namespace left may be empty now
    if kinds & CLONE_NEWNS != 0 && theirs.mnt != mine.mnt {
        mntns_left(mine.mnt);
    }
    // A new mount namespace puts the root and working directory at its root
    if let Some(src) = target_fds {
        if let Some(own) = crate::task::SCHEDULER.lock().with_process(me, |t| t.fds.clone()) {
            keep_opath_ns(&own, mine.mnt); // w26-k
        }
        let (root_ino, root_mnt) = {
            let f = src.lock();
            (f.root_ino, f.root_mnt)
        };
        crate::task::with_current_fds_mut(|f| {
            f.root_ino = root_ino;
            f.root_mnt = root_mnt;
            f.cwd_ino = root_ino;
            f.cwd_mnt = root_mnt;
            f.cwd_path = String::from("/");
        });
    }
    if user_changed {
        crate::task::with_current_task_mut(|t| t.caps.enter_userns());
    }
    0
}

/// Whether the caller may create a process: not once the PID namespace the child would
/// live in has lost its init (`ENOMEM`, as on Linux).
pub fn check_fork() -> Result<(), i64> {
    const ENOMEM: i64 = -12;
    let ns = current_ns();
    let init = match ns.pid_for_children {
        Some(id) => match PID_NS_INIT.lock().get(&id) {
            Some(chain) => chain.last().copied(),
            // The child will be the init
            None => return Ok(()),
        },
        None => ns.pid_inits.last().copied(),
    };
    let Some(init) = init else { return Ok(()) };
    let gone = super::proc::PROCS.lock().get(&init).map_or(true, |p| p.zombie);
    if gone {
        Err(ENOMEM)
    } else {
        Ok(())
    }
}

// wave7 G7-3 begin: vfs-server keeps the mount tables (wave 7) and hears of namespaces
/// Tells vfs-server that mount namespace `new` was made from `from`, or (`from` =
/// [`LX_MNTNS_GONE`]) that `new` has no live process left. Nothing when vfs-server is not
/// the host of the file service.
///
/// [`LX_MNTNS_GONE`]: crate::ipc::protocol::LX_MNTNS_GONE
pub fn note_mntns(new: u64, from: u64) {
    use crate::ipc::protocol::{ENDPOINT_VFS_SERVER, LXS_VFS, LX_NOTE_MNTNS};
    if new == 0 {
        return;
    }
    let h = crate::lx::svc::host_of(LXS_VFS);
    if h != 0 && crate::lx::svc::endpoint_of(LXS_VFS) == ENDPOINT_VFS_SERVER {
        crate::lx::note_to(h, LX_NOTE_MNTNS, new, from, 0);
    }
}

/// A process left mount namespace `ns` (`setns`, `unshare`): when no live process is left
/// in it, vfs-server drops its table. (Exits: `proc::thread_exited`, which holds the
/// process table.)
pub fn mntns_left(ns: u64) {
    let procs = super::proc::PROCS.lock();
    gone_if_empty(&procs, ns);
}

/// With the process table `procs` held (so the note is ordered with every other namespace
/// note): when no live process is left in mount namespace `ns`, tells vfs-server.
pub fn gone_if_empty(procs: &alloc::collections::BTreeMap<u64, alloc::boxed::Box<super::proc::Process>>, ns: u64) {
    if ns != 0 && !procs.values().any(|p| !p.zombie && p.ns.mnt == ns) && !thread_holds_mnt(ns) {
        note_mntns(ns, crate::ipc::protocol::LX_MNTNS_GONE);
    }
}
// wave7 G7-3 end

// wave7 G7-6 begin: a restarted vfs-server resyncs its kept mount tables
/// The mount namespaces with a live process (sorted, each once; 0 is the initial one), for
/// `LX_FH_NSLIST`.
pub fn live_mntns() -> alloc::vec::Vec<u64> {
    let mut set: alloc::collections::BTreeSet<u64> = super::proc::PROCS.lock().values().filter(|p| !p.zombie).map(|p| p.ns.mnt).collect();
    set.extend(THREAD_FS.lock().values().filter(|e| e.mnt != 0).map(|e| e.mnt)); // w26-k
    set.into_iter().collect()
}
// wave7 G7-6 end

// w26-k begin: per-thread network namespaces and pinned namespaces (Docker, `ip netns`)
//
// Linux keeps namespaces per thread; Hydra keeps them per process, except a thread's network
// namespace: `unshare(CLONE_NEWNET)` and `setns(fd, CLONE_NEWNET)` by a thread of a process
// with more than one thread (or by a thread that has one of its own already) change that
// thread alone. Go programs (dockerd, containerd) make a namespace on a locked thread and
// open a netlink socket in another one from a thread that goes back afterwards. A new thread
// or child takes its creator's; `/proc/<pid>/task/<tid>/ns/net` and
// `/proc/thread-self/ns/net` show it; the namespace lives while a thread is in it.
//
// A bind mount of a namespace file (`mount --bind /proc/self/ns/net /run/netns/x`) pins the
// namespace set it names: the mount serves `/proc/<PIN_BASE + n>/ns/<kind>` and keeps the
// namespaces alive until no mount table holds it any more (`pins_sweep`). Opening the mount
// point gives a namespace descriptor `setns` and `IFLA_NET_NS_FD` take. Not yet: pinned mount
// namespaces (`setns` refuses them: ESRCH), pins in the initial mount namespace (its layout
// is fixed: `ip netns` works in a mount namespace of its own).

/// Thread `tid`'s own network namespace: `tid -> (process, namespace)`.
static THREAD_NET: Mutex<alloc::collections::BTreeMap<u64, (u64, u64)>> = Mutex::new(alloc::collections::BTreeMap::new());

/// The first number of a pinned namespace set (never a process).
pub const PIN_BASE: u64 = 1 << 40;

/// w26-k: `NETREF_BASE + n` names network namespace `n` as an opened
/// `/proc/<pid>/[task/<tid>/]ns/net` keeps it: the namespace the file named when it was
/// opened, as Linux's descriptor holds it (libnetwork opens its thread's namespace, enters
/// a container's and goes back with that descriptor: resolved at `setns` time it named the
/// container's, and the thread stayed there). Weaker than Linux: the descriptor does not keep
/// the namespace alive (`setns` then fails with ESRCH).
pub const NETREF_BASE: u64 = 1 << 41;

/// w26-k: whether network namespace `ns` is in use (a process, a thread, a pin or a jail).
fn net_alive(ns: u64) -> bool {
    ns == 0 || super::proc::PROCS.lock().values().any(|p| !p.zombie && p.ns.net == ns) || net_held_extra(ns) || crate::personality::fbsd_jail::holds_net(ns)
}

/// w26-k: the number an opened network namespace file of process or thread `who` (system-
/// wide) keeps ([`NETREF_BASE`] and the namespace), `None` when there is no such one.
pub fn net_ref(who: u64) -> Option<u64> {
    ns_of(who).map(|n| NETREF_BASE + n.net)
}

/// A pinned namespace set.
struct Pin {
    ns: Ns,
}

static PINS: Mutex<alloc::collections::BTreeMap<u64, Pin>> = Mutex::new(alloc::collections::BTreeMap::new());
static NEXT_PIN: AtomicU64 = AtomicU64::new(1);

/// Thread `tid`'s own network namespace, if it has one.
pub fn thread_net_of(tid: u64) -> Option<u64> {
    THREAD_NET.lock().get(&tid).map(|x| x.1)
}

/// [`thread_net_of`] without waiting (`None`: the table is busy).
pub fn thread_net_try(tid: u64) -> Option<Option<u64>> {
    Some(THREAD_NET.try_lock()?.get(&tid).map(|x| x.1))
}

/// Whether a thread of its own or a pin holds network namespace `ns`.
pub fn net_held_extra(ns: u64) -> bool {
    THREAD_NET.lock().values().any(|x| x.1 == ns) || PINS.lock().values().any(|p| p.ns.net == ns)
}

/// Whether thread `tid` changes its network namespace alone (see above).
fn net_per_thread(pid: u64, tid: u64) -> bool {
    thread_net_of(tid).is_some() || super::proc::thread_ids_of(pid).len() > 1
}

/// Puts thread `tid` of process `pid` into network namespace `net` (its process's: the
/// thread has none of its own any more); the namespace it left may be gone.
fn set_thread_net(pid: u64, tid: u64, net: u64) {
    let process_net = super::proc::PROCS.lock().get(&pid).map_or(0, |p| p.ns.net);
    let old = {
        let mut t = THREAD_NET.lock();
        let old = t.get(&tid).map_or(process_net, |x| x.1);
        if net == process_net {
            t.remove(&tid);
        } else {
            t.insert(tid, (pid, net));
        }
        old
    };
    super::ident_changed();
    if old != net {
        net_maybe_gone(old);
    }
}

/// w26-k: the O_PATH descriptors of table `fds` stay in mount namespace `old` (not the
/// first one), which the process leaves: as on Linux, a descriptor keeps the mount it was
/// opened on, so a re-open through `/proc/self/fd/N` or a walk from it works after a
/// `pivot_root` took that mount away in the new namespace (runc's init re-opens its
/// `exec.fifo` so). Other descriptors keep today's behaviour (their calls would fail once
/// `old` is gone).
#[cfg(not(target_os = "uefi"))]
fn keep_opath_ns(_fds: &crate::fs::SharedFdTable, _old: u64) {}

#[cfg(target_os = "uefi")]
fn keep_opath_ns(fds: &crate::fs::SharedFdTable, old: u64) {
    const O_PATH: u32 = 0o10000000;
    if old == 0 {
        return;
    }
    let t = fds.lock();
    let ctx = (old, t.root_ino, t.root_mnt);
    for fd in t.open_fds() {
        if let Some(crate::fs::FileDescriptor::Vnode(f)) = t.get(fd) {
            let mut g = f.lock();
            if g.foreign.is_none() && g.flags & O_PATH != 0 {
                g.foreign = Some(ctx);
            }
        }
    }
}

/// w26-k: threads with a file system state of their own (`unshare(CLONE_FS)` in a process
/// with other threads): `tid -> (mount namespace joined alone or 0, that namespace's root
/// inode and mount)`. Never locked with the process table taken after it.
static THREAD_FS: Mutex<alloc::collections::BTreeMap<u64, ThreadFs>> = Mutex::new(alloc::collections::BTreeMap::new());

/// One [`THREAD_FS`] entry.
#[derive(Clone, Copy)]
struct ThreadFs {
    mnt: u64,
    root: u64,
    root_mnt: usize,
    /// w27-c (review 1, K4): its working directory there (0: its root)
    cwd: u64,
    cwd_mnt: usize,
}

/// w26-k (review 1): how many [`THREAD_FS`] entries name a mount namespace of their own (the
/// call paths look only when one does).
static THREAD_MNTS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn thread_mnts_recount(t: &alloc::collections::BTreeMap<u64, ThreadFs>) {
    THREAD_MNTS.store(t.values().filter(|e| e.mnt != 0).count(), Ordering::Relaxed);
}

/// w26-k (review 1): the mount namespace thread `tid` joined alone (`setns(CLONE_NEWNS)` after
/// `unshare(CLONE_FS)`; `tid` 0: the calling thread) with that namespace's root
/// `(namespace, root inode, root mount)`:
/// the thread's path calls are made there, as on Linux. `Err(())`: the table is busy and
/// `wait` is false.
pub fn thread_mnt(tid: u64, wait: bool) -> Result<Option<(u64, u64, usize)>, ()> {
    if THREAD_MNTS.load(Ordering::Relaxed) == 0 {
        return Ok(None);
    }
    // (0: the calling thread)
    let tid = if tid != 0 { tid } else { super::proc::current_ids().0 };
    let t = if wait { THREAD_FS.lock() } else { THREAD_FS.try_lock().ok_or(())? };
    Ok(t.get(&tid).filter(|e| e.mnt != 0).map(|e| (e.mnt, e.root, e.root_mnt)))
}

/// w26-k (review 2): `pivot_root` in mount namespace `ns` moved its root from `old` to `new`
/// (inode, mount): threads there alone start their walks at the new one.
pub fn thread_reroot(ns: u64, old: (u64, usize), new: (u64, usize)) {
    if THREAD_MNTS.load(Ordering::Relaxed) == 0 {
        return;
    }
    for e in THREAD_FS.lock().values_mut() {
        // (w27-c: by the root object, as `fileh::reroot_table` matches processes: vfs-server
        // names the old root's mount 0)
        if e.mnt == ns && (e.root == old.0 || e.root == 0 || (e.root, e.root_mnt) == old) {
            (e.root, e.root_mnt) = new;
        }
        // (review 1: a working directory at the old root moves too, as on Linux)
        if e.mnt == ns && e.cwd == old.0 {
            (e.cwd, e.cwd_mnt) = new;
        }
    }
}

/// w27-c: `chroot` by thread `tid` with a file system state of its own (`unshare(CLONE_FS)`):
/// only that thread's root moves (Moby's chrootarchive: `docker cp` moved dockerd's root into
/// the container before). The thread then works in its process's mount namespace, or the one
/// it has alone, from `(ino, mnt)`. `false`: not such a thread (the process's root moves), or
/// one of a process in the initial namespace (its root moves with the process's, as before).
pub fn thread_chroot(tid: u64, pid: u64, ino: u64, mnt: usize) -> bool {
    let procs_ns = {
        let procs = super::proc::PROCS.lock();
        procs.get(&pid).map(|p| p.ns.mnt)
    };
    let mut t = THREAD_FS.lock();
    let Some(e) = t.get_mut(&tid) else { return false };
    let ns = if e.mnt != 0 { e.mnt } else { procs_ns.unwrap_or(0) };
    if ns == 0 {
        return false;
    }
    (e.mnt, e.root, e.root_mnt) = (ns, ino, mnt);
    // (Linux keeps the working directory over a chroot; this one was the process's, which the
    // thread no longer shares: its new root, as the chroot helpers chdir("/") next)
    (e.cwd, e.cwd_mnt) = (0, 0);
    thread_mnts_recount(&t);
    drop(t);
    super::ident_changed();
    true
}

/// w27-c (review 1, K4): `chdir` by thread `tid` in a mount namespace or root of its own: its
/// own working directory moves (not the process's). `false`: not such a thread.
pub fn thread_chdir(tid: u64, ino: u64, mnt: usize) -> bool {
    if THREAD_MNTS.load(Ordering::Relaxed) == 0 {
        return false;
    }
    let mut t = THREAD_FS.lock();
    match t.get_mut(&tid) {
        Some(e) if e.mnt != 0 => {
            (e.cwd, e.cwd_mnt) = (ino, mnt);
            true
        }
        _ => false,
    }
}

/// w27-c (review 1, K4): the working directory of thread `tid` in a mount namespace or root of
/// its own (`None`: its root, or not such a thread). `Err(())`: busy and `!wait`.
pub fn thread_cwd(tid: u64, wait: bool) -> Result<Option<(u64, usize)>, ()> {
    if THREAD_MNTS.load(Ordering::Relaxed) == 0 {
        return Ok(None);
    }
    let t = if wait { THREAD_FS.lock() } else { THREAD_FS.try_lock().ok_or(())? };
    Ok(t.get(&tid).filter(|e| e.mnt != 0 && e.cwd != 0).map(|e| (e.cwd, e.cwd_mnt)))
}

/// w27-c (review 1, K1): the file system state of the calling thread when it is its own
/// (`(namespace, root, root mount, cwd, cwd mount)`, cwd 0: the root): what a process it
/// forks starts from, as Linux copies the creator's `fs_struct`.
pub fn own_fs_of(tid: u64) -> Option<(u64, u64, usize, u64, usize)> {
    if THREAD_MNTS.load(Ordering::Relaxed) == 0 {
        return None;
    }
    THREAD_FS.lock().get(&tid).filter(|e| e.mnt != 0).map(|e| (e.mnt, e.root, e.root_mnt, e.cwd, e.cwd_mnt))
}

/// w27-c (review 1, K1): a task `clone` made (`child`, of process `tgid`) by thread `creator`
/// with a file system state of its own takes that state: a new thread keeps it as its own, a
/// new process is moved into the creator's mount namespace and keeps the creator's root
/// (the descriptor table's root was set by `clone_prepare`; the entry keeps the file
/// service's walks there too). Before, children got the process's root: out of the chroot.
pub fn inherit_thread_fs(creator: u64, child: u64, tgid: u64, flags: u64) {
    if THREAD_MNTS.load(Ordering::Relaxed) == 0 {
        return;
    }
    let e = match THREAD_FS.lock().get(&creator).copied() {
        Some(e) if e.mnt != 0 => e,
        _ => return,
    };
    if flags & CLONE_THREAD == 0 && flags & CLONE_NEWNS == 0 {
        if let Some(p) = super::proc::PROCS.lock().get_mut(&tgid) {
            p.ns.mnt = e.mnt;
        }
    }
    if flags & CLONE_NEWNS == 0 {
        let mut t = THREAD_FS.lock();
        t.insert(child, e);
        thread_mnts_recount(&t);
    }
}

/// w26-k (review 1): whether a thread of its own is in mount namespace `ns` (it keeps it).
fn thread_holds_mnt(ns: u64) -> bool {
    THREAD_MNTS.load(Ordering::Relaxed) != 0 && THREAD_FS.lock().values().any(|e| e.mnt == ns)
}

/// Thread `tid` is gone: so is its own network namespace, unless held otherwise.
pub fn thread_gone(tid: u64) {
    let left = {
        let mut t = THREAD_FS.lock();
        let e = t.remove(&tid);
        thread_mnts_recount(&t);
        e.map_or(0, |e| e.mnt)
    };
    if left != 0 {
        mntns_left(left);
    }
    let gone = THREAD_NET.lock().remove(&tid);
    if let Some((_, net)) = gone {
        net_maybe_gone(net);
    }
}

/// A task `clone` made (`child`, of process `tgid`) by thread `creator`: it takes the
/// creator's own network namespace (a new thread keeps it as its own, a new process as its
/// process's).
pub fn inherit_thread_net(creator: u64, child: u64, tgid: u64, flags: u64) {
    let Some(net) = thread_net_of(creator) else { return };
    if flags & CLONE_THREAD != 0 {
        THREAD_NET.lock().insert(child, (tgid, net));
    } else if flags & CLONE_NEWNET == 0 {
        if let Some(p) = super::proc::PROCS.lock().get_mut(&child) {
            p.ns.net = net;
        }
    }
}

/// The network namespace change in `plan` (taken out of it) when thread `tid` of process
/// `pid` makes it alone.
fn take_thread_net(plan: &mut alloc::vec::Vec<NsChange>, pid: u64, tid: u64) -> Option<u64> {
    if !net_per_thread(pid, tid) {
        return None;
    }
    let i = plan.iter().position(|c| matches!(c, NsChange::Id(NsKind::Net, _)))?;
    match plan.remove(i) {
        NsChange::Id(_, id) => Some(id),
        _ => None,
    }
}

/// The path a bind mount of namespace file `/proc/<rest>` serves: a new pin of the
/// namespaces it names (`None`: not a namespace file of anything that exists).
pub fn pin_path(rest: &str) -> Option<String> {
    let (target, file) = split(rest)?;
    let kind = file.strip_prefix("ns/")?;
    flag_of(kind)?;
    let ns = ns_of(target)?;
    let n = NEXT_PIN.fetch_add(1, Ordering::Relaxed);
    PINS.lock().insert(n, Pin { ns });
    Some(alloc::format!("/proc/{}/ns/{}", PIN_BASE + n, kind))
}

/// w26-k (review 1): whether namespace file path `rest` (after `/proc/`) names a number only
/// the kernel hands out (a pin's, [`PIN_BASE`], or an opened network namespace's,
/// [`NETREF_BASE`]): accepted only as the kernel wrote it (a descriptor's path, a mount's),
/// never as a caller typed it (that would reach any namespace without a look).
pub fn names_kernel_number(rest: &str) -> bool {
    let who = rest.split('/').next().unwrap_or("");
    who.parse::<u64>().is_ok_and(|n| n >= PIN_BASE)
}

/// The pin a served path names (`/proc/<PIN_BASE + n>/ns/...`).
pub fn pin_of_path(served: &str) -> Option<u64> {
    let rest = served.strip_prefix("/proc/")?;
    let n: u64 = rest.split('/').next()?.parse().ok()?;
    (n >= PIN_BASE).then(|| n - PIN_BASE)
}

/// Drops the pins no mount table holds (`held`: the pins the tables serve); their network
/// namespaces may be gone.
pub fn pins_sweep(held: &alloc::collections::BTreeSet<u64>) {
    let gone: alloc::vec::Vec<u64> = {
        let mut p = PINS.lock();
        let dead: alloc::vec::Vec<u64> = p.keys().filter(|k| !held.contains(k)).copied().collect();
        dead.iter().filter_map(|k| p.remove(k)).map(|x| x.ns.net).collect()
    };
    for net in gone {
        net_maybe_gone(net);
    }
}

/// The inode number of namespace file `/proc/<rest>` (a process's, a thread's, a pin's).
pub fn ns_ino_of_rest(rest: &str) -> Option<u64> {
    let (target, file) = split(rest)?;
    ns_ino_of(target, file.strip_prefix("ns/")?)
}

/// Whether pins exist (a sweep has work).
pub fn any_pins() -> bool {
    !PINS.lock().is_empty()
}

/// The network namespace a namespace descriptor `fd` of the caller names (`IFLA_NET_NS_FD`),
/// for lx-net.
pub fn net_of_fd(fds: &crate::fs::FdTable, fd: u64) -> Result<u64, i64> {
    let (target, kinds) = ns_fd_target(fds, fd, 0)?;
    if super::pidfd::pid_in(fds, fd).is_none() && kinds != CLONE_NEWNET {
        return Err(EINVAL);
    }
    ns_of(target).map(|n| n.net).ok_or(ESRCH)
}
/// Thread `tid` of process `pid`'s network namespace.
pub fn net_of_task(tid: u64, pid: u64) -> u64 {
    thread_net_of(tid).unwrap_or_else(|| super::proc::PROCS.lock().get(&pid).map_or(0, |p| p.ns.net))
}

/// The network namespaces whose `net.ipv4.ip_forward` is 1.
static IP_FORWARD: Mutex<alloc::collections::BTreeSet<u64>> = Mutex::new(alloc::collections::BTreeSet::new());

/// `/proc/sys/net/ipv4/ip_forward`'s text in namespace `net`.
pub fn ip_forward_text(net: u64) -> String {
    String::from(if IP_FORWARD.lock().contains(&net) { "1\n" } else { "0\n" })
}

/// A write to `/proc/sys/net/ipv4/ip_forward` by the calling thread: `CAP_NET_ADMIN` over its
/// network namespace (in the initial user namespace, or the one owning it); "0" or "1"
/// (Linux takes any number: not 0 is 1). The bytes taken, or `-EPERM`, `-EINVAL`.
pub fn write_ip_forward(data: &[u8]) -> i64 {
    const CAP_NET_ADMIN: u64 = 1 << 12;
    let net = net_id();
    let Some((effective, in_userns)) = crate::task::with_current_task_mut(|t| (t.caps.effective, t.caps.in_userns)) else { return EPERM };
    let ok = if in_userns { net_caps_current() & CAP_NET_ADMIN != 0 } else { effective & CAP_NET_ADMIN != 0 };
    if !ok {
        return EPERM;
    }
    let text = core::str::from_utf8(data).unwrap_or("").trim();
    let Ok(v) = text.parse::<i64>() else { return EINVAL };
    let on = v != 0;
    let changed = {
        let mut f = IP_FORWARD.lock();
        if on { f.insert(net) } else { f.remove(&net) }
    };
    if changed {
        let h = crate::lx::svc::host_of(crate::ipc::protocol::LXS_NET);
        if h != 0 {
            crate::lx::note_to(h, crate::ipc::protocol::LX_NOTE_NETFWD, net, on as u64, 0);
        }
    }
    data.len() as i64
}

/// Network namespace `ns` is gone: its switch goes too.
pub fn ip_forward_gone(ns: u64) {
    IP_FORWARD.lock().remove(&ns);
}
// w26-k end
