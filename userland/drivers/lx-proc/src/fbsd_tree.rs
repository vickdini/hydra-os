//! # FreeBSD's sysctl tree: names, OIDs, formats (wave 12 stage 2, Group FS)
//!
//! The part of lx-proc's `sysctl` that depends only on its inputs (host-tested in
//! `tests/host-w12-fs`): the table of nodes FreeBSD's C library, `sysctl(8)`, `ps`, `top`,
//! `df`, `uname` and friends ask for (`docs/personality-design.md` 4.4), the meta nodes'
//! walks (`{0,1}` name, `{0,2}` next, `{0,3}` name to OID, `{0,4}` format), and the answer
//! convention of `__sysctl`. The values are made in `fbsd.rs` (by name); constants are here.
//!
//! OIDs are FreeBSD's where FreeBSD gives the node a fixed number (`<sys/sysctl.h>`); nodes
//! FreeBSD numbers at boot (`OID_AUTO`) get numbers from 0x1000 on, which name-to-OID hands
//! out and every other call takes back. The `net.*` branch is lx-net's (Group FN): the
//! kernel sends those names there, and [`next`] stops before it.

use alloc::string::String;
use alloc::vec::Vec;

/// `CTLTYPE_NODE`.
pub const T_NODE: u32 = 1;
/// `CTLTYPE_INT`.
pub const T_INT: u32 = 2;
/// `CTLTYPE_STRING`.
pub const T_STRING: u32 = 3;
/// `CTLTYPE_S64`.
pub const T_S64: u32 = 4;
/// `CTLTYPE_OPAQUE` (`CTLTYPE_STRUCT`).
pub const T_OPAQUE: u32 = 5;
/// `CTLTYPE_UINT`.
pub const T_UINT: u32 = 6;
/// `CTLTYPE_LONG`.
pub const T_LONG: u32 = 7;
/// `CTLTYPE_ULONG`.
pub const T_ULONG: u32 = 8;
/// `CTLTYPE_U64`.
pub const T_U64: u32 = 9;
/// `CTLFLAG_RD`.
pub const F_RD: u32 = 0x8000_0000;
/// `CTLFLAG_WR`.
pub const F_WR: u32 = 0x4000_0000;

/// A constant value of a node, or one the service makes ([`V::Dyn`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V {
    /// An `int`.
    I(i32),
    /// A `long`.
    L(i64),
    /// A string (the answer has its NUL).
    S(&'static str),
    /// Made by the service from the kernel's facts (by the node's name).
    Dyn,
}

/// One leaf of the tree.
#[derive(Clone, Copy, Debug)]
pub struct Node {
    /// Its name (`kern.ostype`).
    pub name: &'static str,
    /// Its OID.
    pub oid: &'static [u32],
    /// `CTLTYPE_*`.
    pub kind: u32,
    /// `sysctl(8)`'s format (`"I"`, `"LU"`, `"A"`, `"S,timeval"`, ...).
    pub fmt: &'static str,
    /// The value.
    pub v: V,
    /// It takes more OID words after its own (`kern.proc.pid.<pid>`): a handler node,
    /// which `sysctl -a` does not list.
    pub args: bool,
}

const fn n(name: &'static str, oid: &'static [u32], kind: u32, fmt: &'static str, v: V) -> Node {
    Node { name, oid, kind, fmt, v, args: false }
}
const fn h(name: &'static str, oid: &'static [u32], fmt: &'static str) -> Node {
    Node { name, oid, kind: T_NODE, fmt, v: V::Dyn, args: true }
}

// wave12 CT begin: vfs.conflist
/// The file system types `vfs.conflist` lists: the FreeBSD names vfs-server's `statfs`
/// answers give (`hydra_rt::fbsd::fstypename`), FreeBSD's type numbers, `VFCF_*` flags
/// (`VFCF_SYNTHETIC` 0x80000 for the pseudo file systems, `VFCF_JAIL` 0x400000 unused).
pub const VFS_TYPES: &[(&str, i32, i32)] = &[
    ("zfs", 222, 0),
    ("tmpfs", 135, 0),
    ("procfs", 2, 0x80000),
    ("sysfs", 236, 0x80000),
    ("devfs", 113, 0x80000),
    ("fusefs", 237, 0),
    ("ext2fs", 6, 0),
    ("cgroup2", 238, 0x80000),
    ("efivarfs", 239, 0x80000),
    ("nullfs", 41, 0),
];

/// `sizeof(struct xvfsconf)`: `vfc_vfsops` 0, `vfc_name[16]` 8, `vfc_typenum` 24,
/// `vfc_refcount` 28, `vfc_flags` 32, `vfc_next` 40.
pub const XVFSCONF: usize = 48;

/// `vfs.conflist`: one `struct xvfsconf` per type of [`VFS_TYPES`] (no kernel pointers).
pub fn xvfsconf_list() -> Vec<u8> {
    let mut v = Vec::with_capacity(VFS_TYPES.len() * XVFSCONF);
    for (name, num, flags) in VFS_TYPES {
        let mut b = [0u8; XVFSCONF];
        let nb = name.as_bytes();
        b[8..8 + nb.len().min(15)].copy_from_slice(&nb[..nb.len().min(15)]);
        b[24..28].copy_from_slice(&num.to_le_bytes());
        b[32..36].copy_from_slice(&flags.to_le_bytes());
        v.extend_from_slice(&b);
    }
    v
}
// wave12 CT end

/// FreeBSD's release (`kern.osrelease`).
pub const OSRELEASE: &str = "15.1-RELEASE";
/// `kern.osreldate`.
pub const OSRELDATE: i32 = 1_501_000;
/// `kern.usrstack`: the top of the main stack (`memory::vm::STACK_TOP`).
pub const USRSTACK: i64 = 0x0000_7FFF_FFFF_F000;
/// `FSCALE` (`kern.fscale`, `vm.loadavg`, `ki_pctcpu`).
pub const FSCALE: i32 = 2048;
/// `kern.ccpu`: FreeBSD's decay of `ki_pctcpu`, `exp(-1/20)` in `FSCALE`.
pub const CCPU: i32 = 1948;

use V::{Dyn, I, L, S};

/// The leaves, by name (any order; [`next`] walks them by OID).
pub const NODES: &[Node] = &[
    // kern (CTL_KERN 1)
    n("kern.ostype", &[1, 1], T_STRING, "A", S("FreeBSD")),
    n("kern.osrelease", &[1, 2], T_STRING, "A", S(OSRELEASE)),
    n("kern.osrevision", &[1, 3], T_INT, "I", I(199_506)),
    n("kern.version", &[1, 4], T_STRING, "A", S("FreeBSD 15.1-RELEASE Hydra\n")),
    n("kern.maxvnodes", &[1, 5], T_INT, "I", I(262_144)),
    n("kern.maxproc", &[1, 6], T_INT, "I", I(32_768)),
    n("kern.maxfiles", &[1, 7], T_INT, "I", I(1_048_576)),
    n("kern.argmax", &[1, 8], T_INT, "I", I(262_144)),
    n("kern.securelevel", &[1, 9], T_INT, "I", I(-1)),
    n("kern.hostname", &[1, 10], T_STRING, "A", Dyn),
    n("kern.hostid", &[1, 11], T_UINT, "IU", I(0)),
    n("kern.clockrate", &[1, 12], T_OPAQUE, "S,clockinfo", Dyn),
    h("kern.proc", &[1, 14], "N"),
    n("kern.posix1version", &[1, 17], T_INT, "I", I(200_809)),
    n("kern.ngroups", &[1, 18], T_INT, "I", I(1023)),
    n("kern.job_control", &[1, 19], T_INT, "I", I(1)),
    n("kern.saved_ids", &[1, 20], T_INT, "I", I(1)),
    n("kern.boottime", &[1, 21], T_OPAQUE, "S,timeval", Dyn),
    n("kern.domainname", &[1, 22], T_STRING, "A", Dyn),
    n("kern.osreldate", &[1, 24], T_INT, "I", I(OSRELDATE)),
    n("kern.bootfile", &[1, 26], T_STRING, "A", S("/boot/kernel/kernel")),
    n("kern.maxfilesperproc", &[1, 27], T_INT, "I", I(1_048_576)),
    n("kern.maxprocperuid", &[1, 28], T_INT, "I", I(32_768)),
    n("kern.usrstack", &[1, 33], T_ULONG, "LU", L(USRSTACK)),
    n("kern.logsigexit", &[1, 34], T_INT, "I", I(1)),
    n("kern.iov_max", &[1, 35], T_INT, "I", I(1024)),
    n("kern.hostuuid", &[1, 36], T_STRING, "A", Dyn),
    n("kern.arandom", &[1, 37], T_OPAQUE, "", Dyn),
    n("kern.smp.cpus", &[1, 0x1001, 1], T_INT, "I", Dyn),
    n("kern.smp.maxid", &[1, 0x1001, 2], T_INT, "I", Dyn),
    n("kern.smp.maxcpus", &[1, 0x1001, 3], T_INT, "I", I(256)),
    n("kern.smp.cores", &[1, 0x1001, 4], T_INT, "I", Dyn),
    n("kern.smp.threads_per_core", &[1, 0x1001, 5], T_INT, "I", I(1)),
    n("kern.sched.cpusetsize", &[1, 0x1002, 1], T_INT, "I", I(128)),
    n("kern.sched.cpusetsizemin", &[1, 0x1002, 2], T_INT, "I", I(8)),
    n("kern.sched.name", &[1, 0x1002, 3], T_STRING, "A", S("ULE")),
    n("kern.ccpu", &[1, 0x1003], T_INT, "I", I(CCPU)),
    n("kern.fscale", &[1, 0x1004], T_INT, "I", I(FSCALE)),
    n("kern.lastpid", &[1, 0x1005], T_INT, "I", Dyn),
    n("kern.pid_max", &[1, 0x1006], T_INT, "I", I(99_999)),
    n("kern.cp_time", &[1, 0x1007], T_ULONG, "LU", Dyn),
    n("kern.cp_times", &[1, 0x1008], T_ULONG, "LU", Dyn),
    n("kern.ps_arg_cache_limit", &[1, 0x1009], T_ULONG, "LU", L(4096)),
    n("kern.module_path", &[1, 0x100a], T_STRING, "A", S("/boot/kernel;/boot/modules")),
    n("kern.vm_guest", &[1, 0x100b], T_STRING, "A", S("none")),
    n("kern.ident", &[1, 0x100c], T_STRING, "A", S("HYDRA")),
    h("kern.devname", &[1, 0x100d], "A"),
    n("kern.stackprot", &[1, 0x100e], T_INT, "I", I(7)),
    n("kern.timecounter.hardware", &[1, 0x100f, 1], T_STRING, "A", S("TSC")),
    n("kern.timecounter.choice", &[1, 0x100f, 2], T_STRING, "A", S("TSC(1000) dummy(-1000000)")),
    n("kern.osrelease_major", &[1, 0x1010], T_INT, "I", I(15)),
    // vm (CTL_VM 2)
    n("vm.vmtotal", &[2, 1], T_OPAQUE, "S,vmtotal", Dyn),
    n("vm.loadavg", &[2, 2], T_OPAQUE, "S,loadavg", Dyn),
    n("vm.v_free_min", &[2, 3], T_UINT, "IU", I(4096)),
    n("vm.overcommit", &[2, 12], T_INT, "I", I(0)),
    n("vm.nswapdev", &[2, 0x1001], T_INT, "I", I(0)),
    n("vm.swap_total", &[2, 0x1002], T_U64, "QU", L(0)),
    n("vm.kmem_size", &[2, 0x1003], T_ULONG, "LU", Dyn),
    n("vm.dmmax", &[2, 0x1004], T_INT, "I", I(32)),
    h("vm.swap_info", &[2, 0x1005], "S,xswdev"),
    n("vm.stats.vm.v_page_size", &[2, 0x1000, 1, 1], T_UINT, "IU", I(4096)),
    n("vm.stats.vm.v_page_count", &[2, 0x1000, 1, 2], T_UINT, "IU", Dyn),
    n("vm.stats.vm.v_free_count", &[2, 0x1000, 1, 3], T_UINT, "IU", Dyn),
    n("vm.stats.vm.v_active_count", &[2, 0x1000, 1, 4], T_UINT, "IU", Dyn),
    n("vm.stats.vm.v_inactive_count", &[2, 0x1000, 1, 5], T_UINT, "IU", Dyn),
    n("vm.stats.vm.v_laundry_count", &[2, 0x1000, 1, 6], T_UINT, "IU", I(0)),
    n("vm.stats.vm.v_wire_count", &[2, 0x1000, 1, 7], T_UINT, "IU", Dyn),
    n("vm.stats.vm.v_cache_count", &[2, 0x1000, 1, 8], T_UINT, "IU", I(0)),
    n("vm.stats.vm.v_free_target", &[2, 0x1000, 1, 9], T_UINT, "IU", I(8192)),
    n("vm.stats.vm.v_free_min", &[2, 0x1000, 1, 10], T_UINT, "IU", I(4096)),
    n("vm.stats.vm.v_free_reserved", &[2, 0x1000, 1, 11], T_UINT, "IU", I(1024)),
    n("vm.stats.vm.v_inactive_target", &[2, 0x1000, 1, 12], T_UINT, "IU", I(12288)),
    n("vm.stats.vm.v_swappgsin", &[2, 0x1000, 1, 13], T_U64, "QU", L(0)),
    n("vm.stats.vm.v_swappgsout", &[2, 0x1000, 1, 14], T_U64, "QU", L(0)),
    n("vm.stats.vm.v_swtch", &[2, 0x1000, 1, 15], T_U64, "QU", L(0)),
    n("vm.stats.vm.v_trap", &[2, 0x1000, 1, 16], T_U64, "QU", L(0)),
    n("vm.stats.vm.v_syscall", &[2, 0x1000, 1, 17], T_U64, "QU", L(0)),
    n("vm.stats.vm.v_intr", &[2, 0x1000, 1, 18], T_U64, "QU", L(0)),
    n("vm.stats.vm.v_soft", &[2, 0x1000, 1, 19], T_U64, "QU", L(0)),
    n("vm.stats.vm.v_vm_faults", &[2, 0x1000, 1, 20], T_U64, "QU", L(0)),
    n("vm.stats.vm.v_forks", &[2, 0x1000, 1, 21], T_U64, "QU", L(0)),
    n("vm.stats.vm.v_user_wire_count", &[2, 0x1000, 1, 22], T_UINT, "IU", I(0)),
    // vfs (CTL_VFS 3)
    n("vfs.bufspace", &[3, 0x1000], T_LONG, "L", L(0)),
    n("vfs.numvnodes", &[3, 0x1001], T_LONG, "L", L(1024)),
    // wave12 CT: getvfsbyname(3) reads it (bsdtar asks for every file's file system)
    n("vfs.conflist", &[3, 0x1002], T_OPAQUE, "S,xvfsconf", Dyn),
    // hw (CTL_HW 6)
    n("hw.machine", &[6, 1], T_STRING, "A", S("amd64")),
    n("hw.model", &[6, 2], T_STRING, "A", S("Hydra virtual CPU")),
    n("hw.ncpu", &[6, 3], T_INT, "I", Dyn),
    n("hw.byteorder", &[6, 4], T_INT, "I", I(1234)),
    n("hw.physmem", &[6, 5], T_ULONG, "LU", Dyn),
    n("hw.usermem", &[6, 6], T_ULONG, "LU", Dyn),
    n("hw.pagesize", &[6, 7], T_INT, "I", I(4096)),
    n("hw.floatingpoint", &[6, 10], T_INT, "I", I(1)),
    n("hw.machine_arch", &[6, 11], T_STRING, "A", S("amd64")),
    n("hw.realmem", &[6, 12], T_ULONG, "LU", Dyn),
    n("hw.pagesizes", &[6, 0x1000], T_OPAQUE, "S,pagesizes", Dyn),
    n("hw.availpages", &[6, 0x1001], T_S64, "Q", Dyn),
    n("hw.clockrate", &[6, 0x1002], T_INT, "I", I(2000)),
    // user (CTL_USER 8): sysconf(3) and getconf(1)
    n("user.cs_path", &[8, 1], T_STRING, "A", S("/usr/bin:/bin:/usr/sbin:/sbin")),
    n("user.bc_base_max", &[8, 2], T_INT, "I", I(99)),
    n("user.bc_dim_max", &[8, 3], T_INT, "I", I(2048)),
    n("user.bc_scale_max", &[8, 4], T_INT, "I", I(99)),
    n("user.bc_string_max", &[8, 5], T_INT, "I", I(1000)),
    n("user.coll_weights_max", &[8, 6], T_INT, "I", I(10)),
    n("user.expr_nest_max", &[8, 7], T_INT, "I", I(32)),
    n("user.line_max", &[8, 8], T_INT, "I", I(2048)),
    n("user.re_dup_max", &[8, 9], T_INT, "I", I(255)),
    n("user.posix2_version", &[8, 10], T_INT, "I", I(199_212)),
    n("user.stream_max", &[8, 19], T_INT, "I", I(20)),
    n("user.tzname_max", &[8, 20], T_INT, "I", I(255)),
    n("user.localbase", &[8, 21], T_STRING, "A", S("/usr/local")),
    // security (an OID FreeBSD numbers at boot)
    // wave13 GFX begin: jails: the caller's jail, the parameters' types (libjail reads them:
    // a string's value is its longest length, a structure's its size; "X." is the
    // `E,jailsys` mode of node X), the old knobs jail(8) still reads
    n("security.jail.jailed", &[0x1100, 1, 1], T_INT, "I", Dyn),
    n("security.jail.param.jid", &[0x1100, 1, 2, 16], T_INT, "I", I(0)),
    n("security.jail.param.parent", &[0x1100, 1, 2, 17], T_INT, "I", I(0)),
    n("security.jail.param.name", &[0x1100, 1, 2, 18], T_STRING, "A", S("256")),
    n("security.jail.param.path", &[0x1100, 1, 2, 19], T_STRING, "A", S("1024")),
    n("security.jail.param.securelevel", &[0x1100, 1, 2, 20], T_INT, "I", I(0)),
    n("security.jail.param.osreldate", &[0x1100, 1, 2, 21], T_INT, "I", I(0)),
    n("security.jail.param.osrelease", &[0x1100, 1, 2, 22], T_STRING, "A", S("32")),
    n("security.jail.param.enforce_statfs", &[0x1100, 1, 2, 23], T_INT, "I", I(0)),
    n("security.jail.param.devfs_ruleset", &[0x1100, 1, 2, 24], T_INT, "I", I(0)),
    n("security.jail.param.persist", &[0x1100, 1, 2, 25], T_INT, "B", I(0)),
    n("security.jail.param.vnet", &[0x1100, 1, 2, 26], T_INT, "E,jailsys", I(0)),
    n("security.jail.param.dying", &[0x1100, 1, 2, 27], T_INT, "B", I(0)),
    n("security.jail.param.children.cur", &[0x1100, 1, 2, 28, 1], T_INT, "I", I(0)),
    n("security.jail.param.children.max", &[0x1100, 1, 2, 28, 2], T_INT, "I", I(0)),
    n("security.jail.param.host.", &[0x1100, 1, 2, 29, 0], T_INT, "E,jailsys", I(0)),
    n("security.jail.param.host.hostname", &[0x1100, 1, 2, 29, 1], T_STRING, "A", S("256")),
    n("security.jail.param.host.domainname", &[0x1100, 1, 2, 29, 2], T_STRING, "A", S("256")),
    n("security.jail.param.host.hostuuid", &[0x1100, 1, 2, 29, 3], T_STRING, "A", S("64")),
    n("security.jail.param.host.hostid", &[0x1100, 1, 2, 29, 4], T_ULONG, "LU", L(0)),
    n("security.jail.param.cpuset.id", &[0x1100, 1, 2, 30, 1], T_INT, "I", I(0)),
    n("security.jail.param.ip4.", &[0x1100, 1, 2, 31, 0], T_INT, "E,jailsys", I(0)),
    n("security.jail.param.ip4.addr", &[0x1100, 1, 2, 31, 1], T_OPAQUE, "S,in_addr", L(4)),
    n("security.jail.param.ip4.saddrsel", &[0x1100, 1, 2, 31, 2], T_INT, "B", I(0)),
    n("security.jail.param.ip6.", &[0x1100, 1, 2, 32, 0], T_INT, "E,jailsys", I(0)),
    n("security.jail.param.ip6.addr", &[0x1100, 1, 2, 32, 1], T_OPAQUE, "S,in6_addr", L(16)),
    n("security.jail.param.ip6.saddrsel", &[0x1100, 1, 2, 32, 2], T_INT, "B", I(0)),
    n("security.jail.param.sysvmsg.", &[0x1100, 1, 2, 33, 0], T_INT, "E,jailsys", I(0)),
    n("security.jail.param.sysvsem.", &[0x1100, 1, 2, 34, 0], T_INT, "E,jailsys", I(0)),
    n("security.jail.param.sysvshm.", &[0x1100, 1, 2, 35, 0], T_INT, "E,jailsys", I(0)),
    n("security.jail.param.allow.set_hostname", &[0x1100, 1, 2, 36, 1], T_INT, "B", I(0)),
    n("security.jail.param.allow.sysvipc", &[0x1100, 1, 2, 36, 2], T_INT, "B", I(0)),
    n("security.jail.param.allow.raw_sockets", &[0x1100, 1, 2, 36, 3], T_INT, "B", I(0)),
    n("security.jail.param.allow.chflags", &[0x1100, 1, 2, 36, 4], T_INT, "B", I(0)),
    n("security.jail.param.allow.quotas", &[0x1100, 1, 2, 36, 5], T_INT, "B", I(0)),
    n("security.jail.param.allow.socket_af", &[0x1100, 1, 2, 36, 6], T_INT, "B", I(0)),
    n("security.jail.param.allow.mlock", &[0x1100, 1, 2, 36, 7], T_INT, "B", I(0)),
    n("security.jail.param.allow.reserved_ports", &[0x1100, 1, 2, 36, 8], T_INT, "B", I(0)),
    n("security.jail.param.allow.read_msgbuf", &[0x1100, 1, 2, 36, 9], T_INT, "B", I(0)),
    n("security.jail.param.allow.unprivileged_proc_debug", &[0x1100, 1, 2, 36, 10], T_INT, "B", I(0)),
    n("security.jail.param.allow.unprivileged_parent_tampering", &[0x1100, 1, 2, 36, 11], T_INT, "B", I(0)),
    n("security.jail.param.allow.suser", &[0x1100, 1, 2, 36, 12], T_INT, "B", I(0)),
    n("security.jail.param.allow.nfsd", &[0x1100, 1, 2, 36, 13], T_INT, "B", I(0)),
    n("security.jail.param.allow.extattr", &[0x1100, 1, 2, 36, 14], T_INT, "B", I(0)),
    n("security.jail.param.allow.adjtime", &[0x1100, 1, 2, 36, 15], T_INT, "B", I(0)),
    n("security.jail.param.allow.settime", &[0x1100, 1, 2, 36, 16], T_INT, "B", I(0)),
    n("security.jail.param.allow.routing", &[0x1100, 1, 2, 36, 17], T_INT, "B", I(0)),
    n("security.jail.param.allow.setaudit", &[0x1100, 1, 2, 36, 18], T_INT, "B", I(0)),
    n("security.jail.param.allow.mount.", &[0x1100, 1, 2, 36, 19, 0], T_INT, "B", I(0)),
    n("security.jail.param.allow.mount.devfs", &[0x1100, 1, 2, 36, 19, 1], T_INT, "B", I(0)),
    n("security.jail.param.allow.mount.fdescfs", &[0x1100, 1, 2, 36, 19, 2], T_INT, "B", I(0)),
    n("security.jail.param.allow.mount.nullfs", &[0x1100, 1, 2, 36, 19, 3], T_INT, "B", I(0)),
    n("security.jail.param.allow.mount.procfs", &[0x1100, 1, 2, 36, 19, 4], T_INT, "B", I(0)),
    n("security.jail.param.allow.mount.tmpfs", &[0x1100, 1, 2, 36, 19, 5], T_INT, "B", I(0)),
    n("security.jail.param.allow.mount.zfs", &[0x1100, 1, 2, 36, 19, 6], T_INT, "B", I(0)),
    n("security.jail.param.meta", &[0x1100, 1, 2, 37], T_STRING, "A", S("4096")),
    n("security.jail.param.env", &[0x1100, 1, 2, 38], T_STRING, "A", S("4096")),
    n("security.jail.jail_max_af_ips", &[0x1100, 1, 3], T_UINT, "IU", I(255)),
    n("security.jail.set_hostname_allowed", &[0x1100, 1, 4], T_INT, "I", I(1)),
    n("security.jail.socket_unixiproute_only", &[0x1100, 1, 5], T_INT, "I", I(1)),
    n("security.jail.sysvipc_allowed", &[0x1100, 1, 6], T_INT, "I", I(0)),
    n("security.jail.enforce_statfs", &[0x1100, 1, 7], T_INT, "I", I(2)),
    n("security.jail.allow_raw_sockets", &[0x1100, 1, 8], T_INT, "I", I(0)),
    n("security.jail.chflags_allowed", &[0x1100, 1, 9], T_INT, "I", I(0)),
    n("security.jail.mount_allowed", &[0x1100, 1, 10], T_INT, "I", I(0)),
    n("security.jail.vnet", &[0x1100, 1, 11], T_INT, "I", Dyn),
    // (feature_present(3): Capsicum, VNET jails, IPv4; kyua's require.config checks them)
    n("kern.trap_enotcap", &[1, 0x1012], 0xa, "CU", Dyn), // (a SYSCTL_BOOL, CTLTYPE_U8: capsicum-test reads it: no SIGTRAP on ENOTCAPABLE)
    n("kern.features.security_capabilities", &[1, 0x1011, 1], T_INT, "I", I(1)),
    n("kern.features.security_capability_mode", &[1, 0x1011, 2], T_INT, "I", I(1)),
    n("kern.features.vimage", &[1, 0x1011, 3], T_INT, "I", I(1)),
    n("kern.features.inet", &[1, 0x1011, 4], T_INT, "I", I(1)),
    // wave13 GFX end
    n("security.bsd.see_other_uids", &[0x1100, 2, 1], T_INT, "I", I(1)),
    n("security.bsd.map_at_zero", &[0x1100, 2, 2], T_INT, "I", I(0)),
];

/// The `kern.proc` operations (the word after `{1, 14}`).
pub mod kp {
    /// All processes (with `INC_THREAD`: every thread).
    pub const ALL: u32 = 0;
    /// Process `arg`.
    pub const PID: u32 = 1;
    /// Process group `arg`.
    pub const PGRP: u32 = 2;
    /// Session `arg`.
    pub const SESSION: u32 = 3;
    /// Controlling terminal `arg`.
    pub const TTY: u32 = 4;
    /// Effective user `arg`.
    pub const UID: u32 = 5;
    /// Real user `arg`.
    pub const RUID: u32 = 6;
    /// The arguments of `arg`.
    pub const ARGS: u32 = 7;
    /// All processes, no threads.
    pub const PROC: u32 = 8;
    /// The ABI's name.
    pub const SV_NAME: u32 = 9;
    /// Real group `arg`.
    pub const RGID: u32 = 10;
    /// Effective group `arg`.
    pub const GID: u32 = 11;
    /// The executable's path.
    pub const PATHNAME: u32 = 12;
    /// Flag: one entry per thread.
    pub const INC_THREAD: u32 = 16;
    /// wave13 FC: the open descriptors (`struct kinfo_file` each, packed).
    pub const FILEDESC: u32 = 33;
    /// The groups.
    pub const GROUPS: u32 = 34;
    /// The environment.
    pub const ENV: u32 = 35;
    /// The release date the program was built for.
    pub const OSREL: u32 = 40;
}

/// The names of `kern.proc`'s operations (`kern.proc.pid.12`).
pub const KP_NAMES: &[(&str, u32)] = &[
    ("all", kp::ALL),
    ("pid", kp::PID),
    ("pgrp", kp::PGRP),
    ("session", kp::SESSION),
    ("tty", kp::TTY),
    ("uid", kp::UID),
    ("ruid", kp::RUID),
    ("args", kp::ARGS),
    ("proc", kp::PROC),
    ("sv_name", kp::SV_NAME),
    ("rgid", kp::RGID),
    ("gid", kp::GID),
    ("pathname", kp::PATHNAME),
    ("groups", kp::GROUPS),
    ("filedesc", kp::FILEDESC), // wave13 FC
    ("env", kp::ENV),
    ("osrel", kp::OSREL),
];

/// The leaf named `name` (no NUL).
pub fn by_name(name: &[u8]) -> Option<&'static Node> {
    NODES.iter().find(|n| n.name.as_bytes() == name)
}

/// The leaf whose OID `oid` is (or, for a handler node, starts with), and the words after
/// its own.
pub fn by_oid(oid: &[u32]) -> Option<(&'static Node, &[u32])> {
    NODES.iter().find_map(|n| {
        if n.oid == oid {
            Some((n, &oid[oid.len()..]))
        } else if n.args && oid.len() > n.oid.len() && &oid[..n.oid.len()] == n.oid {
            Some((n, &oid[n.oid.len()..]))
        } else {
            None
        }
    })
}

/// Name to OID (`{0, 3}`, `sysctlnametomib`): a leaf, an inner node (a prefix of leaves'
/// names at a dot), or a handler node followed by numbers (`kern.proc.pid.12`).
pub fn name_to_oid(name: &[u8]) -> Option<Vec<u32>> {
    let name = name.split(|&c| c == 0).next().unwrap_or(&[]);
    if name.is_empty() {
        return None;
    }
    if let Some(n) = by_name(name) {
        return Some(n.oid.to_vec());
    }
    // An inner node: the first leaf below it gives the OID's prefix
    let depth = name.split(|&c| c == b'.').count();
    for n in NODES {
        let nb = n.name.as_bytes();
        if nb.len() > name.len() && nb.starts_with(name) && nb[name.len()] == b'.' && n.oid.len() > depth - 1 {
            return Some(n.oid[..depth].to_vec());
        }
    }
    // A handler node and numbers after it
    for n in NODES.iter().filter(|n| n.args) {
        let nb = n.name.as_bytes();
        if name.len() > nb.len() && name.starts_with(nb) && name[nb.len()] == b'.' {
            let mut o = n.oid.to_vec();
            for (i, part) in name[nb.len() + 1..].split(|&c| c == b'.').enumerate() {
                // (kern.proc's operations by name first: `kern.proc.pid.12`)
                let named = if i == 0 && n.name == "kern.proc" { KP_NAMES.iter().find(|k| k.0.as_bytes() == part).map(|k| k.1) } else { None };
                o.push(match named {
                    Some(v) => v,
                    None => parse_num(part)?,
                });
            }
            return Some(o);
        }
    }
    None
}

/// The number in `s` (decimal; `-1` as `u32::MAX`, as an `int` OID word).
fn parse_num(s: &[u8]) -> Option<u32> {
    let (neg, d) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    if d.is_empty() || d.len() > 10 || !d.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let v: u64 = d.iter().fold(0, |a, &c| a * 10 + (c - b'0') as u64);
    if v > u32::MAX as u64 {
        return None;
    }
    Some(if neg { (v as u32).wrapping_neg() } else { v as u32 })
}

/// OID to name (`{0, 1}`): a leaf's, an inner node's, or a handler node's with its numbers.
pub fn oid_to_name(oid: &[u32]) -> Option<String> {
    if let Some((n, rest)) = by_oid(oid) {
        let mut s = String::from(n.name);
        for (i, w) in rest.iter().enumerate() {
            s.push('.');
            match KP_NAMES.iter().find(|k| k.1 == *w) {
                Some(k) if i == 0 && n.name == "kern.proc" => s.push_str(k.0),
                _ => s.push_str(&alloc::format!("{}", *w as i32)),
            }
        }
        return Some(s);
    }
    // An inner node: the first `oid.len()` names of a leaf below it
    let leaf = NODES.iter().find(|n| n.oid.len() > oid.len() && &n.oid[..oid.len()] == oid)?;
    Some(leaf.name.split('.').take(oid.len()).collect::<Vec<_>>().join("."))
}

/// The format of `oid` (`{0, 4}`): `CTLTYPE_*` with the access flags, and the format text.
pub fn format(oid: &[u32]) -> Option<(u32, &'static str)> {
    if let Some((n, rest)) = by_oid(oid) {
        if n.args && !rest.is_empty() {
            return Some((T_OPAQUE | F_RD, if n.fmt == "N" { "" } else { n.fmt }));
        }
        let wr = if n.name == "kern.hostname" || n.name == "kern.domainname" { F_WR } else { 0 };
        return Some((n.kind | F_RD | wr, n.fmt));
    }
    NODES.iter().any(|n| n.oid.len() > oid.len() && &n.oid[..oid.len()] == oid).then_some((T_NODE | F_RD, "N"))
}

/// The leaf after `oid` in OID order (`{0, 2}`, `sysctl -a`): handler nodes are skipped,
/// as FreeBSD skips nodes without a value; `None` at the end.
pub fn next(oid: &[u32]) -> Option<&'static [u32]> {
    // (an inner node's OID is a prefix of its leaves', which are greater than it: its first
    // leaf comes next)
    NODES.iter().filter(|n| !n.args && n.oid > oid).map(|n| n.oid).min()
}

/// `__sysctl`'s answer convention for a value of `len` bytes: `old` = whether a buffer was
/// given, `cap` = `*oldlenp` (`None`: no `oldlenp`). Answers (bytes to copy, the length to
/// write back to `*oldlenp`, `ENOMEM`): no buffer: nothing copied, the full length; a buffer
/// too small (or no `oldlenp` at all, FreeBSD's `oldlen` 0): what fits and `ENOMEM` (FK
/// review item 4).
pub fn fit(len: usize, old: bool, cap: Option<usize>) -> (usize, usize, bool) {
    if !old {
        return (0, len, false);
    }
    let c = cap.unwrap_or(0);
    if c < len {
        (c, c, len > 0)
    } else {
        (len, len, false)
    }
}

/// A FreeBSD signal number as the internal (Linux) one (`procctl`'s `PROC_PDEATHSIG_CTL`).
pub fn sig_from_fbsd(s: u32) -> Option<u32> {
    Some(match s {
        0..=6 | 8 | 9 | 11 | 13 | 14 | 15 => s,
        7 => 0,   // SIGEMT: none
        10 => 7,  // SIGBUS
        12 => 31, // SIGSYS
        16 => 23, // SIGURG
        17 => 19, // SIGSTOP
        18 => 20, // SIGTSTP
        19 => 18, // SIGCONT
        20 => 17, // SIGCHLD
        21 => 21, // SIGTTIN
        22 => 22, // SIGTTOU
        23 => 29, // SIGIO
        24..=28 => s, // SIGXCPU, SIGXFSZ, SIGVTALRM, SIGPROF, SIGWINCH
        29 => 0,  // SIGINFO: none
        30 => 10, // SIGUSR1
        31 => 12, // SIGUSR2
        32 => 32, // SIGTHR
        65..=126 => s - 31, // real-time signals (FreeBSD SIGRTMIN 65, Linux 34)
        _ => return None,
    })
}

/// The internal signal number as FreeBSD's.
pub fn sig_to_fbsd(s: u32) -> u32 {
    (0..=126).find(|&f| sig_from_fbsd(f) == Some(s) && (s != 0 || f == 0)).unwrap_or(0)
}

/// The FreeBSD terminal name of Linux device number `rdev` (`kern.devname`): `pts/N`,
/// `console`, `ttyvN`.
pub fn devname(rdev: u64) -> Option<String> {
    let (major, minor) = (((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff), (rdev & 0xff) | ((rdev >> 12) & !0xff));
    match (major, minor) {
        (136..=143, m) => Some(alloc::format!("pts/{}", (major - 136) * 256 + m)),
        (5, 1) => Some(String::from("console")),
        (4, m) if m < 64 => Some(alloc::format!("ttyv{}", m)),
        (5, 2) => Some(String::from("ptmx")),
        _ => None,
    }
}
