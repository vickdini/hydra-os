//! # FreeBSD's `sysctl` and `procctl` in lx-proc (wave 12 stage 2, Group FS)
//!
//! The kernel sends FreeBSD's `__sysctl` and `__sysctlbyname` here as the Hydra-private
//! numbers `LX_FBSD_SYSCTL`/`LX_FBSD_SYSCTLBYNAME` (the FreeBSD arguments unchanged, `pers`
//! 2; names under `net.` go to lx-net instead), and `procctl` as `LX_FBSD_PROCCTL`. The tree
//! (names, OIDs, formats, the meta nodes' walks, the answer convention) is [`crate::fbsd_tree`];
//! this file makes the values from the kernel's facts: the info primitives `/proc` uses
//! (`LX_INFO_SYS`, `LX_INFO_TASK`, `LX_INFO_ARGS`, `LX_INFO_PROCX`) and the process
//! primitives (op 75: the host name, groups, `procctl`'s attributes).
//!
//! **`kern.proc`** (`ps`, `top`, `pgrep`, libkvm) answers FreeBSD's 1,088-byte
//! `struct kinfo_proc` ([`hydra_rt::fbsd::KinfoProc`]) per process the caller sees (Linux
//! processes too: one system): `KERN_PROC_ALL`/`_PROC`/`_PID`/`_PGRP`/`_SESSION`/`_UID`/
//! `_RUID`/`_RGID`/`_GID` (and `_INC_THREAD`, one entry per thread), `_ARGS`, `_ENV`,
//! `_PATHNAME`, `_GROUPS`, `_SV_NAME`, `_OSREL`, and (wave13 FC) `_FILEDESC` (`struct
//! kinfo_file` per descriptor plus the working directory, root and program: `kinfo_getfile`,
//! `procstat -f`). `ki_pctcpu` (wave13 FC) is FreeBSD's decayed CPU share ([`pct`]); the
//! controlling terminal (`ki_tdev`, `ki_tpgid`) comes from tty-server.

use alloc::vec::Vec;

use hydra_rt::fbsd::{self as fl, KinfoProc};
use hydra_rt::protocol::*;
use hydra_rt::svcrt::Cx;
use hydra_rt::sys;

use crate::fbsd_tree::{self as t, kp, Node, V};

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;

/// Clock ticks per second of `LxTaskInfo`'s times.
const HZ: u64 = 100;
/// `stathz` of `kern.cp_time` (FreeBSD's ticks of the CPU states).
const STATHZ: u64 = 128;

/// Serves a FreeBSD call (`None`: not one of this file's numbers).
pub fn serve(cx: &Cx) -> Option<i64> {
    // (review: a Linux task reaching these numbers gets ENOSYS, not the FreeBSD code)
    if matches!(cx.nr, LX_FBSD_SYSCTL | LX_FBSD_SYSCTLBYNAME | LX_FBSD_PROCCTL) && !fl::private_call_allowed(cx.nr, cx.c.pers) {
        return Some(-38);
    }
    let r = match cx.nr {
        LX_FBSD_SYSCTL => sysctl(cx),
        LX_FBSD_SYSCTLBYNAME => sysctlbyname(cx),
        LX_FBSD_PROCCTL => procctl(cx),
        _ => return None,
    };
    Some(r.unwrap_or_else(|e| e))
}

// ----------------------------------------------------------------------
// __sysctl, __sysctlbyname
// ----------------------------------------------------------------------

/// `__sysctl(name, namelen, old, oldlenp, new, newlen)`.
fn sysctl(cx: &Cx) -> Result<i64, i64> {
    let [name, namelen, old, oldlenp, new, newlen] = cx.args;
    if !(2..=24).contains(&namelen) {
        return Err(EINVAL);
    }
    let b = cx.copy_in(name, namelen as usize * 4)?;
    let oid: Vec<u32> = b.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let out = Out { cx, old, oldlenp };
    if oid[0] == 0 {
        return meta(cx, &oid, &out, new, newlen);
    }
    let (node, rest) = t::by_oid(&oid).ok_or(ENOENT)?;
    value(cx, node, rest, &out, new, newlen)
}

/// `__sysctlbyname(name, namelen, old, oldlenp, new, newlen)`.
fn sysctlbyname(cx: &Cx) -> Result<i64, i64> {
    let [name, namelen, old, oldlenp, new, newlen] = cx.args;
    if namelen == 0 || namelen > 1024 {
        return Err(EINVAL);
    }
    let n = cx.copy_in(name, namelen as usize)?;
    let oid = t::name_to_oid(&n).ok_or(ENOENT)?;
    let out = Out { cx, old, oldlenp };
    let (node, rest) = t::by_oid(&oid).ok_or(EISDIR)?;
    value(cx, node, rest, &out, new, newlen)
}

/// The meta nodes `{0, ...}`: name, next, name to OID, format, description.
fn meta(cx: &Cx, oid: &[u32], out: &Out, new: u64, newlen: u64) -> Result<i64, i64> {
    let rest = &oid[2..];
    match oid[1] {
        // {0, 1, oid...}: its name
        1 => {
            let s = t::oid_to_name(rest).ok_or(ENOENT)?;
            out.bytes(&cstr(s.as_bytes()))
        }
        // {0, 2, oid...} / {0, 7, ...} (next, also without skipping): the next leaf
        2 | 7 => {
            let n = t::next(rest).ok_or(ENOENT)?;
            out.bytes(&words(n))
        }
        // {0, 3}: name to OID (the name is the "new" value)
        3 => {
            if new == 0 || newlen == 0 || newlen > 1024 {
                return Err(if new == 0 { EINVAL } else { ENOENT });
            }
            let n = cx.copy_in(new, newlen as usize)?;
            let o = t::name_to_oid(&n).ok_or(ENOENT)?;
            out.bytes(&words(&o))
        }
        // {0, 4, oid...}: kind and format
        4 => {
            let (kind, fmt) = t::format(rest).ok_or(ENOENT)?;
            let mut b = kind.to_le_bytes().to_vec();
            b.extend_from_slice(&cstr(fmt.as_bytes()));
            out.bytes(&b)
        }
        // {0, 5, oid...}: the description (none here)
        5 => {
            t::format(rest).ok_or(ENOENT)?;
            out.bytes(b"\0")
        }
        _ => Err(ENOENT),
    }
}

/// A NUL-terminated copy of `s`.
fn cstr(s: &[u8]) -> Vec<u8> {
    let mut v = s.to_vec();
    v.push(0);
    v
}

/// OID words as bytes.
fn words(o: &[u32]) -> Vec<u8> {
    o.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Where an answer goes: `old` (0: none) of `*oldlenp` bytes.
struct Out<'a> {
    cx: &'a Cx,
    old: u64,
    oldlenp: u64,
}

impl Out<'_> {
    /// Answers `v` the `sysctl` way ([`t::fit`]).
    fn bytes(&self, v: &[u8]) -> Result<i64, i64> {
        let cap = if self.oldlenp != 0 { Some(u64::from_le_bytes(self.cx.copy_in(self.oldlenp, 8)?[..8].try_into().unwrap()) as usize) } else { None };
        let (n, len, short) = t::fit(v.len(), self.old != 0, cap);
        if n > 0 {
            self.cx.copy_out(self.old, &v[..n])?;
        }
        if self.oldlenp != 0 {
            self.cx.copy_out(self.oldlenp, &(len as u64).to_le_bytes())?;
        }
        if short {
            Err(ENOMEM)
        } else {
            Ok(0)
        }
    }
}

/// The value of leaf `node` (handler words `rest`), and a write of `new` if one is given.
fn value(cx: &Cx, node: &Node, rest: &[u32], out: &Out, new: u64, newlen: u64) -> Result<i64, i64> {
    let writes = new != 0 && newlen != 0;
    if node.args {
        return handler(cx, node, rest, out, new, newlen);
    }
    if !rest.is_empty() {
        return Err(ENOTDIR);
    }
    if writes {
        write(cx, node, new, newlen)?;
        if out.old == 0 {
            return Ok(0);
        }
    }
    let v: Vec<u8> = match node.v {
        V::I(i) => i.to_le_bytes().to_vec(),
        V::L(l) => l.to_le_bytes().to_vec(),
        V::S(s) => cstr(s.as_bytes()),
        V::Dyn => dynamic(cx, node, out)?,
    };
    out.bytes(&v)
}

/// A write to `node`: the host and domain names, under `sethostname`'s rule
/// (`policy::set_uts_name`: `CAP_SYS_ADMIN`, 64 bytes at most); everything else `EPERM`.
fn write(cx: &Cx, node: &Node, new: u64, newlen: u64) -> Result<(), i64> {
    let domain = match node.name {
        "kern.hostname" => false,
        "kern.domainname" => true,
        _ => return Err(EPERM),
    };
    // (FreeBSD's sethostname passes the name with or without its NUL)
    let n = cx.copy_in(new, (newlen as usize).min(65))?;
    let len = n.iter().position(|&c| c == 0).unwrap_or(n.len());
    match crate::policy::set_uts_name(&crate::Sys { req: cx.id }, &crate::CallerMem(cx), new, len as u64, domain) {
        0 => Ok(()),
        e => Err(e),
    }
}

/// The kernel's system facts.
fn sysinfo(what: u64) -> Result<LxSysInfo, i64> {
    let mut s = LxSysInfo::default();
    sys::lx_obj(LX_INFO_SYS, &mut s as *mut LxSysInfo as u64, what, core::mem::size_of::<LxSysInfo>() as u64)?; // wave15 GD: our size
    Ok(s)
}

// wave13 GFX begin
/// The caller's jail (0: none) and whether it has a network namespace of its own.
fn jail_facts(cx: &Cx) -> Result<(u64, bool), i64> {
    let mut io = LxProcIo::EMPTY;
    sys::lx_obj(LX_OBJ_PROCID, cx.id, LXP_NS_GET, &mut io as *mut LxProcIo as u64)?;
    Ok((io.a[13], io.a[13] != 0 && io.a[3] != 0))
}
// wave13 GFX end

/// The caller's UTS names: (host, domain).
fn uts(cx: &Cx) -> Result<(Vec<u8>, Vec<u8>), i64> {
    let mut io = LxProcIo::EMPTY;
    sys::lx_obj(LX_OBJ_PROCID, cx.id, LXP_UTS_GET, &mut io as *mut LxProcIo as u64)?;
    let name = |b: &[u8]| b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())].to_vec();
    Ok((name(&io.b[0..65]), name(&io.b[65..130])))
}

/// A random 64-bit word (`rdrand`, mixed with the time stamp counter if it fails).
fn random_u64() -> u64 {
    let mut v: u64 = 0;
    let mut ok: u8 = 0;
    for _ in 0..10 {
        // SAFETY: rdrand has no memory operands; every x86-64 CPU Hydra runs on has it
        unsafe { core::arch::asm!("rdrand {v}", "setc {ok}", v = out(reg) v, ok = out(reg_byte) ok, options(nomem, nostack)) };
        if ok != 0 {
            return v;
        }
    }
    // SAFETY: rdtsc reads the time stamp counter
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ v
}

/// The value of a [`V::Dyn`] leaf.
fn dynamic(cx: &Cx, node: &Node, out: &Out) -> Result<Vec<u8>, i64> {
    let int = |v: i64| (v as i32).to_le_bytes().to_vec();
    let long = |v: u64| v.to_le_bytes().to_vec();
    let s = || sysinfo(0);
    let mem = || sysinfo(LX_INFO_SYS_MEM);
    let pages = |kib: u64| (kib / 4) as i64;
    Ok(match node.name {
        "kern.hostname" => cstr(&uts(cx)?.0),
        // wave13 GFX: the caller's jail (LXP_NS_GET's a[13]) and whether it has its own stack
        "security.jail.jailed" => int((jail_facts(cx)?.0 != 0) as i64),
        "security.jail.vnet" => int(jail_facts(cx)?.1 as i64),
        "kern.trap_enotcap" => alloc::vec![0u8],
        "kern.domainname" => cstr(&uts(cx)?.1),
        "kern.hostuuid" => cstr(b"00000000-0000-0000-0000-000000000000"),
        "kern.clockrate" => [HZ as i32, (1_000_000 / HZ) as i32, 0, STATHZ as i32, STATHZ as i32].iter().flat_map(|v| v.to_le_bytes()).collect(),
        "kern.boottime" => {
            let bt = s()?.boot_time;
            [bt, 0].iter().flat_map(|v| v.to_le_bytes()).collect()
        }
        "kern.arandom" => {
            // As many random bytes as asked for, up to 256
            let want = if out.oldlenp != 0 { u64::from_le_bytes(cx.copy_in(out.oldlenp, 8)?[..8].try_into().unwrap()).min(256) as usize } else { 256 };
            let mut v = Vec::with_capacity(want + 8);
            while v.len() < want {
                v.extend_from_slice(&random_u64().to_le_bytes());
            }
            v.truncate(want);
            v
        }
        "kern.smp.cpus" | "hw.ncpu" | "kern.smp.cores" => int(s()?.ncpu.max(1) as i64),
        "kern.smp.maxid" => int(s()?.ncpu.max(1) as i64 - 1),
        "kern.lastpid" => int(s()?.last_pid as i64),
        "kern.cp_time" | "kern.cp_times" => {
            let si = sysinfo(LX_INFO_SYS_CPU)?;
            let n = (si.ncpu as usize).clamp(1, si.cpu.len());
            // CPUSTATES: user, nice, system, interrupt, idle (stathz ticks)
            let conv = |t: u64| t * STATHZ / HZ;
            let state = |c: &[u64; 3]| [conv(c[0]), 0, conv(c[1]), 0, conv(c[2])];
            if node.name == "kern.cp_time" {
                let mut sum = [0u64; 5];
                for c in &si.cpu[..n] {
                    for (a, b) in sum.iter_mut().zip(state(c)) {
                        *a += b;
                    }
                }
                sum.iter().flat_map(|v| v.to_le_bytes()).collect()
            } else {
                si.cpu[..n].iter().flat_map(|c| state(c)).flat_map(|v| v.to_le_bytes()).collect()
            }
        }
        "vm.loadavg" => {
            let l = sysinfo(LX_INFO_SYS_CPU)?.load;
            let mut b: Vec<u8> = l.iter().flat_map(|v| (*v as u32).to_le_bytes()).collect();
            b.extend_from_slice(&[0; 4]);
            b.extend_from_slice(&(t::FSCALE as u64).to_le_bytes());
            b
        }
        "vm.vmtotal" => alloc::vec![0u8; 88],
        "vfs.conflist" => t::xvfsconf_list(), // wave12 CT
        "vm.kmem_size" | "hw.physmem" | "hw.realmem" => long(mem()?.mem_total.saturating_mul(1024)),
        "hw.usermem" => {
            let m = mem()?;
            long(m.mem_total.saturating_sub(m.mem_total.saturating_sub(m.mem_free).saturating_sub(m.cached)).saturating_mul(1024))
        }
        "hw.availpages" => (pages(mem()?.mem_total)).to_le_bytes().to_vec(),
        "hw.pagesizes" => [4096u64, 0x20_0000, 0x4000_0000].iter().flat_map(|v| v.to_le_bytes()).collect(),
        "vm.stats.vm.v_page_count" => (pages(mem()?.mem_total) as u32).to_le_bytes().to_vec(),
        "vm.stats.vm.v_free_count" => (pages(mem()?.mem_free) as u32).to_le_bytes().to_vec(),
        "vm.stats.vm.v_inactive_count" => (pages(mem()?.reclaimable) as u32).to_le_bytes().to_vec(),
        "vm.stats.vm.v_active_count" => {
            let m = mem()?;
            (pages(m.mem_total.saturating_sub(m.mem_free).saturating_sub(m.reclaimable)) as u32 / 2).to_le_bytes().to_vec()
        }
        "vm.stats.vm.v_wire_count" => {
            let m = mem()?;
            (pages(m.mem_total.saturating_sub(m.mem_free).saturating_sub(m.reclaimable)) as u32 / 2).to_le_bytes().to_vec()
        }
        _ => return Err(ENOENT),
    })
}

// ----------------------------------------------------------------------
// Handler nodes: kern.proc, kern.devname
// ----------------------------------------------------------------------

fn handler(cx: &Cx, node: &Node, rest: &[u32], out: &Out, new: u64, newlen: u64) -> Result<i64, i64> {
    match node.name {
        "kern.proc" => kern_proc(cx, rest, out, new, newlen),
        "kern.devname" => {
            // The device number is the new value; answers its name
            if new == 0 || newlen != 8 {
                return Err(EINVAL);
            }
            let d = u64::from_le_bytes(cx.copy_in(new, 8)?[..8].try_into().unwrap());
            let name = t::devname(dev_from_fbsd(d)).ok_or(ENOENT)?;
            let out2 = Out { cx, old: out.old, oldlenp: out.oldlenp };
            out2.bytes(&cstr(name.as_bytes()))
        }
        _ => Err(ENOENT),
    }
}

/// A FreeBSD `dev_t` as Linux's (the inverse of `hydra_rt::fbsd::dev_to_fbsd`).
pub fn dev_from_fbsd(d: u64) -> u64 {
    let major = ((d >> 32) & 0xffff_ff00) | ((d >> 8) & 0xff);
    let minor = ((d >> 24) & 0xff00) | (d & 0xffff_00ff);
    ((major & 0xfff) << 8) | ((major & !0xfff) << 32) | (minor & 0xff) | ((minor & !0xff) << 12)
}

/// The facts of process `pid` (0: the caller) as the caller names it, its thread `tid`.
fn task(cx: &Cx, pid: u64, tid: u64) -> Result<LxTaskInfo, i64> {
    if pid > i32::MAX as u64 || tid > i32::MAX as u64 {
        return Err(ESRCH);
    }
    let mut i = LxTaskInfo::default();
    sys::lx_obj(LX_INFO_TASK, cx.id, pid | tid << 32, &mut i as *mut LxTaskInfo as u64)?;
    Ok(i)
}

/// A buffer answer of `LX_INFO_PROCX` operation `what` about `pid`.
fn procx(cx: &Cx, what: u64, pid: u64, arg: u64) -> Result<Vec<u8>, i64> {
    let mut cap = 4096usize;
    loop {
        let mut v = alloc::vec![0u8; cap];
        let mut io = LxProcxIo { pid, tid: 0, arg, buf: v.as_mut_ptr() as u64, cap: cap as u64, out: [0; 11] };
        let n = sys::lx_obj(LX_INFO_PROCX, cx.id, what, &mut io as *mut LxProcxIo as u64)? as usize;
        if n <= cap {
            v.truncate(n);
            return Ok(v);
        }
        if n > 16 << 20 {
            return Err(EINVAL);
        }
        cap = n.next_power_of_two();
    }
}

/// A buffer answer of `LX_INFO_ARGS` about `pid` (`env`: the environment).
fn args(cx: &Cx, pid: u64, env: bool) -> Result<Vec<u8>, i64> {
    let mut cap = 4096usize;
    let w = pid | if env { LX_INFO_ARGS_ENV } else { 0 };
    loop {
        let mut v = alloc::vec![0u8; cap];
        let n = sys::lx_obj(LX_INFO_ARGS, cx.id, w | (cap as u64) << 32, v.as_mut_ptr() as u64)? as usize;
        if n <= cap {
            v.truncate(n);
            return Ok(v);
        }
        if n > 4 << 20 {
            return Err(EINVAL);
        }
        cap = n.next_power_of_two();
    }
}

/// The processes the caller sees (their IDs as it names them).
fn pids(cx: &Cx) -> Result<Vec<u32>, i64> {
    let b = procx(cx, LX_PX_PIDS, 0, 0)?;
    Ok(b.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect())
}

/// The `struct kinfo_proc` of a process's facts `i` (`boot`: the boot time).
pub fn kinfo(i: &LxTaskInfo, boot: u64) -> KinfoProc {
    let comm = &i.comm[..i.comm.iter().position(|&c| c == 0).unwrap_or(16)];
    let start_ticks = i.start;
    let st = fl::kstat_of(i.state as u8);
    let sleeping = st == fl::kstat::SSLEEP;
    KinfoProc {
        pid: i.pid as u32,
        ppid: i.ppid as u32,
        pgid: i.pgid as u32,
        tpgid: 0,
        sid: i.sid as u32,
        uid: i.ids[1],
        ruid: i.ids[0],
        svuid: i.ids[2],
        rgid: i.ids[3],
        svgid: i.ids[5],
        groups: alloc::vec![i.ids[4]],
        size: i.vsize,
        rssize: i.rss_anon + i.rss_file,
        tsize: 0,
        dsize: i.rss_anon,
        ssize: 0,
        pctcpu: 0, // (wave13 FC: filled by `pct` in `kern_proc`)
        runtime_us: (i.utime + i.stime) * (1_000_000 / HZ),
        start: (boot + start_ticks / HZ, (start_ticks % HZ) * (1_000_000 / HZ)),
        utime_us: i.utime * (1_000_000 / HZ),
        stime_us: i.stime * (1_000_000 / HZ),
        maxrss_kb: (i.rss_anon + i.rss_file) * 4,
        flag: fl::P_INMEM,
        kiflag: if i.sid == i.pid { fl::KI_SLEADER } else { 0 },
        stat: st,
        nice: i.nice as i8,
        wmesg: if sleeping { b"select".to_vec() } else { Vec::new() },
        login: Vec::new(),
        comm: comm.to_vec(),
        tdev: fl::NODEV,
        numthreads: i.threads as u32,
        jid: i.jail, // wave13 GFX
        tid: i.tid as u32,
        lastcpu: 0,
        pri: [3, 120, 120, 120],
        tdname: comm.to_vec(),
        tdflags: if sleeping { fl::TDF_SINTR } else { 0 },
    }
}

/// `kern.proc.<op>[.<arg>]`.
fn kern_proc(cx: &Cx, rest: &[u32], out: &Out, new: u64, newlen: u64) -> Result<i64, i64> {
    let (op, arg) = match rest {
        [op] => (*op, None),
        [op, a] => (*op, Some(*a)),
        _ => return Err(EINVAL),
    };
    let threads = op & kp::INC_THREAD != 0;
    let base = op & !kp::INC_THREAD;
    // The caller's own process for an argument of -1 (FreeBSD: "curproc" for some ops)
    let pid_arg = |a: Option<u32>| -> Result<u64, i64> {
        match a {
            Some(u32::MAX) | Some(0) => Ok(0),
            Some(p) if (p as i32) > 0 => Ok(p as u64),
            _ => Err(EINVAL),
        }
    };
    match base {
        kp::ARGS | kp::ENV => {
            let pid = pid_arg(arg)?;
            if new != 0 && newlen != 0 {
                // setproctitle: accepted (the kernel's argument area stays)
                return Ok(0);
            }
            let v = args(cx, pid, base == kp::ENV).map_err(|e| if e == -13 { EPERM } else { e })?;
            out.bytes(&v)
        }
        kp::PATHNAME => {
            let pid = pid_arg(arg)?;
            let mut v = procx(cx, LX_PX_LINK, pid, 0)?;
            v.push(0);
            out.bytes(&v)
        }
        kp::SV_NAME => {
            pid_arg(arg)?;
            out.bytes(b"FreeBSD ELF64\0")
        }
        // wave13 FC begin: the open descriptors (kinfo_getfile)
        kp::FILEDESC => {
            let pid = pid_arg(arg)?;
            let v = filedesc(cx, pid)?;
            if out.old == 0 {
                let len = v.len() + 4 * kinfo::KINFO_FILE_SIZE;
                if out.oldlenp != 0 {
                    cx.copy_out(out.oldlenp, &(len as u64).to_le_bytes())?;
                }
                return Ok(0);
            }
            out.bytes(&v)
        }
        // wave13 FC end
        kp::OSREL => {
            if new != 0 && newlen != 0 {
                return Ok(0); // (rtld writes it once: ignored)
            }
            out.bytes(&t::OSRELDATE.to_le_bytes())
        }
        kp::GROUPS => {
            let pid = pid_arg(arg)?;
            let i = task(cx, pid, 0)?;
            let mut g = alloc::vec![i.ids[4]];
            let mut buf = [0u32; 64];
            let mut io = LxProcIo::EMPTY;
            io.a[0] = if pid == 0 { 0 } else { i.pid };
            io.a[1] = buf.as_mut_ptr() as u64;
            io.a[2] = buf.len() as u64;
            if let Ok(n) = sys::lx_obj(LX_OBJ_PROCID, cx.id, LXP_GROUPS_GET, &mut io as *mut LxProcIo as u64) {
                g.extend(buf[..(n as usize).min(64)].iter().copied().filter(|x| *x != i.ids[4]));
            }
            out.bytes(&g.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>())
        }
        kp::ALL | kp::PROC | kp::PID | kp::PGRP | kp::SESSION | kp::TTY | kp::UID | kp::RUID | kp::RGID | kp::GID => {
            if new != 0 && newlen != 0 {
                return Err(EPERM);
            }
            let si = sysinfo(0)?;
            let (boot, now_ns) = (si.boot_time, si.now_ns);
            let list: Vec<u32> = if base == kp::PID { alloc::vec![pid_arg(arg)? as u32] } else { pids(cx)? };
            let mut v: Vec<u8> = Vec::with_capacity(list.len() * fl::KINFO_PROC_SIZE);
            for p in list {
                let Ok(i) = task(cx, p as u64, 0) else {
                    if base == kp::PID {
                        return Err(ESRCH);
                    }
                    continue;
                };
                let a = arg.unwrap_or(0);
                let keep = match base {
                    kp::PGRP => i.pgid as u32 == a,
                    kp::SESSION => i.sid as u32 == a,
                    kp::TTY => false,
                    kp::UID => i.ids[1] == a,
                    kp::RUID => i.ids[0] == a,
                    kp::RGID => i.ids[3] == a,
                    kp::GID => i.ids[4] == a,
                    _ => true,
                };
                if !keep {
                    continue;
                }
                let mut k = kinfo(&i, boot);
                // wave13 FC: the decayed CPU share and the controlling terminal
                k.pctcpu = pct::share(i.pid, 0, (i.utime + i.stime) * (1_000_000_000 / HZ), i.start * (1_000_000_000 / HZ), now_ns);
                if let Some((dev, fg)) = ctty::of(cx, &i) {
                    k.tdev = dev;
                    k.tpgid = fg;
                    k.flag |= fl::P_CONTROLT;
                    k.kiflag |= fl::KI_CTTY;
                }
                if threads && i.threads > 1 {
                    let tids = procx(cx, LX_PX_TASKS, i.pid, 0).unwrap_or_default();
                    for tid in tids.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())) {
                        let mut kt = k.clone();
                        kt.tid = tid;
                        if let Ok(ti) = task(cx, i.pid, tid as u64) {
                            kt.stat = fl::kstat_of(ti.state as u8);
                            kt.runtime_us = (ti.utime + ti.stime) * (1_000_000 / HZ);
                            kt.tdname = ti.comm[..ti.comm.iter().position(|&c| c == 0).unwrap_or(16)].to_vec();
                        }
                        v.extend_from_slice(&kt.bytes());
                    }
                } else {
                    v.extend_from_slice(&k.bytes());
                }
            }
            if out.old == 0 {
                // Room for a few more (FreeBSD's estimate has slack too)
                let len = v.len() + 4 * fl::KINFO_PROC_SIZE;
                if out.oldlenp != 0 {
                    cx.copy_out(out.oldlenp, &(len as u64).to_le_bytes())?;
                }
                return Ok(0);
            }
            out.bytes(&v)
        }
        _ => Err(ENOENT),
    }
}

// wave13 FC begin
// ----------------------------------------------------------------------
// kern.proc.filedesc
// ----------------------------------------------------------------------

/// The kernel's pure `struct kinfo_file` file.
#[path = "../../../../src/personality/fbsd_kinfo.rs"]
#[allow(dead_code)]
pub mod kinfo;

/// `kern.proc.filedesc.<pid>`: the program, working directory and root, then every open
/// descriptor, each a packed `struct kinfo_file` (FreeBSD's order: text, cwd, root, files).
fn filedesc(cx: &Cx, pid: u64) -> Result<Vec<u8>, i64> {
    let mut v = Vec::new();
    let perm = |e: i64| if e == -13 { EPERM } else { e };
    for (fd, which) in [(kinfo::fdt::TEXT, 0u64), (kinfo::fdt::CWD, 1), (kinfo::fdt::ROOT, 2)] {
        if let Ok(p) = procx(cx, LX_PX_LINK, pid, which) {
            v.extend_from_slice(&kinfo::special(fd, &p).bytes(true));
        }
    }
    let fds = procx(cx, LX_PX_FDS, pid, 0).map_err(perm)?;
    for fd in fds.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())) {
        let Ok(link) = procx(cx, LX_PX_FDLINK, pid, fd as u64) else { continue };
        let mut io = LxProcxIo { pid, tid: 0, arg: fd as u64, buf: 0, cap: 0, out: [0; 11] };
        let (pos, flags, ino) = match sys::lx_obj(LX_INFO_PROCX, cx.id, LX_PX_FDINFO, &mut io as *mut LxProcxIo as u64) {
            Ok(_) => (io.out[0], io.out[1], io.out[3]),
            Err(_) => (0, 2, 0),
        };
        let mut k = kinfo::from_link(fd as i32, &link, flags, pos);
        if k.kftype == kinfo::ty::PROCDESC && io.out[4] != 0 && io.out[4] != u64::MAX {
            k.pid = (io.out[4] - 1) as i32;
        }
        if ino != 0 {
            k.fileid = ino;
        }
        v.extend_from_slice(&k.bytes(true));
    }
    Ok(v)
}

// ----------------------------------------------------------------------
// ki_pctcpu
// ----------------------------------------------------------------------

/// FreeBSD's `ki_pctcpu`: a share of one CPU in `FSCALE` units, decayed over about 20 s as
/// the 4BSD scheduler's `ccpu` does (ULE's ten-second window looks much the same in `top`).
/// lx-proc keeps the last runtime it saw of each process; a process seen for the first time
/// gets its lifetime average.
pub mod pct {
    use alloc::collections::BTreeMap;
    use spin::Mutex;

    /// `(pid, tid)` -> (runtime ns, at ns, share).
    static SEEN: Mutex<BTreeMap<(u64, u64), (u64, u64, u32)>> = Mutex::new(BTreeMap::new());
    const MAX: usize = 8192;

    /// The share of `(pid, tid)` with `run_ns` of CPU time so far, started at `start_ns`
    /// (since boot), now `now_ns`.
    pub fn share(pid: u64, tid: u64, run_ns: u64, start_ns: u64, now_ns: u64) -> u32 {
        let mut m = SEEN.lock();
        let prev = m.get(&(pid, tid)).copied();
        let v = hydra_rt::fbsd::pctcpu_next(prev, run_ns, start_ns, now_ns);
        if m.len() >= MAX && prev.is_none() {
            // (forget the entries not looked at for the longest time)
            let mut old: alloc::vec::Vec<((u64, u64), u64)> = m.iter().map(|(k, v)| (*k, v.1)).collect();
            old.sort_by_key(|e| e.1);
            for (k, _) in old.into_iter().take(MAX / 4) {
                m.remove(&k);
            }
        }
        m.insert((pid, tid), (run_ns, now_ns, v));
        v
    }
}

// ----------------------------------------------------------------------
// The controlling terminal (ki_tdev, ki_tpgid)
// ----------------------------------------------------------------------

/// The controlling terminal of a process's session, from tty-server
/// ([`LX_TTY_OP_CTTY`] dcall: the session -> the terminal's device number and foreground
/// group), asked once per process listed (no cache: a `kern.proc` answer of N processes makes
/// N direct calls).
pub mod ctty {
    use super::*;

    /// `(device in FreeBSD's encoding, foreground group)` of `i`'s session's terminal.
    pub fn of(_cx: &Cx, i: &LxTaskInfo) -> Option<(u64, u32)> {
        if i.sid == 0 {
            return None;
        }
        let mut out = [0u8; 16];
        let r = hydra_rt::svccall::dcall(LXS_TTY, LX_TTY_OP_CTTY, &i.sid.to_le_bytes(), &mut out);
        if r <= 0 {
            return None;
        }
        let rdev = u64::from_le_bytes(out[0..8].try_into().unwrap());
        let fg = u64::from_le_bytes(out[8..16].try_into().unwrap());
        Some((fl::dev_to_fbsd(rdev), fg as u32))
    }
}
// wave13 FC end

// ----------------------------------------------------------------------
// procctl
// ----------------------------------------------------------------------

/// `procctl(idtype, id, cmd, data)` on the caller or one process (`P_PID`); the common
/// commands, the rest `EINVAL`.
fn procctl(cx: &Cx) -> Result<i64, i64> {
    let [idtype, id, cmd, data, ..] = cx.args;
    // P_PID 0 (the caller or another process by id); P_PGID 2: accepted for the "accept"
    // commands only
    let me = idtype == 0 && (id == 0 || id == cx.c.tgid);
    let int_in = || -> Result<i32, i64> { Ok(i32::from_le_bytes(cx.copy_in(data, 4)?[..4].try_into().unwrap())) };
    let int_out = |v: i32| cx.copy_out(data, &v.to_le_bytes()).map(|_| 0i64);
    let attr = |a: u64, v: u64| -> Result<i64, i64> {
        if !me {
            return Err(EPERM);
        }
        let mut io = LxProcIo::EMPTY;
        io.a[1] = a;
        io.a[2] = v;
        sys::lx_obj(LX_OBJ_PROCID, cx.id, LXP_ATTR_SET, &mut io as *mut LxProcIo as u64).map(|_| 0)
    };
    let flags = || -> Result<u64, i64> {
        let mut io = LxProcIo::EMPTY;
        sys::lx_obj(LX_OBJ_PROCID, cx.id, LXP_TASK_GET, &mut io as *mut LxProcIo as u64)?;
        Ok(io.a[10])
    };
    if data == 0 && !matches!(cmd, 2 | 3) {
        return Err(EFAULT);
    }
    match cmd {
        1 => Ok(0),                                  // PROC_SPROTECT: nothing to protect from
        2 => attr(LXP_ATTR_SUBREAPER, 1),            // PROC_REAP_ACQUIRE
        3 => attr(LXP_ATTR_SUBREAPER, 0),            // PROC_REAP_RELEASE
        4 => {
            // PROC_REAP_STATUS: struct procctl_reaper_status (rs_flags, rs_children,
            // rs_descendants, rs_reaper, rs_pid, 15 spare words)
            let owned = flags()? & LXP_F_SUBREAPER != 0;
            let mut b = [0u8; 80];
            b[0..4].copy_from_slice(&((owned as u32) | if cx.c.tgid == 1 { 2 } else { 0 }).to_le_bytes());
            b[12..16].copy_from_slice(&(if owned { cx.c.tgid as u32 } else { 1 }).to_le_bytes());
            b[16..20].copy_from_slice(&(-1i32).to_le_bytes());
            cx.copy_out(data, &b)?;
            Ok(0)
        }
        5 => Ok(0),                                  // PROC_REAP_GETPIDS: none listed
        7 => match int_in()? {
            // PROC_TRACE_CTL: ENABLE 1, DISABLE 2, DISABLE_EXEC 3 (dumpable)
            1 => attr(LXP_ATTR_DUMPABLE, 1),
            2 | 3 => attr(LXP_ATTR_DUMPABLE, 0),
            _ => Err(EINVAL),
        },
        8 => int_out(0),                             // PROC_TRACE_STATUS: not traced
        9 | 13 | 15 | 17 | 21 => Ok(0),              // TRAPCAP, ASLR, PROTMAX, STACKGAP, WXMAP controls
        10 => int_out(2),                            // PROC_TRAPCAP_STATUS: disabled
        11 => {
            // PROC_PDEATHSIG_CTL
            let s = int_in()?;
            let l = t::sig_from_fbsd(s as u32).ok_or(EINVAL)?;
            attr(LXP_ATTR_PDEATHSIG, l as u64)
        }
        12 => {
            // PROC_PDEATHSIG_STATUS
            let mut io = LxProcIo::EMPTY;
            sys::lx_obj(LX_OBJ_PROCID, cx.id, LXP_TASK_GET, &mut io as *mut LxProcIo as u64)?;
            int_out(t::sig_to_fbsd(io.a[12] as u32) as i32)
        }
        14 | 16 => int_out(3),                       // ASLR, PROTMAX status: no force, inactive
        18 => int_out(2),                            // PROC_STACKGAP_STATUS: disabled
        19 => match int_in()? {
            1 => attr(LXP_ATTR_NNP, 1),              // PROC_NO_NEW_PRIVS_CTL
            _ => Err(EINVAL),
        },
        20 => int_out(if flags()? & LXP_F_NNP != 0 { 1 } else { 2 }), // NO_NEW_PRIVS_STATUS
        22 => int_out(1),                            // PROC_WXMAP_STATUS: permitted
        _ => Err(EINVAL),
    }
}
