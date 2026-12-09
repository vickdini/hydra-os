//! # The macOS personality: `sysctl` (wave 15 stage 1, Group M; wave15 GM)
//!
//! The names macOS's C library, dyld and the base tools ask at start-up (`hw.*`,
//! `kern.ostype`/`osrelease`/`osversion`/`osproductversion`, `kern.argmax`...), answered in
//! the kernel by name ([`sysctlbyname`]) and by number ([`sysctl`], with the `{0, 3}`
//! name-to-number lookup). Stage 2 moves the tree to lx-proc beside FreeBSD's
//! (`LxCall::pers` = 3), with `kern.proc.*`.

use alloc::vec::Vec;

use crate::compat::linux::vfs::{copy_in, copy_out};

const ENOENT: i64 = -2;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const EPERM: i64 = -1;
const EINVAL: i64 = -22;

/// The macOS release Hydra reports (Darling's base: macOS 11, Darwin 20).
pub const OSRELEASE: &str = "20.6.0";
/// `kern.osproductversion`.
pub const OSPRODUCTVERSION: &str = "11.7.10";
/// `kern.osversion` (the build).
pub const OSVERSION: &str = "20G1427";

/// A value of the tree.
enum V {
    I32(i32),
    I64(i64),
    S(&'static str),
    Dyn(fn() -> Vec<u8>),
}

fn ncpu() -> i32 {
    crate::arch::smp::online() as i32
}

fn memsize() -> i64 {
    crate::memory::frame_allocator::FRAME_ALLOCATOR.lock().total_usable_memory() as i64
}

fn hostname() -> Vec<u8> {
    // The caller's UTS namespace's host name
    let (host, _) = crate::compat::linux::extra::uts_names();
    let mut v = Vec::from(host.as_bytes());
    v.push(0);
    v
}

fn boottime() -> Vec<u8> {
    // struct timeval {tv_sec; tv_usec (32 bits, padded)}
    let wall = crate::arch::rtc::wall_base_ns();
    let mut v = Vec::new();
    v.extend_from_slice(&((wall / 1_000_000_000) as i64).to_le_bytes());
    v.extend_from_slice(&0u64.to_le_bytes());
    v
}

fn usrstack() -> Vec<u8> {
    super::mac_abi::STACK_TOP.to_le_bytes().to_vec()
}

/// (name, (CTL_*, number) or (0, 0) when it has no fixed number, value)
const TREE: &[(&str, (i32, i32), V)] = &[
    ("kern.ostype", (1, 1), V::S("Darwin")),
    ("kern.osrelease", (1, 2), V::S(OSRELEASE)),
    ("kern.osrevision", (1, 3), V::I32(199_506)),
    ("kern.version", (1, 4), V::S("Darwin Kernel Version 20.6.0: Hydra OS macOS personality; root:xnu/RELEASE_X86_64")),
    ("kern.maxvnodes", (1, 5), V::I32(263_168)),
    ("kern.maxproc", (1, 6), V::I32(4096)),
    ("kern.maxfiles", (1, 7), V::I32(65_536)),
    ("kern.argmax", (1, 8), V::I32(1_048_576)),
    ("kern.securelevel", (1, 9), V::I32(0)),
    ("kern.hostname", (1, 10), V::Dyn(hostname)),
    ("kern.posix1version", (1, 17), V::I32(200_112)),
    ("kern.ngroups", (1, 18), V::I32(16)),
    ("kern.job_control", (1, 19), V::I32(1)),
    ("kern.saved_ids", (1, 20), V::I32(1)),
    ("kern.boottime", (1, 21), V::Dyn(boottime)),
    ("kern.maxfilesperproc", (1, 29), V::I32(10_240)),
    ("kern.maxprocperuid", (1, 30), V::I32(2048)),
    ("kern.usrstack64", (1, 59), V::Dyn(usrstack)),
    ("kern.osversion", (1, 65), V::S(OSVERSION)),
    ("kern.safeboot", (1, 66), V::I32(0)),
    ("kern.osproductversion", (0, 0), V::S(OSPRODUCTVERSION)),
    ("kern.osproductversioncompat", (0, 0), V::S(OSPRODUCTVERSION)),
    ("kern.iossupportversion", (0, 0), V::S("14.7")),
    ("kern.bootargs", (0, 0), V::S("")),
    ("kern.hv_vmm_present", (0, 0), V::I32(0)),
    ("kern.secure_kernel", (0, 0), V::I32(0)),
    ("kern.willshutdown", (0, 0), V::I32(0)),
    ("kern.num_tasks", (0, 0), V::I32(4096)),
    ("kern.num_threads", (0, 0), V::I32(16_384)),
    // wave15 GN: libsystem_darwin's os_variant (no internal/seed flags) and libc's start-up
    ("kern.osvariant_status", (0, 0), V::I64(0)),
    ("hw.ephemeral_storage", (0, 0), V::I32(0)),
    ("hw.machine", (6, 1), V::S("x86_64")),
    ("hw.model", (6, 2), V::S("HydraOS1,1")),
    ("hw.ncpu", (6, 3), V::Dyn(|| ncpu().to_le_bytes().to_vec())),
    ("hw.byteorder", (6, 4), V::I32(1234)),
    ("hw.physmem", (6, 5), V::Dyn(|| (memsize().min(i32::MAX as i64) as i32).to_le_bytes().to_vec())),
    ("hw.usermem", (6, 6), V::Dyn(|| (memsize().min(i32::MAX as i64) as i32).to_le_bytes().to_vec())),
    ("hw.pagesize", (6, 7), V::I64(4096)),
    ("hw.memsize", (6, 24), V::Dyn(|| memsize().to_le_bytes().to_vec())),
    ("hw.availcpu", (6, 25), V::Dyn(|| ncpu().to_le_bytes().to_vec())),
    ("hw.activecpu", (0, 0), V::Dyn(|| ncpu().to_le_bytes().to_vec())),
    ("hw.physicalcpu", (0, 0), V::Dyn(|| ncpu().to_le_bytes().to_vec())),
    ("hw.physicalcpu_max", (0, 0), V::Dyn(|| ncpu().to_le_bytes().to_vec())),
    ("hw.logicalcpu", (0, 0), V::Dyn(|| ncpu().to_le_bytes().to_vec())),
    ("hw.logicalcpu_max", (0, 0), V::Dyn(|| ncpu().to_le_bytes().to_vec())),
    ("hw.cputype", (0, 0), V::I32(0x0100_0007)),
    ("hw.cpusubtype", (0, 0), V::I32(3)),
    ("hw.cpu64bit_capable", (0, 0), V::I32(1)),
    ("hw.cpufamily", (0, 0), V::I32(0x0F81_7246)), // CPUFAMILY_INTEL_HASWELL
    ("hw.cachelinesize", (0, 0), V::I64(64)),
    ("hw.l1icachesize", (0, 0), V::I64(32_768)),
    ("hw.l1dcachesize", (0, 0), V::I64(32_768)),
    ("hw.l2cachesize", (0, 0), V::I64(262_144)),
    ("hw.l3cachesize", (0, 0), V::I64(3_145_728)),
    ("hw.packages", (0, 0), V::I32(1)),
    ("hw.tbfrequency", (0, 0), V::I64(1_000_000_000)),
    ("hw.optional.x86_64", (0, 0), V::I32(1)),
    ("hw.optional.sse", (0, 0), V::I32(1)),
    ("hw.optional.sse2", (0, 0), V::I32(1)),
    ("hw.optional.sse3", (0, 0), V::I32(1)),
    ("hw.optional.supplementalsse3", (0, 0), V::I32(1)),
    ("hw.optional.sse4_1", (0, 0), V::I32(1)),
    ("hw.optional.sse4_2", (0, 0), V::I32(1)),
    ("hw.optional.arm64", (0, 0), V::I32(0)),
    ("machdep.cpu.brand_string", (0, 0), V::S("Hydra x86_64 processor")),
    ("machdep.cpu.vendor", (0, 0), V::S("GenuineIntel")),
    ("machdep.cpu.core_count", (0, 0), V::Dyn(|| ncpu().to_le_bytes().to_vec())),
    ("machdep.cpu.thread_count", (0, 0), V::Dyn(|| ncpu().to_le_bytes().to_vec())),
    ("sysctl.proc_translated", (0, 0), V::I32(0)),
    ("security.mac.sandbox.sentinel", (0, 0), V::S("")),
    ("vm.loadavg", (2, 2), V::Dyn(|| alloc::vec![0u8; 24])),
    ("vm.swapusage", (0, 0), V::Dyn(|| alloc::vec![0u8; 32])),
    ("vm.overcommit", (0, 0), V::I32(0)),
    ("user.cs_path", (8, 1), V::S("/usr/bin:/bin:/usr/sbin:/sbin")),
];

/// Numbers for names without a fixed one (`{0, 3}` hands them out): 0x1000 + the index.
const DYN_BASE: i32 = 0x1000;

fn value(v: &V) -> Vec<u8> {
    match v {
        V::I32(x) => x.to_le_bytes().to_vec(),
        V::I64(x) => x.to_le_bytes().to_vec(),
        V::S(s) => {
            let mut b = Vec::from(s.as_bytes());
            b.push(0);
            b
        }
        V::Dyn(f) => f(),
    }
}

/// Copies `val` out as `sysctl` does: `old` NULL: the size only; too small: `ENOMEM` with
/// what fits.
fn answer(val: &[u8], old: u64, oldlenp: u64, newp: u64) -> Result<i64, i64> {
    if newp != 0 {
        return Err(EPERM);
    }
    if oldlenp == 0 {
        return Ok(0);
    }
    let lb = copy_in(oldlenp, 8).map_err(|_| EFAULT)?;
    let room = u64::from_le_bytes(lb[0..8].try_into().unwrap()) as usize;
    if old != 0 {
        let n = room.min(val.len());
        copy_out(old, &val[..n]).map_err(|_| EFAULT)?;
        copy_out(oldlenp, &(n as u64).to_le_bytes()).map_err(|_| EFAULT)?;
        if room < val.len() {
            return Err(ENOMEM);
        }
    } else {
        copy_out(oldlenp, &(val.len() as u64).to_le_bytes()).map_err(|_| EFAULT)?;
    }
    Ok(0)
}

/// The tree entry of `name`, or `None`.
fn find(name: &[u8]) -> Option<usize> {
    TREE.iter().position(|(n, _, _)| n.as_bytes() == name)
}

/// `sysctlbyname(name, namelen, old, oldlenp, new, newlen)`.
pub fn sysctlbyname(a: [u64; 6]) -> Result<i64, i64> {
    let len = (a[1] as usize).min(256);
    let mut name = copy_in(a[0], len).map_err(|_| EFAULT)?;
    if let Some(z) = name.iter().position(|&b| b == 0) {
        name.truncate(z);
    }
    let Some(i) = find(&name) else {
        note(&name);
        return Err(ENOENT);
    };
    answer(&value(&TREE[i].2), a[2], a[3], a[4])
}

/// `sysctl(mib, namelen, old, oldlenp, new, newlen)`: by number, and `{0, 3}` (name to
/// number) and `{1, 59}`-style fixed numbers.
pub fn sysctl(a: [u64; 6]) -> Result<i64, i64> {
    let n = a[1] as usize;
    if n < 2 || n > 24 {
        return Err(EINVAL);
    }
    let mb = copy_in(a[0], n * 4).map_err(|_| EFAULT)?;
    let mib: Vec<i32> = mb.chunks(4).map(|c| i32::from_le_bytes(c.try_into().unwrap())).collect();
    if mib[0] == 0 && mib[1] == 3 {
        // name2oid: the name in `new`, the numbers out
        let len = (a[5] as usize).min(256);
        let mut name = copy_in(a[4], len).map_err(|_| EFAULT)?;
        if let Some(z) = name.iter().position(|&b| b == 0) {
            name.truncate(z);
        }
        let Some(i) = find(&name) else {
            note(&name);
            return Err(ENOENT);
        };
        let (top, nr) = TREE[i].1;
        let oid: [i32; 2] = if top == 0 { [0x7FFF, DYN_BASE + i as i32] } else { [top, nr] };
        let mut v = Vec::new();
        v.extend_from_slice(&oid[0].to_le_bytes());
        v.extend_from_slice(&oid[1].to_le_bytes());
        return answer(&v, a[2], a[3], 0);
    }
    let i = if mib[0] == 0x7FFF {
        // (wave15 GM review: a user number below DYN_BASE must not overflow)
        let Some(i) = super::mac_abi::sysctl_dyn_index(mib[1], DYN_BASE, TREE.len()) else { return Err(ENOENT) };
        i
    } else {
        match TREE.iter().position(|(_, id, _)| id.0 == mib[0] && id.1 == mib[1]) {
            Some(i) if n == 2 => i,
            _ => {
                crate::kprintln!("[persona] macOS sysctl {:?}: not here (ENOENT)", &mib[..]);
                return Err(ENOENT);
            }
        }
    };
    answer(&value(&TREE[i].2), a[2], a[3], a[4])
}

fn note(name: &[u8]) {
    crate::kprintln!("[persona] macOS sysctl {}: not here (ENOENT)", core::str::from_utf8(name).unwrap_or("?"));
}
