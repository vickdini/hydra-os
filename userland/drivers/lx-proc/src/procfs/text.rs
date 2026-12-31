//! The text of the `/proc` files lx-proc serves, from the kernel's info primitives (plain
//! Rust, host-tested in `tests/host-w7-40`; wave 10 Group 7b-2 moved it from linux-server).
//! Each layout is the in-kernel copy's (`src/compat/linux/fs.rs`, `limits.rs`), so a file
//! reads the same whoever serves it.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::proto::{LxMapEntry, LxSysInfo, LxTaskInfo, LX_INFO_CPUS, LX_MAP_R, LX_MAP_SHARED, LX_MAP_W, LX_MAP_X};

/// `/proc/version`.
pub const VERSION: &[u8] = b"Linux version 6.8.0-hydra (gcc-13 / rustc-1.80) #1 SMP PREEMPT Hydra Microkernel\n";

/// The `comm` bytes of `i` (up to the first NUL).
pub fn comm(i: &LxTaskInfo) -> &[u8] {
    let n = i.comm.iter().position(|&b| b == 0).unwrap_or(i.comm.len());
    &i.comm[..n]
}

fn comm_str(i: &LxTaskInfo) -> String {
    String::from_utf8_lossy(comm(i)).into_owned()
}

/// `/proc/<pid>/comm`.
pub fn comm_file(i: &LxTaskInfo) -> Vec<u8> {
    let mut v = comm(i).to_vec();
    v.push(b'\n');
    v
}

/// `/proc/<pid>/stat`: the 52 fields of proc(5) (those Hydra does not keep are 0).
pub fn stat(i: &LxTaskInfo) -> Vec<u8> {
    let mut t = String::new();
    let _ = write!(
        t,
        "{} ({}) {} {} {} {} 0 -1 4194304 {} {} {} {} {} {} {} {} {} {} {} 0 {}",
        i.pid,
        comm_str(i),
        i.state as u8 as char,
        i.ppid,
        i.pgid,
        i.sid,
        // w30-n: minflt cminflt majflt cmajflt (fields 10-13)
        i.faults[0],
        i.faults[2],
        i.faults[1],
        i.faults[3],
        i.utime,
        i.stime,
        i.cutime,
        i.cstime,
        20 + i.nice,
        i.nice,
        i.threads,
        i.start
    );
    let _ = write!(t, " {} {}", i.vsize, i.rss_anon + i.rss_file);
    for _ in 25..=52 {
        t.push_str(" 0");
    }
    t.push('\n');
    t.into_bytes()
}

/// `/proc/<pid>/statm` (pages: size resident shared text lib data dt).
pub fn statm(i: &LxTaskInfo) -> Vec<u8> {
    alloc::format!("{} {} {} 0 0 {} 0\n", i.vsize / 4096, i.rss_anon + i.rss_file, i.rss_file, i.rss_anon).into_bytes()
}

/// `id` in each PID namespace the process is in, outermost first (`NStgid`, `NSpid`).
fn ns_ids(i: &LxTaskInfo, id: u64) -> String {
    // wave16 GS: the kernel's numbers from the reader's PID namespace down
    if i.ns_ids_n > 0 {
        let list = if id == i.pid { &i.ns_tgids } else { &i.ns_tids };
        let mut s = String::new();
        for (k, v) in list[..(i.ns_ids_n as usize).min(list.len())].iter().enumerate() {
            let _ = write!(s, "{}{}", if k == 0 { "" } else { "\t" }, v);
        }
        return s;
    }
    let mut s = alloc::format!("{}", id);
    for init in &i.ns_inits[..(i.ns_depth as usize).min(i.ns_inits.len())] {
        let _ = write!(s, "\t{}", if *init == id { 1 } else { id });
    }
    s
}

/// `/proc/<pid>/status` (the fields tools read).
pub fn status(i: &LxTaskInfo) -> Vec<u8> {
    let kib = |pages: u64| pages * 4;
    let ids = i.ids;
    alloc::format!(
        "Name:\t{}\nState:\tR (running)\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nTracerPid:\t{}\nUid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nNStgid:\t{}\nNSpid:\t{}\nVmLck:\t{} kB\n\
VmPeak:\t{} kB\nVmSize:\t{} kB\nVmHWM:\t{} kB\nVmRSS:\t{} kB\nRssAnon:\t{} kB\nRssFile:\t{} kB\nVmSwap:\t0 kB\nCapInh:\t0000000000000000\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t0000000000000000\nNoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\n",
        comm_str(i),
        i.pid,
        i.tid,
        i.ppid,
        i.tracer,
        ids[0],
        ids[1],
        ids[2],
        ids[1],
        ids[3],
        ids[4],
        ids[5],
        ids[4],
        ns_ids(i, i.pid),
        ns_ids(i, i.tid),
        i.locked_kib,
        i.vsize / 1024,
        i.vsize / 1024,
        kib(i.rss_anon + i.rss_file),
        kib(i.rss_anon + i.rss_file),
        kib(i.rss_anon),
        kib(i.rss_file),
        i.caps[1],
        i.caps[0],
        i.caps[2],
        i.nnp,
        i.seccomp & 0xFF,
        i.seccomp >> 8
    )
    .into_bytes()
}

/// The CPUs of `s` that have entries.
fn cpus(s: &LxSysInfo) -> usize {
    (s.ncpu.max(1) as usize).min(LX_INFO_CPUS)
}

/// `/proc/stat`.
pub fn proc_stat(s: &LxSysInfo) -> Vec<u8> {
    let n = cpus(s);
    let line = |name: &str, t: [u64; 3]| alloc::format!("{} {} 0 {} {} 0 0 0 0 0 0\n", name, t[0], t[1], t[2]);
    let total = s.cpu[..n].iter().fold([0u64; 3], |a, t| [a[0] + t[0], a[1] + t[1], a[2] + t[2]]);
    let mut text = line("cpu ", total);
    for (i, t) in s.cpu[..n].iter().enumerate() {
        text.push_str(&line(&alloc::format!("cpu{}", i), *t));
    }
    let _ = write!(text, "intr 0\nctxt 0\nbtime {}\nprocesses {}\nprocs_running {}\nprocs_blocked 0\n", s.boot_time, s.procs, s.running.max(1));
    text.into_bytes()
}

/// `/proc/uptime`: seconds since boot and idle seconds summed over the CPUs.
pub fn uptime(s: &LxSysInfo) -> Vec<u8> {
    // (w26-p review 2: with the time asleep, as Linux's)
    let up = (s.now_ns + s.slept_ns) / 10_000_000;
    let idle: u64 = s.cpu[..cpus(s)].iter().map(|t| t[2]).sum();
    alloc::format!("{}.{:02} {}.{:02}\n", up / 100, up % 100, idle / 100, idle % 100).into_bytes()
}

/// `/proc/loadavg`.
pub fn loadavg(s: &LxSysInfo) -> Vec<u8> {
    let f = |v: u64| alloc::format!("{}.{:02}", v >> 11, ((v & 2047) * 100) >> 11);
    alloc::format!("{} {} {} {}/{} {}\n", f(s.load[0]), f(s.load[1]), f(s.load[2]), s.running, s.tasks, s.last_pid).into_bytes()
}

/// `/proc/meminfo`.
pub fn meminfo(s: &LxSysInfo) -> Vec<u8> {
    let available = (s.mem_free + s.reclaimable).min(s.mem_total);
    let mut text = alloc::format!("MemTotal:       {:8} kB\nMemFree:        {:8} kB\nMemAvailable:   {:8} kB\n", s.mem_total, s.mem_free, available);
    for field in ["Buffers", "Cached", "SwapCached", "SwapTotal", "SwapFree", "Shmem", "SReclaimable", "SUnreclaim"] {
        let v = match field {
            "Cached" => s.cached,
            "SwapTotal" => s.swap_total,
            "SwapFree" => s.swap_free,
            _ => 0,
        };
        let _ = writeln!(text, "{:<16}{:8} kB", alloc::format!("{}:", field), v);
    }
    text.into_bytes()
}

// wave15 GD begin: a complete /proc/cpuinfo (diagnostics stick D1: inxi, lshw, hwinfo)
/// `/proc/cpuinfo` for `n` CPUs, from this CPU's CPUID (all CPUs of a machine are alike).
#[allow(dead_code)] // (the host tests)
pub fn cpuinfo(n: u64) -> Vec<u8> {
    cpuinfo_full(n, 0, 0, &host_cpuid)
}

/// CPUID `leaf`/`sub` on this CPU (ring 3 may run it).
pub fn host_cpuid(leaf: u32, sub: u32) -> [u32; 4] {
    // SAFETY: CPUID exists on every x86_64 CPU (older compilers want the block)
    #[allow(unused_unsafe)]
    let r = unsafe { core::arch::x86_64::__cpuid_count(leaf, sub) };
    [r.eax, r.ebx, r.ecx, r.edx]
}

/// Linux's names of the CPUID feature bits, in its flag order: (leaf, sub-leaf, register
/// (0 eax .. 3 edx), names by bit).
const FLAG_WORDS: &[(u32, u32, usize, &[(u32, &str)])] = &[
    (1, 0, 3, &[(0, "fpu"), (1, "vme"), (2, "de"), (3, "pse"), (4, "tsc"), (5, "msr"), (6, "pae"), (7, "mce"), (8, "cx8"), (9, "apic"), (11, "sep"), (12, "mtrr"), (13, "pge"), (14, "mca"), (15, "cmov"), (16, "pat"), (17, "pse36"), (18, "pn"), (19, "clflush"), (21, "dts"), (22, "acpi"), (23, "mmx"), (24, "fxsr"), (25, "sse"), (26, "sse2"), (27, "ss"), (28, "ht"), (29, "tm"), (30, "ia64"), (31, "pbe")]),
    (0x8000_0001, 0, 3, &[(11, "syscall"), (19, "mp"), (20, "nx"), (22, "mmxext"), (25, "fxsr_opt"), (26, "pdpe1gb"), (27, "rdtscp"), (29, "lm"), (30, "3dnowext"), (31, "3dnow")]),
    (1, 0, 2, &[(0, "pni"), (1, "pclmulqdq"), (2, "dtes64"), (3, "monitor"), (4, "ds_cpl"), (5, "vmx"), (6, "smx"), (7, "est"), (8, "tm2"), (9, "ssse3"), (10, "cid"), (11, "sdbg"), (12, "fma"), (13, "cx16"), (14, "xtpr"), (15, "pdcm"), (17, "pcid"), (18, "dca"), (19, "sse4_1"), (20, "sse4_2"), (21, "x2apic"), (22, "movbe"), (23, "popcnt"), (24, "tsc_deadline_timer"), (25, "aes"), (26, "xsave"), (28, "avx"), (29, "f16c"), (30, "rdrand"), (31, "hypervisor")]),
    (0x8000_0001, 0, 2, &[(0, "lahf_lm"), (1, "cmp_legacy"), (2, "svm"), (3, "extapic"), (4, "cr8_legacy"), (5, "abm"), (6, "sse4a"), (7, "misalignsse"), (8, "3dnowprefetch"), (9, "osvw"), (10, "ibs"), (11, "xop"), (12, "skinit"), (13, "wdt"), (15, "lwp"), (16, "fma4"), (17, "tce"), (19, "nodeid_msr"), (21, "tbm"), (22, "topoext"), (23, "perfctr_core"), (24, "perfctr_nb"), (26, "bpext"), (27, "ptsc"), (28, "perfctr_llc"), (29, "mwaitx")]),
    (7, 0, 1, &[(0, "fsgsbase"), (1, "tsc_adjust"), (2, "sgx"), (3, "bmi1"), (4, "hle"), (5, "avx2"), (7, "smep"), (8, "bmi2"), (9, "erms"), (10, "invpcid"), (11, "rtm"), (12, "cqm"), (14, "mpx"), (15, "rdt_a"), (16, "avx512f"), (17, "avx512dq"), (18, "rdseed"), (19, "adx"), (20, "smap"), (21, "avx512ifma"), (23, "clflushopt"), (24, "clwb"), (25, "intel_pt"), (26, "avx512pf"), (27, "avx512er"), (28, "avx512cd"), (29, "sha_ni"), (30, "avx512bw"), (31, "avx512vl")]),
    (0xD, 1, 0, &[(0, "xsaveopt"), (1, "xsavec"), (2, "xgetbv1"), (3, "xsaves")]),
    (7, 0, 2, &[(1, "avx512vbmi"), (2, "umip"), (3, "pku"), (4, "ospke"), (5, "waitpkg"), (6, "avx512_vbmi2"), (8, "gfni"), (9, "vaes"), (10, "vpclmulqdq"), (11, "avx512_vnni"), (12, "avx512_bitalg"), (14, "avx512_vpopcntdq"), (16, "la57"), (22, "rdpid"), (25, "cldemote"), (27, "movdiri"), (28, "movdir64b")]),
    (7, 0, 3, &[(2, "avx512_4vnniw"), (3, "avx512_4fmaps"), (4, "fsrm"), (8, "avx512_vp2intersect"), (10, "md_clear"), (14, "serialize"), (16, "tsxldtrk"), (18, "pconfig"), (20, "ibt"), (22, "amx_bf16"), (23, "avx512_fp16"), (24, "amx_tile"), (25, "amx_int8"), (28, "flush_l1d"), (29, "arch_capabilities")]),
];

/// The flags line's names for the CPUID answers `cpuid` gives (leaves above the highest
/// basic or extended leaf count as zero).
pub fn cpu_flags(cpuid: &dyn Fn(u32, u32) -> [u32; 4]) -> Vec<&'static str> {
    let max = cpuid(0, 0)[0];
    let max_ext = cpuid(0x8000_0000, 0)[0];
    let q = |leaf: u32, sub: u32| -> [u32; 4] {
        let ok = if leaf >= 0x8000_0000 { leaf <= max_ext && max_ext >= 0x8000_0000 } else { leaf <= max };
        if ok { cpuid(leaf, sub) } else { [0; 4] }
    };
    let mut out = Vec::new();
    for &(leaf, sub, reg, names) in FLAG_WORDS {
        let v = q(leaf, sub)[reg];
        for &(bit, name) in names {
            if v & (1 << bit) != 0 {
                out.push(name);
            }
            // (Linux's synthetic flags in the right places)
            if leaf == 1 && reg == 3 && bit == 31 {
                if q(0x8000_0007, 0)[3] & (1 << 8) != 0 {
                    out.push("constant_tsc");
                }
                if q(0xA, 0)[0] & 0xFF != 0 {
                    out.push("arch_perfmon");
                }
                if q(0xB, 0)[1] != 0 {
                    out.push("xtopology");
                }
                if q(0x8000_0007, 0)[3] & (1 << 8) != 0 {
                    out.push("nonstop_tsc");
                }
                out.push("cpuid");
            }
        }
    }
    out
}

/// `/proc/cpuinfo` for `n` CPUs: `tsc_khz` the time stamp counter's rate (0: from the
/// brand string or CPUID leaf 0x16), `ucode` the microcode revision, `cpuid` the CPUID
/// instruction (the host tests give a fake one).
pub fn cpuinfo_full(n: u64, tsc_khz: u64, ucode: u64, cpuid: &dyn Fn(u32, u32) -> [u32; 4]) -> Vec<u8> {
    let l0 = cpuid(0, 0);
    let max = l0[0];
    let max_ext = cpuid(0x8000_0000, 0)[0];
    let q = |leaf: u32, sub: u32| -> [u32; 4] {
        let ok = if leaf >= 0x8000_0000 { leaf <= max_ext && max_ext >= 0x8000_0000 } else { leaf <= max };
        if ok { cpuid(leaf, sub) } else { [0; 4] }
    };
    let mut vendor = Vec::new();
    for r in [l0[1], l0[3], l0[2]] {
        vendor.extend_from_slice(&r.to_le_bytes());
    }
    let vendor = String::from_utf8_lossy(&vendor).into_owned();
    let l1 = q(1, 0);
    let base_family = (l1[0] >> 8) & 0xF;
    let family = if base_family == 0xF { base_family + ((l1[0] >> 20) & 0xFF) } else { base_family };
    let model = if base_family == 6 || base_family == 0xF { ((l1[0] >> 4) & 0xF) | ((l1[0] >> 12) & 0xF0) } else { (l1[0] >> 4) & 0xF };
    let stepping = l1[0] & 0xF;
    let mut brand = Vec::new();
    for leaf in 0x8000_0002..=0x8000_0004u32 {
        for r in q(leaf, 0) {
            brand.extend_from_slice(&r.to_le_bytes());
        }
    }
    let brand = String::from_utf8_lossy(&brand).trim_matches(|c: char| c == '\0' || c == ' ').replace("  ", " ");
    let brand = if brand.is_empty() { String::from("x86_64 CPU") } else { brand };
    // The rate: measured, else CPUID 0x16 (base MHz), else the brand string's "@ 1.30GHz"
    let mut khz = tsc_khz;
    if khz == 0 {
        khz = q(0x16, 0)[0] as u64 * 1000;
    }
    if khz == 0 {
        if let Some(at) = brand.rfind("@ ") {
            let t = brand[at + 2..].trim();
            if let Some(g) = t.strip_suffix("GHz") {
                let mut parts = g.split('.');
                let whole: u64 = parts.next().and_then(|w| w.parse().ok()).unwrap_or(0);
                let frac = parts.next().unwrap_or("0");
                let frac_khz: u64 = alloc::format!("{:0<6}", frac).get(..6).and_then(|f| f.parse().ok()).unwrap_or(0);
                khz = whole * 1_000_000 + frac_khz;
            }
        }
    }
    // The largest cache of CPUID leaf 4 (Intel) or 0x80000006 (L2, AMD)
    let mut cache_kb = 0u64;
    if vendor == "GenuineIntel" {
        for sub in 0..16 {
            let c = q(4, sub);
            if c[0] & 0x1F == 0 {
                break;
            }
            let size = ((c[1] >> 22) as u64 + 1) * (((c[1] >> 12) & 0x3FF) as u64 + 1) * ((c[1] & 0xFFF) as u64 + 1) * (c[2] as u64 + 1);
            cache_kb = cache_kb.max(size / 1024);
        }
    }
    if cache_kb == 0 {
        cache_kb = (q(0x8000_0006, 0)[2] >> 16) as u64;
    }
    // Threads per core (CPUID 0xB level 0), to number the cores
    let smt = match q(0xB, 0)[1] & 0xFFFF {
        0 => 1,
        t => t as u64,
    }
    .min(n.max(1));
    let cores = (n / smt).max(1);
    let flags = cpu_flags(cpuid).join(" ");
    let clflush = ((l1[1] >> 8) & 0xFF) * 8;
    let a = q(0x8000_0008, 0)[0];
    let (phys, virt) = if a == 0 { (36, 48) } else { (a & 0xFF, (a >> 8) & 0xFF) };
    let mut text = String::new();
    for i in 0..n {
        let _ = write!(text, "processor\t: {i}\nvendor_id\t: {vendor}\ncpu family\t: {family}\nmodel\t\t: {model}\nmodel name\t: {brand}\nstepping\t: {stepping}\n");
        if ucode != 0 {
            let _ = write!(text, "microcode\t: {:#x}\n", ucode);
        }
        if khz != 0 {
            let _ = write!(text, "cpu MHz\t\t: {}.{:03}\n", khz / 1000, khz % 1000);
        }
        if cache_kb != 0 {
            let _ = write!(text, "cache size\t: {} KB\n", cache_kb);
        }
        let _ = write!(
            text,
            "physical id\t: 0\nsiblings\t: {n}\ncore id\t\t: {}\ncpu cores\t: {cores}\napicid\t\t: {i}\ninitial apicid\t: {i}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: {max}\nwp\t\t: yes\nflags\t\t: {flags}\nbugs\t\t:\n",
            i / smt
        );
        if khz != 0 {
            let bogo = khz * 2;
            let _ = write!(text, "bogomips\t: {}.{:02}\n", bogo / 1000, (bogo % 1000) / 10);
        }
        let _ = write!(text, "clflush size\t: {clflush}\ncache_alignment\t: {}\naddress sizes\t: {phys} bits physical, {virt} bits virtual\npower management:\n\n", clflush.max(64));
    }
    text.into_bytes()
}
// wave15 GD end

// wave10 G7b-2 begin
/// The resource limits (`RLIMIT_*` order).
pub const NLIMITS: usize = 16;
/// `RLIM_INFINITY`.
const RLIM_INFINITY: u64 = u64::MAX;

/// `/proc/<pid>/limits` from the (soft, hard) pairs in `RLIMIT_*` order (the kernel's
/// `limits::limits_text` layout).
pub fn limits(l: &[(u64, u64); NLIMITS]) -> Vec<u8> {
    const NAMES: [(&str, &str); NLIMITS] = [
        ("Max cpu time", "seconds"),
        ("Max file size", "bytes"),
        ("Max data size", "bytes"),
        ("Max stack size", "bytes"),
        ("Max core file size", "bytes"),
        ("Max resident set", "bytes"),
        ("Max processes", "processes"),
        ("Max open files", "files"),
        ("Max locked memory", "bytes"),
        ("Max address space", "bytes"),
        ("Max file locks", "locks"),
        ("Max pending signals", "signals"),
        ("Max msgqueue size", "bytes"),
        ("Max nice priority", ""),
        ("Max realtime priority", ""),
        ("Max realtime timeout", "us"),
    ];
    let v = |x: u64| if x == RLIM_INFINITY { String::from("unlimited") } else { alloc::format!("{}", x) };
    let mut s = alloc::format!("{:<25} {:<20} {:<20} {:<10}\n", "Limit", "Soft Limit", "Hard Limit", "Units");
    for (i, (name, unit)) in NAMES.iter().enumerate() {
        s.push_str(&alloc::format!("{:<25} {:<20} {:<20} {:<10}\n", name, v(l[i].0), v(l[i].1), unit));
    }
    s.into_bytes()
}
// wave10 G7b-2 end

/// `/proc/<pid>/maps` from `LX_INFO_MAPS` records (`data`, as many bytes as were written).
pub fn maps(data: &[u8]) -> Vec<u8> {
    let hdr = core::mem::size_of::<LxMapEntry>();
    let mut out = String::new();
    let mut at = 0;
    while at + hdr <= data.len() {
        // SAFETY: `hdr` bytes are there; `LxMapEntry` is plain integers
        let e: LxMapEntry = unsafe { core::ptr::read_unaligned(data[at..].as_ptr() as *const LxMapEntry) };
        // (a record longer than the kernel writes, or cut short, ends the list)
        let name_len = e.name_len as usize;
        if name_len > 4095 || at + hdr + name_len > data.len() {
            break;
        }
        let name = &data[at + hdr..at + hdr + name_len];
        let c = |bit: u32, ch: char| if e.flags & bit != 0 { ch } else { '-' };
        let mut line = alloc::format!(
            "{:08x}-{:08x} {}{}{}{} {:08x} 00:00 0",
            e.start,
            e.end,
            c(LX_MAP_R, 'r'),
            c(LX_MAP_W, 'w'),
            c(LX_MAP_X, 'x'),
            if e.flags & LX_MAP_SHARED != 0 { 's' } else { 'p' },
            e.offset
        );
        if name_len != 0 {
            while line.len() < 72 {
                line.push(' ');
            }
            line.push(' ');
            line.push_str(&String::from_utf8_lossy(name));
        }
        line.push('\n');
        out.push_str(&line);
        at += (hdr + name_len + 7) & !7;
    }
    out.into_bytes()
}

// wave11 GP begin: the rest of `/proc`
/// `DT_DIR`, `DT_REG`, `DT_LNK` (a directory entry's type).
pub const DT_DIR: u8 = 4;
/// See [`DT_DIR`].
pub const DT_REG: u8 = 8;
/// See [`DT_DIR`].
pub const DT_LNK: u8 = 10;

/// A directory snapshot's text (`LX_PSNAP_DIRENT_HEAD`): per entry `ino` (8 bytes), type,
/// name length, name. Names longer than 255 bytes are left out.
pub fn dir_text(entries: &[(u64, u8, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    for &(ino, t, name) in entries {
        if name.is_empty() || name.len() > 255 {
            continue;
        }
        v.extend_from_slice(&ino.to_le_bytes());
        v.push(t);
        v.push(name.len() as u8);
        v.extend_from_slice(name);
    }
    v
}

/// `/proc/<pid>/fdinfo/<fd>` from `LX_PX_FDINFO`'s words: position, flags (octal), mount
/// id, inode, and a pidfd's `Pid:`/`NSpid:` (`pidfd`: its process + 1, `u64::MAX` gone).
pub fn fdinfo(out: &[u64]) -> Vec<u8> {
    let mut t = String::new();
    let _ = write!(t, "pos:\t{}\nflags:\t0{:o}\nmnt_id:\t{}\nino:\t{}\n", out[0], out[1], out[2], out[3]);
    match out[4] {
        0 => {}
        u64::MAX => t.push_str("Pid:\t-1\nNSpid:\t-1\n"),
        p => {
            let _ = write!(t, "Pid:\t{}\nNSpid:\t{}\n", p - 1, p - 1);
        }
    }
    t.into_bytes()
}

/// `/proc/<pid>/cgroup` (cgroup v2 only) of a process in control group `path`.
pub fn cgroup(path: &[u8]) -> Vec<u8> {
    let mut v = b"0::".to_vec();
    v.extend_from_slice(if path.is_empty() { b"/" } else { path });
    v.push(b'\n');
    v
}

/// `/proc/<pid>/ns/<kind>`'s link text (`pid_for_children` shows as `pid`).
pub fn ns_link(kind: &str, ino: u64) -> String {
    let shown = match kind {
        "pid_for_children" => "pid",
        "time_for_children" => "time",
        k => k,
    };
    alloc::format!("{}:[{}]", shown, ino)
}

/// A number and a newline (`oom_score_adj`, `oom_score`).
pub fn number_line(n: i64) -> Vec<u8> {
    alloc::format!("{}\n", n).into_bytes()
}

/// wave13 G13C: `/proc/<pid>/io` from the kernel's counters (`LX_PX_IO`'s words).
pub fn io(w: &[u64; 11]) -> Vec<u8> {
    alloc::format!(
        "rchar: {}
wchar: {}
syscr: {}
syscw: {}
read_bytes: {}
write_bytes: {}
cancelled_write_bytes: {}
",
        w[0], w[1], w[2], w[3], w[4], w[5], w[6]
    )
    .into_bytes()
}

/// The IDs of an `LX_PX_FDS`/`TASKS`/`PIDS` answer.
pub fn u32s(raw: &[u8]) -> Vec<u64> {
    raw.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64).collect()
}
// wave11 GP end
