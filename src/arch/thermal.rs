//! # CPU temperatures (wave 15, Group E: the diagnostics stick's sensors)
//!
//! Intel CPUs report each core's temperature as a distance below the throttle point TjMax
//! (`IA32_THERM_STATUS` 0x19C, per logical CPU) and the package's
//! (`IA32_PACKAGE_THERM_STATUS` 0x1B1); TjMax itself is `MSR_TEMPERATURE_TARGET` 0x1A2. A
//! core's MSR can only be read on that core, and the kernel has no cross-CPU call: so every
//! CPU samples its own on its timer tick, once a second ([`on_tick`]), and keeps the raw
//! value here. Services read the samples through `SYS_MSR_READ` ([`sys_msr_read`]: those
//! three MSRs only); linux-server makes `/sys/class/hwmon` (coretemp) and
//! `/sys/class/thermal` (`x86_pkg_temp`) of them.
//!
//! Nothing is read unless the CPU is an Intel one with the digital thermal sensor
//! (CPUID.06H:EAX[0]; the package sensor: EAX[6]) and no hypervisor is present
//! (CPUID.1:ECX[31]): a guest's MSRs mean nothing, and reading them may fault.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::arch::smp::MAX_CPUS;

/// The MSRs `SYS_MSR_READ` answers for: a core's temperature status,
pub const IA32_THERM_STATUS: u32 = 0x19C;
/// TjMax (bits 23:16),
pub const MSR_TEMPERATURE_TARGET: u32 = 0x1A2;
/// the package's temperature status.
pub const IA32_PACKAGE_THERM_STATUS: u32 = 0x1B1;

/// Bit 62 of an answer: a sample was taken (the MSR's own bits are 0..32).
pub const SAMPLED: u64 = 1 << 62;
/// An `IA32_THERM_STATUS` answer carries the CPU's core number at bits 40..48.
pub const CORE_SHIFT: u32 = 40;

/// 0: not decided yet, 1: no sensors, 2: core sensors, 3: core and package sensors.
static STATE: AtomicU8 = AtomicU8::new(0);
/// Per CPU: the last `IA32_THERM_STATUS` (low half) and whether it was taken.
static CORE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Per CPU: its core number (`u32::MAX` until known).
static CORE_ID: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(u32::MAX) }; MAX_CPUS];
/// Per CPU: ticks until the next sample.
static WAIT: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// The last `IA32_PACKAGE_THERM_STATUS` (the first CPU samples it).
static PACKAGE: AtomicU64 = AtomicU64::new(0);
/// `MSR_TEMPERATURE_TARGET` (read once).
static TARGET: AtomicU64 = AtomicU64::new(0);
/// The boot log line was written.
static TOLD: AtomicBool = AtomicBool::new(false);

/// The first CPU's ticks before the decision.
static BSP_TICKS: AtomicU32 = AtomicU32::new(0);

/// Ticks between samples (100 Hz).
const PERIOD: u32 = 100;

/// Decides once whether the sensors may be read (the first CPU, at its first tick).
#[cfg(target_os = "uefi")]
fn decide() -> u8 {
    let (intel, guest, leaf6, max) = {
        let l0 = core::arch::x86_64::__cpuid(0);
        let max = l0.eax;
        let intel = l0.ebx == 0x756E_6547 && l0.edx == 0x4965_6E69 && l0.ecx == 0x6C65_746E;
        let guest = core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0;
        let leaf6 = if max >= 6 { core::arch::x86_64::__cpuid(6).eax } else { 0 };
        (intel, guest, leaf6, max)
    };
    let _ = max;
    if !intel || guest || leaf6 & 1 == 0 {
        return 1;
    }
    if leaf6 & (1 << 6) != 0 {
        3
    } else {
        2
    }
}

#[cfg(not(target_os = "uefi"))]
fn decide() -> u8 {
    1
}

/// This CPU's core number (its APIC ID without the thread bits).
#[cfg(target_os = "uefi")]
fn core_number() -> u32 {
    {
        if core::arch::x86_64::__cpuid(0).eax >= 0xB {
            let l = core::arch::x86_64::__cpuid_count(0xB, 0);
            if l.ebx & 0xFFFF != 0 {
                return l.edx >> (l.eax & 0x1F);
            }
        }
        let l1 = core::arch::x86_64::__cpuid(1);
        let apic = l1.ebx >> 24;
        // Threads per core from the logical count and the cores of leaf 4
        let logical = ((l1.ebx >> 16) & 0xFF).max(1);
        let cores = if core::arch::x86_64::__cpuid(0).eax >= 4 { (core::arch::x86_64::__cpuid_count(4, 0).eax >> 26) + 1 } else { 1 };
        let threads = (logical / cores).max(1);
        apic >> (32 - (threads - 1).leading_zeros()).min(8)
    }
}

#[cfg(target_os = "uefi")]
unsafe fn rdmsr(msr: u32) -> u64 {
    x86_64::registers::model_specific::Msr::new(msr).read()
}

/// The timer tick of the calling CPU: its sample, once a second (only when the sensors
/// may be read).
#[cfg(target_os = "uefi")]
pub fn on_tick(bsp: bool) {
    let mut st = STATE.load(Ordering::Relaxed);
    if st == 1 {
        return;
    }
    // (the first CPU's tick is the PIT's, which runs from the start of the boot, before the
    // per-CPU block is set up: its index is not read from it)
    let cpu = if bsp { 0 } else { crate::arch::percpu::cpu() };
    if st == 0 {
        // The first CPU decides, once the boot is well under way (5 s)
        if !bsp || BSP_TICKS.fetch_add(1, Ordering::Relaxed) < 500 {
            return;
        }
        st = decide();
        STATE.store(st, Ordering::Relaxed);
        if st == 1 {
            if !TOLD.swap(true, Ordering::Relaxed) {
                crate::kprintln!("[thermal] no CPU temperature sensors to read (not an Intel CPU with one, or under a hypervisor)");
            }
            return;
        }
        // SAFETY: the CPU has the digital thermal sensor (CPUID.06H), so these MSRs exist
        let target = unsafe { rdmsr(MSR_TEMPERATURE_TARGET) } & 0xFFFF_FFFF;
        TARGET.store(target | SAMPLED, Ordering::Relaxed);
    }
    let w = WAIT[cpu].load(Ordering::Relaxed);
    if w > 0 {
        WAIT[cpu].store(w - 1, Ordering::Relaxed);
        return;
    }
    WAIT[cpu].store(PERIOD - 1, Ordering::Relaxed);
    if CORE_ID[cpu].load(Ordering::Relaxed) == u32::MAX {
        CORE_ID[cpu].store(core_number() & 0xFF, Ordering::Relaxed);
    }
    // SAFETY: as above (every core of the CPU has them)
    let v = unsafe { rdmsr(IA32_THERM_STATUS) } & 0xFFFF_FFFF;
    CORE[cpu].store(v | SAMPLED, Ordering::Relaxed);
    if cpu == 0 && st == 3 {
        // SAFETY: CPUID.06H:EAX[6]: the package MSR exists
        let p = unsafe { rdmsr(IA32_PACKAGE_THERM_STATUS) } & 0xFFFF_FFFF;
        PACKAGE.store(p | SAMPLED, Ordering::Relaxed);
        if !TOLD.swap(true, Ordering::Relaxed) {
            let tj = (TARGET.load(Ordering::Relaxed) >> 16) & 0xFF;
            crate::kprintln!("[thermal] CPU temperature sensors: TjMax {} C, package {} C", tj, tj.saturating_sub((p >> 16) & 0x7F));
        }
    }
}

#[cfg(not(target_os = "uefi"))]
pub fn on_tick(_bsp: bool) {}

/// Whether the CPU temperatures can be read (`false` until the first CPU decided, under a
/// hypervisor, or without the sensor); and the package sensor.
pub fn available() -> (bool, bool) {
    let st = STATE.load(Ordering::Relaxed);
    (st >= 2, st == 3)
}

/// `SYS_MSR_READ(msr, cpu)` (services only): the last sample of an allowed MSR. An
/// `IA32_THERM_STATUS` answer is CPU `cpu`'s, with its core number at bits 40..48;
/// [`SAMPLED`] is set once a sample was taken. `-ENODEV` without sensors, `-EINVAL` for
/// another MSR or CPU, `-EAGAIN` before the first sample, `-EPERM` for a program.
pub fn sys_msr_read(msr: u64, cpu: u64) -> i64 {
    const EPERM: i64 = -1;
    const EAGAIN: i64 = -11;
    const ENODEV: i64 = -19;
    const EINVAL: i64 = -22;
    if crate::task::current_service().is_none() {
        return EPERM;
    }
    let (on, pkg) = available();
    let v = match msr as u32 {
        _ if msr > u32::MAX as u64 => return EINVAL,
        IA32_THERM_STATUS => {
            if cpu as usize >= MAX_CPUS || cpu as usize >= crate::arch::smp::online().max(1) {
                return EINVAL;
            }
            if !on {
                return ENODEV;
            }
            let v = CORE[cpu as usize].load(Ordering::Relaxed);
            let core = CORE_ID[cpu as usize].load(Ordering::Relaxed) as u64 & 0xFF;
            if v == 0 {
                0
            } else {
                v | core << CORE_SHIFT
            }
        }
        IA32_PACKAGE_THERM_STATUS => {
            if !pkg {
                return ENODEV;
            }
            PACKAGE.load(Ordering::Relaxed)
        }
        MSR_TEMPERATURE_TARGET => {
            if !on {
                return ENODEV;
            }
            TARGET.load(Ordering::Relaxed)
        }
        _ => return EINVAL,
    };
    if v & SAMPLED == 0 {
        EAGAIN
    } else {
        v as i64
    }
}

/// The core numbers sampled so far, sorted, each once (the sensor files of the cores).
pub fn cores() -> alloc::vec::Vec<u32> {
    let mut v: alloc::vec::Vec<u32> = (0..MAX_CPUS)
        .filter(|&c| CORE[c].load(Ordering::Relaxed) & SAMPLED != 0)
        .map(|c| CORE_ID[c].load(Ordering::Relaxed))
        .filter(|&id| id != u32::MAX)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}
