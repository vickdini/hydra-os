//! # ACPI power-off and reset values from the firmware's tables (plain logic)
//!
//! Real firmware powers the machine off when the operating system writes the "soft off"
//! sleep type (`\_S5`, from the DSDT) with the sleep-enable bit into the PM1 control
//! registers the FADT names, and resets it through the FADT's reset register. QEMU's
//! ports, which Hydra used to poke, mean nothing (or something else) on a real chipset:
//! port 0xB2 is the chipset's SMI command port. [`crate::arch::power`] reads the tables
//! before `ExitBootServices`; the parsing is here so the host unit tests run it.

/// What power-off and reset need from the FADT and DSDT.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fadt {
    /// I/O port of PM1a control (0: none).
    pub pm1a_cnt: u16,
    /// I/O port of PM1b control (0: none).
    pub pm1b_cnt: u16,
    /// SMI command port and the value that switches the firmware to ACPI mode (0: none).
    pub smi_cmd: u16,
    /// The ACPI-enable value for `smi_cmd`.
    pub acpi_enable: u8,
    /// Physical address of the DSDT.
    pub dsdt: u64,
    /// Reset register: (address space 0 memory / 1 I/O / 2 PCI config, address, value),
    /// when the FADT says it is supported.
    pub reset: Option<(u8, u64, u8)>,
}

fn le32(b: &[u8], at: usize) -> u64 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]) as u64
}

fn le64(b: &[u8], at: usize) -> u64 {
    le32(b, at) | le32(b, at + 4) << 32
}

/// Reads the FADT (`t`: the whole table, its "FACP" header included).
pub fn parse_fadt(t: &[u8]) -> Option<Fadt> {
    if t.len() < 116 || &t[..4] != b"FACP" {
        return None;
    }
    let len = (le32(t, 4) as usize).min(t.len());
    let t = &t[..len];
    let mut f = Fadt {
        dsdt: le32(t, 40),
        smi_cmd: le32(t, 48) as u16,
        acpi_enable: t[52],
        pm1a_cnt: le32(t, 64) as u16,
        pm1b_cnt: le32(t, 68) as u16,
        reset: None,
    };
    // ACPI 2.0+: the 64-bit DSDT address and the extended PM1 control blocks (I/O space)
    if len >= 148 && le64(t, 140) != 0 {
        f.dsdt = le64(t, 140);
    }
    if len >= 184 && f.pm1a_cnt == 0 && t[172] == 1 {
        f.pm1a_cnt = le64(t, 176) as u16;
    }
    if len >= 196 && f.pm1b_cnt == 0 && t[184] == 1 {
        f.pm1b_cnt = le64(t, 188) as u16;
    }
    // The reset register (flags bit 10: RESET_REG_SUP), ACPI 2.0+
    if len >= 129 && le32(t, 112) & (1 << 10) != 0 {
        let space = t[116];
        let addr = le64(t, 120);
        if addr != 0 && space <= 2 {
            f.reset = Some((space, addr, t[128]));
        }
    }
    Some(f)
}

/// The `\_S5` sleep types (SLP_TYPa, SLP_TYPb) from the DSDT's code (`aml`: the whole
/// table): the package after the name `_S5_`, its first two integers.
pub fn s5_sleep_types(aml: &[u8]) -> Option<(u8, u8)> {
    let mut i = 36.min(aml.len());
    while i + 4 <= aml.len() {
        if &aml[i..i + 4] != b"_S5_" {
            i += 1;
            continue;
        }
        // A name, not a reference: NameOp (0x08) before it, possibly with a root `\`
        let named = i >= 1 && (aml[i - 1] == 0x08 || (i >= 2 && aml[i - 1] == b'\\' && aml[i - 2] == 0x08));
        let mut p = i + 4;
        if !named || p >= aml.len() || aml[p] != 0x12 {
            i += 1;
            continue;
        }
        // PackageOp, PkgLength (1 to 4 bytes), NumElements
        p += 1;
        let lead = *aml.get(p)?;
        p += 1 + (lead >> 6) as usize;
        p += 1;
        let int = |p: &mut usize| -> Option<u8> {
            let op = *aml.get(*p)?;
            *p += 1;
            match op {
                0x00 => Some(0),
                0x01 => Some(1),
                0xFF => Some(0xFF),
                0x0A => {
                    let v = *aml.get(*p)?;
                    *p += 1;
                    Some(v)
                }
                0x0B => {
                    let v = *aml.get(*p)?;
                    *p += 2;
                    Some(v)
                }
                0x0C => {
                    let v = *aml.get(*p)?;
                    *p += 4;
                    Some(v)
                }
                _ => None,
            }
        };
        let a = int(&mut p)?;
        let b = int(&mut p).unwrap_or(a);
        return Some((a & 7, b & 7));
    }
    None
}

/// The PM1 control value that enters the sleep type `typ` (SLP_TYP in bits 10..12,
/// SLP_EN bit 13), keeping `cur`'s other bits (SCI_EN among them).
pub fn pm1_sleep_value(cur: u16, typ: u8) -> u16 {
    (cur & !(7 << 10 | 1 << 13)) | (typ as u16 & 7) << 10 | 1 << 13
}

// wave15 GU begin
/// One way a restart resets the machine ([`restart_steps`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetStep {
    /// The chipset's reset control port 0xCF9 with a full reset (power cycle): the values
    /// of [`cf9_full_reset`].
    FullCf9,
    /// The FADT's reset register.
    AcpiRegister,
    /// The keyboard controller's reset line (0xFE to port 0x64).
    Keyboard,
    /// Port 0xCF9 with a hard reset (0x06), no power cycle.
    WarmCf9,
    /// w19-c: the firmware's `ResetSystem(EfiResetCold)` (runtime services). Only when the
    /// restart test asks for it ([`RestartTest`]): the firmware's code has no time limit.
    EfiCold,
}

// w19-c begin
/// What one restart is asked to do differently (the lead's NUC tests over SSH, no rebuild):
/// the root-owned file `/run/hydra/restart-test`, read once by the next restart and then
/// removed, or the same words among the boot words. Words, separated by white space:
/// - `reset=full|acpi|kbd|warm|efi`: the reset tried first (0xCF9 full reset with the power
///   cycle, the FADT's reset register, the keyboard controller, 0xCF9 hard reset without the
///   power cycle, the firmware's `ResetSystem(EfiResetCold)`); the usual order follows it;
/// - `display=off|keep`: the Intel display turned off before the reset as Linux's i915 does
///   at shutdown (the default, `off`), or left running as before wave 19 (`keep`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestartTest {
    /// The reset to try first (None: the usual order).
    pub first: Option<ResetStep>,
    /// `display=keep` (Some(true)) or `display=off` (Some(false)); None: not said (off).
    pub keep_display: Option<bool>,
    /// Words that were not understood (counted for the log line).
    pub unknown: u32,
}

impl RestartTest {
    /// Reads the words of `text` (the file's contents); later words win.
    pub fn parse(text: &[u8]) -> Self {
        let mut t = RestartTest::default();
        for w in text.split(|c| c.is_ascii_whitespace() || *c == 0 || *c == b',').filter(|w| !w.is_empty()) {
            if !t.word(w) {
                t.unknown += 1;
            }
        }
        t
    }

    /// The restart words among the boot words (`text`): only `reset=...` and `display=...`
    /// count there (the boot words have many others, which are not counted as unknown).
    pub fn from_boot_words(text: &[u8]) -> Self {
        let mut t = RestartTest::default();
        for w in text.split(|c| c.is_ascii_whitespace() || *c == 0).filter(|w| !w.is_empty()) {
            if (starts_with_nocase(w, b"reset=") || starts_with_nocase(w, b"display=")) && !t.word(w) {
                t.unknown += 1;
            }
        }
        t
    }

    /// One word: whether it was understood.
    fn word(&mut self, w: &[u8]) -> bool {
        if starts_with_nocase(w, b"reset=") {
            let v = &w[6..];
            let is = |s: &[u8]| v.eq_ignore_ascii_case(s);
            let step = if is(b"full") || is(b"cf9full") {
                ResetStep::FullCf9
            } else if is(b"acpi") {
                ResetStep::AcpiRegister
            } else if is(b"kbd") || is(b"keyboard") {
                ResetStep::Keyboard
            } else if is(b"warm") || is(b"cf9warm") {
                ResetStep::WarmCf9
            } else if is(b"efi") {
                ResetStep::EfiCold
            } else {
                return false;
            };
            self.first = Some(step);
            true
        } else if w.eq_ignore_ascii_case(b"display=keep") {
            self.keep_display = Some(true);
            true
        } else if w.eq_ignore_ascii_case(b"display=off") {
            self.keep_display = Some(false);
            true
        } else {
            false
        }
    }

    /// The boot words' choice, then the file's words over it (`file`: when there is one).
    pub fn merged(boot: Self, file: Option<Self>) -> Self {
        match file {
            None => boot,
            Some(f) => RestartTest { first: f.first.or(boot.first), keep_display: f.keep_display.or(boot.keep_display), unknown: f.unknown + boot.unknown },
        }
    }

    /// Whether the display stays on through the reset.
    pub fn keeps_display(&self) -> bool {
        self.keep_display == Some(true)
    }
}

/// Review 1 (M2): whether this CPU is the only one running: `online` CPUs, the stop
/// request `hang_all` (`smp::HANG_ALL`) and how many have halted for it (`halted`).
pub fn others_stopped(online: usize, hang_all: bool, halted: usize) -> bool {
    online <= 1 || (hang_all && halted + 1 >= online)
}

fn starts_with_nocase(w: &[u8], p: &[u8]) -> bool {
    w.len() >= p.len() && w[..p.len()].eq_ignore_ascii_case(p)
}

/// The restart's steps: `usual` ([`restart_steps`]) with the test's first step put in front
/// (once: it is not tried again later). `EfiCold` is only ever there when the test asks.
pub fn restart_plan(usual: [ResetStep; 4], test: &RestartTest) -> ([ResetStep; 5], usize) {
    let mut out = [ResetStep::FullCf9; 5];
    let mut n = 0;
    if let Some(f) = test.first {
        out[0] = f;
        n = 1;
    }
    for s in usual {
        if Some(s) != test.first {
            out[n] = s;
            n += 1;
        }
    }
    (out, n)
}
// w19-c end

/// The order in which a restart tries to reset the machine, given the FADT's reset
/// register (`reset`, as in [`Fadt`]) and whether the chipset is Intel's (`intel`: host
/// bridge vendor 0x8086).
///
/// NUC, 2026-12-08: the FADT's register there is port 0xCF9 with 0x06, a hard reset
/// without a power cycle; after it the firmware ran the stick through EHCI, not as at a
/// cold start, and Hydra lost it. So on Intel chipsets whose register is that port (or that
/// have none) the full reset with a power cycle (0x0E) comes first, as Linux's
/// `reboot=pci` (cold) does; the FADT's register follows. Any other register (memory, PCI
/// configuration, another port) is the firmware's only named way and stays first.
///
/// A full reset may not keep the memory: the boot log is written to its file before a
/// restart (`bootlog::at_power`), and the restarts that need the log kept in memory (after
/// a panic, or to save the log) use `power::hard_reset`, which stays warm.
pub fn restart_steps(reset: Option<(u8, u64, u8)>, intel: bool) -> [ResetStep; 4] {
    let cf9 = match reset {
        None => true,
        Some((space, addr, _)) => space == 1 && addr == 0xCF9,
    };
    if intel && cf9 {
        [ResetStep::FullCf9, ResetStep::AcpiRegister, ResetStep::Keyboard, ResetStep::WarmCf9]
    } else {
        [ResetStep::AcpiRegister, ResetStep::Keyboard, ResetStep::WarmCf9, ResetStep::FullCf9]
    }
}

/// The two writes to port 0xCF9 for a full reset, from its value `cur`: first SYS_RST and
/// FULL_RST (bits 1 and 3: the kind of reset, armed), then the same with RST_CPU (bit 2),
/// whose 0 to 1 change starts it. The other bits stay as they were.
pub fn cf9_full_reset(cur: u8) -> (u8, u8) {
    let base = cur & !0x0E;
    (base | 0x0A, base | 0x0E)
}
// wave15 GU end

// wave16 GP begin
/// The PCI command register's Bus Master Enable bit.
pub const PCI_COMMAND_MASTER: u16 = 1 << 2;

/// Before a restart: the new value of a PCI function's command register `cmd` so that it
/// stops reading and writing memory on its own (bus mastering off), or `None` to leave it.
/// `header` is its header type (bit 7, multi-function, ignored), `class` its base class.
///
/// The ring-3 drivers have no shutdown step of their own (Linux's drivers halt their
/// controllers at a restart). A controller left running keeps writing its rings and buffers
/// into memory while the firmware starts again, and with a reset that does not reach it (the
/// keyboard controller's line, a warm reset) into memory the firmware or the next kernel
/// already uses. Bridges stay as they are (the path to everything behind them, the
/// firmware's too), and so does the display (it only reads the picture: the shutdown screen
/// stays until the reset).
pub fn quiesce_command(header: u8, class: u8, cmd: u16) -> Option<u16> {
    if header & 0x7F != 0 || class == 0x06 || class == 0x03 || cmd == 0xFFFF {
        return None;
    }
    (cmd & PCI_COMMAND_MASTER != 0).then_some(cmd & !PCI_COMMAND_MASTER)
}

/// How many times in a row [`crate::arch::power`]'s busy wait of `ms` milliseconds may read
/// the I/O delay port (about a microsecond each) while the clock does not move: the bound on
/// the wait when the time stamp counter's rate is not known (a restart before it was
/// measured, `pit::now_ns` then stands still), so that no reset step can wait for ever with
/// interrupts off.
pub fn spin_bound(ms: u64) -> u64 {
    ms.saturating_mul(2000).max(1)
}

/// Whether a CPU taking an NMI while `smp::HANG_ALL` is set (`hang_all`) stops for good
/// (review 2): every CPU but the one restarting the machine (`restart_cpu`; none for the
/// trial's test hang, `usize::MAX`). The restarting CPU goes on after an NMI of its own (a
/// bus error during the PCI sweep, the chipset's watchdog, QEMU's `nmi`), so that it still
/// resets the machine: a machine without a watchdog would otherwise stay stopped.
pub fn nmi_stops_cpu(hang_all: bool, restart_cpu: usize, me: usize) -> bool {
    hang_all && me != restart_cpu
}

/// The reset path's busy wait (review 1): the clock ends it; reads of the delay port count
/// against [`spin_bound`] only while the clock stands still (a running clock starts the count
/// again), so fast port reads on real hardware cannot cut a wait short.
pub struct SpinWait {
    end: u64,
    last: u64,
    still: u64,
    bound: u64,
}

impl SpinWait {
    /// A wait of `ms` milliseconds from the clock's time `now_ns`.
    pub fn new(now_ns: u64, ms: u64) -> Self {
        SpinWait { end: now_ns.saturating_add(ms.saturating_mul(1_000_000)), last: now_ns, still: 0, bound: spin_bound(ms) }
    }

    /// w19-c (review 1, L3): a wait of `us` microseconds; reads of the delay port count
    /// against `us` (about a microsecond each) only while the clock stands still.
    pub fn new_us(now_ns: u64, us: u64) -> Self {
        SpinWait { end: now_ns.saturating_add(us.saturating_mul(1000)), last: now_ns, still: 0, bound: us.max(1) }
    }

    /// With the clock's time now: whether to wait (read the delay port) once more.
    pub fn more(&mut self, now_ns: u64) -> bool {
        if now_ns >= self.end {
            return false;
        }
        if now_ns != self.last {
            self.last = now_ns;
            self.still = 0;
            return true;
        }
        self.still += 1;
        self.still <= self.bound
    }
}
// wave16 GP end
