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

// w26-p begin: suspend to RAM (ACPI S3), docs/sleep-power.md
/// What the sleep path needs from the FADT besides [`Fadt`]: the FACS (the firmware's
/// waking vector), the PM1 event blocks (status and enable registers: WAK_STS, the power
/// button), the SCI's interrupt and the first general-purpose event block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SleepRegs {
    /// Physical address of the FACS (0: none).
    pub facs: u64,
    /// I/O port of PM1a's event block (status first, enable after it; 0: none).
    pub pm1a_evt: u16,
    /// I/O port of PM1b's event block (0: none).
    pub pm1b_evt: u16,
    /// Bytes of each PM1 event block (status and enable, half each).
    pub pm1_evt_len: u8,
    /// The SCI's interrupt (a legacy PIC line on PC firmware).
    pub sci_int: u16,
    /// I/O port of GPE0's block (status first, enable in its second half; 0: none).
    pub gpe0: u16,
    /// Bytes of GPE0's block.
    pub gpe0_len: u8,
    /// I/O port of GPE1's block (0: none).
    pub gpe1: u16,
    /// Bytes of GPE1's block.
    pub gpe1_len: u8,
    /// FADT flags (bit 0 WBINVD, bit 4 PWR_BUTTON: the power button is a control method
    /// device, not the fixed one, when set).
    pub flags: u32,
}

/// Reads the sleep registers of the FADT (`t`: the whole table with its "FACP" header).
pub fn parse_fadt_sleep(t: &[u8]) -> Option<SleepRegs> {
    if t.len() < 116 || &t[..4] != b"FACP" {
        return None;
    }
    let len = (le32(t, 4) as usize).min(t.len());
    let t = &t[..len];
    let mut r = SleepRegs {
        facs: le32(t, 36),
        sci_int: u16::from_le_bytes([t[46], t[47]]),
        pm1a_evt: le32(t, 56) as u16,
        pm1b_evt: le32(t, 60) as u16,
        gpe0: le32(t, 80) as u16,
        pm1_evt_len: t[88],
        gpe0_len: t[92],
        gpe1: le32(t, 84) as u16,
        gpe1_len: t[93],
        flags: le32(t, 112) as u32,
    };
    // ACPI 2.0+: the 64-bit FACS address wins when set, and the extended event blocks (I/O
    // space) fill in what the 32-bit fields leave empty
    if len >= 140 && le64(t, 132) != 0 {
        r.facs = le64(t, 132);
    }
    if len >= 160 && r.pm1a_evt == 0 && t[148] == 1 {
        r.pm1a_evt = le64(t, 152) as u16;
    }
    if len >= 172 && r.pm1b_evt == 0 && t[160] == 1 {
        r.pm1b_evt = le64(t, 164) as u16;
    }
    if len >= 232 && r.gpe0 == 0 && t[220] == 1 {
        r.gpe0 = le64(t, 224) as u16;
    }
    if len >= 244 && r.gpe1 == 0 && t[232] == 1 {
        r.gpe1 = le64(t, 236) as u16;
    }
    Some(r)
}

/// The sleep types (SLP_TYPa, SLP_TYPb) of sleep state `name` (`*b"_S3_"`, `*b"_S5_"`...)
/// from the DSDT's code (`aml`: the whole table), as [`s5_sleep_types`] does for `\_S5`.
/// Firmware often declares `_S3` inside an `If` (a setup option): the first named package
/// counts, as no AML is run.
pub fn sleep_types(aml: &[u8], name: &[u8; 4]) -> Option<(u8, u8)> {
    let mut i = 36.min(aml.len());
    while i + 4 <= aml.len() {
        if &aml[i..i + 4] != name {
            i += 1;
            continue;
        }
        let named = i >= 1 && (aml[i - 1] == 0x08 || (i >= 2 && aml[i - 1] == b'\\' && aml[i - 2] == 0x08));
        let mut p = i + 4;
        if !named || p >= aml.len() || aml[p] != 0x12 {
            i += 1;
            continue;
        }
        p += 1;
        let lead = *aml.get(p)?;
        p += 1 + (lead >> 6) as usize;
        p += 1;
        let a = aml_small_int(aml, &mut p)?;
        let b = aml_small_int(aml, &mut p).unwrap_or(a);
        return Some((a & 7, b & 7));
    }
    None
}

/// One integer of a package (Zero, One, Ones, BytePrefix, WordPrefix, DWordPrefix): its
/// low byte.
fn aml_small_int(aml: &[u8], p: &mut usize) -> Option<u8> {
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
}

/// FACS: byte offset of the 32-bit firmware waking vector (real mode, CS = vector >> 4).
pub const FACS_WAKING_VECTOR: usize = 12;
/// FACS: byte offset of the 64-bit X_Firmware_Waking_Vector (cleared: the 32-bit one is used).
pub const FACS_X_WAKING_VECTOR: usize = 24;
/// FACS: its length field.
pub const FACS_LENGTH: usize = 4;

/// Whether `facs` (the bytes at the FACS address, at least 32) is a FACS whose waking
/// vectors may be written.
pub fn facs_ok(facs: &[u8]) -> bool {
    facs.len() >= 32 && &facs[..4] == b"FACS" && le32(facs, FACS_LENGTH) >= 32
}

/// PM1 status: WAK_STS (set by the hardware when the machine woke).
pub const PM1_WAK_STS: u16 = 1 << 15;
/// PM1 status/enable: the fixed power button.
pub const PM1_PWRBTN: u16 = 1 << 8;
/// PM1 status/enable: the fixed sleep button.
pub const PM1_SLPBTN: u16 = 1 << 9;
/// PM1 status: every bit the sleep path clears before sleeping (status bits are cleared by
/// writing 1): WAK, PWRBTN, SLPBTN, RTC, GBL, BM, TMR.
pub const PM1_STS_CLEAR: u16 = PM1_WAK_STS | 1 << 10 | PM1_SLPBTN | PM1_PWRBTN | 1 << 5 | 1 << 4 | 1;

/// The ports of the PM1 status and enable registers of an event block at `evt` of `len`
/// bytes (status in the first half, enable in the second); None without a block.
pub fn pm1_status_enable(evt: u16, len: u8) -> Option<(u16, u16)> {
    if evt == 0 || len < 4 {
        return None;
    }
    Some((evt, evt + (len as u16) / 2))
}

/// Why suspend to RAM is not offered (`None`: it is): the S3 sleep types, the PM1 control
/// register, the FACS, and the low pages of the start-up code.
pub fn s3_missing(s3: Option<(u8, u8)>, f: &Fadt, regs: &SleepRegs, facs_valid: bool, low_pages: bool) -> Option<&'static str> {
    if s3.is_none() {
        Some("the DSDT has no \\_S3 package")
    } else if f.pm1a_cnt == 0 {
        Some("no PM1a control register")
    } else if regs.facs == 0 || !facs_valid {
        Some("no FACS (the firmware's waking vector)")
    } else if !low_pages {
        Some("no memory below 1 MiB for the wake-up code")
    } else {
        None
    }
}

/// One step of a sleep: which drivers have been told to suspend, which failed; the plan
/// of [`crate::arch::sleep`] (kept here, plain logic, for the host tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverAnswer {
    /// It stopped its device (no DMA) and waits for the resume.
    Suspended,
    /// It refused (its device is busy, or the test switch made it refuse).
    Refused,
    /// No answer in time (it hung, or it died).
    NoAnswer,
    /// It does not know the message (an old program): it has no device DMA of its own
    /// worth stopping (the kernel turns bus mastering off anyway).
    Unknown,
}

/// Whether a sleep goes on after a driver's answer `a`: only [`DriverAnswer::Suspended`]
/// and [`DriverAnswer::Unknown`] for a driver without DMA (`dma`: it drives a DMA-capable
/// device of its own).
pub fn sleep_goes_on(a: DriverAnswer, dma: bool) -> bool {
    match a {
        DriverAnswer::Suspended => true,
        DriverAnswer::Unknown => !dma,
        DriverAnswer::Refused | DriverAnswer::NoAnswer => false,
    }
}

/// The order drivers are suspended in, from the supervisor's names (`names`, any order):
/// the USB function drivers first (they use the USB driver), then network, sound, display,
/// the USB host driver, and the disks last (the pool is committed before; it is on one of
/// them). Resumed in the opposite order. Names not listed keep their order after the known
/// ones. Returns indexes into `names`.
pub fn suspend_order(names: &[&str]) -> alloc::vec::Vec<usize> {
    const RANK: [&str; 11] = [
        "bt_driver",
        "wifi_driver",
        "usbnet_driver",
        "net_driver",
        "sound_driver",
        "gpu_driver",
        "intel_gpu",
        "usb_driver",
        "nvme_driver",
        "ahci_driver",
        "ata_driver",
    ];
    let rank = |n: &str| RANK.iter().position(|r| *r == n).unwrap_or(RANK.len());
    let mut idx: alloc::vec::Vec<usize> = (0..names.len()).collect();
    idx.sort_by_key(|&i| (rank(names[i]), i));
    idx
}

/// Whether the drivers named `name` are hardware drivers the sleep path talks to.
pub fn is_sleep_driver(name: &str) -> bool {
    matches!(
        name,
        "bt_driver" | "wifi_driver" | "usbnet_driver" | "net_driver" | "sound_driver" | "gpu_driver" | "intel_gpu" | "usb_driver" | "nvme_driver" | "ahci_driver" | "ata_driver"
    )
}

/// The sleep's options (`systemctl`-independent test words, from the `reboot(2)` argument or
/// the shell's `suspend` command), separated by white space or commas:
/// - `fail=NAME`: driver NAME (a supervisor name such as `net_driver`) is asked to refuse
///   its suspend (the abort path's test);
/// - `nos3`: everything but the S3 itself (drivers suspended and resumed, the other CPUs
///   parked and started again; like Linux's `pm_test=platform`);
/// - `wake=S`: in a VM, nothing (QEMU's `system_wakeup` wakes it); kept for the record;
/// - w27-a: `rtcwake=S` (the RTC alarm wakes the machine), `displaycheck=S` (the display
///   check and its safety net after the wake), `displayfail[=once]` (its test).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SleepOptions {
    /// The driver whose suspend must fail.
    pub fail: Option<alloc::string::String>,
    /// Do not enter S3.
    pub no_s3: bool,
    /// Only say whether a sleep is possible (logind's `CanSuspend`).
    pub probe: bool,
    /// Review 1: the driver whose cache flush must fail (`flushfail=NAME`: the disk
    /// drivers' flush-failure test; the sleep must be given up).
    pub flush_fail: Option<alloc::string::String>,
    /// Review 1 (`unlocked`, from logind): the screen locker had not confirmed the lock
    /// when the sleep began: after the wake the screen stays black until the session draws.
    pub unlocked: bool,
    /// Review 2 (`slowsuspend=NAME:MS`): driver NAME waits MS milliseconds before it
    /// suspends (the late-answer test: within its time limit the sleep goes on; past it the
    /// sleep is given up and the driver still gets its resume).
    pub slow: Option<(alloc::string::String, u64)>,
    /// w27-a (`rtcwake=S`): the battery clock's alarm wakes the machine S seconds after it
    /// went to sleep (1 to 86399; RTC_EN in PM1 enable): a sleep test without the power
    /// button.
    pub rtc_wake: Option<u32>,
    /// w27-a (`displaycheck=S`): after the wake the display driver must report the picture
    /// out within S seconds (1 to 600; less than [`DISPLAY_CHECK_MIN_S`] counts as that),
    /// else one full re-init of the display, and if that
    /// does not bring it back within S seconds either, the machine restarts (the safety net
    /// of a sleep test: a failed try never needs the power button).
    pub display_check: Option<u32>,
    /// w27-a (`displayfail`, `displayfail=once`): the display check acts as if the display
    /// did not come back: every time (the restart path's test) or the first time only (the
    /// re-init path's).
    pub display_fail: DisplayFail,
    /// w28-f (`rxdead=NAME`): network driver NAME leaves its receive path dead after the
    /// wake (the e1000 driver shuts its receive filter: its watchdog's test).
    pub rx_dead: Option<alloc::string::String>,
    /// w30-n review 1 (`slowcommit=MS`): the sleep's pool commit waits MS milliseconds first
    /// (a slow cache flush: past the 30 s limit the sleep is given up and the late commit
    /// must not leave the pool held).
    pub slow_commit: Option<u64>,
    /// w30-n review 1 (`keephold`): the pool's hold is not released after the sleep (a
    /// stuck hold: a power-off or restart must still commit everything).
    pub keep_hold: bool,
    /// Words not understood.
    pub unknown: u32,
}

impl SleepOptions {
    /// Reads `text`.
    pub fn parse(text: &[u8]) -> Self {
        let mut o = SleepOptions::default();
        for w in text.split(|c| c.is_ascii_whitespace() || *c == 0 || *c == b',').filter(|w| !w.is_empty()) {
            if starts_with_nocase(w, b"fail=") && w.len() > 5 {
                o.fail = Some(alloc::string::String::from_utf8_lossy(&w[5..]).into_owned());
            } else if starts_with_nocase(w, b"flushfail=") && w.len() > 10 {
                o.flush_fail = Some(alloc::string::String::from_utf8_lossy(&w[10..]).into_owned());
            } else if starts_with_nocase(w, b"rxdead=") && w.len() > 7 {
                o.rx_dead = Some(alloc::string::String::from_utf8_lossy(&w[7..]).into_owned()); // w28-f
            } else if w.eq_ignore_ascii_case(b"unlocked") {
                o.unlocked = true;
            } else if starts_with_nocase(w, b"slowcommit=") {
                // w30-n review 1
                match core::str::from_utf8(&w[11..]).ok().and_then(|v| v.parse::<u64>().ok()) {
                    Some(ms) => o.slow_commit = Some(ms.min(120_000)),
                    None => o.unknown += 1,
                }
            } else if w.eq_ignore_ascii_case(b"keephold") {
                o.keep_hold = true; // w30-n review 1
            } else if starts_with_nocase(w, b"slowsuspend=") && w.len() > 12 {
                let v = &w[12..];
                let colon = v.iter().rposition(|&c| c == b':');
                let ms = colon.and_then(|i| core::str::from_utf8(&v[i + 1..]).ok()?.parse::<u64>().ok());
                match (colon, ms) {
                    (Some(i), Some(ms)) if i > 0 => o.slow = Some((alloc::string::String::from_utf8_lossy(&v[..i]).into_owned(), ms.min(120_000))),
                    _ => o.unknown += 1,
                }
            } else if w.eq_ignore_ascii_case(b"nos3") {
                o.no_s3 = true;
            } else if w.eq_ignore_ascii_case(b"probe") {
                o.probe = true;
            } else if starts_with_nocase(w, b"wake=") {
            } else if starts_with_nocase(w, b"rtcwake=") {
                // w27-a
                match core::str::from_utf8(&w[8..]).ok().and_then(|v| v.parse::<u32>().ok()) {
                    Some(s @ 1..=86_399) => o.rtc_wake = Some(s),
                    _ => o.unknown += 1,
                }
            } else if starts_with_nocase(w, b"displaycheck=") {
                match core::str::from_utf8(&w[13..]).ok().and_then(|v| v.parse::<u32>().ok()) {
                    Some(s @ 1..=600) => o.display_check = Some(s.max(DISPLAY_CHECK_MIN_S)),
                    _ => o.unknown += 1,
                }
            } else if w.eq_ignore_ascii_case(b"displayfail") {
                o.display_fail = DisplayFail::Always;
            } else if w.eq_ignore_ascii_case(b"displayfail=once") {
                o.display_fail = DisplayFail::Once;
            } else {
                o.unknown += 1;
            }
        }
        o
    }
}

/// The test code a driver's `MSG_POWER_SUSPEND` carries (`args[0]`): 0 suspend, 1 refuse
/// (`fail=`), 2 the cache flush fails (`flushfail=`: the disk drivers answer the error),
/// 3 the receive path is left dead after the wake (`rxdead=`, w28-f: the e1000 driver).
pub fn suspend_test_code(o: &SleepOptions, name: &str) -> u64 {
    if o.fail.as_deref() == Some(name) {
        1
    } else if o.flush_fail.as_deref() == Some(name) {
        2
    } else if o.rx_dead.as_deref() == Some(name) {
        3
    } else {
        0
    }
}

/// Review 2: the delay a driver's `MSG_POWER_SUSPEND` carries (`args[1]`, ms; the
/// `slowsuspend=` test), 0 normally.
pub fn suspend_test_delay(o: &SleepOptions, name: &str) -> u64 {
    match &o.slow {
        Some((n, ms)) if n == name => *ms,
        _ => 0,
    }
}

/// Review 2: what a driver's own suspend or resume may take beyond its stated budget
/// (message passing, the log lines, the last wait of each step past the budget).
pub const DRIVER_LIMIT_MARGIN_MS: u64 = 5_000;

/// Review 2: how long the kernel waits for driver `name`'s answer to `MSG_POWER_SUSPEND`
/// and to `MSG_POWER_RESUME`, in ms: above the driver's own budget for the whole message
/// (the disk drivers bound their flushes, spin-downs, shutdowns and link waits by it:
/// `SUSPEND_BUDGET_MS` and `WAKE_BUDGET_MS` in their sources; a host test checks these
/// limits against them), 15 s and 30 s for the others (their work is register writes).
pub fn driver_sleep_limits(name: &str) -> (u64, u64) {
    match name {
        "ahci_driver" => (AHCI_SUSPEND_BUDGET_MS + DRIVER_LIMIT_MARGIN_MS, AHCI_WAKE_BUDGET_MS + DRIVER_LIMIT_MARGIN_MS),
        "nvme_driver" => (NVME_SUSPEND_BUDGET_MS + DRIVER_LIMIT_MARGIN_MS, NVME_WAKE_BUDGET_MS + DRIVER_LIMIT_MARGIN_MS),
        _ => (15_000, 30_000),
    }
}

/// The AHCI driver's budgets (its `SUSPEND_BUDGET_MS`, `WAKE_BUDGET_MS`).
pub const AHCI_SUSPEND_BUDGET_MS: u64 = 20_000;
/// See [`AHCI_SUSPEND_BUDGET_MS`].
pub const AHCI_WAKE_BUDGET_MS: u64 = 30_000;
/// The NVMe driver's budgets (its `SUSPEND_BUDGET_MS`, `WAKE_BUDGET_MS`).
pub const NVME_SUSPEND_BUDGET_MS: u64 = 22_000;
/// See [`NVME_SUSPEND_BUDGET_MS`].
pub const NVME_WAKE_BUDGET_MS: u64 = 30_000;

/// Review 2: how long the resume of a driver that did not answer its suspend in time is
/// waited for, in ms: it may still be suspending (its late answer goes nowhere: the kernel
/// matches answers to their request), then it resumes.
pub fn late_resume_limit(name: &str) -> u64 {
    let (s, r) = driver_sleep_limits(name);
    s + r
}

/// Milliseconds to timer ticks of `hz` (rounding up, at least one).
pub fn ms_to_ticks(ms: u64, hz: u64) -> u64 {
    (ms.saturating_mul(hz.max(1))).div_ceil(1000).max(1)
}

/// The wall clock's step after a sleep, in nanoseconds: the battery clock's seconds before
/// (`before`) and after (`after`) the sleep (whole seconds, as the CMOS clock counts), less
/// what the monotonic clock itself counted between the two readings (`counted_ns`: the
/// suspend and resume work around the sleep). Never negative (a clock set back meanwhile
/// leaves the wall clock where it was).
pub fn wall_step_ns(before: u64, after: u64, counted_ns: u64) -> u64 {
    after.saturating_sub(before).saturating_mul(1_000_000_000).saturating_sub(counted_ns)
}

/// A PCI function's configuration dwords the resume writes back, in this order (as Linux's
/// `pci_restore_config_space`): 0x3C down to 0x10 (the interrupt line, BARs, bridge windows
/// and bus numbers); then 0x0C (cache line size, latency timer) and, after the
/// capabilities, the command register (0x04) last.
pub const PCI_RESTORE_DWORDS: [u8; 12] = [0x3C, 0x38, 0x34, 0x30, 0x2C, 0x28, 0x24, 0x20, 0x1C, 0x18, 0x14, 0x10];

/// The value the command register gets for the sleep (bus mastering off), as before a
/// restart ([`quiesce_command`]), but for every function but bridges (the display too:
/// nothing scans out during S3).
pub fn sleep_command(header: u8, cmd: u16) -> Option<u16> {
    if header & 0x7F != 0 || cmd == 0xFFFF {
        return None;
    }
    (cmd & PCI_COMMAND_MASTER != 0).then_some(cmd & !PCI_COMMAND_MASTER)
}

/// The TSS descriptor's low word with its busy bit (type 0xB) cleared to "available" (0x9):
/// `ltr` faults on a busy TSS, and the GDT in memory still says busy after a wake.
pub fn tss_not_busy(desc_low: u64) -> u64 {
    desc_low & !(1 << 41)
}

/// The status halves of the general-purpose event blocks: `(port, bytes)` to write 0xFF to
/// (each block's first half is its status, the second its enables).
pub fn gpe_status_ports(r: &SleepRegs) -> alloc::vec::Vec<(u16, u16)> {
    let mut v = alloc::vec::Vec::new();
    for (port, len) in [(r.gpe0, r.gpe0_len), (r.gpe1, r.gpe1_len)] {
        if port != 0 && len >= 2 {
            v.push((port, len as u16 / 2));
        }
    }
    v
}

/// The PIC masks after a wake: the saved ones, with the SCI's line masked (no AML runs, so
/// nothing would answer it: an unmasked SCI that fires after the wake would storm).
pub fn pic_masks_after_wake(master: u8, slave: u8, sci_int: u16) -> (u8, u8) {
    match sci_int {
        0..=7 => (master | 1 << sci_int, slave),
        8..=15 => (master, slave | 1 << (sci_int - 8)),
        _ => (master, slave),
    }
}

/// The command register a function gets back after the wake: as saved, but with bus
/// mastering off for every function but bridges when the IOMMU could not be set up again
/// (`iommu_ok` false): never DMA without translation.
pub fn restore_command(header: u8, saved: u16, iommu_ok: bool) -> u16 {
    if iommu_ok || header & 0x7F == 1 {
        saved
    } else {
        saved & !PCI_COMMAND_MASTER
    }
}

/// What the MSI-X save skips of a function: `(entries kept, skipped entries, table out of
/// reach)` for a table of `count` entries in a BAR at `base` (above 4 GiB, an I/O BAR or
/// none: `None`).
pub fn msix_kept(count: usize, base: Option<u64>) -> (usize, usize, bool) {
    match base {
        Some(b) if b != 0 && b < 1 << 32 => (count.min(32), count.saturating_sub(32), false),
        _ => (0, count, true),
    }
}
// w26-p end
// w27-a begin: the sleep test's RTC wake and the display check after the wake
/// The `displayfail` test word: the display check acts as if the display did not come back.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DisplayFail {
    /// The real answer counts.
    #[default]
    No,
    /// The first check fails (the re-init path), the one after the re-init is real.
    Once,
    /// Both fail (the restart path).
    Always,
}

/// PM1 status and enable bit 10: the RTC alarm (RTC_STS, RTC_EN).
pub const PM1_RTC: u16 = 1 << 10;

/// The time of day `secs` seconds after `h:m:s` (24-hour, binary), past midnight from 0.
pub fn alarm_after(h: u8, m: u8, s: u8, secs: u32) -> (u8, u8, u8) {
    let t = (h as u32 * 3600 + m as u32 * 60 + s as u32 + secs) % 86_400;
    ((t / 3600) as u8, (t / 60 % 60) as u8, (t % 60) as u8)
}

/// A CMOS clock register's value for binary `v` (BCD when status register B's bit 2 is clear).
pub fn rtc_encode(v: u8, bcd: bool) -> u8 {
    if bcd {
        (v / 10) << 4 | v % 10
    } else {
        v
    }
}

/// A CMOS clock register's binary value.
pub fn rtc_decode(v: u8, bcd: bool) -> u8 {
    if bcd {
        (v >> 4) * 10 + (v & 0x0F)
    } else {
        v
    }
}

/// The hours register's 24-hour value: `h24` (status B bit 1) or 12-hour with bit 7 = PM
/// (12 AM is 0 h, 12 PM is 12 h).
pub fn rtc_hour_decode(raw: u8, bcd: bool, h24: bool) -> u8 {
    if h24 {
        return rtc_decode(raw, bcd);
    }
    let h12 = rtc_decode(raw & 0x7F, bcd) % 12;
    if raw & 0x80 != 0 {
        h12 + 12
    } else {
        h12
    }
}

/// The hours register's value for 24-hour `h` (see [`rtc_hour_decode`]).
pub fn rtc_hour_encode(h: u8, bcd: bool, h24: bool) -> u8 {
    if h24 {
        return rtc_encode(h, bcd);
    }
    let pm = h >= 12;
    let h12 = match h % 12 {
        0 => 12,
        x => x,
    };
    rtc_encode(h12, bcd) | if pm { 0x80 } else { 0 }
}

// w29-n begin: the battery clock written in UTC when the wall clock is set
/// The civil date and time (UTC) of Unix second `secs`: `(year, month 1-12, day 1-31, hour,
/// minute, second, weekday 1-7 with 1 = Sunday, as the CMOS clock counts it)`.
pub fn civil_from_unix(secs: u64) -> (i64, u8, u8, u8, u8, u8, u8) {
    let days = (secs / 86_400) as i64;
    let t = secs % 86_400;
    // (Howard Hinnant's civil_from_days)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    // 1970-01-01 was a Thursday (5 in 1 = Sunday counting)
    let wday = ((days + 4).rem_euclid(7) + 1) as u8;
    (y, m as u8, d as u8, (t / 3600) as u8, (t / 60 % 60) as u8, (t % 60) as u8, wday)
}

/// Whether the battery clock, read as UTC (`rtc_secs`), is far enough from the wall clock
/// just set (`set_secs`) to write it: more than 2 s off. (On the NUC, 2026-12-29, it held
/// local time, CET: every boot started an hour ahead until NTP stepped the clock back, and
/// `/var/log/hydra-update.log` showed an hour's jump between two lines 28 s apart.)
pub fn rtc_needs_write(rtc_secs: u64, set_secs: u64) -> bool {
    rtc_secs.abs_diff(set_secs) > 2
}

/// w29-n review 1: whether `/etc/adjtime`'s text says the battery clock keeps local time (its
/// third line `LOCAL`; `UTC` or no third line: UTC).
pub fn adjtime_says_local(text: &[u8]) -> bool {
    text.split(|&c| c == b'\n').nth(2).is_some_and(|l| l.trim_ascii() == b"LOCAL")
}

/// w29-n review 1: the FADT's CENTURY field (offset 108): the CMOS register holding the
/// century, 0 when the firmware names none (or the table is too short).
pub fn fadt_century(t: &[u8]) -> u8 {
    if t.len() < 109 || &t[..4] != b"FACP" { 0 } else { t[108] }
}
// w29-n end

/// The display driver's answer to `MSG_POWER_DISPLAY` 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisplayAnswer {
    /// The picture is out and steady.
    Ok,
    /// No monitor on the port (switched off or unplugged): not the driver's to fix.
    NoMonitor,
    /// Not settled yet.
    Pending,
    /// DisplayPort: the hot plug line is up but no sink answers on AUX (a monitor in
    /// standby or slow to wake): waited for within the window, then like `NoMonitor`;
    /// never a reason to restart (review 2).
    NoSink,
    /// It did not come back.
    Failed,
    /// No display driver that can be asked (QEMU's display, the firmware framebuffer).
    NoCheck,
}

/// The status word of the driver's answer as a [`DisplayAnswer`] (0 ok, 1 pending, 2 no
/// monitor, negative failed); an answer that is no `MSG_POWER_REPLY`: `NoCheck`.
pub fn display_answer(status: i64) -> DisplayAnswer {
    match status {
        0 => DisplayAnswer::Ok,
        1 => DisplayAnswer::Pending,
        2 => DisplayAnswer::NoMonitor,
        3 => DisplayAnswer::NoSink,
        s if s < 0 => DisplayAnswer::Failed,
        _ => DisplayAnswer::Pending,
    }
}

/// The display check's shortest limit (s): intel-gpu says Ok only after the line has been
/// steady 3 s after its last mode set (review 1: `displaycheck=1` restarted a healthy
/// display after its re-init).
pub const DISPLAY_CHECK_MIN_S: u32 = 5;

/// The answer when the display driver at the check is `present` (registered and known to
/// the sleep), `had`: it was there before the sleep; `status`: its reply (`None`: none in
/// time). Review 1: intel-gpu gone after the wake (it died, or the supervisor started it
/// afresh: a fresh one finds no pipeline and ends) is the failure the safety net is for,
/// not "nothing to check".
pub fn display_answer_of(present: bool, had: bool, status: Option<i64>) -> DisplayAnswer {
    match (present, status) {
        (false, _) if had => DisplayAnswer::Failed,
        (false, _) => DisplayAnswer::NoCheck,
        (true, None) => DisplayAnswer::Pending,
        (true, Some(s)) => display_answer(s),
    }
}

/// What the display check does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisplayNext {
    /// Ask again in a second.
    Wait,
    /// The display is back (or there is nothing to check): done.
    Done,
    /// One full re-init of the display, then check again.
    ReInit,
    /// Still not back after the re-init: restart the machine.
    Restart,
}

/// The display check's next step after answer `ans`, `elapsed_ms` into a check of at most
/// `limit_ms`; `second`: the check after the re-init; `fail`: the `displayfail` test.
pub fn display_next(ans: DisplayAnswer, elapsed_ms: u64, limit_ms: u64, second: bool, fail: DisplayFail) -> DisplayNext {
    let forced = match fail {
        DisplayFail::No => false,
        DisplayFail::Once => !second,
        DisplayFail::Always => true,
    };
    let ans = if forced { DisplayAnswer::Failed } else { ans };
    match ans {
        DisplayAnswer::Ok | DisplayAnswer::NoMonitor | DisplayAnswer::NoCheck => DisplayNext::Done,
        DisplayAnswer::NoSink if elapsed_ms < limit_ms => DisplayNext::Wait,
        DisplayAnswer::NoSink => DisplayNext::Done,
        DisplayAnswer::Pending if elapsed_ms < limit_ms => DisplayNext::Wait,
        // review 1: after the re-init the display gets its whole time (a monitor waking
        // late) before the machine restarts
        DisplayAnswer::Failed if second && elapsed_ms < limit_ms => DisplayNext::Wait,
        _ if second => DisplayNext::Restart,
        _ => DisplayNext::ReInit,
    }
}
// w27-a end
