//! # The firmware's AML, run by the kernel (w30-a)
//!
//! The kernel's side of the AML interpreter ([`super::aml`]): a task ("acpi") that loads
//! the DSDT and SSDTs the boot kept (`hwsnap::acpi_tables`), reads `\_S5` and `\_S3`
//! through the interpreter (the byte search of `acpi_s5` stays the fallback), runs `_REG`
//! and `_INI` when asked (`aml.ini`), then watches the power button. The sleep path calls
//! [`before_sleep`] and [`after_wake`] for `\_PTS`/`\_SST`/`\_WAK` (`aml.pts`, default off).
//!
//! Every region access goes through [`KHost`], which applies `acpi_aml_policy`: no ports
//! the kernel owns, no RAM the kernel manages, no PCI command/BAR writes; the embedded
//! controller only after its `_REG`. See `docs/aml.md`.

use super::acpi_aml_policy::{self as policy, Button, Deny, Policy, Words};
use super::aml::{self, Access, Aml, Error, Host, Limits, NodeId, Refused, Value, SPACE_EC, SPACE_IO, SPACE_MEMORY, SPACE_PCI};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use x86_64::instructions::port::Port;

/// The namespace. (Its values hold `Rc`s: they never leave this lock.)
struct Shared(Option<State>);
// SAFETY: the interpreter's state is only reached through the mutex below; the `Rc`s in it
// are never handed out of it.
unsafe impl Send for Shared {}

struct State {
    aml: Aml,
    policy: Arc<Policy>,
    words: Words,
    ec: (u16, u16),
    ec_on: bool,
    /// `\_PTS` ran for the sleep in progress.
    pts_ran: bool,
}

static AML: spin::Mutex<Shared> = spin::Mutex::new(Shared(None));

/// The UEFI memory map's entries (type, start, pages),
/// noted once after `ExitBootServices` (`boot_services::leave_firmware`).
static BOOT_MAP: spin::Mutex<Option<Vec<(u32, u64, u64)>>> = spin::Mutex::new(None);

/// Notes the final UEFI memory map for [`Policy`] (w30-a).
pub fn note_boot_map(entries: impl Iterator<Item = (u32, u64, u64)>) {
    *BOOT_MAP.lock() = Some(entries.collect());
}

/// The region policy, built once before loading: the firmware's memory of the boot map
/// less the APICs, HPET, IOMMUs and framebuffer; the PM1 control ports.
fn build_policy(tables: &[([u8; 4], Vec<u8>)]) -> Policy {
    let map = BOOT_MAP.lock().clone().unwrap_or_default();
    let fb = crate::video::get_video_info().map(|i| (i.base_ptr as u64, i.size as u64));
    let mut mem = policy::MemMap::from_uefi(map.into_iter());
    for (s, l, why) in policy::device_ranges(tables.iter().map(|(s, t)| (s, t.as_slice()))) {
        mem.deny(s, l, why);
    }
    if let Some((base, size)) = fb {
        mem.deny(base, size, "the framebuffer");
    }
    let pm1_cnt = super::power::sleep_acpi().map_or([0, 0], |(f, _, _, _)| [f.pm1a_cnt, f.pm1b_cnt]);
    let find = |sig: &[u8; 4]| tables.iter().find(|(s, _)| s == sig).map(|(_, t)| t.as_slice());
    let pm1_cnt_mem = find(b"FACP").map_or([0, 0], policy::fadt_pm1_cnt_mem);
    let ecam = find(b"MCFG").map_or(Vec::new(), policy::mcfg_windows);
    Policy { mem, pm1_cnt, pm1_cnt_mem, ecam }
}
static STARTED: AtomicBool = AtomicBool::new(false);

fn now_ms() -> u64 {
    super::pit::now_ns() / 1_000_000
}

/// Busy-waits (also with interrupts off: the sleep path calls AML there).
fn spin_us(us: u64) {
    let now = || super::pit::now_ns_bounded().unwrap_or(0);
    let mut w = super::acpi_s5::SpinWait::new_us(now(), us);
    while w.more(now()) {
        // SAFETY: port 0x80 (POST codes) is the usual I/O delay
        unsafe {
            let _ = Port::<u8>::new(0x80).read();
        }
    }
}

/// The interpreter's view of the machine.
struct KHost {
    policy: Arc<Policy>,
    /// In the "acpi" task (Sleep may give the processor away), not the sleep path.
    in_task: bool,
    log: bool,
    ec: (u16, u16),
    ec_on: bool,
    refused: u32,
    /// Notifies for the buttons: (path, value).
    notes: Vec<(String, u64)>,
}

impl KHost {
    fn new(s: &State) -> KHost {
        KHost { policy: s.policy.clone(), in_task: true, log: s.words.log, ec: s.ec, ec_on: s.ec_on, refused: 0, notes: Vec::new() }
    }

    fn check(&mut self, a: &Access, write: Option<u64>) -> Result<(), Refused> {
        if a.space == SPACE_EC && !self.ec_on {
            return Err(Refused::NoHandler);
        }
        if !matches!(a.space, SPACE_IO | SPACE_MEMORY | SPACE_PCI | SPACE_EC) {
            return Err(Refused::NoHandler);
        }
        match self.policy.check(a, write) {
            Ok(()) => Ok(()),
            Err(d) => {
                self.refused += 1;
                if self.refused <= 16 {
                    crate::kprintln!("[aml] refused: {} {} {:#x}/{} ({})", if write.is_some() { "write" } else { "read" }, space_name(a.space), a.addr, a.width, deny_text(d));
                }
                Err(Refused::Denied)
            }
        }
    }

    fn ec_wait(&self, mask: u8, want: u8) -> Result<(), Refused> {
        for _ in 0..2000 {
            // SAFETY: the EC's command/status port, from its _CRS
            let s = unsafe { Port::<u8>::new(self.ec.1).read() };
            if s & mask == want {
                return Ok(());
            }
            spin_us(1);
        }
        Err(Refused::Timeout)
    }

    /// One EC register: command 0x80 (read) or 0x81 (write), the address, the data.
    fn ec_io(&mut self, addr: u8, write: Option<u8>) -> Result<u8, Refused> {
        let (data, cmd) = self.ec;
        // SAFETY: the EC's ports; input buffer empty before each write, output full before the read
        unsafe {
            self.ec_wait(2, 0)?;
            Port::<u8>::new(cmd).write(if write.is_some() { 0x81 } else { 0x80 });
            self.ec_wait(2, 0)?;
            Port::<u8>::new(data).write(addr);
            match write {
                Some(v) => {
                    self.ec_wait(2, 0)?;
                    Port::<u8>::new(data).write(v);
                    Ok(0)
                }
                None => {
                    self.ec_wait(1, 1)?;
                    Ok(Port::<u8>::new(data).read())
                }
            }
        }
    }

    fn pci_cycle(a: &Access, write: Option<u64>) -> u64 {
        let p = a.pci.unwrap_or_default();
        let off = a.addr as u8;
        let address = 0x8000_0000u32 | (p.bus as u32) << 16 | (p.dev as u32) << 11 | (p.func as u32) << 8 | (off & 0xFC) as u32;
        let data = 0xCFC + (off & 3) as u16;
        x86_64::instructions::interrupts::without_interrupts(|| {
            // SAFETY: configuration mechanism 1, one cycle of the width asked (no
            // read-modify-write of neighbouring bytes); interrupts off around the pair
            unsafe {
                Port::<u32>::new(0xCF8).write(address);
                match (a.width, write) {
                    (1, None) => Port::<u8>::new(data).read() as u64,
                    (2, None) => Port::<u16>::new(data).read() as u64,
                    (_, None) => Port::<u32>::new(0xCFC).read() as u64,
                    (1, Some(v)) => {
                        Port::<u8>::new(data).write(v as u8);
                        0
                    }
                    (2, Some(v)) => {
                        Port::<u16>::new(data).write(v as u16);
                        0
                    }
                    (_, Some(v)) => {
                        Port::<u32>::new(0xCFC).write(v as u32);
                        0
                    }
                }
            }
        })
    }

    fn io(&mut self, a: &Access, write: Option<u64>) -> Result<u64, Refused> {
        self.check(a, write)?;
        let v = match a.space {
            SPACE_IO => {
                let port = a.addr as u16;
                // SAFETY: a port the policy allows, as the firmware's region declares it
                unsafe {
                    match (a.width, write) {
                        (1, None) => Port::<u8>::new(port).read() as u64,
                        (2, None) => Port::<u16>::new(port).read() as u64,
                        (_, None) => Port::<u32>::new(port).read() as u64,
                        (1, Some(v)) => {
                            Port::<u8>::new(port).write(v as u8);
                            0
                        }
                        (2, Some(v)) => {
                            Port::<u16>::new(port).write(v as u16);
                            0
                        }
                        (_, Some(v)) => {
                            Port::<u32>::new(port).write(v as u32);
                            0
                        }
                    }
                }
            }
            SPACE_MEMORY => {
                let p = crate::memory::frame_allocator::phys_to_virt(a.addr);
                // SAFETY: firmware memory below 4 GiB (in the direct map), not RAM the kernel
                // owns (the policy); volatile, of the width the field asks for
                unsafe {
                    match (a.width, write) {
                        (1, None) => core::ptr::read_volatile(p) as u64,
                        (2, None) => core::ptr::read_volatile(p as *const u16) as u64,
                        (4, None) => core::ptr::read_volatile(p as *const u32) as u64,
                        (_, None) => core::ptr::read_volatile(p as *const u64),
                        (1, Some(v)) => {
                            core::ptr::write_volatile(p, v as u8);
                            0
                        }
                        (2, Some(v)) => {
                            core::ptr::write_volatile(p as *mut u16, v as u16);
                            0
                        }
                        (4, Some(v)) => {
                            core::ptr::write_volatile(p as *mut u32, v as u32);
                            0
                        }
                        (_, Some(v)) => {
                            core::ptr::write_volatile(p as *mut u64, v);
                            0
                        }
                    }
                }
            }
            SPACE_PCI => Self::pci_cycle(a, write),
            _ => self.ec_io(a.addr as u8, write.map(|v| v as u8))? as u64,
        };
        if self.log {
            crate::kprintln!("[aml] {} {} {:#x}/{} = {:#x}", if write.is_some() { "W" } else { "R" }, space_name(a.space), a.addr, a.width, write.unwrap_or(v));
        }
        Ok(v)
    }
}

fn space_name(s: u8) -> &'static str {
    match s {
        SPACE_IO => "io",
        SPACE_MEMORY => "mem",
        SPACE_PCI => "pci",
        SPACE_EC => "ec",
        _ => "space",
    }
}

fn deny_text(d: Deny) -> &'static str {
    match d {
        Deny::KernelPort => "a port the kernel owns",
        Deny::SleepEnable => "SLP_EN: only the kernel starts a sleep",
        Deny::NotFirmware => "not firmware memory in the UEFI map, or above 4 GiB",
        Deny::Device(why) => why,
        Deny::PciRegister => "a PCI register the kernel owns",
        Deny::Unaligned => "not aligned to its width",
        Deny::Width => "an unsupported width or space",
    }
}

impl Host for KHost {
    fn read(&mut self, a: &Access) -> Result<u64, Refused> {
        self.io(a, None)
    }

    fn write(&mut self, a: &Access, v: u64) -> Result<(), Refused> {
        self.io(a, Some(v)).map(|_| ())
    }

    fn sleep_ms(&mut self, ms: u64) {
        if self.in_task {
            crate::task::sleep_ms(ms);
        } else {
            spin_us(ms.saturating_mul(1000));
        }
    }

    fn stall_us(&mut self, us: u64) {
        spin_us(us);
    }

    fn now_ns(&mut self) -> u64 {
        super::pit::now_ns_bounded().unwrap_or(0)
    }

    fn notify(&mut self, path: &str, value: u64) {
        self.notes.push((String::from(path), value));
    }

    fn debug(&mut self, text: &str) {
        crate::kprintln!("[aml] debug: {}", text);
    }
}

/// Starts the "acpi" task (from `main`, once the boot disk is known).
pub fn start() {
    let w = Words::parse(super::bootopts::words().text());
    if w.off {
        crate::kprintln!("[aml] off (aml=off): the sleep types come from the byte search, no power button");
        return;
    }
    if !STARTED.swap(true, Ordering::SeqCst) {
        crate::task::spawn("acpi", acpi_task, crate::task::TaskPriority::Normal);
    }
}

fn err_text(e: &Error) -> String {
    alloc::format!("{:?}", e)
}

fn load() -> Option<()> {
    let words = Words::parse(super::bootopts::words().text());
    let tables = super::hwsnap::acpi_tables();
    let mut aml = Aml::new(Limits::default());
    let policy = Arc::new(build_policy(&tables));
    let mut st = State { aml: Aml::new(Limits::default()), policy, words, ec: (0x62, 0x66), ec_on: false, pts_ran: false };
    let mut host = KHost::new(&st);
    let (mut n, mut objects, mut methods, mut errors) = (0usize, 0usize, 0usize, 0usize);
    let defs = tables.iter().filter(|(s, _)| s == b"DSDT").chain(tables.iter().filter(|(s, _)| s == b"SSDT"));
    for (sig, t) in defs {
        match aml.load_table(t, &mut host) {
            Ok(s) => {
                n += 1;
                objects += s.objects;
                methods += s.methods;
                errors += s.errors;
                for e in s.first_errors.iter().take(4) {
                    crate::kprintln!("[aml] {} load error: {}", core::str::from_utf8(sig).unwrap_or("?"), e);
                }
            }
            Err(e) => crate::kprintln!("[aml] {} not loaded: {}", core::str::from_utf8(sig).unwrap_or("?"), err_text(&e)),
        }
    }
    if n == 0 {
        crate::kprintln!("[aml] no DSDT: nothing to run");
        return None;
    }
    crate::kprintln!("[aml] loaded {} tables: {} objects, {} methods, {} load errors, {} region accesses ({} refused)", n, objects, methods, errors, aml.accesses, host.refused);
    // The sleep types through the interpreter; the byte search's stay where it fails
    let dsdt = tables.iter().find(|(s, _)| s == b"DSDT").map(|(_, t)| t.clone()).unwrap_or_default();
    for (name, search) in [(b"_S5_", super::acpi_s5::s5_sleep_types(&dsdt)), (b"_S3_", super::acpi_s5::sleep_types(&dsdt, b"_S3_"))] {
        let got = aml.sleep_types(name, &mut host);
        let label = core::str::from_utf8(&name[..3]).unwrap_or("?");
        match &got {
            Ok(t) => {
                let bs = search.map_or(String::from("none"), |s| alloc::format!("{}/{}", s.0, s.1));
                match policy::choose_sleep_types(*t, search) {
                    policy::SleepTypes::Same => crate::kprintln!("[aml] \\{} sleep types {}/{} (the byte search agrees)", label, t.0, t.1),
                    policy::SleepTypes::Differ => crate::kprintln!("[aml] \\{} sleep types {}/{} DIFFER from the byte search's {}: the byte search's kept (until a NUC test)", label, t.0, t.1, bs),
                    policy::SleepTypes::OnlyAml => {
                        crate::kprintln!("[aml] \\{} sleep types {}/{} (the byte search found none: these used)", label, t.0, t.1);
                        if name == b"_S5_" {
                            super::power::set_s5_types(*t);
                        } else {
                            super::power::set_s3_types(*t);
                        }
                    }
                }
            }
            Err(e) => crate::kprintln!("[aml] \\{}: {} (byte search {} kept)", label, err_text(e), search.map_or(String::from("none"), |s| alloc::format!("{}/{}", s.0, s.1))),
        }
    }
    // The embedded controller's ports
    let ecs = aml.find_hid("PNP0C09", &mut host);
    if let Some(&ec) = ecs.first() {
        let crs = match aml.eval_child(ec, b"_CRS", &[], &mut host) {
            Some(Ok(Value::Buf(b))) => Some(b.borrow().clone()),
            _ => None,
        };
        st.ec = policy::ec_ports(crs.as_deref());
        host.ec = st.ec;
        crate::kprintln!("[aml] embedded controller {} at ports {:#x}/{:#x}", aml.ns.path(ec), st.ec.0, st.ec.1);
    }
    if words.ini {
        // _REG for the spaces with handlers (the EC's last: its accesses start then), then _INI
        let mut regs = (0, 0);
        for sp in [SPACE_MEMORY, SPACE_IO, SPACE_PCI] {
            let r = aml.run_reg(sp, &mut host);
            regs = (regs.0 + r.0, regs.1 + r.1);
        }
        if !ecs.is_empty() {
            st.ec_on = true;
            host.ec_on = true;
            let r = aml.run_reg(SPACE_EC, &mut host);
            regs = (regs.0 + r.0, regs.1 + r.1);
        }
        let (run, failed) = aml.run_ini(&mut host, |p, r| {
            if let Err(e) = r {
                crate::kprintln!("[aml] {}._INI failed: {:?}", p, e);
            }
        });
        crate::kprintln!("[aml] _REG: {} run ({} failed); _INI: {} run ({} failed)", regs.0, regs.1, run, failed);
    }
    st.aml = aml;
    AML.lock().0 = Some(st);
    Some(())
}

/// The power button to watch.
enum Watch {
    None,
    /// PM1a and PM1b status ports, PM1a and PM1b enable ports (0: no PM1b block).
    Fixed([u16; 2], [u16; 2]),
    /// A control-method button on a GPE: its status port and bit, the GPE number, its
    /// enable port.
    Gpe(u16, u8, u8, u16),
}

fn button_watch() -> Watch {
    let tables = super::hwsnap::acpi_tables();
    let Some((_, fadt)) = tables.iter().find(|(s, _)| s == b"FACP") else { return Watch::None };
    let Some((_, _, regs, _)) = super::power::sleep_acpi() else { return Watch::None };
    if policy::fixed_power_button(fadt) {
        if let Some((sts, en)) = super::acpi_s5::pm1_status_enable(regs.pm1a_evt, regs.pm1_evt_len) {
            let (sb, eb) = super::acpi_s5::pm1_status_enable(regs.pm1b_evt, regs.pm1_evt_len).unwrap_or((0, 0));
            crate::kprintln!("[aml] power button: fixed feature (PM1 status {:#x}{}), looked at every 200 ms", sts, if sb != 0 { alloc::format!(", PM1b {:#x}", sb) } else { String::new() });
            return Watch::Fixed([sts, sb], [en, eb]);
        }
    }
    let mut g = AML.lock();
    let Some(st) = g.0.as_mut() else { return Watch::None };
    let mut host = KHost::new(st);
    for d in st.aml.find_hid("PNP0C0C", &mut host) {
        let gpe = match st.aml.eval_child(d, b"_PRW", &[], &mut host) {
            Some(Ok(Value::Pkg(p))) => p.borrow().first().and_then(|v| v.as_int()),
            _ => None,
        };
        if let Some(n) = gpe {
            if let Some((port, bit)) = policy::gpe_status_bit(regs.gpe0, regs.gpe0_len, n as u8) {
                crate::kprintln!("[aml] power button: {} on GPE {:#x} (status {:#x} bit {:#x}), looked at every 200 ms", st.aml.ns.path(d), n, port, bit);
                return Watch::Gpe(port, bit, n as u8, policy::gpe_enable_port(port, regs.gpe0_len));
            }
        }
    }
    crate::kprintln!("[aml] power button: none found (no fixed button, no PNP0C0C on GPE0)");
    Watch::None
}

/// Sends the power key to the Linux session (input-server makes it KEY_POWER).
fn power_key() {
    if !crate::ipc::input::routing() {
        crate::kprintln!("[aml] power button pressed (no Linux session takes input: not passed on)");
        return;
    }
    x86_64::instructions::interrupts::without_interrupts(|| {
        for c in policy::POWER_KEY_SCANCODES {
            crate::ipc::input::push_scancode(c);
        }
    });
    crate::kprintln!("[aml] power button pressed: KEY_POWER sent to the Linux session");
}

/// Runs a GPE's method and passes on the button presses it notifies.
fn run_gpe(n: u8, btn: &mut Button) {
    let notes = {
        let mut g = AML.lock();
        let Some(st) = g.0.as_mut() else { return };
        let mut host = KHost::new(st);
        let Some(gpe) = st.aml.ns.child(aml::ROOT, b"_GPE") else { return };
        let m = [policy::gpe_method(n, true), policy::gpe_method(n, false)].into_iter().find_map(|name| st.aml.ns.child(gpe, &name));
        match m {
            Some(m) => {
                if let Err(e) = st.aml.eval_node(m, &[], &mut host) {
                    crate::kprintln!("[aml] {} failed: {:?}", st.aml.ns.path(m), e);
                }
            }
            None => crate::kprintln!("[aml] GPE {:#x}: no _L/_E method", n),
        }
        let mut out = Vec::new();
        for (p, v) in core::mem::take(&mut host.notes) {
            let hid = st.aml.ns.lookup_path(aml::ROOT, &p).and_then(|d: NodeId| st.aml.hid(d, &mut host));
            out.push((p, v, policy::notify_is_button(hid.as_deref(), v)));
        }
        out
    };
    for (p, v, b) in notes {
        match b {
            Some("power") if btn.press(now_ms()) => power_key(),
            Some(_) => {}
            None => crate::kprintln!("[aml] Notify({}, {:#x}) (not handled yet)", p, v),
        }
    }
}

fn acpi_task() {
    if load().is_none() {
        crate::task::exit();
    }
    let words = AML.lock().0.as_ref().map(|s| s.words).unwrap_or_default();
    if words.no_button {
        crate::kprintln!("[aml] power button not watched (aml.button=off)");
        crate::task::exit();
    }
    let watch = button_watch();
    if let Watch::None = watch {
        crate::task::exit();
    }
    // The firmware must be in ACPI mode (SCI_EN) for the button's status to mean a press
    let pm1a_cnt = super::power::sleep_acpi().map_or(0, |(f, _, _, _)| f.pm1a_cnt);
    // SAFETY: the FADT's PM1a control register, read only
    let cnt = if pm1a_cnt == 0 { 0 } else { unsafe { Port::<u16>::new(pm1a_cnt).read() } };
    if !policy::sci_enabled(cnt) {
        crate::kprintln!("[aml] the firmware is in legacy mode (SCI_EN clear in PM1a control {:#x} = {:#x}): power button not watched", pm1a_cnt, cnt);
        crate::task::exit();
    }
    // A press left from power-on (or before the watch) does not count
    // SAFETY: the status bit of the watched button; write-1-to-clear
    unsafe {
        match watch {
            Watch::Fixed(sts, _) => {
                for p in sts.into_iter().filter(|&p| p != 0) {
                    Port::<u16>::new(p).write(super::acpi_s5::PM1_PWRBTN);
                }
            }
            Watch::Gpe(port, bit, _, _) => Port::<u8>::new(port).write(bit),
            Watch::None => {}
        }
    }
    enable_event(&watch);
    let mut btn = Button::default();
    loop {
        crate::task::sleep_ms(200);
        btn.sleep_state(super::sleep::busy(), now_ms());
        if !btn.may_poll() {
            continue;
        }
        // (firmware may clear the enables at a wake, as Linux's acpi_hw_legacy_wake knows)
        enable_event(&watch);
        match watch {
            Watch::Fixed(sts, _) => {
                // (the status is the OR of PM1a's and PM1b's, as ACPI's split blocks say)
                let mut pressed = false;
                for p in sts.into_iter().filter(|&p| p != 0) {
                    // SAFETY: the FADT's PM1a/PM1b status register; PWRBTN_STS is write-1-to-clear
                    let s = unsafe { Port::<u16>::new(p).read() };
                    if s & super::acpi_s5::PM1_PWRBTN != 0 {
                        unsafe { Port::<u16>::new(p).write(super::acpi_s5::PM1_PWRBTN) };
                        pressed = true;
                    }
                }
                if pressed && btn.press(now_ms()) {
                    power_key();
                }
            }
            Watch::Gpe(port, bit, n, _) => {
                // SAFETY: the FADT's GPE0 status byte of this GPE; write-1-to-clear
                let s = unsafe { Port::<u8>::new(port).read() };
                if s & bit != 0 {
                    run_gpe(n, &mut btn);
                    unsafe { Port::<u8>::new(port).write(bit) };
                }
            }
            Watch::None => {}
        }
    }
}

/// Keeps the button's event enable (PWRBTN_EN, or the GPE's enable bit) set: some
/// chipsets, and QEMU, latch the status only when it is, and a wake may clear it (as
/// Linux's acpi_hw_legacy_wake knows). The SCI's interrupt line stays masked unless a
/// driver shares it; while one does, the enable is cleared ([`policy::button_enable`]).
/// Called before the first poll and at every poll.
fn enable_event(watch: &Watch) {
    static SAID: AtomicBool = AtomicBool::new(false);
    let sci = super::power::sleep_acpi().map_or(u16::MAX, |(_, _, r, _)| r.sci_int);
    let claimed = crate::ipc::service::irq_line_claimed(sci);
    // SAFETY: the FADT's PM1a enable register / the GPE0 enable byte of this GPE
    unsafe {
        let decision = match *watch {
            Watch::Fixed(_, en) => {
                let mut last = None;
                for port in en.into_iter().filter(|&p| p != 0) {
                    let mut p = Port::<u16>::new(port);
                    let e = p.read();
                    let d = policy::button_enable(e & super::acpi_s5::PM1_PWRBTN != 0, claimed);
                    match d {
                        Some(true) => p.write(e | super::acpi_s5::PM1_PWRBTN),
                        Some(false) => p.write(e & !super::acpi_s5::PM1_PWRBTN),
                        None => {}
                    }
                    last = last.or(d);
                }
                last
            }
            Watch::Gpe(_, bit, _, en) => {
                let mut p = Port::<u8>::new(en);
                let e = p.read();
                let d = policy::button_enable(e & bit != 0, claimed);
                match d {
                    Some(true) => p.write(e | bit),
                    Some(false) => p.write(e & !bit),
                    None => {}
                }
                d
            }
            Watch::None => return,
        };
        if decision == Some(false) && !SAID.swap(true, Ordering::Relaxed) {
            crate::kprintln!("[aml] the SCI's line {} is a driver's: the power button's event is not enabled (presses are seen only where the chipset latches them anyway)", sci);
        }
    }
}

fn sleep_call(path: &str, arg: u64, st: &mut State) {
    let mut host = KHost::new(st);
    // (the sleep path: the other processors are stopped, Sleep spins)
    host.in_task = false;
    let before = st.aml.accesses;
    match st.aml.eval_opt(path, &[Value::Int(arg)], &mut host) {
        None => crate::kprintln!("[aml] {}: none", path),
        Some(Ok(_)) => crate::kprintln!("[aml] {}({}): ok ({} region accesses)", path, arg, st.aml.accesses - before),
        Some(Err(e)) => crate::kprintln!("[aml] {}({}) failed: {:?} (the sleep goes on)", path, arg, e),
    }
}

/// The AML state for the sleep path: never waits for the lock (the poll task may have been
/// stopped holding it).
fn try_state<T>(f: impl FnOnce(&mut State) -> T) -> Option<T> {
    for _ in 0..100 {
        if let Some(mut g) = AML.try_lock() {
            return g.0.as_mut().map(f);
        }
        spin_us(100);
    }
    crate::kprintln!("[aml] busy: the sleep methods are skipped");
    None
}

/// Before S3 (from the sleep path, `aml.pts` only): `\_TTS(state)`, `\_PTS(state)`,
/// `\_SST(3)` (the sleeping indicator).
pub fn before_sleep(state: u64) {
    try_state(|st| {
        st.pts_ran = false;
        if !st.words.pts {
            return;
        }
        sleep_call("\\_TTS", state, st);
        sleep_call("\\_PTS", state, st);
        sleep_call("\\_SST", 3, st);
        st.pts_ran = true;
    });
}

/// After the wake (from the sleep path, `aml.pts` only and only after a `\_PTS`):
/// `\_SST(2)` (waking), `\_WAK(state)`, `\_SST(1)` (working), `\_TTS(0)`.
pub fn after_wake(state: u64) {
    try_state(|st| {
        if !st.words.pts || !st.pts_ran {
            return;
        }
        st.pts_ran = false;
        sleep_call("\\_SST", 2, st);
        sleep_call("\\_WAK", state, st);
        sleep_call("\\_SST", 1, st);
        sleep_call("\\_TTS", 0, st);
    });
}
