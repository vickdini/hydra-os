//! # ACPI Machine Language (AML) interpreter (w30-a)
//!
//! A bounded interpreter of the AML byte code in the firmware's DSDT and SSDTs: it builds
//! the ACPI namespace from the definition blocks and runs control methods (`\_S5`, `\_PTS`,
//! `\_WAK`, `_STA`, `_INI`, the GPE methods `_Lxx`/`_Exx`). It is plain logic: it touches
//! no hardware itself. Every operation region access (SystemIO, SystemMemory, PCI_Config,
//! EmbeddedControl) goes through the [`Host`] trait, so the host unit tests run it against
//! fake regions and the kernel (`arch::acpi_aml`) against the machine, behind its own
//! policy. The design, the opcode list and the limits: `docs/aml.md`.
//!
//! Written for Hydra from the ACPI specification (6.5, chapters 5, 19 and 20); no ACPICA
//! code is in it.
//!
//! Safety limits ([`Limits`]): a step budget and a time budget per top-level call, a call
//! depth and a nesting depth (the interpreter is recursive: 64 KiB kernel stacks), a loop
//! iteration bound, a sleep budget. An opcode it does not know ends the method with
//! [`Error::BadOpcode`]: the caller logs it and goes on without that method's result.

// The AML names (spaces, object fields, opcodes' variants) are the specification's own and
// documented there; the items whose meaning is Hydra's carry their own comments.
#![allow(missing_docs)]

pub mod exec;
pub mod field;
pub mod ns;
pub mod osi;
pub mod value;

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

pub use ns::{NodeId, Object, ROOT};
pub use value::Value;

/// Operation region address spaces (ACPI 6.5 table 19.6).
pub const SPACE_MEMORY: u8 = 0;
pub const SPACE_IO: u8 = 1;
pub const SPACE_PCI: u8 = 2;
pub const SPACE_EC: u8 = 3;
pub const SPACE_SMBUS: u8 = 4;
pub const SPACE_CMOS: u8 = 5;
pub const SPACE_PCI_BAR: u8 = 6;
pub const SPACE_IPMI: u8 = 7;
pub const SPACE_GPIO: u8 = 8;
pub const SPACE_GSBUS: u8 = 9;
pub const SPACE_PCC: u8 = 0x0A;
/// Hydra's own: a DataRegion (the bytes of a loaded table, read only).
pub const SPACE_TABLE: u8 = 0xF0;

/// A PCI function's address, for PCI_Config regions (from `_SEG`, `_BBN` and `_ADR`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciAddr {
    pub seg: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

/// One region access the interpreter asks the host for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    /// Address space ([`SPACE_IO`], ...).
    pub space: u8,
    /// The address: the port, the physical address, the offset in the PCI function's
    /// configuration space or the EC's register number.
    pub addr: u64,
    /// Bytes: 1, 2, 4 or 8.
    pub width: u8,
    /// The PCI function, for [`SPACE_PCI`].
    pub pci: Option<PciAddr>,
}

/// Why the host refused an access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The policy does not allow this address.
    Denied,
    /// The address space has no handler.
    NoHandler,
    /// The device did not answer in time (the EC).
    Timeout,
}

/// What the interpreter needs from its environment.
pub trait Host {
    /// Reads `a.width` bytes (little endian).
    fn read(&mut self, a: &Access) -> Result<u64, Refused>;
    /// Writes `a.width` bytes.
    fn write(&mut self, a: &Access, v: u64) -> Result<(), Refused>;
    /// `Sleep(ms)`: may give the processor away.
    fn sleep_ms(&mut self, _ms: u64) {}
    /// `Stall(us)`: a busy wait.
    fn stall_us(&mut self, _us: u64) {}
    /// A monotonic clock in nanoseconds (`Timer`, the time budget).
    fn now_ns(&mut self) -> u64 {
        0
    }
    /// `Notify(obj, value)`: `path` is the object's full name (`\_SB.PWRB`).
    fn notify(&mut self, _path: &str, _value: u64) {}
    /// `Store(x, Debug)` and `Fatal`: a line for the log.
    fn debug(&mut self, _text: &str) {}
}

/// Interpreter errors. A method that fails has no result and its side effects up to the
/// failure stay (as on any OS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// An opcode this interpreter does not implement (the byte, 0x5Bxx for extended ones).
    BadOpcode(u16),
    /// The byte code ends inside an object, or a length is out of the table.
    Truncated,
    /// A name that is not in the namespace.
    NotFound(String),
    /// An operand of the wrong type.
    Type(&'static str),
    /// The step budget is spent.
    StepLimit,
    /// The time budget is spent.
    TimeLimit,
    /// The call or nesting depth limit.
    DepthLimit,
    /// A `While` loop ran more than the iteration bound.
    LoopLimit,
    /// The call's allocation budget is spent ([`Limits::memory`]).
    MemoryLimit,
    /// An object over the size bound (1 MiB buffers and strings, packages nested more
    /// than 16 deep).
    SizeLimit,
    /// The host refused a region access.
    Region(Refused, Access),
    /// An access outside its region, or a region the interpreter cannot address.
    BadRegion(&'static str),
    /// Divide by zero.
    DivZero,
    /// An index out of its object.
    Index,
    /// `Fatal` was run.
    Fatal(u64),
    /// Not supported here (Load, LoadTable, Unload, SMBus...).
    Unsupported(&'static str),
    /// A table that is not a definition block.
    BadTable,
}

/// The interpreter's bounds. The defaults are for firmware methods run by the kernel.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Opcodes run per top-level call.
    pub steps: u64,
    /// Nanoseconds per top-level call (0: none; needs [`Host::now_ns`]).
    pub time_ns: u64,
    /// Nested method calls.
    pub calls: u32,
    /// Nested terms (expressions in expressions, blocks in blocks), calls included.
    pub nesting: u32,
    /// Iterations of one `While`.
    pub loops: u64,
    /// Milliseconds of `Sleep` per top-level call; more is skipped.
    pub sleep_ms: u64,
    /// Bytes a top-level call may create (buffers, strings, copies of packages).
    pub memory: u64,
    /// Bytes of stack a top-level call may use below its entry (measured at each nested
    /// term, call and field access): the depth bound that holds whatever a frame costs.
    pub stack: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            steps: 2_000_000,
            time_ns: 2_000_000_000,
            calls: 12,
            nesting: 64,
            loops: 100_000,
            sleep_ms: 2_000,
            memory: 16 << 20,
            stack: 40 << 10,
        }
    }
}

/// A loaded definition block.
pub struct Table {
    /// The whole table, its header included.
    pub bytes: Rc<Vec<u8>>,
    /// Signature (`DSDT`, `SSDT`).
    pub sig: [u8; 4],
    /// OEM table id (for `DataRegion`).
    pub oem: [u8; 6],
    pub oem_table: [u8; 8],
    /// Integers are 64 bits wide (revision 2 and up).
    pub int64: bool,
}

/// What loading a table did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadStats {
    /// Objects created.
    pub objects: usize,
    /// Methods among them.
    pub methods: usize,
    /// Terms that failed (each skipped with the rest of its scope).
    pub errors: usize,
    /// Names defined twice (the later one kept).
    pub duplicates: usize,
    /// The first errors, for the log.
    pub first_errors: Vec<String>,
}

/// The interpreter's state: the tables and the namespace.
pub struct Aml {
    pub tables: Vec<Table>,
    pub ns: ns::Namespace,
    pub limits: Limits,
    /// Region accesses done (all calls).
    pub accesses: u64,
    /// Opcodes run (all calls).
    pub steps: u64,
    /// The PCI functions of PCI_Config regions, found once.
    pub pci_cache: BTreeMap<NodeId, PciAddr>,
}

impl Aml {
    /// An empty namespace with the predefined objects (`\_GPE`, `\_PR_`, `\_SB_`, `\_SI_`,
    /// `\_TZ_`, `\_OSI`, `\_OS_`, `\_REV`, `\_GL_`).
    pub fn new(limits: Limits) -> Aml {
        let mut ns = ns::Namespace::new();
        for s in [b"_GPE", b"_PR_", b"_SB_", b"_SI_", b"_TZ_"] {
            ns.add(ROOT, *s, Object::Scope);
        }
        ns.add(ROOT, *b"_OSI", Object::Native(ns::Native::Osi));
        ns.add(
            ROOT,
            *b"_OS_",
            Object::Value(Value::Str(Vec::from(&b"Microsoft Windows NT"[..]))),
        );
        // As Linux: 2 (ACPICA limits the predefined _REV to 2, firmware checked it for
        // "Linux" when it was 5)
        ns.add(ROOT, *b"_REV", Object::Value(Value::Int(2)));
        ns.add(ROOT, *b"_GL_", Object::Mutex(0));
        Aml {
            tables: Vec::new(),
            ns,
            limits,
            accesses: 0,
            steps: 0,
            pci_cache: BTreeMap::new(),
        }
    }

    /// Loads one definition block (DSDT or SSDT): its top-level terms run, creating the
    /// named objects; method bodies are kept, not parsed, until they are called.
    pub fn load_table(&mut self, bytes: &[u8], host: &mut dyn Host) -> Result<LoadStats, Error> {
        if bytes.len() < 36 || !(bytes[..4] == *b"DSDT" || bytes[..4] == *b"SSDT" || bytes[..4] == *b"PSDT") {
            return Err(Error::BadTable);
        }
        let len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if len < 36 || len > bytes.len() {
            return Err(Error::BadTable);
        }
        let mut oem = [0u8; 6];
        oem.copy_from_slice(&bytes[10..16]);
        let mut oem_table = [0u8; 8];
        oem_table.copy_from_slice(&bytes[16..24]);
        let t = Table {
            bytes: Rc::new(bytes[..len].to_vec()),
            sig: [bytes[0], bytes[1], bytes[2], bytes[3]],
            oem,
            oem_table,
            int64: bytes[8] >= 2,
        };
        self.tables.push(t);
        let ti = self.tables.len() - 1;
        let before = (self.ns.len(), self.ns.methods());
        let mut stats = LoadStats::default();
        exec::Interp::new(self, host).load(ti, &mut stats);
        stats.objects = self.ns.len().saturating_sub(before.0);
        stats.methods = self.ns.methods().saturating_sub(before.1);
        Ok(stats)
    }

    /// Runs the method or reads the object at `path` (absolute, `\_SB.PCI0._STA`, or a
    /// single name relative to the root) with `args`. A name that is a plain value
    /// (`Name(_S5, Package...)`) gives its value.
    pub fn eval(&mut self, path: &str, args: &[Value], host: &mut dyn Host) -> Result<Value, Error> {
        let id = self
            .ns
            .lookup_path(ROOT, path)
            .ok_or_else(|| Error::NotFound(String::from(path)))?;
        self.eval_node(id, args, host)
    }

    /// [`Aml::eval`] of a node.
    pub fn eval_node(&mut self, id: NodeId, args: &[Value], host: &mut dyn Host) -> Result<Value, Error> {
        exec::Interp::new(self, host).call_top(id, args)
    }

    /// Runs `path` if it exists: None when it does not.
    pub fn eval_opt(
        &mut self,
        path: &str,
        args: &[Value],
        host: &mut dyn Host,
    ) -> Option<Result<Value, Error>> {
        let id = self.ns.lookup_path(ROOT, path)?;
        Some(self.eval_node(id, args, host))
    }

    /// The child `name` of `id` evaluated, if there is one.
    pub fn eval_child(
        &mut self,
        id: NodeId,
        name: &[u8; 4],
        args: &[Value],
        host: &mut dyn Host,
    ) -> Option<Result<Value, Error>> {
        let c = self.ns.child(id, name)?;
        Some(self.eval_node(c, args, host))
    }

    /// The `\_Sx` sleep types (SLP_TYPa, SLP_TYPb) of sleep state `name` (`_S5_`): the
    /// first two integers of its package.
    pub fn sleep_types(&mut self, name: &[u8; 4], host: &mut dyn Host) -> Result<(u8, u8), Error> {
        let id = self
            .ns
            .child(ROOT, name)
            .ok_or_else(|| Error::NotFound(String::from_utf8_lossy(name).into()))?;
        let v = self.eval_node(id, &[], host)?;
        let Value::Pkg(p) = v else {
            return Err(Error::Type("sleep state is not a package"));
        };
        let p = p.borrow();
        let int = |v: Option<&Value>| match v {
            Some(Value::Int(i)) => Some(*i as u8 & 7),
            _ => None,
        };
        let a = int(p.first()).ok_or(Error::Type("sleep type is not an integer"))?;
        Ok((a, int(p.get(1)).unwrap_or(a)))
    }

    /// Every Device, Processor, ThermalZone and PowerResource node, in namespace order.
    pub fn devices(&self) -> Vec<NodeId> {
        self.ns
            .walk()
            .into_iter()
            .filter(|&n| {
                matches!(
                    self.ns.obj(n),
                    Object::Device
                        | Object::Processor { .. }
                        | Object::ThermalZone
                        | Object::PowerResource { .. }
                )
            })
            .collect()
    }

    /// A device's `_HID` (or first `_CID`) as text: an EISA id (`PNP0C0C`) or a string.
    pub fn hid(&mut self, dev: NodeId, host: &mut dyn Host) -> Option<String> {
        let v = match self.eval_child(dev, b"_HID", &[], host) {
            Some(Ok(v)) => v,
            _ => return None,
        };
        value::id_text(&v)
    }

    /// The `_CID`s of a device as text.
    pub fn cids(&mut self, dev: NodeId, host: &mut dyn Host) -> Vec<String> {
        match self.eval_child(dev, b"_CID", &[], host) {
            Some(Ok(Value::Pkg(p))) => p.borrow().iter().filter_map(value::id_text).collect(),
            Some(Ok(v)) => value::id_text(&v).into_iter().collect(),
            _ => Vec::new(),
        }
    }

    /// `_STA` of a device: 0x0F (present, enabled, shown, working) when it has none.
    pub fn sta(&mut self, dev: NodeId, host: &mut dyn Host) -> Result<u64, Error> {
        match self.eval_child(dev, b"_STA", &[], host) {
            None => Ok(0x0F),
            Some(r) => r.and_then(|v| v.as_int().ok_or(Error::Type("_STA is not an integer"))),
        }
    }

    /// The devices whose `_HID` or `_CID` is `id`.
    pub fn find_hid(&mut self, id: &str, host: &mut dyn Host) -> Vec<NodeId> {
        let mut out = Vec::new();
        for d in self.devices() {
            if self.hid(d, host).as_deref() == Some(id) || self.cids(d, host).iter().any(|c| c == id) {
                out.push(d);
            }
        }
        out
    }

    /// `_INI` as an OS runs it: `\_SB._INI` first, then for every device whose `_STA` says
    /// present (or functioning), its `_INI`, parents before children; the children of a
    /// device that is neither present nor functioning are skipped. Returns (run, failed).
    pub fn run_ini(
        &mut self,
        host: &mut dyn Host,
        mut log: impl FnMut(&str, &Result<Value, Error>),
    ) -> (usize, usize) {
        let (mut run, mut failed) = (0, 0);
        if let Some(sb) = self.ns.child(ROOT, b"_SB_") {
            if let Some(r) = self.eval_child(sb, b"_INI", &[], host) {
                run += 1;
                failed += r.is_err() as usize;
                log("\\_SB._INI", &r);
            }
        }
        let mut skip: Vec<NodeId> = Vec::new();
        for d in self.devices() {
            if skip.iter().any(|&s| self.ns.is_under(d, s)) {
                continue;
            }
            let sta = self.sta(d, host).unwrap_or(0);
            if sta & 1 == 0 {
                if sta & 8 == 0 {
                    skip.push(d);
                }
                continue;
            }
            if let Some(r) = self.eval_child(d, b"_INI", &[], host) {
                run += 1;
                failed += r.is_err() as usize;
                let p = self.ns.path(d);
                log(&p, &r);
            }
        }
        (run, failed)
    }

    /// `_REG(space, 1)` for every device with a `_REG` method whose scope has a region of
    /// `space` (as an OS does when it installs the space's handler).
    pub fn run_reg(&mut self, space: u8, host: &mut dyn Host) -> (usize, usize) {
        let (mut run, mut failed) = (0, 0);
        let regs: Vec<NodeId> = self
            .ns
            .walk()
            .into_iter()
            .filter(|&n| self.ns.name(n) == *b"_REG")
            .collect();
        for r in regs {
            let parent = self.ns.parent(r);
            let has = self
                .ns
                .children(parent)
                .iter()
                .any(|&c| matches!(self.ns.obj(c), Object::Region(reg) if reg.space == space));
            if has {
                run += 1;
                failed += self
                    .eval_node(r, &[Value::Int(space as u64), Value::Int(1)], host)
                    .is_err() as usize;
            }
        }
        (run, failed)
    }
}
