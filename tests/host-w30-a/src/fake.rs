//! A fake machine for the interpreter: byte-addressed memory per address space (PCI
//! configuration space per function), a log of every access, refusals on request.

use crate::aml::{Access, Host, PciAddr, Refused};
use std::collections::HashMap;

/// One logged access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logged {
    pub write: bool,
    pub a: Access,
    pub v: u64,
}

#[derive(Default)]
pub struct Fake {
    pub mem: HashMap<(u8, Option<PciAddr>, u64), u8>,
    pub log: Vec<Logged>,
    pub notes: Vec<(String, u64)>,
    pub debug: Vec<String>,
    /// Spaces whose accesses are refused.
    pub deny: Vec<u8>,
    /// Reads of unset bytes give this.
    pub fill: u8,
    pub clock: u64,
    pub slept: u64,
    /// The kernel's region policy, applied as `KHost` applies it (None: everything allowed).
    pub policy: Option<crate::acpi_aml_policy::Policy>,
    /// The refusals of the policy.
    pub refused: Vec<(Access, crate::acpi_aml_policy::Deny)>,
}

impl Fake {
    pub fn new() -> Fake {
        Fake::default()
    }

    pub fn set(&mut self, space: u8, pci: Option<PciAddr>, addr: u64, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            self.mem.insert((space, pci, addr + i as u64), *b);
        }
    }

    pub fn get(&self, space: u8, pci: Option<PciAddr>, addr: u64, n: usize) -> u64 {
        (0..n).rev().fold(0u64, |a, i| a << 8 | *self.mem.get(&(space, pci, addr + i as u64)).unwrap_or(&self.fill) as u64)
    }

    pub fn writes(&self) -> Vec<&Logged> {
        self.log.iter().filter(|l| l.write).collect()
    }

    /// The log as text lines, for the test output.
    pub fn text(&self) -> Vec<String> {
        self.log
            .iter()
            .map(|l| {
                let sp = match l.a.space {
                    0 => "mem".to_string(),
                    1 => "io".to_string(),
                    2 => format!("pci {:02x}:{:02x}.{}", l.a.pci.unwrap().bus, l.a.pci.unwrap().dev, l.a.pci.unwrap().func),
                    3 => "ec".to_string(),
                    s => format!("space{}", s),
                };
                format!("{} {} {:#x}/{} = {:#x}", if l.write { "W" } else { "R" }, sp, l.a.addr, l.a.width, l.v)
            })
            .collect()
    }
}

impl Host for Fake {
    fn read(&mut self, a: &Access) -> Result<u64, Refused> {
        if self.deny.contains(&a.space) {
            return Err(Refused::Denied);
        }
        if let Some(Err(d)) = self.policy.as_ref().map(|p| p.check(a, None)) {
            self.refused.push((*a, d));
            return Err(Refused::Denied);
        }
        let v = self.get(a.space, a.pci, a.addr, a.width as usize);
        self.log.push(Logged { write: false, a: *a, v });
        Ok(v)
    }

    fn write(&mut self, a: &Access, v: u64) -> Result<(), Refused> {
        if self.deny.contains(&a.space) {
            return Err(Refused::Denied);
        }
        if let Some(Err(d)) = self.policy.as_ref().map(|p| p.check(a, Some(v))) {
            self.refused.push((*a, d));
            return Err(Refused::Denied);
        }
        self.log.push(Logged { write: true, a: *a, v });
        let b = v.to_le_bytes();
        self.set(a.space, a.pci, a.addr, &b[..a.width as usize]);
        Ok(())
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.slept += ms;
        self.clock += ms * 1_000_000;
    }

    fn now_ns(&mut self) -> u64 {
        self.clock += 1000;
        self.clock
    }

    fn notify(&mut self, path: &str, value: u64) {
        self.notes.push((path.to_string(), value));
    }

    fn debug(&mut self, text: &str) {
        self.debug.push(text.to_string());
    }
}
