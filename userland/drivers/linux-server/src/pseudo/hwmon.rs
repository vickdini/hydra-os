//! # The CPU temperature files (wave 15, Group E)
//!
//! `/sys/class/hwmon/hwmon0` (Linux's coretemp: `temp1` the package, `temp<core+2>` each
//! core) and `/sys/class/thermal/thermal_zone0` (`x86_pkg_temp`), made from the kernel's
//! samples of the thermal MSRs (`SYS_MSR_READ`, `arch::thermal`): which file a path names
//! ([`classify`]) and its text ([`text`]). The kernel writes the directories (empty
//! placeholder files) only on hardware with the sensors; linux-server serves the values.
//!
//! Pure code: `tests/host-w15-e` runs it on the host.

#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;

/// One of the sensor files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sensor {
    /// `hwmon0/name`.
    Name,
    /// `hwmon0/temp<n>_input` and its kin.
    Temp(u8, Attr),
    /// `thermal_zone0/<file>`.
    Zone(ZoneAttr),
}

/// A `temp<n>_*` attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attr {
    Input,
    Label,
    Max,
    Crit,
    CritAlarm,
}

/// A thermal zone attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneAttr {
    Type,
    Temp,
    Mode,
    Policy,
    Policies,
}

/// Which sensor file path components `c` (below `/sys`) name.
pub fn classify(c: &[&str]) -> Option<Sensor> {
    let file = match c {
        ["class", "hwmon", "hwmon0", f] => *f,
        ["devices", "platform", "coretemp.0", "hwmon", "hwmon0", f] => *f,
        ["class", "thermal", "thermal_zone0", f] | ["devices", "virtual", "thermal", "thermal_zone0", f] => {
            return Some(Sensor::Zone(match *f {
                "type" => ZoneAttr::Type,
                "temp" => ZoneAttr::Temp,
                "mode" => ZoneAttr::Mode,
                "policy" => ZoneAttr::Policy,
                "available_policies" => ZoneAttr::Policies,
                _ => return None,
            }));
        }
        _ => return None,
    };
    if file == "name" {
        return Some(Sensor::Name);
    }
    let rest = file.strip_prefix("temp")?;
    let us = rest.find('_')?;
    let n: u8 = rest[..us].parse().ok()?;
    if n == 0 || rest[..us].starts_with('0') {
        return None;
    }
    let attr = match &rest[us + 1..] {
        "input" => Attr::Input,
        "label" => Attr::Label,
        "max" => Attr::Max,
        "crit" => Attr::Crit,
        "crit_alarm" => Attr::CritAlarm,
        _ => return None,
    };
    Some(Sensor::Temp(n, attr))
}

/// Bit 62 of a sample: taken (`arch::thermal::SAMPLED`).
pub const SAMPLED: u64 = 1 << 62;

/// The samples the files are made of.
#[derive(Clone, Debug, Default)]
pub struct Samples {
    /// `MSR_TEMPERATURE_TARGET` (0 if not read).
    pub target: u64,
    /// `IA32_PACKAGE_THERM_STATUS`, if there is a package sensor.
    pub package: Option<u64>,
    /// Per core (each once): `(core number, IA32_THERM_STATUS)`.
    pub cores: Vec<(u32, u64)>,
}

impl Samples {
    /// Adds CPU sample `v` (`SYS_MSR_READ(0x19C, cpu)`: the core number at bits 40..48);
    /// the first CPU of a core wins.
    pub fn add_cpu(&mut self, v: u64) {
        if v & SAMPLED == 0 {
            return;
        }
        let core = ((v >> 40) & 0xFF) as u32;
        if !self.cores.iter().any(|c| c.0 == core) {
            self.cores.push((core, v & 0xFFFF_FFFF));
            self.cores.sort_unstable_by_key(|c| c.0);
        }
    }

    /// TjMax in degrees (the target's bits 23:16; 100 if the CPU gives none).
    pub fn tjmax(&self) -> i64 {
        match (self.target >> 16) & 0xFF {
            0 => 100,
            t => t as i64,
        }
    }

    /// The status word of `temp<n>` (1: the package, `core + 2`: a core).
    fn status(&self, n: u8) -> Option<u64> {
        if n == 1 {
            return self.package;
        }
        let core = n as u32 - 2;
        self.cores.iter().find(|c| c.0 == core).map(|c| c.1)
    }
}

/// Millidegrees of a status word under TjMax `tj` (`None`: no valid reading; a core's word
/// says so in bit 31, the package's has no such bit).
pub fn millideg(status: u64, tj: i64, package: bool) -> Option<i64> {
    if !package && status & (1 << 31) == 0 {
        return None;
    }
    Some((tj - ((status >> 16) & 0x7F) as i64) * 1000)
}

/// The text of `f` (`None`: no such sensor here, or no reading).
pub fn text(f: Sensor, s: &Samples) -> Option<String> {
    let tj = s.tjmax();
    Some(match f {
        Sensor::Name => String::from("coretemp\n"),
        Sensor::Temp(n, a) => {
            let st = s.status(n)?;
            match a {
                Attr::Input => alloc::format!("{}\n", millideg(st, tj, n == 1)?),
                Attr::Label if n == 1 => String::from("Package id 0\n"),
                Attr::Label => alloc::format!("Core {}\n", n - 2),
                Attr::Max | Attr::Crit => alloc::format!("{}\n", tj * 1000),
                // The critical temperature status (bit 4, sticky log bit 5 aside)
                Attr::CritAlarm => alloc::format!("{}\n", (st >> 4) & 1),
            }
        }
        Sensor::Zone(z) => match z {
            ZoneAttr::Type => String::from("x86_pkg_temp\n"),
            ZoneAttr::Temp => alloc::format!("{}\n", millideg(s.package?, tj, true)?),
            ZoneAttr::Mode => String::from("enabled\n"),
            ZoneAttr::Policy | ZoneAttr::Policies => String::from("step_wise\n"),
        },
    })
}
