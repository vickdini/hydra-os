//! The CPU temperature files: names and text from MSR samples.

use crate::pseudo::hwmon::*;

#[test]
fn paths() {
    assert_eq!(classify(&["class", "hwmon", "hwmon0", "name"]), Some(Sensor::Name));
    assert_eq!(classify(&["class", "hwmon", "hwmon0", "temp1_input"]), Some(Sensor::Temp(1, Attr::Input)));
    assert_eq!(classify(&["devices", "platform", "coretemp.0", "hwmon", "hwmon0", "temp3_crit_alarm"]), Some(Sensor::Temp(3, Attr::CritAlarm)));
    assert_eq!(classify(&["class", "hwmon", "hwmon0", "temp2_label"]), Some(Sensor::Temp(2, Attr::Label)));
    assert_eq!(classify(&["class", "thermal", "thermal_zone0", "temp"]), Some(Sensor::Zone(ZoneAttr::Temp)));
    assert_eq!(classify(&["devices", "virtual", "thermal", "thermal_zone0", "type"]), Some(Sensor::Zone(ZoneAttr::Type)));
    for bad in [
        &["class", "hwmon", "hwmon0", "temp0_input"][..],
        &["class", "hwmon", "hwmon0", "temp01_input"],
        &["class", "hwmon", "hwmon0", "temp1_foo"],
        &["class", "hwmon", "hwmon1", "temp1_input"],
        &["class", "hwmon", "hwmon0", "fan1_input"],
        &["class", "thermal", "thermal_zone0", "trip_point_0_temp"],
        &["class", "hwmon", "hwmon0"],
    ] {
        assert_eq!(classify(bad), None, "{:?}", bad);
    }
}

/// A sample word as `SYS_MSR_READ(0x19C, cpu)` gives it: valid, `below` degrees under
/// TjMax, core `core`.
fn cpu(core: u64, below: u64) -> u64 {
    SAMPLED | core << 40 | 1 << 31 | below << 16
}

#[test]
fn texts() {
    let mut s = Samples { target: 105 << 16, package: Some(50 << 16), cores: Vec::new() };
    // Four logical CPUs, two cores: the first CPU of each core counts
    s.add_cpu(cpu(0, 60));
    s.add_cpu(cpu(1, 58));
    s.add_cpu(cpu(0, 10));
    s.add_cpu(cpu(1, 10));
    s.add_cpu(0); // (not sampled)
    assert_eq!(s.cores.len(), 2);
    assert_eq!(text(Sensor::Name, &s).as_deref(), Some("coretemp\n"));
    assert_eq!(text(Sensor::Temp(1, Attr::Input), &s).as_deref(), Some("55000\n"));
    assert_eq!(text(Sensor::Temp(1, Attr::Label), &s).as_deref(), Some("Package id 0\n"));
    assert_eq!(text(Sensor::Temp(2, Attr::Input), &s).as_deref(), Some("45000\n"));
    assert_eq!(text(Sensor::Temp(3, Attr::Input), &s).as_deref(), Some("47000\n"));
    assert_eq!(text(Sensor::Temp(3, Attr::Label), &s).as_deref(), Some("Core 1\n"));
    assert_eq!(text(Sensor::Temp(2, Attr::Crit), &s).as_deref(), Some("105000\n"));
    assert_eq!(text(Sensor::Temp(2, Attr::Max), &s).as_deref(), Some("105000\n"));
    assert_eq!(text(Sensor::Temp(2, Attr::CritAlarm), &s).as_deref(), Some("0\n"));
    // No such core
    assert_eq!(text(Sensor::Temp(4, Attr::Input), &s), None);
    // The zone is the package
    assert_eq!(text(Sensor::Zone(ZoneAttr::Temp), &s).as_deref(), Some("55000\n"));
    assert_eq!(text(Sensor::Zone(ZoneAttr::Type), &s).as_deref(), Some("x86_pkg_temp\n"));
}

#[test]
fn invalid_readings_and_defaults() {
    // A core word without the valid bit has no reading; the package word has no such bit
    assert_eq!(millideg(40 << 16, 100, false), None);
    assert_eq!(millideg(40 << 16, 100, true), Some(60_000));
    // TjMax missing: 100
    let mut s = Samples::default();
    assert_eq!(s.tjmax(), 100);
    s.add_cpu(cpu(0, 30) | 1 << 4);
    assert_eq!(text(Sensor::Temp(2, Attr::Input), &s).as_deref(), Some("70000\n"));
    assert_eq!(text(Sensor::Temp(2, Attr::CritAlarm), &s).as_deref(), Some("1\n"));
    // No package sensor: no temp1, no zone
    assert_eq!(text(Sensor::Temp(1, Attr::Input), &s), None);
    assert_eq!(text(Sensor::Zone(ZoneAttr::Temp), &s), None);
}
