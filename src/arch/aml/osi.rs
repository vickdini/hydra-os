//! `\_OSI` answered as Linux answers it: true for the Windows versions (firmware tests
//! them to enable features it gates on a "new enough" OS) and the feature-group strings
//! Linux claims; false for "Linux" and "Darwin" (Linux has said no to "Linux" since 2.6.28:
//! firmware used it to switch to untested paths).

/// The interface names `\_OSI` says yes to.
pub const SUPPORTED: &[&str] = &[
    "Windows 2000",
    "Windows 2001",
    "Windows 2001 SP1",
    "Windows 2001.1",
    "Windows 2001 SP2",
    "Windows 2001.1 SP1",
    "Windows 2006",
    "Windows 2006.1",
    "Windows 2006 SP1",
    "Windows 2006 SP2",
    "Windows 2009",
    "Windows 2012",
    "Windows 2013",
    "Windows 2015",
    "Windows 2016",
    "Windows 2017",
    "Windows 2017.2",
    "Windows 2018",
    "Windows 2018.2",
    "Windows 2019",
    "Windows 2020",
    "Windows 2021",
    "Windows 2022",
    "Module Device",
    "Processor Device",
    "3.0 Thermal Model",
    "3.0 _SCP Extensions",
    "Processor Aggregator Device",
];

/// Whether `\_OSI(name)` is true.
pub fn supported(name: &[u8]) -> bool {
    SUPPORTED.iter().any(|s| s.as_bytes() == name)
}
