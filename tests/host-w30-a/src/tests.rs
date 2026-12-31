//! 30-A's tests: the AML interpreter against ASL programs compiled with iasl
//! (`asl/*.asl`, `asl/build.sh`) and against firmware tables (`tables/NAME/`, not
//! committed: `fetch-tables.sh`), with the fake machine of `fake.rs`.

use crate::aml::{self, Aml, Error, Limits, Object, Refused, Value, SPACE_EC, SPACE_IO, SPACE_MEMORY, SPACE_PCI};
use crate::fake::Fake;
use std::path::PathBuf;

const OPS: &[u8] = include_bytes!("../asl/ops.aml");
const HW: &[u8] = include_bytes!("../asl/hw.aml");
const SSDT: &[u8] = include_bytes!("../asl/ssdt.aml");
const REV1: &[u8] = include_bytes!("../asl/rev1.aml");

fn load(tables: &[&[u8]], host: &mut Fake) -> Aml {
    let mut a = Aml::new(Limits::default());
    for t in tables {
        let s = a.load_table(t, host).expect("a definition block");
        assert_eq!(s.errors, 0, "load errors: {:?}", s.first_errors);
    }
    a
}

fn int(v: Result<Value, Error>) -> u64 {
    match v {
        Ok(Value::Int(i)) => i,
        v => panic!("not an integer: {:?}", v),
    }
}

fn pci(bus: u8, dev: u8, func: u8) -> Option<aml::PciAddr> {
    Some(aml::PciAddr { seg: 0, bus, dev, func })
}

#[test]
fn operators_control_flow_and_objects() {
    let mut f = Fake::new();
    let mut a = load(&[OPS], &mut f);
    for t in ["T01", "T02", "T03", "T04", "T05", "T06", "T07", "T08", "T09", "T10"] {
        assert_eq!(int(a.eval(&format!("\\{}", t), &[], &mut f)), 0, "{} failed at check", t);
    }
    // No region was touched
    assert!(f.log.is_empty());
}

#[test]
fn revision_1_tables_have_32_bit_integers() {
    let mut f = Fake::new();
    let mut a = load(&[REV1], &mut f);
    assert_eq!(int(a.eval("\\T32", &[], &mut f)), 0);
}

#[test]
fn limits_end_runaway_methods() {
    let mut f = Fake::new();
    let mut a = load(&[OPS], &mut f);
    let e = a.eval("\\LOOP", &[], &mut f).unwrap_err();
    assert!(matches!(e, Error::LoopLimit | Error::StepLimit | Error::TimeLimit), "{:?}", e);
    assert_eq!(a.eval("\\DEEP", &[Value::Int(0)], &mut f).unwrap_err(), Error::DepthLimit);
    // A time budget: the fake clock moves 1 us per look
    a.limits = Limits { time_ns: 200_000, loops: u64::MAX, steps: u64::MAX, ..Limits::default() };
    assert_eq!(a.eval("\\LOOP", &[], &mut f).unwrap_err(), Error::TimeLimit);
    // The namespace is still usable after the failures
    a.limits = Limits::default();
    assert_eq!(int(a.eval("\\T01", &[], &mut f)), 0);
}

#[test]
fn sleep_types_match_the_byte_search() {
    let mut f = Fake::new();
    let mut a = load(&[HW, SSDT], &mut f);
    assert_eq!(a.sleep_types(b"_S5_", &mut f), Ok((7, 7)));
    assert_eq!(a.sleep_types(b"_S3_", &mut f), Ok((5, 5)));
    assert_eq!(a.sleep_types(b"_S0_", &mut f), Ok((0, 0)));
    assert!(matches!(a.sleep_types(b"_S4_", &mut f), Err(Error::NotFound(_))));
    assert_eq!(crate::acpi_s5::s5_sleep_types(HW), Some((7, 7)));
    assert!(f.log.is_empty());
}

#[test]
fn pts_and_wak_touch_the_expected_registers() {
    let mut f = Fake::new();
    let mut a = load(&[HW, SSDT], &mut f);
    a.eval("\\_PTS", &[Value::Int(3)], &mut f).unwrap();
    let text = f.text();
    // SLPS (GNVS byte 2, AnyAcc: one byte), then GEN1 (LPC 00:1f.0 config 0x84, a word)
    assert_eq!(text, vec!["W mem 0x7ff00002/1 = 0x3", "W pci 00:1f.0 0x84/2 = 0xa01"], "{:?}", text);
    assert_eq!(f.debug, vec!["0x3"]);
    f.log.clear();
    let r = a.eval("\\_WAK", &[Value::Int(3)], &mut f).unwrap();
    let Value::Pkg(p) = r else { panic!("_WAK's package") };
    assert_eq!(p.borrow().len(), 2);
    assert_eq!(f.notes, vec![("\\_SB_.PWRB".to_string(), 2)]);
    assert_eq!(f.text(), vec!["W mem 0x7ff00003/1 = 0x3", "W mem 0x7ff00002/1 = 0x0"]);
    assert_eq!(int(a.eval("\\WCNT", &[], &mut f)), 1);
    // _PTS(5) leaves the LPC alone
    f.log.clear();
    a.eval("\\_PTS", &[Value::Int(5)], &mut f).unwrap();
    assert_eq!(f.text(), vec!["W mem 0x7ff00002/1 = 0x5"]);
}

#[test]
fn ini_order_sta_and_reg() {
    let mut f = Fake::new();
    let mut a = load(&[HW, SSDT], &mut f);
    let mut ran = Vec::new();
    let (run, failed) = a.run_ini(&mut f, |p, r| ran.push((p.to_string(), r.is_ok())));
    // \_SB._INI (OSYS = 2013 as Windows 2013 is claimed); LID0 not present (the EC's
    // _REG has not run) and not functioning: its child's _INI is skipped
    assert_eq!((run, failed), (1, 0), "{:?}", ran);
    assert!(f.text().contains(&"W mem 0x7ff00000/2 = 0x7dd".to_string()), "{:?}", f.text());
    assert_ne!(int(a.eval("\\WCNT", &[], &mut f)), 0x99);
    // _REG(EmbeddedControl, 1): only the EC's scope has an EC region
    assert_eq!(a.run_reg(SPACE_EC, &mut f), (1, 0));
    assert_eq!(a.run_reg(SPACE_IO, &mut f), (0, 0));
    let lid = a.ns.lookup_path(0, "\\_SB.LID0").unwrap();
    assert_eq!(a.sta(lid, &mut f), Ok(0x0F));
    let (run, failed) = a.run_ini(&mut f, |_, _| {});
    assert_eq!((run, failed), (2, 0));
    assert_eq!(int(a.eval("\\WCNT", &[], &mut f)), 0x99);
}

#[test]
fn index_and_bank_fields() {
    let mut f = Fake::new();
    f.set(SPACE_IO, None, 0x71, &[0x34]);
    let mut a = load(&[HW], &mut f);
    // CM41 (16 bits at CMOS index 0x41, byte access): index 0x41, data, index 0x42, data
    assert_eq!(int(a.eval("\\RCM", &[], &mut f)), 0x3434);
    assert_eq!(f.text(), vec!["W io 0x70/1 = 0x41", "R io 0x71/1 = 0x34", "W io 0x70/1 = 0x42", "R io 0x71/1 = 0x34"]);
    f.log.clear();
    a.eval("\\WCM", &[Value::Int(0x5A)], &mut f).unwrap();
    assert_eq!(f.text(), vec!["W io 0x70/1 = 0x40", "W io 0x71/1 = 0x5a"]);
    // BankField: the bank register gets 2, then the banked byte is read
    f.log.clear();
    f.set(SPACE_IO, None, 0x504, &[0x22]);
    let bnk = a.ns.lookup_path(0, "\\_SB.BNK").unwrap();
    assert_eq!(a.sta(bnk, &mut f), Ok(0x0F));
    assert_eq!(f.text(), vec!["W io 0x500/1 = 0x2", "R io 0x504/1 = 0x22"]);
}

#[test]
fn update_rules_and_access_widths() {
    let mut f = Fake::new();
    f.set(SPACE_IO, None, 0x410, &[0x0F, 0xFF]);
    let mut a = load(&[HW], &mut f);
    assert_eq!(int(a.eval("\\RTH", &[], &mut f)), 0);
    a.eval("\\WTH", &[Value::Int(5)], &mut f).unwrap();
    // Preserve: the word is read, bits 4-6 replaced
    assert_eq!(f.get(SPACE_IO, None, 0x410, 2), 0xFF5F);
    assert_eq!(&f.text()[1..], &["R io 0x410/2 = 0xff0f", "W io 0x410/2 = 0xff5f"]);
    f.log.clear();
    a.eval("\\WW1", &[Value::Int(1)], &mut f).unwrap();
    a.eval("\\WW0", &[Value::Int(2)], &mut f).unwrap();
    // WriteAsOnes / WriteAsZeros: no read
    assert_eq!(f.text(), vec!["W io 0x430/1 = 0xf7", "W io 0x431/1 = 0x8"]);
    f.log.clear();
    a.eval("\\WXU", &[Value::Int(0xBEEF)], &mut f).unwrap();
    assert_eq!(f.text(), vec!["R io 0x440/4 = 0x0", "W io 0x440/4 = 0xbeef0000"]);
    assert_eq!(int(a.eval("\\RXU", &[], &mut f)), 0xBEEF);
    // A 128-bit field reads as a 16-byte buffer
    f.set(SPACE_MEMORY, None, 0x7FF0_0010, &(1..=16).collect::<Vec<u8>>());
    match a.eval("\\RBIG", &[], &mut f).unwrap() {
        Value::Buf(b) => assert_eq!(*b.borrow(), (1..=16).collect::<Vec<u8>>()),
        v => panic!("{:?}", v),
    }
}

#[test]
fn embedded_controller_and_pci_config() {
    let mut f = Fake::new();
    f.set(SPACE_EC, None, 0x11, &[0x34, 0x12]);
    f.set(SPACE_PCI, pci(0, 0, 0), 0, &[0x86, 0x80, 0x04, 0x0A]);
    let mut a = load(&[HW, SSDT], &mut f);
    assert_eq!(int(a.eval("\\RBAT", &[], &mut f)), 0x1234);
    assert_eq!(f.text(), vec!["R ec 0x11/1 = 0x34", "R ec 0x12/1 = 0x12"]);
    f.log.clear();
    assert_eq!(int(a.eval("\\RDID", &[], &mut f)), 0x0A04);
    assert_eq!(f.text(), vec!["R pci 00:00.0 0x0/4 = 0xa048086"]);
    // A device behind a bridge: the bridge's header type and secondary bus are read
    f.log.clear();
    f.set(SPACE_PCI, pci(0, 0x1C, 0), 0x0E, &[0x81]);
    f.set(SPACE_PCI, pci(0, 0x1C, 0), 0x19, &[0x02]);
    f.fill = 0xFF;
    let px = a.ns.lookup_path(0, "\\_SB.PCI0.RP01.PXSX").unwrap();
    assert_eq!(a.sta(px, &mut f), Ok(0));
    assert_eq!(f.text(), vec!["R pci 00:1c.0 0xe/1 = 0x81", "R pci 00:1c.0 0x19/1 = 0x2", "R pci 02:00.0 0x0/2 = 0xffff"]);
    f.set(SPACE_PCI, pci(2, 0, 0), 0, &[0xEC, 0x10]);
    assert_eq!(a.sta(px, &mut f), Ok(0x0F));
}

#[test]
fn gpe_methods_notify_and_hids() {
    let mut f = Fake::new();
    let mut a = load(&[HW, SSDT], &mut f);
    let pb = a.find_hid("PNP0C0C", &mut f);
    assert_eq!(pb.len(), 1);
    assert_eq!(a.ns.path(pb[0]), "\\_SB_.PWRB");
    assert_eq!(a.sta(pb[0], &mut f), Ok(0x0B));
    a.eval("\\_GPE._L1D", &[], &mut f).unwrap();
    assert_eq!(f.notes, vec![("\\_SB_.PWRB".to_string(), 0x80)]);
    assert_eq!(a.find_hid("PNP0A03", &mut f).len(), 1, "a _CID match");
    // _PRW: the wake GPE
    match a.eval("\\_SB.PWRB._PRW", &[], &mut f).unwrap() {
        Value::Pkg(p) => assert_eq!(p.borrow()[0].as_int(), Some(0x1D)),
        v => panic!("{:?}", v),
    }
}

#[test]
fn ssdt_externals_scopes_and_top_level_code() {
    let mut f = Fake::new();
    let mut a = load(&[HW, SSDT], &mut f);
    assert_eq!(int(a.eval("\\HAVM", &[], &mut f)), 2, "CondRefOf of an External only is false");
    assert!(matches!(a.eval("\\CALM", &[], &mut f), Err(Error::NotFound(_))));
    let g = a.ns.lookup_path(0, "\\_SB.PCI0.GFX0").unwrap();
    assert!(matches!(a.ns.obj(g), Object::Device));
    a.eval("\\_SB.PCI0.GFX0._DOS", &[Value::Int(4)], &mut f).unwrap();
    assert_eq!(int(a.eval("\\WCNT", &[], &mut f)), 4);
}

#[test]
fn failures_are_errors_not_panics() {
    let mut f = Fake::new();
    let mut a = load(&[HW], &mut f);
    let bad = a.ns.lookup_path(0, "\\_SB.BAD").unwrap();
    assert!(matches!(a.sta(bad, &mut f), Err(Error::NotFound(_))));
    // A refused region: the method fails with the access it wanted
    f.deny = vec![SPACE_MEMORY];
    match a.eval("\\_PTS", &[Value::Int(3)], &mut f) {
        Err(Error::Region(Refused::Denied, acc)) => assert_eq!((acc.space, acc.addr), (SPACE_MEMORY, 0x7FF0_0002)),
        r => panic!("{:?}", r),
    }
}

/// A table with a method using an opcode the interpreter does not know (0x5B 0xFF) and a
/// truncated term.
fn handmade() -> Vec<u8> {
    let mut t = b"DSDT\0\0\0\0\x02\0HYDRA BADTABLE\x01\0\0\0HYDR\x01\0\0\0".to_vec();
    // Method (BADM, 0) { 0x5B 0xFF }
    t.extend([0x14, 0x08, b'B', b'A', b'D', b'M', 0x00, 0x5B, 0xFF]);
    // Name (GOOD, 0x2A)
    t.extend([0x08, b'G', b'O', b'O', b'D', 0x0A, 0x2A]);
    // Scope with a bad term inside, then a good Name after the scope
    t.extend([0x10, 0x0B, b'\\', b'_', b'S', b'B', b'_', 0x5B, 0xEE, 0x00, 0x00, 0x00]);
    t.extend([0x08, b'A', b'F', b'T', b'R', 0x01]);
    let n = t.len() as u32;
    t[4..8].copy_from_slice(&n.to_le_bytes());
    t
}

#[test]
fn unknown_opcodes_refuse_the_method_and_loading_goes_on() {
    let mut f = Fake::new();
    let mut a = Aml::new(Limits::default());
    let s = a.load_table(&handmade(), &mut f).unwrap();
    assert_eq!(s.errors, 1, "{:?}", s.first_errors);
    assert_eq!(a.eval("\\BADM", &[], &mut f).unwrap_err(), Error::BadOpcode(0x5BFF));
    assert_eq!(int(a.eval("\\GOOD", &[], &mut f)), 0x2A);
    assert_eq!(int(a.eval("\\AFTR", &[], &mut f)), 1);
    assert_eq!(a.load_table(b"FACP", &mut f).unwrap_err(), Error::BadTable);
}

/// Every method of every node with no arguments needed... and those that take some,
/// with zeros: none may panic, whatever the bytes.
fn run_everything(a: &mut Aml, f: &mut Fake) -> (usize, usize) {
    let (mut ok, mut failed) = (0, 0);
    for n in a.ns.walk() {
        if let Object::Method(m) = a.ns.obj(n).clone() {
            let args = vec![Value::Int(0); m.args as usize];
            match a.eval_node(n, &args, f) {
                Ok(_) => ok += 1,
                Err(_) => failed += 1,
            }
        }
    }
    (ok, failed)
}

/// The kinds of error of the methods that fail with zero arguments, with an example each.
fn fail_kinds(a: &mut Aml, f: &mut Fake) -> Vec<(String, usize, String)> {
    let mut m: std::collections::BTreeMap<String, (usize, String)> = Default::default();
    for n in a.ns.walk() {
        if let Object::Method(me) = a.ns.obj(n).clone() {
            let args = vec![Value::Int(0); me.args as usize];
            if let Err(e) = a.eval_node(n, &args, f) {
                let k = format!("{:?}", e);
                let k = k.split(['(', ' ']).next().unwrap_or("").to_string();
                let ent = m.entry(k).or_insert((0, String::new()));
                ent.0 += 1;
                if ent.1.is_empty() {
                    ent.1 = format!("{} {:?}", a.ns.path(n), e);
                }
            }
        }
    }
    m.into_iter().map(|(k, (n, ex))| (k, n, ex)).collect()
}

#[test]
fn mutated_tables_never_panic() {
    let mut seed = 0x1234_5678_9ABC_DEF0u64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for base in [HW, OPS, SSDT] {
        for _ in 0..150 {
            let mut t = base.to_vec();
            for _ in 0..1 + rnd() % 6 {
                let i = 36 + (rnd() as usize % (t.len() - 36));
                t[i] = rnd() as u8;
            }
            if rnd() % 5 == 0 {
                let cut = 36 + rnd() as usize % (t.len() - 36);
                t.truncate(cut);
                let n = t.len() as u32;
                t[4..8].copy_from_slice(&n.to_le_bytes());
            }
            let mut f = Fake::new();
            let mut a = Aml::new(Limits { steps: 20_000, loops: 1_000, ..Limits::default() });
            let _ = a.load_table(&t, &mut f);
            run_everything(&mut a, &mut f);
        }
    }
}

#[test]
fn stack_per_nested_call() {
    // How much stack one nested AML call takes (the kernel runs AML on 64 KiB stacks)
    struct Probe(Fake, Vec<usize>);
    impl aml::Host for Probe {
        fn read(&mut self, a: &aml::Access) -> Result<u64, Refused> {
            self.0.read(a)
        }
        fn write(&mut self, a: &aml::Access, v: u64) -> Result<(), Refused> {
            self.0.write(a, v)
        }
        fn notify(&mut self, _p: &str, _v: u64) {
            let x = 0u8;
            self.1.push(&x as *const u8 as usize);
        }
    }
    let mut p = Probe(Fake::new(), Vec::new());
    let mut a = Aml::new(Limits::default());
    a.load_table(HW, &mut p).unwrap();
    assert_eq!(int(a.eval("\\REC", &[Value::Int(1)], &mut p)), 1);
    assert_eq!(int(a.eval("\\REC", &[Value::Int(11)], &mut p)), 11);
    let per = (p.1[0] - p.1[1]) / 10;
    println!("stack per nested AML call: {} bytes ({} build)", per, if cfg!(debug_assertions) { "debug" } else { "release" });
    assert!(per > 0);
    // The default call limit must stay well inside a 64 KiB kernel stack in a release
    // build (measured: about 2.6 KiB a call on x86_64)
    if !cfg!(debug_assertions) {
        assert!(per * a.limits.calls as usize <= 36 << 10, "{} bytes a call", per);
    }
}

// ----- firmware tables (tables/NAME/DSDT, SSDT*: not committed) -----

fn table_dirs() -> Vec<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tables");
    let mut v: Vec<PathBuf> = std::fs::read_dir(&root).map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.join("DSDT").exists()).collect()).unwrap_or_default();
    v.sort();
    v
}

#[test]
fn firmware_tables_load_and_their_methods_run() {
    let dirs = table_dirs();
    if dirs.is_empty() {
        println!("no firmware tables in tables/ (fetch-tables.sh): skipped");
        return;
    }
    for d in dirs {
        let name = d.file_name().unwrap().to_string_lossy().to_string();
        let mut files: Vec<PathBuf> = vec![d.join("DSDT")];
        let mut ssdts: Vec<PathBuf> = std::fs::read_dir(&d).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("SSDT")).collect();
        ssdts.sort();
        files.extend(ssdts);
      // Unset memory reads as 0, 1 and 0xFF: firmware gates whole devices on
      // configuration bytes (Hyper-V's BIOS block, a NUC's GNVS)
      for fill in [0x00u8, 0x01, 0xFF] {
        let mut f = Fake::new();
        f.fill = fill;
        let mut a = Aml::new(Limits::default());
        let mut total = aml::LoadStats::default();
        for p in &files {
            let t = std::fs::read(p).unwrap();
            let s = a.load_table(&t, &mut f).unwrap_or_else(|e| panic!("{}: {:?}", p.display(), e));
            assert_eq!(s.errors, 0, "{} {}: {:?}", name, p.display(), s.first_errors);
            total.objects += s.objects;
            total.methods += s.methods;
            total.duplicates += s.duplicates;
        }
        let load_accesses = f.log.len();
        let dsdt = std::fs::read(d.join("DSDT")).unwrap();
        let s5 = a.sleep_types(b"_S5_", &mut f);
        let s3 = a.sleep_types(b"_S3_", &mut f);
        if let Some(bs) = crate::acpi_s5::s5_sleep_types(&dsdt) {
            assert_eq!(s5, Ok(bs), "{}: _S5 differs from the byte search", name);
        }
        // _REG for the default spaces, _INI, every device's _STA, then the sleep methods
        for sp in [SPACE_MEMORY, SPACE_IO, SPACE_PCI, SPACE_EC] {
            a.run_reg(sp, &mut f);
        }
        let mut ini_fail = Vec::new();
        let (ini, ini_failed) = a.run_ini(&mut f, |p, r| {
            if let Err(e) = r {
                ini_fail.push(format!("{}: {:?}", p, e));
            }
        });
        let devs = a.devices();
        let (mut sta_ok, mut sta_err, mut present) = (0, 0, 0);
        let mut sta_fail = Vec::new();
        for &dv in &devs {
            match a.sta(dv, &mut f) {
                Ok(v) => {
                    sta_ok += 1;
                    present += (v & 1) as usize;
                }
                Err(e) => {
                    sta_err += 1;
                    sta_fail.push(format!("{}: {:?}", a.ns.path(dv), e));
                }
            }
        }
        let before = f.log.len();
        let pts = a.eval_opt("\\_PTS", &[Value::Int(3)], &mut f);
        let pts_acc = f.log[before..].to_vec();
        let before = f.log.len();
        let wak = a.eval_opt("\\_WAK", &[Value::Int(3)], &mut f);
        let wak_acc = f.log[before..].to_vec();
        let buttons = a.find_hid("PNP0C0C", &mut f).len();
        let (m_ok, m_fail) = run_everything(&mut a, &mut f);
        let kinds = fail_kinds(&mut a, &mut f);
        println!(
            "{} (fill {:#x}): {} tables, {} objects, {} methods ({} duplicates); load accesses {}; _S5 {:?}, _S3 {:?}; _INI {} run ({} failed); _STA of {} devices: {} ok ({} present), {} failed; _PTS(3) {:?} with {} accesses, _WAK(3) {:?} with {} accesses; PNP0C0C buttons {}; every method with zero arguments: {} ok, {} failed; region accesses in all {}",
            name,
            fill,
            files.len(),
            total.objects,
            total.methods,
            total.duplicates,
            load_accesses,
            s5,
            s3,
            ini,
            ini_failed,
            devs.len(),
            sta_ok,
            present,
            sta_err,
            pts.as_ref().map(|r| r.as_ref().map(|_| ()).map_err(|e| format!("{:?}", e))),
            pts_acc.len(),
            wak.as_ref().map(|r| r.as_ref().map(|_| ()).map_err(|e| format!("{:?}", e))),
            wak_acc.len(),
            buttons,
            m_ok,
            m_fail,
            f.log.len()
        );
        println!("  method failures by kind: {:?}", kinds);
        for l in ini_fail.iter().chain(sta_fail.iter()).take(12) {
            println!("  {}", l);
        }
        let mut g = Fake::new();
        g.log = pts_acc.into_iter().chain(wak_acc).collect();
        for l in g.text().iter().take(40) {
            println!("  _PTS/_WAK: {}", l);
        }
        assert!(sta_err == 0 || sta_err * 10 < devs.len(), "{}: too many _STA failures", name);
        assert!(!matches!(pts, Some(Err(Error::BadOpcode(_)))), "{}: _PTS {:?}", name, pts);
        assert!(!matches!(wak, Some(Err(Error::BadOpcode(_)))), "{}: _WAK {:?}", name, wak);
      }
    }
}

// ----- the kernel's policy (src/arch/acpi_aml_policy.rs) -----

mod policy {
    use crate::acpi_aml_policy::*;
    use crate::aml::{Access, PciAddr, SPACE_EC, SPACE_IO, SPACE_MEMORY, SPACE_PCI};

    fn acc(space: u8, addr: u64, width: u8) -> Access {
        Access { space, addr, width, pci: if space == SPACE_PCI { Some(PciAddr::default()) } else { None } }
    }

    #[test]
    fn boot_words() {
        assert_eq!(Words::parse(b"quiet aml.pts aml.log"), Words { pts: true, ini: true, log: true, ..Words::default() });
        assert_eq!(Words::parse(b"aml=off"), Words { off: true, ..Words::default() });
        assert_eq!(Words::parse(b"aml.ini aml.button=off"), Words { ini: true, no_button: true, ..Words::default() });
        assert_eq!(Words::parse(b"aml.ptsx"), Words::default());
    }

    #[test]
    fn ports_memory_and_pci() {
        for (port, w) in [(0xCF8, 4), (0xCFC, 1), (0x20, 1), (0x21, 1), (0x43, 1), (0xA1, 1), (0x4D0, 2), (0x1E, 4)] {
            assert_eq!(io_allowed(&acc(SPACE_IO, port, w)), Err(Deny::KernelPort), "{:#x}", port);
        }
        for (port, w) in [(0x400, 2), (0x420, 4), (0xB2, 1), (0x70, 1), (0x71, 1), (0x80, 1), (0x62, 1), (0x1800, 4)] {
            assert_eq!(io_allowed(&acc(SPACE_IO, port, w)), Ok(()), "{:#x}", port);
        }
        assert_eq!(io_allowed(&acc(SPACE_IO, 0x400, 8)), Err(Deny::Width));
        assert_eq!(io_allowed(&acc(SPACE_IO, 0xFFFF, 2)), Err(Deny::KernelPort));
        let ram = |pa: u64| (0x10_0000..0x7000_0000).contains(&pa);
        assert_eq!(mem_allowed(&acc(SPACE_MEMORY, 0x7FF0_0000, 4), ram), Ok(()));
        assert_eq!(mem_allowed(&acc(SPACE_MEMORY, 0xFED1_C000, 4), ram), Ok(()));
        assert_eq!(mem_allowed(&acc(SPACE_MEMORY, 0x20_0000, 1), ram), Err(Deny::Ram));
        assert_eq!(mem_allowed(&acc(SPACE_MEMORY, 0x0F_FFFE, 4), ram), Err(Deny::Ram), "an access running into RAM");
        assert_eq!(mem_allowed(&acc(SPACE_MEMORY, 0xFFFF_FFFE, 4), ram), Err(Deny::Ram), "past 4 GiB");
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x04, 2), false), Ok(()));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x04, 2), true), Err(Deny::PciRegister));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x02, 4), true), Err(Deny::PciRegister), "a dword over the command register");
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x10, 4), true), Err(Deny::PciRegister));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x84, 2), true), Ok(()));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x100, 1), false), Err(Deny::PciRegister));
        let mut a = acc(SPACE_PCI, 0x40, 1);
        a.pci = Some(PciAddr { seg: 1, ..PciAddr::default() });
        assert_eq!(pci_allowed(&a, false), Err(Deny::PciRegister));
        assert_eq!(allowed(&acc(SPACE_EC, 0x10, 1), true, ram), Ok(()));
        assert_eq!(allowed(&acc(4, 0, 1), false, ram), Err(Deny::Width));
    }

    #[test]
    fn ec_ports_from_crs() {
        // IO(Decode16, 0x62, 0x62, 0, 1), IO(Decode16, 0x66, 0x66, 0, 1), end tag
        let crs = [0x47, 1, 0x62, 0, 0x62, 0, 0, 1, 0x47, 1, 0x66, 0, 0x66, 0, 0, 1, 0x79, 0];
        assert_eq!(ec_ports(Some(&crs)), (0x62, 0x66));
        let crs2 = [0x4B, 0x68, 0x00, 1, 0x4B, 0x6C, 0x00, 1, 0x79, 0];
        assert_eq!(ec_ports(Some(&crs2)), (0x68, 0x6C));
        assert_eq!(ec_ports(None), (0x62, 0x66));
        assert_eq!(ec_ports(Some(&[0x79, 0])), (0x62, 0x66));
    }

    #[test]
    fn fadt_button_and_gpes() {
        let mut f = vec![0u8; 244];
        f[..4].copy_from_slice(b"FACP");
        assert!(fixed_power_button(&f));
        f[112] = 1 << 4;
        assert!(!fixed_power_button(&f));
        assert!(!fixed_power_button(b"APIC"));
        assert_eq!(&gpe_method(0x1D, true), b"_L1D");
        assert_eq!(&gpe_method(0x05, false), b"_E05");
        assert_eq!(gpe_status_bit(0x1820, 16, 0x1D), Some((0x1823, 0x20)));
        assert_eq!(gpe_status_bit(0x1820, 16, 64), None);
        assert_eq!(gpe_status_bit(0, 16, 1), None);
    }

    #[test]
    fn button_quiet_after_wake_and_repeat() {
        let mut b = Button::default();
        b.sleep_state(false, 0);
        assert!(b.press(100));
        assert!(!b.press(600), "a held button");
        assert!(b.press(1200));
        b.sleep_state(true, 5000);
        assert!(!b.may_poll());
        assert!(!b.press(5100));
        b.sleep_state(false, 9000);
        assert!(b.may_poll());
        assert!(!b.press(9100), "the press that woke the machine");
        assert!(!b.press(11_900));
        assert!(b.press(12_100));
        assert_eq!(notify_is_button(Some("PNP0C0C"), 0x80), Some("power"));
        assert_eq!(notify_is_button(Some("PNP0C0C"), 0x02), None);
        assert_eq!(notify_is_button(Some("PNP0C0D"), 0x80), None);
        assert_eq!(POWER_KEY_SCANCODES, [0xE0, 0x5E, 0xE0, 0xDE]);
    }
}
