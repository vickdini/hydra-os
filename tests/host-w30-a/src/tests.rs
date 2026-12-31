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
    for t in ["T01", "T02", "T03", "T04", "T05", "T06", "T07", "T08", "T09", "T10", "T11"] {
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
    assert_eq!(a.find_hid("PNP0A03", &mut f).len(), 2, "a _CID match (PCI0) and a _HID (PCI1)");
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
    assert_eq!(int(a.eval("\\REC", &[Value::Int(10)], &mut p)), 10);
    let per = (p.1[0] - p.1[1]) / 9;
    println!("stack per nested AML call: {} bytes (opt-level 2)", per);
    assert!(per > 0);
    // Measured: about 2.6 KiB a call in the kernel's release build, 3.5 KiB here (overflow
    // checks and debug assertions on)
    assert!(per <= 4 << 10, "{} bytes a call", per);
    // Past the call and nesting limits, the stack bound stops a deep recursion first:
    // on a 64 KiB stack (a kernel task's), with 40 KiB allowed
    let h = std::thread::Builder::new()
        .stack_size(KERNEL_STACK)
        .spawn(|| {
            let mut f = Fake::new();
            let mut a = Aml::new(Limits { calls: 10_000, nesting: 100_000, ..Limits::default() });
            a.load_table(HW, &mut f).unwrap();
            let deep = a.eval("\\REC", &[Value::Int(5000)], &mut f).unwrap_err();
            a.limits.stack = 16 << 10;
            let mut ok = 0;
            while a.eval("\\REC", &[Value::Int(ok + 1)], &mut f).is_ok() {
                ok += 1;
            }
            (deep, ok)
        })
        .unwrap();
    let (deep, ok) = h.join().expect("no stack overflow");
    assert_eq!(deep, Error::DepthLimit);
    println!("nested calls within 16 KiB of stack: {}", ok);
    assert!((3..=8).contains(&ok), "{}", ok);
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
        let bs3 = crate::acpi_s5::sleep_types(&dsdt, b"_S3_");
        if let Some(bs3) = bs3 {
            assert_eq!(s3, Ok(bs3), "{}: _S3 differs from the byte search", name);
        }
        println!("{}: byte search _S5 {:?}, _S3 {:?}", name, crate::acpi_s5::s5_sleep_types(&dsdt), bs3);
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

// ----- review round 1 (w30-a) -----

#[test]
fn growth_nesting_and_wrapping_are_bounded() {
    let mut f = Fake::new();
    let mut a = load(&[OPS], &mut f);
    // Concatenate doubling: stopped by the 1 MiB bound
    assert_eq!(a.eval("\\GROW", &[], &mut f).unwrap_err(), Error::SizeLimit);
    // Packages nested through element stores: stopped at 16 levels
    assert_eq!(a.eval("\\NST2", &[], &mut f).unwrap_err(), Error::SizeLimit);
    // CreateField / CreateDWordField whose bit index wraps around: an index error
    assert_eq!(a.eval("\\BIGF", &[], &mut f).unwrap_err(), Error::Index);
    assert_eq!(a.eval("\\BIGW", &[], &mut f).unwrap_err(), Error::Index);
    // A buffer's hex text past the bound
    assert_eq!(a.eval("\\HEXB", &[], &mut f).unwrap_err(), Error::SizeLimit);
    // The allocation budget of one call
    a.limits.memory = 64 << 10;
    assert_eq!(a.eval("\\GROW", &[], &mut f).unwrap_err(), Error::MemoryLimit);
    a.limits = Limits::default();
    // Store (PKG2, Index (PKG2, 0)): a package stored into its own element (no double borrow)
    assert_eq!(int(a.eval("\\T11", &[], &mut f)), 0);
}

/// A kernel task's stack (64 KiB), as a host thread: Rust's Windows threads keep 20 KiB of
/// theirs for the overflow handler (`SetThreadStackGuarantee(0x5000)`), so that much more.
const KERNEL_STACK: usize = if cfg!(windows) { (64 + 20) << 10 } else { 64 << 10 };

/// A table of hand-written byte code (the header, then `body`).
fn table(body: &[u8]) -> Vec<u8> {
    let mut t = b"DSDT\0\0\0\0\x02\0HYDRA HANDMADE\x01\0\0\0HYDR\x01\0\0\0".to_vec();
    t.extend_from_slice(body);
    let n = t.len() as u32;
    t[4..8].copy_from_slice(&n.to_le_bytes());
    let sum = t.iter().fold(0u8, |s, b| s.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
    t
}

#[test]
fn chained_index_fields_and_space_0xf0() {
    // On a kernel task's 64 KiB stack
    std::thread::Builder::new().stack_size(KERNEL_STACK).spawn(chained_index_fields).unwrap().join().expect("no panic, no stack overflow");
}

fn chained_index_fields() {
    let mut f = Fake::new();
    let mut a = Aml::new(Limits::default());
    // OperationRegion (RIO_, SystemIO, 0x400, 2) Field (RIO_, ByteAcc) { I000, 8, D000, 8 }
    // and 100 IndexFields, each on the one before: IndexField (Ik-1, Dk-1) { Ik, 8, Dk, 8 }.
    // An access of D099 nests 100 field accesses before any port is touched.
    let mut b = vec![0x5B, 0x80, b'R', b'I', b'O', b'_', 0x01, 0x0B, 0x00, 0x04, 0x0A, 0x02];
    b.extend([0x5B, 0x81, 0x10]);
    b.extend(b"RIO_\x01I000\x08D000\x08");
    let nm = |c: u8, k: usize| [c, b'0' + (k / 100) as u8, b'0' + (k / 10 % 10) as u8, b'0' + (k % 10) as u8];
    for k in 1..100 {
        let mut body = nm(b'I', k - 1).to_vec();
        body.extend(nm(b'D', k - 1));
        body.push(0x01);
        body.extend(nm(b'I', k));
        body.push(8);
        body.extend(nm(b'D', k));
        body.push(8);
        b.extend([0x5B, 0x86, (body.len() + 1) as u8]);
        b.extend(body);
    }
    // OperationRegion (TBL_, 0xF0, 0, 16) and a field in it
    b.extend([0x5B, 0x80, b'T', b'B', b'L', b'_', 0xF0, 0x00, 0x0A, 0x10]);
    b.extend([0x5B, 0x81, 0x0B, b'T', b'B', b'L', b'_', 0x01, b'T', b'F', b'0', b'_', 0x08]);
    let s = a.load_table(&table(&b), &mut f).unwrap();
    // The region in space 0xF0 is refused (its Field is then skipped)
    assert_eq!(s.errors, 1, "{:?}", s.first_errors);
    assert!(s.first_errors[0].contains("0xF0"), "{:?}", s.first_errors);
    assert!(a.ns.lookup_path(0, "\\TBL_").is_none());
    // The chain: a depth error, no panic, no access; a short chain works
    assert_eq!(a.eval("\\D099", &[], &mut f).unwrap_err(), Error::DepthLimit);
    assert!(f.log.is_empty());
    let d10 = a.eval("\\D010", &[], &mut f);
    assert!(d10.is_ok(), "a chain of 11 is within the bound: {:?}", d10);
    assert!(!f.log.is_empty());
}

#[test]
fn pci_bus_failures_fail_the_access() {
    let mut f = Fake::new();
    let mut a = load(&[HW], &mut f);
    // _BBN fails: no guess of bus 0, nothing cached (it fails again)
    for _ in 0..2 {
        assert!(matches!(a.eval("\\RPV1", &[], &mut f), Err(Error::NotFound(_))), "{:?}", a.eval("\\RPV1", &[], &mut f));
    }
    assert!(f.log.is_empty(), "{:?}", f.text());
    // A refused read of a bridge's header: the access fails (no fallback to bus 0)
    f.deny = vec![SPACE_PCI];
    let px = a.ns.lookup_path(0, "\\_SB.PCI0.RP01.PXSX").unwrap();
    assert!(matches!(a.sta(px, &mut f), Err(Error::Region(Refused::Denied, _))), "{:?}", a.sta(px, &mut f));
    f.deny.clear();
    f.set(SPACE_PCI, pci(0, 0x1C, 0), 0x0E, &[0x01]);
    f.set(SPACE_PCI, pci(0, 0x1C, 0), 0x19, &[0x03]);
    f.set(SPACE_PCI, pci(3, 0, 0), 0, &[0x86, 0x80]);
    assert_eq!(a.sta(px, &mut f), Ok(0x0F));
    assert!(f.text().iter().any(|l| l.starts_with("R pci 03:00.0")), "{:?}", f.text());
}

#[test]
fn unaligned_pci_dwords_reach_the_policy_as_unaligned() {
    // A DWordAcc field at offset 6 is one unaligned dword access: the kernel's policy
    // refuses it (it would write the command register at 4)
    let mut f = Fake::new();
    let mut a = load(&[HW], &mut f);
    f.log.clear();
    a.eval("\\WUNA", &[Value::Int(0x1234_5678)], &mut f).unwrap();
    let w = f.writes();
    assert_eq!((w[0].a.addr, w[0].a.width), (6, 4), "{:?}", f.text());
    use crate::acpi_aml_policy::{pci_allowed, Deny};
    assert_eq!(pci_allowed(&w[0].a, true), Err(Deny::Unaligned));
}

// ----- review round 2 (w30-a) -----

/// `name` (4 bytes) with a PkgLength'd body: Method, Field, Device, ...
fn op_pkg(op: &[u8], body: &[u8]) -> Vec<u8> {
    let mut v = op.to_vec();
    v.extend(pkg_len(body.len()));
    v.extend(body);
    v
}

fn method(name: &[u8; 4], args: u8, body: &[u8]) -> Vec<u8> {
    let mut b = name.to_vec();
    b.push(args);
    b.extend(body);
    op_pkg(&[0x14], &b)
}

/// OperationRegion (name, space, offset (dword), length (dword))
fn region(name: &[u8; 4], space: u8, off: u32, len: u32) -> Vec<u8> {
    let mut v = vec![0x5B, 0x80];
    v.extend(name);
    v.push(space);
    v.push(0x0C);
    v.extend(off.to_le_bytes());
    v.push(0x0C);
    v.extend(len.to_le_bytes());
    v
}

/// Field (region, flags) { units: raw field-list bytes }
fn field_op(region: &[u8; 4], flags: u8, list: &[u8]) -> Vec<u8> {
    let mut b = region.to_vec();
    b.push(flags);
    b.extend(list);
    op_pkg(&[0x5B, 0x81], &b)
}

/// A field list entry: a name and its bit length (as a PkgLength).
fn unit(name: &[u8; 4], bits: u32) -> Vec<u8> {
    let mut v = name.to_vec();
    v.extend(raw_len(bits));
    v
}

/// A reserved entry of `bits`.
fn skip(bits: u32) -> Vec<u8> {
    let mut v = vec![0x00];
    v.extend(raw_len(bits));
    v
}

/// A field length in PkgLength encoding (the value itself, not counting its bytes).
fn raw_len(n: u32) -> Vec<u8> {
    match n {
        0..=0x3F => vec![n as u8],
        0x40..=0xFFF => vec![0x40 | (n & 0xF) as u8, (n >> 4) as u8],
        0x1000..=0xF_FFFF => vec![0x80 | (n & 0xF) as u8, (n >> 4) as u8, (n >> 12) as u8],
        _ => vec![0xC0 | (n & 0xF) as u8, (n >> 4) as u8, (n >> 12) as u8, (n >> 20) as u8],
    }
}

fn mcfg(base: u64, start: u8, end: u8) -> Vec<u8> {
    let mut t = vec![0u8; 44];
    t[..4].copy_from_slice(b"MCFG");
    t.extend(base.to_le_bytes());
    t.extend([0, 0, start, end, 0, 0, 0, 0]);
    let n = t.len() as u32;
    t[4..8].copy_from_slice(&n.to_le_bytes());
    t
}

#[test]
fn ecam_through_system_memory_follows_the_pci_rules() {
    use crate::acpi_aml_policy::*;
    // q35's window: 256 MiB at 0xB0000000, reserved in the UEFI map
    let mut p = Policy { mem: MemMap::from_uefi([(0u32, 0xB000_0000u64, 0x1_0000u64)].into_iter()), ..Policy::default() };
    p.ecam = mcfg_windows(&mcfg(0xB000_0000, 0, 0xFF));
    assert_eq!(p.ecam, vec![Ecam { base: 0xB000_0000, seg: 0, start: 0, end: 0xFF }]);
    // OperationRegion (ECM_, SystemMemory, 0xB0008000, 0x100): bus 0, device 1, function 0
    // Field (ECM_, WordAcc) { Offset (4), CMD_, 16, Offset (0x40), PRV_, 16 }
    let mut b = region(b"ECM_", 0, 0xB000_8000, 0x100);
    let mut list = skip(32);
    list.extend(unit(b"CMD_", 16));
    list.extend(skip(0x40 * 8 - 48));
    list.extend(unit(b"PRV_", 16));
    b.extend(field_op(b"ECM_", 0x02, &list));
    b.extend(method(b"WCMD", 1, &[0x70, 0x68, b'C', b'M', b'D', b'_']));
    b.extend(method(b"WPRV", 1, &[0x70, 0x68, b'P', b'R', b'V', b'_']));
    b.extend(method(b"RCMD", 0, &[0xA4, b'C', b'M', b'D', b'_']));
    let mut f = Fake::new();
    f.policy = Some(p.clone());
    let mut a = Aml::new(Limits::default());
    let s = a.load_table(&table(&b), &mut f).unwrap();
    assert_eq!(s.errors, 0, "{:?}", s.first_errors);
    // The command register: no writes, reads fine
    assert!(matches!(a.eval("\\WCMD", &[Value::Int(7)], &mut f), Err(Error::Region(Refused::Denied, _))));
    assert_eq!(f.refused.last().map(|r| r.1), Some(Deny::PciRegister));
    assert!(a.eval("\\RCMD", &[], &mut f).is_ok());
    // A device register past the header: allowed
    a.eval("\\WPRV", &[Value::Int(1)], &mut f).unwrap();
    assert_eq!(f.writes().iter().map(|l| (l.a.addr, l.a.width)).collect::<Vec<_>>(), vec![(0xB000_8040, 2)]);
    // The decoding: bus 3, device 2, function 1, BAR 0
    let addr = 0xB000_0000 + (3 << 20) + (2 << 15) + (1 << 12) + 0x10;
    let m = |addr: u64, w: u8| aml::Access { space: SPACE_MEMORY, addr, width: w, pci: None };
    let cfg = ecam_access(&p.ecam, &m(addr, 4)).unwrap().unwrap();
    assert_eq!((cfg.addr, cfg.pci.unwrap()), (0x10, aml::PciAddr { seg: 0, bus: 3, dev: 2, func: 1 }));
    assert_eq!(p.check(&m(addr, 4), Some(0)), Err(Deny::PciRegister), "a BAR");
    let func = addr - 0x10;
    assert_eq!(p.check(&m(func + 0x30, 4), Some(0)), Err(Deny::PciRegister), "the ROM address");
    assert_eq!(p.check(&m(func + 0x04, 2), Some(0)), Err(Deny::PciRegister), "the command register");
    assert_eq!(p.check(&m(func + 0x06, 4), None), Err(Deny::Unaligned));
    assert_eq!(p.check(&m(func + 0x200, 4), None), Err(Deny::PciRegister), "extended space");
    assert_eq!(p.check(&m(func + 0x40, 4), Some(0)), Ok(()));
    // A window from bus 0x10: below it is no configuration space, inside it bus 0x10 is the first
    let w = mcfg_windows(&mcfg(0xE000_0000, 0x10, 0x1F));
    assert!(ecam_access(&w, &m(0xE000_0004, 2)).is_none());
    assert_eq!(ecam_access(&w, &m(0xE100_0004, 2)).unwrap().unwrap().pci.unwrap().bus, 0x10);
    assert!(mcfg_windows(b"APIC").is_empty());
    assert!(mcfg_windows(&mcfg(0xE000_0000, 0, 0)[..50]).is_empty(), "a truncated entry");
}

#[test]
fn pm1_control_in_memory_space_refuses_slp_en() {
    use crate::acpi_aml_policy::*;
    let mut fadt = vec![0u8; 244];
    fadt[..4].copy_from_slice(b"FACP");
    fadt[172] = 0; // X_PM1a_CNT_BLK: system memory
    fadt[176..184].copy_from_slice(&0xFED0_0004u64.to_le_bytes());
    fadt[184] = 1; // X_PM1b_CNT_BLK: I/O (the port rule covers it)
    fadt[188..196].copy_from_slice(&0x404u64.to_le_bytes());
    assert_eq!(fadt_pm1_cnt_mem(&fadt), [0xFED0_0004, 0]);
    assert_eq!(fadt_pm1_cnt_mem(&fadt[..100]), [0, 0]);
    let p = Policy { mem: MemMap::from_uefi([(0u32, 0xFED0_0000u64, 1u64)].into_iter()), pm1_cnt_mem: fadt_pm1_cnt_mem(&fadt), ..Policy::default() };
    let m = |addr: u64, w: u8| aml::Access { space: SPACE_MEMORY, addr, width: w, pci: None };
    assert_eq!(p.check(&m(0xFED0_0004, 2), Some(0x3C01)), Err(Deny::SleepEnable));
    assert_eq!(p.check(&m(0xFED0_0004, 4), Some(0x2000)), Err(Deny::SleepEnable));
    assert_eq!(p.check(&m(0xFED0_0004, 2), Some(0x1C01)), Ok(()));
    assert_eq!(p.check(&m(0xFED0_0004, 2), None), Ok(()));
}

#[test]
fn huge_fields_are_refused_before_any_access() {
    // OperationRegion (RIO_, SystemIO, 0x400, 16)
    let mut b = region(b"RIO_", 1, 0x400, 16);
    // Field (RIO_, ByteAcc) { HUGE, 0x0FFFFFF0 } / { MEDM, 0x80000 } / { IDX0, 8, DAT0, 8 }
    b.extend(field_op(b"RIO_", 0x01, &unit(b"HUGE", 0x0FFF_FFF0)));
    b.extend(field_op(b"RIO_", 0x01, &unit(b"MEDM", 0x8_0000)));
    // Field (RIO_, ByteAcc) { Offset (16), ZERO, 0 }: a zero-length unit at the region's end
    let mut zl = skip(128);
    zl.extend(unit(b"ZERO", 0));
    b.extend(field_op(b"RIO_", 0x01, &zl));
    let mut l = unit(b"IDX0", 8);
    l.extend(unit(b"DAT0", 8));
    b.extend(field_op(b"RIO_", 0x01, &l));
    // IndexField (IDX0, DAT0, ByteAcc) { HUGI, 0x0FFFFFF0 }
    let mut ib = b"IDX0DAT0\x01".to_vec();
    ib.extend(unit(b"HUGI", 0x0FFF_FFF0));
    b.extend(op_pkg(&[0x5B, 0x86], &ib));
    for (m, n) in [(b"WHUG", b"HUGE"), (b"WMED", b"MEDM"), (b"WHUI", b"HUGI")] {
        let mut body = vec![0x70, 0x00];
        body.extend(n);
        b.extend(method(m, 0, &body));
    }
    let mut f = Fake::new();
    let mut a = Aml::new(Limits::default());
    let s = a.load_table(&table(&b), &mut f).unwrap();
    assert_eq!(s.errors, 0, "{:?}", s.first_errors);
    assert_eq!(a.eval("\\HUGE", &[], &mut f).unwrap_err(), Error::SizeLimit);
    assert_eq!(a.eval("\\WHUG", &[], &mut f).unwrap_err(), Error::SizeLimit);
    assert_eq!(a.eval("\\HUGI", &[], &mut f).unwrap_err(), Error::SizeLimit);
    assert_eq!(a.eval("\\WHUI", &[], &mut f).unwrap_err(), Error::SizeLimit);
    // 64 KiB of field over a 16-byte region: refused before the first access
    assert!(matches!(a.eval("\\MEDM", &[], &mut f), Err(Error::BadRegion(_))));
    assert!(matches!(a.eval("\\WMED", &[], &mut f), Err(Error::BadRegion(_))));
    assert_eq!(int(a.eval("\\ZERO", &[], &mut f)), 0, "a zero-length unit at the end: no access, no error");
    assert!(f.log.is_empty(), "{:?}", f.text());
    // The units are an iterator: a long field's units cost nothing until walked
    assert_eq!(field_units_count(0, 0x0FFF_FFF0, 4), 0x0FFF_FFF0u64.div_ceil(32));
    assert_eq!(aml::field::units_end(0, 0x0FFF_FFF0, 1), Some(0x01FF_FFFE));
    assert_eq!(aml::field::units_end(u64::MAX - 3, 8, 1), None);
}

fn field_units_count(bit: u64, len: u64, w: u8) -> u64 {
    aml::field::units(bit, len, w).count() as u64
}

#[test]
fn makers_pay_for_what_they_make_and_keep() {
    // Name (BIGB, Buffer (0x80000) {})
    let mut b = vec![0x08, b'B', b'I', b'G', b'B'];
    b.extend(op_pkg(&[0x11], &[0x0C, 0x00, 0x00, 0x08, 0x00]));
    // Methods returning Package (40) { ToBuffer (BIGB), ... } and { Mid (BIGB, 0, 0x80000), ... },
    // and ToString / ToHexString loops
    let elems = |e: &[u8]| {
        let mut p = vec![40u8];
        for _ in 0..40 {
            p.extend(e);
        }
        let mut r = vec![0xA4];
        r.extend(op_pkg(&[0x12], &p));
        r
    };
    b.extend(method(b"PKTB", 0, &elems(&[0x96, b'B', b'I', b'G', b'B', 0x00])));
    b.extend(method(b"PKMD", 0, &elems(&[0x9E, b'B', b'I', b'G', b'B', 0x00, 0x0C, 0x00, 0x00, 0x08, 0x00, 0x00])));
    // Package (40) { BIGB, ... }: elements that share the named buffer still count what they keep
    b.extend(method(b"PKNM", 0, &elems(&[0x83, 0x71, b'B', b'I', b'G', b'B'])));
    let mut f = Fake::new();
    let mut a = Aml::new(Limits::default());
    let s = a.load_table(&table(&b), &mut f).unwrap();
    assert_eq!(s.errors, 0, "{:?}", s.first_errors);
    for m in ["\\PKTB", "\\PKMD", "\\PKNM"] {
        assert_eq!(a.eval(m, &[], &mut f).unwrap_err(), Error::MemoryLimit, "{}", m);
    }
    // With room for them, they are built
    a.limits.memory = 64 << 20;
    match a.eval("\\PKTB", &[], &mut f).unwrap() {
        Value::Pkg(p) => assert_eq!(p.borrow().len(), 40),
        v => panic!("{:?}", v),
    }
}

#[test]
fn failing_hid_fails_the_pci_access() {
    // Device (PCIF) { Method (_HID) { Return (1 / 0) }
    //   Device (DEVF) { Name (_ADR, 0x00020000) OperationRegion (PCF_, PCI_Config, 0, 16)
    //     Field (PCF_, AnyAcc) { VIDF, 16 } } }
    let mut devf = b"DEVF".to_vec();
    devf.extend([0x08, b'_', b'A', b'D', b'R', 0x0C, 0x00, 0x00, 0x02, 0x00]);
    devf.extend(region(b"PCF_", 2, 0, 16));
    devf.extend(field_op(b"PCF_", 0x00, &unit(b"VIDF", 16)));
    let mut pcif = b"PCIF".to_vec();
    pcif.extend(method(b"_HID", 0, &[0xA4, 0x78, 0x01, 0x00, 0x00, 0x00]));
    pcif.extend(op_pkg(&[0x5B, 0x82], &devf));
    let b = op_pkg(&[0x5B, 0x82], &pcif);
    let mut f = Fake::new();
    let mut a = Aml::new(Limits::default());
    let s = a.load_table(&table(&b), &mut f).unwrap();
    assert_eq!(s.errors, 0, "{:?}", s.first_errors);
    for _ in 0..2 {
        assert_eq!(a.eval("\\PCIF.DEVF.VIDF", &[], &mut f).unwrap_err(), Error::DivZero);
    }
    assert!(f.log.is_empty(), "no guess of bus 0: {:?}", f.text());
}

#[test]
fn deep_packages_drop_without_recursion() {
    use crate::aml::value::Reference;
    std::thread::Builder::new()
        .stack_size(KERNEL_STACK)
        .spawn(|| {
            // Nested through element stores, a package has no depth bound: 200,000 levels
            let mut v = Value::pkg(vec![Value::Int(0)]);
            for _ in 0..200_000 {
                v = Value::pkg(vec![v]);
            }
            drop(v);
            // and through element references
            let mut v = Value::Int(0);
            for _ in 0..100_000 {
                let Value::Pkg(p) = Value::pkg(vec![v]) else { unreachable!() };
                v = Value::Ref(std::rc::Rc::new(Reference::Elem(p, 0)));
            }
            drop(v);
            // A shared inner package survives its outer one
            let inner = Value::pkg(vec![Value::Int(5)]);
            let outer = Value::pkg(vec![inner.clone()]);
            drop(outer);
            match inner {
                Value::Pkg(p) => assert_eq!(p.borrow().len(), 1),
                _ => unreachable!(),
            }
        })
        .unwrap()
        .join()
        .expect("no stack overflow");
}

// ----- fuzzing: random and mutated method bodies, executed -----

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len() as u64) as usize]
    }
}

/// A PkgLength that counts its own bytes too.
fn pkg_len(body_len: usize) -> Vec<u8> {
    for n in 1..=4usize {
        let total = body_len + n;
        let fits = match n {
            1 => total < 0x40,
            2 => total < 0x1000,
            3 => total < 0x10_0000,
            _ => total < 0x1000_0000,
        };
        if fits {
            if n == 1 {
                return vec![total as u8];
            }
            let mut v = vec![(((n - 1) as u8) << 6) | (total & 0xF) as u8];
            for i in 0..n - 1 {
                v.push((total >> (4 + 8 * i)) as u8);
            }
            return v;
        }
    }
    unreachable!()
}

const NAMES: &[&[u8; 4]] =
    &[b"NINT", b"NSTR", b"NBUF", b"NPKG", b"FIO0", b"FMEM", b"FPCI", b"FEC0", b"FIDX", b"FBNK", b"FBIG", b"EVT0", b"MTX0", b"DEV0", b"BUFF", b"FHUG", b"FECM", b"FHUI"];

fn gen_const(r: &mut Rng) -> Vec<u8> {
    let extremes = [0u64, 1, 0x7F, 0xFF, 0xFFFF, 0xFFFF_FFFF, u64::MAX, 1 << 63, 0x1000, 64, 65];
    match r.below(6) {
        0 => vec![0x00],
        1 => vec![0x01],
        2 => vec![0xFF],
        3 => vec![0x0A, r.next() as u8],
        4 => {
            let mut v = vec![0x0C];
            v.extend((*r.pick(&extremes) as u32).to_le_bytes());
            v
        }
        _ => {
            let mut v = vec![0x0E];
            v.extend(r.pick(&extremes).to_le_bytes());
            v
        }
    }
}

fn gen_target(r: &mut Rng, d: u32) -> Vec<u8> {
    match r.below(7) {
        0 => vec![0x00],
        1 | 2 => vec![0x60 + r.below(8) as u8],
        3 => vec![0x68 + r.below(3) as u8],
        4 => r.pick(NAMES).to_vec(),
        5 => vec![0x5B, 0x31],
        _ => {
            let mut v = vec![0x88];
            v.extend(gen_arg(r, d + 1));
            v.extend(gen_arg(r, d + 1));
            v.push(0x00);
            v
        }
    }
}

fn gen_arg(r: &mut Rng, d: u32) -> Vec<u8> {
    if d > 5 {
        return gen_const(r);
    }
    match r.below(14) {
        0..=2 => gen_const(r),
        3 => vec![0x60 + r.below(8) as u8],
        4 => vec![0x68 + r.below(3) as u8],
        5 => r.pick(NAMES).to_vec(),
        6 => {
            // a binary operator with a target
            let mut v = vec![*r.pick(&[0x72u8, 0x73, 0x74, 0x77, 0x79, 0x7A, 0x7B, 0x7D, 0x7F, 0x85, 0x84])];
            v.extend(gen_arg(r, d + 1));
            v.extend(gen_arg(r, d + 1));
            v.extend(gen_target(r, d + 1));
            v
        }
        7 => {
            let mut v = vec![*r.pick(&[0x93u8, 0x94, 0x95, 0x90, 0x91])];
            v.extend(gen_arg(r, d + 1));
            v.extend(gen_arg(r, d + 1));
            v
        }
        8 => {
            // a buffer of a random size with a few bytes
            let mut inner = gen_arg(r, d + 1);
            for _ in 0..r.below(4) {
                inner.push(r.next() as u8);
            }
            let mut v = vec![0x11];
            v.extend(pkg_len(inner.len()));
            v.extend(inner);
            v
        }
        9 => {
            let n = r.below(4) as u8;
            let mut inner = vec![n];
            for _ in 0..n {
                inner.extend(gen_arg(r, d + 1));
            }
            let mut v = vec![0x12];
            v.extend(pkg_len(inner.len()));
            v.extend(inner);
            v
        }
        10 => {
            let op = *r.pick(&[0x83u8, 0x87, 0x8E, 0x92, 0x80, 0x96, 0x98, 0x99]);
            let mut v = vec![op];
            if op == 0x87 || op == 0x8E {
                let mut t = gen_target(r, d + 1);
                if t == [0x00] {
                    t = vec![0x60];
                }
                v.extend(t);
            } else {
                v.extend(gen_arg(r, d + 1));
                if matches!(op, 0x80 | 0x96 | 0x98 | 0x99) {
                    v.extend(gen_target(r, d + 1));
                }
            }
            v
        }
        11 => {
            // Index (source, index, target)
            let mut v = vec![0x88];
            v.extend(gen_arg(r, d + 1));
            v.extend(gen_arg(r, d + 1));
            v.extend(gen_target(r, d + 1));
            v
        }
        12 => {
            // a call of another method: M00k takes k % 4 arguments
            let k = r.below(8) as u8;
            let mut v = vec![b'M', b'0', b'0', b'0' + k];
            for _ in 0..k % 4 {
                v.extend(gen_arg(r, d + 1));
            }
            v
        }
        _ => match r.below(3) {
            0 => {
                // Mid
                let mut v = vec![0x9E];
                for _ in 0..3 {
                    v.extend(gen_arg(r, d + 1));
                }
                v.extend(gen_target(r, d + 1));
                v
            }
            1 => {
                // ToString
                let mut v = vec![0x9C];
                v.extend(gen_arg(r, d + 1));
                v.extend(gen_arg(r, d + 1));
                v.extend(gen_target(r, d + 1));
                v
            }
            _ => {
                // Match
                let mut v = vec![0x89];
                v.extend(gen_arg(r, d + 1));
                v.push(r.below(6) as u8);
                v.extend(gen_arg(r, d + 1));
                v.push(r.below(6) as u8);
                v.extend(gen_arg(r, d + 1));
                v.extend(gen_arg(r, d + 1));
                v
            }
        },
    }
}

fn gen_term(r: &mut Rng, d: u32) -> Vec<u8> {
    let store = |r: &mut Rng| {
        let mut v = vec![0x70];
        v.extend(gen_arg(r, d));
        v.extend(gen_target(r, d));
        v
    };
    if d > 4 {
        return store(r);
    }
    match r.below(12) {
        0..=2 => store(r),
        3 => {
            // If / Else
            let mut inner = gen_arg(r, d + 1);
            for _ in 0..1 + r.below(3) {
                inner.extend(gen_term(r, d + 1));
            }
            let mut v = vec![0xA0];
            v.extend(pkg_len(inner.len()));
            v.extend(inner);
            if r.below(2) == 0 {
                let e = gen_term(r, d + 1);
                v.push(0xA1);
                v.extend(pkg_len(e.len()));
                v.extend(e);
            }
            v
        }
        4 => {
            // While (with a Break sometimes)
            let mut inner = gen_arg(r, d + 1);
            for _ in 0..1 + r.below(3) {
                inner.extend(gen_term(r, d + 1));
            }
            if r.below(3) == 0 {
                inner.push(0xA5);
            }
            let mut v = vec![0xA2];
            v.extend(pkg_len(inner.len()));
            v.extend(inner);
            v
        }
        5 => {
            let mut v = vec![0xA4];
            v.extend(gen_arg(r, d));
            v
        }
        6 => {
            // Increment / Decrement
            let mut v = vec![*r.pick(&[0x75u8, 0x76])];
            let mut t = gen_target(r, d);
            if t == [0x00] {
                t = vec![0x60];
            }
            v.extend(t);
            v
        }
        7 => {
            // CreateField / CreateXField into BUFF or a computed buffer
            let op = if r.below(2) == 0 { 0x13 } else { *r.pick(&[0x8Au8, 0x8B, 0x8C, 0x8D, 0x8F]) };
            let mut v = if op == 0x13 { vec![0x5B, 0x13] } else { vec![op] };
            v.extend(if r.below(2) == 0 { b"BUFF".to_vec() } else { gen_arg(r, d + 1) });
            v.extend(gen_arg(r, d + 1));
            if op == 0x13 {
                v.extend(gen_arg(r, d + 1));
            }
            v.extend(*r.pick(&[b"CF00", b"CF01", b"BUFF", b"NINT"]));
            v
        }
        8 => {
            // Name (TMPn, data) in the method
            let mut v = vec![0x08, b'T', b'M', b'P', b'0' + r.below(4) as u8];
            v.extend(gen_arg(r, d + 1));
            v
        }
        9 => match r.below(4) {
            0 | 1 => {
                // Sleep / Stall
                let mut v = vec![0x5B, if r.below(2) == 0 { 0x22 } else { 0x21 }];
                v.extend(gen_arg(r, d + 1));
                v
            }
            2 => {
                let mut v = vec![0x86, b'D', b'E', b'V', b'0'];
                v.extend(gen_arg(r, d + 1));
                v
            }
            _ => {
                // CopyObject
                let mut v = vec![0x9D];
                v.extend(gen_arg(r, d + 1));
                let mut t = gen_target(r, d + 1);
                if t == [0x00] || t == [0x5B, 0x31] {
                    t = vec![0x61];
                }
                v.extend(t);
                v
            }
        },
        10 => {
            // Acquire / Signal / Wait / Reset / Release
            let op = *r.pick(&[0x23u8, 0x24, 0x25, 0x26, 0x27]);
            let mut v = vec![0x5B, op];
            v.extend(if matches!(op, 0x23 | 0x27) { b"MTX0" } else { b"EVT0" });
            match op {
                0x23 => v.extend([0xFF, 0xFF]),
                0x25 => v.extend(gen_arg(r, d + 1)),
                _ => {}
            }
            v
        }
        _ => gen_arg(r, d),
    }
}

/// The fuzz table's fixed part: data, regions of every space, fields of every kind.
fn fuzz_prelude() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend([0x08, b'N', b'I', b'N', b'T', 0x0A, 0x05]);
    p.extend([0x08, b'N', b'S', b'T', b'R', 0x0D, b'a', b'b', b'c', 0x00]);
    p.extend([0x08, b'N', b'B', b'U', b'F', 0x11, 0x05, 0x0A, 0x08, 1, 2]);
    p.extend([0x08, b'B', b'U', b'F', b'F', 0x11, 0x03, 0x0A, 0x10]);
    p.extend([0x08, b'N', b'P', b'K', b'G', 0x12, 0x05, 0x03, 0x01, 0x0A, 0x07]);
    p.extend([0x5B, 0x02, b'E', b'V', b'T', b'0']);
    p.extend([0x5B, 0x01, b'M', b'T', b'X', b'0', 0x00]);
    // Device (DEV0) { Name (_ADR, 0x00030000) OperationRegion (PCR0, PCI_Config, 0, 0x100) }
    let mut dev = b"DEV0".to_vec();
    dev.extend([0x08, b'_', b'A', b'D', b'R', 0x0C, 0x00, 0x00, 0x03, 0x00]);
    dev.extend([0x5B, 0x80, b'P', b'C', b'R', b'0', 0x02, 0x00, 0x0B, 0x00, 0x01]);
    p.extend([0x5B, 0x82]);
    p.extend(pkg_len(dev.len()));
    p.extend(dev);
    for (name, space, off) in [(b"RIO0", 1u8, 0x400u32), (b"RMEM", 0, 0x7FF0_0000), (b"REC0", 3, 0)] {
        p.extend([0x5B, 0x80]);
        p.extend(name);
        p.push(space);
        p.push(0x0C);
        p.extend(off.to_le_bytes());
        p.extend([0x0B, 0x00, 0x01]);
    }
    let field = |region: &[u8], flags: u8, units: &[(&[u8; 4], u8)]| -> Vec<u8> {
        let mut body = region.to_vec();
        body.push(flags);
        for (n, bits) in units {
            body.extend(*n);
            body.push(*bits);
        }
        let mut v = vec![0x5B, 0x81];
        v.extend(pkg_len(body.len()));
        v.extend(body);
        v
    };
    p.extend(field(b"RIO0", 0x02, &[(b"FIO0", 16), (b"FIX0", 8), (b"FIX1", 8)]));
    p.extend(field(b"RMEM", 0x00, &[(b"FMEM", 32), (b"FBIG", 0x3F)]));
    p.extend(field(b"REC0", 0x01, &[(b"FEC0", 16)]));
    // (round 2) a field of a huge declared length, an IndexField one, and a region over a
    // PCI Express configuration window
    p.extend(field_op(b"RMEM", 0x00, &unit(b"FHUG", 0x0FFF_FFF0)));
    p.extend(region(b"RECM", 0, 0xB000_8000, 0x1000));
    p.extend(field_op(b"RECM", 0x02, &{
        let mut l = skip(32);
        l.extend(unit(b"FECM", 16));
        l
    }));
    p.extend(field(b"\x2EDEV0PCR0", 0x03, &[(b"FPCI", 32)]));
    // IndexField (FIX0, FIX1, ByteAcc) { FIDX, 16 }
    let mut ib = b"FIX0FIX1".to_vec();
    ib.push(0x01);
    ib.extend(b"FIDX\x10");
    p.extend([0x5B, 0x86]);
    p.extend(pkg_len(ib.len()));
    p.extend(ib);
    let mut hb = b"FIX0FIX1\x01".to_vec();
    hb.extend(unit(b"FHUI", 0x0FFF_FFF0));
    p.extend(op_pkg(&[0x5B, 0x86], &hb));
    // BankField (RIO0, FIX0, 1, ByteAcc) { Offset (8), FBNK, 8 }
    let mut bb = b"RIO0FIX0".to_vec();
    bb.extend([0x01, 0x01, 0x00, 0x40, 0x04]);
    bb.extend(b"FBNK\x08");
    p.extend([0x5B, 0x87]);
    p.extend(pkg_len(bb.len()));
    p.extend(bb);
    p
}

fn fuzz_table(r: &mut Rng, methods: usize) -> Vec<u8> {
    let mut b = fuzz_prelude();
    for k in 0..methods {
        let mut body = Vec::new();
        for _ in 0..1 + r.below(6) {
            body.extend(gen_term(r, 0));
        }
        // Sometimes a few random bytes in the body too
        if r.below(4) == 0 {
            for _ in 0..1 + r.below(3) {
                let i = r.below(body.len() as u64) as usize;
                body[i] = r.next() as u8;
            }
        }
        let name = [b'M', b'0', b'0' + (k / 10 % 10) as u8, b'0' + (k % 10) as u8];
        let mut m = name.to_vec();
        m.push((k % 10 % 4) as u8);
        m.extend(body);
        b.push(0x14);
        b.extend(pkg_len(m.len()));
        b.extend(m);
    }
    table(&b)
}

fn error_kind(e: &Error) -> String {
    format!("{:?}", e).split(['(', ' ']).next().unwrap().to_string()
}

#[test]
fn fuzz_methods_on_a_kernel_sized_stack() {
    // A kernel task's stack: 64 KiB
    let h = std::thread::Builder::new()
        .stack_size(KERNEL_STACK)
        .spawn(|| {
            let mut r = Rng(0x5EED_0030_A0A0_0001);
            let limits = Limits { steps: 20_000, loops: 300, memory: 4 << 20, ..Limits::default() };

            let (mut calls, mut ok) = (0usize, 0usize);
            let mut kinds = std::collections::BTreeMap::<String, usize>::new();
            let samples = [Value::Int(u64::MAX), Value::str("x"), Value::buf(vec![1, 2, 3])];
            for round in 0..60 {
                let trace = std::env::var("FUZZ_TRACE").is_ok();
                if trace {
                    eprintln!("round {} generate", round);
                }
                let t = fuzz_table(&mut r, 50);
                if trace {
                    eprintln!("round {} load", round);
                }
                let mut f = Fake::new();
                f.fill = [0u8, 0xFF, 0x5A][round % 3];
                let mut a = Aml::new(limits);
                let s = a.load_table(&t, &mut f).unwrap();
                assert_eq!(s.errors, 0, "the prelude and the method headers load: {:?}", s.first_errors);
                for n in a.ns.walk() {
                    if let Object::Method(m) = a.ns.obj(n).clone() {
                        let args: Vec<Value> = (0..m.args as usize).map(|i| samples[i % 3].clone()).collect();
                        let before = a.steps;
                        if std::env::var("FUZZ_TRACE").is_ok() {
                            eprintln!("round {} {} {:02x?}", round, a.ns.path(n), &t[m.start..m.end]);
                        }
                        let res = a.eval_node(n, &args, &mut f);
                        calls += 1;
                        assert!(a.steps - before <= limits.steps + 1, "steps past the limit");
                        match res {
                            Ok(_) => ok += 1,
                            Err(e) => *kinds.entry(error_kind(&e)).or_default() += 1,
                        }
                    }
                }
                // The same table mutated: whatever loads of it runs
                for _ in 0..3 {
                    let mut m = t.clone();
                    for _ in 0..1 + r.below(8) {
                        let i = 36 + r.below((m.len() - 36) as u64) as usize;
                        m[i] = r.next() as u8;
                    }
                    let mut a = Aml::new(limits);
                    let _ = a.load_table(&m, &mut f);
                    for n in a.ns.walk() {
                        if let Object::Method(me) = a.ns.obj(n).clone() {
                            let args = vec![Value::Int(0); me.args as usize];
                            let before = a.steps;
                            if std::env::var("FUZZ_TRACE").is_ok() {
                                eprintln!("round {} mutated {}", round, a.ns.path(n));
                            }
                            let _ = a.eval_node(n, &args, &mut f);
                            calls += 1;
                            assert!(a.steps - before <= limits.steps + 1, "steps past the limit");
                        }
                    }
                }
            }
            (calls, ok, kinds)
        })
        .unwrap();
    let (calls, ok, kinds) = h.join().expect("no panic, no stack overflow");
    println!("fuzz: {} method calls, {} of the generated ones returned; failures by kind {:?}", calls, ok, kinds);
    assert!(calls >= 3000, "{} calls", calls);
    assert!(ok >= 300, "too few methods ran through: {}", ok);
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
    fn ports_resets_and_sleep_enable() {
        for (port, w) in [(0xCF8, 4), (0xCF9, 1), (0xCFC, 1), (0x20, 1), (0x21, 1), (0x43, 1), (0x64, 1), (0x92, 1), (0xA1, 1), (0x4D0, 2), (0x1E, 4), (0x62, 4)] {
            assert_eq!(io_allowed(&acc(SPACE_IO, port, w)), Err(Deny::KernelPort), "{:#x}", port);
        }
        for (port, w) in [(0x400, 2), (0x420, 4), (0xB2, 1), (0x70, 1), (0x71, 1), (0x80, 1), (0x62, 1), (0x66, 1), (0x60, 1), (0x1800, 4)] {
            assert_eq!(io_allowed(&acc(SPACE_IO, port, w)), Ok(()), "{:#x}", port);
        }
        assert_eq!(io_allowed(&acc(SPACE_IO, 0x400, 8)), Err(Deny::Width));
        assert_eq!(io_allowed(&acc(SPACE_IO, 0xFFFF, 2)), Err(Deny::KernelPort));
        let p = Policy { pm1_cnt: [0x404, 0], ..Policy::default() };
        assert_eq!(p.check(&acc(SPACE_IO, 0x404, 2), Some(0x3C01)), Err(Deny::SleepEnable), "SLP_TYP 7 with SLP_EN");
        assert_eq!(p.check(&acc(SPACE_IO, 0x404, 2), Some(0x1C01)), Ok(()), "SLP_TYP without SLP_EN");
        assert_eq!(p.check(&acc(SPACE_IO, 0x405, 1), Some(0x20)), Err(Deny::SleepEnable), "its high byte alone");
        assert_eq!(p.check(&acc(SPACE_IO, 0x404, 1), Some(0xFF)), Ok(()), "the low byte cannot set it");
        assert_eq!(p.check(&acc(SPACE_IO, 0x404, 4), Some(0x2000)), Err(Deny::SleepEnable));
        assert_eq!(p.check(&acc(SPACE_IO, 0x404, 2), None), Ok(()), "reads are fine");
        assert_eq!(p.check(&acc(SPACE_IO, 0x64, 1), Some(0xFE)), Err(Deny::KernelPort), "the 8042 reset");
        assert!(!sets_sleep_enable(&acc(SPACE_IO, 0x404, 2), 0x2000, 0));
    }

    #[test]
    fn memory_by_uefi_type_and_devices() {
        // (type, start, pages): conventional, loader data (the kernel), ACPI NVS, reserved,
        // MMIO, boot services data, ACPI reclaim
        let map = [
            (7u32, 0x10_0000u64, 0x1000u64),
            (2, 0x200_0000, 0x100),
            (10, 0x7FF0_0000, 0x10),
            (0, 0xFED1_0000, 0x10),
            (11, 0xFEC0_0000, 0x200),
            (4, 0x300_0000, 0x10),
            (9, 0x7FE0_0000, 0x10),
        ];
        let mut m = MemMap::from_uefi(map.into_iter());
        m.deny(0xFEC0_0000, 0x1000, "an I/O APIC");
        m.deny(0xFEE0_0000, 0x1000, "the local APIC");
        m.deny(0x8000_0000, 0x10_0000, "the framebuffer");
        let p = Policy { mem: m, ..Policy::default() };
        let ck = |addr: u64, w: u8| p.check(&acc(SPACE_MEMORY, addr, w), None);
        assert_eq!(ck(0x7FF0_0000, 4), Ok(()), "ACPI NVS");
        assert_eq!(ck(0x7FF0_FFF8, 8), Ok(()), "the last qword of NVS");
        assert_eq!(ck(0x7FE0_0010, 8), Ok(()), "ACPI reclaim");
        assert_eq!(ck(0xFED1_0000, 4), Ok(()), "reserved");
        assert_eq!(ck(0xFEC0_1000, 4), Ok(()), "MMIO");
        assert_eq!(ck(0x20_0000, 1), Err(Deny::NotFirmware), "conventional RAM");
        assert_eq!(ck(0x200_0000, 4), Err(Deny::NotFirmware), "loader data: the kernel's image");
        assert_eq!(ck(0x300_0000, 4), Err(Deny::NotFirmware), "boot services data");
        assert_eq!(ck(0xFEF0_0000, 4), Err(Deny::NotFirmware), "not described");
        assert_eq!(ck(0x7FF1_0000, 4), Err(Deny::NotFirmware), "just past NVS");
        assert_eq!(ck(0xFEC0_0000, 4), Err(Deny::Device("an I/O APIC")));
        assert_eq!(ck(0xFEE0_0000, 4), Err(Deny::Device("the local APIC")));
        assert_eq!(ck(0x8000_0400, 4), Err(Deny::Device("the framebuffer")));
        assert_eq!(ck(0x7FF0_0002, 4), Err(Deny::Unaligned));
        assert_eq!(ck(0x7FF0_FFFC, 8), Err(Deny::Unaligned));
        assert_eq!(ck(0xFFFF_FFF8, 8), Err(Deny::NotFirmware), "nothing at the top");
        assert_eq!(ck(0x1_0000_0000, 4), Err(Deny::NotFirmware), "nothing past 4 GiB");
        assert_eq!(ck(u64::MAX - 3, 4), Err(Deny::NotFirmware), "no wrap");
    }

    #[test]
    fn device_ranges_from_tables() {
        // MADT: local APIC 0xFEE00000, an I/O APIC at 0xFEC00000, an override to 0xFEE10000
        let mut madt = vec![0u8; 44];
        madt[..4].copy_from_slice(b"APIC");
        madt[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        madt.extend([1, 12, 0, 0]);
        madt.extend(0xFEC0_0000u32.to_le_bytes());
        madt.extend([0, 0, 0, 0]);
        madt.extend([5, 12, 0, 0]);
        madt.extend(0xFEE1_0000u64.to_le_bytes());
        madt.extend([0, 0]); // a zero-length entry: the walk stops
        let mut hpet = vec![0u8; 56];
        hpet[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
        let mut dmar = vec![0u8; 48];
        let mut drhd = vec![0u8; 16];
        drhd[2] = 16;
        drhd[5] = 1; // 2 pages
        drhd[8..16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        dmar.extend(drhd);
        let t = [(b"APIC", &madt[..]), (b"HPET", &hpet[..]), (b"DMAR", &dmar[..]), (b"HPET", &hpet[..40])];
        let r = device_ranges(t.into_iter());
        assert_eq!(
            r,
            vec![
                (0xFEE0_0000, 0x1000, "the local APIC"),
                (0xFEC0_0000, 0x1000, "an I/O APIC"),
                (0xFEE1_0000, 0x1000, "the local APIC"),
                (0xFED0_0000, 0x400, "the HPET"),
                (0xFED9_0000, 0x2000, "an IOMMU")
            ]
        );
    }

    #[test]
    fn pci_registers_and_alignment() {
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x04, 2), false), Ok(()));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x04, 2), true), Err(Deny::PciRegister));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x06, 4), true), Err(Deny::Unaligned), "a dword at 6 also writes the command register");
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x06, 4), false), Err(Deny::Unaligned));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x03, 2), false), Err(Deny::Unaligned));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x10, 4), true), Err(Deny::PciRegister));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x84, 2), true), Ok(()));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x100, 1), false), Err(Deny::PciRegister));
        assert_eq!(pci_allowed(&acc(SPACE_PCI, 0x40, 8), false), Err(Deny::Width));
        let mut a = acc(SPACE_PCI, 0x40, 1);
        a.pci = Some(PciAddr { seg: 1, ..PciAddr::default() });
        assert_eq!(pci_allowed(&a, false), Err(Deny::PciRegister));
        let p = Policy::default();
        assert_eq!(p.check(&acc(SPACE_EC, 0x10, 1), Some(1)), Ok(()));
        assert_eq!(p.check(&acc(SPACE_EC, 0x100, 1), None), Err(Deny::Width));
        assert_eq!(p.check(&acc(4, 0, 1), None), Err(Deny::Width));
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
    fn fadt_button_sci_and_gpes() {
        let mut f = vec![0u8; 244];
        f[..4].copy_from_slice(b"FACP");
        assert!(fixed_power_button(&f));
        f[112] = 1 << 4;
        assert!(!fixed_power_button(&f));
        assert!(!fixed_power_button(b"APIC"));
        assert!(sci_enabled(0x0001));
        assert!(!sci_enabled(0x1C00), "legacy mode: the button is not watched");
        assert_eq!(&gpe_method(0x1D, true), b"_L1D");
        assert_eq!(&gpe_method(0x05, false), b"_E05");
        assert_eq!(gpe_status_bit(0x1820, 16, 0x1D), Some((0x1823, 0x20)));
        assert_eq!(gpe_status_bit(0x1820, 16, 64), None);
        assert_eq!(gpe_status_bit(0, 16, 1), None);
        assert_eq!(gpe_enable_port(0x1823, 16), 0x182B);
        // the button's event enable: kept set (a wake may clear it), off while a driver has the SCI line
        assert_eq!(button_enable(false, false), Some(true));
        assert_eq!(button_enable(true, false), None);
        assert_eq!(button_enable(true, true), Some(false));
        assert_eq!(button_enable(false, true), None);
    }

    #[test]
    fn sleep_types_disagreement_keeps_the_byte_search() {
        assert_eq!(choose_sleep_types((7, 7), Some((7, 7))), SleepTypes::Same);
        assert_eq!(choose_sleep_types((5, 5), Some((7, 7))), SleepTypes::Differ);
        assert_eq!(choose_sleep_types((5, 0), None), SleepTypes::OnlyAml);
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
