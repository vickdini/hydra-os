//! SMBIOS/DMI parsing, the PCI and USB sysfs files, `/dev/bus/usb` reads.

use crate::arch::hwsnap::{self, PciFunc, IORESOURCE_IO, IORESOURCE_MEM, IORESOURCE_MEM_64, IORESOURCE_PREFETCH, IORESOURCE_READONLY};
#[allow(unused_imports)]
use crate::compat::linux::chardev::CharDevice;
use crate::compat::linux::hwinfo::*;

/// Tests that set the global facts run one at a time.
static GLOBAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn checksum_fix(b: &mut [u8], at: usize, len: usize) {
    b[at] = 0;
    let s = b[..len].iter().fold(0u8, |a, &x| a.wrapping_add(x));
    b[at] = 0u8.wrapping_sub(s);
}

fn sm3_entry(addr: u64, size: u32) -> Vec<u8> {
    let mut e = vec![0u8; 32];
    e[..5].copy_from_slice(b"_SM3_");
    e[6] = 0x18;
    e[7] = 3;
    e[8] = 2;
    e[0x0C..0x10].copy_from_slice(&size.to_le_bytes());
    e[0x10..0x18].copy_from_slice(&addr.to_le_bytes());
    checksum_fix(&mut e, 5, 0x18);
    e
}

fn sm2_entry(addr: u32, size: u16) -> Vec<u8> {
    let mut e = vec![0u8; 32];
    e[..4].copy_from_slice(b"_SM_");
    e[5] = 0x1F;
    e[6] = 2;
    e[7] = 8;
    e[0x10..0x15].copy_from_slice(b"_DMI_");
    e[0x16..0x18].copy_from_slice(&size.to_le_bytes());
    e[0x18..0x1C].copy_from_slice(&addr.to_le_bytes());
    checksum_fix(&mut e, 4, 0x1F);
    e
}

#[test]
fn entry_points() {
    assert_eq!(smbios_entry(&sm3_entry(0x7F98_4000, 432)), Some((0x18, 0x7F98_4000, 432)));
    assert_eq!(smbios_entry(&sm2_entry(0x000F_0000, 1234)), Some((0x1F, 0xF0000, 1234)));
    let mut bad = sm3_entry(0x1000, 100);
    bad[0x10] ^= 1;
    assert_eq!(smbios_entry(&bad), None, "checksum");
    let mut bad2 = sm2_entry(0x1000, 100);
    bad2[0x12] = b'X';
    checksum_fix(&mut bad2, 4, 0x1F);
    assert_eq!(smbios_entry(&bad2), None, "no _DMI_");
    assert_eq!(smbios_entry(&sm3_entry(0, 100)), None);
    assert_eq!(smbios_entry(&sm3_entry(0x1000, 0)), None);
    assert_eq!(smbios_entry(b"RSD PTR "), None);
    assert_eq!(smbios_entry(&sm3_entry(0x1000, 100)[..10]), None);
    // a huge size is capped at 1 MiB
    assert_eq!(smbios_entry(&sm3_entry(0x1000, u32::MAX)).unwrap().2, 1 << 20);
    assert_eq!(smbios_version(&sm3_entry(1, 1)), (3, 2));
    assert_eq!(smbios_version(&sm2_entry(1, 1)), (2, 8));
}

/// A structure: header, formatted bytes after it, strings.
fn st(ty: u8, handle: u16, body: &[u8], strings: &[&str]) -> Vec<u8> {
    let mut v = vec![ty, (4 + body.len()) as u8];
    v.extend_from_slice(&handle.to_le_bytes());
    v.extend_from_slice(body);
    if strings.is_empty() {
        v.extend_from_slice(&[0, 0]);
    } else {
        for s in strings {
            v.extend_from_slice(s.as_bytes());
            v.push(0);
        }
        v.push(0);
    }
    v
}

fn table() -> Vec<u8> {
    let mut t = Vec::new();
    // BIOS: vendor 1, version 2, start segment, release date 3, ROM size, characteristics (8),
    // extension bytes (2), release 2.7, EC 0xFF.0xFF
    let mut b = vec![1, 2, 0, 0xE8, 3, 0x00];
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&[0, 0, 2, 7, 0xFF, 0xFF]);
    t.extend(st(0, 0, &b, &["Intel Corp.", "WYLPT10H.86A.0054.2019.0902.1752", "09/02/2019"]));
    // System: manufacturer 1, product 2, version 3, serial 4, UUID, wake-up, SKU 5, family 6
    let mut s = vec![1, 2, 3, 4];
    s.extend_from_slice(&[0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    s.extend_from_slice(&[6, 5, 6]);
    t.extend(st(1, 1, &s, &["Intel Corporation", "D54250WYK", "H13922-305", "GEWY50100ABC", "D54250WYK", "  "]));
    // Baseboard: manufacturer, product, version, serial, asset tag
    t.extend(st(2, 2, &[1, 2, 3, 4, 0], &["Intel Corporation", "D54250WYB", "H13922-305", "GEWY50100ABC"]));
    // Chassis: manufacturer, type 3 (desktop) with the lock bit, version, serial 0, asset 0
    t.extend(st(3, 3, &[1, 0x83, 2, 0, 0], &["Intel", "1"]));
    // a structure with no strings, then the end
    t.extend(st(32, 4, &[0; 6], &[]));
    t.extend(st(127, 5, &[], &[]));
    t
}

#[test]
fn structures_and_strings() {
    let t = table();
    let s = structures(&t);
    assert_eq!(s.iter().map(|x| x.ty).collect::<Vec<_>>(), vec![0, 1, 2, 3, 32, 127]);
    assert_eq!(s[0].string(4), "Intel Corp.");
    assert_eq!(s[0].string(8), "09/02/2019");
    assert_eq!(s[1].string(0x1A), ""); // "  " trimmed
    assert_eq!(s[3].string(7), ""); // index 0: none
    assert_eq!(s[3].string(200), ""); // past the formatted area
    assert_eq!(s[4].strings.len(), 0);
    // a truncated table stops cleanly
    for cut in 0..t.len() {
        let _ = structures(&t[..cut]);
    }
    // a structure claiming a length past the end, or below 4
    assert!(structures(&[1, 200, 0, 0]).is_empty());
    assert!(structures(&[1, 2, 0, 0, 0, 0]).is_empty());
}

#[test]
fn dmi_id_files() {
    let id = dmi_id(&table(), (2, 8));
    let get = |n: &str| id.iter().find(|e| e.0 == n).map(|e| (e.1.clone(), e.2));
    assert_eq!(get("bios_vendor"), Some((String::from("Intel Corp.\n"), 0o444)));
    assert_eq!(get("bios_release"), Some((String::from("2.7\n"), 0o444)));
    assert_eq!(get("ec_firmware_release"), None);
    assert_eq!(get("sys_vendor").unwrap().0, "Intel Corporation\n");
    assert_eq!(get("product_name").unwrap().0, "D54250WYK\n");
    assert_eq!(get("product_serial"), Some((String::from("GEWY50100ABC\n"), 0o400)));
    assert_eq!(get("product_uuid"), Some((String::from("00112233-4455-6677-8899-aabbccddeeff\n"), 0o400)));
    assert_eq!(get("product_family"), None);
    assert_eq!(get("product_sku").unwrap().0, "D54250WYK\n");
    assert_eq!(get("board_name").unwrap().0, "D54250WYB\n");
    assert_eq!(get("board_serial").unwrap().1, 0o400);
    assert_eq!(get("board_asset_tag"), None);
    assert_eq!(get("chassis_type").unwrap().0, "3\n");
    assert_eq!(get("chassis_serial"), None);
    // before SMBIOS 2.6 the UUID is printed as stored
    let old = dmi_id(&table(), (2, 5));
    assert_eq!(old.iter().find(|e| e.0 == "product_uuid").unwrap().1, "33221100-5544-7766-8899-aabbccddeeff\n");
    let alias = dmi_modalias(&id);
    assert!(alias.starts_with("dmi:bvnIntelCorp.:bvrWYLPT10H.86A.0054.2019.0902.1752:bd09/02/2019:br2.7:svnIntelCorporation:pnD54250WYK:"), "{}", alias);
    assert!(alias.contains(":ct3:"));
    assert!(alias.ends_with(":skuD54250WYK:"));
    // spaces and colons dropped, as Linux
    let a2 = dmi_modalias(&[("bios_vendor", String::from("A: B\n"), 0o444)]);
    assert!(a2.starts_with("dmi:bvnAB:bvr:"));
    // an empty table: no files
    assert!(dmi_id(&[], (3, 0)).is_empty());
}

#[test]
fn dmi_entries_modes() {
    let e = dmi_entries(&sm3_entry(0x1000, 10), &table());
    let mode = |p: &str| {
        e.iter().find_map(|x| match x {
            Entry::File(q, _, m) if q == p => Some(*m),
            _ => None,
        })
    };
    assert_eq!(mode("/sys/firmware/dmi/tables/DMI"), Some(0o400));
    assert_eq!(mode("/sys/firmware/dmi/tables/smbios_entry_point"), Some(0o400));
    assert_eq!(mode("/sys/devices/virtual/dmi/id/product_serial"), Some(0o400));
    assert_eq!(mode("/sys/devices/virtual/dmi/id/sys_vendor"), Some(0o444));
    assert!(e.contains(&Entry::Link(String::from("/sys/class/dmi/id"), String::from("../../devices/virtual/dmi/id"))));
    // no file is writable by anyone but root, none by root either (sysfs DMI is read only)
    for x in &e {
        if let Entry::File(p, _, m) = x {
            if !p.ends_with("/uevent") {
                assert_eq!(m & 0o222, 0, "{}", p);
            }
        }
    }
}

#[test]
fn bars() {
    // 32-bit memory, 16 KiB
    assert_eq!(bar_resource(0xFEBF_0000, 0, 0xFFFF_C000, 0, false), (0xFEBF_0000, 0x4000, IORESOURCE_MEM));
    // 64-bit prefetchable, 256 MiB above 4 GiB
    assert_eq!(
        bar_resource(0xE000_000C, 0x4, 0xF000_000C, 0xFFFF_FFFF, true),
        (0x4_E000_0000, 0x1000_0000, IORESOURCE_MEM | IORESOURCE_PREFETCH | IORESOURCE_MEM_64)
    );
    // I/O, 32 ports, a 16-bit decoder
    assert_eq!(bar_resource(0xC041, 0, 0xFFE1, 0, false), (0xC040, 32, IORESOURCE_IO));
    assert_eq!(bar_resource(0xC041, 0, 0xFFFF_FFE1, 0, false), (0xC040, 32, IORESOURCE_IO));
    // absent, unassigned
    assert_eq!(bar_resource(0, 0, 0, 0, false), (0, 0, 0));
    assert_eq!(bar_resource(0, 0, 0xFFFF_F000, 0, false), (0, 0, 0));
    assert_eq!(bar_resource(1, 0, 0xFFFF_FFE1, 0, false), (0, 0, 0));
    let r = resource_text(&[(0xFEBF_0000, 0x4000, IORESOURCE_MEM), (0, 0, 0), (0xC040, 32, IORESOURCE_IO), (0, 0, 0), (0, 0, 0), (0, 0, 0), (0xFEB8_0000, 0x40000, IORESOURCE_MEM)]);
    let l: Vec<&str> = r.lines().collect();
    assert_eq!(l.len(), 13);
    assert_eq!(l[0], "0x00000000febf0000 0x00000000febf3fff 0x0000000000000200");
    assert_eq!(l[1], "0x0000000000000000 0x0000000000000000 0x0000000000000000");
    assert_eq!(l[2], "0x000000000000c040 0x000000000000c05f 0x0000000000000100");
    assert_eq!(l[6], "0x00000000feb80000 0x00000000febbffff 0x0000000000004200");
    // (wave15 GD review) a resource running past the top is cut, never wraps
    let r = resource_text(&[(u64::MAX - 1, 0x10, IORESOURCE_MEM), (0, 0, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0)]);
    assert!(r.starts_with("0xfffffffffffffffe 0xffffffffffffffff "));
    // the expansion ROM: 256 KiB at 0xfeb80000, unassigned, absent
    assert_eq!(rom_resource(0xFEB8_0000, 0xFFFC_0000), (0xFEB8_0000, 0x40000, IORESOURCE_MEM | IORESOURCE_PREFETCH | IORESOURCE_READONLY));
    assert_eq!(rom_resource(0xFEB8_0001, 0xFFFC_0001), (0xFEB8_0000, 0x40000, IORESOURCE_MEM | IORESOURCE_PREFETCH | IORESOURCE_READONLY));
    assert_eq!(rom_resource(0, 0xFFFC_0000), (0, 0, 0));
    assert_eq!(rom_resource(0xFEB8_0000, 0), (0, 0, 0));
    // the sizing pattern left in the register (seen in QEMU with OVMF): unassigned
    assert_eq!(rom_resource(0xFFFF_0000, 0xFFFF_0000), (0, 0, 0));
}

fn func(bus: u8, dev: u8, f: u8, vendor: u16, device: u16, class: u32, header: u8) -> PciFunc {
    let mut c = vec![0u8; 256];
    c[0..2].copy_from_slice(&vendor.to_le_bytes());
    c[2..4].copy_from_slice(&device.to_le_bytes());
    c[0x08] = 0x03;
    c[0x09] = class as u8;
    c[0x0A] = (class >> 8) as u8;
    c[0x0B] = (class >> 16) as u8;
    c[0x0E] = header;
    c[0x2C..0x30].copy_from_slice(&[0xF4, 0x1A, 0x00, 0x11]);
    c[0x3C] = 11;
    PciFunc { bus, dev, func: f, config: c, res: [(0xFEBF_0000, 0x4000, IORESOURCE_MEM), (0, 0, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0)] }
}

fn files(e: &[Entry]) -> std::collections::HashMap<String, Vec<u8>> {
    e.iter()
        .filter_map(|x| match x {
            Entry::File(p, c, _) => Some((p.clone(), c.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn pci_files() {
    let fs = vec![
        func(0, 0x1D, 0, 0x8086, 0x2934, 0x0C0300, 0x80),
        func(0, 0x1F, 2, 0x8086, 0x2922, 0x010601, 0),
        func(0, 0x02, 0, 0x8086, 0x0A26, 0x030000, 0),
        func(0, 0x04, 0, 0x1B36, 0x000D, 0x0C0330, 0),
        func(0, 0x19, 0, 0x8086, 0x1559, 0x020000, 0),
        func(0, 0x1C, 0, 0x8086, 0x9C10, 0x060400, 1),
    ];
    let e = pci_entries(&fs);
    let f = files(&e);
    let d = "/sys/devices/pci0000:00/0000:00:1d.0";
    assert_eq!(f[&format!("{}/vendor", d)], b"0x8086\n");
    assert_eq!(f[&format!("{}/device", d)], b"0x2934\n");
    assert_eq!(f[&format!("{}/class", d)], b"0x0c0300\n");
    assert_eq!(f[&format!("{}/revision", d)], b"0x03\n");
    assert_eq!(f[&format!("{}/subsystem_vendor", d)], b"0x1af4\n");
    assert_eq!(f[&format!("{}/subsystem_device", d)], b"0x1100\n");
    assert_eq!(f[&format!("{}/irq", d)], b"11\n");
    // (w22-s: the 64-byte header, what Linux shows non-root readers)
    assert_eq!(f[&format!("{}/config", d)].len(), 64);
    assert!(String::from_utf8_lossy(&f[&format!("{}/modalias", d)]).starts_with("pci:v00008086d00002934sv00001AF4sd00001100bc0Csc03i00"));
    let ue = String::from_utf8_lossy(&f[&format!("{}/uevent", d)]).into_owned();
    assert!(ue.contains("PCI_SLOT_NAME=0000:00:1d.0\n") && ue.contains("PCI_ID=8086:2934\n") && !ue.contains("DRIVER="));
    // the disk controller and the display adapter: their uevent and driver are written elsewhere
    assert!(!f.contains_key("/sys/devices/pci0000:00/0000:00:1f.2/uevent"));
    assert!(!f.contains_key("/sys/devices/pci0000:00/0000:00:02.0/uevent"));
    assert!(f.contains_key("/sys/devices/pci0000:00/0000:00:1f.2/config"));
    // drivers Hydra has
    assert!(String::from_utf8_lossy(&f["/sys/devices/pci0000:00/0000:00:04.0/uevent"]).starts_with("DRIVER=xhci_hcd\n"));
    assert!(String::from_utf8_lossy(&f["/sys/devices/pci0000:00/0000:00:19.0/uevent"]).starts_with("DRIVER=e1000e\n"));
    assert!(e.contains(&Entry::Link(String::from("/sys/devices/pci0000:00/0000:00:04.0/driver"), String::from("../../../bus/pci/drivers/xhci_hcd"))));
    assert!(e.contains(&Entry::Dir(String::from("/sys/bus/pci/drivers/xhci_hcd"))));
    assert!(e.contains(&Entry::Link(String::from("/sys/bus/pci/devices/0000:00:1c.0"), String::from("../../../devices/pci0000:00/0000:00:1c.0"))));
    // a bridge has no subsystem ids
    assert_eq!(f["/sys/devices/pci0000:00/0000:00:1c.0/subsystem_vendor"], b"0x0000\n");
    // nothing but uevent is writable; config is readable by everyone (w22-s: pcilib as a
    // user; it was root's alone since the wave15 GD review)
    for x in &e {
        if let Entry::File(p, _, m) = x {
            if p.ends_with("/config") {
                assert_eq!(*m, 0o444, "{}", p);
            } else if !p.ends_with("/uevent") {
                assert_eq!(m & 0o222, 0, "{}", p);
            }
        }
    }
    let st = pci_stale(&fs);
    assert_eq!(st[0].dir, "/sys/bus/pci/devices");
    assert_eq!(st[0].keep.len(), 6);
    assert_eq!(st[1].prefix, "0000:");
    // no snapshot: nothing is stale (devices.rs's GPU and disk controller entries stay)
    assert!(pci_stale(&[]).is_empty());
    // a short config space is skipped
    let mut short = func(1, 0, 0, 1, 2, 0x020000, 0);
    short.config.truncate(16);
    assert!(pci_entries(&[short]).is_empty());
}

fn record(i: u32, port: u8, tier: u8, speed: u8, route: u32, vid: u16, pid: u16, model: &str, serial: &str) -> Vec<u8> {
    let mut r = vec![0u8; 128];
    r[0..4].copy_from_slice(&i.to_le_bytes());
    r[8..16].copy_from_slice(&1000u64.to_le_bytes());
    r[16..20].copy_from_slice(&512u32.to_le_bytes());
    r[20] = port;
    r[21] = tier;
    r[22] = speed;
    r[23] = 5;
    r[24..28].copy_from_slice(&route.to_le_bytes());
    r[28..30].copy_from_slice(&vid.to_le_bytes());
    r[30..32].copy_from_slice(&pid.to_le_bytes());
    let mut m = model.as_bytes().to_vec();
    m.resize(40, b' ');
    r[32..72].copy_from_slice(&m);
    let mut s = serial.as_bytes().to_vec();
    s.resize(32, b' ');
    r[72..104].copy_from_slice(&s);
    r
}

#[test]
fn block_list_records() {
    let mut w = record(0, 3, 0, 4, 0, 0x0781, 0x5567, "SanDisk  Cruzer Blade     1.00", "4C530001");
    w.extend(record(1, 1, 2, 3, 0x21, 0x46F4, 0x0001, "QEMU     QEMU HARDDISK    2.5+", "1-0000:00:04.0-1.2"));
    let d = parse_block_list(&w, 2);
    assert_eq!(d.len(), 2);
    assert_eq!((d[0].vid, d[0].pid, d[0].root_port, d[0].speed), (0x0781, 0x5567, 3, 4));
    assert_eq!(d[0].model, "SanDisk  Cruzer Blade     1.00");
    assert_eq!(d[0].serial, "4C530001");
    assert_eq!((d[1].tier, d[1].route), (2, 0x21));
    // a count past the window: what fits
    assert_eq!(parse_block_list(&w, 5).len(), 2);
}

#[test]
fn usb_tree() {
    let disks = vec![
        (0, UsbDisk { root_port: 3, tier: 0, speed: 4, route: 0, vid: 0x0781, pid: 0x5567, model: String::from("SanDisk Cruzer"), serial: String::from("4C53"), iface: 0, ..Default::default() }),
        (0, UsbDisk { root_port: 1, tier: 2, speed: 3, route: 0x21, vid: 0x46F4, pid: 1, model: String::from("QEMU HARDDISK"), serial: String::new(), iface: 0, ..Default::default() }),
    ];
    let (e, nodes, stale) = usb_entries(&[String::from("0000:00:04.0")], &disks);
    let f = files(&e);
    let h2 = "/sys/devices/pci0000:00/0000:00:04.0/usb1";
    let h3 = "/sys/devices/pci0000:00/0000:00:04.0/usb2";
    assert_eq!(f[&format!("{}/idProduct", h2)], b"0002\n");
    assert_eq!(f[&format!("{}/idProduct", h3)], b"0003\n");
    assert_eq!(f[&format!("{}/speed", h3)], b"5000\n");
    assert_eq!(f[&format!("{}/busnum", h3)], b"2\n");
    assert_eq!(f[&format!("{}/maxchild", h3)], b"4\n");
    assert_eq!(f[&format!("{}/1-0:1.0/bInterfaceClass", h2)], b"09\n");
    // the SuperSpeed disk on the USB 3 bus, the high-speed one behind two hubs on USB 2
    let ss = format!("{}/2-3", h3);
    assert_eq!(f[&format!("{}/idVendor", ss)], b"0781\n");
    assert_eq!(f[&format!("{}/devnum", ss)], b"2\n");
    assert_eq!(f[&format!("{}/manufacturer", ss)], b"SanDisk\n");
    assert_eq!(f[&format!("{}/product", ss)], b"Cruzer\n");
    assert_eq!(f[&format!("{}/2-3:1.0/bInterfaceClass", ss)], b"08\n");
    let hs = format!("{}/1-1.1.2", h2);
    assert_eq!(f[&format!("{}/devpath", hs)], b"1.1.2\n");
    assert_eq!(f[&format!("{}/speed", hs)], b"480\n");
    assert!(!f.contains_key(&format!("{}/serial", hs)));
    // descriptors: a device descriptor then a configuration whose total length is right
    let d = &f[&format!("{}/descriptors", ss)];
    assert_eq!((d[0], d[1]), (18, 1));
    assert_eq!(u16::from_le_bytes([d[8], d[9]]), 0x0781);
    assert_eq!((d[18], d[19]), (9, 2));
    assert_eq!(u16::from_le_bytes([d[20], d[21]]) as usize, d.len() - 18);
    assert_eq!((d[31], d[32], d[33], d[34]), (2, 8, 6, 0x50)); // endpoints, mass storage, SCSI, bulk-only
    // the nodes in order: bus 1 dev 1, bus 1 dev 2, bus 2 dev 1, bus 2 dev 2
    let minors: Vec<u32> = nodes.iter().map(|n| n.0).collect();
    assert_eq!(minors, vec![0, 1, 128, 129]);
    assert!(e.contains(&Entry::Node(String::from("/dev/bus/usb/002/002"), usb_rdev(2, 2), 0o644)));
    assert!(e.contains(&Entry::Link(String::from("/sys/bus/usb/devices/2-3"), String::from("../../../devices/pci0000:00/0000:00:04.0/usb2/2-3"))));
    assert!(e.contains(&Entry::Link(String::from("/sys/bus/usb/devices/1-1.1.2:1.0"), String::from("../../../devices/pci0000:00/0000:00:04.0/usb1/1-1.1.2/1-1.1.2:1.0"))));
    // what a previous boot left: in a hub's directory only "N-..." names count
    let hub_rule = stale.iter().find(|s| s.dir == h3).unwrap();
    assert_eq!(hub_rule.prefix, "2-");
    assert!(hub_rule.keep.contains(&String::from("2-3")) && hub_rule.keep.contains(&String::from("2-0:1.0")));
    let bus_rule = stale.iter().find(|s| s.dir == "/sys/bus/usb/devices").unwrap();
    assert_eq!(bus_rule.keep.len(), 8);
    let dev_rule = stale.iter().find(|s| s.dir == "/dev/bus/usb").unwrap();
    assert_eq!(dev_rule.keep, vec![String::from("001"), String::from("002")]);
    // no controller: nothing but the empty directories, everything old removed
    let (e0, n0, s0) = usb_entries(&[], &[]);
    assert!(n0.is_empty());
    assert!(e0.iter().all(|x| matches!(x, Entry::Dir(_))));
    assert!(s0.iter().all(|s| s.keep.is_empty()));
}

#[test]
fn gathered_entries_and_usb_nodes() {
    let _g = GLOBAL.lock().unwrap();
    hwsnap::set_for_tests(Some((sm3_entry(0x1000, 10), table())), vec![func(0, 4, 0, 0x1B36, 0x000D, 0x0C0330, 0)], 0x26);
    set_usb_disks(vec![UsbDisk { root_port: 2, tier: 0, speed: 3, route: 0, vid: 0x0781, pid: 0x5567, model: String::from("SanDisk Cruzer"), serial: String::new(), iface: 0, ..Default::default() }]);
    let (e, stale) = entries();
    let f = files(&e);
    assert!(f.contains_key("/sys/firmware/dmi/tables/DMI"));
    assert!(f.contains_key("/sys/devices/pci0000:00/0000:00:04.0/config"));
    assert!(f.contains_key("/sys/devices/pci0000:00/0000:00:04.0/usb1/1-2/idVendor"));
    assert!(stale.iter().any(|s| s.dir == "/sys/bus/pci/devices"));
    assert_eq!(hwsnap::ucode(), 0x26);
    // /dev/bus/usb/001/002 reads the disk's descriptors, in pieces, and cannot be written
    let n = usb_open(1, 0).ok().unwrap();
    let mut a = [0u8; 10];
    assert_eq!(n.read(&mut a), 10);
    assert_eq!((a[0], a[1], a[8], a[9]), (18, 1, 0x81, 0x07));
    let mut rest = [0u8; 100];
    let k = n.read(&mut rest);
    assert_eq!(k as usize, 18 + 9 + 9 + 14 - 10);
    assert_eq!(n.read(&mut rest), 0);
    assert_eq!(n.seek(0, 0), Some(0));
    assert_eq!(n.read(&mut a), 10);
    assert_eq!(n.pread(&mut a, 18), Some(10));
    assert_eq!(a[1], 2);
    assert_eq!(n.pread(&mut a, 1000), Some(0));
    assert_eq!(n.seek(-1, 0), Some(-22));
    assert_eq!(n.seek(i64::MAX, 2), Some(-22)); // (wave15 GD review: no overflow)
    assert_eq!(n.write(b"x"), -1);
    assert_eq!(n.path(), "/dev/bus/usb/001/002");
    assert_eq!(n.stat().st_mode, 0o020644);
    assert!(usb_open(77, 0).is_err());
    // no facts: nothing
    hwsnap::set_for_tests(None, Vec::new(), 0);
    set_usb_disks(Vec::new());
    let (e, _) = entries();
    assert!(e.iter().all(|x| matches!(x, Entry::Dir(_))));
}
