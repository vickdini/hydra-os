use crate::fsprobe::{self, FsInfo};
use crate::ports::{self, Action};

/// A partition image in memory; the reader `fsprobe::probe` takes.
fn reader(img: &[u8]) -> impl FnMut(u64, &mut [u8]) -> bool + '_ {
    move |off, buf| {
        let (a, Some(b)) = (off as usize, (off as usize).checked_add(buf.len())) else { return false };
        if b > img.len() {
            return false;
        }
        buf.copy_from_slice(&img[a..b]);
        true
    }
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// A FAT32 volume as mkfs.vfat lays it out: 512-byte sectors, 8 per cluster, 32 reserved,
/// 2 FATs of 100 sectors, root at cluster 2.
fn fat32(bpb_label: &[u8; 11], root_label: Option<&[u8; 11]>) -> Vec<u8> {
    let mut img = vec![0u8; (32 + 200 + 16) * 512];
    let s = &mut img[..512];
    s[3..11].copy_from_slice(b"mkfs.fat");
    put16(s, 0x0B, 512);
    s[0x0D] = 8;
    put16(s, 0x0E, 32);
    s[0x10] = 2;
    put32(s, 0x24, 100);
    put32(s, 0x2C, 2);
    put32(s, 0x43, 0x1234_ABCD);
    s[0x47..0x52].copy_from_slice(bpb_label);
    s[82..90].copy_from_slice(b"FAT32   ");
    s[510] = 0x55;
    s[511] = 0xAA;
    let root = (32 + 200) * 512;
    // a deleted entry, a long-name part (attribute 0x0F), then the label
    img[root] = 0xE5;
    img[root + 11] = 0x08;
    img[root + 32] = b'A';
    img[root + 32 + 11] = 0x0F;
    if let Some(l) = root_label {
        img[root + 64..root + 75].copy_from_slice(l);
        img[root + 64 + 11] = 0x08;
    }
    img
}

#[test]
fn fat32_root_label_wins_over_bpb() {
    let img = fat32(b"NO NAME    ", Some(b"MYSTICK    "));
    let f = fsprobe::probe(&mut reader(&img)).unwrap();
    assert_eq!(f, FsInfo { ty: "vfat", version: "FAT32", uuid: "1234-ABCD".into(), label: "MYSTICK".into() });
}

#[test]
fn fat32_bpb_label_when_root_has_none() {
    let img = fat32(b"HYDRAFAT   ", None);
    let f = fsprobe::probe(&mut reader(&img)).unwrap();
    assert_eq!(f.label, "HYDRAFAT");
    let img = fat32(b"NO NAME    ", None);
    assert_eq!(fsprobe::probe(&mut reader(&img)).unwrap().label, "");
}

#[test]
fn fat16_fixed_root_directory() {
    let mut img = vec![0u8; 64 * 512];
    let s = &mut img[..512];
    put16(s, 0x0B, 512);
    s[0x0D] = 4;
    put16(s, 0x0E, 1);
    s[0x10] = 2;
    put16(s, 0x11, 512);
    put16(s, 0x16, 8);
    put32(s, 0x27, 0xDEAD_0001);
    s[0x2B..0x36].copy_from_slice(b"NO NAME    ");
    s[54..62].copy_from_slice(b"FAT16   ");
    s[510] = 0x55;
    s[511] = 0xAA;
    let root = (1 + 16) * 512;
    img[root..root + 11].copy_from_slice(b"OLDCARD    ");
    img[root + 11] = 0x28; // archive + volume label
    let f = fsprobe::probe(&mut reader(&img)).unwrap();
    assert_eq!((f.version, f.uuid.as_str(), f.label.as_str()), ("FAT16", "DEAD-0001", "OLDCARD"));
}

#[test]
fn unknown_and_truncated_volumes() {
    assert_eq!(fsprobe::probe(&mut reader(&[0u8; 4096])), None);
    assert_eq!(fsprobe::probe(&mut reader(&[0u8; 100])), None);
    // a FAT boot sector whose root directory lies past the end: still found, no label
    let img = fat32(b"NO NAME    ", None);
    let f = fsprobe::probe(&mut reader(&img[..512])).unwrap();
    assert_eq!((f.ty, f.label.as_str()), ("vfat", ""));
}

/// An NTFS volume: 512-byte sectors, 8 per cluster, MFT at cluster 4, 1 KiB records;
/// record 3 holds `$VOLUME_NAME` with its update sequence applied.
fn ntfs(name: &str, fixups: bool) -> Vec<u8> {
    let mut img = vec![0u8; 4 * 4096 + 4 * 1024];
    let s = &mut img[..512];
    s[3..11].copy_from_slice(b"NTFS    ");
    put16(s, 0x0B, 512);
    s[0x0D] = 8;
    s[0x30..0x38].copy_from_slice(&4u64.to_le_bytes());
    s[0x40] = 0xF6; // -10: 1024-byte records
    s[0x48..0x50].copy_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
    let r = &mut img[4 * 4096 + 3 * 1024..4 * 4096 + 4 * 1024];
    r[0..4].copy_from_slice(b"FILE");
    put16(r, 4, 0x30); // update sequence array
    put16(r, 6, 3); // the number and 2 sectors
    put16(r, 0x14, 0x38); // first attribute
    // $STANDARD_INFORMATION (0x10), resident, 0x60 bytes
    let mut at = 0x38;
    put32(r, at, 0x10);
    put32(r, at + 4, 0x60);
    at += 0x60;
    // $VOLUME_NAME (0x60), resident
    let units: Vec<u16> = name.encode_utf16().collect();
    let vlen = units.len() * 2;
    let len = (0x18 + vlen + 7) & !7;
    put32(r, at, 0x60);
    put32(r, at + 4, len as u32);
    r[at + 8] = 0;
    put32(r, at + 16, vlen as u32);
    put16(r, at + 20, 0x18);
    for (i, u) in units.iter().enumerate() {
        put16(r, at + 0x18 + 2 * i, *u);
    }
    at += len;
    put32(r, at, 0xFFFF_FFFF);
    if fixups {
        // the real last two bytes of each sector go to the array, the number takes their place
        put16(r, 0x30, 0x0007);
        for i in 1..3 {
            let end = i * 512;
            let (a, b) = (r[end - 2], r[end - 1]);
            r[0x30 + 2 * i] = a;
            r[0x30 + 2 * i + 1] = b;
            put16(r, end - 2, 0x0007);
        }
    }
    img
}

#[test]
fn ntfs_serial_and_volume_name() {
    let img = ntfs("Daten-Stick ü", true);
    let f = fsprobe::probe(&mut reader(&img)).unwrap();
    assert_eq!(f, FsInfo { ty: "ntfs", version: "", uuid: "0123456789ABCDEF".into(), label: "Daten-Stick ü".into() });
}

#[test]
fn ntfs_bad_fixups_give_no_label() {
    let mut img = ntfs("X", true);
    // a torn record: the sequence number at the end of sector 1 does not match
    let end = 4 * 4096 + 3 * 1024 + 512;
    img[end - 2] ^= 0xFF;
    let f = fsprobe::probe(&mut reader(&img)).unwrap();
    assert_eq!((f.ty, f.label.as_str()), ("ntfs", ""));
}

#[test]
fn ntfs_volume_name_without_label_attribute() {
    let mut r = vec![0u8; 1024];
    r[0..4].copy_from_slice(b"FILE");
    put16(&mut r, 0x14, 0x38);
    put32(&mut r, 0x38, 0xFFFF_FFFF);
    assert_eq!(fsprobe::ntfs_volume_name(&mut r, 512), None);
    assert_eq!(fsprobe::ntfs_volume_name(&mut [0u8; 10], 512), None);
}

#[test]
fn exfat_serial_and_label() {
    // 512-byte sectors (shift 9), 8 per cluster (shift 3), heap at sector 64, root cluster 4
    let mut img = vec![0u8; 64 * 512 + 3 * 4096];
    let s = &mut img[..512];
    s[3..11].copy_from_slice(b"EXFAT   ");
    put32(s, 0x58, 64);
    put32(s, 0x60, 4);
    put32(s, 0x64, 0xA1B2_C3D4);
    s[0x6C] = 9;
    s[0x6D] = 3;
    let root = 64 * 512 + 2 * 4096;
    img[root] = 0x81; // allocation bitmap
    img[root + 32] = 0x83;
    img[root + 33] = 5;
    for (i, c) in "Hydra".encode_utf16().enumerate() {
        put16(&mut img, root + 34 + 2 * i, c);
    }
    let f = fsprobe::probe(&mut reader(&img)).unwrap();
    assert_eq!(f, FsInfo { ty: "exfat", version: "1.0", uuid: "A1B2-C3D4".into(), label: "Hydra".into() });
    assert_eq!(fsprobe::exfat_dir_label(&[0u8; 64]), None);
}

// ---- usb-driver's periodic look at the root ports ------------------------------------

const PP: u32 = ports::PP;

#[test]
fn a_stale_change_bit_is_looked_at() {
    // nothing connected, nothing known, but CSC stayed set: its event may never have come
    assert!(ports::poll_wants(PP | ports::CSC, false, false, true, 0));
    assert!(ports::poll_wants(PP | ports::PLC, true, false, false, 0));
    // quiet empty port: nothing
    assert!(!ports::poll_wants(PP | 5 << 5, true, false, true, 0));
}

#[test]
fn a_connection_the_driver_does_not_know_is_set_up() {
    assert!(ports::poll_wants(PP | ports::CCS, false, false, true, 0));
    assert_eq!(ports::decide(PP | ports::CCS, false, false, true), Action::Attach);
    // but not again and again once its setup failed MAX_ATTACH_TRIES times
    assert!(ports::poll_wants(PP | ports::CCS, false, false, true, ports::MAX_ATTACH_TRIES - 1));
    assert!(!ports::poll_wants(PP | ports::CCS, false, false, true, ports::MAX_ATTACH_TRIES));
    // a change on it still counts
    assert!(ports::poll_wants(PP | ports::CCS | ports::CSC, false, false, true, ports::MAX_ATTACH_TRIES));
}

#[test]
fn a_known_device_that_left_is_forgotten() {
    assert!(ports::poll_wants(PP, false, true, true, ports::MAX_ATTACH_TRIES));
    assert_eq!(ports::decide(PP, false, true, true), Action::Detach);
    assert!(!ports::poll_wants(PP | ports::CCS | ports::PED, false, true, true, 0));
}

#[test]
fn cold_attach_status_needs_a_warm_reset() {
    // a USB 3 port in RxDetect with CAS set: far-end terminations seen, the port could not
    // go on (Linux treats it as Compliance mode)
    let sc = PP | 5 << 5 | ports::CAS;
    assert!(ports::needs_warm_reset(sc, true));
    assert!(!ports::needs_warm_reset(sc, false));
    assert!(!ports::needs_warm_reset(sc & !PP, true));
    assert_eq!(ports::decide(sc, true, false, true), Action::WarmReset);
    assert_eq!(ports::decide(sc, true, false, false), Action::Nothing);
    assert!(ports::poll_wants(sc, true, false, true, 0));
    assert!(!ports::poll_wants(sc, true, false, false, 0));
}

#[test]
fn stuck_ports_in_compliance_or_inactive() {
    for pls in [ports::PLS_INACTIVE, ports::PLS_COMPLIANCE] {
        let sc = PP | pls << 5;
        assert!(ports::poll_wants(sc, true, false, true, 0));
        assert!(!ports::poll_wants(sc, false, false, true, 0));
    }
}

#[test]
fn the_constants_hold_together() {
    assert_eq!(ports::CHANGES & (ports::CSC | ports::PLC | ports::PRC | ports::WRC), ports::CSC | ports::PLC | ports::PRC | ports::WRC);
    assert_eq!(ports::CHANGES & ports::CAS, 0);
    assert!(ports::WARM_REFILL_MS >= 5 * ports::POLL_MS);
}

// Review round 1: a USB disk's identity after a restart of the driver

use crate::identity;
use crate::usblist::{self, UsbListed};

#[test]
fn only_real_serials_are_strong() {
    for weak in [&b""[..], b"                ", b"\0\0\0\0", b"0000000000", b"000000000000    ", b"AAAA", b"abc", b"  12 ", b"????????", b"12\x0134"] {
        assert!(!identity::strong_serial(weak), "{:?}", weak);
    }
    for strong in [&b"4C530001230512115345    "[..], b"AA11", b"0123456789AB", b"  S/N 01  "] {
        assert!(identity::strong_serial(strong), "{:?}", strong);
    }
}

#[test]
fn strong_and_weak_generations() {
    let ids = [0x81, 0x07, 0x81, 0x55];
    let a = identity::disk_generation(3, 0, &ids, b"4C530001230512115345    ", 1);
    // the same stick in the same place: the same generation, whatever the seed and padding
    assert_eq!(a, identity::disk_generation(3, 0, &ids, b"4C530001230512115345\0\0\0\0", 99));
    assert!(a & identity::STRONG != 0);
    // another port, another serial: another one
    assert_ne!(a, identity::disk_generation(4, 0, &ids, b"4C530001230512115345    ", 1));
    assert_ne!(a, identity::disk_generation(3, 0, &ids, b"4C530001230512115346    ", 1));
    // no usable serial: weak, new with every seed, never 0
    let w: Vec<u32> = (0..1000u64).map(|s| identity::disk_generation(3, 0, &ids, b"000000000000", s << 20 | 7)).collect();
    assert!(w.iter().all(|&g| g != 0 && g & identity::STRONG == 0));
    let mut d = w.clone();
    d.sort();
    d.dedup();
    assert!(d.len() > 990, "weak generations repeat: {}", d.len());
    assert!(identity::weak_generation(0) != 0);
}

#[test]
fn unit_words_carry_the_generation() {
    let g = 0x8123_4567;
    let w = usblist::unit_word(3, g);
    assert_eq!(identity::split_unit(w), (3, g));
    // what the ZFS file server and older kernels send: any disk under the number
    assert_eq!(identity::split_unit(5), (5, 0));
    assert_eq!(usblist::unit_word(5, 0), 5);
}

fn listed(disk: u32, generation: u32) -> UsbListed {
    UsbListed { disk, generation, blocks: 1000, ready: true }
}

#[test]
fn a_restart_keeps_only_strong_disks() {
    let (sa, sb) = (0x8000_1111, 0x8000_2222);
    // the kernel knew two sticks with serials as units 1 and 2; the restarted driver
    // numbered them the other way round
    let known = [(1, sa), (2, sb)];
    let list = [listed(0, sb), listed(1, sa)];
    let (gone, new) = usblist::usb_diff(&known, &list);
    assert_eq!((gone.clone(), new.clone()), (vec![0, 1], vec![0, 1]));
    assert_eq!(usblist::usb_rebind(&known, &list, &gone, &new), vec![(0, 1), (1, 0)]);
    // weak generations never pair, even when equal
    let known = [(1, 0x1234), (2, 0x1234)];
    let list = [listed(1, 0x1234), listed(0, 0x1234)];
    let (gone, new) = usblist::usb_diff(&known, &list);
    assert!(usblist::usb_rebind(&known, &list, &gone, &new).is_empty());
    // one listed disk is used once
    let known = [(1, sa), (3, sa)];
    let list = [listed(4, sa)];
    let (gone, new) = usblist::usb_diff(&known, &list);
    assert_eq!(usblist::usb_rebind(&known, &list, &gone, &new), vec![(0, 0)]);
    // a disk without a medium is not there
    let list = [UsbListed { ready: false, ..listed(0, sa) }];
    let (gone, new) = usblist::usb_diff(&[(1, sa)], &list);
    assert_eq!((gone, new), (vec![0], vec![]));
}

#[test]
fn same_disk_needs_size_and_model() {
    assert!(usblist::same_disk(1 << 30, "SanDisk Cruzer", 1 << 30, "SanDisk Cruzer"));
    assert!(!usblist::same_disk(1 << 30, "SanDisk Cruzer", 2 << 30, "SanDisk Cruzer"));
    assert!(!usblist::same_disk(1 << 30, "SanDisk Cruzer", 1 << 30, "Kingston"));
    assert!(!usblist::same_disk(0, "", 0, ""));
}

#[test]
fn list_records_parse() {
    let mut w = vec![0u8; 3 * 128];
    w[0..4].copy_from_slice(&2u32.to_le_bytes());
    w[4..8].copy_from_slice(&0x8000_0001u32.to_le_bytes());
    w[8..16].copy_from_slice(&77u64.to_le_bytes());
    w[23] = 4;
    let l = usblist::parse_usb_list(&w, 1, 128);
    assert_eq!(l, vec![UsbListed { disk: 2, generation: 0x8000_0001, blocks: 77, ready: true }]);
    // more records than the window holds: only the whole ones
    assert_eq!(usblist::parse_usb_list(&w[..200], 3, 128).len(), 1);
}

// Review round 1: boot sector numbers that do not fit 64 bits give no label (no overflow)

#[test]
fn huge_ntfs_and_exfat_offsets_give_no_label() {
    let mut img = ntfs("X", true);
    // the MFT at the last cluster a u64 can count: its record 3 is past 2^64
    let last = u64::MAX / 4096;
    img[0x30..0x38].copy_from_slice(&last.to_le_bytes());
    let f = fsprobe::probe(&mut reader(&img)).unwrap();
    assert_eq!((f.ty, f.label.as_str()), ("ntfs", ""));
    // exFAT: root cluster 2^32 - 1 with 4096-byte sectors, 2^25 per cluster
    let mut img = vec![0u8; 4096];
    let s = &mut img[..512];
    s[3..11].copy_from_slice(b"EXFAT   ");
    put32(s, 0x58, u32::MAX);
    put32(s, 0x60, u32::MAX);
    s[0x6C] = 12;
    s[0x6D] = 25;
    let f = fsprobe::probe(&mut reader(&img)).unwrap();
    assert_eq!((f.ty, f.label.as_str()), ("exfat", ""));
}

#[test]
fn failed_looks_are_counted_per_disk_and_generation() {
    let mut f = Vec::new();
    assert!(!usblist::note_failure(&mut f, 1, 0x8000_0001));
    assert!(!usblist::note_failure(&mut f, 1, 0x8000_0001));
    assert!(!usblist::note_failure(&mut f, 2, 0x8000_0001), "another disk counts alone");
    assert!(usblist::note_failure(&mut f, 1, 0x8000_0001), "the third failure gives up");
    // a disk that answered, or is no longer listed, starts again
    usblist::forget_failures(&mut f, &[listed(1, 0x8000_0001)], Some((1, 0x8000_0001)));
    assert!(f.is_empty());
    assert!(!usblist::note_failure(&mut f, 1, 0x8000_0001));
    usblist::forget_failures(&mut f, &[listed(1, 0x8000_0002)], None);
    assert!(f.is_empty(), "another generation under the number");
}

// w25-l review 2
#[test]
fn a_pulled_pool_stick_gets_its_view_back_only_on_a_live_boot() {
    use identity::{may_readopt, PoolStick};
    let mut serial = [b' '; 32];
    serial[..8].copy_from_slice(b"AA112233");
    let chosen = PoolStick { part: [7; 16], blocks: 1 << 20, serial };
    assert!(may_readopt(true, &chosen, &chosen), "the same stick on a live boot");
    let mut padded = chosen;
    padded.serial = [0; 32];
    padded.serial[..8].copy_from_slice(b"AA112233");
    assert!(may_readopt(true, &chosen, &padded), "NUL or space padding alike");
    assert!(!may_readopt(false, &chosen, &chosen), "an installed pool on USB never moves to another disk");
    let mut other = chosen;
    other.serial[..8].copy_from_slice(b"BB112233");
    assert!(!may_readopt(true, &chosen, &other), "a dd clone on another stick (other serial)");
    let mut other = chosen;
    other.part[0] = 8;
    assert!(!may_readopt(true, &chosen, &other), "another partition");
    let mut other = chosen;
    other.blocks -= 1;
    assert!(!may_readopt(true, &chosen, &other), "another size");
}
