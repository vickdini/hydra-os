//! The ATA allow list, the SAT / SG_IO / HDIO parsing, the sense data, the emulated SCSI
//! commands, and zfs-server's relay of the kernel's ATA commands.

use crate::fs::atacmd::*;
use crate::rawata;

fn tf(command: u8, feature: u16, count: u16, lba: u64) -> TaskFile {
    TaskFile { command, feature, count, lba, device: 0x40, ext: false }
}

const SIG: u64 = smart::LBA_SIGNATURE;

#[test]
fn allow_list_reads_and_status() {
    assert_eq!(allowed(&tf(op::IDENTIFY, 0, 1, 0)), Ok(512));
    assert_eq!(allowed(&tf(op::IDENTIFY_PACKET, 0, 1, 0)), Ok(512));
    assert_eq!(allowed(&tf(op::SMART, smart::READ_DATA as u16, 1, SIG)), Ok(512));
    assert_eq!(allowed(&tf(op::SMART, smart::READ_THRESHOLDS as u16, 1, SIG)), Ok(512));
    assert_eq!(allowed(&tf(op::SMART, smart::RETURN_STATUS as u16, 0, SIG)), Ok(0));
    assert_eq!(allowed(&tf(op::SMART, smart::READ_LOG as u16, 1, SIG | 0x01)), Ok(512));
    assert_eq!(allowed(&tf(op::SMART, smart::READ_LOG as u16, 16, SIG | 0x06)), Ok(16 * 512));
    assert_eq!(allowed(&tf(op::READ_LOG_EXT, 0, 1, 0)), Ok(512));
    assert_eq!(allowed(&tf(op::READ_LOG_DMA_EXT, 0, 2, 0)), Ok(1024));
    assert_eq!(allowed(&tf(op::CHECK_POWER_MODE, 0, 0, 0)), Ok(0));
    assert_eq!(allowed(&tf(op::CHECK_POWER_MODE_OLD, 0, 0, 0)), Ok(0));
    assert_eq!(allowed(&tf(op::READ_NATIVE_MAX, 0, 0, 0)), Ok(0));
    assert_eq!(allowed(&tf(op::READ_NATIVE_MAX_EXT, 0, 0, 0)), Ok(0));
    assert_eq!(allowed(&tf(op::FLUSH_CACHE_EXT, 0, 0, 0)), Ok(0));
    assert_eq!(allowed(&tf(op::DEVICE_CONFIGURATION, 0xC2, 0, 0)), Ok(512));
}

#[test]
fn allow_list_refuses_changes() {
    for f in [smart::ENABLE, smart::DISABLE, smart::AUTOSAVE, smart::EXECUTE_OFFLINE, smart::WRITE_LOG, 0xDB, 0xD3, 0x00, 0xFF] {
        assert_eq!(allowed(&tf(op::SMART, f as u16, 1, SIG)), Err(EPERM), "SMART feature {:#x}", f);
    }
    for c in [op::SET_FEATURES, op::SECURITY_ERASE_UNIT, op::WRITE_DMA_EXT, op::DOWNLOAD_MICROCODE, 0x30, 0x31, 0x34, 0x3D, 0xCA, 0xC5, 0x24, 0xF1, 0xF2, 0xF3, 0xF5, 0xF6, 0x37, 0x39, 0x3F, 0x57, 0x06, 0x03, 0x07, 0x08] {
        assert_eq!(allowed(&tf(c, 0, 1, 0)), Err(EPERM), "command {:#x}", c);
    }
    // DEVICE CONFIGURATION other than IDENTIFY (RESTORE C0, FREEZE C1, SET C3)
    for f in [0xC0u16, 0xC1, 0xC3] {
        assert_eq!(allowed(&tf(op::DEVICE_CONFIGURATION, f, 0, 0)), Err(EPERM));
    }
}

#[test]
fn allow_list_exhaustively_small() {
    // Every command code with every feature byte: only the listed ones pass
    let listed = [
        op::IDENTIFY, op::IDENTIFY_PACKET, op::SMART, op::DEVICE_CONFIGURATION, op::READ_LOG_EXT, op::READ_LOG_DMA_EXT, op::CHECK_POWER_MODE,
        op::CHECK_POWER_MODE_OLD, op::READ_NATIVE_MAX, op::READ_NATIVE_MAX_EXT, op::FLUSH_CACHE, op::FLUSH_CACHE_EXT, op::READ_VERIFY, op::READ_VERIFY_EXT,
    ];
    let mut passed = 0;
    for c in 0..=255u8 {
        for f in 0..=255u16 {
            let r = allowed(&tf(c, f, 1, SIG));
            if r.is_ok() {
                assert!(listed.contains(&c), "command {:#x} feature {:#x} passed", c, f);
                passed += 1;
            }
            // nothing that passes reads more than the data area
            if let Ok(n) = r {
                assert!(n <= DATA_MAX);
            }
        }
    }
    // 12 commands with any feature, SMART with 4 features, DCO with 1
    assert_eq!(passed, 12 * 256 + 4 + 1);
}

#[test]
fn smart_needs_its_signature_and_logs_their_bounds() {
    assert_eq!(allowed(&tf(op::SMART, smart::READ_DATA as u16, 1, 0)), Err(EINVAL));
    assert_eq!(allowed(&tf(op::SMART, smart::RETURN_STATUS as u16, 0, 0x4F00)), Err(EINVAL));
    assert_eq!(allowed(&tf(op::SMART, smart::READ_LOG as u16, 0, SIG)), Err(EINVAL));
    assert_eq!(allowed(&tf(op::READ_LOG_EXT, 0, 0, 0)), Err(EINVAL));
    let mut big = tf(op::READ_LOG_EXT, 0, 129, 0);
    big.ext = true;
    assert_eq!(allowed(&big), Err(EINVAL));
    big.count = 128;
    assert_eq!(allowed(&big), Ok(DATA_MAX));
    // the 28-bit form only counts the low byte: 0x0101 reads 1 sector
    assert_eq!(allowed(&tf(op::READ_LOG_EXT, 0, 0x0101, 0)), Ok(512));
}

// wave15 GD review
#[test]
fn logs_with_effects_and_long_verifies_refused() {
    let ext = |mut t: TaskFile| {
        t.ext = true;
        t
    };
    // the NCQ error log and the SCT logs, in every read form
    for log in [0x10u64, 0xE0, 0xE1] {
        assert_eq!(allowed(&tf(op::READ_LOG_EXT, 0, 1, log)), Err(EPERM), "log {:#x}", log);
        assert_eq!(allowed(&ext(tf(op::READ_LOG_DMA_EXT, 0, 1, log))), Err(EPERM), "log {:#x}", log);
        assert_eq!(allowed(&tf(op::SMART, smart::READ_LOG as u16, 1, SIG | log)), Err(EPERM), "log {:#x}", log);
    }
    // the others still pass (directory, summary error, self-test, identify data)
    for log in [0x00u64, 0x01, 0x04, 0x06, 0x07, 0x30] {
        assert_eq!(allowed(&ext(tf(op::READ_LOG_EXT, 0, 1, log))), Ok(512), "log {:#x}", log);
    }
    // READ VERIFY: at most 256 sectors
    assert_eq!(allowed(&ext(tf(op::READ_VERIFY_EXT, 0, 256, 0))), Ok(0));
    assert_eq!(allowed(&ext(tf(op::READ_VERIFY_EXT, 0, 257, 0))), Err(EPERM));
    assert_eq!(allowed(&ext(tf(op::READ_VERIFY_EXT, 0, 0, 0))), Err(EPERM)); // 0 = 65,536
    assert_eq!(allowed(&tf(op::READ_VERIFY, 0, 0, 0)), Ok(0)); // 0 = 256
    // the 48-bit form only for the EXT commands
    for c in [op::IDENTIFY, op::SMART, op::CHECK_POWER_MODE, op::READ_NATIVE_MAX, op::FLUSH_CACHE, op::READ_VERIFY, op::DEVICE_CONFIGURATION] {
        let mut t = ext(tf(c, if c == op::DEVICE_CONFIGURATION { 0xC2 } else { smart::READ_DATA as u16 }, 1, SIG));
        assert_eq!(allowed(&t), Err(EPERM), "command {:#x}", c);
        t.ext = false;
        assert!(allowed(&t).is_ok(), "command {:#x}", c);
    }
    for c in [op::READ_NATIVE_MAX_EXT, op::FLUSH_CACHE_EXT] {
        assert_eq!(allowed(&ext(tf(c, 0, 0, 0))), Ok(0));
    }
}

#[test]
fn sat_transfer_length_from_the_cdb() {
    // T_LENGTH in the count field, in sectors: 1 sector = 512 bytes
    let c = ata16(4, 0x0E, false, op::IDENTIFY, 0, 1, 0);
    let r = parse_sat(&c).unwrap();
    assert_eq!(sat_cdb_bytes(&c, &r.tf), Some(512));
    // in bytes (BYTE_BLOCK clear)
    let c = ata16(4, 0x0A, false, op::IDENTIFY, 0, 200, 0);
    assert_eq!(sat_cdb_bytes(&c, &parse_sat(&c).unwrap().tf), Some(200));
}

#[test]
fn register_sets_round_trip() {
    let t = TaskFile { command: 0x2F, feature: 0x1234, count: 0xBEEF, lba: 0xAABB_CCDD_EEFF, device: 0x40, ext: true };
    assert_eq!(TaskFile::from_bytes(&t.to_bytes()), Some(t));
    let o = TaskOut { status: 0x51, error: 0x04, count: 0x0102, lba: 0x0000_1122_3344_5566 & 0xFFFF_FFFF_FFFF, device: 0xE0 };
    assert_eq!(TaskOut::from_bytes(&o.to_bytes()), Some(o));
    assert!(o.failed());
    assert!(!TaskOut { status: 0x50, ..o }.failed());
    assert_eq!(TaskFile::from_bytes(&[0; 15]), None);
    assert_eq!(TaskOut::from_bytes(&[0; 3]), None);
}

fn ata16(proto: u8, flags: u8, ext: bool, cmd: u8, feat: u16, count: u16, lba: u64) -> [u8; 16] {
    let mut c = [0u8; 16];
    c[0] = ATA_16;
    c[1] = proto << 1 | ext as u8;
    c[2] = flags;
    c[3] = (feat >> 8) as u8;
    c[4] = feat as u8;
    c[5] = (count >> 8) as u8;
    c[6] = count as u8;
    c[7] = (lba >> 24) as u8;
    c[8] = lba as u8;
    c[9] = (lba >> 32) as u8;
    c[10] = (lba >> 8) as u8;
    c[11] = (lba >> 40) as u8;
    c[12] = (lba >> 16) as u8;
    c[13] = 0x40;
    c[14] = cmd;
    c
}

#[test]
fn ata16_fields() {
    let c = ata16(4, 0x0E, false, 0xB0, 0x00D0, 1, 0xC24F00);
    let r = parse_sat(&c).unwrap();
    assert_eq!(r.tf, TaskFile { command: 0xB0, feature: 0xD0, count: 1, lba: 0xC24F00, device: 0x40, ext: false });
    assert!(r.from_dev && !r.ck_cond);
    assert_eq!(r.protocol, 4);
    assert_eq!(sat_cdb_bytes(&c, &r.tf), Some(512));
    // 48-bit: the upper bytes count
    let c = ata16(4, 0x2E, true, 0x2F, 0x0102, 0x0304, 0x0000_A1B2_C3D4_E5F6);
    let r = parse_sat(&c).unwrap();
    assert_eq!(r.tf.feature, 0x0102);
    assert_eq!(r.tf.count, 0x0304);
    assert_eq!(r.tf.lba, 0xA1B2_C3D4_E5F6);
    assert!(r.tf.ext && r.ck_cond);
    // without EXTEND the upper bytes are ignored
    let c = ata16(3, 0x20, false, 0xB0, 0xFFDA, 0xFF00, 0xFFFF_FFC2_4F00);
    let r = parse_sat(&c).unwrap();
    assert_eq!((r.tf.feature, r.tf.count, r.tf.lba), (0xDA, 0, 0xC24F00));
    assert_eq!(sat_cdb_bytes(&c, &r.tf), None);
}

#[test]
fn ata12_fields() {
    let mut c = [0u8; 12];
    c[0] = ATA_12;
    c[1] = 4 << 1;
    c[2] = 0x0E;
    c[3] = 0xD5;
    c[4] = 1;
    c[5] = 0x06;
    c[6] = 0x4F;
    c[7] = 0xC2;
    c[8] = 0xA0;
    c[9] = 0xB0;
    let r = parse_sat(&c).unwrap();
    assert_eq!(r.tf, TaskFile { command: 0xB0, feature: 0xD5, count: 1, lba: 0xC24F06, device: 0xA0, ext: false });
    assert_eq!(allowed(&r.tf), Ok(512));
}

#[test]
fn sat_refuses_what_it_cannot_do() {
    // PIO data-out, UDMA data-out, hard reset, response information, data-in without T_DIR
    for (proto, flags) in [(5u8, 0x06u8), (11, 0x06), (0, 0), (1, 0), (15, 0), (4, 0x06), (6, 0x06)] {
        assert_eq!(parse_sat(&ata16(proto, flags, false, 0xEC, 0, 1, 0)), Err(SatErr::InvalidField), "protocol {}", proto);
    }
    assert_eq!(parse_sat(&[ATA_16, 0, 0]), Err(SatErr::InvalidField));
    assert_eq!(parse_sat(&[ATA_12; 6]), Err(SatErr::InvalidField));
    assert_eq!(parse_sat(&[0x28; 10]), Err(SatErr::InvalidOpcode));
    assert_eq!(parse_sat(&[]), Err(SatErr::InvalidOpcode));
}

#[test]
fn sense_descriptor_layout() {
    let out = TaskOut { status: 0x50, error: 0, count: 0x0102, lba: 0xC2_4F00 | 0x11 | 0x0000_6655_4400_0000, device: 0x40 };
    let s = sense_ata(&out, true, false);
    assert_eq!(s[0], 0x72);
    assert_eq!((s[1], s[2], s[3]), (0x01, 0x00, 0x1D));
    assert_eq!(s[7], 14);
    assert_eq!(&s[8..10], &[0x09, 0x0C]);
    assert_eq!(s[10], 1); // EXTEND
    assert_eq!(s[8 + 4], 0x01); // count high
    assert_eq!(s[8 + 5], 0x02);
    assert_eq!(s[8 + 7], 0x11); // LBA low
    assert_eq!(s[8 + 9], 0x4F); // LBA mid
    assert_eq!(s[8 + 11], 0xC2); // LBA high
    assert_eq!(s[8 + 6], 0x44);
    assert_eq!(s[8 + 8], 0x55);
    assert_eq!(s[8 + 10], 0x66);
    assert_eq!(s[8 + 12], 0x40);
    assert_eq!(s[8 + 13], 0x50);
    let f = sense_ata(&TaskOut { status: 0x51, error: 0x04, ..out }, false, true);
    assert_eq!((f[1], f[3]), (0x0B, 0x00));
    assert_eq!(f[8 + 3], 0x04);
    assert_eq!(f[10], 0);
    let x = sense_of(SatErr::InvalidOpcode);
    assert_eq!((x[0], x[2], x[12], x[13], x[7]), (0x70, 5, 0x20, 0, 10));
    assert_eq!(sense_of(SatErr::InvalidField)[12], 0x24);
}

fn hdr(id: u8, dir: i32, cmd_len: u8, iovec: u16, len: u32) -> [u8; SG_HDR_LEN] {
    let mut b = [0u8; SG_HDR_LEN];
    b[0..4].copy_from_slice(&(id as i32).to_le_bytes());
    b[4..8].copy_from_slice(&dir.to_le_bytes());
    b[8] = cmd_len;
    b[9] = 32;
    b[10..12].copy_from_slice(&iovec.to_le_bytes());
    b[12..16].copy_from_slice(&len.to_le_bytes());
    b[16..24].copy_from_slice(&0x1000u64.to_le_bytes());
    b[24..32].copy_from_slice(&0x2000u64.to_le_bytes());
    b[32..40].copy_from_slice(&0x3000u64.to_le_bytes());
    b[40..44].copy_from_slice(&5000u32.to_le_bytes());
    b
}

#[test]
fn sg_header_parsing() {
    let h = parse_sg_hdr(&hdr(b'S', SG_DXFER_FROM_DEV, 16, 0, 512)).unwrap();
    assert_eq!(h, SgHdr { dxfer_direction: -3, cmd_len: 16, mx_sb_len: 32, dxfer_len: 512, dxferp: 0x1000, cmdp: 0x2000, sbp: 0x3000, timeout_ms: 5000 });
    assert_eq!(parse_sg_hdr(&hdr(b'Q', -3, 16, 0, 512)), Err(EINVAL));
    assert_eq!(parse_sg_hdr(&hdr(b'S', -3, 16, 2, 512)), Err(EINVAL));
    assert_eq!(parse_sg_hdr(&hdr(b'S', -3, 5, 0, 512)), Err(EINVAL));
    assert_eq!(parse_sg_hdr(&hdr(b'S', -3, 17, 0, 512)), Err(EINVAL));
    assert_eq!(parse_sg_hdr(&hdr(b'S', -3, 16, 0, 512)[..80]), Err(EINVAL));
    assert!(parse_sg_hdr(&hdr(b'S', -1, 6, 0, 0)).is_ok());
}

#[test]
fn sg_result_bytes() {
    let r = SgResult { status: CHECK_CONDITION, sb_len_wr: 22, resid: 512, duration_ms: 3 };
    let b = r.to_bytes();
    assert_eq!((b[0], b[1], b[3]), (2, 1, 22));
    assert_eq!(u16::from_le_bytes([b[6], b[7]]), 0x08);
    assert_eq!(i32::from_le_bytes(b[8..12].try_into().unwrap()), 512);
    assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), 1);
    let g = SgResult::default().to_bytes();
    assert!(g.iter().all(|&x| x == 0));
}

fn facts(ata: bool) -> DiskFacts {
    DiskFacts {
        model: String::from(if ata { "Samsung SSD 840 EVO 250GB" } else { "SanDisk  Cruzer Blade     1.00" }),
        serial: String::from("S1DBNSAF123456"),
        revision: String::from(if ata { "EXT0DB6Q" } else { "" }),
        bytes: 250_059_350_016,
        sector_size: 512,
        removable: !ata,
        ata,
    }
}

#[test]
fn emulated_scsi_commands() {
    let inq = scsi_emulated(&[0x12, 0, 0, 0, 96, 0], &facts(true)).unwrap();
    assert_eq!(inq.len(), 36);
    assert_eq!(&inq[8..16], b"ATA     ");
    assert_eq!(&inq[16..32], b"Samsung SSD 840 ");
    assert_eq!(&inq[32..36], b"DB6Q");
    assert_eq!(inq[1], 0);
    let usb = scsi_emulated(&[0x12, 0, 0, 0, 96, 0], &facts(false)).unwrap();
    assert_eq!(&usb[8..16], b"SanDisk ");
    assert_eq!(&usb[16..32], b"Cruzer Blade    ");
    assert_eq!(&usb[32..36], b"1.00");
    assert_eq!(usb[1], 0x80);
    assert_eq!(scsi_emulated(&[0x12, 0, 0x80, 0, 96, 0], &facts(true)), Err(SatErr::InvalidField));
    let pages = scsi_emulated(&[0x12, 1, 0, 0, 96, 0], &facts(true)).unwrap();
    assert_eq!(pages, vec![0, 0, 0, 2, 0, 0x80]);
    let serial = scsi_emulated(&[0x12, 1, 0x80, 0, 96, 0], &facts(true)).unwrap();
    assert_eq!(&serial[4..], b"S1DBNSAF123456");
    assert_eq!(serial[3] as usize, serial.len() - 4);
    assert_eq!(scsi_emulated(&[0x12, 1, 0x83, 0, 96, 0], &facts(true)), Err(SatErr::InvalidField));
    let rc = scsi_emulated(&[0x25; 10], &facts(true)).unwrap();
    assert_eq!(u32::from_be_bytes(rc[0..4].try_into().unwrap()) as u64, 250_059_350_016 / 512 - 1);
    assert_eq!(u32::from_be_bytes(rc[4..8].try_into().unwrap()), 512);
    let mut c16 = [0u8; 16];
    c16[0] = 0x9E;
    c16[1] = 0x10;
    c16[13] = 32;
    let rc16 = scsi_emulated(&c16, &facts(true)).unwrap();
    assert_eq!(u64::from_be_bytes(rc16[0..8].try_into().unwrap()), 250_059_350_016 / 512 - 1);
    assert_eq!(rc16[13], 3); // 8 logical blocks per 4 KiB physical
    assert_eq!(alloc_len(&c16), 32);
    // a huge disk: READ CAPACITY (10) says "use (16)"
    let mut big = facts(true);
    big.bytes = 4 << 40;
    let rc = scsi_emulated(&[0x25; 10], &big).unwrap();
    assert_eq!(&rc[0..4], &[0xFF; 4]);
    assert_eq!(scsi_emulated(&[0x00; 6], &facts(true)), Ok(vec![]));
    assert_eq!(scsi_emulated(&[0x03, 0, 0, 0, 18, 0], &facts(true)).unwrap()[0], 0x70);
    assert_eq!(scsi_emulated(&[0x2A; 10], &facts(true)), Err(SatErr::InvalidOpcode)); // WRITE (10)
    assert_eq!(scsi_emulated(&[0x5A; 10], &facts(true)), Err(SatErr::InvalidOpcode));
    assert_eq!(scsi_emulated(&[], &facts(true)), Err(SatErr::InvalidOpcode));
    assert_eq!(alloc_len(&[0x12, 0, 0, 1, 2, 0]), 258);
    assert_eq!(alloc_len(&[0x25]), 8);
}

#[test]
fn hdio_arrays() {
    // smartctl -d ata: HDIO_DRIVE_CMD SMART READ DATA {0xB0, 0, 0xD0, 1}
    let (t, n) = drive_cmd([0xB0, 0, 0xD0, 1]);
    assert_eq!(t.command, 0xB0);
    assert_eq!(t.feature, 0xD0);
    assert_eq!(t.count, 1);
    assert_eq!(t.lba, SIG);
    assert_eq!(n, 512);
    assert_eq!(allowed(&t), Ok(512));
    // SMART READ LOG of log 6: sector = log address
    let (t, _) = drive_cmd([0xB0, 6, 0xD5, 1]);
    assert_eq!(t.lba, SIG | 6);
    // hdparm: IDENTIFY {0xEC, 0, 0, 1}: count from args[1]
    let (t, n) = drive_cmd([0xEC, 0, 0, 1]);
    assert_eq!((t.count, t.lba, n), (0, 0, 512));
    let (t, n) = drive_cmd([0xE5, 0, 0, 0]);
    assert_eq!((t.command, n), (0xE5, 0));
    let out = TaskOut { status: 0x50, error: 0x00, count: 0xFF, lba: 0xC24F00, device: 0xA0 };
    assert_eq!(drive_cmd_reply(&out), [0x50, 0, 0xFF, 0]);
    let t = drive_task([0xB0, 0xDA, 0, 0, 0x4F, 0xC2, 0xA0]);
    assert_eq!((t.command, t.feature, t.lba, t.device), (0xB0, 0xDA, SIG, 0xA0));
    assert_eq!(allowed(&t), Ok(0));
    assert_eq!(drive_task_reply(&TaskOut { lba: 0x2CF400, ..out }), [0x50, 0, 0xFF, 0, 0xF4, 0x2C, 0xA0]);
}

#[test]
fn identify_strings() {
    let mut id = [0u8; 512];
    for (i, c) in b"QEMU HARDDISK                           ".chunks(2).enumerate() {
        id[(27 + i) * 2] = c[1];
        id[(27 + i) * 2 + 1] = c[0];
    }
    assert_eq!(id_string(&id, 27, 40), "QEMU HARDDISK");
    assert_eq!(id_string(&id[..60], 27, 40), "QEMU H"); // cut short
    assert_eq!(name(&tf(op::SMART, smart::RETURN_STATUS as u16, 0, SIG)), "SMART RETURN STATUS");
    assert_eq!(name(&tf(0x77, 0, 0, 0)), "ATA command");
}

// ---- zfs-server's relay ----

#[test]
fn relay_copies_registers_and_data() {
    let mut kwin = vec![0u8; 256 * 1024];
    let mut dw = vec![0u8; 256 * 1024];
    let t = tf(op::IDENTIFY, 0, 1, 0);
    kwin[0..16].copy_from_slice(&t.to_bytes());
    let how = rawata::how(0x21, 2);
    let mut seen = None;
    let (s, n) = rawata::serve(&mut kwin, [512, 0, 0, how], Some(0x21), Some(&mut dw), 0x2007, |ep, label, args| {
        seen = Some((ep, label, args));
        Ok((0, 512))
    });
    assert_eq!((s, n), (0, 512));
    assert_eq!(seen, Some((0x21, 0x2007, [0, 512, 0, 2])));
    assert_eq!(TaskFile::from_bytes(&dw[0..16]), Some(t));
    // what the driver left comes back (the fake driver wrote nothing: zeros)
    assert!(kwin[16..32].iter().all(|&b| b == 0));
}

#[test]
fn relay_returns_driver_output() {
    let mut kwin = vec![0u8; 256 * 1024];
    let mut dw = vec![0u8; 256 * 1024];
    dw[16] = 0x50;
    dw[4096..4096 + 512].fill(0xAB);
    dw[4096 + 512] = 0xCD; // beyond what the driver said it read
    let (s, n) = rawata::serve(&mut kwin, [1024, 0, 0, rawata::how(0x21, 1)], Some(0x21), Some(&mut dw), 0x2007, |_, _, _| Ok((0, 512)));
    assert_eq!((s, n), (0, 512));
    assert_eq!(kwin[16], 0x50);
    assert!(kwin[4096..4096 + 512].iter().all(|&b| b == 0xAB));
    assert_eq!(kwin[4096 + 512], 0);
    // a refused command: the status, no data, the registers still
    let mut kwin = vec![0u8; 256 * 1024];
    dw[16] = 0x51;
    let (s, n) = rawata::serve(&mut kwin, [512, 0, 0, rawata::how(0x21, 1)], Some(0x21), Some(&mut dw), 0x2007, |_, _, _| Ok((-5, 0)));
    assert_eq!((s, n), (-5, 0));
    assert_eq!(kwin[16], 0x51);
    assert!(kwin[4096..4096 + 512].iter().all(|&b| b == 0));
}

#[test]
fn relay_refusals() {
    let mut kwin = vec![0u8; 256 * 1024];
    let mut dw = vec![0u8; 256 * 1024];
    let never = |_: u32, _: u32, _: [u64; 4]| -> Result<(i64, u64), i64> { panic!("the driver was called") };
    // not this server's driver
    assert_eq!(rawata::serve(&mut kwin, [512, 0, 0, rawata::how(0x27, 1)], Some(0x21), Some(&mut dw), 0x2007, never).0, rawata::ENXIO);
    assert_eq!(rawata::serve(&mut kwin, [512, 0, 0, rawata::how(0x21, 1)], None, Some(&mut dw), 0x2007, never).0, rawata::ENXIO);
    assert_eq!(rawata::serve(&mut kwin, [512, 0, 0, rawata::how(0x21, 1)], Some(0x21), None, 0x2007, never).0, rawata::ENXIO);
    // too much data, small windows
    assert_eq!(rawata::serve(&mut kwin, [65 * 1024, 0, 0, rawata::how(0x21, 1)], Some(0x21), Some(&mut dw), 0x2007, never).0, rawata::EINVAL);
    let mut small = vec![0u8; 4096];
    assert_eq!(rawata::serve(&mut kwin, [512, 0, 0, rawata::how(0x21, 1)], Some(0x21), Some(&mut small), 0x2007, never).0, rawata::EINVAL);
    assert_eq!(rawata::serve(&mut small, [512, 0, 0, rawata::how(0x21, 1)], Some(0x21), Some(&mut dw), 0x2007, never).0, rawata::EINVAL);
    // a failed call
    assert_eq!(rawata::serve(&mut kwin, [0, 0, 0, rawata::how(0x21, 1)], Some(0x21), Some(&mut dw), 0x2007, |_, _, _| Err(-16)).0, rawata::EIO);
    assert_eq!(rawata::decode([7, 0, 0, rawata::how(0x21, 5)]), (7, 0x21, 5));
}

#[test]
fn protocol_numbers() {
    assert_eq!(crate::ipc::protocol::MSG_BLOCK_ATA, 0x2007);
    assert_eq!(crate::fs::zfs::fsproto::FS_RAW_ATA, 0x3125);
    assert_eq!((rawata::TF_IN, rawata::TF_OUT, rawata::DATA, rawata::DATA_MAX), (WIN_TF_IN, WIN_TF_OUT, WIN_DATA, DATA_MAX));
}
