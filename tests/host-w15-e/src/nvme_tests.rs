//! The NVMe allow list, pass-through parsing, queue rings, completions, PRPs, Identify.

use crate::fs::nvmecmd::*;

fn passthru(opcode: u8, nsid: u32, cdw10: u32, cdw11: u32, addr: u64, data_len: u32, wide: bool) -> Vec<u8> {
    let mut b = vec![0u8; passthru_len(wide)];
    b[0] = opcode;
    b[4..8].copy_from_slice(&nsid.to_le_bytes());
    b[24..32].copy_from_slice(&addr.to_le_bytes());
    b[36..40].copy_from_slice(&data_len.to_le_bytes());
    b[40..44].copy_from_slice(&cdw10.to_le_bytes());
    b[44..48].copy_from_slice(&cdw11.to_le_bytes());
    b
}

#[test]
fn identify_any_cns_reads_4k() {
    for cns in [0u8, 1, 2, 3, 6, 0x10, 0x1F] {
        let c = AdminCmd::identify(cns, 1);
        assert_eq!(allowed(&c, 4096), Ok(4096));
    }
    // A smaller buffer: the driver reads 4 KiB, the caller gets its part
    assert_eq!(allowed(&AdminCmd::identify(1, 0), 512), Ok(4096));
    assert_eq!(allowed(&AdminCmd::identify(1, 0), 0), Err(EINVAL));
}

#[test]
fn log_pages_on_the_list() {
    for lid in [log::ERROR, log::SMART, log::FW_SLOT, log::EFFECTS, log::SELF_TEST] {
        let c = AdminCmd::get_log(lid, 0xFFFF_FFFF, 512, 0);
        assert_eq!(allowed(&c, 512), Ok(512), "lid {lid}");
    }
    // Telemetry (creates a capture), persistent event log, changed namespace list, vendor logs
    for lid in [0x04u8, 0x07, 0x08, 0x0D, 0x80, 0xC0, 0xFF] {
        assert_eq!(allowed(&AdminCmd::get_log(lid, 0, 512, 0), 512), Err(EPERM), "lid {lid}");
    }
    // A log specific field is refused
    let mut c = AdminCmd::get_log(log::SMART, 0, 512, 0);
    c.cdw10 |= 1 << 8;
    assert_eq!(allowed(&c, 512), Err(EPERM));
}

#[test]
fn log_length_must_fit_the_buffer() {
    let c = AdminCmd::get_log(log::ERROR, 0, 64 * 64, 0);
    assert_eq!(log_bytes(&c), 4096);
    assert_eq!(allowed(&c, 4096), Ok(4096));
    assert_eq!(allowed(&c, 4092), Err(EINVAL));
    // NUMDU: more than 64 KiB is never allowed
    let big = AdminCmd { opcode: op::GET_LOG_PAGE, cdw10: 2 | 0xFFFF << 16, cdw11: 1, ..Default::default() };
    assert!(log_bytes(&big) > DATA_MAX);
    assert_eq!(allowed(&big, usize::MAX), Err(EINVAL));
}

#[test]
fn get_features_any_standard_feature() {
    for fid in [1u8, 2, 4, 6, 7, 0x0C, 0x7F] {
        let c = AdminCmd { opcode: op::GET_FEATURES, cdw10: fid as u32 | 3 << 8, ..Default::default() };
        assert_eq!(allowed(&c, 0), Ok(0));
        assert_eq!(allowed(&c, 256), Ok(256));
        assert_eq!(allowed(&c, 1 << 20), Ok(4096));
    }
    for fid in [0u8, 0x80, 0xC0] {
        let c = AdminCmd { opcode: op::GET_FEATURES, cdw10: fid as u32, ..Default::default() };
        assert_eq!(allowed(&c, 4096), Err(EPERM));
    }
}

#[test]
fn changing_commands_refused() {
    for o in [
        op::SET_FEATURES,
        op::FORMAT,
        op::SANITIZE,
        op::FW_COMMIT,
        op::FW_DOWNLOAD,
        op::SELF_TEST,
        op::NS_MGMT,
        op::SECURITY_SEND,
        op::SECURITY_RECV,
        op::CREATE_SQ,
        op::CREATE_CQ,
        op::DELETE_SQ,
        op::DELETE_CQ,
        op::ABORT,
        op::ASYNC_EVENT,
        0xC0,
        0xFF,
    ] {
        let c = AdminCmd { opcode: o, ..Default::default() };
        assert_eq!(allowed(&c, 4096), Err(EPERM), "opcode {o:#x}");
    }
}

#[test]
fn command_bytes_round_trip() {
    let c = AdminCmd { opcode: 2, nsid: 0xFFFF_FFFF, cdw10: 1, cdw11: 2, cdw12: 3, cdw13: 4, cdw14: 5, cdw15: 6 };
    assert_eq!(AdminCmd::from_bytes(&c.to_bytes()), Some(c));
    let mut b = c.to_bytes();
    b[2] = 1; // reserved
    assert_eq!(AdminCmd::from_bytes(&b), None);
    assert_eq!(AdminCmd::from_bytes(&b[..31]), None);
    let o = AdminOut { result: 7, status: 0x4002 };
    assert_eq!(AdminOut::from_bytes(&o.to_bytes()), Some(o));
}

#[test]
fn passthru_parse_narrow_and_wide() {
    for wide in [false, true] {
        let b = passthru(6, 1, 1, 0, 0x7000, 4096, wide);
        let p = parse_passthru(&b, wide).unwrap();
        assert_eq!(p.cmd.opcode, 6);
        assert_eq!(p.cmd.nsid, 1);
        assert_eq!(p.cmd.cdw10, 1);
        assert_eq!(p.addr, 0x7000);
        assert_eq!(p.data_len, 4096);
        assert_eq!(parse_passthru(&b[..b.len() - 1], wide), Err(EFAULT));
    }
    assert_eq!(result_offset(false), 68);
    assert_eq!(result_offset(true), 72);
    assert_eq!(NVME_IOCTL_ADMIN_CMD & 0x3FFF_0000, 72 << 16);
    assert_eq!(NVME_IOCTL_ADMIN64_CMD & 0x3FFF_0000, 80 << 16);
}

#[test]
fn passthru_refuses_metadata_flags_and_big_or_null_data() {
    let mut b = passthru(6, 1, 1, 0, 0x7000, 4096, false);
    b[1] = 0x40; // SGL
    assert_eq!(parse_passthru(&b, false), Err(EINVAL));
    let mut b = passthru(6, 1, 1, 0, 0x7000, 4096, false);
    b[16] = 1; // metadata pointer
    assert_eq!(parse_passthru(&b, false), Err(EINVAL));
    let mut b = passthru(6, 1, 1, 0, 0x7000, 4096, false);
    b[32] = 8; // metadata length
    assert_eq!(parse_passthru(&b, false), Err(EINVAL));
    assert_eq!(parse_passthru(&passthru(2, 0, 2, 0, 0x7000, (DATA_MAX + 4) as u32, false), false), Err(EINVAL));
    assert_eq!(parse_passthru(&passthru(2, 0, 2, 0, 0, 512, false), false), Err(EINVAL));
    assert!(parse_passthru(&passthru(10, 0, 7, 0, 0, 0, false), false).is_ok());
}

#[test]
fn ring_wraps_and_flips_phase() {
    let mut r = Ring::new(4);
    assert!(r.phase);
    let mut seen = vec![];
    for _ in 0..9 {
        seen.push((r.at, r.phase));
        r.advance();
    }
    assert_eq!(seen, vec![(0, true), (1, true), (2, true), (3, true), (0, false), (1, false), (2, false), (3, false), (0, true)]);
    // A submission queue is full when the tail would reach the head
    let mut sq = Ring::new(4);
    sq.at = 3;
    assert!(sq.full(0));
    assert!(!sq.full(1));
    assert_eq!(sq.next(), 0);
    // Size 0 or 1 is made 2 (never a ring that cannot move)
    assert_eq!(Ring::new(0).size, 2);
}

fn cqe(dw0: u32, sq_head: u16, sq_id: u16, cid: u16, phase: bool, status: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&dw0.to_le_bytes());
    b[8..12].copy_from_slice(&((sq_id as u32) << 16 | sq_head as u32).to_le_bytes());
    b[12..16].copy_from_slice(&((status as u32) << 17 | (phase as u32) << 16 | cid as u32).to_le_bytes());
    b
}

#[test]
fn completion_fields_and_matching() {
    let e = Cqe::from_bytes(&cqe(0xABCD, 5, 1, 42, true, 0));
    assert_eq!((e.dw0, e.sq_head, e.sq_id, e.cid, e.phase), (0xABCD, 5, 1, 42, true));
    assert!(e.ok());
    assert!(e.matches(42, 1));
    // A hostile controller's entry: another command ID or another queue is not taken
    assert!(!e.matches(41, 1));
    assert!(!e.matches(42, 0));
    // Status: Invalid Field (generic, 0x02) with Do Not Retry
    let e = Cqe::from_bytes(&cqe(0, 0, 0, 1, false, 0x4002));
    assert!(!e.ok());
    assert_eq!(e.code(), (0, 2));
    let e = Cqe::from_bytes(&cqe(0, 0, 0, 1, false, 0x0109)); // command specific
    assert_eq!(e.code(), (1, 9));
    // All ones (a gone controller): phase set, status bad, never "ok"
    let e = Cqe::from_bytes(&[0xFF; 16]);
    assert!(!e.ok());
    assert!(!e.matches(1, 1));
}

#[test]
fn doorbells_with_stride() {
    assert_eq!(doorbell(0, false, 0), 0x1000);
    assert_eq!(doorbell(0, true, 0), 0x1004);
    assert_eq!(doorbell(1, false, 0), 0x1008);
    assert_eq!(doorbell(1, true, 0), 0x100C);
    assert_eq!(doorbell(1, true, 2), 0x1000 + 3 * 16);
}

#[test]
fn prp_entries() {
    assert_eq!(prps(0x10000, 512, 0x9000), (0x10000, 0, vec![]));
    assert_eq!(prps(0x10000, 4096, 0x9000), (0x10000, 0, vec![]));
    assert_eq!(prps(0x10000, 8192, 0x9000), (0x10000, 0x11000, vec![]));
    assert_eq!(prps(0x10000, 4097, 0x9000), (0x10000, 0x11000, vec![]));
    let (p1, p2, l) = prps(0x10000, 256 * 1024, 0x9000);
    assert_eq!((p1, p2), (0x10000, 0x9000));
    assert_eq!(l.len(), 63);
    assert_eq!(l[0], 0x11000);
    assert_eq!(*l.last().unwrap(), 0x10000 + 63 * 4096);
}

fn ident_ctrl() -> Vec<u8> {
    let mut d = vec![0u8; 4096];
    d[0..2].copy_from_slice(&0x1b36u16.to_le_bytes());
    d[4..24].copy_from_slice(b"HYDRANVME01         ");
    let m = b"QEMU NVMe Ctrl";
    d[24..64].fill(b' ');
    d[24..24 + m.len()].copy_from_slice(m);
    d[64..72].copy_from_slice(b"8.2.0   ");
    d[77] = 7;
    d[78..80].copy_from_slice(&3u16.to_le_bytes());
    d[256..258].copy_from_slice(&0x0016u16.to_le_bytes());
    d[262] = 3;
    d[266..268].copy_from_slice(&343u16.to_le_bytes());
    d[268..270].copy_from_slice(&373u16.to_le_bytes());
    d[516..520].copy_from_slice(&256u32.to_le_bytes());
    d[768..768 + 9].copy_from_slice(b"nqn.x:abc");
    d
}

#[test]
fn identify_controller_parse() {
    let c = CtrlInfo::parse(&ident_ctrl()).unwrap();
    assert_eq!(c.vid, 0x1b36);
    assert_eq!(c.serial, "HYDRANVME01");
    assert_eq!(c.model, "QEMU NVMe Ctrl");
    assert_eq!(c.firmware, "8.2.0");
    assert_eq!(c.mdts, 7);
    assert_eq!(c.cntlid, 3);
    assert_eq!(c.nn, 256);
    assert_eq!((c.wctemp, c.cctemp), (343, 373));
    assert_eq!(c.subnqn, "nqn.x:abc");
    assert_eq!(c.max_transfer(256 * 1024), 256 * 1024); // 4 KiB << 7 = 512 KiB, capped
    let mut c2 = c.clone();
    c2.mdts = 5;
    assert_eq!(c2.max_transfer(256 * 1024), 128 * 1024);
    c2.mdts = 0;
    assert_eq!(c2.max_transfer(64 * 1024), 64 * 1024);
    assert!(CtrlInfo::parse(&ident_ctrl()[..4095]).is_none());
    // Garbage text is made printable
    let mut d = ident_ctrl();
    d[4] = 0xFF;
    assert!(CtrlInfo::parse(&d).unwrap().serial.chars().all(|c| c.is_ascii() && !c.is_control()));
}

fn ident_ns(blocks: u64, nlbaf: u8, flbas: u8, formats: &[(u16, u8)]) -> Vec<u8> {
    let mut d = vec![0u8; 4096];
    d[0..8].copy_from_slice(&blocks.to_le_bytes());
    d[25] = nlbaf;
    d[26] = flbas;
    for (i, &(ms, lbads)) in formats.iter().enumerate() {
        d[128 + i * 4..130 + i * 4].copy_from_slice(&ms.to_le_bytes());
        d[130 + i * 4] = lbads;
    }
    d
}

#[test]
fn identify_namespace_parse() {
    let n = NsInfo::parse(&ident_ns(2_097_152, 1, 0, &[(0, 9), (0, 12)])).unwrap();
    assert_eq!((n.blocks, n.block_size, n.meta), (2_097_152, 512, 0));
    let n = NsInfo::parse(&ident_ns(262_144, 1, 1, &[(0, 9), (0, 12)])).unwrap();
    assert_eq!(n.block_size, 4096);
    let n = NsInfo::parse(&ident_ns(100, 1, 1, &[(0, 9), (8, 9)])).unwrap();
    assert_eq!(n.meta, 8);
    // Inactive (size 0), a format beyond the count, odd block sizes
    assert!(NsInfo::parse(&ident_ns(0, 0, 0, &[(0, 9)])).is_none());
    assert!(NsInfo::parse(&ident_ns(10, 0, 3, &[(0, 9)])).is_none());
    assert!(NsInfo::parse(&ident_ns(10, 0, 0, &[(0, 8)])).is_none());
    assert!(NsInfo::parse(&ident_ns(10, 0, 0, &[(0, 16)])).is_none());
    // FLBAS high bits (formats 16 and up) beyond the count
    assert!(NsInfo::parse(&ident_ns(10, 0, 0x20, &[(0, 9)])).is_none());
}

#[test]
fn namespace_list_and_temperature() {
    let mut d = vec![0u8; 4096];
    d[0..4].copy_from_slice(&1u32.to_le_bytes());
    d[4..8].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(ns_list(&d), vec![1, 3]);
    assert_eq!(ns_list(&[0xFF; 4096]).len(), 1024);
    let mut s = vec![0u8; 512];
    s[1..3].copy_from_slice(&310u16.to_le_bytes());
    assert_eq!(smart_temperature(&s), 310);
    assert_eq!(smart_temperature(&[0]), 0);
}

#[test]
fn ioctl_numbers_claimed() {
    for c in [NVME_IOCTL_ID, NVME_IOCTL_ADMIN_CMD, NVME_IOCTL_ADMIN64_CMD, NVME_IOCTL_IO_CMD, NVME_IOCTL_SUBMIT_IO, NVME_IOCTL_RESET, NVME_IOCTL_RESCAN] {
        assert!(claims(c));
    }
    assert!(!claims(0x8008_1272)); // BLKGETSIZE64
    assert_eq!(name(&AdminCmd { opcode: op::FORMAT, ..Default::default() }), "FORMAT NVM");
}

#[test]
fn relay_through_zfs_server_nvme_layout() {
    use crate::rawata::*;
    let ep = 0x36u32;
    let mut kwin = vec![0u8; 8192];
    let c = AdminCmd::identify(1, 0).to_bytes();
    kwin[..32].copy_from_slice(&c);
    let mut dw = vec![0u8; 8192];
    let a = [512u64, 0, 0, (ep as u64) << 32 | 1 << 1];
    let (s, n) = serve_sized(&mut kwin, a, Some(ep), Some(&mut dw), 0x2008, NVME_CMD_LEN, NVME_OUT, |e, label, args| {
        assert_eq!((e, label, args[1], args[3]), (ep, 0x2008, 512, 1));
        Ok((0, 512))
    });
    assert_eq!((s, n), (0, 512));
    assert_eq!(&dw[..32], &c[..]);
    // Not this server's driver
    let (s, _) = serve_sized(&mut kwin, a, Some(0x21), Some(&mut dw), 0x2008, NVME_CMD_LEN, NVME_OUT, |_, _, _| unreachable!());
    assert_eq!(s, ENXIO);
    // A command longer than its reply offset is refused
    let (s, _) = serve_sized(&mut kwin, a, Some(ep), Some(&mut dw), 0x2008, 80, NVME_OUT, |_, _, _| unreachable!());
    assert_eq!(s, EINVAL);
}
