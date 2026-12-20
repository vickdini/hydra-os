//! Group 20-W's host tests: the Wi-Fi driver's parsers and formats, and its bring-up
//! against the register model (`model.rs`), checked against the sequences Linux rtw88's
//! sources prescribe (tables, power sequences, firmware download, H2C packets).
use crate::model::{efuse_image, Model, Op};
use crate::*;

// ---------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------

/// A logical efuse map as the T2UB Nano's could be: MAC, RFE type `rfe`, crystal 0x20.
fn logical_map(mac: [u8; 6], rfe: u8) -> Vec<u8> {
    let mut log = vec![0xffu8; 512];
    log[0xb9] = 0x20; // xtal
    log[0xba] = 0x1d; // thermal
    log[0xc1] = 0x20; // RF board option: BT coex
    log[0xc3] = 0x00;
    log[0xca] = rfe;
    log[0xcb] = b'U';
    log[0xcc] = b'S';
    log[0x107..0x10d].copy_from_slice(&mac);
    log
}

const MAC: [u8; 6] = [0x98, 0x48, 0x27, 0x12, 0x34, 0x56];

/// A firmware file with the header fields the driver reads; part sizes chosen so that one
/// reserved-page packet is a multiple of 512 bytes (the extra byte of `send_firmware_pkt`)
/// and one part spans several 4 KiB chunks.
fn synthetic_fw() -> Vec<u8> {
    let (dmem, imem, emem) = (456u32, 0x2345u32, 0x1000u32);
    let mut d = vec![0u8; 64];
    d[0..2].copy_from_slice(&0x8821u16.to_le_bytes());
    d[4..6].copy_from_slice(&24u16.to_le_bytes());
    d[6] = 11;
    d[0x18] = 1 << 4; // emem used
    d[0x20..0x24].copy_from_slice(&0x8020_0000u32.to_le_bytes());
    d[0x24..0x28].copy_from_slice(&dmem.to_le_bytes());
    d[0x30..0x34].copy_from_slice(&imem.to_le_bytes());
    d[0x34..0x38].copy_from_slice(&emem.to_le_bytes());
    d[0x38..0x3c].copy_from_slice(&0x8010_0000u32.to_le_bytes());
    d[0x3c..0x40].copy_from_slice(&0x8003_0000u32.to_le_bytes());
    let body = (dmem + 8 + imem + 8 + emem + 8) as usize;
    d.extend((0..body).map(|i| (i * 7 + 3) as u8));
    d
}

fn real_fw() -> Option<Vec<u8>> {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scratch/fwdl/x/usr/lib/firmware/rtw88/rtw8821c_fw.bin.zst");
    std::fs::read(p).ok()
}

fn chip_with(m: Model) -> chip::Chip<Model> {
    chip::Chip::new(m, 3, mac::UsbSpeed::High)
}

/// Whether `needle` appears in `hay` in order (not necessarily adjacent).
fn subsequence<T: PartialEq + std::fmt::Debug>(hay: &[T], needle: &[T]) -> Result<(), String> {
    let mut i = 0;
    for (k, n) in needle.iter().enumerate() {
        loop {
            if i >= hay.len() {
                return Err(format!("item {} of {} ({:?}) not found in order", k, needle.len(), n));
            }
            i += 1;
            if &hay[i - 1] == n {
                break;
            }
        }
    }
    Ok(())
}

fn qsel(pkt: &[u8]) -> u32 {
    (u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) >> 8) & 0x1f
}

fn bring_up(fwdata: &[u8]) -> chip::Chip<Model> {
    let m = Model::new(efuse_image(&logical_map(MAC, 0)));
    let mut c = chip_with(m);
    let h = fw::header(fwdata).expect("header");
    c.probe(fwdata, &h, [0; 6]).expect("probe");
    c.start(fwdata, &h).expect("start");
    c
}

// ---------------------------------------------------------------------------------------
// sha256, firmware file
// ---------------------------------------------------------------------------------------

#[test]
fn sha256_vectors() {
    let hex = |d: &[u8]| String::from_utf8(sha256::hex(&sha256::digest(d)).to_vec()).unwrap();
    assert_eq!(hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    assert_eq!(hex(&vec![b'a'; 1_000_000]), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    // lengths around the padding edges (55, 56, 64 bytes)
    assert_eq!(hex(&[b'a'; 55]), "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
    assert_eq!(hex(&[b'a'; 56]), "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
    assert_eq!(hex(&[b'a'; 64]), "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
}

#[test]
fn firmware_header_checks_sizes() {
    let d = synthetic_fw();
    let h = fw::header(&d).unwrap();
    assert_eq!(h.signature, 0x8821);
    assert_eq!(h.sizes(), (464, 0x2345 + 8, 0x1008));
    assert!(fw::header(&d[..d.len() - 1]).is_none());
    let mut longer = d.clone();
    longer.push(0);
    assert!(fw::header(&longer).is_none());
    // emem not used: its size does not count
    let mut no_emem = d.clone();
    no_emem[0x18] = 0;
    no_emem.truncate(d.len() - 0x1008);
    assert!(fw::header(&no_emem).is_some());
    assert!(fw::header(&d[..63]).is_none());
    // a huge size field cannot overflow
    let mut huge = d.clone();
    huge[0x24..0x28].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(fw::header(&huge).is_none());
}

#[test]
fn firmware_unpack_plain_and_unknown_hash() {
    let d = synthetic_fw();
    assert_eq!(fw::unpack(&d).unwrap(), d);
    assert!(fw::known(&sha256::digest(&d)).is_none());
    assert!(fw::unpack(&vec![0u8; fw::MAX_SIZE + 1]).is_err());
    // a zstd magic followed by garbage does not decompress
    assert!(fw::unpack(&[0x28, 0xB5, 0x2F, 0xFD, 1, 2, 3, 4, 5]).is_err());
}

/// Review 1 L3: zstd frames that ask for a large window, or a large file, are refused
/// before the decoder runs; small valid frames pass.
#[test]
fn zstd_limits() {
    const M: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
    let frame = |hdr: &[u8], blocks: &[u8]| -> Vec<u8> { [&M[..], hdr, blocks].concat() };
    // one last raw block of 3 bytes: header (3 << 3) | (0 << 1) | 1
    let raw3 = [0x19, 0, 0, b'a', b'b', b'c'];
    // single segment, content size 3 (1 byte): passes and decodes
    let ok = frame(&[0x20, 3], &raw3);
    assert_eq!(fw::zstd_check(&ok), Ok(()));
    assert_eq!(fw::unpack(&ok).unwrap(), b"abc");
    // window descriptor 1 KiB: passes; window 2^(10+13) = 8 MiB: refused
    assert_eq!(fw::zstd_check(&frame(&[0x00, 0x00], &raw3)), Ok(()));
    assert!(fw::zstd_check(&frame(&[0x00, 13 << 3], &raw3)).is_err());
    // a window of 4 MiB exactly passes; 4.5 MiB does not
    assert_eq!(fw::zstd_check(&frame(&[0x00, 12 << 3], &raw3)), Ok(()));
    assert!(fw::zstd_check(&frame(&[0x00, 12 << 3 | 4], &raw3)).is_err());
    // single segment with an 8-byte content size of 1 GiB: refused
    let mut big = vec![0xE0];
    big.extend_from_slice(&(1u64 << 30).to_le_bytes());
    assert!(fw::zstd_check(&frame(&big, &raw3)).is_err());
    // a dictionary, a reserved block type, a block past the end, a second bad frame
    assert!(fw::zstd_check(&frame(&[0x21, 0, 3], &raw3)).is_err());
    assert!(fw::zstd_check(&frame(&[0x20, 3], &[0x1f, 0, 0])).is_err());
    assert!(fw::zstd_check(&frame(&[0x20, 3], &[0x19, 0, 0, b'a'])).is_err());
    assert!(fw::zstd_check(&[ok.clone(), frame(&[0x00, 20 << 3], &raw3)].concat()).is_err());
    // a skippable frame before the real one is fine; a file over the limit is not
    let skip = [&[0x50, 0x2A, 0x4D, 0x18][..], &2u32.to_le_bytes(), &[9, 9]].concat();
    assert_eq!(fw::zstd_check(&[skip, ok.clone()].concat()), Ok(()));
    let mut huge = ok.clone();
    huge.resize(fw::MAX_COMPRESSED + 1, 0);
    assert!(fw::zstd_check(&huge).is_err());
    // fuzz: the walk never panics
    let mut x = 0x1234_5678u32;
    for _ in 0..50_000 {
        let n = (x % 40) as usize + 4;
        let mut d = M.to_vec();
        for _ in 4..n {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            d.push(x as u8);
        }
        let _ = fw::zstd_check(&d);
    }
}

/// The pool's firmware (Ubuntu's linux-firmware-realtek, downloaded to scratch/fwdl for
/// this test; skipped when absent): decompresses, its hash is the known one, its header
/// adds up, and the bring-up runs with it.
#[test]
fn firmware_real_file_if_present() {
    let Some(z) = real_fw() else {
        eprintln!("(scratch/fwdl not present: skipped)");
        return;
    };
    let d = fw::unpack(&z).unwrap();
    assert_eq!(d.len(), 139472);
    assert_eq!(fw::known(&sha256::digest(&d)), Some(fw::KNOWN[0].1));
    let h = fw::header(&d).unwrap();
    assert_eq!((h.version, h.subversion, h.subindex), (24, 11, 0));
    let c = bring_up(&d);
    assert!(c.running);
}

// ---------------------------------------------------------------------------------------
// TX descriptors and H2C packets
// ---------------------------------------------------------------------------------------

#[test]
fn txdesc_checksum_and_fields() {
    let p = txdesc::rsvd_page_packet(&[0xab; 100]);
    assert_eq!(p.len(), 148);
    let w = |i: usize| u32::from_le_bytes([p[4 * i], p[4 * i + 1], p[4 * i + 2], p[4 * i + 3]]);
    assert_eq!(w(0) & 0xffff, 100); // pkt size
    assert_eq!((w(0) >> 16) & 0xff, 48); // offset
    assert_eq!(qsel(&p), 16);
    // the checksum makes the XOR of the first 16 half-words 0
    let mut x = 0u16;
    for i in 0..16 {
        x ^= u16::from_le_bytes([p[2 * i], p[2 * i + 1]]);
    }
    assert_eq!(x, 0);
    let h = txdesc::h2c_packet(&txdesc::general_info(7, 48));
    assert_eq!(qsel(&h), 19);
    assert_eq!(h.len(), 48 + 32);
}

#[test]
fn h2c_packet_headers() {
    let g = txdesc::general_info(3, 48);
    assert_eq!(g[0] & 0x7f, 1); // category
    assert_eq!(g[1], 0xff); // command
    assert_eq!(u16::from_le_bytes([g[2], g[3]]), 0x0d);
    assert_eq!(u16::from_le_bytes([g[4], g[5]]), 12);
    assert_eq!(u16::from_le_bytes([g[6], g[7]]), 3);
    assert_eq!(g[10], 48);
    let p = txdesc::phydm_info(4, 2, txdesc::FW_RF_1T1R, 1, 1, 1);
    assert_eq!(u16::from_le_bytes([p[2], p[3]]), 0x11);
    assert_eq!(u16::from_le_bytes([p[4], p[5]]), 16);
    assert_eq!((p[8], p[9], p[10], p[11]), (2, 4, 1, 0x11));
}

// ---------------------------------------------------------------------------------------
// efuse
// ---------------------------------------------------------------------------------------

#[test]
fn efuse_logical_roundtrip_and_fields() {
    let log = logical_map(MAC, 2);
    let phy = efuse_image(&log);
    let back = efuse::logical(&phy).unwrap();
    assert_eq!(back, log);
    let i = efuse::parse(&back).unwrap();
    assert_eq!(i.mac, MAC);
    assert_eq!(i.rfe_option, 2);
    assert!(i.rfe_btg);
    assert!(i.btcoex);
    assert_eq!(i.crystal_cap, 0x20);
    assert_eq!(i.channel_plan, 0x7f); // 0xff -> default
    assert_eq!(i.country, *b"US");
    assert_eq!(efuse::rfe_supported(2), Some(true));
    assert_eq!(efuse::rfe_supported(0), Some(false));
    assert_eq!(efuse::rfe_supported(3), None);
    assert!(efuse::mac_valid(&MAC));
    assert!(!efuse::mac_valid(&[0; 6]));
    assert!(!efuse::mac_valid(&[1, 2, 3, 4, 5, 6]));
}

#[test]
fn efuse_bad_maps() {
    // empty map: all 0xff
    assert_eq!(efuse::logical(&vec![0xff; 512]).unwrap(), vec![0xff; 512]);
    // blocks up to the protected end, the last one's words past it
    let mut phy = vec![0xffu8; 512];
    let mut p = 0;
    while p + 9 <= 416 {
        phy[p] = 0x10; // block 1, all four words
        p += 9;
    }
    phy[p] = 0x10;
    assert!(efuse::logical(&phy).is_none());
    // short maps never panic
    for n in 0..20 {
        let _ = efuse::logical(&phy[..n]);
    }
    assert!(efuse::parse(&[0u8; 100]).is_none());
}

// ---------------------------------------------------------------------------------------
// PHY tables
// ---------------------------------------------------------------------------------------

#[test]
fn table_conditions() {
    let cond = phy::Cond::new(1, 0, 2);
    assert_eq!(cond.pkg, 15);
    let ifw = |rfe: u32, cut: u32| (1u32 << 31) | (cut << 24) | rfe; // IF (branch 0)
    let elif = |rfe: u32| (1u32 << 31) | (1 << 28) | rfe;
    let els = (1u32 << 31) | (2 << 28);
    let endif = (1u32 << 31) | (3 << 28);
    let chk = 1u32 << 30;
    #[rustfmt::skip]
    let t = [
        0x100, 1,
        ifw(0, 0), 0, chk, 0, 0x200, 2,          // rfe 0: no
        elif(2), 0, chk, 0, 0x300, 3,            // rfe 2: yes
        els, 0, 0x400, 4,                        // else: no
        endif, 0, 0x500, 5,
        ifw(2, 2), 0, chk, 0, 0x600, 6,          // cut 2: no
        els, 0, 0x700, 7,                        // else: yes
        endif, 0,
    ];
    let mut got = Vec::new();
    phy::select(&t, &cond, |a, d| got.push((a, d)));
    assert_eq!(got, vec![(0x100, 1), (0x300, 3), (0x500, 5), (0x700, 7)]);
}

#[test]
fn rtw8821c_tables_select_for_each_rfe() {
    for rfe in [0u8, 2, 4, 6] {
        let cond = phy::Cond::new(1, 0, rfe);
        for (name, t) in [("mac", tables::MAC), ("bb", tables::BB), ("agc", tables::AGC), ("agc2", tables::AGC_BTG_TYPE2), ("rf", tables::RF_A)] {
            let mut n = 0;
            phy::select(t, &cond, |_, _| n += 1);
            assert!(n > 0 && n <= t.len() / 2, "{} rfe {}: {}", name, rfe, n);
        }
    }
    assert_eq!(tables::MAC.len(), 2 * 138);
    assert_eq!(tables::RF_A.len(), 2 * 2712);
}

// ---------------------------------------------------------------------------------------
// the bring-up against the register model
// ---------------------------------------------------------------------------------------

#[test]
fn register_access_follows_usb_reg_sec() {
    let mut hw = hw::Hw::new(Model::new(vec![0xff; 512]));
    hw.w8(0x1c, 0x12).unwrap();
    hw.w32(0x608, 0x1234_5678).unwrap();
    hw.r16(0x1004).unwrap();
    assert_eq!(hw.bus.trace, vec![Op::W(0x1c, 1, 0x12), Op::W(0x4e0, 1, 0x12), Op::W(0x608, 4, 0x1234_5678), Op::R(0x1004, 2, 0), Op::W(0x4e0, 1, 0)]);
    assert!(hw.w8(0x1_0000, 0).is_err());
}

#[test]
fn bringup_probe_reads_efuse_and_features() {
    let d = synthetic_fw();
    let c = bring_up(&d);
    assert_eq!(c.p.cut, 1);
    assert!(!c.p.rf_2t2r);
    assert_eq!(c.p.efuse.mac, MAC);
    assert!(!c.p.mac_fallback);
    assert_eq!(c.p.hw_feature[0], 0x11);
    assert_eq!(c.p.hw_feature[12], 0xdd);
    assert!(c.running);
    // the feature report was taken and cleared
    assert_eq!(c.hw.bus.get8(regs::REG_C2HEVT), 0);
    // probe order (rtw_chip_efuse_info_setup): SYS_CFG1, power on, C2HEVT 0xfd, firmware,
    // efuse, the feature report, power off; then start powers on again
    let t = &c.hw.bus.trace;
    // (w21-w, review 1 L2: the TX queues are paused first, in case an earlier instance was
    // killed while joined)
    assert_eq!(t[0], Op::W(regs::REG_TXPAUSE as u16, 1, 0xff));
    assert_eq!(t[1], Op::R(regs::REG_SYS_CFG1 as u16, 4, 1 << 12));
    let pos = |p: &dyn Fn(&Op) -> bool| t.iter().position(p).unwrap();
    let c2h = pos(&|o| *o == Op::W(regs::REG_C2HEVT as u16, 1, 0xfd));
    let first_bulk = pos(&|o| matches!(o, Op::Bulk(..)));
    let efuse = pos(&|o| matches!(o, Op::W(a, 4, _) if *a == regs::REG_EFUSE_CTRL as u16));
    let report = pos(&|o| matches!(o, Op::R(a, 1, 0x19) if *a == regs::REG_C2HEVT as u16));
    assert!(c2h < first_bulk && first_bulk < efuse && efuse < report);
    // 512 efuse addresses read
    assert_eq!(c.hw.bus.writes().filter(|w| w.0 == regs::REG_EFUSE_CTRL as u16 && w.1 == 4).count(), 512);
}

#[test]
fn bringup_power_sequences_follow_linux_tables() {
    let d = synthetic_fw();
    let c = bring_up(&d);
    // the USB writes of CARDDIS->CARDEMU->ACT (8-bit read-modify-writes) appear in order,
    // at the probe's and at start's power on, with the power off in between
    let steps = |flow: &[&[pwrseq::Step]]| {
        let mut v = Vec::new();
        for seq in flow {
            for &(off, intf, _, cmd) in seq.iter() {
                if intf & pwrseq::INTF_USB != 0 {
                    if let pwrseq::Cmd::Write(..) = cmd {
                        v.push(off);
                    }
                }
            }
        }
        v
    };
    let (on, off) = (steps(pwrseq::CARD_ENABLE), steps(pwrseq::CARD_DISABLE));
    assert!(!on.is_empty() && !off.is_empty());
    let got: Vec<u16> = c.hw.bus.writes().filter(|w| w.1 == 1 && w.0 != 0x4e0).map(|w| w.0).collect();
    let mut want = on.clone();
    want.extend(&off);
    want.extend(&on);
    subsequence(&got, &want).unwrap();
}

#[test]
fn bringup_firmware_download_matches_linux() {
    let d = synthetic_fw();
    let h = fw::header(&d).unwrap();
    let c = bring_up(&d);
    let pages: Vec<&Vec<u8>> = c.hw.bus.bulks().filter(|(_, p)| qsel(p) == 16).map(|(_, p)| p).collect();
    // the packets Linux sends (download_firmware_to_mem, send_firmware_pkt): each part in
    // 4 KiB chunks, a chunk whose packet would be a multiple of 512 bytes with the file's
    // next byte added
    let (dm, im, em) = h.sizes();
    let mut want: Vec<Vec<u8>> = Vec::new();
    let mut at = 64usize;
    for size in [dm, im, em] {
        let end = at + size as usize;
        while at < end {
            let n = (end - at).min(0x1000);
            let mut p = d[at..at + n].to_vec();
            if (n + 48) % 512 == 0 {
                p.push(d[at + n]);
            }
            want.push(p);
            at += n;
        }
    }
    assert_eq!(at, d.len());
    assert_eq!(want.iter().filter(|p| p.len() == 465).count(), 1, "the dmem part goes with one byte more");
    // two downloads (probe, start)
    assert_eq!(pages.len(), 2 * want.len());
    for (i, p) in pages.iter().enumerate() {
        let w = &want[i % want.len()];
        let size = (u32::from_le_bytes([p[0], p[1], p[2], p[3]]) & 0xffff) as usize;
        assert_eq!(size, w.len());
        assert_eq!(&p[48..], &w[..], "packet {}", i);
    }
    // DDMA: from the TX buffer past the descriptor, to the part's address + offset, the
    // length without the extra byte, the first chunk of each part without CHKSUM_CONT
    let per = want.len();
    let dd = &c.hw.bus.ddma[..per];
    let mut k = 0;
    for (size, addr) in [(dm, h.dmem_addr), (im, h.imem_addr), (em, h.emem_addr)] {
        let mut off = 0u32;
        while off < size {
            let n = (size - off).min(0x1000);
            let x = dd[k];
            assert_eq!(x.src, regs::OCPBASE_TXBUF_88XX + 48);
            assert_eq!(x.dst, (addr & !(1 << 31)) + off);
            assert_eq!(x.ctrl & regs::BIT_MASK_DDMACH0_DLEN, n);
            assert_eq!(x.ctrl & regs::BIT_DDMACH0_CHKSUM_CONT != 0, off != 0);
            off += n;
            k += 1;
        }
    }
    assert_eq!(k, per);
    assert_eq!(c.hw.bus.ddma.len(), 2 * per);
}

#[test]
fn bringup_loads_tables_in_linux_order() {
    let d = synthetic_fw();
    let c = bring_up(&d);
    let cond = phy::Cond::new(1, 0, 0);
    let w: Vec<(u16, u8, u32)> = c.hw.bus.writes().filter(|w| w.0 != 0x4e0).collect();
    // MAC table: 8-bit writes
    let mut mac_w = Vec::new();
    phy::select(tables::MAC, &cond, |a, v| mac_w.push((a as u16, 1u8, v & 0xff)));
    subsequence(&w, &mac_w).unwrap();
    // BB then AGC (rfe 0: the first AGC table): 32-bit writes, delays skipped
    let mut bb = Vec::new();
    phy::select(tables::BB, &cond, |a, v| {
        if !(0xf9..=0xfe).contains(&a) {
            bb.push((a as u16, 4u8, v))
        }
    });
    phy::select(tables::AGC, &cond, |a, v| bb.push((a as u16, 4u8, v)));
    subsequence(&w, &bb).unwrap();
    // RF A through SIPI 0xc90
    let mut rf = Vec::new();
    phy::select(tables::RF_A, &cond, |a, v| {
        if a != 0xffe && a != 0xfe {
            rf.push((0xc90u16, 4u8, ((a & 0xff) << 20 | (v & 0xfffff)) & 0x0fff_ffff))
        }
    });
    assert!(rf.len() > 500);
    subsequence(&w, &rf).unwrap();
}

#[test]
fn bringup_sends_the_two_h2c_packets() {
    let d = synthetic_fw();
    let c = bring_up(&d);
    let h2c: Vec<&Vec<u8>> = c.hw.bus.bulks().filter(|(_, p)| qsel(p) == 19).map(|(_, p)| p).collect();
    assert_eq!(h2c.len(), 2);
    let sub = |p: &Vec<u8>| u16::from_le_bytes([p[48 + 2], p[48 + 3]]);
    let seq = |p: &Vec<u8>| u16::from_le_bytes([p[48 + 6], p[48 + 7]]);
    assert_eq!((sub(h2c[0]), seq(h2c[0])), (0x0d, 0));
    assert_eq!(h2c[0][48 + 10], 48); // fw TX boundary: 508 - 460
    assert_eq!((sub(h2c[1]), seq(h2c[1])), (0x11, 1));
    // every bulk transfer went to the high queue's pipe (3 OUT endpoints: pipe 0)
    assert!(c.hw.bus.bulks().all(|(pipe, _)| pipe == 0));
}

/// Every register write that covers `REG_TXPAUSE` (0x522) leaves 0xff in that byte.
fn assert_txpause_always_ff(trace: &[Op]) {
    let tp = regs::REG_TXPAUSE;
    for o in trace {
        if let Op::W(a, l, v) = o {
            let a = *a as u32;
            if a <= tp && tp < a + *l as u32 {
                assert_eq!((v >> (8 * (tp - a))) & 0xff, 0xff, "write {:#x}/{} = {:#x}", a, l, v);
            }
        }
    }
}

/// The radio sends nothing: only reserved pages (firmware) and H2C commands go out, and
/// every TX queue is paused once the MAC is set up and after each channel change.
#[test]
fn bringup_and_scan_never_unpause_tx() {
    let d = synthetic_fw();
    let mut c = bring_up(&d);
    assert!(c.hw.bus.bulks().all(|(_, p)| matches!(qsel(p), 16 | 19)));
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
    // review 1 M1: every write that covers REG_TXPAUSE (probe and start) stores 0xff there,
    // and the queues are paused before the first transfer of each power-on
    assert_txpause_always_ff(&c.hw.bus.trace);
    let first_pause = c.hw.bus.trace.iter().position(|o| matches!(o, Op::W(a, _, _) if *a as u32 == regs::REG_TXPAUSE));
    let first_bulk = c.hw.bus.trace.iter().position(|o| matches!(o, Op::Bulk(..)));
    assert!(first_pause.unwrap() < first_bulk.unwrap());
    let pauses = c.hw.bus.writes().filter(|w| w.0 as u32 == regs::REG_TXPAUSE).count();
    assert!(pauses >= 4, "probe + start power-on, mac init, end of start: {}", pauses);
    let start = c.hw.bus.trace.len();
    c.scan_start().unwrap();
    for ch in scan::WORLD {
        c.set_channel(ch.number).unwrap();
        assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
    }
    c.scan_end().unwrap();
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
    // no bulk transfer and no TXPAUSE write other than 0xff during the scan
    for o in &c.hw.bus.trace[start..] {
        assert!(!matches!(o, Op::Bulk(..)));
        if let Op::W(a, _, v) = o {
            if *a == regs::REG_TXPAUSE as u16 {
                assert_eq!(*v & 0xff, 0xff);
            }
        }
    }
    // the receive filter: scan mode without the BSSID checks, then back
    let rcr: Vec<u32> = c.hw.bus.trace[start..].iter().filter_map(|o| if let Op::W(0x608, 4, v) = o { Some(*v) } else { None }).collect();
    assert_eq!(rcr, vec![mac::RCR_SCAN, mac::RCR_DEFAULT]);
    // channels outside the world domain are refused
    assert!(c.set_channel(15).is_err());
    assert!(c.set_channel(169).is_err());
}

#[test]
fn set_channel_writes_rf18() {
    let d = synthetic_fw();
    let mut c = bring_up(&d);
    for ch in [1u8, 6, 13, 36, 100, 165] {
        c.set_channel(ch).unwrap();
        // the SIPI write of RF 0x18 carries the channel
        let last18 = c.hw.bus.writes().filter(|w| w.0 == 0xc90 && (w.2 >> 20) & 0xff == 0x18).last().unwrap();
        assert_eq!(last18.2 & 0xff, ch as u32, "channel {}", ch);
        assert_eq!(c.channel, ch);
    }
}

#[test]
fn probe_refuses_unsupported_rfe_and_powers_off() {
    let m = Model::new(efuse_image(&logical_map(MAC, 3)));
    let mut c = chip_with(m);
    let d = synthetic_fw();
    let h = fw::header(&d).unwrap();
    let e = c.probe(&d, &h, [0; 6]).unwrap_err();
    assert_eq!(e.what, "unsupported RFE type");
    assert_eq!(c.hw.bus.get8(regs::REG_CR), 0xea, "powered off again");
}

#[test]
fn probe_takes_a_random_mac_when_the_efuse_has_none() {
    let mut log = logical_map(MAC, 0);
    log[0x107..0x10d].fill(0xff);
    let m = Model::new(efuse_image(&log));
    let mut c = chip_with(m);
    let d = synthetic_fw();
    let h = fw::header(&d).unwrap();
    c.probe(&d, &h, [0x11, 2, 3, 4, 5, 6]).unwrap();
    assert!(c.p.mac_fallback);
    assert_eq!(c.p.efuse.mac, [0x12, 2, 3, 4, 5, 6]); // unicast, locally administered
}

#[test]
fn firmware_that_does_not_start_fails_cleanly() {
    let mut m = Model::new(efuse_image(&logical_map(MAC, 0)));
    m.fw_starts = false;
    let mut c = chip_with(m);
    let d = synthetic_fw();
    let h = fw::header(&d).unwrap();
    let e = c.probe(&d, &h, [0; 6]).unwrap_err();
    assert!(e.what.starts_with("firmware not started"), "{}", e);
    // dlfw_fail: download enable off, CPU on; then powered off
    assert_eq!(c.hw.bus.get8(regs::REG_MCUFW_CTRL) & regs::BIT_MCUFWDL_EN as u8, 0);
    assert_eq!(c.hw.bus.get8(regs::REG_CR), 0xea);
}

#[test]
fn transfer_errors_end_the_bringup_at_any_point() {
    let d = synthetic_fw();
    let h = fw::header(&d).unwrap();
    // a full bring-up's length, then failures at points spread over it
    let total = bring_up(&d).hw.bus.trace.len();
    let mut n = 1;
    let mut runs = 0;
    while n < total {
        let mut m = Model::new(efuse_image(&logical_map(MAC, 0)));
        m.fail_after = Some(n);
        let mut c = chip_with(m);
        let r = c.probe(&d, &h, [0; 6]).and_then(|_| c.start(&d, &h));
        assert!(r.is_err(), "failure after {} transfers not reported", n);
        assert!(!c.running);
        n = n * 3 / 2 + 7;
        runs += 1;
    }
    assert!(runs > 10);
}

#[test]
fn bulkout_count_validated() {
    let mut c = chip::Chip::new(Model::new(vec![0xff; 512]), 1, mac::UsbSpeed::High);
    let d = synthetic_fw();
    assert!(c.probe(&d, &fw::header(&d).unwrap(), [0; 6]).is_err());
    assert_eq!(mac::pipe_of(mac::RQPN[2].hi), 0);
    assert_eq!(mac::pipe_of(mac::DMA_NORMAL), 1);
    let f = mac::fifo();
    assert_eq!((f.rsvd_boundary, f.rsvd_fw_txbuf_addr, f.rsvd_h2cq_addr), (460, 508, 500));
}

// ---------------------------------------------------------------------------------------
// RX descriptors and PHY status
// ---------------------------------------------------------------------------------------

fn rx_desc(pkt_len: usize, drv_info: u32, shift: u32, physt: bool, c2h: bool, rate: u32) -> [u8; 24] {
    let w0 = pkt_len as u32 | drv_info << 16 | shift << 24 | (physt as u32) << 26;
    let w2 = (c2h as u32) << 28;
    let mut d = [0u8; 24];
    d[0..4].copy_from_slice(&w0.to_le_bytes());
    d[8..12].copy_from_slice(&w2.to_le_bytes());
    d[12..16].copy_from_slice(&rate.to_le_bytes());
    d
}

fn beacon(ssid: &[u8], ch: u8, extra: &[u8], cap: u16) -> Vec<u8> {
    let mut f = vec![0x80, 0, 0, 0];
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    f.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&[0; 8]);
    f.extend_from_slice(&100u16.to_le_bytes());
    f.extend_from_slice(&cap.to_le_bytes());
    f.push(0);
    f.push(ssid.len() as u8);
    f.extend_from_slice(ssid);
    f.extend_from_slice(&[1, 4, 0x82, 0x84, 0x8b, 0x96]);
    if ch != 0 {
        f.extend_from_slice(&[3, 1, ch]);
    }
    f.extend_from_slice(extra);
    f
}

fn rx_packet(frame: &[u8], power_pwdb: u8) -> Vec<u8> {
    let mut v = rx_desc(frame.len() + 4, 4, 0, true, false, 0x04).to_vec();
    let mut ps = [0u8; 32];
    ps[0] = 1; // page 1
    ps[1] = power_pwdb;
    v.extend_from_slice(&ps);
    v.extend_from_slice(frame);
    v.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // FCS
    while v.len() % 8 != 0 {
        v.push(0);
    }
    v
}

#[test]
fn rx_descriptor_fields() {
    let d = rx_desc(100, 4, 2, true, false, 0x0c);
    let s = rx::query(&d).unwrap();
    assert_eq!((s.pkt_len, s.drv_info_sz, s.shift, s.phy_status, s.rate), (100, 32, 2, true, 0x0c));
    assert!(rx::query(&rx_desc(100, 3, 0, false, false, 0)).is_none()); // drv_info 3
    assert!(rx::query(&rx_desc(100, 0, 0, true, false, 0)).is_none()); // physt without info
    assert!(rx::query(&rx_desc(100, 0, 0, false, false, 0x54)).is_none()); // rate
    assert!(rx::query(&rx_desc(4, 0, 0, false, false, 0)).is_none()); // FCS only
    assert!(rx::query(&rx_desc(4, 0, 0, false, true, 0)).is_some()); // C2H may be short
    assert!(rx::query(&rx_desc(11455, 0, 0, false, false, 0)).is_none());
    assert!(rx::query(&d[..23]).is_none());
}

#[test]
fn rx_phy_status_power() {
    let mut p = [0u8; 32];
    p[0] = 1;
    p[1] = 60; // PWDB 60 -> -50 dBm
    assert_eq!(rx::phy_power(&p, 0), Some(-50));
    // CCK page 0: LNA index 2 (w3 bits 15..13), VGA 4 -> rfe 0 table: -6 - 8
    let mut c = [0u8; 32];
    let w3: u32 = (2 << 13) | (4 << 8);
    c[12..16].copy_from_slice(&w3.to_le_bytes());
    assert_eq!(rx::phy_power(&c, 0), Some(-14));
    // rfe 2: the 16-entry table, index 8 + 2 via bit 23
    let w3: u32 = (1 << 23) | (2 << 13);
    c[12..16].copy_from_slice(&w3.to_le_bytes());
    assert_eq!(rx::phy_power(&c, 2), Some(-28));
    // index 8+ with the 8-entry table: -120
    assert_eq!(rx::phy_power(&c, 0), Some(-120));
    assert_eq!(rx::phy_power(&p[..10], 0), None);
}

#[test]
fn rx_walk_aggregates() {
    let a = rx_packet(&beacon(b"one", 1, &[], 0x0401), 70);
    let b = rx_packet(&beacon(b"two", 6, &[], 0x0411), 40);
    let mut buf = a.clone();
    buf.extend_from_slice(&b);
    let mut got = Vec::new();
    let n = rx::walk(&buf, 0, |s, body| got.push((s.signal, ieee80211::parse(&body[..body.len() - 4]).map(|x| x.ssid().to_vec()))));
    assert_eq!(n, 2);
    assert_eq!(got, vec![(Some(-40), Some(b"one".to_vec())), (Some(-70), Some(b"two".to_vec()))]);
    // a truncated last packet is dropped, the first kept
    let mut cut = buf.clone();
    cut.truncate(a.len() + 40);
    assert_eq!(rx::walk(&cut, 0, |_, _| {}), 1);
    // garbage after a good packet ends the walk
    let mut g = a.clone();
    g.extend_from_slice(&[0xff; 40]);
    assert_eq!(rx::walk(&g, 0, |_, _| {}), 1);
    assert_eq!(rx::walk(&[], 0, |_, _| {}), 0);
}

// ---------------------------------------------------------------------------------------
// 802.11 parsing
// ---------------------------------------------------------------------------------------

fn rsn(akms: &[u8], pairwise: &[u8]) -> Vec<u8> {
    let mut b = vec![1, 0, 0x00, 0x0f, 0xac, 4];
    b.extend_from_slice(&(pairwise.len() as u16).to_le_bytes());
    for p in pairwise {
        b.extend_from_slice(&[0x00, 0x0f, 0xac, *p]);
    }
    b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
    for a in akms {
        b.extend_from_slice(&[0x00, 0x0f, 0xac, *a]);
    }
    b.extend_from_slice(&[0x80, 0x00]);
    let mut e = vec![48, b.len() as u8];
    e.extend_from_slice(&b);
    e
}

const WPA_IE: [u8; 24] = [221, 22, 0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2];
const HT_OP_36: [u8; 24] = [61, 22, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

#[test]
fn beacon_security_kinds() {
    use ieee80211::Security::*;
    let sec = |extra: &[u8], cap: u16| ieee80211::parse(&beacon(b"net", 6, extra, cap)).unwrap().security();
    assert_eq!(sec(&[], 0x0001), Open);
    assert_eq!(sec(&[], 0x0011), Wep);
    assert_eq!(sec(&rsn(&[2], &[4]), 0x0011), Wpa2);
    assert_eq!(sec(&rsn(&[2, 8], &[4]), 0x0011), Wpa2Wpa3);
    assert_eq!(sec(&rsn(&[8], &[4]), 0x0011), Wpa3);
    assert_eq!(sec(&rsn(&[1], &[4]), 0x0011), Wpa2Enterprise);
    assert_eq!(sec(&rsn(&[12], &[9]), 0x0011), Wpa3Enterprise);
    assert_eq!(sec(&rsn(&[18], &[4]), 0x0011), Owe);
    assert_eq!(sec(&WPA_IE, 0x0011), Wpa);
    let b = ieee80211::parse(&beacon(b"net", 6, &WPA_IE, 0x0011)).unwrap();
    assert_eq!(b.wpa.unwrap().akm, 1 << 2);
    assert_eq!(b.wpa.unwrap().pairwise, 1 << 2);
}

#[test]
fn beacon_fields_and_edge_cases() {
    let b = ieee80211::parse(&beacon(b"Home Net", 11, &[], 0x0401)).unwrap();
    assert_eq!(b.ssid(), b"Home Net");
    assert_eq!(b.channel, 11);
    assert_eq!(b.bssid, [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert_eq!(b.beacon_interval, 100);
    assert!(b.beacon);
    // probe response
    let mut pr = beacon(b"x", 1, &[], 1);
    pr[0] = 0x50;
    assert!(!ieee80211::parse(&pr).unwrap().beacon);
    // other frames, IBSS, short frames
    let mut data = beacon(b"x", 1, &[], 1);
    data[0] = 0x08;
    assert!(ieee80211::parse(&data).is_none());
    assert!(ieee80211::parse(&beacon(b"x", 1, &[], 0x0002)).is_none());
    assert!(ieee80211::parse(&beacon(b"x", 1, &[], 1)[..35]).is_none());
    assert!(ieee80211::parse(&[]).is_none());
    // hidden SSIDs
    assert!(ieee80211::parse(&beacon(b"", 1, &[], 1)).unwrap().hidden());
    assert!(ieee80211::parse(&beacon(&[0, 0, 0], 1, &[], 1)).unwrap().hidden());
    // HT operation's channel when there is no DS element (5 GHz)
    assert_eq!(ieee80211::parse(&beacon(b"x", 0, &HT_OP_36, 1)).unwrap().channel, 36);
    // an over-long SSID element is cut to 32 bytes
    let mut f = beacon(b"", 1, &[], 1)[..38].to_vec();
    f[37] = 40;
    f.extend_from_slice(&[b'a'; 40]);
    assert_eq!(ieee80211::parse(&f).unwrap().ssid_len, 32);
    // a truncated element ends the walk; what came before is kept
    let mut t = beacon(b"kept", 3, &[], 1);
    t.extend_from_slice(&[48, 30, 1, 0]);
    let b = ieee80211::parse(&t).unwrap();
    assert_eq!((b.ssid(), b.channel, b.rsn), (&b"kept"[..], 3, None));
}

#[test]
fn rsn_parsing_rules() {
    let oui = [0x00, 0x0f, 0xac];
    assert!(ieee80211::parse_rsn(&[2, 0], oui).is_none()); // version 2
    assert!(ieee80211::parse_rsn(&[1], oui).is_none());
    let d = ieee80211::parse_rsn(&[1, 0], oui).unwrap(); // defaults
    assert_eq!((d.group, d.pairwise, d.akm), (4, 1 << 4, 1 << 1));
    // a count larger than the suites present
    assert!(ieee80211::parse_rsn(&[1, 0, 0, 0x0f, 0xac, 4, 5, 0, 0, 0x0f, 0xac, 4], oui).is_none());
    // a foreign OUI is not a known suite
    let r = ieee80211::parse_rsn(&[1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0x00, 0x11, 0x22, 4, 1, 0, 0, 0x0f, 0xac, 2], oui).unwrap();
    assert_eq!(r.pairwise, 0);
    assert_eq!(r.akm, 1 << 2);
}

#[test]
fn probe_request_frame() {
    let f = ieee80211::probe_request(MAC, b"", false, 5).unwrap();
    assert_eq!(&f[..2], &[0x40, 0]);
    assert_eq!(&f[4..10], &[0xff; 6]);
    assert_eq!(&f[10..16], &MAC);
    assert_eq!(u16::from_le_bytes([f[22], f[23]]), 5 << 4);
    assert_eq!(&f[24..26], &[0, 0]); // wildcard SSID
    assert!(ieee80211::probe_request(MAC, &[b'a'; 33], true, 0).is_none());
}

// ---------------------------------------------------------------------------------------
// scan table and channels
// ---------------------------------------------------------------------------------------

#[test]
fn world_domain_channels() {
    assert_eq!(scan::WORLD.len(), 39);
    for c in scan::WORLD {
        assert_eq!(c.active, (1..=11).contains(&c.number), "channel {}", c.number);
        assert_eq!(c.dfs, (52..=144).contains(&c.number), "channel {}", c.number);
    }
    assert!(scan::allowed(14).is_some());
    assert!(scan::allowed(15).is_none());
    assert!(scan::allowed(169).is_none());
}

#[test]
fn scan_table_merges_and_reports() {
    let mut t = scan::Table::default();
    let b1 = ieee80211::parse(&beacon(b"", 6, &rsn(&[2], &[4]), 0x11)).unwrap();
    t.add(b1, Some(-70), 6);
    let b2 = ieee80211::parse(&beacon(b"Cafe\x01\\", 6, &rsn(&[2], &[4]), 0x11)).unwrap();
    t.add(b2, Some(-60), 7);
    assert_eq!(t.entries.len(), 1);
    assert_eq!(t.entries[0].signal, -60);
    assert_eq!(t.entries[0].bss.ssid(), b"Cafe\x01\\"); // the hidden name learnt
    let mut other = beacon(b"Neighbour", 0, &[], 1);
    other[16] = 0x0a;
    t.add(ieee80211::parse(&other).unwrap(), None, 11);
    let r = t.report();
    let lines: Vec<&str> = r.lines().collect();
    assert!(lines[0].starts_with("BSSID"));
    assert!(lines[1].contains("Cafe\\x01\\x5c"), "{}", lines[1]);
    assert!(lines[1].contains("WPA2-PSK"));
    assert!(lines[2].contains("  11  ") && lines[2].contains("-100") && lines[2].contains("open"), "{}", lines[2]);
    assert_eq!(*lines.last().unwrap(), "2 network(s)");
    let mut s = String::new();
    scan::ssid_text(&mut s, &[0xff, b'a']);
    // review 1 L6: bidi controls are escaped
    let mut b = String::new();
    scan::ssid_text(&mut b, "a\u{202e}b\u{2066}c".as_bytes());
    assert_eq!(b, "a\\x202eb\\x2066c");
    assert_eq!(s, "\\xffa");
}

#[test]
fn scan_table_is_bounded() {
    let mut t = scan::Table::default();
    for i in 0..1000u32 {
        let mut f = beacon(b"x", 1, &[], 1);
        f[16..20].copy_from_slice(&i.to_le_bytes());
        t.add(ieee80211::parse(&f).unwrap(), Some(-50), 1);
    }
    assert_eq!(t.entries.len(), scan::MAX_ENTRIES);
}

// ---------------------------------------------------------------------------------------
// USB function
// ---------------------------------------------------------------------------------------

fn t2ub_config() -> Vec<u8> {
    let mut c = vec![9, 2, 0, 0, 3, 1, 0, 0x80, 250];
    // Bluetooth: e0/01/01 with interrupt and bulk endpoints
    c.extend_from_slice(&[9, 4, 0, 0, 3, 0xe0, 1, 1, 0]);
    c.extend_from_slice(&[7, 5, 0x81, 3, 16, 0, 1]);
    c.extend_from_slice(&[7, 5, 0x02, 2, 0, 2, 0]);
    c.extend_from_slice(&[7, 5, 0x82, 2, 0, 2, 0]);
    c.extend_from_slice(&[9, 4, 1, 0, 2, 0xe0, 1, 1, 0]);
    c.extend_from_slice(&[7, 5, 0x03, 1, 0, 0, 1]);
    c.extend_from_slice(&[7, 5, 0x83, 1, 0, 0, 1]);
    // Wi-Fi: ff/ff/ff, bulk IN 0x84, bulk OUT 0x05 0x06 0x07, interrupt IN 0x88
    c.extend_from_slice(&[9, 4, 2, 0, 5, 0xff, 0xff, 0xff, 0]);
    c.extend_from_slice(&[7, 5, 0x84, 2, 0, 2, 0]);
    c.extend_from_slice(&[7, 5, 0x05, 2, 0, 2, 0]);
    c.extend_from_slice(&[7, 5, 0x06, 2, 0, 2, 0]);
    c.extend_from_slice(&[7, 5, 0x07, 2, 0, 2, 0]);
    c.extend_from_slice(&[7, 5, 0x88, 3, 64, 0, 1]);
    let n = c.len() as u16;
    c[2..4].copy_from_slice(&n.to_le_bytes());
    c
}

#[test]
fn usb_function_of_the_t2ub_nano() {
    let f = usb::find(&t2ub_config()).unwrap();
    assert_eq!((f.config_value, f.iface, f.bulk_in, f.n_out), (1, 2, 0x84, 3));
    assert_eq!(&f.bulk_out[..3], &[5, 6, 7]);
    assert_eq!(f.bulk_in_mps, 512);
    // a truncated descriptor: no function (the Wi-Fi interface's OUT endpoints are cut off)
    let c = t2ub_config();
    assert!(usb::find(&c[..c.len() - 23]).is_none());
    // the total length field beyond the data is clipped
    let mut big = c.clone();
    big[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
    assert!(usb::find(&big).is_some());
    // a zero-length descriptor ends the walk
    let mut z = c.clone();
    z[9] = 0;
    assert!(usb::find(&z).is_none());
    assert!(usb::find(&[]).is_none());
}

// ---------------------------------------------------------------------------------------
// fuzzing: hostile input never panics
// ---------------------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn mutate(&mut self, base: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        for _ in 0..1 + self.below(8) {
            match self.below(5) {
                0 if !v.is_empty() => {
                    let i = self.below(v.len());
                    v[i] = self.next() as u8;
                }
                1 if !v.is_empty() => {
                    let n = self.below(v.len());
                    v.truncate(n);
                }
                2 => {
                    let i = self.below(v.len() + 1);
                    v.insert(i, self.next() as u8);
                }
                3 if !v.is_empty() => {
                    let i = self.below(v.len());
                    v[i] = [0, 0xff, 0x7f, 0x80, 1][self.below(5)];
                }
                _ => {
                    let n = self.below(64);
                    for _ in 0..n {
                        v.push(self.next() as u8);
                    }
                }
            }
        }
        v
    }
}

#[test]
fn fuzz_beacon_parser() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let seeds = [beacon(b"seed", 6, &rsn(&[2, 8], &[4]), 0x11), beacon(b"", 0, &WPA_IE, 1), beacon(b"x", 0, &HT_OP_36, 1)];
    for i in 0..200_000 {
        let f = rng.mutate(&seeds[i % seeds.len()]);
        if let Some(b) = ieee80211::parse(&f) {
            assert!(b.ssid_len as usize <= 32);
            let _ = b.security().name();
            let mut s = String::new();
            scan::ssid_text(&mut s, b.ssid());
        }
        let _ = ieee80211::parse_rsn(&f, [0x00, 0x0f, 0xac]);
    }
}

#[test]
fn fuzz_rx_walk() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut seed = rx_packet(&beacon(b"one", 1, &rsn(&[2], &[4]), 0x11), 70);
    seed.extend(rx_packet(&beacon(b"two", 36, &[], 1), 50));
    let mut c2h = rx_desc(16, 0, 0, false, true, 0).to_vec();
    c2h.extend_from_slice(&[0; 16]);
    seed.extend(c2h);
    for _ in 0..100_000 {
        let b = rng.mutate(&seed);
        let mut t = scan::Table::default();
        rx::walk(&b, (rng.next() % 8) as u8, |s, body| {
            assert!(body.len() <= rx::MAX_MPDU);
            if !s.is_c2h && body.len() >= 4 {
                if let Some(x) = ieee80211::parse(&body[..body.len() - 4]) {
                    t.add(x, s.signal, 1);
                }
            }
        });
        let _ = t.report();
    }
}

#[test]
fn fuzz_efuse_fw_usb() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let e = efuse_image(&logical_map(MAC, 2));
    let fwd = synthetic_fw();
    let cfg = t2ub_config();
    for _ in 0..30_000 {
        let x = rng.mutate(&e);
        if let Some(l) = efuse::logical(&x) {
            assert_eq!(l.len(), 512);
            let _ = efuse::parse(&l);
        }
        let mut hdr = fwd[..64].to_vec();
        let k = rng.below(64);
        hdr[k] = rng.next() as u8;
        let _ = fw::header(&rng.mutate(&hdr));
        let _ = usb::find(&rng.mutate(&cfg));
    }
}

/// Review 2: the control timeout is decoded from the low half of the stamped `args[3]` (the
/// kernel puts the caller's endpoint in the high half).
#[test]
fn usbdev_control_timeout_decoding() {
    use crate::protocol::{usbdev_control_timeout_ms as t, ENDPOINT_WIFI, USBDEV_CALLER_SHIFT};
    let stamp = |ms: u64| (ms & 0xFFFF_FFFF) | (ENDPOINT_WIFI as u64) << USBDEV_CALLER_SHIFT;
    assert_eq!(t(stamp(250)), 250);
    assert_eq!(t(stamp(0)), 2000);
    assert_eq!(t(stamp(1)), 1);
    assert_eq!(t(stamp(2000)), 2000);
    assert_eq!(t(stamp(2001)), 2000);
    assert_eq!(t(stamp(0xFFFF_FFFF)), 2000);
    assert_eq!(t(u64::MAX), 2000);
    assert_eq!(t(0xFFFF_FFFF_0000_00FA), 250);
}

/// Review 2: with `late_pause` (boot word `rtwlatepause`) the firmware goes down before the
/// first pause, and the queues are paused before any H2C command; TXPAUSE still never
/// holds anything but 0xff.
#[test]
fn late_pause_knob() {
    let d = synthetic_fw();
    let h = fw::header(&d).unwrap();
    let mut c = chip_with(Model::new(efuse_image(&logical_map(MAC, 0))));
    c.late_pause = true;
    c.probe(&d, &h, [0; 6]).unwrap();
    c.start(&d, &h).unwrap();
    assert!(c.running);
    assert_txpause_always_ff(&c.hw.bus.trace);
    let tr = &c.hw.bus.trace;
    let first_pause = tr.iter().position(|o| matches!(o, Op::W(a, _, _) if *a as u32 == regs::REG_TXPAUSE)).unwrap();
    let first_bulk = tr.iter().position(|o| matches!(o, Op::Bulk(..))).unwrap();
    assert!(first_bulk < first_pause);
    let first_h2c = tr.iter().position(|o| matches!(o, Op::Bulk(_, p) if qsel(p) == 19)).unwrap();
    let last_pause_before_h2c = tr[..first_h2c].iter().rposition(|o| matches!(o, Op::W(a, _, _) if *a as u32 == regs::REG_TXPAUSE));
    assert!(last_pause_before_h2c.is_some());
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
}
