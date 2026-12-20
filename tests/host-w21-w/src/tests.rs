//! Group 21-W's host tests: the station layer of the Wi-Fi driver (step W2) on its own and
//! against the register model (`host-w20-w/src/model.rs`) with a scripted access point:
//! every frame the driver sends is taken from the model's bulk OUT trace, every frame of
//! the access point goes in through `Link::on_frame` as the receive path hands it on.
use crate::model::{efuse_image, Model, Op};
use crate::*;

// ---------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------

const ME: [u8; 6] = [0x98, 0x48, 0x27, 0x12, 0x34, 0x56];
const AP: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const HOST: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const SSID: &[u8] = b"hydra-ap";

fn logical_map(mac: [u8; 6], rfe: u8) -> Vec<u8> {
    let mut log = vec![0xffu8; 512];
    log[0xb9] = 0x20;
    log[0xba] = 0x1d;
    log[0xc1] = 0x20;
    log[0xc3] = 0x00;
    log[0xca] = rfe;
    log[0xcb] = b'U';
    log[0xcc] = b'S';
    log[0x107..0x10d].copy_from_slice(&mac);
    log
}

/// The firmware file of group 20-W's tests (header fields the driver reads).
fn synthetic_fw() -> Vec<u8> {
    let (dmem, imem, emem) = (456u32, 0x2345u32, 0x1000u32);
    let mut d = vec![0u8; 64];
    d[0..2].copy_from_slice(&0x8821u16.to_le_bytes());
    d[4..6].copy_from_slice(&24u16.to_le_bytes());
    d[6] = 11;
    d[0x18] = 1 << 4;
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

fn bring_up() -> chip::Chip<Model> {
    let d = synthetic_fw();
    let m = Model::new(efuse_image(&logical_map(ME, 0)));
    let mut c = chip::Chip::new(m, 3, mac::UsbSpeed::High);
    let h = fw::header(&d).expect("header");
    c.probe(&d, &h, [0; 6]).expect("probe");
    c.start(&d, &h).expect("start");
    c
}

fn qsel(pkt: &[u8]) -> u32 {
    (u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) >> 8) & 0x1f
}

fn dw(pkt: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([pkt[4 * i], pkt[4 * i + 1], pkt[4 * i + 2], pkt[4 * i + 3]])
}

/// The 802.11 frame after a packet's descriptor (and its padding).
fn frame_of(pkt: &[u8]) -> &[u8] {
    let off = ((dw(pkt, 0) >> 16) & 0xff) as usize;
    let size = (dw(pkt, 0) & 0xffff) as usize;
    &pkt[off..off + size]
}

/// Frames (not H2C or firmware pages) sent since trace position `from`: pipe, qsel, packet.
fn sent(c: &chip::Chip<Model>, from: usize) -> Vec<(usize, u32, Vec<u8>)> {
    c.hw.bus.trace[from..]
        .iter()
        .filter_map(|o| if let Op::Bulk(p, d) = o { Some((*p, qsel(d), d.clone())) } else { None })
        .filter(|(_, q, _)| *q < 16 || *q == txdesc::QSEL_MGMT)
        .collect()
}

fn mgmt_sent(c: &chip::Chip<Model>, from: usize) -> Vec<Vec<u8>> {
    sent(c, from).into_iter().filter(|x| x.1 == txdesc::QSEL_MGMT).map(|x| frame_of(&x.2).to_vec()).collect()
}

fn txpause_writes(c: &chip::Chip<Model>, from: usize) -> Vec<u8> {
    let tp = regs::REG_TXPAUSE;
    c.hw.bus.trace[from..]
        .iter()
        .filter_map(|o| match o {
            Op::W(a, l, v) if (*a as u32) <= tp && tp < *a as u32 + *l as u32 => Some(((v >> (8 * (tp - *a as u32))) & 0xff) as u8),
            _ => None,
        })
        .collect()
}

fn ie(id: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![id, body.len() as u8];
    v.extend_from_slice(body);
    v
}

/// A WMM Parameter element: BE, BK, VI, VO with the usual parameters.
fn wmm_param_ie() -> Vec<u8> {
    let mut b = vec![0x00, 0x50, 0xf2, 2, 1, 1, 0x01, 0];
    // ACI/AIFSN, ECWmin/ECWmax, TXOP
    b.extend_from_slice(&[0x03, 0xa4, 0, 0]); // BE: AIFSN 3, 4/10
    b.extend_from_slice(&[0x27, 0xa4, 0, 0]); // BK: AIFSN 7
    b.extend_from_slice(&[0x42, 0x43, 94, 0]); // VI: AIFSN 2, 3/4, TXOP 94
    b.extend_from_slice(&[0x62, 0x32, 47, 0]); // VO: AIFSN 2, 2/3, TXOP 47
    ie(221, &b)
}

fn ht_cap_ie() -> Vec<u8> {
    let mut b = [0u8; 26];
    b[0..2].copy_from_slice(&(0x002cu16 | 1 << 5).to_le_bytes()); // SGI20
    b[2] = 0x17;
    b[3] = 0xff;
    ie(45, &b)
}

fn beacon_frame(ch: u8, ht: bool, wmm: bool, privacy: bool) -> Vec<u8> {
    let mut f = vec![0x80, 0, 0, 0];
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&[0x10, 0]);
    f.extend_from_slice(&[0; 8]);
    f.extend_from_slice(&100u16.to_le_bytes());
    let cap: u16 = 1 | 1 << 10 | if privacy { 1 << 4 } else { 0 };
    f.extend_from_slice(&cap.to_le_bytes());
    f.extend(ie(0, SSID));
    if ch <= 14 {
        f.extend(ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]));
        f.extend(ie(50, &[0x30, 0x48, 0x60, 0x6c]));
    } else {
        f.extend(ie(1, &[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]));
    }
    f.extend(ie(3, &[ch]));
    f.extend(ie(5, &[0, 1, 0, 0]));
    if ht {
        f.extend(ht_cap_ie());
        let mut op = [0u8; 22];
        op[0] = ch;
        f.extend(ie(61, &op));
    }
    if wmm {
        f.extend(wmm_param_ie());
    }
    f
}

fn entry(ch: u8, tuned: u8, ht: bool, wmm: bool, signal: i8) -> scan::Entry {
    let bss = ieee80211::parse(&beacon_frame(ch, ht, wmm, false)).expect("beacon parses");
    scan::Entry { bss, signal, tuned, frames: 1 }
}

fn mgmt(fc: u8, body: &[u8]) -> Vec<u8> {
    let mut f = vec![fc, 0, 0, 0];
    f.extend_from_slice(&ME);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&[0x20, 0]);
    f.extend_from_slice(body);
    f
}

fn auth_resp(status: u16) -> Vec<u8> {
    let mut b = vec![0, 0, 2, 0];
    b.extend_from_slice(&status.to_le_bytes());
    mgmt(0xb0, &b)
}

fn assoc_resp(status: u16, aid: u16, ht: bool, wmm: bool) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(1u16 | 1 << 10).to_le_bytes());
    b.extend_from_slice(&status.to_le_bytes());
    b.extend_from_slice(&(aid | 0xc000).to_le_bytes());
    b.extend(ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]));
    b.extend(ie(50, &[0x30, 0x48, 0x60, 0x6c]));
    if ht {
        b.extend(ht_cap_ie());
    }
    if wmm {
        b.extend(wmm_param_ie());
    }
    mgmt(0x10, &b)
}

fn ap_beacon() -> Vec<u8> {
    beacon_frame(6, true, true, false)
}

/// A data frame from the access point (FromDS) for `ME`, from `HOST`.
fn data_from_ap(qos: bool, tid: u8, seq: u16, payload: &[u8], retry: bool) -> Vec<u8> {
    let mut f = vec![if qos { 0x88 } else { 0x08 }, 0x02 | if retry { 0x08 } else { 0 }, 0, 0];
    f.extend_from_slice(&ME);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&HOST);
    f.extend_from_slice(&(seq << 4).to_le_bytes());
    if qos {
        f.extend_from_slice(&[tid, 0]);
    }
    f.extend_from_slice(&data::SNAP);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(payload);
    f
}

fn addba_req(token: u8, tid: u8, size: u16, ssn: u16) -> Vec<u8> {
    let param: u16 = 1 << 1 | (tid as u16) << 2 | size << 6;
    let mut b = vec![3, 0, token];
    b.extend_from_slice(&param.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&(ssn << 4).to_le_bytes());
    mgmt(0xd0, &b)
}

fn eth(dst: [u8; 6], src: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&dst);
    e.extend_from_slice(&src);
    e.extend_from_slice(&[0x08, 0x00]);
    e.extend_from_slice(payload);
    e
}

/// A chip and a link associated to the scripted access point on channel 6 (HT, WMM).
fn associated() -> (chip::Chip<Model>, link::Link) {
    let mut c = bring_up();
    let mut l = link::Link::new(ME, join::bulk_mps(mac::UsbSpeed::High));
    l.connect(&mut c, &entry(6, 6, true, true, -40), 1000).expect("connect");
    l.on_frame(&mut c, &auth_resp(0), Some(-40), 1010);
    l.on_frame(&mut c, &assoc_resp(0, 5, true, true), Some(-40), 1020);
    assert!(l.connected(), "{:?}", l.log);
    (c, l)
}

/// Mailbox commands written since `from` (msg, ext) in order.
fn mailboxes(c: &chip::Chip<Model>, from: usize) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut ext = None;
    for o in &c.hw.bus.trace[from..] {
        if let Op::W(a, 4, v) = o {
            let a = *a as u32;
            if (regs::REG_HMEBOX0_EX..regs::REG_HMEBOX0_EX + 16).contains(&a) {
                ext = Some(*v);
            } else if (regs::REG_HMEBOX0..regs::REG_HMEBOX0 + 16).contains(&a) {
                out.push((*v, ext.take().expect("ext word first")));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------
// TX power (world domain)
// ---------------------------------------------------------------------------------------

#[test]
fn ww_limit_is_the_lowest_of_all_domains() {
    let chans: Vec<(bool, u8)> = (1..=14).map(|c| (false, c)).chain([36u8, 40, 44, 48, 52, 100, 149, 153, 157, 161, 165].iter().map(|&c| (true, c))).collect();
    for (band5, ch) in chans {
        for rs in [txpower::RS_CCK, txpower::RS_OFDM, txpower::RS_HT_1S, txpower::RS_VHT_1S] {
            if band5 && rs == txpower::RS_CCK {
                continue;
            }
            let mut min: Option<i8> = None;
            for &(regd, band, bw, r, c, l) in tables::TXPWR_LMT {
                if band as usize == band5 as usize && bw == 0 && r as usize == rs && c == ch && regd <= 11 {
                    min = Some(min.map_or(l, |m: i8| m.min(l)));
                }
            }
            let got = txpower::ww_limit_raw(band5, rs, ch);
            if min.is_some() {
                assert_eq!(got, min, "band5 {} rs {} ch {}", band5, rs, ch);
            } else if !(band5 && (rs == txpower::RS_HT_1S || rs == txpower::RS_VHT_1S)) {
                assert_eq!(got, None, "band5 {} rs {} ch {}", band5, rs, ch);
            }
        }
    }
    // the table has limits for the channels Hydra may transmit on
    for ch in 1..=11u8 {
        for rs in [txpower::RS_CCK, txpower::RS_OFDM, txpower::RS_HT_1S] {
            assert!(txpower::ww_limit_raw(false, rs, ch).is_some(), "ch {} rs {}", ch, rs);
        }
    }
    for ch in [36u8, 40, 44, 48, 149, 153, 157, 161, 165] {
        for rs in [txpower::RS_OFDM, txpower::RS_HT_1S, txpower::RS_VHT_1S] {
            assert!(txpower::ww_limit_raw(true, rs, ch).is_some(), "ch {} rs {}", ch, rs);
        }
    }
}

#[test]
fn tx_power_index_is_base_plus_the_smaller_of_by_rate_and_limit() {
    let br = txpower::ByRate::load();
    let mut log = vec![0xffu8; 512];
    // path A: CCK 0x2a, BW40 0x28, diffs OFDM +2 HT20 -1; 5 GHz 0x26, diffs 0/+1
    for i in 0..6 {
        log[0x10 + i] = 0x2a;
    }
    for i in 0..5 {
        log[0x16 + i] = 0x28;
    }
    log[0x1b] = 0xf2;
    for i in 0..14 {
        log[0x10 + 18 + i] = 0x26;
    }
    log[0x10 + 32] = 0x10;
    let e = txpower::parse(&log, 0).unwrap();
    assert_eq!(e.g2.ht_1s_ofdm, 2);
    assert_eq!(e.g2.ht_1s_bw20, -1);
    for ch in [1u8, 6, 11, 36, 149, 165] {
        for rate in txpower::CCK.iter().chain(&txpower::OFDM).chain(&txpower::HT_1S).chain(&txpower::VHT_1S) {
            if ch > 14 && *rate <= txpower::RATE_11M {
                continue;
            }
            let p = txpower::index(&e, &br, ch, *rate);
            let want = (p.base + p.by_rate.min(p.limit) as i32).clamp(0, txpower::MAX_INDEX as i32);
            assert_eq!(p.index as i32, want, "ch {} rate {:#x}: {:?}", ch, rate, p);
            assert!(p.index <= txpower::MAX_INDEX);
            // never above the world limit (relative to the section's by-rate base)
            assert!(p.index as i32 <= (p.base + p.limit as i32).max(0), "ch {} rate {:#x}", ch, rate);
        }
    }
    assert_eq!(txpower::base(&e, 6, txpower::RATE_1M), 0x2a);
    assert_eq!(txpower::base(&e, 6, txpower::RATE_6M), 0x28 + 2);
    assert_eq!(txpower::base(&e, 6, txpower::RATE_MCS7), 0x28 - 1);
    assert_eq!(txpower::base(&e, 36, txpower::RATE_6M), 0x26);
    assert_eq!(txpower::base(&e, 36, txpower::RATE_MCS0), 0x27);
}

#[test]
fn efuse_power_table_rfe_quirk_and_defaults() {
    let mut log = vec![0xffu8; 512];
    for i in 0..6 {
        log[0x10 + i] = 0x10; // path A CCK
        log[0x10 + 42 + i] = 0x20; // path B CCK
    }
    for i in 0..14 {
        log[0x10 + 18 + i] = 0x30; // path A 5 GHz
        log[0x10 + 42 + 18 + i] = 0x31;
    }
    let a = txpower::parse(&log, 0).unwrap();
    let b = txpower::parse(&log, 2).unwrap();
    let d = txpower::parse(&log, 4).unwrap();
    assert_eq!(a.g2.cck_base, [0x10; 6]);
    assert_eq!(b.g2.cck_base, [0x20; 6]);
    assert_eq!(d.g2.cck_base, [0x20; 6]);
    // 5 GHz always from path A
    assert_eq!(b.g5.bw40_base, [0x30; 14]);
    // an unprogrammed base (0xff) is taken as the default
    assert_eq!(txpower::base(&a, 6, txpower::RATE_6M), txpower::DEFAULT_BASE as i32 - 1);
    assert!(txpower::parse(&log[..40], 0).is_none());
}

#[test]
fn agc_registers_and_power_cap() {
    let br = txpower::ByRate::load();
    let e = txpower::parse(&vec![0xffu8; 512], 0).unwrap();
    let w = txpower::agc_writes(&e, &br, 6);
    let regs: Vec<u32> = w.iter().map(|x| x.0).collect();
    assert_eq!(regs, vec![0x1d00, 0x1d04, 0x1d08, 0x1d0c, 0x1d10, 0x1d2c, 0x1d30, 0x1d34]);
    assert!(w[0].1 != 0);
    let w5 = txpower::agc_writes(&e, &br, 36);
    assert_eq!(w5[0], (0x1d00, 0), "no CCK at 5 GHz");
    // the chip writes them, capped by the knob
    let mut c = bring_up();
    c.power_cap = 0x18;
    let from = c.hw.bus.trace.len();
    c.set_tx_power(6).unwrap();
    let writes: Vec<(u16, u32)> = c.hw.bus.trace[from..].iter().filter_map(|o| if let Op::W(a, 4, v) = o { Some((*a, *v)) } else { None }).collect();
    assert_eq!(writes.len(), 8);
    for (_, v) in &writes {
        for b in v.to_le_bytes() {
            assert!(b <= 0x18);
        }
    }
    assert_eq!(c.agc.len(), 8);
}

// ---------------------------------------------------------------------------------------
// descriptors, rates, mailbox
// ---------------------------------------------------------------------------------------

#[test]
fn mgmt_descriptor_follows_rtw88() {
    let f = vec![0xb0u8; 30];
    let p = txdesc::packet(txdesc::mgmt_pkt(f.len(), false, false), &f, 512);
    assert_eq!(p.len(), 48 + 30);
    assert_eq!(dw(&p, 0) & 0xffff, 30);
    assert_eq!((dw(&p, 0) >> 16) & 0xff, 48);
    assert_eq!(dw(&p, 0) >> 26 & 1, 1, "LS");
    assert_eq!(dw(&p, 0) >> 31, 1, "dis_qselseq");
    assert_eq!(qsel(&p), txdesc::QSEL_MGMT);
    assert_eq!((dw(&p, 1) >> 16) & 0x1f, txdesc::RATEID_B_20M as u32);
    assert_eq!((dw(&p, 3) >> 8) & 1, 1, "use_rate");
    assert_eq!((dw(&p, 3) >> 10) & 1, 1, "no fallback");
    assert_eq!(dw(&p, 4) & 0x7f, 0, "1M");
    assert_eq!((dw(&p, 8) >> 15) & 1, 1, "hardware sequence");
    let p5 = txdesc::packet(txdesc::mgmt_pkt(f.len(), true, false), &f, 512);
    assert_eq!(dw(&p5, 4) & 0x7f, 4, "6M");
    assert_eq!((dw(&p5, 1) >> 16) & 0x1f, txdesc::RATEID_G as u32);
    // checksum: the XOR of the first 32 bytes' 16-bit words is 0 with it
    let mut x = 0u16;
    for i in 0..16 {
        x ^= u16::from_le_bytes([p[2 * i], p[2 * i + 1]]);
    }
    assert_eq!(x, 0);
}

#[test]
fn transfers_of_a_packet_size_multiple_get_padding() {
    for mps in [64usize, 512, 1024] {
        for len in 1..2100usize {
            let f = vec![0x55u8; len];
            let p = txdesc::packet(txdesc::data_pkt(len, 0, 3, 0x13, 7), &f, mps);
            assert_ne!(p.len() % mps, 0, "len {} mps {}", len, mps);
            assert_eq!(frame_of(&p), &f[..]);
            let off = (dw(&p, 0) >> 16) & 0xff;
            let pkt_offset = (dw(&p, 1) >> 24) & 0x1f;
            assert_eq!(off, 48 + 8 * pkt_offset);
            assert_eq!(pkt_offset == 1, (48 + len) % mps == 0);
        }
    }
    let p = txdesc::packet(txdesc::data_pkt(100, 5, 3, 0x13, 0x123), &[0; 100], 512);
    assert_eq!(qsel(&p), 5);
    assert_eq!((dw(&p, 9) >> 12) & 0xfff, 0x123);
    assert_eq!(dw(&p, 4) & 0x7f, 0x13);
    assert_eq!((dw(&p, 3) >> 8) & 1, 0, "the firmware's rate adaptation");
}

#[test]
fn rate_ids_and_masks_follow_update_sta_info() {
    let b = join::rates_for(false, &[0x82, 0x84, 0x8b, 0x96], None, false);
    assert_eq!((b.ra.rate_id, b.top, b.mask), (txdesc::RATEID_B_20M, txpower::RATE_11M, 0xf));
    let bg = join::rates_for(false, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c], None, false);
    assert_eq!((bg.ra.rate_id, bg.top), (txdesc::RATEID_BG, txpower::RATE_54M));
    assert_eq!(bg.mask, 0xff5, "OFDM + CCK 1M and 5.5M (RA_MASK_CCK_IN_BG)");
    let n = join::rates_for(false, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24], Some(0xff), true);
    assert_eq!((n.ra.rate_id, n.top), (txdesc::RATEID_BGN_20M_1SS, txpower::RATE_MCS7));
    assert_eq!(n.mask, 0xff015);
    assert!(n.ra.sgi);
    let a = join::rates_for(true, &[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c], None, false);
    assert_eq!((a.ra.rate_id, a.top, a.mask), (txdesc::RATEID_G, txpower::RATE_54M, 0xff0));
    let an = join::rates_for(true, &[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c], Some(0xff), false);
    assert_eq!((an.ra.rate_id, an.mask), (txdesc::RATEID_GN_N1SS, 0xff030));
    // the RA info H2C carries them
    let (w0, w1) = txdesc::ra_info(&n.ra);
    assert_eq!(w0 & 0xff, 0x40);
    assert_eq!((w0 >> 16) & 0x1f, txdesc::RATEID_BGN_20M_1SS as u32);
    assert_eq!((w0 >> 23) & 1, 1);
    let _ = w1;
}

#[test]
fn queues_go_to_their_pipes() {
    for n in 2..=4usize {
        for q in 0..8u32 {
            assert!(join::pipe_of_qsel(n, q) < n);
        }
        assert!(join::pipe_of_qsel(n, txdesc::QSEL_MGMT) < n);
    }
    // 3 bulk OUT pipes: high, normal, low (rtw8821c's RQPN for 3 endpoints)
    let q = mac::RQPN[3];
    assert_eq!(join::pipe_of_qsel(3, 0), mac::pipe_of(q.be));
    assert_eq!(join::pipe_of_qsel(3, 6), mac::pipe_of(q.vo));
    assert_eq!(join::pipe_of_qsel(3, txdesc::QSEL_MGMT), mac::pipe_of(q.mg));
}

#[test]
fn mailbox_rotates_and_waits_for_the_firmware() {
    let mut c = bring_up();
    let from = c.hw.bus.trace.len();
    for i in 0..5u32 {
        c.mailbox((0x100 + i, 0x200 + i)).unwrap();
    }
    let boxes: Vec<(u16, u32)> = c.hw.bus.trace[from..].iter().filter_map(|o| if let Op::W(a, 4, v) = o { Some((*a, *v)) } else { None }).collect();
    assert_eq!(
        boxes,
        vec![(0x1f0, 0x200), (0x1d0, 0x100), (0x1f4, 0x201), (0x1d4, 0x101), (0x1f8, 0x202), (0x1d8, 0x102), (0x1fc, 0x203), (0x1dc, 0x103), (0x1f0, 0x204), (0x1d0, 0x104)]
    );
    // box 1 is next; the firmware has not taken its last command
    c.hw.bus.set8(regs::REG_HMETFR, 0x02);
    assert!(c.mailbox((1, 2)).is_err());
}

// ---------------------------------------------------------------------------------------
// the station (pure)
// ---------------------------------------------------------------------------------------

#[test]
fn station_authenticates_and_associates() {
    let mut s = sta::Sta::new(ME);
    let bss = entry(6, 6, true, true, -50).bss;
    let ev = s.join(bss.clone(), 0);
    let sta::Event::Send(auth) = &ev[0] else { panic!() };
    assert_eq!(auth[0], 0xb0);
    assert_eq!(&auth[4..10], &AP);
    assert_eq!(&auth[10..16], &ME);
    assert_eq!(&auth[24..30], &[0, 0, 1, 0, 0, 0]);
    // a response for someone else or of another transaction is ignored
    let mut other = auth_resp(0);
    other[4] ^= 1;
    assert!(s.on_mgmt(&other, None, 5).is_empty());
    let ev = s.on_mgmt(&auth_resp(0), None, 10);
    let sta::Event::Send(req) = &ev[0] else { panic!("{:?}", ev) };
    assert_eq!(req[0], 0x00);
    assert_eq!(s.state, sta::State::Assoc);
    // capability ESS + short preamble + short slot, listen 5, SSID, rates, HT cap, WMM info
    assert_eq!(u16::from_le_bytes([req[24], req[25]]), 1 | 1 << 5 | 1 << 10);
    assert_eq!(&req[28..30], &[0, SSID.len() as u8]);
    let mut ids = Vec::new();
    ieee80211::elements(&req[28..], |id, _| ids.push(id));
    assert_eq!(ids, vec![0, 1, 50, 45, 221]);
    let ev = s.on_mgmt(&assoc_resp(0, 5, true, true), None, 20);
    let sta::Event::Associated(a) = &ev[0] else { panic!("{:?}", ev) };
    assert_eq!(a.aid, 5);
    assert!(a.qos);
    assert_eq!(a.ht_mcs, 0xff);
    let w = a.wmm.unwrap();
    assert_eq!(w[0], (3, 4, 10, 0));
    assert_eq!(w[2], (2, 3, 4, 94));
    assert_eq!(s.state, sta::State::Connected);
}

#[test]
fn station_retries_then_gives_up() {
    let mut s = sta::Sta::new(ME);
    s.join(entry(6, 6, false, false, -50).bss, 0);
    let mut sent = 1;
    let mut t = 0;
    loop {
        t += sta::AUTH_TIMEOUT_MS;
        let ev = s.tick(t);
        match ev.first() {
            Some(sta::Event::Send(_)) => sent += 1,
            Some(sta::Event::Down(why, _)) => {
                assert!(why.contains("authentication"));
                break;
            }
            other => panic!("{:?}", other),
        }
    }
    assert_eq!(sent, sta::TRIES);
    assert_eq!(s.state, sta::State::Idle);
    // refused association: down with the code
    let mut s = sta::Sta::new(ME);
    s.join(entry(6, 6, false, false, -50).bss, 0);
    s.on_mgmt(&auth_resp(0), None, 1);
    let ev = s.on_mgmt(&assoc_resp(17, 0, false, false), None, 2);
    assert_eq!(ev, vec![sta::Event::Down("association refused", 17)]);
    // refused authentication
    let mut s = sta::Sta::new(ME);
    s.join(entry(6, 6, false, false, -50).bss, 0);
    assert_eq!(s.on_mgmt(&auth_resp(13), None, 1), vec![sta::Event::Down("authentication refused", 13)]);
}

#[test]
fn station_without_wmm_has_no_qos_and_no_ht() {
    let mut s = sta::Sta::new(ME);
    s.join(entry(6, 6, true, false, -50).bss, 0);
    s.on_mgmt(&auth_resp(0), None, 1);
    let ev = s.on_mgmt(&assoc_resp(0, 1, true, false), None, 2);
    let sta::Event::Associated(a) = &ev[0] else { panic!() };
    assert!(!a.qos);
    assert_eq!(a.ht, None);
}

#[test]
fn station_beacon_loss_and_deauth() {
    let mut s = sta::Sta::new(ME);
    s.join(entry(6, 6, false, false, -50).bss, 0);
    s.on_mgmt(&auth_resp(0), None, 1);
    s.on_mgmt(&assoc_resp(0, 1, false, false), None, 2);
    assert!(s.on_mgmt(&ap_beacon(), Some(-60), 100).is_empty());
    assert_eq!(s.signal, Some(-60));
    assert!(s.tick(100 + sta::BEACON_LOSS_MS - 1).is_empty());
    let ev = s.tick(100 + sta::BEACON_LOSS_MS);
    let sta::Event::Send(probe) = &ev[0] else { panic!("{:?}", ev) };
    assert_eq!(probe[0], 0x40);
    assert_eq!(&probe[4..10], &AP, "unicast");
    // an answer keeps the link
    s.on_mgmt(&mgmt(0x50, &[0; 12]), None, 100 + sta::BEACON_LOSS_MS + 10);
    assert!(s.tick(100 + sta::BEACON_LOSS_MS + 20).is_empty());
    assert_eq!(s.state, sta::State::Connected);
    // no answer: down
    let t = 100 + 2 * sta::BEACON_LOSS_MS + 100;
    assert!(matches!(s.tick(t).first(), Some(sta::Event::Send(_))));
    let ev = s.tick(t + sta::PROBE_WAIT_MS);
    assert!(matches!(ev.first(), Some(sta::Event::Down(_, 0))), "{:?}", ev);
    // deauthentication
    let mut s = sta::Sta::new(ME);
    s.join(entry(6, 6, false, false, -50).bss, 0);
    s.on_mgmt(&auth_resp(0), None, 1);
    s.on_mgmt(&assoc_resp(0, 1, false, false), None, 2);
    let mut d = mgmt(0xc0, &7u16.to_le_bytes());
    d[16] ^= 1; // another BSS
    assert!(s.on_mgmt(&d, None, 3).is_empty());
    let ev = s.on_mgmt(&mgmt(0xc0, &7u16.to_le_bytes()), None, 3);
    assert_eq!(ev, vec![sta::Event::Down("deauthenticated by the access point", 7)]);
    assert!(s.leave().is_empty(), "nothing to send when idle");
}

#[test]
fn station_block_ack_requests() {
    let mut s = sta::Sta::new(ME);
    s.join(entry(6, 6, true, true, -50).bss, 0);
    s.on_mgmt(&auth_resp(0), None, 1);
    s.on_mgmt(&assoc_resp(0, 1, true, true), None, 2);
    let ev = s.on_mgmt(&addba_req(9, 0, 128, 300), None, 3);
    let sta::Event::Send(r) = &ev[0] else { panic!() };
    assert_eq!(&r[24..27], &[3, 1, 9]);
    assert_eq!(u16::from_le_bytes([r[27], r[28]]), 0);
    let param = u16::from_le_bytes([r[29], r[30]]);
    assert_eq!(param >> 6, 64, "size capped at 64");
    assert_eq!(ev[1], sta::Event::BaStart { tid: 0, ssn: 300, size: 64 });
    // DELBA from the originator
    let delba = mgmt(0xd0, &[3, 2, 0x00, 0x08, 37, 0]);
    assert_eq!(s.on_mgmt(&delba, None, 4), vec![sta::Event::BaStop { tid: 0 }]);
    // declined with the knob
    s.caps.ampdu = false;
    let ev = s.on_mgmt(&addba_req(10, 3, 64, 0), None, 5);
    assert_eq!(ev.len(), 1);
    let sta::Event::Send(r) = &ev[0] else { panic!() };
    assert_eq!(u16::from_le_bytes([r[27], r[28]]), sta::STATUS_REQUEST_DECLINED);
}

// ---------------------------------------------------------------------------------------
// data frames, reordering
// ---------------------------------------------------------------------------------------

#[test]
fn ethernet_to_80211_and_back() {
    let e = eth(HOST, ME, b"hello");
    let f = data::to_80211(&e, &ME, &AP, true, 0x123).unwrap();
    assert_eq!(&f[0..2], &[0x88, 0x01]);
    assert_eq!(&f[4..10], &AP);
    assert_eq!(&f[10..16], &ME);
    assert_eq!(&f[16..22], &HOST);
    assert_eq!(u16::from_le_bytes([f[22], f[23]]) >> 4, 0x123);
    assert_eq!(&f[24..26], &[0, 0]);
    assert_eq!(&f[26..32], &data::SNAP);
    assert_eq!(&f[32..], &[0x08, 0x00, b'h', b'e', b'l', b'l', b'o']);
    assert!(data::to_80211(&eth(HOST, HOST, b"x"), &ME, &AP, true, 0).is_none(), "other source");
    assert!(data::to_80211(&e[..13], &ME, &AP, true, 0).is_none());
    let mut long = e.clone();
    long.resize(data::ETH_MAX + 1, 0);
    assert!(data::to_80211(&long, &ME, &AP, true, 0).is_none());
    let non_qos = data::to_80211(&e, &ME, &AP, false, 1).unwrap();
    assert_eq!(non_qos[0], 0x08);
    assert_eq!(&non_qos[24..30], &data::SNAP);
    // received
    let f = data_from_ap(true, 0, 7, b"pong", false);
    let rx = data::parse(&f, &ME, &AP).unwrap();
    assert_eq!((rx.tid, rx.seq, rx.qos), (0, 7, true));
    let out = data::to_ethernet(&rx, &ME).unwrap();
    assert_eq!(out, vec![eth(ME, HOST, b"pong")]);
}

#[test]
fn received_frames_that_are_not_for_us() {
    let ok = data_from_ap(false, 0, 1, b"x", false);
    let mut to_ds = ok.clone();
    to_ds[1] = 0x01;
    assert_eq!(data::parse(&to_ds, &ME, &AP), Err(data::Drop::NotOurs));
    let mut other_bss = ok.clone();
    other_bss[10] ^= 1;
    assert_eq!(data::parse(&other_bss, &ME, &AP), Err(data::Drop::NotOurs));
    let mut other_sta = ok.clone();
    other_sta[4] = 0x02;
    assert_eq!(data::parse(&other_sta, &ME, &AP), Err(data::Drop::NotOurs));
    let mut bcast = ok.clone();
    bcast[4..10].copy_from_slice(&[0xff; 6]);
    assert!(data::parse(&bcast, &ME, &AP).is_ok());
    let mut echo = bcast.clone();
    echo[16..22].copy_from_slice(&ME);
    assert_eq!(data::parse(&echo, &ME, &AP), Err(data::Drop::Echo));
    let mut prot = ok.clone();
    prot[1] |= 0x40;
    assert_eq!(data::parse(&prot, &ME, &AP), Err(data::Drop::Protected));
    let mut null = ok.clone();
    null[0] = 0x48;
    assert_eq!(data::parse(&null, &ME, &AP), Err(data::Drop::NotData));
    assert_eq!(data::parse(&ok[..20], &ME, &AP), Err(data::Drop::Malformed));
    let mut no_snap = ok.clone();
    no_snap[24] = 0;
    let rx = data::parse(&no_snap, &ME, &AP).unwrap();
    assert_eq!(data::to_ethernet(&rx, &ME), Err(data::Drop::Malformed));
}

#[test]
fn amsdu_subframes() {
    let mut f = data_from_ap(true, 0, 1, b"", false);
    f.truncate(26);
    f[24] |= 0x80;
    let sub = |da: [u8; 6], sa: [u8; 6], p: &[u8]| {
        let mut s = Vec::new();
        s.extend_from_slice(&da);
        s.extend_from_slice(&sa);
        let mut msdu = data::SNAP.to_vec();
        msdu.extend_from_slice(&[0x08, 0x00]);
        msdu.extend_from_slice(p);
        s.extend_from_slice(&(msdu.len() as u16).to_be_bytes());
        s.extend_from_slice(&msdu);
        while s.len() % 4 != 0 {
            s.push(0);
        }
        s
    };
    f.extend(sub(ME, HOST, b"one"));
    f.extend(sub([0x02, 9, 9, 9, 9, 9], HOST, b"not ours"));
    f.extend(sub([0xff; 6], HOST, b"all"));
    f.extend(sub(ME, ME, b"echo"));
    let rx = data::parse(&f, &ME, &AP).unwrap();
    assert!(rx.amsdu);
    let out = data::to_ethernet(&rx, &ME).unwrap();
    assert_eq!(out, vec![eth(ME, HOST, b"one"), eth([0xff; 6], HOST, b"all")]);
    // a truncated last subframe keeps the ones before
    let cut = &f[..f.len() - 10];
    let rx = data::parse(cut, &ME, &AP).unwrap();
    assert_eq!(data::to_ethernet(&rx, &ME).unwrap().len(), 2);
}

#[test]
fn duplicates_are_dropped() {
    let mut d = data::Dups::default();
    let f1 = data_from_ap(true, 0, 5, b"a", false);
    let f1r = data_from_ap(true, 0, 5, b"a", true);
    let f2 = data_from_ap(true, 1, 5, b"a", true);
    assert!(!d.duplicate(&data::parse(&f1, &ME, &AP).unwrap()));
    assert!(d.duplicate(&data::parse(&f1r, &ME, &AP).unwrap()));
    assert!(!d.duplicate(&data::parse(&f2, &ME, &AP).unwrap()), "another TID");
}

fn fr(n: u8) -> Vec<Vec<u8>> {
    vec![vec![n]]
}

#[test]
fn reorder_window() {
    let mut w = reorder::Window::new(100, 8);
    assert_eq!(w.add(100, fr(0), 0), vec![vec![0]]);
    assert!(w.add(102, fr(2), 0).is_empty());
    assert!(w.add(103, fr(3), 0).is_empty());
    assert_eq!(w.add(101, fr(1), 0), vec![vec![1], vec![2], vec![3]]);
    assert_eq!(w.head, 104);
    // old and duplicate
    assert!(w.add(100, fr(9), 0).is_empty());
    assert!(w.add(106, fr(6), 0).is_empty());
    assert!(w.add(106, fr(6), 0).is_empty());
    assert_eq!(w.dropped, 2);
    // the hole times out
    assert!(w.timeout(10 + reorder::TIMEOUT_MS - 11).is_empty());
    assert_eq!(w.timeout(reorder::TIMEOUT_MS), vec![vec![6]]);
    assert_eq!(w.head, 107);
    // far ahead: the window moves, what it passes goes on
    assert!(w.add(108, fr(8), 0).is_empty());
    assert_eq!(w.add(107 + 8 + 2, fr(17), 0), vec![vec![8]]);
    assert_eq!(w.head, 107 + 3);
    // wrapping sequence numbers
    let mut w = reorder::Window::new(4094, 4);
    assert!(w.add(0, fr(0), 0).is_empty());
    assert!(w.add(4095, fr(1), 0).is_empty());
    assert_eq!(w.add(4094, fr(2), 0), vec![vec![2], vec![1], vec![0]]);
    assert_eq!(w.head, 1);
    assert!(reorder::seq_less(4095, 0));
    assert!(!reorder::seq_less(0, 4095));
    // flush in order
    let mut w = reorder::Window::new(10, 4);
    w.add(12, fr(12), 0);
    w.add(11, fr(11), 0);
    assert_eq!(w.flush(), vec![vec![11], vec![12]]);
}

// ---------------------------------------------------------------------------------------
// the link against the register model and a scripted access point
// ---------------------------------------------------------------------------------------

#[test]
fn joining_an_open_network_end_to_end() {
    let mut c = bring_up();
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
    let mut l = link::Link::new(ME, 512);
    let from = c.hw.bus.trace.len();
    l.connect(&mut c, &entry(6, 6, true, true, -40), 1000).expect("connect");
    // channel 6, its TX power, then the queues open; the first frame is the authentication
    assert_eq!(c.channel, 6);
    assert!(c.tx_on);
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0);
    let tr = &c.hw.bus.trace[from..];
    let open_at = tr.iter().position(|o| matches!(o, Op::W(a, 1, 0) if *a as u32 == regs::REG_TXPAUSE)).unwrap();
    let last_agc = tr.iter().rposition(|o| matches!(o, Op::W(a, 4, _) if (0x1d00..=0x1d34).contains(&(*a as u32)))).unwrap();
    let bssid_at = tr.iter().position(|o| matches!(o, Op::W(0x618, 1, _))).unwrap();
    assert!(last_agc < open_at && bssid_at < open_at);
    for (i, b) in AP.iter().enumerate() {
        assert_eq!(c.hw.bus.get8(0x618 + i as u32), *b);
    }
    assert_eq!(c.hw.bus.get32(regs::REG_RCR), mac::RCR_DEFAULT | regs::BIT_CBSSID_BCN);
    // the IQK H2C went out after the queues opened
    let h2c: Vec<&Vec<u8>> = tr.iter().filter_map(|o| if let Op::Bulk(_, d) = o { Some(d) } else { None }).filter(|d| qsel(d) == txdesc::QSEL_H2C).collect();
    assert!(h2c.iter().any(|d| d[48 + 2] == 0x0e || u16::from_le_bytes([d[48 + 2], d[48 + 3]]) == txdesc::H2C_PKT_IQK as u16), "IQK packet");
    let m = mgmt_sent(&c, from);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0][0], 0xb0);
    let pipes: Vec<usize> = sent(&c, from).iter().map(|x| x.0).collect();
    assert_eq!(pipes, vec![join::pipe_of_qsel(3, txdesc::QSEL_MGMT)]);
    assert!(l.joining());
    // the access point answers
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &auth_resp(0), Some(-40), 1010);
    let m = mgmt_sent(&c, at);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0][0], 0x00);
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &assoc_resp(0, 5, true, true), Some(-40), 1020);
    assert!(l.connected());
    assert_eq!(l.generation, 1);
    // the station port and the firmware
    assert_eq!((c.hw.bus.get32(0x100) >> 16) & 3, join::NET_MGD_LINKED);
    assert_eq!(c.hw.bus.get32(0x6a8) & 0x7ff, 5);
    let mb = mailboxes(&c, at);
    assert_eq!(mb[0], txdesc::media_status(0, true));
    assert_eq!(mb[1].0 & 0xff, 0x40, "RA info");
    assert_eq!((mb[1].0 >> 16) & 0x1f, txdesc::RATEID_BGN_20M_1SS as u32);
    assert_eq!(mb[2], txdesc::default_port(0, 0));
    assert_eq!(c.hw.bus.get32(regs::REG_RRSR), regs::RRSR_INIT_2G);
    // EDCA from the WMM element: BE AIFS 3*9+10, CW 4/10; VI TXOP 94
    let be = c.hw.bus.get32(regs::REG_EDCA_BE_PARAM);
    assert_eq!((be & 0xff, (be >> 8) & 0xf, (be >> 12) & 0xf), (37, 4, 10));
    assert_eq!((c.hw.bus.get32(regs::REG_EDCA_VI_PARAM) >> 16) & 0x7ff, 94);
    let mut s = String::new();
    l.status(&mut s, 5000);
    assert!(s.starts_with("link: connected to hydra-ap (02:11:22:33:44:55), channel 6 (2.4 GHz, 20 MHz)"), "{}", s);
    assert!(s.contains("HT MCS 0-7"), "{}", s);
}

#[test]
fn data_both_ways_while_associated() {
    let (mut c, mut l) = associated();
    // out: QoS data on the best-effort queue, rate adaptation by the firmware
    let at = c.hw.bus.trace.len();
    assert!(l.send_eth(&mut c, &eth(HOST, ME, b"ping"), 3000));
    assert!(l.send_eth(&mut c, &eth(HOST, ME, b"ping2"), 3000));
    let s = sent(&c, at);
    assert_eq!(s.len(), 2);
    let (pipe, q, pkt) = &s[0];
    assert_eq!(*q, 0);
    assert_eq!(*pipe, join::pipe_of_qsel(3, 0));
    assert_eq!((dw(pkt, 1) >> 16) & 0x1f, txdesc::RATEID_BGN_20M_1SS as u32);
    assert_eq!(dw(pkt, 4) & 0x7f, txpower::RATE_MCS7 as u32);
    let f = frame_of(pkt);
    assert_eq!(&f[0..2], &[0x88, 0x01]);
    assert_eq!(&f[4..10], &AP);
    let f2 = frame_of(&s[1].2);
    assert_eq!(u16::from_le_bytes([f2[22], f2[23]]) >> 4, 1, "sequence numbers count");
    assert_eq!((dw(&s[1].2, 9) >> 12) & 0xfff, 1);
    // a frame of another source or a bad length is dropped
    assert!(!l.send_eth(&mut c, &eth(HOST, HOST, b"x"), 3000));
    // in
    l.on_frame(&mut c, &data_from_ap(true, 0, 1, b"pong", false), Some(-40), 2000);
    l.on_frame(&mut c, &data_from_ap(true, 0, 1, b"pong", true), Some(-40), 2001);
    l.on_frame(&mut c, &data_from_ap(false, 0, 9, b"plain", false), Some(-40), 2002);
    let mut prot = data_from_ap(true, 0, 2, b"secret", false);
    prot[1] |= 0x40;
    l.on_frame(&mut c, &prot, Some(-40), 2003);
    let got: Vec<Vec<u8>> = l.rx.drain(..).collect();
    assert_eq!(got, vec![eth(ME, HOST, b"pong"), eth(ME, HOST, b"plain")]);
    assert_eq!(l.n.rx_dups, 1);
    assert_eq!(l.n.protected, 1);
    // fix-rate: the lowest rate, no fallback
    l.fix_rate = true;
    let at = c.hw.bus.trace.len();
    l.send_eth(&mut c, &eth(HOST, ME, b"slow"), 3000);
    let pkt = &sent(&c, at)[0].2;
    assert_eq!(dw(pkt, 4) & 0x7f, 0);
    assert_eq!((dw(pkt, 3) >> 8) & 1, 1);
    // the padding case: 48 + frame length a multiple of 512
    l.fix_rate = false;
    let at = c.hw.bus.trace.len();
    l.send_eth(&mut c, &eth(HOST, ME, &vec![0x77; 430]), 3000);
    let pkt = &sent(&c, at)[0].2;
    assert_eq!(pkt.len(), 48 + 8 + 464);
    assert_eq!(frame_of(pkt).len(), 464);
}

#[test]
fn block_ack_reordering_through_the_link() {
    let (mut c, mut l) = associated();
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &addba_req(1, 0, 64, 100), Some(-40), 2000);
    let m = mgmt_sent(&c, at);
    assert_eq!(&m[0][24..27], &[3, 1, 1]);
    l.on_frame(&mut c, &data_from_ap(true, 0, 101, b"b", false), None, 2001);
    assert!(l.rx.is_empty());
    l.on_frame(&mut c, &data_from_ap(true, 0, 100, b"a", false), None, 2002);
    let got: Vec<Vec<u8>> = l.rx.drain(..).collect();
    assert_eq!(got, vec![eth(ME, HOST, b"a"), eth(ME, HOST, b"b")]);
    // a hole: the frame after it goes on after the timeout
    l.on_frame(&mut c, &data_from_ap(true, 0, 103, b"d", false), None, 2003);
    l.tick(&mut c, 2050);
    assert!(l.rx.is_empty());
    l.tick(&mut c, 2003 + reorder::TIMEOUT_MS);
    assert_eq!(l.rx.pop_front(), Some(eth(ME, HOST, b"d")));
    // non-QoS frames are not held
    l.on_frame(&mut c, &data_from_ap(false, 0, 7, b"x", false), None, 2200);
    assert_eq!(l.rx.len(), 1);
}

#[test]
fn link_down_closes_the_queues() {
    // deauthenticated
    let (mut c, mut l) = associated();
    l.on_frame(&mut c, &mgmt(0xc0, &3u16.to_le_bytes()), None, 3000);
    assert!(!l.connected());
    assert!(!c.tx_on);
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
    assert_eq!((c.hw.bus.get32(0x100) >> 16) & 3, join::NET_NO_LINK);
    assert_eq!(c.hw.bus.get32(regs::REG_RCR), mac::RCR_DEFAULT);
    assert!(l.last_error.contains("deauthenticated"), "{}", l.last_error);
    let at = c.hw.bus.trace.len();
    assert!(!l.send_eth(&mut c, &eth(HOST, ME, b"late"), 3000));
    assert!(c.send(&[0; 64], 0).is_err());
    assert!(sent(&c, at).is_empty());
    // beacon loss
    let (mut c, mut l) = associated();
    l.on_frame(&mut c, &ap_beacon(), Some(-55), 1100);
    let at = c.hw.bus.trace.len();
    l.tick(&mut c, 1100 + sta::BEACON_LOSS_MS);
    let m = mgmt_sent(&c, at);
    assert_eq!(m[0][0], 0x40, "probe request to the access point");
    l.tick(&mut c, 1100 + sta::BEACON_LOSS_MS + sta::PROBE_WAIT_MS);
    assert!(!l.connected());
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
    // leaving: deauthentication first, then the queues close
    let (mut c, mut l) = associated();
    let at = c.hw.bus.trace.len();
    l.disconnect(&mut c, "test");
    let m = mgmt_sent(&c, at);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0][0], 0xc0);
    let deauth_at = c.hw.bus.trace[at..].iter().position(|o| matches!(o, Op::Bulk(..))).unwrap();
    let pause_at = c.hw.bus.trace[at..].iter().position(|o| matches!(o, Op::W(a, 1, 0xff) if *a as u32 == regs::REG_TXPAUSE)).unwrap();
    assert!(deauth_at < pause_at);
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
    // a scan closes them too (and is refused by the driver while joined)
    let (mut c, _l) = associated();
    c.scan_start().unwrap();
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
    assert!(!c.tx_on);
}

#[test]
fn joining_fails_after_the_retries() {
    let mut c = bring_up();
    let mut l = link::Link::new(ME, 512);
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &entry(1, 1, false, false, -70), 0).unwrap();
    for i in 1..=3u64 {
        l.tick(&mut c, i * sta::AUTH_TIMEOUT_MS);
    }
    assert!(!l.joining());
    assert_eq!(mgmt_sent(&c, at).len(), 3);
    assert_eq!(c.hw.bus.get8(regs::REG_TXPAUSE), 0xff);
    assert_eq!(l.last_error, "no answer to authentication");
}

/// The world domain: the queues never open on a channel Hydra may not transmit on.
#[test]
fn regulatory_rules_hold_at_the_chip() {
    let cases: [(u8, u8, bool); 11] = [
        (1, 1, true),
        (11, 11, true),
        (12, 12, false),
        (13, 13, false),
        (14, 14, false),
        (36, 36, true),
        (48, 48, true),
        (36, 40, false), // heard on another channel only
        (52, 52, false), // DFS
        (100, 100, false),
        (165, 165, true),
    ];
    for (ch, tuned, ok) in cases {
        assert_eq!(scan::tx_allowed(ch, ch == tuned), ok, "ch {}", ch);
        let mut c = bring_up();
        let mut l = link::Link::new(ME, 512);
        let at = c.hw.bus.trace.len();
        let r = l.connect(&mut c, &entry(ch, tuned, false, false, -50), 0);
        assert_eq!(r.is_ok(), ok, "ch {}: {:?}", ch, r);
        if ok {
            let m = sent(&c, at);
            assert_eq!(m.len(), 1);
            if ch > 14 {
                assert_eq!(dw(&m[0].2, 4) & 0x7f, 4, "6M at 5 GHz");
            }
        } else {
            assert!(txpause_writes(&c, at).iter().all(|&v| v == 0xff), "ch {}", ch);
            assert!(sent(&c, at).is_empty(), "ch {}", ch);
            assert!(!c.tx_on);
            assert!(!l.last_error.is_empty());
        }
    }
    assert!(!scan::tx_allowed(15, true));
    assert!(!scan::tx_allowed(0, true));
    assert!(!scan::tx_allowed(169, true));
}

#[test]
fn picking_a_network() {
    let mut t = scan::Table::default();
    assert!(link::pick(&t, SSID).is_err());
    let weak = entry(1, 1, false, false, -80);
    let strong = entry(6, 6, false, false, -40);
    let banned = entry(13, 13, false, false, -20);
    for e in [&weak, &strong, &banned] {
        t.entries.push(scan::Entry { bss: e.bss.clone(), signal: e.signal, tuned: e.tuned, frames: 1 });
    }
    // (the table keeps one entry per BSSID: the three differ in channel only here)
    assert_eq!(link::channel_of(link::pick(&t, SSID).unwrap()), 6);
    assert!(link::pick(&t, b"other").err().unwrap().contains("not found"));
    let secured = ieee80211::parse(&beacon_frame(6, false, false, true)).unwrap();
    let mut t2 = scan::Table::default();
    t2.entries.push(scan::Entry { bss: secured, signal: -30, tuned: 6, frames: 1 });
    // (w22-f: the privacy bit without RSN or WPA elements: WEP, which Hydra does not join)
    assert!(link::pick(&t2, SSID).err().unwrap().contains("WEP"));
    let mut t3 = scan::Table::default();
    t3.entries.push(scan::Entry { bss: banned.bss.clone(), signal: -20, tuned: 13, frames: 1 });
    assert!(link::pick(&t3, SSID).err().unwrap().contains("regulatory"));
}

#[test]
fn wifi_conf_and_rate_names() {
    assert_eq!(link::parse_conf(b"# home\nssid=My Net\n"), Some(b"My Net".to_vec()));
    assert_eq!(link::parse_conf(b"ssid=x\r\n"), Some(b"x".to_vec()));
    assert_eq!(link::parse_conf(b"#ssid=x\n"), None);
    assert_eq!(link::parse_conf(b"ssid=\n"), None);
    assert_eq!(link::parse_conf(&[b's', b's', b'i', b'd', b'=', 0xff]), None);
    assert_eq!(link::parse_conf(format!("ssid={}", "a".repeat(33)).as_bytes()), None);
    assert_eq!(link::rate_name(0, false), "1 Mbit/s");
    assert_eq!(link::rate_name(2, false), "5.5 Mbit/s");
    assert_eq!(link::rate_name(0x0b, false), "54 Mbit/s");
    assert_eq!(link::rate_name(0x13, true), "HT MCS 7 SGI");
    assert_eq!(link::rate_name(0x2c + 9, false), "VHT 1SS MCS 9");
    // the firmware's rate report
    let (mut _c, mut l) = associated();
    l.on_c2h(&[0x0c, 1, 0x93, 0]);
    assert_eq!(l.tx_rate, Some((0x13, true)));
    l.on_c2h(&[0x0c, 1, 0x05, 3]); // another MAC ID
    assert_eq!(l.tx_rate, Some((0x13, true)));
}

// ---------------------------------------------------------------------------------------
// fuzzing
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
        for _ in 0..1 + self.below(6) {
            match self.below(4) {
                0 if !v.is_empty() => {
                    let i = self.below(v.len());
                    v[i] = self.next() as u8;
                }
                1 if !v.is_empty() => {
                    let n = self.below(v.len());
                    v.truncate(n);
                }
                2 => {
                    let n = self.below(40);
                    v.extend((0..n).map(|_| self.next() as u8));
                }
                _ if v.len() > 24 => {
                    // keep the addresses, scramble the rest
                    let i = 24 + self.below(v.len() - 24);
                    v[i] = self.next() as u8;
                }
                _ => {}
            }
        }
        v
    }
}

/// Random frames from "the access point" never panic the link, and the queues are open
/// exactly while it is joined.
#[test]
fn fuzz_link_frames() {
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    let seeds = [auth_resp(0), assoc_resp(0, 3, true, true), ap_beacon(), data_from_ap(true, 0, 5, b"abc", false), addba_req(1, 0, 64, 0), mgmt(0xd0, &[3, 2, 0, 8, 1, 0]), mgmt(0xc0, &[1, 0]), data_from_ap(false, 0, 1, b"", false)];
    for round in 0..300u64 {
        let (mut c, mut l) = associated();
        let mut t = 2000;
        for _ in 0..60 {
            let i = r.below(seeds.len());
            let f = r.mutate(&seeds[i]);
            l.on_frame(&mut c, &f, Some(-50), t);
            if r.below(5) == 0 {
                let e = r.mutate(&eth(HOST, ME, b"payload"));
                l.send_eth(&mut c, &e, t);
            }
            t += r.below(500) as u64;
            l.tick(&mut c, t);
            assert_eq!(c.tx_on, l.connected() || l.joining(), "round {}", round);
            assert!(l.rx.len() <= link::RX_QUEUE);
        }
    }
}

#[test]
fn fuzz_reorder() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..500 {
        let size = 1 + r.below(64) as u16;
        let start = r.below(4096) as u16;
        let mut w = reorder::Window::new(start, size);
        let mut seen = std::collections::HashSet::new();
        let mut t = 0;
        for _ in 0..400 {
            let seq = (start as usize + r.below(200)) as u16 & 0xfff;
            let tag = seq.to_le_bytes().to_vec();
            let out = w.add(seq, vec![tag], t);
            for o in out.iter().chain(w.timeout(t).iter()) {
                let s = u16::from_le_bytes([o[0], o[1]]);
                assert!(seen.insert(s), "sequence {} handed on twice", s);
            }
            assert!(w.stored <= size as usize);
            t += r.below(60) as u64;
        }
    }
}

#[test]
fn fuzz_data_and_assoc_parsers() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    let bss = entry(6, 6, true, true, -50).bss;
    let caps = sta::Caps::default();
    let seeds = [data_from_ap(true, 0, 5, b"abc", false), assoc_resp(0, 1, true, true)];
    for _ in 0..20000 {
        let i = r.below(2);
        let f = r.mutate(&seeds[i]);
        if let Ok(rx) = data::parse(&f, &ME, &AP) {
            let _ = data::to_ethernet(&rx, &ME);
        }
        if f.len() >= 24 {
            let _ = sta::parse_assoc_resp(&f[24..], &bss, &caps);
        }
    }
}

// ---------------------------------------------------------------------------------------
// review 1
// ---------------------------------------------------------------------------------------

/// M1: a group frame (QoS, inside an active Block Ack agreement) bypasses the window.
#[test]
fn group_frames_bypass_the_reorder_window() {
    let (mut c, mut l) = associated();
    l.on_frame(&mut c, &addba_req(1, 0, 64, 100), Some(-40), 2000);
    let mut g = data_from_ap(true, 0, 3000, b"arp", false);
    g[4..10].copy_from_slice(&[0xff; 6]);
    l.on_frame(&mut c, &g, None, 2001);
    assert_eq!(l.rx.pop_front(), Some(eth([0xff; 6], HOST, b"arp")));
    let w = l.reorder.window(0).unwrap();
    assert_eq!((w.head, w.stored, w.dropped), (100, 0, 0), "the window did not move");
    // an old-looking group frame is not dropped either
    let mut g2 = data_from_ap(true, 0, 50, b"mdns", false);
    g2[4..10].copy_from_slice(&[0x01, 0x00, 0x5e, 0, 0, 0xfb]);
    l.on_frame(&mut c, &g2, None, 2002);
    assert_eq!(l.rx.len(), 1);
    l.rx.clear();
    l.on_frame(&mut c, &data_from_ap(true, 0, 101, b"b", false), None, 2003);
    assert!(l.rx.is_empty());
    l.on_frame(&mut c, &data_from_ap(true, 0, 100, b"a", false), None, 2004);
    assert_eq!(l.rx.len(), 2);
}

/// M2: windows whose size does not divide 4096 across the wrap.
#[test]
fn reorder_wrap_with_odd_sizes() {
    for size in [63u16, 48, 24, 7, 1, 64] {
        let start = 4096 - size / 2 - 1;
        let mut w = reorder::Window::new(start, size);
        let n = size as usize;
        // all of the window, the last first, then the rest in order
        let seqs: Vec<u16> = (0..n).map(|i| ((start as usize + i) % 4096) as u16).collect();
        let mut out = Vec::new();
        out.extend(w.add(seqs[n - 1], vec![vec![(n - 1) as u8]], 0));
        for (i, s) in seqs.iter().enumerate().take(n - 1) {
            out.extend(w.add(*s, vec![vec![i as u8]], 0));
        }
        let got: Vec<u8> = out.iter().map(|f| f[0]).collect();
        assert_eq!(got, (0..n as u8).collect::<Vec<_>>(), "size {}", size);
        assert_eq!(w.dropped, 0, "size {}", size);
        assert_eq!(w.head, ((start as usize + n) % 4096) as u16);
    }
    // 4095 and 0 in one window of 63 are two frames, not a duplicate
    let mut w = reorder::Window::new(4090, 63);
    assert!(w.add(0, fr(0), 0).is_empty());
    assert!(w.add(4095, fr(1), 0).is_empty());
    assert_eq!(w.dropped, 0);
    assert_eq!(w.stored, 2);
    assert_eq!(w.flush(), vec![vec![1], vec![0]]);
}

/// M2: random streams across several wraps: frames come out in order, and every frame
/// not counted as dropped comes out exactly once.
#[test]
fn fuzz_reorder_order_and_no_loss() {
    let mut r = Rng(0x0dd5_eed5_1234_9876);
    for _ in 0..300 {
        let size = 1 + r.below(64) as u16;
        let start = 3900 + r.below(196) as u32;
        let mut w = reorder::Window::new(start as u16, size);
        let (mut adds, mut out) = (0u64, Vec::new());
        let mut cursor = 0u32;
        let mut t = 0u64;
        for _ in 0..2500 {
            cursor += r.below(3) as u32;
            let n = cursor + r.below(2 * size as usize) as u32;
            let seq = ((start + n) & 0xfff) as u16;
            out.extend(w.add(seq, vec![n.to_le_bytes().to_vec()], t));
            adds += 1;
            t += r.below(30) as u64;
            if r.below(10) == 0 {
                out.extend(w.timeout(t));
            }
        }
        out.extend(w.flush());
        let tags: Vec<u32> = out.iter().map(|f| u32::from_le_bytes([f[0], f[1], f[2], f[3]])).collect();
        assert!(tags.windows(2).all(|p| p[0] < p[1]), "out of order (size {})", size);
        assert_eq!(tags.len() as u64 + w.dropped, adds, "lost frames (size {})", size);
        assert!(start + cursor > 4096 + 1000, "the run crosses the wrap");
    }
}

/// L1: the chip refuses to open the queues on a forbidden channel whatever the caller says,
/// and closes them if something fails after opening.
#[test]
fn join_prepare_checks_the_channel_itself() {
    for ch in [12u8, 13, 14, 52, 64, 100, 144] {
        let mut c = bring_up();
        let at = c.hw.bus.trace.len();
        assert!(c.join_prepare(ch, &AP, true).is_err(), "ch {}", ch);
        assert!(!c.tx_on);
        assert!(txpause_writes(&c, at).iter().all(|&v| v == 0xff), "ch {}", ch);
    }
    // a transfer failing right after the queues opened (the IQK packet)
    let mut probe = bring_up();
    let at = probe.hw.bus.trace.len();
    probe.join_prepare(6, &AP, true).unwrap();
    let open = probe.hw.bus.trace[at..].iter().position(|o| matches!(o, Op::W(a, 1, 0) if *a as u32 == regs::REG_TXPAUSE)).unwrap();
    for extra in 1..4 {
        let mut c = bring_up();
        c.hw.bus.fail_after = Some(c.hw.bus.trace.len() + open + extra);
        assert!(c.join_prepare(6, &AP, true).is_err());
        assert!(!c.tx_on, "extra {}", extra);
        assert!(c.send(&[0; 64], 0).is_err());
    }
}

/// L2: after a restart the queues are paused before anything else touches the chip.
#[test]
fn probe_pauses_first() {
    let c = bring_up();
    match c.hw.bus.trace.first() {
        Some(Op::W(a, 1, 0xff)) if *a as u32 == regs::REG_TXPAUSE => {}
        other => panic!("first transfer {:?}", other),
    }
}

/// L3: WMM parameters of the access point are checked.
#[test]
fn wmm_parameters_are_sanitised() {
    let mut b = vec![0x00, 0x50, 0xf2, 2, 1, 1, 0, 0];
    b.extend_from_slice(&[0x00, 0x53, 0, 0]); // BE: AIFSN 0 (raised to 2), ECWmin 3, ECWmax 5 (kept)
    b.extend_from_slice(&[0x40, 0x2a, 5, 0]); // VI: AIFSN 0, ECWmin 10 > ECWmax 2
    b.extend_from_slice(&[0x61, 0x32, 47, 0]); // VO twice
    b.extend_from_slice(&[0x61, 0x32, 47, 0]);
    let w = sta::wmm_params(&b).unwrap();
    assert_eq!(w[0], (2, 3, 5, 0), "AIFSN raised to 2");
    assert_eq!(w[1], sta::WMM_DEFAULTS[1], "BK missing: default");
    assert_eq!(w[2], (2, 2, 2, 5), "ECWmin capped at ECWmax");
    assert_eq!(w[3], sta::WMM_DEFAULTS[3], "VO given twice: default");
    assert!(sta::wmm_params(&b[..20]).is_none());
    // review 2: ECWmax 0 is raised to 1 (and ECWmin with it at most 1)
    let mut z = vec![0x00, 0x50, 0xf2, 2, 1, 1, 0, 0];
    for aci in 0..4u8 {
        z.extend_from_slice(&[aci << 5 | 2, 0x00, 0, 0]);
    }
    let w = sta::wmm_params(&z).unwrap();
    for ac in w {
        assert_eq!((ac.1, ac.2), (0, 1));
    }
}

/// Review 2: a failed bulk OUT stalls data TX for TX_STALL_MS: later frames are dropped at
/// once (no transfer tried), then sending resumes.
#[test]
fn tx_stall_after_a_bulk_error() {
    let (mut c, mut l) = associated();
    c.hw.bus.fail_after = Some(c.hw.bus.trace.len());
    assert!(!l.send_eth(&mut c, &eth(HOST, ME, b"a"), 5000));
    assert!(l.tx_stalled(5000 + link::TX_STALL_MS - 1));
    c.hw.bus.fail_after = None;
    let at = c.hw.bus.trace.len();
    for i in 0..20 {
        assert!(!l.send_eth(&mut c, &eth(HOST, ME, b"b"), 5001 + i));
    }
    assert_eq!(c.hw.bus.trace.len(), at, "no transfer during the stall");
    assert_eq!(l.n.tx_dropped, 21);
    assert!(l.log.iter().filter(|x| x.contains("TX stalled")).count() == 1);
    assert!(l.send_eth(&mut c, &eth(HOST, ME, b"c"), 5000 + link::TX_STALL_MS));
    assert!(!l.tx_stalled(5000 + link::TX_STALL_MS));
}

/// L5: a DELBA or an agreement for TIDs above 7 is ignored.
#[test]
fn tids_above_seven_are_ignored() {
    let mut s = sta::Sta::new(ME);
    s.join(entry(6, 6, true, true, -50).bss, 0);
    s.on_mgmt(&auth_resp(0), None, 1);
    s.on_mgmt(&assoc_resp(0, 1, true, true), None, 2);
    // DELBA, initiator, TID 9
    let param: u16 = 1 << 11 | 9 << 12;
    let mut body = vec![3, 2];
    body.extend_from_slice(&param.to_le_bytes());
    body.extend_from_slice(&[37, 0]);
    assert!(s.on_mgmt(&mgmt(0xd0, &body), None, 3).is_empty());
    let mut ro = reorder::Reorder::<Vec<u8>>::default();
    ro.start(1, 0, 8);
    assert!(ro.start(9, 0, 8).is_empty());
    assert!(ro.window(9).is_none());
    assert!(ro.window(1).is_some(), "TID 1 untouched by TID 9");
    assert!(ro.stop(9).is_empty());
    assert!(ro.window(1).is_some());
}

/// L4: wifi.conf names lose trailing blanks only.
#[test]
fn wifi_conf_trailing_blanks() {
    assert_eq!(link::parse_conf(b"ssid=Cafe Wifi  \r\n"), Some(b"Cafe Wifi".to_vec()));
    assert_eq!(link::parse_conf(b"ssid= lead\t\n"), Some(b" lead".to_vec()));
    assert_eq!(link::parse_conf(b"ssid=a  b\n"), Some(b"a  b".to_vec()));
}

/// The join decisions of the driver (`plan.rs`).
#[test]
fn join_plan_state_machine() {
    use plan::{Act, Plan, CONF_TICKS, REJOIN_TICKS};
    let mut p = Plan::default();
    // nothing wanted: wifi.conf is looked at every CONF_TICKS while idle
    assert_eq!(p.next(0, true, false), Act::Nothing);
    assert!(p.conf_due(0, true, false, false));
    assert!(!p.conf_due(1, true, false, false));
    assert!(!p.conf_due(CONF_TICKS, false, false, false), "not while joined");
    assert!(!p.conf_due(CONF_TICKS, true, true, false), "not while scanning");
    assert!(p.conf_due(CONF_TICKS, true, false, false));
    p.conf_found(b"home".to_vec());
    assert_eq!(p.next(CONF_TICKS, true, false), Act::Scan(b"home".to_vec()));
    assert!(p.connecting());
    assert_eq!(p.next(CONF_TICKS + 1, true, true), Act::Nothing, "waits for the scan");
    assert_eq!(p.next(CONF_TICKS + 500, true, false), Act::Join(b"home".to_vec()));
    p.tried(CONF_TICKS + 500);
    assert!(!p.connecting());
    // joined: nothing; lost: again after REJOIN_TICKS
    assert_eq!(p.next(CONF_TICKS + 600, false, false), Act::Nothing);
    assert_eq!(p.next(CONF_TICKS + 700, true, false), Act::Nothing);
    assert_eq!(p.next(CONF_TICKS + 500 + REJOIN_TICKS, true, false), Act::Scan(b"home".to_vec()));
    // wifi connect with the network in a fresh table: join without a scan, after the answer
    let mut p = Plan::default();
    assert!(!p.connect(b"cafe".to_vec(), true));
    assert_eq!(p.next(5, true, false), Act::Join(b"cafe".to_vec()));
    // not in the table: a scan first
    assert!(p.connect(b"cafe".to_vec(), false));
    assert_eq!(p.next(6, true, true), Act::Nothing);
    p.scan_failed();
    assert!(!p.connecting());
    // a join asked for while joined to another network goes ahead (the link leaves first)
    p.connect(b"other".to_vec(), true);
    assert_eq!(p.next(7, false, false), Act::Join(b"other".to_vec()));
    // wifi disconnect: nothing more, wifi.conf not followed
    p.disconnect();
    assert_eq!(p.next(100_000, true, false), Act::Nothing);
    assert!(!p.conf_due(100_000, true, false, false));
    p.conf_found(b"home".to_vec());
    assert_eq!(p.target, None);
    // a later wifi connect turns it back on
    p.connect(b"cafe".to_vec(), false);
    assert!(!p.auto_off);
    // the adapter going drops a waiting join, a new one tries at once
    p.adapter_gone();
    assert!(!p.connecting());
    p.tried(200_000);
    p.adapter_ready();
    assert_eq!(p.next(200_001, true, false), Act::Scan(b"cafe".to_vec()));
}
