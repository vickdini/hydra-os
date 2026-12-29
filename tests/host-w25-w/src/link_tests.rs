//! Group 25-W: helpers of the scripted access points (copied from host-w24-w's
//! `link_tests.rs`, the access point's BSSID, channel and signal made parameters for the
//! roaming tests). The tests are in `w25_tests.rs`.
#![allow(clippy::all, dead_code, unused_imports)]

use std::collections::HashMap;

use crate::model::{efuse_image, Model, Op};
use crate::*;

// ---------------------------------------------------------------------------------------
// helpers (the chip, frames: as in host-w21-w)
// ---------------------------------------------------------------------------------------

pub const ME: [u8; 6] = [0x98, 0x48, 0x27, 0x12, 0x34, 0x56];
pub const AP: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
pub const HOST: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
pub const SSID: &[u8] = b"hydra-ap";
pub const PASS: &[u8] = b"hydra-passphrase";

pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

pub fn logical_map(mac: [u8; 6], rfe: u8) -> Vec<u8> {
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

pub fn synthetic_fw() -> Vec<u8> {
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

pub fn bring_up() -> chip::Chip<Model> {
    let d = synthetic_fw();
    let m = Model::new(efuse_image(&logical_map(ME, 0)));
    let mut c = chip::Chip::new(m, 3, mac::UsbSpeed::High);
    let h = fw::header(&d).expect("header");
    c.probe(&d, &h, [0; 6]).expect("probe");
    c.start(&d, &h).expect("start");
    c
}

pub fn dw(pkt: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([pkt[4 * i], pkt[4 * i + 1], pkt[4 * i + 2], pkt[4 * i + 3]])
}

pub fn qsel(pkt: &[u8]) -> u32 {
    (dw(pkt, 1) >> 8) & 0x1f
}

pub fn sec_type(pkt: &[u8]) -> u32 {
    (dw(pkt, 1) >> 22) & 3
}

pub fn frame_of(pkt: &[u8]) -> &[u8] {
    let off = ((dw(pkt, 0) >> 16) & 0xff) as usize;
    let size = (dw(pkt, 0) & 0xffff) as usize;
    &pkt[off..off + size]
}

/// Frame packets (data and management, not H2C or firmware) since trace position `from`.
pub fn sent(c: &chip::Chip<Model>, from: usize) -> Vec<Vec<u8>> {
    c.hw.bus.trace[from..]
        .iter()
        .filter_map(|o| if let Op::Bulk(_, d) = o { Some(d.clone()) } else { None })
        .filter(|d| qsel(d) < 16 || qsel(d) == txdesc::QSEL_MGMT)
        .collect()
}

pub fn mgmt_sent(c: &chip::Chip<Model>, from: usize) -> Vec<Vec<u8>> {
    sent(c, from).into_iter().filter(|p| qsel(p) == txdesc::QSEL_MGMT).map(|p| frame_of(&p).to_vec()).collect()
}

pub fn ie(id: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![id, body.len() as u8];
    v.extend_from_slice(body);
    v
}

pub fn wmm_param_ie() -> Vec<u8> {
    let mut b = vec![0x00, 0x50, 0xf2, 2, 1, 1, 0x01, 0];
    b.extend_from_slice(&[0x03, 0xa4, 0, 0]);
    b.extend_from_slice(&[0x27, 0xa4, 0, 0]);
    b.extend_from_slice(&[0x42, 0x43, 94, 0]);
    b.extend_from_slice(&[0x62, 0x32, 47, 0]);
    ie(221, &b)
}

pub fn ht_cap_ie() -> Vec<u8> {
    let mut b = [0u8; 26];
    b[0..2].copy_from_slice(&(0x002cu16 | 1 << 5).to_le_bytes());
    b[2] = 0x17;
    b[3] = 0xff;
    ie(45, &b)
}

/// An RSN element body: version 1, group cipher, pairwise ciphers, AKMs, capabilities.
pub fn rsn_body(group: u8, pairwise: &[u8], akms: &[u8], caps: u16) -> Vec<u8> {
    let mut b = vec![1, 0, 0x00, 0x0f, 0xac, group];
    b.extend_from_slice(&(pairwise.len() as u16).to_le_bytes());
    for p in pairwise {
        b.extend_from_slice(&[0x00, 0x0f, 0xac, *p]);
    }
    b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
    for a in akms {
        b.extend_from_slice(&[0x00, 0x0f, 0xac, *a]);
    }
    b.extend_from_slice(&caps.to_le_bytes());
    b
}

/// A beacon of the scripted access point on channel 6 (HT, WMM), with RSN element `rsn`.
pub fn beacon(rsn: Option<&[u8]>, wpa1: bool) -> Vec<u8> {
    beacon_from(&AP, 6, rsn, wpa1)
}

pub fn beacon_from(bssid: &[u8; 6], ch: u8, rsn: Option<&[u8]>, wpa1: bool) -> Vec<u8> {
    let mut f = vec![0x80, 0, 0, 0];
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(bssid);
    f.extend_from_slice(bssid);
    f.extend_from_slice(&[0x10, 0]);
    f.extend_from_slice(&[0; 8]);
    f.extend_from_slice(&100u16.to_le_bytes());
    let cap: u16 = 1 | 1 << 10 | if rsn.is_some() || wpa1 { 1 << 4 } else { 0 };
    f.extend_from_slice(&cap.to_le_bytes());
    f.extend(ie(0, SSID));
    f.extend(ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]));
    f.extend(ie(50, &[0x30, 0x48, 0x60, 0x6c]));
    f.extend(ie(3, &[ch]));
    if let Some(r) = rsn {
        f.extend(ie(48, r));
    }
    if wpa1 {
        f.extend(ie(221, &[0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2]));
    }
    f.extend(ht_cap_ie());
    let mut op = [0u8; 22];
    op[0] = ch;
    f.extend(ie(61, &op));
    f.extend(wmm_param_ie());
    f
}

pub fn bss(rsn: Option<&[u8]>) -> ieee80211::Bss {
    ieee80211::parse(&beacon(rsn, false)).expect("beacon parses")
}

pub fn entry(rsn: Option<&[u8]>) -> scan::Entry {
    scan::Entry { bss: bss(rsn), signal: -40, tuned: 6, frames: 1 }
}

pub fn mgmt(fc: u8, body: &[u8]) -> Vec<u8> {
    mgmt_from(&AP, fc, body)
}

pub fn mgmt_from(bssid: &[u8; 6], fc: u8, body: &[u8]) -> Vec<u8> {
    let mut f = vec![fc, 0, 0, 0];
    f.extend_from_slice(&ME);
    f.extend_from_slice(bssid);
    f.extend_from_slice(bssid);
    f.extend_from_slice(&[0x20, 0]);
    f.extend_from_slice(body);
    f
}

pub fn auth_resp() -> Vec<u8> {
    mgmt(0xb0, &[0, 0, 2, 0, 0, 0])
}

pub fn assoc_resp() -> Vec<u8> {
    assoc_resp_from(&AP, 0x10, 0)
}

/// An association (`fc` 0x10) or reassociation (0x30) response with `status`.
pub fn assoc_resp_from(bssid: &[u8; 6], fc: u8, status: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(1u16 | 1 << 4 | 1 << 10).to_le_bytes());
    b.extend_from_slice(&status.to_le_bytes());
    b.extend_from_slice(&(5u16 | 0xc000).to_le_bytes());
    b.extend(ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]));
    b.extend(ie(50, &[0x30, 0x48, 0x60, 0x6c]));
    b.extend(ht_cap_ie());
    b.extend(wmm_param_ie());
    mgmt_from(bssid, fc, &b)
}

pub fn eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&dst);
    e.extend_from_slice(&src);
    e.extend_from_slice(&ethertype.to_be_bytes());
    e.extend_from_slice(payload);
    e
}

/// A deterministic "random" source for the SNonce.
pub fn test_rng(b: &mut [u8]) {
    use std::sync::atomic::{AtomicU8, Ordering};
    static N: AtomicU8 = AtomicU8::new(0x40);
    for x in b.iter_mut() {
        *x = N.fetch_add(1, Ordering::Relaxed);
    }
}

/// The chip's key table as the driver wrote it (`RTW_SEC_WRITE_REG` then `RTW_SEC_CMD_REG`
/// writes in the trace): entry -> its eight words.
pub fn cam(c: &chip::Chip<Model>) -> HashMap<u8, [u32; 8]> {
    let mut t: HashMap<u8, [u32; 8]> = HashMap::new();
    let mut content = 0u32;
    for o in &c.hw.bus.trace {
        if let Op::W(a, 4, v) = o {
            if *a as u32 == regs::RTW_SEC_WRITE_REG {
                content = *v;
            } else if *a as u32 == regs::RTW_SEC_CMD_REG {
                assert_ne!(v & regs::RTW_SEC_CMD_WRITE_ENABLE, 0);
                assert_ne!(v & regs::RTW_SEC_CMD_POLLING, 0);
                let addr = v & 0xffff;
                t.entry((addr >> 3) as u8).or_insert([0; 8])[(addr & 7) as usize] = content;
            }
        }
    }
    t
}

/// A key table entry: valid, key ID, type, group, address, key (16 bytes).
pub fn cam_entry(w: &[u32; 8]) -> (bool, u8, u8, bool, [u8; 6], [u8; 16]) {
    let mut key = [0u8; 16];
    for i in 0..4 {
        key[4 * i..4 * i + 4].copy_from_slice(&w[2 + i].to_le_bytes());
    }
    let a0 = w[0].to_le_bytes();
    let a1 = w[1].to_le_bytes();
    (w[0] & 1 << 15 != 0, (w[0] & 3) as u8, ((w[0] >> 2) & 7) as u8, w[0] & 1 << 6 != 0, [a0[2], a0[3], a1[0], a1[1], a1[2], a1[3]], key)
}

/// The valid pairwise key in the table (entry, key).
pub fn cam_pairwise(c: &chip::Chip<Model>) -> Option<(u8, [u8; 16])> {
    cam(c).iter().map(|(i, w)| (*i, cam_entry(w))).find(|(_, e)| e.0 && !e.3).map(|(i, e)| (i, e.5))
}

/// "The air": what the chip sends for packet `pkt` (descriptor and frame): with
/// `sec_type` 3 the chip takes the CCMP header the driver wrote (its packet number), its
/// pairwise key from the key table, encrypts and appends the MIC.
pub fn air(c: &chip::Chip<Model>, pkt: &[u8]) -> Vec<u8> {
    let f = frame_of(pkt);
    if sec_type(pkt) == 0 {
        return f.to_vec();
    }
    assert_eq!(sec_type(pkt), 3, "CCMP");
    assert_ne!(f[1] & 0x40, 0, "the Protected bit is the driver's");
    let hl = crypto::data_hdr_len(f).unwrap();
    let (pn, kid) = crypto::ccmp_pn(&f[hl..hl + 8]).expect("CCMP header with ExtIV");
    assert_eq!(kid, 0);
    let mut plain = f[..hl].to_vec();
    plain.extend_from_slice(&f[hl + 8..]);
    let (_, tk) = cam_pairwise(c).expect("a pairwise key in the key table");
    crypto::ccmp_encrypt(&tk, &plain, pn, 0).unwrap()
}

/// The chip's receive form of a CCMP frame: decrypted, the header, CCMP header and MIC
/// left in place (`rtw_rx_query_rx_desc`'s `decrypted`; mac80211 strips them).
pub fn chip_rx_form(enc: &[u8], tk: &[u8; 16]) -> Vec<u8> {
    let hl = crypto::data_hdr_len(enc).unwrap();
    let (plain, _, _) = crypto::ccmp_decrypt(tk, enc).expect("the chip decrypts");
    let mut out = enc[..hl + 8].to_vec();
    out.extend_from_slice(&plain[hl..]);
    out.extend_from_slice(&enc[enc.len() - 8..]);
    out
}

// ---------------------------------------------------------------------------------------
// the scripted WPA3 access point: SAE (its own `sae::Sae`, the exchange being symmetric),
// the AKM 8 (or AKM 2 with PMF) authenticator, GTK + IGTK, protected management frames
// ---------------------------------------------------------------------------------------

/// The access point's own "random" source (another sequence than the station's).
pub fn ap_rng(b: &mut [u8]) {
    use std::sync::atomic::{AtomicU8, Ordering};
    static N: AtomicU8 = AtomicU8::new(0x90);
    for x in b.iter_mut() {
        *x = N.fetch_add(3, Ordering::Relaxed);
    }
}

pub const IGTK: [u8; 16] = [0x5a; 16];
pub const IGTK_ID: u16 = 4;

pub struct Ap3 {
    pub bssid: [u8; 6],
    pub ch: u8,
    pub signal: i8,
    /// Message 1 carries this key data (a PMKID KDE).
    pub msg1_data: Vec<u8>,
    pub pass: Vec<u8>,
    /// AKMs advertised (8: SAE, 2: PSK).
    pub akms: Vec<u8>,
    pub caps: u16,
    pub h2e: bool,
    pub rsn: Vec<u8>,
    pub sae: Option<sae::Sae>,
    /// The method the station uses: SAE (AKM 8) or PSK (AKM 2).
    pub sae_akm: bool,
    pub pmk: [u8; 32],
    pub pmkid: Option<[u8; 16]>,
    pub anonce: [u8; 32],
    pub replay: u64,
    pub ptk: Option<eapol::Ptk>,
    pub gtk: Vec<u8>,
    pub ipn: u64,
    pub pn: u64,
    pub seq: u16,
    pub protect: bool,
    /// The RSN element of the association request (message 2 must repeat it).
    pub assoc_rsn: Option<Vec<u8>>,
    /// Silent to commits (a lost exchange).
    pub deaf: bool,
    /// The pairwise key in use for frames (the new one only after message 4).
    pub tk_in_use: Option<[u8; 16]>,
    /// Message 3 carries an RSNXE (default: when the beacon has one) / this RSN body.
    pub msg3_rsnxe: Option<Vec<u8>>,
    pub msg3_rsn: Option<Vec<u8>>,
    /// More KDEs in message 3 (Transition Disable).
    pub msg3_extra: Vec<u8>,
}

impl Ap3 {
    pub fn new(pass: &[u8], akms: &[u8], caps: u16, h2e: bool) -> Ap3 {
        let rsn = rsn_body(ieee80211::CIPHER_CCMP, &[ieee80211::CIPHER_CCMP], akms, caps);
        let mut rsn = rsn;
        // group management cipher BIP-CMAC-128 (after an empty PMKID list)
        if caps & 0x80 != 0 {
            rsn.extend_from_slice(&[0, 0, 0x00, 0x0f, 0xac, 6]);
        }
        Ap3 { bssid: AP, ch: 6, signal: -40, msg1_data: Vec::new(), pass: pass.to_vec(), akms: akms.to_vec(), caps, h2e, rsn, sae: None, sae_akm: true, pmk: [0; 32], pmkid: None, anonce: [0x33; 32], replay: 0, ptk: None, gtk: (0..16).map(|i| 0xb0 + i as u8).collect(), ipn: 10, pn: 0, seq: 0, protect: false, assoc_rsn: None, deaf: false, tk_in_use: None, msg3_rsnxe: if h2e { Some(vec![0x20]) } else { None }, msg3_rsn: None, msg3_extra: Vec::new() }
    }

    pub fn beacon(&self) -> Vec<u8> {
        let mut b = beacon_from(&self.bssid, self.ch, Some(&self.rsn), false);
        if self.h2e {
            b.extend(ie(244, &[0x20]));
        }
        b
    }

    pub fn entry(&self) -> scan::Entry {
        scan::Entry { bss: ieee80211::parse(&self.beacon()).expect("beacon parses"), signal: self.signal, tuned: self.ch, frames: 1 }
    }

    /// The station's SAE authentication frame: our answers (commit and confirm after its
    /// commit; nothing after its confirm, which completes the exchange here).
    pub fn on_sae(&mut self, f: &[u8]) -> Vec<Vec<u8>> {
        assert_eq!(f[0], 0xb0);
        let mut body = f[24..].to_vec();
        assert_eq!(u16::from_le_bytes([body[0], body[1]]), sae::ALG_SAE);
        // (an anti-clogging token before the scalar, hunting and pecking: taken off)
        if !self.h2e && body[2] == 1 && body.len() > 8 + 96 {
            let tl = body.len() - 8 - 96;
            body.drain(8..8 + tl);
        }
        let body = &body[..];
        let seq = u16::from_le_bytes([body[2], body[3]]);
        if self.deaf {
            return vec![];
        }
        if seq == 1 {
            let pt = if self.h2e { sae::derive_pt(SSID, &self.pass, None) } else { None };
            let mut r = |b: &mut [u8]| ap_rng(b);
            let mut s = sae::Sae::new(self.bssid, ME, &self.pass, pt.as_ref(), &mut r).expect("AP's PWE");
            let commit = s.commit_frame();
            let step = s.on_frame(body);
            let sae::Step::Send(confirm) = step else { panic!("the AP takes the station's commit: {:?}", step) };
            self.sae = Some(s);
            vec![mgmt_from(&self.bssid, 0xb0, &commit), mgmt_from(&self.bssid, 0xb0, &confirm)]
        } else {
            let s = self.sae.as_mut().expect("commit first");
            if s.on_frame(body) == sae::Step::Done {
                let k = s.keys.as_ref().unwrap();
                self.pmk = k.pmk;
                self.pmkid = Some(k.pmkid);
            }
            vec![]
        }
    }

    /// Checks the association request (its RSN element kept for message 2).
    pub fn on_assoc_req(&mut self, f: &[u8]) {
        assert!(f[0] == 0x00 || f[0] == 0x20, "an association or reassociation request");
        let e = elements(&f[if f[0] == 0x20 { 34 } else { 28 }..]);
        let rsn = e.iter().find(|x| x.0 == 48).expect("RSN element").1.clone();
        let mut full = vec![48, rsn.len() as u8];
        full.extend_from_slice(&rsn);
        // w29-w: message 2 repeats the request's RSNXE too (12.7.6.3; hostapd checks it)
        if let Some(x) = e.iter().find(|x| x.0 == 244) {
            full.push(244);
            full.push(x.1.len() as u8);
            full.extend_from_slice(&x.1);
        }
        self.assoc_rsn = Some(full);
    }

    pub fn version(&self) -> u16 {
        if self.sae_akm {
            0
        } else {
            eapol::VERSION_AES
        }
    }

    pub fn key(&self, info: u16, replay: u64, nonce: &[u8; 32], rsc: u64, data: &[u8], kck: Option<&[u8; 16]>) -> Vec<u8> {
        if self.sae_akm {
            let mut f = eapol::build_key(2, info, 16, replay, nonce, rsc, data, None);
            if let Some(k) = kck {
                let m = eapol::mic_cmac(k, &f);
                f[eapol::EAPOL_HDR + 77..eapol::EAPOL_HDR + 93].copy_from_slice(&m);
            }
            f
        } else {
            eapol::build_key(2, info, 16, replay, nonce, rsc, data, kck)
        }
    }

    pub fn mic(&self, kck: &[u8; 16], f: &[u8]) -> [u8; 16] {
        if self.sae_akm {
            eapol::mic_cmac(kck, f)
        } else {
            eapol::mic(kck, f)
        }
    }

    pub fn data(&mut self, payload: &[u8], ethertype: u16, protect: bool) -> Vec<u8> {
        let mut f = vec![0x08, 0x02, 0, 0];
        f.extend_from_slice(&ME);
        f.extend_from_slice(&self.bssid);
        f.extend_from_slice(&self.bssid);
        f.extend_from_slice(&(self.seq << 4).to_le_bytes());
        self.seq = (self.seq + 1) & 0xfff;
        f.extend_from_slice(&data::SNAP);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        if !protect {
            return f;
        }
        self.pn += 1;
        crypto::ccmp_encrypt(&self.tk(), &f, self.pn, 0).unwrap()
    }

    pub fn msg1(&mut self) -> Vec<u8> {
        self.replay += 1;
        let v = self.version();
        let d = self.msg1_data.clone();
        let f = self.key(v | eapol::KI_PAIRWISE | eapol::KI_ACK, self.replay, &self.anonce.clone(), 0, &d, None);
        let p = self.protect;
        self.data(&f, eapol::ETHERTYPE_EAPOL, p)
    }

    pub fn on_msg2(&mut self, k: &[u8]) -> bool {
        let Some(k) = eapol::parse_key(k) else { return false };
        if k.info != self.version() | eapol::KI_PAIRWISE | eapol::KI_MIC || k.replay != self.replay {
            return false;
        }
        let ptk = if self.sae_akm { eapol::derive_ptk_sha256(&self.pmk, &self.bssid, &ME, &self.anonce, &k.nonce) } else { eapol::derive_ptk(&self.pmk, &self.bssid, &ME, &self.anonce, &k.nonce) };
        if self.mic(&ptk.kck, k.raw) != k.mic {
            return false;
        }
        assert_eq!(Some(k.data.to_vec()), self.assoc_rsn, "message 2 repeats the association's RSN element (and RSNXE)");
        self.ptk = Some(ptk);
        true
    }

    pub fn msg3_with(&mut self, igtk: bool) -> Vec<u8> {
        self.replay += 1;
        let mut d = ie(48, self.msg3_rsn.as_ref().unwrap_or(&self.rsn));
        if let Some(x) = &self.msg3_rsnxe {
            d.extend(ie(244, x));
        }
        d.extend_from_slice(&self.msg3_extra);
        let mut g = vec![0xdd, 22, 0x00, 0x0f, 0xac, 1, 1, 0];
        g.extend_from_slice(&self.gtk);
        d.extend(g);
        if igtk {
            let mut k = vec![0xdd, 28, 0x00, 0x0f, 0xac, 9];
            k.extend_from_slice(&IGTK_ID.to_le_bytes());
            k.extend_from_slice(&self.ipn.to_le_bytes()[..6]);
            k.extend_from_slice(&IGTK);
            d.extend(k);
        }
        if d.len() % 8 != 0 || d.len() < 16 {
            d.push(0xdd);
            while d.len() % 8 != 0 || d.len() < 16 {
                d.push(0);
            }
        }
        let ptk = self.ptk.as_ref().unwrap();
        let data = crypto::key_wrap(&ptk.kek, &d).unwrap();
        let kck = ptk.kck;
        let info = self.version() | eapol::KI_PAIRWISE | eapol::KI_INSTALL | eapol::KI_ACK | eapol::KI_MIC | eapol::KI_SECURE | eapol::KI_ENCRYPTED;
        let f = self.key(info, self.replay, &self.anonce.clone(), 0, &data, Some(&kck));
        let p = self.protect;
        self.data(&f, eapol::ETHERTYPE_EAPOL, p)
    }

    pub fn on_msg4(&mut self, k: &[u8]) -> bool {
        let Some(k) = eapol::parse_key(k) else { return false };
        let kck = self.ptk.as_ref().unwrap().kck;
        let ok = k.info == self.version() | eapol::KI_PAIRWISE | eapol::KI_MIC | eapol::KI_SECURE && k.replay == self.replay && self.mic(&kck, k.raw) == k.mic;
        if ok {
            self.protect = true;
            self.tk_in_use = Some(self.ptk.as_ref().unwrap().tk);
            self.pn = 0;
        }
        ok
    }

    pub fn tk(&self) -> [u8; 16] {
        self.tk_in_use.unwrap_or_else(|| self.ptk.as_ref().unwrap().tk)
    }

    /// A management frame for us from the AP, CCMP-protected with the PTK (the software
    /// receive form: still encrypted).
    pub fn protected_mgmt(&mut self, fc: u8, body: &[u8]) -> Vec<u8> {
        self.pn += 1;
        crypto::ccmp_encrypt(&self.tk(), &mgmt_from(&self.bssid, fc, body), self.pn, 0).unwrap()
    }

    /// A protected management frame of the station's, decrypted.
    pub fn open_mgmt(&self, f: &[u8]) -> (Vec<u8>, u64) {
        assert_ne!(f[1] & 0x40, 0, "protected");
        let (p, pn, _) = crypto::ccmp_decrypt(&self.tk(), f).expect("the AP decrypts it");
        (p, pn)
    }
}

/// The information elements of `b`: (id, body).
pub fn elements(mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut v = Vec::new();
    while b.len() >= 2 && b.len() >= 2 + b[1] as usize {
        v.push((b[0], b[2..2 + b[1] as usize].to_vec()));
        b = &b[2 + b[1] as usize..];
    }
    v
}

/// The EAPOL payloads of the station's data frames since `from` (in the clear before the
/// pairwise key, else decrypted with the AP's TK).
pub fn sta_eapol3(c: &chip::Chip<Model>, ap: &Ap3, from: usize) -> Vec<Vec<u8>> {
    sent(c, from)
        .into_iter()
        .filter(|p| qsel(p) < 16)
        .filter_map(|p| {
            let f = air(c, &p);
            let plain = if f[1] & 0x40 != 0 { crypto::ccmp_decrypt(&ap.tk(), &f).or_else(|| crypto::ccmp_decrypt(&ap.ptk.as_ref().unwrap().tk, &f)).expect("the AP decrypts it").0 } else { f };
            let hl = crypto::data_hdr_len(&plain).unwrap();
            (plain[hl + 6..hl + 8] == eapol::ETHERTYPE_EAPOL.to_be_bytes()).then(|| plain[hl + 8..].to_vec())
        })
        .collect()
}

pub fn link3() -> (chip::Chip<Model>, link::Link) {
    eapol::set_policy(eapol::Policy::FULL);
    let c = bring_up();
    let mut l = link::Link::new(ME, 512);
    l.rng = test_rng;
    assert!(l.set_secret(SSID, PASS));
    (c, l)
}

/// Runs the SAE exchange (the station's commit already sent since trace position `at`):
/// true if it finished (the association request sent).
pub fn sae_exchange(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap3, at: usize, now: u64) -> bool {
    let out = mgmt_sent(c, at);
    let commit = out.iter().rev().find(|f| f[0] == 0xb0).expect("our SAE commit").clone();
    let answers = ap.on_sae(&commit);
    let at = c.hw.bus.trace.len();
    for a in &answers {
        l.on_frame(c, a, Some(-40), now);
    }
    let out = mgmt_sent(c, at);
    if let Some(conf) = out.iter().find(|f| f[0] == 0xb0) {
        ap.on_sae(conf);
    }
    match out.iter().find(|f| f[0] == 0x00 || f[0] == 0x20) {
        Some(req) => {
            ap.on_assoc_req(req);
            true
        }
        None => false,
    }
}

/// The 4-way handshake (AKM 8 or 2) with message 3 carrying the IGTK if `igtk`.
pub fn handshake3(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap3, igtk: bool, now: u64) -> bool {
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    l.on_frame_rx(c, &m1, None, false, now);
    let out = sta_eapol3(c, ap, at);
    if out.len() != 1 || !ap.on_msg2(&out[0]) {
        return false;
    }
    let at = c.hw.bus.trace.len();
    let m3 = ap.msg3_with(igtk);
    l.on_frame_rx(c, &m3, None, false, now + 10);
    let out = sta_eapol3(c, ap, at);
    out.len() == 1 && ap.on_msg4(&out[0])
}

/// Joins `ap` with SAE and runs the handshake: the link is up with PMF.
pub fn wpa3_up(ap: &mut Ap3) -> (chip::Chip<Model>, link::Link) {
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).expect("connect");
    assert!(sae_exchange(&mut c, &mut l, ap, at, 1010), "{:?}", l.log);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(l.connected(), "{:?}", l.log);
    assert!(handshake3(&mut c, &mut l, ap, true, 1100), "{:?}", l.log);
    assert!(l.authorized(), "{:?}", l.log);
    assert!(l.pmf_active());
    (c, l)
}

pub fn status(l: &link::Link) -> String {
    let mut s = String::new();
    l.status(&mut s, 5000);
    s
}

