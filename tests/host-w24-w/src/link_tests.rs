//! Group 24-W: the link against a scripted WPA3 access point (SAE, AKM 8, PMF), at the
//! chip seam as group 22-F's WPA2 tests (helpers copied from host-w22-f).
#![allow(clippy::all, dead_code)]

use std::collections::HashMap;

use crate::model::{efuse_image, Model, Op};
use crate::*;

// ---------------------------------------------------------------------------------------
// helpers (the chip, frames: as in host-w21-w)
// ---------------------------------------------------------------------------------------

const ME: [u8; 6] = [0x98, 0x48, 0x27, 0x12, 0x34, 0x56];
const AP: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const HOST: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const SSID: &[u8] = b"hydra-ap";
const PASS: &[u8] = b"hydra-passphrase";

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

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

fn dw(pkt: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([pkt[4 * i], pkt[4 * i + 1], pkt[4 * i + 2], pkt[4 * i + 3]])
}

fn qsel(pkt: &[u8]) -> u32 {
    (dw(pkt, 1) >> 8) & 0x1f
}

fn sec_type(pkt: &[u8]) -> u32 {
    (dw(pkt, 1) >> 22) & 3
}

fn frame_of(pkt: &[u8]) -> &[u8] {
    let off = ((dw(pkt, 0) >> 16) & 0xff) as usize;
    let size = (dw(pkt, 0) & 0xffff) as usize;
    &pkt[off..off + size]
}

/// Frame packets (data and management, not H2C or firmware) since trace position `from`.
fn sent(c: &chip::Chip<Model>, from: usize) -> Vec<Vec<u8>> {
    c.hw.bus.trace[from..]
        .iter()
        .filter_map(|o| if let Op::Bulk(_, d) = o { Some(d.clone()) } else { None })
        .filter(|d| qsel(d) < 16 || qsel(d) == txdesc::QSEL_MGMT)
        .collect()
}

fn mgmt_sent(c: &chip::Chip<Model>, from: usize) -> Vec<Vec<u8>> {
    sent(c, from).into_iter().filter(|p| qsel(p) == txdesc::QSEL_MGMT).map(|p| frame_of(&p).to_vec()).collect()
}

fn ie(id: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![id, body.len() as u8];
    v.extend_from_slice(body);
    v
}

fn wmm_param_ie() -> Vec<u8> {
    let mut b = vec![0x00, 0x50, 0xf2, 2, 1, 1, 0x01, 0];
    b.extend_from_slice(&[0x03, 0xa4, 0, 0]);
    b.extend_from_slice(&[0x27, 0xa4, 0, 0]);
    b.extend_from_slice(&[0x42, 0x43, 94, 0]);
    b.extend_from_slice(&[0x62, 0x32, 47, 0]);
    ie(221, &b)
}

fn ht_cap_ie() -> Vec<u8> {
    let mut b = [0u8; 26];
    b[0..2].copy_from_slice(&(0x002cu16 | 1 << 5).to_le_bytes());
    b[2] = 0x17;
    b[3] = 0xff;
    ie(45, &b)
}

/// An RSN element body: version 1, group cipher, pairwise ciphers, AKMs, capabilities.
fn rsn_body(group: u8, pairwise: &[u8], akms: &[u8], caps: u16) -> Vec<u8> {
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
fn beacon(rsn: Option<&[u8]>, wpa1: bool) -> Vec<u8> {
    let mut f = vec![0x80, 0, 0, 0];
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&[0x10, 0]);
    f.extend_from_slice(&[0; 8]);
    f.extend_from_slice(&100u16.to_le_bytes());
    let cap: u16 = 1 | 1 << 10 | if rsn.is_some() || wpa1 { 1 << 4 } else { 0 };
    f.extend_from_slice(&cap.to_le_bytes());
    f.extend(ie(0, SSID));
    f.extend(ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]));
    f.extend(ie(50, &[0x30, 0x48, 0x60, 0x6c]));
    f.extend(ie(3, &[6]));
    if let Some(r) = rsn {
        f.extend(ie(48, r));
    }
    if wpa1 {
        f.extend(ie(221, &[0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2]));
    }
    f.extend(ht_cap_ie());
    let mut op = [0u8; 22];
    op[0] = 6;
    f.extend(ie(61, &op));
    f.extend(wmm_param_ie());
    f
}

fn bss(rsn: Option<&[u8]>) -> ieee80211::Bss {
    ieee80211::parse(&beacon(rsn, false)).expect("beacon parses")
}

fn entry(rsn: Option<&[u8]>) -> scan::Entry {
    scan::Entry { bss: bss(rsn), signal: -40, tuned: 6, frames: 1 }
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

fn auth_resp() -> Vec<u8> {
    mgmt(0xb0, &[0, 0, 2, 0, 0, 0])
}

fn assoc_resp() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(1u16 | 1 << 4 | 1 << 10).to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&(5u16 | 0xc000).to_le_bytes());
    b.extend(ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]));
    b.extend(ie(50, &[0x30, 0x48, 0x60, 0x6c]));
    b.extend(ht_cap_ie());
    b.extend(wmm_param_ie());
    mgmt(0x10, &b)
}

fn eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&dst);
    e.extend_from_slice(&src);
    e.extend_from_slice(&ethertype.to_be_bytes());
    e.extend_from_slice(payload);
    e
}

/// A deterministic "random" source for the SNonce.
fn test_rng(b: &mut [u8]) {
    use std::sync::atomic::{AtomicU8, Ordering};
    static N: AtomicU8 = AtomicU8::new(0x40);
    for x in b.iter_mut() {
        *x = N.fetch_add(1, Ordering::Relaxed);
    }
}

/// The chip's key table as the driver wrote it (`RTW_SEC_WRITE_REG` then `RTW_SEC_CMD_REG`
/// writes in the trace): entry -> its eight words.
fn cam(c: &chip::Chip<Model>) -> HashMap<u8, [u32; 8]> {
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
fn cam_entry(w: &[u32; 8]) -> (bool, u8, u8, bool, [u8; 6], [u8; 16]) {
    let mut key = [0u8; 16];
    for i in 0..4 {
        key[4 * i..4 * i + 4].copy_from_slice(&w[2 + i].to_le_bytes());
    }
    let a0 = w[0].to_le_bytes();
    let a1 = w[1].to_le_bytes();
    (w[0] & 1 << 15 != 0, (w[0] & 3) as u8, ((w[0] >> 2) & 7) as u8, w[0] & 1 << 6 != 0, [a0[2], a0[3], a1[0], a1[1], a1[2], a1[3]], key)
}

/// The valid pairwise key in the table (entry, key).
fn cam_pairwise(c: &chip::Chip<Model>) -> Option<(u8, [u8; 16])> {
    cam(c).iter().map(|(i, w)| (*i, cam_entry(w))).find(|(_, e)| e.0 && !e.3).map(|(i, e)| (i, e.5))
}

/// "The air": what the chip sends for packet `pkt` (descriptor and frame): with
/// `sec_type` 3 the chip takes the CCMP header the driver wrote (its packet number), its
/// pairwise key from the key table, encrypts and appends the MIC.
fn air(c: &chip::Chip<Model>, pkt: &[u8]) -> Vec<u8> {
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
fn chip_rx_form(enc: &[u8], tk: &[u8; 16]) -> Vec<u8> {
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
fn ap_rng(b: &mut [u8]) {
    use std::sync::atomic::{AtomicU8, Ordering};
    static N: AtomicU8 = AtomicU8::new(0x90);
    for x in b.iter_mut() {
        *x = N.fetch_add(3, Ordering::Relaxed);
    }
}

const IGTK: [u8; 16] = [0x5a; 16];
const IGTK_ID: u16 = 4;

struct Ap3 {
    pass: Vec<u8>,
    /// AKMs advertised (8: SAE, 2: PSK).
    akms: Vec<u8>,
    caps: u16,
    h2e: bool,
    rsn: Vec<u8>,
    sae: Option<sae::Sae>,
    /// The method the station uses: SAE (AKM 8) or PSK (AKM 2).
    sae_akm: bool,
    pmk: [u8; 32],
    pmkid: Option<[u8; 16]>,
    anonce: [u8; 32],
    replay: u64,
    ptk: Option<eapol::Ptk>,
    gtk: Vec<u8>,
    ipn: u64,
    pn: u64,
    seq: u16,
    protect: bool,
    /// The RSN element of the association request (message 2 must repeat it).
    assoc_rsn: Option<Vec<u8>>,
    /// Silent to commits (a lost exchange).
    deaf: bool,
    /// The pairwise key in use for frames (the new one only after message 4).
    tk_in_use: Option<[u8; 16]>,
    /// Message 3 carries an RSNXE (default: when the beacon has one) / this RSN body.
    msg3_rsnxe: Option<Vec<u8>>,
    msg3_rsn: Option<Vec<u8>>,
    /// More KDEs in message 3 (Transition Disable).
    msg3_extra: Vec<u8>,
}

impl Ap3 {
    fn new(pass: &[u8], akms: &[u8], caps: u16, h2e: bool) -> Ap3 {
        let rsn = rsn_body(ieee80211::CIPHER_CCMP, &[ieee80211::CIPHER_CCMP], akms, caps);
        let mut rsn = rsn;
        // group management cipher BIP-CMAC-128 (after an empty PMKID list)
        if caps & 0x80 != 0 {
            rsn.extend_from_slice(&[0, 0, 0x00, 0x0f, 0xac, 6]);
        }
        Ap3 { pass: pass.to_vec(), akms: akms.to_vec(), caps, h2e, rsn, sae: None, sae_akm: true, pmk: [0; 32], pmkid: None, anonce: [0x33; 32], replay: 0, ptk: None, gtk: (0..16).map(|i| 0xb0 + i as u8).collect(), ipn: 10, pn: 0, seq: 0, protect: false, assoc_rsn: None, deaf: false, tk_in_use: None, msg3_rsnxe: if h2e { Some(vec![0x20]) } else { None }, msg3_rsn: None, msg3_extra: Vec::new() }
    }

    fn beacon(&self) -> Vec<u8> {
        let mut b = beacon(Some(&self.rsn), false);
        if self.h2e {
            b.extend(ie(244, &[0x20]));
        }
        b
    }

    fn entry(&self) -> scan::Entry {
        scan::Entry { bss: ieee80211::parse(&self.beacon()).expect("beacon parses"), signal: -40, tuned: 6, frames: 1 }
    }

    /// The station's SAE authentication frame: our answers (commit and confirm after its
    /// commit; nothing after its confirm, which completes the exchange here).
    fn on_sae(&mut self, f: &[u8]) -> Vec<Vec<u8>> {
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
            let mut s = sae::Sae::new(AP, ME, &self.pass, pt.as_ref(), &mut r).expect("AP's PWE");
            let commit = s.commit_frame();
            let step = s.on_frame(body);
            let sae::Step::Send(confirm) = step else { panic!("the AP takes the station's commit: {:?}", step) };
            self.sae = Some(s);
            vec![mgmt(0xb0, &commit), mgmt(0xb0, &confirm)]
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
    fn on_assoc_req(&mut self, f: &[u8]) {
        assert_eq!(f[0], 0x00);
        let e = elements(&f[28..]);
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

    fn version(&self) -> u16 {
        if self.sae_akm {
            0
        } else {
            eapol::VERSION_AES
        }
    }

    fn key(&self, info: u16, replay: u64, nonce: &[u8; 32], rsc: u64, data: &[u8], kck: Option<&[u8; 16]>) -> Vec<u8> {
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

    fn mic(&self, kck: &[u8; 16], f: &[u8]) -> [u8; 16] {
        if self.sae_akm {
            eapol::mic_cmac(kck, f)
        } else {
            eapol::mic(kck, f)
        }
    }

    fn data(&mut self, payload: &[u8], ethertype: u16, protect: bool) -> Vec<u8> {
        let mut f = vec![0x08, 0x02, 0, 0];
        f.extend_from_slice(&ME);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&AP);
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

    fn msg1(&mut self) -> Vec<u8> {
        self.replay += 1;
        let v = self.version();
        let f = self.key(v | eapol::KI_PAIRWISE | eapol::KI_ACK, self.replay, &self.anonce.clone(), 0, &[], None);
        let p = self.protect;
        self.data(&f, eapol::ETHERTYPE_EAPOL, p)
    }

    fn on_msg2(&mut self, k: &[u8]) -> bool {
        let Some(k) = eapol::parse_key(k) else { return false };
        if k.info != self.version() | eapol::KI_PAIRWISE | eapol::KI_MIC || k.replay != self.replay {
            return false;
        }
        let ptk = if self.sae_akm { eapol::derive_ptk_sha256(&self.pmk, &AP, &ME, &self.anonce, &k.nonce) } else { eapol::derive_ptk(&self.pmk, &AP, &ME, &self.anonce, &k.nonce) };
        if self.mic(&ptk.kck, k.raw) != k.mic {
            return false;
        }
        assert_eq!(Some(k.data.to_vec()), self.assoc_rsn, "message 2 repeats the association's RSN element (and RSNXE)");
        self.ptk = Some(ptk);
        true
    }

    fn msg3_with(&mut self, igtk: bool) -> Vec<u8> {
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

    fn on_msg4(&mut self, k: &[u8]) -> bool {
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

    fn tk(&self) -> [u8; 16] {
        self.tk_in_use.unwrap_or_else(|| self.ptk.as_ref().unwrap().tk)
    }

    /// A management frame for us from the AP, CCMP-protected with the PTK (the software
    /// receive form: still encrypted).
    fn protected_mgmt(&mut self, fc: u8, body: &[u8]) -> Vec<u8> {
        self.pn += 1;
        crypto::ccmp_encrypt(&self.tk(), &mgmt(fc, body), self.pn, 0).unwrap()
    }

    /// A protected management frame of the station's, decrypted.
    fn open_mgmt(&self, f: &[u8]) -> (Vec<u8>, u64) {
        assert_ne!(f[1] & 0x40, 0, "protected");
        let (p, pn, _) = crypto::ccmp_decrypt(&self.tk(), f).expect("the AP decrypts it");
        (p, pn)
    }
}

/// The information elements of `b`: (id, body).
fn elements(mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut v = Vec::new();
    while b.len() >= 2 && b.len() >= 2 + b[1] as usize {
        v.push((b[0], b[2..2 + b[1] as usize].to_vec()));
        b = &b[2 + b[1] as usize..];
    }
    v
}

/// The EAPOL payloads of the station's data frames since `from` (in the clear before the
/// pairwise key, else decrypted with the AP's TK).
fn sta_eapol3(c: &chip::Chip<Model>, ap: &Ap3, from: usize) -> Vec<Vec<u8>> {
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

fn link3() -> (chip::Chip<Model>, link::Link) {
    eapol::set_policy(eapol::Policy::FULL);
    let c = bring_up();
    let mut l = link::Link::new(ME, 512);
    l.rng = test_rng;
    assert!(l.set_secret(SSID, PASS));
    (c, l)
}

/// Runs the SAE exchange (the station's commit already sent since trace position `at`):
/// true if it finished (the association request sent).
fn sae_exchange(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap3, at: usize, now: u64) -> bool {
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
    match out.iter().find(|f| f[0] == 0x00) {
        Some(req) => {
            ap.on_assoc_req(req);
            true
        }
        None => false,
    }
}

/// The 4-way handshake (AKM 8 or 2) with message 3 carrying the IGTK if `igtk`.
fn handshake3(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap3, igtk: bool, now: u64) -> bool {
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
fn wpa3_up(ap: &mut Ap3) -> (chip::Chip<Model>, link::Link) {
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

fn status(l: &link::Link) -> String {
    let mut s = String::new();
    l.status(&mut s, 5000);
    s
}

// ---------------------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------------------

#[test]
fn wpa3_sae_join_end_to_end() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).expect("connect");
    // the first frame: an SAE commit (algorithm 3, sequence 1, status 0: hunting and pecking)
    let out = mgmt_sent(&c, at);
    assert_eq!(out.len(), 1);
    assert_eq!(&out[0][24..30], &[3, 0, 1, 0, 0, 0]);
    assert_eq!(&out[0][30..32], &19u16.to_le_bytes());
    assert_eq!(out[0].len(), 24 + 6 + 2 + 32 + 64);
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010), "{:?}", l.log);
    assert!(ap.pmkid.is_some(), "the AP accepted our confirm");
    assert!(l.log.iter().any(|x| x.contains("SAE authentication done (hunting and pecking, group 19)")), "{:?}", l.log);
    // the association request: AKM 8, MFPC + MFPR, the PMKID of the exchange
    let rsn = ap.assoc_rsn.clone().unwrap();
    assert_eq!(&rsn[2 + 14..2 + 18], &[0x00, 0x0f, 0xac, 8]);
    assert_eq!(u16::from_le_bytes([rsn[20], rsn[21]]), 0xc0);
    assert_eq!(&rsn[22..24], &[1, 0]);
    assert_eq!(&rsn[24..40], &ap.pmkid.unwrap());
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(l.connected() && !l.authorized());
    // AKM 8's handshake (version 0, AES-CMAC MICs, SHA-256 KDF) with GTK and IGTK
    assert!(handshake3(&mut c, &mut l, &mut ap, true, 1100), "{:?}", l.log);
    assert!(l.authorized());
    assert!(l.pmf_active());
    let t = cam(&c);
    let p = cam_entry(&t[&4]);
    assert_eq!(p, (true, 0, sec::CAM_AES, false, AP, ap.tk()));
    assert!(l.log.iter().any(|x| x.contains("WPA3-SAE 4-way handshake done") && x.contains("PMF on (IGTK 4)")), "{:?}", l.log);
    let s = status(&l);
    assert!(s.contains("pmf: required (active), IGTK 4"), "{}", s);
    // no secret in the log or the status
    let pmk_hex = hexs(&ap.pmk);
    for line in l.log.iter().chain(std::iter::once(&s)) {
        assert!(!line.contains(&pmk_hex[..16]) && !line.contains("hydra-passphrase"), "{}", line);
    }
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

#[test]
fn wpa3_h2e_chosen_by_rsnxe() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, true);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).expect("connect");
    let out = mgmt_sent(&c, at);
    assert_eq!(&out[0][24..30], &[3, 0, 1, 0, 126, 0], "status 126: hash-to-element");
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010), "{:?}", l.log);
    assert!(l.log.iter().any(|x| x.contains("SAE authentication done (hash-to-element")), "{:?}", l.log);
    // our association request carries the RSNXE with the H2E bit
    let req = mgmt_sent(&c, at).into_iter().find(|f| f[0] == 0).unwrap();
    assert!(elements(&req[28..]).iter().any(|e| e.0 == 244 && e.1 == vec![0x20]));
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(handshake3(&mut c, &mut l, &mut ap, true, 1100), "{:?}", l.log);
    assert!(l.authorized());
}

#[test]
fn wpa3_anti_clogging_through_the_link() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).expect("connect");
    let first = mgmt_sent(&c, at)[0].clone();
    // the AP asks for a token: status 76, group 19, the token
    let token = [0xc7u8; 32];
    let mut b = vec![3, 0, 1, 0, 76, 0, 19, 0];
    b.extend_from_slice(&token);
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &mgmt(0xb0, &b), Some(-40), 1005);
    let again = mgmt_sent(&c, at);
    assert_eq!(again.len(), 1);
    // the same commit with the token between group and scalar
    assert_eq!(&again[0][24..32], &first[24..32]);
    assert_eq!(&again[0][32..64], &token);
    assert_eq!(&again[0][64..], &first[32..]);
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010), "{:?}", l.log);
}

#[test]
fn wpa3_wrong_password_is_doubted_after_two_tries_never_wiped() {
    let mut ap = Ap3::new(b"another-password", &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    let mut now = 1000;
    for round in 0..2 {
        let at = c.hw.bus.trace.len();
        l.connect(&mut c, &ap.entry(), now).expect("connect");
        assert!(!sae_exchange(&mut c, &mut l, &mut ap, at, now + 10), "no association with a wrong password");
        assert!(ap.pmkid.is_none());
        // our confirm goes again, then the exchange fails
        let at = c.hw.bus.trace.len();
        for i in 1..=4 {
            l.tick(&mut c, now + 10 + 610 * i);
        }
        let resent = mgmt_sent(&c, at).iter().filter(|f| f[0] == 0xb0 && f[26] == 2).count();
        assert_eq!(resent, 3, "the confirm is sent again three times");
        assert!(!l.joining() && !l.connected(), "{:?}", l.log);
        assert!(l.log.iter().any(|x| x.contains("SAE confirm failed \u{2014} the password may be wrong")), "{:?}", l.log);
        assert!(!l.need_key && l.rejoin_ms.is_some(), "{:?}", l.log);
        assert_eq!(l.pw_doubt, round == 1);
        now += 5000;
    }
    // review 2: never wiped for SAE; doubted (pw_doubt=1 for hydra-nm); a new one clears it
    assert!(!l.need_key && l.psk.is_some(), "{:?}", l.log);
    assert!(l.pw_doubt);
    assert!(l.set_secret(SSID, b"another-password"));
    assert!(!l.pw_doubt);
    assert!(!l.log.iter().any(|x| x.contains("refused our handshake twice in a row")), "{:?}", l.log);
}

#[test]
fn transition_network_prefers_sae_and_falls_back_to_psk() {
    // WPA2/WPA3 transition: AKMs 2 and 8, PMF capable (MFPC only)
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).expect("connect");
    assert_eq!(&mgmt_sent(&c, at)[0][24..26], &[3, 0], "SAE first");
    // the AP does not do SAE (status 13, algorithm not supported)
    l.on_frame(&mut c, &mgmt(0xb0, &[3, 0, 1, 0, 13, 0]), Some(-40), 1010);
    assert!(!l.joining());
    assert!(l.sae_failed.is_some_and(|(b, _)| b == AP));
    assert_eq!(l.rejoin_ms, Some(500));
    assert!(!l.need_key);
    // the next join: open authentication and WPA2-PSK (with PMF, the AP being capable)
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 2000).expect("connect");
    assert!(l.log.iter().any(|x| x == "SAE failed on this WPA2/WPA3 transition network: falling back to WPA2-PSK"), "{:?}", l.log);
    let out = mgmt_sent(&c, at);
    assert_eq!(&out[0][24..30], &[0, 0, 1, 0, 0, 0]);
    l.on_frame(&mut c, &auth_resp(), Some(-40), 2010);
    let req = mgmt_sent(&c, at).into_iter().find(|f| f[0] == 0).unwrap();
    ap.on_assoc_req(&req);
    let rsn = ap.assoc_rsn.clone().unwrap();
    assert_eq!(&rsn[2 + 14..2 + 18], &[0x00, 0x0f, 0xac, 2], "AKM 2");
    assert_eq!(u16::from_le_bytes([rsn[20], rsn[21]]), 0x80, "MFPC");
    assert!(!elements(&req[28..]).iter().any(|e| e.0 == 244), "no RSNXE for PSK");
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 2020);
    ap.sae_akm = false;
    ap.pmk = crypto::psk_pmk(PASS, SSID);
    assert!(handshake3(&mut c, &mut l, &mut ap, true, 2100), "{:?}", l.log);
    assert!(l.authorized() && l.pmf_active());
    assert!(l.sae_fallback);
    assert!(l.log.iter().any(|x| x.contains("WPA2 4-way handshake done") && x.contains("PMF on (IGTK 4); SAE had failed: WPA2-PSK fallback")), "{:?}", l.log);
    let s = status(&l);
    assert!(s.contains("pmf: capable (active)") && s.contains("sae: failed on this WPA2/WPA3 network; joined with WPA2-PSK"), "{}", s);
}

#[test]
fn transition_network_joins_with_sae_when_it_works() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
    let (_c, l) = wpa3_up(&mut ap);
    assert!(!l.sae_fallback);
    assert!(status(&l).contains("pmf: capable (active)"));
}

#[test]
fn pmf_needs_the_igtk_in_message_3() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).expect("connect");
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010));
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(!handshake3(&mut c, &mut l, &mut ap, false, 1100));
    assert!(!l.authorized());
    assert!(l.log.iter().any(|x| x.contains("no integrity group key (IGTK)")), "{:?}", l.log);
}

#[test]
fn pmf_protected_deauthentication_is_honoured() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = wpa3_up(&mut ap);
    let f = ap.protected_mgmt(0xc0, &3u16.to_le_bytes());
    l.on_frame_rx(&mut c, &f, None, false, 2000);
    assert!(!l.connected(), "{:?}", l.log);
    assert_eq!(l.pmf_n.protected_rx, 1);
}

#[test]
fn pmf_chip_decrypted_deauthentication_is_honoured() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = wpa3_up(&mut ap);
    let enc = ap.protected_mgmt(0xc0, &3u16.to_le_bytes());
    // the chip's form: header, CCMP header, plaintext, MIC
    let (plain, _, _) = crypto::ccmp_decrypt(&ap.tk(), &enc).unwrap();
    let mut f = enc[..32].to_vec();
    f.extend_from_slice(&plain[24..]);
    f.extend_from_slice(&enc[enc.len() - 8..]);
    l.on_frame_rx(&mut c, &f, None, true, 2000);
    assert!(!l.connected(), "{:?}", l.log);
}

#[test]
fn pmf_unprotected_deauthentication_starts_an_sa_query() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = wpa3_up(&mut ap);
    // a forged deauthentication (in the clear): ignored, an SA Query goes out, protected
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &mgmt(0xc0, &7u16.to_le_bytes()), None, 2000);
    assert!(l.connected() && l.authorized(), "{:?}", l.log);
    let pk = sent(&c, at);
    assert_eq!(pk.len(), 1);
    assert_eq!(qsel(&pk[0]), txdesc::QSEL_MGMT);
    assert_eq!(sec_type(&pk[0]), 0, "management frames are encrypted in software");
    let (q, pn1) = ap.open_mgmt(frame_of(&pk[0]));
    assert_eq!(&q[24..26], &[8, 0], "SA Query request");
    let id = [q[26], q[27]];
    // the AP answers (protected): the query is done, the link stays
    let r = ap.protected_mgmt(0xd0, &[8, 1, id[0], id[1]]);
    l.on_frame_rx(&mut c, &r, None, false, 2050);
    assert!(l.connected());
    assert!(l.log.iter().any(|x| x.contains("SA Query answered")), "{:?}", l.log);
    l.tick(&mut c, 4000);
    assert!(l.connected(), "{:?}", l.log);
    // a second forged one, and no answer: retries every 206 ms, then the link goes
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &mgmt(0xa0, &7u16.to_le_bytes()), None, 5000);
    let b = ap.beacon();
    for t in (5000..6100).step_by(50) {
        l.on_frame(&mut c, &b, Some(-40), t);
        l.tick(&mut c, t);
    }
    let mut qs: Vec<_> = mgmt_sent(&c, at).into_iter().map(|f| ap.open_mgmt(&f)).collect();
    // (the last: our own deauthentication on leaving, protected too)
    let last = qs.pop().unwrap();
    assert_eq!(last.0[0], 0xc0);
    assert!(qs.len() >= 4, "{}", qs.len());
    assert!(qs.iter().all(|(q, pn)| q[24] == 8 && q[25] == 0 && *pn > pn1));
    assert!(!l.connected(), "{:?}", l.log);
    assert!(l.last_error.contains("disassociation (unprotected) and no answer to our SA Query"), "{}", l.last_error);
    assert_eq!(l.pmf_n.sa_started, 2);
    assert_eq!(l.pmf_n.sa_ok, 1);
}

#[test]
fn pmf_answers_sa_queries_and_drops_replays() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = wpa3_up(&mut ap);
    let at = c.hw.bus.trace.len();
    let q = ap.protected_mgmt(0xd0, &[8, 0, 0x12, 0x34]);
    l.on_frame_rx(&mut c, &q, None, false, 2000);
    let out = mgmt_sent(&c, at);
    assert_eq!(out.len(), 1);
    let (r, _) = ap.open_mgmt(&out[0]);
    assert_eq!(&r[24..28], &[8, 1, 0x12, 0x34]);
    assert_eq!(&r[4..10], &AP);
    // the same frame again (its packet number used): dropped, not answered
    let at = c.hw.bus.trace.len();
    l.on_frame_rx(&mut c, &q, None, false, 2010);
    assert!(mgmt_sent(&c, at).is_empty());
    // an unprotected SA Query request: dropped
    l.on_frame(&mut c, &mgmt(0xd0, &[8, 0, 0x55, 0x66]), None, 2020);
    assert!(mgmt_sent(&c, at).is_empty());
    assert_eq!(l.pmf_n.sa_answered, 1);
    assert!(l.pmf_n.dropped >= 2);
    assert!(l.connected());
}

#[test]
fn pmf_broadcast_deauthentication_needs_bip() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = wpa3_up(&mut ap);
    let d = crate::tests::bcast_deauth(AP);
    // without an MMIE: dropped
    l.on_frame(&mut c, &d, None, 2000);
    assert!(l.connected());
    // a bad MIC: dropped
    let mut bad = pmf::bip_protect(&IGTK, IGTK_ID, ap.ipn + 1, &d);
    let n = bad.len();
    bad[n - 1] ^= 1;
    l.on_frame(&mut c, &bad, None, 2010);
    assert!(l.connected());
    // an old IPN (the one of message 3): dropped
    let old = pmf::bip_protect(&IGTK, IGTK_ID, ap.ipn, &d);
    l.on_frame(&mut c, &old, None, 2020);
    assert!(l.connected());
    // another key ID: dropped
    let other = pmf::bip_protect(&IGTK, 5, ap.ipn + 1, &d);
    l.on_frame(&mut c, &other, None, 2030);
    assert!(l.connected());
    assert_eq!(l.pmf_n.bip_ok, 0);
    // a good one: honoured
    let good = pmf::bip_protect(&IGTK, IGTK_ID, ap.ipn + 1, &d);
    l.on_frame(&mut c, &good, None, 2040);
    assert!(!l.connected(), "{:?}", l.log);
    assert_eq!(l.pmf_n.bip_ok, 1);
}

#[test]
fn pmf_association_comeback_status_30() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).expect("connect");
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010));
    // status 30 with a Timeout Interval element (type 3, 500 TU)
    let mut b = Vec::new();
    b.extend_from_slice(&(1u16 | 1 << 4).to_le_bytes());
    b.extend_from_slice(&30u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    let mut ti = vec![3];
    ti.extend_from_slice(&500u32.to_le_bytes());
    b.extend(ie(56, &ti));
    l.on_frame(&mut c, &mgmt(0x10, &b), Some(-40), 1020);
    assert!(l.joining(), "{:?}", l.log);
    assert!(l.log.iter().any(|x| x.contains("status 30") && x.contains("512 ms")), "{:?}", l.log);
    let at = c.hw.bus.trace.len();
    l.tick(&mut c, 1300);
    assert!(mgmt_sent(&c, at).is_empty(), "not before the comeback time");
    l.tick(&mut c, 1540);
    let again = mgmt_sent(&c, at);
    assert_eq!(again.len(), 1);
    assert_eq!(again[0][0], 0x00, "the association request again");
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1600);
    assert!(l.connected());
    assert!(handshake3(&mut c, &mut l, &mut ap, true, 1700), "{:?}", l.log);
}

#[test]
fn policy_knobs_and_info_caps() {
    let sae_only = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, true).entry().bss;
    let trans = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false).entry().bss;
    let full = eapol::Policy::FULL;
    let no_sae = eapol::Policy { sae: false, pmf: true };
    let no_pmf = eapol::Policy { sae: true, pmf: false };
    let s = eapol::choose_with(&sae_only, &full).unwrap();
    assert!(s.is_sae() && s.pmf() && s.pmf_required());
    assert!(matches!(s, eapol::Sec::Sae { h2e: true, .. }));
    let t = eapol::choose_with(&trans, &full).unwrap();
    assert!(t.is_sae() && t.pmf() && !t.pmf_required());
    let t2 = eapol::choose_with(&trans, &no_sae).unwrap();
    assert!(!t2.is_sae() && t2.pmf());
    assert_eq!(t2.akm(), ieee80211::AKM_PSK);
    assert!(eapol::choose_with(&sae_only, &no_sae).unwrap_err().starts_with("WPA3 not supported yet"));
    // PMF required and PMF off: refused
    assert!(eapol::choose_with(&sae_only, &no_pmf).is_err());
    let t3 = eapol::choose_with(&trans, &no_pmf).unwrap();
    assert!(t3.is_sae() && !t3.pmf());
    assert!(eapol::caps_words(&full).contains("sae") && eapol::caps_words(&full).contains("pmf"));
    assert!(!eapol::caps_words(&eapol::Policy::WPA2).contains("sae"));
}

#[test]
fn info_text_has_caps_method_and_pmf() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
    let (_c, l) = wpa3_up(&mut ap);
    let caps = eapol::caps_words(&eapol::Policy::FULL);
    let i = ctl::Info { link: "authorized", bss: l.sta.bss.as_ref(), caps, akm: l.sec.map(|s| s.word()), pmf: l.sec.map(|s| s.pmf()), sae_fallback: l.sae_fallback, ..ctl::Info::default() };
    let t = ctl::info(&i);
    assert!(t.contains(&format!("caps={}\n", caps)), "{}", t);
    assert!(t.contains("akm=sae\n") && t.contains("pmf=1\n") && !t.contains("sae_fallback"), "{}", t);
    // an older driver (no caps): no caps line
    let t = ctl::info(&ctl::Info::default());
    assert!(!t.contains("caps="));
}

// ---------------------------------------------------------------------------------------
// review 1
// ---------------------------------------------------------------------------------------

/// Ticks through the SAE retries until the exchange gives up (4 tries of 600 ms).
fn sae_give_up(c: &mut chip::Chip<Model>, l: &mut link::Link, from: u64) {
    for i in 1..=5 {
        l.tick(c, from + 610 * i);
    }
    assert!(!l.joining(), "{:?}", l.log);
}

fn fell_back(l: &link::Link) -> bool {
    l.log.iter().any(|x| x.contains("is joined with WPA2-PSK next"))
}

/// The first frame of the next join: SAE (true) or open authentication.
fn next_join_is_sae(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &Ap3, now: u64) -> bool {
    let at = c.hw.bus.trace.len();
    l.connect(c, &ap.entry(), now).expect("connect");
    let f = mgmt_sent(c, at)[0].clone();
    f[24..26] == [3, 0]
}

#[test]
fn review1_fallback_only_when_the_ap_does_not_do_sae() {
    let trans = || Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
    // a refusal with another status: no fallback (a forged one must not downgrade us)
    let ap = trans();
    let (mut c, mut l) = link3();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    l.on_frame(&mut c, &mgmt(0xb0, &[3, 0, 1, 0, 1, 0]), Some(-40), 1010);
    assert!(!fell_back(&l) && l.sae_failed.is_none(), "{:?}", l.log);
    assert!(next_join_is_sae(&mut c, &mut l, &ap, 2000));
    // an anti-clogging loop: no fallback
    for i in 0..4 {
        l.on_frame(&mut c, &mgmt(0xb0, &[3, 0, 1, 0, 76, 0, 19, 0, 1, 2, 3, i]), Some(-40), 2010 + i as u64);
    }
    assert!(!l.joining() && !fell_back(&l), "{:?}", l.log);
    // our confirm unanswered (the AP does SAE): no fallback
    let mut ap2 = trans();
    ap2.pass = b"other-password".to_vec();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap2.entry(), 3000).unwrap();
    assert!(!sae_exchange(&mut c, &mut l, &mut ap2, at, 3010));
    sae_give_up(&mut c, &mut l, 3010);
    assert!(!fell_back(&l), "{:?}", l.log);
    // no answer at all to the commit: fallback
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 9000).unwrap();
    let _ = at;
    sae_give_up(&mut c, &mut l, 9000);
    assert!(fell_back(&l), "{:?}", l.log);
    assert!(!next_join_is_sae(&mut c, &mut l, &ap, 13000), "PSK after no answer");
    // ... for 5 minutes, then SAE again
    l.disconnect(&mut c, "test");
    assert!(next_join_is_sae(&mut c, &mut l, &ap, 13000 + link::SAE_FALLBACK_MS + 1));
}

#[test]
fn review1_never_fall_back_on_a_strict_network() {
    // MFPR in a beacon offering SAE and PSK: never PSK
    let ap = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    l.on_frame(&mut c, &mgmt(0xb0, &[3, 0, 1, 0, 13, 0]), Some(-40), 1010);
    assert!(!fell_back(&l), "{:?}", l.log);
    assert!(next_join_is_sae(&mut c, &mut l, &ap, 2000));
    // an SSID once heard WPA3-only: a later "transition" beacon (forged) gets SAE only
    let (mut c, mut l) = link3();
    l.note_bss(&Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false).entry().bss);
    let spoof = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
    l.connect(&mut c, &spoof.entry(), 1000).unwrap();
    sae_give_up(&mut c, &mut l, 1000);
    assert!(!fell_back(&l), "{:?}", l.log);
    assert!(next_join_is_sae(&mut c, &mut l, &spoof, 5000));
    // an SSID joined with PMF required: strict from then on
    let mut ap3 = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (_c, l) = wpa3_up(&mut ap3);
    assert!(!l.psk_fallback_ok(&spoof.entry().bss));
}

#[test]
fn review1_forged_commits_do_not_spoil_the_exchange() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    let commit = mgmt_sent(&c, at)[0].clone();
    // an invalid commit (an element off the curve): ignored
    let mut r = |b: &mut [u8]| ap_rng(b);
    let mut evil = sae::Sae::new(AP, ME, b"attacker-pw", None, &mut r).unwrap().commit_frame();
    let mut bad = evil.clone();
    bad[6 + 2 + 32 + 63] ^= 1;
    l.on_frame(&mut c, &mgmt(0xb0, &bad), Some(-40), 1002);
    assert!(l.joining(), "{:?}", l.log);
    // a valid commit from someone without the password: answered, but it does not
    // replace what the real access point sends next
    l.on_frame(&mut c, &mgmt(0xb0, &evil), Some(-40), 1003);
    evil.clear();
    let answers = ap.on_sae(&commit);
    let at = c.hw.bus.trace.len();
    for a in &answers {
        l.on_frame(&mut c, a, Some(-40), 1010);
    }
    let out = mgmt_sent(&c, at);
    let conf = out.iter().find(|f| f[0] == 0xb0).expect("our confirm for the real commit");
    ap.on_sae(conf);
    assert!(ap.pmkid.is_some(), "the AP accepts our confirm");
    assert!(out.iter().any(|f| f[0] == 0x00), "associating: {:?}", l.log);
}

#[test]
fn review1_silence_keeps_the_passphrase_a_bad_confirm_does_not() {
    // a deaf access point after its commit (or a forged commit): no evidence, kept
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    for round in 0..3u64 {
        let now = 1000 + 10_000 * round;
        let at = c.hw.bus.trace.len();
        l.connect(&mut c, &ap.entry(), now).unwrap();
        let commit = mgmt_sent(&c, at)[0].clone();
        let answers = ap.on_sae(&commit);
        l.on_frame(&mut c, &answers[0], Some(-40), now + 5); // its commit only
        sae_give_up(&mut c, &mut l, now + 5);
    }
    assert!(!l.need_key, "{:?}", l.log);
    assert!(l.log.iter().any(|x| x.contains("no SAE confirm from the access point") && x.contains("passphrase is kept")), "{:?}", l.log);
    // a confirm that does not check (another password), twice: doubted, kept (review 2)
    let mut ap = Ap3::new(b"another-password", &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    for round in 0..2u64 {
        let now = 1000 + 10_000 * round;
        let at = c.hw.bus.trace.len();
        l.connect(&mut c, &ap.entry(), now).unwrap();
        assert!(!sae_exchange(&mut c, &mut l, &mut ap, at, now + 5));
        sae_give_up(&mut c, &mut l, now + 5);
    }
    assert!(!l.need_key && l.psk.is_some() && l.pw_doubt, "{:?}", l.log);
}

#[test]
fn review1_message_3_must_repeat_the_rsnxe_and_group_management_cipher() {
    // H2E: message 3 without the RSNXE
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, true);
    ap.msg3_rsnxe = None;
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010));
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(!handshake3(&mut c, &mut l, &mut ap, true, 1100));
    assert!(l.log.iter().any(|x| x.contains("differs from its beacon")), "{:?}", l.log);
    // a beacon with the H2E bit stripped (we join with hunting and pecking), the real
    // access point's message 3 with its RSNXE: refused
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    ap.msg3_rsnxe = Some(vec![0x20]);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010));
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(!handshake3(&mut c, &mut l, &mut ap, true, 1100));
    assert!(!l.authorized());
    // another group management cipher in message 3 (BIP-GMAC-256, 12)
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let mut r = ap.rsn.clone();
    let n = r.len();
    r[n - 1] = 12;
    ap.msg3_rsn = Some(r);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010));
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(!handshake3(&mut c, &mut l, &mut ap, true, 1100));
    assert!(l.log.iter().any(|x| x.contains("differs from its beacon")), "{:?}", l.log);
}

#[test]
fn review1_management_packet_numbers_restart_with_a_new_pairwise_key() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = wpa3_up(&mut ap);
    // management frames up to PN 50 with the first key
    ap.pn = 49;
    let q = ap.protected_mgmt(0xd0, &[8, 0, 1, 1]);
    l.on_frame_rx(&mut c, &q, None, false, 2000);
    assert_eq!(l.pmf_n.sa_answered, 1);
    // a pairwise rekey (the AP's frames under the old key until message 4)
    ap.anonce = [0x44; 32];
    assert!(handshake3(&mut c, &mut l, &mut ap, true, 3000), "{:?}", l.log);
    // the new key's packet numbers start at 1: taken
    let q = ap.protected_mgmt(0xd0, &[8, 0, 2, 2]);
    l.on_frame_rx(&mut c, &q, None, false, 4000);
    assert_eq!(l.pmf_n.sa_answered, 2, "{:?}", l.log);
}

#[test]
fn review1_sae_passwords_outside_wpa2_rules() {
    // 64 hex digits: a PSK for WPA2 and the password itself for SAE
    let hexpw: Vec<u8> = b"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_vec();
    for pw in [hexpw.clone(), b"short".to_vec()] {
        eapol::set_policy(eapol::Policy::FULL);
        let mut ap = Ap3::new(&pw, &[ieee80211::AKM_SAE], 0xc0, false);
        let mut c = bring_up();
        let mut l = link::Link::new(ME, 512);
        l.rng = test_rng;
        assert!(l.set_secret(SSID, &pw));
        let at = c.hw.bus.trace.len();
        l.connect(&mut c, &ap.entry(), 1000).expect("connect");
        assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010), "{:?}", l.log);
        l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
        assert!(handshake3(&mut c, &mut l, &mut ap, true, 1100), "{:?}", l.log);
        assert!(l.authorized());
    }
    // a password too short for WPA2: refused on a WPA2-only network, never a PSK
    let mut c = bring_up();
    let mut l = link::Link::new(ME, 512);
    assert!(l.set_secret(SSID, b"short"));
    let wpa2 = Ap3::new(b"short", &[ieee80211::AKM_PSK], 0, false);
    let e = l.connect(&mut c, &wpa2.entry(), 1000).unwrap_err();
    assert!(e.contains("good for WPA3-SAE only"), "{}", e);
    // nor on a transition network after SAE failed
    let trans = Ap3::new(b"short", &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
    l.connect(&mut c, &trans.entry(), 2000).unwrap();
    sae_give_up(&mut c, &mut l, 2000);
    assert!(next_join_is_sae(&mut c, &mut l, &trans, 6000));
    assert!(!l.set_secret(SSID, &[b'x'; 129]));
}

#[test]
fn review1_each_sa_query_retry_has_a_fresh_id_and_any_answer_counts() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = wpa3_up(&mut ap);
    let at = c.hw.bus.trace.len();
    l.on_frame(&mut c, &mgmt(0xc0, &7u16.to_le_bytes()), None, 2000);
    let b = ap.beacon();
    for t in [2100u64, 2250, 2500] {
        l.on_frame(&mut c, &b, Some(-40), t);
        l.tick(&mut c, t);
    }
    let ids: Vec<[u8; 2]> = mgmt_sent(&c, at).iter().map(|f| ap.open_mgmt(f).0).map(|q| [q[26], q[27]]).collect();
    assert!(ids.len() >= 3, "{:?}", ids);
    for i in 1..ids.len() {
        assert!(!ids[..i].contains(&ids[i]), "a fresh ID each time: {:?}", ids);
    }
    // the answer to the first one arrives late: it counts
    let r = ap.protected_mgmt(0xd0, &[8, 1, ids[0][0], ids[0][1]]);
    l.on_frame_rx(&mut c, &r, None, false, 2600);
    assert_eq!(l.pmf_n.sa_ok, 1);
    l.tick(&mut c, 3500);
    assert!(l.connected());
}

#[test]
fn review1_chip_decrypted_management_frames_are_checked() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = wpa3_up(&mut ap);
    let chip_form = |enc: &[u8], tk: &[u8; 16]| {
        let (plain, _, _) = crypto::ccmp_decrypt(tk, enc).unwrap();
        let mut f = enc[..32].to_vec();
        f.extend_from_slice(&plain[24..]);
        f.extend_from_slice(&enc[enc.len() - 8..]);
        f
    };
    // a "decrypted" deauthentication whose MIC does not check with our key: dropped
    let enc = ap.protected_mgmt(0xc0, &3u16.to_le_bytes());
    let mut f = chip_form(&enc, &ap.tk());
    let n = f.len();
    f[n - 1] ^= 1;
    l.on_frame_rx(&mut c, &f, None, true, 2000);
    assert!(l.connected());
    assert!(l.log.iter().any(|x| x.contains("chip decrypted has no MIC that checks")), "{:?}", l.log);
    // the body changed after the chip's decryption: dropped
    let enc = ap.protected_mgmt(0xc0, &3u16.to_le_bytes());
    let mut f = chip_form(&enc, &ap.tk());
    f[32] ^= 1;
    l.on_frame_rx(&mut c, &f, None, true, 2010);
    assert!(l.connected());
    // a good one (the MIC as received, or left decrypted): honoured
    let enc = ap.protected_mgmt(0xc0, &3u16.to_le_bytes());
    l.on_frame_rx(&mut c, &chip_form(&enc, &ap.tk()), None, true, 2020);
    assert!(!l.connected(), "{:?}", l.log);
}

// ---------------------------------------------------------------------------------------
// review 2
// ---------------------------------------------------------------------------------------

/// A valid SAE commit from someone with another password (a forger), source AP.
fn forged_commit(n: u8) -> Vec<u8> {
    let mut seed = n as u64 * 7919 + 1;
    let mut r = move |b: &mut [u8]| {
        for x in b.iter_mut() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *x = (seed >> 33) as u8;
        }
    };
    let pw = format!("attacker-{}", n);
    mgmt(0xb0, &sae::Sae::new(AP, ME, pw.as_bytes(), None, &mut r).unwrap().commit_frame())
}

#[test]
fn review2_many_forged_commits_do_not_lock_out_the_real_ap() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    let commit = mgmt_sent(&c, at)[0].clone();
    // more forged valid commits than the exchange keeps
    for n in 0..(sae::MAX_PEERS as u8 + 2) {
        l.on_frame(&mut c, &forged_commit(n), Some(-40), 1001 + n as u64);
    }
    assert!(l.joining());
    let answers = ap.on_sae(&commit);
    let at = c.hw.bus.trace.len();
    for a in &answers {
        l.on_frame(&mut c, a, Some(-40), 1020);
    }
    let out = mgmt_sent(&c, at);
    ap.on_sae(out.iter().find(|f| f[0] == 0xb0).expect("our confirm for the real commit"));
    assert!(ap.pmkid.is_some());
    assert!(out.iter().any(|f| f[0] == 0x00), "associating: {:?}", l.log);
}

#[test]
fn review2_forged_confirms_never_wipe_the_password() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    // the real commit, then a forged confirm instead of the real one, twice: doubted, kept
    for round in 0..2u64 {
        let now = 1000 + 10_000 * round;
        let at = c.hw.bus.trace.len();
        l.connect(&mut c, &ap.entry(), now).unwrap();
        let answers = ap.on_sae(&mgmt_sent(&c, at)[0]);
        l.on_frame(&mut c, &answers[0], Some(-40), now + 5);
        let mut forged = vec![3, 0, 2, 0, 0, 0, 1, 0];
        forged.extend_from_slice(&[0x5a; 32]);
        l.on_frame(&mut c, &mgmt(0xb0, &forged), Some(-40), now + 6);
        sae_give_up(&mut c, &mut l, now + 6);
    }
    assert!(l.pw_doubt && !l.need_key && l.psk.as_ref().is_some_and(|p| p.password.is_some()), "{:?}", l.log);
    // with a forged commit besides the real one, a confirm that does not check is no hint
    let (mut c, mut l) = link3();
    for round in 0..3u64 {
        let now = 1000 + 10_000 * round;
        let at = c.hw.bus.trace.len();
        l.connect(&mut c, &ap.entry(), now).unwrap();
        let commit = mgmt_sent(&c, at)[0].clone();
        l.on_frame(&mut c, &forged_commit(9), Some(-40), now + 2);
        let answers = ap.on_sae(&commit);
        l.on_frame(&mut c, &answers[0], Some(-40), now + 5);
        let mut forged = vec![3, 0, 2, 0, 0, 0, 1, 0];
        forged.extend_from_slice(&[0x5a; 32]);
        l.on_frame(&mut c, &mgmt(0xb0, &forged), Some(-40), now + 6);
        sae_give_up(&mut c, &mut l, now + 6);
    }
    assert!(!l.pw_doubt && !l.need_key, "{:?}", l.log);
    // the info text carries pw_doubt for hydra-nm
    let t = ctl::info(&ctl::Info { pw_doubt: true, ..ctl::Info::default() });
    assert!(t.contains("pw_doubt=1\n"));
}

#[test]
fn review2_repeated_commits_get_one_confirm_per_100_ms() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false);
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    let answers = ap.on_sae(&mgmt_sent(&c, at)[0]);
    l.on_frame(&mut c, &answers[0], Some(-40), 1005); // its commit: our confirm
    let at = c.hw.bus.trace.len();
    for t in 0..10 {
        l.on_frame(&mut c, &answers[0], Some(-40), 1010 + t * 5);
    }
    assert_eq!(mgmt_sent(&c, at).len(), 1, "one confirm again within 100 ms");
    l.on_frame(&mut c, &answers[0], Some(-40), 1200);
    assert_eq!(mgmt_sent(&c, at).len(), 2);
    assert!(mgmt_sent(&c, at).iter().all(|f| f[26] == 2));
}

#[test]
fn review2_strict_ssids_evict_the_least_recent_unpinned_only() {
    let mut set = link::StrictSet::default();
    set.add(b"pinned", true);
    set.add(b"old", false);
    for i in 0..link::SAE_STRICT_MAX - 3 {
        set.add(format!("net-{}", i).as_bytes(), false);
    }
    set.add(b"refreshed", false);
    assert_eq!(set.len(), link::SAE_STRICT_MAX);
    // "net-0" is heard again: it becomes the most recent
    set.touch(b"net-0");
    set.add(b"new-1", false);
    assert!(!set.contains(b"old") && set.contains(b"pinned") && set.contains(b"net-0") && set.contains(b"new-1"));
    set.add(b"new-2", false);
    assert!(!set.contains(b"net-1") && set.contains(b"net-0"));
    assert_eq!(set.len(), link::SAE_STRICT_MAX);
    assert!(set.pinned(b"pinned") && !set.pinned(b"net-0"));
    // adding a pinned one again keeps it pinned; an unpinned add does not unpin
    set.add(b"pinned", false);
    assert!(set.pinned(b"pinned"));
    // a full set of pinned ones: an unpinned newcomer is not taken, a pinned one is
    let mut full = link::StrictSet::default();
    for i in 0..link::SAE_STRICT_MAX {
        full.add(format!("p-{}", i).as_bytes(), true);
    }
    full.add(b"x", false);
    assert!(!full.contains(b"x"));
    full.add(b"y", true);
    assert!(full.contains(b"y") && !full.contains(b"p-0"));
}

#[test]
fn review2_transition_disable_pins_the_ssid() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
    ap.msg3_extra = vec![0xdd, 5, 0x50, 0x6f, 0x9a, 0x20, 0x01];
    let (_c, l) = wpa3_up(&mut ap);
    assert!(l.td, "{:?}", l.log);
    assert!(l.sae_strict.pinned(SSID));
    assert!(!l.psk_fallback_ok(&ap.entry().bss), "never WPA2-PSK again");
    assert!(l.log.iter().any(|x| x.contains("Transition Disable")), "{:?}", l.log);
    let i = ctl::Info { link: "authorized", bss: l.sta.bss.as_ref(), td: l.td, ..ctl::Info::default() };
    assert!(ctl::info(&i).contains("td=1\n"));
    // the KDE's parsing: other bits only, truncated, other OUI types
    assert_eq!(eapol::parse_td_kde(&[0xdd, 5, 0x50, 0x6f, 0x9a, 0x20, 0x02]), Some(2));
    assert_eq!(eapol::parse_td_kde(&[0xdd, 4, 0x50, 0x6f, 0x9a, 0x20]), None);
    assert_eq!(eapol::parse_td_kde(&[0xdd, 5, 0x00, 0x0f, 0xac, 0x21, 0x01]), None);
    assert_eq!(eapol::parse_td_kde(&[0xdd, 9, 0x50, 0x6f, 0x9a, 0x20, 0x01]), None);
    // w29-w: wave 24's selector (00-0F-AC:0x20) is no Transition Disable KDE
    assert_eq!(eapol::parse_td_kde(&[0xdd, 5, 0x00, 0x0f, 0xac, 0x20, 0x01]), None);
    // without the KDE: no TD
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
    let (_c, l) = wpa3_up(&mut ap);
    assert!(!l.td && !l.sae_strict.contains(SSID));
}

#[test]
fn review2_rsnxe_mismatch_logs_both_values() {
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, true);
    ap.msg3_rsnxe = None;
    let (mut c, mut l) = link3();
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 1000).unwrap();
    assert!(sae_exchange(&mut c, &mut l, &mut ap, at, 1010));
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(!handshake3(&mut c, &mut l, &mut ap, true, 1100));
    assert!(l.log.iter().any(|x| x == "RSNXE (first octet): beacon 20, message 3 absent"), "{:?}", l.log);
    assert!(l.log.iter().any(|x| x.contains("RSNXE in message 3 differs")), "{:?}", l.log);
    assert!(!l.authorized());
}

#[test]
fn review2_parse_rsnxe_truncated_and_malformed() {
    assert_eq!(eapol::parse_rsnxe(&[244, 1, 0x20]), Some(0x20));
    assert_eq!(eapol::parse_rsnxe(&[244, 0]), Some(0));
    assert_eq!(eapol::parse_rsnxe(&[244, 3, 0x20]), None, "truncated");
    assert_eq!(eapol::parse_rsnxe(&[244]), None);
    assert_eq!(eapol::parse_rsnxe(&[]), None);
    assert_eq!(eapol::parse_rsnxe(&[48, 2, 1, 0, 244, 1, 0x21]), Some(0x21), "after another element");
    assert_eq!(eapol::parse_rsnxe(&[0xdd, 0, 244, 1, 0x20]), None, "after the padding");
    assert_eq!(eapol::parse_rsnxe(&[48, 200, 244, 1, 0x20]), None, "an element running past the end");
    assert_eq!(pmf::SA_IDS_MAX, 5);
}

#[test]
fn review2_ccmp_check_decrypted_accepts_the_t_form() {
    let tk = [0x42u8; 16];
    let mut f = mgmt(0xc0, &3u16.to_le_bytes());
    f[1] = 0;
    let pn = 77u64;
    let enc = crypto::ccmp_encrypt(&tk, &f, pn, 0).unwrap();
    let (plain, _, _) = crypto::ccmp_decrypt(&tk, &enc).unwrap();
    let body = &plain[24..];
    // S0 = AES(tk, A0): flags 1, nonce (0x10 management, A2, PN big-endian), counter 0
    let mut a0 = [0u8; 16];
    a0[0] = 1;
    a0[1] = 0x10;
    a0[2..8].copy_from_slice(&enc[10..16]);
    for i in 0..6 {
        a0[8 + i] = (pn >> (8 * (5 - i))) as u8;
    }
    crypto::Aes128::new(&tk).encrypt(&mut a0);
    let mic_enc = &enc[enc.len() - 8..];
    let t: Vec<u8> = mic_enc.iter().zip(a0.iter()).map(|(m, s)| m ^ s).collect();
    for mic in [mic_enc.to_vec(), t.clone()] {
        let mut chip = enc[..32].to_vec();
        chip.extend_from_slice(body);
        chip.extend_from_slice(&mic);
        let (p, got_pn, _) = crypto::ccmp_check_decrypted(&tk, &chip).expect("checks");
        assert_eq!(got_pn, pn);
        assert_eq!(&p[24..], body);
    }
    // another key: refused in both forms
    let mut chip = enc[..32].to_vec();
    chip.extend_from_slice(body);
    chip.extend_from_slice(&t);
    assert!(crypto::ccmp_check_decrypted(&[0x43; 16], &chip).is_none());
    assert!(crypto::ccmp_check_decrypted(&tk, &chip[..30]).is_none(), "too short");
}

#[test]
fn review2_status_13_77_spoof_falls_back_only_on_a_never_strict_ssid() {
    for status in [13u8, 77] {
        // never strict: falls back (logged)
        let ap = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
        let (mut c, mut l) = link3();
        l.connect(&mut c, &ap.entry(), 1000).unwrap();
        l.on_frame(&mut c, &mgmt(0xb0, &[3, 0, 1, 0, status, 0]), Some(-40), 1010);
        assert!(fell_back(&l), "{} {:?}", status, l.log);
        assert!(!next_join_is_sae(&mut c, &mut l, &ap, 2000));
        assert!(l.log.iter().any(|x| x == "SAE failed on this WPA2/WPA3 transition network: falling back to WPA2-PSK"));
        // strict (heard WPA3-only before): no fallback
        let (mut c, mut l) = link3();
        l.note_bss(&Ap3::new(PASS, &[ieee80211::AKM_SAE], 0xc0, false).entry().bss);
        l.connect(&mut c, &ap.entry(), 1000).unwrap();
        l.on_frame(&mut c, &mgmt(0xb0, &[3, 0, 1, 0, status, 0]), Some(-40), 1010);
        assert!(!fell_back(&l), "{} {:?}", status, l.log);
        assert!(next_join_is_sae(&mut c, &mut l, &ap, 2000));
    }
}

#[test]
fn w29_transition_disable_on_a_psk_link_is_not_applied() {
    // w29-w review 1: a WPA2-PSK link (here: the SAE fallback) that gets the Transition
    // Disable KDE does not pin the SSID strict (the station could not rejoin with PSK)
    let mut ap = Ap3::new(PASS, &[ieee80211::AKM_PSK, ieee80211::AKM_SAE], 0x80, false);
    ap.msg3_extra = vec![0xdd, 5, 0x50, 0x6f, 0x9a, 0x20, 0x01];
    let (mut c, mut l) = link3();
    l.connect(&mut c, &ap.entry(), 1000).expect("connect");
    l.on_frame(&mut c, &mgmt(0xb0, &[3, 0, 1, 0, 13, 0]), Some(-40), 1010);
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &ap.entry(), 2000).expect("connect");
    l.on_frame(&mut c, &auth_resp(), Some(-40), 2010);
    let req = mgmt_sent(&c, at).into_iter().find(|f| f[0] == 0).unwrap();
    ap.on_assoc_req(&req);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 2020);
    ap.sae_akm = false;
    ap.pmk = crypto::psk_pmk(PASS, SSID);
    assert!(handshake3(&mut c, &mut l, &mut ap, true, 2100), "{:?}", l.log);
    assert!(l.authorized());
    assert!(!l.td, "{:?}", l.log);
    assert!(!l.sae_strict.pinned(SSID) && !l.sae_strict.contains(SSID));
    assert!(l.log.iter().any(|x| x.contains("Transition Disable on a WPA2-PSK link: not applied")), "{:?}", l.log);
}
