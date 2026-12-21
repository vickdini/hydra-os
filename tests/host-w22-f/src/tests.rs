//! Group 22-F's host tests: WPA2-PSK in the Wi-Fi driver (step W3). The crypto against
//! published vectors (FIPS 180-4, RFC 2202, IEEE 802.11-2020 J.3/J.4 and the CCMP sample,
//! FIPS 197, RFC 3394, the Michael chain) and against values computed by an independent
//! implementation (Python's hashlib/hmac and the `cryptography` package, noted where used);
//! the supplicant on its own; and a scripted WPA2 access point (a hostapd-like
//! authenticator written here) at the chip seam of group 20-W's register model: every frame
//! the driver sends is taken from the model's bulk OUT trace and "sent over the air" the
//! way the chip would (its CCMP with the key the driver wrote into the key table), every
//! frame of the access point goes in through `Link::on_frame_rx` as the receive path hands
//! it on (decrypted by "the chip", or not, for the software path).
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
// the scripted WPA2 access point (the authenticator's side of IEEE 802.11-2020 12.7.6)
// ---------------------------------------------------------------------------------------

struct Ap {
    pmk: [u8; 32],
    group: u8,
    rsn: Vec<u8>,
    anonce: [u8; 32],
    replay: u64,
    ptk: Option<eapol::Ptk>,
    gtk: Vec<u8>,
    gtk_id: u8,
    /// The AP's packet numbers (pairwise, group) and data sequence number.
    pn: u64,
    gpn: u64,
    seq: u16,
    /// The AP installed the PTK (after message 4): its frames to us are protected.
    protect: bool,
    /// The station's SNonce from the last good message 2.
    snonce: Option<[u8; 32]>,
    /// The TID of the data frames it sends.
    tid: u8,
}

impl Ap {
    fn new(passphrase: &[u8], group: u8) -> Ap {
        let rsn = rsn_body(group, &[ieee80211::CIPHER_CCMP], &[ieee80211::AKM_PSK], 0);
        let gtk: Vec<u8> = (0..if group == ieee80211::CIPHER_TKIP { 32 } else { 16 }).map(|i| 0xa0 + i as u8).collect();
        Ap { pmk: crypto::psk_pmk(passphrase, SSID), group, rsn, anonce: [0x11; 32], replay: 0, ptk: None, gtk, gtk_id: 1, pn: 0, gpn: 100, seq: 0, protect: false, snonce: None, tid: 0 }
    }

    /// A data frame (FromDS) for us from `sa`, with `body` after the SNAP header, in the
    /// form the chip hands it up: `(frame, decrypted)`. `sw`: not decrypted (the software
    /// path gets the encrypted frame).
    fn data(&mut self, da: [u8; 6], sa: [u8; 6], ethertype: u16, payload: &[u8], protect: bool, sw: bool) -> (Vec<u8>, bool) {
        let group = da[0] & 1 != 0;
        let mut f = vec![0x88, 0x02, 0, 0];
        f.extend_from_slice(&da);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&sa);
        f.extend_from_slice(&(self.seq << 4).to_le_bytes());
        self.seq = (self.seq + 1) & 0xfff;
        f.extend_from_slice(&[self.tid, 0]);
        f.extend_from_slice(&data::SNAP);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        if !protect {
            return (f, false);
        }
        let (key, kid, pn) = if group {
            self.gpn += 1;
            (self.gtk[..16].try_into().unwrap(), self.gtk_id, self.gpn)
        } else {
            self.pn += 1;
            (self.ptk.as_ref().unwrap().tk, 0, self.pn)
        };
        let enc = crypto::ccmp_encrypt(&key, &f, pn, kid).unwrap();
        if sw {
            (enc, false)
        } else {
            (chip_rx_form(&enc, &key), true)
        }
    }

    fn eapol_to_sta(&mut self, e: &[u8], sw: bool) -> (Vec<u8>, bool) {
        let p = self.protect;
        self.data(ME, AP, eapol::ETHERTYPE_EAPOL, e, p, sw)
    }

    fn msg1(&mut self) -> Vec<u8> {
        self.replay += 1;
        eapol::build_key(2, eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_ACK, 16, self.replay, &self.anonce, 0, &[], None)
    }

    /// Checks message 2 (MIC with the PTK of its SNonce, our RSN element): the PTK is kept.
    fn on_msg2(&mut self, f: &[u8]) -> bool {
        let Some(k) = eapol::parse_key(f) else { return false };
        if k.info != eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_MIC || k.replay != self.replay {
            return false;
        }
        let ptk = eapol::derive_ptk(&self.pmk, &AP, &ME, &self.anonce, &k.nonce);
        if eapol::mic(&ptk.kck, k.raw) != k.mic {
            return false;
        }
        assert_eq!(k.data, &eapol::rsn_ie(self.group)[..], "message 2 carries the association's RSN element");
        self.snonce = Some(k.nonce);
        self.ptk = Some(ptk);
        true
    }

    fn wrap(&self, mut d: Vec<u8>) -> Vec<u8> {
        if d.len() % 8 != 0 || d.len() < 16 {
            d.push(0xdd);
            while d.len() % 8 != 0 || d.len() < 16 {
                d.push(0);
            }
        }
        crypto::key_wrap(&self.ptk.as_ref().unwrap().kek, &d).unwrap()
    }

    fn gtk_kde(&self) -> Vec<u8> {
        let mut k = vec![0xdd, 6 + self.gtk.len() as u8, 0x00, 0x0f, 0xac, 1, self.gtk_id, 0];
        k.extend_from_slice(&self.gtk);
        k
    }

    fn msg3_with(&mut self, rsn: &[u8]) -> Vec<u8> {
        let info = eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_INSTALL | eapol::KI_ACK | eapol::KI_MIC | eapol::KI_SECURE | eapol::KI_ENCRYPTED;
        self.replay += 1;
        let r = self.replay;
        self.msg3_custom(rsn, info, r)
    }

    /// Message 3 with these key information bits and replay counter (a good MIC).
    fn msg3_custom(&mut self, rsn: &[u8], info: u16, replay: u64) -> Vec<u8> {
        let mut d = ie(48, rsn);
        d.extend(self.gtk_kde());
        let data = self.wrap(d);
        let kck = self.ptk.as_ref().unwrap().kck;
        eapol::build_key(2, info, 16, replay, &self.anonce, self.gpn, &data, Some(&kck))
    }

    fn msg3(&mut self) -> Vec<u8> {
        let r = self.rsn.clone();
        self.msg3_with(&r)
    }

    fn on_msg4(&mut self, f: &[u8]) -> bool {
        let Some(k) = eapol::parse_key(f) else { return false };
        let ok = k.info == eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_MIC | eapol::KI_SECURE && k.replay == self.replay && eapol::mic(&self.ptk.as_ref().unwrap().kck, k.raw) == k.mic && k.data.is_empty();
        if ok {
            self.protect = true;
        }
        ok
    }

    /// Message 4 for the message 3 with replay counter `replay`.
    fn on_msg4_at(&mut self, f: &[u8], replay: u64) -> bool {
        let now = self.replay;
        self.replay = replay;
        let ok = self.on_msg4(f);
        self.replay = now;
        ok
    }

    fn group1(&mut self, id: u8, gtk: Vec<u8>) -> Vec<u8> {
        self.replay += 1;
        self.gtk_id = id;
        self.gtk = gtk;
        self.gpn = 0;
        let data = self.wrap(self.gtk_kde());
        let kck = self.ptk.as_ref().unwrap().kck;
        let info = eapol::VERSION_AES | eapol::KI_ACK | eapol::KI_MIC | eapol::KI_SECURE | eapol::KI_ENCRYPTED;
        eapol::build_key(2, info, self.gtk.len() as u16, self.replay, &[0; 32], 0, &data, Some(&kck))
    }

    fn on_group2(&mut self, f: &[u8]) -> bool {
        let Some(k) = eapol::parse_key(f) else { return false };
        k.info == eapol::VERSION_AES | eapol::KI_MIC | eapol::KI_SECURE && k.replay == self.replay && eapol::mic(&self.ptk.as_ref().unwrap().kck, k.raw) == k.mic
    }

    /// What the AP receives of a frame on the air: decrypted with its PTK if protected;
    /// `(ethertype, payload)` after the SNAP header.
    fn rx(&self, f: &[u8]) -> (u16, Vec<u8>, bool) {
        let protected = f[1] & 0x40 != 0;
        let plain = if protected { crypto::ccmp_decrypt(&self.ptk.as_ref().expect("AP has the PTK").tk, f).expect("the AP decrypts it").0 } else { f.to_vec() };
        let hl = crypto::data_hdr_len(&plain).unwrap();
        assert_eq!(&plain[hl..hl + 6], &data::SNAP);
        (u16::from_be_bytes([plain[hl + 6], plain[hl + 7]]), plain[hl + 8..].to_vec(), protected)
    }
}

/// The EAPOL frames the station sent since `from`, as the AP receives them.
fn sta_eapol(c: &chip::Chip<Model>, ap: &Ap, from: usize) -> Vec<(Vec<u8>, bool, Vec<u8>)> {
    sent(c, from)
        .into_iter()
        .filter(|p| qsel(p) < 16)
        .filter_map(|p| {
            let a = air(c, &p);
            let (t, body, prot) = ap.rx(&a);
            (t == eapol::ETHERTYPE_EAPOL).then_some((body, prot, p))
        })
        .collect()
}

/// A chip and a link associated to the WPA2 access point, the 4-way handshake not run.
fn associated(ap: &Ap, sta_pass: &[u8], sw: bool) -> (chip::Chip<Model>, link::Link) {
    let mut c = bring_up();
    let mut l = link::Link::new(ME, 512);
    l.rng = test_rng;
    l.sw_crypto = sw;
    l.set_psk(SSID, &crypto::psk_pmk(sta_pass, SSID));
    let at = c.hw.bus.trace.len();
    l.connect(&mut c, &entry(Some(&ap.rsn)), 1000).expect("connect");
    l.on_frame(&mut c, &auth_resp(), Some(-40), 1010);
    // the association request carries our RSN element, after the rates, before HT
    let req = mgmt_sent(&c, at).into_iter().find(|f| f[0] == 0x00).expect("association request");
    let rsn = eapol::rsn_ie(ap.group);
    let pos = req.windows(rsn.len()).position(|w| w == rsn).expect("RSN element in the association request");
    let ht = req.windows(2).position(|w| w == [45, 26]).expect("HT capabilities");
    assert!(pos < ht);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(l.connected(), "{:?}", l.log);
    assert!(!l.authorized(), "the port opens only after the handshake");
    (c, l)
}

/// Joins the access point again with the same link (after a failed handshake).
fn associate_again(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &Ap, now: u64) {
    l.connect(c, &entry(Some(&ap.rsn)), now).expect("connect again");
    l.on_frame(c, &auth_resp(), Some(-40), now + 10);
    l.on_frame(c, &assoc_resp(), Some(-40), now + 20);
    assert!(l.connected(), "{:?}", l.log);
}

/// One handshake attempt with a passphrase the access point does not take: message 1, our
/// message 2 (refused), message 1 again `repeats` times, then a deauthentication `reason`.
fn refused_attempt(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap, repeats: u64, reason: u16, now: u64) {
    for i in 0..=repeats {
        let at = c.hw.bus.trace.len();
        let m1 = ap.msg1();
        let (f, d) = ap.eapol_to_sta(&m1, false);
        l.on_frame_rx(c, &f, None, d, now + 900 * i);
        let out = sta_eapol(c, ap, at);
        assert_eq!(out.len(), 1);
        assert!(!ap.on_msg2(&out[0].0), "wrong MIC");
        assert!(l.connected());
    }
    l.on_frame(c, &mgmt(0xc0, &reason.to_le_bytes()), None, now + 900 * repeats + 100);
    assert!(!l.connected());
}

/// Runs the 4-way handshake: true if it finished on both sides.
fn handshake(c: &mut chip::Chip<Model>, l: &mut link::Link, ap: &mut Ap, sw: bool, now: u64) -> bool {
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, sw);
    l.on_frame_rx(c, &f, None, d, now);
    let out = sta_eapol(c, ap, at);
    if out.len() != 1 || !ap.on_msg2(&out[0].0) {
        return false;
    }
    let at = c.hw.bus.trace.len();
    let m3 = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3, sw);
    l.on_frame_rx(c, &f, None, d, now + 10);
    let out = sta_eapol(c, ap, at);
    out.len() == 1 && ap.on_msg4(&out[0].0)
}

fn wpa2_up(sw: bool) -> (chip::Chip<Model>, link::Link, Ap) {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, sw);
    assert!(handshake(&mut c, &mut l, &mut ap, sw, 1100), "{:?}", l.log);
    assert!(l.authorized(), "{:?}", l.log);
    (c, l, ap)
}

// ---------------------------------------------------------------------------------------
// crypto vectors
// ---------------------------------------------------------------------------------------

#[test]
fn sha1_and_hmac_vectors() {
    // FIPS 180-4 examples
    assert_eq!(crypto::sha1(b"abc").to_vec(), hex("a9993e364706816aba3e25717850c26c9cd0d89d"));
    assert_eq!(crypto::sha1(b"").to_vec(), hex("da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    assert_eq!(crypto::sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_vec(), hex("84983e441c3bd26ebaae4aa1f95129e5e54670f1"));
    // streaming in odd pieces gives the same
    let m: Vec<u8> = (0..1000u32).map(|i| (i * 31) as u8).collect();
    let mut s = crypto::Sha1::new();
    for ch in m.chunks(37) {
        s.update(ch);
    }
    assert_eq!(s.finish(), crypto::sha1(&m));
    // RFC 2202 test cases 1, 2 and 6 (a key longer than the block)
    assert_eq!(crypto::hmac_sha1(&[0x0b; 20], &[b"Hi There"]).to_vec(), hex("b617318655057264e28bc0b6fb378c8ef146be00"));
    assert_eq!(crypto::hmac_sha1(b"Jefe", &[b"what do ya want ", b"for nothing?"]).to_vec(), hex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"));
    assert_eq!(crypto::hmac_sha1(&[0xaa; 80], &[b"Test Using Larger Than Block-Size Key - Hash Key First"]).to_vec(), hex("aa4ae5e15272d00e95705637ce8a3b55ed402112"));
}

/// IEEE 802.11-2020 J.4 (PSK mapping), also checked with Python's hashlib.pbkdf2_hmac.
#[test]
fn pmk_vectors() {
    assert_eq!(crypto::psk_pmk(b"password", b"IEEE").to_vec(), hex("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"));
    assert_eq!(crypto::psk_pmk(b"ThisIsAPassword", b"ThisIsASSID").to_vec(), hex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"));
    assert_eq!(crypto::psk_pmk(&[b'a'; 32], &[b'Z'; 32]).to_vec(), hex("becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62"));
    // the test network's (Python)
    assert_eq!(crypto::psk_pmk(PASS, SSID).to_vec(), hex("6d4e26a68c9cd383505fc7547708e3e24dc9629dad2d454ecc2b8f9a9504c56f"));
}

/// IEEE 802.11-2020 J.3.2 (PRF test vector 1), also checked with Python's hmac.
#[test]
fn prf_vector() {
    let mut out = [0u8; 64];
    crypto::prf(&[0x0b; 20], b"prefix", b"Hi There", &mut out);
    assert_eq!(out.to_vec(), hex("bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a"));
}

/// FIPS 197 C.1 and B.
#[test]
fn aes128_vector() {
    let k: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let aes = crypto::Aes128::new(&k);
    let mut b: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
    aes.encrypt(&mut b);
    assert_eq!(b.to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    aes.decrypt(&mut b);
    assert_eq!(b.to_vec(), hex("00112233445566778899aabbccddeeff"));
    let k: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
    let mut b: [u8; 16] = hex("3243f6a8885a308d313198a2e0370734").try_into().unwrap();
    crypto::Aes128::new(&k).encrypt(&mut b);
    assert_eq!(b.to_vec(), hex("3925841d02dc09fbdc118597196a0b32"));
}

/// RFC 3394 4.1 (and a 256-bit key under a 128-bit KEK from Python's `cryptography`).
#[test]
fn key_wrap_vectors() {
    let kek: [u8; 16] = hex("000102030405060708090A0B0C0D0E0F").try_into().unwrap();
    let key = hex("00112233445566778899AABBCCDDEEFF");
    let w = crypto::key_wrap(&kek, &key).unwrap();
    assert_eq!(w, hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"));
    assert_eq!(crypto::key_unwrap(&kek, &w).unwrap(), key);
    let key2 = hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
    let w2 = crypto::key_wrap(&kek, &key2).unwrap();
    assert_eq!(w2, hex("11826840774d993ff9c2fa02cca3cea0e93b1e1cf96361f93ea6dc2f345194e7b30f964c79f9e61d"));
    assert_eq!(crypto::key_unwrap(&kek, &w2).unwrap(), key2);
    // a damaged wrap or a wrong key fails the integrity check
    let mut bad = w.clone();
    bad[10] ^= 1;
    assert!(crypto::key_unwrap(&kek, &bad).is_none());
    assert!(crypto::key_unwrap(&[0; 16], &w).is_none());
    assert!(crypto::key_unwrap(&kek, &w[..16]).is_none());
    assert!(crypto::key_unwrap(&kek, &w[..23]).is_none());
}

/// The CCMP sample of IEEE 802.11 (the encrypted MPDU of the standard's test vector;
/// body and MIC also checked with Python's AESCCM).
#[test]
fn ccmp_vector() {
    let tk: [u8; 16] = hex("c97c1f67ce371185514a8a19f2bdd52f").try_into().unwrap();
    let pn = 0xB503_9776_E70C;
    let mut plain = hex("08 48 c3 2c 0f d2 e1 28 a5 7c 50 30 f1 84 44 08 ab ae a5 b8 fc ba 80 33");
    plain.extend(hex("f8 ba 1a 55 d0 2f 85 ae 96 7b b6 2f b6 cd a8 eb 7e 78 a0 50"));
    plain[1] &= !0x40;
    let want = hex(
        "08 48 c3 2c 0f d2 e1 28 a5 7c 50 30 f1 84 44 08 ab ae a5 b8 fc ba 80 33 0c e7 00 20 76 97 03 b5 f3 d0 a2 fe 9a 3d bf 23 42 a6 43 e4 32 46 e8 0c 3c 04 d0 19 78 45 ce 0b 16 f9 76 23",
    );
    let enc = crypto::ccmp_encrypt(&tk, &plain, pn, 0).unwrap();
    assert_eq!(enc, want);
    let (back, p, kid) = crypto::ccmp_decrypt(&tk, &enc).unwrap();
    assert_eq!((back, p, kid), (plain, pn, 0));
    assert_eq!(crypto::ccmp_header(pn, 0).to_vec(), hex("0c e7 00 20 76 97 03 b5"));
    // changed bits fail the MIC (addresses, sequence fragment, body, MIC)
    for i in [4usize, 10, 16, 30, 40, enc.len() - 1] {
        let mut bad = enc.clone();
        bad[i] ^= 0x01;
        assert!(crypto::ccmp_decrypt(&tk, &bad).is_none(), "byte {}", i);
    }
    let mut retry = enc.clone();
    retry[1] ^= 0x08;
    assert!(crypto::ccmp_decrypt(&tk, &retry).is_some(), "retry is masked in the AAD");
    // QoS data frames round-trip (TID in the nonce and the AAD)
    let mut q = vec![0x88, 0x02, 0, 0];
    q.extend_from_slice(&ME);
    q.extend_from_slice(&AP);
    q.extend_from_slice(&HOST);
    q.extend_from_slice(&[0x10, 0, 5, 0]);
    q.extend_from_slice(b"some data that spans more than one AES block");
    let e = crypto::ccmp_encrypt(&tk, &q, 7, 0).unwrap();
    assert_eq!(e.len(), q.len() + 16);
    assert_eq!(crypto::ccmp_decrypt(&tk, &e).unwrap().0, q);
    let mut other_tid = e.clone();
    other_tid[24] = 6;
    assert!(crypto::ccmp_decrypt(&tk, &other_tid).is_none());
    assert!(crypto::ccmp_decrypt(&tk, &e[..30]).is_none());
}

/// The Michael test vectors of IEEE 802.11 (each MIC is the next key).
#[test]
fn michael_vectors() {
    let chain: [(&str, &[u8], &str); 6] = [
        ("0000000000000000", b"", "82925c1ca1d130b8"),
        ("82925c1ca1d130b8", b"M", "434721ca40639b3f"),
        ("434721ca40639b3f", b"Mi", "e8f9becae97e5d29"),
        ("e8f9becae97e5d29", b"Mic", "90038fc6cf13c1db"),
        ("90038fc6cf13c1db", b"Mich", "d55e100510128986"),
        ("d55e100510128986", b"Michael", "0a942b124ecaa546"),
    ];
    for (k, m, want) in chain {
        let key: [u8; 8] = hex(k).try_into().unwrap();
        assert_eq!(crypto::michael(&key, m).to_vec(), hex(want), "{:?}", m);
    }
    assert_eq!(crypto::tkip_tsc(&[0x12, 0x32, 0x34, 0x20, 1, 2, 3, 4]), Some((0x0403_0201_1234, 0)));
    assert_eq!(crypto::tkip_tsc(&[0x12, 0x32, 0x34, 0x00, 1, 2, 3, 4]), None);
}

/// PTK and message 2's MIC for fixed nonces (values from Python's hmac/hashlib).
#[test]
fn ptk_and_handshake_mic_vector() {
    let pmk: [u8; 32] = crypto::psk_pmk(PASS, SSID);
    let anonce: [u8; 32] = core::array::from_fn(|i| i as u8);
    let snonce: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    let p = eapol::derive_ptk(&pmk, &AP, &ME, &anonce, &snonce);
    let mut all = p.kck.to_vec();
    all.extend_from_slice(&p.kek);
    all.extend_from_slice(&p.tk);
    assert_eq!(all, hex("7b12544a8d19d24671bc8e7aae01e5c0b8a1c2480d22e98e66e44dbaede75b60952ea3566cca29507dde3e5ba77a7ab3"));
    // the same with the addresses and nonces the other way round
    let q = eapol::derive_ptk(&pmk, &ME, &AP, &snonce, &anonce);
    assert_eq!(q.tk, p.tk);
    let m2 = eapol::build_key(1, eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_MIC, 0, 1, &snonce, 0, &eapol::rsn_ie(4), Some(&p.kck));
    let k = eapol::parse_key(&m2).unwrap();
    assert_eq!(k.mic.to_vec(), hex("219fa3e866a524fad949672427c35675"));
    assert_eq!(m2.len(), 4 + 95 + 22);
    assert_eq!(eapol::mic(&p.kck, &m2), k.mic);
}

// ---------------------------------------------------------------------------------------
// which networks, the RSN element, the settings file
// ---------------------------------------------------------------------------------------

#[test]
fn choosing_the_security() {
    use ieee80211::{AKM_8021X, AKM_PSK, AKM_PSK_SHA256, AKM_SAE, CIPHER_CCMP as C, CIPHER_TKIP as T};
    let psk = rsn_body(C, &[C], &[AKM_PSK], 0);
    assert_eq!(eapol::choose(&bss(Some(&psk))), Ok(eapol::Sec::Psk { group: C }));
    assert_eq!(eapol::choose(&bss(None)), Ok(eapol::Sec::Open));
    // WPA2/WPA3 transition (PSK + SAE, PMF capable): joined as WPA2-PSK
    let trans = rsn_body(C, &[C], &[AKM_PSK, AKM_SAE], 1 << 7);
    assert_eq!(eapol::choose(&bss(Some(&trans))), Ok(eapol::Sec::Psk { group: C }));
    // mixed mode: CCMP and TKIP pairwise, TKIP group
    let mixed = rsn_body(T, &[T, C], &[AKM_PSK], 0);
    assert_eq!(eapol::choose(&bss(Some(&mixed))), Ok(eapol::Sec::Psk { group: T }));
    let err = |r: &[u8]| eapol::choose(&bss(Some(r))).unwrap_err();
    assert!(err(&rsn_body(C, &[C], &[AKM_SAE], 1 << 6 | 1 << 7)).contains("WPA3 not supported yet"));
    assert!(err(&rsn_body(T, &[T], &[AKM_PSK], 0)).contains("no CCMP"));
    assert!(err(&rsn_body(C, &[C], &[AKM_8021X], 0)).contains("Enterprise"));
    assert!(err(&rsn_body(C, &[C], &[AKM_PSK_SHA256], 1 << 6 | 1 << 7)).contains("PSK-SHA256"));
    assert!(err(&rsn_body(C, &[C], &[AKM_PSK], 1 << 6 | 1 << 7)).contains("protected management frames"));
    assert!(err(&rsn_body(8, &[C], &[AKM_PSK], 0)).contains("group cipher"));
    let wpa1 = ieee80211::parse(&beacon(None, true)).unwrap();
    assert!(eapol::choose(&wpa1).unwrap_err().contains("WPA (version 1"));
    // the RSN element of the association request
    assert_eq!(eapol::rsn_ie(C).to_vec(), hex("30 14 0100 000fac04 0100 000fac04 0100 000fac02 0000"));
    assert_eq!(eapol::rsn_ie(T)[7], 2);
    // `wifi connect` picks the WPA2 network now; a WPA3-only one says why not
    let mut t = scan::Table::default();
    t.entries.push(entry(Some(&psk)));
    assert!(link::pick(&t, SSID).is_ok());
    let mut t3 = scan::Table::default();
    t3.entries.push(entry(Some(&rsn_body(C, &[C], &[AKM_SAE], 1 << 6 | 1 << 7))));
    assert!(link::pick(&t3, SSID).err().unwrap().contains("WPA3 not supported yet"));
}

#[test]
fn passphrases_and_the_settings_file() {
    assert!(link::passphrase_ok(b"12345678"));
    assert!(!link::passphrase_ok(b"1234567"));
    assert!(link::passphrase_ok(&[b'x'; 63]));
    assert!(!link::passphrase_ok(&[b'x'; 64]));
    assert!(!link::passphrase_ok(b"caf\xc3\xa9 au lait"));
    assert!(link::passphrase_ok(b"with spaces ~!"));
    let h = "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e";
    assert_eq!(link::secret_pmk(h.as_bytes(), b"anything").unwrap().to_vec(), hex(h));
    assert_eq!(link::secret_pmk(b"password", b"IEEE"), Some(crypto::psk_pmk(b"password", b"IEEE")));
    assert_eq!(link::secret_pmk(b"short", b"IEEE"), None);
    assert_eq!(link::secret_pmk(&[b'g'; 64], b"IEEE"), None);
    let conf = b"# home\nssid=My Net\npsk=\"secret pass \"\n";
    assert_eq!(link::parse_conf(conf), Some(b"My Net".to_vec()));
    assert_eq!(link::parse_conf_psk(conf), Some(Ok(b"secret pass ".to_vec())));
    assert_eq!(link::parse_conf_psk(b"ssid=x\npsk=bare words  \r\n"), Some(Ok(b"bare words".to_vec())));
    assert_eq!(link::parse_conf_psk(format!("psk={}\n", h).as_bytes()), Some(Ok(h.as_bytes().to_vec())));
    assert!(link::parse_conf_psk(b"psk=short\n").unwrap().is_err());
    assert_eq!(link::parse_conf_psk(b"#psk=commented out\nssid=x\n"), None);
    assert_eq!(link::parse_conf_psk(b"ssid=x\n"), None);
}

// ---------------------------------------------------------------------------------------
// the 4-way handshake against the scripted access point
// ---------------------------------------------------------------------------------------

#[test]
fn wpa2_join_end_to_end() {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    // before the handshake: data frames are not sent, received ones not delivered
    assert!(!l.send_eth(&mut c, &eth(HOST, ME, 0x0800, b"too early"), 1050));
    let (f, _) = ap.data(ME, HOST, 0x0800, b"early", false, false);
    l.on_frame_rx(&mut c, &f, None, false, 1050);
    assert!(l.rx.is_empty());
    assert_eq!(l.n.unprotected, 1);
    let mut s = String::new();
    l.status(&mut s, 1060);
    assert!(s.contains("security: WPA2-PSK (CCMP), 4-way handshake: waiting for message 1"), "{}", s);
    // message 1 -> message 2 (in the clear, at the lowest rate, MIC good at the AP)
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, false);
    l.on_frame_rx(&mut c, &f, None, d, 1100);
    let out = sta_eapol(&c, &ap, at);
    assert_eq!(out.len(), 1);
    let (m2, prot, pkt) = &out[0];
    assert!(!prot);
    assert_eq!(sec_type(pkt), 0);
    assert_eq!((dw(pkt, 3) >> 8) & 1, 1, "fixed rate");
    assert_eq!(dw(pkt, 4) & 0x7f, 0, "1 Mbit/s");
    assert!(ap.on_msg2(m2), "the AP accepts message 2");
    assert!(l.rx.is_empty(), "EAPOL never goes to net-server");
    assert!(!l.authorized());
    // message 3 -> message 4 (in the clear), then the keys go into the chip
    let at = c.hw.bus.trace.len();
    let m3 = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3, false);
    l.on_frame_rx(&mut c, &f, None, d, 1110);
    let out = sta_eapol(&c, &ap, at);
    assert_eq!(out.len(), 1);
    assert!(!out[0].1, "message 4 goes before the pairwise key is installed");
    assert!(ap.on_msg4(&out[0].0));
    assert!(l.authorized(), "{:?}", l.log);
    // message 4 went out before the key table was written
    let tr = &c.hw.bus.trace[at..];
    let m4_at = tr.iter().position(|o| matches!(o, Op::Bulk(_, d) if qsel(d) < 16)).unwrap();
    let cam_at = tr.iter().position(|o| matches!(o, Op::W(a, 4, _) if *a as u32 == regs::RTW_SEC_CMD_REG)).unwrap();
    assert!(m4_at < cam_at);
    // the key table: pairwise key = the AP's TK, entry 4 (after the default keys), AES, the
    // AP's address; group key in entry 1 (its key ID), broadcast, AES, group
    let t = cam(&c);
    let ptk_tk = ap.ptk.as_ref().unwrap().tk;
    let p = cam_entry(&t[&4]);
    assert_eq!(p, (true, 0, sec::CAM_AES, false, AP, ptk_tk));
    let g = cam_entry(&t[&1]);
    assert_eq!(g, (true, 1, sec::CAM_AES, true, [0xff; 6], ap.gtk[..16].try_into().unwrap()));
    // the words in rtw_sec_write_cam's order: 7 down to 0 (valid last)
    let order: Vec<u32> = c.hw.bus.trace.iter().filter_map(|o| if let Op::W(a, 4, v) = o { (*a as u32 == regs::RTW_SEC_CMD_REG && (v & 0xffff) >> 3 == 4).then_some(v & 7) } else { None }).collect();
    assert_eq!(order, vec![7, 6, 5, 4, 3, 2, 1, 0]);
    let mut s = String::new();
    l.status(&mut s, 5000);
    assert!(s.contains("security: WPA2-PSK (CCMP), keys installed 3 s ago (group key 1, the chip's CCMP)"), "{}", s);
    assert!(l.log.iter().any(|x| x.contains("4-way handshake done")), "{:?}", l.log);
    // never a key or the PMK in the log or the status
    let pmk_hex: String = crypto::psk_pmk(PASS, SSID).iter().map(|b| format!("{:02x}", b)).collect();
    for line in l.log.iter().chain(std::iter::once(&s)) {
        assert!(!line.contains(&pmk_hex[..16]) && !line.contains("hydra-passphrase"), "{}", line);
    }
}

#[test]
fn wpa2_data_both_ways() {
    let (mut c, mut l, mut ap) = wpa2_up(false);
    // out: Protected, CCMP header with packet numbers 1, 2, ..., sec_type 3; the AP decrypts
    let at = c.hw.bus.trace.len();
    assert!(l.send_eth(&mut c, &eth(HOST, ME, 0x0800, b"ping"), 2000));
    assert!(l.send_eth(&mut c, &eth(HOST, ME, 0x0800, b"ping2"), 2000));
    let pk = sent(&c, at);
    assert_eq!(pk.len(), 2);
    let mut pns = Vec::new();
    for p in &pk {
        assert_eq!(sec_type(p), 3);
        let f = frame_of(p);
        assert_eq!(f[1] & 0x40, 0x40);
        pns.push(crypto::ccmp_pn(&f[26..34]).unwrap().0);
        let (t, body, prot) = ap.rx(&air(&c, p));
        assert!(prot);
        assert_eq!(t, 0x0800);
        assert!(body.starts_with(b"ping"));
    }
    // (message 4 was the last frame in the clear; the first protected frame has PN 1)
    assert_eq!(pns, vec![1, 2]);
    // in: pairwise (chip-decrypted) and group frames are delivered without their headers
    let (f, d) = ap.data(ME, HOST, 0x0800, b"pong", true, false);
    l.on_frame_rx(&mut c, &f, None, d, 2001);
    let (f, d) = ap.data([0xff; 6], HOST, 0x0806, b"arp", true, false);
    l.on_frame_rx(&mut c, &f, None, d, 2002);
    let got: Vec<Vec<u8>> = l.rx.drain(..).collect();
    assert_eq!(got, vec![eth(ME, HOST, 0x0800, b"pong"), eth([0xff; 6], HOST, 0x0806, b"arp")]);
    // replays: the same packet number again is dropped; unprotected frames too
    let (f, d) = ap.data(ME, HOST, 0x0800, b"once", true, false);
    l.on_frame_rx(&mut c, &f, None, d, 2003);
    let mut again = f.clone();
    again[1] |= 0x08; // (a retransmission would be a duplicate: a replay keeps no retry bit)
    again[1] &= !0x08;
    l.on_frame_rx(&mut c, &again, None, d, 2004);
    assert_eq!(l.rx.len(), 1);
    assert_eq!(l.n.replays, 1);
    let (f, _) = ap.data(ME, HOST, 0x0800, b"plain", false, false);
    l.on_frame_rx(&mut c, &f, None, false, 2005);
    assert_eq!(l.rx.len(), 1);
    assert_eq!(l.n.unprotected, 1);
    // a frame the chip did not decrypt and that does not decrypt here either
    let (mut f, _) = ap.data(ME, HOST, 0x0800, b"bad", true, true);
    let n = f.len();
    f[n - 1] ^= 1;
    l.on_frame_rx(&mut c, &f, None, false, 2006);
    assert_eq!(l.n.decrypt_errors, 1);
    assert_eq!(l.rx.len(), 1);
    // net-server sees the link once the port is open
    assert!(l.authorized());
    let mut s = String::new();
    l.status(&mut s, 3000);
    assert!(s.contains("protection: "), "{}", s);
    assert!(s.contains("1 replays, 1 unprotected dropped"), "{}", s);
}

/// Packet numbers are checked after the Block Ack reorder window, as IEEE 802.11 orders it:
/// a frame that arrives late but is next in sequence (and packet number) is kept.
#[test]
fn wpa2_replay_check_after_reordering() {
    let (mut c, mut l, mut ap) = wpa2_up(false);
    // ADDBA for TID 0 from the AP's next sequence number
    let ssn = ap.seq;
    let mut b = vec![3, 0, 1];
    b.extend_from_slice(&(1u16 << 1 | 64 << 6).to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&(ssn << 4).to_le_bytes());
    l.on_frame(&mut c, &mgmt(0xd0, &b), None, 2000);
    let (f1, d1) = ap.data(ME, HOST, 0x0800, b"first", true, false); // seq ssn, PN n
    let (f2, d2) = ap.data(ME, HOST, 0x0800, b"second", true, false); // seq ssn+1, PN n+1
    l.on_frame_rx(&mut c, &f2, None, d2, 2001);
    assert!(l.rx.is_empty());
    l.on_frame_rx(&mut c, &f1, None, d1, 2002);
    let got: Vec<Vec<u8>> = l.rx.drain(..).collect();
    assert_eq!(got, vec![eth(ME, HOST, 0x0800, b"first"), eth(ME, HOST, 0x0800, b"second")]);
    assert_eq!(l.n.replays, 0);
}

#[test]
fn wpa2_wrong_passphrase() {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, b"not the passphrase", false);
    // the AP does not accept message 2 and repeats message 1 (hostapd: 4 tries), then
    // deauthenticates (reason 2: no evidence by itself, the repeated message 1 is)
    refused_attempt(&mut c, &mut l, &mut ap, 3, 2, 1100);
    assert!(l.last_error.contains("wrong passphrase? trying once more"), "{}", l.last_error);
    assert!(l.psk.is_some(), "one refused handshake is not enough to give the PMK up (review 1 M3)");
    assert!(!l.need_key);
    assert_eq!(l.rejoin_ms, Some(2000), "tried again soon");
    assert!(!c.tx_on);
    assert_eq!(c.cam_used, 0);
    // the second refused handshake in a row: the PMK is forgotten, wifi connect asks again
    associate_again(&mut c, &mut l, &ap, 10_000);
    refused_attempt(&mut c, &mut l, &mut ap, 3, 2, 10_100);
    assert!(l.last_error.contains("refused our handshake twice in a row"), "{}", l.last_error);
    assert!(l.psk.is_none(), "the refused PMK is forgotten");
    assert!(l.need_key, "wifi connect asks again");
    assert_eq!(c.cam_used, 0);
    // a deauthentication with reason 15 right after our message 2 is evidence too
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, b"not the passphrase", false);
    refused_attempt(&mut c, &mut l, &mut ap, 0, 15, 1100);
    assert_eq!(l.wrong_tries, 1);
    // ... but not one for another reason (spoofable, or the AP restarting): the PMK stays
    // and the count does not grow
    associate_again(&mut c, &mut l, &ap, 10_000);
    refused_attempt(&mut c, &mut l, &mut ap, 0, 3, 10_100);
    assert_eq!(l.wrong_tries, 1);
    assert!(l.psk.is_some());
    assert!(l.last_error.contains("passphrase is kept"), "{}", l.last_error);
    // the right passphrase: the count goes back to 0
    l.set_psk(SSID, &crypto::psk_pmk(PASS, SSID));
    associate_again(&mut c, &mut l, &ap, 20_000);
    assert!(handshake(&mut c, &mut l, &mut ap, false, 20_100));
    assert!(l.authorized());
    assert_eq!(l.wrong_tries, 0);
}

#[test]
fn wpa2_handshake_timeouts() {
    // no message 1 at all: after three waits, deauthentication with reason 15
    let ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let at = c.hw.bus.trace.len();
    // (one long wait for the first message 1, review 1 L9)
    for t in [2020u64, 4020, 6000, 7000] {
        l.on_frame(&mut c, &beacon(Some(&ap.rsn), false), Some(-40), t - 10);
        l.tick(&mut c, t);
        assert!(l.connected(), "still waiting at {} ms", t);
    }
    l.tick(&mut c, 7020);
    assert!(!l.connected());
    let m = mgmt_sent(&c, at);
    let m: Vec<Vec<u8>> = m.into_iter().filter(|f| f[0] == 0xc0).collect();
    assert_eq!(m.len(), 1, "one deauthentication");
    assert_eq!(m[0][0], 0xc0);
    assert_eq!(u16::from_le_bytes([m[0][24], m[0][25]]), 15);
    assert!(l.last_error.contains("did not start the 4-way handshake"), "{}", l.last_error);
    assert!(l.psk.is_some(), "no message 2 was sent: the passphrase stays");
    assert!(!c.tx_on);
    // message 3 lost: message 2 is sent again after a second, then message 3 comes
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, false);
    l.on_frame_rx(&mut c, &f, None, d, 1100);
    l.tick(&mut c, 2100);
    let out = sta_eapol(&c, &ap, at);
    assert_eq!(out.len(), 2, "message 2 twice");
    assert_eq!(out[0].0, out[1].0, "the same message 2 (same SNonce)");
    assert!(ap.on_msg2(&out[1].0));
    let at = c.hw.bus.trace.len();
    let m3 = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3, false);
    l.on_frame_rx(&mut c, &f, None, d, 2200);
    assert!(ap.on_msg4(&sta_eapol(&c, &ap, at)[0].0));
    assert!(l.authorized());
    // no message 3 at all: the handshake times out after message 2, but that is no evidence
    // of a wrong passphrase (review 1 M3): the PMK stays and the join is tried again soon
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, false);
    l.on_frame_rx(&mut c, &f, None, d, 1100);
    for t in [2100u64, 3100, 4100] {
        l.tick(&mut c, t);
    }
    assert!(!l.connected());
    assert!(l.last_error.contains("no message 3") && l.last_error.contains("passphrase is kept"), "{}", l.last_error);
    assert!(l.psk.is_some() && !l.need_key && l.rejoin_ms == Some(2000));
    assert_eq!(l.wrong_tries, 0);
    // message 1 repeated: the SNonce stays, so a message 3 for either message 2 works
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let at = c.hw.bus.trace.len();
    for t in [1100u64, 1500] {
        let m1 = ap.msg1();
        let (f, d) = ap.eapol_to_sta(&m1, false);
        l.on_frame_rx(&mut c, &f, None, d, t);
    }
    let out = sta_eapol(&c, &ap, at);
    assert_eq!(out.len(), 2);
    let n0 = eapol::parse_key(&out[0].0).unwrap().nonce;
    let n1 = eapol::parse_key(&out[1].0).unwrap().nonce;
    assert_eq!(n0, n1);
    assert!(ap.on_msg2(&out[1].0));
    let m3 = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3, false);
    l.on_frame_rx(&mut c, &f, None, d, 1600);
    assert!(l.authorized());
}

#[test]
fn wpa2_replayed_and_retransmitted_message_3() {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, false);
    l.on_frame_rx(&mut c, &f, None, d, 1100);
    assert!(ap.on_msg2(&sta_eapol(&c, &ap, at)[0].0));
    let m3 = ap.msg3();
    let (f3, d3) = ap.eapol_to_sta(&m3, false);
    l.on_frame_rx(&mut c, &f3, None, d3, 1110);
    assert!(l.authorized());
    let cam_writes = |c: &chip::Chip<Model>| c.hw.bus.trace.iter().filter(|o| matches!(o, Op::W(a, 4, _) if *a as u32 == regs::RTW_SEC_CMD_REG)).count();
    let writes = cam_writes(&c);
    // the very same message 3 again (replay counter not grown): ignored, no message 4
    let at = c.hw.bus.trace.len();
    l.on_frame_rx(&mut c, &f3, None, d3, 1200);
    assert!(sta_eapol(&c, &ap, at).is_empty());
    assert_eq!(cam_writes(&c), writes);
    // a retransmission (the AP lost message 4: a higher counter, still in the clear): message
    // 4 again, but the keys are not installed again (KRACK: packet numbers not reset)
    l.send_eth(&mut c, &eth(HOST, ME, 0x0800, b"x"), 1250);
    let m3b = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3b, false);
    let at = c.hw.bus.trace.len();
    l.on_frame_rx(&mut c, &f, None, d, 1300);
    let out = sta_eapol(&c, &ap, at);
    assert_eq!(out.len(), 1);
    assert!(!out[0].1, "message 3 came unprotected: so does message 4 (review 2 L1)");
    assert!(ap.on_msg4(&out[0].0));
    assert_eq!(cam_writes(&c), writes, "no key installed twice");
    // (review 1 L3: a retransmitted message 3 is no rekey)
    assert!(!l.log.iter().any(|x| x.contains("pairwise key renewed")), "{:?}", l.log);
    assert_eq!(l.sup.as_ref().unwrap().ptk_rekeys, 0);
    let at = c.hw.bus.trace.len();
    l.send_eth(&mut c, &eth(HOST, ME, 0x0800, b"y"), 1400);
    let pk = sent(&c, at);
    let f = frame_of(&pk[0]);
    assert_eq!(crypto::ccmp_pn(&f[26..34]).unwrap().0, 2, "packet numbers go on (no reset to 1)");
    // a forged message 3 (bad MIC) is dropped
    let mut m3c = ap.msg3();
    let n = m3c.len();
    m3c[n - 1] ^= 1;
    let (f, d) = ap.eapol_to_sta(&m3c, false);
    let at = c.hw.bus.trace.len();
    l.on_frame_rx(&mut c, &f, None, d, 1500);
    assert!(sta_eapol(&c, &ap, at).is_empty());
    assert!(l.authorized());
}

#[test]
fn wpa2_rsn_element_mismatch_and_deauth_mid_handshake() {
    // message 3's RSN element differs from the beacon's: deauthentication, reason 17
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, false);
    l.on_frame_rx(&mut c, &f, None, d, 1100);
    assert!(ap.on_msg2(&sta_eapol(&c, &ap, at)[0].0));
    let other = rsn_body(ieee80211::CIPHER_TKIP, &[ieee80211::CIPHER_CCMP, ieee80211::CIPHER_TKIP], &[ieee80211::AKM_PSK], 0);
    let m3 = ap.msg3_with(&other);
    let (f, d) = ap.eapol_to_sta(&m3, false);
    let at = c.hw.bus.trace.len();
    l.on_frame_rx(&mut c, &f, None, d, 1110);
    assert!(!l.connected());
    let m = mgmt_sent(&c, at);
    assert_eq!(u16::from_le_bytes([m[0][24], m[0][25]]), 17);
    assert!(l.last_error.contains("differs from its beacon"), "{}", l.last_error);
    assert_eq!(c.cam_used, 0);
    // deauthenticated before message 1: a plain error
    let ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    l.on_frame(&mut c, &mgmt(0xc0, &1u16.to_le_bytes()), None, 1100);
    assert!(!l.connected());
    assert!(!l.last_error.contains("wrong passphrase"), "{}", l.last_error);
    assert!(l.psk.is_some());
    // deauthenticated after message 2: the passphrase is suspected
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, false);
    l.on_frame_rx(&mut c, &f, None, d, 1100);
    l.on_frame(&mut c, &mgmt(0xc0, &15u16.to_le_bytes()), None, 1200);
    assert!(l.last_error.contains("802.11 code 15") && l.last_error.contains("wrong passphrase?"), "{}", l.last_error);
}

#[test]
fn wpa2_group_rekey() {
    let (mut c, mut l, mut ap) = wpa2_up(false);
    // group key message 1 (protected with the PTK) -> message 2 (protected), new key 2
    let new: Vec<u8> = (0..16).map(|i| 0x50 + i as u8).collect();
    let g1 = ap.group1(2, new.clone());
    let (f, d) = ap.eapol_to_sta(&g1, false);
    assert!(d, "the rekey comes protected");
    let at = c.hw.bus.trace.len();
    l.on_frame_rx(&mut c, &f, None, d, 5000);
    let out = sta_eapol(&c, &ap, at);
    assert_eq!(out.len(), 1);
    assert!(out[0].1, "group message 2 is protected");
    assert!(ap.on_group2(&out[0].0));
    let g = cam_entry(&cam(&c)[&2]);
    assert_eq!(g, (true, 2, sec::CAM_AES, true, [0xff; 6], new[..].try_into().unwrap()));
    assert_eq!(l.sup.as_ref().unwrap().group_rekeys, 1);
    // group frames with the new key (packet numbers from 1) are delivered
    let (gf, gd) = ap.data([0xff; 6], HOST, 0x0806, b"new key", true, false);
    l.on_frame_rx(&mut c, &gf, None, gd, 5001);
    assert_eq!(l.rx.pop_front(), Some(eth([0xff; 6], HOST, 0x0806, b"new key")));
    // the same group frame and group message again (replays): nothing, no key write
    let at = c.hw.bus.trace.len();
    l.on_frame_rx(&mut c, &gf, None, gd, 5002);
    assert!(l.rx.is_empty());
    l.on_frame_rx(&mut c, &f, None, d, 5003);
    assert!(sta_eapol(&c, &ap, at).is_empty());
    assert!(!c.hw.bus.trace[at..].iter().any(|o| matches!(o, Op::W(a, 4, _) if *a as u32 == regs::RTW_SEC_CMD_REG)));
    // a pairwise rekey (a new 4-way handshake while connected) keeps the port open and
    // installs the new pairwise key in the same entry
    ap.anonce = [0x22; 32];
    assert!(handshake(&mut c, &mut l, &mut ap, false, 6000), "{:?}", l.log);
    assert!(l.authorized());
    let (i, tk) = cam_pairwise(&c).unwrap();
    assert_eq!((i, tk), (4, ap.ptk.as_ref().unwrap().tk));
    assert_eq!(l.sup.as_ref().unwrap().ptk_rekeys, 1);
    // traffic goes on with the new key
    let at = c.hw.bus.trace.len();
    assert!(l.send_eth(&mut c, &eth(HOST, ME, 0x0800, b"after"), 6100));
    let pk = sent(&c, at);
    assert_eq!(ap.rx(&air(&c, &pk[0])).1, b"after".to_vec());
    // staying connected an hour with a group rekey every 10 minutes and beacons in between
    for k in 0..6u64 {
        let t = 7000 + k * 600_000;
        for b in 0..10u64 {
            l.on_frame(&mut c, &beacon(Some(&ap.rsn), false), Some(-40), t + b * 60_000);
            l.tick(&mut c, t + b * 60_000 + 1);
        }
        let key: Vec<u8> = (0..16).map(|i| (k as u8) * 16 + i as u8).collect();
        let g1 = ap.group1(1 + (k as u8 % 2), key);
        let (f, d) = ap.eapol_to_sta(&g1, false);
        let at = c.hw.bus.trace.len();
        l.on_frame_rx(&mut c, &f, None, d, t + 600_000);
        assert!(ap.on_group2(&sta_eapol(&c, &ap, at)[0].0), "rekey {}", k);
        let (f, d) = ap.data([0xff; 6], HOST, 0x0800, b"bcast", true, false);
        l.on_frame_rx(&mut c, &f, None, d, t + 600_001);
        assert_eq!(l.rx.pop_back(), Some(eth([0xff; 6], HOST, 0x0800, b"bcast")));
    }
    assert!(l.authorized());
    assert_eq!(l.sup.as_ref().unwrap().group_rekeys, 7);
}

#[test]
fn wpa2_software_ccmp_fallback() {
    let (mut c, mut l, mut ap) = wpa2_up(true);
    assert_eq!(c.cam_used, 0, "sw-crypto: no keys in the chip");
    let at = c.hw.bus.trace.len();
    assert!(l.send_eth(&mut c, &eth(HOST, ME, 0x0800, b"soft"), 2000));
    let pk = sent(&c, at);
    assert_eq!(sec_type(&pk[0]), 0, "the chip does not encrypt");
    let f = frame_of(&pk[0]);
    let (t, body, prot) = ap.rx(f);
    assert!(prot);
    assert_eq!((t, body), (0x0800, b"soft".to_vec()));
    // received frames the chip did not decrypt are decrypted here
    let (f, d) = ap.data(ME, HOST, 0x0800, b"in soft", true, true);
    assert!(!d);
    l.on_frame_rx(&mut c, &f, None, d, 2001);
    let (f, d) = ap.data([0xff; 6], HOST, 0x0800, b"group soft", true, true);
    l.on_frame_rx(&mut c, &f, None, d, 2002);
    let got: Vec<Vec<u8>> = l.rx.drain(..).collect();
    assert_eq!(got, vec![eth(ME, HOST, 0x0800, b"in soft"), eth([0xff; 6], HOST, 0x0800, b"group soft")]);
    // the group rekey in software too (the AP's frame encrypted, our answer encrypted here)
    let g1 = ap.group1(2, vec![0x33; 16]);
    let (f, d) = ap.eapol_to_sta(&g1, true);
    let at = c.hw.bus.trace.len();
    l.on_frame_rx(&mut c, &f, None, d, 3000);
    let pk = sent(&c, at);
    assert_eq!(pk.len(), 1);
    let (t, body, prot) = ap.rx(frame_of(&pk[0]));
    assert!(prot && t == eapol::ETHERTYPE_EAPOL);
    assert!(ap.on_group2(&body));
    assert_eq!(c.cam_used, 0);
}

/// A TKIP group key (WPA/WPA2 mixed mode): the chip decrypts (RC4), the driver checks
/// Michael and the TSC.
#[test]
fn wpa2_tkip_group_key() {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_TKIP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    assert!(handshake(&mut c, &mut l, &mut ap, false, 1100), "{:?}", l.log);
    assert!(l.authorized());
    let g = cam_entry(&cam(&c)[&1]);
    assert_eq!((g.0, g.2, g.3, g.5.to_vec()), (true, sec::CAM_TKIP, true, ap.gtk[..16].to_vec()));
    // a group frame as the chip hands it: header, IV/ExtIV, data, Michael, ICV
    let tkip_frame = |payload: &[u8], tsc: u64, mic_key: &[u8], good: bool| {
        let mut f = vec![0x08, 0x42, 0, 0];
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&HOST);
        f.extend_from_slice(&[0x30, 0]);
        let t = tsc.to_le_bytes();
        f.extend_from_slice(&[t[1], (t[1] | 0x20) & 0x7f, t[0], 0x20 | 1 << 6, t[2], t[3], t[4], t[5]]);
        let mut msdu = data::SNAP.to_vec();
        msdu.extend_from_slice(&0x0800u16.to_be_bytes());
        msdu.extend_from_slice(payload);
        let mut mk = [0u8; 8];
        mk.copy_from_slice(mic_key);
        let mut mic = crypto::michael_msdu(&mk, &[0xff; 6], &HOST, 0, &msdu);
        if !good {
            mic[0] ^= 1;
        }
        f.extend_from_slice(&msdu);
        f.extend_from_slice(&mic);
        f.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // ICV
        f
    };
    // the supplicant's receive Michael key: GTK bytes 16..24 (the authenticator's TX key)
    let rx_key = ap.gtk[16..24].to_vec();
    l.on_frame_rx(&mut c, &tkip_frame(b"tkip ok", 101, &rx_key, true), None, true, 2000);
    assert_eq!(l.rx.pop_front(), Some(eth([0xff; 6], HOST, 0x0800, b"tkip ok")));
    l.on_frame_rx(&mut c, &tkip_frame(b"bad mic", 102, &rx_key, false), None, true, 2001);
    assert!(l.rx.is_empty());
    assert_eq!(l.n.mic_failures, 1);
    l.on_frame_rx(&mut c, &tkip_frame(b"old tsc", 100, &rx_key, true), None, true, 2002);
    assert!(l.rx.is_empty());
    assert_eq!(l.n.replays, 1);
    // TKIP frames the chip did not decrypt are not taken (no RC4 here)
    l.on_frame_rx(&mut c, &tkip_frame(b"undecrypted", 103, &rx_key, true), None, false, 2003);
    assert!(l.rx.is_empty());
}

#[test]
fn wpa2_needs_a_passphrase_and_disconnect_wipes() {
    let ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let mut c = bring_up();
    let mut l = link::Link::new(ME, 512);
    let at = c.hw.bus.trace.len();
    let r = l.connect(&mut c, &entry(Some(&ap.rsn)), 1000);
    assert!(r.unwrap_err().contains("passphrase is needed"));
    assert!(l.need_key);
    assert!(sent(&c, at).is_empty(), "nothing on the air without a key");
    assert!(!c.tx_on);
    // the PMK of another network does not count
    l.set_psk(b"other", &[1; 32]);
    assert!(l.connect(&mut c, &entry(Some(&ap.rsn)), 1000).is_err());
    // up, then disconnect: deauthentication, the key table cleared, keys and PMK gone
    let (mut c, mut l, _ap) = wpa2_up(false);
    assert_ne!(c.cam_used, 0);
    let at = c.hw.bus.trace.len();
    l.disconnect(&mut c, "test");
    assert_eq!(mgmt_sent(&c, at)[0][0], 0xc0);
    assert_eq!(c.cam_used, 0);
    let t = cam(&c);
    assert!(!cam_entry(&t[&4]).0 && !cam_entry(&t[&1]).0, "entries invalid");
    assert!(l.sup.is_none());
    assert!(!l.authorized());
    l.clear_psk();
    assert!(l.psk.is_none());
}

#[test]
fn supplicant_alone() {
    // the replay counter must grow; frames without Ack or with Request are ignored
    let pmk = crypto::psk_pmk(PASS, SSID);
    let ap_rsn = ieee80211::parse_rsn(&rsn_body(4, &[4], &[2], 0), [0x00, 0x0f, 0xac]).unwrap();
    let mut s = eapol::Supplicant::new(&pmk, AP, ME, ap_rsn, 4, 0);
    let mut rng = |b: &mut [u8]| b.fill(7);
    let m1 = eapol::build_key(2, eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_ACK, 16, 5, &[1; 32], 0, &[], None);
    assert_eq!(s.on_eapol(&m1, 10, &mut rng).len(), 1);
    // version 1 (HMAC-MD5/RC4) is not ours
    let m1v1 = eapol::build_key(2, 1 | eapol::KI_PAIRWISE | eapol::KI_ACK, 16, 6, &[1; 32], 0, &[], None);
    assert!(s.on_eapol(&m1v1, 10, &mut rng).is_empty());
    let req = eapol::build_key(2, eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_ACK | eapol::KI_REQUEST, 16, 7, &[1; 32], 0, &[], None);
    assert!(s.on_eapol(&req, 10, &mut rng).is_empty());
    // too many message 1s: wrong passphrase
    let mut fails = 0;
    for r in 8..20u64 {
        let m = eapol::build_key(2, eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_ACK, 16, r, &[1; 32], 0, &[], None);
        if s.on_eapol(&m, 20, &mut rng).iter().any(|o| matches!(o, eapol::Out::Fail(w, 15) if w.contains("wrong passphrase"))) {
            fails += 1;
        }
    }
    assert!(fails >= 1);
    // malformed frames
    for bad in [&[][..], &[1, 3, 0, 0][..], &m1[..50]] {
        assert!(s.on_eapol(bad, 30, &mut rng).is_empty());
    }
    let mut long = m1.clone();
    long[2] = 0xff;
    assert!(s.on_eapol(&long, 30, &mut rng).is_empty());
    // the key data's elements
    let (r, g) = eapol::parse_kdes(&[48, 2, 1, 0, 0xdd, 22, 0, 0x0f, 0xac, 1, 2, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0xdd, 0, 0, 0]);
    assert_eq!(r, Some(&[1u8, 0][..]));
    let g = g.unwrap();
    assert_eq!((g.id, g.key.len()), (2, 16));
    assert!(eapol::parse_kdes(&[0xdd, 40, 0, 0x0f, 0xac, 1]).1.is_none());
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
    fn mutate(&mut self, base: &[u8], keep: usize) -> Vec<u8> {
        let mut v = base.to_vec();
        for _ in 0..1 + self.below(4) {
            match self.below(4) {
                0 if v.len() > keep => {
                    let i = keep + self.below(v.len() - keep);
                    v[i] = self.next() as u8;
                }
                1 if v.len() > keep => {
                    let n = keep + self.below(v.len() - keep);
                    v.truncate(n);
                }
                2 => {
                    let n = self.below(40);
                    v.extend((0..n).map(|_| self.next() as u8));
                }
                _ => {}
            }
        }
        v
    }
}

/// Random EAPOL-Key frames and protected data frames never panic the supplicant or the
/// link; damaged frames never install keys (a mutation outside the MIC'd frame, such as
/// bytes appended after the EAPOL length, may still be taken: then with the right keys).
#[test]
fn fuzz_eapol_and_protected_frames() {
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    for round in 0..40u64 {
        let mut ap = Ap::new(PASS, if round % 3 == 0 { ieee80211::CIPHER_TKIP } else { ieee80211::CIPHER_CCMP });
        let (mut c, mut l) = associated(&ap, PASS, round % 2 == 0);
        let m1 = ap.msg1();
        let at = c.hw.bus.trace.len();
        let (f, d) = ap.eapol_to_sta(&m1, false);
        l.on_frame_rx(&mut c, &f, None, d, 1100);
        let ok2 = sta_eapol(&c, &ap, at).first().is_some_and(|x| ap.on_msg2(&x.0));
        assert!(ok2);
        let m3 = ap.msg3();
        let used_before = c.cam_used;
        for i in 0..30u64 {
            let bad = r.mutate(&m3, 4);
            if bad == m3 {
                continue;
            }
            let (f, d) = ap.data(ME, AP, eapol::ETHERTYPE_EAPOL, &bad, false, false);
            l.on_frame_rx(&mut c, &f, None, d, 1200 + i);
            if l.authorized() {
                assert_eq!(cam_pairwise(&c).map(|x| x.1), if l.sw_crypto { None } else { Some(ap.ptk.as_ref().unwrap().tk) });
                break;
            }
            assert_eq!(c.cam_used, used_before);
        }
        // random protected frames
        for i in 0..60u64 {
            let prot = l.authorized() && ap.protect;
            let (f, _) = ap.data(if i % 2 == 0 { ME } else { [0xff; 6] }, HOST, 0x0800, b"payload payload", prot, r.below(2) == 0);
            let bad = r.mutate(&f, 22);
            l.on_frame_rx(&mut c, &bad, None, r.below(2) == 0, 1300 + i);
        }
        l.tick(&mut c, 10_000);
        let _ = l.rx.drain(..);
    }
}

// ---------------------------------------------------------------------------------------
// review 1 fixes
// ---------------------------------------------------------------------------------------

/// Sets a frame's sequence number (and the retry bit).
fn set_seq(f: &mut [u8], seq: u16, retry: bool) {
    f[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
    if retry {
        f[1] |= 0x08;
    }
}

/// M1: on a secured link an unprotected data frame (anyone can send one with the access
/// point's address) touches neither the link-alive timer, nor the duplicate check, nor the
/// Block Ack window.
#[test]
fn review1_m1_unprotected_frames_touch_nothing() {
    let (mut c, mut l, mut ap) = wpa2_up(false);
    let ssn = ap.seq;
    let mut b = vec![3, 0, 1];
    b.extend_from_slice(&(1u16 << 1 | 64 << 6).to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&(ssn << 4).to_le_bytes());
    l.on_frame(&mut c, &mgmt(0xd0, &b), None, 2000);
    let heard = l.sta.last_heard;
    // a spoofed frame far ahead in the window, and one with the next real sequence number
    let (mut spoof, _) = ap.data(ME, HOST, 0x0800, b"spoof", false, false);
    set_seq(&mut spoof, (ssn + 60) & 0xfff, false);
    l.on_frame_rx(&mut c, &spoof, None, false, 50_000);
    let (mut spoof2, _) = ap.data(ME, HOST, 0x0800, b"spoof2", false, false);
    set_seq(&mut spoof2, ssn, false);
    l.on_frame_rx(&mut c, &spoof2, None, false, 50_001);
    assert_eq!(l.n.unprotected, 2);
    assert_eq!(l.sta.last_heard, heard, "the link-alive timer is not fed by unprotected frames");
    assert!(l.rx.is_empty());
    // the real frames from the window's start are delivered in order (not "old", not
    // duplicates, not waiting behind a hole the spoof made)
    ap.seq = ssn;
    let (mut f1, d1) = ap.data(ME, HOST, 0x0800, b"real 1", true, false);
    set_seq(&mut f1, ssn, true);
    let (f2, d2) = ap.data(ME, HOST, 0x0800, b"real 2", true, false);
    l.on_frame_rx(&mut c, &f1, None, d1, 50_002);
    l.on_frame_rx(&mut c, &f2, None, d2, 50_003);
    let got: Vec<Vec<u8>> = l.rx.drain(..).collect();
    assert_eq!(got, vec![eth(ME, HOST, 0x0800, b"real 1"), eth(ME, HOST, 0x0800, b"real 2")]);
    assert!(l.sta.last_heard > heard);
    // without a Block Ack agreement the duplicate check is not fed either
    let (mut c, mut l, mut ap) = wpa2_up(false);
    let s0 = ap.seq;
    let (mut spoof, _) = ap.data(ME, HOST, 0x0800, b"spoof", false, false);
    set_seq(&mut spoof, s0, false);
    l.on_frame_rx(&mut c, &spoof, None, false, 3000);
    ap.seq = s0;
    let (mut real, d) = ap.data(ME, HOST, 0x0800, b"real", true, false);
    set_seq(&mut real, s0, true);
    l.on_frame_rx(&mut c, &real, None, d, 3001);
    assert_eq!(l.rx.pop_front(), Some(eth(ME, HOST, 0x0800, b"real")));
    assert_eq!(l.n.rx_dups, 0);
    // an unprotected EAPOL frame still goes to the supplicant (before the PTK: tested by
    // every handshake), an A-MSDU "EAPOL" does not
    let mut am = vec![0x88, 0x02, 0, 0];
    am.extend_from_slice(&ME);
    am.extend_from_slice(&AP);
    am.extend_from_slice(&AP);
    am.extend_from_slice(&[0x70, 0, 0x80, 0]);
    am.extend_from_slice(&ME);
    am.extend_from_slice(&AP);
    am.extend_from_slice(&12u16.to_be_bytes());
    am.extend_from_slice(&data::SNAP);
    am.extend_from_slice(&eapol::ETHERTYPE_EAPOL.to_be_bytes());
    am.extend_from_slice(&[2, 3, 0, 0]);
    let before = l.n.eapol_rx;
    l.on_frame_rx(&mut c, &am, None, false, 3002);
    assert_eq!(l.n.eapol_rx, before);
    assert_eq!(l.n.unprotected, 2);
}

fn rx_of<'a>(da: [u8; 6], body: &'a [u8]) -> data::Rx<'a> {
    data::Rx { da, sa: AP, tid: 0, qos: true, seq: 1, retry: false, amsdu: true, body }
}

fn subframe(da: [u8; 6], sa: [u8; 6], msdu: &[u8]) -> Vec<u8> {
    let mut v = da.to_vec();
    v.extend_from_slice(&sa);
    v.extend_from_slice(&(msdu.len() as u16).to_be_bytes());
    v.extend_from_slice(msdu);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

/// M2: the A-MSDU bit (not covered by CCMP's MIC) flipped on a normal MSDU, and unicast
/// subframes in a group frame.
#[test]
fn review1_m2_amsdu_attacks() {
    let mut msdu = data::SNAP.to_vec();
    msdu.extend_from_slice(&0x0800u16.to_be_bytes());
    msdu.extend_from_slice(b"payload");
    // a normal MSDU read as an A-MSDU: its first "destination" is the LLC/SNAP header
    let mut flipped = data::SNAP.to_vec();
    flipped.extend_from_slice(&[0x08, 0x00, 0x45, 0x00, 0x00, 0x30, 0x00, 0x10]);
    flipped.extend(subframe(ME, [0x66; 6], &msdu)); // attacker-chosen bytes in the payload
    assert_eq!(data::to_ethernet(&rx_of(ME, &flipped), &ME), Err(data::Drop::Malformed));
    // a real A-MSDU to us
    let mut good = subframe(ME, HOST, &msdu);
    good.extend(subframe([0xff; 6], HOST, &msdu));
    assert_eq!(data::to_ethernet(&rx_of(ME, &good), &ME).unwrap().len(), 2);
    // a group A-MSDU: the unicast subframe is not taken (Hole 196), the group one is
    let got = data::to_ethernet(&rx_of([0x01, 0, 0x5e, 0, 0, 1], &good), &ME).unwrap();
    assert_eq!(got, vec![eth([0xff; 6], HOST, 0x0800, b"payload")]);
    assert!(data::to_ethernet(&rx_of([0xff; 6], &subframe(ME, HOST, &msdu)), &ME).is_err());
    // through the link: a protected frame with the bit flipped by "the air" is dropped
    let (mut c, mut l, mut ap) = wpa2_up(false);
    let (mut f, d) = ap.data(ME, HOST, 0x0800, b"0123456789abcdef0123456789", true, false);
    f[24] |= 0x80;
    l.on_frame_rx(&mut c, &f, None, d, 2000);
    assert!(l.rx.is_empty());
}

/// M4: group frames of different TIDs have their own replay counters.
#[test]
fn review1_m4_group_replay_counter_per_tid() {
    let (mut c, mut l, mut ap) = wpa2_up(false);
    ap.tid = 6;
    let (fa, da) = ap.data([0xff; 6], HOST, 0x0800, b"voice", true, false); // PN n
    ap.tid = 0;
    let (fb, db) = ap.data([0xff; 6], HOST, 0x0800, b"best effort", true, false); // PN n+1
    // the best-effort frame arrives first (another queue at the AP): both are taken
    l.on_frame_rx(&mut c, &fb, None, db, 2000);
    l.on_frame_rx(&mut c, &fa, None, da, 2001);
    assert_eq!(l.rx.len(), 2);
    assert_eq!(l.n.replays, 0);
    // a replay on the same TID is still caught
    l.on_frame_rx(&mut c, &fa, None, da, 2002);
    assert_eq!(l.rx.len(), 2);
    assert_eq!(l.n.replays, 1);
    assert_eq!(link::group_slot(1, 6), 9 + 9 + 6);
    assert_eq!(link::group_slot(3, 8), link::RX_PN_SLOTS - 1);
}

/// M3: a forged message 1 flood or a spoofed deauthentication costs one attempt, not the
/// PMK: two attempts in a row with evidence are needed.
#[test]
fn review1_m3_forged_frames_do_not_cost_the_pmk() {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    // seven forged message 1s before the real one: the attempt fails, the PMK stays
    for i in 0..7u64 {
        let m1 = eapol::build_key(2, eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_ACK, 16, 100 + i, &[9; 32], 0, &[], None);
        let (f, d) = ap.eapol_to_sta(&m1, false);
        l.on_frame_rx(&mut c, &f, None, d, 1100 + i);
    }
    assert!(!l.connected());
    assert!(l.psk.is_some(), "{}", l.last_error);
    assert_eq!(l.wrong_tries, 1);
    // the next attempt succeeds (the real access point)
    associate_again(&mut c, &mut l, &ap, 5000);
    assert!(handshake(&mut c, &mut l, &mut ap, false, 5100));
    assert_eq!(l.wrong_tries, 0);
    // the wifi.conf network that lost its PMK has the file read again
    let mut p = plan::Plan::default();
    assert!(p.conf_due(0, true, false, false));
    p.conf_found(SSID.to_vec());
    // (w23-n: a followed file is read every CONF_TICKS: a changed file replaces its network)
    assert!(p.conf_due(plan::CONF_TICKS, true, false, false), "followed: read again (w23-n)");
    assert!(p.conf_due(2 * plan::CONF_TICKS, true, false, true), "lost its PMK: read again");
    p.connect(SSID.to_vec(), true);
    assert!(!p.conf_due(10 * plan::CONF_TICKS, true, false, true), "a network from wifi connect: the shell asks");
    // a failed handshake brings the next join forward
    let mut p = plan::Plan::default();
    p.connect(SSID.to_vec(), true);
    p.tried(1000);
    p.rejoin_in(1000, 200);
    assert_eq!(p.next_join, 1200);
}

/// L1/L2: after the pairwise key is installed EAPOL must come protected, except a message 3
/// for a short while (the access point did not get message 4); message 4 then goes out
/// protected, as wpa_supplicant sends it.
#[test]
fn review1_l2_unprotected_eapol_after_the_ptk() {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, false);
    l.on_frame_rx(&mut c, &f, None, d, 1100);
    assert!(ap.on_msg2(&sta_eapol(&c, &ap, at)[0].0));
    let m3 = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3, false);
    l.on_frame_rx(&mut c, &f, None, d, 1110);
    assert!(l.authorized());
    // message 4 "lost": the AP sends message 3 again, in the clear
    let at = c.hw.bus.trace.len();
    let m3b = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3b, false);
    assert!(!d);
    l.on_frame_rx(&mut c, &f, None, d, 2110);
    let out = sta_eapol(&c, &ap, at);
    assert_eq!(out.len(), 1, "message 4 again");
    assert!(!out[0].1, "unprotected, as message 3 came (review 2 L1: the AP has no key yet)");
    // much later, an unprotected message 3 is not taken
    let at = c.hw.bus.trace.len();
    let m3c = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3c, false);
    l.on_frame_rx(&mut c, &f, None, d, 1110 + eapol::MSG3_CLEAR_MS + 1);
    assert!(sta_eapol(&c, &ap, at).is_empty());
    // a forged unprotected message 1 once the link is up: dropped, no rekey starts, the
    // link stays
    assert!(ap.on_msg4_at(&out[0].0, ap.replay - 1));
    ap.protect = true; // (the AP got message 4)
    let at = c.hw.bus.trace.len();
    let m1 = eapol::build_key(2, eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_ACK, 16, 1000, &[7; 32], 0, &[], None);
    let mut forged = vec![0x88, 0x02, 0, 0];
    forged.extend_from_slice(&ME);
    forged.extend_from_slice(&AP);
    forged.extend_from_slice(&AP);
    forged.extend_from_slice(&[0x00, 0x7f, 0, 0]);
    forged.extend_from_slice(&data::SNAP);
    forged.extend_from_slice(&eapol::ETHERTYPE_EAPOL.to_be_bytes());
    forged.extend_from_slice(&m1);
    let un = l.n.unprotected;
    l.on_frame_rx(&mut c, &forged, None, false, 20_000);
    assert!(sta_eapol(&c, &ap, at).is_empty());
    assert_eq!(l.n.unprotected, un + 1);
    assert_eq!(l.sup.as_ref().unwrap().phase, eapol::Phase::Done);
    for t in [21_000u64, 22_000, 23_000, 24_000] {
        l.on_frame(&mut c, &beacon(Some(&ap.rsn), false), Some(-40), t - 10);
        l.tick(&mut c, t);
    }
    assert!(l.authorized());
}

/// L4: message 3 needs the Secure bit and a replay counter above message 1's.
#[test]
fn review1_l4_message_3_checks() {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, false);
    l.on_frame_rx(&mut c, &f, None, d, 1100);
    assert!(ap.on_msg2(&sta_eapol(&c, &ap, at)[0].0));
    let rsn = ap.rsn.clone();
    let full = eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_INSTALL | eapol::KI_ACK | eapol::KI_MIC | eapol::KI_SECURE | eapol::KI_ENCRYPTED;
    let at = c.hw.bus.trace.len();
    let r1 = ap.replay;
    for (info, replay) in [(full & !eapol::KI_SECURE, r1 + 1), (full, r1)] {
        let m3 = ap.msg3_custom(&rsn, info, replay);
        let (f, d) = ap.eapol_to_sta(&m3, false);
        l.on_frame_rx(&mut c, &f, None, d, 1110);
        assert!(sta_eapol(&c, &ap, at).is_empty(), "info {:#x} replay {}", info, replay);
        assert!(!l.authorized());
    }
    ap.replay = r1;
    let m3 = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3, false);
    l.on_frame_rx(&mut c, &f, None, d, 1120);
    assert!(l.authorized());
}

/// L5: fragments are dropped on secured links (no reassembly).
#[test]
fn review1_l5_fragments_dropped() {
    let (mut c, mut l, mut ap) = wpa2_up(false);
    let (mut f, d) = ap.data(ME, HOST, 0x0800, b"first fragment", true, false);
    f[1] |= 0x04;
    let dropped = l.n.rx_dropped;
    l.on_frame_rx(&mut c, &f, None, d, 2000);
    let (mut g, d) = ap.data(ME, HOST, 0x0800, b"second fragment", true, false);
    g[22] |= 1;
    l.on_frame_rx(&mut c, &g, None, d, 2001);
    assert!(l.rx.is_empty());
    assert_eq!(l.n.rx_dropped, dropped + 2);
}

/// L8: on an open network EAPOL frames go to net-server as in W2.
#[test]
fn review1_l8_eapol_on_open_networks() {
    let mut c = bring_up();
    let mut l = link::Link::new(ME, 512);
    l.connect(&mut c, &entry(None), 1000).expect("connect");
    l.on_frame(&mut c, &auth_resp(), Some(-40), 1010);
    l.on_frame(&mut c, &assoc_resp(), Some(-40), 1020);
    assert!(l.authorized());
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (f, _) = ap.data(ME, AP, eapol::ETHERTYPE_EAPOL, &[2, 0, 0, 0], false, false);
    l.on_frame(&mut c, &f, None, 1100);
    assert_eq!(l.rx.pop_front(), Some(eth(ME, AP, eapol::ETHERTYPE_EAPOL, &[2, 0, 0, 0])));
}

// ---------------------------------------------------------------------------------------
// review 2 fixes
// ---------------------------------------------------------------------------------------

/// M-A: a passphrase given up as wrong is not taken again from an unchanged wifi.conf
/// (only after 30 minutes, or when the file changes, or from the shell).
#[test]
fn review2_ma_refused_conf_passphrase_not_retried() {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let wrong = crypto::psk_pmk(b"not the passphrase", SSID);
    let (mut c, mut l) = associated(&ap, b"not the passphrase", false);
    refused_attempt(&mut c, &mut l, &mut ap, 2, 2, 1100);
    associate_again(&mut c, &mut l, &ap, 10_000);
    refused_attempt(&mut c, &mut l, &mut ap, 2, 2, 10_100);
    assert!(l.need_key && l.psk.is_none());
    let t = 20_000;
    assert!(!l.set_psk_from_conf(SSID, &wrong, t), "the same file: not again");
    assert!(l.need_key && l.psk.is_none());
    assert!(l.log.iter().any(|x| x.contains("not tried again until the file changes")));
    let n = l.log.len();
    assert!(!l.set_psk_from_conf(SSID, &wrong, t + 10_000));
    assert_eq!(l.log.len(), n, "said once");
    assert!(l.set_psk_from_conf(SSID, &wrong, 20_000 + link::CONF_RETRY_MS), "half an hour later: tried again");
    // a corrected file is taken at once
    let (mut c, mut l) = associated(&ap, b"not the passphrase", false);
    refused_attempt(&mut c, &mut l, &mut ap, 2, 2, 1100);
    associate_again(&mut c, &mut l, &ap, 10_000);
    refused_attempt(&mut c, &mut l, &mut ap, 2, 2, 10_100);
    assert!(l.set_psk_from_conf(SSID, &crypto::psk_pmk(PASS, SSID), 20_000));
    assert!(!l.need_key);
    // the shell's passphrase is always taken
    let (mut c, mut l) = associated(&ap, b"not the passphrase", false);
    refused_attempt(&mut c, &mut l, &mut ap, 2, 2, 1100);
    associate_again(&mut c, &mut l, &ap, 10_000);
    refused_attempt(&mut c, &mut l, &mut ap, 2, 2, 10_100);
    l.set_psk(SSID, &wrong);
    assert!(!l.need_key && l.psk.is_some());
}

/// M-B: failed handshakes without evidence: 2 s three times, then 30 s doubling to 5 min.
#[test]
fn review2_mb_backoff() {
    assert_eq!((1..=9).map(link::blind_backoff).collect::<Vec<_>>(), vec![2000, 2000, 2000, 30_000, 60_000, 120_000, 240_000, 300_000, 300_000]);
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let mut waits = Vec::new();
    for i in 0..5u64 {
        if i > 0 {
            associate_again(&mut c, &mut l, &ap, 10_000 * i);
        }
        let m1 = ap.msg1();
        let (f, d) = ap.eapol_to_sta(&m1, false);
        l.on_frame_rx(&mut c, &f, None, d, 10_000 * i + 100);
        l.on_frame(&mut c, &mgmt(0xc0, &3u16.to_le_bytes()), None, 10_000 * i + 200);
        waits.push(l.rejoin_ms.take().unwrap());
    }
    assert_eq!(waits, vec![2000, 2000, 2000, 30_000, 60_000]);
    assert!(l.last_error.contains("trying again later"), "{}", l.last_error);
    assert!(l.psk.is_some(), "no evidence: the PMK stays");
    // a manual wifi connect, or a handshake that works, starts over
    l.reset_failures();
    assert_eq!(l.blind_failures, 0);
    associate_again(&mut c, &mut l, &ap, 100_000);
    assert!(handshake(&mut c, &mut l, &mut ap, false, 100_100));
    assert_eq!((l.blind_failures, l.wrong_tries), (0, 0));
    // and the plan uses the wait as given (later than the usual 30 s too)
    let mut p = plan::Plan::default();
    p.connect(SSID.to_vec(), true);
    p.tried(0);
    p.rejoin_in(0, 6000);
    assert_eq!(p.next_join, 6000);
}

/// M-C: only a message 1 with a higher replay counter than the first one counts as
/// evidence, and one association counts once.
#[test]
fn review2_mc_evidence() {
    let pmk = crypto::psk_pmk(PASS, SSID);
    let ap_rsn = ieee80211::parse_rsn(&rsn_body(4, &[4], &[2], 0), [0x00, 0x0f, 0xac]).unwrap();
    let mut s = eapol::Supplicant::new(&pmk, AP, ME, ap_rsn, 4, 0);
    let mut rng = |b: &mut [u8]| b.fill(7);
    let m1 = |r: u64| eapol::build_key(2, eapol::VERSION_AES | eapol::KI_PAIRWISE | eapol::KI_ACK, 16, r, &[1; 32], 0, &[], None);
    s.on_eapol(&m1(5), 10, &mut rng);
    assert!(s.sent_msg2 && !s.suspect);
    s.on_eapol(&m1(5), 20, &mut rng);
    s.on_eapol(&m1(4), 30, &mut rng);
    assert!(!s.suspect, "the same or a lower counter: no evidence");
    s.on_eapol(&m1(6), 40, &mut rng);
    assert!(s.suspect);
    // one association: a refusal by message 1 and then a deauthentication count once
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, b"not the passphrase", false);
    for i in 0..7u64 {
        let m = ap.msg1();
        let (f, d) = ap.eapol_to_sta(&m, false);
        l.on_frame_rx(&mut c, &f, None, d, 1100 + i);
    }
    assert!(!l.connected());
    l.on_frame(&mut c, &mgmt(0xc0, &15u16.to_le_bytes()), None, 1200);
    assert_eq!(l.wrong_tries, 1);
    assert!(l.psk.is_some());
}

/// L-2: an access point that lost message 4 may start over with message 1 in the clear
/// shortly after the key went in; the handshake runs in the clear and the key is renewed.
#[test]
fn review2_l2_handshake_restart_in_the_clear() {
    let mut ap = Ap::new(PASS, ieee80211::CIPHER_CCMP);
    let (mut c, mut l) = associated(&ap, PASS, false);
    let at = c.hw.bus.trace.len();
    let m1 = ap.msg1();
    let (f, d) = ap.eapol_to_sta(&m1, false);
    l.on_frame_rx(&mut c, &f, None, d, 1100);
    assert!(ap.on_msg2(&sta_eapol(&c, &ap, at)[0].0));
    let m3 = ap.msg3();
    let (f, d) = ap.eapol_to_sta(&m3, false);
    l.on_frame_rx(&mut c, &f, None, d, 1110);
    assert!(l.authorized());
    // message 4 lost; the AP starts over
    ap.anonce = [0x33; 32];
    assert!(handshake(&mut c, &mut l, &mut ap, false, 2000), "{:?}", l.log);
    assert!(l.authorized());
    assert_eq!(cam_pairwise(&c).unwrap().1, ap.ptk.as_ref().unwrap().tk);
    // data with the new key
    let at = c.hw.bus.trace.len();
    assert!(l.send_eth(&mut c, &eth(HOST, ME, 0x0800, b"new key"), 3000));
    assert_eq!(ap.rx(&air(&c, &sent(&c, at)[0])).1, b"new key".to_vec());
}
