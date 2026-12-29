//! Group 29-W: live joins of the driver's link (at the chip seam, with group 20-W's chip
//! model) against an access point made of hostapd 2.11's own code: `tools/wifi/hostap-peer`
//! (hostapd's `src/common/sae.c` for SAE and `src/ap/wpa_auth.c` for the 4-way and group key
//! handshakes, PMF and the IGTK; its own MLME). The peer runs in WSL; set
//! `HYDRA_HOSTAP_PEER` to the command that starts it (see `tools/wifi/hostap-interop.sh`),
//! e.g. `wsl -u root -- bash /mnt/X/REPO/tools/wifi/hostap-interop.sh run`. They are
//! `#[ignore]`d (an ordinary `cargo test` runs only the vectors of `vectors.rs`): run them
//! with `cargo test --offline -- --ignored --test-threads=1` and the variable set
//! (`bash tools/wifi/hostap-interop.sh test` prints the command); without the variable an
//! ignored run fails.
#![allow(clippy::all, dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;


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


/// The information elements of `b`: (id, body).
fn elements(mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut v = Vec::new();
    while b.len() >= 2 && b.len() >= 2 + b[1] as usize {
        v.push((b[0], b[2..2 + b[1] as usize].to_vec()));
        b = &b[2 + b[1] as usize..];
    }
    v
}


// ---------------------------------------------------------------------------------------
// the hostapd peer
// ---------------------------------------------------------------------------------------

/// The driver's policy is a global, and the peer is a process: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn unhx(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn mac_str(m: &[u8; 6]) -> String {
    m.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(":")
}

struct Peer {
    child: Child,
    tx: ChildStdin,
    rx: BufReader<ChildStdout>,
    /// Everything the peer said (for failure messages).
    said: Vec<String>,
}

impl Peer {
    /// Starts the peer with these AP options (the SSID, password and addresses added), or
    /// None without `HYDRA_HOSTAP_PEER`.
    fn start(opts: &[&str], pass: &[u8]) -> Option<Peer> {
        let cmd = std::env::var("HYDRA_HOSTAP_PEER").ok()?;
        let mut words = cmd.split_whitespace();
        let mut c = Command::new(words.next()?);
        c.args(words);
        c.arg("ap");
        c.arg(format!("ssid={}", hx(SSID)));
        c.arg(format!("pass={}", hx(pass)));
        c.arg(format!("ap={}", mac_str(&AP)));
        c.arg(format!("sta={}", mac_str(&ME)));
        c.args(opts);
        // hostapd's debug log (a path where the peer runs), e.g. /mnt/peer.log
        if let Ok(f) = std::env::var("HYDRA_HOSTAP_LOG") {
            c.arg(format!("log={}", f));
        }
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        let mut child = c.spawn().expect("the hostapd peer starts");
        let tx = child.stdin.take().unwrap();
        let rx = BufReader::new(child.stdout.take().unwrap());
        Some(Peer { child, tx, rx, said: Vec::new() })
    }

    /// One command: the peer's lines up to END.
    fn cmd(&mut self, line: &str) -> Vec<String> {
        writeln!(self.tx, "{}", line).unwrap();
        self.tx.flush().unwrap();
        let mut out = Vec::new();
        loop {
            let mut s = String::new();
            if self.rx.read_line(&mut s).unwrap() == 0 {
                panic!("the hostapd peer ended; it said {:?}", self.said);
            }
            let s = s.trim_end().to_string();
            if s == "END" {
                break;
            }
            self.said.push(s.clone());
            out.push(s);
        }
        out
    }

    fn state(&mut self) -> HashMap<String, String> {
        let l = self.cmd("STATE");
        l[0].split(' ').skip(1).filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn keys(&mut self) -> HashMap<String, String> {
        let l = self.cmd("KEYS");
        l[0].split(' ').skip(1).filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = writeln!(self.tx, "QUIT");
        let _ = self.tx.flush();
        let _ = self.child.wait();
    }
}

/// The air between the link and the peer.
struct Air {
    seq: u16,
    pn: u64,
    /// The peer's frames for the station, in order.
    to_sta: Vec<Vec<u8>>,
    /// Lines of the peer seen (SAEOK, TOKENOK, ASSOCOK, CONFIRMBAD, ERR...).
    events: Vec<String>,
    tk: Option<[u8; 16]>,
}

impl Air {
    fn new() -> Air {
        Air { seq: 0, pn: 0, to_sta: Vec::new(), events: Vec::new(), tk: None }
    }

    /// A data frame from the AP to the station carrying `payload` (an EAPOL frame), CCMP
    /// with the peer's pairwise key when the peer asks for it.
    fn data(&mut self, payload: &[u8], protect: bool) -> Vec<u8> {
        let mut f = vec![0x08, 0x02, 0, 0];
        f.extend_from_slice(&ME);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&(self.seq << 4).to_le_bytes());
        self.seq = (self.seq + 1) & 0xfff;
        f.extend_from_slice(&data::SNAP);
        f.extend_from_slice(&eapol::ETHERTYPE_EAPOL.to_be_bytes());
        f.extend_from_slice(payload);
        if !protect {
            return f;
        }
        self.pn += 1;
        crypto::ccmp_encrypt(&self.tk.expect("the peer's TK"), &f, self.pn, 0).unwrap()
    }

    fn take(&mut self, peer: &mut Peer, lines: Vec<String>) {
        for l in lines {
            let (k, v) = l.split_once(' ').unwrap_or((&l, ""));
            match k {
                "AUTH" => self.to_sta.push(mgmt(0xb0, &unhx(v))),
                "MGMT" => self.to_sta.push(unhx(v)),
                "EAPOL" => {
                    let (enc, h) = v.split_once(' ').unwrap();
                    if enc == "1" {
                        let k = peer.keys();
                        self.tk = Some(unhx(&k["tk"]).try_into().unwrap());
                    }
                    let f = self.data(&unhx(h), enc == "1");
                    self.to_sta.push(f);
                }
                _ => self.events.push(l.clone()),
            }
        }
    }
}

/// The station's EAPOL payload of an on-air data frame (decrypted with the station's own
/// pairwise key, which the peer must share).
fn sta_eapol(c: &chip::Chip<Model>, pkt: &[u8]) -> Option<Vec<u8>> {
    let f = air(c, pkt);
    let plain = if f[1] & 0x40 != 0 { crypto::ccmp_decrypt(&cam_pairwise(c).unwrap().1, &f).expect("decrypts").0 } else { f };
    let hl = crypto::data_hdr_len(&plain).unwrap();
    (plain[hl + 6..hl + 8] == eapol::ETHERTYPE_EAPOL.to_be_bytes()).then(|| plain[hl + 8..].to_vec())
}

/// Moves frames both ways until neither side has more: the station's authentication and
/// association requests and EAPOL frames go to the peer, the peer's answers to the link.
fn pump(c: &mut chip::Chip<Model>, l: &mut link::Link, peer: &mut Peer, a: &mut Air, at: &mut usize, now: &mut u64) {
    for _ in 0..64 {
        let pkts = sent(c, *at);
        *at = c.hw.bus.trace.len();
        let mut moved = false;
        for p in pkts {
            if qsel(&p) == txdesc::QSEL_MGMT {
                let f = frame_of(&p).to_vec();
                match f[0] {
                    0xb0 => {
                        let r = peer.cmd(&format!("AUTH {}", hx(&f[24..])));
                        a.take(peer, r);
                    }
                    0x00 => {
                        let r = peer.cmd(&format!("ASSOC {}", hx(&f[28..])));
                        let ok = r.iter().any(|x| x.starts_with("ASSOCOK"));
                        // the association response first, then message 1
                        if ok {
                            a.to_sta.insert(0, assoc_resp());
                        } else if let Some(st) = r.iter().find_map(|x| x.strip_prefix("ASSOCFAIL ").and_then(|n| n.parse::<u16>().ok())) {
                            let mut f = assoc_resp();
                            f[26..28].copy_from_slice(&st.to_le_bytes());
                            a.to_sta.insert(0, f);
                        }
                        a.take(peer, r);
                    }
                    // the station's deauthentication or disassociation
                    0xc0 | 0xa0 => {
                        let r = peer.cmd("DEAUTH");
                        a.take(peer, r);
                    }
                    _ => {}
                }
                moved = true;
            } else if let Some(e) = sta_eapol(c, &p) {
                let r = peer.cmd(&format!("EAPOL {}", hx(&e)));
                a.take(peer, r);
                moved = true;
            }
        }
        let frames: Vec<Vec<u8>> = a.to_sta.drain(..).collect();
        for f in &frames {
            *now += 5;
            if f[0] == 0x08 {
                l.on_frame_rx(c, f, None, false, *now);
            } else {
                l.on_frame(c, f, Some(-40), *now);
            }
            moved = true;
        }
        if !moved {
            return;
        }
    }
    panic!("frames kept moving: {:?}", l.log);
}

/// The peer's beacon: its RSN element and RSNXE (from hostapd's authenticator) on the
/// helpers' HT/WMM beacon.
fn peer_entry(peer: &mut Peer) -> scan::Entry {
    let l = peer.cmd("IES");
    let ies = unhx(l[0].strip_prefix("IES ").unwrap());
    let e = elements(&ies);
    let rsn = e.iter().find(|x| x.0 == 48).expect("hostapd's RSN element").1.clone();
    let mut b = beacon(Some(&rsn), false);
    for (id, body) in e.iter().filter(|x| x.0 != 48) {
        b.extend(ie(*id, body));
    }
    scan::Entry { bss: ieee80211::parse(&b).expect("beacon parses"), signal: -40, tuned: 6, frames: 1 }
}

fn link_with(policy: eapol::Policy, pass: &[u8]) -> (chip::Chip<Model>, link::Link) {
    eapol::set_policy(policy);
    let c = bring_up();
    let mut l = link::Link::new(ME, 512);
    l.rng = test_rng;
    assert!(l.set_secret(SSID, pass));
    (c, l)
}

struct Joined {
    c: chip::Chip<Model>,
    l: link::Link,
    peer: Peer,
    a: Air,
    at: usize,
    now: u64,
}

/// Joins the peer (started with `opts`) with the driver's `policy`.
fn join(opts: &[&str], policy: eapol::Policy, ap_pass: &[u8], sta_pass: &[u8]) -> Joined {
    let mut peer = Peer::start(opts, ap_pass).expect(NEEDS_PEER);
    let entry = peer_entry(&mut peer);
    let (mut c, mut l) = link_with(policy, sta_pass);
    let mut at = c.hw.bus.trace.len();
    let mut now = 1000;
    l.connect(&mut c, &entry, now).expect("connect");
    let mut a = Air::new();
    pump(&mut c, &mut l, &mut peer, &mut a, &mut at, &mut now);
    Joined { c, l, peer, a, at, now }
}

fn has(l: &link::Link, s: &str) -> bool {
    l.log.iter().any(|x| x.contains(s))
}

/// Up with both ends agreeing: the peer authorized the station with this AKM and PMF; the
/// station's key table holds the peer's pairwise key.
fn assert_up(j: &mut Joined, akm: &str, mfp: &str) {
    assert!(j.l.authorized(), "the link is up: {:?}\npeer: {:?}", j.l.log, j.peer.said);
    let s = j.peer.state();
    assert_eq!(s["authorized"], "1", "hostapd authorized the station: {:?}", j.peer.said);
    assert_eq!(s["ptk"], "1");
    assert_eq!(s["akm"], akm, "hostapd's AKM");
    assert_eq!(s["mfp"], mfp, "hostapd's PMF");
    let k = j.peer.keys();
    assert_eq!(hx(&cam_pairwise(&j.c).unwrap().1), k["tk"], "the same pairwise key at both ends");
    assert!(!j.a.events.iter().any(|e| e.starts_with("ERR")), "{:?}", j.a.events);
}

/// After a group key handshake from hostapd (new GTK and IGTK), a broadcast
/// deauthentication protected with the new IGTK ends the link, a forged one does not.
fn rekey_and_bip(j: &mut Joined) {
    let before = j.peer.keys();
    let r = j.peer.cmd("REKEY");
    j.a.take(&mut j.peer, r);
    pump(&mut j.c, &mut j.l, &mut j.peer, &mut j.a, &mut j.at, &mut j.now);
    assert!(j.l.authorized(), "{:?}", j.l.log);
    assert_eq!(j.peer.state()["authorized"], "1");
    assert!(!j.peer.said.iter().any(|x| x.starts_with("DISCONNECT")), "{:?}", j.peer.said);
    let k = j.peer.keys();
    assert_ne!(k["igtk"], before["igtk"], "hostapd made a new IGTK");
    assert_ne!(k["igtk_id"], before["igtk_id"], "in the other key ID (4 or 5)");
    // a forged one (bad MIC): dropped
    let mut f = unhx(j.peer.cmd("BIPDEAUTH 3")[0].strip_prefix("MGMT ").unwrap());
    let n = f.len();
    f[n - 1] ^= 0x55;
    j.now += 10;
    j.l.on_frame(&mut j.c, &f, Some(-40), j.now);
    assert!(j.l.authorized(), "a forged BIP frame is dropped: {:?}", j.l.log);
    // the real one: honoured
    let f = unhx(j.peer.cmd("BIPDEAUTH 3")[0].strip_prefix("MGMT ").unwrap());
    j.now += 10;
    j.l.on_frame(&mut j.c, &f, Some(-40), j.now);
    assert!(!j.l.connected(), "hostapd's BIP-protected deauthentication ends the link: {:?}", j.l.log);
}

// ---------------------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------------------

const AKM_SAE: &str = "1024";
const NEEDS_PEER: &str = "HYDRA_HOSTAP_PEER is not set: build the peer with tools/wifi/hostap-interop.sh build and set it (hostap-interop.sh test prints the command)";
const AKM_PSK: &str = "2";

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_wpa3_hunting_and_pecking_pmf_required() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae", "pmf=2", "pwe=hnp"], eapol::Policy::FULL, PASS, PASS);
    assert!(j.a.events.iter().any(|e| e.starts_with("SAEOK")), "{:?}", j.a.events);
    assert!(has(&j.l, "SAE authentication done (hunting and pecking, group 19)"), "{:?}", j.l.log);
    assert!(has(&j.l, "WPA3-SAE 4-way handshake done"), "{:?}", j.l.log);
    assert_up(&mut j, AKM_SAE, "1");
    rekey_and_bip(&mut j);
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_wpa3_hash_to_element() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae", "pmf=2", "pwe=h2e"], eapol::Policy::FULL, PASS, PASS);
    assert!(has(&j.l, "SAE authentication done (hash-to-element"), "{:?}", j.l.log);
    assert_up(&mut j, AKM_SAE, "1");
    rekey_and_bip(&mut j);
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_transition_mode_joins_with_sae() {
    // the phone hotspot's mode: AKMs 2 and 8, PMF capable, H2E and hunting and pecking
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae+psk", "pmf=1", "pwe=both"], eapol::Policy::FULL, PASS, PASS);
    assert!(has(&j.l, "SAE authentication done"), "{:?}", j.l.log);
    assert_up(&mut j, AKM_SAE, "1");
    rekey_and_bip(&mut j);
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_transition_mode_without_sae_joins_with_psk_and_pmf() {
    // the boot word rtwnosae: WPA2-PSK on the same network, PMF still used
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae+psk", "pmf=1", "pwe=both"], eapol::Policy { sae: false, pmf: true }, PASS, PASS);
    assert!(has(&j.l, "WPA2 4-way handshake done"), "{:?}", j.l.log);
    assert_up(&mut j, AKM_PSK, "1");
    rekey_and_bip(&mut j);
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_wpa2_psk_without_pmf() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=psk", "pmf=0"], eapol::Policy::FULL, PASS, PASS);
    assert_up(&mut j, AKM_PSK, "0");
    assert!(!j.l.pmf_active());
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_anti_clogging_tokens_both_methods() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for pwe in ["pwe=hnp", "pwe=h2e"] {
        let mut j = join(&["akm=sae", "pmf=2", pwe, "token=2"], eapol::Policy::FULL, PASS, PASS);
        assert!(j.a.events.iter().any(|e| e == "TOKENOK"), "{}: hostapd's parser found our token: {:?}", pwe, j.a.events);
        assert_up(&mut j, AKM_SAE, "1");
    }
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_wrong_password_never_associates() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for pwe in ["pwe=hnp", "pwe=h2e"] {
        let mut j = join(&["akm=sae", "pmf=2", pwe], eapol::Policy::FULL, b"another-password", PASS);
        assert!(j.a.events.iter().any(|e| e == "CONFIRMBAD"), "{}: hostapd refused our confirm: {:?}", pwe, j.a.events);
        assert!(!j.a.events.iter().any(|e| e.starts_with("SAEOK") || e.starts_with("ASSOC")), "{:?}", j.a.events);
        assert!(!j.l.connected());
        // hostapd's confirm does not check at the station either: the timer ends it
        for i in 1..=4 {
            j.now += 610;
            j.l.tick(&mut j.c, j.now + i);
        }
        assert!(!j.l.joining() && !j.l.connected(), "{:?}", j.l.log);
    }
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_transition_disable_makes_the_ssid_strict() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae+psk", "pmf=1", "pwe=both", "td=1"], eapol::Policy::FULL, PASS, PASS);
    assert_up(&mut j, AKM_SAE, "1");
    assert!(j.l.td, "hostapd's Transition Disable KDE taken: {:?}", j.l.log);
    assert!(j.l.sae_strict.pinned(SSID), "the SSID is strict and pinned");
    assert!(!j.l.psk_fallback_ok(&peer_entry(&mut j.peer).bss), "never WPA2-PSK again");
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_transition_disable_on_a_psk_link_is_not_applied() {
    // review 1: SAE off in the driver, the link is WPA2-PSK: hostapd's TD KDE is ignored
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae+psk", "pmf=1", "pwe=both", "td=1"], eapol::Policy { sae: false, pmf: true }, PASS, PASS);
    assert_up(&mut j, AKM_PSK, "1");
    assert!(!j.l.td, "{:?}", j.l.log);
    assert!(!j.l.sae_strict.pinned(SSID));
    assert!(has(&j.l, "Transition Disable on a WPA2-PSK link: not applied"), "{:?}", j.l.log);
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_pmksa_caching_skips_sae() {
    // after a full SAE join, a new association names the cached PMKID after open
    // authentication; hostapd's PMKSA cache takes it and runs the 4-way with that PMK
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae+psk", "pmf=1", "pwe=both"], eapol::Policy::FULL, PASS, PASS);
    assert_up(&mut j, AKM_SAE, "1");
    let entry = peer_entry(&mut j.peer);
    j.l.disconnect(&mut j.c, "test");
    pump(&mut j.c, &mut j.l, &mut j.peer, &mut j.a, &mut j.at, &mut j.now);
    assert_eq!(j.peer.state()["authorized"], "0", "hostapd saw the station leave");
    j.now += 1000;
    j.l.connect(&mut j.c, &entry, j.now).expect("connect");
    pump(&mut j.c, &mut j.l, &mut j.peer, &mut j.a, &mut j.at, &mut j.now);
    assert!(j.a.events.iter().any(|e| e.starts_with("ASSOCOK") && e.contains("pmksa=1")), "hostapd found the PMKSA: {:?}", j.a.events);
    assert!(has(&j.l, "PMKSA cached for this access point"), "{:?}", j.l.log);
    assert_eq!(j.a.events.iter().filter(|e| e.starts_with("SAEOK")).count(), 1, "no second SAE exchange");
    assert_up(&mut j, AKM_SAE, "1");
    assert_eq!(j.l.pmksa_hits, 1);
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_restarted_ap_refuses_the_cached_pmkid_then_sae() {
    // the access point forgot our PMKSA (a restarted hotspot): status 53, then full SAE
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae", "pmf=2", "pwe=h2e"], eapol::Policy::FULL, PASS, PASS);
    assert_up(&mut j, AKM_SAE, "1");
    j.l.disconnect(&mut j.c, "test");
    pump(&mut j.c, &mut j.l, &mut j.peer, &mut j.a, &mut j.at, &mut j.now);
    let mut peer = Peer::start(&["akm=sae", "pmf=2", "pwe=h2e"], PASS).expect(NEEDS_PEER);
    let entry = peer_entry(&mut peer);
    let mut a = Air::new();
    j.now += 1000;
    j.l.connect(&mut j.c, &entry, j.now).expect("connect");
    pump(&mut j.c, &mut j.l, &mut peer, &mut a, &mut j.at, &mut j.now);
    assert!(a.events.iter().any(|e| e == "ASSOCFAIL 53"), "{:?}", a.events);
    // the driver's rejoins (main.rs joins again after rejoin_ms): the cached PMKSA once
    // more (review 1 of 25-W), refused again and dropped, then a full SAE exchange
    for _ in 0..4 {
        if j.l.authorized() {
            break;
        }
        assert!(!j.l.joining() && !j.l.connected(), "{:?}", j.l.log);
        j.now += j.l.rejoin_ms.unwrap_or(500) + 10;
        j.l.connect(&mut j.c, &entry, j.now).expect("connect");
        pump(&mut j.c, &mut j.l, &mut peer, &mut a, &mut j.at, &mut j.now);
    }
    assert_eq!(a.events.iter().filter(|e| *e == "ASSOCFAIL 53").count(), 2, "{:?}", a.events);
    assert!(a.events.iter().any(|e| e.starts_with("SAEOK")), "{:?}\n{:?}", a.events, j.l.log);
    j.peer = peer;
    j.a = a;
    assert_up(&mut j, AKM_SAE, "1");
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_beacon_protection_bigtk_is_ignored() {
    // hostapd sends a BIGTK KDE to PMF stations when beacon protection is on (newer
    // phones' hotspots): the station, which does not do beacon protection, joins anyway
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae+psk", "pmf=1", "pwe=both", "bprot=1"], eapol::Policy::FULL, PASS, PASS);
    assert_up(&mut j, AKM_SAE, "1");
    rekey_and_bip(&mut j);
}

#[test]
#[ignore = "live: needs the hostapd peer (HYDRA_HOSTAP_PEER; tools/wifi/hostap-interop.sh test)"]
fn hostapd_sae_ext_key_offered_too_joins_with_akm_8() {
    // a Wi-Fi 7 era access point offering AKMs 2, 8 and 24 (SAE-EXT-KEY): AKM 8
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut j = join(&["akm=sae+saeext+psk", "pmf=1", "pwe=both"], eapol::Policy::FULL, PASS, PASS);
    assert_up(&mut j, AKM_SAE, "1");
}
