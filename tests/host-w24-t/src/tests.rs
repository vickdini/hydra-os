//! Group 24-T's host tests: see `lib.rs`.
use crate::fake::{self, Fake};
use crate::host::{self, Host};
use crate::mgmt as m;
use crate::{hci, l2cap, rtl, sha256};

// -------------------------------------------------------------------------------------
// The test rig: the host stack against the fake controller, time in milliseconds.
// -------------------------------------------------------------------------------------

struct Rig {
    h: Host,
    f: Fake,
    now: u64,
    ctl: u32,
    /// Every packet the host sent to the controller (H4), in order (24-T review 1).
    tx: Vec<Vec<u8>>,
}

impl Rig {
    fn new() -> Rig {
        let mut r = Rig { h: Host::new(), f: Fake::new(), now: 1000, ctl: 0, tx: Vec::new() };
        r.h.attach("usb fake");
        r.run(200);
        assert!(r.h.ready(), "init: {:?}", r.h.log);
        r.ctl = r.h.open(1, host::DEV_NONE, host::CH_CONTROL, true, true).unwrap();
        r
    }

    /// Runs the pair for `ms` milliseconds.
    fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.step();
            self.now += 1;
        }
    }

    fn step(&mut self) {
        for _ in 0..64 {
            let mut busy = false;
            while let Some(p) = self.h.take_tx() {
                self.tx.push(p.clone());
                self.f.send(self.now, &p);
                busy = true;
            }
            for p in self.f.poll(self.now) {
                self.h.rx(p[0], &p[1..]);
                busy = true;
            }
            self.h.tick(self.now);
            if !busy {
                break;
            }
        }
    }

    fn mgmt(&mut self, op: u16, p: &[u8]) {
        let pkt = m::packet(op, 0, p);
        self.h.send(self.ctl, &pkt).unwrap();
    }

    /// Every mgmt packet waiting on the control socket: (code, params).
    fn events(&mut self) -> Vec<(u16, Vec<u8>)> {
        let mut v = Vec::new();
        while let Ok(p) = self.h.recv(self.ctl, false) {
            let (code, _, params) = m::parse(&p).expect("mgmt packet");
            v.push((code, params.to_vec()));
        }
        v
    }

    /// The command complete (or status) for `op` among `ev`: (status, data).
    fn reply(ev: &[(u16, Vec<u8>)], op: u16) -> Option<(u8, Vec<u8>)> {
        ev.iter().find_map(|(c, p)| {
            if (*c == m::EV_CMD_COMPLETE || *c == m::EV_CMD_STATUS) && u16::from_le_bytes([p[0], p[1]]) == op {
                Some((p[2], p[3..].to_vec()))
            } else {
                None
            }
        })
    }

    fn power_on(&mut self) {
        self.mgmt(m::OP_SET_POWERED, &[1]);
        self.run(200);
        let ev = self.events();
        let (st, d) = Self::reply(&ev, m::OP_SET_POWERED).expect("SET_POWERED reply");
        assert_eq!(st, 0);
        assert!(u32::from_le_bytes([d[0], d[1], d[2], d[3]]) & m::S_POWERED != 0);
        assert!(self.h.powered());
    }

    fn found(ev: &[(u16, Vec<u8>)]) -> Vec<(hci::Bdaddr, u8, Vec<u8>)> {
        ev.iter()
            .filter(|(c, _)| *c == m::EV_DEVICE_FOUND)
            .map(|(_, p)| {
                let a: hci::Bdaddr = p[..6].try_into().unwrap();
                let n = u16::from_le_bytes([p[12], p[13]]) as usize;
                (a, p[6], p[14..14 + n].to_vec())
            })
            .collect()
    }
}

fn addr_info(a: &hci::Bdaddr, ty: u8) -> Vec<u8> {
    m::addr_info(a, ty).to_vec()
}

// -------------------------------------------------------------------------------------
// Encodings
// -------------------------------------------------------------------------------------

#[test]
fn hci_command_event_acl_round_trip() {
    let c = hci::command(hci::RESET, &[]);
    assert_eq!(c, [0x03, 0x0c, 0x00]);
    assert_eq!(hci::parse_command(&c), Some((hci::RESET, &[][..])));
    assert_eq!(hci::op(0x3F, 0x20), 0xFC20);
    assert_eq!(hci::RTL_READ_ROM_VERSION, 0xFC6D);
    let e = hci::event(hci::EV_CMD_COMPLETE, &[1, 0x03, 0x0c, 0]);
    assert_eq!(e, [0x0e, 4, 1, 0x03, 0x0c, 0]);
    let (code, p) = hci::parse_event(&e).unwrap();
    assert_eq!(code, hci::EV_CMD_COMPLETE);
    assert_eq!(hci::cmd_complete(p), Some((1, hci::RESET, &[0u8][..])));
    assert_eq!(hci::cmd_status(&[0, 1, 0x01, 0x04]), Some((0, 1, hci::INQUIRY)));
    let a = hci::acl(0x0042, 2, b"abc");
    assert_eq!(a, [0x42, 0x20, 3, 0, b'a', b'b', b'c']);
    assert_eq!(hci::parse_acl(&a), Some((0x42, 2, &b"abc"[..])));
    assert!(hci::parse_event(&[0x0e, 5, 1]).is_none(), "short event refused");
    assert!(hci::parse_acl(&[0x42, 0x20, 9, 0, 1]).is_none(), "short ACL refused");
}

#[test]
fn reassembly_splits_and_joins_usb_transfers() {
    let mut r = hci::Reassembly::new(false);
    let mut out = Vec::new();
    let e1 = hci::event(hci::EV_INQUIRY_COMPLETE, &[0]);
    let e2 = hci::event(hci::EV_CMD_STATUS, &[0, 1, 1, 4]);
    let mut both = e1.clone();
    both.extend_from_slice(&e2);
    r.push(&both[..2], &mut out);
    assert!(out.is_empty());
    r.push(&both[2..], &mut out);
    assert_eq!(out, vec![e1, e2]);
    let mut ra = hci::Reassembly::new(true);
    out.clear();
    let a = hci::acl(1, 2, &[7u8; 300]);
    ra.push(&a[..100], &mut out);
    ra.push(&a[100..], &mut out);
    assert_eq!(out, vec![a]);
}

#[test]
fn eir_name_complete_and_short() {
    let mut v = Vec::new();
    hci::eir_push(&mut v, 0x01, &[6]);
    hci::eir_push(&mut v, 0x08, b"Ph");
    assert_eq!(hci::eir_name(&v), Some(&b"Ph"[..]));
    hci::eir_push(&mut v, 0x09, b"Phone");
    assert_eq!(hci::eir_name(&v), Some(&b"Phone"[..]));
    assert_eq!(hci::eir_name(&[0x05, 0x09, b'a']), None, "overrunning field ignored");
}

#[test]
fn mgmt_encoding() {
    let p = m::packet(m::OP_READ_VERSION, m::INDEX_NONE, &[]);
    assert_eq!(p, [1, 0, 0xff, 0xff, 0, 0]);
    assert_eq!(m::parse(&p), Some((1, 0xffff, &[][..])));
    let c = m::complete(0, m::OP_SET_POWERED, 0, &[1, 0, 0, 0]);
    assert_eq!(c, [1, 0, 0, 0, 7, 0, 5, 0, 0, 1, 0, 0, 0]);
    let s = m::status(0, m::OP_PAIR_DEVICE, m::BUSY);
    assert_eq!(s, [2, 0, 0, 0, 3, 0, 0x19, 0, 0x0a]);
    assert!(m::read_only(m::OP_READ_INFO));
    assert!(!m::read_only(m::OP_SET_POWERED));
    let ai = m::addr_info(&[1, 2, 3, 4, 5, 6], m::ADDR_LE_RANDOM);
    assert_eq!(m::parse_addr(&ai), Some(([1, 2, 3, 4, 5, 6], 2)));
    assert!(m::COMMANDS.contains(&m::OP_PAIR_DEVICE));
    assert!(m::EVENTS.contains(&m::EV_NEW_LINK_KEY));
}

#[test]
fn l2cap_frames_signals_fragments() {
    let f = l2cap::frame(0x40, b"hello");
    assert_eq!(f, [5, 0, 0x40, 0, b'h', b'e', b'l', b'l', b'o']);
    assert_eq!(l2cap::parse_frame(&f), Some((0x40, &b"hello"[..])));
    let mut s = l2cap::sig(l2cap::CONN_REQ, 3, &l2cap::conn_req(1, 0x40));
    s.extend_from_slice(&l2cap::sig(l2cap::ECHO_REQ, 4, b"x"));
    let v = l2cap::parse_sigs(&s);
    assert_eq!(v.len(), 2);
    assert_eq!((v[0].0, v[0].1, l2cap::u16_at(v[0].2, 0)), (l2cap::CONN_REQ, 3, 1));
    assert_eq!(l2cap::conf_mtu(&l2cap::conf_req(0x41, 1013)[4..]), Some(1013));
    let big = l2cap::frame(0x40, &[9u8; 2500]);
    let parts = l2cap::fragment(&big, 1021);
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].0, 2);
    assert_eq!(parts[1].0, 1);
    let mut rx = l2cap::Rx::default();
    let mut got = None;
    for (pb, d) in &parts {
        got = rx.push(*pb, d);
    }
    assert_eq!(got.as_deref(), Some(&big[..]));
}

#[test]
fn sdp_answers_empty() {
    // ServiceSearchAttributeRequest, transaction 7
    let r = fake::sdp_answer(&[0x06, 0, 7, 0, 10, 0x35, 3, 0x19, 0x10, 0x02, 0, 0xff, 0x35, 0]).unwrap();
    assert_eq!(r, [0x07, 0, 7, 0, 5, 0, 2, 0x35, 0, 0]);
}

// -------------------------------------------------------------------------------------
// Realtek firmware
// -------------------------------------------------------------------------------------

/// A synthetic epatch v1 file: two patches (chip ids 1 and 2), project id 10.
fn synthetic() -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(b"Realtech");
    f.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // fw version
    f.extend_from_slice(&2u16.to_le_bytes()); // patches
    // chip ids, lengths, offsets
    f.extend_from_slice(&1u16.to_le_bytes());
    f.extend_from_slice(&2u16.to_le_bytes());
    f.extend_from_slice(&300u16.to_le_bytes());
    f.extend_from_slice(&8u16.to_le_bytes());
    let off1 = 14 + 2 * 2 * 4;
    let off2 = off1 + 300;
    f.extend_from_slice(&(off1 as u32).to_le_bytes());
    f.extend_from_slice(&(off2 as u32).to_le_bytes());
    f.extend((0..300).map(|i| i as u8));
    f.extend_from_slice(&[0xAA; 8]);
    // extension section: project id 10, then the signature
    f.extend_from_slice(&[10, 1, 0, 0x51, 0x04, 0xfd, 0x77]);
    f
}

#[test]
fn epatch_synthetic_parse_and_image() {
    let f = synthetic();
    let e = rtl::parse(&f).unwrap();
    assert_eq!(e.fw_version, 0x1234_5678);
    assert_eq!(e.project, 10);
    assert_eq!(e.patches.len(), 2);
    let chip = rtl::chip_of(0x8821, 0x000c).unwrap();
    // ROM version 0 → chip id 1
    let img = rtl::image(&f, &e, chip, 0, Some(&[0x55, 0xab, 0x23, 0x87, 0, 0])).unwrap();
    assert_eq!(img.len(), 300 + 6);
    assert_eq!(&img[296..300], &0x1234_5678u32.to_le_bytes());
    assert_eq!(&img[..4], &[0, 1, 2, 3]);
    // ROM version 1 → chip id 2
    let img2 = rtl::image(&f, &e, chip, 1, None).unwrap();
    assert_eq!(img2.len(), 8);
    assert!(rtl::image(&f, &e, chip, 5, None).is_err(), "no patch for that ROM");
    // damaged files
    let mut bad = f.clone();
    bad[0] = b'X';
    assert!(rtl::parse(&bad).is_err());
    let mut bad = f.clone();
    let n = bad.len();
    bad[n - 1] = 0;
    assert!(rtl::parse(&bad).is_err(), "signature");
    let mut bad = f.clone();
    bad[14 + 8] = 0xff; // offset of patch 1 beyond the file
    bad[14 + 9] = 0xff;
    assert!(rtl::parse(&bad).is_err());
    assert!(rtl::parse(&f[..20]).is_err());
}

#[test]
fn fragments_numbering() {
    let img = vec![1u8; 252 * 3];
    let fr = rtl::fragments(&img);
    // exact multiple of 252: an empty last fragment marks the end
    assert_eq!(fr.len(), 4);
    assert_eq!(fr[0][0], 0);
    assert_eq!(fr[2][0], 2);
    assert_eq!(fr[3], vec![0x83]);
    let img = vec![1u8; 600];
    let fr = rtl::fragments(&img);
    assert_eq!(fr.len(), 3);
    assert_eq!(fr[2][0], 0x82);
    assert_eq!(fr[2].len(), 1 + 96);
    let total: usize = fr.iter().map(|x| x.len() - 1).sum();
    assert_eq!(total, 600);
    // past index 0x7f the numbering wraps to 1..
    let img = vec![0u8; 252 * 130 + 10];
    let fr = rtl::fragments(&img);
    assert_eq!(fr[0x7f][0], 0x7f);
    assert_eq!(fr[0x80][0], 1);
    assert!(fr.last().unwrap()[0] & 0x80 != 0);
}

#[test]
fn config_check() {
    assert!(rtl::config_ok(&[0x55, 0xab, 0x23, 0x87, 0x04, 0x00, 0xd9, 0x00, 0x01, 0x0f]));
    assert!(!rtl::config_ok(&[0x55, 0xab, 0x23, 0x88, 0, 0]));
    assert!(!rtl::config_ok(&[0x55, 0xab, 0x23, 0x87, 0x09, 0x00, 1]), "length past the end");
}

/// The real files (linux-firmware's rtl_bt/, downloaded for the test into the ignored
/// `scratch/w24t/fw/` or `$HYDRA_BT_FW`, never committed): skipped when absent.
fn real(name: &str) -> Option<Vec<u8>> {
    let mut dirs = vec![format!("{}/../../scratch/w24t/fw/", env!("CARGO_MANIFEST_DIR"))];
    if let Ok(d) = std::env::var("HYDRA_BT_FW") {
        dirs.insert(0, format!("{d}/"));
    }
    for dir in dirs {
        if let Ok(d) = std::fs::read(format!("{dir}{name}")) {
            return Some(d);
        }
    }
    eprintln!("{name}: not found, real-file test skipped");
    None
}

#[test]
fn epatch_real_rtl8821c() {
    let Some(f) = real("rtl8821c_fw.bin") else { return };
    let h = sha256::digest(&f);
    assert_eq!(&sha256::hex(&h)[..], b"dfe7ef772d078ec09490c02190a32fcd40b3eaf3b040049d8930eb80e6d5743c");
    assert!(rtl::known(&h).is_some());
    let e = rtl::parse(&f).unwrap();
    assert_eq!(e.project, 10, "8821C project id");
    assert!(!e.patches.is_empty());
    let chip = rtl::chip_of(0x8821, 0x000c).unwrap();
    let cfg = real("rtl8821c_config.bin");
    if let Some(c) = &cfg {
        assert_eq!(&sha256::hex(&sha256::digest(c))[..], b"292717b0610ce920f66b734c299d349ea59a4c4400044078d8fc65625f17e382");
        assert!(rtl::config_ok(c));
    }
    for rom in 0..e.patches.len() as u8 {
        let Some(&(_, _, len)) = e.patches.iter().find(|p| p.0 == rom as u16 + 1) else { continue };
        let img = rtl::image(&f, &e, chip, rom, cfg.as_deref()).unwrap();
        assert_eq!(img.len(), len as usize + cfg.as_ref().map_or(0, |c| c.len()));
        assert_eq!(&img[len as usize - 4..len as usize], &e.fw_version.to_le_bytes());
        let fr = rtl::fragments(&img);
        assert!(fr.iter().all(|x| x.len() <= 253));
        eprintln!("rom {rom}: image {} bytes, {} fragments, fw version {:#x}", img.len(), fr.len(), e.fw_version);
    }
}

#[test]
fn chip_table() {
    assert_eq!(rtl::chip_of(0x8821, 0x000c).unwrap().fw, "rtl_bt/rtl8821c_fw.bin");
    assert!(rtl::chip_of(0x1234, 0).is_none());
}

// -------------------------------------------------------------------------------------
// Host stack against the fake controller
// -------------------------------------------------------------------------------------

#[test]
fn init_and_read_info() {
    let mut r = Rig::new();
    assert_eq!(r.h.info.addr, fake::LOCAL);
    assert_eq!(r.h.info.manufacturer, 0x05F1);
    assert!(r.h.info.ssp() && r.h.info.le());
    for op in [m::OP_READ_VERSION, m::OP_READ_INDEX_LIST, m::OP_READ_COMMANDS] {
        r.h.send(r.ctl, &m::packet(op, m::INDEX_NONE, &[])).unwrap();
    }
    r.run(5);
    let ev = r.events();
    let (_, d) = Rig::reply(&ev, m::OP_READ_VERSION).unwrap();
    assert_eq!(d, [1, 23, 0]);
    let (_, d) = Rig::reply(&ev, m::OP_READ_INDEX_LIST).unwrap();
    assert_eq!(d, [1, 0, 0, 0]);
    let (_, d) = Rig::reply(&ev, m::OP_READ_COMMANDS).unwrap();
    let nc = u16::from_le_bytes([d[0], d[1]]) as usize;
    assert_eq!(nc, m::COMMANDS.len());
    r.mgmt(m::OP_READ_INFO, &[]);
    r.run(5);
    let ev = r.events();
    let (st, d) = Rig::reply(&ev, m::OP_READ_INFO).unwrap();
    assert_eq!(st, 0);
    assert_eq!(&d[..6], &fake::LOCAL);
    assert_eq!(d.len(), 6 + 1 + 2 + 4 + 4 + 3 + 249 + 11);
    // hci_dev_info for HCIGETDEVINFO
    let di = r.h.dev_info().unwrap();
    assert_eq!(&di[2..7], b"hci0\0");
    assert_eq!(&di[10..16], &fake::LOCAL);
}

#[test]
fn power_on_off_and_rfkill() {
    let mut r = Rig::new();
    r.power_on();
    r.events();
    r.mgmt(m::OP_SET_POWERED, &[0]);
    r.run(50);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_SET_POWERED).unwrap().0, 0);
    assert!(!r.h.powered());
    r.h.set_blocked(true);
    r.mgmt(m::OP_SET_POWERED, &[1]);
    r.run(50);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_SET_POWERED).unwrap().0, m::RFKILLED);
    r.h.set_blocked(false);
    r.power_on();
    r.h.set_blocked(true);
    r.run(50);
    assert!(!r.h.powered(), "an rfkill block powers the adapter off");
}

#[test]
fn untrusted_control_socket_cannot_change() {
    let mut r = Rig::new();
    let u = r.h.open(1, host::DEV_NONE, host::CH_CONTROL, false, false).unwrap();
    r.h.send(u, &m::packet(m::OP_SET_POWERED, 0, &[1])).unwrap();
    r.h.send(u, &m::packet(m::OP_READ_INFO, 0, &[])).unwrap();
    r.run(20);
    let mut st = Vec::new();
    while let Ok(p) = r.h.recv(u, false) {
        let (c, _, q) = m::parse(&p).unwrap();
        if c == m::EV_CMD_COMPLETE || c == m::EV_CMD_STATUS {
            st.push((u16::from_le_bytes([q[0], q[1]]), q[2]));
        }
    }
    assert!(st.contains(&(m::OP_SET_POWERED, m::PERMISSION_DENIED)), "{st:?}");
    assert!(st.contains(&(m::OP_READ_INFO, 0)), "{st:?}");
    assert!(!r.h.powered());
    assert_eq!(r.h.open(1, host::DEV_NONE, host::CH_MONITOR, false, false), Err(1), "monitor needs CAP_NET_RAW");
}

#[test]
fn discovery_finds_fake_devices() {
    let mut r = Rig::new();
    r.power_on();
    r.events();
    r.mgmt(m::OP_START_DISCOVERY, &[m::DISC_BREDR | m::DISC_LE]);
    r.run(9000);
    let mut ev = r.events();
    r.run(15000);
    ev.extend(r.events());
    assert_eq!(Rig::reply(&ev, m::OP_START_DISCOVERY).unwrap().0, 0);
    let disc: Vec<u8> = ev.iter().filter(|e| e.0 == m::EV_DISCOVERING).map(|e| e.1[1]).collect();
    assert!(disc.first() == Some(&1), "{disc:?}");
    let f = Rig::found(&ev);
    for d in fake::DEVICES {
        let ty = if d.le { m::ADDR_LE_RANDOM } else { m::ADDR_BREDR };
        let hit = f.iter().find(|x| x.0 == d.addr && x.1 == ty);
        assert!(hit.is_some(), "{} not found: {:?}", String::from_utf8_lossy(d.name), f);
        assert!(f.iter().any(|x| x.0 == d.addr && hci::eir_name(&x.2) == Some(d.name)), "name of {}", String::from_utf8_lossy(d.name));
    }
    // the discovery ends by itself (BlueZ starts the next one)
    assert!(ev.iter().any(|e| e.0 == m::EV_DISCOVERING && e.1[1] == 0), "discovery ended");
    r.mgmt(m::OP_STOP_DISCOVERY, &[m::DISC_BREDR | m::DISC_LE]);
    r.run(10);
    let ev = r.events();
    assert_ne!(Rig::reply(&ev, m::OP_STOP_DISCOVERY).unwrap().0, 0, "stop when none runs");
}

#[test]
fn stop_discovery_cancels_inquiry() {
    let mut r = Rig::new();
    r.power_on();
    r.mgmt(m::OP_START_DISCOVERY, &[m::DISC_BREDR]);
    r.run(100);
    r.events();
    r.mgmt(m::OP_STOP_DISCOVERY, &[m::DISC_BREDR]);
    r.run(200);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_STOP_DISCOVERY).unwrap().0, 0);
    assert!(ev.iter().any(|e| e.0 == m::EV_DISCOVERING && e.1[1] == 0));
    assert!(r.f.seen.contains(&hci::INQUIRY_CANCEL));
}

fn pair(r: &mut Rig, d: usize, answer: Option<bool>) -> (Vec<(u16, Vec<u8>)>, u8) {
    let a = fake::DEVICES[d].addr;
    let mut p = addr_info(&a, m::ADDR_BREDR);
    p.push(0x04); // KeyboardDisplay, as bluetoothd's agent
    r.mgmt(m::OP_PAIR_DEVICE, &p);
    let mut all = Vec::new();
    for _ in 0..100 {
        r.run(50);
        let ev = r.events();
        let ask = ev.iter().find(|e| e.0 == m::EV_USER_CONFIRM_REQUEST).cloned();
        all.extend(ev);
        if let Some((_, q)) = ask {
            let yes = answer.expect("no question expected");
            let op = if yes { m::OP_USER_CONFIRM_REPLY } else { m::OP_USER_CONFIRM_NEG_REPLY };
            r.mgmt(op, &q[..7]);
        }
        if let Some((st, _)) = Rig::reply(&all, m::OP_PAIR_DEVICE) {
            return (all, st);
        }
    }
    panic!("pairing did not finish: {:?}", r.h.log);
}

fn bondable(r: &mut Rig) {
    r.power_on();
    r.mgmt(m::OP_SET_BONDABLE, &[1]);
    r.mgmt(m::OP_SET_IO_CAPABILITY, &[0x04]);
    r.run(20);
    r.events();
}

#[test]
fn pairing_just_works_headset() {
    let mut r = Rig::new();
    bondable(&mut r);
    let (ev, st) = pair(&mut r, 1, None);
    assert_eq!(st, 0, "{:?}", r.h.log);
    assert!(!ev.iter().any(|e| e.0 == m::EV_USER_CONFIRM_REQUEST), "just works: no question");
    assert!(ev.iter().any(|e| e.0 == m::EV_DEVICE_CONNECTED));
    let k = ev.iter().find(|e| e.0 == m::EV_NEW_LINK_KEY).expect("NEW_LINK_KEY");
    // store hint, address, type, key type, value, pin length
    assert_eq!(k.1[0], 1);
    assert_eq!(&k.1[1..7], &fake::DEVICES[1].addr);
    assert_eq!(k.1.len(), 1 + 7 + 1 + 16 + 1);
    assert_eq!(k.1[8], 4, "unauthenticated P-192 key");
    assert!(r.h.keys.iter().any(|x| x.addr == fake::DEVICES[1].addr));
    r.run(7000);
    let ev = r.events();
    assert!(ev.iter().any(|e| e.0 == m::EV_DEVICE_DISCONNECTED), "idle link closed");
    assert_eq!(r.f.links(), 0);
}

#[test]
fn pairing_numeric_comparison_phone() {
    let mut r = Rig::new();
    bondable(&mut r);
    let (ev, st) = pair(&mut r, 0, Some(true));
    assert_eq!(st, 0, "{:?}", r.h.log);
    let q = &ev.iter().find(|e| e.0 == m::EV_USER_CONFIRM_REQUEST).unwrap().1;
    assert_eq!(q[7], 0, "confirm hint 0: show the number");
    assert_eq!(u32::from_le_bytes([q[8], q[9], q[10], q[11]]), fake::PHONE_VALUE);
    let k = ev.iter().find(|e| e.0 == m::EV_NEW_LINK_KEY).expect("NEW_LINK_KEY");
    assert_eq!(k.1[8], 5, "authenticated P-192 key");
    r.run(7000);
    r.events();
    let mut p = addr_info(&fake::DEVICES[0].addr, m::ADDR_BREDR);
    p.push(1);
    r.mgmt(m::OP_UNPAIR_DEVICE, &p);
    r.run(200);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_UNPAIR_DEVICE).unwrap().0, 0);
    assert!(!r.h.keys.iter().any(|x| x.addr == fake::DEVICES[0].addr));
}

#[test]
fn pairing_rejected_by_user() {
    let mut r = Rig::new();
    bondable(&mut r);
    let (ev, st) = pair(&mut r, 0, Some(false));
    assert_eq!(st, m::AUTH_FAILED);
    assert!(!ev.iter().any(|e| e.0 == m::EV_NEW_LINK_KEY));
    assert!(r.h.keys.is_empty());
}

#[test]
fn pairing_fails_for_absent_device() {
    let mut r = Rig::new();
    bondable(&mut r);
    let mut p = addr_info(&[9, 9, 9, 9, 9, 9], m::ADDR_BREDR);
    p.push(0x04);
    r.mgmt(m::OP_PAIR_DEVICE, &p);
    r.run(2000);
    let ev = r.events();
    let (st, _) = Rig::reply(&ev, m::OP_PAIR_DEVICE).unwrap();
    assert_ne!(st, 0);
    let mut p = addr_info(&fake::DEVICES[2].addr, m::ADDR_LE_RANDOM);
    p.push(0x04);
    r.mgmt(m::OP_PAIR_DEVICE, &p);
    // (w25-t: LE pairing is there; the sensor does not take connections: the connect is
    // cancelled)
    r.run(12000);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_PAIR_DEVICE).unwrap().0, m::CONNECT_FAILED, "LE pairing: no connection");
}

#[test]
fn loaded_link_key_authenticates() {
    let mut r = Rig::new();
    bondable(&mut r);
    let (ev, st) = pair(&mut r, 1, None);
    assert_eq!(st, 0);
    let k = ev.iter().find(|e| e.0 == m::EV_NEW_LINK_KEY).unwrap().1.clone();
    r.run(7000);
    // bluetoothd at its next start: LOAD_LINK_KEYS with the stored key
    let mut p = vec![0u8];
    p.extend_from_slice(&1u16.to_le_bytes());
    p.extend_from_slice(&k[1..]);
    r.h.keys.clear();
    r.mgmt(m::OP_LOAD_LINK_KEYS, &p);
    r.run(10);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_LOAD_LINK_KEYS).unwrap().0, 0);
    assert_eq!(r.h.keys.len(), 1);
    assert_eq!(r.h.keys[0].val[..], k[9..25]);
    // pairing again with a key known: ALREADY_PAIRED (bluetoothd removes the bond first)
    let mut p = addr_info(&fake::DEVICES[1].addr, m::ADDR_BREDR);
    p.push(0x04);
    r.mgmt(m::OP_PAIR_DEVICE, &p);
    r.run(10);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_PAIR_DEVICE).map(|x| x.0), Some(m::ALREADY_PAIRED));
}

#[test]
fn l2cap_sdp_query_to_fake_phone() {
    let mut r = Rig::new();
    r.power_on();
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    assert_eq!(r.h.l2_connect(s, fake::DEVICES[0].addr, 0, 1), Err(115), "EINPROGRESS");
    r.run(1500);
    assert!(r.h.poll(s) & host::POLL_OUT != 0, "{:?}", r.h.log);
    let l = r.h.l2_info(s).unwrap();
    assert_eq!(l.psm, 1);
    assert!(r.f.chan_up(l.scid));
    // (w25-t: with its continuation state byte, as the length says; the fake's SDP server
    // checks PDU sizes now)
    let req = [0x06, 0, 1, 0, 10, 0x35, 3, 0x19, 0x01, 0x00, 0, 0xff, 0x35, 0, 0];
    assert_eq!(r.h.send(s, &req), Ok(req.len()));
    r.run(50);
    assert!(r.h.poll(s) & host::POLL_IN != 0);
    let rsp = r.h.recv(s, false).unwrap();
    assert_eq!(rsp[0], 0x07);
    assert_eq!(&rsp[1..3], &[0, 1]);
    r.h.close(s);
    r.run(6000);
    assert_eq!(r.f.links(), 0, "link closed after the last channel");
}

#[test]
fn l2cap_connect_to_absent_device_fails() {
    let mut r = Rig::new();
    r.power_on();
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    let _ = r.h.l2_connect(s, [7, 7, 7, 7, 7, 7], 0, 1);
    r.run(2000);
    let b = r.h.poll(s);
    assert!(b & (host::POLL_ERR | host::POLL_HUP) != 0, "{b:#x}");
    assert_ne!(r.h.take_error(s), 0);
}

#[test]
fn l2cap_listen_bind_conflict() {
    let mut r = Rig::new();
    r.power_on();
    let a = r.h.open(2, 1, 0, true, false).unwrap();
    r.h.l2_bind(a, 31, 0, 0).unwrap();
    r.h.l2_listen(a, 5).unwrap();
    let b = r.h.open(2, 1, 0, true, false).unwrap();
    assert_eq!(r.h.l2_bind(b, 31, 0, 0), Err(98), "EADDRINUSE");
    let c = r.h.open(2, 5, 0, true, false).unwrap();
    // the LE ATT fixed channel (bluetoothd's GATT server)
    r.h.l2_bind(c, 0, l2cap::CID_ATT, 1).unwrap();
    r.h.l2_listen(c, 5).unwrap();
    assert_eq!(r.h.l2_accept(c), Err(11), "EAGAIN");
}

#[test]
fn raw_socket_filter_and_monitor() {
    let mut r = Rig::new();
    r.power_on();
    let s = r.h.open(1, 0, host::CH_RAW, false, false).unwrap();
    let mon = r.h.open(1, host::DEV_NONE, host::CH_MONITOR, true, true).unwrap();
    let f = host::Filter { type_mask: 1 << hci::PKT_EVENT, event_mask: [!0, !0], opcode: 0 };
    r.h.filter(s, Some(f)).unwrap();
    // an unprivileged socket may read the address, not reset
    assert_eq!(r.h.send(s, &[1, 0x03, 0x0c, 0]), Err(1));
    let rd = [1u8, 0x09, 0x10, 0];
    assert_eq!(r.h.send(s, &rd), Ok(4));
    r.run(10);
    let p = r.h.recv(s, false).unwrap();
    assert_eq!(p[0], hci::PKT_EVENT);
    assert_eq!(p[1], hci::EV_CMD_COMPLETE);
    assert_eq!(&p[7..13], &fake::LOCAL);
    let mut n = 0;
    while let Ok(p) = r.h.recv(mon, false) {
        assert!(p.len() >= 6);
        n += 1;
    }
    assert!(n >= 4, "monitor packets: {n}");
    let b = f.to_bytes();
    assert_eq!(host::Filter::from_bytes(&b).unwrap().to_bytes(), b);
}

#[test]
fn detach_hangs_up_and_removes_index() {
    let mut r = Rig::new();
    r.power_on();
    let s = r.h.open(1, 0, host::CH_RAW, false, false).unwrap();
    r.events();
    r.h.detach();
    let ev = r.events();
    assert!(ev.iter().any(|e| e.0 == m::EV_INDEX_REMOVED));
    assert!(r.h.poll(s) & host::POLL_HUP != 0);
    assert!(r.h.dev_info().is_none());
    r.f = Fake::new();
    r.h.attach("usb fake");
    r.run(200);
    assert!(r.h.ready());
    let ev = r.events();
    assert!(ev.iter().any(|e| e.0 == m::EV_INDEX_ADDED));
}

#[test]
fn local_name_class_and_eir() {
    let mut r = Rig::new();
    r.power_on();
    let mut p = vec![0u8; 260];
    p[..9].copy_from_slice(b"hydra-vm1");
    r.mgmt(m::OP_SET_LOCAL_NAME, &p);
    r.mgmt(m::OP_SET_DEV_CLASS, &[0x01, 0x04]);
    r.run(50);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_SET_LOCAL_NAME).unwrap().0, 0);
    assert_eq!(Rig::reply(&ev, m::OP_SET_DEV_CLASS).unwrap().0, 0);
    assert!(r.f.seen.contains(&hci::WRITE_LOCAL_NAME));
    assert!(r.f.seen.contains(&hci::WRITE_CLASS_OF_DEV));
    assert!(r.f.seen.contains(&hci::WRITE_EIR));
    assert_eq!(r.h.name, b"hydra-vm1");
}

#[test]
fn connectable_discoverable_scan_enable() {
    let mut r = Rig::new();
    r.power_on();
    r.mgmt(m::OP_SET_CONNECTABLE, &[1]);
    r.run(20);
    let n0 = r.f.seen.iter().filter(|&&o| o == hci::WRITE_SCAN_ENABLE).count();
    r.mgmt(m::OP_SET_DISCOVERABLE, &[1, 3, 0]);
    r.run(20);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_SET_DISCOVERABLE).unwrap().0, 0);
    assert!(r.h.settings & m::S_DISCOVERABLE != 0);
    assert!(r.f.seen.iter().filter(|&&o| o == hci::WRITE_SCAN_ENABLE).count() > n0);
    r.run(3500);
    assert!(r.h.settings & m::S_DISCOVERABLE == 0, "discoverable timeout");
    r.mgmt(m::OP_SET_CONNECTABLE, &[0]);
    r.mgmt(m::OP_SET_DISCOVERABLE, &[1, 0, 0]);
    r.run(20);
    let ev = r.events();
    assert_eq!(Rig::reply(&ev, m::OP_SET_DISCOVERABLE).unwrap().0, m::REJECTED);
}

#[test]
fn command_timeout_does_not_wedge() {
    let mut h = Host::new();
    h.attach("usb dead");
    let mut now = 0;
    let mut sent = 0;
    while now < 30_000 {
        while h.take_tx().is_some() {
            sent += 1;
        }
        h.tick(now);
        now += 10;
    }
    assert!(sent >= 1);
    assert!(h.n.cmd_timeouts >= 1);
    assert!(!h.ready(), "a controller that does not answer is not used");
    assert!(!h.tx_waiting());
}

// ---- the composite USB device (bt-hci usb.rs, usb-driver udesc.rs) ----

/// A configuration descriptor shaped like the RTL8821CU's: interface 0 = Bluetooth HCI
/// (interrupt IN 0x81, bulk IN 0x82, bulk OUT 0x02), interface 1 = Bluetooth SCO (alt 0 with
/// zero-size isochronous endpoints, alt 1 bigger), interface 2 = the vendor-specific Wi-Fi
/// function (bulk IN 0x84, bulk OUT 0x05, 0x06).
fn rtl8821cu_conf() -> Vec<u8> {
    let mut d: Vec<u8> = Vec::new();
    let ep = |d: &mut Vec<u8>, addr: u8, attr: u8, mps: u16| d.extend_from_slice(&[7, 5, addr, attr, mps as u8, (mps >> 8) as u8, 1]);
    d.extend_from_slice(&[9, 2, 0, 0, 3, 1, 0, 0xE0, 250]);
    d.extend_from_slice(&[9, 4, 0, 0, 3, 0xE0, 1, 1, 0]);
    ep(&mut d, 0x81, 3, 16);
    ep(&mut d, 0x02, 2, 64);
    ep(&mut d, 0x82, 2, 64);
    d.extend_from_slice(&[9, 4, 1, 0, 2, 0xE0, 1, 1, 0]);
    ep(&mut d, 0x03, 1, 0);
    ep(&mut d, 0x83, 1, 0);
    d.extend_from_slice(&[9, 4, 1, 1, 2, 0xE0, 1, 1, 0]);
    ep(&mut d, 0x03, 1, 9);
    ep(&mut d, 0x83, 1, 9);
    d.extend_from_slice(&[9, 4, 2, 0, 3, 0xFF, 0xFF, 0xFF, 0]);
    ep(&mut d, 0x84, 2, 512);
    ep(&mut d, 0x05, 2, 512);
    ep(&mut d, 0x06, 2, 512);
    let n = d.len() as u16;
    d[2] = n as u8;
    d[3] = (n >> 8) as u8;
    d
}

#[test]
fn usb_finds_the_hci_function() {
    let c = rtl8821cu_conf();
    let f = crate::usb::find(&c).expect("HCI function");
    assert_eq!(f, crate::usb::Func { config_value: 1, iface: 0, ev_in: 0x81, ev_mps: 16, acl_in: 0x82, acl_out: 0x02, acl_mps: 64 });
    assert_eq!(crate::usb::command_setup(3), 0x20 | 3u64 << 48);
    // truncated or hostile descriptors never panic and find nothing incomplete
    for cut in 0..c.len() {
        let _ = crate::usb::find(&c[..cut]);
    }
    let mut bad = c.clone();
    bad[9] = 1; // a zero-progress length stops the walk
    assert!(crate::usb::find(&bad).is_none());
    let mut wifi_only = c.clone();
    wifi_only[9 + 5] = 0xFF;
    assert!(crate::usb::find(&wifi_only).is_none(), "no e0/01/01 interface with endpoints");
}

#[test]
fn udesc_composite_claims() {
    use crate::udesc::*;
    let c = rtl8821cu_conf();
    let f = functions(&c);
    assert_eq!(f.len(), 3);
    assert_eq!((f[0].iface, f[0].class, f[0].data), (0, 0xE0, true));
    assert_eq!((f[1].iface, f[1].data), (1, false), "SCO (isochronous only) is no data function");
    assert_eq!((f[2].iface, f[2].class, f[2].data), (2, 0xFF, true));
    assert!(has_bt(&f));
    assert!(!all_claimed(&f, &[]));
    assert!(!all_claimed(&f, &[2]), "Wi-Fi claimed: still open for Bluetooth");
    assert!(!all_claimed(&f, &[0]));
    assert!(all_claimed(&f, &[0, 2]));
    assert!(all_claimed(&[], &[0]), "unknown functions: any claim");
    for cut in 0..c.len() {
        let _ = functions(&c[..cut]);
    }
    let wifi: Vec<Func> = f.iter().copied().filter(|x| x.class == 0xFF).collect();
    assert!(!has_bt(&wifi));
}

#[test]
fn udesc_shared_control_rules() {
    use crate::udesc::*;
    let hci = Setup::of(0x20 | 3u64 << 48); // class, device: an HCI command
    let reg = Setup::of(0xC0 | 0x05 << 8 | 0x100u64 << 16 | 1u64 << 48); // vendor read
    let desc = Setup::of(0x80 | 6 << 8 | 0x200u64 << 16 | 64u64 << 48); // GET_DESCRIPTOR
    // Bluetooth owner (class e0) on a shared device: HCI yes, Wi-Fi registers no
    assert!(control_allowed_shared(&hci, &[0], &[0x81, 0x82, 0x02], &[0xE0], true));
    assert!(!control_allowed_shared(&reg, &[0], &[0x81], &[0xE0], true));
    assert!(control_allowed_shared(&desc, &[0], &[0x81], &[0xE0], true));
    // Wi-Fi owner (class ff): registers yes, HCI commands no
    assert!(control_allowed_shared(&reg, &[2], &[0x84], &[0xFF], true));
    assert!(!control_allowed_shared(&hci, &[2], &[0x84], &[0xFF], true));
    // a sole owner keeps the old rules
    assert!(control_allowed_shared(&reg, &[0], &[0x81], &[0xE0], false));
    assert!(control_allowed_shared(&hci, &[2], &[0x84], &[0xFF], false));
    // interface requests still need the interface
    let iface2 = Setup::of(0x21 | 2u64 << 32);
    assert!(!control_allowed_shared(&iface2, &[0], &[], &[0xE0], true));
}

// -------------------------------------------------------------------------------------
// 24-T review 1
// -------------------------------------------------------------------------------------

impl Rig {
    /// What the host sent since the last call: `('c', opcode)` for commands, `('s', code)`
    /// for L2CAP signalling commands (with their data).
    fn sent(&mut self) -> Vec<(char, u16, Vec<u8>)> {
        let mut v = Vec::new();
        for p in core::mem::take(&mut self.tx) {
            match p[0] {
                hci::PKT_COMMAND => v.push(('c', u16::from_le_bytes([p[1], p[2]]), p[4..].to_vec())),
                hci::PKT_ACL => {
                    let Some((_, _, d)) = hci::parse_acl(&p[1..]) else { continue };
                    let Some((cid, pl)) = l2cap::parse_frame(d) else { continue };
                    if cid == l2cap::CID_SIGNALING {
                        for (c, _, dd) in l2cap::parse_sigs(pl) {
                            v.push(('s', c as u16, dd.to_vec()));
                        }
                    }
                }
                _ => {}
            }
        }
        v
    }

    fn handle_of(&self, a: &hci::Bdaddr) -> u16 {
        self.h.conns.iter().find(|c| c.up && &c.addr == a).expect("link").handle
    }

    /// An event from the controller, made up by the test.
    fn inject_event(&mut self, code: u8, params: &[u8]) {
        self.h.rx(hci::PKT_EVENT, &hci::event(code, params));
    }

    /// An L2CAP signalling command from the peer on link `h`.
    fn inject_sig(&mut self, h: u16, code: u8, ident: u8, d: &[u8]) {
        let f = l2cap::frame(l2cap::CID_SIGNALING, &l2cap::sig(code, ident, d));
        self.h.rx(hci::PKT_ACL, &hci::acl(h, 2, &f));
    }

    /// Answers the pairing questions on the control socket (`yes`) while running `ms`.
    fn run_answering(&mut self, ms: u64, yes: bool) {
        for _ in 0..ms / 50 {
            self.run(50);
            for (c, q) in self.events() {
                if c == m::EV_USER_CONFIRM_REQUEST {
                    let op = if yes { m::OP_USER_CONFIRM_REPLY } else { m::OP_USER_CONFIRM_NEG_REPLY };
                    self.mgmt(op, &q[..7]);
                }
            }
        }
    }
}

const DENIED: [u8; 9] = [0x16, 0x17, 0x18, 0x31, 0x32, 0x33, 0x34, 0x3B, 0xFF];

#[test]
fn review1_unprivileged_raw_socket_gets_only_safe_events() {
    let mut r = Rig::new();
    bondable(&mut r);
    let user = r.h.open(1, 0, host::CH_RAW, false, false).unwrap();
    let root = r.h.open(1, 0, host::CH_RAW, true, true).unwrap();
    let all = host::Filter { type_mask: !0, event_mask: [!0, !0], opcode: 0 };
    let got = r.h.filter(user, Some(all)).unwrap();
    assert_eq!(got.type_mask, 1 << hci::PKT_EVENT, "events only");
    assert_eq!(got.event_mask, host::SEC_EVENT_MASK);
    assert_eq!(r.h.filter(root, Some(all)).unwrap(), all, "CAP_NET_RAW: as asked");
    // even a filter set before the clamp cannot pass a secret: pairing, keys, ACL data
    let (_, st) = pair(&mut r, 0, Some(true));
    assert_eq!(st, 0);
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    let _ = r.h.l2_connect(s, fake::DEVICES[0].addr, 0, 1);
    r.run(1500);
    let mut seen_user = Vec::new();
    while let Ok(p) = r.h.recv(user, false) {
        seen_user.push(p);
    }
    let mut seen_root = Vec::new();
    while let Ok(p) = r.h.recv(root, false) {
        seen_root.push(p);
    }
    assert!(!seen_user.is_empty());
    for p in &seen_user {
        assert_eq!(p[0], hci::PKT_EVENT, "no ACL data for an unprivileged socket");
        assert!(!DENIED.contains(&p[1]), "event {:#x} reached an unprivileged socket", p[1]);
        assert!(host::sec_pass(p));
    }
    assert!(seen_root.iter().any(|p| p[0] == hci::PKT_EVENT && p[1] == hci::EV_LINK_KEY_NOTIFY), "root sees the key");
    assert!(seen_root.iter().any(|p| p[0] == hci::PKT_ACL));
    // a vendor event made up: never to the unprivileged socket
    r.inject_event(0xFF, &[1, 2, 3]);
    assert!(r.h.recv(user, false).is_err());
    assert!(r.h.recv(root, false).is_ok());
    assert!(!host::sec_pass(&[hci::PKT_EVENT, 0x18, 0]));
    assert!(host::sec_pass(&[hci::PKT_EVENT, hci::EV_CMD_COMPLETE, 0]));
    assert!(!host::sec_pass(&[hci::PKT_ACL, 0, 0]));
}

#[test]
fn review1_untrusted_control_socket_gets_no_secrets() {
    let mut r = Rig::new();
    let user = r.h.open(1, host::DEV_NONE, host::CH_CONTROL, false, false).unwrap();
    bondable(&mut r);
    let (ev, st) = pair(&mut r, 0, Some(true));
    assert_eq!(st, 0);
    assert!(ev.iter().any(|e| e.0 == m::EV_NEW_LINK_KEY), "the trusted socket gets the key");
    let mut codes = Vec::new();
    while let Ok(p) = r.h.recv(user, false) {
        codes.push(m::parse(&p).unwrap().0);
    }
    assert!(codes.contains(&m::EV_NEW_SETTINGS), "{codes:?}");
    for c in &codes {
        assert!(m::untrusted_event(*c), "event {c:#x} reached an untrusted socket");
    }
    for c in [m::EV_NEW_LINK_KEY, m::EV_USER_CONFIRM_REQUEST, m::EV_DEVICE_CONNECTED, m::EV_PIN_CODE_REQUEST, m::EV_USER_PASSKEY_REQUEST, m::EV_PASSKEY_NOTIFY, m::EV_DEVICE_FOUND] {
        assert!(!m::untrusted_event(c));
    }
}

#[test]
fn review1_outgoing_channel_waits_for_security() {
    let mut r = Rig::new();
    bondable(&mut r);
    // SDP needs nothing, even when asked for medium
    let sdp = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(sdp, 0, 2, 0).unwrap();
    let _ = r.h.l2_connect(sdp, fake::DEVICES[1].addr, 0, 1);
    r.run(1500);
    assert!(r.h.poll(sdp) & host::POLL_OUT != 0);
    assert!(!r.sent().iter().any(|x| x.0 == 'c' && x.1 == hci::AUTH_REQUESTED), "no authentication for SDP");
    // AVDTP-like PSM 25 at medium: authentication and encryption before the request
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(s, 0, 2, 0).unwrap();
    assert_eq!(r.h.l2_connect(s, fake::DEVICES[1].addr, 0, 25), Err(115));
    r.run(1500);
    assert!(r.h.poll(s) & host::POLL_OUT != 0, "{:?}", r.h.log);
    let sent = r.sent();
    let at = |f: &dyn Fn(&(char, u16, Vec<u8>)) -> bool| sent.iter().position(|x| f(x)).unwrap_or(usize::MAX);
    let auth = at(&|x| x.0 == 'c' && x.1 == hci::AUTH_REQUESTED);
    let enc = at(&|x| x.0 == 'c' && x.1 == hci::SET_CONN_ENCRYPT);
    let req = at(&|x| x.0 == 's' && x.1 == l2cap::CONN_REQ as u16);
    assert!(auth < enc && enc < req && req != usize::MAX, "auth {auth} enc {enc} req {req}");
    let c = r.h.conns.iter().find(|c| c.addr == fake::DEVICES[1].addr).unwrap();
    assert!(c.authenticated && c.encrypted && c.level() == 2);
    // data while the link is encrypted arrives; once encryption is off it is dropped
    let l = r.h.l2_info(s).unwrap();
    let h = r.handle_of(&fake::DEVICES[1].addr);
    let f = l2cap::frame(l.scid, b"hi");
    r.h.rx(hci::PKT_ACL, &hci::acl(h, 2, &f));
    assert_eq!(r.h.recv(s, false).unwrap(), b"hi");
    let mut e = vec![0u8];
    e.extend_from_slice(&h.to_le_bytes());
    e.push(0);
    r.inject_event(hci::EV_ENCRYPT_CHANGE, &e);
    r.h.rx(hci::PKT_ACL, &hci::acl(h, 2, &f));
    assert_eq!(r.h.recv(s, false), Err(11), "below its level: dropped");
}

#[test]
fn review1_outgoing_high_security_refused_without_mitm() {
    let mut r = Rig::new();
    bondable(&mut r);
    // the phone, high, the user says no: EACCES
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(s, 0, 3, 0).unwrap();
    let _ = r.h.l2_connect(s, fake::DEVICES[0].addr, 0, 25);
    r.run_answering(2000, false);
    assert_eq!(r.h.take_error(s), 13, "{:?}", r.h.log);
    assert!(!r.sent().iter().any(|x| x.0 == 's' && x.1 == l2cap::CONN_REQ as u16), "no request without the security");
    // the headset: paired just-works (unauthenticated key); high needs MITM, which it cannot do
    let (_, st) = pair(&mut r, 1, None);
    assert_eq!(st, 0);
    r.sent();
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(s, 0, 3, 0).unwrap();
    let _ = r.h.l2_connect(s, fake::DEVICES[1].addr, 0, 25);
    r.run_answering(2000, true);
    let sent = r.sent();
    assert!(sent.iter().any(|x| x.0 == 'c' && x.1 == hci::LINK_KEY_NEG_REPLY), "the unauthenticated key is not used for high: {:x?} {:?}", sent.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(), r.h.log);
    assert!(!sent.iter().any(|x| x.0 == 'c' && x.1 == hci::LINK_KEY_REPLY));
    let io = sent.iter().find(|x| x.0 == 'c' && x.1 == hci::IO_CAP_REPLY).expect("IO capability reply");
    assert_eq!(io.2[8] & 1, 1, "MITM asked for");
    assert_eq!(r.h.take_error(s), 13);
}

#[test]
fn review1_incoming_channel_pending_until_secure() {
    let mut r = Rig::new();
    bondable(&mut r);
    let lst = r.h.open(2, 1, 0, true, false).unwrap();
    r.h.l2_bind(lst, 25, 0, 0).unwrap();
    r.h.l2_set_opts(lst, 0, 2, 0).unwrap();
    r.h.l2_listen(lst, 5).unwrap();
    // a link to the headset (SDP, no security)
    let sdp = r.h.open(2, 1, 0, false, false).unwrap();
    let _ = r.h.l2_connect(sdp, fake::DEVICES[1].addr, 0, 1);
    r.run(1500);
    let h = r.handle_of(&fake::DEVICES[1].addr);
    r.sent();
    r.inject_sig(h, l2cap::CONN_REQ, 9, &l2cap::conn_req(25, 0x0077));
    r.run(1);
    let first = r.sent();
    let rsp = first.iter().find(|x| x.0 == 's' && x.1 == l2cap::CONN_RSP as u16).expect("answered");
    assert_eq!(l2cap::u16_at(&rsp.2, 4), l2cap::CR_PENDING, "pending while the link is not secure");
    r.run(1500);
    let later = r.sent();
    let ok = later.iter().find(|x| x.0 == 's' && x.1 == l2cap::CONN_RSP as u16).expect("answered again");
    assert_eq!(l2cap::u16_at(&ok.2, 4), l2cap::CR_SUCCESS, "{:?}", r.h.log);
    assert!(later.iter().any(|x| x.0 == 'c' && x.1 == hci::SET_CONN_ENCRYPT));
    let child = r.h.l2_info(lst).unwrap().accept[0];
    assert_eq!(r.h.l2_info(child).unwrap().state, host::L2State::Config);
    // high on a link whose key has no MITM protection: blocked at once
    let hi = r.h.open(2, 1, 0, true, false).unwrap();
    r.h.l2_bind(hi, 27, 0, 0).unwrap();
    r.h.l2_set_opts(hi, 0, 3, 0).unwrap();
    r.h.l2_listen(hi, 5).unwrap();
    r.inject_sig(h, l2cap::CONN_REQ, 10, &l2cap::conn_req(27, 0x0078));
    r.run(1);
    let s = r.sent();
    let rsp = s.iter().find(|x| x.0 == 's' && x.1 == l2cap::CONN_RSP as u16).unwrap();
    assert_eq!(l2cap::u16_at(&rsp.2, 4), l2cap::CR_SEC_BLOCK);
    assert!(r.h.l2_info(hi).unwrap().accept.is_empty());
}

#[test]
fn review1_incoming_channel_blocked_when_pairing_fails() {
    let mut r = Rig::new();
    bondable(&mut r);
    let lst = r.h.open(2, 1, 0, true, false).unwrap();
    r.h.l2_bind(lst, 25, 0, 0).unwrap();
    r.h.l2_set_opts(lst, 0, 2, 0).unwrap();
    r.h.l2_listen(lst, 5).unwrap();
    let sdp = r.h.open(2, 1, 0, false, false).unwrap();
    let _ = r.h.l2_connect(sdp, fake::DEVICES[0].addr, 0, 1);
    r.run(1500);
    let h = r.handle_of(&fake::DEVICES[0].addr);
    r.inject_sig(h, l2cap::CONN_REQ, 9, &l2cap::conn_req(25, 0x0077));
    r.run_answering(2000, false);
    let s = r.sent();
    let last = s.iter().filter(|x| x.0 == 's' && x.1 == l2cap::CONN_RSP as u16).last().unwrap();
    assert_eq!(l2cap::u16_at(&last.2, 4), l2cap::CR_SEC_BLOCK);
    assert!(r.h.l2_info(lst).unwrap().accept.is_empty(), "no child left for accept");
    assert_eq!(r.h.l2_accept(lst), Err(11));
}

#[test]
fn review1_debug_keys_are_not_kept() {
    let mut r = Rig::new();
    bondable(&mut r);
    let a = [1, 2, 3, 4, 5, 6];
    let mut p = Vec::from(&a[..]);
    p.extend_from_slice(&[0x5A; 16]);
    p.push(host::KEY_DEBUG);
    r.inject_event(hci::EV_LINK_KEY_NOTIFY, &p);
    let ev = r.events();
    let k = ev.iter().find(|e| e.0 == m::EV_NEW_LINK_KEY).expect("NEW_LINK_KEY");
    assert_eq!(k.1[0], 0, "store hint 0");
    assert!(r.h.keys.is_empty());
    // not loaded either, and never given to the controller
    let mut l = vec![0u8];
    l.extend_from_slice(&2u16.to_le_bytes());
    for (addr, ty) in [(a, host::KEY_DEBUG), ([6, 5, 4, 3, 2, 1], 4)] {
        l.extend_from_slice(&addr);
        l.push(m::ADDR_BREDR);
        l.push(ty);
        l.extend_from_slice(&[0x11; 16]);
        l.push(0);
    }
    r.mgmt(m::OP_LOAD_LINK_KEYS, &l);
    r.run(10);
    assert_eq!(r.h.keys.len(), 1);
    assert_eq!(r.h.keys[0].ty, 4);
    r.sent();
    r.inject_event(hci::EV_LINK_KEY_REQ, &a);
    r.run(5);
    assert!(r.sent().iter().any(|x| x.0 == 'c' && x.1 == hci::LINK_KEY_NEG_REPLY));
}

#[test]
fn review1_bounded_keys_sockets_links_and_acl_queue() {
    let mut r = Rig::new();
    r.power_on();
    // keys
    for i in 0..300u32 {
        let mut p = Vec::from(&[i as u8, (i >> 8) as u8, 9, 9, 9, 9][..]);
        p.extend_from_slice(&[1; 16]);
        p.push(4);
        r.inject_event(hci::EV_LINK_KEY_NOTIFY, &p);
    }
    assert_eq!(r.h.keys.len(), host::KEYS_MAX);
    // links asked for by peers: one per address, at most CONNS_MAX, forgotten when stale
    r.mgmt(m::OP_SET_CONNECTABLE, &[1]);
    r.run(20);
    let req = |i: u8| {
        let mut p = vec![i, 0x44, 0x44, 0x44, 0x44, 0x44];
        p.extend_from_slice(&[0x0c, 0x02, 0x5a, 1]);
        p
    };
    r.inject_event(hci::EV_CONN_REQUEST, &req(1));
    r.inject_event(hci::EV_CONN_REQUEST, &req(1));
    assert_eq!(r.h.conns.len(), 1, "one entry per address");
    for i in 2..40 {
        r.inject_event(hci::EV_CONN_REQUEST, &req(i));
    }
    assert_eq!(r.h.conns.len(), host::CONNS_OPEN_MAX, "unbonded peers: up to CONNS_OPEN_MAX (24-T review 2)");
    r.run(31000);
    assert!(r.h.conns.is_empty(), "stale links swept");
    // the raw ACL path respects the queue limit
    let raw = r.h.open(1, 0, host::CH_RAW, true, true).unwrap();
    let pkt = { let mut v = vec![hci::PKT_ACL]; v.extend_from_slice(&hci::acl(0x40, 2, &[0; 8])); v };
    let mut refused = false;
    for _ in 0..400 {
        if r.h.send(raw, &pkt) == Err(11) {
            refused = true;
            break;
        }
    }
    assert!(refused, "EAGAIN past the ACL queue limit");
    // sockets
    let mut n = 0;
    loop {
        match r.h.open(2, 1, 0, false, false) {
            Ok(_) => n += 1,
            Err(e) => {
                assert_eq!(e, 105, "ENOBUFS");
                break;
            }
        }
        assert!(n <= host::SOCKS_MAX);
    }
}

// -------------------------------------------------------------------------------------
// 24-T review 2
// -------------------------------------------------------------------------------------

/// LOAD_LINK_KEYS with `n` keys (addresses `[i, i >> 8, base, 7, 7, 7]`): bonds.
fn load_keys(r: &mut Rig, n: usize, base: u8) {
    let mut l = vec![0u8];
    l.extend_from_slice(&(n as u16).to_le_bytes());
    for i in 0..n {
        l.extend_from_slice(&[i as u8, (i >> 8) as u8, base, 7, 7, 7]);
        l.push(m::ADDR_BREDR);
        l.push(4);
        l.extend_from_slice(&[0x22; 16]);
        l.push(0);
    }
    r.mgmt(m::OP_LOAD_LINK_KEYS, &l);
    r.run(10);
    r.events();
}

#[test]
fn review2_short_encryption_key_ends_the_link() {
    // the levels: unknown or below 7 bytes nothing, below 16 at most medium
    assert_eq!(host::link_level_sized(true, true, Some(5), None), 1, "size not known yet");
    assert_eq!(host::link_level_sized(true, true, Some(5), Some(1)), 1);
    assert_eq!(host::link_level_sized(true, true, Some(5), Some(7)), 2);
    assert_eq!(host::link_level_sized(true, true, Some(8), Some(15)), 2);
    assert_eq!(host::link_level_sized(true, true, Some(5), Some(16)), 3);
    assert_eq!(host::link_level_sized(true, true, Some(8), Some(16)), 4);
    // a controller (or a KNOB attacker) settling for a 1-byte key
    let mut r = Rig::new();
    bondable(&mut r);
    r.f.key_size = 1;
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(s, 0, 2, 0).unwrap();
    let _ = r.h.l2_connect(s, fake::DEVICES[1].addr, 0, 25);
    r.run(1500);
    assert_eq!(r.h.take_error(s), 13, "EACCES: {:?}", r.h.log);
    let sent = r.sent();
    assert!(sent.iter().any(|x| x.0 == 'c' && x.1 == hci::READ_ENC_KEY_SIZE), "the key size is read");
    assert!(sent.iter().any(|x| x.0 == 'c' && x.1 == hci::DISCONNECT && x.2.get(2) == Some(&hci::ERR_AUTH_FAILURE)), "the link is ended");
    assert!(!sent.iter().any(|x| x.0 == 's' && x.1 == l2cap::CONN_REQ as u16), "no channel over a short key");
    assert!(r.h.log.iter().any(|l| l.contains("encryption key of 1 byte")));
    // 10 bytes: medium is fine, high is not (refused at once, no 20 s wait)
    let mut r = Rig::new();
    bondable(&mut r);
    r.f.key_size = 10;
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(s, 0, 2, 0).unwrap();
    let _ = r.h.l2_connect(s, fake::DEVICES[1].addr, 0, 25);
    r.run(1500);
    assert!(r.h.poll(s) & host::POLL_OUT != 0, "{:?}", r.h.log);
    let (_, st) = pair(&mut r, 0, Some(true));
    assert_eq!(st, 0);
    let hi = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(hi, 0, 3, 0).unwrap();
    let _ = r.h.l2_connect(hi, fake::DEVICES[0].addr, 0, 25);
    r.run_answering(1500, true);
    assert_eq!(r.h.take_error(hi), 13, "high needs a 16-byte key: {:?}", r.h.log);
}

#[test]
fn review2_refused_encryption_fails_the_waiting_channel() {
    let mut r = Rig::new();
    bondable(&mut r);
    r.f.encrypt_refusal = 0x25; // encryption mode not acceptable
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(s, 0, 2, 0).unwrap();
    let _ = r.h.l2_connect(s, fake::DEVICES[1].addr, 0, 25);
    r.run(1500);
    assert_eq!(r.h.take_error(s), 13, "{:?}", r.h.log);
    let c = r.h.conns.iter().find(|c| c.addr == fake::DEVICES[1].addr).expect("link");
    assert!(!c.enc_pending, "not waiting forever");
}

#[test]
fn review2_l2cap_secure_channels_are_left_alone() {
    let mut r = Rig::new();
    bondable(&mut r);
    let lst = r.h.open(2, 1, 0, true, false).unwrap();
    r.h.l2_bind(lst, 25, 0, 0).unwrap();
    r.h.l2_set_opts(lst, 0, 2, 0).unwrap();
    r.h.l2_listen(lst, 5).unwrap();
    // the phone: its pairing waits for the user, who never answers
    let sdp = r.h.open(2, 1, 0, false, false).unwrap();
    let _ = r.h.l2_connect(sdp, fake::DEVICES[0].addr, 0, 1);
    r.run(1500);
    let h = r.handle_of(&fake::DEVICES[0].addr);
    r.sent();
    r.inject_sig(h, l2cap::CONN_REQ, 9, &l2cap::conn_req(25, 0x0077));
    r.run(1);
    let s = r.sent();
    let rsp = s.iter().find(|x| x.0 == 's' && x.1 == l2cap::CONN_RSP as u16).expect("pending");
    assert_eq!(l2cap::u16_at(&rsp.2, 4), l2cap::CR_PENDING);
    let our = l2cap::u16_at(&rsp.2, 0);
    let child = r.h.l2_info(lst).unwrap().accept[0];
    // a configuration request for the channel waiting for security: rejected, nothing set
    r.inject_sig(h, l2cap::CONF_REQ, 11, &l2cap::conf_req(our, 100));
    r.inject_sig(h, l2cap::CONF_RSP, 12, &l2cap::conf_rsp(our, 0));
    r.run(1);
    let s = r.sent();
    assert!(s.iter().any(|x| x.0 == 's' && x.1 == l2cap::CMD_REJECT as u16), "{s:?}");
    let l = r.h.l2_info(child).unwrap();
    assert_eq!((l.state, l.conf), (host::L2State::Secure, 0));
    // CID 0 never matches (an outgoing channel waiting for security has none yet)
    let out = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(out, 0, 2, 0).unwrap();
    let _ = r.h.l2_connect(out, fake::DEVICES[0].addr, 0, 27);
    r.run(1);
    assert_eq!(r.h.l2_info(out).unwrap().scid, 0);
    r.inject_sig(h, l2cap::CONF_RSP, 13, &l2cap::conf_rsp(0, 0));
    r.inject_sig(h, l2cap::CONN_RSP, 14, &l2cap::conn_rsp(0x0099, 0, 0, 0));
    r.run(1);
    let l = r.h.l2_info(out).unwrap();
    assert_eq!((l.state, l.conf), (host::L2State::Secure, 0));
    // the same request again (same peer CID): "source CID in use", no second child
    r.sent();
    r.inject_sig(h, l2cap::CONN_REQ, 15, &l2cap::conn_req(25, 0x0077));
    r.run(1);
    let s = r.sent();
    let rsp = s.iter().find(|x| x.0 == 's' && x.1 == l2cap::CONN_RSP as u16).unwrap();
    assert_eq!(l2cap::u16_at(&rsp.2, 4), l2cap::CR_SCID_IN_USE);
    assert_eq!(r.h.l2_info(lst).unwrap().accept.len(), 1);
    // never secured: the peer is told "security block", the listener never sees it
    r.now += 21000;
    r.run(1);
    let s = r.sent();
    let rsp = s.iter().filter(|x| x.0 == 's' && x.1 == l2cap::CONN_RSP as u16).last().expect("answered at the timeout");
    assert_eq!(l2cap::u16_at(&rsp.2, 4), l2cap::CR_SEC_BLOCK);
    assert!(r.h.l2_info(lst).unwrap().accept.is_empty());
    assert!(r.h.l2_info(child).is_none());
    assert_eq!(r.h.l2_accept(lst), Err(11));
}

#[test]
fn review2_bonds_are_never_evicted() {
    // LOAD_LINK_KEYS takes at most KEYS_MAX
    let mut r = Rig::new();
    bondable(&mut r);
    load_keys(&mut r, 300, 1);
    assert_eq!(r.h.keys.len(), host::KEYS_MAX);
    assert!(r.h.keys.iter().all(|k| k.bonded));
    // full of bonds: a new pairing's key serves its link only, the bonds stay
    let (_, st) = pair(&mut r, 1, None);
    assert_eq!(st, 0, "{:?}", r.h.log);
    assert_eq!(r.h.keys.len(), host::KEYS_MAX);
    assert_eq!(r.h.keys[0].addr, [0, 0, 1, 7, 7, 7], "the oldest bond is still there");
    assert!(!r.h.keys.iter().any(|k| k.addr == fake::DEVICES[1].addr));
    assert!(r.h.log.iter().any(|l| l.contains("key table full of bonds")));
    let c = r.h.conns.iter().find(|c| c.addr == fake::DEVICES[1].addr).expect("link");
    assert!(c.link_key.is_some());
    r.sent();
    r.inject_event(hci::EV_LINK_KEY_REQ, &fake::DEVICES[1].addr);
    r.run(2);
    assert!(r.sent().iter().any(|x| x.0 == 'c' && x.1 == hci::LINK_KEY_REPLY), "the link's own key is used");
    // not bondable: keys without bonding make room for each other, never for a bond
    let mut r = Rig::new();
    r.power_on();
    load_keys(&mut r, host::KEYS_MAX - 1, 1);
    for i in 0..3u8 {
        let mut p = vec![i, 0, 2, 7, 7, 7];
        p.extend_from_slice(&[1; 16]);
        p.push(4);
        r.inject_event(hci::EV_LINK_KEY_NOTIFY, &p);
    }
    assert_eq!(r.h.keys.len(), host::KEYS_MAX);
    assert_eq!(r.h.keys.iter().filter(|k| k.bonded).count(), host::KEYS_MAX - 1);
    assert_eq!(r.h.keys.last().unwrap().addr, [2, 0, 2, 7, 7, 7], "the newest non-bond replaced the older");
}

#[test]
fn review2_untrusted_socket_cannot_list_connections() {
    let mut r = Rig::new();
    r.power_on();
    let user = r.h.open(1, host::DEV_NONE, host::CH_CONTROL, false, false).unwrap();
    for op in [m::OP_GET_CONNECTIONS, m::OP_GET_CONN_INFO] {
        assert!(!m::read_only(op));
        let p = if op == m::OP_GET_CONN_INFO { addr_info(&fake::DEVICES[0].addr, m::ADDR_BREDR) } else { Vec::new() };
        r.h.send(user, &m::packet(op, 0, &p)).unwrap();
        r.run(5);
        let mut st = None;
        while let Ok(pkt) = r.h.recv(user, false) {
            let (code, _, d) = m::parse(&pkt).unwrap();
            if (code == m::EV_CMD_STATUS || code == m::EV_CMD_COMPLETE) && u16::from_le_bytes([d[0], d[1]]) == op {
                st = Some(d[2]);
            }
        }
        assert_eq!(st, Some(m::PERMISSION_DENIED), "op {op:#x}");
    }
    // a trusted socket (bluetoothd) still gets the list
    r.mgmt(m::OP_GET_CONNECTIONS, &[]);
    r.run(5);
    assert_eq!(Rig::reply(&r.events(), m::OP_GET_CONNECTIONS).map(|x| x.0), Some(m::SUCCESS));
}

#[test]
fn review2_link_slots_for_our_connects_and_bonded_peers() {
    let mut r = Rig::new();
    bondable(&mut r);
    load_keys(&mut r, 40, 0x44); // bonds for [i, 0, 0x44, 7, 7, 7]
    r.mgmt(m::OP_SET_CONNECTABLE, &[1]);
    r.run(20);
    let req = |a: [u8; 6]| {
        let mut p = Vec::from(&a[..]);
        p.extend_from_slice(&[0x0c, 0x02, 0x5a, 1]);
        p
    };
    for i in 1..=20u8 {
        r.inject_event(hci::EV_CONN_REQUEST, &req([i, 0x55, 0x55, 0x55, 0x55, 0x55]));
    }
    assert_eq!(r.h.conns.len(), host::CONNS_OPEN_MAX, "strangers: up to CONNS_OPEN_MAX");
    for i in 1..=10u8 {
        r.inject_event(hci::EV_CONN_REQUEST, &req([i, 0, 0x44, 7, 7, 7]));
    }
    assert_eq!(r.h.conns.len(), host::CONNS_MAX - host::CONNS_OUT_RESERVE, "bonded peers: the rest but the reserve");
    // our own connect still finds a slot
    r.sent();
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    let _ = r.h.l2_connect(s, fake::DEVICES[1].addr, 0, 1);
    assert_eq!(r.h.conns.len(), host::CONNS_MAX - host::CONNS_OUT_RESERVE + 1);
    r.run(50);
    assert!(r.sent().iter().any(|x| x.0 == 'c' && x.1 == hci::CREATE_CONN), "{:?}", r.h.log);
}

#[test]
fn review2_no_writes_below_the_channel_level() {
    let mut r = Rig::new();
    bondable(&mut r);
    let s = r.h.open(2, 1, 0, false, false).unwrap();
    r.h.l2_set_opts(s, 0, 2, 0).unwrap();
    let _ = r.h.l2_connect(s, fake::DEVICES[1].addr, 0, 25);
    r.run(1500);
    assert!(r.h.poll(s) & host::POLL_OUT != 0, "{:?}", r.h.log);
    assert_eq!(r.h.send(s, b"ok"), Ok(2));
    let h = r.handle_of(&fake::DEVICES[1].addr);
    let mut e = vec![0u8];
    e.extend_from_slice(&h.to_le_bytes());
    e.push(0);
    r.inject_event(hci::EV_ENCRYPT_CHANGE, &e);
    assert_eq!(r.h.send(s, b"no"), Err(13), "EACCES once the link is below the channel's level");
}
