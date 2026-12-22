//! Group 25-T's host tests: see `lib.rs`.
use crate::fake::{self, Fake, Role};
use crate::host::{self, Host};
use crate::mgmt as m;
use crate::peer::{self, Sep};
use crate::sdp::{self, El};
use crate::{hci, l2cap};

// -------------------------------------------------------------------------------------
// The rig (as 24-T's): the host stack against the fake controller, time in milliseconds.
// -------------------------------------------------------------------------------------

struct Rig {
    h: Host,
    f: Fake,
    now: u64,
    ctl: u32,
    /// The fake keyboard's "user" types the host's passkey plus this (0: right).
    pk_off: u32,
}

impl Rig {
    fn new() -> Rig {
        let mut r = Rig { h: Host::new(), f: Fake::new(), now: 1000, ctl: 0, pk_off: 0 };
        r.h.attach("usb fake");
        r.run(200);
        assert!(r.h.ready(), "init: {:?}", r.h.log);
        r.ctl = r.h.open(1, host::DEV_NONE, host::CH_CONTROL, true, true).unwrap();
        r
    }

    fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            for _ in 0..64 {
                let mut busy = false;
                while let Some(p) = self.h.take_tx() {
                    self.f.send(self.now, &p);
                    busy = true;
                }
                for p in self.f.poll(self.now) {
                    self.h.rx(p[0], &p[1..]);
                    busy = true;
                }
                self.h.tick(self.now);
                if let Some((_, pk)) = self.h.le_passkey.take() {
                    self.f.keyboard_passkey((pk + self.pk_off) % 1_000_000);
                    busy = true;
                }
                if !busy {
                    break;
                }
            }
            self.now += 1;
        }
    }

    fn mgmt(&mut self, op: u16, p: &[u8]) {
        let pkt = m::packet(op, 0, p);
        self.h.send(self.ctl, &pkt).unwrap();
    }

    fn events(&mut self) -> Vec<(u16, Vec<u8>)> {
        let mut v = Vec::new();
        while let Ok(p) = self.h.recv(self.ctl, false) {
            let (code, _, params) = m::parse(&p).expect("mgmt packet");
            v.push((code, params.to_vec()));
        }
        v
    }

    fn power_on(&mut self) {
        // (bondable, as bluetoothd sets it)
        self.mgmt(m::OP_SET_BONDABLE, &[1]);
        self.mgmt(m::OP_SET_POWERED, &[1]);
        self.run(200);
        let _ = self.events();
        assert!(self.h.powered());
    }

    /// An L2CAP channel to `addr`'s `psm` at security `sec`: the socket, connected.
    fn l2(&mut self, addr: hci::Bdaddr, psm: u16, sec: u8) -> u32 {
        let s = self.h.open(2, 5, 0, true, false).unwrap();
        self.h.l2_set_opts(s, 672, sec, 0).unwrap();
        assert_eq!(self.h.l2_connect(s, addr, 0, psm), Err(115), "EINPROGRESS");
        self.run(3000);
        assert!(self.h.poll(s) & host::POLL_OUT != 0, "psm {psm:#x} not connected: {:?}", self.h.log);
        s
    }

    /// Sends `p` on `s` and returns the one answer.
    fn ask(&mut self, s: u32, p: &[u8]) -> Vec<u8> {
        assert_eq!(self.h.send(s, p), Ok(p.len()));
        self.run(40);
        self.h.recv(s, false).expect("an answer")
    }
}

const HEADSET: usize = 1;

// -------------------------------------------------------------------------------------
// SDP
// -------------------------------------------------------------------------------------

fn ssa_req(tid: u16, uuid: u16, max: u16, cont: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    El::Seq(vec![El::Uuid16(uuid)]).encode(&mut p);
    p.extend_from_slice(&max.to_be_bytes());
    p.extend_from_slice(&[0x35, 5, 0x0A, 0, 0, 0xFF, 0xFF]);
    p.extend_from_slice(cont);
    let mut v = vec![0x06];
    v.extend_from_slice(&tid.to_be_bytes());
    v.extend_from_slice(&(p.len() as u16).to_be_bytes());
    v.extend_from_slice(&p);
    v
}

#[test]
fn sdp_elements_encode_and_parse() {
    let e = El::Seq(vec![El::Uuid16(0x110B), El::U16(0x0103), El::text(b"x"), El::U32(7), El::Bool(true)]);
    let b = e.bytes();
    assert_eq!(&b[..2], &[0x35, 3 + 3 + 3 + 5 + 2]);
    let (ty, val, n) = sdp::parse_el(&b).unwrap();
    assert_eq!((ty, n), (6, b.len()));
    let ms = sdp::members(val).unwrap();
    assert_eq!(ms.len(), 5);
    assert_eq!(ms[0], (3, &[0x11, 0x0B][..]));
    // long text: a 2-byte length
    let long = El::Str(vec![b'a'; 300]).bytes();
    assert_eq!(&long[..3], &[0x26, 0x01, 0x2C]);
    assert_eq!(sdp::uuid128(0x0100)[..4], [0, 0, 1, 0]);
}

#[test]
fn sdp_headset_records_with_continuation() {
    let recs = fake::records(HEADSET);
    assert_eq!(recs.len(), 3);
    // the whole answer in one reply
    let one = sdp::answer(&recs, &ssa_req(1, 0x0100, 0xFFFF, &[0]), 4096).unwrap();
    assert_eq!(one[0], 0x07);
    let n = u16::from_be_bytes([one[5], one[6]]) as usize;
    assert_eq!(*one.last().unwrap(), 0, "no continuation");
    let whole = one[7..7 + n].to_vec();
    // in pieces of 32 bytes
    let mut got = Vec::new();
    let mut cont = vec![0u8];
    for i in 0..64 {
        let r = sdp::answer(&recs, &ssa_req(2 + i, 0x0100, 32, &cont), 672).unwrap();
        assert_eq!(r[0], 0x07);
        let k = u16::from_be_bytes([r[5], r[6]]) as usize;
        assert!(k <= 32);
        got.extend_from_slice(&r[7..7 + k]);
        cont = r[7 + k..].to_vec();
        if cont == [0] {
            break;
        }
        assert_eq!(cont[0], 2);
    }
    assert_eq!(got, whole);
    // only the sink's record holds AudioSink
    let r = sdp::answer(&recs, &ssa_req(9, 0x110B, 0xFFFF, &[0]), 672).unwrap();
    let k = u16::from_be_bytes([r[5], r[6]]) as usize;
    let (_, lists, _) = sdp::parse_el(&r[7..7 + k]).unwrap();
    assert_eq!(sdp::members(lists).unwrap().len(), 1);
    // ServiceSearch: three handles for L2CAP; nothing for OBEX object push
    let mut ss = vec![0x02, 0, 3, 0, 8];
    ss.extend_from_slice(&[0x35, 3, 0x19, 0x01, 0x00, 0, 10, 0]);
    let r = sdp::answer(&recs, &ss, 672).unwrap();
    assert_eq!((r[0], u16::from_be_bytes([r[7], r[8]])), (0x03, 3));
    // a continuation past the end, and a broken PDU
    let r = sdp::answer(&recs, &ssa_req(4, 0x0100, 0xFFFF, &[2, 0x7F, 0xFF]), 672).unwrap();
    assert_eq!(&r[..1], &[0x01]);
    assert_eq!(&r[5..7], &[0, 5]);
    let r = sdp::answer(&recs, &[0x06, 0, 1, 0, 3, 0x35], 672).unwrap();
    assert_eq!(r[0], 0x01);
}

#[test]
fn sdp_query_to_fake_headset_over_l2cap() {
    let mut r = Rig::new();
    r.power_on();
    let s = r.l2(fake::DEVICES[HEADSET].addr, 1, 1);
    let mut got = Vec::new();
    let mut cont = vec![0u8];
    for i in 0..16 {
        let a = r.ask(s, &ssa_req(i, 0x1002, 0x0100, &cont));
        assert_eq!(a[0], 0x07, "{a:02x?}");
        let k = u16::from_be_bytes([a[5], a[6]]) as usize;
        got.extend_from_slice(&a[7..7 + k]);
        cont = a[7 + k..].to_vec();
        if cont == [0] {
            break;
        }
    }
    let (_, lists, _) = sdp::parse_el(&got).unwrap();
    assert_eq!(sdp::members(lists).unwrap().len(), 3, "three records");
}

// -------------------------------------------------------------------------------------
// A2DP: the fake headset's AVDTP sink
// -------------------------------------------------------------------------------------

/// An SBC configuration: 44.1 kHz joint stereo, 16 blocks, 8 subbands, loudness, 2..53.
const SBC_CFG: [u8; 4] = [0x21, 0x15, 2, 53];

fn set_config(label: u8) -> Vec<u8> {
    let mut b = vec![peer::SEID << 2, 2 << 2, 0x01, 0x00, 0x07, 0x06, 0x00, 0x00];
    b.extend_from_slice(&SBC_CFG);
    peer::avdtp_msg(label, peer::MT_COMMAND, peer::AVDTP_SET_CONFIGURATION, &b)
}

#[test]
fn avdtp_sink_signalling_alone() {
    let mut k = peer::Sink::default();
    let a = k.signal(&peer::avdtp_msg(1, 0, peer::AVDTP_DISCOVER, &[])).unwrap();
    assert_eq!(a, vec![0x12, 0x01, peer::SEID << 2, 0x08]);
    let a = k.signal(&peer::avdtp_msg(2, 0, peer::AVDTP_GET_ALL_CAPABILITIES, &[peer::SEID << 2])).unwrap();
    assert_eq!(a[0] & 3, peer::MT_ACCEPT);
    assert_eq!(peer::codec_of(&a[2..]), Some((0, 0, &peer::SBC_CAPS[..])));
    // a configuration with two frequencies is refused
    let mut bad = set_config(3);
    bad[10] = 0x31;
    assert_eq!(k.signal(&bad).unwrap()[0] & 3, peer::MT_REJECT);
    assert_eq!(k.sep, Sep::Idle);
    // START before OPEN: bad state
    assert_eq!(k.signal(&set_config(4)).unwrap()[0] & 3, peer::MT_ACCEPT);
    let a = k.signal(&peer::avdtp_msg(5, 0, peer::AVDTP_START, &[peer::SEID << 2])).unwrap();
    assert_eq!((a[0] & 3, a[3]), (peer::MT_REJECT, 0x31));
    // a wrong end point
    let a = k.signal(&peer::avdtp_msg(6, 0, peer::AVDTP_OPEN, &[5 << 2])).unwrap();
    assert_eq!((a[0] & 3, a[2]), (peer::MT_REJECT, 0x12));
    // an unknown signal: general reject
    let a = k.signal(&peer::avdtp_msg(7, 0, 0x3E, &[])).unwrap();
    assert_eq!(a[0] & 3, peer::MT_GENERAL_REJECT);
    // media: RTP + SBC header + a frame
    let mut pkt = vec![0x80, 0x60, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x9C];
    pkt.extend_from_slice(&[0u8; 60]);
    k.media(&pkt);
    k.media(&[1, 2, 3]);
    assert_eq!((k.media_packets, k.sbc_frames, k.bad_packets), (2, 3, 1));
}

#[test]
fn a2dp_stream_to_fake_headset() {
    let mut r = Rig::new();
    r.power_on();
    let hs = fake::DEVICES[HEADSET].addr;
    // bluetoothd's AVDTP channel: security medium (the link pairs, just works)
    let sig = r.l2(hs, peer::PSM_AVDTP, 2);
    let l = r.h.l2_info(sig).unwrap();
    assert_eq!(r.f.chan_role(l.scid), Some(Role::AvdtpSig));
    assert!(r.h.conns.iter().any(|c| c.addr == hs && c.authenticated && c.encrypted), "{:?}", r.h.log);
    let a = r.ask(sig, &peer::avdtp_msg(1, 0, peer::AVDTP_DISCOVER, &[]));
    assert_eq!(&a[2..], &[peer::SEID << 2, 0x08]);
    let a = r.ask(sig, &peer::avdtp_msg(2, 0, peer::AVDTP_GET_CAPABILITIES, &[peer::SEID << 2]));
    assert_eq!(a[0] & 3, peer::MT_ACCEPT);
    let a = r.ask(sig, &set_config(3));
    assert_eq!(a, vec![0x32, peer::AVDTP_SET_CONFIGURATION]);
    let a = r.ask(sig, &peer::avdtp_msg(4, 0, peer::AVDTP_OPEN, &[peer::SEID << 2]));
    assert_eq!(a[0] & 3, peer::MT_ACCEPT);
    // the media channel: the second channel on PSM 25, the headset's MTU 895
    let media = r.l2(hs, peer::PSM_AVDTP, 2);
    let ml = r.h.l2_info(media).unwrap();
    assert_eq!(r.f.chan_role(ml.scid), Some(Role::AvdtpMedia));
    assert_eq!(ml.omtu, 895);
    let a = r.ask(sig, &peer::avdtp_msg(5, 0, peer::AVDTP_START, &[peer::SEID << 2]));
    assert_eq!(a[0] & 3, peer::MT_ACCEPT);
    assert_eq!(r.f.sink.sep, Sep::Streaming);
    // 200 media packets of 5 SBC frames (larger than one ACL packet: fragmented)
    for i in 0..200u16 {
        let mut pkt = vec![0x80, 0x60];
        pkt.extend_from_slice(&i.to_be_bytes());
        pkt.extend_from_slice(&[0; 8]);
        pkt.push(5);
        for _ in 0..5 {
            pkt.push(0x9C);
            pkt.extend_from_slice(&[0x55; 118]);
        }
        assert!(pkt.len() <= 895);
        let mut tries = 0;
        while r.h.send(media, &pkt).is_err() {
            r.run(5);
            tries += 1;
            assert!(tries < 100, "queue never drained");
        }
        r.run(2);
    }
    r.run(200);
    assert_eq!(r.f.sink.media_packets, 200);
    assert_eq!(r.f.sink.sbc_frames, 1000);
    assert_eq!(r.f.sink.bad_packets, 0);
    // larger than the headset's MTU: refused
    assert_eq!(r.h.send(media, &[0u8; 896]), Err(90), "EMSGSIZE");
    // closing the media channel ends the stream
    r.h.close(media);
    r.run(100);
    assert_eq!(r.f.sink.sep, Sep::Idle);
    assert!(r.f.log.iter().any(|l| l.contains("200 media packets") || l.contains("media packets")), "{:?}", r.f.log);
}

#[test]
fn avrcp_absolute_volume_with_fake_headset() {
    let mut r = Rig::new();
    r.power_on();
    let hs = fake::DEVICES[HEADSET].addr;
    let s = r.l2(hs, peer::PSM_AVCTP, 2);
    let caps = peer::avctp(1, false, peer::PID_AVRCP, &peer::avrcp_pdu(peer::CT_STATUS, peer::PDU_GET_CAPABILITIES, &[3]));
    let a = r.ask(s, &caps);
    assert_eq!(a[0] & 2, 2, "a response");
    assert_eq!(a[3], peer::RSP_STABLE);
    assert_eq!(&a[13..], &[3, 1, peer::EVENT_VOLUME_CHANGED]);
    let reg = peer::avctp(2, false, peer::PID_AVRCP, &peer::avrcp_pdu(peer::CT_NOTIFY, peer::PDU_REGISTER_NOTIFICATION, &[peer::EVENT_VOLUME_CHANGED, 0, 0, 0, 0]));
    let a = r.ask(s, &reg);
    assert_eq!((a[3], a[13], a[14]), (peer::RSP_INTERIM, peer::EVENT_VOLUME_CHANGED, 0x40));
    let set = peer::avctp(3, false, peer::PID_AVRCP, &peer::avrcp_pdu(peer::CT_CONTROL, peer::PDU_SET_ABSOLUTE_VOLUME, &[0x7F]));
    let a = r.ask(s, &set);
    assert_eq!((a[3], a[13]), (peer::RSP_ACCEPTED, 0x7F));
    assert_eq!(r.f.sink.volume, 127);
    // the headset's volume-down button: CHANGED with the registered label
    r.f.headset_volume_button(false);
    r.run(30);
    let a = r.h.recv(s, false).unwrap();
    assert_eq!((a[0] >> 4, a[3], a[14]), (2, peer::RSP_CHANGED, 119));
    // another profile id: IPID
    let a = r.ask(s, &peer::avctp(4, false, 0x1234, &[0, 0x48, 0x7C]));
    assert_eq!(a[0] & 1, 1);
    // pass-through PLAY pressed
    let a = r.ask(s, &peer::avctp(5, false, peer::PID_AVRCP, &[peer::CT_CONTROL, 0x48, peer::OP_PASSTHROUGH, 0x44, 0]));
    assert_eq!(a[3], peer::RSP_ACCEPTED);
    assert_eq!(r.f.sink.passthrough, vec![0x44]);
}

#[test]
fn fake_phone_refuses_unknown_psm() {
    let mut r = Rig::new();
    r.power_on();
    let s = r.h.open(2, 5, 0, true, false).unwrap();
    let _ = r.h.l2_connect(s, fake::DEVICES[0].addr, 0, 0x1001);
    r.run(3000);
    assert!(r.h.poll(s) & host::POLL_ERR != 0);
    let _ = l2cap::CR_BAD_PSM;
}

// -------------------------------------------------------------------------------------
// RFCOMM and OBEX (the fake phone's Object Push server and client)
// -------------------------------------------------------------------------------------

use crate::obex::{self, PushClient, PushServer, PushState};
use crate::rfcomm as rf;

const PHONE: usize = 0;

impl Rig {
    /// Pairs with the fake phone (numeric comparison, confirmed).
    fn pair_phone(&mut self) {
        self.mgmt(m::OP_SET_IO_CAPABILITY, &[0x04]);
        let mut p = fake::DEVICES[PHONE].addr.to_vec();
        p.push(m::ADDR_BREDR);
        p.push(0x04);
        self.mgmt(m::OP_PAIR_DEVICE, &p);
        for _ in 0..100 {
            self.run(50);
            let ev = self.events();
            if let Some((_, q)) = ev.iter().find(|e| e.0 == m::EV_USER_CONFIRM_REQUEST).cloned() {
                self.mgmt(m::OP_USER_CONFIRM_REPLY, &q[..7]);
            }
            let done = ev.iter().find(|(c, p)| *c == m::EV_CMD_COMPLETE && u16::from_le_bytes([p[0], p[1]]) == m::OP_PAIR_DEVICE).map(|(_, p)| p[2]);
            if let Some(st) = done {
                assert_eq!(st, 0, "pairing: {:?}", self.h.log);
                return;
            }
        }
        panic!("pairing did not end: {:?}", self.h.log);
    }

    /// An RFCOMM socket connected to `addr`'s channel `ch` at security `sec`.
    fn rc(&mut self, addr: hci::Bdaddr, ch: u8, sec: u8) -> u32 {
        let s = self.h.open(3, 0, 0, true, false).unwrap();
        self.h.l2_set_opts(s, 0, sec, 0).unwrap();
        assert_eq!(self.h.rc_connect(s, addr, ch), Err(115), "EINPROGRESS");
        self.run(3000);
        s
    }

    /// Everything readable on stream socket `s`.
    fn read_all(&mut self, s: u32) -> Vec<u8> {
        let mut v = Vec::new();
        while let Ok(p) = self.h.recv(s, false) {
            if p.is_empty() {
                break; // (the end: hung up)
            }
            v.extend_from_slice(&p);
        }
        v
    }

    fn fake_log(&mut self) -> Vec<String> {
        core::mem::take(&mut self.f.log)
    }
}

#[test]
fn rfcomm_frames_and_fcs() {
    // TS 07.10's examples: SABM and UA on DLCI 0
    assert_eq!(rf::frame(true, 0, rf::SABM, true, None, &[]), [0x03, 0x3F, 0x01, 0x1C]);
    assert_eq!(rf::frame(true, 0, rf::UA, true, None, &[]), [0x03, 0x73, 0x01, 0xD7]);
    let f = rf::parse(&[0x03, 0x3F, 0x01, 0x1C]).unwrap();
    assert_eq!((f.cr, f.dlci, f.ctrl, f.pf), (true, 0, rf::SABM, true));
    assert!(rf::parse(&[0x03, 0x3F, 0x01, 0x1D]).is_none(), "bad FCS");
    assert!(rf::parse(&[0x03, 0x3F, 0x03, 0x1C]).is_none(), "length past the end");
    // UIH with a credit byte and a long (2-byte length) body: FCS over address + control
    let body = vec![0x5A; 300];
    let u = rf::frame(false, 24, rf::UIH, true, Some(5), &body);
    assert_eq!(u.len(), 2 + 2 + 1 + 300 + 1);
    let f = rf::parse(&u).unwrap();
    assert_eq!((f.cr, f.dlci, f.ctrl), (false, 24, rf::UIH));
    assert_eq!(rf::split_credits(&f), (5, &body[..]));
    let mut bad = u.clone();
    bad[10] ^= 1;
    assert!(rf::parse(&bad).is_some(), "UIH: the data is not covered by the FCS");
    bad[0] ^= 4;
    assert!(rf::parse(&bad).is_none(), "but the address is");
    // multiplexer messages: PN and MSC
    let pn = rf::Pn { dlci: 24, cl: rf::CL_CFC_REQ, priority: 7, mtu: 1011, credits: 7 };
    let m = rf::mcc(true, rf::MCC_PN, &pn.bytes());
    assert_eq!(&m[..2], &[0x83, 0x11]);
    let mut both = m.clone();
    both.extend(rf::mcc(false, rf::MCC_MSC, &rf::msc(24, rf::V24)));
    let v = rf::parse_mcc(&both);
    assert_eq!(v.len(), 2);
    assert_eq!((v[0].0, v[0].1), (rf::MCC_PN, true));
    assert_eq!(rf::Pn::parse(v[0].2), Some(pn));
    assert_eq!((v[1].0, v[1].1, v[1].2), (rf::MCC_MSC, false, &[0x63, 0x8D][..]));
    assert_eq!(rf::dlci(true, 12), 24);
    assert_eq!(rf::dlci(false, 12), 25);
}

#[test]
fn obex_packets_and_push_server() {
    let h = obex::header(obex::H_NAME, &obex::name("a.txt"));
    assert_eq!(&h[..3], &[0x01, 0, 3 + 12]);
    let hs = obex::headers(&h).unwrap();
    assert_eq!(obex::name_text(hs[0].1), "a.txt");
    assert!(obex::headers(&[0x01, 0, 40, 0]).is_none(), "overrun");
    assert_eq!(obex::crc32(b"123456789"), 0xCBF4_3926);
    // a client and a server talking, the bytes in odd pieces
    let data = obex::test_file(20_000);
    let mut c = PushClient::new("x.txt", data.clone());
    let mut s = PushServer::default();
    let mut to_s = c.start();
    for _ in 0..200 {
        let mut back = Vec::new();
        for piece in to_s.chunks(97) {
            for r in s.input(piece) {
                back.extend(r);
            }
        }
        to_s = c.input(&back).concat();
        if c.state == PushState::Done {
            break;
        }
    }
    assert_eq!(c.state, PushState::Done);
    assert_eq!(s.received, 1);
    assert_eq!(s.last, Some((String::from("x.txt"), 20_000, obex::crc32(&data))));
    assert!(!s.connected, "disconnected");
}

#[test]
fn rfcomm_push_file_to_fake_phone() {
    let mut r = Rig::new();
    r.power_on();
    r.pair_phone();
    let phone = fake::DEVICES[PHONE].addr;
    // obexd's OPP client: security medium, to the channel the phone's SDP record names
    let s = r.rc(phone, 12, 2);
    assert!(r.h.poll(s) & host::POLL_OUT != 0, "not connected: {:?} {:?}", r.h.log, r.f.log);
    let info = r.h.rc_info(s).unwrap();
    assert_eq!(info.state, host::RcState::Connected);
    assert!(info.cfc, "credit-based flow control");
    assert!(info.mtu > 127 && info.mtu <= rf::MAX_MTU, "mtu {}", info.mtu);
    // 30 KB: many frames, the credits run out and come back
    let data = obex::test_file(30_000);
    let mut c = PushClient::new("photo.jpg", data.clone());
    let mut out = c.start();
    for _ in 0..400 {
        if !out.is_empty() {
            assert_eq!(r.h.send(s, &out), Ok(out.len()));
        }
        r.run(20);
        let back = r.read_all(s);
        out = c.input(&back).concat();
        if c.state == PushState::Done {
            break;
        }
    }
    assert_eq!(c.state, PushState::Done, "{:?} {:?}", r.h.log, r.f.log);
    let rp = r.f.phone_rf().unwrap();
    assert_eq!(rp.received, 1);
    assert_eq!(rp.bad_frames, 0);
    let log = r.fake_log().join("\n");
    assert!(log.contains(&format!("received file \"photo.jpg\" (30000 bytes, CRC-32 {:08x})", obex::crc32(&data))), "{log}");
    // close: DISC on the channel, then the session (DISC on DLCI 0) and its L2CAP channel
    r.h.close(s);
    r.run(500);
    let log = r.fake_log().join("\n");
    assert!(log.contains("RFCOMM channel 12 closed"), "{log}");
    assert!(!r.f.phone_rf().is_some_and(|p| p.up), "session closed");
    assert!(r.h.rf_sessions.is_empty());
}

#[test]
fn rfcomm_refused_channel_and_no_listener() {
    let mut r = Rig::new();
    r.power_on();
    r.pair_phone();
    let phone = fake::DEVICES[PHONE].addr;
    let s = r.rc(phone, 5, 1);
    let p = r.h.poll(s);
    assert!(p & host::POLL_ERR != 0 || p & host::POLL_HUP != 0, "refused: poll {p:#x}");
    assert_eq!(r.h.take_error(s), 111, "ECONNREFUSED");
    r.h.close(s);
    r.run(500);
    // without an RFCOMM listener the phone's channel to PSM 3 is refused
    r.f.phone_push(9, 100);
    r.run(2000);
    let log = r.fake_log().join("\n");
    assert!(log.contains("L2CAP channel refused (result 2)"), "{log}");
    // and binding PSM 3 as an L2CAP socket is not allowed (RFCOMM's)
    let l = r.h.open(2, 5, 0, true, false).unwrap();
    assert_eq!(r.h.l2_bind(l, 3, 0, 0), Err(98));
}

/// The host's OPP server (obexd): a listener the phone pushes to.
fn host_opp_receive(r: &mut Rig, sec: u8, size: usize) -> (PushServer, Option<PushState>) {
    let l = r.h.open(3, 0, 0, true, false).unwrap();
    r.h.l2_set_opts(l, 0, sec, 0).unwrap();
    r.h.rc_bind(l, 9).unwrap();
    r.h.rc_listen(l, 4).unwrap();
    r.f.phone_push(9, size as u16 as usize);
    let mut srv = PushServer::default();
    let mut child = None;
    for _ in 0..300 {
        r.run(20);
        if child.is_none() {
            if let Ok(c) = r.h.rc_accept(l) {
                child = Some(c);
            }
        }
        if let Some(c) = child {
            let d = r.read_all(c);
            for rsp in srv.input(&d) {
                assert_eq!(r.h.send(c, &rsp), Ok(rsp.len()));
            }
        }
        if r.f.phone_rf().and_then(|p| p.push_result).is_some() {
            break;
        }
    }
    r.run(500);
    (srv, r.f.phone_rf().and_then(|p| p.push_result).or_else(|| r.fake_log().iter().any(|x| x.contains("push ended: Done")).then_some(PushState::Done)))
}

#[test]
fn rfcomm_phone_pushes_file_to_host() {
    let mut r = Rig::new();
    r.power_on();
    r.pair_phone();
    // (the link from the pairing is still up: the push goes on it)
    let data = obex::test_file(12_345);
    let (srv, end) = host_opp_receive(&mut r, 2, 12_345);
    assert_eq!(end, Some(PushState::Done), "{:?}\n{:?}", r.h.log, r.f.log);
    assert_eq!(srv.received, 1);
    assert_eq!(srv.last, Some((String::from("hydra-fake-phone.txt"), 12_345, obex::crc32(&data))));
    assert!(r.h.log.iter().all(|l| !l.contains("RFCOMM") || !l.contains("bad")), "{:?}", r.h.log);
}

#[test]
fn rfcomm_listener_security_high_waits_for_authentication() {
    let mut r = Rig::new();
    r.power_on();
    r.pair_phone();
    // drop the link: the phone calls in fresh (not yet authenticated on this link)
    let mut p = fake::DEVICES[PHONE].addr.to_vec();
    p.push(m::ADDR_BREDR);
    r.mgmt(m::OP_DISCONNECT, &p);
    r.run(500);
    let _ = r.events();
    assert_eq!(r.f.links(), 0, "the link went");
    // (connectable, as bluetoothd makes the adapter: the phone's call is accepted)
    r.mgmt(m::OP_SET_CONNECTABLE, &[1]);
    r.run(100);
    let _ = r.events();
    let auth_before = r.f.seen.iter().filter(|&&o| o == hci::AUTH_REQUESTED).count();
    let (srv, end) = host_opp_receive(&mut r, 3, 500);
    assert_eq!(end, Some(PushState::Done), "{:?}\n{:?}", r.h.log, r.f.log);
    assert_eq!(srv.received, 1);
    let auth_after = r.f.seen.iter().filter(|&&o| o == hci::AUTH_REQUESTED).count();
    assert!(auth_after > auth_before, "the link was authenticated before UA");
}

#[test]
fn rfcomm_send_below_security_level_fails() {
    let mut r = Rig::new();
    r.power_on();
    // unpaired headset: a channel at security low works (no pairing) on a just-works link,
    // a channel at FIPS (4) cannot be had: refused
    let hs = fake::DEVICES[HEADSET].addr;
    let s = r.rc(hs, 3, 4);
    let p = r.h.poll(s);
    assert!(p & (host::POLL_ERR | host::POLL_HUP) != 0, "poll {p:#x}: {:?}", r.h.log);
    assert_ne!(r.h.take_error(s), 0);
}


// -------------------------------------------------------------------------------------
// LE pairing cryptography: the specification's sample data (Core Vol 3 Part H Appendix D)
// -------------------------------------------------------------------------------------

use crate::smpcrypto as sc;

fn hex<const N: usize>(s: &str) -> [u8; N] {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len(), 2 * N, "{s}");
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn smp_legacy_c1_s1_and_ah() {
    // c1 (Vol 3 Part H 2.2.3): values as written there, most significant octet first
    let k = [0u8; 16];
    let r = sc::be(&hex::<16>("5783D52156AD6F0E6388274EC6702EE0"));
    let preq = sc::be(&hex::<7>("07071000000101"));
    let pres = sc::be(&hex::<7>("05000800000302"));
    let ia = sc::be(&hex::<6>("A1A2A3A4A5A6"));
    let ra = sc::be(&hex::<6>("B1B2B3B4B5B6"));
    let c = sc::c1(&k, &r, &preq, &pres, 1, &ia, 0, &ra);
    assert_eq!(sc::be(&c), hex::<16>("1e1e3fef878988ead2a74dc5bef13b86"));
    // s1 (2.2.4)
    let r1 = sc::be(&hex::<16>("000F0E0D0C0B0A091122334455667788"));
    let r2 = sc::be(&hex::<16>("010203040506070899AABBCCDDEEFF00"));
    assert_eq!(sc::be(&sc::s1(&k, &r1, &r2)), hex::<16>("9a1fe1f0e8b0f49b5b4216ae796da062"));
    // ah (as BlueZ's unit test: IRK and prand in SMP order)
    let irk = hex::<16>("cdcc72dd868ccdce22fda121097d7d45");
    assert_eq!(sc::ah(&irk, &[0x63, 0xf5, 0x69]), [0xda, 0x48, 0x19]);
    assert!(sc::rpa_matches(&irk, &[0xda, 0x48, 0x19, 0x63, 0xf5, 0x69]));
    assert!(!sc::rpa_matches(&irk, &[0xdb, 0x48, 0x19, 0x63, 0xf5, 0x69]));
}

#[test]
fn smp_secure_connections_f4_f5_f6_g2() {
    let u = hex::<32>("20b003d2 f297be2c 5e2c83a7 e9f9a5b9 eff49111 acf4fddb cc030148 0e359de6");
    let v = hex::<32>("55188b3d 32f6bb9a 900afcfb eed4e72a 59cb9ac2 f19d7cfb 6b4fdd49 f47fc5fd");
    let x = hex::<16>("d5cb8454 d177733e ffffb2ec 712baeab");
    assert_eq!(sc::f4(&u, &v, &x, 0), hex::<16>("f2c916f1 07a9bd1c f1eda1be a974872d"));
    let w = hex::<32>("ec0234a3 57c8ad05 341010a6 0a397d9b 99796b13 b4f866f1 868d34f3 73bfa698");
    let n1 = hex::<16>("d5cb8454 d177733e ffffb2ec 712baeab");
    let n2 = hex::<16>("a6e8e7cc 25a75f6e 216583f7 ff3dc4cf");
    let a1 = hex::<7>("00561237 37bfce");
    let a2 = hex::<7>("00a71370 2dcfc1");
    let (mac, ltk) = sc::f5(&w, &n1, &n2, &a1, &a2);
    assert_eq!(mac, hex::<16>("2965f176 a1084a02 fd3f6a20 ce636e20"));
    assert_eq!(ltk, hex::<16>("69867911 69d7cd23 980522b5 94750a38"));
    let r = hex::<16>("12a3343b b453bb54 08da42d2 0c2d0fc8");
    assert_eq!(sc::f6(&mac, &n1, &n2, &r, &[0x01, 0x01, 0x02], &a1, &a2), hex::<16>("e3c47398 9cd0e8c5 d26c0b09 da958f61"));
    let y = hex::<16>("a6e8e7cc 25a75f6e 216583f7 ff3dc4cf");
    assert_eq!(sc::g2(&u, &v, &x, &y), 0x2f9ed5ba % 1_000_000);
}

#[test]
fn smp_p256_ecdh_both_ways_and_bad_points() {
    let mut ra = [7u8; 32];
    ra[0] = 0x11;
    let mut rb = [9u8; 32];
    rb[0] = 0x22;
    let a = sc::KeyPair::from_random(&ra).unwrap();
    let b = sc::KeyPair::from_random(&rb).unwrap();
    let k1 = a.dhkey(&b.x, &b.y).unwrap();
    let k2 = b.dhkey(&a.x, &a.y).unwrap();
    assert_eq!(k1, k2);
    // a point off the curve, and the debug key, are refused
    let mut y = b.y;
    y[31] ^= 1;
    assert!(a.dhkey(&b.x, &y).is_none());
    // (the debug public key: Vol 3 Part H 2.3.5.6.1)
    let dy = hex::<32>("dc809c49 652aeb6d 63329abf 5a52155c 766345c2 8fed3024 741c8ed0 1589d28b");
    assert!(a.dhkey(&sc::DEBUG_PUBLIC_X, &dy).is_none());
    let mut buf = [0u8; 40];
    sc::random(&mut buf);
    assert!(buf.iter().any(|&b| b != 0));
}

// -------------------------------------------------------------------------------------
// LE: connections, SMP, ATT/GATT with the fake keyboard
// -------------------------------------------------------------------------------------

use crate::lepeer;
use crate::smp::{self as smpx, Method};

const KBD: usize = fake::KEYBOARD;

fn kbd_ai() -> Vec<u8> {
    let mut p = fake::DEVICES[KBD].addr.to_vec();
    p.push(m::ADDR_LE_RANDOM);
    p
}

impl Rig {
    /// `PAIR_DEVICE` with the keyboard (our IO capability `io`); answers the user questions
    /// with `accept`. (status, events seen)
    fn pair_kbd(&mut self, io: u8, accept: bool) -> (u8, Vec<(u16, Vec<u8>)>) {
        let mut p = kbd_ai();
        p.push(io);
        self.mgmt(m::OP_PAIR_DEVICE, &p);
        let mut all = Vec::new();
        for _ in 0..200 {
            self.run(50);
            let ev = self.events();
            if let Some((_, q)) = ev.iter().find(|e| e.0 == m::EV_USER_CONFIRM_REQUEST).cloned() {
                self.mgmt(if accept { m::OP_USER_CONFIRM_REPLY } else { m::OP_USER_CONFIRM_NEG_REPLY }, &q[..7]);
            }
            let done = ev.iter().find(|(c, p)| *c == m::EV_CMD_COMPLETE && u16::from_le_bytes([p[0], p[1]]) == m::OP_PAIR_DEVICE).map(|(_, p)| p[2]);
            all.extend(ev);
            if let Some(st) = done {
                return (st, all);
            }
        }
        panic!("pairing did not end: {:?}", self.h.log);
    }

    fn reply_of(ev: &[(u16, Vec<u8>)], op: u16) -> Option<u8> {
        ev.iter().find(|(c, p)| *c == m::EV_CMD_COMPLETE && u16::from_le_bytes([p[0], p[1]]) == op).map(|(_, p)| p[2])
    }

    fn kbd_link(&self) -> Option<&host::Conn> {
        self.h.conns.iter().find(|c| c.up && c.addr == fake::DEVICES[KBD].addr)
    }

    /// An ATT socket connected to the keyboard.
    fn att(&mut self) -> u32 {
        let s = self.h.open(2, 5, 0, true, false).unwrap();
        self.h.l2_bind(s, 0, l2cap::CID_ATT, m::ADDR_LE_PUBLIC).unwrap();
        let r = self.h.l2_connect_fixed(s, fake::DEVICES[KBD].addr, m::ADDR_LE_RANDOM, l2cap::CID_ATT);
        assert!(r == Err(115) || r == Ok(()), "{r:?}");
        self.run(300);
        assert!(self.h.poll(s) & host::POLL_OUT != 0, "ATT not connected: {:?}", self.h.log);
        s
    }

    fn att_read(&mut self, s: u32, handle: u16) -> Vec<u8> {
        let mut p = vec![0x0A];
        p.extend_from_slice(&handle.to_le_bytes());
        self.ask(s, &p)
    }
}

fn ev_of(ev: &[(u16, Vec<u8>)], code: u16) -> Option<Vec<u8>> {
    ev.iter().find(|e| e.0 == code).map(|e| e.1.clone())
}

#[test]
fn smp_method_table() {
    use Method::*;
    // KeyboardDisplay initiator, keyboard (KeyboardOnly): the initiator shows the passkey
    assert_eq!(smpx::method(4, 2, true, true, true), PasskeyShow);
    assert_eq!(smpx::method(4, 2, true, true, false), PasskeyType);
    // DisplayYesNo both: numeric comparison with SC, just works without
    assert_eq!(smpx::method(1, 1, true, true, true), Numeric);
    assert_eq!(smpx::method(1, 1, false, true, true), JustWorks);
    // KeyboardDisplay with a DisplayYesNo responder, legacy: the responder shows
    assert_eq!(smpx::method(4, 1, false, true, true), PasskeyType);
    assert_eq!(smpx::method(4, 1, true, true, true), Numeric);
    // both keyboards: both type
    assert_eq!(smpx::method(2, 2, false, true, true), PasskeyType);
    assert_eq!(smpx::method(2, 2, false, true, false), PasskeyType);
    // NoInputNoOutput, or nobody asking for MITM: just works
    assert_eq!(smpx::method(4, 3, true, true, true), JustWorks);
    assert_eq!(smpx::method(4, 2, true, false, true), JustWorks);
    assert_eq!(smpx::addr7(true, &[1, 2, 3, 4, 5, 6]), [1, 6, 5, 4, 3, 2, 1]);
    assert_eq!(smpx::cut(&[0xFF; 16], 7), [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn le_pair_keyboard_secure_connections_passkey() {
    let mut r = Rig::new();
    r.power_on();
    let (st, ev) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS, "{:?}", r.h.log);
    let pn = ev_of(&ev, m::EV_PASSKEY_NOTIFY).expect("the passkey shown");
    assert_eq!(&pn[..7], &kbd_ai()[..]);
    let k = ev_of(&ev, m::EV_NEW_LONG_TERM_KEY).expect("an LTK");
    assert_eq!(k[0], 1, "store hint (bonding)");
    assert_eq!(&k[1..8], &kbd_ai()[..]);
    assert_eq!((k[8], k[9], k[10]), (host::lehost_ev::LTK_P256_AUTH, 0, 16), "authenticated P-256, key size 16");
    assert!(ev_of(&ev, m::EV_NEW_IRK).is_some(), "the keyboard's IRK");
    assert_eq!(r.f.keyboard.pairings, 1);
    let c = r.kbd_link().unwrap();
    assert!(c.encrypted && c.le);
    assert_eq!(c.level(), 4, "FIPS: SC authenticated, 16 bytes");
    // the same key on both sides
    assert_eq!(r.h.ltks.len(), 1);
    assert_eq!(r.f.keyboard.key.unwrap().val, r.h.ltks[0].val);
    // a second PAIR_DEVICE: already paired
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::ALREADY_PAIRED);
}

#[test]
fn le_pair_keyboard_legacy_passkey_and_wrong_passkey() {
    let mut r = Rig::new();
    r.power_on();
    r.f.keyboard.sc = false;
    r.pk_off = 1;
    let (st, ev) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::AUTH_FAILED, "a wrong passkey fails");
    assert!(ev_of(&ev, m::EV_NEW_LONG_TERM_KEY).is_none());
    assert!(r.h.ltks.is_empty());
    assert_eq!(r.f.keyboard.smp_failed, Some(smpx::F_CONFIRM));
    r.pk_off = 0;
    r.run(500);
    let (st, ev) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS, "{:?}", r.h.log);
    let k = ev_of(&ev, m::EV_NEW_LONG_TERM_KEY).unwrap();
    assert_eq!((k[8], k[9]), (host::lehost_ev::LTK_AUTH, 1), "authenticated legacy, used as central");
    assert_eq!(r.kbd_link().unwrap().level(), 3);
    let fk = r.f.keyboard.key.unwrap();
    assert_eq!((fk.val, fk.ediv, fk.rand), (r.h.ltks[0].val, r.h.ltks[0].ediv, r.h.ltks[0].rand), "the distributed key stored");
}

#[test]
fn le_pair_numeric_comparison_and_just_works() {
    let mut r = Rig::new();
    r.power_on();
    // a keyboard with a display (KeyboardDisplay) and a DisplayYesNo host: numeric comparison
    r.f.keyboard.io = smpx::IO_KEYBOARD_DISPLAY;
    let (st, ev) = r.pair_kbd(0x01, false);
    assert_eq!(st, m::AUTH_FAILED, "rejected by the user");
    let q = ev_of(&ev, m::EV_USER_CONFIRM_REQUEST).unwrap();
    let v = u32::from_le_bytes([q[8], q[9], q[10], q[11]]);
    assert_eq!(Some(v), r.f.keyboard.numeric, "both sides show the same number");
    r.run(500);
    let (st, ev) = r.pair_kbd(0x01, true);
    assert_eq!(st, m::SUCCESS, "{:?}", r.h.log);
    assert_eq!(ev_of(&ev, m::EV_NEW_LONG_TERM_KEY).unwrap()[8], host::lehost_ev::LTK_P256_AUTH);
    // without IO on the keyboard: just works, unauthenticated
    let mut r = Rig::new();
    r.power_on();
    r.f.keyboard.io = smpx::IO_NO_IO;
    let (st, ev) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS);
    assert!(ev_of(&ev, m::EV_USER_CONFIRM_REQUEST).is_none(), "just works: no question (we started it)");
    assert_eq!(ev_of(&ev, m::EV_NEW_LONG_TERM_KEY).unwrap()[8], host::lehost_ev::LTK_P256_UNAUTH);
    assert_eq!(r.kbd_link().unwrap().level(), 2);
}

#[test]
fn le_pair_refuses_short_keys() {
    let mut r = Rig::new();
    r.power_on();
    r.f.keyboard.key_size = 6;
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::AUTH_FAILED);
    assert!(r.h.ltks.is_empty());
    assert!(r.h.log.iter().any(|l| l.contains("reason 0x06")), "{:?}", r.h.log);
    // 7 bytes, legacy pairing: taken, at most level 2 (as BR/EDR's rule)
    let mut r = Rig::new();
    r.power_on();
    r.f.keyboard.key_size = 7;
    r.f.keyboard.sc = false;
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS);
    assert_eq!(r.h.ltks[0].size, 7);
    assert_eq!(r.kbd_link().unwrap().level(), 2);
    // (review 1, m5) Secure Connections on both sides: 16 bytes or nothing
    for size in [7u8, 15] {
        let mut r = Rig::new();
        r.power_on();
        r.f.keyboard.key_size = size;
        let (st, _) = r.pair_kbd(0x04, true);
        assert_eq!(st, m::AUTH_FAILED, "SC with {size} bytes");
        assert!(r.h.ltks.is_empty());
        assert!(r.h.log.iter().any(|l| l.contains("reason 0x06")), "{:?}", r.h.log);
    }
}

#[test]
fn le_att_gatt_hid_reports_after_raising_security() {
    let mut r = Rig::new();
    r.power_on();
    let s = r.att();
    // GAP name: open
    let a = r.att_read(s, 0x0003);
    assert_eq!(&a[1..], lepeer::NAME);
    // the report map needs an encrypted link: insufficient authentication
    let a = r.att_read(s, 0x0011);
    assert_eq!(a, vec![0x01, 0x0A, 0x11, 0x00, 0x05]);
    // BT_SECURITY medium: the socket waits (not writable) while the link pairs
    r.h.l2_set_opts(s, 0, 2, 0).unwrap();
    assert_eq!(r.h.poll(s) & host::POLL_OUT, 0, "not writable during pairing");
    assert_eq!(r.h.send(s, &[0x0A, 0x11, 0x00]), Err(107), "ENOTCONN meanwhile");
    r.run(3000);
    assert!(r.h.poll(s) & host::POLL_OUT != 0, "{:?}", r.h.log);
    assert_eq!(r.h.l2_link_security(s), Some((4, 16)));
    // 23 bytes at first (the rest by Read Blob), all of it after the MTU exchange
    let a = r.att_read(s, 0x0011);
    assert_eq!(&a[1..], &lepeer::REPORT_MAP[..22]);
    let b = r.ask(s, &[0x0C, 0x11, 0x00, 22, 0]);
    assert_eq!(&b[1..], &lepeer::REPORT_MAP[22..44]);
    assert_eq!(r.ask(s, &[0x02, 0x05, 0x02]), vec![0x03, 0xF7, 0x00]);
    let a = r.att_read(s, 0x0011);
    assert_eq!(&a[1..], lepeer::REPORT_MAP);
    // services by group
    let a = r.ask(s, &[0x10, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x28]);
    assert_eq!(a[0], 0x11);
    assert_eq!((a.len() - 2) / 6, 4, "GAP, DIS, Battery, HID");
    // notifications on, then typing
    let a = r.ask(s, &[0x12, 0x14, 0x00, 0x01, 0x00]);
    assert_eq!(a, vec![0x13]);
    assert_eq!(r.f.keyboard_type(b"Hi"), 4);
    r.run(100);
    let mut reports = Vec::new();
    while let Ok(p) = r.h.recv(s, false) {
        if p.is_empty() {
            break;
        }
        reports.push(p);
    }
    assert_eq!(reports.len(), 4);
    assert_eq!(reports[0], vec![0x1B, 0x13, 0x00, 0x02, 0, 0x0B, 0, 0, 0, 0, 0], "shift + h");
    assert_eq!(reports[1][3..], [0; 8]);
    assert_eq!(reports[2][5], 0x0C, "i");
}

#[test]
fn le_listener_gets_att_child_and_bonded_reconnect_encrypts() {
    let mut r = Rig::new();
    r.power_on();
    // bluetoothd's ATT listener
    let l = r.h.open(2, 5, 0, true, false).unwrap();
    r.h.l2_bind(l, 0, l2cap::CID_ATT, m::ADDR_LE_PUBLIC).unwrap();
    r.h.l2_listen(l, 4).unwrap();
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS);
    let child = r.h.l2_accept(l).expect("the new link's ATT channel");
    assert_eq!(r.h.l2_info(child).unwrap().dst, fake::DEVICES[KBD].addr);
    let a = r.att_read(child, 0x000F);
    assert_eq!(a[0], 0x0B, "HID information readable (encrypted)");
    // disconnect, then connect again: the stored key encrypts, no new pairing
    let mut p = kbd_ai();
    r.mgmt(m::OP_DISCONNECT, &p);
    r.run(500);
    let ev = r.events();
    assert!(ev_of(&ev, m::EV_DEVICE_DISCONNECTED).is_some());
    assert!(r.h.poll(child) & host::POLL_HUP != 0);
    let s = r.att();
    r.h.l2_set_opts(s, 0, 2, 0).unwrap();
    r.run(500);
    assert!(r.h.poll(s) & host::POLL_OUT != 0);
    assert_eq!(r.f.keyboard.pairings, 1, "encrypted with the bonded key");
    assert!(r.f.seen.contains(&host::LE_START_ENC));
    assert_eq!(r.kbd_link().unwrap().level(), 4);
    // a keyboard that lost its key: encryption fails, the link goes (as Linux)
    r.f.keyboard.key = None;
    p.push(1);
    r.mgmt(m::OP_DISCONNECT, &kbd_ai());
    r.run(500);
    let s = r.att();
    r.h.l2_set_opts(s, 0, 2, 0).unwrap();
    r.run(1000);
    let ev = r.events();
    assert!(ev_of(&ev, m::EV_AUTH_FAILED).is_some(), "{ev:?}");
    assert!(r.kbd_link().is_none(), "disconnected");
}

#[test]
fn le_keys_load_unpair_and_untrusted_sockets() {
    let mut r = Rig::new();
    r.power_on();
    let untrusted = r.h.open(1, host::DEV_NONE, host::CH_CONTROL, false, false).unwrap();
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS);
    // key events never reach a control socket without CAP_NET_ADMIN
    while let Ok(p) = r.h.recv(untrusted, false) {
        let (code, _, _) = m::parse(&p).unwrap();
        assert!(code != m::EV_NEW_LONG_TERM_KEY && code != m::EV_NEW_IRK && code != m::EV_PASSKEY_NOTIFY, "{code:#x}");
    }
    // LOAD_LONG_TERM_KEYS: a debug key and a 5-byte key are not taken
    let k = r.h.ltks[0];
    let mut p = 3u16.to_le_bytes().to_vec();
    p.extend_from_slice(&k.info());
    let mut dbg = k.info();
    dbg[0] = 0x77;
    dbg[7] = host::lehost_ev::LTK_P256_DEBUG;
    p.extend_from_slice(&dbg);
    let mut short = k.info();
    short[0] = 0x78;
    short[9] = 5;
    p.extend_from_slice(&short);
    r.mgmt(m::OP_LOAD_LONG_TERM_KEYS, &p);
    r.run(10);
    assert_eq!(r.h.ltks.len(), 1);
    // a resolvable private address resolves by a loaded IRK
    let irk = [0x5Au8; 16];
    let mut p = 1u16.to_le_bytes().to_vec();
    p.extend_from_slice(&[1, 2, 3, 4, 5, 0xC6, m::ADDR_LE_RANDOM]);
    p.extend_from_slice(&irk);
    r.mgmt(m::OP_LOAD_IRKS, &p);
    r.run(10);
    let prand = [0x11, 0x22, 0x55];
    let hash = crate::smpcrypto::ah(&irk, &prand);
    let rpa = [hash[0], hash[1], hash[2], prand[0], prand[1], prand[2]];
    assert_eq!(r.h.resolve(&rpa), Some(([1, 2, 3, 4, 5, 0xC6], m::ADDR_LE_RANDOM)));
    assert_eq!(r.h.resolve(&[0, 0, 0, 0x11, 0x22, 0x55]), None);
    // UNPAIR_DEVICE (LE): keys gone
    let mut p = kbd_ai();
    p.push(1);
    r.mgmt(m::OP_UNPAIR_DEVICE, &p);
    r.run(300);
    let ev = r.events();
    assert_eq!(Rig::reply_of(&ev, m::OP_UNPAIR_DEVICE), Some(m::SUCCESS));
    assert!(r.h.ltks.is_empty());
}

#[test]
fn le_auto_connect_after_add_device() {
    let mut r = Rig::new();
    r.power_on();
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS);
    r.mgmt(m::OP_DISCONNECT, &kbd_ai());
    r.run(500);
    let _ = r.events();
    assert!(r.kbd_link().is_none());
    // bluetoothd's ATT listener (after a restart it has no client socket of its own)
    let l = r.h.open(2, 5, 0, true, false).unwrap();
    r.h.l2_bind(l, 0, l2cap::CID_ATT, m::ADDR_LE_PUBLIC).unwrap();
    r.h.l2_listen(l, 4).unwrap();
    // bluetoothd adds the bonded keyboard with action 2: it connects when it advertises
    let mut p = kbd_ai();
    p.push(2);
    r.mgmt(m::OP_ADD_DEVICE, &p);
    r.run(2000);
    let ev = r.events();
    let c = ev_of(&ev, m::EV_DEVICE_CONNECTED).expect("auto-connected");
    assert_eq!(&c[..7], &kbd_ai()[..]);
    assert!(r.h.log.iter().any(|l| l.contains("auto-connect")));
    // the listener's child keeps the link (the VM's reconnect loop: dropped as idle after 5 s)
    let child = r.h.l2_accept(l).expect("the auto-connected link's ATT channel");
    r.run(8000);
    assert!(r.kbd_link().is_some(), "a link with an ATT socket is not idle");
    assert!(r.h.poll(child) & host::POLL_HUP == 0);
    r.h.l2_set_opts(child, 0, 2, 0).unwrap();
    r.run(500);
    assert_eq!(r.kbd_link().unwrap().level(), 4, "encrypted with the bonded key");
    let a = r.att_read(child, 0x000F);
    assert_eq!(a[0], 0x0B, "HID information readable");
    r.run(8000);
    assert!(r.kbd_link().is_some());
    // removed: no more background scan after the next disconnect
    r.mgmt(m::OP_REMOVE_DEVICE, &kbd_ai());
    r.mgmt(m::OP_DISCONNECT, &kbd_ai());
    r.run(2000);
    assert!(r.kbd_link().is_none());
}

#[test]
fn le_connect_to_unconnectable_device_is_cancelled() {
    let mut r = Rig::new();
    r.power_on();
    let s = r.h.open(2, 5, 0, true, false).unwrap();
    assert_eq!(r.h.l2_connect_fixed(s, fake::DEVICES[2].addr, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115));
    r.run(12000);
    assert!(r.h.poll(s) & host::POLL_HUP != 0, "failed");
    assert!(r.f.seen.contains(&host::lehost_ev::CREATE_CONN_CANCEL));
    assert!(r.h.conns.is_empty());
    // a PSM channel to an LE address: not here (LE credit-based channels are not done)
    let s = r.h.open(2, 5, 0, true, false).unwrap();
    assert_eq!(r.h.l2_connect(s, fake::DEVICES[KBD].addr, m::ADDR_LE_RANDOM, 0x80), Err(95));
}

// -------------------------------------------------------------------------------------
// /dev/uhid: HID reports to input records
// -------------------------------------------------------------------------------------

use crate::uhid_xlate as ux;

fn create2(name: &[u8], desc: &[u8]) -> Vec<u8> {
    let mut e = vec![0u8; ux::EVENT_SIZE];
    e[..4].copy_from_slice(&ux::UHID_CREATE2.to_le_bytes());
    e[4..4 + name.len()].copy_from_slice(name);
    e[260..262].copy_from_slice(&(desc.len() as u16).to_le_bytes());
    e[262..264].copy_from_slice(&5u16.to_le_bytes()); // BUS_BLUETOOTH
    e[264..268].copy_from_slice(&0x1209u32.to_le_bytes());
    e[268..272].copy_from_slice(&1u32.to_le_bytes());
    e[280..280 + desc.len()].copy_from_slice(desc);
    e
}

fn input2(report: &[u8]) -> Vec<u8> {
    let mut e = ux::UHID_INPUT2.to_le_bytes().to_vec();
    e.extend_from_slice(&(report.len() as u16).to_le_bytes());
    e.extend_from_slice(report);
    e
}

fn codes(recs: &[ux::Rec]) -> Vec<u8> {
    recs.iter().filter(|r| r[0] == 1).map(|r| r[1]).collect()
}

#[test]
fn uhid_keyboard_reports_to_scancodes() {
    assert_eq!(ux::EVENT_SIZE, 4376, "sizeof(struct uhid_event)");
    let k = ux::parse_keyboard(lepeer::REPORT_MAP).unwrap();
    assert_eq!(k, ux::Keyboard { report_id: Some(1), mods: Some(0), keys: Some((16, 6)) });
    let mut d = ux::Device::create2(&create2(b"Hydra Fake Keyboard", lepeer::REPORT_MAP)).unwrap();
    assert_eq!(d.name, b"Hydra Fake Keyboard");
    assert_eq!((d.bus, d.vendor, d.product), (5, 0x1209, 1));
    assert_eq!(d.start_flags(), 7, "numbered reports");
    assert!(d.pointer.is_none());
    // shift + h, then all up: set-1 make and break codes
    let ev = input2(&[1, 0x02, 0, 0x0B, 0, 0, 0, 0, 0]);
    assert_eq!(codes(&d.input(ux::input2(&ev).unwrap())), vec![0x2A, 0x23]);
    assert_eq!(codes(&d.input(&[1, 0, 0, 0, 0, 0, 0, 0, 0])), vec![0xAA, 0xA3]);
    // another report ID, or a rollover report: nothing
    assert!(d.input(&[2, 0, 0, 0x0B, 0, 0, 0, 0, 0]).is_empty());
    assert!(d.input(&[1, 0, 0, 1, 1, 1, 1, 1, 1]).is_empty());
    // a key held when the device goes: let go
    assert_eq!(codes(&d.input(&[1, 0, 0, 0x28, 0, 0, 0, 0, 0])), vec![0x1C]);
    assert_eq!(codes(&d.release_all()), vec![0x9C]);
    assert_eq!(lepeer::usage_of(b'H'), Some((0x0B, true)));
}

#[test]
fn uhid_rejects_bad_events_and_reads_pointers() {
    // no descriptor, a descriptor past the event, a report longer than UHID_DATA_MAX
    assert!(ux::Device::create2(&create2(b"x", &[])).is_err());
    let mut e = create2(b"x", &[0x05, 0x01]);
    e[260..262].copy_from_slice(&5000u16.to_le_bytes());
    assert!(ux::Device::create2(&e).is_err());
    assert!(ux::Device::create2(&e[..100]).is_err());
    let mut big = ux::UHID_INPUT2.to_le_bytes().to_vec();
    big.extend_from_slice(&5000u16.to_le_bytes());
    big.resize(6000, 0);
    assert!(ux::input2(&big).is_none());
    assert!(ux::input2(&[12, 0, 0, 0, 9, 0, 1]).is_none(), "shorter than its size");
    assert_eq!(ux::event_type(&[1, 0]), None);
    // a boot mouse (no report IDs): motion records
    const MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01,
        0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0,
    ];
    let mut m = ux::Device::create2(&create2(b"mouse", MOUSE)).unwrap();
    assert_eq!(m.start_flags(), 0);
    assert!(m.keyboard.is_none());
    let r = m.input(&[0x01, 5, 0xFD, 1]);
    assert_eq!(r, vec![[2, 1, 5, 0, 0xFD, 0xFF, 1, 0]]);
    // reader events: whole uhid_event structures
    let st = ux::event(ux::UHID_START, &7u64.to_le_bytes());
    assert_eq!(st.len(), ux::EVENT_SIZE);
    assert_eq!(&st[..12], &[2, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn fake_phone_has_a2dp_source_and_avrcp_target() {
    let recs = fake::records(PHONE);
    assert_eq!(recs.len(), 3, "OPP, A2DP source, AVRCP target");
    let mut r = Rig::new();
    r.power_on();
    let s = r.l2(fake::DEVICES[PHONE].addr, peer::PSM_AVDTP, 1);
    let a = r.ask(s, &peer::avdtp_msg(1, 0, peer::AVDTP_DISCOVER, &[]));
    assert_eq!(a, vec![0x12, 0x01, peer::SEID << 2, 0x00], "one SBC source end point");
    let a = r.ask(s, &set_config(2));
    assert_eq!(a[0] & 3, peer::MT_ACCEPT);
    assert_eq!(r.f.phone_av.sep, Sep::Configured);
    assert_eq!(r.f.sink.sep, Sep::Idle, "the headset's own end point untouched");
    let c = r.l2(fake::DEVICES[PHONE].addr, peer::PSM_AVCTP, 1);
    assert!(r.h.poll(c) & host::POLL_OUT != 0);
}

// ------------------------------------------------------------------------------------- review 1

/// (review 1, M1) The identity address a device gives in key distribution.
#[test]
fn le_identity_address_is_checked() {
    let refused = |claim: (u8, hci::Bdaddr)| {
        let mut r = Rig::new();
        r.power_on();
        r.f.keyboard.id_claim = Some(claim);
        let (st, _) = r.pair_kbd(0x04, true);
        assert_eq!(st, m::AUTH_FAILED, "{claim:?}");
        assert!(r.h.ltks.is_empty() && r.h.irks.is_empty(), "{claim:?}");
        assert!(r.h.log.iter().any(|l| l.contains("identity address refused")), "{:?}", r.h.log);
        assert!(r.h.log.iter().any(|l| l.contains("reason 0x0a")), "{:?}", r.h.log);
    };
    // random but not static (a resolvable private address), all zeros, all ones, a bad type
    refused((1, [1, 2, 3, 4, 5, 0x45]));
    refused((1, [0, 0, 0, 0, 0, 0xC0]));
    refused((1, [0xFF; 6]));
    refused((0, [0; 6]));
    refused((2, [1, 2, 3, 4, 5, 6]));
    // another bonded device's identity in a pairing the user did not start and that is not
    // authenticated: refused, that device's key stays as it was (review 2: the user removes
    // the bond first)
    let other: hci::Bdaddr = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let bonded = |r: &mut Rig| r.h.ltks.push(host::Ltk { addr: other, addr_ty: m::ADDR_LE_PUBLIC, ty: host::lehost_ev::LTK_P256_AUTH, central: false, size: 16, ediv: 0, rand: [0; 8], val: [7; 16] });
    let mut r = Rig::new();
    r.power_on();
    bonded(&mut r);
    r.f.keyboard.id_claim = Some((0, other));
    peer_pair_just_works(&mut r);
    assert_eq!(r.h.ltks.len(), 1);
    assert_eq!(r.h.ltks[0].val, [7; 16]);
    assert!(r.h.log.iter().any(|l| l.contains("identity address refused")), "{:?}", r.h.log);
    assert!(r.h.conns.iter().all(|c| c.addr != other), "no link took the bonded address");
    // (review 2) the same identity re-pairing (a new IRK, a new address) in a pairing the user
    // started: taken, its key replaced
    let mut r = Rig::new();
    r.power_on();
    bonded(&mut r);
    r.f.keyboard.id_claim = Some((0, other));
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS, "{:?}", r.h.log);
    assert_eq!(r.h.ltks.len(), 1);
    assert!(r.h.ltks[0].addr == other && r.h.ltks[0].val != [7; 16]);
    // a public identity of its own: taken, the link is known by it
    let mut r = Rig::new();
    r.power_on();
    let id: hci::Bdaddr = [1, 2, 3, 4, 5, 6];
    r.f.keyboard.id_claim = Some((0, id));
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS);
    assert_eq!(r.h.ltks[0].addr, id);
    assert!(r.h.conns.iter().any(|c| c.up && c.addr == id));
}

/// A pairing the keyboard's link starts by a socket's security level (not the user's
/// `PAIR_DEVICE`), Just Works (not authenticated).
fn peer_pair_just_works(r: &mut Rig) {
    r.f.keyboard.io = 0x03;
    r.f.keyboard.mitm = false;
    let s = r.att();
    let _ = r.h.l2_set_opts(s, 0, 2, 0);
    r.run(3000);
}

/// (review 2) An IRK equal to another bonded device's IRK is refused (reason 0x0a), whatever
/// started the pairing.
#[test]
fn le_irk_of_another_device_is_refused() {
    let other: hci::Bdaddr = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let mut r = Rig::new();
    r.power_on();
    r.h.irks.push(host::Irk { addr: other, addr_ty: m::ADDR_LE_PUBLIC, val: [9; 16] });
    r.f.keyboard.irk = Some([9; 16]);
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::AUTH_FAILED);
    assert!(r.h.ltks.is_empty());
    assert_eq!(r.h.irks.len(), 1);
    assert!(r.h.log.iter().any(|l| l.contains("identity address refused")), "{:?}", r.h.log);
    assert!(r.h.log.iter().any(|l| l.contains("reason 0x0a")), "{:?}", r.h.log);
    // its own new IRK: taken
    let mut r = Rig::new();
    r.power_on();
    r.h.irks.push(host::Irk { addr: other, addr_ty: m::ADDR_LE_PUBLIC, val: [9; 16] });
    r.f.keyboard.irk = Some([8; 16]);
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS);
    assert!(r.h.irks.iter().any(|k| k.val == [8; 16]));
}

/// (review 2) bluetoothd (CAP_NET_ADMIN) before other programs: the first ATT waiter picked is
/// an admin socket; trusted connects are made first; an admin connect takes a link's ATT
/// channel from an unprivileged holder (ECONNRESET), not the other way round.
#[test]
fn le_admin_sockets_come_first() {
    let kb = fake::DEVICES[KBD].addr;
    let open = |r: &mut Rig, admin: bool| {
        let s = r.h.open(2, 5, 0, admin, false).unwrap();
        r.h.l2_bind(s, 0, l2cap::CID_ATT, m::ADDR_LE_PUBLIC).unwrap();
        s
    };
    // waiters: the unprivileged one asked first, the admin one gets the channel
    let mut r = Rig::new();
    r.power_on();
    let (a, b) = (open(&mut r, false), open(&mut r, true));
    assert_eq!(r.h.l2_connect_fixed(a, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115));
    assert_eq!(r.h.l2_connect_fixed(b, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115));
    r.run(300);
    assert!(r.h.poll(b) & host::POLL_OUT != 0, "{:?}", r.h.log);
    assert_eq!(r.h.take_error(a), 106, "EISCONN");
    // an unprivileged holder on a link that is up: an admin connect takes the channel
    let mut r = Rig::new();
    r.power_on();
    let a = open(&mut r, false);
    assert_eq!(r.h.l2_connect_fixed(a, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115));
    r.run(300);
    assert!(r.h.poll(a) & host::POLL_OUT != 0);
    let c = open(&mut r, false);
    assert_eq!(r.h.l2_connect_fixed(c, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(106), "unprivileged: EISCONN");
    let b = open(&mut r, true);
    assert_eq!(r.h.l2_connect_fixed(b, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Ok(()));
    assert!(r.h.poll(a) & host::POLL_HUP != 0);
    assert_eq!(r.h.take_error(a), 104, "ECONNRESET");
    assert_eq!(r.h.l2_info(b).unwrap().state, host::L2State::Connected);
    assert!(r.kbd_link().is_some(), "the link stays");
    // an admin holder is not replaced by another admin socket
    let d = open(&mut r, true);
    assert_eq!(r.h.l2_connect_fixed(d, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(106));
    // trusted connects first: an unprivileged connect to a device that is not there is being
    // made, another waits; bluetoothd's to the keyboard is made next, before that one
    let mut r = Rig::new();
    r.power_on();
    let (u1, u2, t) = (open(&mut r, false), open(&mut r, false), open(&mut r, true));
    assert_eq!(r.h.l2_connect_fixed(u1, [1, 9, 9, 9, 9, 0xC9], m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115));
    assert_eq!(r.h.l2_connect_fixed(u2, [2, 9, 9, 9, 9, 0xC9], m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115));
    assert_eq!(r.h.l2_connect_fixed(t, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115));
    r.run(10_600);
    assert!(r.kbd_link().is_some(), "the trusted connect went second: {:?}", r.h.log);
}

/// (review 1, M2) Secure Connections Only: a stored legacy key does not encrypt; the device
/// pairs again with Secure Connections, or not at all.
#[test]
fn le_sc_only_mode_takes_no_legacy_keys() {
    let mut r = Rig::new();
    r.power_on();
    r.f.keyboard.sc = false;
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS);
    assert!(!r.h.ltks[0].sc());
    r.mgmt(m::OP_DISCONNECT, &kbd_ai());
    r.run(500);
    r.mgmt(m::OP_SET_SECURE_CONN, &[2]);
    r.run(10);
    assert!(r.h.sc_only);
    // the keyboard (Secure Connections now) pairs again; the legacy key never encrypted
    r.f.keyboard.sc = true;
    let pairings = r.f.keyboard.pairings;
    let s = r.att();
    r.h.l2_set_opts(s, 0, 2, 0).unwrap();
    r.run(3000);
    assert_eq!(r.f.keyboard.pairings, pairings + 1, "{:?}", r.h.log);
    assert!(r.h.ltks.iter().any(|k| k.sc() && k.size == 16));
    assert_eq!(r.kbd_link().unwrap().level(), 4);
    // a device that has legacy pairing only: refused
    let mut r = Rig::new();
    r.power_on();
    r.f.keyboard.sc = false;
    r.mgmt(m::OP_SET_SECURE_CONN, &[2]);
    r.run(10);
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::AUTH_FAILED);
    assert!(r.h.ltks.is_empty());
}

/// (review 1, m1) The ATT listener's child takes its security level and MTU.
#[test]
fn le_att_child_inherits_listener_options() {
    let mut r = Rig::new();
    r.power_on();
    let l = r.h.open(2, 5, 0, true, false).unwrap();
    r.h.l2_bind(l, 0, l2cap::CID_ATT, m::ADDR_LE_PUBLIC).unwrap();
    r.h.l2_set_opts(l, 100, 3, 0).unwrap();
    r.h.l2_listen(l, 4).unwrap();
    let (st, _) = r.pair_kbd(0x04, true);
    assert_eq!(st, m::SUCCESS);
    let child = r.h.l2_accept(l).expect("child");
    let i = r.h.l2_info(child).unwrap();
    assert_eq!((i.sec, i.imtu), (3, 100));
}

/// (review 1, m2) One ATT socket per LE link: the other waiters get EISCONN; a connect on a
/// link that has one fails without changing the socket.
#[test]
fn le_one_att_socket_per_link() {
    let mut r = Rig::new();
    r.power_on();
    let open = |r: &mut Rig| {
        let s = r.h.open(2, 5, 0, true, false).unwrap();
        r.h.l2_bind(s, 0, l2cap::CID_ATT, m::ADDR_LE_PUBLIC).unwrap();
        s
    };
    let (a, b) = (open(&mut r), open(&mut r));
    let kb = fake::DEVICES[KBD].addr;
    assert_eq!(r.h.l2_connect_fixed(a, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115));
    assert_eq!(r.h.l2_connect_fixed(b, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115));
    r.run(300);
    assert!(r.h.poll(a) & host::POLL_OUT != 0);
    assert!(r.h.poll(b) & host::POLL_HUP != 0);
    assert_eq!(r.h.take_error(b), 106, "EISCONN");
    let c = open(&mut r);
    assert_eq!(r.h.l2_connect_fixed(c, kb, m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(106));
    assert_eq!(r.h.l2_info(c).unwrap().state, host::L2State::Bound, "left as it was");
}

/// (review 1, m3) LE connects of programs without CAP_NET_ADMIN are capped; bluetoothd's are not.
#[test]
fn le_untrusted_connects_are_capped() {
    let mut r = Rig::new();
    r.power_on();
    let mut res = Vec::new();
    for i in 0..6u8 {
        let s = r.h.open(2, 5, 0, false, false).unwrap();
        r.h.l2_bind(s, 0, l2cap::CID_ATT, m::ADDR_LE_PUBLIC).unwrap();
        res.push(r.h.l2_connect_fixed(s, [i, 9, 9, 9, 9, 0xC9], m::ADDR_LE_RANDOM, l2cap::CID_ATT));
    }
    assert_eq!(&res[..4], &[Err(115); 4]);
    assert_eq!(&res[4..], &[Err(11); 2], "EAGAIN past the untrusted limit");
    let s = r.h.open(2, 5, 0, true, false).unwrap();
    r.h.l2_bind(s, 0, l2cap::CID_ATT, m::ADDR_LE_PUBLIC).unwrap();
    assert_eq!(r.h.l2_connect_fixed(s, [7, 9, 9, 9, 9, 0xC9], m::ADDR_LE_RANDOM, l2cap::CID_ATT), Err(115), "trusted");
}

/// (review 1, m4) No pairing without random numbers (no time stamp counter fallback).
#[test]
fn le_no_pairing_without_random_numbers() {
    let mut b = [1u8; 16];
    sc::RNG_OFF.with(|x| x.set(true));
    assert!(!sc::random(&mut b));
    assert_eq!(b, [0; 16], "nothing usable left in the buffer");
    assert!(crate::smp::rand16().is_none() && crate::smp::passkey().is_none() && crate::smp::key_pair().is_none());
    let mut r = Rig::new();
    r.power_on();
    let (st, _) = r.pair_kbd(0x04, true);
    sc::RNG_OFF.with(|x| x.set(false));
    assert_eq!(st, m::AUTH_FAILED);
    assert!(r.h.ltks.is_empty());
    assert_eq!(r.f.keyboard.pairings, 0);
    assert!(crate::smp::rand16().is_some());
}

/// (review 1, m6) Hostile report descriptors through /dev/uhid: no overflow, bounded work.
#[test]
fn uhid_hostile_descriptors() {
    use crate::uhid_xlate::hid;
    // Usage Minimum near u32::MAX with 64 fields (pointer and consumer parsers)
    let d: &[u8] = &[0x05, 0x0C, 0x1B, 0xF0, 0xFF, 0xFF, 0xFF, 0x75, 0x01, 0x95, 0x40, 0x81, 0x02, 0x81, 0x02];
    let _ = hid::parse(d);
    let _ = hid::parse_consumer(d);
    // thousands of Input items: the fields stay bounded
    let mut big = vec![0x05, 0x0C, 0x09, 0xE9, 0x75, 0x01, 0x95, 0x40];
    for _ in 0..1500 {
        big.extend_from_slice(&[0x81, 0x02]);
    }
    let c = hid::parse_consumer(&big).expect("consumer fields");
    let _ = c.pressed(&[0xFF; 64]);
    let _ = hid::parse(&big);
    // a keyboard whose key array sits past a saturated offset; deep Push nesting
    let mut k = vec![0xA4; 200];
    k.extend_from_slice(&[0x05, 0x07, 0x77, 0xFF, 0xFF, 0xFF, 0xFF, 0x95, 0x40, 0x81, 0x01, 0x81, 0x01, 0x75, 0x08, 0x95, 0x06, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00]);
    if let Some(kb) = ux::parse_keyboard(&k) {
        assert!(kb.boot(&[0; 64]).is_none(), "keys past any report");
    }
    let mut ev = create2(b"evil", &k);
    let _ = ux::Device::create2(&ev).map(|mut d| d.input(&[0xFF; 64]));
    ev[260..262].copy_from_slice(&(big.len().min(4096) as u16).to_le_bytes());
    let _ = ux::Device::create2(&create2(b"big", &big[..big.len().min(4096)])).map(|mut d| d.input(&[0xFF; 64]));
}
