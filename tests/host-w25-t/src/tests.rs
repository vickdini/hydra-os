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
}

impl Rig {
    fn new() -> Rig {
        let mut r = Rig { h: Host::new(), f: Fake::new(), now: 1000, ctl: 0 };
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
    let _ = r.h.l2_connect(s, fake::DEVICES[0].addr, 0, peer::PSM_AVCTP);
    r.run(3000);
    assert!(r.h.poll(s) & host::POLL_ERR != 0);
    let _ = l2cap::CR_BAD_PSM;
}
