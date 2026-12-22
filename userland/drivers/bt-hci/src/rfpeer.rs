// w25-t begin (the whole file)
//! The fake phone's RFCOMM end (test mode): one session on an L2CAP channel to or from the
//! host, with an Object Push server on channel [`OPP_CHANNEL`] and, when the phone sends a
//! file, an Object Push client on a host channel. Credit-based flow control both ways, PN,
//! MSC, RPN/RLS answers. Written for Hydra from RFCOMM 1.2 / TS 07.10.

use alloc::string::String;
use alloc::vec::Vec;

use crate::obex::{PushClient, PushServer, PushState};
use crate::rfcomm as rf;

/// The fake phone's Object Push server channel (its SDP record says so).
pub const OPP_CHANNEL: u8 = 12;

#[derive(Debug)]
enum App {
    Server(PushServer),
    Client(PushClient),
}

#[derive(Debug)]
struct Dlc {
    dlci: u8,
    open: bool,
    cfc: bool,
    tx_credits: u16,
    rx_credits: u16,
    mtu: u16,
    txq: Vec<u8>,
    app: App,
}

/// One RFCOMM session of the fake phone.
#[derive(Debug, Default)]
pub struct RfPeer {
    /// The phone started the session (it sends the commands with C/R set).
    pub initiator: bool,
    pub up: bool,
    dlcs: Vec<Dlc>,
    /// A push waiting for the session: (host channel, file name, data).
    push: Option<(u8, String, Vec<u8>)>,
    pub log: Vec<String>,
    /// Frames with a bad FCS or form (tests).
    pub bad_frames: u32,
    /// Objects the server took whole (tests).
    pub received: u32,
    /// The push's end (tests).
    pub push_result: Option<PushState>,
    /// Channels we sent DISC on.
    closing: Vec<u8>,
}

impl RfPeer {
    pub fn new(initiator: bool) -> RfPeer {
        RfPeer { initiator, ..RfPeer::default() }
    }

    fn cmd(&self, dlci: u8, ctrl: u8) -> Vec<u8> {
        rf::frame(self.initiator, dlci, ctrl, true, None, &[])
    }

    fn rsp(&self, dlci: u8, ctrl: u8) -> Vec<u8> {
        rf::frame(!self.initiator, dlci, ctrl, true, None, &[])
    }

    fn mcc(&self, cmd: bool, ty: u8, val: &[u8]) -> Vec<u8> {
        rf::frame(self.initiator, 0, rf::UIH, false, None, &rf::mcc(cmd, ty, val))
    }

    fn say(&mut self, s: String) {
        if self.log.len() < 32 {
            self.log.push(s);
        }
    }

    /// Starts a push to host channel `channel` (the session's SABM when the phone started it).
    pub fn start_push(&mut self, channel: u8, name: &str, data: Vec<u8>) -> Vec<Vec<u8>> {
        self.push = Some((channel, String::from(name), data));
        if !self.up {
            return alloc::vec![self.cmd(0, rf::SABM)];
        }
        self.push_pn()
    }

    /// A push for when the session's channel is up ([`RfPeer::begin`]).
    pub fn start_push_later(&mut self, channel: u8, name: &str, data: Vec<u8>) {
        self.push = Some((channel, String::from(name), data));
    }

    /// The session's channel is up (the phone started it): SABM on DLCI 0.
    pub fn begin(&mut self) -> Vec<Vec<u8>> {
        alloc::vec![self.cmd(0, rf::SABM)]
    }

    fn push_pn(&mut self) -> Vec<Vec<u8>> {
        let Some((ch, name, data)) = self.push.take() else { return Vec::new() };
        let dlci = rf::dlci(self.initiator, ch);
        self.dlcs.retain(|d| d.dlci != dlci);
        self.dlcs.push(Dlc { dlci, open: false, cfc: false, tx_credits: 0, rx_credits: rf::CREDITS as u16, mtu: rf::DEFAULT_MTU, txq: Vec::new(), app: App::Client(PushClient::new(&name, data)) });
        let pn = rf::Pn { dlci, cl: rf::CL_CFC_REQ, priority: 7, mtu: 990, credits: rf::CREDITS };
        alloc::vec![self.mcc(true, rf::MCC_PN, &pn.bytes())]
    }

    /// One frame from the host: the frames to send back.
    pub fn input(&mut self, p: &[u8]) -> Vec<Vec<u8>> {
        let Some(f) = rf::parse(p) else {
            self.bad_frames += 1;
            return Vec::new();
        };
        let (credits, info) = rf::split_credits(&f);
        let (dlci, ctrl) = (f.dlci, f.ctrl);
        let info = info.to_vec();
        let mut out = Vec::new();
        if dlci == 0 {
            match ctrl {
                rf::SABM => {
                    self.up = true;
                    out.push(self.rsp(0, rf::UA));
                }
                rf::UA => {
                    self.up = true;
                    out.extend(self.push_pn());
                }
                rf::DM => {
                    self.say(String::from("fake phone: RFCOMM session refused"));
                    self.push_result = Some(PushState::Failed(0));
                }
                rf::DISC => {
                    self.up = false;
                    self.dlcs.clear();
                    out.push(self.rsp(0, rf::UA));
                }
                rf::UIH => {
                    for (ty, cmd, val) in rf::parse_mcc(&info) {
                        out.extend(self.control(ty, cmd, val));
                    }
                }
                _ => {}
            }
            return out;
        }
        match ctrl {
            rf::SABM => {
                // (our server channels: even DLCIs when the host started the session, odd when we did)
                let ok = self.up && dlci >> 1 == OPP_CHANNEL && dlci & 1 == self.initiator as u8;
                if !ok {
                    out.push(self.rsp(dlci, rf::DM));
                    return out;
                }
                if !self.dlcs.iter().any(|d| d.dlci == dlci) {
                    // (no PN came first: the defaults, no credits)
                    self.dlcs.push(Dlc { dlci, open: false, cfc: false, tx_credits: 0, rx_credits: 0, mtu: rf::DEFAULT_MTU, txq: Vec::new(), app: App::Server(PushServer::default()) });
                }
                if let Some(d) = self.dlcs.iter_mut().find(|d| d.dlci == dlci) {
                    d.open = true;
                }
                out.push(self.rsp(dlci, rf::UA));
                out.push(self.mcc(true, rf::MCC_MSC, &rf::msc(dlci, rf::V24)));
                self.say(alloc::format!("fake phone: RFCOMM channel {} open (Object Push server)", dlci >> 1));
            }
            rf::UA => {
                // (the answer to our SABM; one to our DISC finds no channel: nothing to do)
                let mut start = None;
                match self.dlcs.iter_mut().find(|d| d.dlci == dlci && !d.open) {
                    Some(d) => {
                        d.open = true;
                        if let App::Client(c) = &mut d.app {
                            start = Some(c.start());
                        }
                    }
                    None => return out,
                }
                out.push(self.mcc(true, rf::MCC_MSC, &rf::msc(dlci, rf::V24)));
                if let Some(s) = start {
                    self.say(alloc::format!("fake phone: RFCOMM channel {} open (Object Push client)", dlci >> 1));
                    out.extend(self.send(dlci, &s));
                }
            }
            rf::DM => {
                self.say(alloc::format!("fake phone: RFCOMM channel {} refused (DM)", dlci >> 1));
                self.dlcs.retain(|d| d.dlci != dlci);
                self.push_result = Some(PushState::Failed(0));
            }
            rf::DISC => {
                self.dlcs.retain(|d| d.dlci != dlci);
                out.push(self.rsp(dlci, rf::UA));
                self.say(alloc::format!("fake phone: RFCOMM channel {} closed", dlci >> 1));
            }
            rf::UIH => {
                let Some(i) = self.dlcs.iter().position(|d| d.dlci == dlci && d.open) else {
                    out.push(self.rsp(dlci, rf::DM));
                    return out;
                };
                {
                    let d = &mut self.dlcs[i];
                    d.tx_credits = (d.tx_credits + credits as u16).min(255);
                    if !info.is_empty() && d.cfc {
                        d.rx_credits = d.rx_credits.saturating_sub(1);
                    }
                }
                let mut replies = Vec::new();
                if !info.is_empty() {
                    match &mut self.dlcs[i].app {
                        App::Server(s) => {
                            let before = s.received;
                            replies = s.input(&info);
                            if s.received != before {
                                self.received += 1;
                                if let Some((n, len, crc)) = s.last.clone() {
                                    self.say(alloc::format!("fake phone: received file \"{}\" ({} bytes, CRC-32 {:08x})", n, len, crc));
                                }
                            }
                        }
                        App::Client(c) => {
                            replies = c.input(&info);
                            let st = c.state;
                            if matches!(st, PushState::Done | PushState::Failed(_)) && self.push_result.is_none() {
                                self.push_result = Some(st);
                                self.say(alloc::format!("fake phone: push ended: {:?}", st));
                                let cmd = self.cmd(dlci, rf::DISC);
                                out.push(cmd);
                                self.closing.push(dlci);
                            }
                        }
                    }
                }
                for r in replies {
                    out.extend(self.send(dlci, &r));
                }
                out.extend(self.flush(dlci));
                let closing = core::mem::take(&mut self.closing);
                self.dlcs.retain(|d| !closing.contains(&d.dlci));
            }
            _ => {}
        }
        out
    }

    fn control(&mut self, ty: u8, cmd: bool, val: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        match ty {
            rf::MCC_PN => {
                let Some(pn) = rf::Pn::parse(val) else { return out };
                if cmd {
                    let cfc = pn.cl == rf::CL_CFC_REQ;
                    let mtu = pn.mtu.clamp(23, rf::MAX_MTU);
                    if pn.dlci >> 1 != OPP_CHANNEL {
                        out.push(self.rsp(pn.dlci, rf::DM));
                        return out;
                    }
                    self.dlcs.retain(|d| d.dlci != pn.dlci);
                    self.dlcs.push(Dlc { dlci: pn.dlci, open: false, cfc, tx_credits: if cfc { pn.credits as u16 } else { 0 }, rx_credits: if cfc { rf::CREDITS as u16 } else { 0 }, mtu, txq: Vec::new(), app: App::Server(PushServer::default()) });
                    let r = rf::Pn { dlci: pn.dlci, cl: if cfc { rf::CL_CFC_RSP } else { 0 }, priority: pn.priority, mtu, credits: if cfc { rf::CREDITS } else { 0 } };
                    out.push(self.mcc(false, rf::MCC_PN, &r.bytes()));
                } else if let Some(d) = self.dlcs.iter_mut().find(|d| d.dlci == pn.dlci) {
                    d.cfc = pn.cl == rf::CL_CFC_RSP;
                    d.mtu = pn.mtu.clamp(23, rf::MAX_MTU);
                    d.tx_credits = if d.cfc { pn.credits as u16 } else { 0 };
                    let dlci = d.dlci;
                    out.push(self.cmd(dlci, rf::SABM));
                }
            }
            rf::MCC_MSC if cmd => out.push(self.mcc(false, rf::MCC_MSC, val)),
            rf::MCC_RPN | rf::MCC_RLS | rf::MCC_TEST if cmd => out.push(self.mcc(false, ty, val)),
            rf::MCC_FCON | rf::MCC_FCOFF if cmd => out.push(self.mcc(false, ty, &[])),
            _ if cmd => out.push(self.mcc(false, rf::MCC_NSC, &[ty << 2 | 2 | 1])),
            _ => {}
        }
        out
    }

    /// Queues `data` on `dlci` and sends what the credits allow.
    fn send(&mut self, dlci: u8, data: &[u8]) -> Vec<Vec<u8>> {
        if let Some(d) = self.dlcs.iter_mut().find(|d| d.dlci == dlci) {
            d.txq.extend_from_slice(data);
        }
        self.flush(dlci)
    }

    fn flush(&mut self, dlci: u8) -> Vec<Vec<u8>> {
        let cr = self.initiator;
        let mut out = Vec::new();
        let Some(d) = self.dlcs.iter_mut().find(|d| d.dlci == dlci) else { return out };
        while !d.txq.is_empty() && (!d.cfc || d.tx_credits > 0) {
            let n = d.txq.len().min(d.mtu as usize);
            let chunk: Vec<u8> = d.txq.drain(..n).collect();
            let give = if d.cfc && d.rx_credits < 4 { (rf::CREDITS as u16 * 2 - d.rx_credits) as u8 } else { 0 };
            d.rx_credits += give as u16;
            if d.cfc {
                d.tx_credits -= 1;
            }
            out.push(rf::frame(cr, dlci, rf::UIH, give != 0, (give != 0).then_some(give), &chunk));
        }
        // (credits back without data when ours run low)
        if d.cfc && d.rx_credits < 4 {
            let give = (rf::CREDITS as u16 * 2 - d.rx_credits) as u8;
            d.rx_credits += give as u16;
            out.push(rf::frame(cr, dlci, rf::UIH, true, Some(give), &[]));
        }
        out
    }
}
// w25-t end
