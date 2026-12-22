// w25-t begin (the whole file)
//! RFCOMM sockets in the host stack (Bluetooth step 2, `BTPROTO_RFCOMM`): what Linux's
//! `net/bluetooth/rfcomm` does for bluetoothd's profiles, obexd (OBEX Object Push, file
//! transfer) and PipeWire's hands-free backend. Written for Hydra from RFCOMM 1.2 and TS 07.10
//! (no Linux code). A child module of `host.rs` (it uses the host's private parts).
//!
//! - **Sessions**: one per ACL link, on an internal L2CAP channel to PSM 3 (outgoing: made by
//!   the first connect to that device; incoming: the peer's channel to PSM 3, taken while
//!   some RFCOMM socket listens). The multiplexer channel (DLCI 0) is opened with SABM/UA and
//!   closed with DISC when its last data channel goes.
//! - **Data channels** (DLCs): parameter negotiation (PN) with credit-based flow control
//!   (always asked for, as Linux), SABM/UA or DM, modem status (MSC) both ways, UIH data with
//!   credits; RPN and RLS are answered, NSC sent for anything else.
//! - **Security** (as the L2CAP rules of step 1): a socket's level (`BT_SECURITY`,
//!   `RFCOMM_LM`) is checked per channel: outgoing, the link is secured before PN; incoming, a
//!   SABM on a listener above the link's level waits for authentication and encryption, then
//!   UA, or DM when it fails. Data on a channel whose link fell below its level is dropped and
//!   sends fail with EACCES.
//! - **Sockets**: stream sockets (`sockaddr_rc`: family, address, channel); bind with channel
//!   0 picks a free one at listen (1..30); the send queue holds 64 KiB, sent as credits come.

use super::*;
use crate::rfcomm as rf;

/// The bytes a socket's send queue holds before it stops being writable.
pub const RC_TXQ_MAX: usize = 64 * 1024;
/// Server channels.
pub const RC_CHANNELS: u8 = 30;
/// Data channels per session.
const DLCS_MAX: usize = 30;

/// An RFCOMM socket's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RcState {
    Open,
    Bound,
    Listen,
    /// Waiting for the session (its L2CAP channel, SABM/UA on DLCI 0).
    Session,
    /// Waiting for the link's security (outgoing: before PN; incoming: before UA).
    Secure,
    /// PN sent (outgoing) or answered (incoming: waiting for SABM).
    Pn,
    /// SABM sent.
    Sabm,
    Connected,
    Closed,
}

/// An RFCOMM socket's far end.
#[derive(Clone, Debug)]
pub struct Rc {
    pub state: RcState,
    pub channel: u8,
    pub dst: Bdaddr,
    pub sec: u8,
    pub dlci: u8,
    /// The session's L2CAP channel (an internal socket id), 0 while there is none.
    pub session: u32,
    pub incoming: bool,
    /// Credit-based flow control (from PN); without it no credit bytes are used.
    pub cfc: bool,
    pub tx_credits: u16,
    /// Credits given to the peer not used yet.
    pub rx_credits: u16,
    pub mtu: u16,
    pub txq: VecDeque<Vec<u8>>,
    pub txq_bytes: usize,
    pub accept: VecDeque<u32>,
    pub backlog: usize,
    pub deadline: u64,
    /// MSC: ours sent, the peer's seen.
    pub msc_out: bool,
    pub msc_in: bool,
    /// The peer's flow control (MSC FC bit): no data while set.
    pub peer_fc: bool,
}

impl Rc {
    pub fn new() -> Rc {
        Rc { state: RcState::Open, channel: 0, dst: [0; 6], sec: 1, dlci: 0, session: 0, incoming: false, cfc: false, tx_credits: 0, rx_credits: 0, mtu: rf::DEFAULT_MTU, txq: VecDeque::new(), txq_bytes: 0, accept: VecDeque::new(), backlog: 0, deadline: 0, msc_out: false, msc_in: false, peer_fc: false }
    }
}

impl Default for Rc {
    fn default() -> Self {
        Self::new()
    }
}

/// An RFCOMM session (one per link).
#[derive(Clone, Debug)]
pub struct RfSession {
    /// Its L2CAP channel (an internal socket).
    pub l2: u32,
    pub addr: Bdaddr,
    pub initiator: bool,
    /// DLCI 0 is open (UA came, or we answered SABM).
    pub up: bool,
    /// The L2CAP channel is connected.
    pub chan_up: bool,
}

impl Host {
    pub(super) fn rc_mut(&mut self, id: u32) -> Option<&mut Rc> {
        match self.socks.get_mut(&id).map(|s| &mut s.kind) {
            Some(Kind::Rc(r)) => Some(r),
            _ => None,
        }
    }

    pub fn rc_info(&self, id: u32) -> Option<Rc> {
        match self.socks.get(&id).map(|s| &s.kind) {
            Some(Kind::Rc(r)) => Some(r.clone()),
            _ => None,
        }
    }

    pub fn is_rc(&self, id: u32) -> bool {
        matches!(self.socks.get(&id).map(|s| &s.kind), Some(Kind::Rc(_)))
    }

    fn session_of(&self, l2: u32) -> Option<usize> {
        self.rf_sessions.iter().position(|s| s.l2 == l2)
    }

    /// The link handle of session channel `l2`.
    fn rf_handle(&self, l2: u32) -> Option<u16> {
        match self.socks.get(&l2).map(|s| &s.kind) {
            Some(Kind::L2(l)) if l.state == L2State::Connected => Some(l.handle),
            _ => None,
        }
    }

    /// Sends frame `f` on session `l2`.
    fn rf_out(&mut self, l2: u32, f: &[u8]) {
        let Some(Kind::L2(l)) = self.socks.get(&l2).map(|s| &s.kind) else { return };
        if l.state != L2State::Connected {
            return;
        }
        let (h, dcid) = (l.handle, l.dcid);
        let fr = l2cap::frame(dcid, f);
        self.acl_send(h, &fr);
    }

    fn rf_initiator(&self, l2: u32) -> bool {
        self.session_of(l2).is_some_and(|i| self.rf_sessions[i].initiator)
    }

    /// A command frame (C/R: the initiator's commands carry 1).
    fn rf_cmd(&mut self, l2: u32, dlci: u8, ctrl: u8) {
        let cr = self.rf_initiator(l2);
        self.rf_out(l2, &rf::frame(cr, dlci, ctrl, true, None, &[]));
    }

    /// A response frame (C/R: the responder's responses carry 1).
    fn rf_rsp(&mut self, l2: u32, dlci: u8, ctrl: u8) {
        let cr = !self.rf_initiator(l2);
        self.rf_out(l2, &rf::frame(cr, dlci, ctrl, true, None, &[]));
    }

    /// A multiplexer control message on DLCI 0.
    fn rf_mcc(&mut self, l2: u32, cmd: bool, ty: u8, val: &[u8]) {
        let cr = self.rf_initiator(l2);
        let m = rf::mcc(cmd, ty, val);
        self.rf_out(l2, &rf::frame(cr, 0, rf::UIH, false, None, &m));
    }

    /// The RFCOMM socket on session `l2` with DLCI `dlci` (not a listener).
    fn rc_by_dlci(&self, l2: u32, dlci: u8) -> Option<u32> {
        self.socks.iter().find(|(_, s)| matches!(&s.kind, Kind::Rc(r) if r.session == l2 && r.dlci == dlci && !matches!(r.state, RcState::Open | RcState::Bound | RcState::Listen | RcState::Closed))).map(|(id, _)| *id)
    }

    fn rc_listener(&self, channel: u8) -> Option<u32> {
        self.socks.iter().find(|(_, s)| matches!(&s.kind, Kind::Rc(r) if r.state == RcState::Listen && r.channel == channel)).map(|(id, _)| *id)
    }

    /// The RFCOMM sockets on session `l2`.
    fn rc_on(&self, l2: u32) -> Vec<u32> {
        self.socks.iter().filter(|(_, s)| matches!(&s.kind, Kind::Rc(r) if r.session == l2 && !matches!(r.state, RcState::Closed))).map(|(id, _)| *id).collect()
    }

    /// The link level of the session's link.
    fn rc_level(&self, l2: u32) -> (u8, bool, u16) {
        let Some(h) = self.rf_handle(l2) else { return (1, false, 0) };
        self.conns.iter().find(|c| c.up && c.handle == h).map_or((1, false, h), |c| (c.level(), c.settled(), h))
    }

    // ---------------------------------------------------------------------------------
    // Socket calls
    // ---------------------------------------------------------------------------------

    /// bind: server channel `channel` (0: one is picked at listen).
    pub fn rc_bind(&mut self, id: u32, channel: u8) -> Result<(), i32> {
        if channel > RC_CHANNELS {
            return Err(EINVAL);
        }
        if channel != 0 && self.socks.iter().any(|(i, s)| *i != id && matches!(&s.kind, Kind::Rc(r) if r.channel == channel && matches!(r.state, RcState::Bound | RcState::Listen))) {
            return Err(EADDRINUSE);
        }
        let r = self.rc_mut(id).ok_or(EINVAL)?;
        if r.state != RcState::Open {
            return Err(EINVAL);
        }
        r.channel = channel;
        r.state = RcState::Bound;
        Ok(())
    }

    pub fn rc_listen(&mut self, id: u32, backlog: usize) -> Result<(), i32> {
        let (state, ch) = {
            let r = self.rc_mut(id).ok_or(EINVAL)?;
            (r.state, r.channel)
        };
        match state {
            RcState::Bound | RcState::Listen => {}
            _ => return Err(EINVAL),
        }
        let mut ch = ch;
        if ch == 0 {
            // (as Linux: the first free channel)
            let used: Vec<u8> = self.socks.values().filter_map(|s| match &s.kind {
                Kind::Rc(r) if matches!(r.state, RcState::Bound | RcState::Listen) && r.channel != 0 => Some(r.channel),
                _ => None,
            }).collect();
            ch = (1..=RC_CHANNELS).find(|c| !used.contains(c)).ok_or(EADDRINUSE)?;
        }
        let r = self.rc_mut(id).ok_or(EINVAL)?;
        r.channel = ch;
        r.state = RcState::Listen;
        r.backlog = backlog.clamp(1, 32);
        Ok(())
    }

    pub fn rc_accept(&mut self, id: u32) -> Result<u32, i32> {
        let r = self.rc_mut(id).ok_or(EINVAL)?;
        if r.state != RcState::Listen {
            return Err(EINVAL);
        }
        let kids: Vec<u32> = r.accept.iter().copied().collect();
        for k in kids {
            let st = self.rc_mut(k).map(|c| c.state);
            match st {
                Some(RcState::Connected) | Some(RcState::Closed) | None => {
                    if let Some(r) = self.rc_mut(id) {
                        r.accept.retain(|&c| c != k);
                    }
                    self.dirty.insert(id);
                    if st.is_some() {
                        return Ok(k);
                    }
                }
                _ => {}
            }
        }
        Err(EAGAIN)
    }

    /// connect to server channel `channel` of `dst`: in the background.
    pub fn rc_connect(&mut self, id: u32, dst: Bdaddr, channel: u8) -> Result<(), i32> {
        if self.state != AdState::Ready || !self.powered() {
            return Err(EHOSTUNREACH);
        }
        if channel == 0 || channel > RC_CHANNELS {
            return Err(EINVAL);
        }
        let now = self.now;
        let r = self.rc_mut(id).ok_or(EINVAL)?;
        match r.state {
            RcState::Open | RcState::Bound => {}
            RcState::Session | RcState::Secure | RcState::Pn | RcState::Sabm => return Err(EALREADY),
            _ => return Err(EINVAL),
        }
        r.dst = dst;
        r.channel = channel;
        r.state = RcState::Session;
        r.deadline = now + L2_CONNECT_MS;
        // the session to that device: the one there is, or a new one
        let have = self.rf_sessions.iter().find(|s| s.addr == dst).map(|s| s.l2);
        let l2 = match have {
            Some(l2) => l2,
            None => {
                if self.socks.len() >= SOCKS_MAX {
                    return Err(ENOBUFS);
                }
                let mut l = L2::new(5);
                l.sec = 1;
                l.rf = true;
                let l2 = self.new_sock(Kind::L2(l));
                self.rf_sessions.push(RfSession { l2, addr: dst, initiator: true, up: false, chan_up: false });
                if let Err(e) = self.l2_connect(l2, dst, m::ADDR_BREDR, rf::PSM) {
                    if e != EINPROGRESS {
                        self.rf_sessions.retain(|s| s.l2 != l2);
                        self.socks.remove(&l2);
                        self.dirty.remove(&l2);
                        if let Some(r) = self.rc_mut(id) {
                            r.state = RcState::Open;
                        }
                        return Err(e);
                    }
                }
                l2
            }
        };
        let dlci = rf::dlci(self.rf_initiator(l2), channel);
        let busy = self.rc_by_dlci(l2, dlci).is_some();
        if let Some(r) = self.rc_mut(id) {
            r.session = l2;
            r.dlci = dlci;
        }
        if busy {
            if let Some(r) = self.rc_mut(id) {
                r.state = RcState::Open;
                r.session = 0;
            }
            return Err(EBUSY);
        }
        if self.session_of(l2).is_some_and(|i| self.rf_sessions[i].up) {
            self.rc_start(id);
        }
        Err(EINPROGRESS)
    }

    /// Sends `data` on RFCOMM socket `id` (queued; it goes as credits allow).
    pub(super) fn rc_send(&mut self, id: u32, data: &[u8]) -> Result<usize, i32> {
        let (state, l2, txq_bytes) = {
            let r = self.rc_mut(id).ok_or(ENOTCONN)?;
            (r.state, r.session, r.txq_bytes)
        };
        if state != RcState::Connected {
            return Err(ENOTCONN);
        }
        let need = self.rc_need(id);
        if self.rc_level(l2).0 < need {
            return Err(EACCES);
        }
        if txq_bytes >= RC_TXQ_MAX {
            return Err(EAGAIN);
        }
        let take = data.len().min(RC_TXQ_MAX - txq_bytes);
        let mtu = self.rc_mut(id).map_or(rf::DEFAULT_MTU, |r| r.mtu) as usize;
        if let Some(r) = self.rc_mut(id) {
            for c in data[..take].chunks(mtu.max(1)) {
                r.txq.push_back(c.to_vec());
                r.txq_bytes += c.len();
            }
        }
        self.rc_flush(id);
        Ok(take)
    }

    /// The level socket `id` needs (its own, or its listener's for an incoming channel).
    fn rc_need(&self, id: u32) -> u8 {
        match self.socks.get(&id).map(|s| &s.kind) {
            Some(Kind::Rc(r)) => r.sec,
            _ => 1,
        }
    }

    /// Sends queued data while credits (and the ACL queue) allow.
    pub(super) fn rc_flush(&mut self, id: u32) {
        loop {
            if self.aclq.len() > ACLQ_MAX / 2 {
                return;
            }
            let (l2, dlci, frame, give) = {
                let Some(r) = self.rc_mut(id) else { return };
                if r.state != RcState::Connected || r.peer_fc || (r.cfc && r.tx_credits == 0) || r.txq.is_empty() {
                    return;
                }
                let d = r.txq.pop_front().unwrap();
                r.txq_bytes -= d.len();
                if r.cfc {
                    r.tx_credits -= 1;
                }
                // (credits to give back ride on data frames)
                let give = if r.cfc && r.rx_credits < rf::CREDITS as u16 / 2 { rf::CREDITS as u16 - r.rx_credits } else { 0 };
                r.rx_credits += give;
                (r.session, r.dlci, d, give)
            };
            let cr = self.rf_initiator(l2);
            let f = rf::frame(cr, dlci, rf::UIH, false, (give > 0).then_some(give as u8), &frame);
            self.rf_out(l2, &f);
            self.dirty.insert(id);
        }
    }

    /// After the reader took data: more credits for the peer when its window runs low and
    /// the socket has room.
    pub(super) fn rc_credit_check(&mut self, id: u32) {
        let qlen = self.socks.get(&id).map_or(0, |s| s.rx.len());
        let (l2, dlci, give) = {
            let Some(r) = self.rc_mut(id) else { return };
            if r.state != RcState::Connected || !r.cfc || r.rx_credits >= rf::CREDITS as u16 / 2 || qlen + r.rx_credits as usize >= RX_MAX / 2 {
                return;
            }
            let give = rf::CREDITS as u16 - r.rx_credits;
            r.rx_credits += give;
            (r.session, r.dlci, give)
        };
        let cr = self.rf_initiator(l2);
        let f = rf::frame(cr, dlci, rf::UIH, true, Some(give as u8), &[]);
        self.rf_out(l2, &f);
    }

    /// Closes RFCOMM socket `id`'s channel (DISC) and its listener's waiting children.
    pub(super) fn rc_close(&mut self, id: u32) {
        let Some(r) = self.rc_info(id) else { return };
        for k in r.accept.iter().copied() {
            self.rc_disc(k);
            self.socks.remove(&k);
            self.dirty.remove(&k);
        }
        self.rc_disc(id);
    }

    /// DISC for socket `id`'s data channel; the session goes with its last channel.
    fn rc_disc(&mut self, id: u32) {
        let Some(r) = self.rc_info(id) else { return };
        if matches!(r.state, RcState::Pn | RcState::Sabm | RcState::Connected | RcState::Secure) && r.session != 0 {
            if r.state != RcState::Secure || !r.incoming {
                self.rf_cmd(r.session, r.dlci, rf::DISC);
            } else {
                self.rf_rsp(r.session, r.dlci, rf::DM);
            }
        }
        if let Some(x) = self.rc_mut(id) {
            x.state = RcState::Closed;
        }
        if r.session != 0 {
            self.rf_session_idle(r.session, Some(id));
        }
    }

    /// A session without data channels (but `except`) is closed: DISC on DLCI 0 and its
    /// L2CAP channel.
    fn rf_session_idle(&mut self, l2: u32, except: Option<u32>) {
        let left = self.rc_on(l2).into_iter().any(|x| Some(x) != except && self.rc_info(x).is_some_and(|r| r.state != RcState::Closed));
        if left {
            return;
        }
        if self.session_of(l2).is_some_and(|i| self.rf_sessions[i].up) {
            self.rf_cmd(l2, 0, rf::DISC);
        }
        self.rf_sessions.retain(|s| s.l2 != l2);
        self.l2_disconnect(l2);
        self.socks.remove(&l2);
        self.dirty.remove(&l2);
        self.links_idle();
    }

    /// Socket `id` failed: error, hang-up.
    fn rc_fail(&mut self, id: u32, err: i32) {
        let Some(s) = self.socks.get_mut(&id) else { return };
        if let Kind::Rc(r) = &mut s.kind {
            r.state = RcState::Closed;
            r.txq.clear();
            r.txq_bytes = 0;
        }
        if s.err == 0 {
            s.err = err;
        }
        s.hup = true;
        self.dirty.insert(id);
    }

    /// An incoming channel that never became its listener's.
    fn rc_drop_child(&mut self, id: u32) {
        let parents: Vec<u32> = self.socks.iter().filter_map(|(pid, s)| match &s.kind {
            Kind::Rc(r) if r.accept.contains(&id) => Some(*pid),
            _ => None,
        }).collect();
        for p in parents {
            if let Some(r) = self.rc_mut(p) {
                r.accept.retain(|&c| c != id);
            }
        }
        self.socks.remove(&id);
        self.dirty.remove(&id);
    }

    // ---------------------------------------------------------------------------------
    // Sessions
    // ---------------------------------------------------------------------------------

    /// The session's L2CAP channel is connected (`l2.rf`): an outgoing session sends SABM on
    /// DLCI 0; an incoming one waits for the peer's.
    pub(super) fn rf_chan_up(&mut self, l2: u32) {
        match self.session_of(l2) {
            Some(i) => {
                self.rf_sessions[i].chan_up = true;
                if self.rf_sessions[i].initiator {
                    self.rf_cmd(l2, 0, rf::SABM);
                }
            }
            None => {
                // (an incoming channel: a session of the peer's)
                let addr = match self.socks.get(&l2).map(|s| &s.kind) {
                    Some(Kind::L2(l)) => l.dst,
                    _ => return,
                };
                self.rf_sessions.push(RfSession { l2, addr, initiator: false, up: false, chan_up: true });
            }
        }
    }

    /// The session's L2CAP channel went or failed: every channel on it ends.
    pub(super) fn rf_chan_gone(&mut self, l2: u32, err: i32) {
        if self.session_of(l2).is_none() {
            return;
        }
        self.rf_sessions.retain(|s| s.l2 != l2);
        for id in self.rc_on(l2) {
            let incoming_waiting = self.rc_info(id).is_some_and(|r| r.incoming && r.state != RcState::Connected);
            if incoming_waiting {
                self.rc_drop_child(id);
            } else {
                self.rc_fail(id, if err != 0 { err } else { ECONNRESET });
            }
        }
        self.socks.remove(&l2);
        self.dirty.remove(&l2);
    }

    /// Starts socket `id`'s data channel on its (open) session: security first, then PN.
    fn rc_start(&mut self, id: u32) {
        let Some(r) = self.rc_info(id) else { return };
        let (level, settled, h) = self.rc_level(r.session);
        if r.sec > 1 && level < r.sec {
            if let Some(x) = self.rc_mut(id) {
                x.state = RcState::Secure;
            }
            self.secure_link(h, r.sec);
            if self.conn_mut(h).is_some_and(|c| c.settled() && !c.auth_pending && !c.enc_pending) && settled {
                self.rc_fail(id, EACCES);
            }
            return;
        }
        let mtu = self.rf_mtu(r.session);
        let pn = rf::Pn { dlci: r.dlci, cl: rf::CL_CFC_REQ, priority: 7, mtu, credits: rf::CREDITS };
        if let Some(x) = self.rc_mut(id) {
            x.state = RcState::Pn;
            x.mtu = mtu;
        }
        self.rf_mcc(r.session, true, rf::MCC_PN, &pn.bytes());
    }

    /// The largest frame on session `l2`'s channel.
    fn rf_mtu(&self, l2: u32) -> u16 {
        let omtu = match self.socks.get(&l2).map(|s| &s.kind) {
            Some(Kind::L2(l)) => l.omtu.min(l.imtu),
            _ => l2cap::DEFAULT_MTU,
        };
        omtu.saturating_sub(5).clamp(23, rf::MAX_MTU)
    }

    /// The link of session `l2` reached (or failed) a level: channels waiting go on.
    pub(super) fn rc_secure_done(&mut self, h: u16, failed: bool) {
        let waiting: Vec<u32> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::Rc(r) if r.state == RcState::Secure => Some(*id),
            _ => None,
        }).collect();
        for id in waiting {
            let Some(r) = self.rc_info(id) else { continue };
            let (level, settled, lh) = self.rc_level(r.session);
            if lh != h {
                continue;
            }
            if level >= r.sec {
                if r.incoming {
                    self.rc_accept_dlc(id);
                } else {
                    self.rc_start(id);
                }
            } else if failed || settled {
                if r.incoming {
                    self.rf_rsp(r.session, r.dlci, rf::DM);
                    self.rc_drop_child(id);
                } else {
                    self.rc_fail(id, EACCES);
                }
            }
        }
    }

    /// An incoming data channel is accepted (UA): connected, into its listener's queue.
    fn rc_accept_dlc(&mut self, id: u32) {
        let Some(r) = self.rc_info(id) else { return };
        self.rf_rsp(r.session, r.dlci, rf::UA);
        if let Some(x) = self.rc_mut(id) {
            x.state = RcState::Connected;
        }
        self.dirty.insert(id);
        let parent = self.socks.iter().find(|(_, s)| matches!(&s.kind, Kind::Rc(p) if p.accept.contains(&id))).map(|(pid, _)| *pid);
        if let Some(p) = parent {
            self.dirty.insert(p);
        }
        self.rc_msc(id);
    }

    /// Our modem status for socket `id`'s channel.
    fn rc_msc(&mut self, id: u32) {
        let Some(r) = self.rc_info(id) else { return };
        if r.msc_out {
            return;
        }
        if let Some(x) = self.rc_mut(id) {
            x.msc_out = true;
        }
        self.rf_mcc(r.session, true, rf::MCC_MSC, &rf::msc(r.dlci, rf::V24));
    }

    /// A frame on session `l2`.
    pub(super) fn rf_in(&mut self, l2: u32, p: &[u8]) {
        let Some(f) = rf::parse(p) else { return };
        let Some(si) = self.session_of(l2) else { return };
        let dlci = f.dlci;
        if dlci == 0 {
            match f.ctrl {
                rf::SABM if !self.rf_sessions[si].initiator => {
                    self.rf_sessions[si].up = true;
                    self.rf_rsp(l2, 0, rf::UA);
                }
                rf::UA if self.rf_sessions[si].initiator && !self.rf_sessions[si].up => {
                    self.rf_sessions[si].up = true;
                    let waiting: Vec<u32> = self.rc_on(l2).into_iter().filter(|id| self.rc_info(*id).is_some_and(|r| r.state == RcState::Session)).collect();
                    for id in waiting {
                        self.rc_start(id);
                    }
                }
                rf::DM => self.rf_chan_gone_close(l2, ECONNREFUSED),
                rf::DISC => {
                    self.rf_rsp(l2, 0, rf::UA);
                    self.rf_chan_gone_close(l2, ECONNRESET);
                }
                rf::UIH => {
                    let msgs: Vec<(u8, bool, Vec<u8>)> = rf::parse_mcc(f.info).into_iter().map(|(t, c, v)| (t, c, v.to_vec())).collect();
                    for (ty, cmd, val) in msgs {
                        self.rf_control(l2, ty, cmd, &val);
                    }
                }
                _ => {}
            }
            return;
        }
        if !self.rf_sessions[si].up {
            return;
        }
        match f.ctrl {
            rf::SABM => self.rf_sabm(l2, dlci),
            rf::UA => {
                if let Some(id) = self.rc_by_dlci(l2, dlci) {
                    let st = self.rc_info(id).map(|r| r.state);
                    if st == Some(RcState::Sabm) {
                        if let Some(r) = self.rc_mut(id) {
                            r.state = RcState::Connected;
                        }
                        self.dirty.insert(id);
                        self.rc_msc(id);
                    } else if st == Some(RcState::Closed) {
                        self.rc_drop_child(id);
                    }
                }
            }
            rf::DM | rf::DISC => {
                if f.ctrl == rf::DISC {
                    self.rf_rsp(l2, dlci, rf::UA);
                }
                if let Some(id) = self.rc_by_dlci(l2, dlci) {
                    let incoming_waiting = self.rc_info(id).is_some_and(|r| r.incoming && r.state != RcState::Connected);
                    if incoming_waiting {
                        self.rc_drop_child(id);
                    } else {
                        let err = if self.rc_info(id).is_some_and(|r| r.state == RcState::Connected) { 0 } else { ECONNREFUSED };
                        self.rc_fail(id, err);
                    }
                    self.rf_session_idle(l2, None);
                }
            }
            rf::UIH => {
                let Some(id) = self.rc_by_dlci(l2, dlci) else {
                    self.rf_rsp(l2, dlci, rf::DM);
                    return;
                };
                let (credits, data) = rf::split_credits(&f);
                let need = self.rc_need(id);
                let level = self.rc_level(l2).0;
                let Some(r) = self.rc_mut(id) else { return };
                if r.cfc {
                    r.tx_credits = r.tx_credits.saturating_add(credits as u16).min(255);
                }
                if data.is_empty() {
                    self.rc_flush(id);
                    self.dirty.insert(id);
                    return;
                }
                if r.state != RcState::Connected || level < need {
                    return; // (step 1's rule: nothing on a channel below its level)
                }
                if r.cfc {
                    if r.rx_credits == 0 {
                        return; // (the peer sent without a credit)
                    }
                    r.rx_credits -= 1;
                }
                let d = data.to_vec();
                self.push_rx(id, d);
                self.rc_credit_check(id);
                self.rc_flush(id);
            }
            _ => {}
        }
    }

    /// The session ends at the peer's word: its channel is closed too.
    fn rf_chan_gone_close(&mut self, l2: u32, err: i32) {
        self.l2_disconnect(l2);
        self.rf_chan_gone(l2, err);
        self.links_idle();
    }

    /// SABM on a data channel from the peer.
    fn rf_sabm(&mut self, l2: u32, dlci: u8) {
        let ch = dlci >> 1;
        // (a channel negotiated with PN has its socket already; without PN, one is made now)
        let id = match self.rc_by_dlci(l2, dlci) {
            Some(id) if self.rc_info(id).is_some_and(|r| r.incoming && r.state == RcState::Pn) => id,
            Some(_) => {
                self.rf_rsp(l2, dlci, rf::DM);
                return;
            }
            None => match self.rc_child(l2, dlci, None) {
                Some(id) => id,
                None => {
                    self.rf_rsp(l2, dlci, rf::DM);
                    return;
                }
            },
        };
        let _ = ch;
        let need = self.rc_need(id);
        let (level, settled, h) = self.rc_level(l2);
        if need > 1 && level < need {
            if settled {
                self.rf_rsp(l2, dlci, rf::DM);
                self.rc_drop_child(id);
                return;
            }
            let dl = self.now + L2_CONNECT_MS;
            if let Some(r) = self.rc_mut(id) {
                r.state = RcState::Secure;
                r.deadline = dl;
            }
            self.secure_link(h, need);
            return;
        }
        self.rc_accept_dlc(id);
    }

    /// A new incoming channel `dlci` on session `l2` for the listener of its server channel
    /// (with PN's parameters if they came first): the child socket.
    fn rc_child(&mut self, l2: u32, dlci: u8, pn: Option<rf::Pn>) -> Option<u32> {
        let lid = self.rc_listener(dlci >> 1)?;
        let parent = self.rc_info(lid)?;
        if parent.accept.len() >= parent.backlog.max(1) || self.socks.len() >= SOCKS_MAX || self.rc_on(l2).len() >= DLCS_MAX {
            return None;
        }
        let addr = self.rf_sessions.iter().find(|s| s.l2 == l2)?.addr;
        let mut r = Rc::new();
        r.state = RcState::Pn;
        r.channel = dlci >> 1;
        r.dst = addr;
        r.sec = parent.sec;
        r.dlci = dlci;
        r.session = l2;
        r.incoming = true;
        r.deadline = self.now + L2_CONNECT_MS;
        let mtu = self.rf_mtu(l2);
        match pn {
            Some(p) => {
                r.cfc = p.cl == rf::CL_CFC_REQ;
                r.mtu = p.mtu.clamp(23, mtu);
                r.tx_credits = if r.cfc { p.credits as u16 } else { 0 };
                r.rx_credits = if r.cfc { rf::CREDITS as u16 } else { 0 };
            }
            None => r.mtu = rf::DEFAULT_MTU.min(mtu),
        }
        let id = self.new_sock(Kind::Rc(r));
        if let Some(p) = self.rc_mut(lid) {
            p.accept.push_back(id);
        }
        Some(id)
    }

    /// A multiplexer control message.
    fn rf_control(&mut self, l2: u32, ty: u8, cmd: bool, val: &[u8]) {
        match (ty, cmd) {
            (rf::MCC_PN, true) => {
                let Some(pn) = rf::Pn::parse(val) else { return };
                let id = match self.rc_by_dlci(l2, pn.dlci) {
                    // (renegotiation before SABM: our own outgoing PN crossed, or a repeat)
                    Some(id) => id,
                    None => match self.rc_child(l2, pn.dlci, Some(pn)) {
                        Some(id) => id,
                        None => {
                            self.rf_rsp(l2, pn.dlci, rf::DM);
                            return;
                        }
                    },
                };
                let Some(r) = self.rc_info(id) else { return };
                let cfc = pn.cl == rf::CL_CFC_REQ;
                let rsp = rf::Pn { dlci: pn.dlci, cl: if cfc { rf::CL_CFC_RSP } else { 0 }, priority: pn.priority, mtu: r.mtu, credits: if cfc { rf::CREDITS } else { 0 } };
                self.rf_mcc(l2, false, rf::MCC_PN, &rsp.bytes());
            }
            (rf::MCC_PN, false) => {
                let Some(pn) = rf::Pn::parse(val) else { return };
                let Some(id) = self.rc_by_dlci(l2, pn.dlci) else { return };
                let Some(r) = self.rc_mut(id) else { return };
                if r.state != RcState::Pn || r.incoming {
                    return;
                }
                r.cfc = pn.cl == rf::CL_CFC_RSP;
                r.mtu = pn.mtu.clamp(23, r.mtu.max(23));
                r.tx_credits = if r.cfc { pn.credits as u16 } else { 0 };
                r.rx_credits = if r.cfc { rf::CREDITS as u16 } else { 0 };
                r.state = RcState::Sabm;
                let dlci = r.dlci;
                self.rf_cmd(l2, dlci, rf::SABM);
            }
            (rf::MCC_MSC, true) => {
                if val.len() < 2 {
                    return;
                }
                let dlci = val[0] >> 2;
                self.rf_mcc(l2, false, rf::MCC_MSC, val);
                if let Some(id) = self.rc_by_dlci(l2, dlci) {
                    if let Some(r) = self.rc_mut(id) {
                        r.msc_in = true;
                        // (FC: the peer cannot take data now)
                        r.peer_fc = val[1] & 0x02 != 0;
                    }
                    self.rc_msc(id);
                    self.rc_flush(id);
                }
            }
            (rf::MCC_MSC, false) | (rf::MCC_RPN, false) | (rf::MCC_RLS, false) | (rf::MCC_TEST, false) | (rf::MCC_NSC, false) | (rf::MCC_FCON, false) | (rf::MCC_FCOFF, false) => {}
            (rf::MCC_RPN, true) => {
                // (a query or a request: our port settings are what was asked, else 9600 8N1)
                let mut v = alloc::vec![val.first().copied().unwrap_or(1), 0x03, 0x03, 0x00, 0x00, 0x00, 0x7F, 0x3F];
                if val.len() >= 8 {
                    v.copy_from_slice(&val[..8]);
                }
                self.rf_mcc(l2, false, rf::MCC_RPN, &v);
            }
            (rf::MCC_RLS, true) | (rf::MCC_TEST, true) => self.rf_mcc(l2, false, ty, val),
            (rf::MCC_FCON, true) | (rf::MCC_FCOFF, true) => self.rf_mcc(l2, false, ty, &[]),
            (_, true) => {
                // NSC: not supported
                let t = ty << 2 | 2 | 1;
                self.rf_mcc(l2, false, rf::MCC_NSC, &[t]);
            }
            _ => {}
        }
    }

    /// Timers: channels that never came up.
    pub(super) fn rc_tick(&mut self) {
        let now = self.now;
        let late: Vec<(u32, bool)> = self.socks.iter().filter_map(|(id, s)| match &s.kind {
            Kind::Rc(r) if matches!(r.state, RcState::Session | RcState::Secure | RcState::Pn | RcState::Sabm) && r.deadline != 0 && now >= r.deadline => Some((*id, r.incoming)),
            _ => None,
        }).collect();
        for (id, incoming) in late {
            if incoming {
                if let Some(r) = self.rc_info(id) {
                    self.rf_rsp(r.session, r.dlci, rf::DM);
                }
                self.rc_drop_child(id);
            } else {
                let l2 = self.rc_info(id).map_or(0, |r| r.session);
                self.rc_fail(id, ETIMEDOUT);
                if l2 != 0 {
                    self.rf_session_idle(l2, None);
                }
            }
        }
    }

    /// Whether incoming L2CAP channels to PSM 3 are taken (some RFCOMM socket listens).
    pub(super) fn rf_listening(&self) -> bool {
        self.socks.values().any(|s| matches!(&s.kind, Kind::Rc(r) if r.state == RcState::Listen))
    }
}
// w25-t end
