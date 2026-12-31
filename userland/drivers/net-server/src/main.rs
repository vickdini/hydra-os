//! # Hydra network server (net-server)
//!
//! The network protocols in Ring 3: Ethernet, ARP, IPv4, ICMP, UDP, TCP (with loopback),
//! the DHCP client and a DNS resolver. They were the kernel's `src/net`; the kernel's Linux
//! socket layer is now a client of this server (`src/net/client.rs` in the kernel).
//!
//! ## How it runs
//!
//! The supervisor starts it after the network driver (`nic=1` when there is a card) and
//! restarts it when it dies. It serves [`ENDPOINT_NET_SERVER`] (requests `MSG_NETS_*`,
//! documented in the kernel's `ipc/protocol.rs`) and talks to `e1000-driver` directly
//! ([`nic`]). One loop does everything, single-threaded:
//!
//! - **requests**: socket operations answer at once, never waiting for the network (the
//!   client blocks, if it wants to); DHCP renewals and DNS lookups answer later (their
//!   request IDs are kept, see [`State`]);
//! - **notifications**: the kernel forwards the network driver's interrupt here; the loop
//!   then takes the received frames from the driver and runs them through the stack;
//! - **timers**: a timeout on the wait runs TCP retransmissions, DHCP and DNS retries and a
//!   link check;
//! - **publishing**: after each of these, every socket's readiness is compared with what
//!   the status area shows; changes are written there, their handles appended to the
//!   event ring and the client's doorbell rung (`SYS_SVC_SIGNAL`).
//!
//! Frames to send are batched ([`nic::flush`] before every reply and after every round).

#![no_std]
#![no_main]

extern crate alloc;

mod iface;
mod l2dst; // w26-d: broadcast/multicast MACs, unanswered ARP requests
mod ifseq; // wave17 GF: which interface requests count as a change
mod marks;
mod net;
mod nic;
mod packet; // wave15 GE: AF_PACKET taps
mod route; // wave16 GN: which card a packet leaves by
#[allow(dead_code)] // (constants the host tests use)
mod rtable; // w23-r: the routing table
mod rtrec; // w23-r: a route record
mod stack;
mod tcpseq; // w30-p: initial sequence numbers, SYN-SENT resets, the first ephemeral port
// wave13 GFX: one stack per network namespace, virtual links
mod netns;
#[allow(dead_code)] // (w28-v: out_link and source_for are the host tests' now)
mod vnet;
#[allow(dead_code)] // (constants of the Linux interface kept whole)
mod tun; // w28-v: tun and tap interfaces (/dev/net/tun)
#[allow(dead_code)]
mod policy; // w28-v: routing rules (ip rule)
#[allow(dead_code)]
mod egress; // w28-v: the kill switch, Tor mode
mod nft; // w26-k: nf_tables, conntrack, NAT
mod fwd; // w26-k: the hooks on the packet path, forwarding
#[allow(dead_code)]
mod mcast; // w27-m: multicast memberships, IGMP/MLD, the UDP delivery and bind rules
mod mcnet; // w27-m: their glue, multicast output and input
#[allow(dead_code)]
mod ip6; // w27-m: IPv6 on the link (link-local, neighbour discovery, MLD)

use alloc::vec::Vec;
use spin::Mutex;

use hydra_rt::protocol::*;
use hydra_rt::{println, sys, Message, Server, WINDOW_SIZE};

use crate::iface::{iface, GLOBAL_INTERFACE};
use crate::nic::{CARDS, ETH0, USB0, WLAN0};
use crate::net::dhcp::{DhcpClient, DhcpState};
use crate::net::dns::{Lookup, LookupTimer};

hydra_rt::entry!(main);

const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;
const ENETUNREACH: i64 = -101;
const ENOTCONN: i64 = -107;
const ETIMEDOUT: i64 = -110;

/// Ticks between timer rounds while something is timed (TCP retransmission, DHCP, DNS).
const TIMER_TICKS: u64 = 5;
/// Ticks between link checks and polls of an idle card (also the fallback when its
/// interrupt does not work).
const IDLE_TICKS: u64 = 50;
/// wave16 GN: ticks between status requests to `usb0`'s driver while it has an adapter
/// (its doorbell and each received batch tell changes at once; this is the safety net).
const USB_CHECK_TICKS: u64 = 500;
/// Ticks between DHCP attempts while the interface has no address.
const DHCP_RETRY_TICKS: u64 = 3000;
/// w23-r review 1: how long after the start replayed routes may wait for their card.
const PENDING_TICKS: u64 = 6_000; // (60 s: 100 ticks a second)
/// The tick until which they may (set at the start).
static PENDING_UNTIL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);
/// Review 2: a replayed route has waited for its card (the grace was moved to then).
static PENDING_SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The DHCP client of each card (frames reach it from the stack, [`dhcp_input`]).
static DHCP: [Mutex<DhcpClient>; CARDS] = [const { Mutex::new(DhcpClient::new()) }; CARDS];
/// The DHCP server of each card's lease.
static DHCP_SERVER: [Mutex<[u8; 4]>; CARDS] = [const { Mutex::new([0; 4]) }; CARDS];

// wave16 GN begin
/// The card the status area describes and DHCP and DNS requests use: the default route's,
/// else the first card there, else `eth0`.
fn primary() -> usize {
    iface::default_card().or_else(|| (0..CARDS).find(|&c| nic::is_present(c))).unwrap_or(ETH0)
}

/// Whether any card's DHCP client is busy.
fn dhcp_busy() -> bool {
    DHCP.iter().any(|d| d.lock().busy())
}
// wave16 GN end

/// A DNS lookup waiting for its answer.
struct PendingLookup {
    /// Request to answer.
    req: u64,
    /// UDP socket the query went out on.
    sock: u32,
    lookup: Lookup,
}

/// w28-f: after each wake from S3, ask the default gateway for its address (ARP), once a
/// second for [`WAKE_PROBE_FAST_TICKS`], then every [`WAKE_PROBE_SLOW_EVERY`] ticks up to
/// [`WAKE_PROBE_TICKS`], until the wired card has received a frame. An idle machine sends
/// little after a wake, so the e1000's receive-path watchdog (rxwatch.rs: frames out, none
/// in) would never see a receive path that died (the NUC, 2026-12-26): these requests are
/// the frames out, and the gateway's answer, when the path works, ends the probe at once.
/// The slow rate (15 a minute) stays above the watchdog's 12 a minute, so its later tries
/// (up to its give-up after about 73 min) happen on an idle machine too (review 2). Without
/// a lease (no address or gateway) nothing is sent: DHCP's own attempts (4 every 30 s) are
/// then the only frames out, too few for the watchdog's rule.
const WAKE_PROBE_TICKS: u64 = 90 * 60 * 100;
/// The fast part of the probe, one request a second.
const WAKE_PROBE_FAST_TICKS: u64 = 120 * 100;
/// The slow part's interval (4 s).
const WAKE_PROBE_SLOW_EVERY: u64 = 400;

fn wake_probe(st: &mut State, now: u64) {
    let (phase, sleeps) = sys::power_state();
    if sleeps != st.seen_sleeps && phase == POWER_PHASE_RUNNING {
        st.seen_sleeps = sleeps;
        st.probe_until = now + WAKE_PROBE_TICKS;
        st.next_probe = now;
        st.probe_rx = nic::RECV_FRAMES[ETH0].load(core::sync::atomic::Ordering::Acquire);
    }
    if now >= st.probe_until || now < st.next_probe {
        return;
    }
    st.next_probe = now + if now + WAKE_PROBE_TICKS < st.probe_until + WAKE_PROBE_FAST_TICKS { 100 } else { WAKE_PROBE_SLOW_EVERY };
    if nic::RECV_FRAMES[ETH0].load(core::sync::atomic::Ordering::Acquire) != st.probe_rx {
        st.probe_until = 0; // frames come in: the path works
        return;
    }
    if !nic::is_present(ETH0) || !nic::is_link_up(ETH0) {
        return;
    }
    let (mac, ip, gw) = {
        let i = GLOBAL_INTERFACE.lock();
        (i.mac(), i.ip(), i.gateway())
    };
    if ip == [0; 4] || gw == [0; 4] {
        return;
    }
    use crate::net::arp::ArpPacket;
    use crate::net::ethernet::{EtherType, EthernetFrame};
    let mut arp = [0u8; 28];
    let mut eth = [0u8; 64];
    if ArpPacket::new_request(mac, ip, gw).serialize(&mut arp).is_ok() {
        if let Ok(n) = EthernetFrame::serialize(EthernetFrame::BROADCAST_MAC, mac, EtherType::Arp, &arp, &mut eth) {
            let _ = nic::send_frame(ETH0, &eth[..n]);
            nic::flush(ETH0);
        }
    }
}

/// The loop's state.
struct State {
    /// The service window (data area, then the status area).
    window: *mut u8,
    /// Readiness words as published, by slot.
    published: Vec<u64>,
    /// Slots with a published word.
    published_slots: Vec<usize>,
    /// wave10 GN: the slots the current [`publish`] run saw live.
    live: marks::Marks,
    /// Events written so far.
    event_head: u64,
    /// Requests waiting for DHCP to finish (wave16 GN: with their card).
    dhcp_waiters: Vec<(u64, usize)>,
    /// Next automatic DHCP attempt while unconfigured, per card.
    next_dhcp: [u64; CARDS],
    /// DNS lookups in flight.
    lookups: Vec<PendingLookup>,
    /// Next DNS transaction ID.
    next_tx: u16,
    /// Next timer round.
    next_timer: u64,
    /// Next link check.
    next_link: u64,
    /// w28-f: the wake probe (see [`wake_probe`]): the sleep count seen, probing until this
    /// tick, the next probe, the wired card's received frames when it began.
    seen_sleeps: u64,
    probe_until: u64,
    next_probe: u64,
    probe_rx: u64,
    /// Carrier link seen at the last check (`eth0`).
    link: bool,
    /// Next poll of the card without an interrupt.
    next_poll: u64,
    /// wave16 GN: next look at the cards that come and go (DHCP retries, the default
    /// route), and next status request to each such card's driver while it has an adapter
    /// (without one it is asked only when its doorbell rings: `hp_check`); w21-w: per card
    /// (`usb0`, `wlan0`).
    next_cards: u64,
    next_link_hp: [u64; CARDS],
    hp_check: [bool; CARDS],
    /// wave16 GN: `IFACE_SEQ` at the last doorbell, the default route's card last logged.
    seq_rung: u64,
    default: Option<usize>,
    /// wave17 GF: carrier seen at the last look, per card other than `eth0` (`link`).
    carrier: [bool; CARDS],
}

/// Kinds of handle, for [`OWNERS`].
const H_TCP: u8 = 0;
const H_BIND: u8 = 1;
const H_LISTEN: u8 = 2;
const H_UDP: u8 = 3;
const H_ICMP: u8 = 4;
const H_PKT: u8 = 5; // wave15 GE
const H_TUN: u8 = 6; // w28-v

/// Wave 5: who made each handle a client holds (`(client tag, kind)`), so that
/// [`MSG_NETS_CLIENT_RESET`] can close a restarted client's leftovers. The kernel's
/// (tag 0) are recorded too; handles net-server uses itself (DNS) are not.
static OWNERS: Mutex<alloc::collections::BTreeMap<u32, (u8, u8)>> = Mutex::new(alloc::collections::BTreeMap::new());

fn own(h: u32, tag: u64, kind: u8) {
    OWNERS.lock().insert(h, (tag as u8, kind));
    netns::note(h); // wave13 GFX: made in the current namespace
}

fn disown(h: u32) {
    OWNERS.lock().remove(&h);
    netns::forget(h);
}

fn tag_of(h: u32) -> u64 {
    OWNERS.lock().get(&h).map_or(0, |o| o.0 as u64)
}

/// [`MSG_NETS_CLIENT_RESET`]: closes every handle of client `tag` except those in `keep`
/// (wave8 GX2: a restarted lx-net keeps the handles of the sockets it adopted); how many.
fn client_reset(tag: u64, keep: &[u32]) -> i64 {
    let handles: Vec<(u32, u8)> = OWNERS.lock().iter().filter(|(h, o)| o.0 as u64 == tag && !keep.contains(h)).map(|(h, o)| (*h, o.1)).collect();
    for &(h, kind) in &handles {
        netns::enter(netns::ns_of(h)); // wave13 GFX
        match kind {
            H_TCP => stack::tcp_close(h),
            H_BIND => stack::tcp_unbind(h),
            H_LISTEN => stack::tcp_unlisten(h),
            H_UDP => stack::udp_close(h),
            H_PKT => packet::close(h), // wave15 GE
            H_TUN => tun_close(h), // w28-v
            _ => stack::icmp_close(h),
        }
        disown(h);
    }
    netns::enter(0);
    handles.len() as i64
}

/// Interface changes (leases), for `NETS_ST_IFACE_SEQ`.
static IFACE_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// wave17 GF: an interface, address or route changed (`IFACE_SEQ`: the next publish rings
/// lx-net, which sends the rtnetlink notices).
fn iface_changed() {
    IFACE_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

impl State {
    /// The window as bytes.
    fn window(&self) -> &'static mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.window, WINDOW_SIZE) }
    }

    /// `len` bytes of the data area at `off`, if they fit.
    fn data(&self, off: u64, len: u64) -> Option<&'static mut [u8]> {
        let (off, len) = (off as usize, len as usize);
        (off.checked_add(len)? <= NETS_DATA_LEN).then(|| &mut self.window()[off..off + len])
    }

    /// Writes status word `i`.
    fn status(&self, i: usize, v: u64) {
        unsafe { core::ptr::write_volatile((self.window.add(NETS_STATUS_OFF) as *mut u64).add(i), v) };
    }

    /// Writes the readiness word of `slot`.
    fn sock_word(&self, slot: usize, v: u64) {
        unsafe { core::ptr::write_volatile((self.window.add(NETS_SOCKS_OFF) as *mut u64).add(slot), v) };
    }

    /// Appends `id` to the event ring (the head is published by [`publish`]).
    fn event(&mut self, id: u32) {
        let at = (self.event_head as usize) % NETS_EVENTS;
        unsafe { core::ptr::write_volatile((self.window.add(NETS_EVENTS_OFF) as *mut u32).add(at), id) };
        self.event_head += 1;
    }
}

/// An address as the protocol carries it.
fn addr(ip: [u8; 4]) -> u64 {
    u32::from_le_bytes(ip) as u64
}

/// The address in a protocol word.
fn ip_of(w: u64) -> [u8; 4] {
    (w as u32).to_le_bytes()
}

/// A reply.
fn reply(args: [u64; 4]) -> Message {
    Message::new(MSG_NETS_REPLY as u64, args)
}

/// A reply with only a result (a value, or a negative errno).
fn result(r: i64) -> Message {
    reply([r as u64, 0, 0, 0])
}

/// Sends a DHCP message on card `c`: UDP 68 -> 67, from 0.0.0.0 to the broadcast address.
fn dhcp_send(c: usize, payload: &[u8]) {
    use crate::net::ethernet::{EtherType, EthernetFrame};
    use crate::net::ipv4::{IpProtocol, Ipv4Packet};
    use crate::net::udp::UdpPacket;
    if payload.is_empty() {
        return;
    }
    let mac = nic::mac_address(c);
    let mut udp = [0u8; 600];
    let mut ip = [0u8; 650];
    let mut eth = [0u8; 700];
    let Ok(u) = UdpPacket::serialize(net::dhcp::DHCP_CLIENT_PORT, net::dhcp::DHCP_SERVER_PORT, payload, &mut udp) else { return };
    let Ok(i) = Ipv4Packet::serialize([0; 4], [255; 4], IpProtocol::Udp, &udp[..u], &mut ip) else { return };
    let Ok(e) = EthernetFrame::serialize(EthernetFrame::BROADCAST_MAC, mac, EtherType::Ipv4, &ip[..i], &mut eth) else { return };
    let _ = nic::send_frame(c, &eth[..e]);
}

/// A DHCP message arrived on card `c` (UDP port 68): its client takes it; a lease
/// configures the interface.
pub fn dhcp_input(c: usize, payload: &[u8]) {
    let mut dhcp = DHCP[c].lock();
    let was = dhcp.state;
    let out = dhcp.input(payload, sys::uptime_ticks());
    let now = dhcp.state;
    drop(dhcp);
    if let Some(req) = out {
        dhcp_send(c, &req);
    }
    if let (false, DhcpState::Bound(lease)) = (matches!(was, DhcpState::Bound(_)), now) {
        let mut iface = iface::iface(c).lock();
        // review 1: only a lease that changed something brings deleted DHCP routes back (a
        // renewal of the same one does not undo `ip route del default`)
        let changed = iface.ip() != lease.ip || iface.subnet_mask() != lease.subnet_mask || iface.gateway() != lease.router;
        iface.set_ip(lease.ip);
        iface.set_subnet_mask(lease.subnet_mask);
        iface.set_gateway(lease.router);
        iface.set_dns_server(lease.dns_server);
        drop(iface);
        *DHCP_SERVER[c].lock() = lease.server_ip;
        if changed {
            iface::TABLE.lock().lease_changed(c); // w23-r: deleted DHCP routes come back
        }
        iface_changed();
        if c != ETH0 {
            println!("[net-server] {}: DHCP lease", nic::NAMES[c]); // wave16 GN
        }
        println!(
            "[net-server] DHCP lease {}.{}.{}.{} (gateway {}.{}.{}.{}, DNS {}.{}.{}.{})",
            lease.ip[0], lease.ip[1], lease.ip[2], lease.ip[3],
            lease.router[0], lease.router[1], lease.router[2], lease.router[3],
            lease.dns_server[0], lease.dns_server[1], lease.dns_server[2], lease.dns_server[3]
        );
    }
}

/// Starts a DHCP exchange on card `c`.
fn dhcp_start(c: usize) {
    let mac = nic::mac_address(c);
    let xid = (sys::uptime_ticks() as u32).wrapping_mul(2_654_435_761) ^ u32::from_le_bytes([mac[2], mac[3], mac[4], mac[5]]);
    let msg = DHCP[c].lock().start(mac, xid, sys::uptime_ticks());
    dhcp_send(c, &msg);
    nic::flush(c);
}

/// Handles request `id`; `None` when the answer comes later (DHCP, DNS).
fn handle(st: &mut State, id: u64, m: &Message) -> Option<Message> {
    let a = m.args;
    let h = a[0] as u32;
    // wave13 GFX begin: the request's network namespace
    let label = m.label as u32;
    let creates = matches!(label, MSG_NETS_TCP_CONNECT | MSG_NETS_TCP_BIND | MSG_NETS_UDP_OPEN | MSG_NETS_ICMP_OPEN);
    // wave15 GE: the packet taps are namespace 0's (the card's); no stack is entered for them
    // w28-v: tun handles, the routing rules, the egress policy (no stack entered: a write
    // enters the link's namespace itself)
    if (MSG_NETS_TUN_OPEN..=MSG_NETS_EGRESS).contains(&label) {
        netns::enter(0);
        let r = tun_request(st, label, a);
        ifseq::served(label, &IFACE_SEQ);
        return Some(r);
    }
    if (MSG_NETS_PKT_OPEN..=MSG_NETS_PKT_STATS).contains(&label) {
        netns::enter(0);
        return Some(packet_request(st, label, a));
    }
    // w26-k: netfilter (no stack entered: the rule sets are apart from the stacks)
    if (MSG_NETS_NFT..=MSG_NETS_FWD).contains(&label) {
        return Some(nft_request(st, label, a));
    }
    // w23-r: the routing table's reads (namespace `a[0]`)
    if matches!(label, MSG_NETS_ROUTES2 | MSG_NETS_ROUTE_GET) {
        netns::enter(0);
        return Some(route_request(st, label, a));
    }
    if creates && !netns::admit((a[3] >> 32) as u32) {
        return Some(result(-105)); // ENOBUFS (review: NETS_MAX_STACKS)
    }
    netns::enter(match label {
        MSG_NETS_TCP_CONNECT | MSG_NETS_TCP_BIND | MSG_NETS_UDP_OPEN | MSG_NETS_ICMP_OPEN => (a[3] >> 32) as u32,
        MSG_NETS_LIST => a[3] as u32,
        MSG_NETS_DHCP | MSG_NETS_RESOLVE | MSG_NETS_CLIENT_RESET => 0,
        MSG_NETS_IFLIST..=MSG_NETS_NS_GONE => 0,
        _ => netns::ns_of(h),
    });
    if (MSG_NETS_IFLIST..=MSG_NETS_NS_GONE).contains(&label) {
        return Some(vnet_request(st, label, a));
    }
    // wave13 GFX end
    let r = match m.label as u32 {
        // (w23-r: a bound address in args[1] >> 16, a bound device in args[2] >> 32)
        MSG_NETS_TCP_CONNECT => match stack::tcp_connect_hint(ip_of(a[0]), a[1] as u16, (a[2] as u16 != 0).then_some(a[2] as u16), stack::Hint { src: ip_of(a[1] >> 16), oif: (a[2] >> 32) as u32, mark: (a[1] >> 48) as u32 | ((a[2] >> 16) as u32 & 0xFFFF) << 16 }) {
            Ok(c) => {
                own(c, a[3], H_TCP);
                result(c as i64)
            }
            Err(e) => result(e),
        },
        MSG_NETS_TCP_SEND => match st.data(a[1], a[2]) {
            Some(d) => result(stack::tcp_send(h, d).map_or_else(|e| e, |n| n as i64)),
            None => result(EINVAL),
        },
        MSG_NETS_TCP_RECV => match st.data(a[1], a[2]) {
            Some(d) => match stack::tcp_recv(h, d, a[3] != 0) {
                Ok((n, eof)) => reply([n as u64, eof as u64, 0, 0]),
                Err(e) => result(e),
            },
            None => result(EINVAL),
        },
        MSG_NETS_TCP_SHUTDOWN => {
            stack::tcp_shutdown_write(h);
            result(0)
        }
        MSG_NETS_TCP_CLOSE => {
            stack::tcp_close(h);
            disown(h);
            result(0)
        }
        MSG_NETS_TCP_TAKE_ERROR => result(stack::tcp_take_error(h).map_or(0, |e| -e)),
        MSG_NETS_TCP_INFO => match stack::tcp_endpoints(h) {
            Some((lport, rip, rport)) => {
                let lip = stack::tcp_local_ip(h).unwrap_or([0; 4]);
                reply([0, addr(lip) << 16 | lport as u64, addr(rip) << 16 | rport as u64, stack::state_number(stack::tcp_state(h))])
            }
            None => result(ENOTCONN),
        },
        MSG_NETS_TCP_BIND => {
            let f = a[2];
            match stack::tcp_bind(ip_of(a[0]), a[1] as u16, f & 1 != 0, f & 2 != 0, f & 4 != 0, f & 8 != 0) {
                Ok((b, port)) => {
                    own(b, a[3], H_BIND);
                    reply([b as u64, port as u64, 0, 0])
                }
                Err(e) => result(e),
            }
        }
        MSG_NETS_TCP_UNBIND => {
            stack::tcp_unbind(h);
            disown(h);
            result(0)
        }
        MSG_NETS_TCP_LISTEN => result(stack::tcp_listen(h, a[1] as usize).map_or_else(
            |e| e,
            |l| {
                own(l, tag_of(h), H_LISTEN);
                l as i64
            },
        )),
        MSG_NETS_TCP_BACKLOG => {
            stack::tcp_set_backlog(h, a[1] as usize);
            result(0)
        }
        MSG_NETS_TCP_ACCEPT => match stack::tcp_accept(h) {
            Some(c) => {
                own(c, tag_of(h), H_TCP);
                result(c as i64)
            }
            None if stack::listener_exists(h) => result(EAGAIN),
            None => result(EBADF),
        },
        MSG_NETS_TCP_UNLISTEN => {
            stack::tcp_unlisten(h);
            disown(h);
            result(0)
        }
        MSG_NETS_UDP_OPEN => result(stack::udp_open(a[0] as u16).map_or_else(
            |e| e,
            |u| {
                own(u, a[3], H_UDP);
                u as i64
            },
        )),
        MSG_NETS_UDP_REBIND => result(stack::udp_rebind(h, a[1] as u16).map_or_else(|e| e, |()| 0)),
        MSG_NETS_UDP_PORT => result(stack::udp_port(h) as i64),
        MSG_NETS_UDP_SEND => match st.data(a[2], a[3]) {
            Some(d) if stack::udp_exists(h) => result(stack::udp_send(h, ip_of(a[1] >> 16), a[1] as u16, d).map_or_else(|e| e, |n| n as i64)),
            Some(_) => result(EBADF),
            None => result(EINVAL),
        },
        MSG_NETS_UDP_RECV => match stack::udp_recv(h, a[2] != 0) {
            Some(stack::Rx { src: ip, sport: port, data, stamp, .. }) => {
                // At most `capacity` bytes (wave 5: a client's part of the data area)
                let n = if a[3] != 0 { data.len().min(a[3] as usize) } else { data.len() };
                match st.data(a[1], n as u64) {
                    Some(d) => {
                        d.copy_from_slice(&data[..n]);
                        reply([data.len() as u64, addr(ip) << 16 | port as u64, stamp, n as u64])
                    }
                    None => result(EINVAL),
                }
            }
            None if stack::udp_exists(h) => result(EAGAIN),
            None => result(EBADF),
        },
        // w27-m begin
        MSG_NETS_UDP_BIND => {
            let f = a[2];
            result(stack::udp_bind(h, ip_of(a[1] >> 16), a[1] as u16, f & NETS_UBIND_REUSEADDR != 0, f & NETS_UBIND_REUSEPORT != 0, f & NETS_UBIND_V4 != 0, f & NETS_UBIND_V6 != 0, a[3] as u32, (a[3] >> 32) as u32).map_or_else(|e| e, |p| p as i64))
        }
        MSG_NETS_UDP_MCAST => {
            let g = match a[1] {
                NETS_MC_JOIN4 | NETS_MC_LEAVE4 => Some(mcast::Group::V4(ip_of(a[2]))),
                NETS_MC_JOIN6 | NETS_MC_LEAVE6 => st.data(a[2], 16).map(|d| mcast::Group::V6(d.try_into().unwrap())),
                _ => None,
            };
            match g {
                Some(g) => result(stack::udp_mcast(h, g, a[3] as u32, ip_of(a[3] >> 32), matches!(a[1], NETS_MC_JOIN4 | NETS_MC_JOIN6)).map_or_else(|e| e, |i| i as i64)),
                None => result(EINVAL),
            }
        }
        MSG_NETS_UDP_SETOPT => result(stack::udp_setopt(h, a[1], a[2], a[3]).map_or_else(|e| e, |()| 0)),
        MSG_NETS_UDP_RECV2 => match stack::udp_recv(h, a[2] != 0) {
            Some(rx) => {
                let wire = rx.src6.is_some();
                let room = if wire { (a[3] as usize).saturating_sub(32) } else { a[3] as usize };
                let n = rx.data.len().min(room);
                match st.data(a[1], (n + if wire { 32 } else { 0 }) as u64) {
                    Some(d) => {
                        d[..n].copy_from_slice(&rx.data[..n]);
                        if wire {
                            d[n..n + 16].copy_from_slice(&rx.src6.unwrap_or([0; 16]));
                            d[n + 16..n + 32].copy_from_slice(&rx.dst6.unwrap_or([0; 16]));
                        }
                        let w3 = n as u64 | if wire { NETS_RX_V6WIRE } else { 0 } | (rx.ttl as u64) << 24 | (rx.iif as u64) << 32;
                        reply([addr(rx.dst) | (rx.data.len() as u64) << 32, addr(rx.src) << 16 | rx.sport as u64, rx.stamp, w3])
                    }
                    None => result(EINVAL),
                }
            }
            None if stack::udp_exists(h) => result(EAGAIN),
            None => result(EBADF),
        },
        MSG_NETS_UDP_SEND2 => match st.data(a[2], a[3]) {
            Some(d) if d.len() >= NETS_SEND2_HDR && stack::udp_exists(h) => {
                let hd = &d[..NETS_SEND2_HDR];
                let wire = hd[25] & NETS_SEND2_V6WIRE != 0;
                let x = stack::SendExt {
                    dst6: wire.then(|| hd[..16].try_into().unwrap()),
                    src: hd[16..20].try_into().unwrap(),
                    oif: u32::from_le_bytes(hd[20..24].try_into().unwrap()),
                    ttl: (hd[25] & NETS_SEND2_TTL != 0).then_some(hd[24]),
                };
                let ip: [u8; 4] = if wire { stack::V6_WIRE } else { hd[12..16].try_into().unwrap() };
                result(stack::udp_send_ext(h, ip, a[1] as u16, &d[NETS_SEND2_HDR..], x).map_or_else(|e| e, |n| n as i64))
            }
            Some(_) if !stack::udp_exists(h) => result(EBADF),
            _ => result(EINVAL),
        },
        // w27-m end
        MSG_NETS_UDP_CLOSE => {
            stack::udp_close(h);
            disown(h);
            result(0)
        }
        MSG_NETS_ICMP_OPEN => {
            let i = stack::icmp_open(a[0] != 0, a[1] != 0);
            own(i, a[3], H_ICMP);
            result(i as i64)
        }
        MSG_NETS_ICMP_IDENT => result(stack::icmp_ident(h) as i64),
        MSG_NETS_ICMP_SET_IDENT => result(stack::icmp_set_ident(h, a[1] as u16).map_or_else(|e| e, |()| 0)),
        MSG_NETS_ICMP_SEND => match st.data(a[2], a[3]) {
            Some(d) => result(stack::icmp_send(h, ip_of(a[1]), d).map_or_else(|e| e, |n| n as i64)),
            None => result(EINVAL),
        },
        MSG_NETS_ICMP_RECV => match stack::icmp_recv(h, a[2] != 0) {
            Some((ip, data, stamp)) => {
                let n = if a[3] != 0 { data.len().min(a[3] as usize) } else { data.len() };
                match st.data(a[1], n as u64) {
                    Some(d) => {
                        d.copy_from_slice(&data[..n]);
                        reply([data.len() as u64, addr(ip), stamp, n as u64])
                    }
                    None => result(EINVAL),
                }
            }
            None if stack::icmp_exists(h) => result(EAGAIN),
            None => result(EBADF),
        },
        // w23-r
        MSG_NETS_SOCK_ROUTE => result(stack::set_hint(h, stack::Hint { src: ip_of(a[1]), oif: a[2] as u32, mark: a[3] as u32 }).map_or_else(|e| e, |()| 0)),
        MSG_NETS_ICMP_CLOSE => {
            stack::icmp_close(h);
            disown(h);
            result(0)
        }
        // wave8 GX2 begin: `[tag, keep list offset, keep count]` (u32 handles in the data area)
        MSG_NETS_CLIENT_RESET if a[2] == 0 => result(client_reset(a[0], &[])),
        MSG_NETS_CLIENT_RESET => match st.data(a[1], a[2].saturating_mul(4)) {
            Some(d) => {
                let keep: Vec<u32> = d.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
                result(client_reset(a[0], &keep))
            }
            None => result(EINVAL),
        },
        // wave8 GX2 end
        MSG_NETS_LIST => result(list(st, a[0], a[1], a[2])),
        MSG_NETS_DHCP => {
            // wave16 GN: the card asked for (`a[0]`: its interface index), else the first card
            // without an address, else the default route's
            let c = match nic::card_of_index(a[0] as u32) {
                Some(c) => c,
                None if a[0] != 0 => return Some(result(ENODEV)),
                None => crate::route::dhcp_card(&iface::views(), primary()),
            };
            if !nic::is_present(c) {
                return Some(result(ENODEV));
            }
            if !DHCP[c].lock().busy() {
                dhcp_start(c);
            }
            st.dhcp_waiters.push((id, c));
            return None;
        }
        MSG_NETS_RESOLVE => {
            let Some(name) = st.data(a[0], a[1]).and_then(|d| core::str::from_utf8(d).ok()) else { return Some(result(EINVAL)) };
            if !stack::is_up() {
                return Some(result(ENETUNREACH));
            }
            // wave16 GN: the default route's card's server (else eth0's). Each value is read
            // in a statement of its own: a lock guard in a `match` head lives through the
            // arms, and with one card `iface(primary())` is `GLOBAL_INTERFACE` itself
            let first = iface(primary()).lock().dns_server();
            let wired = GLOBAL_INTERFACE.lock().dns_server();
            let dns = crate::route::dns_choice(first, wired);
            st.next_tx = st.next_tx.wrapping_add(0x3D11);
            let lookup = match Lookup::new(name, st.next_tx, dns, sys::uptime_ticks()) {
                Ok(l) => l,
                Err(_) => return Some(result(EINVAL)),
            };
            let sock = match stack::udp_open(0) {
                Ok(s) => s,
                Err(e) => return Some(result(e)),
            };
            if let Err(e) = stack::udp_send(sock, lookup.server, net::dns::DNS_PORT, &lookup.query) {
                stack::udp_close(sock);
                return Some(result(e));
            }
            st.lookups.push(PendingLookup { req: id, sock, lookup });
            return None;
        }
        _ => result(ENOSYS),
    };
    Some(r)
}

// wave15 GE begin
/// `MSG_NETS_PKT_*`: the packet taps of lx-net's `AF_PACKET` sockets.
fn packet_request(st: &mut State, label: u32, a: [u64; 4]) -> Message {
    let h = a[0] as u32;
    match label {
        MSG_NETS_PKT_OPEN => {
            if (a[3] >> 32) as u32 != 0 {
                return result(-97); // EAFNOSUPPORT: only the first namespace has the card
            }
            let t = stack::alloc_handle();
            packet::open(t, a[0] as u16);
            own(t, a[3], H_PKT);
            result(t as i64)
        }
        MSG_NETS_PKT_PROTO => result(if packet::set_proto(h, a[1] as u16) { 0 } else { EBADF }),
        MSG_NETS_PKT_SEND => match st.data(a[1], a[2]) {
            Some(d) => {
                let d = d.to_vec();
                result(packet::send(h, a[3] as u32, &d)) // wave16 GN: a[3]: interface index (0: default)
            }
            None => result(EINVAL),
        },
        MSG_NETS_PKT_RECV => match packet::recv(h, a[3] & 1 != 0) {
            Ok(Some((frame, kind, stamp, ifindex))) => {
                let n = frame.len().min(a[2] as usize);
                match st.data(a[1], n as u64) {
                    Some(d) => {
                        d.copy_from_slice(&frame[..n]);
                        // wave16 GN: args[1] = packet type | interface index << 8
                        reply([frame.len() as u64, kind as u64 | (ifindex as u64) << 8, stamp, n as u64])
                    }
                    None => result(EINVAL),
                }
            }
            Ok(None) => result(EAGAIN),
            Err(e) => result(e),
        },
        MSG_NETS_PKT_STATS => match packet::stats(h) {
            Some((q, d)) => reply([0, q as u64, d as u64, 0]),
            None => result(EBADF),
        },
        MSG_NETS_PKT_CLOSE => {
            packet::close(h);
            disown(h);
            result(0)
        }
        _ => result(ENOSYS),
    }
}
// wave15 GE end

// w28-v begin: tun handles, routing rules, the egress policy
/// Closes tun handle `h` (its interface goes unless persistent).
fn tun_close(h: u32) {
    let mut net = netns::NET.lock();
    netns::TUNS.lock().close(&mut net, h);
    drop(net);
    iface_changed();
}

/// `MSG_NETS_TUN_*`, `MSG_NETS_RULE`, `MSG_NETS_EGRESS`.
fn tun_request(st: &mut State, label: u32, a: [u64; 4]) -> Message {
    let h = a[0] as u32;
    match label {
        MSG_NETS_TUN_OPEN => {
            let ns = a[0] as u32;
            let who = tun::Who { admin: (a[0] >> 32) & 1 != 0, uid: (a[1] >> 32) as u32, gid: (a[2] >> 32) as u32 };
            let flags = a[1] as u32;
            let off = a[2] & 0xFFFF_FFFF;
            let Some(name) = name_at(st, off) else { return result(EINVAL) };
            if !netns::admit(ns) {
                return result(-105);
            }
            let t = stack::alloc_handle();
            let r = {
                let mut net = netns::NET.lock();
                netns::TUNS.lock().open(&mut net, ns, t, flags, &name, who)
            };
            match r {
                Ok((index, name)) => {
                    if let Some(d) = st.data(off, 16) {
                        d.fill(0);
                        let n = name.len().min(15);
                        d[..n].copy_from_slice(&name.as_bytes()[..n]);
                    }
                    own(t, a[3], H_TUN);
                    iface_changed();
                    let kept = flags & (tun::IFF_TUN | tun::IFF_TAP | tun::IFF_NO_PI | tun::IFF_VNET_HDR);
                    reply([t as u64, index as u64, kept as u64, 0])
                }
                Err(e) => result(e),
            }
        }
        MSG_NETS_TUN_SEND => match st.data(a[1], a[2]) {
            Some(d) => {
                let d = d.to_vec();
                result(netns::tun_write(h, &d).map_or_else(|e| e, |n| n as i64))
            }
            None => result(EINVAL),
        },
        MSG_NETS_TUN_RECV => match st.data(a[1], a[2]) {
            Some(out) => {
                let net = netns::NET.lock();
                let r = netns::TUNS.lock().recv(&net, h, out);
                match r {
                    Ok((n, b)) => reply([n as u64, b as u64, 0, 0]),
                    Err(e) => result(e),
                }
            }
            None => result(EINVAL),
        },
        MSG_NETS_TUN_SET => {
            let r = {
                let mut net = netns::NET.lock();
                netns::TUNS.lock().set(&mut net, h, a[1], a[2])
            };
            if r.is_ok() && a[1] == NETS_TUN_CARRIER {
                iface_changed();
            }
            result(r.map_or_else(|e| e, |()| 0))
        }
        MSG_NETS_TUN_CLOSE => {
            tun_close(h);
            disown(h);
            result(0)
        }
        MSG_NETS_TUN_INFO => {
            let net = netns::NET.lock();
            let t = netns::TUNS.lock();
            let i = match t.dev_of(&net, h) {
                Ok(i) => i,
                Err(e) => return result(e),
            };
            let d = &t.devs[&i];
            if let (Some(out), Some(l)) = (st.data(a[1], 16), net.links.get(&i)) {
                out.fill(0);
                let n = l.name.len().min(15);
                out[..n].copy_from_slice(&l.name.as_bytes()[..n]);
            }
            let flags = d.flags | if d.persist { tun::IFF_PERSIST } else { 0 };
            reply([i as u64, flags as u64, d.owner as u64 | (d.group as u64) << 32, d.vnet_sz as u64 | (d.offloads as u64) << 32])
        }
        MSG_NETS_RULE => {
            let ns = a[0] as u32;
            match a[1] {
                0 => {
                    let rules = netns::RULES.lock().get(&ns).cloned().unwrap_or_default();
                    let n = rules.list.len().min(a[3] as usize / NETS_RULE_RECORD);
                    match st.data(a[2], (n * NETS_RULE_RECORD) as u64) {
                        Some(d) => {
                            for (i, r) in rules.list.iter().take(n).enumerate() {
                                d[i * NETS_RULE_RECORD..(i + 1) * NETS_RULE_RECORD].copy_from_slice(&r.bytes());
                            }
                            result(rules.list.len() as i64)
                        }
                        None => result(EINVAL),
                    }
                }
                op @ (1 | 2) => {
                    let Some(r) = st.data(a[2], NETS_RULE_RECORD as u64).and_then(|d| policy::Rule::parse(d)) else { return result(EINVAL) };
                    let mut all = netns::RULES.lock();
                    let list = all.entry(ns).or_default();
                    let res = if op == 1 { list.add(r) } else { list.del(&r).map(|_| ()) };
                    if list.is_default() {
                        all.remove(&ns);
                    }
                    drop(all);
                    if res.is_ok() {
                        iface_changed();
                    }
                    result(res.map_or_else(|e| e, |()| 0))
                }
                _ => result(EINVAL),
            }
        }
        MSG_NETS_EGRESS => {
            if a[1] == 1 {
                let Some(d) = st.data(a[2], egress::RECORD as u64) else { return result(EINVAL) };
                match egress::Egress::parse(d) {
                    Ok(mut e) => {
                        let mut cur = netns::EGRESS.lock();
                        e.generation = cur.as_ref().map_or(0, |c| c.generation).wrapping_add(1);
                        println!("[net-server] egress: mode {} kill switch {} ({} marks, {} allowed)", e.mode, e.on(), e.marks.len(), e.allow.len());
                        *cur = Some(e);
                        drop(cur);
                        iface_changed();
                        result(egress::RECORD as i64)
                    }
                    Err(e) => result(e),
                }
            } else {
                let b = netns::EGRESS.lock().clone().unwrap_or_default().bytes();
                match st.data(a[2], egress::RECORD as u64) {
                    Some(d) => {
                        d.copy_from_slice(&b);
                        result(egress::RECORD as i64)
                    }
                    None => result(EINVAL),
                }
            }
        }
        _ => result(ENOSYS),
    }
}
// w28-v end

// wave13 GFX begin: VNET requests (links, addresses, routes of the namespaces)
/// Linux `IFF_*` bits of an interface record.
const IFF_UP: u32 = 0x1;
const IFF_BROADCAST: u32 = 0x2;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_RUNNING: u32 = 0x40;
const IFF_MULTICAST: u32 = 0x1000;
const IFF_POINTOPOINT: u32 = 0x10; // w28-v
const IFF_NOARP: u32 = 0x80; // w28-v

/// One [`NETS_IF_RECORD`].
#[allow(clippy::too_many_arguments)]
fn if_record(index: u32, flags: u32, mtu: u32, peer: u32, name: &str, mac: [u8; 6], kind: u32, addrs: &[([u8; 4], u8)], rx: (u64, u64), tx: (u64, u64), peer_ns: u32) -> [u8; NETS_IF_RECORD] {
    let mut b = [0u8; NETS_IF_RECORD];
    b[0..4].copy_from_slice(&index.to_le_bytes());
    b[4..8].copy_from_slice(&flags.to_le_bytes());
    b[8..12].copy_from_slice(&mtu.to_le_bytes());
    b[12..16].copy_from_slice(&peer.to_le_bytes());
    let n = name.len().min(15);
    b[16..16 + n].copy_from_slice(&name.as_bytes()[..n]);
    b[32..38].copy_from_slice(&mac);
    b[40..44].copy_from_slice(&(addrs.len().min(4) as u32).to_le_bytes());
    b[44..48].copy_from_slice(&kind.to_le_bytes());
    for (i, (ip, p)) in addrs.iter().take(4).enumerate() {
        b[48 + i * 8..52 + i * 8].copy_from_slice(&(addr(*ip) as u32).to_le_bytes());
        b[52 + i * 8..56 + i * 8].copy_from_slice(&(*p as u32).to_le_bytes());
    }
    b[80..88].copy_from_slice(&rx.0.to_le_bytes());
    b[88..96].copy_from_slice(&rx.1.to_le_bytes());
    b[96..104].copy_from_slice(&tx.0.to_le_bytes());
    b[104..112].copy_from_slice(&tx.1.to_le_bytes());
    b[112..116].copy_from_slice(&peer_ns.to_le_bytes());
    b
}

/// The prefix length of a netmask.
fn prefix_of(mask: [u8; 4]) -> u8 {
    u32::from_be_bytes(mask).count_ones() as u8
}

/// A 16-byte name in the data area.
fn name_at(st: &State, off: u64) -> Option<alloc::string::String> {
    let d = st.data(off, 16)?;
    let end = d.iter().position(|&c| c == 0).unwrap_or(16);
    Some(alloc::string::String::from_utf8_lossy(&d[..end]).into_owned())
}

// w26-k begin
/// `MSG_NETS_NFT`, `MSG_NETS_NFT_MORE`, `MSG_NETS_FWD`.
fn nft_request(st: &mut State, label: u32, a: [u64; 4]) -> Message {
    match label {
        MSG_NETS_NFT => {
            let ns = a[0] as u32;
            let who = nft::rules::Caller { admin: (a[0] >> 32) & 1 != 0, pid: a[3] as u32, port: (a[3] >> 32) as u32 };
            let (len, cap) = (a[2] & 0xFFFF_FFFF, a[2] >> 32);
            let Some(data) = st.data(a[1], len).map(|d| d.to_vec()) else { return result(EINVAL) };
            let (reply, changed) = nft::request(ns, &data, &who);
            let Some(out) = st.data(a[1], cap) else { return result(EINVAL) };
            let n = reply.len().min(out.len());
            out[..n].copy_from_slice(&reply[..n]);
            let total = reply.len();
            let ticket = if n < total { nft::keep(reply) } else { 0 };
            reply_words([total as u64, changed as u64, n as u64, ticket])
        }
        MSG_NETS_NFT_MORE => match st.data(a[1], a[3]) {
            Some(out) => match nft::part(a[0], a[2] as usize, out) {
                Some(n) => reply_words([n as u64, 0, 0, 0]),
                None => result(-2),
            },
            None => result(EINVAL),
        },
        MSG_NETS_FWD => {
            let ns = a[0] as u32;
            let old = if a[1] == 1 { nft::set_forward(ns, a[2] != 0) } else { nft::forwards(ns) };
            reply_words([0, old as u64, 0, 0])
        }
        _ => result(ENOSYS),
    }
}

/// A reply of four words (the first not an error).
fn reply_words(w: [u64; 4]) -> Message {
    reply(w)
}
// w26-k end

/// `MSG_NETS_IFLIST` .. `MSG_NETS_NS_GONE`.
fn vnet_request(st: &mut State, label: u32, a: [u64; 4]) -> Message {
    let ns = a[0] as u32;
    let r = match label {
        MSG_NETS_IFLIST => {
            let mut recs: Vec<[u8; NETS_IF_RECORD]> = Vec::new();
            let (lo_bytes, lo_packets) = if ns == 0 { stack::lo_counters() } else { (0, 0) };
            recs.push(if_record(1, IFF_UP | IFF_LOOPBACK | IFF_RUNNING, 65536, 0, "lo", [0; 6], NETS_LINK_LO, &[([127, 0, 0, 1], 8)], (lo_bytes, lo_packets), (lo_bytes, lo_packets), ns));
            if ns == 0 && nic::is_present(ETH0) {
                let (ip, mask) = {
                    let i = GLOBAL_INTERFACE.lock();
                    (i.ip(), i.subnet_mask())
                };
                use core::sync::atomic::Ordering::Relaxed;
                let addrs: Vec<([u8; 4], u8)> = if ip != [0; 4] { alloc::vec![(ip, prefix_of(mask))] } else { Vec::new() };
                let up = if st.link { IFF_RUNNING } else { 0 };
                recs.push(if_record(2, IFF_UP | IFF_BROADCAST | IFF_MULTICAST | up, 1500, 0, "eth0", nic::mac_address(ETH0), NETS_LINK_ETH, &addrs, (nic::BYTES_RX[ETH0].load(Relaxed), nic::PACKETS_RX[ETH0].load(Relaxed)), (nic::BYTES_TX[ETH0].load(Relaxed), nic::PACKETS_TX[ETH0].load(Relaxed)), 0));
            }
            // wave16 GN: the other cards
            for c in (ETH0 + 1)..CARDS {
                if ns != 0 || !nic::is_present(c) {
                    continue;
                }
                let (ip, mask) = {
                    let i = iface(c).lock();
                    (i.ip(), i.subnet_mask())
                };
                use core::sync::atomic::Ordering::Relaxed;
                let addrs: Vec<([u8; 4], u8)> = if ip != [0; 4] { alloc::vec![(ip, prefix_of(mask))] } else { Vec::new() };
                let up = if nic::link(c) { IFF_RUNNING } else { 0 };
                recs.push(if_record(nic::INDEX[c], IFF_UP | IFF_BROADCAST | IFF_MULTICAST | up, 1500, 0, nic::NAMES[c], nic::mac_address(c), NETS_LINK_ETH, &addrs, (nic::BYTES_RX[c].load(Relaxed), nic::PACKETS_RX[c].load(Relaxed)), (nic::BYTES_TX[c].load(Relaxed), nic::PACKETS_TX[c].load(Relaxed)), 0));
            }
            let net = netns::NET.lock();
            let tuns = netns::TUNS.lock(); // w28-v
            for l in net.in_ns(ns) {
                // (w26-k: a bridge runs while it is up)
                // (w28-v: a tun/tap while its program holds it with the carrier on; a tun is
                // point-to-point without ARP, as Linux's)
                let peer_up = net.links.get(&l.peer).is_some_and(|p| p.up) || l.kind == vnet::KIND_BRIDGE || (vnet::is_tun(l.kind) && tuns.running(l.index));
                let shape = if l.kind == vnet::KIND_TUN { IFF_POINTOPOINT | IFF_NOARP | IFF_MULTICAST } else { IFF_BROADCAST | IFF_MULTICAST };
                let flags = if l.up { IFF_UP } else { 0 } | if l.up && peer_up { IFF_RUNNING } else { 0 } | shape;
                let peer_ns = net.links.get(&l.peer).map_or(0, |p| p.ns);
                let mut r = if_record(l.index, flags, l.mtu, l.peer, &l.name, l.mac, l.kind, &l.addrs, l.rx, l.tx, peer_ns);
                r[116..120].copy_from_slice(&l.master.to_le_bytes()); // w26-k
                recs.push(r);
            }
            drop(tuns);
            drop(net);
            // w27-m: each link's transmit queue length (Linux's default 1000)
            for r in recs.iter_mut() {
                let q = crate::mcnet::txqlen(ns, u32::from_le_bytes(r[0..4].try_into().unwrap()));
                r[120..124].copy_from_slice(&q.to_le_bytes());
            }
            let n = recs.len().min(a[2] as usize);
            match st.data(a[1], (n * NETS_IF_RECORD) as u64) {
                Some(d) => {
                    for (i, r) in recs.iter().take(n).enumerate() {
                        d[i * NETS_IF_RECORD..(i + 1) * NETS_IF_RECORD].copy_from_slice(r);
                    }
                    recs.len() as i64
                }
                None => EINVAL,
            }
        }
        MSG_NETS_ROUTES => {
            let mut recs: Vec<([u8; 4], [u8; 4], u32, u8, u8)> = Vec::new();
            if ns == 0 {
                // wave16 GN: the default route through the default card, then each card's subnet
                // (w23-r: the routing table's unicast routes; flags 3 kernel, 2 DHCP, 0 others)
                let v = iface::views();
                for (r, _) in iface::TABLE.lock().routes(&v) {
                    if r.unicast() && r.card < CARDS {
                        let fl = match r.proto {
                            rtable::RTPROT_KERNEL => 3,
                            rtable::RTPROT_DHCP => 2,
                            _ => 0,
                        };
                        recs.push((r.dst, r.gw, nic::INDEX[r.card], r.prefix, fl));
                    }
                }
            }
            let net = netns::NET.lock();
            for l in net.in_ns(ns) {
                for (ip, p) in &l.addrs {
                    let dst = (vnet::ip_u32(*ip) & vnet::mask(*p)).to_be_bytes();
                    recs.push((dst, [0; 4], l.index, *p, 1));
                }
            }
            if let Some(rs) = net.routes.get(&ns) {
                for r in rs {
                    recs.push((r.dst, r.gw, r.link, r.prefix, 0));
                }
            }
            drop(net);
            let n = recs.len().min(a[2] as usize);
            match st.data(a[1], (n * NETS_ROUTE_RECORD) as u64) {
                Some(d) => {
                    d.fill(0);
                    for (i, (dst, gw, link, p, fl)) in recs.iter().take(n).enumerate() {
                        let o = i * NETS_ROUTE_RECORD;
                        d[o..o + 4].copy_from_slice(&(addr(*dst) as u32).to_le_bytes());
                        d[o + 4..o + 8].copy_from_slice(&(addr(*gw) as u32).to_le_bytes());
                        d[o + 8..o + 12].copy_from_slice(&link.to_le_bytes());
                        d[o + 12] = *p;
                        d[o + 13] = *fl;
                    }
                    recs.len() as i64
                }
                None => EINVAL,
            }
        }
        MSG_NETS_LINK_ADD => {
            let kind = a[1] as u32;
            let peer_ns = (a[1] >> 32) as u32;
            let (na, nb) = match (name_at(st, a[2]), name_at(st, a[2] + 16)) {
                (Some(x), Some(y)) => (x, y),
                _ => return result(EINVAL),
            };
            let r = netns::NET.lock().add_pair_at(kind, ns, &na, peer_ns, &nb, a[3] as u32);
            iface_changed();
            return match r {
                Ok((ia, ib)) => {
                    crate::mcnet::txq_forget(ns, ia); // w27-m: a new link starts at 1000
                    crate::mcnet::txq_forget(peer_ns, ib);
                    reply([0, ia as u64, ib as u64, 0])
                }
                Err(e) => result(e),
            };
        }
        MSG_NETS_LINK_SET => {
            let idx = a[1] as u32;
            let name = if a[2] == 3 { name_at(st, a[3]) } else { None };
            let mut net = netns::NET.lock();
            match a[2] {
                1 => net.set_up(ns, idx, a[3] != 0).map_or_else(|e| e, |()| 0),
                2 => net.move_to(ns, idx, a[3] as u32).map_or_else(|e| e, |()| 0),
                3 => match name {
                    Some(n) => net.rename(ns, idx, &n).map_or_else(|e| e, |()| 0),
                    None => EINVAL,
                },
                4 => net.set_mtu(ns, idx, a[3] as u32).map_or_else(|e| e, |()| 0),
                5 => net.set_master(ns, idx, a[3] as u32).map_or_else(|e| e, |()| 0), // w26-k
                // w27-m: the transmit queue length (any link, the cards and lo too)
                6 => {
                    drop(net);
                    crate::mcnet::set_txqlen(ns, idx, a[3] as u32)
                }
                _ => EINVAL,
            }
        }
        MSG_NETS_LINK_DEL => {
            let mut net = netns::NET.lock();
            let r = net.delete(ns, a[1] as u32).map_or_else(|e| e, |()| 0);
            netns::TUNS.lock().sweep(&net); // w28-v: a tun's handle reads EBADFD from now on
            r
        }
        MSG_NETS_ADDR => netns::NET.lock().address(ns, a[1] as u32, ip_of(a[2]), (a[2] >> 32) as u8, a[3] != 0).map_or_else(|e| e, |()| 0),
        // w23-r: an extended route (a record at a[2]) of the cards' table, or of the virtual links
        MSG_NETS_ROUTE if a[3] & 2 != 0 => match st.data(a[2], rtrec::ROUTE_RECORD as u64).and_then(|d| rtrec::Rec::parse(d)) {
            Some(r) => card_route(ns, r, a[3] & 1 != 0, st.data(a[2], 2 * rtrec::ROUTE_RECORD as u64)),
            None => EINVAL,
        },
        MSG_NETS_ROUTE => netns::NET.lock().route(ns, ip_of(a[1]), (a[1] >> 32) as u8, ip_of(a[2]), (a[3] >> 32) as u32, a[3] & 1 != 0).map_or_else(|e| e, |()| 0),
        MSG_NETS_NS_GONE => {
            // (the stack and links go once its connections are done: the last process may
            // have closed a socket with data still queued, as Linux keeps the namespace
            // while its sockets live)
            netns::doom(ns);
            0
        }
        _ => ENOSYS,
    };
    // wave17 GF: only changes move the count (lx-net's own list reads rang it again: a loop)
    ifseq::served(label, &IFACE_SEQ);
    result(r)
}
// wave13 GFX end

// w23-r begin: the routing table
/// An interface index's card in namespace 0 (`None`: not a card).
fn card_of(index: u32) -> Option<usize> {
    nic::card_of_index(index).filter(|_| index != 0)
}

/// The record of route `r` (`linkdown`: its card has no carrier; `derived`: net-server's).
fn rec_of(r: &rtable::Route, linkdown: bool, derived: bool) -> rtrec::Rec {
    rtrec::Rec {
        dst: r.dst,
        gw: r.gw,
        src: r.src,
        oif: if r.card < CARDS { nic::INDEX[r.card] } else { 0 },
        metric: r.metric,
        prefix: r.prefix,
        proto: r.proto,
        scope: r.scope,
        kind: r.kind,
        nlflags: 0,
        nhflags: if r.onlink { rtrec::RTNH_F_ONLINK } else { 0 } | if linkdown { rtrec::RTNH_F_LINKDOWN } else { 0 },
        rflags: if derived { rtrec::R_DERIVED } else { 0 },
        table: rtrec::RT_TABLE_MAIN,
    }
}

/// An extended `MSG_NETS_ROUTE` (`add`) in namespace `ns`: in namespace 0 a route out of a
/// card (or by a gateway in a card's subnet, or a non-unicast type) goes to the cards' table;
/// one out of a virtual link (or by a gateway behind one) to VNET's.
fn card_route(ns: u32, r: rtrec::Rec, add: bool, back: Option<&mut [u8]>) -> i64 {
    let gw = r.gw;
    let vnet = |add: bool| netns::NET.lock().route_t(ns, r.dst, r.prefix, gw, r.oif, add, r.table).map_or_else(|e| e, |()| 0);
    if ns != 0 {
        return vnet(add);
    }
    let card = card_of(r.oif);
    // w28-v: another table than the main one holds virtual links' routes only
    if r.table != 0 && r.table != rtrec::RT_TABLE_MAIN {
        return if card.is_none() && r.oif != 1 { vnet(add) } else { -95 };
    }
    if r.oif != 0 && card.is_none() {
        // a virtual link's index, `lo` (no routes of its own here), or nothing
        return if netns::NET.lock().links.contains_key(&r.oif) { vnet(add) } else if r.oif == 1 { -95 } else { ENODEV };
    }
    let unicast = r.kind == rtable::RTN_UNICAST || r.kind == rtable::RTN_UNSPEC;
    if add && card.is_none() && unicast && gw != [0; 4] && netns::NET.lock().direct(0, gw).is_some() {
        return vnet(true); // (a gateway behind a virtual link)
    }
    let v = iface::views();
    let mut replaced = None;
    let res = if add {
        let route = rtable::Route {
            dst: r.dst,
            prefix: r.prefix,
            gw,
            card: card.unwrap_or(rtable::NO_CARD),
            metric: r.metric,
            proto: if r.proto == 0 { rtable::RTPROT_BOOT } else { r.proto },
            scope: r.scope,
            kind: if unicast { rtable::RTN_UNICAST } else { r.kind },
            src: r.src,
            onlink: r.nhflags & rtrec::RTNH_F_ONLINK != 0,
        };
        let mut t = iface::TABLE.lock();
        let res = t.add(&v, route, r.nlflags, r.rflags & rtrec::R_REPLAY == 0);
        replaced = t.replaced.take();
        // review 2: the grace for replayed routes waiting for their card starts with the
        // first one (lx-net replays when it next talks to net-server, maybe long after)
        if !t.pending.is_empty() && !PENDING_SEEN.swap(true, core::sync::atomic::Ordering::Relaxed) {
            PENDING_UNTIL.fetch_max(sys::uptime_ticks() + PENDING_TICKS, core::sync::atomic::Ordering::Relaxed);
        }
        res
    } else {
        let p = rtable::Pattern { dst: r.dst, prefix: r.prefix, gw, card, metric: r.metric, proto: r.proto, scope: r.scope, kind: r.kind, src: r.src };
        let d = iface::TABLE.lock().del(&v, &p);
        match d {
            // (not the cards': maybe a virtual link's)
            Err(rtable::ESRCH) if card.is_none() => {
                let e = vnet(false);
                return e;
            }
            d => d,
        }
    };
    match res {
        Ok(kept) => {
            // review 1: the route as kept / deleted goes back for lx-net's journal
            // (review 2: and after it the user route a replace replaced, or zeros)
            if let Some(b) = back {
                let mut rec = rec_of(&kept, false, false);
                rec.nlflags = if add { r.nlflags } else { 0 };
                rec.rflags = (r.rflags & rtrec::R_REPLAY) | rtrec::R_RESOLVED;
                b[..rtrec::ROUTE_RECORD].copy_from_slice(&rec.bytes());
                let second = match replaced {
                    Some(old) => {
                        let mut o = rec_of(&old, false, false);
                        o.rflags = rtrec::R_RESOLVED;
                        o.bytes()
                    }
                    None => [0; rtrec::ROUTE_RECORD],
                };
                b[rtrec::ROUTE_RECORD..2 * rtrec::ROUTE_RECORD].copy_from_slice(&second);
            }
            iface_changed();
            0
        }
        Err(e) => {
            if r.rflags & rtrec::R_REPLAY != 0 {
                println!("[net-server] a replayed route was refused: {}", e);
            }
            e
        }
    }
}

/// `MSG_NETS_ROUTES2`, `MSG_NETS_ROUTE_GET`.
fn route_request(st: &mut State, label: u32, a: [u64; 4]) -> Message {
    let ns = a[0] as u32;
    match label {
        MSG_NETS_ROUTES2 => {
            let mut recs: Vec<rtrec::Rec> = Vec::new();
            if ns == 0 {
                let v = iface::views();
                let t = iface::TABLE.lock();
                let derived = rtable::derived(&v);
                for (r, down) in t.routes(&v) {
                    recs.push(rec_of(&r, down, derived.contains(&r) && !t.user.contains(&r)));
                }
            }
            // the virtual links' subnets and added routes
            let net = netns::NET.lock();
            let tuns = netns::TUNS.lock(); // w28-v
            for l in net.in_ns(ns) {
                for (ip, p) in &l.addrs {
                    let dst = (vnet::ip_u32(*ip) & vnet::mask(*p)).to_be_bytes();
                    let down = !l.up || !(net.links.get(&l.peer).is_some_and(|x| x.up) || (vnet::is_tun(l.kind) && tuns.running(l.index)) || l.kind == vnet::KIND_BRIDGE);
                    recs.push(rtrec::Rec { dst, src: *ip, oif: l.index, prefix: *p, proto: rtable::RTPROT_KERNEL, scope: rtable::RT_SCOPE_LINK, kind: rtable::RTN_UNICAST, nhflags: if down { rtrec::RTNH_F_LINKDOWN } else { 0 }, rflags: rtrec::R_DERIVED, table: rtrec::RT_TABLE_MAIN, ..Default::default() });
                }
            }
            if let Some(rs) = net.routes.get(&ns) {
                for r in rs {
                    recs.push(rtrec::Rec { dst: r.dst, gw: r.gw, oif: r.link, prefix: r.prefix, proto: rtable::RTPROT_BOOT, scope: if r.gw == [0; 4] { rtable::RT_SCOPE_LINK } else { 0 }, kind: rtable::RTN_UNICAST, table: r.table, ..Default::default() });
                }
            }
            drop(tuns);
            drop(net);
            let n = recs.len().min(a[2] as usize);
            match st.data(a[1], (n * rtrec::ROUTE_RECORD) as u64) {
                Some(d) => {
                    for (i, r) in recs.iter().take(n).enumerate() {
                        d[i * rtrec::ROUTE_RECORD..(i + 1) * rtrec::ROUTE_RECORD].copy_from_slice(&r.bytes());
                    }
                    result(recs.len() as i64)
                }
                None => result(EINVAL),
            }
        }
        MSG_NETS_ROUTE_GET => {
            let dst = ip_of(a[1]);
            let oif = (a[1] >> 32) as u32;
            let src = ip_of(a[2]);
            let out = |st: &State, rec: Option<rtrec::Rec>| {
                if let (Some(r), true) = (rec, a[3] != 0) {
                    if let Some(d) = st.data(a[3] - 1, rtrec::ROUTE_RECORD as u64) {
                        d.copy_from_slice(&r.bytes());
                    }
                }
            };
            // a local address: the local table's answer (`local ... dev lo`)
            // (review 1: without entering the namespace, which would make a stack for one not
            // seen yet past `netns::admit`)
            // (review 2: the cards' addresses before NET's lock; net-server is one thread,
            // and no path takes NET under an interface lock either)
            let card_addr = ns == 0 && iface::is_card_addr(dst);
            let local = {
                let net = netns::NET.lock();
                dst[0] == 127 || net.is_addr(ns, dst) || card_addr
            };
            // w28-v: as the routing rules pick (the mark in a[0]'s high half), with the link's
            // source
            let vlink = if local { None } else { match netns::pick_in(ns, dst, src, (a[0] >> 32) as u32, None) { netns::Pick::Link(via, _) => Some(via), netns::Pick::Refuse(e) => return result(e), netns::Pick::Card => None } };
            let vsrc = vlink.map(|via| netns::link_addr(via, dst));
            if local {
                out(st, Some(rtrec::Rec { dst, src: dst, oif: 1, prefix: 32, proto: rtable::RTPROT_KERNEL, scope: rtable::RT_SCOPE_HOST, kind: 2, table: 255, ..Default::default() }));
                return reply([0, 1 | 2 << 32, addr(if src != [0; 4] { src } else { dst }), 0]);
            }
            if let Some(via) = vlink {
                if oif == 0 || oif == via {
                    return reply([0, via as u64 | (rtable::RTN_UNICAST as u64) << 32, addr(vsrc.unwrap_or([0; 4])), 0]);
                }
            }
            if ns != 0 {
                return result(rtable::ENETUNREACH);
            }
            if oif != 0 && card_of(oif).is_none() {
                return result(if oif == 1 { rtable::ENETUNREACH } else { ENODEV });
            }
            let v = iface::views();
            let t = iface::TABLE.lock();
            let hit = match card_of(oif) {
                Some(c) => t.lookup(&v, dst, Some(c)),
                None => t.lookup_from(&v, src, dst),
            };
            drop(t);
            match hit {
                Ok(h) => {
                    out(st, Some(rec_of(&h.route, h.linkdown, false)));
                    let gw = if h.route.gw != [0; 4] { h.route.gw } else { [0; 4] };
                    reply([0, nic::INDEX[h.card] as u64 | (rtable::RTN_UNICAST as u64) << 32 | (h.linkdown as u64) << 40, addr(if src != [0; 4] { src } else { h.src }), addr(gw)])
                }
                Err(e) => result(e),
            }
        }
        _ => result(ENOSYS),
    }
}
// w23-r end

/// `MSG_NETS_LIST`: writes up to `cap` records of table `kind` at `off`; returns how many.
fn list(st: &State, kind: u64, off: u64, cap: u64) -> i64 {
    let mut recs: Vec<[u64; 6]> = Vec::new();
    match kind {
        0 => {
            for c in stack::tcp_list() {
                recs.push([c.id as u64, addr(c.local.0) << 16 | c.local.1 as u64, addr(c.remote.0) << 16 | c.remote.1 as u64, stack::state_number(c.state), c.tx as u64, c.rx as u64]);
            }
        }
        1 => {
            for (id, ip, port, waiting, backlog) in stack::listener_list() {
                recs.push([id as u64, addr(ip) << 16 | port as u64, waiting as u64, backlog as u64, 0, 0]);
            }
        }
        2 => {
            for (id, port, queued) in stack::udp_list() {
                recs.push([id as u64, port as u64, queued as u64, 0, 0, 0]);
            }
        }
        3 => {
            // (wave16 GN: the third word is the card's interface index)
            for (c, ip, mac) in crate::net::arp::ARP_TABLE.lock().entries_on() {
                let mut m = [0u8; 8];
                m[..6].copy_from_slice(&mac);
                recs.push([addr(ip), u64::from_le_bytes(m), nic::INDEX.get(c).copied().unwrap_or(2) as u64, 0, 0, 0]);
            }
        }
        _ => return EINVAL,
    }
    let n = recs.len().min(cap as usize);
    let Some(d) = st.data(off, (n * NETS_LIST_RECORD) as u64) else { return EINVAL };
    d.fill(0);
    for (i, r) in recs.iter().take(n).enumerate() {
        for (j, w) in r.iter().enumerate() {
            let at = i * NETS_LIST_RECORD + j * 8;
            d[at..at + 8].copy_from_slice(&w.to_le_bytes());
        }
    }
    n as i64
}

/// Publishes readiness changes, the interface and counters; rings the doorbell if any
/// socket changed.
fn publish(st: &mut State) {
    // wave13 GFX: the sockets of every namespace entered since the last round (one readiness
    // table); the idle namespaces' words stand
    let mut words = Vec::new();
    let visited = netns::take_touched();
    for &ns in &visited {
        netns::enter(ns);
        words.extend(stack::readiness());
    }
    netns::enter(0);
    words.extend(packet::readiness()); // wave15 GE: the packet taps (namespace 0's)
    words.extend(netns::tun_readiness()); // w28-v: the tun handles
    netns::take_touched(); // (the visits above are not changes)
    let idle = netns::idle_handles(&visited);
    // wave10 GN: the live slots marked with the round's number (no 4 KiB array made and
    // cleared per run)
    st.live.next_round();
    let before = st.event_head;
    let mut slots = Vec::with_capacity(words.len());
    for h in idle {
        let slot = stack::slot_of(h);
        st.live.mark(slot);
        slots.push(slot);
    }
    for (id, w) in words {
        let slot = stack::slot_of(id);
        st.live.mark(slot);
        slots.push(slot);
        if st.published[slot] != w {
            st.sock_word(slot, w);
            st.published[slot] = w;
            st.event(id);
        }
    }
    for &slot in &core::mem::take(&mut st.published_slots) {
        if !st.live.live(slot) && st.published[slot] != 0 {
            let old = st.published[slot] as u32;
            st.sock_word(slot, 0);
            st.published[slot] = 0;
            st.event(old);
        }
    }
    st.published_slots = slots;
    // The interface
    // wave16 GN: the primary card's (eth0 on a single-card system)
    let c = primary();
    let (ip, mask, gw, dns) = {
        let i = iface(c).lock();
        (i.ip(), i.subnet_mask(), i.gateway(), i.dns_server())
    };
    let busy = DHCP[c].lock().busy();
    let link = if c == ETH0 { st.link } else { nic::link(c) };
    let flags = if nic::any_present() { NETS_F_NIC } else { 0 }
        | if link { NETS_F_LINK } else { 0 }
        | if ip != [0; 4] { NETS_F_CONFIGURED } else { 0 }
        | if busy { NETS_F_DHCP_BUSY } else { 0 };
    st.status(NETS_ST_IP, addr(ip));
    st.status(NETS_ST_MASK, addr(mask));
    st.status(NETS_ST_GATEWAY, addr(gw));
    st.status(NETS_ST_DNS, addr(dns));
    st.status(NETS_ST_DHCP_SERVER, addr(*DHCP_SERVER[c].lock()));
    let m = nic::mac_address(c);
    st.status(NETS_ST_MAC, u64::from_le_bytes([m[0], m[1], m[2], m[3], m[4], m[5], 0, 0]));
    st.status(NETS_ST_FLAGS, flags);
    use core::sync::atomic::Ordering::Relaxed;
    st.status(NETS_ST_ETH_COUNTERS, nic::PACKETS_RX[c].load(Relaxed));
    st.status(NETS_ST_ETH_COUNTERS + 1, nic::BYTES_RX[c].load(Relaxed));
    st.status(NETS_ST_ETH_COUNTERS + 2, nic::PACKETS_TX[c].load(Relaxed));
    st.status(NETS_ST_ETH_COUNTERS + 3, nic::BYTES_TX[c].load(Relaxed));
    let (lo_bytes, lo_packets) = stack::lo_counters();
    st.status(NETS_ST_LO_COUNTERS, lo_bytes);
    st.status(NETS_ST_LO_COUNTERS + 1, lo_packets);
    st.status(NETS_ST_RX_CALLS, nic::RECV_CALLS[c].load(Relaxed));
    st.status(NETS_ST_RX_CALLS + 1, nic::RECV_FRAMES[c].load(Relaxed));
    let seq = IFACE_SEQ.load(Relaxed);
    st.status(NETS_ST_IFACE_SEQ, seq);
    // wave16 GN: interfaces changed: the doorbell's bit says so (lx-net sends rtnetlink notices)
    let iface_bit = if ifseq::moved(&mut st.seq_rung, seq) { NETS_SIGNAL_IFACE } else { 0 };
    if st.event_head != before {
        // The ring entries are written; now the head, then the doorbell
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        st.status(NETS_ST_EVENT_HEAD, st.event_head);
        sys::svc_signal(ENDPOINT_NET_SERVER, iface_bit);
    } else if iface_bit != 0 {
        sys::svc_signal(ENDPOINT_NET_SERVER, iface_bit);
    }
}

/// Work besides requests: received frames (after an interrupt or on `poll_nic`), loopback,
/// timers, DHCP and DNS progress.
fn background(st: &mut State, poll_nic: [bool; CARDS]) {
    netns::enter(0); // wave13 GFX: the card, DHCP and DNS are namespace 0's
    let now = sys::uptime_ticks();
    for c in 0..CARDS {
        if poll_nic[c] && nic::is_present(c) {
            // Until the driver has nothing more (each round is one request to it)
            for _ in 0..32 {
                if stack::poll_nic(c) == 0 {
                    break;
                }
                nic::flush(c);
            }
        }
    }
    // wave13 GFX: loopback, virtual links and closed connections in every namespace
    for _ in 0..16 {
        let mut more = false;
        netns::each_busy(|_| more |= stack::poll_loopback());
        more |= netns::deliver();
        if !more {
            break;
        }
    }
    // w26-d review 1: frames waiting for ARP answers (sent again, or dropped after 1 s)
    crate::iface::arp_tick(now);
    crate::mcnet::tick(now); // w27-m: IGMP/MLD reports due
    // wave10 GN: closed connections nobody holds go now, not at the next timer round (every
    // lookup scans the connections)
    netns::each_busy(|_| stack::forget_closed());
    if now >= st.next_timer {
        st.next_timer = now + TIMER_TICKS;
        netns::each_busy(|_| stack::run_timers());
        fwd::gc(); // w26-k: expired connections
        // wave13 GFX: gone namespaces whose connections are done (wave17 GF: their links
        // went or moved to namespace 0: a change)
        if netns::reap() {
            iface_changed();
        }
        for c in 0..CARDS {
            let msg = DHCP[c].lock().timer(now);
            if let Some(msg) = msg {
                dhcp_send(c, &msg);
            }
        }
        let mut i = 0;
        while i < st.lookups.len() {
            let l = &mut st.lookups[i];
            match l.lookup.timer(now) {
                LookupTimer::Wait => i += 1,
                LookupTimer::Resend => {
                    let _ = stack::udp_send(l.sock, l.lookup.server, net::dns::DNS_PORT, &l.lookup.query);
                    i += 1;
                }
                LookupTimer::Failed => {
                    let l = st.lookups.remove(i);
                    stack::udp_close(l.sock);
                    let _ = sys::svc_reply(ENDPOINT_NET_SERVER, l.req, &result(ETIMEDOUT));
                }
            }
        }
    }
    wake_probe(st, now); // w28-f
    if now >= st.next_link && nic::is_present(ETH0) {
        st.next_link = now + IDLE_TICKS;
        // wave17 GF: a carrier change is a link change (IFF_RUNNING, rtnetlink RTM_NEWLINK)
        if ifseq::carrier_moved(&mut st.link, nic::link_status(ETH0)) {
            iface_changed();
        }
        // No address: try DHCP again now and then
        if GLOBAL_INTERFACE.lock().ip() == [0; 4] && !DHCP[ETH0].lock().busy() && now >= st.next_dhcp[ETH0] && st.link {
            st.next_dhcp[ETH0] = now + DHCP_RETRY_TICKS;
            dhcp_start(ETH0);
        }
    }
    // wave16 GN: the adapters that come and go
    // (asked only when its doorbell rang without an adapter, a batch said its state changed,
    // or now and then while it has one: a system with only eth0 never waits on usbnet)
    // (w21-w: each such card, usb0 and wlan0, on its own)
    let mut ask = [false; CARDS];
    for &(c, _) in &nic::HOTPLUG {
        ask[c] = core::mem::take(&mut st.hp_check[c])
            || nic::recheck_wanted(c)
            || (now >= st.next_link_hp[c] && (nic::is_present(c) || nic::failing(c)));
        if ask[c] {
            st.next_link_hp[c] = now + if nic::failing(c) { IDLE_TICKS } else { USB_CHECK_TICKS };
        }
    }
    if ask.iter().any(|&a| a) || now >= st.next_cards {
        st.next_cards = now + IDLE_TICKS;
        cards_check(st, now, ask);
    }
    // DNS answers
    let mut i = 0;
    while i < st.lookups.len() {
        let mut done = None;
        while let Some(stack::Rx { src, data, .. }) = stack::udp_recv(st.lookups[i].sock, false) {
            if let Some(r) = st.lookups[i].lookup.answer(src, &data) {
                done = Some(r);
                break;
            }
        }
        match done {
            Some(r) => {
                let l = st.lookups.remove(i);
                stack::udp_close(l.sock);
                let msg = match r {
                    Ok(ip) => reply([0, addr(ip), 0, 0]),
                    Err(_) => result(-2), // ENOENT: no such name
                };
                let _ = sys::svc_reply(ENDPOINT_NET_SERVER, l.req, &msg);
            }
            None => i += 1,
        }
    }
    // DHCP finished: its waiters
    let mut i = 0;
    while i < st.dhcp_waiters.len() {
        let (w, c) = st.dhcp_waiters[i];
        let state = DHCP[c].lock().state;
        if matches!(state, DhcpState::Selecting | DhcpState::Requesting) {
            i += 1;
            continue;
        }
        st.dhcp_waiters.remove(i);
        let msg = match state {
            DhcpState::Bound(l) => reply([0, addr(l.ip), 0, 0]),
            _ => result(ETIMEDOUT),
        };
        let _ = sys::svc_reply(ENDPOINT_NET_SERVER, w, &msg);
    }
    nic::flush_all();
}

// wave16 GN begin: cards that come and go
/// Checks the cards whose adapter may come and go (`usb0`): a new adapter gets its MAC
/// and DHCP; a gone one loses its address. Then the default route's card, logged when it
/// moved.
fn cards_check(st: &mut State, now: u64, ask: [bool; CARDS]) {
    // w23-r review 1: replayed routes of cards that did not come back within the grace go
    if now >= PENDING_UNTIL.load(core::sync::atomic::Ordering::Relaxed) {
        let mut t = iface::TABLE.lock();
        if !t.pending.is_empty() {
            let n = t.drop_pending();
            println!("[net-server] {} replayed route(s) dropped: their card did not come back", n);
        }
    }
    for c in (ETH0 + 1)..CARDS {
        match if ask[c] { nic::refresh(c) } else { nic::Change::Nothing } {
            nic::Change::Came => {
                let m = nic::mac_address(c);
                iface(c).lock().set_mac(m);
                println!(
                    "[net-server] {}: adapter up, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}; DHCP",
                    nic::NAMES[c], m[0], m[1], m[2], m[3], m[4], m[5]
                );
                let v = iface::views();
                iface::TABLE.lock().card_came(&v, c); // w23-r review 1: replayed routes waiting for it
                iface_changed();
                *DHCP[c].lock() = DhcpClient::new();
                st.next_dhcp[c] = now + DHCP_RETRY_TICKS;
                dhcp_start(c);
            }
            nic::Change::Went => {
                println!("[net-server] {}: adapter gone", nic::NAMES[c]);
                iface(c).lock().clear();
                iface::TABLE.lock().card_gone(c); // w23-r: its routes go (Linux)
                crate::net::arp::ARP_TABLE.lock().forget_card(c);
                crate::iface::ARP_PENDING.lock().forget_card(c); // w26-d review 1
                *DHCP[c].lock() = DhcpClient::new();
                *DHCP_SERVER[c].lock() = [0; 4];
                iface_changed();
            }
            nic::Change::Nothing => {
                if nic::is_present(c) && nic::link(c) && iface(c).lock().ip() == [0; 4] && !DHCP[c].lock().busy() && now >= st.next_dhcp[c] {
                    st.next_dhcp[c] = now + DHCP_RETRY_TICKS;
                    dhcp_start(c);
                }
            }
        }
    }
    // wave17 GF: carrier changes of the other cards (IFF_RUNNING)
    // (eth0's is `st.link`; the others' as refresh() last saw them: a lost poll keeps it)
    let now_carrier: [Option<bool>; CARDS] = core::array::from_fn(|c| (c > ETH0).then(|| nic::is_present(c) && nic::link(c)));
    if ifseq::carriers_moved(&mut st.carrier, now_carrier) {
        iface_changed();
    }
    let default = iface::default_card();
    if default != st.default {
        if st.default.is_some() || default != Some(ETH0) {
            match default {
                Some(c) => println!("[net-server] default route now via {}", nic::NAMES[c]),
                None => println!("[net-server] no default route"),
            }
            iface_changed();
        }
        st.default = default;
    }
}
// wave16 GN end

/// How long the loop may wait for a request or notification (ticks; 0: forever).
fn wait_ticks(st: &State) -> u64 {
    if stack::loopback_pending() || netns::others_busy() {
        return 1;
    }
    if stack::timers_armed() || dhcp_busy() || !st.lookups.is_empty() || crate::iface::ARP_PENDING.lock().busy() || crate::mcnet::busy() {
        return TIMER_TICKS;
    }
    if nic::any_present() || nic::HOTPLUG.iter().any(|&(c, _)| nic::failing(c)) {
        return IDLE_TICKS;
    }
    0
}

/// Server entry point: brings up the card (if any), registers, then serves forever.
fn main(args: &[&str]) {
    stack::seed_generations(sys::uptime_ticks() as u32);
    PENDING_UNTIL.store(sys::uptime_ticks() + PENDING_TICKS, core::sync::atomic::Ordering::Relaxed);
    if args.iter().any(|a| *a == "nic=1") {
        match nic::init(ETH0) {
            Ok(()) => GLOBAL_INTERFACE.lock().set_mac(nic::mac_address(ETH0)),
            Err(e) => println!("[net-server] network card unavailable: {}", e),
        }
    }
    // wave16 GN: the USB network class driver runs: its adapter may come later
    if args.iter().any(|a| *a == "usbnet=1") {
        if let Err(e) = nic::attach(USB0) {
            println!("[net-server] usb0: {}", e);
        }
    }
    // w21-w: the Wi-Fi driver already runs (a restart of net-server); otherwise wlan0 is
    // attached when the driver rings (NOTIFY_NIC3)
    if args.iter().any(|a| *a == "wifi=1") {
        if let Err(e) = nic::attach(WLAN0) {
            println!("[net-server] wlan0: {}", e);
        }
    }
    let mut server = match Server::register(ENDPOINT_NET_SERVER) {
        Ok(s) => s,
        Err(e) => {
            println!("[net-server] cannot register on endpoint {:#x}: error {}", ENDPOINT_NET_SERVER, e);
            return;
        }
    };
    let window = server.window().as_mut_ptr();
    let mut st = State {
        window,
        published: alloc::vec![0; NETS_SLOTS],
        published_slots: Vec::new(),
        live: marks::Marks::new(NETS_SLOTS),
        event_head: 0,
        dhcp_waiters: Vec::new(),
        next_dhcp: [0; CARDS],
        lookups: Vec::new(),
        next_tx: sys::uptime_ticks() as u16,
        next_timer: 0,
        next_link: 0,
        seen_sleeps: sys::power_state().1,
        probe_until: 0,
        next_probe: 0,
        probe_rx: 0,
        link: false,
        next_poll: 0,
        seq_rung: 0,
        carrier: [false; CARDS],
        default: None,
        next_cards: 0,
        next_link_hp: [0; CARDS],
        hp_check: [false; CARDS],
    };
    // The status area of a previous instance (the window outlives it) is cleared first
    st.window()[NETS_STATUS_OFF..].fill(0);
    let m = nic::mac_address(ETH0);
    st.status(NETS_ST_MAC, u64::from_le_bytes([m[0], m[1], m[2], m[3], m[4], m[5], 0, 0]));
    if nic::is_present(ETH0) {
        st.link = nic::is_link_up(ETH0);
        st.next_dhcp[ETH0] = sys::uptime_ticks() + DHCP_RETRY_TICKS;
        dhcp_start(ETH0);
    }
    cards_check(&mut st, sys::uptime_ticks(), [true; CARDS]); // wave16 GN: usb0's adapter, if there (w21-w: wlan0's)
    st.seq_rung = IFACE_SEQ.load(core::sync::atomic::Ordering::Relaxed);
    publish(&mut st);
    // Last: clients trust the area from now on
    st.status(NETS_ST_MAGIC, NETS_MAGIC);
    // wave8 GX2: this instance's epoch (lx-net trusts kept handles only of the same one)
    // SAFETY: rdtsc only reads the time-stamp counter
    st.status(NETS_ST_EPOCH, unsafe { core::arch::x86_64::_rdtsc() } | 1);
    println!(
        "[net-server] serving endpoint {:#x}: {}",
        ENDPOINT_NET_SERVER,
        if nic::is_present(ETH0) { "network card and loopback" } else if nic::any_present() { "USB network adapter and loopback" } else { "loopback only (no network card)" }
    );
    // wave6 G20: an answer not given yet: it goes with the next wait, in one system call
    // (`svccall::reply_recv`), so a caller on the kernel's direct path gets the CPU back
    // just as this server parks, and its next request finds it parked
    let mut answer: Option<(u64, Message)> = None;
    loop {
        let got = match answer.take() {
            Some((id, r)) => hydra_rt::svccall::reply_recv(ENDPOINT_NET_SERVER, id, &r, wait_ticks(&st)),
            None => sys::svc_recv_notify(ENDPOINT_NET_SERVER, wait_ticks(&st)),
        };
        let poll_nic = match got {
            // The card's interrupt, or the timeout (then the card is polled only now and
            // then: its interrupt may not work); wave16 GN: usb0's doorbell
            Ok((0, m)) => {
                let now = sys::uptime_ticks();
                let due = now >= st.next_poll;
                if due {
                    st.next_poll = now + IDLE_TICKS;
                }
                let mut p = [due; CARDS];
                p[ETH0] |= m.args[0] & NOTIFY_IRQ != 0;
                // w21-w: each hot-plug card's doorbell (usb0: NOTIFY_NIC2, wlan0: NOTIFY_NIC3)
                for &(c, bit) in &nic::HOTPLUG {
                    if m.args[0] & bit == 0 {
                        continue;
                    }
                    p[c] = true;
                    // (the Wi-Fi driver starts after net-server: its window the first time)
                    if !nic::attached(c) {
                        match nic::attach(c) {
                            Ok(()) => println!("[net-server] {}: driver attached", nic::NAMES[c]),
                            Err(e) => println!("[net-server] {}: {}", nic::NAMES[c], e),
                        }
                    }
                    if !nic::is_present(c) {
                        st.hp_check[c] = true; // an adapter came: ask now
                    }
                }
                p
            }
            Ok((id, m)) => {
                if m.label == MSG_SUPERVISOR_PING as u64 {
                    answer = Some((id, Message::new(MSG_SUPERVISOR_PONG as u64, [m.args[0], 1, 0, 0]))); // wave6 G20
                    continue;
                }
                if let Some(r) = handle(&mut st, id, &m) {
                    // Frames it caused go out, and its readiness is visible, before the answer
                    nic::flush_all();
                    publish(&mut st);
                    // wave6 G20: loopback frames to deliver: the answer first, the caller
                    // goes on at once and this server stays ready for its round (which may
                    // run on the other CPU meanwhile: bulk loopback transfers overlap);
                    // otherwise the round, then the answer goes with the next wait
                    if stack::loopback_pending() {
                        let _ = hydra_rt::svccall::reply_yield(ENDPOINT_NET_SERVER, id, &r);
                    } else {
                        background(&mut st, [false; CARDS]);
                        publish(&mut st);
                        answer = Some((id, r));
                        continue;
                    }
                }
                [false; CARDS]
            }
            Err(_) => continue,
        };
        background(&mut st, poll_nic);
        publish(&mut st);
    }
}
