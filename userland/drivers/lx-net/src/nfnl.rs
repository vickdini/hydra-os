//! # `NETLINK_NETFILTER` sockets (w26-k)
//!
//! nf_tables lives in net-server (`net-server/src/nft/`), one rule set per network
//! namespace: a datagram sent here goes there whole (`MSG_NETS_NFT`, with the socket's
//! namespace, whether the sender holds `CAP_NET_ADMIN` over it, its process and port); the
//! reply's messages come back as datagrams of at most [`DGRAM_MAX`] bytes, cut at message
//! boundaries (Linux sizes a dump's datagrams to the reader's buffer: libmnl reads a page).
//! Messages without `CAP_NET_ADMIN` are refused there (`EPERM`, as Linux checks the
//! namespace's owner), reads (`nft list`) too, as Linux's `nfnetlink_rcv_msg` does (review 1:
//! they were open to all).

use alloc::vec::Vec;

use crate::client::Cx;

const CAP_NET_ADMIN: u32 = 12;
const NLMSG_ERROR: u16 = 2;

/// Most bytes in one reply datagram.
pub const DGRAM_MAX: usize = 3840;

/// The reply datagrams to datagram `data` of a netfilter socket of namespace `ns` with port
/// `port`, sent by `cx`.
pub fn handle(cx: &Cx, ns: u32, port: u32, data: &[u8]) -> Vec<Vec<u8>> {
    let admin = crate::inet::cap_over(cx, CAP_NET_ADMIN, ns);
    let pid = cx.c.own_pid() as u32;
    match crate::netc::nft(ns, admin, pid, port, data) {
        Ok(reply) => split(&reply, DGRAM_MAX),
        // (net-server down, or the datagram too large: every request gets the error)
        Err(e) => alloc::vec![errors(data, e as i32, port)],
    }
}

/// An `NLMSG_ERROR` with `e` for every message of `data`.
fn errors(data: &[u8], e: i32, port: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 16 <= data.len() {
        let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
        if len < 16 || off + len > data.len() {
            break;
        }
        let seq = &data[off + 8..off + 12];
        out.extend_from_slice(&36u32.to_le_bytes());
        out.extend_from_slice(&NLMSG_ERROR.to_le_bytes());
        out.extend_from_slice(&0x100u16.to_le_bytes()); // NLM_F_CAPPED
        out.extend_from_slice(seq);
        out.extend_from_slice(&port.to_le_bytes());
        out.extend_from_slice(&e.to_le_bytes());
        out.extend_from_slice(&data[off..off + 16]);
        off += (len + 3) & !3;
    }
    out
}

/// `reply`'s messages in datagrams of at most `max` bytes (a longer message alone).
pub fn split(reply: &[u8], max: usize) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut cur = Vec::new();
    let mut off = 0;
    while off + 16 <= reply.len() {
        let len = u32::from_le_bytes(reply[off..off + 4].try_into().unwrap()) as usize;
        if len < 16 || off + len > reply.len() {
            break;
        }
        let step = ((len + 3) & !3).min(reply.len() - off);
        if !cur.is_empty() && cur.len() + step > max {
            out.push(core::mem::take(&mut cur));
        }
        cur.extend_from_slice(&reply[off..off + step]);
        off += step;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}
