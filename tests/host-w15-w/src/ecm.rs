// wave15 GW begin (the whole file)
//! Wave 15 group W's proof step: the pure pieces of a USB CDC Ethernet (ECM) test
//! function, with no controller access, so the host crate `tests/host-w15-w` tests them.
//!
//! - [`find_ecm`] finds a CDC Ethernet function in a configuration descriptor: the
//!   communication interface (class 2, subclass 6), its Ethernet functional descriptor
//!   (the MAC address string) and the data interface's alternate setting with the bulk
//!   endpoints;
//! - [`mac_of_string`] reads the MAC address string (12 hex digits);
//! - [`dhcp_discover`] builds a whole DHCP DISCOVER frame (Ethernet, IPv4, UDP, DHCP);
//! - [`dhcp_offer`] recognises the DHCP OFFER that answers it.
//!
//! See `docs/wifi-plan.md` ("Proof step") for what the test shows.

/// A CDC Ethernet (ECM) function found in a configuration descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcmFunc {
    /// `bConfigurationValue` of the configuration.
    pub config_value: u8,
    /// The communication interface (class 2, subclass 6).
    pub comm_iface: u8,
    /// The data interface (class 0x0A) and the alternate setting with the bulk endpoints.
    pub data_iface: u8,
    pub data_alt: u8,
    /// Bulk endpoint addresses (IN has bit 7) and their packet sizes.
    pub ep_in: u8,
    pub ep_out: u8,
    pub mps_in: u16,
    pub mps_out: u16,
    /// The string descriptor index of the MAC address (`iMACAddress`; 0: none).
    pub mac_string: u8,
}

const DESC_CONFIG: u8 = 2;
const DESC_INTERFACE: u8 = 4;
const DESC_ENDPOINT: u8 = 5;
const DESC_CS_INTERFACE: u8 = 0x24;
const CDC_ETHERNET_FUNCTIONAL: u8 = 0x0F;

/// The first CDC Ethernet function in configuration descriptor `conf` (the whole
/// descriptor set as GET_DESCRIPTOR(CONFIGURATION) returns it).
pub fn find_ecm(conf: &[u8]) -> Option<EcmFunc> {
    let mut f = EcmFunc { config_value: 0, comm_iface: 0xFF, data_iface: 0xFF, data_alt: 0, ep_in: 0, ep_out: 0, mps_in: 0, mps_out: 0, mac_string: 0 };
    // What the descriptors after the last interface descriptor belong to
    let (mut in_comm, mut in_data) = (false, false);
    let (mut cand_in, mut cand_out, mut cand_mps_in, mut cand_mps_out) = (0u8, 0u8, 0u16, 0u16);
    let mut at = 0;
    while at + 2 <= conf.len() {
        let len = conf[at] as usize;
        if len < 2 || at + len > conf.len() {
            break;
        }
        let d = &conf[at..at + len];
        match d[1] {
            DESC_CONFIG if len >= 6 => f.config_value = d[5],
            DESC_INTERFACE if len >= 9 => {
                // A data alternate setting just finished: keep it if it had both endpoints
                if in_data && cand_in != 0 && cand_out != 0 && f.ep_in == 0 {
                    (f.ep_in, f.ep_out, f.mps_in, f.mps_out) = (cand_in, cand_out, cand_mps_in, cand_mps_out);
                }
                (cand_in, cand_out) = (0, 0);
                let (num, alt, class, sub) = (d[2], d[3], d[5], d[6]);
                in_comm = class == 2 && sub == 6 && f.comm_iface == 0xFF;
                if in_comm {
                    f.comm_iface = num;
                }
                in_data = class == 0x0A && f.comm_iface != 0xFF && f.ep_in == 0;
                if in_data {
                    f.data_iface = num;
                    f.data_alt = alt;
                }
            }
            DESC_CS_INTERFACE if in_comm && len >= 4 && d[2] == CDC_ETHERNET_FUNCTIONAL => f.mac_string = d[3],
            DESC_ENDPOINT if in_data && len >= 7 && d[3] & 3 == 2 => {
                let mps = u16::from_le_bytes([d[4], d[5]]) & 0x7FF;
                if d[2] & 0x80 != 0 {
                    (cand_in, cand_mps_in) = (d[2], mps);
                } else {
                    (cand_out, cand_mps_out) = (d[2], mps);
                }
            }
            _ => {}
        }
        at += len;
    }
    if in_data && cand_in != 0 && cand_out != 0 && f.ep_in == 0 {
        (f.ep_in, f.ep_out, f.mps_in, f.mps_out) = (cand_in, cand_out, cand_mps_in, cand_mps_out);
    }
    (f.comm_iface != 0xFF && f.ep_in != 0).then_some(f)
}

/// The MAC address in an `iMACAddress` string (12 hex digits, as ASCII).
pub fn mac_of_string(s: &[u8]) -> Option<[u8; 6]> {
    if s.len() < 12 {
        return None;
    }
    let hex = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
    let mut mac = [0u8; 6];
    for (i, m) in mac.iter_mut().enumerate() {
        *m = hex(s[2 * i])? << 4 | hex(s[2 * i + 1])?;
    }
    Some(mac)
}

/// Bytes of the DISCOVER frame [`dhcp_discover`] builds.
pub const DISCOVER_LEN: usize = 14 + 20 + 8 + 240 + 8;

/// The IPv4 header checksum of `h` (its checksum field zero).
pub fn ip_checksum(h: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in h.chunks(2) {
        sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Writes a broadcast DHCP DISCOVER from `mac` with transaction `xid` into `out` (at least
/// [`DISCOVER_LEN`] bytes); returns its length.
pub fn dhcp_discover(mac: [u8; 6], xid: u32, out: &mut [u8]) -> usize {
    let f = &mut out[..DISCOVER_LEN];
    f.fill(0);
    // Ethernet: broadcast, from `mac`, IPv4
    f[0..6].fill(0xFF);
    f[6..12].copy_from_slice(&mac);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    // IPv4: 0.0.0.0 -> 255.255.255.255, UDP, TTL 64
    let total = (DISCOVER_LEN - 14) as u16;
    {
        let ip = &mut f[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[16..20].fill(0xFF);
        let c = ip_checksum(ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
    }
    // UDP 68 -> 67 (checksum 0: none)
    f[34..36].copy_from_slice(&68u16.to_be_bytes());
    f[36..38].copy_from_slice(&67u16.to_be_bytes());
    f[38..40].copy_from_slice(&(total - 20).to_be_bytes());
    // BOOTP/DHCP
    let b = &mut f[42..];
    b[0] = 1; // BOOTREQUEST
    b[1] = 1; // Ethernet
    b[2] = 6;
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[10] = 0x80; // the broadcast flag: the answer comes to the broadcast address
    b[28..34].copy_from_slice(&mac);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b[240..248].copy_from_slice(&[53, 1, 1, 55, 2, 1, 3, 0xFF]); // DISCOVER, ask for mask and router
    DISCOVER_LEN
}

/// If `frame` is the DHCP OFFER for transaction `xid`: the address offered and the server's.
pub fn dhcp_offer(frame: &[u8], xid: u32) -> Option<([u8; 4], [u8; 4])> {
    if frame.len() < 14 + 20 + 8 + 240 || frame[12..14] != [8, 0] {
        return None;
    }
    let ihl = (frame[14] & 0xF) as usize * 4;
    if frame[14] >> 4 != 4 || ihl < 20 || frame[23] != 17 {
        return None;
    }
    let udp = frame.get(14 + ihl..)?;
    if udp.len() < 8 + 240 || udp[2..4] != 68u16.to_be_bytes() {
        return None;
    }
    let b = &udp[8..];
    if b[0] != 2 || b[4..8] != xid.to_be_bytes() || b[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let yiaddr: [u8; 4] = b[16..20].try_into().ok()?;
    let (mut kind, mut server) = (0u8, [0u8; 4]);
    let mut at = 240;
    while at < b.len() {
        match b[at] {
            0 => at += 1,
            0xFF => break,
            code => {
                let len = *b.get(at + 1)? as usize;
                let v = b.get(at + 2..at + 2 + len)?;
                match code {
                    53 if len == 1 => kind = v[0],
                    54 if len == 4 => server.copy_from_slice(v),
                    _ => {}
                }
                at += 2 + len;
            }
        }
    }
    (kind == 2).then_some((yiaddr, server))
}

/// Transfers per second and kilobytes per second of `count` transfers of `bytes` bytes
/// each in `ns` nanoseconds.
pub fn rates(count: u64, bytes: u64, ns: u64) -> (u64, u64) {
    let ns = ns.max(1);
    (count * 1_000_000_000 / ns, count * bytes * 1_000_000_000 / ns / 1024)
}
// wave15 GW end
