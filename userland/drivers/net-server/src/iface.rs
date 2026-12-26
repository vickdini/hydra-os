//! # net-server: the network interface
//!
//! The interface's configuration (MAC, IPv4 address, mask, gateway, DNS server: DHCP fills
//! them in, see `main.rs`), next-hop MAC resolution over ARP, and IPv4 transmission
//! through the network driver ([`crate::nic`]). Moved here from the kernel's `net/mod.rs`.

use spin::Mutex;

use crate::net::arp::{ArpPacket, ARP_TABLE};
use crate::net::ethernet::{EtherType, EthernetFrame};
use crate::net::ipv4::{IpProtocol, Ipv4Packet};
use crate::nic;

/// Manages the local network interface configuration and packet routing.
///
/// Stores the hardware 48-bit MAC address alongside the assigned IPv4 address, subnet mask,
/// default gateway, and DNS server. Synchronized globally via `GLOBAL_INTERFACE`.
pub struct Interface {
    /// Hardware 48-bit Ethernet MAC address.
    mac: [u8; 6],
    /// Assigned local IPv4 address.
    ip: [u8; 4],
    /// Local IPv4 subnet mask.
    subnet_mask: [u8; 4],
    /// Default gateway router IPv4 address.
    gateway: [u8; 4],
    /// Configured recursive DNS server IPv4 address.
    dns_server: [u8; 4],
    /// wave16 GN: the card it is (`nic::ETH0`, `nic::USB0`, w21-w `nic::WLAN0`).
    card: usize,
}

impl Interface {
    /// Creates a new unconfigured network `Interface` with zeroed addresses and a `/24` default mask.
    ///
    /// # Returns
    /// A newly initialized `Interface` instance suitable for `const` static initialization.
    pub const fn new() -> Self {
        Self {
            mac: [0; 6],
            ip: [0, 0, 0, 0],
            subnet_mask: [255, 255, 255, 0],
            gateway: [0, 0, 0, 0],
            dns_server: [0, 0, 0, 0],
            card: nic::ETH0,
        }
    }

    /// wave16 GN: a new interface of card `c`.
    pub const fn of_card(c: usize) -> Self {
        let mut i = Self::new();
        i.card = c;
        i
    }

    /// wave16 GN: forgets the address, gateway and DNS server (the adapter went).
    pub fn clear(&mut self) {
        *self = Self::of_card(self.card);
    }

    /// wave16 GN: what routing needs of it.
    pub fn view(&self) -> crate::route::CardView {
        crate::route::CardView { present: nic::is_present(self.card), link: nic::link(self.card), ip: self.ip, mask: self.subnet_mask, gateway: self.gateway }
    }

    /// Returns the currently assigned 4-byte IPv4 address of this interface.
    ///
    /// # Returns
    ///
    /// The 4-byte IPv4 address array.
    pub fn ip(&self) -> [u8; 4] {
        self.ip
    }

    /// Returns the 4-byte IPv4 subnet mask of this interface.
    ///
    /// # Returns
    ///
    /// The 4-byte IPv4 subnet mask array.
    pub fn subnet_mask(&self) -> [u8; 4] {
        self.subnet_mask
    }

    /// Returns the 4-byte IPv4 address of the default gateway router.
    ///
    /// # Returns
    ///
    /// The 4-byte default gateway IPv4 address.
    pub fn gateway(&self) -> [u8; 4] {
        self.gateway
    }

    /// w28-f: the card's MAC address (for the wake probe).
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Returns the 4-byte IPv4 address of the configured DNS server.
    ///
    /// # Returns
    ///
    /// The 4-byte DNS server IPv4 address.
    pub fn dns_server(&self) -> [u8; 4] {
        self.dns_server
    }

    /// Sets the card's MAC address (learned from the driver).
    pub fn set_mac(&mut self, mac: [u8; 6]) {
        self.mac = mac;
    }

    /// Assigns the local 4-byte IPv4 address for this interface.
    ///
    /// # Arguments
    /// - `ip`: The 4-byte IPv4 address to assign.
    pub fn set_ip(&mut self, ip: [u8; 4]) {
        self.ip = ip;
    }

    /// Assigns the 4-byte IPv4 subnet mask for this interface.
    ///
    /// # Arguments
    /// - `mask`: The 4-byte subnet mask (e.g., `[255, 255, 255, 0]`).
    pub fn set_subnet_mask(&mut self, mask: [u8; 4]) {
        self.subnet_mask = mask;
    }

    /// Assigns the default gateway router IPv4 address for this interface.
    ///
    /// # Arguments
    /// - `gw`: The 4-byte gateway IPv4 address.
    pub fn set_gateway(&mut self, gw: [u8; 4]) {
        self.gateway = gw;
    }

    /// Assigns the recursive DNS server IPv4 address for this interface.
    ///
    /// # Arguments
    /// - `dns`: The 4-byte DNS server IPv4 address.
    pub fn set_dns_server(&mut self, dns: [u8; 4]) {
        self.dns_server = dns;
    }

    /// Determines whether a target IPv4 address resides within the local subnet.
    ///
    /// Compares the bitwise AND of `self.ip` and `target_ip` against `self.subnet_mask`.
    ///
    /// # Arguments
    /// - `target_ip`: Destination 4-byte IPv4 address to test.
    ///
    /// # Returns
    /// `true` if `target_ip` is on the local link subnet, or `false` if it requires gateway routing.
    pub fn is_in_subnet(&self, target_ip: [u8; 4]) -> bool {
        for i in 0..4 {
            if (self.ip[i] & self.subnet_mask[i]) != (target_ip[i] & self.subnet_mask[i]) {
                return false;
            }
        }
        true
    }

    /// The next hop for `target_ip` without a routing table's choice: the address itself
    /// on the card's subnet, else the default gateway (none: the address itself).
    fn next_hop_of(&self, target_ip: [u8; 4]) -> [u8; 4] {
        if self.is_in_subnet(target_ip) {
            target_ip
        } else if self.gateway != [0, 0, 0, 0] {
            self.gateway
        } else {
            target_ip
        }
    }

    /// w26-d review 1: sends Ethernet frame `frame` (its destination, bytes 0..6, not set yet)
    /// to next hop `next_hop_ip`: at once when its MAC address is known; else the frame
    /// waits in [`ARP_PENDING`] while an ARP request is out, and goes when the answer comes
    /// (`answered_arp`); nothing waits here (before, the whole server polled the card for
    /// the answer up to a second per send). An address that did not answer a moment ago
    /// fails at once.
    fn send_to_hop(&mut self, next_hop_ip: [u8; 4], frame: &mut [u8]) -> Result<(), &'static str> {
        if let Some(mac) = ARP_TABLE.lock().lookup_on(self.card, next_hop_ip) {
            frame[..6].copy_from_slice(&mac);
            return nic::send_frame(self.card, frame);
        }
        let now = hydra_rt::sys::uptime_ticks();
        if ARP_MISSES.lock().recent(self.card, next_hop_ip, now) {
            return Err(ARP_FAILED);
        }
        let mut arp_buf = [0u8; 28];
        ArpPacket::new_request(self.mac, self.ip, next_hop_ip).serialize(&mut arp_buf)?;
        let mut eth_buf = [0u8; 64];
        let eth_len = EthernetFrame::serialize(EthernetFrame::BROADCAST_MAC, self.mac, EtherType::Arp, &arp_buf, &mut eth_buf)?;
        let q = ARP_PENDING.lock().queue(self.card, next_hop_ip, frame.to_vec(), &eth_buf[..eth_len], now, self.gateway);
        match q {
            crate::l2dst::Queued::Request => {
                // (frames queued before it go out first)
                nic::flush(self.card);
                nic::send_frame(self.card, &eth_buf[..eth_len])?;
                nic::flush(self.card);
                Ok(())
            }
            crate::l2dst::Queued::Waiting => Ok(()),
            crate::l2dst::Queued::Full => Err("too many addresses waiting for ARP answers"),
        }
    }

    /// Encapsulates an IPv4 payload into an Ethernet frame and transmits it over the physical link.
    ///
    /// Finds the next hop and its MAC address (`send_to_hop`: ARP without waiting), constructs the IPv4 header
    /// and Ethernet II header, and hands the frame to the E1000 driver.
    ///
    /// # Arguments
    /// - `dst_ip`: Destination 4-byte IPv4 address.
    /// - `protocol`: Encapsulated transport-layer protocol ([`IpProtocol`]).
    /// - `payload`: Transport-layer byte slice to encapsulate.
    ///
    /// # Returns
    /// `Ok(())` when the frame has been queued and transmitted by the NIC.
    ///
    /// # Errors
    /// Returns `Err` if MAC resolution fails, buffers are exceeded, or NIC transmission fails.
    pub fn send_ipv4(
        &mut self,
        dst_ip: [u8; 4],
        protocol: IpProtocol,
        payload: &[u8],
    ) -> Result<(), &'static str> {
        // w26-d: a broadcast or multicast destination is not ARPed (nor sent to the gateway)
        let fixed = crate::l2dst::fixed_mac(self.ip, self.subnet_mask, dst_ip);

        let mut ip_buf = [0u8; 1518];
        let ip_len = Ipv4Packet::serialize(self.ip, dst_ip, protocol, payload, &mut ip_buf)?;

        let mut eth_buf = [0u8; 1518];
        let eth_len = EthernetFrame::serialize(
            fixed.unwrap_or([0; 6]),
            self.mac,
            EtherType::Ipv4,
            &ip_buf[..ip_len],
            &mut eth_buf,
        )?;

        match fixed {
            Some(_) => nic::send_frame(self.card, &eth_buf[..eth_len]),
            None => {
                let hop = self.next_hop_of(dst_ip);
                self.send_to_hop(hop, &mut eth_buf[..eth_len])
            }
        }
    }

    /// w23-r: sends an IPv4 packet from `src` (0.0.0.0: this card's address) to `dst`
    /// through next hop `next_hop` (the routing table's choice).
    pub fn send_ipv4_via(&mut self, src: [u8; 4], dst_ip: [u8; 4], next_hop: [u8; 4], protocol: IpProtocol, payload: &[u8]) -> Result<(), &'static str> {
        // w26-d: a broadcast or multicast destination is not ARPed (nor sent to the gateway)
        let fixed = crate::l2dst::fixed_mac(self.ip, self.subnet_mask, dst_ip);
        let src = if src == [0; 4] { self.ip } else { src };
        let mut ip_buf = [0u8; 1518];
        let ip_len = Ipv4Packet::serialize(src, dst_ip, protocol, payload, &mut ip_buf)?;
        let mut eth_buf = [0u8; 1518];
        let eth_len = EthernetFrame::serialize(fixed.unwrap_or([0; 6]), self.mac, EtherType::Ipv4, &ip_buf[..ip_len], &mut eth_buf)?;
        match fixed {
            Some(_) => nic::send_frame(self.card, &eth_buf[..eth_len]),
            None => self.send_to_hop(next_hop, &mut eth_buf[..eth_len]),
        }
    }
}

/// w26-d review 2: the send error for a next hop that did not answer ARP a moment ago
/// (`stack.rs` makes it `EHOSTUNREACH`).
pub const ARP_FAILED: &str = "ARP request timed out: unable to resolve target MAC address";

/// w26-d: addresses whose ARP request went unanswered a moment ago (`l2dst.rs`).
pub static ARP_MISSES: Mutex<crate::l2dst::ArpMisses> = Mutex::new(crate::l2dst::ArpMisses::new());
/// w26-d review 1: frames waiting for an ARP answer (`l2dst.rs`).
pub static ARP_PENDING: Mutex<crate::l2dst::ArpPending> = Mutex::new(crate::l2dst::ArpPending::new());

/// w26-d review 1: `ip` on card `card` said its MAC address (an ARP reply or request of
/// its own): no longer a miss, and the frames that waited for it go.
pub fn answered_arp(card: usize, ip: [u8; 4], mac: [u8; 6]) {
    ARP_MISSES.lock().clear(card, ip);
    let frames = ARP_PENDING.lock().answered(card, ip, mac);
    for f in frames {
        let _ = nic::send_frame(card, &f);
    }
}

/// w26-d review 1: the waits for ARP answers: requests sent again, and the addresses that
/// did not answer within a second noted as misses (their frames dropped). Called by the
/// main loop's background round.
pub fn arp_tick(now: u64) {
    let due = ARP_PENDING.lock().tick(now);
    for (c, req) in due.resend {
        let _ = nic::send_frame(c, &req);
    }
    for (c, ip) in due.expired {
        ARP_MISSES.lock().note(c, ip, now);
        // w26-d review 2: connections connecting through it fail now (EHOSTUNREACH)
        crate::stack::hop_unreachable(c, ip);
    }
}

/// Global spinlock-protected network interface singleton.
pub static GLOBAL_INTERFACE: Mutex<Interface> = Mutex::new(Interface::new());


// wave16 GN begin: the other cards' interfaces (namespace 0 only)
/// `usb0`'s interface (`GLOBAL_INTERFACE` is `eth0`'s in namespace 0).
pub static USB_IFACE: Mutex<Interface> = Mutex::new(Interface::of_card(nic::USB0));
/// w21-w: `wlan0`'s interface.
pub static WLAN_IFACE: Mutex<Interface> = Mutex::new(Interface::of_card(nic::WLAN0));

/// Card `c`'s interface (namespace 0; `GLOBAL_INTERFACE` is the current namespace's).
pub fn iface(c: usize) -> &'static Mutex<Interface> {
    if c == nic::USB0 {
        &USB_IFACE
    } else if c == nic::WLAN0 {
        &WLAN_IFACE
    } else {
        &GLOBAL_INTERFACE
    }
}

/// Every card's routing view, in priority order.
pub fn views() -> [crate::route::CardView; nic::CARDS] {
    core::array::from_fn(|c| iface(c).lock().view())
}

/// The card a packet to `dst` leaves by (namespace 0): `eth0` when no card has an address.
pub fn route(dst: [u8; 4]) -> usize {
    crate::route::route(&views(), dst).unwrap_or(nic::ETH0)
}

/// The card a packet from `src` to `dst` leaves by (namespace 0; see `route::route_from`).
pub fn route_from(src: [u8; 4], dst: [u8; 4]) -> usize {
    crate::route::route_from(&views(), src, dst).unwrap_or(nic::ETH0)
}

/// The card the default route goes through, if any card has an address (w23-r: the
/// routing table's default route in use; without one, wave 16's choice).
pub fn default_card() -> Option<usize> {
    let v = views();
    TABLE.lock().default_route(&v).map(|r| r.card).or_else(|| crate::route::default_card(&v))
}
// wave16 GN end

// w23-r begin: the routing table (namespace 0; `rtable.rs`)
/// The user's routes and the derived routes they deleted.
pub static TABLE: Mutex<crate::rtable::Table> = Mutex::new(crate::rtable::Table::new());

/// The route to `dst` (`oif`: only that card's routes).
pub fn lookup(dst: [u8; 4], oif: Option<usize>) -> Result<crate::rtable::Hit, i64> {
    let v = views();
    TABLE.lock().lookup(&v, dst, oif)
}

/// The route for a packet from `src` to `dst` (see `rtable::Table::lookup_from`).
pub fn lookup_from(src: [u8; 4], dst: [u8; 4]) -> Result<crate::rtable::Hit, i64> {
    let v = views();
    TABLE.lock().lookup_from(&v, src, dst)
}

/// Whether `ip` is the address of one of the cards.
pub fn is_card_addr(ip: [u8; 4]) -> bool {
    ip != [0; 4] && (0..nic::CARDS).any(|c| iface(c).lock().ip() == ip)
}
// w23-r end
