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

    /// Resolves the destination hardware MAC address for a target IPv4 address, routing via the default gateway if remote.
    ///
    /// First queries [`ARP_TABLE`]; on a cache miss, broadcasts an ARP Request and polls the NIC
    /// for up to ~1500 ms waiting for a matching ARP Reply.
    ///
    /// # Arguments
    /// - `target_ip`: Destination 4-byte IPv4 address to resolve.
    ///
    /// # Returns
    /// `Ok([u8; 6])` containing the resolved next-hop hardware MAC address.
    ///
    /// # Errors
    /// Returns `Err` if frame serialization/transmission fails or if the ARP request times out.
    pub fn resolve_mac(&mut self, target_ip: [u8; 4]) -> Result<[u8; 6], &'static str> {
        let next_hop_ip = if self.is_in_subnet(target_ip) {
            target_ip
        } else if self.gateway != [0, 0, 0, 0] {
            self.gateway
        } else {
            target_ip
        };
        self.resolve_next(next_hop_ip)
    }

    /// w23-r: the MAC address of next hop `next_hop_ip` on this card (the routing table chose
    /// it: a gateway, or the destination on the link). See [`Interface::resolve_mac`].
    pub fn resolve_next(&mut self, next_hop_ip: [u8; 4]) -> Result<[u8; 6], &'static str> {
        // w26-d: broadcast and multicast need no ARP
        if let Some(mac) = crate::l2dst::fixed_mac(self.ip, self.subnet_mask, next_hop_ip) {
            return Ok(mac);
        }
        // 1. Check ARP cache table
        if let Some(mac) = ARP_TABLE.lock().lookup_on(self.card, next_hop_ip) {
            return Ok(mac);
        }
        // w26-d: an address that did not answer a moment ago fails at once (a stall per send
        // to an absent host made the supervisor restart the server)
        let now = hydra_rt::sys::uptime_ticks();
        if ARP_MISSES.lock().recent(self.card, next_hop_ip, now) {
            return Err("ARP request timed out: unable to resolve target MAC address");
        }

        // 2. Broadcast ARP Request (frames queued before it go out first)
        nic::flush(self.card);
        let mut arp_buf = [0u8; 28];
        let arp_req = ArpPacket::new_request(self.mac, self.ip, next_hop_ip);
        arp_req.serialize(&mut arp_buf)?;

        let mut eth_buf = [0u8; 64];
        let eth_len = EthernetFrame::serialize(
            EthernetFrame::BROADCAST_MAC,
            self.mac,
            EtherType::Arp,
            &arp_buf,
            &mut eth_buf,
        )?;

        nic::send_frame(self.card, &eth_buf[..eth_len])?;
        nic::flush(self.card);

        // 3. Poll for incoming ARP Reply (frames that arrive meanwhile and are not the reply
        // are dropped, as in the kernel's stack: their senders retransmit). w26-d: for at most
        // a second by the clock (1500 sleeps of "1 ms" were 1500 ticks: 15 s)
        let mut rx_frame = [0u8; 1518];
        let deadline = now + 100;
        while hydra_rt::sys::uptime_ticks() < deadline {
            if let Some(len) = nic::receive_one(self.card, &mut rx_frame) {
                if let Some(frame) = EthernetFrame::parse(&rx_frame[..len]) {
                    if frame.ethertype == EtherType::Arp {
                        if let Some(arp) = ArpPacket::parse(frame.payload) {
                            if arp.opcode == 2 && arp.sender_ip == next_hop_ip {
                                ARP_TABLE.lock().insert_on(self.card, arp.sender_ip, arp.sender_mac);
                                ARP_MISSES.lock().clear(self.card, next_hop_ip);
                                return Ok(arp.sender_mac);
                            }
                        }
                    }
                }
                continue;
            }
            hydra_rt::sys::sleep_ms(1);
        }
        ARP_MISSES.lock().note(self.card, next_hop_ip, hydra_rt::sys::uptime_ticks());

        Err("ARP request timed out: unable to resolve target MAC address")
    }

    /// Encapsulates an IPv4 payload into an Ethernet frame and transmits it over the physical link.
    ///
    /// Resolves the next-hop MAC address via [`Interface::resolve_mac`], constructs the IPv4 header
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
        let dst_mac = match crate::l2dst::fixed_mac(self.ip, self.subnet_mask, dst_ip) {
            Some(m) => m,
            None => self.resolve_mac(dst_ip)?,
        };

        let mut ip_buf = [0u8; 1518];
        let ip_len = Ipv4Packet::serialize(self.ip, dst_ip, protocol, payload, &mut ip_buf)?;

        let mut eth_buf = [0u8; 1518];
        let eth_len = EthernetFrame::serialize(
            dst_mac,
            self.mac,
            EtherType::Ipv4,
            &ip_buf[..ip_len],
            &mut eth_buf,
        )?;

        nic::send_frame(self.card, &eth_buf[..eth_len])
    }

    /// w23-r: sends an IPv4 packet from `src` (0.0.0.0: this card's address) to `dst`
    /// through next hop `next_hop` (the routing table's choice).
    pub fn send_ipv4_via(&mut self, src: [u8; 4], dst_ip: [u8; 4], next_hop: [u8; 4], protocol: IpProtocol, payload: &[u8]) -> Result<(), &'static str> {
        // w26-d: a broadcast or multicast destination is not ARPed (nor sent to the gateway)
        let dst_mac = match crate::l2dst::fixed_mac(self.ip, self.subnet_mask, dst_ip) {
            Some(m) => m,
            None => self.resolve_next(next_hop)?,
        };
        let src = if src == [0; 4] { self.ip } else { src };
        let mut ip_buf = [0u8; 1518];
        let ip_len = Ipv4Packet::serialize(src, dst_ip, protocol, payload, &mut ip_buf)?;
        let mut eth_buf = [0u8; 1518];
        let eth_len = EthernetFrame::serialize(dst_mac, self.mac, EtherType::Ipv4, &ip_buf[..ip_len], &mut eth_buf)?;
        nic::send_frame(self.card, &eth_buf[..eth_len])
    }
}

/// w26-d: addresses whose ARP request went unanswered a moment ago (`l2dst.rs`).
pub static ARP_MISSES: Mutex<crate::l2dst::ArpMisses> = Mutex::new(crate::l2dst::ArpMisses::new());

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
