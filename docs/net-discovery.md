# Network discovery: multicast, mDNS, network printers

Wave 27, group 27-M. Before this wave Hydra's net-server took only IPv4 packets addressed to
its own address (plus DHCP's): no multicast, no broadcast receive, one UDP socket per port
whatever the family, no `IP_PKTINFO`, and lx-net stored `IP_ADD_MEMBERSHIP` like any unknown
option (it "succeeded", nothing joined). avahi-daemon therefore saw nothing, `.local` names
did not resolve, CUPS found no network printer (docs/printing.md, "mDNS (open)"). And when
net-server restarted, every socket it had stayed dead forever: cupsd's listeners answered
`poll` with `POLLERR|POLLHUP` and `accept` with `ENETDOWN` (a busy loop), avahi's sockets
gave `ENETDOWN`.

## Multicast in net-server

| Part | File | What |
|------|------|------|
| Memberships, reports | `net-server/src/mcast.rs` (pure) | The host's memberships per (namespace, interface, group) with a user count; IGMPv3 state-change reports (to 224.0.0.22, `CHANGE_TO_EXCLUDE {}` on join, `CHANGE_TO_INCLUDE {}` on leave, robustness 2, repeats within 1 s), IGMPv3 general and group queries answered (`MODE_IS_EXCLUDE`, random delay within the maximum response time), IGMPv1/v2 querier compatibility (v2 reports to the group, leave to 224.0.0.2, for 400 s after the last old query), MLDv2 (ff02::16, ICMPv6 143) and MLDv1 compatibility (131/132) the same way. No reports for 224.0.0.1, ff02::1 and node-local ff01:: groups (Linux: `igmp_link_local_mcast_reports` is on, so 224.0.0.x groups are reported) |
| Sockets | `mcast.rs` `SockMc` | A socket's memberships (20 at most: `igmp_max_memberships`, `ENOBUFS`; `EADDRINUSE` twice, `EADDRNOTAVAIL` dropping one not joined), `IP_MULTICAST_TTL` (1), `_LOOP` (on), `_IF`, `_ALL` (on), the IPv6 ones |
| Delivery rules | `mcast.rs` `mcast_receivers`, `unicast_receiver`, `bind_conflict` | Linux's: a multicast or broadcast datagram goes to every socket on the port bound to any address or to the destination itself, of the right family, device and connected peer, that joined the group on that interface or has `IP_MULTICAST_ALL` on (`ip_mc_sf_allow`); a unicast one to the best scored socket (exact address, device, connected peer; ties: the latest bind; a `SO_REUSEPORT` group: by source hash). Binds collide as `udp_lib_lport_inuse`: same port, overlapping families (an IPv6-only socket shares with IPv4), addresses and devices, unless both have `SO_REUSEADDR` or both `SO_REUSEPORT` with one owner. Before: one socket per port |
| IPv6 on the link | `net-server/src/ip6.rs` (pure), `mcnet.rs` | The card's link-local address (fe80:: + EUI-64, as lx-net's netlink already reported it), neighbour solicitations for it answered, neighbours learnt (32), MLD queries, echo requests, UDP to and from link-local and multicast addresses (checksummed; the solicited-node group joined for each card). No global IPv6 addresses, no router advertisements, no IPv6 TCP on the wire |
| Glue | `net-server/src/mcnet.rs` | Input: IPv4 multicast of a joined group and broadcasts (limited and directed) to the UDP sockets, IGMP to the table; IPv6 frames (EtherType 0x86DD) to `ip6.rs`. Output: multicast and broadcast UDP out of the interface the socket or the message chose (`IP_MULTICAST_IF`, `IP_PKTINFO`, the bound device, else the route's), with the socket's multicast TTL, and back to local members when `IP_MULTICAST_LOOP` is on (broadcasts always, as Linux's `ip_mc_output`). Reports are sent from the main loop's timer (`mcnet::tick`) |
| NIC filters | drivers | e1000/e1000e were already promiscuous with all-multicast (`RCTL UPE MPE BAM`), usbnet already asked for all multicast; the Wi-Fi driver (rtw88) had `BIT_AM` but an empty multicast hash (`REG_MAR` 0): now all ones. So no per-group filter is programmed: every card takes all multicast and net-server filters by membership |
| Protocol | `src/ipc/protocol.rs` 0x9080..=0x908F | `MSG_NETS_UDP_BIND` (address, port, sharing flags, families, owner, device), `_UDP_MCAST` (join/leave either family; the interface used comes back), `_UDP_SETOPT` (multicast options, connected peer), `_UDP_RECV2` (destination, arrival interface, TTL, the IPv6 source/destination on the link), `_UDP_SEND2` (an IPv6 destination on the link, source, interface, TTL) |

### Firewall hooks (review 1)

Multicast and broadcast IPv4 datagrams go through the namespace's prerouting and input
hooks before delivery (`fwd::local_accept`, the destination the group or broadcast address),
as unicast ones do. IPv6 datagrams on the link go through the input chains of `ip6` and
`inet` tables (`nft::eval::hook6`). Review 2: they are seen as IPv6: network payload loads
read an IPv6 header (`ip6 nexthdr`, `ip6 saddr fe80::/10`, `ip6 daddr` match), `meta nfproto`
says ipv6, `meta protocol` 0x86dd, `ct l3proto` ipv6, so the IPv4-only expressions of an
`inet` table (`ip protocol udp drop`, which nft prefixes with `meta nfproto ipv4`) do not
match them. Limits: IPv6 is not tracked, so `ct state` is always "new" (`ct state
established accept` does not let replies through: add a port rule such as `udp dport 5353
accept`), and `fib`/address-type expressions see IPv4 stand-ins. The rules are looked at only
when an `ip6`/`inet` table has an input base chain (a flag kept with each committed batch);
the IPv4 multicast/broadcast test likewise looks only for prerouting/input base chains, not
for tracked connections. IGMP, MLD and neighbour discovery are not run through the hooks.

### In lx-net

`lx-net/src/mcopt.rs` (pure) reads the option structures as Linux does (`ip_mreq` and
`ip_mreqn`, `group_req`, `ipv6_mreq`, `IP_MULTICAST_IF`'s three forms) and writes the
control messages. `inet.rs` gives: `IP_ADD_MEMBERSHIP`/`IP_DROP_MEMBERSHIP`,
`MCAST_JOIN_GROUP`/`MCAST_LEAVE_GROUP` (both levels), `IPV6_JOIN_GROUP`/`IPV6_LEAVE_GROUP`,
`IP_MULTICAST_IF/TTL/LOOP/ALL`, `IPV6_MULTICAST_IF/HOPS/LOOP/ALL` with Linux's values and
error numbers (`EPROTO` on TCP, `ENODEV` for an unknown interface, `ENOPROTOOPT` reading a
membership option, ...); `IP_PKTINFO` + `IP_TTL` on IPv4 datagrams, `IPV6_PKTINFO` +
`IPV6_HOPLIMIT` on IPv6 ones (`MSG_CTRUNC` when the buffer is too small); `sendmsg` with
`IP_PKTINFO`, `IP_TTL`, `IPV6_PKTINFO`, `IPV6_HOPLIMIT`; IPv6 sources on the link come back as
`fe80::...%scope` and can be sent to; a UDP `bind` goes to net-server with its sharing options
(the old per-port check is gone); `SO_BROADCAST` is needed for a broadcast (`EACCES`). The
memberships are kept in the socket's record (an lx-net restart joins them again).

## Sockets across a net-server restart (decision)

Two choices: make the sockets survive, or make them fail so that the program notices. A
listening or bound socket has nothing on the wire that a restart loses, and the programs
this matters for (cupsd, avahi-daemon, sshd, the KDE daemons) never expect their listeners to
fail: they only spin or log. A TCP connection, though, has state (sequence numbers, the
peer's window) the new net-server cannot have. So:

* **listening TCP sockets, bound TCP sockets, UDP and ping/raw ICMP sockets are made again**
  by lx-net once the new net-server answers (`inet::revive_due`, run by lx-net's main loop
  after `NOTIFY_LX_NET_GONE`): same addresses, ports, sharing options, backlog, multicast
  options and memberships, connected peer, route hint. Until then they look idle (poll: no
  events; `accept`/`recv` wait or `EAGAIN`). The serial log says
  `[lx-net] net-server restarted: N sockets made again, M could not be`. A socket that cannot
  be made again (its port taken meanwhile) stays dead as before (`ENETDOWN`).
* **TCP connections fail**: `ECONNRESET` / `EPIPE`, `POLLERR|POLLHUP`, as a reset peer. The
  program reconnects (CUPS' clients, the browsers) or drops the client (cupsd).

Details (review 1): a socket closed while the round runs is never made again (a `closed`
flag set under its lock); sockets the round has not reached yet keep waiting (the pending
flag is cleared after the round, unless net-server went away again meanwhile); UDP sends and
receives hold the socket's lock over their request, so a handle of the old instance never
reaches the new one (where its number may belong to another socket). A membership whose
interface is not back yet (`ENODEV`) is tried again from lx-net's main loop for 30 s; the
log line counts the sockets waiting for one (`N waiting for an interface to join their
groups`) and, after 30 s, those that could not join again (review 2: tried about once a
second; every restart starts its own 30 s). Not covered: between the restart
and the round (lx-net's next main-loop turn after the new net-server answers, normally well
under a second) another program may bind a port a revived socket had; that socket then
stays dead (`ENETDOWN`, counted as "could not be"). The ports are not reserved meanwhile.

## Test network

QEMU's user network (slirp) carries no multicast between guest and host, and the VM has one
card (Hydra supports one e1000). The VM test (`tests/discovery/vm-discovery.sh`) therefore
puts the VM's card on a tap device in a WSL network namespace (`w27m`, 10.27.0.1/24, no route
out) where `tests/discovery/peer.py` is the LAN: a DHCP server (the VM gets 10.27.0.15), an
HTTP server for the guest script, an mDNS responder for `peer27.local` with an IPP Everywhere
printer (`_ipp._tcp`) and a web service (`_http._tcp`), an mDNS querier that looks up the VM's
name, and a log of what the VM announces (IPv4 and IPv6). The printer is CUPS' own
`ippeveprinter` (Ubuntu's cups-ipp-utils, extracted into the WSL chroot; its DNS-SD off: the
peer announces it). The packages are installed in a first boot on the user network into a
base overlay of the pool (`install-printing.sh`); the test boots fresh overlays of it. The
pool is never booted.

The printer side needs two tricks, both only in the test: `ippeveprinter` wants an Avahi
client even with `-r off` (a private D-Bus with no avahi-daemon on it is enough), and with
`-r off` it listens on the loopback only (peer.py `--forward 8631` carries 10.27.0.1:8631 there;
its `-n peer27.local` resolves through a hosts file bound over the chroot's in a private mount
namespace).

## Bugs found on the way

* `MSG_NETS_UDP_RECV2` first put the datagram's destination in the high half of the first
  reply word: for 224.x.x.x and 255.255.255.255 that word is negative, which the client reads
  as an error number, so every multicast and broadcast datagram, though queued, gave `EAGAIN`
  (IPv6 worked: its pseudo addresses are small). The address is now the low half.
* avahi-daemon binds 5353 first and sets `SO_REUSEADDR`/`SO_REUSEPORT` afterwards
  (`bind_with_warn`); Linux applies them to later binds. lx-net now pushes the sharing options
  to net-server again when they change after the bind (`bind.reuseaddr_after` in the C test);
  before, every other mDNS socket next to avahi got `EADDRINUSE`.
* Multicast options set before the socket had a net-server handle were lost (the handle is
  made at the first bind/send): they are pushed when the handle is made.

## Results

Linux test `tests/linux/mcast_test.c` (Linux's answers in `mcast_expect.h`, WSL2 5.15
root): 128 cases, 128 pass on WSL2 and on Hydra (in the VM, both on the tap LAN).

VM test (`vm-discovery.sh disc`, 2 CPUs, 4 GiB, KVM; one run 257 s):

| Check | before the restart | after `service kill net_server` |
|-------|--------------------|---------------------------------|
| avahi-browse -art sees the peer's printer and web service | OK (1.1 s) | OK (1.1 s) |
| `getent hosts peer27.local` (nss-mdns) | 10.27.0.1 | 10.27.0.1 |
| `avahi-resolve` of the VM's own name | hydra27.local 10.27.0.15 | same |
| the peer resolves hydra27.local by mDNS | 10.27.0.15 | 10.27.0.15 |
| a second socket on 5353 next to avahi receives the LAN's mDNS | 6 datagrams in 6 s | 6 in 6 s |
| `lpinfo --include-schemes dnssd -v` | `dnssd://W27%20Test%20Printer._ipp._tcp.local/...` (2.2 s) | same (2.5 s) |
| `lpadmin -p W27 -m everywhere` (IPP Everywhere PPD from the printer) | OK (23 s) | (queue kept) |
| `lp` a PDF | the page arrives in ippeveprinter's spool | the second page arrives |
| cups-browsed | makes the `W27_Test_Printer` queue itself (implicitclass) | still running |
| cupsd on 127.0.0.1:631 and [::1]:631 | 200 | 200 |

After the restart the serial log says `[lx-net] net-server restarted: 4 sockets made
again, 0 could not be` (cupsd's two listeners, avahi's IPv4 and IPv6 sockets); cupsd,
avahi-daemon and cups-browsed keep running.

KDE's printer settings (print-manager) list the CUPS queues, so the `W27` queue and
cups-browsed's `W27_Test_Printer` show there (not checked on screen in the VM: the test
runs in the Hydra shell without the desktop; on the NUC: System Settings, Printers).

### Boot cost and deploy

Nothing new starts at boot: avahi-daemon, libnss-mdns and cups-browsed come with
`tools/printing/install-printing.sh` (26-D, opt-in; the system manager starts them with the
desktop). avahi-daemon takes about 1.4-1.9 s to come up in the VM, so the packages stay
opt-in. Systems without them boot as before (net-server's multicast part is idle without
members: no reports, no timers due).

### Limits

* No per-group NIC filters: every card takes all multicast and net-server filters.
* IPv6: link-local and multicast UDP only (no global addresses, no router advertisements, no
  TCP over IPv6 on the wire), so IPP to a printer goes over IPv4.
* Source-specific multicast (`IP_ADD_SOURCE_MEMBERSHIP`, `MCAST_JOIN_SOURCE_GROUP`, MSFILTER)
  is not done: those options are still stored without effect, as before this wave; reports
  always say "exclude nothing".
* TCP connections do not survive a net-server restart (by design, above).
* Sending: `IP_PKTINFO`/`IPV6_PKTINFO` sources must be the namespace's own addresses
  (IPv4: `ENETUNREACH`, IPv6: `EINVAL`, as Linux; checked by lx-net and net-server; the
  link-local address of any interface of the namespace with a MAC counts: a second card,
  Wi-Fi, a veth). A multicast TTL or hop limit of 0 reaches local members only; an
  `IPV6_HOPLIMIT` control message of 0 is a hop limit of 0 (-1: the socket's), as Linux.
  IPv6 groups on `lo` (avahi-daemon uses `lo`, a loopback interface) reach local members
  only, from `::1`, as IPv4 ones (before review 2 such sends failed with `ENETUNREACH`,
  logged by avahi as `sendmsg() to ff02::fb failed`).
  Neighbour discovery learns from solicitations from a unicast source with a source
  link-layer option and from advertisements to its own solicitations (a known neighbour
  changes its MAC only with the override flag); MLD queries must come from a link-local
  address with hop limit 1.
