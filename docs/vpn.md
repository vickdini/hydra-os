# VPN modes: Off, Private VPN, Tor (wave 28, group 28-V)

Hydra can send a computer's traffic through a **private VPN** (WireGuard or OpenVPN, from the
user's own configuration file) or through **Tor** (every TCP connection of the system, DNS too,
with a choice of exit country). A **kill switch** keeps anything else from leaving by the
network card, and a **status check** shows the address and country that websites see.

| Piece | Where |
|---|---|
| `/dev/net/tun` (10:200) | kernel `src/compat/linux/chardev.rs` routes the device to lx-net; node in `devices.rs` |
| tun object, ioctls, Tor redirect | `userland/drivers/lx-net/src/tun.rs` (kind `LX_OBJ_KIND_TUN` 78) |
| tun/tap interfaces, framing, GSO | `userland/drivers/net-server/src/tun.rs` (vnet links `KIND_TUN` 5 / `KIND_TAP` 6) |
| policy routing (`ip rule`), tables | `net-server/src/policy.rs`, `vnet.rs` (`Route::table`), `netns.rs` (`pick`) |
| kill switch / Tor egress policy | `net-server/src/egress.rs`, `MSG_NETS_EGRESS`; tool `userland/hydra-vpn/hydra-vpnctl.c` |
| rtnetlink: rules, tables, tun links | `lx-net/src/rtrule.rs`, `rtroute.rs`, `rtnl.rs` |
| user tools | `tools/vpn/`: `hydra-vpn`, `hydra-vpn-switch` (+ `.desktop`), `hydra-tor-ctl`, `hydra-vpn-import` (config checks), `hydra-vpn-resolve` (server lookups), `hydra-vpn-notify` (+ `.desktop`), `resolvconf`, `openvpn-dns`, `install-vpn.sh` (+ `hydra-vpn-boot.service`, polkit rule) |
| tests | `tests/host-w28-v` (host), `tests/linux/tun_test.c` (`esp/bin/tun_test.elf`), `tests/vpn/vm-vpn.sh` (VM, peers in WSL namespaces) |

Messages (`src/ipc/protocol.rs`, w28-v block): `MSG_NETS_TUN_OPEN..TUN_INFO` 0x90A0-0x90A5,
`MSG_NETS_RULE` 0x90A6, `MSG_NETS_EGRESS` 0x90A7; `MSG_NETS_SOCK_ROUTE` a[3] and
`MSG_NETS_TCP_CONNECT` carry a socket's mark; `MSG_NETS_ROUTE_GET` a[0] bits 32..63 the mark.

## /dev/net/tun

A program opens `/dev/net/tun` (anyone may: mode 0666) and attaches it with `TUNSETIFF` to a
tun (IP packets) or tap (Ethernet frames) interface in its network namespace. Making one
needs `CAP_NET_ADMIN` there; a persistent interface may be attached by its owner
(`TUNSETOWNER`) or group (`TUNSETGROUP`) too.

- Flags: `IFF_TUN`, `IFF_TAP`, `IFF_NO_PI`, `IFF_VNET_HDR`, `IFF_TUN_EXCL`, `IFF_NO_CARRIER`;
  names with `%d` or empty (`tun0`, `tap0`). `IFF_MULTI_QUEUE` (and `ATTACH`/`DETACH_QUEUE`,
  `NAPI`) is refused with `EINVAL`, so programs fall back to one queue.
- ioctls: `TUNGETFEATURES`, `TUNSETIFF`, `TUNGETIFF`, `TUNSETPERSIST`, `TUNSETOWNER`,
  `TUNSETGROUP`, `TUNSETLINK`, `TUNSETOFFLOAD` (`CSUM`, `TSO4`, `TSO6`, `TSO_ECN`; UDP
  offloads are refused, as on Linux before 6.2), `TUNGET/SETVNETHDRSZ`, `TUNSET/GETVNETLE`,
  `TUNGET/SETSNDBUF`, `TUNSETCARRIER`, `TUNSETTXFILTER` (accepted), `SIOCGIFHWADDR`
  (`ARPHRD_NONE` for tun, the MAC for tap). `TUNSETQUEUE`, filters: `EINVAL`.
- `read`/`readv`: one packet per call (cut to the buffer), with the packet information header
  unless `IFF_NO_PI` and a zeroed virtio-net header with `IFF_VNET_HDR`; blocking reads wait in
  the kernel on the handle's readiness word (no hop through lx-net's main thread).
- `write`/`writev`: one packet; with `IFF_VNET_HDR` a checksum the program left partial
  (`NEEDS_CSUM`) is completed and a TCPv4 GSO packet (wireguard-go writes up to 64 KiB) is cut
  into segments in net-server (`tso_segments`). A write larger than lx-net's window to
  net-server is split at a segment boundary first (`split_gso`). A 0-byte write answers
  `EINVAL` while the interface is up and `EIO` while down (wireguard-go's up/down probe).
- `poll`: always writable; readable while packets wait; `POLLERR` once the interface was
  deleted (`ip link del`), when reads fail with `EBADFD`.
- The interface is an ordinary link for `ip`/rtnetlink: addresses, routes, MTU, up/down,
  `ip -d link` shows `tun`; `ip link set wg0 netns X` moves it (the program's descriptor stays
  attached). Closing the last descriptor deletes it unless persistent. In another network
  namespace it lives in that namespace's stack.

Copies per packet: the program's bytes go once into the shared window to net-server and are
parsed there in place (one copy into the stack's packet); outgoing packets are built once,
queued, and copied once into the window (batched: one request takes every waiting packet,
lx-net hands them out one per `read`). Not done: IPv6 on tun links (dropped: Hydra routes no
IPv6), IPv4 fragments (dropped), multi-queue, UDP GSO.

## Policy routing and marks

VPN tools route by firewall mark. net-server keeps `ip rule` lists per namespace (default
`0 local`, `32766 main`, `32767 default`) and numbered tables holding virtual links' routes;
the main table weighs the cards' routes against the links' by prefix length (OpenVPN's
`def1` 0/1 + 128/1 beat the card's default, the card's subnet beats them). A socket's
`SO_MARK` reaches net-server (UDP/ICMP routing hints, TCP connects), so wg-quick's full tunnel

```
32764: from all lookup main suppress_prefixlength 0
32765: not from all fwmark 0xca6c lookup 51820
51820: default dev wg0
```

sends everything but wireguard-go's own (marked) UDP packets into the tunnel, while the LAN's
more specific routes stay. `ip route get ... mark N` answers with the rules too. wg-quick's
firewall part (an anti-spoofing raw rule and connmark rules for the replies of its marked
packets) is not needed on Hydra, where the mark is the socket's and routes both ways; `hydra-vpn`
runs wg-quick with `tools/vpn/wg-quick-fw` first in its PATH (as `nft`, `iptables-restore`,
`ip6tables-restore`, `sysctl` for `src_valid_mark`), so those steps succeed without changing the
system's firewall. The anti-spoofing rule is the part left out. IPv6 rules,
addresses and routes on tun links are accepted and dropped. The routes' MSS follows the
route's MTU (a 1420-byte tunnel gets 1380-byte segments).

## The kill switch and Tor mode (egress policy)

`hydra-vpnctl set` (root, first namespace; private ioctls `HYDRA_TUNSETEGRESS` 0x410054F0 /
`HYDRA_TUNGETEGRESS` 0x810054F1 on `/dev/net/tun`) gives net-server a policy: mode (off, vpn,
tor), kill switch, LAN allowed, up to 4 marks and 16 destinations (ip/prefix, protocol, port)
that may leave by a card. With the kill switch on, every other packet the routing chooses a
card for is refused (`EPERM` to the program, as Linux's nftables reject would); packets into a
tunnel are not affected. Replies of accepted TCP connections (SSH into the machine) pass.

- **Private VPN**: the marks are wg-quick's fwmark; the destinations are the VPN servers
  (WireGuard endpoints, OpenVPN `remote`s, resolved before the switch is on).
- **Tor**: lx-net sends every TCP `connect` of users other than Tor's (`debian-tor`) in the
  first namespace to Tor's `TransPort` (127.0.0.1:9040) instead, and keeps the original
  destination, which Tor reads with `getsockopt(SOL_IP, SO_ORIGINAL_DST)` (the client's
  `getpeername` shows the original too). Tor's own sockets get the mark `0x48595452`, which
  the policy lets out. `/etc/resolv.conf` points at Tor's `DNSPort` (127.0.0.1:53), so names
  resolve through Tor; any other DNS (UDP to 8.8.8.8) is refused by the kill switch, as is every
  UDP packet Tor cannot carry. IPv6 has no route at all. `.onion` names resolve to addresses
  of `VirtualAddrNetworkIPv4 100.64.0.0/10` (Tor's automap) and their connections are
  redirected like the others. The LAN (RFC 1918, link-local) is reached directly when allowed
  (default), so printers and SSH keep working.

The LAN exception never covers DNS (ports 53 and 853 to a LAN address are refused while the
kill switch is on), so names cannot leak to the router's resolver. `hydra-vpn`'s own lookups
of VPN server names (`hydra-vpn-resolve`) use the mark `0x48595253` ("HYRS"), which the policy
lets out for DNS only (ports 53/853; review 2). IPv6 link-local DNS (`[fe80::...]:53`) is
refused like the IPv4 LAN's. When a VPN gives no DNS servers, `hydra-vpn` sets 1.1.1.1 and 9.9.9.9
through the tunnel instead of the LAN resolver.

**Failing closed.** net-server keeps the policy in memory, and lx-net keeps the last record it
set: when the watchdog restarts net-server, lx-net replays its journal and sets the policy
again before any new socket is used and before the journal's links and routes (log line
`[lx-net] net-server restarted: the egress policy (kill switch) set again`). A restarted lx-net
takes the policy net-server holds (`[lx-net] started: net-server's egress policy (kill switch)
kept for its restarts`), so lx-net's restart followed by net-server's keeps it too. `hydra-vpn` checks every `hydra-vpnctl set`; when one fails, or a
mode switch fails, it blocks the card (`fail_closed`) instead of leaving the old policy.
Switching modes or starting a tunnel from a blocked state first sets a blocked policy that lets
only the new servers out, then starts the tunnel. Tor mode always has the kill switch.

**After a restart** the unit `hydra-vpn-boot.service` (`hydra-vpn boot`) restores the last
choice: Off stays off; with the kill switch on (or Tor, or a blocked state) it blocks the card
first, then connects again (6 tries, 20 s apart). The seconds of boot before the unit runs are
not covered (net-server starts with no policy). Every command that changes something holds
`/run/hydra-vpn.lock` and counts up `/run/hydra-vpn.gen`; the boot retries hold the lock per
attempt and stop as soon as the count moved, so a choice made meanwhile (Off included) wins.
A boot that gives up is shown by `hydra-vpn status` (`at boot: ... did not connect`), the
switch, and a notification at login (`hydra-vpn-notify`, XDG autostart).

**Other checks in net-server**: packets written to a tun device with a source or destination
in 127/8 or 0/8 (or a multicast source) are dropped (no reaching local services through a
tunnel); forwarded TCP SYNs into a link with an MTU under 1500 get their MSS clamped; GSO
packets from a tun with a TCP or IP header shorter than 20 bytes are refused (`EMSGSIZE`); a
source that is one of the namespace's own addresses is dropped too. As
on Linux, a user may make a tun in a network namespace of their own user namespace
(`unshare -Urn`): an `ioctl` on a network service's object carries the caller's capabilities
over its own namespace (only a tun's: Bluetooth's HCI checks hold over the host's namespace).
Not done:
replies from published container ports pass a kill switch only for LAN clients (would need
connection tracking direction at route time; it fails closed).

## Using it

```
sudo bash tools/vpn/install-vpn.sh            # packages + tools (see below)
hydra-vpn wg up ~/Downloads/provider.conf      # WireGuard (kept as /etc/wireguard/provider.conf)
hydra-vpn openvpn up ~/Downloads/provider.ovpn # OpenVPN (kept in /etc/openvpn/client)
hydra-vpn tor on --country de                  # Tor, exits in Germany
hydra-vpn tor country any
hydra-vpn status --check                       # mode, policy, public address and country
hydra-vpn killswitch on|off [--block-lan]
hydra-vpn down                                 # the tunnel down (the kill switch stays)
hydra-vpn off                                  # everything off
```

The desktop switch is **Network Privacy (VPN / Tor)** in the application menu
(`hydra-vpn-switch`, KDE dialogs): Off / Private VPN / Tor, the exit country (with the number
of exit relays per country from Tor's consensus), the kill switch, and "Check my address".
It runs `hydra-vpn` through pkexec. The polkit rule of `install-vpn.sh` lets the active local
desktop user (group sudo) run a fixed list of commands without a password (status, off, down,
Tor on/off/country, kill switch, `up` of an already kept configuration, credentials); anything
else, imports in particular, asks for an administrator password.

**Imports** (`hydra-vpn wg|openvpn import FILE`, `hydra-vpn-import`): the file is read as the
calling user (pkexec's or sudo's caller, not root: it must be readable by you), referenced files (keys, certificates) are inlined, and only an
allowlist of directives is kept: WireGuard `PreUp/PostUp/PreDown/PostDown` are refused;
OpenVPN scripts, plugins, `up`/`down`, `management` and file paths other than inline blocks are
refused, and `user`/`group`/`block-outside-dns` are commented out. Lines are read as OpenVPN
reads them: a control character, a line of 254 bytes or more, or a line in an inline block
that starts with `</` but is not exactly its closing tag is refused (review 2). `auth-user-pass`
passwords are asked by the switch and kept as `NAME.auth` (mode 600); a server's
`AUTH_FAILED` forgets them (the switch asks again), and an import under the same name drops
the old ones.

**Exit country.** `ExitNodes {cc}` + `StrictNodes 1` in Tor's configuration, applied by
`SIGHUP` and `SIGNAL NEWNYM` (new circuits). It applies to normal sites only: they see an exit
relay in that country. `.onion` services are reached inside Tor without an exit, so the country
does not matter for them. A country with few exit relays makes circuits slow or impossible;
`hydra-vpn` then says so ("Tor could not build a circuit through an exit relay in "xx" (N exit
relays there ...)") and the kill switch keeps blocking until another country or Off is chosen.

**Firefox**: Tor mode writes `/usr/lib/firefox/defaults/pref/hydra-tor.js`
(`network.dns.blockDotOnion=false`, `network.trr.mode=5`: names through the system resolver,
i.e. Tor) and removes it when Tor mode ends; Firefox reads it at its next start.

**DNS of VPNs**: `tools/vpn/resolvconf` (installed as `/usr/local/sbin/resolvconf`) is the part
of resolvconf(8) that wg-quick (`DNS =`) and the OpenVPN script (`dhcp-option DNS`) use: the
VPN's servers replace `/etc/resolv.conf` while it is up; the earlier file comes back after.

**Your own configuration files** stay on your computer (`/etc/wireguard`, `/etc/openvpn/client`,
mode 600); nothing of them is in the repository or the logs.

## WireGuard: why wireguard-go first

(a) **Userspace wireguard-go over `/dev/net/tun`** (Ubuntu's `wireguard-tools` +
`wireguard-go`): chosen and done. wg-quick tries `ip link add type wireguard`, gets
`EOPNOTSUPP` (Hydra has no kernel WireGuard) and starts wireguard-go; `wg` talks to it over its
UAPI socket (`/var/run/wireguard/wg0.sock`). Everything is Ubuntu's own code (MIT/GPL-2
packages used as programs, nothing copied into Hydra), works with every provider's `.conf`,
and needed only generic pieces Hydra lacked (tun, rules, marks, tables, resolvconf) that
OpenVPN and Tor use as well. Cost: one more process and a copy through the tun window per
packet; GSO (TSO writes cut in net-server) keeps the per-packet overhead of bulk TCP low.

(b) **A native WireGuard in Rust** (follow-up design, not done): a `wg-server` ring-3 service,
or a module of net-server, implementing the Noise IK handshake, ChaCha20-Poly1305 transport,
cookies and timers (boringtun, BSD-3-Clause, may be ported with its notice; no GPL-2 code).
It would appear as a `wireguard` link (rtnetlink `IFLA_INFO_KIND`) and answer the WireGuard
generic netlink family (`WG_CMD_GET_DEVICE`/`SET_DEVICE`), so `ip link add type wireguard`,
`wg` and NetworkManager's own WireGuard work without wireguard-go. Packets would stay inside
net-server (no tun window). Steps: genetlink family registry in lx-net; the crypto crate
(`no_std`, constant-time, test vectors from the WireGuard paper); the device and peers in
net-server with the UDP socket on the stack's side; then rtnetlink/genetlink glue. Worth it
when the tun path's throughput is the limit (measure first).

## Per-app VPNs: how this design extends

Backlog (2026-12-26, not built in wave 28): a VPN (private or Tor) for all programs, or for one
program or a subset, and different programs on different VPNs at once (a browser through Tor,
another app through WireGuard, the rest direct). Nothing above assumes one global tunnel:

- **Tunnels are ordinary links**, any number at once (`wg0`, `tun0`, ...), each with its own
  routes in a numbered table. Routing already picks by rule and mark, so a per-app VPN is a
  rule `fwmark M lookup T` plus a way to give the app's sockets mark M.
- **Selecting the apps**: two routes that cost about the same, both fitting what exists:
  (1) a **network namespace per VPN** (the tunnel moved into it, as the `wg` VM test does;
  wireguard-go's UDP socket stays outside) and the apps started in it (`hydra-vpn run --via
  wg0 -- firefox`, a setns wrapper). Namespaces already have their own stack, routes, rules
  and `/etc/resolv.conf` view through the mount namespace, so DNS is per namespace for free.
  (2) a **mark per cgroup** (systemd scope per app): lx-net would stamp the cgroup's mark as it
  stamps `SO_MARK` today (`tun::mark_for` is the one place that chooses a socket's mark), and a
  rule sends that mark to the VPN's table. DNS then needs a per-mark resolver address (the VPN's
  DNS reached through its own table).
- **Tor per app**: the redirect test `tun::tor_target` is per (namespace, uid) today; it would
  take a namespace or cgroup selector instead of "everything in namespace 0".
- **Kill switch per tunnel**: the egress policy is one record today (`netns::EGRESS`, checked
  in one place, `card_ok`, where a packet would leave by a card). Per-app means a map of such
  records keyed by namespace or mark, looked up at that same check; the record format
  (`NETS_EGRESS_RECORD`) stays, with a key in front.
- **Global state to split later**: `hydra-vpn`'s `/run/hydra-vpn` state and `/etc/hydra/vpn.conf`
  hold one mode; they become one entry per profile (name, kind, apps, kill switch). The desktop
  switch keeps "Off / Private VPN / Tor" as the all-programs case.

## Tests

- Host: `tests/host-w28-v` (framing, virtio headers, GSO cutting, tap ARP, the tun registry,
  rules incl. wg-quick's, tables, the egress policy, rule encodings).
- VM: `tests/linux/tun_test.c` (esp/bin `tun_test.elf`, in `scratch/run_suite.py`) and
  `tests/vpn/vm-vpn.sh [base] tun sec wg ovpn tor switch nsrestart` (needs WSL as root; a WireGuard peer
  (kernel WireGuard) and an OpenVPN server in WSL network namespaces, removed afterwards;
  test keys per run, deleted with the run).
  Results 2026-12-26 (KVM VM, QEMU user network): tun_test 75/75; base 9/9; wg 29/29 (split
  tunnel, full tunnel with DNS and kill switch, a namespace, 2 MB intact); ovpn 11/11 (def1,
  pushed DNS, 2 MB intact); tor 20/20 (stub plumbing: SO_ORIGINAL_DST, DNSPort, .onion
  automap, UDP/IPv6 blocked; then the real Tor network through the VM's NAT: IsTor true,
  an .onion site answered, exit country de checked by check.torproject.org + GeoIP, "aq"
  gave the clear error).
  Review 1 (2026-12-26, same VM): tun_test 80/80 (adds K3 martians, K1: a crafted GSO write
  with TCP data offset 0 from `unshare -Urn` is refused with EMSGSIZE and lx-net lives);
  sec 20/20 (hostile WireGuard/OpenVPN directives refused, imports read as the caller, the
  polkit rule, the boot unit); wg 30/30 (+ K4: no UDP to the LAN resolver); ovpn 11/11;
  tor 21/21 (+ K4; exit de checked against the request); switch 25/25 (armed/blocked,
  marked resolver while blocked, blocked→OpenVPN→WireGuard→Tor→OpenVPN→Tor→WireGuard, Tor
  forces the kill switch, failed switches fail closed, `hydra-vpn boot` restores WireGuard
  with the kill switch and drops stale Firefox prefs); nsrestart 7/7 (kill switch set,
  `service kill net_server`, the watchdog's restart, policy back and still blocking: log
  lines checked by the host side).
  Review 2 (same VM): tun 80/80 (V2's HCIDEVDOWN check is skipped there: no Bluetooth in the
  VM); sec 25/25 (+ W1: both bypasses, a payload in a referenced ca.crt, and
  `tests/vpn/import_fuzz.py`'s 398 variants all refused; W3: an import forgets old
  credentials); wg 30/30; ovpn 11/11; tor 21/21; switch 31/31 (+ W2: Off during the boot
  retries wins; W7: a boot that gives up is shown); nsrestart 9/9 (+ V1: lx-net killed, then
  net-server: the policy stays; V4: `[fe80::2%eth0]:53` refused, `:5355` sent). Host:
  host-w28-v 21/21 (+ V3 odd-offset MSS checksum, V4/V7).
- Not tested in a VM: plasma-nm/NetworkManager import of WireGuard/OpenVPN profiles (hydra-nm
  has no VPN connection types yet; the desktop switch `hydra-vpn-switch` is the UI), Firefox
  itself in Tor mode (the prefs are written; checked on the NUC).

## NUC test (over SSH)

```
tools/vpn/nuc-install-vpn.sh -k KEY HOST      # ends NUC-VPN-INSTALL-OK
ssh NUC sudo hydra-vpn tor on --country any   # "Tor mode is on (exit country: any)"
ssh NUC hydra-vpn status --check              # "IsTor"/exit IP + country
ssh NUC sudo hydra-vpn tor country de         # "exit now <ip> de"
ssh NUC sudo hydra-vpn off                    # "mode: off" in status
```

At the screen: Network Privacy (VPN / Tor) from the menu, Tor, a country; Firefox opens
check.torproject.org ("Congratulations") and an .onion site. A WireGuard or OpenVPN file of
the user's own provider is copied by the user to the NUC (never into the repository) and
started with `sudo hydra-vpn wg up FILE` / `openvpn up FILE`.
