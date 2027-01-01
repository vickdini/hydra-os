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

## Per-app VPNs (wave 29, group 29-P)

A VPN or Tor for **one program or a chosen set**, several at once, next to the
all-programs mode above: e.g. Firefox through Tor, a game through WireGuard country A, a work
tool through OpenVPN, everything else direct (or through the all-programs VPN).

### Design: a network namespace per tunnel

Two ways were weighed (backlog note of wave 28): a mark per cgroup (lx-net stamps the mark of
the program's systemd scope, a rule sends it to the tunnel's table) or a **network namespace
per tunnel**. Chosen: the namespace, because

- Hydra's net-server already gives every namespace its own stack, links, routes and rules,
  and a namespace has no way to a network card at all (`netns::pick`: only the first
  namespace has the cards' table). A program in a tunnel's namespace can only use the
  tunnel's link: **the per-tunnel kill switch is the namespace itself.** When the tunnel is
  down, reconnecting or its daemon died, the programs get `ENETUNREACH`/connection refused,
  never the direct path or another tunnel; nothing needs to be checked per packet.
- Children inherit it (fork/exec keep the namespace), whatever they are; a cgroup mark would
  need the kernel to pass the caller's cgroup to lx-net (the `LxCall` has none) and per-mark
  DNS.
- DNS per tunnel comes with a mount namespace: the program sees an `/etc/resolv.conf` with
  the tunnel's servers only (a bind mount), as `ip netns exec` does with `/etc/netns`.
- IPv6: Hydra routes none; the namespace has no IPv6 route, so nothing leaks.
- It is what Linux users do for per-app VPNs (WireGuard's "netns" pattern, vopono,
  namespaced-openvpn), so the tools behave as documented elsewhere.

How each kind is built (`tools/vpn/hydra-vpn-tunnels`, state in `/run/hydra-vpn/apps/NAME`):

| Kind | In the first namespace | In the tunnel's namespace |
|---|---|---|
| holder | `hydra-vpn-hold NAME` (`unshare --net` + `sleep`; Hydra's first mount namespace takes no `/run/netns` mounts, so the namespace is named by `/proc/PID/ns/net`; its `net:[N]` is kept and checked before each use) | `lo` up |
| `wg` | `wireguard-go hv-NAME`, `wg setconf` (the kept config without wg-quick's keys), `wg set fwmark APP_MARK`; its UDP socket stays here | `hv-NAME` moved in: address, MTU, a route per `AllowedIPs` (`0.0.0.0/0`: default) |
| `openvpn` | `openvpn --dev hv-NAME --ifconfig-noexec --route-noexec --mark APP_MARK --up hydra-vpn-appup --up-restart` | the up script moves `hv-NAME` in: address, MTU, default route; pushed DNS (again after each reconnect) |
| `tor` | veth `hvt-NAME` 10.201.N.1/30; a Tor of its own (user `debian-tor`, `TransPort`/`DNSPort`/`SocksPort` on 10.201.N.1, control port 9160+N, data in `/var/lib/hydra-vpn-tor/NAME`, own exit country) | `eth0` 10.201.N.2/30, no default route; `hydra-vpnctl nsredir 10.201.N.1:9040`: lx-net makes every TCP connection of the namespace to Tor's `TransPort` (`lx-net/src/appns.rs`, `tun::tor_target`), DNS to 10.201.N.1 |

- **Several tunnels at once**: one namespace, interface, daemon (and Tor) each; their names
  and /30s do not collide (up to 64 Tor tunnels).
- **The tunnels' own packets** (wireguard-go's and OpenVPN's UDP/TCP to their servers) carry
  the mark `APP_MARK` 0x48594150 ("HYAP"); a per-app Tor's relay connections are Tor's user's
  and get `TOR_MARK` (lx-net now gives Tor's user that mark whenever the policy lists it, in
  any mode). `hydra-vpn` adds both to every all-programs policy, so the all-programs kill
  switch (blocked, a VPN, Tor) never blocks a per-app tunnel's own traffic.
- **What "all programs" means now**: the mode of the first namespace (Off, Private VPN, Tor,
  kill switch: as before) applies to every program **not** bound to a tunnel. A per-app
  tunnel's outer packets follow the first namespace's routing: with the all-programs mode
  off they go by the card; with an all-programs VPN they go inside it (VPN over VPN: the
  program's exit is its own tunnel's); with Tor for all programs, per-app WireGuard/OpenVPN
  packets (UDP) go by the card (Tor cannot carry them) through the kill switch's
  `APP_MARK` exception.
- **The Tor redirection** is set from inside the namespace by root of the first user
  namespace with `CAP_NET_ADMIN` (`HYDRA_TUNSETNSREDIR` 0x400854F2 / `HYDRA_TUNGETNSREDIR`
  0x800854F3 on `/dev/net/tun`, 8 bytes: address, port), never for the first namespace,
  forgotten when the namespace goes (`LX_NOTE_NETNS`). Not redirected: loopback, the
  namespace's own address and 10.201.N.1 itself (Tor's `SocksPort`). Original destinations
  are now kept by the client's address and port, so Tor mode's and the tunnels' connections
  do not mix (`SO_ORIGINAL_DST`, `getpeername`). An lx-net restart forgets the redirection:
  the tunnel's programs then have no network (the namespace has only the /30) until
  `hydra-vpn tunnel up NAME` again.
- **Running a program**: `hydra-vpn run --via NAME -- PROG` asks for root (pkexec in a
  desktop session, else sudo; the polkit rule lets the active local desktop user of group
  `sudo` enter a defined tunnel and bring tunnels up and down without a password; any other
  user gets an administrator's prompt at each bound start (review 2: polkit's
  `auth_admin_keep` keeps it a few minutes); adding or removing a tunnel, which
  changes every user's bound programs, asks for an administrator's password), brings the
  tunnel up if it is defined and down, then `nsenter --net` + `unshare --mount` +
  `hydra-vpn-exec`: the tunnel's DNS (below), then `setpriv` to the caller (pkexec's/sudo's
  uid, its groups, no capabilities) with a fixed list of the session's variables (display,
  D-Bus, locale, XDG; `HYDRA_VPN_TUNNEL=NAME`), in the caller's folder (`--cwd`; their HOME
  if they cannot enter it). Path sockets (Wayland, X11's `/tmp/.X11-unix`, the session bus,
  PipeWire) work across namespaces.
- **The tunnel's DNS** (`/run/hydra-vpn/apps/NAME/dns/resolv.conf`): when `/etc/resolv.conf`
  points into a folder of its own (`/run/resolvconf`; systemd-resolved's
  `/run/systemd/resolve/stub-resolv.conf`, for which the file is first copied into the `dns`
  folder under that name too), the tunnel's `dns` folder is mounted
  over that folder in the program's mount namespace, so resolvconf replacing the system's
  file by a rename does not undo it (review 1: a bind mount of the file itself would go with
  the rename: seen in the VM); a plain `/etc/resolv.conf` file (Hydra's own layout, which
  hydra-vpn's resolvconf and the Linux root's setup write in place) gets a file bind, which a
  rewrite in place keeps; a tool that replaced that plain file by a rename would undo it for
  programs already running.
- **Who may look**: `hydra-vpn tunnel list`/`status` work for every user: a tunnel is up when
  its holder (`hydra-vpn-hold-NAME`, root's) and its daemon (wireguard-go/openvpn root's, tor
  debian-tor's) run, checked from `/proc/PID/status` and `cmdline` (and, as root,
  `/proc/PID/exe` and the namespace); a pid file that names another program counts as gone and
  is never killed. Counters are shown to root only.

Limits: a program that hands its work to an instance already running outside the tunnel
(a KDE app's single-instance D-Bus hand-off, an app started by D-Bus activation) would run
outside. `hydra-vpn run` therefore gives Firefox (`--profile ~/.mozilla/hydra-vpn/NAME`;
review 2: no `--no-remote`, Firefox's remoting is keyed by profile, so a second start
through the same tunnel opens a window in the tunnel's instance and a start outside goes to
the normal one) and Chromium/Chrome/Brave (`--user-data-dir`) a profile of
their own per tunnel, and refuses known single-instance programs (KDE's Dolphin, Kate,
Okular, ..., Thunderbird, LibreOffice (its programs all run as `soffice.bin`), chat apps,
Steam: the list in hydra-vpn-tunnels) while one runs outside the tunnel (the message in the
terminal and in "Run through VPN..."'s dialog); for other programs it prints a note when one
already runs elsewhere. The program is found past `env`, its options and `VAR=val` words
(`Exec=env X=1 app` entries), and under `sudo hydra-vpn run` the checks and the browser
profile are the invoking user's (`SUDO_UID`/`PKEXEC_UID`); `.local` names are
still answered by Avahi (a path socket) from the LAN. The program's mount namespace is
private: drives mounted after its start are not seen by it. Root inside a tunnel can leave it
(as anywhere); the user's programs cannot (no `CAP_NET_ADMIN`, `ip route add` refused).

### Using it

```
hydra-vpn wg import ~/Downloads/provider-de.conf     # kept configurations, as before
hydra-vpn tunnel add game wg provider-de             # a tunnel with a kept WireGuard file
hydra-vpn tunnel add work openvpn office             # ... or OpenVPN
hydra-vpn tunnel add tor tor de                      # ... or a Tor of its own (exit country)
hydra-vpn run --via tor -- firefox --new-instance -P tor
hydra-vpn run --via game -- steam                    # at the same time
hydra-vpn tunnel up|down|remove NAME
hydra-vpn tunnel list                                # every tunnel, its DNS, counters, programs
hydra-vpn status                                     # the all-programs mode + the tunnels
hydra-vpn apps add firefox.desktop tor [--user]      # the menu entry always uses the tunnel
hydra-vpn apps remove firefox.desktop [--user]; hydra-vpn apps list
```

Settings: `/etc/hydra/vpn-tunnels.conf` (`NAME wg|openvpn CONFIG`, `NAME tor [CC|any]`),
`/etc/hydra/vpn-apps.conf` (every user) and `~/.config/hydra-vpn/apps.conf` (`--user`), lines
`APP.desktop TUNNEL`. A bound app gets a menu entry of the same id in
`/usr/local/share/applications` (or `~/.local/share/applications`) whose `Exec=` lines start
with `hydra-vpn run --via TUNNEL --` and without `DBusActivatable` (marked `X-Hydra-VPN=`);
`apps sync` writes them again after an app update. An entry of the same id already there (the
user's or the administrator's own) is kept aside (`~/.local/share/hydra-vpn/apps-kept`,
`/var/lib/hydra-vpn/apps-kept`), bound from, and put back by `apps remove`. A system binding
takes the system's entries only (never the caller's own, also under sudo). A user's own entry
of the same id hides a system binding for that user: `apps list` and `status` say so (bind it
with `--user` too).

**Desktop**: **Run through VPN...** in the menu and in Dolphin's context menu of programs and
`.desktop` files (`hydra-vpn-run`, kdialog: the application, then the tunnel; it reads the
entry's `Exec=` itself, no shell, and never through KIO/systemd so the program stays a child
in the tunnel). The **Network Privacy** window has **Per-app tunnels**: the tunnels with
their state, add (Tor + country, or a kept WireGuard/OpenVPN), connect/disconnect/remove,
bind/unbind an application, run one now.

## Start menu, new connections, NEWNYM (wave 30, group 30-P)

### "Run through VPN..." on every program in the start menu

Plasma's launchers (Kickoff, the classic Kicker menu, Application Dashboard, and their search
results) add the actions of every `plasma/kickeractions/*.desktop` file (a `Type=Service` file
with `Actions=`, optional `X-KDE-OnlyForAppIds`/`X-KDE-ExcludeAppIds`) to the right-click menu
of each application (plasma-workspace `applets/kicker/plugin/actionlist.cpp`
`additionalActions`, since Plasma 5.27). No KDE package is patched and no plugin is built:
`install-vpn.sh` puts `tools/vpn/hydra-vpn-run-kickeraction.desktop` into
`/usr/share/plasma/kickeractions/hydra-vpn-run.desktop`. Plasma starts the action through
`KIO::ApplicationLauncherJob` with the application's `.desktop` path as `%f`, so
`hydra-vpn-run FILE` runs (the chooser); the chooser then reads `Exec=` itself, as before (no
shell, no KIO/systemd scope: the program stays a child in the tunnel). plasmashell looks for
kickeractions folders once, at its start (`QStandardPaths::locateAll` in a static): when the
folder is new, the entry shows after the next login, and `install-vpn.sh` /
`nuc-install-vpn.sh` say so (`NUC-VPN-NOTE: ...`). The scripts never restart plasmashell.
The chooser's own entry and hydra-vpn's (`hydra-vpn-run`, `hydra-vpn`) are excluded.

How the chooser reads an entry (`hydra-vpn-run --exec-of FILE`, the Desktop Entry
Specification): the value's escapes (`\s \n \t \r \\`) first, then the `Exec` quoting rules;
`%f %F %u %U %d %D %n %N %v %m` dropped (no files or URLs are given from the menu), `%i` gives
`--icon ICON`, `%c` the name, `%k` the entry's path, `%%` a `%`; `Path=` becomes the working
folder. Refused with the reason in a message box: no `Exec=` (D-Bus activation only), a
missing `TryExec`, not `Type=Application`, hydra-vpn's own entries and tools. `Terminal=true`:
the program runs in a terminal of its own (`konsole --separate -e`, else
`x-terminal-emulator -e`; `--separate` so it is not a tab of a Konsole outside the tunnel).
Flatpak (`flatpak run ... APPID`, the `@@`/`@@u` markers dropped) and Snap (`/snap/bin/NAME`)
work when the app is not running yet; when it is, the new start would only hand its request to
the running instance outside the tunnel, so it is refused ("... is already running outside the
tunnel: close it first"). An entry bound with `apps add` gives its own command and preselects
its tunnel.

**Not covered (open)**: the task manager's right-click menu and KRunner (Alt+Space) read only
an application's own `[Desktop Action]` entries; Plasma has no global hook there. Options,
none built this wave:
- A: copies of every application's entry with an added `[Desktop Action]` (in
  `/usr/local/share/applications`, rewritten after package changes by a dpkg hook, as
  `apps sync` does): no KDE changes, but Kickoff would then show the action twice (its own
  kickeraction and the entry's action), KRunner lists every application's "Run through VPN..."
  as a match, and every package update needs the copies rewritten.
- B: a patched plasma-desktop (task manager) and plasma-workspace (servicerunner) reading
  kickeractions too: clean for the user, but patched KDE packages to keep across every Ubuntu
  update.
- C: a KRunner D-Bus runner (`org.kde.krunner1`, a small program of our own; no KDE patch)
  offering "Run NAME through VPN..." for typed names: covers KRunner only, not the task
  manager.

### The chooser: an active tunnel or a new connection

`hydra-vpn-run` (menu, Dolphin, the start menu) shows the tunnels (connected, not connected:
it connects first, broken) and two more choices: **New Tor connection** (then the exit
country: any, or one from `hydra-vpn tor exits`) and **New VPN connection** (then one of the
kept WireGuard/OpenVPN configurations), then **Only for this program** or **Keep it as a
tunnel** (a name). Underneath: `hydra-vpn run --new SPEC [--keep NAME] -- PROGRAM`,
`hydra-vpn tunnel new SPEC [--keep NAME]` with SPEC `tor[:CC]`, `wg:CONFIG`, `openvpn:CONFIG`.

Decisions:
- **Kept or not**: a new connection is removed when its last program ends (a reaper,
  `hydra-vpn reap NAME`, checks every 3 s and removes it after two checks with no program; it
  waits up to 60 s for the first program, and a program being started counts for 20 s or
  until the reaper saw a program after that start).
  A program counts in any namespace the connection had (review 1: after a `tunnel down` or
  a failed revive its programs may be in an older one; `$RUN/new/NAME/nslist`). Removed with
  it: the namespace, the daemon, its Tor data folder and the owner's per-tunnel browser
  profiles. Those go by the connection's **store name** `NAME.ID` (ID: 16 random hex digits,
  `$RUN/new/NAME/id`): names like `tor-any-1` come again after a remove or a reboot, and the
  next connection of the name must not find the earlier one's cookies or logins (another
  identity). A kept connection keeps its id (`/var/lib/hydra-vpn-store/NAME`), and a reaper
  never removes a kept tunnel's files; `tunnel remove` does. Review 2: every newly defined
  name gets an id too (`tunnel add`, `tunnel new --keep`; redefining a name keeps its id),
  so a removed and re-made `tor-de` starts with new profiles and Tor data; tunnels defined
  before wave 30 have none and keep their `NAME` profiles. The store is root's and readable
  by everyone (755, ids 644): `run` reads it as the user; an id only chooses a folder in the
  user's own home and a Tor data folder, it is no secret. hydra-vpn sets `umask 022` itself
  (also hydra-vpn-appup, resolvconf, install-vpn.sh), so pkexec's or sudo's umask changes no
  mode of its own files, while the programs it runs get the caller's umask back (`run`
  passes it as `enter --umask`, an octal value checked; review 3). Redefining a name never
  makes an id (a tunnel of w29 keeps its `NAME` profile), a damaged id file is made again
  for a new name, and `new --keep` keeps the id before it writes the definition. Also `/run/hydra-vpn.lock` and the reapers' locks are root's only (600). `tunnel add` with the name of a
  live new connection is refused (`tunnel keep` keeps it). `hydra-vpn tunnel keep NAME` (or "Keep it as a tunnel" / `--keep NAME`)
  makes it an ordinary tunnel in `vpn-tunnels.conf`. `tunnel list` marks the new ones
  ("new connection: removed when its last program ends").
- **Names**: `tor-CC-N` (`tor-any-1`, `tor-de-2`), `wg-N`, `ovpn-N` (N the first number not
  in use); kept ones take the name given.
- **Who may make one**: the same polkit rule as `tunnel add` (an administrator's password;
  `run --new` asks through pkexec, or runs directly as root). `tunnel up/down/newnym` of an
  existing tunnel stay password-free, as `tunnel up/down` were. `enter` never takes `--new`.
  The Tor directory caches a new Tor starts from are copied as debian-tor, regular files only
  (no links followed); hydra-vpn's Python tools run with `python3 -I` (never a module from the
  current folder, e.g. Downloads when Dolphin starts the chooser).
- **A new Tor connection** is a Tor instance of its own (own namespace, veth, data folder): a
  fresh client, no guards (`state`) copied from another Tor; only the public directory caches
  (consensus, microdescriptors, certificates) are seeded from the newest Tor folder, so it
  bootstraps in seconds. Two new Tor connections exit at different addresses (VM check).
- **A new WireGuard/OpenVPN connection** uses a kept configuration. One WireGuard key is one
  connection at a time: a new connection with a key the all-programs mode or a live tunnel
  uses is refused ("already used by tunnel X"; the server would otherwise move its one
  endpoint between the two).

**New Tor identity**: `hydra-vpn tunnel newnym NAME` (a per-app Tor tunnel that is up) and
`hydra-vpn tor newnym` (Tor mode) send NEWNYM through Tor's control port (cookie
authentication); new connections use new circuits. In **Network Privacy**: the Tor mode's main
menu and each per-app Tor tunnel's menu have "New Tor identity"; a new connection's menu has
"Keep it".

### Daemons that end: revived in the same namespace

`tunnel up` (and so `run --via`) of a WireGuard or OpenVPN tunnel whose holder is alive but
whose daemon is gone (or, for OpenVPN, stuck) starts only the daemon again, inside the same
namespace: the holder, the namespace and the programs already in it stay, the device is made
again there, and those programs get their network back ("tunnel NAME: ...; the daemon starts
again (the namespace and its programs stay)"). If that fails the daemon is stopped and the
tunnel stays down (fails closed).

**A per-app OpenVPN stuck reconnecting**: OpenVPN's log (`/run/hydra-vpn/apps/NAME/openvpn.log`,
timestamps kept) is read: a tunnel whose OpenVPN has been restarting (`process restarting`,
`Restart pause`, `AUTH_FAILED`) for longer than `HYDRA_VPN_OVPN_STUCK` seconds (90) without a
later `Initialization Sequence Completed` counts as broken ("broken: its OpenVPN has been
reconnecting for N s"); the next `tunnel up`/`run --via` starts OpenVPN again with the kept
file read again (a new address resolved) in the same namespace. Before that time it counts as
up (a short reconnect does not tear the tunnel down); in either state its programs have no
network outside the tunnel.

### Two wave-29 bugs: causes and fixes (VM-proven)

**A per-app wireguard-go ending itself** ("Device closed", "Shutting down", wave 29's wgns
flake). wireguard-go's UAPI listener watches its socket (`/var/run/wireguard/hv-NAME.sock`)
with inotify (`IN_ATTRIB|IN_DELETE|IN_DELETE_SELF`) and reads with a 0-byte buffer: any
queued event makes that read fail with EINVAL, and wireguard-go shuts the device down. The
`w30rep` loop (a real Tor tunnel brought up, its Tor killed, down, up, 8 times, next to the
WireGuard tunnel ta, with an inotify monitor on ta's socket and strace on its daemon) caught
it in cycle 1 of three runs: the monitor got `IN_Q_OVERFLOW` (0x4000) 20-190 ms before wireguard-go removed its
socket (`IN_DELETE_SELF`) and exited 0, with no signal from outside. The overflow came from
vfs-server: when the kernel's ring of file notes (4096 entries) drops records (it does during
a Tor start's file churn), `notify::lost_events` gave `IN_Q_OVERFLOW` to every inotify
instance (Linux gives it only to an instance whose own queue overflowed). The probe in the
same phase showed read(0) with an event queued gives errno 22 on Hydra too, and 300 such
watches with file churn elsewhere got no false events (only the ring loss does it). Fix
(vfs-server, `notify/logic.rs` `Inotify::loss_check`): after a ring loss an instance gets the
overflow only if one of its events could come through the ring and a watched pool inode does
not look as it did (ctime, mtime, links, mode, owner, size, taken from zfs-server at
`inotify_add_watch` and at each check); watches wanting events a look cannot rule out
(`IN_ACCESS`, `IN_OPEN`, `IN_CLOSE_*`, and on directories also modify/attrib of their
entries) still get it. Review 1: a watch taken back after a vfs-server restart counts as a
directory's (its record does not say), a re-added watch keeps its first look, and one loss
looks at most 256 inodes (the others count as changed). VM after the fix: 8 of 8 cycles kept ta's wireguard-go, and the log
shows the ring losses with every instance spared (`[vfs-server] notify: kernel records lost;
0 inotify instances get an overflow event (0 unchecked), 3 lost none (...)`). Besides that,
a daemon that ends anyway is started again in the same namespace by the next `run --via` /
`tunnel up` (above).

Wave 31 (31-M): what filled the ring. vfs-server now logs the ring's contents on a loss
(`[vfs-server] notes ring: N entries lost; in it: fschange ...`). In the VM an `apt-get
install tor` lost 684 entries: all 4096 were change notes (`LX_NOTE_FSCHANGE`) of one inode,
one per 4 KiB write of dpkg's status file. The kernel now posts no change note for an object
whose last note is still unread (`src/lx/mod.rs` `note_fschange_to`); two apt runs after it:
no loss, 14,088 notes merged against 1,022 posted. A Tor start alone (fresh data directory,
bootstrapped to 100 %) lost nothing in that VM; Tor appends to `cached-microdescs.new` in
many writes, the same pattern, which is the likely source of the wave 29/30 losses (not
seen directly).

**The first connection through a WireGuard tunnel brought back up timed out** ("run --via tb
while tb is down", 2-5 of 10 runs). Not WireGuard: the captures on peer B's WireGuard device
(decrypted) showed the handshake done and the SYN through, answered by the server with a bare
ACK of the previous connection (`ack 85`) instead of a SYN-ACK, for every retransmission
until curl gave up (32 s). `tunnel down`/`up` makes a new namespace, and its new TCP stack
(net-server) took port 49152 again, to the same server and port as the connection just
before, which the server still held in TIME-WAIT; our initial sequence number was a hash of
the clock, lower than the old connection's about half of the time, so Linux took the SYN
for an old duplicate and answered with its TIME-WAIT ACK, and our stack ignored that ACK in
SYN-SENT without the RST RFC 9293 asks for, so the server never left TIME-WAIT. Fix
(net-server `src/tcpseq.rs`): (1) such an ACK in SYN-SENT gets `<SEQ=SEG.ACK><CTL=RST>`
(ends the server's TIME-WAIT; the next SYN goes through), (2) initial sequence numbers by
RFC 6528 (a 4 µs clock plus SipHash-2-4 of the 4-tuple under a per-boot key from RDRAND,
else from time stamp counter jitter and the clock: a later connection on the same 4-tuple
starts higher, which Linux's TIME-WAIT accepts), (3) a new stack starts its
ephemeral ports at a random place (RFC 6056) rather than 49152. VM after the fix: 10 of 10
runs connected at the first SYN after the handshake (time_connect 0.77-0.91 s; before: 2-5
of 10 failed after 32 s, and some took 24-28 s). Review 1, also in net-server: incoming RSTs
by RFC 5961 3.2 (only `SEG.SEQ == RCV.NXT` resets; elsewhere in the window a challenge ACK;
outside dropped) and in SYN-SENT only with an ACK of our SYN, so a blind RST no longer ends a
connection (the challenge ACKs are not rate-limited yet, RFC 5961 section 7).

## KDE network settings and nmcli (hydra-nm, wave 29)

WireGuard and OpenVPN connections can be imported, shown and switched from KDE's network
applet/settings or nmcli: `nmcli connection import type wireguard file NAME.conf`, or
`nmcli connection add type vpn vpn-type openvpn vpn.data ...` (the OpenVPN import of plasma-nm
and `nmcli connection import type openvpn` need network-manager-openvpn's import plugin:
`install-vpn.sh` unpacks only its two files, not the package, which would pull
NetworkManager). hydra-nm keeps them as NetworkManager keyfiles in
`/etc/NetworkManager/system-connections` (mode 600, the only place their secrets are kept).
To activate one it writes the tunnel configuration into a root-only directory under
`/run/hydra-nm-vpn` and runs `hydra-vpn wg|openvpn import FILE`, `hydra-vpn openvpn
credentials NAME` (user and password on stdin, OpenVPN only), then `hydra-vpn wg|openvpn up
NAME` (the all-programs mode); deactivating runs `hydra-vpn down`. Since review 1 hydra-vpn
keeps hydra-nm's copies as `nm-NAME`, with `# written by hydra-nm for connection UUID` as the
first line, and refuses to replace a kept file that does not carry that same line, so a
connection a user makes cannot overwrite the administrator's configurations (their per-app
tunnels, the boot choice) or another connection's; other imports never take an `nm-` name.
Review 2: when a connection is deleted, or its kept name changes (interface name or name
edited), hydra-nm removes its old copy with `hydra-vpn wg|openvpn forget nm-NAME UUID`
(under hydra-vpn's lock; removed only when the first line names that UUID, never while it is
the VPN running; the `.auth` file goes with it), so the keys do not stay on disk and a new
connection of the same name can be activated. Review 3: forgets run in a slot of their own,
one at a time and only while no up/down job runs, so a forget waiting for hydra-vpn's lock
(a boot retry, a tunnel starting) never holds up a VPN's down or up; one refused because its
VPN still runs (exit 3) is tried again after the next VPN change (review 4: counted from
the forget's start, so a change during it counts). A queued removal is dropped when the same
connection gives that name again (renamed back, activated); an activation waits ("try again
in a moment") while such a removal runs. `forget` is no user's
choice for hydra-vpn: it takes the lock only, so the boot unit's retries go on and its
"boot-failed" notice stays; when it removes the boot choice (`LAST`) with the kill switch on
or the card blocked, `LAST` becomes `blocked` (the next boot blocks, never the direct path).
The kept name of a connected VPN cannot change ("disconnect it first"). Two connections of
one type with the same kept name: the one whose UUID hydra-vpn's copy carries wins, else a
connection for every user wins over a private one (a user cannot block the system's VPN with
a private connection of that name); the refusal names the other connection only to a caller
who may see it. Activating a VPN connection,
deactivating it, and deleting the connection of the VPN running all change every user's
path, so they need polkit's
`org.freedesktop.NetworkManager.settings.modify.system` (not `network-control`). Hydra's
defaults (`userland/hydra-nm/org.freedesktop.NetworkManager.policy`,
`60-hydra-nm.rules`): `network-control` yes for local sessions; `settings.modify.system`
an administrator's password (kept a few minutes); every NetworkManager action without a
password for group `sudo` in the active local session (as on Ubuntu's desktop). OpenVPN files are read with
the rights of the user who activated it (`PKEXEC_UID`), so certificate and key paths cannot
name root's files; WireGuard runs as root (its file names no other files and holds a shared
connection's private key). The tunnel's name is `nm-` and the connection's interface name (or its
name): 1-12 of letters, digits and `_=+.-`. A tunnel hydra-vpn starts itself (at boot, from the
switch) shows as active in KDE (`hydra-vpn status` every 30 s while VPN connections exist).
Code: `userland/hydra-nm/nmvpn.h` (types, keyfiles, the wg-quick/.ovpn builders) and the
`w29-p` blocks of `hydra-nm.c`; tests `tests/hydra-nm/vpn.sh` (Ubuntu's nmcli against a stub
hydra-vpn) and `nmcore_test.c`.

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
- Not tested in a VM: Firefox itself in Tor mode (the prefs are written; checked on the NUC).
- Wave 29 (per-app): host `tests/host-w29-p` (the redirection table, original destinations by
  client, the ioctl argument, the kill switch with `APP_MARK`/`TOR_MARK`); hydra-nm
  `tests/hydra-nm/vpn.sh`; VM `tests/vpn/vm-vpn.sh apps`.
  Results 2026-12-29 (KVM VM, QEMU user network, two WireGuard peers + an OpenVPN server in
  WSL namespaces, the real Tor network through the VM's NAT): host-w29-p 5/5; hydra-nm
  `tests/hydra-nm/run.sh` all pass (vpn.sh 75); VM apps 72/72 in the guest and 32/32 on the
  host side. The host side reads a QEMU `filter-dump` capture of the VM's card
  (`hydra_run.py --pcap`) and tcpdump captures of the peers' decrypted interfaces for random
  per-run markers in HTTP paths and DNS names: the programs in A, B and O are each seen only
  inside their own tunnel and never in cleartext on the card; the direct program is only on
  the card; A's tries while A's link was down, and its DNS, are nowhere; B's resolver never
  saw A's names; UDP to the LAN resolver's address from A went into A. In the guest:
  per-tunnel counters grow only for the tunnel used, 2 MB intact through each, DNS per tunnel
  (three different answers for three names), no IPv6 route out of a tunnel, grandchildren in
  the tunnel's namespace, a program run for uid 1000 is uid 1000 without raw sockets, the
  all-programs kill switch (blocked after a dead OpenVPN) refuses unbound programs while A
  and O still work, A's link down / A's wireguard-go killed leave A's programs without any
  network while B and the direct path work, status shows "broken: its daemon is gone",
  `tunnel up` and `run --via` of a down tunnel bring it back, the per-app menu entries
  (`apps add/remove`), a Tor tunnel (stub plumbing: SO_ORIGINAL_DST, getpeername, DNSPort,
  no UDP, unbound programs not redirected; stopped Tor = connection refused; then the real
  Tor network: IsTor true for the program in the tunnel and false for an unbound one at the
  same time, an .onion site answered), and no holder left after `tunnel remove`.
  Review 1 (2026-12-29, same VM): apps 97/97 guest + 32/32 capture checks (adds: `tunnel
  list` as uid 1000, the caller's folder and the HOME fallback, the tunnel's DNS kept over an
  in-place rewrite and over resolvconf's rename (symlinked layout), a pid file naming another
  program neither counts nor is killed while the real daemon is stopped, hydra-nm-headed
  imports (`nm-` names, uuid check), the polkit rule, a single-instance program refused, menu
  entries kept aside and put back for the administrator and the user, a system binding taken
  from the system's entry under sudo, a hidden binding shown, Tor's SocksPolicy); regression
  base 9/9, tun 80/80, sec 25/25, wg 30/30, ovpn 11/11, tor 21/21, switch 30/31 (the one
  failure: check.torproject.org's TLS through the real Tor network cut off, "unexpected
  eof"; other runs pass), nsrestart 2+7. hydra-nm `run.sh`: vpn 80/80 (activation needs
  settings.modify.system; `nm-` names and the header; 13-character names refused), nmcore 679.
  Review 2 (2026-12-29, same VM): apps 105/105 guest + 32/32 capture checks (one other run
  104/105: the first connection through tb just after `run --via` brought it back up timed
  out after a good handshake; tb worked in the checks after it). Apps adds `run -- env -u FOO X=1 dolphin` and
  `SUDO_UID=1000 hydra-vpn run` refused while dolphin runs outside, a running `soffice.bin`
  refusing `run -- libreoffice` and `run -- env X=1 lowriter`, `openvpn forget` (another
  UUID refused, a non-`nm-` name refused, the right UUID removes `.conf` and `.auth`, a
  second forget is no error); switch 31/31; hydra-nm `run.sh` vpn 93/93 (forget on delete
  and rename, the same name re-created and activated, a VPN's DeactivateConnection and the
  running VPN's Delete refused to nobody). (As a user `forget` goes through sudo like every
  root verb; not run in the VM: sudo's password prompt on Hydra's console outlived
  `timeout -s KILL`.)
  Review 3 (2026-12-29, same VM): apps 109/109 guest + 32/32 capture checks (adds R3-2/3:
  `forget` keeps the generation count and boot-failed, saves `LAST=blocked` with the kill
  switch on and clears it otherwise; R3-6 errors-only wg.log), switch 31/31, wgns 18/18;
  hydra-nm `run.sh` vpn 113/113 (R3-1: a forget held 6 s holds up neither a down nor an up;
  R3-4: the connected VPN's rename refused; R3-5: owner and every-user rules, nobody not
  told a private connection's name). One earlier review-3 run (same code but the two
  tunnel changes below) failed 4 apps checks and 3 switch checks, all WireGuard through
  peer A: in apps ta's wireguard-go was still there after its SIGTERM though hv-ta was gone,
  so `tunnel up ta` saw it as up; in switch the all-programs WireGuard (wg-quick) got no
  answer three times. Since then a tunnel counts as up (as root) only while its device is in
  its namespace, and `tunnel_stop` sends SIGKILL to a daemon still there 5 s after SIGTERM;
  the next run passed everything. Review 4: that device check is WireGuard's only. A per-app
OpenVPN runs with `--persist-tun`: on a reconnect (ping-restart, SIGUSR1) hv-NAME stays in
the namespace (hydra-vpn-appup runs again: the device is not in the host namespace, so it
is not moved; address (`ip addr replace`: on Hydra `ip addr flush` left it, and the "add"
failed the restart, which OpenVPN treats as fatal) and route are set again), and an OpenVPN
that is restarting counts as
up, so `run --via` does not tear down the tunnel its programs use (VM check R4-1: SIGUSR1,
then `run --via to` works with the same openvpn and holder, and a program already in O gets
its network back).
  Review 4 (2026-12-29, same VM): apps 113/113 + 32/32 (R4-1: SIGUSR1 to the per-app
  OpenVPN: the tunnel kept, the program already in it back on the network, a new start
  through it works; it first showed the up script failing on the reconnect, fixed in
  hydra-vpn-appup), switch 31/31 (also right after apps, once the harness waits for the
  previous phase's peers), ovpn 11/11; hydra-nm `run.sh` vpn 125/125. Still flaky: "run --via
  tb while tb is down" (the first connection through a WireGuard tunnel brought back up
  under the same key times out after a good handshake; the next checks through tb pass).
  **Open (next wave)**: a per-app OpenVPN stuck reconnecting (stale resolved addresses, a
  revoked password with `auth-retry nointeract`) counts as up until `hydra-vpn tunnel down`
  (fails closed: its programs have no network).
  **Open (VM-proven, cause not found)**: `tests/vpn/vm-vpn.sh wgns` (namespaces ending,
  Tor tunnels up and down next to WireGuard tunnel ta): after a per-app Tor
  tunnel whose Tor was killed is taken down and brought up again with `hydra-vpn tunnel up`
  (Tor's cached consensus: bootstrapped within a second), ta's wireguard-go can be gone and its
  hv-ta with it; the same steps done by hand (new namespace, veth, nsredir, the policy with
  Tor's mark, the namespace ended) leave ta working. Review 2: wireguard-go now starts with
  `setsid` (no signal through the caller's group or session); its log
  (`/run/hydra-vpn/apps/NAME/wg.log`) has errors only, verbose while
  `/run/hydra-vpn-wg-verbose` exists (review 3: /run is memory; the wgns phase sets it). Runs since: 1 of 5 wgns runs failed (15/18, the
  first, untraced); its wg.log ends with an orderly "Device closed", "Shutting down"
  (wireguard-go ended itself: a SIGTERM/SIGINT, its UAPI listener failing or its TUN
  device's read failing; not a SIGKILL); the 4 later runs (3 with `tunnel up tq` traced
  with times and a watcher on the daemon) and the review-2 apps runs kept ta alive. Fails
  closed: ta shows as broken, its programs have no network, the next `run --via ta` brings
  it up again. The wgns phase now prints the trace lines before the moment the daemon ends
  and the wg.log lines before "Device closing", for the next run that catches it.

  Wave 30 (2026-12-31, KVM VM): `w30rep` 12/12 (bug 4: 10 of 10 first connections through
  a WireGuard tunnel just brought back up, time_connect 0.77-0.91 s; bug 3: 8 of 8 real-Tor
  cycles next to ta with ta's wireguard-go alive; two ring losses logged, every inotify
  instance spared); `w30` 49/49 (start-menu entry and how entries are read, new connections
  made, used, removed, kept, refused for a key in use, fails closed, OpenVPN stuck then
  revived in the same holder, WireGuard daemon revived, two new Tor connections at once with
  different exits and no copied guards, NEWNYM); host `tests/host-w30-p` 4/4,
  `tests/host-w9-n` 21/21. Review 1 (same day): `w30` 60/60 (+ a connection's programs
  counted after `tunnel down` and after a failed revive, its profile kept until they end, a
  new id for the same name, a kept one's id and profile kept, `tunnel add` of a live new
  name refused), `w30rep` 12/12, apps 113/113, wgns 18/18; review 2: `w30` 67/67 (a kept
  connection's profile found by `run` as uid 1000, the id store's modes, ids for `tunnel add`,
  another id after remove + add, modes under umask 077 and 000, the lock 600), `w30rep` 12/12; review 3: `w30` 73/73 (a redefined tunnel without an id keeps
  `NAME`, a damaged id file made again, umask 077 / 002 reach the program, the tunnel's own
  files 644, a bad `--umask` refused); host-w30-p 7/7 (SipHash
  vectors, RFC 5961 resets), host-w9-n 22/22; hydra-nm `run.sh` vpn 130/130 (integration 50, security 125, wpa3 67, restart 15, wired
  10); regression with the fixes: tun 1/1, sec 25/25, wg 30/30, ovpn 11/11, tor 21/21, switch
  31/31, nsrestart 2/2 + 7/7, apps 113/113, wgns 18/18. Before the fixes (same loop):
  bug 4 failed 2-5 of 10, bug 3 1 of 8 in each of three runs.

## NUC test (over SSH)

Per-app tunnels (wave 29): after `nuc-stage-bin.sh` (lx-net, hydra-nm, hydra-vpnctl) and
`nuc-install-vpn.sh` (ends NUC-VPN-INSTALL-OK):

```
ssh NUC sudo hydra-vpn tunnel add t1 tor any       # "hydra-vpn: tunnel t1: tor any (it comes up ...)"
ssh NUC sudo hydra-vpn tunnel up t1                # "hydra-vpn: tunnel t1 is up (tor any); ..."; dmesg:
                                                   # "[lx-net] namespace N: TCP redirected to 10.201.0.1:9040"
ssh NUC hydra-vpn run --via t1 -- curl -s https://check.torproject.org/api/ip   # "IsTor":true
ssh NUC curl -s https://check.torproject.org/api/ip                              # "IsTor":false
ssh NUC hydra-vpn status                           # "tunnel t1: tor any - up", its programs
ssh NUC sudo hydra-vpn tunnel remove t1            # no hydra-vpn-hold-t1 process left
# review 2: a KDE/nmcli VPN connection deleted leaves no copy behind
ssh NUC 'sudo nmcli connection import type wireguard file ~/w.conf'   # the user's own file, on the NUC
ssh NUC 'sudo nmcli connection delete w; ls /etc/wireguard/nm-w.conf' # "No such file"; hydra-nm log:
                                                   # "running ... wg forget nm-w <uuid>", then "forgot nm-w"
ssh NUC grep -c 'Shutting down' /run/hydra-vpn/apps/*/wg.log   # 0 while WireGuard tunnels are up
```

At the screen (a person needed): "Run through VPN..." in the menu (and Dolphin's context
menu) shows the tunnel chooser and starts the program; Network Privacy → Per-app tunnels
lists tunnels and bound programs; `hydra-vpn apps add firefox.desktop t1 --user` makes the
menu's Firefox open through t1 (check.torproject.org says "Congratulations" there while a
Firefox started as `firefox --new-instance -P other` outside says not); review 2: with that
tunnel Firefox open, a second "Run through VPN..." Firefox start opens a new window of the
tunnel's instance (check.torproject.org: "Congratulations"), and the normal Firefox started
from the menu after it opens outside the tunnel (not a window of the tunnel's one); KDE System Settings →
Connections → "+" shows WireGuard and OpenVPN, importing the user's own provider file there
starts it (`hydra-vpn status` shows it). Provider files and keys stay on the NUC, never in the
repository.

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

Wave 30 (start menu, new connections, NEWNYM, the bug fixes). Needs: this branch's kernel on
the NUC (vfs-server and net-server are built into `BOOTX64.EFI`: the inotify and TCP fixes),
then `nuc-install-vpn.sh` (tools, kickeraction, polkit rule; ends NUC-VPN-INSTALL-OK, and
prints `NUC-VPN-NOTE: the start menu's "Run through VPN..." shows after the user's next login`
when the kickeractions folder is new):

```
ssh NUC hydra-vpn-run --exec-of /usr/share/applications/firefox.desktop   # name=, then "--", firefox
ssh NUC cat /usr/share/plasma/kickeractions/hydra-vpn-run.desktop       # Exec=/usr/local/bin/hydra-vpn-run %f
ssh NUC 'hydra-vpn run --new tor:any -- curl -s https://check.torproject.org/api/ip'
     # (asks for an administrator's password through pkexec on the screen; over SSH run it
     #  with sudo -u hydra ... or as root) "hydra-vpn: new connection: tor-any-1", "IsTor":true
ssh NUC tail -3 /run/hydra-vpn/apps.log          # "new connection tor-any-1 removed: its last program ended"
ssh NUC ls /var/lib/hydra-vpn-tor                # no tor-any-1 left
ssh NUC sudo hydra-vpn tunnel add t1 tor any; ssh NUC sudo hydra-vpn tunnel up t1
ssh NUC hydra-vpn tunnel newnym t1               # "a new Tor identity ..." (no password)
ssh NUC sudo hydra-vpn tunnel remove t1
ssh NUC 'dmesg | grep "kernel records lost"'      # if present: "0 inotify instances get an overflow event"
ssh NUC grep -c 'Shutting down' /run/hydra-vpn/apps/*/wg.log   # 0 (per-app WireGuard tunnels kept)
```

At the screen (a person needed, after logging out and in once): right-click any program in
the start menu (Kickoff; also a search result) → **Run through VPN...**: the chooser lists
the tunnels, **New Tor connection** (a country), **New VPN connection** (a kept
WireGuard/OpenVPN), then once/keep; Firefox started through a new Tor connection shows
"Congratulations" at check.torproject.org, and the connection is gone from Network Privacy
→ Per-app tunnels after Firefox is closed (unless kept). A `Terminal=true` program (e.g. htop)
opens in a Konsole window of its own. Network Privacy: a per-app Tor tunnel's menu and the Tor
mode's menu have **New Tor identity**. Task manager and KRunner do not offer it (open item).
