# Wi-Fi for Hydra: the plan (wave 15, group 15-W)

Written 2026-12-09 for the lead and the user, who picks the route. This is a plan, not
code: the only code is a small proof step in usb-driver (see "Proof step").

**Status (wave 31).** Sections 1-8 are the wave-15 plan and describe Hydra as it was then
("today" there means 2026-12-09). Route d and route a were both built, step by step: U1, N1
and D1 in wave 16 (section 9), W1 in wave 20 (10), W2 in wave 21 (11), W3 in wave 22 (12),
W5 (hydra-nm and the KDE applet) in wave 23 (13), W4 in wave 24 (14), W6 and PMKSA caching in
wave 25 (15), the hostapd cross-check in wave 29 (16). The driver is
`userland/drivers/wifi-rtw88`; NetworkManager's D-Bus face is `userland/hydra-nm`, not
NetworkManager itself (13.2).

**In short.** The NUC's adapter (TP-Link Archer T2UB Nano, a Realtek RTL8821CU) needs four
things Hydra does not have: a way for a USB driver other than disks and keyboards to use
the USB controller, a second network card in net-server, an 802.11 layer with a driver for
the chip, and the Linux interfaces that `wpa_supplicant` and NetworkManager talk to. The
recommended order is:

1. **Now, no code:** a small Wi-Fi-to-Ethernet bridge (a travel router in "client" mode,
   about 20–35 EUR) on the NUC's Ethernet port, if the NUC must be on Wi-Fi before Hydra
   has a driver.
2. **First code (about 9–12 agent-days): USB networking without Wi-Fi.** USB tethering from
   an Android phone and cheap USB Ethernet adapters (CDC-ECM, CDC-NCM, RNDIS). It builds the
   two pieces Wi-Fi needs anyway (USB device access for other drivers, a second card in
   net-server) and is testable in QEMU.
3. **Then (about 27–37 agent-days): route a, a native Rust driver for the RTL8821CU** with a
   small Hydra 802.11 layer, `wpa_supplicant` from Ubuntu talking nl80211 to it, and then
   NetworkManager with the KDE network applet.

Porting Linux's Wi-Fi stack through a compatibility layer (route b) is two to three times
the work and has stalled even at FreeBSD; FreeBSD's own `rtwn` driver (route c) does not
support this chip at all.

## 1. The hardware

| Item | What we know | Still open |
|---|---|---|
| Adapter | TP-Link Archer T2UB Nano: Realtek **RTL8821CU**, Wi-Fi 5 (802.11ac, 1x1, 2.4 + 5 GHz, up to 433 Mbit/s) plus Bluetooth 4.2 on the same chip | the exact USB ID |
| USB IDs | **Confirmed by the user on 2026-12-09: `0bda:c820`, revision 0200** (Windows: `USB\VID_0BDA&PID_C820&REV_0200&MI_02`). This is Realtek's own ID and is in Linux's `rtw8821cu` table. `MI_02` means Wi-Fi is interface 2 of a composite device; Bluetooth uses the interfaces before it | confirmed |
| "CD-ROM" mode | Many RTL8821CU sticks first show up as a USB CD-ROM with the Windows driver (`0bda:1a2b`) and become a Wi-Fi adapter only after a SCSI "eject" (Linux: `usb_modeswitch -KW -v 0bda -p 1a2b`) | whether this one does |
| Linux driver | `rtw88_8821cu` (mainline since Linux 6.2), firmware `rtw88/rtw8821c_fw.bin`; the source is dual-licensed **GPL-2.0 OR BSD-3-Clause** | — |
| NUC | i5-4250U, Intel xHCI (Hydra's usb-driver runs it, with MSI), I218-V Ethernet (Hydra's e1000 driver) | — |

**The NUC logs** (`E:\hydra-nuc\logs-*`, 10 boots) never had the adapter plugged in (the
checklist says to unplug it): they list a hub `1a40:0101`, a keyboard `045e:082c`, a
Logitech receiver `046d:c52b` and the stick `0781:cfcb`, nothing else. So the ID must come
from the user. The quickest way needs no Hydra run: Windows' Device Manager, the adapter,
Properties, Details, "Hardware Ids" (`USB\VID_xxxx&PID_yyyy`). On the next NUC run with
the adapter plugged in, Hydra's log also names it (`no Hydra driver for it; ignored`, or, in
CD-ROM mode, a `USB disk` line with "Realtek" in the name).

## 2. What Hydra has today and what is missing

### 2.1 USB (userland/drivers/usb-driver)

| Need | Today | Missing |
|---|---|---|
| Control transfers (the chip's registers: vendor request 0x05, 1/2/4 bytes; the firmware: control writes of 196 bytes, about 750 of them) | yes, one at a time, synchronous (`control_ms`); measured in QEMU: see "Proof step" | nothing for a start; a batched form later for speed |
| Bulk OUT (frames to send, the chip's H2C commands and reserved pages; the 8821CU has 2–4 bulk OUT endpoints mapped to queues) | yes, for USB disks only (`storage.rs`); proof step: works for any device | several endpoints per device outside storage |
| Bulk IN (received frames, aggregated by the chip into up to 32 KiB buffers) with **several transfers queued** (Linux keeps 8 in flight) | one transfer at a time, the caller waits | a queue of IN transfers that stays filled, and completions handed out as they come |
| Interrupt IN | HID and hubs only | not used by rtw88 (it never submits one) |
| A driver in another process using the controller | **no**: disks and HID are inside usb-driver; there is no protocol for "claim this interface, move these transfers" | the main USB gap (step U1) |
| Hot-plug | yes (port changes, hubs) | telling the other driver |
| CD-ROM mode switch | no; such a stick would be set up as a USB disk | an "eject" for the known Realtek IDs (small) |
| Bandwidth | the disk path moves 120 KiB per command; the pool runs from a USB stick on the NUC | Wi-Fi 5 at 1x1 needs about 20–40 MB/s at most; the USB 2 port gives about 35–40 MB/s, so the stick is USB-limited anyway |

Security note: a USB device cannot reach the host's memory by itself (only the xHCI does
DMA, into buffers usb-driver hands it, inside usb-driver's IOMMU domain). A misbehaving
Wi-Fi chip can only send bad data, never read or write memory: unlike a PCIe card.

### 2.2 The network stack (net-server, the e1000 driver, lx-net)

| Need | Today | Missing |
|---|---|---|
| A card driver hands frames over | e1000-driver (8254x, 82574, I217/I218/I219) answers `MSG_NET_*` on **one** endpoint (`ENDPOINT_NET_DEV` 0x22): frames in batches through its window, the interrupt forwarded to net-server. (There is no virtio-net driver; QEMU tests use e1000.) | a second card: a second endpoint (or a card list), started when the adapter appears |
| Interfaces | net-server has one card interface `eth0` (`GLOBAL_INTERFACE`), plus loopback and veth/epair pairs per network namespace (wave 13) | several card interfaces: names (`wlan0`, `usb0`), one address set each, a default route that prefers the wired one, carrier changes |
| DHCP | net-server's own client, for `eth0`, started when the link is up | the same per interface; later leave it to NetworkManager when it manages the interface |
| DNS | net-server's resolver | per-interface servers (DHCP gives them) |
| Routing netlink (`ip link/addr/route`) | dumps and changes (lx-net `rtnl.rs`) | **change notifications** to multicast groups (`RTMGRP_LINK` etc.; wpa_supplicant and NetworkManager wait for them) |
| Interface ioctls (`SIOCGIF*`) | the kernel answers the get-only ones | none |
| Raw frames (`AF_PACKET`) | not yet; **15-E is adding it** | wpa_supplicant's EAPOL frames (unless sent over nl80211) and NetworkManager's DHCP client use it |

### 2.3 The 802.11 layer

Hydra has nothing here. What a station (client) needs, and who does it on the RTL8821CU
(the chip's firmware does more than on older chips):

| Part | Who does it | Notes |
|---|---|---|
| Power-on, efuse (MAC address, calibration), MAC/baseband/RF set-up tables | the driver | the tables are data (about 4,000 register writes); converted mechanically from rtw88 |
| Firmware download | the driver | 196-byte control writes, then the chip checks it and starts its MCU |
| Scanning (switching channels, probe requests, collecting beacons) | the driver and the 802.11 layer (software scan, as rtw88 does) | passive on channels the regulatory rules say so |
| Authentication, association, deauthentication | the 802.11 layer (frames built in software) | SAE (WPA3) authentication frames come from `wpa_supplicant` |
| Data path: 802.11 to Ethernet frames and back (LLC/SNAP, QoS), A-MPDU receive reordering | the 802.11 layer | aggregation on transmit: the chip, told by the driver |
| Rate control | **the chip's firmware** (rtw88 sets it up with H2C commands) | no Minstrel needed |
| Encryption (CCMP, GCMP) | **the chip** (keys in its CAM table) | management frame protection (PMF, needed for WPA3): software BIP for group frames |
| Power save | firmware LPS, told by the driver | later |
| Bluetooth coexistence | firmware plus a coexistence table the driver writes (the stick's Bluetooth shares the 2.4 GHz antenna) | "Wi-Fi only" settings first; Bluetooth is a separate USB interface and out of scope |
| Regulatory domain | see 2.5 | |

### 2.4 WPA2 and WPA3

`wpa_supplicant` (Ubuntu package) does all the key work in user space: PSK/SAE, the 4-way
handshake, group key updates. The kernel side only has to carry frames and **install keys
into the chip** (`NL80211_CMD_NEW_KEY`, then `SET_STATION` "authorized"). Hydra has no
supplicant interface today. WPA3 (SAE) needs the "SME in user space" path
(`NL80211_CMD_AUTHENTICATE` with SAE data, or external authentication) and PMF. Enterprise
WPA (802.1X with certificates) works through the same supplicant later, with no extra
kernel work.

### 2.5 Regulatory domain

The chip's efuse holds a country/channel plan; Linux adds `wireless-regdb`
(`regulatory.db`, signed). Plan: start with a conservative world domain (active scans only
on channels 1–11 and 36–48; passive elsewhere; no radar (DFS) channels for transmitting
until a country is set; never an access point). The user's country then comes from a
setting (`iw reg set XX`, NetworkManager, or a Hydra setting) and narrows or opens channels
from `regulatory.db` (whose signature is checked against the key in Ubuntu's package).

### 2.6 The user interface

| Stage | What the user gets | Needs |
|---|---|---|
| 1 | Hydra shell: `wifi scan`, `wifi connect SSID` (asks the passphrase), `wifi status` | the driver and a small built-in config; the key handed to `wpa_supplicant` |
| 2 | `wpa_supplicant` + `wpa_cli` / `iw` from the Ubuntu root | nl80211 (2.7) |
| 3 | KDE's network applet (plasma-nm) through NetworkManager, `nmcli` | NetworkManager installed in the image, udev data for the interface, rfkill, AF_PACKET or NetworkManager's DHCP left to net-server |

### 2.7 What Linux programs need from the kernel and the Linux layer

| Interface | Used by | Hydra today |
|---|---|---|
| **nl80211 over generic netlink** (`socket(AF_NETLINK, .., NETLINK_GENERIC)`; the `nlctrl` family lookup; nl80211 commands and its multicast groups `config`, `scan`, `mlme`, `regulatory`) | wpa_supplicant, iw, NetworkManager, KDE's applet through NM | **none**: lx-net's netlink takes only `NETLINK_ROUTE` and `NETLINK_KOBJECT_UEVENT` (others: `EAFNOSUPPORT`) |
| The nl80211 subset for a station: `GET_WIPHY`, `GET_INTERFACE`, `GET_PROTOCOL_FEATURES`, `TRIGGER_SCAN`, `GET_SCAN` (+ scan events), `AUTHENTICATE`, `ASSOCIATE`, `DEAUTHENTICATE`, `DISCONNECT`, `NEW_KEY`/`SET_KEY`/`DEL_KEY`, `SET_STATION` (authorized), `GET_STATION` (signal, rates), `REGISTER_FRAME` + `FRAME` (SAE, action frames), `SET_INTERFACE` (station mode), `GET_REG`/`REQ_SET_REG`, `SET_POWER_SAVE`, `CONTROL_PORT_FRAME` (EAPOL without AF_PACKET) | the same | none |
| **rfkill**: `/dev/rfkill` (events, block/unblock), `/sys/class/rfkill/rfkill0/{type,soft,hard,name}` | NetworkManager, KDE (flight mode) | none |
| **`/sys/class/net/<if>`** (`type`, `address`, `ifindex`, `flags`, `operstate`, `carrier`, `mtu`, `uevent` with `DEVTYPE=wlan`, `wireless/`, `phy80211` link) | NetworkManager (through udev), iw, KDE's System Monitor | **none**: there is no `/sys/class/net` at all (System Monitor uses netlink) |
| **`/sys/class/ieee80211/phy0`** (`index`, `macaddress`, `name`) | iw, NetworkManager | none |
| udev data (`/run/udev/data/n<ifindex>`) | NetworkManager decides which devices to manage from it | the kernel writes udev data for sound and input already; not for network devices |
| **Wireless extensions** ioctls (`SIOCGIWNAME` 0x8B01, ...) | old tools (`iwconfig`); some programs use `SIOCGIWNAME` to ask "is this wireless?" | not answered (`EINVAL`); answering `SIOCGIWNAME` alone is enough |
| rtnetlink change notifications, `IFLA_WIRELESS`, `IFLA_OPERSTATE` | wpa_supplicant, NetworkManager | dumps yes, notifications no |
| `AF_PACKET` with `ETH_P_EAPOL` / `ETH_P_IP` | wpa_supplicant (`l2_packet`), NetworkManager's DHCP | 15-E is adding it |
| D-Bus system bus | NetworkManager, wpa_supplicant's D-Bus API, plasma-nm | yes (polkit, SDDM use it) |
| polkit rules for "change network settings" | plasma-nm | Hydra's polkit is there (wave 4); a rule for group `netdev` or the session user |

## 3. Routes compared

| Route | What | Agent-days to WPA2 + NetworkManager | Risk | Linux code reused |
|---|---|---|---|---|
| **a. Native ring-3 driver (recommended)** | A Rust service `wifi-rtw88` (driver logic of rtw88 for the 8821C only) + a small Hydra 802.11 station layer + an nl80211 subset in lx-net, with Ubuntu's `wpa_supplicant` and NetworkManager on top | **27–37** (after the USB and net-server steps U1, N1: +5–7) | medium: chip init is fiddly (many tables, calibration), but rtw88 is clean and readable; one chip only | rtw88 as the reference (dual GPL/BSD, so a translation is fine); its tables converted by a script; wpa_supplicant and NM unchanged |
| b. rtw88 + mac80211 + cfg80211 C code on a Linux-compatibility shim | Compile Linux's Wi-Fi stack (about 150,000 lines of C) as a ring-3 service against a Hydra "LinuxKPI" (sk_buff, work queues, timers, RCU, locks, USB URBs, firmware loader, net_device, generic netlink) | **45–70** | high: FreeBSD's LinuxKPI has taken years and its **USB part is still unfinished** (2025: rtw88 USB builds, not confirmed working; its rtw88 still says a/b/g only). Hydra has no C driver runtime at all yet | almost everything, and nl80211 comes for free; later other chips (Intel iwlwifi, MediaTek mt76) on the same shim |
| c. FreeBSD `rtwn` + `net80211` | Port FreeBSD's kernel driver and 802.11 stack | not possible for this chip | — | `rtwn` supports RTL8188E, 8192C, 8192E, 8812A and **8821A only, not the 8821C**; FreeBSD's own rtw88 USB is unfinished. Hydra's FreeBSD personality runs FreeBSD **programs**, not kernel drivers, so it does not help |
| **d. USB Ethernet / phone tethering (do first)** | Class drivers for CDC-ECM, CDC-NCM and RNDIS on the new USB access, as a second card in net-server | **9–12** including U1 and N1 (the class drivers alone: 3–4) | low: open, simple specs; QEMU has a `usb-net` device (ECM and RNDIS) and the proof step already talks to it | none needed |
| e. A Wi-Fi bridge box | A travel router (TP-Link TL-WR802N, GL.iNet Opal and the like) in client/WISP mode, cable to the NUC | **0** | none | — |

Notes on d: Android phones tether over RNDIS (newer ones also NCM); iPhones use Apple's
own protocol (not covered). Most cheap USB 3 Ethernet adapters use a Realtek RTL8153,
which has a CDC-ECM configuration (covered); ASIX AX88179 adapters use a vendor protocol
(not covered).

Why a over b: Wi-Fi frames come from anyone in radio range, so the code that parses them
should be small, in Rust, and in its own ring-3 process (a crash restarts it). Route a
keeps it that way and reuses what Hydra already does well (ring-3 drivers, the Linux layer
in services). Route b would bring about 150,000 lines of kernel C into a ring-3 process and
a large API shim that every Linux update can break; it pays off only if many Wi-Fi chips
are wanted. If the user later wants Intel or MediaTek cards too, b can still be done then,
and the nl80211 work of a is not lost (programs see the same interface).

## 4. Design of route a

```
 wpa_supplicant / NetworkManager / iw / plasma-nm      (Ubuntu programs)
        | nl80211 (generic netlink), rtnetlink, AF_PACKET, /sys, /dev/rfkill
 lx-net (genl + nl80211 relay)  linux-server (/sys/class/net, ieee80211, rfkill)
        | MSG_WIFI_* (new endpoint)                    | MSG_NETS_* (as today)
 wifi-rtw88 (new ring-3 service)  -- 802.3 frames -->  net-server (wlan0 next to eth0)
   802.11 station layer, rtw8821c chip code
        | MSG_USBDEV_* (new: claim interface, control, bulk queues)
 usb-driver (xHCI)  --DMA-->  RTL8821CU
```

- **usb-driver** gets a small device protocol (new endpoint, `MSG_USBDEV_*`): list devices
  with their descriptors; claim an interface (only the supervisor-approved driver may);
  control transfers (single, and a batch of register writes for speed); bulk OUT
  submissions; bulk IN queues that usb-driver keeps filled and whose completions it hands
  out in batches through the client's window (like the e1000 receive batches). Hot-plug is
  a notification. The Wi-Fi parser never runs inside usb-driver, which also serves the pool
  disk.
- **wifi-rtw88** is started by the supervisor when usb-driver reports a known ID (the
  ID table of rtw8821cu plus TP-Link's), after the CD-ROM eject if needed. It reads the
  firmware from the pool (`/lib/firmware/rtw88/rtw8821c_fw.bin`, Ubuntu's linux-firmware;
  or embedded like the drivers) and loads it only if its SHA-256 matches a built-in list.
- **net-server** gets a card list: each card an endpoint, a name and its own address set;
  `wlan0` speaks the same `MSG_NET_*` frame protocol as e1000 (Ethernet frames, so
  net-server needs no 802.11 knowledge). DHCP per card; the default route prefers a wired
  link with carrier.
- **lx-net** gets `NETLINK_GENERIC`: the `nlctrl` family and an `nl80211` family whose
  messages it checks (attribute lengths, `CAP_NET_ADMIN` for changes) and relays to
  wifi-rtw88; events go back to the sockets in the multicast groups. Key attributes are
  wiped after use and never logged.
- **linux-server** adds `/sys/class/net/*`, `/sys/class/ieee80211/phy0`, `/sys/class/rfkill`
  and the udev data; `/dev/rfkill` is a small character device (block/unblock turns the
  radio off in wifi-rtw88).

### Security

| Rule | How |
|---|---|
| Keys stay in the supplicant and the driver service | PMK/PTK/GTK are derived in wpa_supplicant; only the temporal keys go to wifi-rtw88 (through lx-net, which copies and wipes them, no logging), which writes them into the chip's key table and keeps no copy (after a driver restart the supplicant reconnects) |
| Over-the-air frames are parsed in ring 3 | wifi-rtw88 is its own process with no DMA, no device memory and no rights beyond its USB interface and its net-server and lx-net endpoints; the parsers (information elements, frame headers, A-MPDU reorder) are safe Rust with bounds checks, unit-tested and fuzzed on the host; a crash restarts it (the 30 s ladder) |
| Firmware is checked | SHA-256 of the blob against a list in the driver (per linux-firmware version); a mismatch refuses to load and says so. The chip cannot reach host memory over USB, so even a bad blob cannot attack the host directly (it could still misbehave on the air) |
| Who may change Wi-Fi | nl80211 changes need `CAP_NET_ADMIN` (as on Linux); NetworkManager's polkit rules for the desktop user |
| Regulatory limits | a world domain until a country is set; no access-point or monitor mode in the first version |

## 5. Tests without the hardware

| How | What it covers | Cost |
|---|---|---|
| **Host unit tests** (cargo, like `tests/host-w15-w`) | frame parsing and building, IE parsing, A-MPDU reordering, the nl80211 attribute checks, the efuse parser, the chip's descriptor formats; crypto against the IEEE 802.11 test vectors (PBKDF2-PSK, PRF, CCMP, BIP) where Hydra does crypto | free; most of the logic |
| **Fuzzing** the frame parsers on the host | crash-freedom on hostile frames | free |
| **A simulated radio** (`hwsim` mode of wifi-rtw88): the 802.11 layer against a software access point in the same test (beacons, open and WPA2 association with a fixed PSK), the frames passed in memory | the whole station layer and the nl80211 path with the real wpa_supplicant in a QEMU VM, without a chip | 2–3 agent-days, part of step W4 |
| **QEMU `usb-net`** | the USB device protocol, net-server's second card, route d (ECM, RNDIS) | free (the proof step uses it) |
| **USB passthrough of a real adapter** on the lead's PC: `usbipd-win` attaches it to WSL, QEMU takes it with `-device usb-host,vendorid=0x0bda,productid=0xc820` | the real chip end to end in a VM, before NUC runs | an adapter: **buy a second RTL8821CU stick** (any brand with `0bda:c820` or `0bda:c811`, about 10–15 EUR; the same Archer T2UB Nano is fine); a phone hotspot as the access point (it offers open, WPA2 and WPA3) |
| NUC runs | the final check of each step | the user's time; one run per step |

usbip adds about a millisecond to each control transfer, so the chip's set-up is slower in
the VM (seconds), which does not matter for testing.

## 6. The steps

Each step ends with something the user can test on the NUC. Agent-days are for one group.

| Step | What | Agent-days | Test on the NUC |
|---|---|---|---|
| 0 | Collect the adapter's USB ID (Windows Device Manager, or a Hydra boot with it plugged in); decide on a bridge box if Wi-Fi is needed now | 0 | the ID in the report |
| **U1** | usb-driver device protocol (`MSG_USBDEV_*`): claim an interface, control and bulk transfers, bulk IN queues, hot-plug notes; the Realtek CD-ROM eject | 3–4 | the adapter shows up (and leaves CD-ROM mode) in the log |
| **N1** | net-server with several cards (`eth0` + `usb0`/`wlan0`), DHCP per card, default route choice, rtnetlink link notifications | 3–4 | unchanged behaviour on Ethernet; QEMU with two cards |
| **D1** | CDC-ECM, CDC-NCM and RNDIS class driver (route d) | 3–4 | Android USB tethering: Firefox over the phone with the Ethernet cable unplugged |
| W1 | wifi-rtw88 bring-up: power-on, efuse (MAC), firmware download with the hash check, MAC/BB/RF tables, receive path; `wifi scan` in the Hydra shell | 6–8 | the list of networks around the NUC |
| W2 | 802.11 station layer: open authentication, association, data path, A-MPDU reorder, `wlan0` in net-server | 5–6 | an open phone hotspot: DHCP and Firefox over Wi-Fi |
| W3 | nl80211 in lx-net, `/sys/class/net`, `/sys/class/ieee80211`, rfkill, `SIOCGIWNAME`; `wpa_supplicant` and `iw` from Ubuntu; key install (WPA2-PSK) | 6–8 | the home network with WPA2 via `wpa_supplicant` (shell: `wifi connect`) |
| W4 | WPA3-SAE and PMF; the simulated radio for VM tests | 3–5 | the home network with WPA3 (if the router has it) |
| W5 | NetworkManager + plasma-nm in the image: udev data, polkit, DHCP handover; the KDE applet | 4–6 | connect from the KDE panel; reconnect after a restart |
| W6 | Power save, roaming between access points, regulatory per country, Bluetooth coexistence settings, recovery after the driver restarts | 3–5 | a day on Wi-Fi without drop-outs |

Totals: route d (U1, N1, D1) **9–12**; Wi-Fi on top (W1–W6) **27–38**; everything about
**36–50 agent-days**. Wi-Fi without the KDE applet (to W3) is about **26–32** from today.

## 7. Proof step (done in this wave)

**What it proves:** that usb-driver can drive a USB network device that is neither a disk
nor HID (a second configuration, an alternate setting, a bulk IN/OUT pair), move Ethernet
frames both ways, and how fast its control and bulk transfers are. It does not prove
anything about the RTL8821CU itself.

**How:** `userland/drivers/usb-driver/src/gw.rs` (pure parts in `ecm.rs`, host tests in
`tests/host-w15-w`) runs once while the device is set up, and only for vendor 0525 product
a4a2 (QEMU's `usb-net`). The VM:
`HYDRA_QEMU_EXTRA="-netdev user,id=un1 -device usb-net,netdev=un1,bus=xhci.0"` with
`--usb` (QEMU's xHCI), via `scratch/quick102.sh`.

**Results:** in QEMU (KVM, 2 CPUs; `usb-net` is a full-speed device with 64-byte packets), run
`gw1` of 2026-12-09, all steps passed:

| Test | Result |
|---|---|
| Control IN, GET_DESCRIPTOR 18 bytes, 500 times | 500 of 500, **5,692 per second** (0.18 ms each) |
| Control OUT without data, 500 times | 500 of 500, **5,078 per second** |
| Finding the CDC Ethernet configuration (the device's second one) | configuration 1, interfaces 0 and 1 (alternate 1), bulk IN 0x82 / OUT 0x02, MAC 52:54:00:12:34:56 |
| DHCP DISCOVER out, OFFER in | OFFER of 10.0.2.15 from 10.0.2.2 (QEMU's user network), **6.1 ms** after the DISCOVER |
| Bulk OUT, 196-byte frames | 5,789 per second one at a time; **16,005 per second** with 16 queued |
| Bulk OUT, 1,514-byte frames | 9.0 MB/s one at a time; **24.9 MB/s** with 16 queued |

The device was left configured; the keyboard and tablet set up after it worked as before,
and the shell came up normally.

What it means for the plan:
- **Control transfers are fast enough.** The RTL8821CU's set-up is a few thousand
  register accesses plus about 750 firmware writes: at about 5,000 a second (QEMU; real
  USB 2 hardware is limited to a few thousand by the bus's 125 µs microframes) that is one
  to two seconds, like Linux. No batching is needed for a start.
- **Bulk transfers work for any device, and queueing matters:** with 16 transfers queued
  instead of one at a time the rate is 2.8 times higher. The device protocol (step U1) must
  keep several bulk transfers in flight, in both directions, rather than the disk path's
  one at a time.
- **Route d is mostly there:** the ECM function, the frames and the DHCP exchange worked on
  the first try; what is missing is the plumbing (U1, N1), not the USB part.
- Not shown: real-hardware rates (QEMU's numbers measure the software path, not the wire),
  bulk IN rates under load, the RTL8821CU itself.

## 8. Open questions for the user

1. **The adapter's USB ID** (Device Manager > the adapter > Properties > Details > Hardware
   Ids, e.g. `USB\VID_0BDA&PID_C820`). Does it first appear as a CD-ROM drive?
2. **Is a bridge box or phone tethering acceptable** until Wi-Fi works? Which phone
   (Android works with route d; iPhone does not)?
3. **Which security does the home network use**: WPA2-Personal, WPA3-Personal, or mixed?
   Any enterprise (802.1X) network to join?
4. **Country** for the regulatory domain.
5. **Bluetooth** of the same stick: wanted later (a separate piece of work), or not at all?
6. **Buying a second RTL8821CU stick** (about 10–15 EUR) for the lead's PC, so most testing
   needs no NUC runs?
7. The route: **d first, then a** (recommended), or straight to a, or b?

## 9. USB devices for other drivers, and USB networking (wave 16, steps U1, N1, D1)

### 9.1 The USB device protocol (`MSG_USBDEV_*`, endpoint 0x37)

usb-driver keeps the controller, the hubs, HID, disks and the device addresses. Every
device it has no driver for is offered to other services through endpoint
`ENDPOINT_USB_DEV` (0x37), served by usb-driver next to its input endpoint. The full
argument layouts are in `src/ipc/protocol.rs` (labels 0xB101 to 0xB109, reply 0xB1FF).

| Label | What |
|---|---|
| `MSG_USBDEV_LIST` | every device: handle, IDs, class, speed, port, configurations, flags (internal, claimed), the claim's owner |
| `MSG_USBDEV_EVENTS` | hot-plug events after a sequence number (add, remove), plus usb-driver's epoch: a new epoch means usb-driver restarted and every handle is void |
| `MSG_USBDEV_DESCRIPTOR` | device, configuration or string descriptor (at most 4096 bytes) |
| `MSG_USBDEV_CLAIM` | claim interface + alternate setting in a configuration: the first claim selects the configuration; the interface's endpoints are set up on the controller |
| `MSG_USBDEV_RELEASE` | release one interface, or (handle 0) every claim of the caller (a restarted driver starts with this) |
| `MSG_USBDEV_CONTROL` | a control transfer on a device the caller has a claim on |
| `MSG_USBDEV_BULK_OUT` | a batch of bulk OUT transfers (16 slots of 16 KiB per endpoint, queued on the controller) |
| `MSG_USBDEV_IN_START` | keep `depth` (at most 16) IN transfers of `size` bytes (at most 32 KiB) queued on a bulk or interrupt IN endpoint |
| `MSG_USBDEV_POLL` | finished IN transfers (records in the window), finished/failed OUT counts, the event sequence |

Wake-ups: the supervisor forwards the xHCI interrupt (usb-driver's endpoint) to each
client (`forward_irq`), so a client polls when transfers finished; it also polls on a short
timer while it has an adapter.

**Security.**
- Only services the supervisor allowed (`allow_client(ENDPOINT_USB_DEV, …)`, today only the
  USB network driver) may call the endpoint. The kernel refuses everyone else with `EPERM`
  and writes the caller's endpoint into `args[3]` bits 32..63, so usb-driver knows who
  owns each claim without trusting the caller.
- Claims are exclusive: an interface claimed by one service answers `EBUSY` to the others.
  Devices usb-driver drives itself (hubs, HID, disks) answer `EPERM`.
- Control requests are filtered (`udesc::control_allowed`). `SET_ADDRESS`,
  `SET_CONFIGURATION`, `SET_FEATURE`, `SET_INTERFACE` and anything to another client's
  interface or endpoint are refused. Data stages are limited to 4096 bytes.
- Every descriptor walk is bounded: zero lengths and lengths past the end stop it, and at
  most 30 endpoints are taken. Every window offset and length from a client is checked.
  Every length a device reports is clamped to the buffer the transfer had.
- DMA goes only through usb-driver's existing buffers (its IOMMU domain under `--iommu`).
  IN and OUT buffers are power-of-two sized and aligned, so no TRB crosses 64 KiB.
- A stalled endpoint is recovered by usb-driver (Reset Endpoint, Set TR Dequeue,
  `CLEAR_FEATURE(ENDPOINT_HALT)`), and the queue is restarted: one endpoint per poll, with
  short deadlines, since usb-driver serves keyboard input and disks in the same thread.
  Plugged and unplugged devices are handled for `MSG_USBDEV_EVENTS` (and for input
  requests), not for every request.
- The kernel cannot take DMA memory back, so the rings and buffers of a released claim (a
  release, a failed claim, an unplugged device) go to a pool that later claims take from:
  replugging an adapter does not use up DMA memory.
- A client whose call timed out does not touch the shared window again until a later call
  was answered (usb-driver serves one request at a time, so the old one is over then).

**Realtek CD-ROM eject.** A Realtek Wi-Fi stick that first shows up as a "driver CD"
(0bda:1a2b RTL8821CU/RTL8811CU, 0bda:a192 RTL8192FU) gets usb_modeswitch's `StandardEject`.
That is four Bulk-Only commands: PREVENT ALLOW MEDIUM REMOVAL and START STOP UNIT (eject),
to LUN 0 and then LUN 1, each followed by reading its 13-byte status. The stick then comes
back as its Wi-Fi function. The user's 0bda:c820 is already in Wi-Fi mode and does not need
this.

### 9.2 net-server with several cards (N1)

- **Cards.** net-server knows `eth0` (index 2, the e1000 driver) and `usb0` (index 3,
  `ENDPOINT_USB_NET`); `wlan0` goes in the same table (`nic.rs`: `ENDPOINTS`, `INDEX`,
  `NAMES`). Each card has its own driver window, MAC, counters, interface (`iface.rs`) and
  DHCP client.
- **usb0 comes and goes.** net-server asks usbnet-driver for its status when its doorbell
  rings without an adapter, when a received batch carries another status word (state
  changes, adapter generation), and every 5 s while there is an adapter; a system with only
  `eth0` never waits on usbnet-driver. Three unanswered status requests in a row count as
  "adapter gone" (one or two keep the lease). A new adapter gets its MAC and DHCP; a gone
  one loses its address, routes and ARP entries (the ARP cache is per card: two LANs may
  use the same addresses). An adapter replaced between two checks (another generation)
  goes and comes again.
- **Default route** (`route.rs`, host-tested): the first card in priority order (wired,
  USB, later Wi-Fi) that has an address, carrier and a gateway, then one with an address
  and carrier, then one with an address. A destination in a card's own subnet leaves by
  that card; a packet whose source address is one card's (a bound socket, a reply) leaves
  by that card. The status page (and so `/proc/net/*`, the kernel's interface view) shows
  the default route's card. `MSG_NETS_DHCP` takes a card (`args[0]`, 0: the first card
  without an address).
- **rtnetlink.** When interfaces change, net-server rings its doorbell with bit 2. lx-net
  then compares links, addresses and routes, and sends `RTM_NEWLINK`/`DELLINK`,
  `NEWADDR`/`DELADDR` and `NEWROUTE`/`DELROUTE` to namespace-0 routing sockets that joined
  the groups (`ip monitor`, NetworkManager).
- **AF_PACKET per interface.** Every frame carries its interface index. A socket bound to
  `usb0` (`bind`, `SO_BINDTODEVICE`) sees only that card's frames and sends on it. Index 0
  sends on the default route's card.
- **One card: no change.** Without usb-driver or with `nousbnet`, net-server runs exactly
  as before (std suite unchanged).

### 9.3 The USB network class driver (D1, `userland/drivers/usbnet-driver`)

- **Protocols.** CDC-ECM, CDC-NCM (NTB16) and RNDIS. It reads every configuration and
  picks NCM, then ECM, then RNDIS (as Linux does). The fw_cfg file `opt/hydra/usbnet`
  (`ecm`, `ncm`, `rndis`) prefers one.
- **Bring-up.** It claims the communication and data interfaces (the data interface's
  bulk alternate) and reads the MAC: the `iMACAddress` string, or RNDIS
  `OID_802_3_PERMANENT_ADDRESS`. It sets the packet filter and keeps 8 bulk IN transfers
  of 16 to 32 KiB queued, plus 2 on the notification endpoint.
- **Interface to net-server.** It speaks the network driver protocol of the e1000 driver
  (`MSG_NET_*`), so net-server treats it like any card. `MSG_NET_GET_STATUS` also says
  whether an adapter is there and which protocol it speaks.
- **Hostile devices.** RNDIS data offsets and NCM tables are bounds-checked: at most 32
  NDPs and no datagram outside the block. Random and mutated input is in
  `tests/host-w16-n`. Outgoing NCM blocks honour the device's `wNdpOutAlignment` and
  `dwNtbOutMaxSize`.
- **Retries.** A device whose set-up failed is tried again (3 attempts, 1 s and 2 s
  apart); after an unplug, or when events were lost, the devices are looked at again.

The proof step's `gw.rs` (section 7) is gone from usb-driver; its pure part `ecm.rs` and its tests stay in `tests/host-w15-w`.

## 10. Step W1: the RTL8821CU driver, bring-up and passive scan (wave 20, group 20-W)

**What exists.** `userland/drivers/wifi-rtw88` is a ring-3 service (endpoint `ENDPOINT_WIFI`
0x39) for the TP-Link Archer T2UB Nano (RTL8821CU, `0bda:c820`) and the 14 other RTL8821CU IDs
that Linux knows (`RTW8821CU_IDS` in `src/ipc/protocol.rs`). The code is ported from Linux's
rtw88 under its **BSD-3-Clause** option (notice and file table in
`userland/drivers/wifi-rtw88/THIRD-PARTY.md`); no GPL-2 code. The register tables are generated
by `tools/wifi/rtw88_gen.py` from `rtw8821c_table.c`.

- **Start.** usb-driver signals the supervisor (`USBDEV_SIGNAL_WIFI`) when a device with one of
  these IDs is added; the supervisor then starts `wifi_driver`. The boot word `wifi` or the
  fw_cfg file `opt/hydra/wifi` start it without a device (for tests); `nowifi` never starts it.
- **Bring-up.** Finds the vendor interface (bulk IN + 2–4 bulk OUT) in the configuration and
  claims it. Then it runs the rtw88 probe: MAC power on, firmware download, efuse (MAC address,
  RFE option, crystal cap), hardware feature report, power off. Then the start: power on,
  firmware again, MAC init, BB/RF/AGC tables, H2C general/phydm info, coex Wi-Fi-only set-up,
  security engine, RCR, station port, and the RX bulk-IN queue (32 KiB, 8 deep).
- **Firmware.** Not built in. `SYS_FIRMWARE` (75; only the Wi-Fi service may call it) reads
  `/usr/lib/firmware/rtw88/rtw8821c_fw.bin` or `.bin.zst` from the pool's Ubuntu root. The driver
  unpacks zstd (ruzstd, MIT) and accepts only a SHA-256 on its built-in list (`fw::KNOWN`):
  `2ef409bc…32f3f0`, rtw8821c_fw.bin v24.11.0 from linux-firmware 20260319 (Ubuntu
  `linux-firmware-realtek` 20260319.git217ca6e4-0ubuntu1). **The pool must have
  `linux-firmware-realtek` installed** (it did not when W1 was written).
- **No transmission.** TX is paused (`REG_TXPAUSE` = 0xff) right after every MAC power-on and
  never holds another value: the MAC set-up writes 0xff where Linux writes 0 (review 1), and it
  is written again at the end of the start, after every channel change and at the end of a scan.
  Firmware pages and H2C commands go through the beacon and H2C queues to the chip, not on the
  air. Only world-domain channels are accepted (1–14, 36–64, 100–144, 149–165, all passive).
  W1 sends no frame of its own (passive scan only). TXPAUSE does not cover the MAC's hardware
  auto-responses (ACK/CTS) to frames sent to the adapter's address; while the adapter has sent
  nothing (no probe request, no association) no station has a reason to send it any, but no
  register forbids the responses.
- **If the firmware download stalls on the real adapter** ("firmware does not start" in
  `wifi status`), the first thing to try is the boot word `rtwlatepause`: the TX queues are
  then paused right after the firmware download instead of right after the power-on (Linux
  leaves them unpaused during the download; the MAC set-up and the H2C commands still come
  after the pause). Nothing is rebuilt; the log shows `[wifi] late-pause: …`.
- **Scan.** 120 ms per channel over the 39 world channels; beacons and probe responses are parsed
  (SSID, BSSID, channel from DS/HT, signal from the PHY status, security from RSN/WPA IEs:
  open, OWE, WEP, WPA, WPA2(-PSK/-EAP), WPA3(-SAE/-EAP)) into a table of up to 256 networks.
- **Shell.** `wifi` / `wifi status` (state, chip, MAC, firmware, counters) and `wifi scan`
  (prints the table; Ctrl+C stops waiting). Admin protocol: `ADMIN_NET` op `NET_WIFI`.
- **Supervision.** Pings are answered during the bring-up too; a failed set-up is retried after
  an unplug/replug, a device that refuses (unknown RFE option, firmware not starting) is reported
  in `wifi status`.

**Tests.** `tests/host-w20-w` (37 tests): SHA-256 vectors, firmware header and unpack (also the
real file when `scratch/fwdl` has it), efuse parsing, table conditions, power sequences, the
register write order of probe/start compared with the Linux sequence through a register
model, the firmware download packets and DDMA, H2C packets, RX descriptors and PHY status,
beacon/RSN parsing, world channels, the scan table, the USB interface search, the invariant that
TX is never unpaused, and fuzzing (beacons, RX buffers, efuse, firmware, USB descriptors).
QEMU: the driver starts with `opt/hydra/wifi`, reports "no adapter", the suites are unchanged.

**What remains of W1.** Validation on the real adapter (NUC); TX power tables and
calibration (IQK/LCK) are not run (not needed to receive, needed for W2); coex TDMA/BT-info
H2C are left out (Bluetooth is off); active scan (probe requests) is written but not used.
Register writes are one USB control transfer and one usb-driver request each (about 6000
for the tables, 1–2 s): usb-driver does its own work (keyboard, mouse) between requests, the
driver yields every 32 transfers, and a transfer times out after 250 ms (`MSG_USBDEV_CONTROL`
low half of `args[3]`, reviews 1 and 2) so a stalled adapter ends the set-up attempt fast (3 attempts). Batching
would need a new usb-driver request and would hold usb-driver longer per request; not done.
On the NUC: type and move the mouse while the adapter is plugged in, and check they stay smooth.

**For W2+ without the NUC.** usbipd-win can pass a second RTL8821CU adapter from Windows into
WSL (`usbipd bind`/`attach --wsl`), and QEMU's `-device usb-host,vendorid=0x0bda,productid=0xc820`
then gives it to a Hydra VM. This needs a WSL kernel with `usbip`/`vhci-hcd` (the stock WSL
kernel has it) and makes driver iteration possible on this PC.

## 11. Step W2: the 802.11 station, open networks, wlan0 (wave 21, group 21-W)

**What exists.** The driver joins **open** networks and carries data for net-server's
`wlan0`. New files: `txpower.rs`, `join.rs` (ported, BSD-3-Clause, see `THIRD-PARTY.md`),
`sta.rs`, `link.rs`, `data.rs`, `reorder.rs` (Hydra's own, from IEEE 802.11-2020).

- **Joining.** `wifi connect SSID` (hydra-shell) → `MSG_WIFI_CONNECT`: if a scan of the last
  30 s heard the network the driver joins at once, else it scans first (≈4.7 s). It picks the
  strongest open BSS with that SSID on a channel where it may transmit, tunes it, writes the
  channel's TX power, the BSSID and the beacon filter, opens the TX queues, runs the
  firmware's IQK, then: open-system authentication (300 ms, 3 tries), association (300 ms,
  3 tries; rates, HT capabilities for HT20 MCS 0–7 with short GI, WMM information element),
  then port set-up (network type, AID), the firmware's media status, default port and rate
  adaptation (RA info H2C: rate ID and mask from the access point's rates as
  `rtw_update_sta_info` computes them), the response rates and the EDCA parameters of the WMM
  element. No VHT (it would need 80 MHz), no 40 MHz, no power save, no TX aggregation.
- **Data.** Ethernet ↔ 802.11 (ToDS out, FromDS in, LLC/SNAP, QoS data with TID 0 when the
  access point has WMM, A-MSDU subframes in), duplicate detection, A-MPDU reception with a
  reorder buffer per TID (Block Ack agreements from ADDBA requests, window ≤ 64, 100 ms hole
  timeout; the chip answers Block Ack requests by itself as Linux leaves it). Protected frames
  are counted and dropped (W2 has no keys). A failed bulk OUT transfer ends net-server's batch and drops data frames at
  once for 1 s ("TX stalled" in the log), so a wedged pipe cannot hold the main loop. The firmware's rate reports (C2H 0x0c) show in
  `wifi status` as "tx rate".
- **Leaving.** `wifi disconnect` (deauthentication, then the queues close), deauthentication or
  disassociation by the access point, beacon loss (3 s without beacons or other frames from
  it → a unicast probe request, 1 s more → down). The driver joins the asked-for network again
  every 30 s while it is not connected, until `wifi disconnect`.
- **wlan0.** The driver serves `ENDPOINT_WIFI_NET` (0x3A, through its primary endpoint
  `ENDPOINT_WIFI`) with the network-driver protocol (`MSG_NET_*`). The status word's
  generation moves with each association, so net-server treats a new association as the card
  coming back (fresh DHCP); `args[1]` of `MSG_NET_GET_STATUS` is 1 while associated. The kernel
  passes the driver's doorbell to net-server (`NOTIFY_NIC3`). net-server prefers eth0, then
  usb0, then wlan0 for the default route.
- **`/etc/hydra/wifi.conf`.** A line `ssid=NAME` makes the driver join that open network by
  itself (looked at every 10 s while not connected; read through `SYS_FIRMWARE` name
  `@wifi.conf`, 4 KiB at most). Meant for remote tests; `wifi disconnect` stops following it
  until the next `wifi connect` or driver restart.
- **`wifi status`** shows `state:` (connecting/connected), `link:` (SSID, BSSID, channel, band,
  signal, time), `rates:`, `association:`, `tx rate:`, `traffic:` counters, `tx queues:` (open
  or paused, with the TX power index range), `knobs:`, `network wanted:`, `last error:`.

**The TX and regulatory rules (world domain, no country setting).** The TX queues
(`REG_TXPAUSE`) are 0xff except between `join_prepare` and leaving; `Chip::send` refuses every
frame while they are closed. They open only if `scan::tx_allowed(channel, beacon heard)`:

| Band | Channels | Transmit |
|---|---|---|
| 2.4 GHz | 1–11 | yes |
| 2.4 GHz | 12–14 | never (NO-IR in the world domain; passive scan only) |
| 5 GHz UNII-1 | 36–48 | only to join a network whose beacon the scan heard **on that channel** (the "beacon hint" Linux applies to the world domain's NO-IR channels) |
| 5 GHz UNII-2/2e (DFS) | 52–64, 100–144 | never |
| 5 GHz UNII-3 | 149–165 | as UNII-1 |

The scan stays passive (no probe requests anywhere); the only probe request is the unicast
one to the joined access point on beacon loss. TX power: the efuse base and power-by-rate
table as rtw88 computes them, limited by **the lowest limit of every regulatory domain** in
rtw8821c's limit table (FCC, ETSI, MKK, … at 20 MHz), clamped to 0..63; scans, channel changes
and leaving close the queues. 20 MHz only.

**Test knobs** (boot words, passed by the supervisor as driver arguments):
`rtwnoampdu` (decline Block Ack: no A-MPDU reception), `rtwfixrate` (data at 1 Mbit/s or
6 Mbit/s, no rate adaptation), `rtwlowpower` (TX power index ≤ 0x18), and W1's `rtwlatepause`.

**Tests.** `tests/host-w21-w` (30 tests): the world-domain TX power limits against the table,
power index composition and the RFE 2/4 quirk, AGC registers and the power cap, management and
data descriptors (rate ID, rate, hardware/software sequence numbers, checksum, the padding
for transfers of a packet-size multiple, every length 1..2100 for 64/512/1024-byte packets),
the rate IDs and masks of `rtw_update_sta_info`, queue → pipe, the mailbox rotation, the
station (authentication, association, retries, refusals, WMM/HT, beacon loss, deauth, ADDBA
accept/decline, DELBA), Ethernet ↔ 802.11 and A-MSDU, the reorder window (holes, timeouts,
wrap, old/duplicate frames), and **a scripted access point at the chip seam** (the register
model of `tests/host-w20-w`): joining end to end (register order: channel, power, BSSID before
the queues open; IQK; the authentication on the management pipe; port, mailbox commands,
RRSR and EDCA after association), data both ways, reordering, link loss of three kinds, the
regulatory table at the chip (the queues never open on 12–14, DFS, or 5 GHz without a beacon
on that channel), fuzzing of the link (the queues are open exactly while joining or joined),
the reorder window and the parsers. `tests/host-w20-w` still passes (TX stays paused in the
bring-up and the scan).

**What remains.** WPA2-PSK (W3, below); 40/80 MHz and VHT; TX A-MPDU; power save; an active
scan on the allowed channels; LCK and the thermal TX power tracking; scanning while connected
(`wifi scan` answers `EBUSY` then, and while a join waits to start).

### 11.1 W3 design notes: WPA2-PSK (done in wave 22: section 12)

- **Keys.** PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32) (Hydra's own SHA-1/HMAC, about
  8192 SHA-1 blocks: ~10 ms); PTK = PRF-384(PMK, "Pairwise key expansion", min/max(AA, SPA) ||
  min/max(ANonce, SNonce)) → KCK 16, KEK 16, TK 16 (CCMP).
- **4-way handshake** (EAPOL-Key over the data path, ethertype 0x888E, not passed to net-server):
  message 1 → SNonce from RDRAND, message 2 with the MIC (HMAC-SHA1-128 with KCK, key
  descriptor version 2) and our RSN element (exactly as in the association request); message 3:
  check MIC and ANonce, compare the RSN element with the beacon's, unwrap the GTK (AES key wrap
  with KEK, RFC 3394) from the key data; message 4. Replay counter checks; 1 s timeouts, 3 tries
  per message; a failure → deauthentication with reason 15 and `last error`.
- **Association.** The RSN element (version 1, group CCMP or TKIP (group only), pairwise CCMP,
  AKM PSK (2), capabilities 0) in the association request; networks whose pairwise ciphers
  lack CCMP are refused; WPA3-SAE/PSK transition networks join as WPA2-PSK.
- **Hardware crypto.** rtw88's `sec.c` (`rtw_sec_write_cam`, BSD-3-Clause): pairwise key in a
  CAM entry with the MAC ID, group key (GTK) with its key ID; the TX descriptor's `sec_type`
  (CCMP 3) and the chip adds the CCMP header and MIC; RX frames come decrypted (the
  descriptor's `decrypted` bit); the driver strips the 8-byte CCMP header. Group key
  handshakes (rekeying) update the GTK CAM entry. Software CCMP (AES-CCM) as a fallback for
  tests only.
- **Secrets.** The passphrase comes from `wifi connect SSID` (hydra-shell asks for it without
  echo) or `/etc/hydra/wifi.conf` (`psk=`, root-only file); the driver keeps only the PMK in
  memory, never logs it, and wipes it on disconnect.
- **Tests.** The IEEE 802.11 test vectors (PBKDF2/PRF, the 4-way handshake MICs), AES key wrap
  vectors (RFC 3394), the scripted access point extended with a WPA2 authenticator.

## 12. Step W3: WPA2-Personal (wave 22, group 22-F)

**What exists.** The driver joins **WPA2-PSK** networks (and still open ones). The supplicant
is the driver's own (section 11.1's design); `wpa_supplicant`/nl80211 from section 6's W3 row
moved to W5 (see 12.4). New files: `crypto.rs`, `eapol.rs`, `rand.rs` (Hydra's own) and
`sec.rs` (ported from rtw88's `sec.c`/`mac80211.c`, BSD-3-Clause, see `THIRD-PARTY.md`).

- **Which networks.** `eapol::choose` reads the beacon's RSN element: open → as in W2; RSN with
  AKM PSK (2) and CCMP pairwise → WPA2-PSK, group cipher CCMP or TKIP (mixed mode: the chip
  decrypts TKIP group frames, the driver checks Michael and the TSC); WPA2/WPA3 transition
  (PSK + SAE) → WPA2-PSK. Refused with a reason in `last error`/the shell: SAE only ("WPA3 not
  supported yet (it comes in step W4)"), WPA1-only, WEP, no CCMP pairwise, 802.1X (Enterprise),
  PSK-SHA256 or FT-PSK only, OWE, "protected management frames required" (MFPR; PMF is W4).
  `wifi connect` picks the strongest network with the SSID that can be joined; if none can be,
  the strongest one's reason is shown.
- **Association.** Our RSN element (version 1, the network's group cipher, pairwise CCMP, AKM
  PSK, capabilities 0) goes after the rates, before HT capabilities; message 2 carries the same
  bytes.
- **Keys.** PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32) (or the 64 hex digits of a raw
  PSK); PTK = PRF-384 → KCK, KEK, TK. SNonce from RDRAND mixed through SHA-256 with the TSC
  (`wifi status` warns if the CPU has no RDRAND).
- **4-way handshake** (EAPOL, ethertype 0x888E: frames from the access point to us go to the
  supplicant, never to net-server; net-server sees the link "up" and may send only once the
  port is authorized). Message 1: no Install/Encrypted bits, replay counter must grow, the
  SNonce is kept across retransmitted message 1s (so a message 3 for any of our message 2s
  works) and renewed for a new handshake. Message 3: Install, Encrypted and Secure set, a
  replay counter above the answered message 1's, MIC, same ANonce, key length 16, GTK
  unwrapped (RFC 3394) from the key data, the RSN element compared with the beacon's (differs →
  deauthentication with reason 17). Message 4 is sent **before** the pairwise key goes into
  the chip (so it leaves unencrypted), the keys are installed once (a retransmitted message 3
  gets a message 4 but no reinstallation: no packet-number reset, KRACK; it is not counted
  or logged as a rekey). Once the pairwise key is installed EAPOL frames must come
  protected, except a message 3 or a message 1 within 5 s of the installation (the access
  point did not get message 4, has no key yet, and sends message 3 again or starts over;
  wpa_supplicant drops such a message 1 only with PMF). **Answers go as the question came**
  (review 2): an unprotected message 3/1 gets an unprotected message 4/2, a protected one
  (a rekey) a protected answer. wpa_supplicant encrypts once its PTK is installed
  (`wpas_glue.c` `wpa_ether_send`; `process_3_of_4` sends 4/4 before `install_ptk`), but a
  mac80211 access point without the station's PTK drops protected frames
  (`rx.c` `ieee80211_rx_h_decrypt` → `RX_DROP_U_UNPROTECTED`), so its hostapd would never
  see that message 4. Later, an unprotected message 1 on an established link is dropped
  (no forced rekey). Group key handshake
  (rekey, protected): MIC, unwrap, group message 2, the new GTK in the CAM at its key ID (a
  repeated key is not written again). A new 4-way handshake while connected (PTK rekey) keeps
  the port open and rewrites the pairwise entry.
- **Timeouts and failures.** Up to 6 s for the first message 1 (slow access points), then
  1 s per stage, 3 tries (the last message is sent again); more than 6 message 1s, a stage
  timeout, a bad RSN element → deauthentication with reason 15 (17 for the RSN element) and
  `last error`. **Wrong passphrase** (review 1): only evidence counts, the access point
  sending message 1 again after our message 2 or deauthenticating us with reason 15, 16 or
  23 during the handshake; a lost message 3 or another deauthentication reason is no
  evidence. A repeated message 1 counts only if its replay counter is above the
  association's first message 1 (the access point's own retransmission), and one
  association counts once. One such handshake: "… wrong passphrase? trying once more", the
  PMK is kept and the join is tried again 2 s later; the second in a row: "… refused our
  handshake twice in a row; wifi connect asks for it again", the PMK is dropped and the
  driver's state becomes `WIFI_STATE_NEED_KEY` (6): the shell asks again. Failures without
  evidence keep the PMK ("the passphrase is kept; trying again"): retried after 2 s three
  times, then after 30 s, 1, 2, 4, 5 minutes (a manual `wifi connect` or a working
  handshake starts over). A network that came from `wifi.conf` and lost its PMK has the
  file read again (every 10 s), but a `psk=` whose PMK was the refused one (its SHA-256 is
  kept, never the PMK) is not tried again for 30 minutes: an edited file is taken at once.
  **Remaining risk** (without PMF, W4): message 1 and deauthentication frames carry no MIC,
  so an attacker in radio range can forge the evidence in two associations in a row; the
  cost is a denial of service (the shell asks for the passphrase again, an unchanged
  `wifi.conf` waits 30 minutes), never a key. A forged message 1 while we wait for message
  3 replaces the ANonce, so the real message 3 fails its check: the same denial of service
  wpa_supplicant has. Without a PMK for the SSID the join does
  not start ("the network is secured (WPA2-PSK): a passphrase is needed").
- **Hardware CCMP** (`sec.rs`): pairwise key in CAM entry 4 (the first after the four
  default-key entries, reused on rekey), group keys in entries 0–3 by key ID, broadcast address,
  type AES (4) or TKIP (2); the eight words written 7 → 0 as `rtw_sec_write_cam`. TX: the driver
  writes the CCMP header (packet number from 1, key ID 0) and sets Protected, the descriptor's
  `sec_type` 3, the chip encrypts and appends the MIC (mac80211's `GENERATE_IV` way). RX: frames
  with the descriptor's `decrypted` bit keep their CCMP header and MIC, which the driver strips.
  Packet numbers are checked per TID and non-QoS, for the pairwise key and for each group key
  ID (group frames of different access categories may arrive out of order), **after** the
  A-MPDU reorder buffer (IEEE 802.11 order); replays and frames that do not decrypt are
  counted and dropped. Unprotected data frames on a secured link are EAPOL (not in an
  A-MSDU) or dropped **before** they reach the link-alive timer, the duplicate check or the
  reorder windows (a forged frame cannot shift them). Fragments are dropped (no
  reassembly). A-MSDUs whose first subframe starts with an LLC/SNAP header are dropped (the
  A-MSDU bit is outside CCMP's MIC: FragAttacks, CVE-2020-24588, as mac80211), and a group
  A-MSDU carries only group subframes (a group-key holder cannot send unicast frames as the
  access point). On open networks EAPOL frames go to net-server as in W2. `disconnect`, link loss and failures clear the
  CAM entries, the keys and the packet numbers.
- **Software CCMP** (AES-CCM in `crypto.rs`), boot word `rtwswcrypto` (driver argument
  `sw-crypto`): nothing goes into the chip's key table (except a TKIP group key, whose RC4 stays
  the chip's), frames are encrypted/decrypted by the driver. For tests and as a fallback if the
  chip's CCMP misbehaves on the NUC.
- **Secrets.** `wifi connect "SSID"` in hydra-shell asks `passphrase:` without echo when the
  driver reports `NEED_KEY` (empty line gives up; 8–63 printable ASCII or 64 hex digits; 3
  tries, after a wrong one the last error is shown first). The driver keeps only the PMK
  (`Psk`, wiped on drop), never logs it and forgets it on `wifi disconnect` or a wrong
  passphrase. Copies are wiped on a best-effort basis: the shell's input line (one buffer
  that is never reallocated, erased characters zeroed) and its request buffer; the kernel's
  admin input and the driver window's passphrase bytes (whatever the driver answers, also on
  a timeout); the driver's window, the PMK, the PTK, temporary KCK/TK copies, and the keys in
  the supplicant's output list. Not covered: copies the compiler makes in registers or on
  the stack, and the kernel's IPC message path (lengths only). `/etc/hydra/wifi.conf` may add
  `psk=PASSPHRASE` (quoted or bare, or 64 hex digits) next to `ssid=`; it is used only if the
  file belongs to root and has no group/other permissions (`chmod 600`) and `/etc/hydra` is
  root's and not writable by group or others, nor `/` or `/etc` of the Ubuntu root; the
  kernel checks and reads the same file node (`SYS_FIRMWARE("@wifi.conf")` reports
  "private" as bit 32 of its result, the reason if not in bits 33..35, and wipes its
  buffer); a symbolic link is not read. Otherwise the driver logs once "psk= ignored:"
  and why (owner, mode, the directories) or "wifi.conf is not read: the file is a symbolic
  link".
- **`wifi status`** adds `security:` (e.g. "WPA2-PSK (CCMP), keys installed 754 s ago (group key
  1, the chip's CCMP), 2 group rekeys, 0 pairwise rekeys", or the handshake stage),
  `protection:` (EAPOL in/out, decrypt errors, replays, unprotected dropped, MIC failures),
  `passphrase: known for NAME (kept as its PMK until wifi disconnect)`, and `sw-crypto` in
  `knobs:`.

**Log lines** (`[wifi]`): `joining NAME (BSSID) on channel N, signal S dBm, WPA2-PSK (CCMP)`,
`connected: AID …`, `waiting for the 4-way handshake (WPA2-PSK)`, `WPA2 4-way handshake done:
pairwise and group key 1 installed (the chip's CCMP); the link is up`, `group key handshake done
(key 2)`, `pairwise key renewed (4-way handshake)`, `not connected: … wrong passphrase? …`.

### 12.1 Tests

`tests/host-w22-f` (35 tests, 8 of them for the review 1 fixes and 4 for review 2): SHA-1 (FIPS 180-4) and HMAC-SHA1 (RFC 2202), PMK (IEEE
802.11-2020 J.4), PRF (J.3), AES-128 (FIPS 197), key wrap (RFC 3394 and a 256-bit key), CCMP
(the IEEE 802.11 sample MPDU, damaged bits, QoS TIDs), Michael (the standard's chain), the
PTK and a message 2 MIC (values from Python's `hmac`/`cryptography`, an independent
implementation); network choice and our RSN element; passphrase and `wifi.conf` parsing; and
**a scripted WPA2 access point** (an authenticator written in the test, at the chip seam of
`tests/host-w20-w`'s register model; the "air" applies the CCMP the driver configured in the
CAM): join end to end (the RSN element in the association request, message 2 in the clear at
the lowest rate, message 4 before the CAM write, the CAM entries word by word), data both ways
(packet numbers, replays, unprotected and undecryptable frames dropped), the replay check after
reordering, a wrong passphrase, timeouts (no message 1; lost message 3; repeated message 1),
replayed/retransmitted/forged message 3 (no key reinstallation), an RSN element mismatch,
deauthentication before and during the handshake, group rekey (and replays of it), a PTK rekey,
an hour with a group rekey every 10 minutes, software CCMP, a TKIP group key (Michael, TSC),
"passphrase needed" and the wipe on disconnect, the supplicant alone, and fuzzing of EAPOL-Key
and protected frames. `tests/host-w21-w` and `tests/host-w20-w` still pass (W2's open-network
path is unchanged; a protected frame on an open network is still counted and dropped).

### 12.2 Not in W3

PMF (802.11w) and WPA3-SAE (W4); WPA1; TKIP pairwise; Enterprise; PMKSA caching and fast
roaming; **TKIP countermeasures**: Michael failures on a TKIP group key are counted
(`protection:` line) and the frame dropped, but no Michael MIC failure report is sent and
the 60 s shutdown after two failures (IEEE 802.11-2020 12.5.2.4) is not done; fragment
reassembly; nl80211/`wpa_supplicant`/
NetworkManager (12.4).

### 12.3 NUC test plan (for the lead)

1. Boot the wave 22 kernel; `wifi status` (adapter, firmware, `knobs:`). SSH.
2. **At the console** (Ctrl+Alt+F1, a person at the screen): `wifi connect "HOME"` → passphrase
   prompt, nothing echoed → `connected` with `security: WPA2-PSK (CCMP)`. Or over SSH as root:
   `/etc/hydra/wifi.conf` with `ssid=HOME` and `psk=…`, `chmod 600`, then wait ≤ 10 s.
3. `net` / `ip addr`: wlan0 gets a DHCP address; `ping` the router and 1.1.1.1 over wlan0.
4. **Person:** unplug Ethernet, Firefox over Wi-Fi (a few sites, a video for a minute).
5. **Person (console):** `wifi disconnect`, `wifi connect "HOME"` with a wrong passphrase → the
   "wrong passphrase?" message and the prompt again; then the right one.
6. **Person:** unplug and replug the adapter → the driver comes back, joins again (wifi.conf
   route) or `wifi connect` again.
7. Leave it connected over an hour (routers rekey the group key every 1 h by default):
   `wifi status` shows `group rekeys` ≥ 1 and the link still carries traffic.
8. Collect `[wifi]` log lines; check no passphrase/PMK appears. If data does not flow after
   "handshake done", boot with `rtwswcrypto` (software CCMP) and compare.
9. If `psk=` is ignored with "/, /etc and /etc/hydra must belong to root …", look at
   `ls -ld / /etc /etc/hydra` in the Ubuntu root (the pool's `/ubuntu` dataset must be
   root's, mode 755).
10. Things only the hardware shows (the host tests model them): that the chip sets the RX
   descriptor's `decrypted` bit and drops frames with a bad CCMP MIC/ICV itself (`wifi
   status` `protection:` decrypt errors stay 0 on a clean link); a real TKIP group key if the
   router has a WPA/WPA2 mixed mode (Michael failures stay 0); a pairwise rekey (some routers:
   `wpa_ptk_rekey`) keeps traffic flowing (CAM entry 4 rewritten, default key search).

### 12.4 Toward NetworkManager (W5), short design

NetworkManager drives Wi-Fi only through `wpa_supplicant`'s D-Bus API (`fi.w1.wpa_supplicant1`);
`wpa_supplicant` in turn needs nl80211. Two routes:

- **(a) A D-Bus shim (recommended first).** A small Hydra service owning
  `fi.w1.wpa_supplicant1` that implements the subset NM uses (`CreateInterface`, `Scan`, the BSS
  objects and properties, `AddNetwork`/`SelectNetwork` with `ssid`/`psk`, `Disconnect`, `State`
  signals) on top of `MSG_WIFI_*`; the driver keeps its own supplicant. No nl80211, no Linux
  `wpa_supplicant`; plasma-nm sees networks and can connect. NM's PSK reaches the driver like
  the shell's (the PMK only).
- **(b) nl80211 in lx-net + Ubuntu's `wpa_supplicant`.** A generic-netlink family `nl80211`
  with `GET_WIPHY`/`GET_INTERFACE`/`TRIGGER_SCAN`/`GET_SCAN`/`CONNECT`/`NEW_KEY`/
  `SET_STATION` (authorized)/events; EAPOL over a packet socket or `CONTROL_PORT`; the driver
  then takes keys from outside (`sec.rs` already does the CAM part) and turns its own
  supplicant off. Larger (many attributes and events), but it brings `iw` and WPA3/Enterprise
  from `wpa_supplicant` for free.

Plan: (a) for the KDE applet, (b) only if WPA3-SAE in Rust (W4) turns out larger than nl80211.

## 13. Step W5: the network applet (wave 23, group 23-N)

Goal: the KDE tray shows the network icon (wired and Wi-Fi), lists networks, connects with the
password asked by plasma-nm's own dialog; `nmcli dev` and `nmcli con` work.

### 13.1 The control path (decided first)

Section 12.4 offered (a) a `wpa_supplicant` D-Bus shim under the real NetworkManager daemon, or
(b) nl80211 in lx-net plus Ubuntu's `wpa_supplicant`. Wave 23 takes neither daemon: **Hydra
runs its own NetworkManager stand-in (`hydra-nm`) and reaches the driver through a Hydra
control interface, the character device `/dev/hydra-wifi` (1:251).** No nl80211, no
`wpa_supplicant`, no NetworkManager daemon.

Why:

- The real NetworkManager needs udev device records, `wpa_supplicant`, a DHCP client of its
  own, netlink objects lx-net does not have (bridges, `IFLA_INFO_*`, link settings), and it
  would fight net-server, which already owns the addresses and routes (DHCP for `eth*` and
  `wlan0`). Making NM happy is larger than the subset of its D-Bus API that plasma-nm and
  `nmcli` read.
- nl80211 (route b) means a generic-netlink family in lx-net (owned by another group this wave)
  and turning the driver's tested supplicant (W3) off. It stays the route for WPA3/Enterprise
  later, if SAE in Rust (W4) turns out larger.
- The admin interface (`SYS_ADMIN`) is the console's only; Linux processes cannot call it. A
  character device follows `/dev/hydra-shot` (1:250): opened by a root process with
  `CAP_NET_ADMIN` (else `EPERM`), one request per `write`, the answer read back, then EOF.

`/dev/hydra-wifi` requests (the first byte names it):

| Write | Driver message | Answer |
|---|---|---|
| `I` | `MSG_WIFI_INFO` (0xB206, new) | `key=value` lines: state, mac, scanning, link, bss, channel, signal, generation, target (SSID hex), from_conf, need_key, error, tx_kbps ... never a key |
| `L` | `MSG_WIFI_LIST` (0xB207, new) | `bss BSSID CH DBM FLAGS WPA RSN JOINABLE AGE SSIDHEX` lines, then `end N`; FLAGS/WPA/RSN are NetworkManager's `NM80211ApFlags`/`NM80211ApSecurityFlags` values |
| `C` | `MSG_WIFI_SCAN` | `A1 A2` |
| `S` | `MSG_WIFI_STATUS` | the status text the shell prints |
| `R` | `MSG_WIFI_RESULTS` | the scan table the shell prints |
| `J` len(ssid) len(pass) ssid pass | `MSG_WIFI_CONNECT` | status; the password is copied into the driver window and wiped in the kernel at once; the driver keeps only the PMK |
| `D` | `MSG_WIFI_DISCONNECT` | status |

The kernel side is `src/compat/linux/wifictl.rs`; the driver side `userland/drivers/
wifi-rtw88/src/ctl.rs` (text builders, host-tested). Every answer starts `A1 A2\n` (the driver's
reply words); a negative status reaches the caller as the `write` error.

### 13.2 hydra-nm

`userland/hydra-nm/hydra-nm.c` (C, libdbus, like `hydra-logind`), installed by the kernel at
boot as `/usr/libexec/hydra-nm`, owns `org.freedesktop.NetworkManager` on the system bus:

- **Manager** (`/org/freedesktop/NetworkManager`): `State`, `Connectivity` (FULL when a default
  route exists), `Devices`/`AllDevices`, `ActiveConnections`, `PrimaryConnection`,
  `NetworkingEnabled`, `WirelessEnabled` (settable through polkit), `WirelessHardwareEnabled`,
  `Version`, `Capabilities`, `Metered`...; `GetDevices`, `GetAllDevices`,
  `GetDeviceByIpIface`, `ActivateConnection`, `AddAndActivateConnection(2)`,
  `DeactivateConnection`, `GetPermissions`, `CheckConnectivity`, `state`, `Enable`, `Sleep`;
  signals `StateChanged`, `DeviceAdded`/`DeviceRemoved`, `CheckPermissions`.
- **Devices** from rtnetlink (links, addresses, default route; a listener keeps them fresh):
  `eth*`/`en*` as `Device.Wired`, `wlan0` as `Device.Wireless` (`GetAllAccessPoints`,
  `RequestScan`, `AccessPoints`, `ActiveAccessPoint`, `LastScan`, `Bitrate`, signals
  `AccessPointAdded`/`Removed`). `IP4Config` objects carry address, gateway and DNS
  (`/etc/resolv.conf`).
- **AccessPoints** from `MSG_WIFI_LIST`: `Ssid`, `Strength` (2 x (dBm + 100), 0..100),
  `Frequency`, `HwAddress`, `Flags`/`WpaFlags`/`RsnFlags`, `Mode`, `MaxBitrate`, `LastSeen`.
- **Settings** + **Settings.Connection**: keyfiles in `/etc/NetworkManager/system-connections`
  (NetworkManager's own format, root-owned, mode 600; others are ignored). `ListConnections`,
  `GetConnectionByUuid`, `AddConnection(Unsaved)`, `Update(Unsaved)`, `Delete`, `GetSettings`
  (never secrets), `GetSecrets`, `ClearSecrets` and `Save` (root, or a caller polkit allows
  `settings.modify.own` for its own connection, `settings.modify.system` for others); signals `NewConnection`, `ConnectionRemoved`, `Updated`, `Removed`.
- **AgentManager** + the SecretAgent flow: plasma-nm's kded module registers an agent; when a
  network needs a key (no saved psk, `psk-flags` agent-owned, or the driver reports a wrong key)
  hydra-nm calls the agent's `GetSecrets` with `ALLOW_INTERACTION` (plus `REQUEST_NEW` after a
  wrong key), so the user types the password into plasma-nm's dialog. Agent-owned secrets are
  given to the agent's `SaveSecrets` and are not written to the keyfile.
- **Activation states** follow the driver (`nmcore.h` `act_eval`): joining or associated →
  CONFIG; driver needs a key → NEED_AUTH (device reason `NO_SECRETS`/`SUPPLICANT_DISCONNECT`);
  authorized → IP_CONFIG; authorized with an address → ACTIVATED; failure → FAILED with
  `SSID_NOT_FOUND` or `SUPPLICANT_FAILED`; adapter unplugged → device removed, the activation
  DEACTIVATED (`DEVICE_REMOVED`). A link made outside hydra-nm (shell `wifi connect`,
  `/etc/hydra/wifi.conf`) shows as an external activated connection.
- **Wired**: one generated connection per cable ("Wired connection 1", fixed uuid from the MAC),
  ACTIVATED while the cable has carrier and net-server gave an address. net-server stays the
  owner of addresses and DHCP; hydra-nm does not configure IP.
- **Policy**: polkit checks with NetworkManager's action ids (`org.freedesktop.NetworkManager.
  network-control`, `enable-disable-wifi`, `wifi.share.open`, `settings.modify.own`,
  `settings.modify.system`, ...); root is always allowed. The shipped rules file lets an active
  local session user of group `sudo` modify system connections without a password, as Ubuntu
  does. No secret is logged; `-v` logs SSIDs and states only.
- **Not in W5**: hotspot/AP mode, Enterprise (802.1X), WPA3-SAE, WEP, VPN, IPv6 settings, static
  IPv4 (`ipv4.method manual` is refused with a clear error; net-server's DHCP decides),
  checkpoints, Wi-Fi P2P, modems. These answer `NotSupported` or are absent. Added later:
  WPA3-SAE in wave 24 (13.11; `NM_SEC_KEY_MGMT_SAE` in `nmcore.h`), WireGuard and OpenVPN
  connections in wave 29 (`nmvpn.h`, `docs/vpn.md` "KDE network settings and nmcli").

### 13.3 Packages

plasma-nm needs `network-manager` (the daemon) by package dependency. The install script
`tools/network-applet/install-plasma-nm.sh` builds a tiny local package `hydra-nm-provides`
(`Provides: network-manager`, `Conflicts: network-manager`) so apt installs `plasma-nm` and its
libraries (`libnm0`, `libkf6networkmanagerqt6`, the QML module) without the daemon, then takes
`nmcli` from Ubuntu's `network-manager` package (downloaded, unpacked, only `/usr/bin/nmcli`
copied to `/usr/local/bin/nmcli`) and records its version in `/usr/lib/hydra-nm/nm-version`
(libnm compares versions). The script is marked, re-runnable, has `--remove`, and works on the
pool (chroot) and over SSH on the NUC.

### 13.4 The wifi.conf follow-up (NUC 2026-12-21)

Root cause: `Plan::conf_due` returned false while a target existed (only a conf target that
lost its PMK was read again), so after `/etc/hydra/wifi.conf` changed the driver kept hunting
the old SSID; `adapter_gone` cleared only `want`, so the conf-sourced target survived unplug.
Fix: the driver keeps a keyed digest of the file; it reads the file every `CONF_TICKS` while the
target came from it, and a changed file **replaces** a conf-sourced target (the old link is
left, failures reset), an emptied/removed file drops it; unplug clears the conf-sourced target
and the digest, so the replugged adapter reads the file fresh. A target set by hand (shell,
hydra-nm) is never replaced by the file. Tests: `tests/host-w23-n`.

### 13.5 Tests

- Host: `tests/host-w23-n` (driver text, flags, wifi.conf rules); `tests/hydra-nm/run.sh`
  (`nmcore.h` unit tests: parsers, keyfiles, the state machine incl. wrong password and unplug;
  then hydra-nm on a private bus in `/opt/u2604` with the fake driver `--fake-wifi`, driven by
  `busctl` and Ubuntu's real `nmcli`; then cable in/out with a veth pair in a network
  namespace of its own).
- VM: KDE session with plasma-nm: tray icon and popup, `nmcli dev`, `nmcli con`.

### 13.6 Bluetooth later

The same shape fits Bluetooth: a `bluez` stand-in owning `org.bluez` (Adapter1, Device1,
AgentManager1) over a future Bluetooth driver's control device, so bluedevil works without
BlueZ's daemon. Nothing in W5 depends on it.

Not done that way: waves 24 and 25 (24-T, 25-T) run Ubuntu's own bluetoothd on Hydra's
`bt-hci` service, which answers BlueZ's management protocol through AF_BLUETOOTH sockets
(`docs/bluetooth-plan.md`).

### 13.7 Results in the VM (wave 23)

- The pool had neither `plasma-nm` nor `network-manager`/`libnm0` (only
  `libkf6networkmanagerqt6`): that is why the taskbar showed no network icon. With the install
  script (76 s in the VM) and hydra-nm, the tray shows the wired icon; the popup lists "Wired
  connection 1 — Connected"; `nmcli general|dev|con` answer.
- With hydra-nm's fake driver (`--fake-wifi`), the popup lists the networks with their
  strength and lock; Connect opens plasma-nm's inline password field; a wrong password brings
  plasma-nm's own "Incorrect password ... try again" dialog (the agent is asked with
  `REQUEST_NEW`); the right one connects, and the keyfile (root, 600) keeps the passphrase as
  plasma-nm asked. No passphrase in hydra-nm's log.
- `/dev/hydra-wifi` without an adapter: `ENODEV`; a malformed request: `EINVAL`; a user
  without `CAP_NET_ADMIN`: `EPERM` at open.

### 13.8 NUC test plan (the lead, over SSH; one step at the screen)

1. Over SSH: `sudo bash -s < tools/network-applet/install-plasma-nm.sh` (needs the network;
   last line `HYDRA-PLASMA-NM OK`). Then `pgrep -x hydra-nm` and `nmcli dev`: `eth0`
   (Ethernet) and, with the USB adapter in, `wlan0` (wifi).
2. Over SSH: `nmcli dev wifi list` (the networks the driver heard; `nmcli dev wifi rescan`
   returns at once); `sudo cat /run/hydra-nm/log` (no passphrase in it).
3. **At the screen** (the user): log in again; the tray shows the network icon; open it, pick
   the home network, type its password (once wrong on purpose: plasma-nm asks again), then the
   right one. Over SSH meanwhile: `nmcli -t -f NAME,DEVICE con show --active`, `ip -4 addr show
   wlan0`, `ping -c 3 -I wlan0 1.1.1.1`.
4. Over SSH: `nmcli con down <name>` (wlan0 disconnected), `nmcli con up <name>` (joins again
   with the saved passphrase, no question).
5. wifi.conf fix: write `/etc/hydra/wifi.conf` with network A, wait for the join, change it to
   network B: the driver log says `[wifi] /etc/hydra/wifi.conf changed: joining B instead`
   within about 12 s (the file is looked at every `CONF_TICKS`, a change -- and since review 2
   the first read too -- is confirmed by a second read 2 s later) and joins B; unplug and
   replug the adapter: it reads the file fresh (B), not A. Remove the file: `no longer names a
   network: leaving the one it named`, and the driver leaves B.
6. Optional: unplug the adapter while connected from KDE: the Wi-Fi entry goes from the
   popup, the wired one stays; plug it back: autoconnect joins the saved network.

### 13.9 Review 1 (what other local users may do)

hydra-nm runs as root and takes calls from every local user, so review 1 hardened it:

- **Types**: every method's argument signature is checked before anything is read
  (`bad_signature`, `InvalidArgs` otherwise), and the settings parser checks each type inside
  `a{sa{sv}}` (and the agents' answers, `a{sa{sv}}` only). Before, a wrongly typed call (for
  example `AddConnection` with `a{ii}`) reached libdbus's own checks and the daemon died
  (SIGSEGV, exit 139, reproduced with the old build). hydra-session also starts hydra-nm
  again when it dies (1 s doubling to 60 s; exit 0 = stopped, 3 = the name is taken: no
  restart).
- **Keyfile values**: `connection.uuid` must be a canonical UUID (hex with dashes at 8, 13,
  18, 23; upper case is taken in lower case) on D-Bus and in keyfiles; `interface-name`, the
  permission's user name, `key-mgmt` and the ip methods take only `[A-Za-z0-9._-]`;
  `keyfile_write` refuses a connection with other values. File names come only from checked
  values (the uuid, or the id with `/`, control characters and a leading dot replaced).
- **polkit** also for `ClearSecrets`/`Save` (`settings.modify.own`/`.system`), `RequestScan`
  (`wifi.scan`) and `Device.Statistics.RefreshRateMs` (`enable-disable-statistics`).
- **Owners**: a connection may name only its caller as its user (root: anyone); changing a
  connection's user (or making it every user's) needs `settings.modify.system`. A user's
  connection is shown (`ListConnections`, `GetConnectionByUuid`, `GetSettings`, properties)
  and activated only for its user and root, as with NetworkManager. At most 16 connections
  per user; the last 8 of the 64 slots are kept for the wired cards' generated connections and
  the driver's own joins.
- **Secret agents**: a user's connection asks only its user's agents; a connection for every
  user asks root's agents and those of the user who activated it (autoconnect: root's only);
  a passphrase from a user's agent for such a connection is used for that activation and not
  written to the system's keyfile. `SaveSecrets` follows the same rule.
- **Waiting for polkit** (up to 2 minutes): the pending call keeps the ids of its
  connection, device, access point and active connection and looks them up again when polkit
  answers ("went away" if gone), so a reused slot is never acted on.
- **Small ones**: the callers' uids are cached per unique bus name (one blocking question per
  caller, 1 s at most; forgotten at `NameOwnerChanged`); allocation failures answer
  `NoMemory`; the `--log` file is opened 0600 after `umask` and kept under 512 KiB (the full
  one becomes `FILE.old`); a refused `/dev/hydra-wifi` descriptor is closed.
- **Driver (wifi.conf)**: while the network came from the file, a changed text counts only
  after it reads the same twice in a row (2 s apart), so an editor that truncates and then
  writes the file does not drop the link; no `psk=` is taken from an unconfirmed text. A
  changed file for the same SSID without `psk=` (or with a bad one) clears the PMK taken from
  the old text; a bad `psk=` is reported once per text, not every 10 s.
- **Install script**: every step fails loudly (`HYDRA-PLASMA-NM FAILED`), `apt-get update`
  included; `/usr/lib/hydra-nm/installed` records the packages the script installed;
  `--remove` removes plasma-nm only if the script installed it, asks apt first
  (`apt-get -s remove`) and removes nothing if more packages would go.
- **Tests**: `tests/hydra-nm/security.sh` (114 checks, run by `run.sh`): hydra-nm with
  `--test-polkit allow|deny[:MS[:ACTIONS]]` (polkit's answers for callers other than root;
  only with `--bus`, a private test bus), callers root, nobody and daemon through `setpriv`,
  a test secret agent (`tests/hydra-nm/agent.c`): malformed calls for every method taking a
  dict or a variant (as root and as nobody), bad uuids and injected newlines, the polkit
  denials, owners and visibility, the quota, the agent rules, a wrongly typed agent answer,
  and a slot reused while polkit waits. `tests/host-w23-n`: a truncated or briefly missing
  wifi.conf keeps the link.

### 13.10 Review 2

- **NameOwnerChanged** (M-A): hydra-nm acts on it (forgetting a cached uid, unregistering a
  secret agent) only when the bus itself sent it (`org.freedesktop.DBus`), never for its own
  name. Before, any user could send it a forged unicast signal and unregister another user's
  agent.
- **Test switches** (M-B): `--no-polkit` and `--test-polkit` exist only in a build with
  `-DHYDRA_NM_TEST` (the one `tests/hydra-nm` runs); the shipped `esp/bin/hydra-nm.elf` has
  neither the code nor the strings, and refuses both (usage, exit 2). `run.sh` checks both.
- **Exit codes and supervision** (L-3, L-4): exit 0 only after SIGTERM/SIGINT; a lost bus or a
  failing `poll` exits 4, so hydra-session starts it again. Exit 3 (the name is taken) is tried
  5 times with the same waits (1 s doubling to 60 s), then given up. The supervisor is
  `start_hydra_nm` in hydra-session, also run as `hydra-session --start-hydra-nm`: the install
  script starts hydra-nm through it (an older hydra-session: it says "starts at the next
  login" and starts nothing), so there is never an unsupervised copy holding the name.
- **Install script** (L-1, L-2): `--remove` logs apt's output to a `mktemp` file (not a fixed
  name in `/tmp`); every package apt would remove besides the ones asked for (plasma-nm
  included, when the script did not install it) stops the removal.
- **wifi.conf** (L-5, L-6): `connect()` (a network chosen by hand) also drops a text waiting
  for its second read. The **first** read is confirmed too (chosen: it only delays the first
  join after boot or a replug by about 2 s, next to the adapter's start and the scan, and a
  half-written file is never joined).
- **uuids** (L-7): `AddConnection`/`AddAndActivateConnection` refuse a uuid in use by any
  connection (also one the caller cannot see) and the generated uuids of the wired cards
  (present cards and `hydra-wired-{eth,usb,enp0s,eno,ens,enx}0..31`), with one answer for all
  ("connection.uuid is in use or reserved"), so the answer says nothing about other users'
  connections. A generated wired connection whose uuid is taken gets a random one.
- **Quotas** (L-8): 128 connection slots (was 64): the last 8 for the wired cards and the
  driver's own joins, at most 16 per user, at most 96 for all users' connections together, so
  24 always stay for connections of every user (root, administrators): 6 users can fill their
  quotas. At most 16 calls of one caller (unique bus name) wait for polkit at a time (64 in
  all); more are refused at once ("Too many requests ... wait for polkit"); `GetPermissions`
  counts as one.
- **Tests**: `security.sh` 125 checks (+11): forged `NameOwnerChanged` from daemon, nobody and
  root (the agent stays and is asked), the uuid answers, 20 calls of one sender (16 wait, 4
  refused, then taken again); the wired test checks the generated uuid and refuses it in
  `AddConnection` (10 checks); `tests/host-w23-n` 14 tests (first read confirmed, `connect`
  clears a pending text). Against the round-1 build the new checks fail (7 in security.sh, 1
  wired).

### 13.11 Access point objects, saved connections and WPA3 in hydra-nm (wave 24, 24-W)

On the NUC, the user's phone hotspot (WPA2/WPA3 transition mode) showed three faults in hydra-nm:

- Each click in KDE's menu sent key-mgmt `sae`, which was refused.
- A wpa-psk profile made with nmcli was not used.
- A D-Bus trace showed new AccessPoint paths on every scan.

The unstable paths were the root cause. The driver clears its scan table when a scan starts. hydra-nm read the list about every second while scanning, so it dropped the networks it had not heard yet. When the scan ended, it made them again with new numbers.

**Access points.** hydra-nm now keeps one AccessPoint object per BSSID while the network is heard. A list read during a scan only adds or updates entries. An access point goes only when two completed scans in a row missed it, and the joined one always stays. AccessPointAdded and AccessPointRemoved are sent only for real changes.

**Saved connections.** As in NetworkManager, a saved Wi-Fi connection is in the device's AvailableConnections only in three cases: a network with its SSID is heard, the connection is hidden, or it is active. When the network comes back, the list changes, and plasma-nm ties the saved connection to the network's entry again (networkmodel.cpp `addAvailableConnection`). Before, the list never changed. A click after the network had gone and come back therefore made a new connection.

**The SSID.** AddAndActivateConnection takes the SSID from the given access point when the settings lack it. An access point that is not in the scan list is refused with a clear error. Before, the error was "802-11-wireless.ssid is missing": the specific_object path had already gone.

**Capabilities.** WirelessCapabilities now says only what the driver does: TKIP, CCMP, RSN, 2.4 and 5 GHz, and no WPA1. InterfaceFlags come from the link's flags; for Wi-Fi, "lower up" and "carrier" mean authorized.

**WPA3.** hydra-nm follows the driver's caps line in MSG_WIFI_INFO (`caps=sae pmf h2e`); an older driver sends none.

- **Without `sae`:**
  - A transition network shows no SAE bit in its RsnFlags, so plasma-nm and nmcli choose wpa-psk and show it as WPA2.
  - A WPA3-only network keeps its SAE bit and shows as WPA3, but joining it is refused with a reason.
- **With `sae`:**
  - The access points show what they advertise ("WPA2 WPA3" in nmcli).
  - A network that offers SAE gets key-mgmt `sae`, as NetworkManager and plasma-nm choose, and key-mgmt `sae` is accepted.

The request to the driver is the same in both cases: the SSID and the password. The driver picks the method itself (section 14).

While the link is up, the driver reports `akm=`, `pmf=` and `sae_fallback=1`. hydra-nm logs them, for example "Wi-Fi link: method SAE (WPA3), management frame protection on". The tests are in `tests/hydra-nm/wpa3.sh` (63 checks). Its fake driver has:

- caps;
- transition and WPA3-only networks;
- a short list during scans;
- SIGHUP to read its networks again.

## 14. Step W4: WPA3-SAE and protected management frames (wave 24, group 24-W)

### 14.1 What the driver does

- **SAE** (IEEE 802.11-2020 12.4), group 19 (P-256) only (`sae.rs`; curve arithmetic from the RustCrypto `p256` crate, MIT/Apache-2.0, no_std):
  - The password element comes from hunting and pecking (40 rounds or more, constant work per round). H2E (hash-to-element: RFC 9380 SSWU, PT from SSID and password, PWE = val·PT) is used when the access point's RSNXE (element 244) has bit 5. An H2E-only access point (BSS membership selector 123) is joined with H2E only.
  - Commit and confirm are authentication frames with algorithm 3.
  - The peer's commit is checked: scalar range, point on the curve, not a reflection of ours.
  - Anti-clogging tokens (status 76) are taken up to 3 times. For hunting and pecking the token goes before the scalar; for H2E it goes in the element-93 container.
  - Status 77 (group) and 123 (password identifier) end the exchange.
  - Retries: 600 ms per frame, 4 tries.
  - The exchange gives the PMK and the PMKID. The PMKID goes in the association request's RSN element, next to our RSNXE for H2E.
- **AKM 8 4-way handshake**: key descriptor version 0, AES-128-CMAC MICs, PTK from KDF-SHA256-384. The rest (GTK, rekeys, the chip's CCMP) is step W3's code.
- **PMF** (802.11w; 12.6.19, 11.13):
  - Policy: MFPC is always offered when the access point is capable. It is required on WPA3-only networks (MFPR). Only BIP-CMAC-128 is accepted as the group management cipher.
  - IGTK: taken from message 3 (KDE 00-0F-AC:9), and from group rekeys. Message 3 without an IGTK fails the handshake when PMF was agreed.
  - Group-addressed robust frames (deauthentication, disassociation, robust action frames) need a good MMIE: BIP-CMAC-128 and a growing IPN. Without one they are dropped.
  - Unicast robust management frames go both ways with CCMP and the pairwise key, with their own replay counter.
  - An unprotected unicast deauthentication or disassociation is never acted on. It starts an SA Query, retried every 206 ms. If no protected answer comes within 1024 ms, the link goes down. The access point's SA Queries are answered, protected.
  - Association status 30 (try later) waits for the Timeout Interval's comeback time, at most 3 times.
- **Transition mode** (AKMs 2 and 8): SAE first. WPA2-PSK (with PMF capable) is used instead only when all of these hold (review 1):
  - the access point did not answer our commit at all, or answered status 13 (algorithm not supported) or 77 (group not supported). A refusal with another status, an anti-clogging loop, silence after its commit, or a confirm that does not check never leads to PSK;
  - the beacon does not require PMF (MFPR);
  - this SSID was not heard as WPA3-only or with MFPR in this boot, was not joined with PMF required, and got no Transition Disable (`Link::sae_strict`, fed by every beacon; review 2: up to 1024 SSID hashes; hearing an SSID again makes it the most recent; the least recently heard entry goes first; entries pinned by a PMF-required join or by Transition Disable are never evicted);
  - the password is also a WPA2 PSK.

  The fallback then lasts 5 minutes (`SAE_FALLBACK_MS`) for that BSSID, after which SAE is tried again. A new passphrase or `wifi connect` clears it at once. The log says "SAE failed (...): this WPA2/WPA3 transition network is joined with WPA2-PSK next", then "SAE failed on this WPA2/WPA3 transition network: falling back to WPA2-PSK". `wifi status` shows a `sae:` line. When only a PMK is known (no password), PSK is used directly on such a network. A WPA3-only network never falls back.
- **Residual risk of the fallback.** The beacon and the SAE status frames are not authenticated. Someone in radio range could forge a transition beacon for a WPA3-only network the station has not heard yet in this boot, then forge silence (jamming) or status 13. The station would then join with PSK and send message 2, whose MIC allows an offline dictionary attack on the password. Transition mode has this weakness by design. The standard's remedy is the Transition Disable KDE in message 3 (the Wi-Fi Alliance's 50-6F-9A:0x20; wave 24 looked for 00-0F-AC:0x20, fixed in wave 29, section 16). Review 2 implements it: bit 0 (WPA3-Personal) makes the SSID strict and pins it (`td=1` in MSG_WIFI_INFO). hydra-nm then changes the saved profile's key-mgmt from wpa-psk to sae and saves it, as NetworkManager does, so the protection survives a reboot. The driver's own strict list lasts only one boot. The strict SSID list, the MFPR rule and the 5-minute limit narrow it. A network that is really WPA3-only is only safe from this if it is heard once before such an attack. The boot word `rtwnosae` does not help here; the remedy is a WPA3-only network with PMF required.
- **Wrong-password evidence (reviews 1 and 2).**
  - For SAE the password is never wiped automatically, because a forged confirm could trigger that. A failed SAE exchange always backs off with the password kept.
  - A confirm that does not check counts as a hint only when exactly one valid commit was seen and none was evicted. After `WRONG_TRIES` (2) such joins in a row, the driver logs "SAE confirm failed — the password may be wrong" and reports `pw_doubt=1`. hydra-nm then asks a registered secret agent (KDE) for a new password with REQUEST_NEW. The saved password stays until a new one is given, and without an agent it is kept and tried again.
  - Silence, invalid or forged commits, refusals, and a bad confirm among several commits are no evidence.
  - Invalid commits are ignored. Up to 4 valid commits are kept; when that is full, the oldest goes, so forged commits sent first cannot lock out the real access point. The AP's confirm is checked against each kept commit.
  - Our confirm is sent again for a repeated commit at most once per 100 ms.
- **Message 3 (review 1)** must repeat the beacon's RSNXE (one present and the other absent is a difference too) and the group management cipher, besides the RSN fields of W3. This prevents a forged beacon from stripping the H2E bit to force hunting and pecking. Review 2: a mismatch still refuses the join, but the log now shows both values, for example "RSNXE (first octet): beacon 20, message 3 absent". That tells an access point that leaves the RSNXE out of message 3 (it would then fail every join; report it) from an attack.
- **SAE passwords (review 1).** The password is kept for SAE whenever it is 1 to 128 bytes, 64 hex digits included. A WPA2 PSK is derived only from an 8..63-character passphrase or 64 hex digits; otherwise PSK networks are refused ("good for WPA3-SAE only"). The kernel's `wifi connect` path and hydra-nm still pass only 8..64-byte secrets.
- **Secrets**: the driver keeps the passphrase (wiped on change) besides the PSK. hydra-nm, the shell's `wifi connect` and `wifi.conf` give the password, as before. Nothing secret is logged.

### 14.2 The chip's crypto (findings)

- **Key table.** The RTL8821C key table (CAM) has no BIP/AES-CMAC entry type. rtw88 refuses `WLAN_CIPHER_SUITE_AES_CMAC` in `rtw_ops_set_key`, so mac80211 does BIP in software. Here BIP is in the driver too.
- **Management TX.** rtw88 sets `SW_MGMT_TX`, so the chip does not encrypt management frames. Protected management frames are CCMP-encrypted in the driver (`crypto::ccmp_encrypt`). The nonce uses the management flag and the AAD the 24-byte header. They are sent with `sec_type` 0 and the pairwise key's packet number.
- **Management RX.** Protected management frames may arrive already decrypted (the RX descriptor's decrypted bit: `!SWDEC && ENC_TYPE != none`, header and MIC left in place) or still encrypted.
  - Review 1: rtw88 and mac80211 trust the chip's `decrypted` flag (`RX_FLAG_DECRYPTED`). The descriptor's `icv_err` bit is dropped here as in rtw88. But nothing documents that the RTL8821C checks the CCMP MIC of management frames with the right key. So the driver checks the MIC of every chip-decrypted management frame itself, with our pairwise key: the MIC as received (T ^ S0), or T should the chip leave it decrypted.
  - A frame that does not check is dropped, and logged once ("... rtwswcrypto decrypts in software"). Should the chip strip or zero the MIC, protected management frames would all be dropped. That costs only denial of service (an unprotected deauthentication then ends the link after its SA Query times out), and the boot word `rtwswcrypto` avoids it.
  - Data frames keep W3's behaviour (trusting the chip, as mac80211 does).
- **Packet numbers.** Management frames have their own receive packet-number counter, reset with each new pairwise key (review 1). Each SA Query retransmission has a fresh transaction ID, and an answer to any of them counts. Their number is `pmf::SA_IDS_MAX` = 1 + 1024/206 = 5, derived from the retry timing and checked at compile time.

### 14.3 Knobs and lines to look for

- Boot words: `rtwnosae` (driver argument `no-sae`: transition networks join with WPA2-PSK, WPA3-only ones are refused, `caps=` loses `sae h2e`) and `rtwnopmf` (`no-pmf`).
- Log lines:
  - "joining NAME (...) ..., WPA3-SAE (CCMP, hunting and pecking|hash-to-element, PMF)";
  - "SAE authentication done (hash-to-element|hunting and pecking, group 19); associating";
  - "waiting for the 4-way handshake (WPA3-SAE, AKM 8)";
  - "WPA3-SAE 4-way handshake done: ... PMF on (IGTK 4); the link is up", or "WPA2 4-way handshake done: ... PMF off|on ...[; SAE had failed: WPA2-PSK fallback]";
  - "SAE failed (...)", "unprotected deauthentication from the access point while PMF is on: asking it with an SA Query", "SA Query answered ...".
- `wifi status`: a `security:` line, a `pmf: required|capable (active), IGTK n, counters` line (or `pmf: off (...)`) and, after a fallback, a `sae:` line. The shell's `wifi connect` prints these lines too. `wifi scan` shows `WPA2/WPA3` and `WPA3-SAE`.
- MSG_WIFI_INFO (`I`): `caps=sae pmf h2e` after `adapter=`, and while linked `akm=sae|psk|open`, `pmf=0|1` and `sae_fallback=1`.

### 14.4 Tests

`tests/host-w24-w`: 50 tests. Review 2 added 9:
- forged commits beyond the cap, then the real AP;
- forged confirms (doubt, never a wipe; no hint among several commits);
- the confirm rate limit;
- strict-set eviction and pinning;
- Transition Disable;
- the RSNXE log line;
- parse_rsnxe on truncated and malformed data;
- the T form in ccmp_check_decrypted;
- a status 13/77 spoof on a never-strict SSID (falls back, logged) versus a strict one (does not).

`tests/hydra-nm`: nmcore `t_review2_td_doubt`; wpa3.sh section 4b checks that Transition Disable turns the saved profile to sae, on disk too. Earlier, 9 added in review 1: fallback only on no answer or status 13/77 and only for 5 minutes, never on strict SSIDs or MFPR; forged commits; silence versus a bad confirm; RSNXE and group management cipher in message 3; management packet numbers after a pairwise rekey; SAE passwords of 64 hex digits and under 8 characters; fresh SA Query IDs; checked chip-decrypted management frames).

- **Vectors (17 tests):**
  - HMAC-SHA256 (RFC 4231), HKDF (RFC 5869), AES-CMAC (RFC 4493), KDF block layout;
  - SAE hunting-and-pecking commit, KCK, PMK and PMKID: the IEEE 802.11 Annex J.10 vector, which hostapd's `tests/test-sae.c` also uses;
  - the H2E PT/PWE vector from hostapd (SSID "byteme", password identifier);
  - bad peer commits, both ends agreeing, a wrong-password confirm, anti-clogging tokens, fuzzing;
  - BIP, the IGTK KDE, robust frames, CCMP of management frames.
- **A scripted WPA3 access point at the chip seam (15 tests):**
  - SAE joins end to end (commit, confirm, association with PMKID and RSNXE, the AKM 8 handshake, the keys in the key table);
  - H2E chosen by the RSNXE;
  - anti-clogging through the link;
  - a wrong password: our confirm is sent again, and after two failures the link asks for the passphrase;
  - a transition network: SAE when it works; when SAE fails, PSK with PMF and the fallback logged;
  - message 3 without an IGTK;
  - protected deauthentications, in software form and in the chip-decrypted form;
  - an unprotected deauthentication: SA Query answered, then timed out;
  - SA Query answers, and replays dropped;
  - broadcast deauthentications: no MMIE, a bad MIC, an old IPN and another key ID are all dropped; a good one is honoured;
  - status 30 comeback;
  - the policy knobs;
  - the info text.

`tests/hydra-nm/run.sh` includes `wpa3.sh`. No real access point was available (no Wi-Fi in the VM). The reference values come from hostapd/wpa_supplicant 2.11 (BSD), which were read and used for vectors only; no code was copied.

### 14.5 Not done

- **PMKSA caching:** done in wave 25 (section 15.1).
- **SAE-PK, password identifiers, other groups (20, 21), FT-SAE, OWE, WPA3-Enterprise:** not done.
- **Beacon protection:** not done.
- **A hostapd-in-WSL cross-check:** done in wave 29 (section 16); it found two bugs.

### 14.6 NUC test plan (the lead, over SSH; two steps at the screen)

1. Install the new kernel (driver inside) and `hydra-nm.elf`; no packages are needed. Plug in the stick, boot, and log in.
2. Over SSH:
   - `wifi status` (the Hydra shell, as in 12.3) shows the adapter and `knobs:`.
   - `sudo cat /run/hydra-nm/log` shows "Wi-Fi driver caps: sae pmf h2e".
   - `nmcli dev wifi list` shows the phone hotspot as "WPA2 WPA3".
3. Over SSH: delete the stray `sae` profiles from the earlier clicks (`nmcli con show`, `nmcli con delete ...`). Then run `nmcli dev wifi connect HOTSPOT --ask`. Typing the password needs the user, or pipe it from a file that is never kept.
4. Check the method:
   - The `[wifi]` log lines (as in 12.3 step 8) show "SAE authentication done ..." and "WPA3-SAE 4-way handshake done ... PMF on (IGTK n)".
   - `wifi status` shows `security: WPA3-SAE ...` and `pmf: capable (active)` (transition mode). `pmf: required` would mean a WPA3-only network.
   - If the log says "SAE failed ... falling back to WPA2-PSK", the link runs on PSK. Send the lead the SAE failure line; it has the status code.
5. **At the screen:** disconnect, then click the hotspot in KDE's network applet. It must join without a new profile: hydra-nm logs ActivateConnection, not AddAndActivate. Run `busctl` GetAllAccessPoints before and after `nmcli dev wifi rescan`: the paths must stay the same.
6. **At the screen** (optional): switch the phone to WPA3-only and join again. It must show `pmf: required`.
7. Optional check: boot once with `rtwnosae`. The hotspot must then show as WPA2 and join with PSK ("PMF on" if the phone is PMF capable).

## 15. Step W6 and PMKSA caching (wave 25, group 25-W)

W6 (section 6) is power save, roaming, regulatory rules per country, Bluetooth coexistence
and recovery after a driver restart. Wave 25 also adds PMKSA caching (14.5). Everything is
in `userland/drivers/wifi-rtw88` and `userland/hydra-nm`. New in the driver: `src/pmksa.rs`,
`src/roam.rs`, `src/regd.rs`, `src/lps.rs`, a block at the end of `src/coex.rs`, and the
glue in `src/link.rs` and `src/main.rs`. `pmksa.rs` and `roam.rs` are Hydra's own code.
`regd.rs` and `lps.rs` and the coex block are ported from rtw88 under BSD-3-Clause; see
`THIRD-PARTY.md`.

### 15.1 PMKSA caching

- **What is kept.** After a WPA3-SAE join whose 4-way handshake finished, the driver keeps
  the PMK and PMKID per (BSSID, SSID). Limits:
  - at most 32 entries; the oldest one goes first;
  - 12 hours from the SAE run (`dot11RSNAConfigPMKLifetime`);
  - entries are wiped when dropped.

  WPA2-PSK needs no cache: its PMK comes from the passphrase.
- **The next join of that access point** skips SAE:
  - open-system authentication;
  - the association request's RSN element carries PMKID count 1 and the PMKID;
  - the 4-way handshake runs with the cached PMK.

  Log line: "PMKSA cached for this access point (N min old): SAE skipped, the PMKID goes in
  the association request". If message 1 carries a PMKID KDE, it must be ours.
- **Fallback.** Any of these is a *strike* against the entry:
  - the AP answers with status 53 (invalid PMKID), or refuses open authentication;
  - message 1 names another PMKID;
  - the handshake times out (the AP starts without our PMKSA).

  The join is tried again 200 ms later. After the first strike it uses the cached PMKSA
  once more ("... kept for one more try with the cached PMKSA"), so a single forged frame
  does not cost the cache. The second strike drops the entry and a full SAE join follows
  ("not connected: ...: dropped from the cache, joining with a full SAE next"). A join that
  works clears the strike. No failure counts against the password.
- **Memory.** The entries live in 32 fixed slots, not a vector that moves or reallocates
  them, and a vacated slot is wiped in place. No PMK copies stay behind in freed memory.
- **During a roam.** A failed cached join ends the roam (review 1). The full SAE join that
  follows is a new association: a plain association request, a new generation and so a
  fresh DHCP lease.
- **When entries are forgotten.**
  - A new passphrase for an SSID (`wifi connect`, nmcli, `psk=` in wifi.conf) drops that
    SSID's entries.
  - Forgetting the passphrase drops them too.
  - The driver keeps no entries for SSIDs other than the one whose passphrase it holds.
- **Knob and status.**
  - The boot word `rtwnopmksa` (driver argument `no-pmksa`) turns caching off.
  - `wifi status` has a `pmksa:` line: cached count, joins without SAE, joins the AP refused.
  - INFO (`I`) has `pmksa=1` while the link uses a cached PMKSA.

### 15.2 Roaming within one network

- **When it looks.** While joined and authorized, the driver checks the signal:
  - at or below -70 dBm (`roam::WEAK_DBM`), and at least 10 s after the join, a
    *background scan* starts;
  - at most one scan every 60 s at first; the interval doubles when nothing is found, up to
    5 minutes;
  - a roam or a good signal resets it.
- **How it scans.** For each channel the country allows (passive ones too), except ours:
  - tell the AP we sleep (a Null frame with PM=1), then make sure it left the chip
    (`Chip::tx_drained`; mac80211 flushes too). Review 2:
    1. usb-driver must report every bulk OUT transfer finished (`Bus::wait_out`, the OUT
       counts of `MSG_USBDEV_POLL`, at most 100 ms);
    2. after a 20 ms step, the chip's TX queues must read empty twice in a row (rtw88's
       `__rtw_mac_flush_prio_queue`; every 20 ms, at most 5 polls).

    Otherwise the scan stops ("roaming: background scan stopped before channel N: the frames
    were not seen leaving the chip ..."), a PM=0 Null frame follows, and the radio never
    leaves;
  - leave our channel; outgoing frames are held, up to 64, and sent on return;
  - listen 120 ms (RCR in scan mode; no probe requests);
  - come back for 300 ms: a Null frame with PM=0 fetches the AP's buffered data, then the
    held frames go out.

  Beacons heard go into a table of their own. The main scan list is not touched.
- **When it roams.** A candidate must:
  - be another BSSID with the same SSID;
  - use the same security (the same `eapol::choose` outcome: open, WPA2-PSK or WPA3-SAE);
  - be heard in this scan;
  - be at least 8 dB stronger than ours (`HYSTERESIS_DB`).

  Not while running on the SAE → PSK fallback, and never with FT (802.11r). A clearly
  better AP:
  1. a deauthentication goes to the old AP (protected under PMF);
  2. a *reassociation* request goes to the new one, with the current AP's address;
  3. a cached PMKSA (15.1) skips SAE; otherwise SAE/PSK runs as usual.

  net-server sees the same generation, so the DHCP lease is kept (same network, same router).
  **Gateway check (reviews 1 and 2).** The driver remembers our address and the router
  from the DHCP ACKs it delivers (snooped; nothing else is kept).
  - An ACK counts only if it answers one of net-server's last 4 requests (its xid).
  - It must pass strict checks: IPv4 header length, no fragment, the total and UDP lengths,
    options bounded by the UDP length, the first router option, no 0.0.0.0,
    255.255.255.255, our own or a multicast address.
  - The router's MAC address comes from the ACK when the router sent it itself, or else
    from the router's own ARP packets (Ethernet source = ARP sender).

  Once a roam's port is open, the driver asks the gateway with an RFC 5227 ARP probe:
  sender address 0.0.0.0, so the old address is not announced and no cache is touched. It
  goes to the router's MAC address when known, 3 probes 300 ms apart. Only a reply from the
  router's MAC address to ours counts.
  - An answer within 1 s: "roaming: the gateway A.B.C.D answered: the same network, the
    DHCP lease stays".
  - No answer: the generation moves and net-server takes a fresh DHCP lease ("... did not
    answer ARP after the roam: another network behind this SSID? a fresh DHCP lease"). This
    covers an extender with its own subnet.
  - Without a snooped lease (review 2), the roam is not trusted to keep one: "roaming: no
    DHCP lease seen on this network to check the gateway with: a fresh DHCP lease after the
    roam", and a new generation follows.
  Log line: "roaming: AA:.. (-75 dBm) to BB:.. (-52 dBm) on channel 36". After a scan with no
  roam: "roaming: no clearly better access point (...)".
- **Knob and status.**
  - The boot word `rtwnoroam` (`no-roam`) turns roaming off.
  - `wifi status` has a `roam:` line (threshold, scans, roams, the last roam).
  - INFO has `roams=N`. hydra-nm logs "Wi-Fi roamed to BSSID (same network; N roams)".

### 15.3 Regulatory rules per country

- **Without a country**, the world domain applies, as before:
  - transmit only on 2.4 GHz 1–11 and 5 GHz 36–48 and 149–165;
  - only after the network's beacon;
  - no DFS channels.
- **With a country**, `regd.rs` (`rtw_reg_map`: 239 codes) gives its TX power limit
  domains: FCC, ETSI, MKK, IC, KCC, ACMA, CHILE, UKRAINE, MEXICO, CN, QATAR, UK, or world.
  - The channel rules per domain family are Hydra's own: a simplified, conservative
    reading of wireless-regdb's `db.txt` (ISC licence; no text copied).
    Example: ETSI allows 1–13; FCC 1–11; MKK 1–13 (14 needs 802.11b only, so it is not
    used).
  - DFS channels (52–144) are passive: a join only after the AP's beacon, and never a probe.
  - TX power limits come from rtw88's `TXPWR_LMT` table for the domain; when the table has
    no value for it, the world minimum.
- **Where the country comes from.**
  1. `country=XX` in `/etc/hydra/wifi.conf` comes first. It is re-read when the file
     changes; `country=00` means the world domain.
  2. Otherwise hydra-nm reads `REGDOMAIN=XX` of `/etc/default/crda` (Debian's place, set by
     `dpkg-reconfigure wireless-regdb` or by hand) every minute. It tells the driver with
     the new request `K` (`MSG_WIFI_COUNTRY` 0xB208). The driver answers `EBUSY` if
     wifi.conf sets the country.
- **When the country changes** while joined on a channel the new country forbids, the link
  is dropped ("the new country does not allow this channel"). Otherwise the TX power is set
  again.
- **Lines to look for.**
  - The `wifi status` line `regulatory: country DE (TX power limits ETSI; transmitting on N
    channels: ...) [from ...]`.
  - INFO has `country=XX|00` and `country_from=conf|nm`.
  - Driver log: "[wifi] regulatory: ...".
  - hydra-nm log: "Wi-Fi country: DE (/etc/default/crda)", then "Wi-Fi country DE told to
    the driver".

### 15.4 Power save (LPS)

- **What it is.** The firmware's *leisure power save*, ported from rtw88 `ps.c`/`fw.c`.
  1. After the join, the driver writes the station's reserved pages: PS-Poll, QoS Null and
     Null frames built for the AP. They go at the FIFO's reserved boundary.
     `H2C_RSVD_PAGE` (0x00) tells the firmware where they are.
  2. A 2 s watchdog enters LPS when the link is quiet: at most 50 packets each way in 2 s,
     no background scan, no Bluetooth TDMA. Entering sends `H2C_SET_PWR_MODE` (0x20):
     mode 1, RLBM 1, smart PS 2, awake interval 1, RF off.
  3. Leaving sends mode 0 (all on) and waits for REG_TCR bit 7. After 100 ms the driver
     clears it itself and logs it.
- **Default off.** The VM cannot measure power or the firmware's behaviour, so LPS is off by
  default. The boot word `rtwlps` (driver argument `lps`) turns it on.
- **Not ported.** The LPS PG pages (deep power gating) and the firmware's LPS C2H report.
- **Lines to look for.**
  - "LPS: the firmware's power save is on (...)"; "LPS: the firmware did not leave power
    save in 100 ms ..." (a warning).
  - The `wifi status` line `lps: on|awake: WHY|off (...)` with enter/leave counts.
  - INFO has `lps=1` while in LPS.

### 15.5 Bluetooth coexistence

- **The problem.** The 8821CU's Wi-Fi and Bluetooth halves share one antenna path when the
  efuse says so (`share_ant`). Bluetooth is wave 24/25's `bt-hci` service, on the same USB
  device.
- **What the driver does.** Every 2 s it reads Bluetooth's scoreboard bit (`bt_on`) and
  picks a mode (`coex::choose`):
  - **Wi-Fi only.** No Bluetooth, the knob, or no shared antenna. This is the start-up
    set-up, unchanged.
  - **Not connected.** The shared table 1, no TDMA.
  - **2.4 GHz idle.** Table 10, TDMA case 3.
  - **2.4 GHz busy.** More than 50 packets in 2 s: table 12, TDMA case 7.
  - **5 GHz.** Table 0, no TDMA; Wi-Fi's 5 GHz path, Bluetooth on 2.4 GHz.

  It writes the grant lines, the path owner, the antenna switch and the coexistence table,
  then sends the TDMA mailbox (0x60), the timer base (0x69) and Wi-Fi's scoreboard with its
  TDMA bit. The TDMA slots themselves are the firmware's work.
- **Not ported.** Bluetooth's profile reports (A2DP, HID, PAN through the BT-info C2H), so
  every "Bluetooth connected" case uses the idle tables.
- **Unverified on hardware.** The scoreboard read-back of `REG_WIFI_BT_INFO` (0xaa) is only
  modelled. Without Bluetooth, `coex:` must stay "Wi-Fi only" (NUC step 7).
- **Knob.** The boot word `rtwcoexwonly` (`coex-wifi-only`) keeps the antenna Wi-Fi's.
- **Lines to look for.**
  - "coex: Bluetooth is on|off (its scoreboard)", "coex: antenna MODE".
  - The `wifi status` line `coex: MODE; N changes`.
  - INFO has `coex=shared|wifi-only`.

### 15.6 Recovery after a driver restart

- **The driver.** It draws a random 64-bit *instance* at start, shown as `instance=` in
  INFO. A restarted driver (the supervisor's crash ladder, or `service restart wifi_driver`
  at the console) starts with an empty link. If wifi.conf names a network, the driver joins
  it again itself (as before).
- **hydra-nm.**
  - It notices a new instance ("Wi-Fi driver restarted (instance a -> b)"), or the device
    going away and coming back (`ENODEV`).
  - It removes and adds wlan0, so NetworkManager clients see the device come back and its
    state stays right.
  - If one of its connections was active (one it started, not wifi.conf's), it joins that
    connection again within 120 s of the driver coming back: "NAME: the Wi-Fi driver
    restarted; it is joined again when the Wi-Fi driver is back (within 120 s)", then
    "Wi-Fi driver back: joining NAME again ...".
  - The rejoin keeps the original requester (polkit). It does not happen when the user
    activated something else meanwhile, or when the driver follows wifi.conf.
  - The country is told again to the new instance.
- **What stays.** net-server sees a new generation and a fresh DHCP run. The PMKSA cache is
  lost with the process, so the first join runs SAE.

### 15.7 Knobs, tools and lines in short

| Boot word | Driver argument | Effect |
|---|---|---|
| `rtwlps` | `lps` | LPS on (default off) |
| `rtwnoroam` | `no-roam` | no roaming |
| `rtwnopmksa` | `no-pmksa` | no PMKSA caching |
| `rtwcoexwonly` | `coex-wifi-only` | no antenna sharing with Bluetooth |

- **`tools/wifi/hydra-wifi-req.sh`** (root, e.g. over SSH): sends one `/dev/hydra-wifi`
  request and prints the answer.
  - `S` is the console's `wifi status`, `I` the INFO lines, `L` the network list.
  - `K XX` tells the country.
  - It never sends passphrases.
- **INFO additions:** `instance`, `country`, `country_from`, `roams`, `coex`, and inside the
  bss block `pmksa` and `lps`.

### 15.8 Tests

- **Review 2** added 5 tests (41 in all):
  - DHCP ACK validation;
  - an ACK needs our xid, and where the router's MAC address comes from;
  - a roam without a lease takes a fresh one;
  - the drain waits for the bulk transfers, then two empty polls;
  - a PMKSA miss without a passphrase drops the entry.

  The probe and reply rules were added to the gateway tests.
- **Review 1** added 7 tests to `tests/host-w25-w` (36 in all): PMKSA strikes and the
  fixed slots; one failure keeping the entry for a retry; a PMKSA miss during a roam (a new
  generation, an association rather than a reassociation, roaming not held back); no scan
  while the TX queues do not drain (bounded at 5 polls); DHCP ACK parsing; the gateway
  answering after a roam, and staying silent (a new generation). hydra-nm: the country
  request is retried with back-off (nmcore checks; restart.sh with the fake's
  `country_fail=2`, 15 checks).
- **`tests/host-w25-w`** (new crate; 29 tests, at the chip seam with the register model of
  `host-w20-w` and the scripted access points of `host-w24-w`):
  - **PMKSA:** the cache rules; a cached join (open authentication, the PMKID in the RSN
    element, no SAE frame, the handshake with the cached PMK); status 53 → full SAE; refused
    open authentication; a message 1 PMKID mismatch; a handshake timeout; a password change
    and expiry drop entries; the knob; none for WPA2.
  - **Roaming:**
    - the rules;
    - a roam to a better BSSID and back with the PMKSA: a reassociation frame with the
      current AP, the generation kept, null frames, held frames sent, RCR restored;
    - no roam inside the hysteresis, to another security, with a good signal, or with the
      knob.
  - **Regulatory:**
    - the channel sets of FCC/ETSI/MKK/world;
    - parsing `country=`;
    - the TX power limits;
    - a channel-13 network joins only with a country that allows it.
  - **LPS:**
    - the H2C layouts and the reserved page contents;
    - off by default;
    - enter and leave on the traffic rule;
    - LPS is left before a background scan.
  - **Coex:** the modes, the shared-antenna writes and mailboxes, the knob; the INFO
    additions.
- **Older crates.** `tests/host-w20-w`, `host-w21-w`, `host-w22-f`, `host-w23-n` and
  `host-w24-w` build the new modules too and still pass.
- **`tests/hydra-nm`:**
  - nmcore `t_w25`: the new INFO words, `nm_crda_parse`, `nm_country_wanted`,
    `nm_instance_changed`, and the fake's country and restart.
  - New `restart.sh` (13 checks) with Ubuntu's nmcli: the crda country told, then SIGUSR2
    (a fake driver restart). It checks that the restart is seen, the connection joins again
    and the country is told again. After a user's disconnect, a restart does not rejoin.

### 15.9 NUC test plan (the lead, over SSH; steps marked **person** need someone there)

These need a kernel with the new driver inside and the new `hydra-nm.elf`. There are no
new packages. Steps 3–4 need a WPA3 network: the phone hotspot in WPA2/WPA3 mode.

1. **Install and check the knobs.** Boot, log in. Over SSH:
   - `sudo bash tools/wifi/hydra-wifi-req.sh S` (copy the script over) shows
     `regulatory:`, `pmksa:`, `roam:`, `lps:` and `coex:` lines;
   - `... I` shows `instance=` and `country=00`.
2. **Country.** Over SSH:
   - `echo REGDOMAIN=DE | sudo tee /etc/default/crda` (the user's country);
   - within 60 s, `/run/hydra-nm/log` has "Wi-Fi country DE told to the driver";
   - `S` shows `regulatory: country DE (... ETSI ...) [from hydra-nm]`.

   Then the same with `country=DE` in `/etc/hydra/wifi.conf`: it wins (`[from country= in
   /etc/hydra/wifi.conf]`), and hydra-nm logs "not told". Remove the line again.
3. **PMKSA.** Over SSH, join the hotspot (WPA3-SAE, as in 14.6 step 3). Then:
   - `nmcli dev disconnect wlan0`;
   - `nmcli con up HOTSPOT`;
   - the `[wifi]` log shows "PMKSA cached for this access point ... SAE skipped", then
     "PMKSA caching: the access point took our cached PMKID";
   - `S` shows `pmksa: this link uses a cached PMKSA`.

   If the phone refuses it, the log shows status 53 and a full SAE join right after; both
   outcomes are correct.
4. **Restart recovery.** Over SSH while joined through nmcli:
   - stop the driver: `service restart wifi_driver` at the console (**person**, Ctrl+Alt+F1),
     or wait for a crash; over SSH, unplugging is the only other way, and that is a
     **person** too;
   - check that `/run/hydra-nm/log` shows "Wi-Fi driver restarted" (or "went") and "Wi-Fi
     driver back: joining ... again";
   - `nmcli dev` shows wlan0 connected again within about 30 s;
   - KDE's applet shows the network again (**person**, or a screenshot over SSH).
5. **Roaming.** This only works if two access points share one SSID *and* one password,
   e.g. the home router and a phone hotspot both named and secured like the home network.
   Otherwise skip it.
   - **Person:** carry the NUC's USB adapter (or a laptop running Hydra) away from one AP
     until `S` shows the signal at or below -70 dBm. A USB extension cable or a metal box
     helps.
   - The log shows "roaming: signal ... weak: background scan", then "roaming: A (-7x dBm) to
     B (-5x dBm)", then "the gateway ... answered". `ping` keeps running with at most a
     short gap (the same DHCP lease). If the second AP is on its own subnet (an extender in
     router mode), the log says "did not answer ARP" and net-server takes a new lease.
   - "background scan stopped ... did not drain" lines now and then are fine. If they come
     at every scan, send the log.
   - With the APs about equal, no roam: "no clearly better access point".
6. **LPS.** Boot once with `rtwlps`:
   - with the link idle, `S` shows `lps: on`;
   - `ping -i 5` to the router still works;
   - an SSH session and a download (`curl -o /dev/null` a big file) leave LPS ("awake:
     traffic above ...") and come back to it;
   - **Person** (optional): a USB power meter on the adapter shows the difference;
   - no "did not leave power save" warnings should appear. If they do, or traffic stalls,
     LPS stays off by default.
7. **Coexistence.** First, without Bluetooth (bt-hci not running): `S` must show
   `coex: Wi-Fi only (Bluetooth off)` with 0 changes after
   some minutes. The scoreboard read-back of `REG_WIFI_BT_INFO` is unverified on hardware;
   if `coex:` changes on its own, send the log, and boot with `rtwcoexwonly` until it is
   fixed. Then the shared case, which needs 25-T's Bluetooth.
   - With Bluetooth on (`bluetoothctl power on`), the log shows "coex: Bluetooth is on" and
     "coex: antenna shared with Bluetooth on 2.4 GHz ...".
   - **Person:** pair a Bluetooth mouse or headset and use it while `ping`ing over 2.4 GHz
     Wi-Fi. Both must keep working: some lag is fine, drop-outs are not.
   - On 5 GHz the mode is "Wi-Fi on 5 GHz, Bluetooth on 2.4 GHz".
   - Compare one boot with `rtwcoexwonly`: Bluetooth should suffer, which shows the sharing
     works.
8. Collect the `[wifi]` and hydra-nm log lines. Check that no passphrase, PMK or PMKID
   appears (the PMKSA lines show only ages and counts).

### 15.10 Not done

- FT (802.11r) and 802.11k/v neighbour reports: the roaming candidates come from our own
  background scan only.
- LPS PG and deep power gating; per-profile Bluetooth tables (A2DP/HID).
- Regulatory beyond the channel set and power limits: no DFS radar detection (we are a
  station; DFS channels are passive and joined only after a beacon); no 6 GHz (the chip has
  none).
- The PMKSA cache does not survive a driver restart. Keeping it in the kernel would be
  possible, but key material outside the driver was rejected (section 4, Security).

## 16. WPA3 against hostapd (wave 29, group 29-W)

### 16.1 Where things stood

Everything the wave 29 brief asked for was already in the tree from wave 24 (section 14:
SAE with hunting and pecking and H2E, group 19, anti-clogging tokens, AKM 8, PMF with
BIP-CMAC-128 and SA Query, transition mode; section 13.11: stable AccessPoint paths, the SSID
taken from the access point, honest SAE/PMF flags) and wave 25 (PMKSA caching). It had never
run against a real access point: the user paused Wi-Fi testing on 2026-12-22, before wave
24 reached the NUC. Its tests were Hydra's own code on both sides (the scripted access
point of `tests/host-w24-w` runs the driver's own `sae.rs`) plus two published vectors.

So this wave cross-checked the code against an independent implementation, hostapd 2.11
(the code in Android's hotspot and most Linux access points). That found two bugs, both
fixed:

- **H2E joins failed after association.** EAPOL-Key message 2 must repeat the RSNXE of the
  association request (IEEE 802.11-2020 12.7.6.3); ours carried only the RSN element.
  hostapd logs `RSNXE in EAPOL-Key msg 2/4 - hexdump(len=0): [NULL]` and disconnects the
  station (reason 2). Every hash-to-element join of a hostapd access point therefore failed:
  a WPA3 or transition-mode hotspot with `sae_pwe=1` or `2` (H2E advertised in its RSNXE)
  after "waiting for the 4-way handshake". `link.rs` now appends `sta.rsnxe` to the
  supplicant's own elements. Hunting and pecking was not affected (no RSNXE).
- **The Transition Disable KDE was never recognised.** Its selector is the Wi-Fi Alliance's
  50-6F-9A:0x20 (WPA3 Specification, hostapd `WFA_KEY_DATA_TRANSITION_DISABLE`); wave 24
  looked for 00-0F-AC:0x20 (`eapol::parse_td_kde`). The protection of 14.1 (and hydra-nm's
  profile rewrite to `sae`) never triggered on a real network.

The scripted access points of `tests/host-w24-w` and `host-w25-w` had the same two
assumptions; they now expect the RSNXE in message 2 and use the WFA selector.

### 16.2 The hostapd peer

`tools/wifi/hostap-peer/hostap_peer.c` (Hydra's, GPL-3.0) is an access point built from
hostapd 2.11's own code: `src/common/sae.c` and `dragonfly.c` for SAE, `src/ap/wpa_auth.c`,
`wpa_auth_ie.c` and `pmksa_cache_auth.c` for the 4-way and group key handshakes, PMF and
the PMKSA cache, and hostapd's OpenSSL crypto. Only the radio, the MLME (authentication and
association frames, as hostapd's `ieee802_11.c` handles them: commit then confirm on a
commit, the anti-clogging request of `auth_build_token_req`, status 53 for an unknown
PMKID) and a virtual-time event loop are the harness's. Its beacon elements come from
hostapd (`wpa_auth_get_wpa_ie`).

`tools/wifi/hostap-interop.sh` (as root in WSL) downloads `hostapd-2.11.tar.gz` from w1.fi
into `/root/w29w` (checked by its SHA-256; no hostapd source in Hydra's tree) and builds
the peer inside the Ubuntu 26.04 root (its gcc and libssl-dev, through a private mount
namespace; nothing stays in the root). `vectors` writes `tests/host-w29-w/vectors/
hostapd-2.11.txt`; `run ARGS` starts the peer.

`tests/host-w29-w` (in `host_tests_all.py`):

- **Vectors (always run, 4 tests):** 40 SAE exchanges made by hostapd for both ends (20
  hunting and pecking, 20 H2E; random made-up SSIDs of 1..32 characters, passwords of 8..63,
  addresses). The station's commit is rebuilt from hostapd's rand and mask and must be
  hostapd's bytes; hostapd's AP commit must give our confirm byte for byte; hostapd's
  confirm must check; KCK, PMK and PMKID must agree. A wrong password never checks. Each
  case has an AKM 8 PTK (KCK, KEK, TK) and an EAPOL-Key MIC from hostapd's
  `wpa_pmk_to_ptk` and `wpa_eapol_key_mic`.
- **Live joins (13 tests, `#[ignore]`d: an ordinary run, `host_tests_all.py` included, lists
  them as ignored; run with `--ignored` and `HYDRA_HOSTAP_PEER` set, without it they fail):**
  the driver's whole link at the chip seam (group 20-W's chip model, frames as the chip
  sends them) against the peer:
  - WPA3-only with PMF required, hunting and pecking, and H2E;
  - transition mode (AKMs 2+8, PMF capable, both PWE methods): SAE with H2E;
  - the same with SAE off in the driver (`rtwnosae`): WPA2-PSK with PMF;
  - WPA2-PSK without PMF;
  - anti-clogging tokens (two rounds) for both methods: hostapd's parser finds the token;
  - a wrong password: hostapd refuses our confirm, ours rejects hostapd's, no association;
  - Transition Disable: `td` set, the SSID strict and pinned, no PSK fallback; on a
    WPA2-PSK link (SAE off) it is not applied (review 1: a PSK-only station could
    otherwise not rejoin until reboot);
  - PMKSA caching: open authentication with the cached PMKID, hostapd's cache takes it,
    no second SAE exchange;
  - an access point that forgot the PMKSA (a restarted hotspot): status 53 twice, then a
    full SAE join;
  - beacon protection on (a BIGTK in message 3, which the driver ignores);
  - AKMs 2, 8 and 24 offered (SAE-EXT-KEY): AKM 8;
  - after each WPA3 or PMF join: both ends hold the same pairwise key; hostapd's own group
    rekey timer gives a new GTK and IGTK (the other key ID) over the group key handshake;
    a BIP-protected broadcast deauthentication with the new IGTK ends the link and a forged
    one (bad MIC) does not.

Run them: `bash tools/wifi/hostap-interop.sh build` in WSL (`hostap-interop.sh test`
prints the next command for this tree), then on Windows
`cd tests/host-w29-w && HYDRA_HOSTAP_PEER="wsl -u root -- bash /mnt/<drive>/<tree>/tools/wifi/hostap-interop.sh run" cargo test --offline -- --ignored --test-threads=1`
(`HYDRA_HOSTAP_LOG=/mnt/peer.log` writes hostapd's debug log to `/root/w29w/peer.log`; from Git Bash
also set `MSYS2_ENV_CONV_EXCL=HYDRA_HOSTAP_LOG`, or MSYS rewrites the path; a
`log=` path outside `/mnt` is refused, it would land in `/opt/u2604`). Only an explicit
`hostap-interop.sh vectors` rewrites the tracked vector file.

### 16.3 What is proven and what only the NUC can show

Proven against hostapd's code: the SAE exchange (both PWE methods, tokens, wrong
passwords), the AKM 8 key hierarchy and MICs, the 4-way handshake with RSNE/RSNXE checks
both ways, the IGTK, group rekeys, BIP, PMKSA caching and its refusal, transition mode and
Transition Disable, the frame formats of authentication and association.

Not proven (needs the NUC and the phone):

- the radio: timing of the SAE frames (600 ms per frame, 4 tries) against a phone, frames
  lost in the air;
- the chip's own handling of protected management frames (14.2): whether the RTL8821CU
  leaves chip-decrypted management frames with the MIC in place (if not, protected
  deauthentications are dropped, logged once; `rtwswcrypto` avoids it);
- SA Query against a real access point (the peer has no `sa_query.c`; the host tests of
  14.4 cover our side only);
- access points that are not hostapd (Apple's hotspot, router firmware).

### 16.4 NUC test plan (the lead, over SSH; steps marked **person** need someone there)

Install: the new kernel only (the driver is built into it; hydra-nm is unchanged since
wave 25). No packages.

1. Boot the new kernel, log in. Over SSH: `sudo cat /run/hydra-nm/log | grep caps` shows
   "Wi-Fi driver caps: sae pmf h2e".
2. **Person:** turn on the phone hotspot in WPA2/WPA3 transition mode (Android: "WPA3/WPA2-
   Personal"; iPhone: hotspot with "Maximise Compatibility" off is WPA3/WPA2) and tell
   the lead its name. Over SSH: `nmcli dev wifi list` shows it as "WPA2 WPA3".
3. Remove stray profiles from earlier clicks: `nmcli -f NAME,TYPE con show`, `sudo nmcli con
   delete NAME` for old copies of the hotspot.
4. **Person:** click the hotspot in KDE's network applet and type the password (or, over SSH,
   `nmcli dev wifi connect HOTSPOT --ask` with the user typing).
5. Over SSH: `sudo dmesg | grep '\[wifi\]' | tail -20`. Each handshake step has its line:
   - `[wifi] joining HOTSPOT (..:..) on channel N, signal -NN dBm, WPA3-SAE (CCMP, H2E, PMF)`
     (`hunting and pecking` instead of `H2E` when the phone does not advertise H2E);
   - `[wifi] SAE authentication done (hash-to-element, group 19); associating`;
   - `[wifi] connected: AID N, HT20, QoS, rate mask 0x...`;
   - `[wifi] waiting for the 4-way handshake (WPA3-SAE, AKM 8)`;
   - `[wifi] WPA3-SAE 4-way handshake done: pairwise and group key 1 installed (the chip's
     CCMP), PMF on (IGTK 4); the link is up` (IGTK 4 or 5).

   Before this wave the H2E case stopped after "waiting for the 4-way handshake" and then
   showed a deauthentication from the phone (reason 2); that was the RSNXE bug of 16.1.
   If a line says "SAE failed (...)", send it to the lead: it has the status code.
6. Over SSH: `sudo bash tools/wifi/hydra-wifi-req.sh S` shows `security: WPA3-SAE ...` and
   `pmf: capable (active), IGTK n` (`required` on a WPA3-only hotspot);
   `/run/hydra-nm/log` has "Wi-Fi link: method SAE (WPA3), management frame protection on".
   `ip addr show wlan0` has an address; `ping -I wlan0 -c 3 1.1.1.1`.
7. **Person:** disconnect and click the hotspot again: no new profile (no new "new
   connection ... added and activated" line in `/run/hydra-nm/log`, and `nmcli con show`
   lists the hotspot once); the `[wifi]` lines show "PMKSA cached for this
   access point ... SAE skipped" (or status 53 and a full SAE join: both are right).
8. Optional: leave it joined over an hour (the phone's group rekey):
   `[wifi] group key handshake done (key 2)`.
9. Optional (**person**): phone in WPA3-only mode: `pmf: required`. If the phone sends the
   Transition Disable KDE, the log shows "the access point disables WPA2/WPA3 transition
   for this network (Transition Disable)" and hydra-nm rewrites the profile to `sae`.

### 16.5 Not done

- SAE-EXT-KEY (AKM 24) and groups 20/21: not needed while access points also offer AKM 8
  (the transition and WPA3 modes of phones do); the peer can model it when needed.
- Beacon protection (BIGTK): ignored, as before.
- SA Query against hostapd's `sa_query.c` (it needs hostapd's MLME).
