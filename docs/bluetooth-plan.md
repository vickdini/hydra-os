# Bluetooth on Hydra (wave 24 group 24-T: step 1; wave 25 group 25-T: step 2)

Goal of step 1: KDE's Bluetooth icon (bluedevil) shows on the NUC, turns Bluetooth on and
off, scans, lists devices and pairs one (a phone). Audio (A2DP/HFP through PipeWire, SCO) and
LE pairing (SMP) come later.

Hardware: the user's USB RTL8821CU combo stick. It is one composite USB device: interface 0
is the Bluetooth HCI function (class e0/01/01: interrupt IN for events, bulk IN/OUT for ACL
data), interface 1 the SCO (isochronous) audio function, interface 2 the vendor-specific
(ff/ff/ff) Wi-Fi function driven by `userland/drivers/wifi-rtw88`. The Bluetooth half needs a
patch from linux-firmware (`rtl_bt/rtl8821c_fw.bin` + `rtl_bt/rtl8821c_config.bin`), sent
with Realtek vendor HCI commands at every start.

Everything here is written for Hydra from the Bluetooth Core Specification (HCI, L2CAP, SDP,
the USB transport), BlueZ's documented management API (`doc/mgmt-api.txt`, the interface
bluetoothd uses) and the published Realtek epatch layout. Linux's `btusb.c`/`btrtl.c`/`net/bluetooth`
(GPL-2) were not used.

## 1. Where the pieces live

```
 bluedevil (KDE tray, kcm)  bluetoothctl            btmgmt / hciconfig
        |  D-Bus (org.bluez)    |                        |
        +------------- bluetoothd 5.85 ------------------+
                           |  AF_BLUETOOTH sockets (HCI control/raw/user/monitor, L2CAP),
                           |  /dev/rfkill, /sys/class/bluetooth/hci0, /sys/class/rfkill/rfkill0
            Linux layer:  lx-net (sockets: bt.rs)        kernel compat (rfkill.rs, devices.rs)
                           |  MSG_BT_* on ENDPOINT_BT (0x3B), one shared window per client
            bt-hci service (userland/drivers/bt-hci, ring 3)
              host.rs   the host stack: the mgmt protocol (bluetoothd's interface), the HCI
                        command queue with credits and timeouts, inquiry/LE scan, names,
                        connections, SSP pairing, link keys, encryption, L2CAP signalling
              l2cap.rs  L2CAP frames, reassembly; mgmt.rs, hci.rs: encodings
              rtl.rs    the Realtek epatch parser and fragmenter; usb.rs the HCI function
              fake.rs   a fake controller (test mode): three devices, inquiry, LE adverts,
                        pairing, an SDP server
                           |  MSG_USBDEV_* on ENDPOINT_USB_DEV (claims per interface)
            usb-driver (xHCI): control pipe = HCI commands, interrupt IN = events, bulk = ACL
```

* **The host stack is in the Bluetooth service**, not in the Linux layer: the management
  protocol (what Linux's `net/bluetooth/mgmt.c` does in the Linux kernel) is answered by
  `host.rs`. The Linux layer only carries bytes: a control socket's mgmt commands go to the
  service, its events come back. This keeps the Linux layer thin (it is to move out into
  services anyway, see `docs/microkernel-plan.md`) and lets the host stack be tested on the
  host (`tests/host-w24-t`) against the fake controller.
* **bt-hci starts at boot**, idle when no controller is there: bluetoothd then finds the
  management interface, gets no index, and waits for `INDEX_ADDED` when the stick is plugged
  in. usb-driver rings `USBDEV_SIGNAL_BT` when a device with an e0/01/01 interface appears;
  the supervisor makes sure the service runs and it looks at the device list.
  Boot words: `nobt` (no Bluetooth service), `btfake` (the fake controller; fw_cfg
  `opt/hydra/btfake` does the same in QEMU), `btanyfw` (accept a Realtek patch whose SHA-256
  is not in `rtl::KNOWN`).
* **Later, its own service family**: the AF_BLUETOOTH sockets are already behind a family
  route (`MOVED_FAMILIES` (31, LXS_NET) in `src/lx/mod.rs`), so moving them out of lx-net into
  a socket service of their own is a routing change, not a rewrite.

## 2. Two drivers on one composite device

usb-driver dispatches **per interface** (`MSG_USBDEV_CLAIM` names one interface; the claim's
owner is the client's endpoint; `MSG_USBDEV_POLL` returns only the records of that client's
claims). What changed for composite devices (`usb-driver/src/udesc.rs`, `usbdev.rs`):

* `functions(conf)`: the interfaces (alternate 0) of the configuration and whether each has
  bulk/interrupt endpoints (a *data* function; the SCO interface is isochronous only and does
  not count).
* `USBDEV_F_CLAIMED` in the device list now means "every data function is claimed", so the
  Wi-Fi driver claiming interface 2 does not hide the device from bt-hci, and the reverse.
* **Control requests on a shared device** (`control_allowed_shared`): requests to an
  interface or endpoint still need the caller's own claim. Requests to the *device* recipient
  are split by half: class requests (HCI commands are class requests to the device:
  `bmRequestType` 0x20, `bRequest` 0) only from an owner of a standard-class interface,
  vendor requests (the Realtek Wi-Fi register access, 0x40/0xc0) only from an owner of the
  vendor-specific interface. A device with one owner keeps the old rules.
* usb-driver rings `USBDEV_SIGNAL_BT` for a new non-internal device with an HCI function.

wifi-rtw88 is not changed: it claims interface 2 as before.

## 3. The controller: USB transport, firmware, init

`bt-hci/src/main.rs`:

1. Claim the HCI interface, start the interrupt IN ring (1024 bytes x 8) and the bulk IN
   ring (4096 x 8). HCI commands go out as class control transfers, ACL data on bulk OUT.
2. **Realtek** (USB vendor 0x0bda, or Read Local Version's manufacturer 93): Read Local
   Version -> the chip (lmp_subversion 0x8821 + hci_rev) -> the file names -> load
   `rtl_bt/rtl8821c_fw.bin(.zst)` and the config through the kernel's firmware call
   (`SYS_FIRMWARE`, names under `rtl_bt/` only for ENDPOINT_BT; `.zst` unpacked with ruzstd)
   -> SHA-256 against `rtl::KNOWN` (refused otherwise, unless `btanyfw`) -> Read ROM
   Version (vendor 0xfc6d) -> pick the patch for that ROM from the epatch (signature
   `Realtech`, chip ids, patch lengths and offsets, every length checked), append the config,
   write the project id check -> send it in 252-byte fragments with vendor command 0xfc20
   (the last with bit 7 set) -> Read Local Version again (the new firmware version is logged).
   Real file numbers (host test `epatch_real_rtl8821c`): firmware version 0x75b8f098; ROM 0:
   19,486 bytes in 78 fragments, ROM 1: 34,926 bytes in 139 fragments (config 10 bytes).
3. Then the host stack's init: Reset, Read Local Features/Version/Commands, BD_ADDR, Buffer
   Size (ACL credits), Class, Name, Event Mask, Write SSP Mode, LE Read Buffer Size, LE Event
   Mask, Write Inquiry Mode (extended results with EIR), Page/Inquiry Scan settings.
4. Errors: a command that times out (2 s) marks the controller failed (it is not used); an
   unplug ends everything (sockets get HUP, `INDEX_REMOVED`, rfkill DEL).

Log lines (serial log; `MSG_BT_STATUS` gives the state as text): `[bt] serving endpoint 0x3b: ...`,
`[bt] 0bda:c820: Realtek ROM 8821 (HCI revision ...): loading rtl_bt/rtl8821c_fw.bin`,
`[bt] 0bda:c820: Bluetooth controller (interface 0, events 0x81, ACL in .. out ..); firmware:
rtl_bt/rtl8821c_fw.bin (...) ROM version N, fw version 0x75b8f098, N bytes in N fragments, N ms;
LMP subversion now 0x....`, or `[bt] ...: set-up failed: ... (attempt n of 3)`.

## 4. The Linux interface bluetoothd 5.85 needs

| What | Where | Notes |
|---|---|---|
| `socket(AF_BLUETOOTH=31, SOCK_RAW, BTPROTO_HCI)` + `bind` to `HCI_CHANNEL_CONTROL` | lx-net `bt.rs` -> `MSG_BT_OPEN` | the mgmt channel: commands to `host.rs`, events back; trusted (all commands) with CAP_NET_ADMIN, otherwise the read-only subset like Linux |
| `HCI_CHANNEL_RAW` (hci0 / no device), `HCI_CHANNEL_MONITOR` (CAP_NET_RAW) | same | raw: `hci_filter` (`SOL_HCI`/`HCI_FILTER`), HCI ioctls `HCIGETDEVLIST`, `HCIGETDEVINFO`, `HCIDEVUP/DOWN` (CAP_NET_ADMIN), `HCIGETCONNLIST`; monitor: btmon's view |
| `BTPROTO_L2CAP` SEQPACKET/STREAM/DGRAM: `bind`, `listen`, `accept`, `connect` (non-blocking: EINPROGRESS + POLLOUT), `getsockname/peername`, `SOL_L2CAP`/`SOL_BLUETOOTH` options (`L2CAP_OPTIONS`, `BT_SECURITY`, `BT_RCVMTU`, ...) | `bt.rs` -> `MSG_BT_CTL` L2_* | bluetoothd's SDP server (PSM 1), the AVDTP/RFCOMM listeners, the ATT/LE channel (CID 4) listen; SDP queries to the phone after pairing |
| `/dev/rfkill` (10:242, events of 8 bytes, writes `CHANGE`/`CHANGE_ALL`) | `src/compat/linux/rfkill.rs` | soft block = power off the controller (`MSG_BT_RFKILL`), the state comes back with the service's doorbell |
| `/sys/class/bluetooth/hci0`, `/sys/class/rfkill/rfkill0/{name,type,index,state,soft,hard,...}` | `devices.rs` `bt_tree` | made when a controller is there, removed when it goes |
| D-Bus system bus | hydra-session (existing) | bluetoothd's bus activation only names its systemd unit: hydra-session starts it under a supervisor |

Readiness: the service keeps a word per socket (`BT_POLL_IN/OUT/ERR/HUP`); after any change
it rings `BT_SIGNAL_SOCKETS`, the supervisor notifies lx-net (`NOTIFY_LX_BT`), which asks
`MSG_BT_PENDING` (counts + the service's nonce: a restarted service hangs up the old
sockets) and wakes the waiters.

## 5. Pairing

* BR/EDR Secure Simple Pairing in the host stack: IO capability from the PAIR_DEVICE command or `SET_IO_CAPABILITY`
  (the agent's: DisplayYesNo for bluedevil and bluetoothctl in the VM run), authentication requirement "dedicated bonding" (0x02) when
  we start it, MITM only when the remote asks (as Linux does).
  - Both sides can display or confirm -> **numeric comparison**: `USER_CONFIRM_REQUEST`
    (confirm_hint 0, the six digits) -> bluedevil's dialog -> `USER_CONFIRM_REPLY`.
  - A NoInputNoOutput side -> **just works** (`confirm_hint 1`: bluetoothd's agent accepts
    automatically or asks "Authorize?").
  - Legacy PIN pairing (`PIN_CODE_REQUEST`) is forwarded to the agent.
* Link keys: `NEW_LINK_KEY` (store_hint 1) -> bluetoothd stores it in
  `/var/lib/bluetooth/<adapter>/<device>/info`; at the next start it sends `LOAD_LINK_KEYS`
  and the stack answers the controller's Link Key Request from them. `UNPAIR_DEVICE` drops it.
* LE: scanning and names work; LE pairing (SMP) answers NOT_SUPPORTED in step 1.
* Debug link keys (type 3) are never stored, loaded (`LOAD_LINK_KEYS` skips them) or answered
  from; their `NEW_LINK_KEY` has store_hint 0. A key without MITM (types 4, 7) is not used for a
  link that needs MITM: the controller pairs again with MITM.
* Limits: 256 link keys (review 2: a bond, loaded or stored with bonding, is never evicted;
  the oldest key without bonding goes, and with the table full of bonds a new key serves its
  link only, logged), 512 sockets (ENOBUFS), 16 links (2 kept for our own connects; above 12
  only peers with a stored key may connect; a request from an address already connecting is
  rejected; half-open links older than 30 s are swept), 256 queued ACL packets (EAGAIN), raw
  sockets too.

### Security (review 1)

* Raw HCI sockets without CAP_NET_RAW get Linux's `hci_sec_filter`: event packets only, of
  the safe event mask (`0x1000d9fe 0x0000b00c`); ACL data, Return Link Keys (0x15 is not in
  the mask either), PIN/Link Key requests and notifications (0x16-0x18), the SSP events
  0x31-0x34, 0x3B and vendor 0xFF never reach them. Their `HCI_FILTER` is clamped both in
  lx-net (`clamp_filter`, what getsockopt shows) and in the service.
* Untrusted mgmt control sockets (no CAP_NET_ADMIN) get only Linux's untrusted event list
  (index added/removed, new settings, class, local name, unconfigured index, config options,
  extended index/info, experimental feature).
* L2CAP `BT_SECURITY`: level 1 none, 2 authenticated + encrypted, 3 also MITM (key type 5),
  4 FIPS (type 8); PSM 1 (SDP) needs none. Incoming CONN_REQ above the link's level: CONN_RSP
  pending (authentication pending), Authentication Requested + Set Connection Encryption, then
  success + CONF_REQ, or SEC_BLOCK when it fails (a link already authenticated and encrypted with
  a too weak key is refused at once). Outgoing: the link is secured before CONN_REQ; a weak key
  gets one MITM re-pairing, else the connect fails with EACCES. Data on a channel whose link is
  below its level is dropped, and writes on it fail with EACCES (review 2).
* Encryption key size (review 2, KNOB): after every Encryption Change (and for a link encrypted
  at its connection) the host reads the key size (`Read_Encryption_Key_Size`); until it is known
  the link counts as level 1. Below 7 bytes the link is ended (Authentication Failure) and its
  waiting channels refused, as Linux's `l2cap_check_enc_key_size`; high and FIPS need 16 bytes.
  A refused Set Connection Encryption fails the waiting channels too.
* L2CAP signalling (review 2): configuration requests and responses only reach channels in
  configuration (never one waiting for security; CID 0 never matches); a Connection Request
  repeating a peer source CID of the link is answered "source CID in use"; an incoming channel
  whose security never came is answered "security block" at its deadline and leaves the
  listener's queue.
* Untrusted mgmt sockets may not list connections (`GET_CONNECTIONS`, `GET_CONN_INFO`), as Linux.
* `/dev/rfkill`: root's, mode 0664, with a udev record tagged `uaccess` (`/run/udev/data/c10:242`,
  `/sys/dev/char/10:242`), so hydra-logind gives it to the active session's user (BluezQt writes
  it from the session); other users may read events only (write open: EACCES; writing a
  read-only file: EBADF). Only the boot's first writing of the device tree gives seat nodes
  back to root (review 2, `devices::BOOTED`): later ones (each `linux ...` command of the Hydra
  shell) keep the owner hydra-logind gave.
* `/run/bluetooth` is 0700 root (bluetoothd's log 0600). The supervisor's lock holds its pid; a
  live pid whose `/proc/<pid>/cmdline` is not hydra-session's (a reused pid) does not count, and
  a stale lock is taken over atomically (renamed away, then made again). Tested by
  `tools/bluetooth/test-bluetooth-scripts.sh` (as root, any Linux), with install-bluetooth.sh's
  `Name=` handling.

## 5b. Step 2 (wave 25, group 25-T): audio, RFCOMM/OBEX, LE, HID over GATT

Written from the Bluetooth Core Specification (L2CAP, RFCOMM/TS 07.10, SMP, ATT/GATT), the
A2DP/AVDTP/AVRCP/OPP/GOEP/HOGP profile specifications, BlueZ's `doc/mgmt-api.txt` and
the Linux uhid UAPI header layout (`struct uhid_event`). No GPL-2 code.

### A2DP / AVRCP (PipeWire)

PipeWire's BlueZ plugin (`libspa-0.2-bluetooth`) does all of AVDTP and SBC itself: it gets
the media transport fd from bluetoothd (an L2CAP SEQPACKET socket on PSM 25) and writes RTP.
The Hydra side is socket semantics only: lx-net answers `TIOCOUTQ` (bytes still queued, PipeWire
paces on it), `MSG_ERRQUEUE` reads (EAGAIN) and `SO_TIMESTAMPING` (accepted, no timestamps).
AVRCP (PSM 23) is plain L2CAP as well; absolute volume works both ways (KDE volume slider ⇄
headset). WirePlumber gets a drop-in from the install script
(`/etc/wireplumber/wireplumber.conf.d/90-hydra-bluetooth.conf`: roles `a2dp_sink a2dp_source`,
`hfphsp-backend = none`) so it does not offer HFP/HSP profiles Hydra cannot carry.
The headset appears in KDE's volume applet as an output device.

### RFCOMM and OBEX

`BTPROTO_RFCOMM` stream sockets (`sockaddr_rc`) in bt-hci (`rfcomm.rs` framing, `rfhost.rs`
sessions): one multiplexer session per link on PSM 3, DLC 0 control channel, PN with
credit-based flow control (CFC), MSC/RPN/RLS answered, FCS checked, per-channel security (a
SABM on a listener that wants more than the link has waits for authentication/encryption;
`RFCOMM_LM` levels map to BT_SECURITY levels), `BT_DEFER_SETUP` (first read accepts),
`RFCOMM_CONNINFO`, getpeername after a background connect. obexd (`bluez-obexd`) runs Object
Push over RFCOMM: KDE "Send File" to a phone works, and a phone's push to the PC shows
bluedevil's "Incoming file" prompt and lands in `~/Downloads`. That needed one fix outside
Hydra's code: obexd's phonebook plugins (`pbap` server, `irmc`) use evolution-data-server's
address book; KDE installs only `evolution-data-server-common` (the D-Bus service files, no
`evolution-source-registry`), their start fails, and obexd then never registers its server
profiles with bluetoothd: no Object Push record, the phone's connection is refused (seen in
the VM with `obexd -n -d`: no `register_profile_reply` for 0x1105; with `-P irmc,pbap` all
five server profiles register and the push goes through). The install script therefore puts
`/usr/local/share/dbus-1/services/org.bluez.obex.service` (session bus; before `/usr/share`)
starting obexd through `/usr/lib/hydra-bluetooth/obexd`, a wrapper that looks at every start:
stock obexd once `evolution-source-registry` is installed (no re-run needed), else
`obexd -P irmc,pbap`.

### LE: connections, SMP, ATT

bt-hci is an LE central (`lehost.rs`): LE Create Connection one at a time (cancelled after
10 s), the controller's LE buffers (or the BR/EDR ones when it has none), connection parameter
update requests accepted within the specification's limits. ATT runs on fixed channel 4 as
L2CAP SEQPACKET sockets with `l2_cid = 4` (bluetoothd's GATT client), like Linux: connecting
one to an LE address creates the link; the ATT listener gets a child socket on every new LE
link that has no client socket. `setsockopt(BT_SECURITY)` on a connected ATT socket raises
the link (stored LTK → encryption, otherwise SMP pairing); the socket waits (no POLLOUT,
sends ENOTCONN) until that finishes; getsockopt(BT_SECURITY) answers the link's level and key
size.

SMP (`smp.rs`, `smpcrypto.rs`: AES-128/CMAC, c1/s1/ah, f4/f5/f6/g2, P-256 ECDH via the
`p256` crate, checked against the specification's sample data): initiator and responder
roles for legacy pairing (just works, passkey) and LE Secure Connections (just works,
numeric comparison, passkey; 20 rounds). Method table = Core Vol 3 Part H 2.3.5.1. Security
rules: key size 7..16 (shorter refused, `KEY_SIZE_MIN`), the debug public key and a reflected
public key are refused, 30 s timeout per pairing, Security Requests from the peripheral
honoured, `SET_SECURE_CONN` mode 2 (SC only) refuses legacy. Keys: LTK (both directions), IRK
and identity address distributed and sent to bluetoothd as `NEW_LONG_TERM_KEY`/`NEW_IRK`
(trusted sockets only; the untrusted event filter is unchanged); `LOAD_LONG_TERM_KEYS` and
`LOAD_IRKS` skip debug and bad-size keys; resolvable private addresses are resolved with
the stored IRKs; a stored key the peer no longer has ends the link (encryption failure =
disconnect). Levels: unauthenticated = 2, authenticated legacy = 3, authenticated Secure
Connections with a 16-byte key = 4. `ADD_DEVICE` action 2 (auto-connect) runs a passive
background scan while such a device is not connected and connects it when it advertises.

Review 1 (25-T) hardening:
* The identity address a device distributes must be public or static random (top bits 11,
  not all zeros/ones), may not be another bonded device's identity (unless this link is that
  device: same address, or its stored IRK resolves the link's address) and may not be an
  address another link is connected to: else Pairing Failed (Invalid Parameters); a link is
  never renamed to an address another link has.
* Secure Connections on both sides needs a 16-byte key. In Secure Connections Only mode
  (`SET_SECURE_CONN` 2) a stored legacy key never encrypts: the device pairs again with Secure
  Connections or not at all.
* No pairing without RDRAND (Pairing Failed, Unspecified): no time-stamp-counter fallback.
* One ATT socket per LE link (other waiters EISCONN); the listener's child takes the
  listener's security level and MTU; an LE link with a socket on it is never idle.
* Programs without CAP_NET_ADMIN may have at most 4 LE connects waiting and leave
  `CONNS_OUT_RESERVE` link slots to bluetoothd.
* /dev/uhid descriptors are untrusted input: the HID parsers saturate their arithmetic, keep
  at most 1024 fields and 32 nested Push items.

Review 2 (25-T):
* The IRK a device distributes may not be another bonded device's IRK (Pairing Failed,
  Invalid Parameters), whatever started the pairing.
* A bonded identity that comes back under an address its stored IRK does not resolve (it
  re-paired with another host: a new IRK and RPA) is taken only when the user started the
  pairing (`PAIR_DEVICE`, bluedevil / `bluetoothctl pair`) or the pairing is authenticated
  (passkey or numeric comparison); its old keys are replaced. A pairing the device or a
  socket's security level started, Just Works, is refused: remove the bond first
  (`bluetoothctl remove`), then pair again.
* CAP_NET_ADMIN sockets (bluetoothd) come first: the first ATT waiter picked when an LE link
  comes up is an admin socket; trusted LE connects (bluetoothd, pairings, auto-connect) are
  made before waiting untrusted ones; an admin connect on a link whose ATT channel an
  unprivileged socket holds takes the channel (that socket ends with ECONNRESET). An admin
  holder is never replaced (EISCONN).

### HID over GATT → /dev/uhid

bluetoothd's `hog` plugin reads the HID service and creates the device through `/dev/uhid`
(misc 10:239, root 0600, in the kernel: `src/compat/linux/uhid.rs`, pure translation in
`uhid_xlate.rs`). `UHID_CREATE2` parses the report descriptor with usb-driver's HID parser
(`userland/drivers/usb-driver/src/hid.rs`, shared by `#[path]`), answers `UHID_START`
(numbered-report flags) and `UHID_OPEN`; `UHID_INPUT2` reports become the same keyboard
scancodes / mouse / consumer key records as a USB HID device (boot keyboards, report
descriptors with report IDs, rollover reports ignored); `UHID_DESTROY` or close releases
pressed keys. `GET/SET_REPORT_REPLY` are ignored; other events answer EOPNOTSUPP. The kernel
logs `[uhid] <name> ...` per device.

### Fake controller (btfake) additions

* Headset (…:02): SDP records with continuation, AVDTP SBC sink + media channel, AVRCP target
  with absolute volume; vendor hook `0xFCF1 <vol>` = the headset changes the volume.
* Phone (…:01): RFCOMM peer with an OBEX Object Push server and client; A2DP source and
  AVRCP target records (so bluetoothd's `Device1.Connect` after pairing has a profile, which
  makes bluedevil's wizard finish); vendor hook `0xFCF0` = the phone pushes a file to us.
* Keyboard (C1:22:33:44:55:66, LE static random, connectable advertising, IO KeyboardOnly):
  GATT database (GAP, Device Information, Battery, HID service with report map, input report
  + CCCD, control point; HID attributes need encryption), SMP responder (all methods; the
  passkey bluetoothd's agent shows is "typed" by the fake), key distribution, reconnects
  with the bond; vendor hook `0xFCF2 <text>` = the keyboard types the text (notifications).
* Hooks are HCI commands on a raw socket (root): `bytes([1, 0xf2, 0xfc, len]) + text`.

## 6. Packages and the install script

`tools/bluetooth/install-bluetooth.sh` (like `tools/network-applet/install-plasma-nm.sh`):
installs `bluez bluedevil bluez-obexd libspa-0.2-bluetooth` (`--no-install-recommends`; the last two since step 2, plus the WirePlumber A2DP-only drop-in) and `linux-firmware-realtek` when the
firmware is missing, checks the firmware's SHA-256 against the service's table, writes the
mark `/usr/lib/hydra-bluetooth/installed`, starts bluetoothd through
`hydra-session --start-bluetoothd` on a running Hydra with the bus up; `--remove` takes away
only what it installed (asking `apt-get -s` first). Last line `HYDRA-BLUETOOTH OK|FAILED`.

hydra-session starts bluetoothd at every desktop start (`start_bluetoothd`: root, the
binary exists; one supervisor under `/run/bluetooth/hydra-supervisor`; restart 1 s doubling to
60 s; log `/run/bluetooth/hydra-bluetoothd.log`). Since 25-T the lock records the boot
(`boot`: `/proc/sys/kernel/random/boot_id`) and a lock of another boot is taken over (`/run` is
on the pool and outlives a reboot; bluetoothd did not start at all after the first restart);
takeovers are judged under `hydra-supervisor.take` (a stale one, older than 10 s, is cleared
by the start that finds it, which then goes on; it is first renamed to a name of that start's
own, so of two starts that find it old only one goes on). A lock without a `boot` file (from
the script before 25-T) is judged by the old rule: its `pid` written before this boot began
(mtime older than now − uptime − 5 s) is stale.

## 7. Tests

* Host (`tests/host-w24-t`, 47 tests; review 1 added raw/mgmt filtering, L2CAP security in and out, debug keys, limits; review 2 key size, refused encryption, signalling on secured channels, bonds, untrusted connection lists, link slots, writes below the level): HCI/mgmt/L2CAP/SDP/EIR encodings, reassembly, the
  epatch parser on synthetic and the real rtl8821c files (`$HYDRA_BT_FW` or
  `scratch/w24t/fw/`, not committed; skipped when absent), fragments, the chip table, the
  host stack against the fake controller (init, power + rfkill, untrusted control socket,
  discovery of the three fake devices, stop discovery, just-works headset, numeric
  comparison phone, rejection, absent device, LE NOT_SUPPORTED, LOAD_LINK_KEYS +
  ALREADY_PAIRED, an L2CAP SDP query, bind conflicts, raw filter/monitor, detach/reattach,
  name/class, discoverable timeout, command timeout), the HCI function in an RTL8821CU-shaped
  configuration descriptor, `functions`/`all_claimed`/`has_bt` and the shared-device control
  rules.
* VM (fake controller, `btfake`): `btmgmt info`, `bluetoothctl power on`, `scan on` (the
  three fake devices), `pair` the headset (just works) and the phone (numeric comparison,
  314159), stored link keys, rfkill block/unblock; bluedevil's tray icon and device list in
  KDE.

* Host (`tests/host-w25-t`, step 2): SDP continuation, AVDTP discover/get-capabilities/set
  configuration/open/start, A2DP media packets, AVRCP absolute volume, RFCOMM framing (FCS,
  lengths, PN/MSC, credits) and sockets against the fake phone, OBEX push both ways, accept
  list, SMP method table, LE SC passkey/numeric/just works, legacy passkey and wrong passkey,
  short keys refused, ATT/GATT HID reports after raising security, ATT listener child and
  bonded reconnect with encryption, LTK/IRK load/unpair and untrusted sockets, auto-connect,
  cancelled connect to an unconnectable device, the fake phone's A2DP/AVRCP records, uhid
  translation (keyboard reports → scancodes, bad events, pointers). SMP crypto vectors in
  the w24-t crate (`smpcrypto`).
* VM (step 2): headset as a PipeWire sink in KDE's volume applet (WAV out of the fake
  headset decoded, no malformed packets), AVRCP volume both ways, OBEX send to the phone
  (CRC checked), phone push to the PC through KDE's "Incoming file" prompt (5000 bytes in
  ~/Downloads), bluedevil's wizard with the phone (numeric comparison, ends without an error,
  A2DP source stream opened), LE keyboard: `bluetoothctl pair` (Secure Connections passkey),
  GATT + battery level, `/dev/uhid` keyboard, text typed by the fake into Konsole; after a
  reboot the bonded keyboard auto-connects and encrypts with the stored key; bluetoothd
  started at boot with a supervisor lock left from the boot before.

## 8. Known limits / next steps

* Coexistence: the RTL8821CU shares its antenna. wifi-rtw88 starts with Wi-Fi-only coex
  (`coex.rs` `init_wifi_only`); since wave 25 (25-W, `docs/wifi-plan.md` 15.5) it reads
  Bluetooth's scoreboard every 2 s and picks a shared table and TDMA case
  (`link.rs` `coex_work`, `coex::choose`; boot word `rtwcoexwonly` keeps Wi-Fi only).
  Bluetooth's profile reports are not ported (every "connected" case uses the idle tables)
  and the scoreboard read is not checked on hardware: BT range/throughput while Wi-Fi is
  busy is still to watch on the NUC.
* No SCO/eSCO, so no HFP/HSP (calls, headset microphone). Plan: usb-driver must accept the
  HCI function's interface 1 (isochronous endpoints, alternate settings chosen by the number
  of SCO links and the air codec, CVSD 8 kHz / mSBC 16 kHz transparent); bt-hci then
  carries `BTPROTO_SCO` SEQPACKET sockets (`Setup Synchronous Connection`, `BT_VOICE`,
  `SCO_OPTIONS` mtu) and PipeWire's native HFP backend (`hfphsp-backend = native`) does AT
  commands over RFCOMM, which already works. xHCI isochronous transfers, once the big part,
  exist since wave 28 (usb-driver `isoch.rs`, `xfer.rs`; used by USB audio and the kernel's
  usbfs, `docs/usbfs.md`); bt-hci still uses interface 0 only (`usb.rs`: "The second
  interface (isochronous SCO audio) is not used yet").
* No L2CAP ERTM/streaming mode: OBEX over L2CAP (GoepL2capPsm) is not offered, obexd falls
  back to RFCOMM. No LE credit-based channels (CoC), no LE advertising/peripheral role (we are
  central only), no extended advertising, no LE audio, no `HCI_CHANNEL_USER` yet.
* No `/dev/uinput`: AVRCP media keys from a headset (bluetoothd's uinput) are not delivered.
* No PBAP/IrMC server (sharing contacts with a car kit): obexd runs without them while
  evolution-data-server's registry is not installed (see 5b, RFCOMM and OBEX).
* Other Realtek chips: only `rtl::KNOWN` firmware files are sent (8821C); others need their
  chip table entry and SHA-256 added.
* bluedevil's "Add Bluetooth Device" wizard always calls `Device1.Connect` after pairing; in
  step 1 no profile could connect and it showed "The setup of ... has failed". Since step 2
  a phone's A2DP source / AVRCP target (every phone has them) or a headset connects and the
  wizard finishes; a device with only BNEP/PAN or HFP still ends that way (BNEP: "kernel
  lacks bnep-protocol support").
* `/proc/sys/kernel/hostname` does not exist (bluetoothd's hostname plugin logs it): the
  install script therefore writes `Name = <host name>` under `[General]` in
  `/etc/bluetooth/main.conf` (marker `# hydra-bluetooth: name`; an admin's own `Name` line is
  left alone; `--remove` and a re-run take the line after the marker only while it is still a
  `Name = ` line). Since wave 25 (25-S) the proc file exists (lx-proc `procfs/path.rs`,
  `sys/kernel/hostname`: the caller's UTS name); the script still writes the `Name` line.
* No advertising (`READ_ADV_FEATURES` and the advertisement monitor commands answer Unknown
  Command; bluetoothd carries on without them).
