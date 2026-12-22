# Bluetooth on Hydra (wave 24, group 24-T: step 1)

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

## 6. Packages and the install script

`tools/bluetooth/install-bluetooth.sh` (like `tools/network-applet/install-plasma-nm.sh`):
installs `bluez bluedevil` (`--no-install-recommends`) and `linux-firmware-realtek` when the
firmware is missing, checks the firmware's SHA-256 against the service's table, writes the
mark `/usr/lib/hydra-bluetooth/installed`, starts bluetoothd through
`hydra-session --start-bluetoothd` on a running Hydra with the bus up; `--remove` takes away
only what it installed (asking `apt-get -s` first). Last line `HYDRA-BLUETOOTH OK|FAILED`.

hydra-session starts bluetoothd at every desktop start (`start_bluetoothd`: root, the
binary exists; one supervisor under `/run/bluetooth/hydra-supervisor`; restart 1 s doubling to
60 s; log `/run/bluetooth/hydra-bluetoothd.log`).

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

## 8. Known limits / next steps

* Coexistence: the RTL8821CU shares its antenna. wifi-rtw88 sets up Wi-Fi-only coex; until
  it hands the antenna to Bluetooth part of the time, BT range/throughput may be poor while
  Wi-Fi is busy (watch on the NUC).
* No SCO/eSCO, no A2DP/HFP audio yet (needs the isochronous interface and PipeWire's BlueZ
  plugin), no LE pairing (SMP), no RFCOMM sockets (BTPROTO_RFCOMM: EPROTONOSUPPORT), no
  `HCI_CHANNEL_USER` (exclusive raw access) yet.
* Other Realtek chips: only `rtl::KNOWN` firmware files are sent (8821C); others need their
  chip table entry and SHA-256 added.
* bluedevil's "Add Bluetooth Device" wizard always calls `Device1.Connect` after pairing; with
  no profile Hydra can connect yet (no audio, no BNEP: "kernel lacks bnep-protocol support")
  it shows "The setup of ... has failed" although the pairing worked (the device is paired,
  bonded and trusted; the link key is stored). Seen with the fake phone in the VM; a real phone
  probably does the same until the audio step.
* `/proc/sys/kernel/hostname` does not exist (bluetoothd's hostname plugin logs it): the
  install script therefore writes `Name = <host name>` under `[General]` in
  `/etc/bluetooth/main.conf` (marker `# hydra-bluetooth: name`; an admin's own `Name` line is
  left alone; `--remove` and a re-run take the line after the marker only while it is still a
  `Name = ` line). The proc file (Linux layer) is still missing.
* No advertising (`READ_ADV_FEATURES` and the advertisement monitor commands answer Unknown
  Command; bluetoothd carries on without them).
