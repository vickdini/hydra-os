# Printing on Hydra

Wave 26, group 26-D. CUPS (Ubuntu 26.04's 2.4.16) runs in Hydra's Ubuntu root as a system
service; KDE's printer settings (print-manager 6.6, System Settings > Printers) and print
dialogs talk to it as on Ubuntu. What Hydra adds:

| Part | Where | What |
|------|-------|------|
| USB printer class driver | `userland/drivers/usb-printer` (ring 3, endpoint `ENDPOINT_USB_LP` 0x3C) | Claims every printer interface (class 7/1) usb-driver offers; IEEE 1284 device ID; bulk OUT queue (256 KiB per printer, 16 KiB transfers, 12 in flight), bulk IN back channel (2 × 8 KiB reads always queued, 64 KiB kept) |
| usbfs for printers | `src/compat/linux/usbfs.rs` (pure), `usblp.rs` (glue) | `/dev/bus/usb/BBB/DDD` of a printer takes the `USBDEVFS_*` ioctls libusb uses: claim/release, URBs (submit, reap, reap-ndelay, discard), `CONTROL`, `BULK`, `RESET`, `CLEAR_HALT`, `CONNECTINFO`, `GET_CAPABILITIES`, `DROP_PRIVILEGES`, `GET_SPEED`; `poll` gives `POLLOUT` when a URB can be reaped |
| usblp | `usblp.rs` | `/dev/usb/lpN` (major 180, `root:lp 0660`): write prints, read returns the back channel, `LPGETSTATUS`, `LPIOC_GET_DEVICE_ID` and the other `LPIOC_*` |
| sysfs | `usblp.rs`, `hwinfo.rs` | The printer's USB device and interface directories (`descriptors`, `uevent`, `ieee1284_id`, `usbmisc/lpN`), `/sys/class/usbmisc`, `/sys/dev/char/180:N`: libusb and libudev enumerate it; `lsusb` shows it |
| usb-driver | `main.rs`, `udesc.rs`, `usbdev.rs` | A device whose printer interface the printer driver will take (bulk OUT, protocol 1-3: `class::drivable`, the same rule usb-printer uses; not under `nousblp`) is no longer taken whole by usb-driver's storage or HID code (MFPs with a card reader): the printer driver gets it. Other devices with a class 7 interface (IPP over USB only, vendor protocols, no bulk OUT, or any under `nousblp`) keep their HID and storage functions. The printer class `GET_DEVICE_ID` (interface in wIndex' high byte) passes the control filter |
| net-server | `l2dst.rs`, `iface.rs` | Broadcast and multicast destinations need no ARP (no broadcast address on a /31 or /32); ARP never waits: a frame for an unresolved address is kept (3 per address, 8 addresses; with all 8 taken a wait older than 0.3 s makes room, never the gateway's, else the new frame is refused) while the request is out (sent again every 0.3 s) and goes with the answer; no answer in 1 s: its frames are dropped, connections still connecting through it fail with `EHOSTUNREACH`, and for 2 s sends to it fail at once (UDP: `EHOSTUNREACH`), unless it speaks first (any ARP from it clears that). Was: 15 s per send, the server restarted as hung |
| install script | `tools/printing/install-printing.sh` | Packages, services, lpadmin group, the PDF queue |
| fake printer | `tools/printing/fake_usb_printer.py` | A usbredir USB printer for QEMU: end-to-end tests without hardware |

## How CUPS reaches a USB printer

Ubuntu's `usb` backend (`/usr/lib/cups/backend/usb`, package `cups`) is built with libusb
(checked: it imports `libusb_bulk_transfer`, `libusb_claim_interface`, ...; it never opens
`/dev/usb/lp*`). libusb finds devices through sysfs and `/dev/bus/usb`, reads the
descriptors from the node, claims the printer interface (`USBDEVFS_CLAIMINTERFACE`; it may
first try `USBDEVFS_DISCONNECT_CLAIM`/`GETDRIVER`: answered as "no kernel driver"), sends
`GET_DEVICE_ID` (`0xA1 / 0`, wIndex = interface << 8 | alt) as a control URB, then the job as
bulk URBs of 16 KiB, reaped when `poll` says `POLLOUT`; a side thread keeps a bulk IN URB
pending for the back channel and discards it at the end.

```
CUPS usb backend -> libusb -> /dev/bus/usb/001/002 (usbfs.rs URB queue)
   -> MSG_USBLP_WRITE/STATE/READ/CONTROL (usblp.rs, kernel)
   -> usb-printer (ENDPOINT_USB_LP) -> MSG_USBDEV_BULK_OUT/IN_START/POLL/CONTROL
   -> usb-driver -> xHCI
```

A URB of bulk OUT data is "done" when the driver's `written` counter reaches the byte count
it had queued when the URB's last byte was taken (`Wait::Written`), so libusb sees
completions in order and only after the printer took the data. A discard (CUPS cancels,
libusb's timeout) ends the URB with `-ECONNRESET` and drops the driver's unsent queue when it
was the last OUT URB. An unplug ends every pending URB with `-ENODEV` and `poll` gives
`POLLERR | POLLHUP`; the node disappears with the next device tree rewrite (the driver rings
`USBLP_SIGNAL_LIST`, the kernel rereads the list in the task `usb-printers`).

Since wave 28 (28-S, `docs/usbfs.md`) every other USB device that no native driver drives
has a usbfs node of its own (`usbgen.rs`, `usbdevfs.rs`, device numbers 16-63); a printer
usb-printer drives keeps this one (`usbdevfs.rs` leaves it out by `usblp::printer_places`).
A printer usb-printer leaves alone (IPP over USB only, no bulk OUT, `nousblp`) is then a
device like any other for that usbfs.

**One holder at a time** (review 1): a printer is held by one open file: the usbfs file that
claimed its interface (explicitly or by its first bulk URB), or an open `/dev/usb/lpN` (the
open is exclusive, as Linux's usblp). Another claim gets `EBUSY` (as Linux's usbfs for an
interface claimed elsewhere), another `lpN` open too; so two programs' bytes never interleave.
`RELEASEINTERFACE` or the last close gives the printer back.

**Close of a killed program** (review 1): the last close of a usbfs file (also when the CUPS
backend was killed or crashed) drops the driver's unsent queue if the file still had OUT URBs
pending or was inside a synchronous `USBDEVFS_BULK` that handed data over (review 2), before the printer is given back (after the closing call's locks are released, as a
driver call): the rest of a cancelled job never prints into the next one. What is already out
at usb-driver (at most 12 × 16 KiB) still goes. An `lpN` close does not cancel its queued
data (as usblp).

**Who may send what**: the nodes are `root:lp` (`/dev/bus/usb/BBB/DDD` 0664, `/dev/usb/lpN`
0660), so members of group `lp` (CUPS' backends run as `lp`) may print, read the back channel
and send the control requests the driver's filter lets through, which include **vendor
requests** to the printer device or its interface (vendor tools and CUPS quirks use them).
Those can do whatever the printer's firmware does with them (on some printers: settings, or
firmware updates); the filter never lets through requests that change the device's USB
state (`SET_CONFIGURATION`, `SET_ADDRESS`, `SET_INTERFACE`) and nothing reaches other devices.
Treat `lp` membership as "may operate the printers".

**Device numbers**: a printer's `/dev/bus/usb/BBB/DDD` number is given once, from 64 up (none
left: no device files, never a shared number), and kept while it is plugged in (a USB stick coming or going does not renumber it; the disks
count from 2). `lpN` is the printer's place in the driver's list.

The usbfs state's lock is a `YieldLock` (its holder may wait for the driver up to 3 s: other
threads of the program waiting for it give up the kernel lock; `poll` does not wait for it).

### Protocol (`src/ipc/protocol.rs`, "w26-d")

| Message | Args | Reply |
|---------|------|-------|
| `MSG_USBLP_LIST` 0xB401 | | `a[0]` printers, `a[1]` generation; records of `USBLP_RECORD` (64) bytes: id, vid, pid, bcd, interface, alt, protocol, ep out/in, config, speed, root port, tier, route, mps out/in, handle |
| `MSG_USBLP_DESC` 0xB402 | id | device + configuration descriptors |
| `MSG_USBLP_DEVID` 0xB403 | id, fresh | raw `GET_DEVICE_ID` answer |
| `MSG_USBLP_WRITE` 0xB404 | id; data | taken, written, queued, flags |
| `MSG_USBLP_STATE` 0xB405 | id | written, queued, bytes to read, flags |
| `MSG_USBLP_READ` 0xB406 | id, max | data |
| `MSG_USBLP_CONTROL` 0xB407 | id, setup, timeout ms; OUT data | IN data (the driver's filter: standard GET requests, the printer class requests of its interface, vendor requests to the device or its interface, halt/status of its endpoints; never SET_CONFIGURATION/SET_ADDRESS/SET_INTERFACE) |
| `MSG_USBLP_FLUSH` 0xB408 | id | bytes dropped |
| `MSG_USBLP_STRINGS` 0xB409 | id | manufacturer, product, serial (NUL-separated) |

Boot word `nousblp`: the driver is not started, and usb-driver (which gets the word too)
drives a printer's HID and storage interfaces as any device's.

For a printer usb-driver still drives a device whole or not at all: an MFP whose printer
interface usb-printer takes loses its card reader and HID buttons (usb-driver `main.rs`, "a
printer: its HID and storage interfaces are left to the printer driver"). One usb-printer
leaves alone keeps them; with storage it is usb-driver's whole and its printer interface is
unused, with HID only its other interfaces are offered to other drivers and usbfs (wave 28,
`isoch::native_ifaces`) (usb-driver logs
"has printer interface(s) ... driven here as HID/storage" with the reason, usb-printer "has a
printer interface, but usb-driver drives the device itself"). Both judge the first
configuration only (the one usb-driver sets up). A device another driver holds is looked at
again every second for 3 looks, then every 5 s.

### Not done

- **IPP over USB** (protocol 4 interfaces, "driverless" USB printers): a device whose
  printer interfaces are all IPP-over-USB is noted in the log and left alone by usb-printer
  (`lp.rs`: "IPP over USB only (not driven yet)"). It needs `ipp-usb` (a daemon that also
  uses libusb, several interfaces at once), which `install-printing.sh` does not install.
  Such a device now has the generic usbfs node of wave 28 (several interfaces, interrupt and
  isochronous URBs: `docs/usbfs.md`); ipp-usb on it has not been tried.
- Interrupt and isochronous URBs on a printer's own usbfs file (`usbfs.rs`: `EINVAL`,
  printers have none); the generic usbfs (`usbgen.rs`) has them.
- The fake printer covers one bidirectional (or `--unidir`) printer; real-printer quirks
  (CUPS' `/usr/share/cups/usb` list: soft reset, no reattach, delay close) are libusb-side
  and untested on hardware.

## Network printers

With mDNS (wave 27, see below), `cups-browsed` and avahi make a queue by themselves for each IPP Everywhere / AirPrint
printer announced by mDNS (`_ipp._tcp`, `_ipps._tcp`); KDE's "Add Printer" lists them too
(`lpinfo -v` runs the `dnssd`, `snmp`, `ipp` backends). The `snmp` backend broadcasts to the
subnet (10.0.2.255 in QEMU): that send hung net-server for 15 s (it ARPed for the broadcast
address) and the supervisor restarted it; after a restart, cupsd's listening sockets returned
`ENETDOWN` forever and cupsd logged "Unable to accept client connection - Bad file
descriptor" ~130 times a second. The broadcast is fixed (`l2dst.rs`). Since wave 27 (27-M,
`docs/net-discovery.md`) lx-net makes listening, bound and UDP sockets again after a
net-server restart (`inet::revive_due`); TCP connections fail with `ECONNRESET`.

**mDNS (done in wave 27):** avahi ignored every netlink answer ("No sender credentials received"): lx-net
did not attach `SCM_CREDENTIALS` to routing sockets. Fixed (lx-net `netlink.rs`): avahi now
lists eth0 and lo. But mDNS itself still does not work in the VM: `avahi-resolve -n linux.local`
times out, and avahi does not list its own published `_ipp._tcp` service. Avahi needs
multicast receive (`IP_ADD_MEMBERSHIP` on 224.0.0.251:5353) and multicast loopback; its IPv6
socket also fails ("bind(): Address already in use": the IPv4 and IPv6 binds on 5353 collide).
That was the state after wave 26. Wave 27 (27-M) added multicast and broadcast receive,
IPv6 link-local UDP and Linux's bind sharing rules to net-server (`mcast.rs`, `mcnet.rs`,
`ip6.rs`) and the membership options to lx-net: in the VM test (`docs/net-discovery.md`,
"Results") avahi sees a peer's IPP printer, `lpinfo` lists it as `dnssd://...`, and
cups-browsed makes its queue. A NUC test with a real network printer is still open.

## Install

```
sudo bash tools/printing/install-printing.sh            # on Hydra (needs the network)
ssh USER@HOST sudo bash -s -- < tools/printing/install-printing.sh
sudo bash tools/printing/install-printing.sh --check    # what is there
```

Packages (`--no-install-recommends`): cups, cups-browsed, printer-driver-cups-pdf,
avahi-daemon, avahi-utils, libnss-mdns, print-manager, system-config-printer-common (the
D-Bus helper print-manager asks for: without it the settings page shows a banner offering
to install a printer support package). Members of `sudo` join `lpadmin` (CUPS lets them add
and remove printers without a password, as on Ubuntu). The services are started through
Hydra's system manager (`tools/services/install-services.sh` baseline). The queue `PDF`
(cups-pdf, files in `~/PDF`) is added unless `--no-pdf`. Last line `HYDRA-PRINTING OK`.

Other options: `--no-browsed` (no cups-browsed), `--remove` (removes what the script
installed, as `/var/lib/hydra-printing/installed` says, if apt removes nothing else with it).

Known log noise: `CreateProfile failed: ... org.freedesktop.ColorManager` (no colord; harmless),
`cups-brf must be called as root` (the braille backend, harmless).

## Tests

- Host: `tests/host-w26-d` (36 tests; review 2 added: a killed sync bulk flushed, a bad
  endpoint claims nothing, the held-device back-off, a usb-driver-driven printer noted once,
  the first configuration only, the ARP queue refusing rather than evicting young waits; review 1 added: one holder per printer (usbfs and lp,
  `EBUSY`), a killed program's close dropping its unsent data, a reap that faults keeps the
  URB, `drivable`, /31 and /32, the non-blocking ARP queue, and the driver looking again
  after a short configuration answer, a device another driver held, or a list call
  usb-driver did not answer): descriptor parsing and interface choice (MFP with
  scanner, storage, 1284.4 and IPP-over-USB interfaces), device ID lengths (big/little
  endian, NUL), the driver against a fake usb-driver (chunking, order, bounded queues, failed
  transfers, IN data, unplug, usb-driver restart, control filter), usb-driver's
  `printer_request`, the URB machine driven like libusb (control URB GET_DEVICE_ID, a 70 KB
  job in 16 KiB URBs reaped in order, bulk IN held until data, discard on timeout, unplug,
  submit checks, zero-length packets, DROP_PRIVILEGES, synchronous `USBDEVFS_BULK`), the
  ioctl numbers, net-server's `fixed_mac` and ARP miss cache.
- VM (`fake_usb_printer.py` on QEMU's xHCI through usb-redir):
  `-chardev socket,id=lp0,host=127.0.0.1,port=P,reconnect-ms=1000 -device usb-redir,chardev=lp0,bus=xhci.0`.
  Results (2026-12-23): `lsusb` shows `1209:7701`; `/usr/lib/cups/backend/usb` lists
  `usb://Hydra/Fake%20USB%20Printer?serial=HY0001` with the device ID; a raw queue on it
  printed a 300 000-byte random job, the file the fake received has the same md5; `/dev/usb/lp0`
  wrote a PJL request and read the fake's 61-byte answer; pulling the printer during a 3 MB
  job: the backend reports "Unable to send data to printer", the job is held, the nodes go;
  the held job was retried by CUPS later and the fake received all 3 000 000 bytes; plugging
  the printer back while idle: found again as printer 2 (`/dev/usb/lp0`, `lsusb`, the backend
  lists it) and a job printed. `sendto` to 10.0.2.255, 255.255.255.255 and 224.0.0.251 returns
  at once (was: 5 s and a net-server restart); to an absent host 1 s, then at once for 2 s.
  No net-server restart in any run.
  KDE (2026-12-23, as the desktop user, no password): System Settings > Printers > Add listed
  "Hydra Fake USB Printer" (USB) and recommended a driver (generic PostScript, through
  system-config-printer's D-Bus helper); Add made the queue; "Print Test Page" sent a
  745 KB one-page PostScript job through ghostscript to the fake printer; Remove removed the
  raw queue; Kate's print dialog printed to "PDF" (~/PDF/katetest.pdf). Screenshots:
  `scratch/w26d/shots/pr-*.png` in the 26-D worktree.
- VM after review 1 (2026-12-23, fake printer with `--rate 256`, a slow printer): the
  printer's node is `/dev/bus/usb/001/064` and stays 064 after a replug; two usbfs claims:
  the second `EBUSY`; `/dev/usb/lp0` while usbfs holds it: `EBUSY`; a second `lp0` open:
  `EBUSY`; usbfs claim while `lp0` is open: `EBUSY`; `install-printing.sh` (now one `main`)
  OK; a 300 000-byte job via CUPS: same md5. A program that submitted 8 × 128 KiB OUT URBs
  and was SIGKILLed: the fake received exactly 196 608 bytes more (the 12 transfers already
  out at usb-driver), the log says `closed with data queued: dropped`, and the next
  `/dev/usb/lp0` write followed directly. Pull during a 3 MB job: held ("Unable to send data
  to printer"), the printer back as printer 2 at the replug, the job resumed and the last
  3 000 000 bytes the fake received have the job's md5. `sendto` to broadcast, multicast and
  absent hosts returns at once (also the second time); a TCP connect to an absent host now
  runs into its own timeout (Linux says `EHOSTUNREACH` after about 3 s: not done here).
- Seen twice in VM runs before the last fix (cause not proven): a printer not taken by
  usb-printer (once at a replug, once at boot; plugging it again worked). usb-printer
  had silent paths that never looked again: a failed `MSG_USBDEV_LIST`/`EVENTS` call, a
  short configuration answer, a device held by another driver at the look. Each now logs
  (`asked again`, `set-up failed`, `held by another driver`) and is looked at again at the
  next scan (once a second); the next occurrence shows which it was. Not seen in the runs
  after that fix (one boot, one replug). Review 2 also logs a printer that usb-driver drives
  itself (the most plausible remaining cause) and makes both drivers judge the same
  configuration; not seen in the review 2 run (one boot).
- VM after review 2 (2026-12-23): TCP connect to two absent 10.0.2.x hosts: `EHOSTUNREACH`
  after 1.0 s each; UDP to an absent host: the first send ok, the next ones (1.3 s and 2.6 s
  later) `EHOSTUNREACH`. The CUPS backend SIGKILLed (`kill -KILL`) 4 s into a 3 MB job: the log
  says `closed with data queued: dropped`, a usbfs claim right after works (not `EBUSY`),
  and the next job printed (`SECOND-JOB-AFTER-BACKEND-KILL` the last bytes the fake got).

## NUC (real hardware) plan, over SSH

Needs: a USB printer plugged in by a person; the user's own network printer if any.

1. `ssh hydra-lab@NUC sudo bash -s -- < tools/printing/install-printing.sh` → `HYDRA-PRINTING OK`.
2. `lsusb`; `ls -l /dev/usb/ /dev/bus/usb/*/`; `cat /sys/class/usbmisc/lp0/device/ieee1284_id`;
   serial log lines `[usb-printer] printer 1: VVVV:PPPP ...` and `[usblp] printer 1`.
3. `sudo /usr/lib/cups/backend/usb` → a `direct usb://MAKE/MODEL?serial=...` line.
4. `lpinfo -v` returns within seconds (the snmp broadcast no longer stalls); `avahi-browse -art`
   lists network printers (record what it shows); `lpstat -v` shows the queues cups-browsed made.
5. Add the USB printer: `lpadmin -p USB -E -v 'usb://...' -m everywhere` (driverless
   printers) or the model's driver (`lpinfo -m | grep -i MODEL`; HP: `hplip` is an extra
   package), or from KDE's settings (screenshot over SSH: `spectacle -b -n -o /tmp/s.png`).
6. `lp -d USB /usr/share/cups/data/testprint` — a person checks the page.
7. Pull the printer during a job, plug it back: the job is held, then resumes (a person).
8. MFPs with a card reader: the card reader is not offered while the printer is driven
   (expected, see above; with `nousblp` it is).
