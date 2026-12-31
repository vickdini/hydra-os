# usbfs, isochronous transfers and USB audio (wave 28, group 28-S)

Linux programs that drive a USB device from user space (adb, libmtp/kio-mtp, gphoto2,
SANE, fwupd, flashers, anything on libusb) open `/dev/bus/usb/BBB/DDD` and talk the usbfs
ioctls. Before wave 28 only printers had that (`usbfs.rs`, w26-d). Now every device that no
native Hydra driver drives has it, with isochronous transfers, and a USB audio device is
ALSA card 1 through the native sound service. USB disks and printers usb-driver drives
keep their own nodes (`hwinfo.rs`, `usblp.rs`): usbfs leaves them out by their places and,
since those lists may not be read yet at boot, by their interface class (8, 7:
`usbgen::other_face`; the first version listed a stick twice, as 001/002 and 001/017).

## 1. The pieces

```
 program (libusb)          kernel                         usb-driver (ring 3)
 /dev/bus/usb/001/016 --> usbdevfs.rs (glue) ----------> MSG_USBDEV_XFER / REAP / CANCEL
                          usbgen.rs (URB machine)         xfer.rs: transfer slots, TDs
                          poll/epoll: WQ                  isoch.rs: endpoint contexts,
                          <-- doorbell USBDEV_SIGNAL_URB   Isoch TRBs, completion codes
 sound-server card 1 ---------------------------------> MSG_USBDEV_XFER (iso OUT)
   (usbaudio.rs, uac.rs)  <-- NOTIFY_USB_XFER (forwarded by the kernel on the doorbell)
```

- **usb-driver** (`userland/drivers/usb-driver/src/xfer.rs`, `isoch.rs`): transfers one at a
  time. Each endpoint of a claim gets up to `USBDEV_XFER_SLOTS` (8) slots of
  `USBDEV_XFER_MAX` (32 KiB) DMA buffers, allocated on first use from the device pool and
  aligned to 32 KiB (one TRB never crosses a 64 KiB boundary). A bulk or interrupt transfer
  is one TD (plus a zero-length TD with `USBDEV_XF_ZERO`); an isochronous transfer is one
  Isoch TRB per packet (Start Isoch ASAP, IOC on every TD, BEI on all but the last, so one
  interrupt per transfer). Completion codes become Linux URB statuses (`isoch::errno_of`:
  stall `-EPIPE`, babble `-EOVERFLOW`, transaction error `-EPROTO`, missed service
  `-EXDEV`, stopped `-ECONNRESET`). A missed-service event names no TD: the TDs queued
  before the next TD that gets an event and have none are done with `-EXDEV`. Cancel =
  Stop Endpoint, the transfer's TRBs become No-Ops (cycle bit kept), Set TR Dequeue past
  them if the controller stopped on one. A halted bulk/interrupt endpoint is recovered at
  the next reap (Reset Endpoint, `CLEAR_FEATURE(ENDPOINT_HALT)` after a stall); its
  transfers end with the error. Finished transfers ring the kernel's doorbell
  (`USBDEV_SIGNAL_URB`); a device that came or went rings `USBDEV_SIGNAL_PLUG`.
- **Isochronous endpoint contexts** (`isoch::ep_context`): Interval from `bInterval`
  (full-speed isochronous and high/super-speed endpoints: 2^(bInterval-1) (micro)frames;
  full/low-speed interrupt: frames rounded down to a power of two, as before), Max Burst
  from the high-bandwidth bits of `wMaxPacketSize` (high speed) or the SuperSpeed
  companion's `bMaxBurst`, Mult from the companion's `bmAttributes`, Max ESIT Payload
  (`wBytesPerInterval`, or mps x bursts x mult), error count 0. Endpoints of an alternate
  setting with isochronous endpoints are now claimable (they were refused before).
- **The kernel's usbfs** (`src/compat/linux/usbgen.rs`, pure; `usbdevfs.rs`, glue): the
  kernel is a usb-driver client of its own (pseudo endpoint `ENDPOINT_USBFS` 0x7E, window
  part 4; the USB_DEV window grew to 128 pages = eight 64 KiB parts). A URB becomes
  "pieces" (driver transfers of at most 32 KiB or 32 iso packets), sent in order per
  endpoint (`EAGAIN` from the driver holds the endpoint's later URBs back). A short bulk IN
  piece ends the URB and cancels the later ones; `USBDEVFS_URB_SHORT_NOT_OK` makes it
  `-EREMOTEIO`. Isochronous URBs keep each packet's actual length and status; the URB's
  status is 0 and `error_count` counts failed packets (as Linux). An isochronous packet
  longer than the endpoint's Max ESIT Payload is refused at submit with `-EMSGSIZE` (as
  Linux; usb-driver refuses it too, `isoch::iso_packet_fits`, and masks TBC/TLBPC to their
  2 and 4 bits). URB memory has a budget for all usbfs files together
  (`usbgen::MEM_BUDGET`, 16 MiB, as Linux's `usbfs_memory_mb`): a URB past it is
  `-ENOMEM`, and the copy of a program's data is a fallible allocation (`-ENOMEM`, not a
  kernel panic). Synchronous `BULK` transfers are per thread (two threads of one program
  may each have one).
- **How the kernel calls usb-driver** (review round 1, the KDE freeze lead): usbfs's
  requests are *queued* calls (`hold_window_queued` + `call_queued_uninterruptible`, 4 s
  deadline): only the calling thread waits. They were hand-off calls, during which no other
  task runs until usb-driver answers; a program's control transfer may take up to 2 s (a
  device that NAKs) and the device list's refresh makes several calls, so a slow device
  could stop the whole system (desktop included) for seconds. Only the calls made inside
  `poll`/`epoll` (`poll_events`, which may run under the poller's locks) stay hand-offs.
  Whether this was the freeze seen once in the first KDE run is not proven (it did not
  come back in later runs either way).
- **Blocking calls** (review round 2, N1): a blocking `REAPURB` or a synchronous `BULK`
  sleeps (2 ticks at most, the doorbell wakes it) or reaps a doorbell nobody reaped; before,
  it looped without sleeping whenever a doorbell had rung since the last reap (always at
  boot, and after any of the sound service's transfers), in the kernel, holding the
  kernel lock: the VM hung ("kernel busy for 505 s" in `usbfs_test reapblock`). Only
  usb-driver's absence makes a call `ENODEV` (a file's device then ends for good); other
  call failures are `EIO`, and a failed list call keeps the list and is retried (it
  announced every device removed). A file's claims are given back at its last close in
  every case. usb-driver recovers every halted endpoint at a reap (it was one per reap: a
  stalled bulk IN and OUT pair left one halted). `DROP_PRIVILEGES` with any mask, all ones
  too, refuses `SETCONFIGURATION`/`RESET`; the URB budget is reserved atomically.
- **Plug and unplug**: usb-driver rings the kernel's doorbell (`USBDEV_SIGNAL_PLUG`) at
  the end of the controller's events and now also after each pass of its port checks
  (`background`, whose port changes come after the events). The kernel tells the sound
  service at once (`NOTIFY_USB_PLUG`) and rereads the list 100 ms later in its
  `usb-devices` task. VM (`device_del` during `aplay -D hw:1,0`): doorbell, sound service
  and the task's "gone" all within about 100 ms.

### ioctls

`CONTROL`, `BULK` (synchronous, `ETIMEDOUT` after the timeout), `SUBMITURB`, `REAPURB`,
`REAPURBNDELAY`, `DISCARDURB`, `CLAIMINTERFACE`, `RELEASEINTERFACE`, `SETINTERFACE`,
`SETCONFIGURATION`, `CLEAR_HALT`, `RESETEP`, `RESET` (re-selects the claimed interfaces),
`GETDRIVER` (`usbfs`, `usbhid`, `usb-storage`, `hub`, `btusb`, `cdc_ether`,
`rtw88_8821cu`, `usblp`, `snd-usb-audio`; `ENODATA` when free), `IOCTL`
(`DISCONNECT`: `ENODATA` when free or ours, else `EBUSY`; `CONNECT`), `DISCONNECT_CLAIM`,
`CONNECTINFO`, `GET_SPEED`, `GET_CAPABILITIES` (`0x51`: zero packet, reap after disconnect,
drop privileges; no `NO_PACKET_SIZE_LIM`/`BULK_CONTINUATION`, so libusb submits 16 KiB bulk
URBs), `DROP_PRIVILEGES`, `read` of the descriptors. `poll`: `POLLOUT|POLLWRNORM` while a
URB can be reaped, `POLLERR|POLLHUP` once the device went (pending URBs end `-ENODEV`).

An endpoint used without a claim claims its interface (as Linux). A device usb-driver
drives itself (hub, keyboard, mouse, disk) is read-only: descriptors and `GET_DESCRIPTOR`,
every claim `EBUSY`. A composite device whose HID interfaces usb-driver drives (a headset
with volume buttons, a keyboard with a media part) is no longer all usb-driver's
(`isoch::native_ifaces`): its HID interfaces are (`EBUSY` for others, `GETDRIVER` says
`usbhid`), the others (the headset's audio interfaces) can be claimed by the sound service
or usbfs. An interface a native client has (Bluetooth, Wi-Fi, the USB network driver, the
printer driver, the sound service) is `EBUSY` until that client releases it. Device
requests without a claim (`isoch::usbfs_device_request`): the standard reads always,
class/vendor requests to the device only while no other client has an interface of it;
and from usbfs, a class or vendor request to the *device* is refused (`EPERM`) whenever
another driver holds any interface of it, claim or not (`isoch::usbfs_shared_refused`:
Bluetooth's HCI commands are class requests to the device, so a usbfs program could
otherwise inject them under btusb's feet). A file after `DROP_PRIVILEGES` with a mask gets
`EACCES` for `SETCONFIGURATION` and `RESET` (as Linux). Releasing an interface in an
alternate setting other than 0 selects alternate 0 again.

### Permissions and udev

As Ubuntu's rules (review round 1: no blanket write access): `/dev/bus/usb/BBB/DDD` is
`crw-rw-r-- root root` (everyone reads the descriptors; only root writes, so `lsusb -v`
works and libusb programs need root). Devices Ubuntu's udev rules give the desktop user
(`69-libmtp.rules`, `libgphoto2`'s, `android-udev-rules`, `70-uaccess.rules`) are
`root plugdev` and their udev record `/run/udev/data/c189:N` carries the `uaccess` tag, so
hydra-logind gives the node to the active session's user on the "add" uevent (as
systemd-logind): MTP and PTP devices, ADB interfaces, and smart-card readers (class 0x0B).
Not Bluetooth adapters, Wi-Fi sticks, disks or HID devices. ABAC rules on the path apply
as on any node. Records: `DEVTYPE`, `DRIVER=usb`, `PRODUCT`, `TYPE`, `BUSNUM`, `DEVNUM`,
`ID_VENDOR_ID`, `ID_MODEL_ID`, `ID_REVISION`, `ID_VENDOR`, `ID_MODEL`, `ID_SERIAL`,
`ID_SERIAL_SHORT`, and the hints programs look for: `ID_MTP_DEVICE=1`/`ID_MEDIA_PLAYER=1`
(a still-image interface 6/1/1 on a device whose product string says "MTP" or "Android", or
Google's vendor id, or any device whose product string says "MTP"), `ID_GPHOTO2=1` (other
PTP devices), `ID_ADB=1` (interface ff/42/01 or ff/42/03). (A phone whose MTP interface is
vendor class ff/ff/00 named only by its interface string gets no `ID_MTP_DEVICE`; libmtp
still finds it by probing, KDE's Solid may not: the NUC test with the user's phone tells.) sysfs:
`/sys/bus/usb/devices/1-N` (idVendor, idProduct, bcdDevice, bDevice*, bConfigurationValue,
bNumInterfaces, bMaxPacketSize0, bmAttributes, bMaxPower, busnum, devnum, devpath, speed,
version, manufacturer, product, serial, descriptors, uevent, dev, subsystem, driver) and
`1-N:C.I` per interface (bInterface*, bNumEndpoints, modalias, uevent), `/sys/dev/char/189:N`.
Plug and unplug: "add"/"remove" uevents (`lx::hotplug::announce_now`) after the tree is
rewritten.

## 2. USB audio (card 1)

The sound service (`userland/drivers/sound-server`) has a second card: the first USB audio
device with a 16-bit stereo playback stream (`uac::find_playback`: UAC1 or UAC2, an
AudioStreaming alternate setting with PCM, 2 channels, 2-byte subframes, 16 bits, an
isochronous OUT data endpoint). Rates: UAC1 from the format descriptor, UAC2 from the clock
source's `RANGE` answer; only 44.1 and 48 kHz are offered (the engine's rates), and only the
ones the device lists (`Engine::rates`, `Params::rates`).

- `/dev/snd/controlC1` (116:32), `/dev/snd/pcmC1D0p` (116:48), `0666 audio`; sysfs
  `.../1-N/1-N:C.0/sound/card1` with `controlC1`, `pcmC1D0p`, `/sys/class/sound/*`,
  `/sys/dev/char/116:*`; udev records `+sound:card1` (`ID_BUS=usb`, `ID_VENDOR_ID`,
  `ID_MODEL_ID`, `ID_PATH`, `SOUND_INITIALIZED=1`, `SOUND_FORM_FACTOR` for headsets and
  speakers) and `c116:32`/`c116:48` (`seat`, `uaccess`); `/proc/asound/cards` lists card 1,
  `/proc/asound/card1/{id,usbid,stream0,pcm0p/...}`. PipeWire finds it through libudev as
  any card.
- The engine is the same as card 0's (`pcm::Engine`; its hardware is `usbaudio::UsbHw`).
  The ring is the service's own memory (mmap works as for card 0). `PREPARE` claims the
  interfaces (UAC2: the AudioControl one too, for the clock's requests), sets the rate
  (UAC1: `SET_CUR` to the endpoint when it has the control or several rates; UAC2:
  `SET_CUR` to the clock), after every claim and whenever the rate changes (the device may
  have been reset or used by libusb at another rate meanwhile). A refused rate request
  fails `PREPARE` with `EIO`, except on a device with that one rate. UAC2 rates are read
  with the AudioControl interface claimed (usb-driver refuses requests to interfaces not
  claimed); a device whose rates cannot be read is not card 1 (no rate is guessed). The
  engine offers the device's rates only (`usbaudio::rates_of` into `Engine::rates` at
  open: `aplay -D hw:1,0` of a 44.1 kHz file on a 48 kHz-only device gets 48 kHz with
  aplay's "rate is not accurate" warning, `plughw:1,0` resamples). Card 1 is the
  lowest-handle device that has such a stream with a usable rate (`uac::pick`, shared
  with the kernel's `audio_card`, which announces it). The kernel does not ask a UAC2
  device its rates; (w30-n) the service tells it what it read instead
  (`LX_OBJ_SND`/`LX_SND_USB_RATES`: the device's handle and its rate mask, `uac::rate_mask`,
  sent by `usbaudio::find` for every UAC2 device it looked at, also when the rates could
  not be read), and the kernel's `audio_card` applies those readings before `uac::pick`
  (`uac::apply_reports`: the read rates, or the device dropped). So a UAC2 device whose
  rates cannot be read (its AudioControl interface held by libusb, or no 44.1/48 kHz) is no
  longer announced as card 1 while the service skips it: when a reading changes the card,
  the kernel logs `[usbfs] card 1: the sound service's reading of device N changes it (..)`
  and announces the card again (udev remove/add of `controlC1`/`pcmC1D0p`). The service
  probes at its start (card 1's plug flag starts set) and on every plug change. Readings of
  devices that are gone are dropped; a new usb-driver drops all. `START` queues up to `DEPTH` (6) transfers of
  `XFER_MS` (4) ms each (4 packets at full speed, 32 at high speed);
  `usbaudio::pump` (on the kernel's `NOTIFY_USB_XFER` and every tick) reaps and refills,
  copying the frames from the ring when a transfer is queued, but never past what the
  program wrote: the engine tells the hardware how far that is (`Hw::filled`, from
  `SYNC_PTR`, transfers, rewinds, `START` and every update). Less than a packet is sent
  only when nothing is in flight (the end of a drain). The position is the ring's bytes
  *played* (the transfers finished), so the frames in flight count in the delay.
  (The first version moved the position when a transfer was queued, as Linux's
  snd-usb-audio does with its short queue: PipeWire keeps about one quantum, 21 ms,
  queued, less than the 48 ms then in flight, and its stream ran dry ~2 times a second,
  58 xruns in 24 s, the tone in pieces; the VM run with the fix is in section 3.) 44.1 kHz
  in 1 ms packets: `uac::Pacer` (44 frames nine times, 45 the tenth).
- The interfaces go back when the last PCM file closes: usbfs (libusb) can have the device
  when nothing plays (and `usbfs_test audio` needs that).
- Unplug (review round 1): the kernel's `NOTIFY_USB_PLUG`, a submit's `ENODEV`, a reaped
  `ENODEV`, or no transfer finishing for 100 ms while some are queued (the device is then
  asked for its descriptor: `ENODEV` = gone) end the stream: its state becomes
  `DISCONNECTED`, writes return `ENODEV` (`aplay: write error: No such device`), poll says
  `POLLERR`, `PREPARE` is `ENODEV`; the kernel's "remove" uevent for card 1 follows.
- The service's threads and locks (review rounds 1-2): card 1 has its own thread
  (`card1_thread`): it reaps and refills the device's queue, looks at plug events, ticks
  card 1's engine and steps card 1's waiting calls (`WAITERS1`). The main thread and card 0's
  waiters never take card 1's engine lock nor make a usb-driver call, so a slow USB device
  (a 2 s control transfer during card 1's `PREPARE`) does not hold card 0 up. Card 1's own
  calls may wait for usb-driver under card 1's engine lock (`PREPARE` claims and sets the
  rate); its position, fill level and ring pointer are atomics, read without the state
  lock. After the device goes, the stream stays `DISCONNECTED` until the file closes
  (`DROP`, `DRAIN`, `HW_FREE` and `PREPARE` say `ENODEV`; a drain under way ends with
  `ENODEV`); a usb-driver restart is seen too (the device's vendor/product and this
  service's claim are checked, not only the handle).
- No mixer controls on card 1 (PipeWire uses its software volume); no capture yet. An
  asynchronous endpoint's feedback endpoint is **not read**: the stream is sent at the
  nominal rate. The device's clock and the host's differ by 50-500 ppm, so its buffer
  slowly over- or underflows: expect a click every few seconds to every few minutes on
  long plays with such a device (adaptive and synchronous devices are not affected). A
  feedback reader (an iso IN transfer on the feedback endpoint, 10.14 or 16.16 fixed
  point, steering `uac::Pacer`) is the next step.

Without an HDA controller the sound service now stays up for card 1 (it exited before).

### UVC webcams (done in wave 30: `docs/uvc.md`; the plan as it was)

A V4L2 `/dev/videoN` for UVC cameras follows the audio pattern with isochronous IN:
1. a `uvc` module (pure, host-tested): VideoControl/VideoStreaming descriptors, formats
   (MJPEG, YUY2) and frame sizes/intervals, the probe/commit control (`VS_PROBE_CONTROL`,
   26 or 34 bytes), the payload header (bFrameID toggle, EOF, error bit);
2. a ring-3 service (or a part of the sound service's model in a new `video-server`)
   claiming the streaming interface in the alternate setting whose `wMaxPacketSize` fits
   the committed `dwMaxPayloadTransferSize`, keeping isochronous IN transfers queued (high
   speed: 3 x 1024 bytes per microframe, Max Burst 2: `isoch::ep_context` already does it),
   assembling frames into V4L2 buffers;
3. V4L2 ioctls `QUERYCAP`, `ENUM_FMT`, `G/S/TRY_FMT`, `ENUM_FRAMESIZES`,
   `ENUM_FRAMEINTERVALS`, `REQBUFS` (MMAP), `QUERYBUF`, `QBUF`, `DQBUF`, `STREAMON/OFF`,
   `G/S_PARM`, a few `G/S_CTRL`, with poll readiness; udev `video4linux` records with
   `ID_V4L_CAPABILITIES=:capture:` so KDE/PipeWire's camera portal sees it.
Until then a UVC camera is a plain usbfs device (libusb programs, e.g. `libuvc`, work).
Since wave 30 (30-U) the camera has its own service, `video-server` (not a part of the
sound service), and is `/dev/video0` (`docs/uvc.md`).

## 3. Tests

- Host: `tests/host-w28-s` (36 tests; review round 1 added: a headset with a HID
  interface keeps HID native and its audio claimable, a keyboard stays usb-driver's;
  packets longer than the ESIT refused (`EMSGSIZE` at usbfs submit, TRB fields masked);
  class/vendor device requests from usbfs refused while another driver shares the device
  (the Bluetooth case); the 16 MiB URB budget (`ENOMEM`, given back at close); per-thread
  synchronous bulk), and `tests/host-w8-s` (a disconnected stream ends with `ENODEV` and
  `POLLERR`; a card offers its own rates only). Before: endpoint contexts (full-speed audio, high-bandwidth,
  SuperSpeed companion), interrupt intervals, TD burst counts, Isoch TRB control words,
  completion codes, request/reap record layouts (an iso OUT record carries no data: the
  first VM run found the kernel waiting for it), ring positions, the device-request rule,
  the URB machine against a fake driver (bulk split + zero packet, short IN cancels the
  rest, `SHORT_NOT_OK`, iso split 32+8 with error count, ordering when the driver is full,
  discard and disconnect, claims and `DROP_PRIVILEGES`, release/alternates end URBs,
  control URBs with `SET_INTERFACE`/`SET_CONFIGURATION`, synchronous bulk timeout, bad
  URBs), window parts, UAC1/UAC2 parsing, rate requests, `Pacer`.
- VM (`scratch/w28s_vm.sh`, QEMU qemu-xhci + usb-kbd/tablet + `usb-mtp` + `usb-audio`):
  `usbfs_test list|busy|mtp|audio N|unplug WAV|wav FILE SECS RATE`
  (`tests/linux/usbfs_test.c`, `esp/bin/usbfs.elf`; `audio` also checks that a 3000-byte
  packet is `EMSGSIZE`; `reapblock` wants a blocking `REAPURB` with nothing submitted and
  a `BULK` IN without a timeout to sleep until a signal (`EINTR`); `unplug` plays a WAV with `aplay -D hw:1,0` while the harness
  removes the device, `@!device_del ua`, and wants aplay to end with an error and the node
  to go within 1 s of each other),
  `usbfs_libusb` (`tests/linux/usbfs_libusb.c`, `esp/bin/usbfs_libusb.elf`), `aplay -l`
  and `aplay -D hw:1,0` of a 1 kHz tone into QEMU's WAV output.
- KDE session (`scratch/w28s_session.py`, autologin, the desktop user's PipeWire):
  `wpctl status` lists `QEMU_USB_Audio Analog Stereo` as the default sink
  (`alsa_output.usb-46f4_0002-00.analog-stereo`), `pw-play --target` it plays a 4 s 1 kHz
  tone: 4.06 s of tone in QEMU's WAV, 1 xrun (one ~80 ms gap), at PipeWire's volume 0.40.
  (The pool has no `pactl`; `pw-play`/`wpctl` are there.)

Build of the test ELFs:
`gcc -O1 -w -o esp/bin/usbfs.elf tests/linux/usbfs_test.c -lm` (Ubuntu 20.04 WSL);
`gcc -O1 -w -o esp/bin/usbfs_libusb.elf tests/linux/usbfs_libusb.c -lusb-1.0` (in the
26.04 chroot, `libusb-1.0-0-dev`).
