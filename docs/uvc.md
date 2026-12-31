# USB webcams: UVC and V4L2 (wave 30, group 30-U)

A USB webcam (USB Video Class 1.0, 1.1 or 1.5) is Linux's `/dev/video0`: `v4l2-ctl`,
ffmpeg (`-f v4l2`), PipeWire's V4L2 source (Kamoso, the desktop portal, OBS), Firefox
(libwebrtc's V4L2 capture, or the PipeWire camera portal) open it as on Ubuntu. This
follows the plan of `docs/usbfs.md` ("UVC webcams") with one change: the camera has a
service of its own (`video-server`), not a part of the sound service (a camera bug must
not take the sound down, and the sound service's card-1 code is another group's file).

Written from the UVC 1.5 specification (USB-IF, "Universal Serial Bus Device Class
Definition for Video Devices", with its payload documents for uncompressed and MJPEG
formats) and the V4L2 UAPI headers' record layouts. No code of Linux's GPL-2 uvcvideo was
used; where the behaviour of Linux matters (which alternate setting, what an error frame
does, the EBUSY rules of the buffer queue), it is described below and was written from the
specification and the V4L2 documentation.

## 1. The pieces

```
 program (v4l2-ctl, PipeWire, Firefox)  kernel                       video-server (ring 3)
 open /dev/video0 (81:0) -------------> lx route: major 81 -------> LXS_VIDEO, 0x3F
 ioctl / mmap / poll -----------------> forwarded calls ---------> v4l2.rs: the device
                                                                     uvc.rs: descriptors,
                                         usbdevfs.rs + v4l2dev.rs:   probe/commit, frames
                                         /dev/video0 node, sysfs,    usbcam.rs ------------+
                                         udev record, uevents                              |
                                         <-- doorbell (NOTIFY_USB_*) --- usb-driver <------+
                                                                         MSG_USBDEV_XFER/REAP
                                                                         (iso IN or bulk IN)
```

- **video-server** (`userland/drivers/video-server`): a Linux service on the service
  runtime (as the sound service): service id `LXS_VIDEO` (13), endpoint
  `ENDPOINT_LX_VIDEO` (0x3F), objects of kind `LX_OBJ_KIND_V4L2` (90). It claims character
  major 81; the kernel sends it every `open` of 81:N and every call on its files. It is a
  client of usb-driver's device protocol (`allow_client`, its own part 6 of the 512 KiB
  window). Started when the machine has an xHCI controller (a camera may come later).
  Restart class FailObjects: if it crashes, open camera files fail with `ENODEV` and
  programs open the camera again (PipeWire does).
  - `uvc.rs` (pure, host-tested; the kernel includes it too): the camera in a
    configuration descriptor, probe/commit, alternate choice, payload headers, frame
    assembly, the control table.
  - `v4l2.rs` (pure, host-tested): the ioctls, the formats, the buffer queue, the
    controls, behind a `Cam` trait (the device's class requests and stream).
  - `usbcam.rs`: the camera on usb-driver (find, claim, class requests, the stream).
  - `main.rs`: the service, files, `mmap`, readiness, blocking `DQBUF`, the stream thread.
- **The kernel** (`src/compat/linux/v4l2dev.rs`, hooks in `usbdevfs.rs`): the node, the
  sysfs files, the udev record, the uevents; usb-driver's doorbell is passed on to the
  video service as to the sound service (`NOTIFY_USB_XFER`, `NOTIFY_USB_PLUG`);
  `USBDEVFS_GETDRIVER` says `uvcvideo` for interfaces the service holds.

Which camera: the lowest usb-driver handle (the one plugged in first) whose configuration
has a VideoControl interface and a VideoStreaming interface with a format the service takes
(`uvc::pick`; the kernel announces the same one). One camera at a time is `/dev/video0`; a
second camera is a plain usbfs device until the first goes (see "Not done").

## 2. Descriptors (`uvc::parse`)

- VideoControl interface (class 0x0E, subclass 1, alternate 0): the class-specific header
  (`bcdUVC`, `dwClockFrequency`, `baInterfaceNr`: the streaming interfaces of this camera),
  the camera terminal (`ITT_CAMERA` 0x0201: its `bmControls`), the first processing unit
  (`bmControls`). Extension units are skipped.
- VideoStreaming interface (subclass 2): the first one of the collection with a usable
  format (a camera whose first streaming interface carries only H.264, frame-based, uses
  the next). Formats: uncompressed (GUIDs `YUY2` -> `YUYV`, `UYVY`, `NV12`, `I420` ->
  `YU12`, `Y800` -> `GREY`) and MJPEG; frame-based formats (H.264, H.265) are skipped.
  Frames: size, `dwMaxVideoFrameBufferSize`, default interval, discrete intervals or a
  continuous range (`min, max, step`). A frame of size 0 is dropped, a format left without
  frames goes.
- Endpoints: isochronous IN endpoints of the alternate settings 1..N (bytes per interval:
  high speed `(wMaxPacketSize & 0x7FF) x (1 + bits 11-12)`; SuperSpeed: the companion's
  `wBytesPerInterval`, or `mps x (bMaxBurst+1) x (Mult+1)`), sorted by bandwidth; or a
  bulk IN endpoint in alternate 0 (bulk cameras).
- Malformed input: every truncation and random bytes parse without a panic (host test).

## 3. Streaming

**Probe and commit** (UVC 1.5, 4.3.1.1): at `S_FMT` the service sends `SET_CUR(PROBE)` with
`bmHint = 1` (the frame interval fixed), the format, frame and interval, and reads
`GET_CUR(PROBE)`: for MJPEG, `sizeimage` becomes the device's `dwMaxVideoFrameSize`. At
`STREAMON` it probes again, then `SET_CUR(COMMIT)` with the device's answer. The control is
26 bytes (UVC 1.0), 34 (1.1) or 48 (1.5). Answers made usable (`Probe::fixed`): a device
that answers another format or frame keeps ours; a zero `dwMaxVideoFrameSize` becomes the
frame's size (uncompressed: also when smaller than the image); a zero
`dwMaxPayloadTransferSize` becomes the largest alternate's bandwidth (bulk: the whole
frame).

**Bandwidth and the alternate setting** (`uvc::pick_alt`): the smallest alternate whose
bytes per interval hold `dwMaxPayloadTransferSize`; none does: the largest (the log says
so: the device may then drop data). The interface is claimed again in that alternate
(`MSG_USBDEV_CLAIM` with the alternate: `SET_INTERFACE`, the endpoint configured on the
controller); a refused claim tries the next larger, all refused: `STREAMON` fails with
`ENOSPC` (as Linux when the bus has no room). Alternates whose interval is more than half
of usb-driver's 32 KiB transfer (some SuperSpeed cameras' 48 KiB) are not used. `STREAMOFF`
and the last close select alternate 0 again (no bandwidth held).

**Transfers** (`usbcam.rs`): isochronous: 8 transfers in flight (usb-driver's slots per
endpoint), each `n` packets of the alternate's size with `n` = at most 32, at most 32 KiB,
and two reaped records in the service's 64 KiB part of the window (high speed, 3 x 1020
bytes: 10 packets = 1.25 ms a transfer, 10 ms queued; 1 x 944 bytes: 32 packets = 4 ms).
Bulk: 4 transfers, each the rest of the current payload up to 32 KiB (a payload longer
than one transfer is asked in parts that end where it ends, so a transfer never runs into
the next payload's header; a short transfer starts the count again). The service reaps on
usb-driver's doorbell (`NOTIFY_USB_XFER`, the main thread, when the device is not busy)
and on the stream thread's steps (its sleep is a 10 ms tick), feeds each packet's actual
bytes to the assembler, and queues again. A packet or bulk transfer with an error status
makes its frame bad (a cut MJPEG frame never reaches the program). No transfer finishing
for 200 ms: the device is asked for its descriptor (`ENODEV` = gone). usb-driver taking
no transfer (not an unplug) fails the stream: `DQBUF` says `EIO`, poll `POLLERR`, until
`STREAMOFF`. Stopping a bulk camera: `CLEAR_FEATURE(ENDPOINT_HALT)` on its endpoint
(UVC 1.5, 2.4.3.2.2; iso cameras: alternate 0).

**Frame assembly** (`uvc::Assembler`; payload header: `bHeaderLength`, `bmHeaderInfo`
FID/EOF/PTS/SCR/ERR/EOH, then PTS 4 and SCR 6 bytes):
- a frame is the payloads with one frame id (FID); it ends at the payload with EOF, or
  when the FID toggles (its EOF payload was lost);
- after an EOF, payloads with the same FID (the header-only packets cameras send between
  frames) are skipped;
- the data before the first frame boundary after `STREAMON` is skipped (the stream may
  have begun inside a frame: a partial first MJPEG frame would be corrupt);
- an invalid header (length < 2, past the payload, PTS/SCR fields that do not fit) skips
  the payload;
- data is written straight into the next queued (mapped) buffer; a frame finds no queued
  buffer: it is lost (counted, and the sequence number counts it);
- a bad frame (a payload with ERR, data past the buffer, an uncompressed frame whose size
  is not the image size) gives its buffer back to the head of the queue: programs never
  see a broken frame (Linux delivers them with `V4L2_BUF_FLAG_ERROR` or drops them,
  depending on its `nodrop` parameter; dropping is what MJPEG decoders need);
- bulk: a payload spans transfers until `dwMaxPayloadTransferSize` bytes or a short
  transfer; only its first transfer has a header.

## 4. The V4L2 device (`v4l2.rs`)

ioctls (x86-64 record layouts; numbers checked against `_IOC` in the host tests):
`QUERYCAP` (driver `uvcvideo`, card = the product string or "UVC Camera (vvvv:pppp)",
`bus_info` `usb-hydra-1-N`, `VIDEO_CAPTURE | STREAMING | EXT_PIX_FORMAT`), `ENUM_FMT`
(with `COMPRESSED` for MJPEG), `ENUM_FRAMESIZES` (discrete), `ENUM_FRAMEINTERVALS`
(discrete, or stepwise), `G/S/TRY_FMT` (the nearest frame size: the smallest difference of
areas, the overlap counted once; an unknown pixel format: the first format; `EBUSY` while
streaming or with buffers allocated), `G/S_PARM` (`TIMEPERFRAME`, the nearest interval of
the frame; `EBUSY` while streaming), `ENUMINPUT`/`G_INPUT`/`S_INPUT` (one camera input),
`G/S_PRIORITY`, `REQBUFS` (MMAP only, 2..16 buffers, one memory object of
`count x page-aligned sizeimage`; `count = 0` frees; the caller becomes the queue's owner,
other files get `EBUSY` for `REQBUFS`/`QBUF`/`DQBUF`/`STREAMON`/`STREAMOFF`/`S_FMT` until it
frees or closes), `QUERYBUF` (`m.offset` = index x buffer size), `QBUF`, `DQBUF` (the oldest
done buffer; `EAGAIN` with `O_NONBLOCK`, else the call waits; `EINVAL` when not streaming;
`ENODEV` after an unplug), `STREAMON`, `STREAMOFF` (every buffer the program's again),
`QUERYCTRL` (with `V4L2_CTRL_FLAG_NEXT_CTRL`), `QUERYMENU`, `G_CTRL`, `S_CTRL` (`ERANGE`
out of range), `G/S/TRY_EXT_CTRLS` (the array checked before anything is set; `error_idx`
as Linux). `NEXT_CTRL` enumeration masks the ID (`V4L2_CTRL_ID_MASK`, so `NEXT_CTRL |
NEXT_COMPOUND` works). Others: `ENOTTY` (programs fall back: `QUERY_EXT_CTRL` ->
`QUERYCTRL`, `EXPBUF`/`CREATE_BUFS` -> `REQBUFS`).

`mmap` at a buffer's offset maps that buffer's pages of the service's memory object (the
same pages the assembler writes). `read`/`write`: `EINVAL` (no `READWRITE` capability, as
uvcvideo). Buffer flags: `MAPPED`, `QUEUED`, `DONE`, `TIMESTAMP_MONOTONIC` (the time the
frame was finished, the kernel's monotonic clock); `sequence` counts frames, lost ones
included. Readiness: `POLLIN | POLLRDNORM` while a buffer is done, `POLLERR` while not
streaming, `POLLERR | POLLHUP` after an unplug.

Controls (only those the camera's units list and that answer `GET_MIN`/`GET_MAX`):
Brightness, Contrast, Saturation, Hue, White Balance Automatic, Gamma, Gain, Power Line
Frequency (menu), Hue Automatic, White Balance Temperature, Sharpness, Backlight
Compensation (processing unit), Auto Exposure (menu, mapped to UVC's AE mode bits; only
the modes `GET_RES` lists), Exposure Time Absolute (camera terminal). Ranges are read once
per device.

## 5. Device files and permissions

As Ubuntu: `/dev/video0` is `crw-rw---- root video` (gid 44); its udev record
`/run/udev/data/c81:0` has the tags `seat` and `uaccess`, so hydra-logind gives the node to
the active session's user (chown, as systemd-logind's ACL), on the "add" uevent and at
session changes. Properties: `ID_V4L_VERSION=2`, `ID_V4L_PRODUCT`,
`ID_V4L_CAPABILITIES=:capture:` (PipeWire's V4L2 monitor skips devices without it),
`ID_BUS=usb`, `ID_VENDOR_ID`, `ID_MODEL_ID`, `ID_VENDOR`, `ID_MODEL`, `ID_SERIAL`,
`ID_PATH`, `ID_PATH_TAG`, `ID_FOR_SEAT`, `ID_USB_DRIVER=uvcvideo`. sysfs:
`.../usb1/1-N/1-N:C.I/video4linux/video0` (`uevent` with `DEVNAME=video0`, `dev`, `name`,
`index`, `subsystem`, `device`), `/sys/class/video4linux/video0`, `/sys/dev/char/81:0`.
Plug and unplug: the camera's record is announced "add" after its USB device and "remove"
before it; the node and files are rewritten with the USB tree (`usbdevfs::tree`). The
service sees the unplug on the kernel's `NOTIFY_USB_PLUG` (or a transfer's `ENODEV`): a
stream ends, waiting `DQBUF`s get `ENODEV`, poll says `POLLERR | POLLHUP`; the next open
after the last close of the old files finds the camera again.

While a camera file is open the service holds its VideoControl and VideoStreaming
interfaces (libusb programs get `EBUSY`); after the last close they go back.

## 6. Tests

- Host (`tests/host-w30-u`, 34 tests): descriptor sets built from the UVC 1.1/1.5 layouts
  with the shapes of public `lsusb -v` dumps (a high-speed UVC 1.0 webcam with a
  microphone and eleven alternates up to 3 x 1020 bytes, modelled on a Logitech C270; a
  SuperSpeed UVC 1.5 camera with stepwise intervals and endpoint companions; a bulk UVC 1.1
  camera; a camera with an H.264-only first stream; a headset), truncations and random
  bytes; probe/commit encodings and fixes; the alternate choice; payload headers; frame
  assembly (FID/EOF, lost EOF, error bits, short uncompressed frames, no buffer, overflow,
  bad headers, reset, bulk payloads across transfers); controls (signed values, AE mode
  mapping); the ioctl numbers; `v4l2-ctl --all --list-formats-ext`'s sequence (caps,
  inputs, formats, sizes, intervals, current format and rate, controls, menus, get/set);
  `S_FMT`/`S_PARM` nearest choices; `v4l2-ctl --stream-mmap --stream-count=30` against a
  fake camera and a fake USB device sending frames as isochronous packets (30 frames
  byte-exact, sequence 0..29, owner rules, `EBUSY`/`EINVAL` cases, `STREAMOFF`,
  `REQBUFS 0`); PipeWire's sequence with MJPEG and a close without `STREAMOFF`; a failing
  `STREAMON`, unplug while streaming; review round 1: `EXT_CTRLS`, `NEXT_COMPOUND`,
  frames with a lost packet or a failed bulk transfer, a stream that fails by itself;
  review round 2: every alternate refused (alternate 0 claimed again, then a smaller size
  on the same file), a restarted usb-driver (another epoch: the camera is gone), a failed
  `REQBUFS` allocation, 65535x65535 frames (sizes kept to 64 MiB), a 9 KiB configuration
  (read whole; cut at 4096 bytes it had no alternates) and usb-driver's long-read buffer
  placement (no 64 KiB boundary crossed); review round 3: buffers kept to 256 MiB in all.
- Linux side (`tests/linux/v4l2_test.c`, `esp/bin/v4l2.elf`): `v4l2 list`, `v4l2 capture N
  FILE [DEV] [FMT] [WxH]` (MMAP streaming with poll, checks sizes, MJPEG markers, error
  flags, sequence gaps; prints fps), `v4l2 absent`. Lines start with `V4L2 `.
- VM: QEMU has no USB camera device, so the stream was not run in a VM; the NUC test
  (section 8) is the first run on hardware.

## 7. Not done

- One camera (`/dev/video0`); a second camera is not served until the first goes. No
  metadata node (`/dev/video1`, `V4L2_BUF_TYPE_META_CAPTURE`, which uvcvideo adds).
- Frame-based formats (H.264/H.265 cameras: they usually offer MJPEG too), still image
  capture, the interrupt endpoint's button and control-change events, extension units,
  focus/zoom/pan/tilt controls, `QUERY_EXT_CTRL` (programs fall back to `QUERYCTRL`),
  `EXPBUF` (DMA-BUF sharing),
  `USERPTR`, the PTS/SCR clock recovery (timestamps are the time a frame finished).
- 32-bit (ia32) programs' V4L2 record layouts.
- The `uvcvideo` quirks Linux keeps per device (bandwidth fixes for cameras that ask for
  more than they use, probe minimum/maximum workarounds): only the generic fixes above. A
  camera that needs one is found on the NUC (the service logs the probe answer and the
  alternate).

## 8. NUC

Install: the new kernel (it carries video-server); in the Ubuntu root
`tools/camera/install-camera.sh` (v4l-utils, kamoso, GStreamer and PipeWire's V4L2
plugins; desktop users into `video`), and `esp/bin/v4l2.elf` with the other test ELFs.
The test plan is in the report of group 30-U (NOTES.md `## w30-u`).
