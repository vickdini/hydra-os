# Web remote desktop (WebRTC screen stream)

Wave 31, group 31-R. The goal: watch and control a Hydra KDE desktop from a web browser
(Firefox, Chrome or Edge) on another computer of the same network, next to the existing RDP
(`docs/remote-desktop.md`). Nothing to install on the other computer.

## How it works

```
 Browser (another computer)            Hydra computer (one user's KDE session)
  https://HYDRA:8443/ ──TLS──> hydra-webrtc-server ──portal──> KWin
   page: login, offer/answer     (Python, runs as the user)      │ screencast (PipeWire)
                                   │ PAM: the user's password     └ input (Notify* calls)
  <── DTLS-SRTP (UDP 50000-50019) ── webrtcbin <─ VP8 <─ pipewiresrc
  ── data channel "input" ───────>  keys, mouse, wheel, clipboard ──> portal
```

* **Capture: the XDG desktop portal**, the same one KRdp uses: `org.freedesktop.portal.RemoteDesktop`
  with `ScreenCast` (answered by xdg-desktop-portal-kde and KWin) gives a PipeWire stream of the
  screen (the pointer drawn in) and the input calls. The server allows its own app ID
  (`org.hydra.webrtc`, registered through the portal's host registry; its desktop file makes
  the registration succeed) in the portal's permission store (`kde-authorized` /
  `remote-desktop`) only while it starts a portal session, and takes it back as soon as the
  session has started (KDE's portal asks at Start only; checked in the VM: input, picture and
  clipboard keep working, and the store holds no entry while someone watches). Nobody needs to
  be at the screen to answer "allow remote control?"; the password at the page stands in for
  that question.
* **Encoder: VP8 in software** (libvpx, GStreamer's `vp8enc`, real-time mode, CBR). VP8 is the
  codec every WebRTC browser must have (Firefox, Chrome, Edge, without extra downloads; Firefox
  gets H.264 only through the OpenH264 plug-in it downloads itself), and libvpx is BSD-licensed.
  The NUC's i5-4250U has no VA-API on Hydra yet, so the processor does it. Caps: at most 30
  frames a second (`--fps`) and 3000 kbit/s (`--bitrate`). KWin sends a frame only when the
  screen changes; `pipewiresrc keepalive-time=1000` repeats the last one each second so that a
  new viewer gets a picture on an idle screen. The frame rate cap is a pad probe that leaves out
  a frame sooner than 1/fps after the one before, not `videorate`: videorate holds each frame
  until the next one arrives, which on a quiet screen is the keepalive a second later (key to
  picture 1.1-2.4 s in the VM with it, 0.1-0.3 s without). A key frame every 4 s while someone
  watches and at once when the browser asks (PLI); lost packets are sent again when the browser
  asks (NACK, RTX). A frame-count key frame interval would be minutes apart on a quiet screen.
  When the machine is too slow, whole raw frames are dropped before the encoder (a leaky queue
  of 2); the packets after the encoder are never dropped (a dropped packet is a gap the
  resender never saw: in the VM that froze the picture at 5 % "loss").
* **WebRTC: GStreamer's `webrtcbin`** (gst-plugins-bad) from Ubuntu's packages: ICE by libnice,
  DTLS by OpenSSL, SRTP by libsrtp2, the data channel by usrsctp. One capture pipeline
  (`pipewiresrc ! videoconvert ! queue ! vp8enc ! rtpvp8pay ! tee`), one `webrtcbin` per
  viewer behind the tee; the screen is taken from the portal when the first viewer connects and
  given back when the last one leaves. libnice's UPnP is turned off (it would ask the router to
  open the port to the internet). A viewer's branch is added after the first frame has gone
  through the encoder. RECONFIGURE events from a new branch are stopped before `pipewiresrc`
  (it would disconnect from KWin's stream and connect again; the caps after `videoconvert`
  never change).
* **A blocked webrtcbin:** in about 1 of 8 connections in the VM, the viewer's `webrtcbin`
  connected (ICE, DTLS, the data channel) but never sent a packet; the capture then stopped
  behind it. It never happened with webrtcbin's debug log on, so the cause is a race inside
  webrtcbin that was not found. The server checks each viewer 6 s after it connects: no packet
  sent yet, it tells the page over the data channel to connect again and drops the branch (at
  most 3 times); the page does so by itself (`new start` in the log).
* **Signalling: the same HTTPS server** that serves the page (`/`, `/app.js`, `/style.css`):
  `POST /login` (password), `/offer` (the server's offer, all candidates in it: no trickle),
  `/answer`, `/bye`, `/logout`. Plain Python (`http.server`, `ssl`), no framework.
* **Input:** the page sends keys (`KeyboardEvent.code`, so the physical key; the desktop's own
  keyboard layout makes the character), pointer positions in the picture (0..1), buttons and
  wheel steps as JSON over the ordered, reliable data channel "input". The server maps them to
  Linux key and button codes and calls the portal's `NotifyKeyboardKeycode`,
  `NotifyPointerMotionAbsolute`, `NotifyPointerButton` and `NotifyPointerAxisDiscrete`
  (KDE's portal takes its "steps" as a distance, not as notches: one step scrolled Konsole 1/8
  line, and `NotifyPointerAxis` nothing; the server sends 24 a notch, 3 lines as a real wheel;
  the page moves the pointer to the wheel's place first)
  **one at a time, each after the answer to the one before**, from a single thread. KRdp 6.6's
  keys arrived out of order because it sent these calls without waiting (xdg-desktop-portal
  handles each call in a thread of its own); waiting for each answer keeps the order (tested
  below). Several pointer moves in a row are merged into the last. Keys and buttons a viewer
  still holds are let go when it leaves (a closed tab, a lost network). libei (what KRdp 6.8
  uses) would save the round trip per event; not needed for typing speed.
* **Clipboard:** text both ways through the portal's `org.freedesktop.portal.Clipboard` when the
  portal offers it (`clipboard on` in the log); the page has a text field and a "Send
  clipboard" button (a browser page may not read the computer's clipboard by itself).
* **The picture in the browser:** `object-fit: contain` in the window, or full screen; pointer
  positions are mapped through the letterboxing.

### Why these pieces

| Piece | Chosen | Other choices |
|---|---|---|
| capture | portal screencast (PipeWire) | KWin's own `zkde_screencast` protocol (needs a Wayland client and KWin's permission list; the portal already works for RDP) |
| encoder | VP8, libvpx, software | H.264 with x264 (GPL-2+, needs Firefox's OpenH264 download for Firefox); VA-API (not on Hydra yet) |
| WebRTC | GStreamer webrtcbin (Ubuntu packages) | aiortc (PyPI, not in Ubuntu 26.04), libwebrtc (huge, no Ubuntu package), xnulinux's `xnu-stream.py` (GPL-2.0-only: not usable in a GPL-3.0 tree, not read) |
| signalling | one HTTPS server, offer/answer in two requests | WebSockets (not needed without trickle ICE) |
| input | portal Notify* calls in order | libei through `ConnectToEIS` (no Python binding; ctypes work for little gain) |
| login | PAM (`/etc/pam.d/hydra-webrtc`: common-auth + common-account) | a second password (one more thing to manage) |

## Security

| Requirement | How |
|---|---|
| Off until turned on | nothing runs without `/etc/hydra/webrtc/enabled` (`sudo hydra-webrtc on`) |
| HTTPS only | the server speaks only TLS (1.2 and later); a self-signed ECDSA P-256 certificate made by `hydra-webrtc on` (10 years, in `~USER/.local/share/hydra-webrtc/`, key readable by the user only); `hydra-webrtc on` and `status` print its SHA-256 fingerprint to compare with the browser's certificate viewer |
| Media encrypted | WebRTC's DTLS-SRTP (video) and DTLS (data channel); each side's DTLS fingerprint travels in the HTTPS offer and answer, so only the browser that logged in can take the stream |
| Password before any video | `/offer` (the only way to a stream) needs the session cookie that `/login` gives after PAM accepts the desktop user's own password (`PAM_SILENT \| PAM_DISALLOW_NULL_AUTHTOK`); the screen is taken from the portal only then |
| No password, no service | an account without a password (`passwd -d`: pam_unix's `nullok` would take anything) is refused: the server does not start (`hydra-webrtc on` refuses too), each login checks it again (`passwd -S` for the own account), and a minute's check ends every session and the server when it happens while on |
| Password guessing | at most 5 tries per address in 5 minutes, those still being checked included (IPv4 by address, IPv6 by /64, link-local IPv6 by address, all of loopback as one; an address that logged in before by its full address, so its /64 neighbours cannot use its tries up); after 30 failures from everyone in 10 minutes, addresses that never logged in share one try every 10 s and take turns: each asking address (all link-local addresses together as one, since anyone on the link can make up any number of them) joins the back of a line, the next try goes to the first place in the line that asked in the last 15 s (a place that stopped asking keeps its position but holds no one up; after 2 minutes it leaves the line), and the line has room for 1024 places of each class (IPv4, IPv6). So attacking addresses slow the owner down by one turn (10 s) for each place ahead of them, and link-local ones by one turn in all; an attacker with many real IPv4 or IPv6 addresses of the private network can still make the wait long. The page then says when to try again (trying at least every 15 s keeps the place). Addresses that logged in before keep only their own limit; a password that is not valid text (not UTF-8, a NUL) is refused before any of this (400); 2 password checks at once and 8 waiting, beyond that 429 (the try is given back; any other error counts as a failure); 1 s after a failure for that connection only, on top of PAM's own delay |
| Sessions | a random 256-bit cookie (`HttpOnly; Secure; SameSite=Strict`), bound to the full source address, 12 hours at most (a viewer of an older login is dropped) and 30 minutes without a viewer (from the last request or from when the last viewer left), checked again under the viewers' lock when a stream starts (a logout meanwhile gets no viewer), gone with the server, all ended when `/etc/shadow` changes (any password change); every POST must carry an `Origin` equal to `https://` + its `Host` (no cross-site requests) |
| Private addresses only | the TCP connection is closed before TLS unless it comes from 10/8, 172.16/12, 192.168/16, 169.254/16, 127/8, ::1, fe80::/10, fc00::/7 (the list of `hydra-rdp-gate`); `--public` lifts it (not advised) |
| Connection limits | 8 open connections and 120 new ones a minute per address, 32 open from everyone, the last 4 only for addresses that logged in before; 30 s in all for the TLS handshake, the request line, the headers and the body |
| The browser's candidates | an answer with control characters other than line ends (a bare CR, a tab) is refused; each line is stripped, a candidate line (also `a= candidate:`, which GStreamer's SDP parser reads as one) must match the RFC 8839 form exactly (ASCII, one space between fields); those outside the private ranges (unless `--public`), host names other than mDNS ones (`NAME.local`) and lines in any other form are taken out before webrtcbin sees the answer, and the same kept lines are the ones added as ICE candidates |
| View only | `--view-only`: no keys, pointer or clipboard text into the desktop (text copied on Hydra still shows in the page) |
| One viewer at a time | a second one is refused ("someone else is watching this desktop") unless `--viewers N` |
| A sign in the session | a notification "Your screen is shared: a web browser at ADDRESS sees and controls this desktop" stays while someone watches; Plasma also shows its own screen-sharing indicator |
| LAN only | no STUN or TURN server on either side; ICE uses host candidates only; UDP ports 50000-50019 (`--ice-ports`); libnice's UPnP port mapping off (checked in the VM: no `gupnp` thread) |
| No secrets in logs | the log has addresses and outcomes only: no passwords, cookies or SDP; the HTTP request lines are not logged |
| The log (in the runtime tmpfs) | refused connections and logins: at most 5 lines of a kind a minute, the rest counted; at 1 MiB it becomes `hydra-webrtc.log.1` (one old copy; the server and the session script both write it and take `hydra-webrtc.log.lock` to move it). (`/etc/hydra/webrtc/gst-debug`, root's debugging switch, writes GStreamer's log unbounded.) |
| Pages | `Content-Security-Policy: default-src 'self'`, no framing, `no-store`, `nosniff`, no referrer |

**Do not forward the port on your router.** Address translation on the router can make outside
connections look as if they came from inside (from the router's own private address); to reach
the desktop from outside, use a VPN into your network instead.

Not covered: someone on the same private network who knows the password can connect; the
self-signed certificate must be checked by hand the first time (browsers warn). Other users of
the same Hydra computer can reach the port on 127.0.0.1; they still need the owner's password.
Any unsandboxed program of the same user can register with the portal under the server's app
ID (the host registry takes the caller's word) and would get the advance "yes" if it started a
session in the moment the server does; outside that moment the store has no entry and the
portal asks at the screen (a server killed in that moment: the session script deletes the entry
when it sees the server end). Such a program could as well read the user's files; the permission
matters against sandboxed programs.

## Installing

`tools/webrtc/` in the source tree:

```
bash tools/webrtc/make-payload.sh [OUT_DIR]      # -> hydra-webrtc-files.tar.gz + .sha256
```

Copy the payload and `install-webrtc.sh` to the Hydra computer, then:

```
sudo bash install-webrtc.sh hydra-webrtc-files.tar.gz "$(cut -d' ' -f1 hydra-webrtc-files.tar.gz.sha256)"
```

It installs from APT `python3-gi`, `gir1.2-gst-plugins-bad-1.0` (and `-base`, `gir1.2-gstreamer-1.0`),
`gstreamer1.0-plugins-{base,good,bad}`, `gstreamer1.0-nice`, `gstreamer1.0-pipewire`,
`xdg-desktop-portal-kde`, `openssl`, `iproute2`, `libglib2.0-bin`, `procps`; copies the files;
checks that every GStreamer element it needs loads, and ends with `HYDRA-WEBRTC OK`. Nothing is
turned on. Running it again is safe.

### Files

| File | What it does |
|---|---|
| `/usr/local/sbin/hydra-webrtc` | `on`, `off`, `status` (with sudo) |
| `/usr/local/libexec/hydra-webrtc-session` | started at login (`/etc/xdg/autostart/hydra-webrtc.desktop`): while it is on for this user, keeps the server running (it stops for good when the account has no password); log `$XDG_RUNTIME_DIR/hydra-webrtc.log` (1 MiB, then `.log.1`) |
| `/usr/local/libexec/hydra-webrtc-server` | the HTTPS server, signalling, PAM, portal, GStreamer |
| `/usr/local/share/hydra-webrtc/{index.html,app.js,style.css}` | the page |
| `/usr/local/share/applications/org.hydra.webrtc.desktop` | the server's portal app ID |
| `/etc/pam.d/hydra-webrtc` | the password check |
| `/etc/xdg/plasma-workspace/env/hydra-webrtc.sh` | OpenGL compositing for the user's sessions (KWin shares the screen only then; as `hydra-rdp.sh`) |
| `/etc/xdg/plasma-workspace/shutdown/hydra-webrtc-stop.sh` | stops the server at logout |
| `/etc/hydra/webrtc/{enabled,user,port,viewers,fps,bitrate,ice-ports,public,view-only}` | the settings |

RDP and the web remote desktop are independent; both can be on for the same user.

## Using it

On the Hydra computer, as the user whose desktop you want:

```
sudo hydra-webrtc on            # or: sudo hydra-webrtc on USER [--port 8443] [--viewers 1]
                                #     [--fps 30] [--bitrate 3000] [--ice-ports 50000-50019]
                                #     [--view-only] [--public]
```

It prints the addresses (`https://192.168.1.50:8443/`) and the certificate's fingerprint. The
desktop must start with it on (it then draws with OpenGL): log out and in once, or restart. The
user must be logged in. For a computer without a screen, `sudo hydra-rdp autologin on` logs
the user in at boot, locked, but only while RDP is on for that user (`sudo hydra-rdp on USER`).

In the browser on the other computer:

1. Open `https://ADDRESS:8443/`. The browser warns about the certificate: open its details and
   compare the SHA-256 fingerprint with `hydra-webrtc status`; if they match, go on ("Advanced"
   > "Accept the risk" / "Proceed").
2. Type the Hydra user's password, **Connect**. The desktop appears; click into it and type.
3. **Full screen**, **Send clipboard** (the text field's text to the Hydra clipboard; text
   copied on Hydra shows in the field), **Disconnect**.

Some keys never reach a page (the browser or the other computer's system keeps them:
Ctrl+Alt+Del, Alt+Tab, the Windows key on Windows, Ctrl+W in a normal window); full screen
passes more of them.

`sudo hydra-webrtc off` stops it at once (a viewer is dropped, the portal permission goes).

## Tests

* Host: `python tools/webrtc/test/test_server.py` (address rules and keys, login and
  connection limits, Host/Origin, SDP candidates, input messages and the key table, held keys,
  the HTTPS server with a fake desktop: login, cookies, one viewer, guessing, bad bodies).
  `tools/host_tests_all.py` runs it.
* VM: `tools/webrtc/test/vm_test.py` (see its header; `scratch/w31r_vm.sh` runs it in WSL's
  QEMU root): a setup boot installs it on a pool overlay, a desktop boot is driven by Chrome
  for Testing's headless shell over the DevTools protocol through the real page, a third boot
  on a public test network checks the refusal.

### Results (VM, 2027-01-01)

QEMU/KVM, 2 CPUs, KDE Plasma 6.6 at 1280x800 (KWin with llvmpipe), Ubuntu 26.04's GStreamer
1.28.2; the browser is Chrome for Testing's headless shell 159 on the WSL side, over QEMU's
user network (hostfwd TCP 18443 and UDP 50000-50019). Setup from a fresh pool overlay
(`install-webrtc.sh` 183 s), then desktop boots; the last one passed 22 of 22 checks, the
public-network boot its refusal check. After the security review (permission only around Start, the new limits): the first desktop
boot after a fresh setup passed 25 of 28 (the click, the typed line and the latency samples
failed while KDE's first-login work held the input about 10 s); the next boot passed 23 of 23.

| Check | Result |
|---|---|
| server on, page, wrong password refused (403) | passed |
| stream connected | 2.0-2.5 s from the password to the first frame |
| no UPnP thread in the server | passed (29 threads, none `gupnp`) |
| the portal permission is not kept while watching (PermissionStore Lookup) | passed (empty) |
| second viewer refused | "someone else is watching this desktop" |
| picture matches a QEMU screendump | mean gray difference 2.8 (of 255) |
| a click opens the launcher; the browser's picture follows | passed |
| a 56-character line typed through the page reaches Konsole in order (Shift included) | passed |
| the wheel scrolls Konsole's history (screen and browser) | passed |
| clipboard both ways | passed |
| the log says who watches; the notification is shown | passed |
| disconnect gives the screen back | passed |
| no password in the log | passed |
| a source address outside the private ranges (QEMU net 192.0.2.0/24) | connection closed before TLS, "not a private address" logged |

Numbers vary a lot from boot to boot with the VM's 2 CPUs full (and other groups' VMs on the
same host): the last run, the five desktop boots on the fresh overlay (one of them while the
host ran the host tests), and the runs in a kept-running VM after the fixes:

| | last run | fresh overlay, 5 boots | kept VM, 6 runs |
|---|---|---|---|
| key to picture in the browser, median of 10 | 328 ms (128-1176) | 163, 249, 328, 723, 1621 ms | 127-267 ms |
| key to KWin's frame / to the encoded frame (server log) | 60-100 / 110-200 ms | 60-2400 / 110-2700 ms | 58-101 / 124-205 ms |
| frames a second, Konsole printing the time every 10 ms | 7.5 (server 8.2) | 1.0-7.5 | 4.9-7.3 |
| CPU, busy (of one CPU) | 98.6 % of 2: KWin 73 %, server 53 % | server 31-101 % | server 56-69 % |
| CPU, idle screen | 11 % of 2: server 4 % | | server 5-8 % |
| packets lost / resent | 0 / 0 | 0 / 0 | 0 / 0 (before the fixes: 2-5 % lost, none resent) |

The frame rate is bound by the VM's CPUs (KWin's llvmpipe compositing and VP8 at 1280x800 share
2 CPUs); the NUC (2 cores, 4 threads) with crocus (31-G) should do better. The slow samples are
frames KWin gives late under that load.

Packages (Ubuntu 26.04, from the VM's dpkg) and licences: gstreamer1.0-plugins-base
1.28.2-1ubuntu0.6, -good 1.28.2-2ubuntu0.4, -bad 1.28.2-1ubuntu1.3 (LGPL-2.1+; webrtcbin,
dtls, srtp, sctp with its bundled usrsctp BSD-3), gstreamer1.0-nice and libnice10 0.1.23-2
(LGPL-2.1 / MPL-1.1), gstreamer1.0-pipewire 1.6.2-1ubuntu1.3 (MIT), libsrtp2-1 2.7.0-3build1
(BSD-3), libvpx (BSD-3), OpenSSL (Apache-2.0), python3-gi 3.56.2-1 (LGPL-2.1+),
xdg-desktop-portal 1.21.1 and xdg-desktop-portal-kde 6.6.6 (LGPL). All used as separate
programs and libraries; nothing copied into the tree. Chrome for Testing (test only, never
installed in Hydra) came from Google's public bucket, SHA-256 checked.

### What went wrong on the way (kept for the NUC)

* The picture froze after the first frame: the viewer's queue was leaky, packets dropped there
  were gaps the browser asked for again (NACK) and the resender never saw, and a frame-count key
  frame interval meant no recovery for minutes. Fixed (see "Encoder" above); the log line
  `viewer ID: sent N packets, browser lost L, NACKs K, resent R of Q asked, key frame requests P`
  shows it on a real network.
* `videorate` delayed each frame until the next one (up to the 1 s keepalive on a quiet screen).
* The wheel did nothing (KDE's portal; see "Input").
* A webrtcbin race: connected but nothing sent (about 1 in 8, see above); handled by a new start.
* PyGObject traps: webrtcbin's `ice-agent` is a floating object (read from Python it was freed
  under webrtcbin: a crash in `gst_webrtc_ice_add_stream`); a promise reply read through a
  temporary crashed in `gst_sdp_message_copy`. Both worked around in the server.

## The NUC

What only the NUC can show: the frame rate and CPU on the i5-4250U, Wi-Fi/Ethernet packet loss
on a real LAN, and a person using the desktop from the Windows PC's browser (the one step that
needs a person). The install (as the lab user, over SSH; DESKTOP_USER is the desktop's user):

```
ssh LAB@NUC 'rm -rf ~/w31r && mkdir -m 700 ~/w31r' && scp -r tools LAB@NUC:w31r/ &&
    ssh LAB@NUC 'sudo bash ~/w31r/tools/webrtc/nuc-install.sh DESKTOP_USER'
```

It ends with `HYDRA-WEBRTC OK` (the packages and the files) and `W31R-INSTALL-OK`, and prints
`hydra-webrtc status` (the addresses and the certificate's fingerprint). The user's desktop must
start again once (log out and in, or restart the NUC). Then:

1. Over SSH: `hydra-webrtc status` shows `port 8443: listening`; the user's log
   `/run/user/UID/hydra-webrtc.log` has `listening on port 8443 (user ..., private addresses
   only)`.
2. A person at the Windows PC opens `https://NUC-ADDRESS:8443/` in Edge or Firefox, compares the
   certificate's SHA-256 with `hydra-webrtc status`, logs in with the desktop user's password,
   types in a Konsole, scrolls, clicks, copies text both ways.
3. The log then has `login from ADDRESS: ok`, `viewer ID: watching from ADDRESS`,
   `input channel open`, and every 10 s `stats: F frames/s from the screen, E encoded, 1
   viewer(s); input events: ...; key to screen frame A ms, to encoded frame B ms` and
   `viewer ID: sent N packets, browser lost L, ...`. Report F/E while a window moves, A/B, L, and
   `top` for `python3` and `kwin_wayland`. `no picture went out in 6 s` lines count the
   webrtcbin new starts.
4. A wrong password: `login from ADDRESS: wrong password`; `sudo hydra-webrtc off` drops the
   viewer (`gone (server stopping)`).

## Open points

* The NUC: a person at the Windows PC's browser (the one step that needs a person), and the
  numbers on its i5-4250U; KWin with crocus instead of llvmpipe (31-G) should lower the
  compositing share.
* VA-API encoding (Haswell has an H.264 encoder) once Hydra drives the GPU's video engine.
* Sound (PipeWire's monitor to Opus) is not sent.
* libei for input (one less round trip per event).
