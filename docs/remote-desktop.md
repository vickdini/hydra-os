# Remote desktop (RDP) into Hydra's KDE desktop

Wave 16, group 16-V. The goal: you sit at a Windows PC, open **Remote Desktop Connection**
(`mstsc`), and use the KDE desktop of a Hydra computer (the NUC) that has no screen, keyboard
or mouse of its own.

## How it works

```
 Windows PC                      Hydra computer (one user's KDE session)
 mstsc ── TLS ──> :3389  hydra-rdp-gate ──> 127.0.0.1:RANDOM krdpserver ──portal──> KWin
                         (private addresses   (KRdp 6.6, TLS,       │  screencast (PipeWire,
                          only, limits)        user's password)     │  OpenGL compositing)
                                                                    └─ input (libei / EIS)
```

* **KRdp** (`krdpserver`, Plasma's own RDP server) runs inside the user's desktop session. It
  asks KWin for the screen through the XDG desktop portal (`org.freedesktop.portal.RemoteDesktop`,
  answered by xdg-desktop-portal-kde), which gives a PipeWire stream of the screen and an input
  channel (libei/EIS). It encodes H.264 (AVC420, x264 in software) and sends it over RDP's
  graphics pipeline. The clipboard (text) is shared both ways.
* **Hydra's KRdp package** (`krdp 6.6.4-0ubuntu1hydra4`, built by `tools/rdp/krdp/`): Ubuntu's
  6.6.4 sends keys and mouse through the portal's `Notify*` D-Bus calls, and xdg-desktop-portal
  handles each call in a thread of its own, so under load keys arrived out of order
  ("RDP-INPUT-OK" became "rDP_INP-uOTK"). KRdp 6.8 moved to libei for this reason; Hydra's
  package backports that to 6.6.4 and libei 1.5 (falling back to the portal calls if EIS is
  not offered), plus 6.8's removal of a `DOMAIN\` prefix from the user name that Windows may
  send. `install-rdp.sh` installs it and holds it (`apt-mark hold krdp`), so an Ubuntu update
  does not bring the old one back; drop the hold once Ubuntu ships KRdp 6.8 or later. **The
  hold also keeps Ubuntu's security updates of krdp away**: whoever maintains the computer
  should watch for krdp security notices and rebuild the package (`tools/rdp/krdp/`) on top
  of a fixed Ubuntu version.
* **KRdp listens only on 127.0.0.1**, on a port picked at random each time it starts (another
  user of the same computer cannot take it in advance; if someone holds it anyway, KRdp
  cannot listen, ends, and the next start picks another). The gate passes connections on
  only after KRdp has said it listens on that port, and stops the moment KRdp ends, so
  nothing is ever forwarded to a port someone else might have taken. In front of it `hydra-rdp-gate` (a
  small Python relay) listens on port 3389 and lets through only connections from private
  addresses: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 (link-local),
  loopback, and the IPv6 equivalents fc00::/7 and fe80::/10. Anything else is closed at once
  and logged. Per address it allows at most 20 new connections a minute, 4 passed on to KRdp
  at the same time and 8 more that have not sent anything yet; a client that sends nothing
  within 20 s is dropped before KRdp sees it, one that stops reading for a minute is dropped,
  and TCP keepalive notices clients that vanished. An IPv6 address counts by its /64
  network (one host can take many addresses there), so all IPv6 computers of one home
  network share these limits and one of them could use them up for the others; IPv4
  addresses each count alone. If port 3389 is already taken by another program (for
  example another user's), the gate does not start: `hydra-rdp on` and `hydra-rdp status`
  say "port 3389 is in use by another program".
* **Login:** the RDP user name and password are the desktop user's own (KRdp's "system user"
  mode, checked with PAM). Only the user who owns the shared desktop can log in: KRdp
  compares the user name with the desktop's owner before it asks PAM, so another account's
  correct password is refused (tested). There is no guest access.
* **TLS:** always on. `hydra-rdp on` makes a self-signed certificate (RSA 3072, 10 years) for
  this computer, kept in `~USER/.local/share/hydra-rdp/` (key readable by the user only). KRdp
  does not do NLA (CredSSP); TLS carries the login.
* **Nothing listens until you turn it on.** The files are installed but inactive while
  `/etc/hydra/rdp/enabled` is missing. `hydra-rdp off` stops everything at once.
* **Screen sharing on Hydra** needed three things, now part of the system:
  1. PipeWire starts before KWin (`/etc/xdg/plasma-workspace/env/hydra-pipewire.sh` and
     `/usr/libexec/hydra-pipewire-start`, written by the kernel at boot;
     `src/compat/linux/devices.rs`; a plasma-workspace shutdown script stops it again). KWin
     connects to PipeWire once, at the first screencast, and does not reconnect: if PipeWire
     dies, the screen can be shared again only after the next login (`hydra-rdp status` says
     so).
  2. KWin must composite with OpenGL for screencasts. Hydra normally sets `KWIN_COMPOSE=Q`
     (QPainter, cheaper on the CPU) unless the boot's GL test passed (`hydra-kwin-gl.sh`, boot
     words `gltest kwingl`). When remote desktop is on for this user,
     `/etc/xdg/plasma-workspace/env/hydra-rdp.sh` clears it, so that user's sessions draw with
     OpenGL: the GPU's driver if it works, else Mesa's llvmpipe on the CPU. Other users and
     sessions are unchanged.
  3. DMA-BUF objects answer `lseek(fd, 0, SEEK_END)` with their size, as Linux does
     (`src/lx/obj.rs`). Mesa uses it when it imports a screen buffer.
* **Screen without a monitor:** Hydra's display server always offers one connected output at
  the firmware framebuffer's mode, so KWin has a screen to share even with no monitor plugged
  in. (On the NUC this depends on the firmware setting up a framebuffer without a monitor;
  see "Open points".)

### Files

| File | What it does |
|---|---|
| `/usr/local/sbin/hydra-rdp` | `on`, `off`, `status`, `autologin on/off` (run with sudo) |
| `/usr/local/libexec/hydra-rdp-session` | started at login by `/etc/xdg/autostart/hydra-rdp.desktop`: when RDP is on for this user, keeps the gate and krdpserver running; log in `$XDG_RUNTIME_DIR/hydra-rdp.log`, krdpserver's own output in `$XDG_RUNTIME_DIR/hydra-rdp-krdp.log` |
| `/usr/local/libexec/hydra-rdp-gate` | the private-address relay on port 3389 |
| `/etc/xdg/plasma-workspace/env/hydra-rdp.sh` | OpenGL compositing for the RDP user's sessions |
| `/etc/xdg/plasma-workspace/shutdown/hydra-rdp-stop.sh` | stops the server and gate at logout |
| `/etc/hydra/rdp/{enabled,user,port}` | the settings (`enabled` present = on) |
| `~USER/.local/share/hydra-rdp/rdp.{crt,key}` | this computer's RDP certificate |
| `~USER/.config/krdpserverrc` | KRdp's own settings (system user login on) |
| `/usr/local/share/applications/org.kde.krdp-server.desktop` | lets KRdp register with the portal under its own app ID |

The KRdp settings page (System Settings > Remote Desktop) is hidden: it would start KRdp
through systemd, which Hydra does not have, and could make it listen on all addresses.

## Installing

`tools/rdp/` in the source tree. On a build machine:

```
# once, as root in an Ubuntu 26.04 root with deb-src lines (installs krdp's build deps):
bash tools/rdp/krdp/build-krdp.sh WORK_DIR OUT_DIR   # -> krdp_6.6.4-0ubuntu1hydra4_amd64.deb
KRDP_DEB=OUT_DIR/krdp_6.6.4-0ubuntu1hydra4_amd64.deb bash tools/rdp/make-payload.sh [PAYLOAD_DIR]
                                         # -> hydra-rdp-files.tar.gz + .sha256 (default scratch/)
```

Copy the payload, its `.sha256` and `install-rdp.sh` to the Hydra computer, then:

```
sudo bash install-rdp.sh hydra-rdp-files.tar.gz "$(cut -d' ' -f1 hydra-rdp-files.tar.gz.sha256)"
```

It installs `krdp` and its dependencies (with `openssl`, `iproute2`, `libglib2.0-bin`) from
APT, checks the payload's hash, replaces `krdp` with Hydra's package from the payload and holds
it, copies the files and ends with `HYDRA-RDP OK`. Nothing is turned on. Running it again is
safe.

## Using it

### Turn it on (once)

On the Hydra computer, as the user whose desktop you want (in Konsole, or over ssh):

```
sudo hydra-rdp on            # or: sudo hydra-rdp on USER  [--port N]
```

It prints the addresses to connect to and the certificate's SHA-256 fingerprint. The user
needs a password (`passwd`). If the user's desktop already draws with OpenGL it can be reached
at once; otherwise `hydra-rdp on` says so, and the user must **log out and in again** (or
restart) once.

The user must be logged in for the desktop to be reachable: RDP shares a running desktop,
it does not log anyone in. For a computer without a screen, see "Autologin" below.

### Connect from Windows

1. Start **Remote Desktop Connection** (Start menu, or `Win+R`, `mstsc`).
2. Computer: the Hydra computer's address, for example `192.168.1.50` (add `:PORT` if you
   chose another port). Click **Connect**.
3. User name: the Hydra user name, password: that user's password. (If Windows suggests
   `PC\name` or a Microsoft account, choose "More choices" > "Use a different account".)
4. Windows warns that "the identity of the remote computer cannot be verified". Click
   **View certificate** and compare the SHA-256 fingerprint with the one
   `hydra-rdp status` prints on the Hydra computer. If they match, tick "Don't ask me again
   for connections to this computer" and click **Yes**.
5. The Hydra desktop does not ask "Remote Control: allow …?": `hydra-rdp-session` allows KRdp
   (app ID `org.kde.krdp-server`, nothing else) ahead of time; `hydra-rdp off` takes it back.
6. If the screen is locked (it locks itself after a while), unlock it with the password.

KRdp does not offer NLA (Network Level Authentication), so Windows asks for the password
after the connection is made, inside the TLS channel; mstsc does this by itself. Only if your
Windows is set by policy to require NLA for outgoing connections does mstsc refuse; then save
the connection as a `.rdp` file and add the line `enablecredsspsupport:i:0`.

### Disconnect

Close the Remote Desktop window (or Start > Disconnect in mstsc's top bar). The desktop keeps
running on the Hydra computer, so you can connect again later and find it as you left it.

### Turn it off

```
sudo hydra-rdp off
```

Port 3389 closes at once, the server stops, a connected client is dropped and KRdp's advance
permission is taken back. Autologin, if it was on, goes too (with the screen locker settings
as they were before). At the next login the desktop draws as before. `hydra-rdp status` shows whether it is on and whether anything listens.
To remove it completely, also `sudo apt-mark unhold krdp; sudo apt remove krdp` and delete `/usr/local/sbin/hydra-rdp`,
`/usr/local/libexec/hydra-rdp-*`, `/etc/xdg/autostart/hydra-rdp.desktop`,
`/etc/xdg/plasma-workspace/env/hydra-rdp.sh`,
`/etc/xdg/plasma-workspace/shutdown/hydra-rdp-stop.sh`,
`/usr/local/share/applications/{org.kde.krdp-server,kcm_krdpserver}.desktop` and `/etc/hydra/rdp`.

### Autologin (computer without a screen)

With no one at the computer, no one logs in at the SDDM screen, so there is no desktop to
share. `sudo hydra-rdp autologin on` makes SDDM log the RDP user in at boot and lock the
screen at once (`kscreenlockerrc` LockOnStart): whoever connects, or sits at the screen,
needs the password to unlock. `sudo hydra-rdp autologin off` undoes it: the SDDM setting goes
and the screen locker's LockOnStart and Autolock are put back as they were (saved in
`/etc/hydra/rdp/autologin-saved`). `autologin on` refuses an account without a password;
`hydra-rdp off`, and `hydra-rdp on` for another user, turn autologin off as well.

This changes how the computer starts, so it is not turned on by the installer, and it is for
the owner to decide. While the desktop is locked, the remote user sees the lock screen and
needs the password, like someone at the computer. Without autologin, the user has to log in at
the computer (or restart it and log in) before connecting.

## Security summary

| Requirement | How |
|---|---|
| Off until turned on | inactive without `/etc/hydra/rdp/enabled`; KRdp's own autostart (systemd) unused |
| Private networks only | KRdp bound to 127.0.0.1; the gate checks every source address |
| Password | PAM login of the desktop's own user; accounts without a password are refused by `hydra-rdp on` |
| No guest | one account, the desktop owner; KRdp's extra users list is cleared |
| TLS | always; per-computer certificate; fingerprint shown by `hydra-rdp status` |
| Password guessing | 20 new connections a minute, 4 passed on and 8 waiting at once per address (IPv6 per /64); silent clients dropped after 20 s; PAM's own delay |
| Remote control without asking | only KRdp's app ID is allowed in advance, only while RDP is on |
| Turning it off | `sudo hydra-rdp off` |

**Do not forward port 3389 (or the port you chose) on your router to the Hydra computer.**
The gate refuses public addresses, but a router that forwards with address translation can
make outside connections look as if they came from inside (from the router's own private
address). To reach the desktop from outside your home, use a VPN into your network instead.

Other users of the same Hydra computer can reach KRdp's inner port on 127.0.0.1 without the
gate's limits; they still need the owner's password, and TLS applies.

Not covered: someone on the same private network who knows the password can connect, and
the self-signed certificate must be checked by hand the first time. Remote desktop also
shows the session to the remote user, and while connected, what happens on the Hydra
screen is visible there too (it is the same desktop).

Any program of the user's own could register with the portal under KRdp's app ID and so get
remote control without being asked (the same holds on other Linux desktops with KRdp turned
on): the permission matters only against sandboxed (Flatpak) programs.

## Speed

Measured in QEMU (2 virtual CPUs, KWin on llvmpipe, 1280x800): an idle desktop sends frames
only when something changes; a terminal printing 50 lines a second came at about 6 frames a
second with both CPUs busy (KWin's llvmpipe compositing about half, KRdp's x264 about a
fifth). Typing, clicking and window work are usable; video is not. A computer with more
cores, or a working GPU driver for KWin, does better.

## Testing (developers)

`python tools/rdp/test/test_gate.py` (address rules, address keys, rate and connection
limits, first-bytes timeout, keepalive, relay);
`tools/rdp/krdp/build-krdp.sh` runs `test_eiconnection.cpp` (coordinate mapping). In QEMU: the
guest's port 3389 forwarded to the host, FreeRDP 3 built with H.264 (Ubuntu's `xfreerdp3` has
no H.264 and KRdp needs it): `xfreerdp /v:HOST:PORT /u:USER /p:PASS /sec:tls /gfx:AVC420`.

## Open points

* The NUC without a monitor: whether the firmware sets up a framebuffer (and so Hydra's
  display gets a mode) with nothing plugged in; a dummy HDMI plug is the fallback.
* KWin with Intel's GL driver (crocus on the NUC's Haswell) instead of llvmpipe, for speed.
* No NLA (KRdp 6.6 offers TLS only); no sound; one client at a time.
* If PipeWire dies, screen sharing needs a new login.
