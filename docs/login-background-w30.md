# The lock screen's background at boot (wave 30, group 30-D, part 2)

Follows docs/nuc-fixes-w29.md section 5. The NUC starts with SDDM's autologin and a locked
session (`LockOnStart=true`, needed by remote desktop), so the first picture at boot is the
screen locker's (`kscreenlocker_greet`), drawn on the processor (Mesa's llvmpipe: there is no
render node on Hydra yet). On the NUC it took about 10 s.

## What the locker draws (Plasma 6.6 in the pool)

- The lock screen is the shell package's `lockscreen/LockScreenUi.qml`
  (`/usr/share/plasma/shells/org.kde.plasma.desktop/contents/lockscreen/`), its background
  `org.kde.breeze.components/WallpaperFader.qml`: the wallpaper plugin's item, through a
  `FastBlur` (radius 50 x factor; factor 0 while the prompt is hidden, so no blur at the first
  picture) and a full-screen colour `ShaderEffect`. The lock screen's own settings
  (`config.xml`) are only `alwaysShowClock`, `hideClockWhenIdle`, `showMediaControls`.
- The wallpaper is `[Greeter] WallpaperPlugin` (default `org.kde.image`) with the default
  wallpaper package **Next**. Ubuntu's Next ships only `1440x2960.png`, `5120x2880.png` (8 MB)
  and `7680x2160.png` (9.5 MB): there is no 1920x1080 picture, so on the NUC's screen the
  image wallpaper takes the 5120x2880 PNG (nearest shape), decodes 14.7 Mpixels and scales
  them down, in the locker and again in plasmashell for the desktop, at every start, while
  the whole desktop starts beside them.

## The fix: pictures of the screen's size in the wallpaper packages

`tools/remote/w30d-login-background.sh` (root; `install`, `undo`, `status`; sizes as
arguments, default `1920x1080`): for Next and every wallpaper package a user's
`kscreenlockerrc` or desktop configuration names, it scales the package's picture of the
nearest shape once with the pool's own Qt (python3-pyqt6, `QImage`, smooth, cropped to the
middle like the wallpaper's own "scaled and cropped") and writes it as `WxH.png` beside the
package's pictures. Plasma's image wallpaper then picks the exact size for that screen: the
same picture, nothing decoded at 5K. Idempotent (an existing `WxH.*` is left alone), the files
it made are listed in `/var/lib/hydra/w30d-login-background.files` for `undo`. The lock's
security is unchanged (no setting of kscreenlocker or SDDM is touched; LockOnStart stays on).

Root never runs, follows or blocks on anything a user planted (reviews 1-2): the script
leaves the caller's directory (`cd /`) and runs python3 isolated (`-I`: no working directory
or user site-packages on its path, no PYTHON* variables); users' configuration files are read
only when plain files (no link, FIFO or device), at most 1 MiB each and within 5 s; a package
named in a user's configuration is
resolved (`realpath`) and used only when it lies under `/usr/share/wallpapers` in directories
owned by root that nobody else can write (a user's own wallpaper elsewhere is skipped, and
the script says so); the picture is scaled into a fresh `mktemp -d` directory inside that
root-owned package and moved into place with `mv -n` (a rename, which never writes through a
link, and never over a file that appeared meanwhile); `undo` removes only plain files of the
list whose real path is a `WxH.png` in a package under `/usr/share/wallpapers`. Test:
`tests/latescreen/bg-test.sh` (WSL root, scratch tree, 20 checks: a link appearing at the
target before the move, a user path, spaces, packages of another owner or group/other-writable,
a linked `contents/images`, a link out of the wallpaper directory, redirected list entries,
PyQt6 planted in the working directory and the user site-packages, a FIFO and `/dev/zero` as
configuration).
The desktop's wallpaper (plasmashell) gets the same picture, so the desktop after the unlock
is cheaper too.

## Measured (VM, `tools/lxbench/greeter.sh`, 1920x1080 GOP, 2 CPUs, KVM, NOPROF=1)

A 1920x1080 screen in QEMU: `HYDRA_QEMU_EXTRA="-global VGA.xres=1920 -global VGA.yres=1080"`
(OVMF takes the std VGA's EDID size). The host was busy throughout (another group's VM and
builds: load 1.5-3.4 on 12 threads). New greeter.sh cases: `BG=lock-fast` (the NUC's start
plus this script) and `BG=lock-color` (the locker's background a plain colour, for the floor);
`GWAIT` (default 40 s for the lock cases): the set-up's `sudo` waits for the VM's host-name
lookup, and with greeter.sh's old 6 s the next commands' keys were lost (the first two
`lock-fast` and one `lock` run did not start the desktop at all: not counted).

| run | lock screen's picture (s after `linux plasma`) | locker started (s) | its start to its picture | locker CPU at ~77 s after its start (user + system) |
|---|---|---|---|---|
| lock 1 (as the NUC) | 45.3 | ? (not logged) | ? | 31.7 + 1.6 s |
| lock 3 | 46.0 | 13.0 | 33.0 s | 29.8 + 2.0 s |
| lock 4 | 40.7 | 13.0 | 27.7 s | 29.9 + 2.3 s |
| lock 2 | not within the ~75 s of frames | 34.5 (a slow run) | > 40 s | 28.3 + 4.5 s (at 50 s) |
| **lock-fast 1** | **23.5** | 11.2 | **12.3 s** | 25.3 + 1.6 s |
| **lock-fast 2** | **29.4** | 13.2 | **16.2 s** | 25.1 + 1.8 s |
| **lock-fast 3** | **29.3** | 13.6 | **15.7 s** | 23.2 + 1.4 s |

Mean: 44.0 s -> 27.4 s after `linux plasma` (-38 %); from the locker's start to its picture
31 s -> 15 s (about half); the locker's CPU about 6 s less. On the NUC (10 s, faster
processor, same software drawing) the expected effect is the same share: the picture in
roughly 5 s instead of 10 s; only the NUC can say.

Tried and not taken:
- **A plain-colour lock background** (`lock-color`, 1 run): the picture has only the clock on
  a colour (53 colours, below greeter.py's picture threshold), settled at 42.6 s: no faster
  than the pre-scaled picture in that run, and it changes what the user sees. Rejected.
- **`QT_QUICK_BACKEND=software`** (29-N: 72.9 s vs 53.7 s for the whole session): slower;
  for the locker alone it cannot be set (kscreenlocker starts the greeter itself, with the
  session's environment). Not repeated.
- **No blur / other lock-screen settings:** the blur is not drawn at the first picture
  (factor 0 until the prompt shows), and the lock screen has no setting for it; hiding the
  clock would change the screen. Not changed.

Still open (not this wave): after its picture the locker keeps using about a third of a CPU
in the VM (its CPU grows from ~13 s at the picture to 25-32 s a minute later) beside the
desktop's start; the remaining ~12-15 s are the locker's QML start and llvmpipe's drawing.
The real fix stays GPU rendering for Mesa (a render node, docs/intel-render-design.md).

## On the NUC (over SSH; the user only watches the screen)

```
scp tools/remote/w30d-login-background.sh tools/remote/w29n-login-measure.sh USER@HOST:
ssh USER@HOST 'sudo bash w30d-login-background.sh install 1920x1080 && sudo bash w30d-login-background.sh status'
#   expect: made /usr/share/wallpapers/Next/contents/images/1920x1080.png (1920x1080 from 5120x2880, ~1.3 MB)
ssh USER@HOST 'sudo reboot'
# (the user, at the screen: the time from the black screen to the lock screen's picture;
#  the picture is the same as before)
# right after the boot, before anyone unlocks:
ssh USER@HOST 'sudo bash w29n-login-measure.sh' > w30d-nuc-measure.txt
#   compare kscreenlocker_g's "CPU" and start with docs/nuc-fixes-w29.md's boot 009 numbers;
#   the wallpaper line lists 1920x1080.png in Next's pictures
# undo (back to the package's own pictures):
ssh USER@HOST 'sudo bash w30d-login-background.sh undo'
```

A different monitor size: `install 2560x1440` (several sizes may be given). A package update
of the wallpaper does not remove the added picture (it is not the package's file); `undo`
does.
