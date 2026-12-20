# Pointer diagnostics: the password field's eye button (wave 22, group 22-E)

**Report (NUC, 2026-12-19/20):** in KDE's unlock dialog for a BitLocker stick (soliduiserver's
`KPasswordDialog`, opened from the Device Notifier or Dolphin, retried after wrong passwords),
the eye button at the right end of the password field did not react: over it the pointer
showed the text I-beam, and a click did nothing. The NUC ran trial kernel 0efee921 (wave 20),
at its own screen and mouse, KWin in software (QPainter).

## What was tested in the VM (af232e91, wave 21)

All of these work in the VM: the arrow appears over the eye and a click shows the text, a
second click hides it again.

| Dialog | Client | Pointer | Compositing |
|---|---|---|---|
| `kdialog --password` (the same `KPasswordDialog`) | Wayland | USB tablet (absolute), USB mouse (relative) | QPainter |
| `kdialog --password` | X11 through Xwayland (`QT_QPA_PLATFORM=xcb`) | tablet | QPainter |
| soliduiserver's unlock dialog, opened from Dolphin's Places | Wayland (kded6) | tablet | QPainter and OpenGL (llvmpipe) |
| the same, opened by KDE's automounter on plug-in (the Device Notifier popup over it, then closed) | Wayland | tablet | QPainter |
| the same, shown again after a wrong password | Wayland | tablet, USB mouse | OpenGL |

Not tried: 1920x1080. The VM's std VGA offers 1280x800 only, and the NUC runs at scale 1
(`scratch/nuc_desk.png`), so Qt works in the same logical coordinates.

The pointer path is the same on the NUC and in the VM. A USB mouse goes through usb-driver
(boot protocol) and input-server's relative device (event1); KWin reads it through libinput.
The display server draws the cursor itself on both: the Intel display path has no cursor
plane. One thing looked like the bug but was not: a pointer resting at the top edge of the
field, just above the eye, gets the I-beam (the client log shows y = 105..107.5 in the
surface, while the button starts at about y = 108), the same as on Linux.

## Recording it on the NUC: `tools/inputdiag/`

- `eye-diag.sh [kdialog|kded] [SECONDS]` (root, while the user is at the desktop) records for
  SECONDS (default 90):
  - the pointer devices' events, as KWin reads them (`evrec.py`: motion and buttons; keys
    are never recorded);
  - the dialog's Wayland traffic (`WAYLAND_DEBUG=client`, with `wl_keyboard` and text-input
    lines dropped, so the typed text is not in the log): the enter, motion and button events
    the client receives, and the cursor shapes it asks for (`wp_cursor_shape_v1`;
    shape 9 = text, 1 = default arrow);
  - a screen picture with the cursor (`hydra-shot`) every 2 s;
  - `kscreen-doctor -o`, `/proc/bus/input/devices`, KWin's support information, and
    `kcminputrc`.

  `kdialog` opens a test dialog. `kded` restarts kded6 with the log on, so the real unlock
  dialog is recorded, then starts it again without the log.
- `eye-summary.py DIR` prints the timeline: enter and leave, the position before every
  cursor change and every button, and the device's buttons for comparison.
- `nuc-eye-diag.sh HOST [kdialog|kded] [SECONDS]` (WSL, `tools/remote/nuc-run.sh`'s key
  options) copies the tools to the machine, runs them, and fetches the result into
  `scratch/eye-diag-HOST/`.

How to read the result:
- The client gets motion at the eye's position but asks for `text` there, and the clicks
  arrive: Qt's own hit test is wrong (geometry or scale). Compare the positions with the
  screenshots: on screen, x = window x + surface x, and y = window y + title bar + surface y.
- The device shows motion and buttons, but the client gets no motion while the pointer is
  over the eye, or no button: the events are lost between the device and the client
  (KWin, input-server).
- The client gets the button at a stale position (many device moves, few client moves):
  events are delayed or merged.

## VM regression test

`tools/inputdiag/eye-vm-test.sh` (WSL, root, one VM slot, about 14 minutes) boots the tree into
KDE and opens `kdialog --password` twice from the Hydra console, as the desktop user with
plasmashell's environment: first as a Wayland client, then as an X11 client through Xwayland
(which places the dialog elsewhere). Each time it types "abc", moves the pointer into the
text, then onto the eye, and clicks the eye twice. `eye_check.py` checks the screens: an
I-beam in the text, an arrow over the eye, the text shown after the first click, dots again
after the second. It prints `EYE-TEST OK|FAIL`; the screens go to `scratch/eyetest-*.png`.
Steps typed into the harness (`hydra_run.py` without `--control`) end with Enter, so the
test types the letters key by key, and waits while QEMU types the long console line.
