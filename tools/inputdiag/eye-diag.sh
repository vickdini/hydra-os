#!/bin/bash
# eye-diag.sh [kdialog|kded] [SECONDS]: records what a password field's eye button receives
# (w22-e, tools/inputdiag; docs/input-diagnostics.md). Run as root (sudo) over SSH while the
# user sits at the desktop. Records, for SECONDS (default 90):
#   - the pointer devices' events as KWin reads them (evrec.py: motion, buttons; never keys)
#   - the dialog's Wayland traffic (WAYLAND_DEBUG=client; wl_keyboard lines dropped, so the
#     typed text is never logged): enter/motion/button as the client gets them, the cursor
#     shapes it asks for
#   - a screen picture (hydra-shot, with the cursor) every 2 seconds
#   - the outputs (kscreen-doctor), the input devices, KWin's input configuration
# kdialog: opens a test password dialog (KPasswordDialog, the same widget as the unlock
#   dialog); the user types anything (not a real password), hovers the eye, clicks it.
# kded: restarts KDE's kded6 with WAYLAND_DEBUG, so the real unlock dialog (soliduiserver)
#   is logged: the user opens the stick from the Device Notifier and tries the eye.
# Output: /tmp/eye-diag.tar.gz (and the directory /tmp/eye-diag); summary: eye-summary.py.
MODE=${1:-kdialog}; SECS=${2:-90}
HERE=$(cd "$(dirname "$0")" && pwd)
O=/tmp/eye-diag; rm -rf $O; mkdir -p $O
P=$(pgrep -o -x plasmashell) || { echo "no plasmashell: nobody is logged in to KDE"; exit 1; }
U=$(stat -c %U /proc/$P)
ENVV=$(tr '\0' '\n' < /proc/$P/environ | grep -E '^(WAYLAND_DISPLAY|XDG_RUNTIME_DIR|DBUS_SESSION_BUS_ADDRESS|DISPLAY|XAUTHORITY|XDG_SESSION_TYPE|XDG_CURRENT_DESKTOP|KDE_FULL_SESSION|QT_[A-Z_]*|XCURSOR_[A-Z]*|KWIN_[A-Z_]*|HOME|LANG)=')
asuser() { sudo -u "$U" env $ENVV "$@"; }
echo "user $U, plasmashell $P, mode $MODE, $SECS s" | tee $O/info.txt
echo "$ENVV" | grep -v DBUS >> $O/info.txt
uname -a >> $O/info.txt
asuser kscreen-doctor -o 2>&1 | sed 's/\x1b\[[0-9;]*m//g' > $O/outputs.txt
cat /proc/bus/input/devices > $O/input-devices.txt 2>&1
asuser qdbus6 org.kde.KWin /KWin org.kde.KWin.supportInformation > $O/kwin-support.txt 2>&1 || asuser qdbus org.kde.KWin /KWin supportInformation > $O/kwin-support.txt 2>&1
cp "$(eval echo ~$U)/.config/kcminputrc" $O/ 2>/dev/null
ls -l /dev/input/ > $O/dev-input.txt
python3 $HERE/evrec.py $SECS /dev/input/event* > $O/evdev.txt 2>&1 &
EVP=$!
( i=0; while [ $i -lt $((SECS / 2)) ]; do hydra-shot $O/shot-$(printf %03d $i).png >/dev/null 2>&1; i=$((i + 1)); sleep 2; done ) &
SHP=$!
filt() { grep --line-buffered -v -E 'wl_keyboard|zwp_text_input|text_input|wp_text_input'; }
case "$MODE" in
kdialog)
  echo "Now: type anything into the dialog (NOT a real password), move the pointer onto the eye, wait 2 s, click it, wait 2 s, click it again, then Cancel."
  date +%s.%N > $O/start.txt
  asuser timeout $SECS env WAYLAND_DEBUG=client QT_LOGGING_RULES='qt.qpa.wayland.cursor=true' kdialog --title "Eye test" --password "Type anything (not a real password), then hover and click the eye" 2>&1 >/dev/null | filt > $O/client.txt
  ;;
kded)
  echo "Now: open the stick from the Device Notifier (or Dolphin), type into the dialog, move the pointer onto the eye, wait 2 s, click it, wait 2 s, click it again."
  asuser kquitapp6 kded6 >/dev/null 2>&1 || pkill -u "$U" -x kded6; sleep 2
  date +%s.%N > $O/start.txt
  asuser env WAYLAND_DEBUG=client QT_LOGGING_RULES='qt.qpa.wayland.cursor=true' kded6 2>&1 >/dev/null | filt > $O/client.txt &
  sleep $SECS
  # kded6 goes on without the debug output
  asuser kquitapp6 kded6 >/dev/null 2>&1 || pkill -u "$U" -x kded6; sleep 2
  asuser setsid kded6 >/dev/null 2>&1 < /dev/null &
  ;;
esac
wait $EVP; kill $SHP 2>/dev/null; wait $SHP 2>/dev/null
python3 $HERE/eye-summary.py $O > $O/summary.txt 2>&1
head -60 $O/summary.txt
tar -C /tmp -czf /tmp/eye-diag.tar.gz eye-diag && chmod 644 /tmp/eye-diag.tar.gz
echo "EYE-DIAG DONE: /tmp/eye-diag.tar.gz"
