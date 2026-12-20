#!/bin/bash
# Hydra USB sticks on plug-in (wave 21, group 21-U): when a stick (or memory card) is
# plugged in, an encrypted one (BitLocker, LUKS) asks for its password by itself and a plain
# one is mounted; then the file manager opens on it. Internal disks are never mounted or
# opened. Run as root inside Hydra's Ubuntu root; safe to run again. Writes system-wide
# defaults only (every user, new and existing; a user's own settings win):
#
#   /etc/xdg/kded_device_automounterrc  KDE's automounter (kded module device_automounter):
#       on, mount removable media when attached, also never-seen ones; not at login
#       (System Settings > Disks & Devices > Device Auto-Mount switches it per user)
#   /etc/xdg/kded5rc  [Module-device_automounter] autoload[$i]=true: the module is loaded
#       for every user. (The module unloads itself when automounting is off and then writes
#       autoload=false into the user's own kded5rc, which is why the pool's existing users
#       had it off; the [$i] mark makes the system value win. Switching automounting off in
#       System Settings still works: the module then unloads itself at each login.)
#   /usr/local/bin/hydra-media-open + /etc/xdg/autostart/hydra-media-open.desktop  opens the
#       file manager on a stick mounted within 3 minutes of being plugged in (KDE has no
#       such switch); hydra-media-openrc [General] OpenFileManager=false turns only that off
#   /etc/xdg/hydra-media-openrc  that switch, on
#
# Usage: bash install-automount.sh [--remove]   (from the directory holding hydra-media-open)
# The last line is HYDRA-AUTOMOUNT OK (or FAILED with the reason).
set -u
umask 022
fail() { echo "HYDRA-AUTOMOUNT FAILED ($*)"; exit 1; }
[ "$(id -u)" = 0 ] || fail "not root"
HERE=$(cd "$(dirname "$0")" && pwd)
MARK="# Hydra (21-U, tools/automount/install-automount.sh)"
# Files this script wrote start with $MARK (the helper: its own header); an admin's own file
# in their place is kept, never overwritten or removed (review 1, M3).
# ours FILE: absent, or carries the mark; or the helper itself; or the autostart entry the
# first version of this script wrote (no mark yet: its Exec and Comment lines identify it)
ours() { [ ! -e "$1" ] || head -n1 "$1" | grep -qF "$MARK" \
    || { [ "$1" = /usr/local/bin/hydra-media-open ] && grep -q "group 21-U" "$1"; } \
    || { [ "$1" = /etc/xdg/autostart/hydra-media-open.desktop ] && grep -qx "Exec=/usr/local/bin/hydra-media-open" "$1" \
         && grep -qF "when it is plugged in (Hydra)" "$1"; }; }
put() { # put FILE: stdin into FILE unless it is someone else's
    if ours "$1"; then cat > "$1"; else cat > /dev/null; echo "[automount] $1 is not this script's: kept"; fi
}
if [ "${1:-}" = "--remove" ]; then
    for f in /etc/xdg/kded_device_automounterrc /etc/xdg/hydra-media-openrc /usr/local/bin/hydra-media-open \
        /etc/xdg/autostart/hydra-media-open.desktop; do
        if ours "$f"; then rm -f "$f"; else echo "[automount] $f is not this script's: kept"; fi
    done
    if [ -f /etc/xdg/kded5rc ] && grep -q "^$MARK" /etc/xdg/kded5rc; then
        # (only our block: from the mark to the next blank line)
        sed -i "/^$(printf '%s' "$MARK" | sed 's/[][\/.*^$]/\\&/g')/,/^$/d" /etc/xdg/kded5rc
        [ -s /etc/xdg/kded5rc ] || rm -f /etc/xdg/kded5rc
    fi
    echo "HYDRA-AUTOMOUNT OK (removed)"
    exit 0
fi
[ -f "$HERE/hydra-media-open" ] || fail "hydra-media-open not next to this script"
for p in python3 kreadconfig6 xdg-open; do command -v $p >/dev/null || fail "$p missing"; done
python3 -c 'import dbus, dbus.mainloop.glib; from gi.repository import GLib' 2>/dev/null || fail "python3-dbus / python3-gi missing"
# (KDE's module, wherever Qt's plugin directory is)
ls /usr/lib/*/qt6/plugins/kf6/kded/device_automounter.so /usr/lib/qt6/plugins/kf6/kded/device_automounter.so /usr/lib64/qt6/plugins/kf6/kded/device_automounter.so 2>/dev/null | grep -q . \
    || fail "KDE's device_automounter module missing (plasma-desktop)"
mkdir -p /etc/xdg/autostart
put /etc/xdg/kded_device_automounterrc <<EOF
$MARK: mount removable media when they are
# plugged in (an encrypted one asks for its password first), never at login. Each user's own
# ~/.config/kded_device_automounterrc (System Settings > Disks & Devices > Device Auto-Mount)
# overrides this.
[General]
AutomountEnabled=true
AutomountOnLogin=false
AutomountOnPlugin=true
AutomountUnknownDevices=true
EOF
touch /etc/xdg/kded5rc
if ! grep -q "^$MARK" /etc/xdg/kded5rc; then
    [ -s /etc/xdg/kded5rc ] && [ -n "$(tail -c1 /etc/xdg/kded5rc)" ] && echo >> /etc/xdg/kded5rc
    cat >> /etc/xdg/kded5rc <<EOF
$MARK: KDE's automounter is loaded for every user
# (its own settings decide whether it mounts anything).
[Module-device_automounter]
autoload[\$i]=true

EOF
fi
put /etc/xdg/hydra-media-openrc <<EOF
$MARK: open the file manager on a stick
# mounted within 3 minutes of being plugged in. A user's ~/.config/hydra-media-openrc with
# OpenFileManager=false turns it off for that user.
[General]
OpenFileManager=true
EOF
if ours /usr/local/bin/hydra-media-open; then install -m 755 "$HERE/hydra-media-open" /usr/local/bin/hydra-media-open; else echo "[automount] /usr/local/bin/hydra-media-open is not this script's: kept"; fi
put /etc/xdg/autostart/hydra-media-open.desktop <<EOF
$MARK
[Desktop Entry]
Type=Application
Name=Open plugged-in drives
Comment=Opens the file manager on a USB stick when it is plugged in (Hydra)
Exec=/usr/local/bin/hydra-media-open
OnlyShowIn=KDE;
NoDisplay=true
X-KDE-autostart-phase=2
EOF
# (compiled to a throw-away file: nothing left next to it)
t=$(mktemp); python3 -c 'import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)' \
    /usr/local/bin/hydra-media-open "$t" 2>/dev/null; rc=$?; rm -f "$t"
[ $rc = 0 ] || fail "hydra-media-open does not compile"
echo "HYDRA-AUTOMOUNT OK"
