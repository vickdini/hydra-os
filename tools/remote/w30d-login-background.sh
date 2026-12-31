#!/bin/bash
# w30-d (docs/login-background-w30.md): the lock screen's background at boot, faster.
#
# The NUC starts with SDDM's autologin and a locked session (LockOnStart=true), so the first
# picture is the screen locker's (kscreenlocker_greet), drawn on the processor (llvmpipe:
# Mesa has no render node on Hydra yet). Its background is the Plasma wallpaper package
# "Next", which ships only 1440x2960, 5120x2880 and 7680x2160 pictures: on a 1920x1080
# screen the locker (and plasmashell, for the desktop) decode the 8 MB 5120x2880 PNG and
# scale it down at every start. This script adds pictures of the screen's size to the
# wallpaper packages in use (the same picture, scaled once with Qt, written as WxH.png
# beside the package's own), which the image wallpaper picks for a screen of that size.
# Nothing about the lock changes (LockOnStart, the password, the locker's settings stay).
#
# Run as root (over SSH: sudo bash w30d-login-background.sh [install|undo|status] [WxH...]):
#   install  (default) pictures of the given sizes (default 1920x1080) for every package in
#            use (the locker's and the desktop's wallpaper of every user, and Next, the
#            default); idempotent: a picture already there is left alone
#   undo     removes exactly the pictures this script made (listed in $LIST)
#   status   what is there
# Needs python3 with PyQt6 (in Hydra's pool: kde's own Qt does the scaling).
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LIST=/var/lib/hydra/w30d-login-background.files
WP=/usr/share/wallpapers
MODE=${1:-install}
[ $# -gt 0 ] && shift
SIZES=${*:-1920x1080}
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }

# The wallpaper packages in use: Next (Plasma's default, the locker's when kscreenlockerrc
# names none) and every package or picture named in a user's kscreenlockerrc or desktop
# configuration (only package directories are handled: a single picture file is the user's
# own choice and stays as it is)
packages() {
    {
        echo "$WP/Next"
        grep -h '^Image=' /home/*/.config/kscreenlockerrc /home/*/.config/plasma-org.kde.plasma.desktop-appletsrc /etc/xdg/kscreenlockerrc 2>/dev/null \
            | cut -d= -f2- | sed 's|^file://||; s|/$||'
    } | while read -r p; do
        [ -d "$p/contents/images" ] && echo "$p"
    done | sort -u
}

# The package's picture to scale from for a W x H screen: of its WxH.* files the one whose
# shape is nearest the screen's (as Plasma's own choice for that screen: "Next" at 1920x1080
# is its 5120x2880 picture, not the wider 7680x2160), the largest of those
source_for() { # PKG W H
    ls "$1/contents/images" 2>/dev/null | sed -n 's/^\([0-9]*\)x\([0-9]*\)\.\(png\|jpg\|jpeg\|webp\)$/\1 \2 &/p' \
        | awk -v W="$2" -v H="$3" '{ d = $1 / $2 - W / H; if (d < 0) d = -d; printf "%.4f %d %s\n", d, -$1 * $2, $3 }' \
        | sort -k1,1n -k2,2n | head -1 | cut -d' ' -f3
}

scale() { # SRC DST W H: cover-scale (keep the aspect, crop the middle) with Qt, smooth
    QT_QPA_PLATFORM=offscreen python3 - "$@" <<'EOP'
import sys
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QGuiApplication, QImage
app = QGuiApplication([])
src, dst, w, h = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
im = QImage(src)
if im.isNull():
    sys.exit("cannot read " + src)
s = im.scaled(w, h, Qt.AspectRatioMode.KeepAspectRatioByExpanding, Qt.TransformationMode.SmoothTransformation)
s = s.copy((s.width() - w) // 2, (s.height() - h) // 2, w, h).convertToFormat(QImage.Format.Format_RGB32)
tmp = dst + ".tmp.png"
if not s.save(tmp, "PNG", 1):
    sys.exit("cannot write " + tmp)
import os
os.chmod(tmp, 0o644)
os.replace(tmp, dst)
print("made %s (%dx%d from %dx%d, %d bytes)" % (dst, w, h, im.width(), im.height(), os.path.getsize(dst)))
EOP
}

case $MODE in
install)
    python3 -c 'import PyQt6.QtGui' 2>/dev/null || { echo "python3 with PyQt6 is needed (apt-get install python3-pyqt6)"; exit 1; }
    mkdir -p "$(dirname $LIST)"
    touch $LIST
    for p in $(packages); do
        for sz in $SIZES; do
            w=${sz%x*}; h=${sz#*x}
            src=$(source_for "$p" "$w" "$h")
            [ -n "$src" ] || { echo "$p: no WxH picture: left alone"; continue; }
            if ls "$p/contents/images" | grep -q "^${w}x${h}\."; then
                echo "$p: ${w}x${h} already there: left alone"
                continue
            fi
            dst="$p/contents/images/${w}x${h}.png"
            scale "$p/contents/images/$src" "$dst" "$w" "$h" && { grep -qxF "$dst" $LIST || echo "$dst" >> $LIST; }
        done
    done
    echo "done: the next start's lock screen and desktop use the pictures of the screen's size"
    ;;
undo)
    [ -f $LIST ] || { echo "nothing to undo"; exit 0; }
    while read -r f; do
        [ -n "$f" ] && rm -f -- "$f" && echo "removed $f"
    done < $LIST
    rm -f $LIST
    ;;
status)
    for p in $(packages); do echo "$p: $(ls "$p/contents/images" | tr '\n' ' ')"; done
    echo "made by this script: $(cat $LIST 2>/dev/null | tr '\n' ' ')"
    grep -h -A3 -i '^\[Daemon\]' /home/*/.config/kscreenlockerrc 2>/dev/null | sed 's/^/  kscreenlockerrc: /'
    ;;
*)
    echo "usage: $0 [install|undo|status] [WxH...]"; exit 2
    ;;
esac
