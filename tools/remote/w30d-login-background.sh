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
# (W30D_* only for tests/latescreen/bg-test.sh, which runs this on a scratch tree)
LIST=${W30D_LIST:-/var/lib/hydra/w30d-login-background.files}
WP=${W30D_WP:-/usr/share/wallpapers}
HOMES=${W30D_HOMES:-/home}
ETC=${W30D_ETC:-/etc}
MODE=${1:-install}
[ $# -gt 0 ] && shift
SIZES=${*:-1920x1080}
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
# (review 2) Out of the caller's directory (over SSH: the user's home): nothing of theirs on
# Python's path. Every path below is absolute; python3 runs isolated (-I: no script or
# working directory on sys.path, no user site-packages, no PYTHON* variables).
cd / || exit 1

# Only root-owned packages under /usr/share/wallpapers are touched (review 1): the paths come
# from user-writable configuration (Image= lines), so a path is resolved (realpath) and must
# lie under the real $WP, in a directory owned by root that nobody else can write; a user's
# own wallpaper elsewhere is skipped and said so. Root then only ever reads root's pictures
# and writes into root's directories.
RWP=$(realpath -e "$WP" 2>/dev/null) || { echo "no $WP"; exit 1; }
[ -L "$LIST" ] && { echo "$LIST is a symbolic link: refusing"; exit 1; }

# A directory root may write into: real, owned by root, not group- or other-writable
root_dir() { # DIR
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    local st
    st=$(stat -c '%u %a' -- "$1") || return 1
    [ "${st%% *}" = 0 ] || return 1
    local m=${st##* }
    m=${m: -2}
    case ${m:0:1}${m:1:1} in *[2367]*) return 1 ;; esac
    return 0
}

# (review 2) Lines matching PATTERN of configuration files users may plant anything at: only
# plain files (no link, FIFO or device: a FIFO would hang root, /dev/zero eat its memory),
# at most 1 MiB of each, and never longer than 5 s
conf_read() { # PATTERN FILE...
    local pat=$1 f
    shift
    for f in "$@"; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        timeout 5 head -c 1048576 -- "$f" 2>/dev/null | grep -a -h -- "$pat"
    done
}

# The wallpaper packages in use: Next (Plasma's default, the locker's when kscreenlockerrc
# names none) and every package named in a user's kscreenlockerrc or desktop configuration;
# one real path per line (spaces kept)
packages() {
    {
        echo "$WP/Next"
        conf_read '^Image=' "$HOMES"/*/.config/kscreenlockerrc "$HOMES"/*/.config/plasma-org.kde.plasma.desktop-appletsrc "$ETC"/xdg/kscreenlockerrc \
            | cut -d= -f2- | sed 's|^file://||; s|/$||'
    } | while IFS= read -r p; do
        [ -n "$p" ] || continue
        rp=$(realpath -e -- "$p" 2>/dev/null) || continue
        case $rp in
        "$RWP"/*) ;;
        *) echo "skipped (not a system wallpaper under $WP): $p" >&2; continue ;;
        esac
        [ -d "$rp/contents/images" ] || continue
        if root_dir "$rp" && root_dir "$rp/contents" && root_dir "$rp/contents/images"; then
            echo "$rp"
        else
            echo "skipped (not owned by root alone): $rp" >&2
        fi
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

scale() { # SRC OUT W H: cover-scale (keep the aspect, crop the middle) with Qt, smooth; OUT
          # is a new file in a directory only root can reach
    if [ "${W30D_FAKE_SCALE:-}" = 1 ]; then cp -- "$1" "$2" && chmod 644 "$2"; return; fi
    QT_QPA_PLATFORM=offscreen python3 -I - "$@" <<'EOP'
import os, sys
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QGuiApplication, QImage
app = QGuiApplication([])
src, out, w, h = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
im = QImage(src)
if im.isNull():
    sys.exit("cannot read " + src)
s = im.scaled(w, h, Qt.AspectRatioMode.KeepAspectRatioByExpanding, Qt.TransformationMode.SmoothTransformation)
s = s.copy((s.width() - w) // 2, (s.height() - h) // 2, w, h).convertToFormat(QImage.Format.Format_RGB32)
if not s.save(out, "PNG", 1):
    sys.exit("cannot write " + out)
os.chmod(out, 0o644)
print("scaled %dx%d from %dx%d (%d bytes)" % (w, h, im.width(), im.height(), os.path.getsize(out)))
EOP
}

case $MODE in
install)
    # (run in the tests' fake mode too, where its answer does not count: tests/latescreen/bg-test.sh
    # checks that a planted PyQt6 is not imported)
    if ! python3 -I -c 'import PyQt6.QtGui' 2>/dev/null && [ "${W30D_FAKE_SCALE:-}" != 1 ]; then
        echo "python3 with PyQt6 is needed (apt-get install python3-pyqt6)"
        exit 1
    fi
    mkdir -p "$(dirname "$LIST")"
    touch "$LIST"
    packages | while IFS= read -r p; do
        img="$p/contents/images"
        for sz in $SIZES; do
            case $sz in [0-9]*x[0-9]*) ;; *) echo "bad size $sz"; continue ;; esac
            w=${sz%x*}; h=${sz#*x}
            src=$(source_for "$p" "$w" "$h")
            [ -n "$src" ] || { echo "$p: no WxH picture: left alone"; continue; }
            if ls "$img" | grep -q "^${w}x${h}\."; then
                echo "$p: ${w}x${h} already there: left alone"
                continue
            fi
            [ -f "$img/$src" ] && [ ! -L "$img/$src" ] || { echo "$p: $src is not a plain file: left alone"; continue; }
            dst="$img/${w}x${h}.png"
            # A private directory beside the target (same file system: the rename below is a
            # rename(2), which replaces nothing a link points to), made by root in root's
            # directory; mv -n never overwrites what is there meanwhile (also no link)
            tmpd=$(mktemp -d "$img/.w30d.XXXXXX") || { echo "$p: no temporary directory"; continue; }
            if scale "$img/$src" "$tmpd/out.png" "$w" "$h"; then
                if [ -e "$dst" ] || [ -L "$dst" ]; then
                    echo "$dst appeared meanwhile: left alone"
                else
                    # (W30D_TEST_PLANT: the tests' stand-in for a link that appears right here)
                    [ -n "${W30D_TEST_PLANT:-}" ] && ln -s -- "$W30D_TEST_PLANT" "$dst"
                    mv -n -T -- "$tmpd/out.png" "$dst" 2>/dev/null
                    if [ -f "$dst" ] && [ ! -L "$dst" ] && [ ! -e "$tmpd/out.png" ]; then
                        echo "made $dst"
                        grep -qxF -- "$dst" "$LIST" || printf '%s\n' "$dst" >> "$LIST"
                    else
                        echo "$dst appeared meanwhile: not replaced"
                    fi
                fi
            fi
            rm -rf -- "$tmpd"
        done
    done
    echo "done: the next start's lock screen and desktop use the pictures of the screen's size"
    ;;
undo)
    [ -f "$LIST" ] || { echo "nothing to undo"; exit 0; }
    # Only plain files under the real $WP, as listed (each resolved first: a list entry or
    # a directory on its way swapped for a link cannot send rm elsewhere)
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        rp=$(realpath -e -- "$f" 2>/dev/null) || { echo "gone already: $f"; continue; }
        case $rp in
        "$RWP"/*/contents/images/[0-9]*x[0-9]*.png) ;;
        *) echo "not removed (not a picture of this script's under $WP): $f"; continue ;;
        esac
        if [ "$rp" = "$f" ] && [ -f "$rp" ] && [ ! -L "$rp" ] && root_dir "$(dirname -- "$rp")"; then
            rm -f -- "$rp" && echo "removed $rp"
        else
            echo "not removed (a link or not a plain file): $f"
        fi
    done < "$LIST"
    rm -f -- "$LIST"
    ;;
status)
    packages | while IFS= read -r p; do echo "$p: $(ls "$p/contents/images" | tr '\n' ' ')"; done
    echo "made by this script: $(tr '\n' ' ' < "$LIST" 2>/dev/null)"
    conf_read '' "$HOMES"/*/.config/kscreenlockerrc | grep -a -A3 -i '^\[Daemon\]' | sed 's/^/  kscreenlockerrc: /'
    ;;
*)
    echo "usage: $0 [install|undo|status] [WxH...]"; exit 2
    ;;
esac
