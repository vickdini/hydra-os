#!/bin/bash
# wave15 GR: the installer's shared libraries and plugins, for the live stick's install mode
# (zfs-server copies the installer's files into RAM so the stick can be pulled; its own list
# names the programs, this one what they load). Runs inside the Linux system (the live step
# of build-image.sh, through live-inside.sh) and prints one path per line, for
# /opt/hydra-install/toram.list.
#
# The closure: `ldd` of the installer's programs, of the PyQt6 modules it imports, of
# Python's lib-dynload, of the Qt plugins a Qt Widgets program loads on the desktop and of
# Mesa's EGL library; plus Python's library, those plugin directories and the data they read.
# Checked against what the running installer maps (scratch run of 2026-12-09: 195 files,
# 377 MiB). Paths may repeat (zfs-server skips objects it has).
#
# It fails (exit 1, nothing printed) if Python's library cannot be found, if the list comes
# out short or if a key entry is missing, so a broken image build does not ship a stick whose
# install mode leaves the installer half in RAM (wave15 GR review).
set -u
ML=/usr/lib/x86_64-linux-gnu
QP=$ML/qt6/plugins

progs=(
    /usr/bin/python3 /usr/bin/pkexec /usr/lib/polkit-1/polkit-agent-helper-1
    /usr/sbin/sfdisk /usr/sbin/mkfs.fat /usr/bin/mtools /usr/bin/zstd /usr/bin/efibootmgr
    /usr/bin/lsblk /usr/sbin/blockdev /usr/bin/dbus-send /usr/bin/systemctl
    /usr/bin/bash /usr/bin/dash /usr/bin/env
    /usr/bin/gdbus /usr/bin/notify-send
)
# Python's own library (the modules it reads, and lib-dynload's extension modules)
PYLIB=$(/usr/bin/python3 -c 'import sysconfig; print(sysconfig.get_paths()["stdlib"])' 2>/dev/null)
if [ -z "$PYLIB" ] || [ ! -d "$PYLIB" ]; then
    echo "toram-list.sh: Python's library was not found" >&2
    exit 1
fi
# Directories loaded from as a whole (their files, and what those link to): PAM's modules
# (pkexec opens a PAM session; strace of 2026-12-09), iconv's converters (mtools converts
# names; without them "Cannot initialize '::'" on the ESP after the pull), and, measured on
# the stick of 2026-12-08 (the files the running installer maps): the Wayland platform, the KDE
# platform theme (KIO and the KF6 libraries), the Breeze style and Mesa's EGL (libgallium,
# libLLVM: 180 MiB of the installer's 377 MiB)
dirs=(
    "$PYLIB/lib-dynload" "$ML/security" "$ML/gconv"
    "$QP/platforms" "$QP/platformthemes" "$QP/styles" "$QP/imageformats" "$QP/iconengines"
    "$QP/platforminputcontexts" "$QP/wayland-shell-integration"
    "$QP/wayland-graphics-integration-client" "$QP/wayland-decoration-client"
)
# Shared objects loaded by name (dlopen: the EGL vendor library of glvnd, gbm's backends)
loaded=("$ML/libEGL_mesa.so.0" "$ML/libGLX_mesa.so.0" "$ML"/gbm/*.so "$ML/libvulkan.so.1" "$ML/libpam_misc.so.0")
# Data read by them (named as a whole): the fonts fontconfig picks (their directories), its
# configuration (and the files /etc/fonts/conf.d links to) and cache, keyboard layouts and
# X11 compose tables, time zones, the C.UTF-8 locale, the live user's KDE settings, font
# cache and Mesa shader cache (its index is mapped: SIGBUS in Mesa's disk$0 thread after the
# pull, in the installer and plasmashell, 2026-12-09). The files the installer opens
# (strace -f, walked to its summary page; pkexec and the helper, scratch runs of 2026-12-09)
# are all in the set; a file read after the pull that is not gets EIO, and KConfig and Qt's
# icon loader then retry forever (wave15 GR)
data=(
    "$PYLIB" /etc/fonts /usr/share/fontconfig /var/cache/fontconfig /usr/share/X11/xkb /usr/share/X11/locale
    /usr/share/zoneinfo /usr/share/polkit-1 /etc/polkit-1 /usr/lib/locale/C.utf8 /usr/share/locale/en
    "$ML/gconv/gconv-modules.cache" /usr/share/glvnd /usr/share/drirc.d /etc/xdg
    /usr/share/mime/mime.cache /usr/share/mime/globs2 /usr/share/mime/magic /usr/share/mime/aliases /usr/share/mime/subclasses
    /home/*/.config /home/*/.cache/fontconfig /home/*/.cache/mesa_shader_cache /usr/lib/pam.d
    # wave25 GL review: what the desktop reads when the stick is pulled (Plasma's look at its
    # .desktop files on the device change: KConfig spun on EIO for
    # /usr/share/applications/org.kde.plasmashell.desktop and the screen froze; with these,
    # 28 MiB, it went on in a VM run of 2026-12-22, docs/live-toram.md)
    /usr/share/applications /usr/share/plasma /usr/share/dbus-1 /usr/share/knotifications6
    /usr/share/kglobalaccel /usr/share/solid /usr/share/kservices6 /usr/share/kservicetypes6 /usr/share/desktop-directories
    $(for f in sans-serif sans-serif:bold monospace; do fc-match -f '%{file}\n' "$f"; done 2>/dev/null | xargs -r -n1 dirname | sort -u)
)

out=$(mktemp)
trap 'rm -f "$out"' EXIT
{
# The icons the installer shows (QIcon.fromTheme: the disk page's drive icons, its refresh
# button; the Breeze style's arrows and clear buttons), each theme's index and caches. They
# are read, not mapped, so the measurement of 2026-12-09 missed them: after the pull the
# installer spun on the disk page with drive-harddisk.svg open (wave15 GR)
for t in /usr/share/icons/breeze /usr/share/icons/breeze-dark /usr/share/icons/hicolor /usr/share/icons/default; do
    [ -d "$t" ] || continue
    for f in "$t"/index.theme "$t"/icon-theme.cache "$t"/*.rcc; do [ -e "$f" ] && echo "$f"; done
    find "$t" \( -name 'drive-*' -o -name 'media-*' -o -name 'view-refresh*' -o -name 'edit-clear*' \
        -o -name 'go-next*' -o -name 'go-previous*' -o -name 'go-up*' -o -name 'go-down*' -o -name 'dialog-*' \
        -o -name 'window-close*' -o -name 'emblem-*' -o -name 'arrow-*' -o -name 'help-*' \
        -o -name 'system-*' -o -name 'computer*' -o -name 'edit-find*' -o -name 'process-*' \) 2>/dev/null |
    while IFS= read -r f; do
        echo "$f"
        r=$(readlink -f "$f") && [ "$r" != "$f" ] && echo "$r"
    done
done

elfs=()
for p in "${progs[@]}"; do
    [ -e "$p" ] && echo "$p" && elfs+=("$p")
done
# PyQt6: the modules the installer imports (QtCore, QtGui, QtWidgets), the live hint's QtDBus
# (its notifications after the pull; w25-l review 2) and sip, not all of
# them (QtWebEngine alone would add hundreds of MiB)
for f in /usr/lib/python3/dist-packages/PyQt6/{QtCore,QtGui,QtWidgets,QtDBus,sip}*.so; do
    [ -e "$f" ] && echo "$f" && elfs+=("$f")
done
for f in "${loaded[@]}"; do
    [ -e "$f" ] && echo "$f" && elfs+=("$f")
done
for d in "${dirs[@]}"; do
    [ -d "$d" ] || continue
    echo "$d"
    while IFS= read -r f; do elfs+=("$f"); done < <(find "$d" -type f -name '*.so*')
done
for d in "${data[@]}"; do
    [ -e "$d" ] && echo "$d"
done
# The shared libraries all of them link to (both the name the loader opens and the file)
for f in "${elfs[@]}"; do
    ldd "$f" 2>/dev/null
done | sed -n 's/.*=> \(\/[^ ]*\) (0x.*/\1/p; s/^[[:space:]]*\(\/[^ ]*\) (0x.*/\1/p' | sort -u | while IFS= read -r l; do
    echo "$l"
    r=$(readlink -f "$l") && [ "$r" != "$l" ] && echo "$r"
done
} > "$out"

# The list must be whole: enough paths, and the installer's key parts in it
n=$(sort -u "$out" | wc -l)
missing=""
for key in /usr/bin/python3 "$PYLIB" /usr/bin/pkexec "$ML/security" "$ML/gconv" "$QP/platforms"         libQt6Core.so libQt6Widgets.so libpam.so libEGL_mesa.so libgallium /usr/share/icons/breeze; do
    grep -q -F -- "$key" "$out" || missing="$missing $key"
done
if [ "$n" -lt 2000 ] || [ -n "$missing" ]; then
    echo "toram-list.sh: the install set is incomplete ($n paths; missing:${missing:- none})" >&2
    exit 1
fi
cat "$out"
exit 0
