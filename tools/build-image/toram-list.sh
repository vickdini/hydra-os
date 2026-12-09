#!/bin/bash
# wave15 GR: the installer's shared libraries and plugins, for the live stick's install mode
# (zfs-server copies the installer's files into RAM so the stick can be pulled; its own list
# names the programs, this one what they load). Runs inside the Linux system (the live step
# of build-image.sh, through live-inside.sh) and prints one path per line, for
# /opt/hydra-install/toram.list.
#
# The closure: `ldd` of the installer's programs, of every shared object of PyQt6 and of
# Python's lib-dynload, and of the Qt plugins a Qt Widgets program loads (platform, theme,
# style, image formats, icon engines, input contexts, Wayland integrations), plus those
# plugin directories, the GL drivers and the fonts. Paths may repeat (zfs-server skips
# objects it has).
set -u
ML=/usr/lib/x86_64-linux-gnu
QP=$ML/qt6/plugins

progs=(
    /usr/bin/python3 /usr/bin/pkexec /usr/lib/polkit-1/polkit-agent-helper-1
    /usr/sbin/sfdisk /usr/sbin/mkfs.fat /usr/bin/mtools /usr/bin/zstd /usr/bin/efibootmgr
    /usr/bin/lsblk /usr/sbin/blockdev /usr/bin/dbus-send /usr/bin/systemctl
    /usr/bin/bash /usr/bin/dash /usr/bin/env
)
# Directories loaded from as a whole (their files, and what those link to)
dirs=(
    /usr/lib/python3/dist-packages/PyQt6
    /usr/lib/python3.12/lib-dynload
    $QP/platforms $QP/platformthemes $QP/styles $QP/imageformats $QP/iconengines
    $QP/platforminputcontexts $QP/wayland-shell-integration
    $QP/wayland-graphics-integration-client $QP/wayland-decoration-client
    $QP/xcbglintegrations $QP/egldeviceintegrations
    $ML/dri $ML/gbm
)
# Data loaded by those (named as a whole)
data=(
    /usr/share/fonts /etc/fonts /usr/share/fontconfig /var/cache/fontconfig
    /usr/share/X11/xkb /usr/share/zoneinfo /usr/share/polkit-1 /etc/polkit-1
    /usr/lib/locale /usr/share/locale/en /usr/share/icons/hicolor /usr/share/icons/breeze
    /usr/share/qt6/translations /usr/share/glvnd /usr/share/drirc.d /etc/xdg
)

elfs=()
for p in "${progs[@]}"; do
    [ -e "$p" ] && echo "$p" && elfs+=("$p")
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
exit 0
