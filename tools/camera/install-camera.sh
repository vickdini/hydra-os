#!/bin/bash
# USB webcams on Hydra (wave 30, group 30-U; docs/uvc.md): the programs that use the
# camera Hydra's video service serves as /dev/video0. The driver itself is in the kernel's
# boot modules (video-server); this script only installs and checks the Linux side. Run as
# root inside Hydra's Ubuntu root (apt needs the network); safe to run again:
#
#   on Hydra (console, terminal or SSH):  sudo bash install-camera.sh [OPTIONS]
#   over SSH:                             ssh USER@HOST sudo bash -s -- [OPTIONS] < install-camera.sh
#
# Options:
#   --check     install nothing: show the camera's node, its udev record, the service's
#               log lines and what v4l2-ctl says
#   --ffmpeg    also install ffmpeg (for `ffmpeg -f v4l2 ...`)
#
# What it does:
#   1. apt-get install --no-install-recommends: v4l-utils (v4l2-ctl), kamoso (KDE's camera
#      program), gstreamer1.0-plugins-good (v4l2src, Kamoso's), gstreamer1.0-pipewire and
#      pipewire's SPA modules (the V4L2 source the desktop portal and Firefox use);
#   2. adds the desktop users (members of "sudo") to "video", as a fallback to the
#      session's own access (hydra-logind gives the active session's user the node, as
#      systemd-logind's uaccess ACL on Ubuntu);
#   3. --check (and after installing): the lines to read.
# The last line is HYDRA-CAMERA OK (or FAILED with the reason).
set -u
umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
fail() { echo "HYDRA-CAMERA FAILED ($*)"; exit 1; }
say() { echo "[camera] $*"; }
# (one function called on the last line: with `bash -s < install-camera.sh` bash has read
# the whole script before anything runs)
main() {
    exec </dev/null
    [ "$(id -u)" = 0 ] || fail "not root"
    command -v apt-get >/dev/null || fail "not an Ubuntu root (no apt-get)"
    MODE=install; FF=0
    for a in "$@"; do
        case $a in
        --check) MODE=check ;;
        --ffmpeg) FF=1 ;;
        *) fail "unknown option $a" ;;
        esac
    done
    if [ $MODE = install ]; then
        PKGS="v4l-utils kamoso gstreamer1.0-plugins-good gstreamer1.0-pipewire libspa-0.2-modules"
        [ $FF = 1 ] && PKGS="$PKGS ffmpeg"
        say "installing $PKGS"
        apt-get update -qq >/dev/null 2>&1 || say "apt-get update failed (installing from the lists there are)"
        apt-get install -y -qq --no-install-recommends $PKGS >/tmp/hydra-camera-apt.log 2>&1 || { tail -5 /tmp/hydra-camera-apt.log; fail "apt-get install"; }
        for u in $(getent group sudo | cut -d: -f4 | tr ',' ' '); do
            id -nG "$u" | grep -qw video || { usermod -aG video "$u" && say "$u added to video"; }
        done
    fi
    say "node: $(ls -l /dev/video0 2>&1)"
    [ -e /run/udev/data/c81:0 ] && say "udev record: $(grep -E '^E:ID_(V4L_CAPABILITIES|V4L_PRODUCT|VENDOR_ID|MODEL_ID|USB_DRIVER)=|^G:' /run/udev/data/c81:0 | tr '\n' ' ')" || say "no udev record c81:0 (no camera announced)"
    say "sysfs: $(readlink /sys/class/video4linux/video0 2>&1)"
    dmesg 2>/dev/null | grep -a 'video-server' | tail -8 | sed 's/^/[camera]   /'
    if command -v v4l2-ctl >/dev/null; then
        v4l2-ctl --list-devices 2>&1 | sed 's/^/[camera]   /'
    fi
    echo "HYDRA-CAMERA OK"
}
main "$@"
