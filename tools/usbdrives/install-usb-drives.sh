#!/bin/bash
# Hydra USB drives (wave 16, group 16-M): lets udisks2 (Dolphin, the device notifier,
# udisksctl) mount USB sticks with FAT, exFAT and NTFS. Run as root inside Hydra's Ubuntu
# chroot; safe to run again. The last line is HYDRA-USB-DRIVES OK (or FAILED with the reason).
#
#   bash install-usb-drives.sh [--offline] [--deb FUSEFAT_DEB SHA256]
#
#   --offline  no apt; fails if a package is missing
#   --deb      Hydra's build of fusefat (tools/usbdrives/fusefat/build-fusefat.sh), checked
#              against SHA256 (64 hex digits), installed and held. Needed once: Ubuntu's
#              fusefatfs seeks from the start of a file on every request, so a 1 GiB file
#              takes hours; Hydra's build (version ...hydra1) is linear. Without it (and
#              without it installed already) the script ends FAILED.
#
# Hydra has no FAT, exFAT or NTFS code in its kernel: all three run as FUSE daemons
# (docs/usb-drives.md):
#   vfat  -> /usr/sbin/mount.vfat  -> fusefatfs (package fusefat; ChaN's FatFs)
#   exfat -> /usr/sbin/mount.exfat -> mount.exfat-fuse (package exfat-fuse)
#   ntfs  -> mount.ntfs -> ntfs-3g (package ntfs-3g); udisks is told to use "ntfs", not ntfs3
# and umount helpers (umount.fuseblk, umount.fuseblk.vfat) that wait until the daemon has
# written everything and closed the device, so "Safely remove" returns only when the stick
# may be pulled. Polkit: udisks' own policy already lets the user of the active local
# session mount and unmount removable drives without a password; nothing is loosened.
set -u
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
[ "$(id -u)" = 0 ] || { echo "install-usb-drives: run as root"; echo "HYDRA-USB-DRIVES FAILED (not root)"; exit 1; }
umask 022
say() { echo "[usb-drives] $*"; }
fail() { echo "HYDRA-USB-DRIVES FAILED ($*)"; exit 1; }
OFFLINE=0 DEB= DEBSUM=
while [ $# -gt 0 ]; do
    case $1 in
        --offline) OFFLINE=1 ;;
        --deb) DEB=${2:-}; DEBSUM=${3:-}; shift 2 ;;
        *) fail "unknown argument $1" ;;
    esac
    shift
done
if [ -n "$DEB" ]; then
    [ -f "$DEB" ] || fail "$DEB not found"
    [[ $DEBSUM =~ ^[0-9a-fA-F]{64}$ ]] || fail "--deb needs the package's SHA-256 (64 hex digits)"
    [ "$(sha256sum "$DEB" | cut -d' ' -f1)" = "${DEBSUM,,}" ] || fail "$DEB: SHA-256 differs"
fi

# (w23-u: eject too: udisks2's Eject, which Dolphin's "Safely remove" calls for a stick with
# removable media, runs it; without it the eject failed and the stick stayed powered)
PKGS="udisks2 fuse3 fusefat exfat-fuse ntfs-3g dosfstools exfatprogs eject"
MISSING=
for p in $PKGS; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'ok installed' || MISSING="$MISSING $p"
done
if [ -n "$MISSING" ]; then
    [ $OFFLINE = 1 ] && fail "packages missing:$MISSING"
    say "installing:$MISSING"
    apt-get update -qq || say "apt-get update failed (going on with the lists we have)"
    # shellcheck disable=SC2086
    apt-get install -y -qq --no-install-recommends $MISSING || fail "apt-get install$MISSING"
fi
# Hydra's fusefat (seek hints), held so an update does not replace it
if [ -n "$DEB" ]; then
    NEWV=$(dpkg-deb -f "$DEB" Version)
    if [ "$(dpkg-query -W -f='${Version}' fusefat 2>/dev/null)" != "$NEWV" ]; then
        apt-mark unhold fusefat >/dev/null 2>&1
        dpkg -i "$DEB" >/dev/null || fail "dpkg -i $DEB"
        say "installed fusefat $NEWV"
    fi
fi
case $(dpkg-query -W -f='${Version}' fusefat 2>/dev/null) in
    *hydra*) apt-mark hold fusefat >/dev/null || fail "apt-mark hold fusefat" ;;
    *) fail "fusefat is Ubuntu's build (large files take hours): pass --deb with Hydra's build" ;;
esac
[ -x /usr/bin/fusefatfs ] || fail "/usr/bin/fusefatfs missing"
[ -x /usr/sbin/mount.exfat-fuse ] || fail "/usr/sbin/mount.exfat-fuse missing"
[ -x /usr/bin/ntfs-3g ] || fail "/usr/bin/ntfs-3g missing"

put() { # PATH MODE: writes stdin to PATH when it differs (the mode set either way)
    local t; t=$(mktemp) || fail "mktemp"
    cat > "$t"
    if cmp -s "$t" "$1"; then
        rm -f "$t"
        chmod "$2" "$1" || fail "chmod $2 $1"
        return
    fi
    install -D -m "$2" "$t" "$1" || { rm -f "$t"; fail "install $1"; }
    rm -f "$t"
    say "wrote $1"
}

# --- the mount helpers -------------------------------------------------------------------
put /usr/lib/hydra/usb-mount-opts 0644 <<'EOF'
# Hydra (16-M): option filter shared by mount.vfat and mount.exfat. Sourced.
# hydra_opts OPTS: sets MODE (ro|rw), U, G, UMASK, DMASK, FMASK, FLAGS (nosuid,nodev,...)
hydra_opts() {
    MODE=rw U=0 G=0 UMASK= DMASK= FMASK= FLAGS=
    local o IFS=,
    for o in $1; do
        case $o in
            ro) MODE=ro ;;
            rw) MODE=rw ;;
            uid=*) U=${o#uid=} ;;
            gid=*) G=${o#gid=} ;;
            umask=*) UMASK=${o#umask=} ;;
            dmask=*) DMASK=${o#dmask=} ;;
            fmask=*) FMASK=${o#fmask=} ;;
            nosuid|nodev|noexec|sync|dirsync|noatime|relatime) FLAGS="$FLAGS,$o" ;;
            *) ;;  # vfat/exfat kernel options (shortname, utf8, iocharset, flush, errors, showexec, ...)
        esac
    done
    case $U in ''|*[!0-9]*) U=0 ;; esac
    case $G in ''|*[!0-9]*) G=0 ;; esac
    for v in UMASK DMASK FMASK; do
        case ${!v} in ''|*[!0-7]*) printf -v "$v" '' ;; esac
    done
}
# hydra_parse ARGS...: mount helper arguments (SPEC DIR [-sfnrvw] [-o OPTS] [-t TYPE] [-N NS])
hydra_parse() {
    SPEC=$1 DIR=$2 OPTS=; shift 2
    while [ $# -gt 0 ]; do
        case $1 in
            -o) OPTS="$OPTS,$2"; shift ;;
            -o*) OPTS="$OPTS,${1#-o}" ;;
            -r) OPTS="$OPTS,ro" ;;
            -t|-N) shift ;;
        esac
        shift
    done
    OPTS=${OPTS#,}
}
EOF

put /usr/sbin/mount.vfat 0755 <<'EOF'
#!/bin/bash
# Hydra (16-M): FAT12/16/32 through fusefatfs (ChaN's FatFs), with the owner and mode udisks
# asks for. /usr/sbin/mount.vfat SPEC DIR [-o OPTS] (called by mount(8) for -t vfat).
. /usr/lib/hydra/usb-mount-opts
hydra_parse "$@"
hydra_opts "$OPTS"
# FAT has no owners: everything belongs to uid/gid; files and folders get ~umask (fmask
# when only that is given), like the Linux vfat driver
M=${UMASK:-${FMASK:-022}}
W=rw+; [ "$MODE" = ro ] && W=ro
# (fusefatfs' libfuse refuses relatime, the default anyway; exfat-fuse takes it)
FLAGS=${FLAGS//,relatime/}
# blkdev: a fuseblk mount (as ntfs-3g and exfat-fuse make), which Hydra lists with the
# device's numbers in mountinfo, so udisks (and Dolphin) see the stick as mounted.
# (a comma in the device's name escaped for FUSE's option list)
exec /usr/bin/fusefatfs -o "$W,allow_other,blkdev,uid=$U,gid=$G,umask=$M,fsname=${SPEC//,/\\,},subtype=vfat$FLAGS" "$SPEC" "$DIR"
EOF

put /usr/sbin/mount.exfat 0755 <<'EOF'
#!/bin/bash
# Hydra (16-M): exFAT through exfat-fuse. /usr/sbin/mount.exfat SPEC DIR [-o OPTS]
# (exfat-fuse refuses the kernel driver's options udisks passes, such as iocharset=utf8).
. /usr/lib/hydra/usb-mount-opts
hydra_parse "$@"
hydra_opts "$OPTS"
O="$MODE,uid=$U,gid=$G"
[ -n "$UMASK" ] && O="$O,umask=$UMASK"
[ -n "$DMASK" ] && O="$O,dmask=$DMASK"
[ -n "$FMASK" ] && O="$O,fmask=$FMASK"
exec /usr/sbin/mount.exfat-fuse "$SPEC" "$DIR" -o "$O$FLAGS"
EOF

put /usr/sbin/hydra-usb-umount 0755 <<'EOF'
#!/bin/bash
# Hydra (16-M): umount helper for FUSE file systems on block devices (umount.fuseblk,
# umount.fuseblk.vfat). Hydra's FUSE does not send DESTROY at unmount, so umount alone returns
# before the daemon (ntfs-3g, exfat-fuse, fusefatfs) has written its last metadata and
# closed the device. This unmounts, then waits (at most 120 s) until every daemon serving
# DIR has exited; closing the device sends SYNCHRONIZE CACHE to the stick. Exit 0 only
# when the device may be pulled.
DIR=$1; shift
ARGS=()
while [ $# -gt 0 ]; do
    case $1 in -t|-N) ARGS+=("$1" "$2"); shift ;; *) ARGS+=("$1") ;; esac
    shift
done
D=$(readlink -f -- "$DIR" 2>/dev/null || echo "$DIR")
# the daemons: processes whose arguments name the mount point (before the unmount)
PIDS=()
for p in /proc/[0-9]*; do
    [ -r "$p/cmdline" ] || continue
    mapfile -d '' a < "$p/cmdline" 2>/dev/null || continue
    case ${a[0]##*/} in fusefatfs|fusefat|ntfs-3g|lowntfs-3g|mount.exfat-fuse|exfat-fuse|mount.ntfs*) ;; *) continue ;; esac
    for x in "${a[@]:1}"; do
        if [ "$x" = "$DIR" ] || [ "$x" = "$D" ]; then PIDS+=("${p#/proc/}"); break; fi
    done
done
umount -i "${ARGS[@]}" -- "$DIR" || exit $?
for _ in $(seq 1 1200); do
    alive=0
    for p in "${PIDS[@]}"; do [ -d "/proc/$p" ] && alive=1; done
    [ $alive = 0 ] && exit 0
    sleep 0.1
done
echo "umount: $DIR: the file system daemon has not finished writing after 120 s" >&2
exit 16
EOF
ln -sf hydra-usb-umount /usr/sbin/umount.fuseblk
ln -sf hydra-usb-umount /usr/sbin/umount.fuse.vfat
ln -sf hydra-usb-umount /usr/sbin/umount.fuseblk.vfat

# --- udisks: which driver for which file system --------------------------------------------
# ntfs3 (the kernel driver udisks prefers) does not exist on Hydra: use ntfs-3g (mount -t ntfs)
put /etc/udisks2/mount_options.conf 0644 <<'EOF'
# Hydra (16-M, tools/usbdrives/install-usb-drives.sh): NTFS through ntfs-3g (Hydra has no
# ntfs3); vfat and exfat go through /usr/sbin/mount.vfat and mount.exfat (FUSE).
[defaults]
ntfs_drivers=ntfs
EOF

# --- polkit: nothing to add (check only) ----------------------------------------------------
POL=/usr/share/polkit-1/actions/org.freedesktop.UDisks2.policy
command -v python3 >/dev/null || fail "python3 missing (it checks udisks' polkit policy)"
if [ -f $POL ] && python3 - "$POL" <<'EOF'
import sys, xml.etree.ElementTree as E
want = {"org.freedesktop.udisks2.filesystem-mount", "org.freedesktop.udisks2.eject-media",
        "org.freedesktop.udisks2.power-off-drive"}
seen = set()
for a in E.parse(sys.argv[1]).getroot().iter("action"):
    if a.get("id") in want:
        d = a.find("defaults")
        if d is None or d.findtext("allow_active", "").strip() != "yes":
            sys.exit(1)
        seen.add(a.get("id"))
sys.exit(0 if seen == want else 1)
EOF
then
    say "polkit: udisks lets the active local session mount, eject and power off (no rule added)"
else
    say "polkit: udisks' policy does not allow the active session to mount: check $POL"
    fail "udisks polkit policy"
fi

# --- check ----------------------------------------------------------------------------------
for f in /usr/sbin/mount.vfat /usr/sbin/mount.exfat /usr/sbin/hydra-usb-umount; do
    bash -n "$f" || fail "$f does not parse"
done
say "vfat: $(dpkg-query -W -f='fusefat ${Version}' fusefat), exfat: $(dpkg-query -W -f='exfat-fuse ${Version}' exfat-fuse), ntfs: $(dpkg-query -W -f='ntfs-3g ${Version}' ntfs-3g)"
echo "HYDRA-USB-DRIVES OK"
