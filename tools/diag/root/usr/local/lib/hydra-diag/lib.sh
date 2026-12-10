# Hydra diagnostics stick: shared shell functions (sourced by the hydra-diag-* tools).
# Plain bash; works in a terminal and, where a desktop runs, with kdialog windows.

HD_MEDIA=${HD_MEDIA:-/media/hydra-diag}
HD_UDEV=${HD_UDEV:-/run/udev/data}   # (the tests point these elsewhere)
HD_SYSBLOCK=${HD_SYSBLOCK:-/sys/block}

hd_gui() {
    # A desktop to show windows on (and kdialog), unless HD_TEXT=1 asks for the terminal
    [ "${HD_TEXT:-0}" = 1 ] && return 1
    [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ] && command -v kdialog >/dev/null 2>&1
}

hd_say() { printf '%s\n' "$*" >&2; }
hd_die() { hd_say "hydra-diag: $*"; exit 1; }

# Runs a command as root (sudo asks in the terminal when needed)
hd_root() {
    if [ "$(id -u)" = 0 ]; then "$@"
    elif [ -t 0 ]; then sudo "$@"
    else sudo -n "$@" 2>/dev/null; fi   # no terminal to ask in: only when no password is needed
}

# Re-runs the script ("$0" "$@" as arguments) as root, unless it is root already. In a
# terminal sudo asks; without one (started from the menu) a KDE password window asks, for
# sudo. Not pkexec: Hydra's session has no polkit agent, and pkexec's own text agent would
# ask on the console (Hydra opens /dev/tty without a controlling terminal). Cancelled or
# three wrong passwords: exits with status 1.
hd_become_root() {
    [ "$(id -u)" = 0 ] && return 0
    if [ -t 0 ]; then exec sudo -E "$@"; fi
    hd_gui || return 0
    local try pw
    for try in 1 2 3; do
        pw=$(kdialog --title "Hydra diagnostics" --password "This needs the administrator's password (your own password).") || { hd_say "Cancelled: nothing was changed."; exit 1; }
        if printf '%s\n' "$pw" | sudo -S -p '' -v 2>/dev/null; then
            printf '%s\n' "$pw" | sudo -S -p '' -E "$@"
            exit $?
        fi
        kdialog --title "Hydra diagnostics" --sorry "Wrong password." 2>/dev/null
    done
    exit 1
}

# The whole disk a block device belongs to: sdb1 -> sdb, nvme0n1p2 -> nvme0n1, sdb -> sdb
hd_parent() {
    local n=${1#/dev/}
    if [ -e "$HD_SYSBLOCK/$n" ]; then echo "$n"; return; fi
    local p
    p=$(lsblk -dno PKNAME "/dev/$n" 2>/dev/null | head -1)
    if [ -n "$p" ]; then echo "$p"; return; fi
    case $n in
        nvme*n*p*|mmcblk*p*) echo "${n%p*}" ;;
        *) echo "$n" | sed 's/[0-9]*$//' ;;
    esac
}

# The disks (names without /dev): SATA/USB (sd*), NVMe namespaces, SD cards, virtio
hd_disks() {
    local b n
    for b in "$HD_SYSBLOCK"/*; do
        n=${b##*/}
        case $n in sd*|nvme*n*|mmcblk[0-9]|mmcblk[0-9][0-9]|vd*|hd*) echo "$n" ;; esac
    done
}

# The partitions of every disk (names without /dev)
hd_parts() {
    local d p
    for d in $(hd_disks); do
        for p in /sys/block/$d/$d*; do
            [ -e "$p/partition" ] && echo "${p##*/}"
        done
    done
}

hd_human() {
    # bytes -> "250.1 GB"
    awk -v b="$1" 'BEGIN { split("B kB MB GB TB PB", u, " "); i = 1; while (b >= 1000 && i < 6) { b /= 1000; i++ } printf (i == 1 ? "%d %s" : "%.1f %s"), b, u[i] }'
}

hd_size_bytes() {
    local n=${1#/dev/} s
    s=$(cat "/sys/class/block/$n/size" 2>/dev/null || echo 0)
    echo $((s * 512))
}

# wave16 GD begin (review 16-D 1, 6): text a drive reports (model, serial) is shown in
# prompts and windows and written into reports: only plain printable characters are kept (no
# quotes, $, backquotes, backslashes, < > & for kdialog's rich text, or control characters)
hd_clean() {
    # (review 16-D N6: no leading "-", which a program could read as an option)
    printf '%s' "$1" | LC_ALL=C tr -cd 'A-Za-z0-9 ._:/+()#,=-' | cut -c1-64 | sed 's/^[[:space:]-]*//; s/[[:space:]]*$//'
}
# Output of other programs shown or written into a report (os-prober, efibootmgr, lsblk
# labels, registry values): control characters removed, tabs and new lines kept (review N4)
hd_noctl() { LC_ALL=C tr -d '\000-\010\013-\037\177'; }
# A new file PREFIX[-N]SUFFIX created here (noclobber: never an existing file or a link left
# in a shared folder); prints its path (review 16-D N8)
hd_newfile() {
    local p=$1 x=$2 n=0 f
    while [ $n -lt 100 ]; do
        f=$p$([ $n -gt 0 ] && echo "-$n")$x
        if ( set -C; : > "$f" ) 2>/dev/null; then echo "$f"; return 0; fi
        n=$((n + 1))
    done
    return 1
}
# wave16 GD end

hd_model() {
    local d m
    d=$(hd_parent "$1")
    m=$(cat "$HD_SYSBLOCK/$d/device/model" 2>/dev/null)
    [ -z "$m" ] && m=$(lsblk -dno MODEL "/dev/$d" 2>/dev/null)
    hd_clean "$m"; echo
}

# The drive's serial number as the drive reports it (SMART/identify; NVMe from sysfs).
# Hydra's udev records carry a placeholder (HYDRA0...), so lsblk's is not used.
hd_serial() {
    local d s
    d=$(hd_parent "$1")
    s=$(cat "$HD_SYSBLOCK/$d/device/serial" 2>/dev/null)
    if [ -z "$s" ] && command -v smartctl >/dev/null 2>&1; then
        s=$(hd_root smartctl -i "/dev/$d" 2>/dev/null | sed -n 's/^Serial [Nn]umber:[[:space:]]*//p' | head -1)
    fi
    if [ -z "$s" ] && command -v hdparm >/dev/null 2>&1; then
        s=$(hd_root hdparm -I "/dev/$d" 2>/dev/null | sed -n 's/^[[:space:]]*Serial Number:[[:space:]]*//p' | head -1)
    fi
    s=$(hd_clean "$s")
    echo "${s:-unknown}"
}

# How the disk is attached: "USB", "NVMe", "SATA"
hd_bus() {
    local d t
    d=$(hd_parent "$1")
    case $d in nvme*) echo NVMe; return ;; mmcblk*) echo "SD card"; return ;; esac
    t=$(lsblk -dno TRAN "/dev/$d" 2>/dev/null | tr -d ' ')
    if [ "$(cat /sys/block/$d/removable 2>/dev/null)" = 1 ] || [ "$t" = usb ]; then echo USB; return; fi
    case $t in sata|ata) echo SATA ;; nvme) echo NVMe ;; "") echo SATA ;; *) echo "$t" | tr a-z A-Z ;; esac
}

# Whether the disk holds the running Hydra system (its pool): tools must leave it alone.
# wave16 GD begin (review 16-D 4): fails closed: a device that is not a plain disk (loop,
# device-mapper, ZFS volume ...), one without a readable udev record, or one with a partition
# that belongs to the pool of / counts as the system disk.
hd_is_system() {
    local d mm f pool p lab
    d=$(hd_parent "$1")
    case $d in sd*|nvme*n*|mmcblk*|vd*|hd*) ;; *) return 0 ;; esac
    mm=$(cat "$HD_SYSBLOCK/$d/dev" 2>/dev/null)
    [ -n "$mm" ] || return 0
    f=$HD_UDEV/b$mm
    [ -r "$f" ] || return 0
    grep -qs 'UDISKS_SYSTEM=1' "$f" && return 0
    # The pool / comes from ("hydrapool/ROOT/..."): a partition labelled with its name
    pool=$(awk '$2 == "/" { print $1; exit }' /proc/mounts 2>/dev/null)
    pool=${pool%%/*}
    case $pool in ""|/dev*|rootfs|overlay|none) pool="" ;; esac
    for p in "$d" $(cd "$HD_SYSBLOCK/$d" 2>/dev/null && ls -d "$d"* 2>/dev/null); do
        # a partition of the disk mounted at / or /boot*
        awk -v dev="/dev/$p" '$1 == dev && ($2 == "/" || $2 ~ /^\/boot/) { f = 1 } END { exit !f }' /proc/mounts 2>/dev/null && return 0
        [ -n "$pool" ] || continue
        lab=$(hd_root blkid -o value -s LABEL "/dev/$p" 2>/dev/null | head -1)
        [ "$lab" = "$pool" ] && return 0
    done
    return 1
}

# What identifies the disk itself, not its name: device numbers (of it and its disk), size and
# serial; a disk without a serial adds its partition table's ID and a hash of its first 4 KiB.
# Taken when the user is asked and compared again before the tool starts (review 16-D 5, N3).
hd_ident() {
    local n=${1#/dev/} d s x=""
    d=$(hd_parent "$n")
    s=$(hd_serial "$d")
    if [ "$s" = unknown ]; then
        x=" $(hd_root blkid -p -o value -s PTUUID "/dev/$d" 2>/dev/null | head -1) $(hd_root dd if="/dev/$d" bs=4096 count=1 2>/dev/null | sha256sum | cut -c1-16)"
    fi
    printf '%s %s %s %s%s\n' "$(cat "/sys/class/block/$n/dev" 2>/dev/null)" "$(cat "/sys/class/block/$d/dev" 2>/dev/null)" "$(hd_size_bytes "$n")" "$s" "$x"
}
# wave16 GD end

# wave16 GD begin (review 16-D 7): whether a partition (or disk) is in use: mounted (by its
# name or its device number), or held by another device (a pool, device-mapper)
hd_in_use() {
    local n=${1#/dev/} mm
    awk -v dev="/dev/$n" '$1 == dev { f = 1 } END { exit !f }' /proc/mounts 2>/dev/null && return 0
    mm=$(cat "/sys/class/block/$n/dev" 2>/dev/null)
    [ -n "$mm" ] && awk -v mm="$mm" '$3 == mm { f = 1 } END { exit !f }' /proc/self/mountinfo 2>/dev/null && return 0
    [ -n "$(ls -A "/sys/class/block/$n/holders" 2>/dev/null)" ] && return 0
    return 1
}
# Whether a disk or any of its partitions is in use (before writing over the whole disk)
hd_any_in_use() {
    local d p
    d=$(hd_parent "$1")
    hd_in_use "$d" && return 0
    for p in $(cd "/sys/class/block/$d" 2>/dev/null && ls -d "$d"* 2>/dev/null); do hd_in_use "$p" && return 0; done
    return 1
}
# The disk (name) holding a file or folder, if it is on a disk's partition (not the pool)
hd_disk_of() {
    local src
    src=$(df --output=source -- "$1" 2>/dev/null | tail -1)
    case $src in /dev/*) hd_parent "$(basename "$(realpath "$src")")" ;; *) return 1 ;; esac
}
# wave16 GD end

# One line naming a disk or partition for a warning: model, size, serial, bus, device
hd_desc() {
    local dev=${1#/dev/} d what=""
    d=$(hd_parent "$dev")
    [ "$d" != "$dev" ] && what="partition $dev of "
    local where="internal"
    [ "$(hd_bus "$d")" = USB ] && where="removable"
    local sys=""
    hd_is_system "$d" && sys=", HYDRA'S OWN SYSTEM DISK"
    printf '%s%s, %s, serial %s, %s %s disk (/dev/%s)%s\n' "$what" "$(hd_model "$d")" "$(hd_human "$(hd_size_bytes "$dev")")" "$(hd_serial "$d")" "$where" "$(hd_bus "$d")" "$d" "$sys"
}

# File system type of a partition (blkid, root)
hd_fstype() {
    hd_root blkid -o value -s TYPE "/dev/${1#/dev/}" 2>/dev/null | head -1
}

# Lets the user pick one device from a list ("name|description" lines on stdin); prints the
# name, nothing (and status 1) when cancelled
hd_pick() {
    local title=$1 items=() names=() line i=0 ans
    while IFS= read -r line; do
        names+=("${line%%|*}")
        items+=("${line#*|}")
    done
    [ ${#names[@]} -gt 0 ] || { hd_say "Nothing to choose from."; return 1; }
    if hd_gui; then
        local args=()
        for i in "${!names[@]}"; do args+=("${names[$i]}" "${items[$i]}" off); done
        ans=$(kdialog --title "Hydra diagnostics" --radiolist "$title" "${args[@]}" 2>/dev/null) || return 1
        [ -n "$ans" ] || return 1
        echo "$ans"
        return 0
    fi
    hd_say ""
    hd_say "$title"
    for i in "${!names[@]}"; do hd_say "  $((i + 1))) ${items[$i]}"; done
    printf 'Number (Enter cancels): ' >&2
    read -r ans < /dev/tty || return 1
    case $ans in ''|*[!0-9]*) return 1 ;; esac
    [ "$ans" -ge 1 ] && [ "$ans" -le ${#names[@]} ] || return 1
    echo "${names[$((ans - 1))]}"
}

hd_pick_disk() {
    local d
    for d in $(hd_disks); do echo "$d|$(hd_desc "$d")"; done | hd_pick "${1:-Choose a disk:}"
}

hd_pick_part() {
    local p fs
    for p in $(hd_parts); do
        fs=$(hd_fstype "$p")
        echo "$p|${fs:-unknown} - $(hd_desc "$p")"
    done | hd_pick "${1:-Choose a partition:}"
}

hd_info() {
    if hd_gui; then kdialog --title "Hydra diagnostics" --msgbox "$1" 2>/dev/null; else hd_say "$1"; fi
}

# wave16 GD: asks a yes/no question about a change that is not a disk's (the boot order);
# status 0 only for "Continue" or a typed "yes"
hd_yes() {
    if hd_gui; then
        kdialog --title "Hydra diagnostics: are you sure?" --warningcontinuecancel "$1" --continue-label "Continue" 2>/dev/null
        return
    fi
    local a
    printf '%s\nType yes and press Enter to go on (anything else stops): ' "$1" >&2
    read -r a || return 1
    [ "$a" = yes ]
}
