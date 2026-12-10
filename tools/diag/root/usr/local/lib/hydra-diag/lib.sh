# Hydra diagnostics stick: shared shell functions (sourced by the hydra-diag-* tools).
# Plain bash; works in a terminal and, where a desktop runs, with kdialog windows.

HD_MEDIA=${HD_MEDIA:-/media/hydra-diag}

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
    if [ -e "/sys/block/$n" ]; then echo "$n"; return; fi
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
    for b in /sys/block/*; do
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

hd_model() {
    local d m
    d=$(hd_parent "$1")
    m=$(cat "/sys/block/$d/device/model" 2>/dev/null)
    [ -z "$m" ] && m=$(lsblk -dno MODEL "/dev/$d" 2>/dev/null)
    echo "$m" | sed 's/[[:space:]]*$//'
}

# The drive's serial number as the drive reports it (SMART/identify; NVMe from sysfs).
# Hydra's udev records carry a placeholder (HYDRA0...), so lsblk's is not used.
hd_serial() {
    local d s
    d=$(hd_parent "$1")
    s=$(cat "/sys/block/$d/device/serial" 2>/dev/null)
    if [ -z "$s" ] && command -v smartctl >/dev/null 2>&1; then
        s=$(hd_root smartctl -i "/dev/$d" 2>/dev/null | sed -n 's/^Serial [Nn]umber:[[:space:]]*//p' | head -1)
    fi
    if [ -z "$s" ] && command -v hdparm >/dev/null 2>&1; then
        s=$(hd_root hdparm -I "/dev/$d" 2>/dev/null | sed -n 's/^[[:space:]]*Serial Number:[[:space:]]*//p' | head -1)
    fi
    echo "${s:-unknown}" | sed 's/[[:space:]]*$//'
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

# Whether the disk holds the running Hydra system (its pool): Hydra refuses writes there anyway
hd_is_system() {
    local d mm
    d=$(hd_parent "$1")
    mm=$(cat "/sys/block/$d/dev" 2>/dev/null)
    [ -n "$mm" ] && grep -qs 'UDISKS_SYSTEM=1' "/run/udev/data/b$mm"
}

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
