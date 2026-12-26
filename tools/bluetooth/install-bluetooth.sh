#!/bin/bash
# Bluetooth on Hydra (wave 24, group 24-T; docs/bluetooth-plan.md): BlueZ (bluetoothd,
# bluetoothctl, btmgmt), KDE's Bluetooth icon and settings (bluedevil) and the Realtek
# controller firmware. Hydra's kernel has the rest: the Bluetooth service (bt-hci: the USB
# controller, its firmware download, the host stack) and the AF_BLUETOOTH sockets, /dev/rfkill.
# Run as root inside Hydra's Ubuntu root (needs the network for apt); safe to run again:
#
#   on Hydra (console, terminal or SSH):  sudo bash install-bluetooth.sh
#   over SSH:                             ssh USER@HOST sudo bash -s < install-bluetooth.sh
#   in a chroot of the pool:              chroot ROOT bash /tmp/install-bluetooth.sh
#
# What it does:
#   1. apt-get install --no-install-recommends bluez bluedevil (bluez-obexd, libkf6bluezqt6
#      and the QML modules come with bluedevil). bluetoothd's systemd unit is not used:
#      hydra-session starts bluetoothd under its supervisor at every boot once it is there.
#   2. The Realtek firmware: linux-firmware-realtek if rtl_bt/rtl8821c_fw.bin is missing
#      (the Wi-Fi driver's package; usually installed already). Its SHA-256 is checked
#      against the files Hydra's Bluetooth service knows (a warning when it differs: the
#      service then refuses it unless the boot word btanyfw is given).
#   3. Writes /usr/lib/hydra-bluetooth/installed (this script's mark and the packages it
#      installed: "package bluez", "package bluedevil", "package linux-firmware-realtek").
#   3b. (25-T, step 2) bluez-obexd (file transfer: KDE's "Send file" and receiving),
#      libspa-0.2-bluetooth (PipeWire's Bluetooth audio: headphones and speakers as sound
#      devices, A2DP with AVRCP volume) and a WirePlumber drop-in that keeps Bluetooth audio
#      to A2DP (/etc/wireplumber/wireplumber.conf.d/90-hydra-bluetooth.conf: Hydra has no
#      SCO audio yet, so the hands-free profiles stay off; marked, taken out by --remove).
#      A session-bus override (/usr/local/share/dbus-1/services/org.bluez.obex.service) that
#      starts obexd through /usr/lib/hydra-bluetooth/obexd: without its phonebook plugins
#      while evolution-source-registry is missing (their failing start kept obexd from
#      offering Object Push), stock otherwise; marked, taken out by --remove.
#   4. On a running Hydra with the system bus up: starts bluetoothd now (through
#      hydra-session's supervisor) and shows `bluetoothctl show`. The icon is in the tray
#      after logging in again.
#
# Usage: bash install-bluetooth.sh [--remove]
# --remove: removes what this script installed (as /usr/lib/hydra-bluetooth/installed says):
# bluedevil, bluez-obexd, libspa-0.2-bluetooth and bluez (only if this script installed them; the firmware stays: the Wi-Fi
# driver needs it). apt is asked first (apt-get -s): if more packages than those would go,
# nothing is removed. bluetoothd is stopped first.
# The last line is HYDRA-BLUETOOTH OK (or FAILED with the reason); every step that fails
# ends the script with FAILED.
set -u
umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
fail() { echo "HYDRA-BLUETOOTH FAILED ($*)"; exit 1; }
say() { echo "[bluetooth] $*"; }
[ "$(id -u)" = 0 ] || fail "not root"
command -v apt-get >/dev/null && command -v dpkg-query >/dev/null || fail "not an Ubuntu root (no apt-get)"
D=/usr/lib/hydra-bluetooth
MARK="# Hydra (24-T, tools/bluetooth/install-bluetooth.sh)"
FW=/usr/lib/firmware/rtl_bt
# The files Hydra's Bluetooth service sends (userland/drivers/bt-hci/src/rtl.rs, KNOWN)
FW_SHA=dfe7ef772d078ec09490c02190a32fcd40b3eaf3b040049d8930eb80e6d5743c
CFG_SHA=292717b0610ce920f66b734c299d349ea59a4c4400044078d8fc65625f17e382
installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
recorded() { [ -f $D/installed ] && grep -qx "$1" $D/installed; }
on_hydra() { grep -qi hydra /proc/version 2>/dev/null; }
bus_up() { dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.GetId >/dev/null 2>&1; }
# 24-T review 1: the adapter's name. bluetoothd names it after the computer through
# /proc/sys/kernel/hostname, which Hydra does not have yet ("BlueZ 5.85" otherwise): a
# "Name = <host name>" line in [General] of /etc/bluetooth/main.conf, marked, taken out by
# --remove (only when this script wrote it: an administrator's own Name line stays).
CONF=/etc/bluetooth/main.conf
NAME_MARK="# hydra-bluetooth: name"
set_name() {
    [ -f $CONF ] || return 0
    n=$(cat /etc/hostname 2>/dev/null | head -1 | tr -cd 'A-Za-z0-9._ -' | cut -c1-48)
    [ -n "$n" ] || n=$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9._ -' | cut -c1-48)
    [ -n "$n" ] || return 0
    grep -q '^\[General\]' $CONF || return 0
    # (our earlier line first: what stays then is the admin's)
    grep -qF "$NAME_MARK" $CONF && drop_name
    grep -q "^Name *=" $CONF && { say "$CONF names the adapter already: kept"; return 0; }
    sed -i "/^\[General\]/a $NAME_MARK\nName = $n" $CONF || fail "cannot write $CONF"
    say "adapter name: $n ($CONF)"
}
# Our marker line, and the line after it only while it is still a "Name = " line (24-T
# review 2: anything else there is the admin's and stays).
drop_name() {
    sed -i "/$NAME_MARK\$/{\$d;N;/\nName = /d;s/^[^\n]*\n//}" $CONF
}
unset_name() {
    [ -f $CONF ] && grep -qF "$NAME_MARK" $CONF && drop_name
    true
}
# 25-T: WirePlumber's Bluetooth roles (A2DP only: no SCO audio on Hydra yet, so no HFP/HSP)
WP=/etc/wireplumber/wireplumber.conf.d/90-hydra-bluetooth.conf
WP_MARK="# hydra-bluetooth: written by tools/bluetooth/install-bluetooth.sh (25-T)"
set_wp() {
    if [ -f $WP ] && ! grep -qF "$WP_MARK" $WP; then
        say "$WP is someone else's: kept"
        return 0
    fi
    mkdir -p "$(dirname $WP)" || fail "cannot create $(dirname $WP)"
    cat >$WP.new <<WPEOF || fail "cannot write $WP"
$WP_MARK
# Bluetooth audio over A2DP (and AVRCP): the hands-free profiles need SCO audio, which
# Hydra's Bluetooth service does not carry yet (docs/bluetooth-plan.md).
monitor.bluez.properties = {
  bluez5.roles = [ a2dp_sink a2dp_source ]
  bluez5.hfphsp-backend = "none"
}
WPEOF
    mv $WP.new $WP || fail "cannot write $WP"
    say "WirePlumber: Bluetooth audio over A2DP ($WP; from the next login, or: systemctl --user restart wireplumber)"
}
unset_wp() {
    [ -f $WP ] && grep -qF "$WP_MARK" $WP && rm -f $WP
    true
}
# 25-T: obexd's phonebook plugins (pbap server, irmc) use evolution-data-server's address
# book; without evolution-source-registry (KDE systems: only evolution-data-server-common
# comes in) their start fails and obexd never registers its server profiles with bluetoothd:
# no Object Push, a phone's "send file" to this PC is refused. The session bus starts obexd
# through a wrapper that looks at every start (25-T review 1, m8): stock obexd when the
# registry is there (installed later: no re-run needed), else without those two plugins.
OBX=/usr/local/share/dbus-1/services/org.bluez.obex.service
OBXW=/usr/lib/hydra-bluetooth/obexd
OBX_MARK="# hydra-bluetooth: written by tools/bluetooth/install-bluetooth.sh (25-T)"
set_obx() {
    if [ -f $OBX ] && ! grep -qF "$OBX_MARK" $OBX; then
        say "$OBX is someone else's: kept"
        return 0
    fi
    mkdir -p "$(dirname $OBX)" "$(dirname $OBXW)" || fail "cannot create $(dirname $OBX)"
    cat >$OBXW.new <<OBXEOF || fail "cannot write $OBXW"
#!/bin/sh
$OBX_MARK
# obexd for the session bus: without its phonebook plugins while evolution-data-server's
# registry is missing (they would keep obexd from offering Object Push; docs/bluetooth-plan.md)
# w27-f: bluedevil asks the session bus for obexd again as soon as it is gone, with no pause:
# an obexd that dies at once (seen on the NUC: signal 6, dozens a second) was restarted in a
# tight loop. More than 3 starts within 60 s wait 1, 4, 9 ... at most 30 s first (the bus
# keeps one start pending meanwhile, so bluedevil's further asks do not add starts). The count
# lives in the user's own XDG_RUNTIME_DIR; without one there is no backoff (no file in /tmp).
n=0
if [ -n "\${XDG_RUNTIME_DIR:-}" ] && [ -d "\$XDG_RUNTIME_DIR" ] && [ -O "\$XDG_RUNTIME_DIR" ]; then
    st="\$XDG_RUNTIME_DIR/hydra-obexd-starts"
    now=\$(date +%s)
    { [ -f "\$st" ] && awk -v n="\$now" '\$1 > n - 60' "\$st"; echo "\$now"; } >"\$st.new" 2>/dev/null && mv "\$st.new" "\$st"
    n=\$(wc -l <"\$st" 2>/dev/null || echo 1)
fi
if [ "\$n" -gt 3 ]; then
    d=\$(( (n - 3) * (n - 3) )); [ \$d -gt 30 ] && d=30
    echo "hydra-obexd: start \$n within 60 s: waiting \$d s first" >&2
    sleep \$d
fi
if [ -x /usr/libexec/evolution-source-registry ]; then
    exec /usr/libexec/bluetooth/obexd "\$@"
fi
exec /usr/libexec/bluetooth/obexd -P irmc,pbap "\$@"
OBXEOF
    chmod 755 $OBXW.new && mv $OBXW.new $OBXW || fail "cannot write $OBXW"
    cat >$OBX.new <<OBXEOF || fail "cannot write $OBX"
$OBX_MARK
# obexd through Hydra's wrapper ($OBXW; docs/bluetooth-plan.md)
[D-BUS Service]
Name=org.bluez.obex
Exec=$OBXW
OBXEOF
    mv $OBX.new $OBX || fail "cannot write $OBX"
    say "obexd: started through $OBXW (no phonebook plugins while evolution-source-registry is missing; from the next login)"
}
unset_obx() {
    [ -f $OBX ] && grep -qF "$OBX_MARK" $OBX && rm -f $OBX
    [ -f $OBXW ] && grep -qF "$OBX_MARK" $OBXW && rm -f $OBXW
    true
}
bluez_up() { dbus-send --system --print-reply --dest=org.bluez / org.freedesktop.DBus.Peer.Ping >/dev/null 2>&1; }

if [ "${1:-}" = "--remove" ]; then
    pkgs=""
    recorded "package bluedevil" && installed bluedevil && pkgs="bluedevil"
    recorded "package bluez-obexd" && installed bluez-obexd && pkgs="$pkgs bluez-obexd"
    recorded "package libspa-0.2-bluetooth" && installed libspa-0.2-bluetooth && pkgs="$pkgs libspa-0.2-bluetooth"
    recorded "package bluez" && installed bluez && pkgs="$pkgs bluez"
    pkgs=${pkgs# }
    if [ -n "$pkgs" ]; then
        # shellcheck disable=SC2086
        sim=$(apt-get -s remove $pkgs 2>&1) || fail "apt-get -s remove $pkgs: $(echo "$sim" | tail -1)"
        extra=$(echo "$sim" | awk '/^Remv / {print $2}' | while read -r r; do
            case " $pkgs " in *" $r "*) ;; *) printf '%s ' "$r" ;; esac; done)
        if [ -n "$extra" ]; then
            echo "$sim" | grep '^Remv ' | sed 's/^/[bluetooth] apt would: /'
            fail "removing $pkgs would also remove: $extra- nothing removed (remove them yourself if that is what you want)"
        fi
        # (bluetoothd first, and its supervisor: it would start it again)
        if [ -d /run/bluetooth/hydra-supervisor ]; then
            sp=$(cat /run/bluetooth/hydra-supervisor/pid 2>/dev/null)
            [ -n "$sp" ] && kill "$sp" 2>/dev/null
            rm -rf /run/bluetooth/hydra-supervisor
        fi
        pkill -x bluetoothd 2>/dev/null
        rlog=$(mktemp /tmp/hydra-bluetooth-remove.XXXXXX) || fail "mktemp"
        # shellcheck disable=SC2086
        apt-get remove -y $pkgs >"$rlog" 2>&1 || {
            tail -5 "$rlog"
            fail "apt-get remove $pkgs (log: $rlog)"
        }
        rm -f "$rlog"
        for p in $pkgs; do
            installed "$p" && fail "could not remove $p"
        done
        say "removed: $pkgs"
    fi
    installed bluez && ! recorded "package bluez" && say "bluez kept (it was there before this script)"
    unset_name
    unset_wp
    unset_obx
    rm -f $D/installed || fail "could not remove $D/installed"
    rmdir $D 2>/dev/null
    echo "HYDRA-BLUETOOTH OK (removed)"
    exit 0
fi

ours=""
for p in bluez bluedevil bluez-obexd libspa-0.2-bluetooth linux-firmware-realtek; do
    recorded "package $p" && ours="$ours
package $p"
done
mkdir -p $D || fail "cannot create $D"
T=$(mktemp -d /tmp/hydra-bluetooth.XXXXXX) || fail "no temporary directory"
trap 'rm -rf "$T"' EXIT

want=""
installed bluez || want="bluez"
installed bluedevil || want="$want bluedevil"
installed bluez-obexd || want="$want bluez-obexd"
installed libspa-0.2-bluetooth || want="$want libspa-0.2-bluetooth"
fw_there() { [ -e $FW/rtl8821c_fw.bin ] || [ -e $FW/rtl8821c_fw.bin.zst ]; }
fw_there || installed linux-firmware-realtek || want="$want linux-firmware-realtek"
want=${want# }
# hydra-update refresh (w28-u): never installs packages. Without bluez or bluez-obexd
# Bluetooth was removed here (nothing to refresh); an optional one missing: go on without it
if [ -n "$want" ] && [ "${HYDRA_NO_APT:-}" = 1 ]; then
    if ! installed bluez || ! installed bluez-obexd; then
        echo "HYDRA-BLUETOOTH SKIPPED (packages not installed: $want; a refresh installs none)"
        exit 0
    fi
    say "not installed, and a refresh installs none: $want"
    want=""
fi
if [ -n "$want" ]; then
    say "updating the package lists"
    apt-get update -qq >"$T/update.log" 2>&1 || {
        tail -3 "$T/update.log"
        fail "apt-get update (is the network up?)"
    }
    say "installing $want (this takes a few minutes)"
    # shellcheck disable=SC2086
    apt-get install -y --no-install-recommends $want >"$T/apt.log" 2>&1 || {
        tail -5 "$T/apt.log"
        fail "apt-get install $want"
    }
    for p in $want; do
        installed "$p" || fail "$p not installed"
        ours="$ours
package $p"
    done
else
    say "bluez, bluedevil, bluez-obexd and libspa-0.2-bluetooth are installed already"
fi
[ -x /usr/libexec/bluetooth/bluetoothd ] || fail "no /usr/libexec/bluetooth/bluetoothd"
command -v bluetoothctl >/dev/null || fail "no bluetoothctl"

# 2. the firmware
fw_there || fail "no $FW/rtl8821c_fw.bin(.zst) after installing linux-firmware-realtek"
sum_of() {
    if [ -e "$1.zst" ] && ! [ -e "$1" ]; then
        command -v zstd >/dev/null || { echo "?"; return; }
        zstd -dc "$1.zst" 2>/dev/null | sha256sum | cut -d' ' -f1
    else
        sha256sum "$1" | cut -d' ' -f1
    fi
}
for pair in "rtl8821c_fw.bin $FW_SHA" "rtl8821c_config.bin $CFG_SHA"; do
    set -- $pair
    if ! [ -e "$FW/$1" ] && ! [ -e "$FW/$1.zst" ]; then
        say "WARNING: $FW/$1 is missing"
        continue
    fi
    got=$(sum_of "$FW/$1")
    if [ "$got" = "$2" ]; then
        say "firmware $1: known (sha256 ${got:0:16}...)"
    elif [ "$got" = "?" ]; then
        say "firmware $1: not checked (no zstd here)"
    else
        say "WARNING: firmware $1 has sha256 $got, which Hydra's Bluetooth service does not know: it refuses it unless the boot word btanyfw is given"
    fi
done

set_name
set_wp
set_obx
[ -x /usr/libexec/bluetooth/obexd ] || say "WARNING: no /usr/libexec/bluetooth/obexd (file transfer stays off)"

# 3. the mark
{
    echo "$MARK"
    echo "# $(date -u +%Y-%m-%dT%H:%M:%SZ) bluez $(dpkg-query -W -f='${Version}' bluez 2>/dev/null) bluedevil $(dpkg-query -W -f='${Version}' bluedevil 2>/dev/null)"
    [ -n "$ours" ] && echo "$ours" | sed '/^$/d' | sort -u
    true
} >$D/installed.new && mv $D/installed.new $D/installed || fail "cannot write $D/installed"

# 4. bluetoothd now (on a running Hydra)
if on_hydra && ! bus_up; then
    say "the system bus is not running (the Hydra shell without the desktop): bluetoothd starts with the desktop"
elif on_hydra; then
    if bluez_up; then
        say "bluetoothd is running"
    elif [ -x /usr/libexec/hydra-session ] && grep -q -- --start-bluetoothd /usr/libexec/hydra-session; then
        setsid /usr/libexec/hydra-session --start-bluetoothd </dev/null >/dev/null 2>&1
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            bluez_up && break
            sleep 1
        done
        bluez_up && say "bluetoothd started" || say "bluetoothd did not start: see /run/bluetooth/hydra-bluetoothd.log"
    else
        say "bluetoothd starts at the next boot (this kernel's hydra-session cannot start it: a kernel from wave 24 or later)"
    fi
    if bluez_up; then
        timeout 10 bluetoothctl show 2>&1 | head -12 | sed 's/^/[bluetooth] /'
    fi
fi
say "log in again: the Bluetooth icon is in the system tray (with an adapter plugged in)"
echo "HYDRA-BLUETOOTH OK"
