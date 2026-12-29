#!/bin/bash
# Integration test of hydra-nm against Ubuntu 26.04's real nmcli (wave 23, 23-N). Runs as
# root in WSL: builds the stand-in inside the chroot /opt/u2604, takes nmcli and libnm from
# Ubuntu's packages (apt-get download, cached in /var/cache/hydra-nm-test of the WSL disk,
# unpacked into the temporary directory: nothing is installed), starts a private bus as the
# "system bus" and hydra-nm with the fake Wi-Fi driver, then drives it (tests/hydra-nm/inner.sh).
# Nothing outside the temporary directory is changed (the chroot's /proc, /sys, /dev are
# mounted if they are not).
set -e
rc=0
R=/opt/u2604
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
T=$(mktemp -d $R/tmp/w23n-int.XXXXXX)
IN=${T#$R}
cleanup() {
    for e in /proc/[0-9]*/exe; do
        case "$(readlink "$e" 2>/dev/null)" in
        "$T/hydra-nm" | "$T/agent" | "$T/flood" | "$R/usr/bin/dbus-daemon") ;;
        *) continue ;;
        esac
        p=$(basename "$(dirname "$e")")
        # (only the bus started for this test: its command line names the test's config)
        if [ "$(readlink "$e")" = "$T/hydra-nm" ] || [ "$(readlink "$e")" = "$T/agent" ] || tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null | grep -q "$IN/"; then
            kill -KILL "$p" 2>/dev/null
        fi
    done
    rm -rf "$T"
}
trap cleanup EXIT
CACHE=/var/cache/hydra-nm-test
mkdir -p $CACHE
if ! ls $CACHE/network-manager_*.deb $CACHE/libnm0_*.deb >/dev/null 2>&1; then
    mkdir -p "$T/dl"
    chroot $R bash -c "cd $IN/dl && apt-get download network-manager libnm0" >/dev/null
    cp "$T"/dl/*.deb $CACHE/
fi
mkdir -p "$T/nm"
for d in $CACHE/network-manager_*.deb $CACHE/libnm0_*.deb; do dpkg -x "$d" "$T/nm"; done
cp "$SRC/userland/hydra-nm/hydra-nm.c" "$SRC/userland/hydra-nm/nmcore.h" "$SRC/tests/hydra-nm/inner.sh" \
    "$SRC/tests/hydra-nm/security.sh" "$SRC/tests/hydra-nm/wpa3.sh" "$SRC/tests/hydra-nm/restart.sh" "$SRC/tests/hydra-nm/vpn.sh" "$SRC/userland/hydra-nm/nmvpn.h" "$SRC/tests/hydra-nm/agent.c" "$SRC/tests/hydra-nm/flood.c" "$T/"
# (the test build: --no-polkit and --test-polkit exist only with -DHYDRA_NM_TEST)
chroot $R gcc -O2 -DHYDRA_NM_TEST -Wno-format-truncation -o "$IN/hydra-nm" "$IN/hydra-nm.c" -I/usr/include/dbus-1.0 \
    -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
chroot $R gcc -O2 -Wall -o "$IN/agent" "$IN/agent.c" -I/usr/include/dbus-1.0 -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
chroot $R gcc -O2 -Wall -o "$IN/flood" "$IN/flood.c" -I/usr/include/dbus-1.0 -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
chroot $R /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
    T="$IN" /bin/bash "$IN/inner.sh" || rc=$?
# review 1: other users against the root daemon (--test-polkit, setpriv, a test agent)
chroot $R /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
    T="$IN" /bin/bash "$IN/security.sh" || rc=$?
# wave 24 (24-W): stable access point paths, WPA2/WPA3 transition networks, saved connections
chroot $R /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
    T="$IN" /bin/bash "$IN/wpa3.sh" || rc=$?
# wave 25 (25-W): the driver restart (the connection comes back) and the system's country
chroot $R /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
    T="$IN" /bin/bash "$IN/restart.sh" || rc=$?
# wave 29 (29-P): WireGuard and OpenVPN connections, activation through a stub hydra-vpn
chroot $R /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
    T="$IN" /bin/bash "$IN/vpn.sh" || rc=$?

# Cable up/down: hydra-nm in a network namespace of its own with a veth pair (enw23n, whose
# peer vw23n plays the switch); the host's own interfaces are not touched
NS=w23n-$$
if command -v ip >/dev/null && ip netns add $NS 2>/dev/null; then
    trap 'ip netns del $NS 2>/dev/null || true; cleanup' EXIT
    echo "wired (veth in a network namespace)"
    wp=0
    wf=0
    wok() { wp=$((wp + 1)); echo "  ok   $1"; }
    wbad() { wf=$((wf + 1)); echo "  FAIL $1"; }
    in_root() { chroot $R /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 LD_LIBRARY_PATH=$IN/nm/usr/lib/x86_64-linux-gnu \
        DBUS_SYSTEM_BUS_ADDRESS=unix:path=$IN/wbus "$@"; }
    wstate() { in_root $IN/nm/usr/bin/nmcli -t -f DEVICE,STATE dev 2>/dev/null | grep '^enw23n:' | cut -d: -f2; }
    wait_state() { # wait_state STATE: up to 10 s
        for i in $(seq 40); do [ "$(wstate)" = "$1" ] && return 0; sleep 0.25; done
        return 1
    }
    sed -e "s|$IN/sbus|$IN/wbus|" "$T/bus.conf" >"$T/wbus.conf"
    in_root dbus-daemon --config-file=$IN/wbus.conf --fork --nopidfile
    for i in $(seq 50); do [ -S "$T/wbus" ] && break; sleep 0.1; done
    ip -n $NS link add enw23n type veth peer name vw23n
    ip -n $NS link set lo up
    mkdir -m 700 "$T/wconns"
    ip netns exec $NS chroot $R /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin $IN/hydra-nm -v --no-polkit --dir $IN/wconns \
        --bus unix:path=$IN/wbus --log $IN/wlog </dev/null >/dev/null 2>&1 &
    sleep 2
    wait_state unavailable && wok "no carrier: unavailable" || wbad "no carrier: unavailable ($(wstate))"
    ip -n $NS link set vw23n up
    ip -n $NS link set enw23n up
    ip -n $NS addr add 10.77.0.2/24 dev enw23n
    ip -n $NS route add default via 10.77.0.1
    wait_state connected && wok "cable in + address: connected" || wbad "cable in + address: connected ($(wstate))"
    in_root $IN/nm/usr/bin/nmcli -t -f NAME,DEVICE con show --active | grep -q '^Wired connection 1:enw23n$' &&
        wok "Wired connection 1 active" || wbad "Wired connection 1 active"
    # (the generated uuid, name_uuid("hydra-wired-enw23n"): security.sh relies on the same
    #  function for hydra-wired-eth0; review 2, L-7: nobody may take a generated uuid)
    in_root $IN/nm/usr/bin/nmcli -g connection.uuid con show "Wired connection 1" | grep -qx 9994bd25-66dc-4d19-9b2e-d08f71536df1 &&
        wok "generated uuid of Wired connection 1" || wbad "generated uuid of Wired connection 1"
    in_root busctl --system call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager/Settings org.freedesktop.NetworkManager.Settings \
        AddConnection 'a{sa{sv}}' 2 connection 3 id s taken type s 802-3-ethernet uuid s 9994bd25-66dc-4d19-9b2e-d08f71536df1 \
        802-3-ethernet 0 2>&1 | grep -q 'in use or reserved' && wok "AddConnection with the card's generated uuid refused" ||
        wbad "AddConnection with the card's generated uuid refused"
    in_root $IN/nm/usr/bin/nmcli -t -f STATE,CONNECTIVITY general | grep -qx 'connected:full' && wok "general: connected (full)" || wbad "general: connected (full)"
    in_root $IN/nm/usr/bin/nmcli -g IP4.GATEWAY dev show enw23n | grep -qx 10.77.0.1 && wok "gateway 10.77.0.1" || wbad "gateway"
    ip -n $NS link set vw23n down
    wait_state unavailable && wok "cable out: unavailable" || wbad "cable out: unavailable ($(wstate))"
    in_root $IN/nm/usr/bin/nmcli -t -f STATE general | grep -qx disconnected && wok "general: disconnected" || wbad "general: disconnected"
    ip -n $NS link set vw23n up
    wait_state connected && wok "cable back: connected" || wbad "cable back: connected ($(wstate))"
    echo "wired: $wp passed, $wf failed"
    [ $wf = 0 ] || { tail -20 "$T/wlog"; rc=1; }
    ip netns pids $NS | xargs -r kill
    ip netns del $NS
else
    echo "wired: skipped (no ip netns)"
fi
exit ${rc:-0}
