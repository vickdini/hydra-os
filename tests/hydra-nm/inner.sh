#!/bin/bash
# Inside /opt/u2604 (tests/hydra-nm/integration.sh): a private bus, hydra-nm with the fake
# Wi-Fi driver, Ubuntu's nmcli. Prints one line per check and "integration: N passed, M failed".
cd "$T"
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "  ok   $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL $1"; [ -n "$2" ] && echo "$2" | sed 's/^/       /'; }
check() { # check NAME COMMAND... : passes when the command succeeds
    local n=$1
    shift
    local out
    if out=$("$@" 2>&1); then ok "$n"; else bad "$n" "$out"; fi
}
export LD_LIBRARY_PATH=$T/nm/usr/lib/x86_64-linux-gnu
NMCLI="$T/nm/usr/bin/nmcli"
cat >bus.conf <<CONF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path=$T/sbus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/><allow own="*"/><allow send_destination="*" eavesdrop="true"/><allow receive_sender="*"/>
  </policy>
</busconfig>
CONF
dbus-daemon --config-file="$T/bus.conf" --fork --nopidfile
for i in $(seq 50); do [ -S sbus ] && break; sleep 0.1; done
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$T/sbus"
printf '# fake networks\nHome|correct horse|-48|6\nOpen|-|-70|36\nNew3|*|-60|1\n' >nets
mkdir -m 700 conns
./hydra-nm -v --fake-wifi nets --no-polkit --dir conns --bus "$DBUS_SYSTEM_BUS_ADDRESS" --log log &
NMPID=$!
for i in $(seq 50); do busctl --system status org.freedesktop.NetworkManager >/dev/null 2>&1 && break; sleep 0.1; done
nm() { timeout 60 "$NMCLI" "$@"; }

echo "integration (nmcli $(nm --version | awk '{print $NF}'))"
check "nmcli general: running" bash -c "$NMCLI -t -f RUNNING,WIFI-HW,WIFI general | grep -q '^running:enabled:enabled'"
check "nmcli dev: wlan0 is a wifi device" bash -c "$NMCLI -t -f DEVICE,TYPE dev | grep -qx 'wlan0:wifi'"
W=$(awk '$2 == "00000000" { print $1; exit }' /proc/net/route)
if [ -n "$W" ]; then
    case "$W" in eth* | en*)
        check "nmcli dev: $W wired, connected" bash -c "$NMCLI -t -f DEVICE,TYPE,STATE dev | grep -qx '$W:ethernet:connected'"
        check "nmcli con: Wired connection 1 active" bash -c "$NMCLI -t -f NAME,TYPE,DEVICE con show --active | grep -qx 'Wired connection 1:802-3-ethernet:$W'"
        check "nmcli general: connected (full)" bash -c "$NMCLI -t -f STATE,CONNECTIVITY general | grep -qx 'connected:full'"
        ;;
    esac
fi
check "busctl: introspect the manager" bash -c "busctl --system introspect org.freedesktop.NetworkManager /org/freedesktop/NetworkManager | grep -q ActivateConnection"
check "busctl: Version property" bash -c "busctl --system get-property org.freedesktop.NetworkManager /org/freedesktop/NetworkManager org.freedesktop.NetworkManager Version | grep -q '\"1\\.'"

# scan -> list (nmcli waits for a LastScan after its request)
check "nmcli dev wifi rescan returns" timeout 20 "$NMCLI" dev wifi rescan
sleep 1
WP0=$(busctl --system call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager org.freedesktop.NetworkManager GetDeviceByIpIface s wlan0 | awk '{print $2}' | tr -d '"')
ls1=$(busctl --system get-property org.freedesktop.NetworkManager "$WP0" org.freedesktop.NetworkManager.Device.Wireless LastScan)
sleep 4.5
ls2=$(busctl --system get-property org.freedesktop.NetworkManager "$WP0" org.freedesktop.NetworkManager.Device.Wireless LastScan)
check "LastScan stays put between scans ($ls1)" test "$ls1" = "$ls2"
L=$(nm -t -f SSID,SIGNAL,CHAN,SECURITY dev wifi list 2>&1)
check "scan: Home 100% WPA2" bash -c "echo '$L' | grep -qx 'Home:100:6:WPA2'"
check "scan: Open 60% open" bash -c "echo '$L' | grep -qx 'Open:60:36:'"
check "scan: New3 WPA3" bash -c "echo '$L' | grep -q '^New3:80:1:WPA3'"

# connect to an open network
check "connect Open" nm dev wifi connect Open
check "Open active on wlan0" bash -c "$NMCLI -t -f NAME,DEVICE con show --active | grep -qx 'Open:wlan0'"
check "wlan0 has the fake address" bash -c "$NMCLI -g IP4.ADDRESS dev show wlan0 | grep -q '10.0.9.2/24'"
check "wlan0 connected" bash -c "$NMCLI -t -f DEVICE,STATE dev | grep -qx 'wlan0:connected'"

# a wrong password: no agent here, so the activation fails (secrets needed)
out=$(nm dev wifi connect Home password 'wrong passphrase' 2>&1) && bad "wrong password fails" "$out" || ok "wrong password fails"
check "a wrong password is not active" bash -c "! $NMCLI -t -f NAME con show --active | grep -qx Home"
# the right one
check "connect Home (WPA2)" nm dev wifi connect Home password 'correct horse'
check "Home active" bash -c "$NMCLI -t -f NAME,DEVICE con show --active | grep -qx 'Home:wlan0'"
check "Open no longer active" bash -c "! $NMCLI -t -f NAME con show --active | grep -qx Open"
f=$(grep -l '^ssid=Home$' conns/* 2>/dev/null | head -1)
check "Home saved as a keyfile" test -n "$f"
check "the keyfile is mode 600" bash -c "[ \"\$(stat -c %a '$f')\" = 600 ]"
check "nmcli con: Home and Open saved" bash -c "$NMCLI -t -f NAME,TYPE con show | grep -qx 'Home:802-11-wireless' && $NMCLI -t -f NAME con show | grep -qx Open"
check "secrets: --show-secrets gives the psk (root)" bash -c "$NMCLI -s -g 802-11-wireless-security.psk con show Home | grep -qx 'correct horse'"
check "settings without secrets hide it" bash -c "! $NMCLI -g 802-11-wireless-security.psk con show Home | grep -q horse"

# down / up with the saved passphrase
check "con down Home" nm con down Home
check "Home no longer active" bash -c "! $NMCLI -t -f NAME con show --active | grep -qx Home"
# (the saved open network "Open" may be joined by autoconnect now, as NetworkManager does)
check "con up Home (saved psk)" nm con up Home
check "Home active again" bash -c "$NMCLI -t -f NAME con show --active | grep -qx Home"

WP=$(busctl --system call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager org.freedesktop.NetworkManager GetDeviceByIpIface s wlan0 | awk '{print $2}' | tr -d '"')
check "busctl: introspect wlan0 (GetAllAccessPoints, Bitrate)" bash -c "busctl --system introspect org.freedesktop.NetworkManager '$WP' | grep -q GetAllAccessPoints && busctl --system introspect org.freedesktop.NetworkManager '$WP' | grep -q Bitrate"
# Device.Statistics (plasma-nm's speeds): counters move only while a rate is set
check "statistics: RefreshRateMs settable" busctl --system set-property org.freedesktop.NetworkManager "$WP" org.freedesktop.NetworkManager.Device.Statistics RefreshRateMs u 1000
check "statistics: rate read back" bash -c "busctl --system get-property org.freedesktop.NetworkManager '$WP' org.freedesktop.NetworkManager.Device.Statistics RefreshRateMs | grep -qx 'u 1000'"
busctl --system set-property org.freedesktop.NetworkManager "$WP" org.freedesktop.NetworkManager.Device.Statistics RefreshRateMs u 0
# modify, delete
check "con modify Home priority" nm con modify Home connection.autoconnect-priority 7
check "the keyfile has the priority" bash -c "grep -q '^autoconnect-priority=7' '$f'"
check "con delete Open" nm con delete Open
check "Open is gone" bash -c "! $NMCLI -t -f NAME con show | grep -qx Open"
check "WPA3-only is refused with a reason" bash -c "! $NMCLI dev wifi connect New3 password 'whatever123' 2>&1 | grep -q 'successfully'"

# the secret agent: an agent-owned psk is asked from nmcli --ask (stdin), never saved
nm con modify Home 802-11-wireless-security.psk-flags 1 >/dev/null 2>&1
check "agent-owned: psk not in the keyfile" bash -c "! grep -q '^psk=' '$f'"
nm con down Home >/dev/null 2>&1
out=$(printf 'correct horse\n' | timeout 60 "$NMCLI" --ask con up Home 2>&1) && ok "agent: nmcli --ask gives the password" || bad "agent: nmcli --ask gives the password" "$out"
check "agent: Home active" bash -c "$NMCLI -t -f NAME con show --active | grep -qx Home"

# idle: no signals while nothing changes (plasma-nm would wake for each)
if command -v dbus-monitor >/dev/null; then
    sleep 3
    timeout 8 dbus-monitor --system "type='signal',path_namespace='/org/freedesktop/NetworkManager'" >mon 2>/dev/null
    n=$(grep '^signal' mon | grep -vc 'path=/org/freedesktop/DBus;')
    check "idle: no signals in 8 s ($n)" test "$n" -le 1; [ "$n" -le 1 ] || grep '^signal' mon | sed 's/.*path=/       /' | head -5
fi
# Wi-Fi off / on
check "radio wifi off" nm radio wifi off
check "wlan0 unavailable" bash -c "$NMCLI -t -f DEVICE,STATE dev | grep -qx 'wlan0:unavailable'"
check "radio wifi on" nm radio wifi on

# unplug and plug back in
kill -USR1 $NMPID
sleep 3
check "unplugged: no wlan0" bash -c "! $NMCLI -t -f DEVICE dev | grep -qx wlan0"
check "unplugged: Home not active" bash -c "! $NMCLI -t -f NAME con show --active | grep -qx Home"
kill -USR1 $NMPID
sleep 3
check "plugged in: wlan0 back" bash -c "$NMCLI -t -f DEVICE dev | grep -qx wlan0"

# no secret ever in the log
check "the log has no passphrase" bash -c "! grep -q -e 'correct horse' -e 'wrong passphrase' -e whatever123 log"
check "hydra-nm still running" kill -0 $NMPID
kill $NMPID
wait $NMPID 2>/dev/null
echo "integration: $pass passed, $fail failed"
if [ $fail != 0 ]; then
    echo "--- hydra-nm log (tail)"
    tail -40 log
fi
[ $fail = 0 ]
