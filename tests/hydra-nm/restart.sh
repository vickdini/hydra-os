#!/bin/bash
# Inside /opt/u2604 (tests/hydra-nm/integration.sh), after wpa3.sh: wave 25 (25-W), the
# driver restart and the system's Wi-Fi country (docs/wifi-plan.md 15). hydra-nm with the
# fake driver, --no-polkit, its own bus, --crda a test file.
#   - REGDOMAIN= of the crda file is told to the driver (its INFO: country=, country_from=nm);
#     review 1: failed requests (the fake's country_fail=2) are tried again with back-off
#   - SIGUSR2 restarts the fake driver (a new instance, not joined, country forgotten):
#     hydra-nm says so, joins the last network again and tells the country again
# Prints one line per check and "restart: N passed, M failed".
cd "$T"
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "  ok   $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL $1"; [ -n "${2:-}" ] && echo "$2" | sed 's/^/       /'; }
check() { # check NAME COMMAND...
    local n=$1
    shift
    local out
    if out=$("$@" 2>&1); then ok "$n"; else bad "$n" "$out"; fi
}
export LD_LIBRARY_PATH=$T/nm/usr/lib/x86_64-linux-gnu
NMCLI="$T/nm/usr/bin/nmcli"
nm() { timeout 60 "$NMCLI" "$@"; }
sed -e "s|$T/sbus|$T/rsbus|" bus.conf >rsbus.conf
dbus-daemon --config-file="$T/rsbus.conf" --fork --nopidfile
for i in $(seq 50); do [ -S rsbus ] && break; sleep 0.1; done
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$T/rsbus"
NM=org.freedesktop.NetworkManager
# (review 1: the first two country requests fail: tried again after 5 s and 10 s)
printf 'scan_ms=500\ncountry_fail=2\nHome|correct horse|-48|6\nOpen|-|-70|36\n' >rsnets
printf '# test\nREGDOMAIN=de\n' >rscrda
mkdir -m 700 rsconns
./hydra-nm -v --fake-wifi rsnets --no-polkit --dir rsconns --crda rscrda --bus "$DBUS_SYSTEM_BUS_ADDRESS" --log rslog &
NMPID=$!
for i in $(seq 50); do busctl --system status $NM >/dev/null 2>&1 && break; sleep 0.1; done
echo "restart (wave 25: driver restart, the system's Wi-Fi country)"
waitlog() { # waitlog PATTERN [COUNT]: up to 20 s for COUNT (1) log lines matching
    local n=${2:-1}
    for i in $(seq 80); do [ "$(grep -c -- "$1" rslog 2>/dev/null)" -ge "$n" ] && return 0; sleep 0.25; done
    echo "log:"; tail -15 rslog
    return 1
}
active() { nm -t -f NAME,DEVICE con show --active 2>/dev/null | grep -q '^Home:wlan0$'; }
waitactive() {
    for i in $(seq 80); do active && return 0; sleep 0.25; done
    nm -t -f NAME,DEVICE,STATE con show --active
    return 1
}
check "crda file read" waitlog "Wi-Fi country: DE (rscrda)"
check "a failed country request is logged" waitlog "Wi-Fi country DE not taken by the driver: Input/output error (tried again, every 5 s at first)"
waitlog30() { for i in $(seq 120); do grep -q -- "$1" rslog 2>/dev/null && return 0; sleep 0.25; done; tail -15 rslog; return 1; }
check "country DE told to the driver after the retries" waitlog30 "Wi-Fi country DE told to the driver"
check "the failure logged once" bash -c "[ \$(grep -c 'not taken by the driver' rslog) = 1 ]"
timeout 30 "$NMCLI" dev wifi rescan >/dev/null 2>&1
check "nmcli dev wifi connect Home" nm dev wifi connect Home password "correct horse"
check "Home active" waitactive
kill -USR2 $NMPID
check "hydra-nm sees the restart" waitlog "Wi-Fi driver restarted (instance"
check "the connection is noted for the comeback" waitlog "it is joined again when the Wi-Fi driver is back"
check "joined again after the restart" waitlog "Wi-Fi driver back: joining Home again"
check "Home active again" waitactive
check "country DE told again to the new instance" waitlog "Wi-Fi country DE told to the driver" 2
# a user's disconnect is not undone by a later restart
check "nmcli dev disconnect wlan0" nm dev disconnect wlan0
kill -USR2 $NMPID
check "second restart seen" waitlog "Wi-Fi driver restarted (instance" 2
sleep 3
check "after a disconnect, no rejoin" bash -c "[ \$(grep -c 'Wi-Fi driver back: joining' rslog) = 1 ]"
check "hydra-nm still running" kill -0 $NMPID
kill $NMPID
wait $NMPID 2>/dev/null
echo "restart: $pass passed, $fail failed"
if [ $fail != 0 ]; then
    echo "--- hydra-nm log (tail)"
    tail -40 rslog
    exit 1
fi
