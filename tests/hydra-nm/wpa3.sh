#!/bin/bash
# Inside /opt/u2604 (tests/hydra-nm/integration.sh), after security.sh: wave 24 (24-W), the
# access point objects and WPA3 (docs/wifi-plan.md 13.11). hydra-nm with the fake driver
# (nmcore.h: scans take scan_ms, the list during a scan has only the first network as the
# real driver's, SIGHUP reads the networks and the caps again), --no-polkit, its own bus.
#   - one AccessPoint path per BSSID across scans, also during a scan with a short list; no
#     AccessPointAdded/Removed for networks that stay; a network goes after two scans without it
#   - a WPA2/WPA3 transition network: RsnFlags without SAE, nmcli "WPA2", key-mgmt wpa-psk
#     while the driver has no SAE; with caps=sae: RsnFlags with SAE, "WPA2 WPA3", sae
#   - AvailableConnections: a saved Wi-Fi connection only while its network is heard (it
#     leaves and comes back with PropertiesChanged); ActivateConnection with it and the AP
#   - AddAndActivateConnection with an empty 802-11-wireless setting and an access point: the
#     SSID is the AP's; an access point that is not in the scan list: a clear error
#   - WirelessCapabilities and InterfaceFlags as the driver can do them
# Prints one line per check and "wpa3: N passed, M failed".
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
sed -e "s|$T/sbus|$T/w3bus|" bus.conf >w3bus.conf
dbus-daemon --config-file="$T/w3bus.conf" --fork --nopidfile
for i in $(seq 50); do [ -S w3bus ] && break; sleep 0.1; done
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$T/w3bus"
NM=org.freedesktop.NetworkManager
P=/org/freedesktop/NetworkManager
WL=$NM.Device.Wireless
bc() { timeout 30 busctl --system call --timeout=25 $NM "$@"; }
prop() { timeout 30 busctl --system get-property $NM "$@"; }

NETS_BASE='scan_ms=1500
Home|correct horse|-48|6
Hot|hotspot pass|-50|11|trans
W3|wpa3 secret|-60|1|sae'
nets() { # nets [CAPS-LINE] [without SSID]
    {
        [ -n "${1:-}" ] && echo "$1"
        echo "$NETS_BASE" | { if [ -n "${2:-}" ]; then grep -v "^$2|"; else cat; fi; }
    } >w3nets
    [ -n "${NMPID:-}" ] && kill -HUP "$NMPID"
    sleep 0.5
}
NMPID=
nets ""
mkdir -m 700 w3conns
HAVE_MON=0
if command -v dbus-monitor >/dev/null; then
    HAVE_MON=1
    dbus-monitor --system "type='signal',interface='$WL'" "type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'" >w3mon 2>/dev/null &
    MONPID=$!
    sleep 0.5
fi
./hydra-nm -v --fake-wifi w3nets --no-polkit --dir w3conns --bus "$DBUS_SYSTEM_BUS_ADDRESS" --log w3log &
NMPID=$!
for i in $(seq 50); do busctl --system status $NM >/dev/null 2>&1 && break; sleep 0.1; done
echo "wpa3 (wave 24: access point paths, transition networks, saved connections)"
WP=$(bc $P $NM GetDeviceByIpIface s wlan0 | awk '{print $2}' | tr -d '"')
check "wlan0 is there" test -n "$WP"
aps() { bc "$WP" $WL GetAllAccessPoints | tr ' ' '\n' | grep AccessPoint/ | tr -d '"' | sort | tr '\n' ' '; }
scan() { bc "$WP" $WL RequestScan 'a{sv}' 0 >/dev/null; }
# the AP path of SSID (one network per SSID here)
ap_for() {
    local want p
    want="ay ${#1} $(printf '%s' "$1" | od -An -tu1 | xargs)"
    for p in $(aps); do
        [ "$(prop "$p" $NM.AccessPoint Ssid 2>/dev/null)" = "$want" ] && { echo "$p"; return; }
    done
}
mon_count() { # mon_count MEMBER: signals of that name so far
    grep -c "member=$1\$\|member=$1 " w3mon 2>/dev/null || true
}
avail() { prop "$WP" $NM.Device AvailableConnections; }
cpath() { bc $P/Settings $NM.Settings GetConnectionByUuid s "$("$NMCLI" -g connection.uuid con show "$1")" | awk '{print $2}' | tr -d '"'; }

# ---- 1. stable paths ----
check "WirelessCapabilities: TKIP CCMP RSN 2.4/5 GHz, no WPA1 (1836)" bash -c "[ \"\$(busctl --system get-property $NM $WP $WL WirelessCapabilities)\" = 'u 1836' ]"
check "InterfaceFlags: up, no carrier while idle (1)" bash -c "[ \"\$(busctl --system get-property $NM $WP $NM.Device InterfaceFlags)\" = 'u 1' ]"
check "first scan (nmcli rescan)" timeout 30 "$NMCLI" dev wifi rescan
sleep 2
A1=$(aps)
check "three access points ($A1)" test "$(echo $A1 | wc -w)" = 3
added0=$(mon_count AccessPointAdded)
scan
sleep 0.6
A_mid=$(aps)
check "during a scan (the driver's list has one network): the same paths" test "$A_mid" = "$A1"
sleep 1.6
scan
sleep 2
scan
sleep 0.7
A_mid2=$(aps)
sleep 1.5
A2=$(aps)
check "after three more scans: the same paths" test "$A2" = "$A1" -a "$A_mid2" = "$A1"
if [ $HAVE_MON = 1 ]; then
    check "AccessPointAdded only for the three new networks ($(mon_count AccessPointAdded))" test "$(mon_count AccessPointAdded)" = 3 -a "$added0" = 3
    check "no AccessPointRemoved while they stay ($(mon_count AccessPointRemoved))" test "$(mon_count AccessPointRemoved)" = 0
fi
check "the log: 3 APs new in all, none gone" bash -c "[ \"\$(grep -o 'access points: [0-9]* new' w3log | awk '{s += \$3} END {print s}')\" = 3 ] && ! grep -q 'new, [1-9][0-9]* gone' w3log"

# ---- 2. a transition network without SAE in the driver ----
HOT=$(ap_for Hot)
W3=$(ap_for W3)
HOME=$(ap_for Home)
check "Hot, W3, Home found" test -n "$HOT" -a -n "$W3" -a -n "$HOME"
check "no caps: Hot's RsnFlags without SAE (0x188)" bash -c "[ \"\$(busctl --system get-property $NM $HOT $NM.AccessPoint RsnFlags)\" = 'u 392' ]"
check "no caps: W3 (WPA3 only) keeps SAE (0x488)" bash -c "[ \"\$(busctl --system get-property $NM $W3 $NM.AccessPoint RsnFlags)\" = 'u 1160' ]"
L=$(nm -t -f SSID,SECURITY dev wifi list)
check "nmcli: Hot WPA2, W3 WPA3, Home WPA2" bash -c "echo '$L' | grep -qx 'Hot:WPA2' && echo '$L' | grep -qx 'W3:WPA3' && echo '$L' | grep -qx 'Home:WPA2'"
check "the log: caps none" grep -q 'Wi-Fi driver caps: none' w3log
# the ssid from the access point (an empty 802-11-wireless setting), key-mgmt from its flags
check "AddAndActivate: empty 802-11-wireless + specific_object Hot" bc $P $NM AddAndActivateConnection 'a{sa{sv}}oo' 2 802-11-wireless 0 \
    802-11-wireless-security 1 psk s "hotspot pass" "$WP" "$HOT"
sleep 3
check "Hot active (SSID from the AP)" bash -c "$NMCLI -t -f NAME,DEVICE con show --active | grep -qx 'Hot:wlan0'"
check "the new connection's ssid is Hot" bash -c "[ \"\$($NMCLI -g 802-11-wireless.ssid con show Hot)\" = Hot ]"
check "no caps: chosen key-mgmt wpa-psk" bash -c "[ \"\$($NMCLI -g 802-11-wireless-security.key-mgmt con show Hot)\" = wpa-psk ]"
check "the log: the driver used psk, pmf off" grep -q 'Hot: connected (key-mgmt wpa-psk; the driver used psk, pmf off)' w3log
check "active connection's SpecificObject is Hot's AP" bash -c "a=\$(busctl --system get-property $NM $WP $NM.Device ActiveConnection | awk '{print \$2}' | tr -d '\"'); [ \"\$(busctl --system get-property $NM \$a $NM.Connection.Active SpecificObject)\" = 'o \"$HOT\"' ]"
check "InterfaceFlags: up, lower up, carrier (0x10003)" bash -c "[ \"\$(busctl --system get-property $NM $WP $NM.Device InterfaceFlags)\" = 'u 65539' ]"
check "the joined AP's path stays" test "$(ap_for Hot)" = "$HOT"
out=$(bc $P $NM AddAndActivateConnection 'a{sa{sv}}oo' 1 802-11-wireless 0 "$WP" $P/AccessPoint/999 2>&1)
check "AddAndActivate with an AP not in the scan list: a clear error" bash -c "echo '$out' | grep -q 'not in the scan list'"
out=$(bc $P $NM AddAndActivateConnection 'a{sa{sv}}oo' 2 802-11-wireless 0 802-11-wireless-security 2 key-mgmt s sae psk s "hotspot pass" "$WP" "$HOT" 2>&1)
check "no caps: key-mgmt sae refused with a reason" bash -c "echo '$out' | grep -q 'needs SAE in the Wi-Fi driver'"
out=$(bc $P $NM AddAndActivateConnection 'a{sa{sv}}oo' 2 802-11-wireless 0 802-11-wireless-security 1 psk s "wpa3 secret" "$WP" "$W3" 2>&1)
check "no caps: WPA3-only W3 refused with a reason" bash -c "echo '$out' | grep -q 'WPA3-only'"
check "Hot still active" bash -c "$NMCLI -t -f NAME,DEVICE con show --active | grep -qx 'Hot:wlan0'"
nm con delete Hot >/dev/null 2>&1

# ---- 3. a saved connection (nmcli) and AvailableConnections ----
check "nmcli con add HotP (wpa-psk, no autoconnect)" nm con add type wifi con-name HotP ssid Hot wifi-sec.key-mgmt wpa-psk \
    wifi-sec.psk "hotspot pass" connection.autoconnect no
HP=$(cpath HotP)
check "HotP has a path ($HP)" test -n "$HP"
check "HotP in AvailableConnections while Hot is heard" bash -c "busctl --system get-property $NM $WP $NM.Device AvailableConnections | grep -q '\"$HP\"'"
nets "" Hot
scan
sleep 2
check "a scan without Hot: its AP stays (missed once)" test "$(ap_for Hot)" = "$HOT"
check "... and HotP stays available" bash -c "busctl --system get-property $NM $WP $NM.Device AvailableConnections | grep -q '\"$HP\"'"
rem0=$(mon_count AccessPointRemoved)
scan
sleep 2
check "a second scan without Hot: its AP is gone" test -z "$(ap_for Hot)"
check "HotP left AvailableConnections" bash -c "! busctl --system get-property $NM $WP $NM.Device AvailableConnections | grep -q '\"$HP\"'"
[ $HAVE_MON = 1 ] && check "one AccessPointRemoved (Hot)" test "$(mon_count AccessPointRemoved)" = $((rem0 + 1))
check "the other APs kept their paths" bash -c "[ '$(ap_for W3)' = '$W3' ] && [ '$(ap_for Home)' = '$HOME' ]"
if [ $HAVE_MON = 1 ]; then
    kill $MONPID 2>/dev/null
    dbus-monitor --system "type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',path='$WP'" >w3mon2 2>/dev/null &
    MON2=$!
    sleep 0.5
fi
nets ""
scan
sleep 2.5
HOT2=$(ap_for Hot)
check "Hot heard again (a new AP object $HOT2)" test -n "$HOT2"
check "HotP back in AvailableConnections" bash -c "busctl --system get-property $NM $WP $NM.Device AvailableConnections | grep -q '\"$HP\"'"
if [ $HAVE_MON = 1 ]; then
    kill $MON2 2>/dev/null
    # (only AvailableConnections changes on the Device interface here: nothing is joined)
    check "PropertiesChanged of wlan0's Device interface, with HotP" bash -c "grep -A1 'member=PropertiesChanged' w3mon2 | grep -q 'string \"org.freedesktop.NetworkManager.Device\"\$' && grep -q '\"$HP\"' w3mon2"
fi
nconn=$("$NMCLI" -t -f NAME con show | wc -l)
check "ActivateConnection HotP with Hot's AP" bc $P $NM ActivateConnection ooo "$HP" "$WP" "$HOT2"
sleep 3
check "HotP active (the saved connection, not a new one)" bash -c "$NMCLI -t -f NAME,DEVICE con show --active | grep -qx 'HotP:wlan0'"
check "no connection added" test "$("$NMCLI" -t -f NAME con show | wc -l)" = "$nconn"
check "the log: HotP joined with psk" grep -q 'HotP: connected (key-mgmt wpa-psk; the driver used psk' w3log
nm con down HotP >/dev/null 2>&1
check "ActivateConnection HotP with no AP (/): the strongest Hot" bc $P $NM ActivateConnection ooo "$HP" "$WP" /
sleep 3
check "HotP active again, SpecificObject Hot's AP" bash -c "a=\$(busctl --system get-property $NM $WP $NM.Device ActiveConnection | awk '{print \$2}' | tr -d '\"'); [ \"\$(busctl --system get-property $NM \$a $NM.Connection.Active SpecificObject)\" = 'o \"$HOT2\"' ]"
nm con down HotP >/dev/null 2>&1

# ---- 4. SAE in the driver's caps ----
nets "caps=sae pmf h2e"
sleep 2.5
check "caps sae: Hot's path is kept" test "$(ap_for Hot)" = "$HOT2"
check "caps sae: Hot's RsnFlags with SAE (0x588)" bash -c "[ \"\$(busctl --system get-property $NM $HOT2 $NM.AccessPoint RsnFlags)\" = 'u 1416' ]"
L=$(nm -t -f SSID,SECURITY dev wifi list)
check "nmcli: Hot 'WPA2 WPA3', W3 WPA3" bash -c "echo '$L' | grep -qx 'Hot:WPA2 WPA3' && echo '$L' | grep -qx 'W3:WPA3'"
check "the log: caps sae pmf h2e" grep -q 'Wi-Fi driver caps: sae pmf h2e' w3log
check "caps sae: AddAndActivate Hot without key-mgmt" bc $P $NM AddAndActivateConnection 'a{sa{sv}}oo' 2 802-11-wireless 0 \
    802-11-wireless-security 1 psk s "hotspot pass" "$WP" "$HOT2"
sleep 3
check "Hot active" bash -c "$NMCLI -t -f NAME,DEVICE con show --active | grep -qx 'Hot:wlan0'"
check "caps sae: the transition network chose key-mgmt sae" bash -c "[ \"\$($NMCLI -g 802-11-wireless-security.key-mgmt con show Hot)\" = sae ]"
check "the log: the driver used sae, pmf on" grep -q 'Hot: connected (key-mgmt sae; the driver used sae, pmf on)' w3log
check "the log: method SAE (WPA3)" grep -q 'Wi-Fi link: method SAE (WPA3), management frame protection on' w3log
check "caps sae: AddAndActivate W3 with key-mgmt sae" bc $P $NM AddAndActivateConnection 'a{sa{sv}}oo' 2 802-11-wireless 0 \
    802-11-wireless-security 2 key-mgmt s sae psk s "wpa3 secret" "$WP" "$W3"
sleep 3
check "W3 (WPA3 only) active" bash -c "$NMCLI -t -f NAME,DEVICE con show --active | grep -qx 'W3:wlan0'"
check "caps sae: the wpa-psk profile HotP joins (the driver chose sae)" nm con up HotP
check "the log: HotP joined with sae" grep -q 'HotP: connected (key-mgmt wpa-psk; the driver used sae' w3log
check "nmcli dev wifi connect W3 with the password" nm dev wifi connect W3 password "wpa3 secret"

# ---- 4b. Transition Disable (review 2): the saved wpa-psk profile becomes sae, on disk too ----
NETS_BASE=$(echo "$NETS_BASE" | sed 's/^\(Hot|.*\)|trans$/\1|trans-td/')
nets "caps=sae pmf h2e"
sleep 2.5
check "Transition Disable: HotP joins" nm con up HotP
check "the log: Transition Disable, key-mgmt wpa-psk -> sae" grep -q 'HotP: the access point disabled WPA2/WPA3 transition (Transition Disable): key-mgmt wpa-psk -> sae' w3log
check "HotP's key-mgmt is sae now" bash -c "[ \"\$($NMCLI -g 802-11-wireless-security.key-mgmt con show HotP)\" = sae ]"
check "... and in its keyfile" bash -c "grep -l '^id=HotP\$' w3conns/* | xargs grep -q '^key-mgmt=sae\$'"

# ---- 5. SAE gone again (an older driver): a sae connection is refused with a reason ----
nm con down W3 >/dev/null 2>&1
nets ""
sleep 2.5
out=$(nm con up Hot 2>&1)
check "no caps: con up of a sae connection refused with a reason" bash -c "echo '$out' | grep -q 'needs SAE in the Wi-Fi driver'"
check "no caps again: Hot's RsnFlags without SAE" bash -c "[ \"\$(busctl --system get-property $NM $(ap_for Hot) $NM.AccessPoint RsnFlags)\" = 'u 392' ]"

check "the log has no passphrase" bash -c "! grep -q -e 'hotspot pass' -e 'wpa3 secret' -e 'correct horse' w3log"
check "hydra-nm still running" kill -0 $NMPID
kill $NMPID
wait $NMPID 2>/dev/null
[ $HAVE_MON = 1 ] && kill $MONPID 2>/dev/null
echo "wpa3: $pass passed, $fail failed"
if [ $fail != 0 ]; then
    echo "--- hydra-nm log (tail)"
    tail -40 w3log
fi
[ $fail = 0 ]
