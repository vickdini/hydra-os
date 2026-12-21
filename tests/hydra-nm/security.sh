#!/bin/bash
# Inside /opt/u2604 (tests/hydra-nm/integration.sh), after inner.sh: what other users may do
# to the root daemon (review 1 of 23-N). hydra-nm runs with --test-polkit (polkit's answers
# for callers other than root given by the test), callers are root, nobody (65534) and
# daemon (1) through setpriv; busctl and the test agent (agent.c) make the calls.
# Prints one line per check and "security: N passed, M failed".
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
# (others must reach the bus socket and the test's files)
chmod 711 "$T"
cp bus.conf sec.conf
sed -i "s|$T/sbus|$T/secbus|" sec.conf
dbus-daemon --config-file="$T/sec.conf" --fork --nopidfile
for i in $(seq 50); do [ -S secbus ] && break; sleep 0.1; done
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$T/secbus"
NM=org.freedesktop.NetworkManager
P=/org/freedesktop/NetworkManager
SET=$P/Settings
PROPS=org.freedesktop.DBus.Properties
as_nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"; }
as_daemon() { setpriv --reuid=1 --regid=1 --clear-groups -- "$@"; }
bc() { timeout 30 busctl --system call --timeout=25 $NM "$@"; }
ubc() { setpriv --reuid=65534 --regid=65534 --clear-groups -- timeout 30 busctl --system call --timeout=25 $NM "$@"; }
dbc() { setpriv --reuid=1 --regid=1 --clear-groups -- timeout 30 busctl --system call --timeout=25 $NM "$@"; }
# the path in busctl's answer 'o "/org/..."'
opath() { awk '{print $2}' | tr -d '"'; }
NMPID=
start_nm() { # start_nm DIR POLKIT-MODE
    mkdir -p -m 700 "$1"
    ./hydra-nm -v --fake-wifi nets --dir "$1" --bus "$DBUS_SYSTEM_BUS_ADDRESS" --test-polkit "$2" --log "$1.log" &
    NMPID=$!
    for i in $(seq 50); do busctl --system status $NM >/dev/null 2>&1 && break; sleep 0.1; done
}
stop_nm() {
    kill $NMPID 2>/dev/null
    wait $NMPID 2>/dev/null
}
alive() { kill -0 $NMPID 2>/dev/null && busctl --system get-property $NM $P $NM Version >/dev/null 2>&1; }
# an a{sa{sv}} for busctl (into the array WS): a Wi-Fi connection ID for SSID
wifi_settings() { # ID SSID UUID-OR-"" PERM-OR-"" PSKFLAGS-OR-"" [PSK]
    local id=$1 ssid=$2 uuid=$3 perm=$4 flags=$5 psk=${6:-}
    local extra=() ne=3
    [ -n "$uuid" ] && extra+=(uuid s "$uuid") && ne=$((ne + 1))
    [ -n "$perm" ] && extra+=(permissions as 1 "user:$perm:") && ne=$((ne + 1))
    local sec=(key-mgmt s wpa-psk)
    [ -n "$flags" ] && sec+=(psk-flags u "$flags")
    [ -n "$psk" ] && sec+=(psk s "$psk")
    local bytes
    read -r -a bytes <<<"$(printf '%s' "$ssid" | od -An -tu1)"
    WS=(3 connection $ne id s "$id" type s 802-11-wireless autoconnect b false "${extra[@]}"
        802-11-wireless 1 ssid ay ${#ssid} "${bytes[@]}" 802-11-wireless-security $((${#sec[@]} / 3)) "${sec[@]}")
}
add() { # add [as_USER] ID SSID UUID PERM FLAGS [PSK]: the new path, or nothing
    local who=""
    case "$1" in as_*) who=$1; shift ;; esac
    wifi_settings "$@"
    $who timeout 30 busctl --system call --timeout=25 $NM $SET $NM.Settings AddConnection 'a{sa{sv}}' "${WS[@]}" 2>/dev/null | opath
}
uuid_of() { busctl --system call $NM "$1" $NM.Settings.Connection GetSettings 2>/dev/null | grep -o '"uuid" s "[^"]*"' | cut -d'"' -f4; }

echo "security (reviews 1 and 2)"
# ---- instance A: polkit says yes to others only for modify.own and network-control ----
start_nm connsA "deny:0:settings.modify.own,network-control"
WIFI=$(busctl --system call $NM $P $NM GetDeviceByIpIface s wlan0 | opath)
SYS=$(add Sys Home "" "" "" "correct horse")
check "root adds a connection for every user" test -n "$SYS"

# H1: wrongly typed calls are refused, the daemon lives on
malformed() { # NAME PATH IFACE METHOD SIG ARGS...: must fail with InvalidArgs (or a settings error)
    local n=$1
    shift
    local out
    out=$($WHO "$@" 2>&1) && { bad "malformed $n: refused" "$out"; return; }
    alive && ok "malformed $n: refused, daemon alive" || bad "malformed $n: daemon died" "$out"
}
for WHO in bc ubc; do
    w=$([ $WHO = bc ] && echo root || echo nobody)
    malformed "$w AddConnection a{ii}" $SET $NM.Settings AddConnection 'a{ii}' 1 1 2
    malformed "$w AddConnectionUnsaved a{ii}" $SET $NM.Settings AddConnectionUnsaved 'a{ii}' 1 1 2
    malformed "$w AddConnection2 bad flags" $SET $NM.Settings AddConnection2 'a{sa{sv}}sa{sv}' 0 x 0
    malformed "$w AddAndActivateConnection a{ii}oo" $P $NM AddAndActivateConnection 'a{ii}oo' 1 1 2 / /
    malformed "$w AddAndActivateConnection without oo" $P $NM AddAndActivateConnection 'a{sa{sv}}' 0
    malformed "$w AddAndActivateConnection2 a{ss}" $P $NM AddAndActivateConnection2 'a{ss}ooa{sv}' 1 a b / / 0
    malformed "$w Properties.Set ssi" $P $PROPS Set ssi $NM WirelessEnabled 1
    malformed "$w Properties.Set ss" $P $PROPS Set ss $NM WirelessEnabled
    malformed "$w Properties.Get i" $P $PROPS Get i 1
    malformed "$w Properties.GetAll u" $P $PROPS GetAll u 1
    malformed "$w RequestScan a{ss}" "$WIFI" $NM.Device.Wireless RequestScan 'a{ss}' 0
    malformed "$w Reapply a{ii}tu" "$WIFI" $NM.Device Reapply 'a{ii}tu' 0 0 0
    malformed "$w Update a{ii}" "$SYS" $NM.Settings.Connection Update 'a{ii}' 0
    malformed "$w UpdateUnsaved s" "$SYS" $NM.Settings.Connection UpdateUnsaved s x
    malformed "$w Update2 without flags" "$SYS" $NM.Settings.Connection Update2 'a{sa{sv}}' 0
    malformed "$w GetSecrets u" "$SYS" $NM.Settings.Connection GetSecrets u 1
    malformed "$w Delete with an argument" "$SYS" $NM.Settings.Connection Delete s x
    malformed "$w Register i" $P/AgentManager $NM.AgentManager Register i 5
    malformed "$w ActivateConnection oo" $P $NM ActivateConnection oo "$SYS" /
    # the outer type right, a value inside wrong
    malformed "$w ssid as" $SET $NM.Settings AddConnection 'a{sa{sv}}' 2 connection 1 type s 802-11-wireless 802-11-wireless 1 ssid as 1 x
    malformed "$w permissions ai" $SET $NM.Settings AddConnection 'a{sa{sv}}' 1 connection 2 type s 802-11-wireless permissions ai 1 5
    malformed "$w two users" $SET $NM.Settings AddConnection 'a{sa{sv}}' 2 connection 2 type s 802-11-wireless permissions as 2 user:a: user:b: \
        802-11-wireless 1 ssid ay 1 65
    malformed "$w Update ssid as" "$SYS" $NM.Settings.Connection Update 'a{sa{sv}}' 1 802-11-wireless 1 ssid as 1 x
done
check "after the malformed calls: Sys still there" bash -c "busctl --system call $NM '$SYS' $NM.Settings.Connection GetSettings | grep -q '\"Sys\"'"

# H2: uuids and keyfile values
U1='../../../../../../../../../../tmp/zz'
out=$(add w23n-dots Home "$U1" "" "" 2>&1)
check "uuid ../ (36 characters) refused" test -z "$out"
check "nothing written outside the directory" test ! -e /tmp/zz.nmconnection
out=$(bc $SET $NM.Settings AddConnection 'a{sa{sv}}' 2 connection 3 id s nl type s 802-11-wireless uuid s $'aaaaaaaa-bbbb-cccc-dddd-eeeee\neeeeee' \
    802-11-wireless 1 ssid ay 1 65 2>&1) && bad "uuid with a newline refused" "$out" || ok "uuid with a newline refused"
UP=$(add Upper Home "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE" "" "")
check "an upper-case uuid is taken (in lower case)" bash -c "[ \"\$(busctl --system call $NM '$UP' $NM.Settings.Connection GetSettings | grep -o '\"uuid\" s \"[^\"]*\"')\" = '\"uuid\" s \"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\"' ]"
out=$(bc $SET $NM.Settings AddConnection 'a{sa{sv}}' 2 connection 3 id s ifn type s 802-11-wireless interface-name s "$(printf 'wlan0\n[x]')" \
    802-11-wireless 1 ssid ay 1 65 2>&1) && bad "interface-name with a newline refused" "$out" || ok "interface-name with a newline refused"
out=$(bc $SET $NM.Settings AddConnection 'a{sa{sv}}' 2 connection 3 id s pu type s 802-11-wireless permissions as 1 "$(printf 'user:root\n[ipv4]:')" \
    802-11-wireless 1 ssid ay 1 65 2>&1) && bad "a user name with a newline refused" "$out" || ok "a user name with a newline refused"
out=$(bc $SET $NM.Settings AddConnection 'a{sa{sv}}' 3 connection 2 id s m6 type s 802-11-wireless 802-11-wireless 1 ssid ay 1 65 \
    ipv6 1 method s "$(printf 'auto\nx=y')" 2>&1) && bad "ipv6.method with a newline refused" "$out" || ok "ipv6.method with a newline refused"
EV=$(add "$(printf 'a/../b\nuuid=evil')" Home "" "" "")
check "an id with / and a newline is taken" test -n "$EV"
check "... its keyfile in the directory, one uuid= line" bash -c "f=\$(grep -lF 'id=a/../b' connsA/* | head -1); [ -n \"\$f\" ] && [ \$(grep -c '^uuid=' \"\$f\") = 1 ] && ! grep -q '^uuid=evil' \"\$f\""
S1=$(add Same Home "" "" "")
S2=$(add Same Home "" "" "")
check "two connections named alike: two files in the directory" bash -c "[ \$(ls connsA | grep -c Same) = 1 ] && ls connsA | grep -q \"\$(busctl --system call $NM '$S2' $NM.Settings.Connection GetSettings | grep -o '\"uuid\" s \"[^\"]*\"' | cut -d'\"' -f4).nmconnection\""
check "no file outside the directory" bash -c "! ls /etc/NetworkManager/system-connections 2>/dev/null | grep -q -e Same -e zz"

# H3: what needs polkit (modify.system, wifi.scan, statistics, enable-disable-wifi denied here)
F=$(grep -l '^id=Sys$' connsA/* | head -1)
out=$(ubc "$SYS" $NM.Settings.Connection ClearSecrets 2>&1) && bad "nobody: ClearSecrets of every user's connection denied" "$out" ||
    ok "nobody: ClearSecrets of every user's connection denied"
check "... the psk is still in the keyfile" grep -q '^psk=correct horse' "$F"
out=$(ubc "$SYS" $NM.Settings.Connection Save 2>&1) && bad "nobody: Save denied" "$out" || ok "nobody: Save denied"
out=$(ubc "$WIFI" $NM.Device.Wireless RequestScan 'a{sv}' 0 2>&1) && bad "nobody: RequestScan denied (wifi.scan)" "$out" ||
    ok "nobody: RequestScan denied (wifi.scan)"
out=$(as_nobody timeout 30 busctl --system set-property $NM "$WIFI" $NM.Device.Statistics RefreshRateMs u 1000 2>&1) &&
    bad "nobody: RefreshRateMs denied" "$out" || ok "nobody: RefreshRateMs denied"
check "... RefreshRateMs still 0" bash -c "busctl --system get-property $NM '$WIFI' $NM.Device.Statistics RefreshRateMs | grep -qx 'u 0'"
out=$(as_nobody timeout 30 busctl --system set-property $NM $P $NM WirelessEnabled b false 2>&1) && bad "nobody: WirelessEnabled denied" "$out" ||
    ok "nobody: WirelessEnabled denied"
out=$(ubc "$SYS" $NM.Settings.Connection GetSecrets s 802-11-wireless-security 2>&1) && bad "nobody: GetSecrets denied" "$out" ||
    ok "nobody: GetSecrets denied"
out=$(ubc "$SYS" $NM.Settings.Connection Delete 2>&1) && bad "nobody: Delete denied" "$out" || ok "nobody: Delete denied"
check "root: RequestScan" bc "$WIFI" $NM.Device.Wireless RequestScan 'a{sv}' 0
check "root: ClearSecrets" bc "$SYS" $NM.Settings.Connection ClearSecrets
check "... the psk is gone from the keyfile" bash -c "! grep -q '^psk=' '$F'"

# M2: a connection names only its caller as its user; a new user needs modify.system
out=$(add as_nobody ForDaemon Home "" daemon "" 2>&1)
check "nobody cannot make a connection for daemon" test -z "$out"
MINE=$(add as_nobody Mine Home "" nobody 1)
check "nobody makes its own connection (modify.own)" test -n "$MINE"
check "... its keyfile names nobody" bash -c "grep -l '^id=Mine$' connsA/* | xargs grep -qx 'permissions=user:nobody:;'"
out=$(ubc "$MINE" $NM.Settings.Connection Update 'a{sa{sv}}' 1 connection 1 permissions as 1 user:daemon: 2>&1) &&
    bad "nobody cannot give its connection to daemon" "$out" || ok "nobody cannot give its connection to daemon"
out=$(ubc "$MINE" $NM.Settings.Connection Update 'a{sa{sv}}' 1 connection 1 permissions as 0 2>&1) &&
    bad "nobody cannot make its connection every user's (modify.system)" "$out" || ok "nobody cannot make its connection every user's (modify.system)"
check "nobody updates its own connection (modify.own)" ubc "$MINE" $NM.Settings.Connection Update 'a{sa{sv}}' 1 connection 1 autoconnect-priority i 3
check "nobody clears its own connection's secrets" ubc "$MINE" $NM.Settings.Connection ClearSecrets
check "... still nobody's" bash -c "busctl --system call $NM '$MINE' $NM.Settings.Connection GetSettings | grep -q 'user:nobody:'"
# L7: another user's connection is not shown to nobody, nor activated by it
DM=$(add as_daemon DaemonOwn Home "" daemon 1)
check "daemon makes its own connection" test -n "$DM"
check "nobody's list lacks daemon's connection" bash -c "! setpriv --reuid=65534 --regid=65534 --clear-groups -- busctl --system call $NM $SET $NM.Settings ListConnections | grep -q '\"$DM\"'"
check "root's list has it" bash -c "busctl --system call $NM $SET $NM.Settings ListConnections | grep -q '\"$DM\"'"
out=$(ubc "$DM" $NM.Settings.Connection GetSettings 2>&1) && bad "nobody: GetSettings of daemon's connection denied" "$out" ||
    ok "nobody: GetSettings of daemon's connection denied"
out=$(ubc $P $NM ActivateConnection ooo "$DM" "$WIFI" / 2>&1) && bad "nobody: ActivateConnection of daemon's connection denied" "$out" ||
    ok "nobody: ActivateConnection of daemon's connection denied"
out=$(ubc $SET $NM.Settings GetConnectionByUuid s "$(uuid_of "$DM")" 2>&1) && bad "nobody: GetConnectionByUuid of daemon's: not found" "$out" ||
    ok "nobody: GetConnectionByUuid of daemon's: not found"
# review 2, L-7: a uuid in use (shown to the caller or not) or kept for a wired card's
# generated connection: refused, with one answer for all of them
uerr() { # uerr [as_USER] UUID: the error of an AddConnection with UUID
    local who="" perm=""
    case "$1" in as_*) who=$1; perm=${1#as_}; shift ;; esac
    wifi_settings L7 Home "$1" "$perm" 1
    $who timeout 30 busctl --system call --timeout=25 $NM $SET $NM.Settings AddConnection 'a{sa{sv}}' "${WS[@]}" 2>&1 >/dev/null
}
# name_uuid("hydra-wired-eth0") (hydra-nm.c; the wired test checks the function on its card)
GEN0=e1eb78b6-1da2-4df7-b6f5-85c153c9c6bb
E_INV=$(uerr as_nobody "$(uuid_of "$DM")")
E_OWN=$(uerr as_nobody "$(uuid_of "$MINE")")
E_GEN=$(uerr as_nobody $GEN0)
E_ROOT=$(uerr $GEN0)
check "L-7: nobody: daemon's (unseen) uuid refused" bash -c "echo '$E_INV' | grep -q 'in use or reserved'"
check "L-7: ... the same answer as for its own uuid" test "$E_INV" = "$E_OWN"
check "L-7: nobody: a wired card's generated uuid refused, the same answer" test "$E_GEN" = "$E_INV"
check "L-7: root: a wired card's generated uuid refused" bash -c "echo '$E_ROOT' | grep -q 'in use or reserved'"
check "L-7: no connection L7 made" bash -c "! grep -lq '^id=L7$' connsA/*"
# M3: at most 16 connections of one user
n=0
for i in $(seq 20); do
    [ -n "$(add as_nobody "q$i" Home "" nobody 1)" ] && n=$((n + 1))
done
check "nobody's quota: 16 in all ($((n + 1)))" test $((n + 1)) = 16
check "root can still add one" test -n "$(add RootAfterQuota Home "" "" "")"
check "instance A alive" alive
stop_nm

# ---- instance B: polkit says yes to others; secret agents ----
start_nm connsB allow
AGS=$(add AgentSys Home "" "" 1)
AG0=$(add AgentSys0 Home "" "" "")
NOB=$(add NobodyHome Home "" nobody 1)
check "B: connections made" bash -c "[ -n '$AGS' ] && [ -n '$AG0' ] && [ -n '$NOB' ]"
WIFI=$(busctl --system call $NM $P $NM GetDeviceByIpIface s wlan0 | opath)
: >agN.log
: >agD.log
chmod 666 agN.log agD.log
setpriv --reuid=65534 --regid=65534 --clear-groups -- ./agent test.nobody 'correct horse' "$T/agN.log" >agN.out 2>&1 &
APN=$!
setpriv --reuid=1 --regid=1 --clear-groups -- ./agent test.daemon 'correct horse' "$T/agD.log" >agD.out 2>&1 &
APD=$!
for i in $(seq 50); do grep -q registered agN.out && grep -q registered agD.out && break; sleep 0.1; done
check "two agents registered" bash -c "grep -q registered agN.out && grep -q registered agD.out"
# review 2, M-A: NameOwnerChanged counts only from the bus itself: a forged one (sent straight
# to hydra-nm by daemon, by nobody itself, by root) does not unregister nobody's agent
ANAME=$(awk '$1 == "name" {print $2}' agN.out)
check "M-A: nobody's agent has a unique name" bash -c "case '$ANAME' in :*) true ;; *) false ;; esac"
NMNAME=$(busctl --system status $NM 2>/dev/null | awk -F= '$1 == "UniqueName" {print $2}')
for who in as_daemon as_nobody ""; do
    $who dbus-send --system --type=signal --dest="${NMNAME:-$NM}" /org/freedesktop/DBus org.freedesktop.DBus.NameOwnerChanged \
        string:"$ANAME" string:"$ANAME" string:"" 2>/dev/null
done
# and one with hydra-nm's own name
dbus-send --system --type=signal --dest="${NMNAME:-$NM}" /org/freedesktop/DBus org.freedesktop.DBus.NameOwnerChanged \
    string:"$NMNAME" string:"$NMNAME" string:"" 2>/dev/null
sleep 0.5
check "M-A: forged NameOwnerChanged signals: nobody's agent still registered" bash -c "! grep -q 'secret agent test.nobody went away' connsB.log"
check "M-A: ... daemon alive" alive
active_name() { busctl --system get-property $NM "$WIFI" $NM.Device ActiveConnection | opath | xargs -r -I{} busctl --system get-property $NM {} $NM.Connection.Active Id 2>/dev/null | cut -d'"' -f2; }
dev_state() { busctl --system get-property $NM "$WIFI" $NM.Device State | awk '{print $2}'; }
wait_dev() { for i in $(seq 40); do [ "$(dev_state)" = "$1" ] && return 0; sleep 0.25; done; return 1; }
# root activates every user's agent-owned connection: no user's agent is asked
bc $P $NM ActivateConnection ooo "$AGS" "$WIFI" / >/dev/null 2>&1
sleep 3
check "root's activation: no user's agent asked" bash -c "! grep -q GET agN.log && ! grep -q GET agD.log"
check "... and not connected" bash -c "[ \"\$(busctl --system get-property $NM '$WIFI' $NM.Device State | awk '{print \$2}')\" != 100 ]"
# nobody activates it: nobody's agent only
ubc $P $NM ActivateConnection ooo "$AGS" "$WIFI" / >/dev/null 2>&1
wait_dev 100
check "nobody's activation: connected" test "$(dev_state)" = 100
check "... nobody's agent asked" grep -q "GET $AGS" agN.log
check "... daemon's agent not asked" bash -c "! grep -q GET agD.log"
check "... no SaveSecrets to anybody" bash -c "! grep -q SAVE agN.log agD.log"
bc "$WIFI" $NM.Device Disconnect >/dev/null 2>&1
sleep 1
# every user's connection whose psk the system keeps: daemon's answer is used, not kept
dbc $P $NM ActivateConnection ooo "$AG0" "$WIFI" / >/dev/null 2>&1
wait_dev 100
check "daemon's activation of AgentSys0: connected" test "$(dev_state)" = 100
check "... daemon's agent asked" grep -q "GET $AG0" agD.log
check "... nobody's agent not asked for it" bash -c "! grep -q 'GET $AG0' agN.log"
check "... the answer of a user's agent is not kept for every user" bash -c "! grep -l '^id=AgentSys0$' connsB/* | xargs grep -q '^psk='"
bc "$WIFI" $NM.Device Disconnect >/dev/null 2>&1
sleep 1
# nobody's own connection, activated by root: its owner's agent
: >agN.log
: >agD.log
chmod 666 agN.log agD.log
bc $P $NM ActivateConnection ooo "$NOB" "$WIFI" / >/dev/null 2>&1
wait_dev 100
check "root's activation of nobody's connection: nobody's agent asked" grep -q "GET $NOB" agN.log
check "... daemon's agent not asked" bash -c "! grep -q GET agD.log"
out=$(dbc $P $NM ActivateConnection ooo "$NOB" "$WIFI" / 2>&1) && bad "daemon cannot activate nobody's connection" "$out" ||
    ok "daemon cannot activate nobody's connection"
bc "$WIFI" $NM.Device Disconnect >/dev/null 2>&1
kill $APN $APD 2>/dev/null
wait $APN $APD 2>/dev/null
# an agent whose answer has the wrong type
: >agR.log
./agent test.root BADTYPE "$T/agR.log" >agR.out 2>&1 &
APR=$!
for i in $(seq 50); do grep -q registered agR.out && break; sleep 0.1; done
bc $P $NM ActivateConnection ooo "$AGS" "$WIFI" / >/dev/null 2>&1
sleep 3
check "a wrongly typed agent answer: asked" grep -q "GET $AGS" agR.log
check "... daemon alive" alive
check "... not connected" bash -c "[ \"\$(busctl --system get-property $NM '$WIFI' $NM.Device State | awk '{print \$2}')\" != 100 ]"
kill $APR 2>/dev/null
wait $APR 2>/dev/null
check "nobody: RequestScan allowed when polkit says yes" ubc "$WIFI" $NM.Device.Wireless RequestScan 'a{sv}' 0
stop_nm

# ---- instance C: polkit answers others after 3 s; a slot reused meanwhile (M4) ----
start_nm connsC allow:3000
X=$(add SlotX Home "" "" "")
as_nobody timeout 30 busctl --system call --timeout=25 $NM "$X" $NM.Settings.Connection Delete >slot.out 2>&1 &
BP=$!
sleep 0.5
bc "$X" $NM.Settings.Connection Delete >/dev/null 2>&1
Y=$(add SlotY Home "" "" "")
wait $BP
check "a delete decided after its connection went: refused" bash -c "grep -qi 'went away' slot.out"
check "... the connection now in its slot is kept" bash -c "busctl --system call $NM '$Y' $NM.Settings.Connection GetSettings | grep -q SlotY"
check "... and its keyfile" bash -c "grep -lq '^id=SlotY$' connsC/*"
# the same for an update
Z=$(add SlotZ Home "" "" "")
as_nobody timeout 30 busctl --system call --timeout=25 $NM "$Z" $NM.Settings.Connection Update 'a{sa{sv}}' 1 connection 1 id s Renamed >slot2.out 2>&1 &
BP=$!
sleep 0.5
bc "$Z" $NM.Settings.Connection Delete >/dev/null 2>&1
W=$(add SlotW Home "" "" "")
wait $BP
check "an update decided after its connection went: refused" bash -c "grep -qi 'went away' slot2.out"
check "... the connection now in its slot keeps its name" bash -c "busctl --system call $NM '$W' $NM.Settings.Connection GetSettings | grep -q SlotW"
# review 2, L-8: at most 16 calls of one sender wait for polkit (3 s each here); the rest are
# refused at once, and once the answers came the sender may ask again
WIFI=$(busctl --system call $NM $P $NM GetDeviceByIpIface s wlan0 | opath)
FL=$(as_nobody ./flood "$WIFI" 20 2>&1)
check "L-8: 20 calls of one sender at once: 16 wait for polkit, 4 refused ($FL)" bash -c "echo '$FL' | grep -qx 'ok 16 toomany 4 other 0'"
FL=$(as_nobody ./flood "$WIFI" 1 2>&1)
check "L-8: ... afterwards a call is taken again ($FL)" bash -c "echo '$FL' | grep -qx 'ok 1 toomany 0 other 0'"
check "L-8: ... root is not held up" bc "$WIFI" $NM.Device.Wireless RequestScan 'a{sv}' 0
check "instance C alive" alive
stop_nm
check "no passphrase in the logs" bash -c "! grep -q 'correct horse' connsA.log connsB.log connsC.log"
echo "security: $pass passed, $fail failed"
if [ $fail != 0 ]; then
    for l in connsA.log connsB.log connsC.log; do
        echo "--- $l (tail)"
        tail -15 $l
    done
fi
[ $fail = 0 ]
