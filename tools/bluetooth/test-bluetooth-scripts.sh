#!/bin/bash
# 24-T review 2: tests of the shell parts of Bluetooth on Hydra, on any Linux as root
# (WSL is fine): hydra-session's bluetoothd supervisor lock and install-bluetooth.sh's
# Name= handling. Everything happens in a temporary directory; nothing of the system is
# touched (the functions are taken out of the scripts with their paths replaced).
#   bash tools/bluetooth/test-bluetooth-scripts.sh      last line: TEST-BLUETOOTH-SCRIPTS OK|FAILED
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root (the supervisor gives /run/bluetooth to root)"; exit 2; }
T=$(mktemp -d /tmp/hydra-bt-test.XXXXXX)
bad=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1"; bad=1; }
check() { if eval "$2"; then ok "$1"; else no "$1"; info; fi; }
# (25-T: what a failed lock check saw)
info() {
    [ -n "$R" ] || return 0
    echo "     supervisors: $(pgrep -f "^sh $T/hydra-session" | tr '\n' ' ')bluetoothds: $(pgrep -fc "^sleep $SL$")" \
        "lock pid: $(cat "$R/hydra-supervisor/pid" 2>/dev/null) left: $(ls -d "$R"/hydra-supervisor* 2>/dev/null | tr '\n' ' ')"
}

# ---------------------------------------------------------------- the supervisor lock
R=$T/run/bluetooth
# (25-T: the fake bluetoothd sleeps a length of its own: the counts see only this run's)
SL=$((200000 + $$ % 100000))
cat >"$T/btd" <<EOF
#!/bin/sh
exec sleep $SL
EOF
chmod 755 "$T/btd"
{
    echo '#!/bin/sh'
    sed -n '/^start_bluetoothd() {/,/^}/p' "$here/userland/hydra-logind/hydra-session" |
        sed "s#/usr/libexec/bluetooth/bluetoothd#$T/btd#; s#/run/bluetooth#$R#g; s#/proc/sys/kernel/random/boot_id#$T/boot_id#g"
    echo 'start_bluetoothd'
} >"$T/hydra-session"
grep -q "$T/btd" "$T/hydra-session" || no "start_bluetoothd taken out of hydra-session"
echo "11111111-2222-3333-4444-555555555555" >"$T/boot_id"   # (this boot, as the kernel's)
mkdir -p "$T/run"
start() { sh "$T/hydra-session"; }
sups() { pgrep -f "^sh $T/hydra-session" | wc -l; }
stop_all() { pkill -f "^sh $T/hydra-session"; pkill -f "^sleep $SL$"; sleep 0.3; }

start; start; start
sleep 1
check "three starts: one supervisor" '[ "$(sups)" = 1 ]'
check "one bluetoothd" '[ "$(pgrep -fc "^sleep $SL$")" = 1 ]'
check "/run/bluetooth 0700 root" '[ "$(stat -c %a:%U "$R")" = 700:root ]'
check "log 0600" '[ "$(stat -c %a "$R/hydra-bluetoothd.log")" = 600 ]'
check "lock holds the supervisor pid" 'kill -0 "$(cat "$R/hydra-supervisor/pid")"'
stop_all
start
sleep 1
check "a dead supervisor's lock is taken over" '[ "$(sups)" = 1 ] && kill -0 "$(cat "$R/hydra-supervisor/pid")"'
stop_all
# a reused pid: alive, but not a hydra-session supervisor
sleep 1000 &
other=$!
echo "$other" >"$R/hydra-supervisor/pid"
start
sleep 1
check "a reused pid does not hold the lock" '[ "$(sups)" = 1 ] && [ "$(cat "$R/hydra-supervisor/pid")" != "$other" ]'
kill "$other" 2>/dev/null
stop_all
# an empty lock: young (a start in progress) is left alone, old is stale
rm -rf "$R/hydra-supervisor"; mkdir "$R/hydra-supervisor"
start
sleep 1
check "a young empty lock is left alone" '[ "$(sups)" = 0 ]'
touch -d '-1 min' "$R/hydra-supervisor"
start
sleep 1
check "an old empty lock is taken over" '[ "$(sups)" = 1 ]'
stop_all
# many starts racing for one stale lock: exactly one wins
for _ in 1 2 3 4 5 6 7 8; do start & done
wait
sleep 1.5
check "eight racing takeovers: one supervisor" '[ "$(sups)" = 1 ] && [ "$(pgrep -fc "^sleep $SL$")" = 1 ]'
check "no moved-away locks left" '! ls -d "$R"/hydra-supervisor.dead.* >/dev/null 2>&1'
check "no takeover lock left" '[ ! -e "$R/hydra-supervisor.take" ]'
stop_all
# (25-T, review 1 m7) a lock of another boot (its boot_id; /run outlives a reboot on Hydra) is
# stale even when its pid is a live hydra-session now; the same lock of this boot is left alone
sh -c 'sleep 1000; : hydra-session' </dev/null >/dev/null 2>&1 &
fake=$!
rm -rf "$R/hydra-supervisor"; mkdir "$R/hydra-supervisor"; echo "$fake" >"$R/hydra-supervisor/pid"
cp "$T/boot_id" "$R/hydra-supervisor/boot"
start
sleep 1
check "a live supervisor's lock from this boot is left alone" '[ "$(sups)" = 0 ]'
echo "99999999-2222-3333-4444-555555555555" >"$R/hydra-supervisor/boot"
start
sleep 1
check "a lock from another boot is taken over" '[ "$(sups)" = 1 ] && [ "$(cat "$R/hydra-supervisor/pid")" != "$fake" ]'
check "the new lock has this boot's id" 'cmp -s "$R/hydra-supervisor/boot" "$T/boot_id"'
pkill -P "$fake"; kill "$fake" 2>/dev/null
stop_all
# (25-T) the takeover lock: a young one (a takeover in progress) makes a start leave; an old
# one (its starter died) is cleared by the start that finds it, and the next start takes over
rm -rf "$R/hydra-supervisor" "$R/hydra-supervisor.take"
mkdir "$R/hydra-supervisor" "$R/hydra-supervisor.take"; touch -d '-1 min' "$R/hydra-supervisor"
start
sleep 1
check "a young takeover lock: the start leaves" '[ "$(sups)" = 0 ] && [ -d "$R/hydra-supervisor.take" ]'
touch -d '-1 min' "$R/hydra-supervisor.take"
start
sleep 1
check "an old takeover lock is cleared and that start takes over" '[ "$(sups)" = 1 ] && [ ! -e "$R/hydra-supervisor.take" ] && [ "$(pgrep -fc "^sleep $SL$")" = 1 ]'
stop_all
check "no renamed takeover lock left" '! ls -d "$R"/hydra-supervisor.take.* >/dev/null 2>&1'
# (review 2) two starters that both find an old takeover lock: one supervisor
rm -rf "$R/hydra-supervisor" "$R/hydra-supervisor.take"
mkdir "$R/hydra-supervisor" "$R/hydra-supervisor.take"; touch -d '-1 min' "$R/hydra-supervisor" "$R/hydra-supervisor.take"
start & start & wait
sleep 1
check "two starters on an old takeover lock: one supervisor" '[ "$(sups)" = 1 ] && [ "$(pgrep -fc "^sleep $SL$")" = 1 ]'
stop_all
# (review 2) a lock without a boot file (the script before 25-T): its pid written before this
# boot began is stale, a newer one with a live hydra-session is left alone
sh -c 'sleep 1000; : hydra-session' </dev/null >/dev/null 2>&1 &
fake=$!
rm -rf "$R/hydra-supervisor" "$R/hydra-supervisor.take"; mkdir "$R/hydra-supervisor"; echo "$fake" >"$R/hydra-supervisor/pid"
start
sleep 1
check "an old-format lock of this boot is left alone" '[ "$(sups)" = 0 ] && [ "$(cat "$R/hydra-supervisor/pid")" = "$fake" ]'
touch -d '-400 days' "$R/hydra-supervisor/pid" "$R/hydra-supervisor"
start
sleep 1
check "an old-format lock from before this boot is taken over" '[ "$(sups)" = 1 ] && [ "$(cat "$R/hydra-supervisor/pid")" != "$fake" ] && cmp -s "$R/hydra-supervisor/boot" "$T/boot_id"'
pkill -P "$fake"; kill "$fake" 2>/dev/null
stop_all

# ---------------------------------------------------------------- Name= in main.conf
C=$T/main.conf
{
    sed -n '/^CONF=/,/^bluez_up()/p' "$here/tools/bluetooth/install-bluetooth.sh" | sed '$d' |
        sed "s#^CONF=.*#CONF=$C#"
} >"$T/name.sh"
grep -q '^drop_name()' "$T/name.sh" || no "the Name= functions taken out of install-bluetooth.sh"
names() { ( say() { :; }; fail() { echo "fail: $*"; }; . "$T/name.sh"; "$@" ); }
printf '[General]\n#Name = BlueZ\n#Class = 0x000100\n\n[Policy]\nAutoEnable=true\n' >"$C"
cp "$C" "$T/orig.conf"
names set_name
check "Name= written under [General]" 'sed -n 2,3p "$C" | tr "\n" "|" | grep -q "^# hydra-bluetooth: name|Name = .\+|$"'
cp "$C" "$T/once.conf"
names set_name
check "a second run changes nothing" 'cmp -s "$C" "$T/once.conf"'
names unset_name
check "--remove gives the file back byte for byte" 'cmp -s "$C" "$T/orig.conf"'
# the admin changed the line after our marker: theirs stays, on --remove and on a re-run
names set_name
sed -i 's/^Name = .*/Name=Office PC/' "$C"
names unset_name
check "--remove keeps the admin's line" 'grep -qx "Name=Office PC" "$C" && ! grep -q "hydra-bluetooth" "$C"'
cp "$T/orig.conf" "$C"; names set_name
sed -i 's/^Name = .*/Class = 0x000104/' "$C"
names set_name
check "a re-run keeps the admin's line and adds no second one" 'grep -qx "Class = 0x000104" "$C" && [ "$(grep -c "^Name" "$C")" = 1 ]'
cp "$T/orig.conf" "$C"; names set_name
sed -i 's/^Name = .*/Name=Mine/' "$C"
names set_name
check "a re-run keeps an admin's Name= and does not add ours" '[ "$(grep -c "^Name" "$C")" = 1 ] && grep -qx "Name=Mine" "$C" && ! grep -q "hydra-bluetooth" "$C"'
# the marker as the file's last line
cp "$T/orig.conf" "$C"; echo "# hydra-bluetooth: name" >>"$C"
names unset_name
check "a marker on the last line goes" 'cmp -s "$C" "$T/orig.conf"'

# ---------------------------------------------------------------- the obexd wrapper (25-T review 1, m8)
mkdir -p "$T/ox"
{
    sed -n '/^OBX=/,/^bluez_up()/p' "$here/tools/bluetooth/install-bluetooth.sh" | sed '$d' |
        sed "s#/usr/local/share/dbus-1/services#$T/ox/svc#g; s#/usr/lib/hydra-bluetooth#$T/ox/hb#g; s#/usr/libexec/evolution-source-registry#$T/ox/esr#g; s#/usr/libexec/bluetooth/obexd#$T/ox/obexd#g"
} >"$T/obx.sh"
grep -q '^set_obx()' "$T/obx.sh" || no "the obexd functions taken out of install-bluetooth.sh"
printf '#!/bin/sh\necho "obexd $*"\n' >"$T/ox/obexd"; chmod 755 "$T/ox/obexd"
obx() { ( say() { :; }; fail() { echo "fail: $*"; }; . "$T/obx.sh"; "$@" ); }
obx set_obx
check "obexd service file names the wrapper" 'grep -qx "Exec=$T/ox/hb/obexd" "$T/ox/svc/org.bluez.obex.service"'
check "no registry: obexd without the phonebook plugins" '[ "$("$T/ox/hb/obexd" -n)" = "obexd -P irmc,pbap -n" ]'
printf '#!/bin/sh\n' >"$T/ox/esr"; chmod 755 "$T/ox/esr"
check "registry installed later: stock obexd, no re-run" '[ "$("$T/ox/hb/obexd" -n)" = "obexd -n" ]'
obx unset_obx
check "--remove takes service file and wrapper" '[ ! -e "$T/ox/svc/org.bluez.obex.service" ] && [ ! -e "$T/ox/hb/obexd" ]'
printf '[D-BUS Service]\nName=org.bluez.obex\nExec=/opt/mine\n' >"$T/ox/svc/org.bluez.obex.service"
obx set_obx
check "an admin's service file is kept" 'grep -qx "Exec=/opt/mine" "$T/ox/svc/org.bluez.obex.service"'

rm -rf "$T"
[ $bad = 0 ] && echo "TEST-BLUETOOTH-SCRIPTS OK" || echo "TEST-BLUETOOTH-SCRIPTS FAILED"
exit $bad
