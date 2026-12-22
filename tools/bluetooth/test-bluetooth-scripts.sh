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
check() { if eval "$2"; then ok "$1"; else no "$1"; fi; }

# ---------------------------------------------------------------- the supervisor lock
R=$T/run/bluetooth
cat >"$T/btd" <<'EOF'
#!/bin/sh
exec sleep 1000
EOF
chmod 755 "$T/btd"
{
    echo '#!/bin/sh'
    sed -n '/^start_bluetoothd() {/,/^}/p' "$here/userland/hydra-logind/hydra-session" |
        sed "s#/usr/libexec/bluetooth/bluetoothd#$T/btd#; s#/run/bluetooth#$R#g"
    echo 'start_bluetoothd'
} >"$T/hydra-session"
grep -q "$T/btd" "$T/hydra-session" || no "start_bluetoothd taken out of hydra-session"
mkdir -p "$T/run"
start() { sh "$T/hydra-session"; }
sups() { pgrep -f "^sh $T/hydra-session" | wc -l; }
stop_all() { pkill -f "^sh $T/hydra-session"; pkill -f "^sleep 1000$"; sleep 0.3; }

start; start; start
sleep 1
check "three starts: one supervisor" '[ "$(sups)" = 1 ]'
check "one bluetoothd" '[ "$(pgrep -fc "^sleep 1000$")" = 1 ]'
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
check "eight racing takeovers: one supervisor" '[ "$(sups)" = 1 ] && [ "$(pgrep -fc "^sleep 1000$")" = 1 ]'
check "no moved-away locks left" '! ls -d "$R"/hydra-supervisor.dead.* >/dev/null 2>&1'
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

rm -rf "$T"
[ $bad = 0 ] && echo "TEST-BLUETOOTH-SCRIPTS OK" || echo "TEST-BLUETOOTH-SCRIPTS FAILED"
exit $bad
