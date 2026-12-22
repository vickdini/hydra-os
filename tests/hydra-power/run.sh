#!/bin/bash
# Tests of userland/hydra-logind/hydra-power (wave 16, 16-P review 1) with stubs: systemctl,
# dbus-send and id are fakes and /run/hydra, /run/systemd are under a temporary directory,
# so nothing here restarts or powers off anything. Any Linux bash (WSL):
#   bash tests/hydra-power/run.sh        exit status 0 when every case passed
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../../userland/hydra-logind/hydra-power
T=$(mktemp -d)
trap 'p=$(cat "$T/run/shutdown.pid" 2>/dev/null); [ -n "$p" ] && kill -TERM -- "-$p" 2>/dev/null; rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/run"
sed -e "s|^REAL=/usr/bin/systemctl|REAL=$T/bin/systemctl|" -e "s|/run/hydra|$T/run|g" \
    -e "s|/run/systemd/system|$T/systemd|" -e "s|/usr/libexec/hydra-power|$T/hp|g" -e "s|/var/log/hydra-systemd|$T/vlog|g" "$src" > "$T/hp"
chmod 755 "$T/hp"
cat > "$T/bin/systemctl" <<EOS
#!/bin/sh
echo "systemctl \$*" >> $T/calls
EOS
cat > "$T/bin/dbus-send" <<EOS
#!/bin/sh
echo "dbus-send \$*" >> $T/calls
[ -n "\$DBUS_OUT" ] && echo "\$DBUS_OUT" >&2
exit \${DBUS_RC:-0}
EOS
cat > "$T/bin/id" <<EOS
#!/bin/sh
echo \${FAKE_UID:-0}
EOS
chmod 755 "$T/bin/"*
export PATH=$T/bin:$PATH
pass=0 fail=0
check() { # check NAME CONDITION...
    if eval "${@:2}"; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL $1: ${*:2}"; cat "$T/calls" 2>/dev/null; fi
}
hp() { rm -f "$T/calls"; HYDRA_POWER_AS=$1 "$T/hp" "${@:2}" > "$T/out" 2>&1; echo $?; }

# 1. Root, logind's activation failed (Ubuntu's org.freedesktop.login1.service, no systemd)
rc=$(DBUS_RC=1 DBUS_OUT="Error org.freedesktop.DBus.Error.Spawn.ChildExited: Launch helper exited with unknown return code 1" hp reboot)
check spawn-fallback 'grep -q "^systemctl -f" "$T/calls"' && check spawn-sync 'grep -q "going on without logind" "$T/out"'
rc=$(DBUS_RC=1 DBUS_OUT="Error org.freedesktop.systemd1.LoadFailed: Activation via systemd failed for unit 'dbus-org.freedesktop.login1.service'" hp poweroff)
check systemd-activation-fallback 'grep -q "^systemctl -f" "$T/calls"'
rc=$(DBUS_RC=1 DBUS_OUT="Error org.freedesktop.DBus.Error.NoReply: Did not receive a reply." hp reboot)
check noreply-fallback 'grep -q "^systemctl -f" "$T/calls"'
# 2. Root waits 25 s at most; a user 130 s (the password dialog)
rc=$(hp reboot)
check root-short-wait '[ "$rc" = 0 ] && grep -q "reply-timeout=25000 .*Manager.Reboot boolean:false" "$T/calls" && ! grep -q "^systemctl" "$T/calls"'
rc=$(FAKE_UID=1000 hp poweroff)
check user-long-wait '[ "$rc" = 0 ] && grep -q "reply-timeout=130000 .*Manager.PowerOff boolean:true" "$T/calls"'
# 3. Refusals are not forced, for root neither; "try sudo" only for others
rc=$(DBUS_RC=1 DBUS_OUT="Error org.freedesktop.DBus.Error.AccessDenied: Permission denied" hp reboot)
check denied-not-forced '[ "$rc" = 1 ] && ! grep -q "^systemctl" "$T/calls" && ! grep -q "try sudo" "$T/out"'
rc=$(FAKE_UID=1000 DBUS_RC=1 DBUS_OUT="Error org.freedesktop.DBus.Error.AccessDenied: Permission denied" hp reboot)
check denied-user-hint '[ "$rc" = 1 ] && ! grep -q "^systemctl" "$T/calls" && grep -q "try sudo" "$T/out"'
rc=$(DBUS_RC=1 DBUS_OUT="Error org.freedesktop.DBus.Error.InteractiveAuthorizationRequired: Interactive authentication required." hp reboot)
check interactive-not-forced '[ "$rc" = 1 ] && ! grep -q "^systemctl" "$T/calls"'
# 4. A user without logind: told, not forced
rc=$(FAKE_UID=1000 DBUS_RC=1 DBUS_OUT="Error org.freedesktop.DBus.Error.ServiceUnknown: The name is not activatable" hp reboot)
check user-no-force '[ "$rc" = 1 ] && ! grep -q "^systemctl" "$T/calls"'
# 5. -f: at once, no logind
rc=$(hp poweroff -f)
check force '! grep -q dbus-send "$T/calls" && grep -q "^systemctl -f" "$T/calls"'
rc=$(hp systemctl reboot)
check systemctl-verb 'grep -q "Manager.Reboot" "$T/calls"'
rc=$(hp systemctl status foo)
check systemctl-other 'grep -q "^systemctl status foo" "$T/calls"'
# 6. Times: only digits reach the arithmetic
rc=$(hp shutdown -r "+1+a[\$(touch $T/pwned)]")
check plus-injection '[ "$rc" = 1 ] && [ ! -e "$T/pwned" ] && grep -q "bad time" "$T/out"'
rc=$(hp shutdown "1:2\$(touch $T/pwned2)")
check hhmm-injection '[ "$rc" = 1 ] && [ ! -e "$T/pwned2" ]'
for bad in 25:00 12:5 +1x +-3 tomorrow; do
    rc=$(hp shutdown "$bad")
    check "bad-time-$bad" '[ "$rc" = 1 ] && ! grep -q dbus-send "$T/calls" 2>/dev/null'
done
# 7. Planned shutdowns: a new one replaces the old (its sleep too), -c ends it
rc=$(hp shutdown -r +5)
p1=$(cat "$T/run/shutdown.pid")
check plan '[ "$rc" = 0 ] && [ -n "$p1" ] && kill -0 "$p1" && grep -q "planned in 5 min" "$T/out"'
s1=$(pgrep -g "$p1" -x sleep)
rc=$(hp shutdown -h +7)
p2=$(cat "$T/run/shutdown.pid")
sleep 0.3
check replace '[ "$p1" != "$p2" ] && ! kill -0 "$p1" 2>/dev/null && ! kill -0 "$s1" 2>/dev/null && grep -q "replaced" "$T/out"'
s2=$(pgrep -g "$p2" -x sleep)
rc=$(hp shutdown -c)
sleep 0.3
check cancel '[ "$rc" = 0 ] && ! kill -0 "$p2" 2>/dev/null && ! kill -0 "$s2" 2>/dev/null && [ ! -e "$T/run/shutdown.pid" ]'
rc=$(hp shutdown -c)
check cancel-none '[ "$rc" = 1 ] && grep -q "No shutdown is planned" "$T/out"'
# A number in the file that is not a planned shutdown is never killed
sleep 30 & other=$!
echo $other > "$T/run/shutdown.pid"
rc=$(hp shutdown -c)
check cancel-foreign '[ "$rc" = 1 ] && kill -0 "$other"'
kill $other
# No time: a minute, and it says so
rc=$(hp shutdown)
check no-time '[ "$rc" = 0 ] && grep -q "no time given: in 1 minute" "$T/out" && grep -q "planned in 1 min" "$T/out"'
rc=$(hp shutdown -c)
# now: at once
rc=$(hp shutdown -r now)
check now 'grep -q "Manager.Reboot" "$T/calls"'
# A planned shutdown needs root
rc=$(FAKE_UID=1000 hp shutdown +3)
check plan-needs-root '[ "$rc" = 1 ] && [ ! -e "$T/run/shutdown.pid" ]'
# wave 25: Hydra's system manager (/run/systemd/system plus its marker): power stays Hydra's,
# and `systemctl status UNIT` adds the unit's log; without the marker it is real systemd
mkdir -p "$T/systemd" "$T/run-systemd" "$T/vlog"
echo 1 > "$T/run-systemd/manager"
echo "cupsd says hello" > "$T/vlog/cups.service.log"
rc=$(hp systemctl status cups)
check sys-status-log 'grep -q "^systemctl status cups" "$T/calls" && grep -q "cupsd says hello" "$T/out" && grep -q "journalctl -u cups.service" "$T/out"'
rc=$(hp reboot)
check sys-manager-power '! grep -q "^systemctl reboot" "$T/calls" && grep -q "dbus-send" "$T/calls"'
rm -f "$T/run-systemd/manager"
rc=$(hp reboot)
check real-systemd 'grep -q "^systemctl" "$T/calls" && ! grep -q dbus-send "$T/calls"'
rc=$(hp systemctl status cups)
check real-systemd-status '! grep -q "cupsd says hello" "$T/out"'
rm -rf "$T/systemd" "$T/run-systemd" "$T/vlog"
echo "hydra-power: $pass passed, $fail failed"
[ "$fail" = 0 ]
