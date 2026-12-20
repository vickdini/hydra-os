#!/bin/bash
# Run by integration.sh inside the chroot on a private session bus: $T is the temporary
# directory (stand-in binary $T/hsu, HOME $T/home, XDG_RUNTIME_DIR $T/run).
U=$XDG_CONFIG_HOME/systemd/user
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); }
bad() { FAIL=$((FAIL + 1)); echo "FAIL: $*"; }
check() { # check NAME COMMAND...: the command succeeds
    local n=$1; shift
    if "$@" >/dev/null 2>&1; then ok; else bad "$n ($*)"; fi
}
has() { # has NAME TEXT PATTERN: the text matches the extended regex
    if printf '%s\n' "$2" | grep -Eq -- "$3"; then ok; else bad "$1: no /$3/ in:"; printf '%s\n' "$2" | sed 's/^/    /' | head -30; fi
}
wait_for() { # wait_for SECONDS COMMAND...
    local i n=$(($1 * 10)); shift
    for ((i = 0; i < n; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done
    return 1
}
sc() { systemctl --user --no-pager "$@"; }

mkdir -p "$U" "$T/users" "$T/work"
cat >"$U/w22s-sleep.service" <<UNIT
[Unit]
Description=W22S sleeper for %u
[Service]
Environment="GREETING=hello there" OTHER=1
EnvironmentFile=$T/env
EnvironmentFile=-$T/missing.env
WorkingDirectory=$T/work
ExecStartPre=/bin/sh -c 'echo pre \$GREETING > $T/pre.out'
ExecStart=/bin/sh -c 'echo "\$GREETING \$FROMFILE \$(pwd) \$INVOCATION_ID"; exec sleep 1000'
ExecStop=/bin/sh -c 'echo stopping \$MAINPID > $T/stop.out; kill \$MAINPID'
[Install]
WantedBy=default.target
UNIT
echo 'FROMFILE="from file"' >"$T/env"
cat >"$U/w22s-crash.service" <<UNIT
[Unit]
Description=Crashes twice, then stays up
StartLimitBurst=10
[Service]
ExecStart=/bin/sh -c 'n=\$(cat $T/count 2>/dev/null || echo 0); echo \$((n + 1)) > $T/count; echo run \$n; [ \$n -ge 2 ] && exec sleep 1000; exit 3'
Restart=on-failure
RestartSec=1
UNIT
cat >"$U/w22s-limit.service" <<UNIT
[Unit]
StartLimitBurst=3
StartLimitIntervalSec=60
[Service]
ExecStart=/bin/false
Restart=always
RestartSec=200ms
UNIT
cat >"$U/w22s-oneshot.service" <<UNIT
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/touch $T/oneshot.ran
UNIT
cat >"$U/w22s-dep.service" <<UNIT
[Unit]
Requires=w22s-oneshot.service
After=w22s-oneshot.service
[Service]
ExecStart=/bin/sh -c 'test -e $T/oneshot.ran && exec sleep 1000; exit 1'
[Install]
WantedBy=default.target
UNIT
cat >"$U/w22s-fork.service" <<UNIT
[Service]
Type=forking
PIDFile=%t/w22s-fork.pid
ExecStart=/bin/sh -c 'sleep 1000 </dev/null >/dev/null 2>&1 & echo \$! > %t/w22s-fork.pid'
UNIT
cat >"$U/w22s-notify.service" <<UNIT
[Service]
Type=notify
ExecStart=/bin/sh -c 'sleep 1; systemd-notify --ready 2>/dev/null; exec sleep 1000'
TimeoutStartSec=10
UNIT
cat >"$U/w22s-missing.service" <<UNIT
[Service]
ExecStart=/nonexistent/program
UNIT
cat >"$U/w22s-tmpl@.service" <<UNIT
[Unit]
Description=Template for %i
[Service]
ExecStart=/bin/sh -c 'echo instance %i; exec sleep 1000'
UNIT

HYDRA_SYSTEMD_USER_USERS_DIR=$T/users "$T/hsu" -v 2>"$T/hsu.log" &
HSU=$!
if ! wait_for 5 test -S "$XDG_RUNTIME_DIR/systemd/private"; then
    echo "the stand-in did not start"; cat "$T/hsu.log"; exit 1
fi
check "private socket" test -S "$XDG_RUNTIME_DIR/systemd/private"

# --- not logged in yet (an empty users dir): nothing starts by itself
check "nothing at start" bash -c "! systemctl --user is-active -q w22s-sleep.service"

# --- start, status, environment, working directory, ExecStartPre
check "start" sc start w22s-sleep.service
has "is-active" "$(sc is-active w22s-sleep.service)" '^active$'
S=$(sc status w22s-sleep.service 2>&1)
has "status loaded" "$S" 'Loaded: loaded \(.*w22s-sleep.service; disabled; preset: enabled\)|Loaded: loaded \(.*w22s-sleep.service; disabled'
has "status active" "$S" 'Active: active \(running\) since'
has "status main pid" "$S" 'Main PID: [0-9]+'
has "status description" "$S" 'W22S sleeper for root'
has "pre ran" "$(cat $T/pre.out)" '^pre hello there$'
L=$T/run/hydra-systemd/log/w22s-sleep.service.log
wait_for 3 grep -q 'hello there from file' "$L"
has "env + wd" "$(cat $L)" "hello there from file $T/work [0-9a-f]{32}"
has "show" "$(sc show -p MainPID -p ActiveState -p SubState -p Type w22s-sleep.service)" 'ActiveState=active'
has "show type" "$(sc show -p Type w22s-sleep.service)" '^Type=simple$'
MP=$(sc show -P MainPID w22s-sleep.service)
check "main pid alive" kill -0 "$MP"
has "list-units" "$(sc list-units --type=service --all)" 'w22s-sleep.service +loaded +active +running'
has "list-units pattern" "$(sc list-units 'w22s-s*')" 'w22s-sleep.service'

# --- restart and stop (ExecStop gets $MAINPID)
check "restart" sc restart w22s-sleep.service
MP2=$(sc show -P MainPID w22s-sleep.service)
[ -n "$MP2" ] && [ "$MP2" != "$MP" ] && [ "$MP2" != 0 ] && ok || bad "restart: new main pid ($MP -> $MP2)"
has "stop out" "$(cat $T/stop.out)" "^stopping $MP\$"
check "stop" sc stop w22s-sleep.service
has "inactive" "$(sc is-active w22s-sleep.service)" '^inactive$'
check "old pid gone" bash -c "! kill -0 $MP2"

# --- Restart=on-failure with RestartSec: two crashes, then up
check "crash start" sc start w22s-crash.service
wait_for 8 test "$(cat $T/count 2>/dev/null)" = 3
sleep 0.5
has "crash restarts" "$(cat $T/count)" '^3$'
has "crash active" "$(sc is-active w22s-crash.service)" '^active$'
has "crash NRestarts" "$(sc show -P NRestarts w22s-crash.service)" '^2$'
check "crash stop" sc stop w22s-crash.service

# --- start limit: failed with start-limit-hit, no more restarts
sc start w22s-limit.service >/dev/null 2>&1
wait_for 5 test "$(systemctl --user show -P Result w22s-limit.service)" = start-limit-hit
has "limit result" "$(sc show -P Result w22s-limit.service)" '^start-limit-hit$'
has "limit failed" "$(sc is-active w22s-limit.service)" '^failed$'
has "list-units --failed" "$(sc list-units --failed)" 'w22s-limit.service'
check "reset-failed" sc reset-failed w22s-limit.service
has "after reset" "$(sc is-active w22s-limit.service)" '^inactive$'

# --- Requires + After with a oneshot RemainAfterExit
check "dep start" sc start w22s-dep.service
has "oneshot pulled in" "$(sc is-active w22s-oneshot.service)" '^active$'
has "dep active" "$(sc is-active w22s-dep.service)" '^active$'
check "oneshot stop" sc stop w22s-oneshot.service
has "requires stops dep" "$(sc is-active w22s-dep.service)" '^inactive$'

# --- forking with PIDFile, notify, a missing program, a template instance
check "fork start" sc start w22s-fork.service
FP=$(cat $T/run/w22s-fork.pid)
has "fork main pid" "$(sc show -P MainPID w22s-fork.service)" "^$FP\$"
check "fork stop" sc stop w22s-fork.service
check "fork killed" bash -c "! kill -0 $FP"
check "notify start" sc start w22s-notify.service
has "notify active" "$(sc is-active w22s-notify.service)" '^active$'
check "notify stop" sc stop w22s-notify.service
check "missing fails" bash -c "! systemctl --user start w22s-missing.service"
has "missing failed" "$(sc is-active w22s-missing.service)" '^failed$'
check "template start" sc start w22s-tmpl@abc.service
wait_for 3 grep -q 'instance abc' $T/run/hydra-systemd/log/w22s-tmpl@abc.service.log
has "template log" "$(cat $T/run/hydra-systemd/log/w22s-tmpl@abc.service.log)" 'instance abc'
has "template desc" "$(sc show -P Description w22s-tmpl@abc.service)" '^Template for abc$'
check "template stop" sc stop w22s-tmpl@abc.service
has "unknown unit" "$(sc status no-such-unit-w22s.service 2>&1)" 'could not be found'

# --- enable/disable (done by systemctl itself: links in ~/.config/systemd/user)
check "enable" sc enable w22s-sleep.service w22s-dep.service
check "link" test -L "$U/default.target.wants/w22s-sleep.service"
has "is-enabled" "$(sc is-enabled w22s-sleep.service)" '^enabled$'
check "daemon-reload" sc daemon-reload
has "status enabled" "$(sc status w22s-sleep.service 2>&1)" 'w22s-sleep.service; enabled'

# --- login: the enabled units start; logout: they stop
touch "$T/users/$(id -u)"
wait_for 6 systemctl --user is-active -q w22s-sleep.service
has "login started sleep" "$(sc is-active w22s-sleep.service)" '^active$'
wait_for 3 systemctl --user is-active -q w22s-dep.service
has "login started dep" "$(sc is-active w22s-dep.service)" '^active$'
has "default.target" "$(sc is-active default.target)" '^active$'
MP=$(sc show -P MainPID w22s-sleep.service)
rm "$T/users/$(id -u)"
wait_for 8 bash -c "! systemctl --user is-active -q w22s-sleep.service"
has "logout stopped sleep" "$(sc is-active w22s-sleep.service)" '^inactive$'
check "logout killed" bash -c "! kill -0 $MP"
# and again at the next login
touch "$T/users/$(id -u)"
wait_for 6 systemctl --user is-active -q w22s-sleep.service
has "re-login started sleep" "$(sc is-active w22s-sleep.service)" '^active$'
check "disable" sc disable w22s-sleep.service w22s-dep.service
has "is-enabled disabled" "$(sc is-enabled w22s-sleep.service)" '^disabled$'

# --- Hydra's systemctl wrapper (hydra-power): enable --now / disable --now, status output
if [ -x "$T/hydra-power" ]; then
    hp() { HYDRA_POWER_AS=systemctl "$T/hydra-power" "$@"; }
    sc stop w22s-sleep.service >/dev/null 2>&1
    check "enable --now" hp --user enable --now w22s-sleep.service
    has "enable --now active" "$(sc is-active w22s-sleep.service)" '^active$'
    has "enable --now enabled" "$(sc is-enabled w22s-sleep.service)" '^enabled$'
    has "wrapper status" "$(hp --user --no-pager status w22s-sleep.service 2>&1)" 'Recent output of w22s-sleep.service'
    check "disable --now" hp --user disable --now w22s-sleep.service
    has "disable --now inactive" "$(sc is-active w22s-sleep.service)" '^inactive$'
    has "disable --now disabled" "$(sc is-enabled w22s-sleep.service)" '^disabled$'
    check "start again" sc start w22s-sleep.service
    # an admin's global disable (as for Ubuntu's onedrive package), here under --root so
    # the chroot's /etc stays as it is: systemctl edits the links itself, no manager asked
    G=$T/groot/etc/systemd/user
    mkdir -p "$G/default.target.wants"
    printf '[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=default.target\n' >"$G/w22s-global.service"
    ln -s ../w22s-global.service "$G/default.target.wants/w22s-global.service"
    has "global enabled" "$(systemctl --global --root="$T/groot" is-enabled w22s-global.service 2>&1)" '^enabled$'
    check "global disable" timeout 20 env HYDRA_POWER_AS=systemctl "$T/hydra-power" --global --root="$T/groot" disable w22s-global.service
    check "global link gone" test ! -e "$G/default.target.wants/w22s-global.service"
    has "global disabled" "$(systemctl --global --root="$T/groot" is-enabled w22s-global.service 2>&1)" '^disabled$'
fi

# --- journalctl --user -u (the Hydra wrapper, when present)
if [ -x "$T/journalctl" ]; then
    has "journalctl" "$("$T/journalctl" --user -u w22s-crash.service --no-pager 2>&1)" 'run 1'
    has "journalctl -n" "$("$T/journalctl" --user -u w22s-crash -n 1 --no-pager 2>&1 | wc -l)" '^[12]$'
fi

# --- review 1: a start meeting a slow stop (M2), a failing condition on an automatic restart
# (L3), the log of a running unit kept under 1 MiB (M1)
cat >"$U/w22s-slowstop.service" <<UNIT
[Service]
ExecStart=/bin/sleep 1000
ExecReload=/bin/true
ExecStop=/bin/sh -c 'sleep 4; echo stopped \$MAINPID >> $T/slowstop.out; kill \$MAINPID'
UNIT
cat >"$U/w22s-cond.service" <<UNIT
[Unit]
ConditionPathExists=$T/cond
[Service]
ExecStart=/bin/sh -c 'sleep 1; exit 1'
Restart=always
RestartSec=1
UNIT
cat >"$U/w22s-chatty.service" <<UNIT
[Service]
ExecStart=/bin/sh -c 'i=0; while [ \$i -lt 1500 ]; do head -c 1023 /dev/zero | tr -c x x; echo; i=\$((i + 1)); done; exec sleep 1000'
UNIT
sc daemon-reload
check "slowstop start" sc start w22s-slowstop.service
OLD=$(sc show -P MainPID w22s-slowstop.service)
sc stop --no-block w22s-slowstop.service
sleep 0.5
ROUT=$(timeout 10 systemctl --user reload w22s-slowstop.service 2>&1); RRC=$?
has "reload while stopping refused" "$ROUT rc=$RRC" 'destructive'
check "start during a slow stop returns" timeout 20 systemctl --user start w22s-slowstop.service
has "slowstop active again" "$(sc is-active w22s-slowstop.service)" '^active$'
NEW=$(sc show -P MainPID w22s-slowstop.service)
check "slowstop new main process" test "$NEW" -gt 0 -a "$NEW" != "$OLD"
check "slowstop old process gone" bash -c "! kill -0 $OLD"
has "slowstop ExecStop ran" "$(cat $T/slowstop.out 2>&1)" "stopped $OLD"
check "slowstop no jobs left" bash -c "[ -z \"\$(systemctl --user list-jobs --no-legend 2>/dev/null | grep slowstop)\" ]"
sc stop w22s-slowstop.service
touch "$T/cond"
check "cond start" sc start w22s-cond.service
rm -f "$T/cond"
wait_for 10 bash -c '[ "$(systemctl --user is-active w22s-cond.service)" = inactive ]'
has "condition on restart: inactive" "$(sc is-active w22s-cond.service)" '^inactive$'
check "chatty start" sc start w22s-chatty.service
LOG=$XDG_RUNTIME_DIR/hydra-systemd/log/w22s-chatty.service.log
wait_for 15 test -e "$LOG.old"
has "chatty log rotated" "$(stat -c %s "$LOG.old" 2>&1)" '^1048576$'
check "chatty log under 1 MiB" test "$(stat -c %s "$LOG")" -le 1048576
sc stop w22s-chatty.service

# --- review 2: a restart whose start half fails ends failed (no loop); a PID file written
# after the starting process exited (double fork); GetUnit of an unknown name sends no signals
cat >"$U/w22s-rsfail.service" <<UNIT
[Unit]
StartLimitIntervalSec=0
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'echo x >> $T/rsfail.count; [ -e $T/rsok ]'
UNIT
cat >"$T/late.sh" <<'SH'
#!/bin/sh
# the daemon: writes its PID file 2 s after its parent has exited
setsid sh -c 'sleep 2; echo $$ > "$1"; exec sleep 1000' late "$1" </dev/null >/dev/null 2>&1 &
SH
chmod +x "$T/late.sh"
cat >"$U/w22s-late.service" <<UNIT
[Service]
Type=forking
PIDFile=%t/w22s-late.pid
ExecStart=$T/late.sh %t/w22s-late.pid
UNIT
sc daemon-reload
touch "$T/rsok"
check "rsfail start" sc start w22s-rsfail.service
rm -f "$T/rsok"
OUT=$(timeout 20 systemctl --user restart w22s-rsfail.service 2>&1); RC=$?
check "restart with a failing start half fails" test $RC -ne 0 -a $RC -ne 124
has "restart failure reported" "$OUT" 'failed'
sleep 3
has "rsfail failed" "$(sc is-active w22s-rsfail.service)" '^failed$'
has "rsfail ran twice only (no loop)" "$(wc -l < $T/rsfail.count)" '^2$'
check "late start" sc start w22s-late.service
wait_for 8 test -s "$XDG_RUNTIME_DIR/w22s-late.pid"
sleep 1.5
has "late PID file taken" "$(sc show -P MainPID w22s-late.service)" "^$(cat $XDG_RUNTIME_DIR/w22s-late.pid 2>/dev/null)\$"
sc stop w22s-late.service
timeout 3 dbus-monitor --session "type='signal',interface='org.freedesktop.systemd1.Manager'" >"$T/mon.txt" 2>&1 &
MON=$!
sleep 0.7
has "GetUnit unknown: NoSuchUnit" "$(busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit s w22s-nosuch.service 2>&1)" 'not loaded'
wait $MON 2>/dev/null
check "GetUnit unknown: no UnitNew/UnitRemoved" bash -c "! grep -q w22s-nosuch $T/mon.txt"

# --- the stand-in stops its units when it ends
MP=$(sc show -P MainPID w22s-sleep.service)
kill -TERM $HSU
wait_for 12 bash -c "! kill -0 $HSU"
check "manager ended" bash -c "! kill -0 $HSU"
check "units stopped at exit" bash -c "! kill -0 $MP"

echo "integration: $PASS passed, $FAIL failed"
if [ $FAIL -gt 0 ]; then
    echo "--- stand-in log"; tail -60 "$T/hsu.log"
fi
[ $FAIL -eq 0 ]
