#!/bin/bash
# Run by integration.sh inside the chroot, in a mount namespace with a temporary /run and
# /etc/systemd/system: a private system bus, Hydra's system manager ($T/hsu --system), test
# units, and real systemctl 259 against it.
S=/etc/systemd/system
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
hasnt() {
    if printf '%s\n' "$2" | grep -Eq -- "$3"; then bad "$1: /$3/ in:"; printf '%s\n' "$2" | sed 's/^/    /' | head -30; else ok; fi
}
wait_for() { # wait_for SECONDS COMMAND...
    local i n=$(($1 * 10)); shift
    for ((i = 0; i < n; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done
    return 1
}
sc() { systemctl --no-pager "$@"; }
LOG=/var/log/hydra-systemd

mkdir -p /run/dbus
dbus-daemon --system --nofork --nopidfile >"$T/dbus.log" 2>&1 &
DBUS=$!
# (the private bus goes with the test: it outlived the mount namespace before)
trap 'kill $DBUS 2>/dev/null' EXIT
wait_for 10 test -S /run/dbus/system_bus_socket || { echo "FAIL: no system bus"; exit 1; }

# A unit enabled before the manager's first run: the baseline (not started at boot)
cat >$S/w25s-old.service <<UNIT
[Service]
ExecStart=/bin/sleep 1000
[Install]
WantedBy=multi-user.target
UNIT
mkdir -p $S/multi-user.target.wants
ln -sf $S/w25s-old.service $S/multi-user.target.wants/w25s-old.service

# The sandboxed service: User=, PrivateTmp=, ProtectSystem=strict, directories, a
# directive that is not enforced
cat >$S/w25s-simple.service <<UNIT
[Unit]
Description=W25S sandboxed sleeper
[Service]
User=nobody
Group=nogroup
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
StateDirectory=w25s
RuntimeDirectory=w25s
NoNewPrivileges=yes
UMask=0027
LimitNOFILE=4096
ExecStartPre=+/bin/sh -c 'echo pre-as-root \$(id -u) > $T/pre.out'
ExecStart=/bin/sh -c 'id -u > /tmp/w25s-id; echo "\$STATE_DIRECTORY \$RUNTIME_DIRECTORY" > /tmp/w25s-dirs; touch /usr/w25s-ro 2>/tmp/w25s-ro.err; echo x > \$STATE_DIRECTORY/f; ls /home > /tmp/w25s-home; ulimit -n > /tmp/w25s-nofile; umask > /tmp/w25s-umask; grep NoNewPrivs /proc/self/status > /tmp/w25s-nnp; cp /tmp/w25s-* \$RUNTIME_DIRECTORY/; touch /tmp/w25s-ready; exec sleep 1000'
[Install]
WantedBy=multi-user.target
UNIT
# Socket activation: the service answers each connection on fd 3
cat >$S/w25s-echo.socket <<UNIT
[Socket]
ListenStream=/run/w25s/echo.sock
SocketMode=0666
DirectoryMode=0755
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
UNIT
cat >$S/w25s-echo.service <<UNIT
[Unit]
Requires=w25s-echo.socket
[Service]
ExecStart=/usr/bin/python3 -c 'import os, socket; s = socket.socket(fileno=3); c, _ = s.accept(); c.sendall(("hello " + os.environ.get("LISTEN_FDS", "?") + " " + os.environ.get("LISTEN_FDNAMES", "?") + " " + str(os.environ.get("LISTEN_PID") == str(os.getpid()))).encode()); c.close()'
UNIT
# sd_notify (systemd-notify from a child of the main process)
cat >$S/w25s-notify.service <<UNIT
[Service]
Type=notify
NotifyAccess=all
ExecStart=/bin/sh -c 'sleep 1; systemd-notify --ready --status="w25s up"; exec sleep 1000'
UNIT
# A crashing daemon with its start limit in [Service] (docker.service's place): it ends failed
cat >$S/w25s-crash.service <<UNIT
[Service]
ExecStart=/bin/false
Restart=always
RestartSec=100ms
StartLimitBurst=2
StartLimitInterval=30s
UNIT
# Started at the next manager start (enabled after the first run)
cat >$S/w25s-boot.service <<UNIT
[Service]
ExecStart=/bin/sleep 1000
[Install]
WantedBy=multi-user.target
UNIT

start_mgr() {
    $T/hsu --system -v 2>>"$T/mgr.log" &
    MGR=$!
    wait_for 10 test -d /run/systemd/system || bad "no /run/systemd/system"
    wait_for 10 sc is-active multi-user.target
}
# The first run, with only baseline units enabled: the baseline is written and the manager
# leaves at once (Manager=auto: nothing new starts unless a package is installed and enabled)
mkdir -p /etc/hydra
rm -f /etc/hydra/systemd-system.conf
timeout 10 $T/hsu --system -v 2>>"$T/mgr.log"
check "idle exit" test $? = 0
check "idle: no /run/systemd/system" test ! -e /run/systemd/system
check "baseline written" grep -qx w25s-old.service /var/lib/hydra-systemd/baseline
has "baseline logged" "$(cat $T/mgr.log)" "first run: [0-9]+ units enabled before"
has "idle logged" "$(cat $T/mgr.log)" "nothing to start"
echo "Manager=on" >/etc/hydra/systemd-system.conf
start_mgr
check "marker" test -s /run/hydra-systemd/manager
check "default reached" sc is-active graphical.target
check "old not started" bash -c '! systemctl is-active w25s-old.service'
has "qemu-kvm left alone" "$(sc is-active qemu-kvm.service 2>&1)" "inactive|unknown"

# start, the sandbox, the credentials
check "start simple" sc start w25s-simple.service
sc start w25s-crash.service >/dev/null 2>&1
wait_for 10 bash -c '[ "$(systemctl is-active w25s-crash.service)" = failed ]'
has "start limit in [Service]" "$(sc show -p Result w25s-crash.service 2>&1)" "Result=start-limit-hit"
wait_for 10 test -e /run/w25s/w25s-ready
check "simple active" sc is-active w25s-simple.service
has "runs as nobody" "$(cat /run/w25s/w25s-id 2>&1)" "^65534$"
check "pre as root (+)" grep -q "pre-as-root 0" $T/pre.out
check "private tmp (not seen outside)" test ! -e /tmp/w25s-id
has "state dir owner" "$(stat -c %u /var/lib/w25s 2>&1)" "^65534$"
check "state dir written" test -s /var/lib/w25s/f
has "dirs env" "$(cat /run/w25s/w25s-dirs 2>&1)" "^/var/lib/w25s /run/w25s$"
has "usr read-only" "$(cat /run/w25s/w25s-ro.err 2>&1)" "Read-only file system"
has "home hidden" "$(cat /run/w25s/w25s-home 2>&1 | wc -l)" "^0$"
has "nofile limit" "$(cat /run/w25s/w25s-nofile 2>&1)" "^4096$"
has "umask" "$(cat /run/w25s/w25s-umask 2>&1)" "^0027$"
has "no new privs" "$(cat /run/w25s/w25s-nnp 2>&1)" "NoNewPrivs:\s+1"
has "sandbox logged" "$(cat $LOG/w25s-simple.service.log)" "Sandboxing not enforced by Hydra: ProtectKernelTunables="
has "sandbox property" "$(sc show -p HydraSandboxNotEnforced w25s-simple.service)" "HydraSandboxNotEnforced=ProtectKernelTunables"
st=$(sc status w25s-simple.service 2>&1)
has "status" "$st" "Active: active \(running\)"
has "status cgroup" "$st" "system.slice/w25s-simple.service"
has "status user" "$(sc show -p User w25s-simple.service)" "User=nobody"
cp $LOG/w25s-simple.service.log $T/simple.log
check "stop simple" sc stop w25s-simple.service
check "runtime dir removed" test ! -e /run/w25s/w25s-id
check "private tmp removed" test ! -e /tmp/hydra-systemd-private-w25s-simple.service

# enable / disable through the manager (systemctl offline inside)
out=$(sc enable w25s-simple.service 2>&1)
has "enable output" "$out" "Created symlink"
check "enable link" test -L $S/multi-user.target.wants/w25s-simple.service
has "is-enabled" "$(sc is-enabled w25s-simple.service 2>&1)" "^enabled$"
check "disable" sc disable w25s-simple.service
check "disable link" test ! -e $S/multi-user.target.wants/w25s-simple.service
has "is-enabled after" "$(sc is-enabled w25s-simple.service 2>&1)" "^disabled$"
out=$(sc enable --now w25s-boot.service 2>&1)
check "enable --now" sc is-active w25s-boot.service
has "list-unit-files" "$(sc list-unit-files 'w25s*' 2>&1)" "w25s-boot.service +enabled"
printf '[Service]\nExecStart=/bin/true\n' >/run/systemd/system/w25s-masktest.service
check "mask" sc mask w25s-masktest.service
has "masked" "$(sc is-enabled w25s-masktest.service 2>&1)" "masked"
has "start masked" "$(sc start w25s-masktest.service 2>&1)" "masked"
check "unmask" sc unmask w25s-masktest.service
rm -f /run/systemd/system/w25s-masktest.service
check "get-default" bash -c 'systemctl get-default | grep -q target'

# socket activation
check "socket start" sc start w25s-echo.socket
has "socket listening" "$(sc status w25s-echo.socket 2>&1)" "Active: active \(listening\)"
reply=$(python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect("/run/w25s/echo.sock"); print(s.recv(100).decode())' 2>&1)
has "activation reply" "$reply" "^hello 1 w25s-echo.socket True$"
wait_for 10 bash -c '! systemctl is-active w25s-echo.service'
reply=$(python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect("/run/w25s/echo.sock"); print(s.recv(100).decode())' 2>&1)
has "second activation" "$reply" "^hello 1"
check "socket stop" sc stop w25s-echo.socket
check "socket removed" test ! -e /run/w25s/echo.sock

# sd_notify
sc start --no-block w25s-notify.service
has "notify activating" "$(sc is-active w25s-notify.service 2>&1)" "activating|active"
wait_for 10 sc is-active w25s-notify.service || bad "notify not active"
has "notify status" "$(sc show -p StatusText w25s-notify.service)" "StatusText=w25s up"
check "notify stop" sc stop w25s-notify.service

# units Hydra provides, units that do not run on Hydra
has "dbus provided" "$(sc status dbus.service 2>&1)" "Active: active \(running\)"
check "restart provided" sc restart dbus.service
check "dbus still provided" sc is-active dbus.service
check "start notrun" sc start systemd-networkd.service
has "notrun inactive" "$(sc is-active systemd-networkd.service 2>&1)" "inactive"
has "notrun logged" "$(cat $T/mgr.log)" "systemd-networkd.service: not run on Hydra"

# not root: reading works, changing needs polkit (not running here: refused)
has "status as nobody" "$(setpriv --reuid=65534 --regid=65534 --clear-groups systemctl --no-pager is-active w25s-boot.service 2>&1)" "^active$"
out=$(setpriv --reuid=65534 --regid=65534 --clear-groups systemctl --no-pager --no-ask-password stop w25s-boot.service 2>&1)
has "stop as nobody refused" "$out" "denied|Access|authoriz|polkit"
check "still active" sc is-active w25s-boot.service

# deb-systemd-invoke (package scripts)
if command -v deb-systemd-invoke >/dev/null; then
    check "deb-systemd-invoke restart" deb-systemd-invoke restart w25s-boot.service
    check "after invoke" sc is-active w25s-boot.service
    check "deb-systemd-invoke baseline" deb-systemd-invoke restart w25s-old.service
    check "baseline left alone" bash -c '! systemctl is-active w25s-old.service'
    has "baseline guard logged" "$(cat $T/mgr.log)" "from a package script"
fi
# journalctl -u
has "journalctl -u" "$(bash $T/journalctl -u w25s-boot.service 2>&1)" "Started|Starting"

# the next manager start: w25s-boot (enabled later) starts, w25s-old (baseline) does not
kill -TERM $MGR
wait $MGR 2>/dev/null
check "dir removed at exit" test ! -e /run/systemd/system
check "units stopped at exit" bash -c '! pgrep -x -u 0 sleep >/dev/null || ! grep -l w25s /proc/[0-9]*/cgroup 2>/dev/null | head -1 | grep -q .'
rm -f /etc/hydra/systemd-system.conf
start_mgr
has "auto runs for an enabled unit" "$(cat $T/mgr.log)" "is enabled: running"
wait_for 10 sc is-active w25s-boot.service || bad "w25s-boot not started at the manager's start"
check "old still not started" bash -c '! systemctl is-active w25s-old.service'
kill -TERM $MGR
wait $MGR 2>/dev/null

echo "system manager integration: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ] || { echo "--- manager log"; tail -60 "$T/mgr.log"; }
[ "$FAIL" = 0 ]
