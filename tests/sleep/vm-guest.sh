#!/bin/bash
# Guest side of tests/sleep/vm-sleep.sh's kde mode (w26-p), run as root from the console
# while the desktop's VT is the active one:
#   bash vm-guest.sh CYCLES USER TTY
# Odd cycles suspend from the desktop session (login1's Suspend from plasmashell's control
# group, as KDE's Sleep entry: polkit sees the active session), even ones with
# `systemctl suspend`. QEMU's system_wakeup (the host) wakes it. After each: the screen
# (a host screendump), keyboard and tablet events on /dev/input, a file write + sync,
# ping 10.0.2.2, the USB stick in lsblk, the screen locker's lock. Lines "W26P ..." on TTY
# (the Hydra console's terminal: the serial log); "W26P-HOST ..." ask the host for something.
N=${1:-5}
U=${2:-hydra}
TTY=${3:-/dev/console}
say() { echo "W26P $*" >"$TTY"; }
host() { echo "W26P-HOST $*" >"$TTY"; }
cg() { sed -n 's/^0:://p' /proc/$1/cgroup 2>/dev/null; }
L1="--system --print-reply --dest=org.freedesktop.login1"

for i in $(seq 30); do pgrep -u "$U" -x plasmashell >/dev/null && break; sleep 2; done
P=$(pgrep -u "$U" -x plasmashell | head -1)
[ -n "$P" ] || { say "no plasmashell for $U: no desktop session"; host done; exit 1; }
G=/sys/fs/cgroup$(cg $P)
mapfile -t E < <(tr '\0' '\n' </proc/$P/environ | grep -E '^(DBUS_SESSION_BUS_ADDRESS|XDG_RUNTIME_DIR|WAYLAND_DISPLAY|DISPLAY)=')
as_user() { # a command as the desktop user, in plasmashell's control group (its session)
    bash -c "echo \$\$ > '$G/cgroup.procs' && exec sudo -u '$U' env $(printf '%q ' "${E[@]}") $(printf '%q ' "$@")"
}
inputs() { # $1 what to ask the host: the input events that came in 6 s, on every device
    local d out="" pids=""
    for d in /dev/input/event*; do
        timeout 6 cat "$d" >"/tmp/w26p-ev.${d##*/}" 2>/dev/null &
        pids="$pids $!"
    done
    sleep 1
    host "$1"
    wait $pids
    for d in /tmp/w26p-ev.*; do
        out="$out ${d##*.}:$(($(stat -c %s "$d") / 24))"
    done
    rm -f /tmp/w26p-ev.*
    echo "${out# }"
}
any_events() { echo "$1" | grep -qE ':[1-9]'; }
manager_up() { [ -d /run/systemd/system ] && [ -e /run/hydra-systemd/manager ]; }
start_manager() { # systemctl talks to logind only when Hydra's system manager runs
    manager_up && return 0
    grep -qx 'Manager=on' /etc/hydra/systemd-system.conf 2>/dev/null || {
        cp -a /etc/hydra/systemd-system.conf /tmp/w26p-sdconf 2>/dev/null
        mkdir -p /etc/hydra
        echo 'Manager=on' >/etc/hydra/systemd-system.conf
    }
    /usr/libexec/hydra-session --start-systemd-system >/dev/null 2>&1
    for _ in $(seq 50); do manager_up && return 0; sleep 0.2; done
    return 1
}
say "start: $N cycles, user $U, plasmashell $P in $G"
say "CanSuspend as the user: $(as_user dbus-send $L1 /org/freedesktop/login1 org.freedesktop.login1.Manager.CanSuspend 2>&1 | sed -n 's/.*string "\(.*\)"/\1/p')"
say "the input devices: $(grep -E '^(N|H):' /proc/bus/input/devices | tr '\n' ';')"
host "screen c0-before"
sleep 3
pass=0
for c in $(seq "$N"); do
    how=kde
    if [ $((c % 2)) = 0 ]; then
        how=systemctl
        start_manager && say "  the system manager runs (systemctl needs it)" || say "  the system manager did not start"
    fi
    locks=$(dbus-send $L1 /org/freedesktop/login1 org.freedesktop.login1.Manager.ListInhibitors 2>/dev/null | grep -c '"delay"')
    say "cycle $c ($how): delay locks before: $locks"
    timeout 120 dbus-monitor --system "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'" >/tmp/w26p-mon 2>&1 &
    MON=$!
    sleep 1
    t0=$(echo $(( $(date +%s%N) / 1000000 )))
    say "  clock before: $(date +%s.%N) uptime $(cut -d' ' -f1 /proc/uptime) cpu $(awk '{print $39}' /proc/self/stat)"
    if [ $how = kde ]; then
        out=$(as_user dbus-send $L1 /org/freedesktop/login1 org.freedesktop.login1.Manager.Suspend boolean:true 2>&1)
    else
        out=$(systemctl suspend 2>&1)
    fi
    [ -n "$out" ] && say "  asking: $(echo "$out" | tr '\n' ' ' | cut -c1-200)"
    back=0
    for _ in $(seq 240); do
        grep -A1 'member=PrepareForSleep' /tmp/w26p-mon | grep -q 'boolean false' && { back=1; break; }
        sleep 0.5
    done
    t1=$(echo $(( $(date +%s%N) / 1000000 )))
    say "  clock after: $(date +%s.%N) uptime $(cut -d' ' -f1 /proc/uptime) cpu $(awk '{print $39}' /proc/self/stat)"
    kill $MON 2>/dev/null
    starts=$(grep -A1 'member=PrepareForSleep' /tmp/w26p-mon | grep -c 'boolean true')
    [ $back = 1 ] || { say "  cycle $c: NOT back (PrepareForSleep(true) seen $starts times)"; continue; }
    say "  back: $((t1 - t0)) ms from the request to PrepareForSleep(false) (3 s of it asleep); PrepareForSleep(true) seen: $starts"
    sleep 3
    ok=1
    lk=$(dbus-send $L1 /org/freedesktop/login1 org.freedesktop.login1.Manager.ListInhibitors 2>/dev/null | grep -c '"delay"')
    sess=$(grep -l "^USER=$U\$" /run/systemd/sessions/* 2>/dev/null | head -1)
    locked=$(pgrep -u "$U" -x kscreenlocker_g >/dev/null && echo "locked (kscreenlocker_greet runs)" || echo "NOT locked")
    say "  screen locker: $locked, delay locks now $lk"
    [ "$locked" = "NOT locked" ] && ok=0
    host "screen c$c"
    sleep 4
    k=$(inputs key)
    say "  keyboard (events per device): $k"
    any_events "$k" || ok=0
    m=$(inputs mouse)
    say "  tablet (events per device): $m"
    any_events "$m" || ok=0
    if echo "cycle$c" >/var/tmp/w26p-$c && sync && [ "$(cat /var/tmp/w26p-$c)" = "cycle$c" ]; then say "  pool write+sync: ok"; else say "  pool write+sync: FAIL"; ok=0; fi
    if ping -c 1 -W 3 10.0.2.2 >/dev/null 2>&1; then say "  ping 10.0.2.2: ok"; else say "  ping 10.0.2.2: FAIL"; ok=0; fi
    st=$(lsblk -dno NAME,TRAN,SIZE 2>/dev/null | awk '$2 == "usb"' | head -1)
    if [ -n "$st" ]; then say "  USB stick: $st"; else say "  USB stick: FAIL ($(lsblk -dno NAME,TRAN,SIZE | tr '\n' ';'))"; ok=0; fi
    host "screen c$c-late"
    sleep 3
    [ $ok = 1 ] && pass=$((pass + 1))
    say "cycle $c: $([ $ok = 1 ] && echo PASS || echo FAIL)"
    sleep 5
done
# Review 1: two Suspend calls at once make one sleep (the second: OperationInProgress), and
# one right after the wake none
say "double: two Suspend calls at once"
timeout 150 dbus-monitor --system "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'" >/tmp/w26p-mon 2>&1 &
MON=$!
sleep 1
as_user dbus-send $L1 /org/freedesktop/login1 org.freedesktop.login1.Manager.Suspend boolean:true >/tmp/w26p-s1 2>&1 &
S1=$!
as_user dbus-send $L1 /org/freedesktop/login1 org.freedesktop.login1.Manager.Suspend boolean:true >/tmp/w26p-s2 2>&1
wait $S1
back=0
for _ in $(seq 240); do
    grep -A1 'member=PrepareForSleep' /tmp/w26p-mon | grep -q 'boolean false' && { back=1; break; }
    sleep 0.25
done
r3=$(as_user dbus-send $L1 /org/freedesktop/login1 org.freedesktop.login1.Manager.Suspend boolean:true 2>&1 | tr '\n' ' ')
sleep 12
kill $MON 2>/dev/null
starts=$(grep -A1 'member=PrepareForSleep' /tmp/w26p-mon | grep -c 'boolean true')
busy=$(cat /tmp/w26p-s1 /tmp/w26p-s2 | grep -c OperationInProgress)
say "  back: $back; PrepareForSleep(true) seen $starts time(s); OperationInProgress answers: $busy of 2; right after the wake: $(echo "$r3" | grep -o 'OperationInProgress\|method return' | head -1)"
if [ $back = 1 ] && [ "$starts" = 1 ] && [ "$busy" = 1 ] && echo "$r3" | grep -q OperationInProgress; then say "double: PASS"; else say "double: FAIL ($(cat /tmp/w26p-s1 /tmp/w26p-s2 | tr '\n' ' ' | cut -c1-200))"; fi
rm -f /var/tmp/w26p-* /tmp/w26p-mon /tmp/w26p-s1 /tmp/w26p-s2
[ -e /tmp/w26p-sdconf ] && mv /tmp/w26p-sdconf /etc/hydra/systemd-system.conf
say "kde: $pass/$N cycles passed"
host done
