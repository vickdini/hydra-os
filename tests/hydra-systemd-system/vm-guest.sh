#!/bin/bash
# The guest half of tests/hydra-systemd-system/vm-test.sh (w25-s): run as root in Hydra's
# Ubuntu root from the Hydra console, one phase a boot; every result line starts with W25S.
#   vm-guest.sh PHASE URL     PHASE: first | off | install | after
# Ends with a power-off (the overlay keeps what the phase did).
PHASE=$1 URL=$2
say() { echo "W25S $*"; }
LOG=/var/log/hydra-systemd
# the greeter's start, in seconds after the boot (its /proc/PID/stat start time): the
# measure of the boot to KDE's login screen
greeter() {
    local p="" i
    for i in $(seq 1 180); do
        # (comm is cut at 15 characters: sddm-greeter-qt6 is "sddm-greeter-qt")
        p=$(pgrep -f '^/usr/bin/sddm-greeter')
        [ -n "$p" ] && break
        sleep 1
    done
    p=${p%%$'\n'*}
    [ -n "$p" ] || { say "greeter: none after 180 s"; return; }
    local st hz
    st=$(sed 's/.*) //' /proc/$p/stat | cut -d' ' -f20)
    hz=$(getconf CLK_TCK)
    say "greeter-start $PHASE $(awk -v t="$st" -v h="$hz" 'BEGIN{printf "%.2f", t/h}') s (uptime now $(cut -d' ' -f1 /proc/uptime))"
}
mgr() {
    if [ -e /run/hydra-systemd/manager ] && kill -0 "$(cat /run/hydra-systemd/manager)" 2>/dev/null; then
        say "manager: running (pid $(cat /run/hydra-systemd/manager))"
    else
        say "manager: not running; /run/systemd/system $([ -d /run/systemd/system ] && echo present || echo absent)"
    fi
    tail -n 5 $LOG/manager.log 2>/dev/null | sed 's/^/W25S manager.log: /'
}
checks() {
    for u in avahi-daemon.service cups.service chrony.service docker.service containerd.service; do
        say "is-active $u: $(systemctl is-active $u 2>&1)"
    done
    say "lpstat -r: $(lpstat -r 2>&1)"
    say "lpstat -v: $(lpstat -v 2>&1 | head -3 | tr '\n' ';')"
    say "web UI localhost:631: HTTP $(curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://localhost:631/)"
    # (a service published here, then browsed: what avahi-daemon answers on the network)
    timeout 25 avahi-publish -s w25s-test _http._tcp 8080 >/dev/null 2>&1 &
    sleep 3
    say "avahi-browse -a -t -r -p (first 8):"
    timeout 15 avahi-browse -a -t -r -p 2>&1 | head -8 | sed 's/^/W25S   /'
    say "avahi host name: $(busctl --system call org.freedesktop.Avahi / org.freedesktop.Avahi.Server GetHostNameFqdn 2>&1)"
    say "avahi-resolve -n: $(n=$(busctl --system call org.freedesktop.Avahi / org.freedesktop.Avahi.Server GetHostNameFqdn 2>/dev/null | cut -d'"' -f2); timeout 10 avahi-resolve -n "$n" 2>&1 | head -1)"
    say "chronyc tracking:"
    timeout 15 chronyc -n tracking 2>&1 | head -5 | sed 's/^/W25S   /'
    timeout 15 chronyc -n sources 2>&1 | head -6 | sed 's/^/W25S   /'
    say "chrony log:"
    tail -n 6 $LOG/chrony.service.log 2>/dev/null | sed 's/^/W25S   /'
    say "systemctl list-units --state=running:"
    systemctl --no-pager --no-legend list-units --type=service,socket --state=running 2>&1 | head -20 | sed 's/^/W25S   /'
    say "failed: $(systemctl --no-pager --no-legend list-units --state=failed 2>&1 | head -5 | tr '\n' ';')"
}
docker_checks() {
    command -v docker >/dev/null || { say "docker: not installed"; return; }
    say "docker status:"
    systemctl --no-pager status docker.service containerd.service 2>&1 | head -24 | sed 's/^/W25S   /'
    say "docker info: $(timeout 30 docker info 2>&1 | grep -E 'Server Version|Storage Driver|Cgroup|ERROR|error' | head -6 | tr '\n' ';')"
    say "docker run hello-world:"
    timeout 180 docker run --rm hello-world 2>&1 | tail -6 | sed 's/^/W25S   /'
    for u in containerd docker; do
        say "$u log:"
        tail -n 12 $LOG/$u.service.log 2>/dev/null | sed 's/^/W25S   /'
    done
}

say "phase $PHASE"
say "hostname: /proc/sys/kernel/hostname=$(cat /proc/sys/kernel/hostname 2>&1) uname=$(uname -n)"
case $PHASE in
time-on | time-off)
    # the boot-time measure only (vm-test.sh's timing boots: TIMING=N)
    greeter
    mgr
    [ "$PHASE" = time-on ] && mkdir -p /etc/hydra && echo "Manager=off" >/etc/hydra/systemd-system.conf
    [ "$PHASE" = time-off ] && rm -f /etc/hydra/systemd-system.conf
    ;;
first)
    greeter
    mgr
    say "baseline: $(grep -vc '^#' /var/lib/hydra-systemd/baseline 2>&1) units"
    mkdir -p /etc/hydra && echo "Manager=off" >/etc/hydra/systemd-system.conf
    ;;
off)
    greeter
    mgr
    rm -f /etc/hydra/systemd-system.conf
    ;;
install | install3)
    greeter
    # (the test's own Manager=off of an earlier phase, e.g. first: taken out before installing)
    rm -f /etc/hydra/systemd-system.conf
    curl -s "$URL/install-services.sh" -o /tmp/install-services.sh
    t0=$(date +%s)
    bash /tmp/install-services.sh avahi cups chrony 2>&1 | tail -40 | sed 's/^/W25S   /'
    say "install took $(($(date +%s) - t0)) s"
    checks
    [ "$PHASE" = install3 ] && { mgr; say "phase $PHASE done"; sync; exit 0; }
    t0=$(date +%s)
    bash /tmp/install-services.sh docker 2>&1 | tail -30 | sed 's/^/W25S   /'
    say "docker install took $(($(date +%s) - t0)) s"
    docker_checks
    mgr
    ;;
after)
    greeter
    mgr
    sleep 20
    checks
    docker_checks
    say "journalctl -u cups.service:"
    journalctl -u cups.service 2>&1 | tail -n 4 | sed 's/^/W25S   /'
    say "hydra-power status: $(systemctl --no-pager status cups.service 2>&1 | grep -c 'Recent output') recent-output block(s)"
    ;;
esac
say "phase $PHASE done"
sync
