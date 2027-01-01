#!/bin/bash
# System services on Hydra (wave 25, group 25-S; docs/systemd-system-units.md): installs the
# packages whose systemd units Hydra's system-unit manager (hydra-systemd-user --system) now
# runs, and starts them. The manager itself comes with Hydra (the kernel installs
# /usr/libexec/hydra-systemd-user and hydra-session starts it at boot); it starts only the
# units enabled after its baseline was written, so nothing new runs unless a package is
# installed and enabled. Run as root inside Hydra's Ubuntu root (apt needs the network); safe
# to run again:
#
#   on Hydra (console, terminal or SSH):  sudo bash install-services.sh [WHAT...]
#   over SSH:                             ssh USER@HOST sudo bash -s -- [WHAT...] < install-services.sh
#   in a chroot of the pool:              chroot ROOT bash /tmp/install-services.sh [WHAT...]
#
# WHAT (default: avahi cups chrony):
#   avahi      avahi-daemon, avahi-utils (avahi-browse): mDNS/DNS-SD on the local network
#   cups       cups, printer-driver-cups-pdf (a PDF printer): printing, web UI on localhost:631
#   chrony     chrony: network time (chronyd; replaces systemd-timesyncd if that is there)
#   timesyncd  systemd-timesyncd instead of chrony
#   docker     docker.io (containerd, runc): Docker containers (w26-k, docs/containers-step1.md):
#              hello-world and the default bridge network; experimental, not installed by
#              default. Also writes /usr/local/sbin/hydra-docker-start (both daemons in one
#              private mount namespace), drop-ins for docker.service and containerd.service and
#              /etc/docker/daemon.json (native snapshotter, cgroupfs) if there is none
#   powerdevil powerdevil, upower: KDE's power management (idle dimming and screen off, Sleep
#              after an idle time, the battery applet's settings; w26-p, docs/sleep-power.md 7);
#              powerdevil runs in the desktop session from the next login
#              (w31-m: removes tools/power-button's shortcut: powerdevil handles the key)
#   none       nothing: only writes the baseline (before packages are installed by hand)
#
# What it does:
#   1. Writes the manager's baseline if there is none (/var/lib/hydra-systemd/baseline: the
#      units enabled before; they stay as they are, not started), before installing, so that
#      the new packages' units are not in it.
#   2. Records them in /var/lib/hydra-systemd/installed (for --remove), before installing:
#      a partial apt failure stays removable.
#   3. apt-get install --no-install-recommends the packages; their scripts enable the units.
#   4. On a running Hydra with the system bus up: starts the manager (hydra-session's
#      supervisor), which starts the enabled units, and shows `systemctl status` of each.
#
# Usage: bash install-services.sh [WHAT...] | --remove
# --remove: removes the packages this script installed (as /var/lib/hydra-systemd/installed
# says), if apt removes nothing else with them. The baseline and the manager stay.
# The last line is HYDRA-SERVICES OK (or FAILED with the reason).
set -u
umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
fail() { echo "HYDRA-SERVICES FAILED ($*)"; exit 1; }
say() { echo "[services] $*"; }
[ "$(id -u)" = 0 ] || fail "not root"
command -v apt-get >/dev/null && command -v dpkg-query >/dev/null || fail "not an Ubuntu root (no apt-get)"
D=/var/lib/hydra-systemd
REC=$D/installed
MGR=/usr/libexec/hydra-systemd-user
installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
on_hydra() { grep -qi hydra /proc/version 2>/dev/null; }
bus_up() { dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.GetId >/dev/null 2>&1; }
mgr_up() { [ -e /run/hydra-systemd/manager ] && kill -0 "$(cat /run/hydra-systemd/manager 2>/dev/null)" 2>/dev/null; }
# (hydra-session's supervisor holds this while it or its manager runs, also in the boot's wait
# before the manager is up: then no second one is started)
supervised() { [ -e /run/hydra-systemd/supervisor.lock ] && command -v flock >/dev/null && ! flock -n /run/hydra-systemd/supervisor.lock true 2>/dev/null; }
manager_off() { sed 's/^[[:space:]]*//; s/[[:space:]]*$//' /etc/hydra/systemd-system.conf 2>/dev/null | grep -qx 'Manager=off'; }

if [ "${1:-}" = "--remove" ]; then
    pkgs=""
    for p in $(sed -n 's/^package //p' $REC 2>/dev/null); do
        installed "$p" && pkgs="$pkgs $p"
    done
    pkgs=${pkgs# }
    if [ -n "$pkgs" ]; then
        # shellcheck disable=SC2086
        sim=$(apt-get -s remove $pkgs 2>&1) || fail "apt-get -s remove $pkgs: $(echo "$sim" | tail -1)"
        extra=$(echo "$sim" | awk '/^Remv / {print $2}' | while read -r r; do
            case " $pkgs " in *" $r "*) ;; *) printf '%s ' "$r" ;; esac; done)
        [ -n "$extra" ] && fail "removing $pkgs would also remove: $extra- nothing removed"
        # (their units stopped first, while the manager runs)
        if mgr_up; then
            for p in $pkgs; do
                dpkg -L "$p" 2>/dev/null | grep -E '^/usr/lib/systemd/system/[^/]+\.(service|socket)$' | xargs -r -n1 basename |
                    xargs -r systemctl stop 2>/dev/null
            done
        fi
        L=$(mktemp /tmp/hydra-services-remove.XXXXXX) || fail "no temporary file"
        # shellcheck disable=SC2086
        apt-get remove -y $pkgs >"$L" 2>&1 || {
            tail -5 "$L"
            fail "apt-get remove $pkgs (log: $L)"
        }
        rm -f "$L"
        say "removed: $pkgs"
    fi
    rm -f $REC
    echo "HYDRA-SERVICES OK (removed)"
    exit 0
fi

[ $# -gt 0 ] || set -- avahi cups chrony
want=""
for w in "$@"; do
    case $w in
    avahi) want="$want avahi-daemon avahi-utils" ;;
    cups) want="$want cups printer-driver-cups-pdf" ;;
    chrony) want="$want chrony" ;;
    timesyncd) want="$want systemd-timesyncd" ;;
    docker) want="$want docker.io" ;;
    powerdevil)
        want="$want powerdevil upower" # w26-p (the power-button shortcut: after apt, below)
        ;;
    none) ;;
    *) fail "unknown: $w (avahi, cups, chrony, timesyncd, docker, powerdevil, none)" ;;
    esac
done
case " $want " in *" chrony "*" systemd-timesyncd "* | *" systemd-timesyncd "*" chrony "*) fail "chrony or timesyncd, not both" ;; esac

# 1. the baseline
[ -x $MGR ] || fail "no $MGR (boot a Hydra with wave 25's system manager first)"
manager_off &&
    fail "Manager=off in /etc/hydra/systemd-system.conf: the system manager is switched off (take that line out first)"
if [ -f $D/baseline ]; then
    say "baseline: $(grep -vc '^#' $D/baseline) units ($D/baseline, kept)"
else
    $MGR --record-baseline 2>/dev/null
    [ -f $D/baseline ] || fail "could not write $D/baseline"
    say "baseline written: $(grep -vc '^#' $D/baseline) units enabled before stay as they are"
fi

# 2. the packages
need=""
for p in $want; do installed "$p" || need="$need $p"; done
need=${need# }
# hydra-update refresh (w28-u): never installs packages (missing ones: the service was
# removed here; nothing to refresh, nothing recorded)
if [ -n "$need" ] && [ "${HYDRA_NO_APT:-}" = 1 ]; then
    echo "HYDRA-SERVICES SKIPPED (packages not installed: $need; a refresh installs none)"
    exit 0
fi
T=$(mktemp -d /tmp/hydra-services.XXXXXX) || fail "no temporary directory"
trap 'rm -rf "$T"' EXIT
# 2b. the record, before apt runs (packages this script installs; those there before are not
# removed; one apt did not install is skipped by --remove)
mkdir -p $D || fail "cannot create $D"
{
    echo "# Hydra (25-S, tools/services/install-services.sh): packages it installed"
    { sed -n 's/^package //p' $REC 2>/dev/null; for p in $need; do echo "$p"; done; } | sort -u | sed 's/^/package /'
} >$REC.new && mv $REC.new $REC || fail "cannot write $REC"
# (review 2: after apt, the record keeps only what is installed: a package apt did not
# install, after a failure, is not in it)
refilter() {
    {
        echo "# Hydra (25-S, tools/services/install-services.sh): packages it installed"
        for p in $(sed -n 's/^package //p' $REC 2>/dev/null); do installed "$p" && echo "package $p"; done
    } >$REC.new && mv $REC.new $REC
}

if [ -n "$need" ]; then
    say "updating the package lists"
    apt-get update -qq >"$T/update.log" 2>&1 || {
        tail -3 "$T/update.log"
        fail "apt-get update (is the network up?)"
    }
    say "installing $need (this takes a few minutes)"
    # shellcheck disable=SC2086
    apt-get install -y --no-install-recommends $need >"$T/apt.log" 2>&1 || {
        tail -8 "$T/apt.log"
        refilter
        fail "apt-get install $need"
    }
    refilter
    for p in $need; do installed "$p" || fail "$p not installed"; done
elif [ -n "$want" ]; then
    say "installed already:$(printf ' %s' $want)"
fi

# 3a. w31-m: powerdevil handles the power button itself: the plain shortcut of
# tools/power-button goes (two handlers of one key would fight over it). Only once powerdevil
# is installed (review 1: not before the arguments were checked and apt ran: a typo or a
# failed install would have left no handler)
if installed powerdevil; then
    rm -f /usr/share/kglobalaccel/org.hydra.powerbutton.desktop /usr/local/libexec/hydra-power-button
fi

# 3b. w26-k: Docker on Hydra (docs/containers-step1.md): containerd and dockerd share one
# private mount namespace (Hydra's first one is fixed); dockerd's unit starts both
docker_setup() {
    mkdir -p /usr/local/sbin /etc/docker /etc/systemd/system/docker.service.d /etc/systemd/system/containerd.service.d || return 1
    cat >/usr/local/sbin/hydra-docker-start <<'HYDRA_DOCKER_START' || return 1
#!/bin/sh
# Hydra (w26-k, docs/containers-step1.md): starts containerd and dockerd in one private mount
# namespace. Hydra's first mount namespace has a fixed layout (mounts there are refused), and
# containerd's snapshots and dockerd's sandboxes (/var/run/docker/netns) are mounts; both
# daemons must see the same ones. dockerd stays this process (systemd's MAINPID, LISTEN_FDS
# and NOTIFY_SOCKET are its own); containerd runs beside it and goes with it.
#   ExecStart=/usr/local/sbin/hydra-docker-start [DOCKERD ARGS...]
set -u
if [ "${HYDRA_DOCKER_INNER:-}" != 1 ]; then
    HYDRA_DOCKER_INNER=1 exec unshare -m --propagation private /bin/sh "$0" "$@"
fi
unset HYDRA_DOCKER_INNER
# (w28-f: the socket is this start's own, not /run/containerd/containerd.sock, so a containerd
# started some other way (containerd.service without Hydra's drop-in, by hand) in another
# mount namespace cannot take dockerd's connection over)
sock=/run/hydra-docker/containerd.sock
pidf=/run/hydra-docker/containerd.pid
log=/var/log/hydra-docker/start.log
mkdir -p /run/hydra-docker /var/log/hydra-docker
me=$(readlink /proc/self/ns/mnt)
say() { echo "$(date '+%F %T') $*" >>$log; }
say "start: mount namespace $me, dockerd args: $*"
# (w28-f review 1: one start at a time (the lock is not passed on to the daemons), and none
# at all while Docker runs: on the NUC (2026-12-26) a start by hand next to the boot's
# dockerd replaced its containerd by one in a new mount namespace; the running dockerd then
# reached that one and every container's rootfs was empty: "exec: /hello: no such file")
exec 9>/run/hydra-docker/start.lock
if ! flock -w 60 9; then
    say "start refused: another start holds /run/hydra-docker/start.lock"
    echo "hydra-docker-start: another start is running" >&2
    exit 1
fi
comm() { cat /proc/$1/comm 2>/dev/null; }
# (review 2: processes of another PID namespace (a container's: Docker in Docker, a kind
# node) are not this machine's daemons: never counted, never stopped)
myns=$(readlink /proc/self/ns/pid)
here() { for q in "$@"; do [ "$(readlink /proc/$q/ns/pid 2>/dev/null)" = "$myns" ] && echo "$q"; done; }
running() {
    dp=$(cat /run/docker.pid 2>/dev/null)
    if [ -n "$dp" ] && [ "$(comm "$dp")" = dockerd ]; then
        echo "dockerd $dp (/run/docker.pid)"
        return 0
    fi
    for d in $(here $(pgrep -x -u 0 dockerd)); do
        echo "dockerd $d"
        return 0
    done
    # (a containerd of this script whose start or dockerd is still there: a start between
    # this script's exec and dockerd's pid file)
    old=$(cat $pidf 2>/dev/null)
    if [ -n "$old" ] && [ "$(comm "$old")" = containerd ]; then
        pp=$(awk '{print $4}' /proc/$old/stat 2>/dev/null)
        case "$(comm "$pp")" in dockerd | sh | hydra-docker-s*)
            echo "containerd $old (with its $(comm "$pp") $pp)"
            return 0
            ;;
        esac
    fi
    return 1
}
if who=$(running); then
    say "start refused: Docker runs already ($who): nothing touched"
    echo "hydra-docker-start: Docker runs already ($who): stop docker.service first" >&2
    exit 1
fi
# (a containerd of an earlier start whose dockerd is gone: it goes first)
old=$(cat $pidf 2>/dev/null)
stop() {
    kill "$1" 2>/dev/null
    i=0
    while kill -0 "$1" 2>/dev/null && [ $i -lt 40 ]; do sleep 0.25; i=$((i + 1)); done
    kill -9 "$1" 2>/dev/null
}
if [ -n "$old" ] && [ "$(comm "$old")" = containerd ]; then
    say "containerd $old of an earlier start: stopped"
    stop "$old"
fi
# (w28-f: Docker's other containerd, containerd.service's (outside this namespace it cannot
# mount anything, and it holds the database lock of the same root), goes too; review 1: only
# that one: a containerd with its own address, root or configuration (k3s, a user's, kind)
# is left alone)
for p in $(pgrep -x containerd); do
    if [ -z "$(here $p)" ]; then
        say "another containerd $p: in another PID namespace (a container's), left alone"
        continue
    fi
    pp=$(awk '{print $4}' /proc/$p/stat 2>/dev/null)
    cg=$(tr '\n' ' ' </proc/$p/cgroup 2>/dev/null)
    args=$(tr '\0' ' ' </proc/$p/cmdline 2>/dev/null)
    what="containerd $p (parent $pp $(comm "$pp"), mount namespace $(readlink /proc/$p/ns/mnt), $cg, $args)"
    case "$cg $args" in
    *containerd.service* | *docker.service* | */run/hydra-docker/*) mine=1 ;;
    *" --address"* | *" -a "* | *" --root"* | *" --config"* | *" -c "* | *" --state"*) mine=0 ;;
    *) mine=1 ;;
    esac
    if [ $mine = 1 ]; then
        say "another $what: stopped"
        stop "$p"
    else
        say "another $what: not Docker's, left alone"
    fi
done
# (w28-f: /run outlives a reboot on Hydra (it is the pool's directory, not a tmpfs): the
# runtime state of the last boot's daemons and containers (task and shim directories,
# sandboxes, docker.pid) is still there and names processes that are gone. With no dockerd
# and no shim running, it is stale: it goes. docker.sock stays: it is docker.socket's
# listening socket. Review 1: /run/runc is not Docker's (rootful podman's runc): it stays.
# Review 2: /run/containerd stays while a containerd (one left alone above) lives: its
# socket and state may be there.)
if [ -z "$(here $(pgrep -x dockerd))" ] && [ -z "$(here $(pgrep containerd-shim))" ]; then
    stale=""
    keep=""
    for p in $(here $(pgrep -x containerd)); do kill -0 "$p" 2>/dev/null && keep=1; done
    for d in /run/containerd /run/docker /run/docker.pid; do
        [ "$d" = /run/containerd ] && [ -n "$keep" ] && continue
        [ -e $d ] && stale="$stale $d"
    done
    if [ -n "$stale" ]; then
        say "stale runtime state of an earlier boot removed:$stale"
        rm -rf $stale
    fi
fi
rm -f $sock
# (w27-f: neither daemon reads the caller's stdin: started from an ssh heredoc it swallowed the
# rest of the script)
env -u NOTIFY_SOCKET -u LISTEN_FDS -u LISTEN_PID -u LISTEN_FDNAMES containerd --address $sock </dev/null >/var/log/hydra-docker/containerd.log 2>&1 9>&- &
echo $! >$pidf
i=0
while [ ! -S $sock ] && [ $i -lt 120 ]; do sleep 0.25; i=$((i + 1)); done
say "containerd $(cat $pidf) up after $((i / 4)) s ($([ -S $sock ] && echo socket ready || echo NO SOCKET))"
# (review 1: ctr and nerdctl look at the usual address: a link to this one when it is free)
if [ ! -e /run/containerd/containerd.sock ] && [ ! -L /run/containerd/containerd.sock ]; then
    mkdir -p /run/containerd && ln -s $sock /run/containerd/containerd.sock
fi
# (the socket given in the unit is replaced by this start's own)
n=$#
while [ $n -gt 0 ]; do
    a=$1
    shift
    case $a in --containerd=*) ;; *) set -- "$@" "$a" ;; esac
    n=$((n - 1))
done
set -- "$@" --containerd=$sock
exec dockerd "$@" </dev/null 9>&-
HYDRA_DOCKER_START
    chmod 755 /usr/local/sbin/hydra-docker-start
    [ -f /etc/docker/daemon.json ] ||
        echo '{"exec-opts": ["native.cgroupdriver=cgroupfs"], "storage-driver": "native"}' >/etc/docker/daemon.json
    cat >/etc/systemd/system/docker.service.d/hydra.conf <<'EOT'
# Hydra (w26-k): containerd and dockerd in one private mount namespace
[Service]
ExecStart=
ExecStart=/usr/local/sbin/hydra-docker-start -H fd://
EOT
    # (containerd.service would start a containerd in the first mount namespace, whose mounts
    # are refused: docker.service starts the one dockerd uses)
    cat >/etc/systemd/system/containerd.service.d/hydra.conf <<'EOT'
# Hydra (w26-k): containerd runs with dockerd (docker.service, hydra-docker-start)
[Service]
Type=oneshot
RemainAfterExit=yes
Restart=no
ExecStartPre=
ExecStart=
ExecStart=/bin/true
EOT
    # (w28-f: not masked: docker.service then stopped at once after its start (VM,
    # docs/nuc-fixes-w28.md 2); the drop-in keeps containerd.service an "active" no-op.
    # A mask left by a w28-f test build goes)
    [ "$(readlink /etc/systemd/system/containerd.service 2>/dev/null)" = /dev/null ] && rm -f /etc/systemd/system/containerd.service
    say "docker: hydra-docker-start, unit drop-ins and /etc/docker/daemon.json written"
}
case " $want " in *" docker.io "*) docker_setup || fail "docker setup" ;; esac

# 4. start (on a running Hydra)
units=""
for p in $want; do
    case $p in
    avahi-daemon) units="$units avahi-daemon.service" ;;
    cups) units="$units cups.service" ;;
    chrony) units="$units chrony.service" ;;
    systemd-timesyncd) units="$units systemd-timesyncd.service" ;;
    docker.io) units="$units docker.service" ;;
    upower) units="$units upower.service" ;; # w26-p
    esac
done
if ! on_hydra; then
    say "not on a running Hydra (a chroot): the units start at the next boot"
elif ! bus_up; then
    say "the system bus is not running (the Hydra shell without the desktop): the units start with the desktop"
else
    if ! mgr_up && supervised; then
        say "the system manager is starting (hydra-session's supervisor): waiting for it"
        for _ in $(seq 1 150); do mgr_up && break; sleep 0.2; done
    fi
    if ! mgr_up; then
        [ -x /usr/libexec/hydra-session ] && grep -q -- --start-systemd-system /usr/libexec/hydra-session ||
            fail "this Hydra's hydra-session cannot start the system manager (older than wave 25)"
        /usr/libexec/hydra-session --start-systemd-system
        for _ in $(seq 1 50); do mgr_up && break; sleep 0.2; done
    fi
    if mgr_up; then
        for u in $units; do
            # (enabled by the package, but a unit enabled while the manager ran is started now)
            systemctl start "$u" 2>&1 | sed 's/^/[services] /'
        done
        sleep 2
        for u in $units; do
            echo "--- $u: $(systemctl is-active "$u" 2>&1)"
            systemctl --no-pager status "$u" 2>&1 | head -12
        done
    elif [ -n "$units" ]; then
        fail "the system manager did not start (see /var/log/hydra-systemd/manager.log)"
    else
        say "nothing enabled for the system manager: it is not running (as it should be)"
    fi
fi
echo "HYDRA-SERVICES OK"
