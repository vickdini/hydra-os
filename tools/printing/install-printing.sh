#!/bin/bash
# Printing on Hydra (wave 26, group 26-D; docs/printing.md): CUPS as a system service, the
# PDF printer (cups-pdf), KDE's printer settings (print-manager: System Settings > Printers
# and the printer applet), network printers found by mDNS (avahi, cups-browsed: IPP
# Everywhere / AirPrint printers get a queue by themselves, no driver needed) and USB
# printers (CUPS' usb backend, through Hydra's printer driver). Run as root inside Hydra's
# Ubuntu root (apt needs the network); safe to run again:
#
#   on Hydra (console, terminal or SSH):  sudo bash install-printing.sh [OPTIONS]
#   over SSH:                             ssh USER@HOST sudo bash -s -- [OPTIONS] < install-printing.sh
#   in a chroot of the pool:              chroot ROOT bash /tmp/install-printing.sh [OPTIONS]
#
# Options:
#   --no-pdf      no "PDF" queue (cups-pdf is still installed)
#   --no-browsed  no cups-browsed (network printers then only through "Add Printer")
#   --check       install nothing: show what is there (services, queues, devices CUPS sees)
#   --remove      remove what this script installed (as /var/lib/hydra-printing/installed
#                 says), if apt removes nothing else with them
#
# What it does:
#   1. Writes the system manager's baseline if there is none (as tools/services/
#      install-services.sh: units enabled before stay as they are), before installing, so
#      that cups, cups-browsed and avahi-daemon are started by Hydra's system manager.
#   2. apt-get install --no-install-recommends: cups, cups-browsed, printer-driver-cups-pdf,
#      avahi-daemon, avahi-utils, libnss-mdns (printer names ending in .local), print-manager,
#      system-config-printer-common (its D-Bus helper: the printer settings ask for it).
#   3. Adds the desktop users (members of "sudo") to "lpadmin", as Ubuntu's installer does:
#      CUPS then lets them add, change and remove printers from KDE's settings without a
#      password (CUPS' default policy: @SYSTEM = lpadmin, checked by the local socket's peer
#      credentials).
#   4. On a running Hydra: starts the services through the system manager and, unless
#      --no-pdf, adds the queue "PDF" (files in ~/PDF) if no cups-pdf queue exists.
# The last line is HYDRA-PRINTING OK (or FAILED with the reason).
set -u
umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
fail() { echo "HYDRA-PRINTING FAILED ($*)"; exit 1; }
say() { echo "[printing] $*"; }
# The whole script is one function, called on its last line: run as `ssh ... bash -s <
# install-printing.sh`, bash has read all of it before anything runs, so no command below
# can swallow the rest of the script from stdin (each also reads /dev/null: apt, the
# daemons, lpadmin).
main() {
    exec </dev/null
    [ "$(id -u)" = 0 ] || fail "not root"
    command -v apt-get >/dev/null && command -v dpkg-query >/dev/null || fail "not an Ubuntu root (no apt-get)"
    D=/var/lib/hydra-printing
    REC=$D/installed
    SD=/var/lib/hydra-systemd
    MGR=/usr/libexec/hydra-systemd-user
    PDF=1; BROWSED=1; MODE=install
    for a in "$@"; do
        case $a in
        --no-pdf) PDF=0 ;;
        --no-browsed) BROWSED=0 ;;
        --check) MODE=check ;;
        --remove) MODE=remove ;;
        *) fail "unknown option $a" ;;
        esac
    done
    installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
    on_hydra() { grep -qi hydra /proc/version 2>/dev/null; }
    bus_up() { dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.GetId >/dev/null 2>&1; }
    mgr_up() { [ -e /run/hydra-systemd/manager ] && kill -0 "$(cat /run/hydra-systemd/manager 2>/dev/null)" 2>/dev/null; }
    supervised() { [ -e /run/hydra-systemd/supervisor.lock ] && command -v flock >/dev/null && ! flock -n /run/hydra-systemd/supervisor.lock true 2>/dev/null; }
    manager_off() { sed 's/^[[:space:]]*//; s/[[:space:]]*$//' /etc/hydra/systemd-system.conf 2>/dev/null | grep -qx 'Manager=off'; }

    check() {
        say "packages:"
        for p in cups cups-browsed printer-driver-cups-pdf avahi-daemon libnss-mdns print-manager system-config-printer-common; do
            if installed $p; then echo "  $p $(dpkg-query -W -f='${Version}' $p)"; else echo "  $p (not installed)"; fi
        done
        if command -v systemctl >/dev/null && mgr_up; then
            for u in cups.service cups-browsed.service avahi-daemon.service; do echo "  $u: $(systemctl is-active $u 2>&1)"; done
        fi
        command -v lpstat >/dev/null || return 0
        say "scheduler: $(lpstat -r 2>&1)"
        say "queues:"; lpstat -v 2>&1 | sed 's/^/  /'
        say "default: $(lpstat -d 2>&1)"
        say "devices CUPS finds (lpinfo -v, up to 30 s):"
        timeout 40 lpinfo --timeout 30 -v 2>&1 | grep -v '^network \(http\|https\|ipp\|ipps\|lpd\|socket\|beh\|smb\)$' | sed 's/^/  /'
        say "lpadmin: $(getent group lpadmin | cut -d: -f4)"
    }

    if [ $MODE = check ]; then
        check
        echo "HYDRA-PRINTING OK (check)"
        exit 0
    fi

    if [ $MODE = remove ]; then
        pkgs=""
        for p in $(sed -n 's/^package //p' $REC 2>/dev/null); do installed "$p" && pkgs="$pkgs $p"; done
        pkgs=${pkgs# }
        if [ -n "$pkgs" ]; then
            # shellcheck disable=SC2086
            sim=$(apt-get -s remove $pkgs 2>&1) || fail "apt-get -s remove $pkgs: $(echo "$sim" | tail -1)"
            extra=$(echo "$sim" | awk '/^Remv / {print $2}' | while read -r r; do case " $pkgs " in *" $r "*) ;; *) printf '%s ' "$r" ;; esac; done)
            [ -n "$extra" ] && fail "removing $pkgs would also remove: $extra- nothing removed"
            if mgr_up; then systemctl stop cups-browsed.service cups.service cups.socket 2>/dev/null; fi
            L=$(mktemp /tmp/hydra-printing-remove.XXXXXX) || fail "no temporary file"
            # shellcheck disable=SC2086
            apt-get remove -y $pkgs </dev/null >"$L" 2>&1 || { tail -5 "$L"; fail "apt-get remove $pkgs (log: $L)"; }
            rm -f "$L"
            say "removed: $pkgs"
        fi
        for u in $(sed -n 's/^lpadmin //p' $REC 2>/dev/null); do gpasswd -d "$u" lpadmin >/dev/null 2>&1 && say "$u left lpadmin"; done
        rm -f $REC
        echo "HYDRA-PRINTING OK (removed)"
        exit 0
    fi

    # 1. the system manager's baseline (wave 25's manager starts only units enabled after it)
    if [ -x $MGR ]; then
        manager_off && fail "Manager=off in /etc/hydra/systemd-system.conf: the system manager is switched off (take that line out first)"
        if [ -f $SD/baseline ]; then
            say "system manager baseline: kept ($SD/baseline)"
        else
            $MGR --record-baseline 2>/dev/null
            [ -f $SD/baseline ] || fail "could not write $SD/baseline"
            say "system manager baseline written"
        fi
    else
        fail "no $MGR (boot a Hydra with wave 25's system manager first)"
    fi

    # 2. the packages
    want="cups printer-driver-cups-pdf avahi-daemon avahi-utils libnss-mdns print-manager system-config-printer-common"
    [ $BROWSED = 1 ] && want="$want cups-browsed"
    need=""
    for p in $want; do installed "$p" || need="$need $p"; done
    need=${need# }
    mkdir -p $D || fail "cannot create $D"
    T=$(mktemp -d /tmp/hydra-printing.XXXXXX) || fail "no temporary directory"
    trap 'rm -rf "$T"' EXIT
    record() {
        {
            echo "# Hydra (26-D, tools/printing/install-printing.sh): what it installed"
            { sed -n 's/^package //p' $REC 2>/dev/null; for p in "$@"; do echo "$p"; done; } | sort -u | while read -r p; do
                if [ -n "$p" ] && { [ "${FILTER:-0}" = 0 ] || installed "$p"; }; then echo "package $p"; fi
            done
            sed -n 's/^lpadmin /lpadmin /p' $REC 2>/dev/null
            true
        } >$REC.new && mv $REC.new $REC
    }
    # shellcheck disable=SC2086
    record $need || fail "cannot write $REC"
    if [ -n "$need" ]; then
        say "updating the package lists"
        apt-get update -qq </dev/null >"$T/update.log" 2>&1 || { tail -3 "$T/update.log"; fail "apt-get update (is the network up?)"; }
        say "installing $need (this takes a few minutes)"
        # shellcheck disable=SC2086
        apt-get install -y --no-install-recommends $need </dev/null >"$T/apt.log" 2>&1 || { tail -8 "$T/apt.log"; FILTER=1 record; fail "apt-get install $need"; }
        FILTER=1 record
        for p in $need; do installed "$p" || fail "$p not installed"; done
    else
        say "installed already: $want"
    fi
    # mDNS host names (printer.local) for the resolver: libnss-mdns's postinst edits
    # /etc/nsswitch.conf; checked here
    grep -q 'mdns' /etc/nsswitch.conf 2>/dev/null || say "warning: /etc/nsswitch.conf has no mdns entry (printer.local names will not resolve)"

    # 3. lpadmin for the desktop users (members of sudo)
    for u in $(getent group sudo | cut -d: -f4 | tr ',' ' '); do
        id "$u" >/dev/null 2>&1 || continue
        if ! id -nG "$u" | tr ' ' '\n' | grep -qx lpadmin; then
            usermod -aG lpadmin "$u" && say "$u added to lpadmin (log in again for KDE's printer settings)" && echo "lpadmin $u" >>$REC
        fi
    done

    # 4. start (on a running Hydra)
    units="avahi-daemon.service cups.service"
    [ $BROWSED = 1 ] && units="$units cups-browsed.service"
    if ! on_hydra; then
        say "not on a running Hydra (a chroot): the services start at the next boot"
    elif ! bus_up; then
        say "the system bus is not running (the Hydra shell without the desktop): the services start with the desktop"
    else
        if ! mgr_up && supervised; then
            say "the system manager is starting: waiting for it"
            for _ in $(seq 1 150); do mgr_up && break; sleep 0.2; done
        fi
        if ! mgr_up; then
            [ -x /usr/libexec/hydra-session ] && grep -q -- --start-systemd-system /usr/libexec/hydra-session || fail "this Hydra's hydra-session cannot start the system manager (older than wave 25)"
            /usr/libexec/hydra-session --start-systemd-system
            for _ in $(seq 1 50); do mgr_up && break; sleep 0.2; done
        fi
        mgr_up || fail "the system manager did not start (see /var/log/hydra-systemd/manager.log)"
        for u in $units; do systemctl start "$u" 2>&1 | sed 's/^/[printing] /'; done
        for _ in $(seq 1 50); do lpstat -r >/dev/null 2>&1 && break; sleep 0.2; done
        for u in $units; do say "$u: $(systemctl is-active "$u" 2>&1)"; done
        lpstat -r >/dev/null 2>&1 || fail "the CUPS scheduler does not answer (journal: journalctl -u cups; /var/log/cups/error_log)"
        if [ $PDF = 1 ] && ! lpstat -v 2>/dev/null | grep -q 'cups-pdf:/'; then
            ppd=$(ls /usr/share/ppd/cups-pdf/CUPS-PDF_opt.ppd /usr/share/ppd/cups-pdf/CUPS-PDF*.ppd 2>/dev/null | head -1)
            # (lpadmin's own status decides: not that of a pipe after it)
            rc=1
            if [ -n "$ppd" ]; then
                out=$(lpadmin -p PDF -E -v cups-pdf:/ -P "$ppd" -D "PDF (files in ~/PDF)" -o printer-is-shared=false 2>&1)
                rc=$?
                [ -n "$out" ] && printf '%s\n' "$out" | sed 's/^/[printing] /'
            fi
            if [ $rc = 0 ]; then
                lpstat -d 2>/dev/null | grep -q 'system default destination:' || lpadmin -d PDF 2>/dev/null
                say "queue PDF added (cups-pdf: files in ~/PDF)"
            else
                say "warning: could not add the PDF queue"
            fi
        fi
        check
    fi
    echo "HYDRA-PRINTING OK"
}

main "$@"
