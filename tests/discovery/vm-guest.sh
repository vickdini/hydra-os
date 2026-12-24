#!/bin/bash
# The guest half of tests/discovery/vm-discovery.sh (w27-m; docs/net-discovery.md): run as
# root in Hydra's Ubuntu root from the Hydra console, one phase a command; every result line
# starts with W27M.
#   vm-guest.sh PHASE URL
#   base    installs the printing and mDNS packages (tools/printing/install-printing.sh)
#   disc1   starts D-Bus, avahi-daemon, cupsd and cups-browsed by hand (the Hydra shell runs
#           no system manager) and checks discovery both ways and IPP Everywhere printing
#   disc2   after the harness killed net-server (it restarts): the same daemons still work
PHASE=$1 URL=$2
case "$URL" in http://10.0.2.2:* | http://10.27.0.1:*) ;; *) echo "vm-guest.sh: not a test VM's URL: $URL"; exit 1 ;; esac
grep -q "Hydra Microkernel" /proc/version 2>/dev/null || { echo "vm-guest.sh: not Hydra"; exit 1; }
say() { echo "W27M $*"; }
sayf() { sed -u "s/^/W27M   /"; }
cd /tmp || exit 1
fetch() { curl -sf "$URL/$1" -o "/tmp/$1"; }
peer() { curl -sf --max-time 5 "$URL/$1"; }
PEER=peer27.local
PRINTER="W27 Test Printer"

# A PDF of one page (no filters needed to make it)
make_pdf() {
    cat >/tmp/w27m.pdf <<'EOF'
%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj
4 0 obj << /Length 52 >> stream
BT /F1 24 Tf 72 720 Td (Hydra w27-m test page) Tj ET
endstream endobj
5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj
trailer << /Root 1 0 R /Size 6 >>
%%EOF
EOF
}

start_daemons() {
    # (the Hydra shell's root has localhost.localdomain: avahi would call itself linux.local)
    [ "$(hostname)" = hydra27 ] || hostname hydra27
    mkdir -p /run/dbus /var/log/w27m
    bus_up() { dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.GetId >/dev/null 2>&1; }
    if ! bus_up; then
        rm -f /run/dbus/pid /run/dbus/system_bus_socket
        (setsid dbus-daemon --system --nofork --nopidfile >/var/log/w27m/dbus.log 2>&1 &)
    fi
    for _ in $(seq 1 20); do bus_up && break; sleep 0.5; done
    say "dbus: $(bus_up && echo up || echo missing) $(tail -3 /var/log/w27m/dbus.log | tr '\n' ';')"
    local t0=$(date +%s.%N)
    # (in the foreground with --debug, its log in a file: the Hydra shell runs no syslog)
    pgrep -x avahi-daemon >/dev/null || (setsid avahi-daemon --debug >/var/log/w27m/avahi.log 2>&1 &)
    for _ in $(seq 1 40); do avahi-browse -at -t >/dev/null 2>&1 && break; sleep 0.5; done
    say "avahi-daemon: $(pgrep -x avahi-daemon >/dev/null && echo running || echo missing) after $(echo "$(date +%s.%N) - $t0" | bc) s"
    if ! pgrep -x avahi-daemon >/dev/null; then
        say "avahi-daemon -D: $(tail -5 /var/log/w27m/avahi.log | tr '\n' ';')"
        timeout 15 avahi-daemon --debug >/var/log/w27m/avahi-debug.log 2>&1
        say "avahi-daemon --debug (rc=$?):"
        tail -25 /var/log/w27m/avahi-debug.log | sayf
    fi
    pgrep -x cupsd >/dev/null || /usr/sbin/cupsd
    for _ in $(seq 1 40); do lpstat -r >/dev/null 2>&1 && break; sleep 0.5; done
    say "cupsd: $(lpstat -r 2>&1)"
    if command -v cups-browsed >/dev/null; then
        pgrep -x cups-browsed >/dev/null || (setsid /usr/sbin/cups-browsed >/var/log/w27m/cups-browsed.log 2>&1 &)
        say "cups-browsed: started"
    fi
}

# Discovery and printing; $1 = a tag for the results
checks() {
    local tag=$1
    say "[$tag] interfaces: $(ip -br addr 2>&1 | tr '\n' ';')"
    say "[$tag] hostname: $(hostname)"
    peer "hostname?name=$(hostname)" >/dev/null
    # 0. what arrives on 5353 (a socket of our own next to avahi's)
    python3 - <<'PY' 2>&1 | head -14 | sayf
import socket, struct, time
for opts in ((socket.SO_REUSEADDR,), (socket.SO_REUSEADDR, socket.SO_REUSEPORT)):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for o in opts:
        s.setsockopt(socket.SOL_SOCKET, o, 1)
    try:
        s.bind(("0.0.0.0", 5353))
        print("probe bound with", opts)
        break
    except OSError as e:
        print("probe bind with", opts, ":", e)
        s.close()
else:
    print(open("/proc/net/udp").read())
    raise SystemExit
s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + socket.inet_aton("0.0.0.0"))
s.settimeout(1)
end, n = time.time() + 6, 0
while time.time() < end and n < 6:
    try:
        d, a = s.recvfrom(9000)
    except socket.timeout:
        continue
    n += 1
    print("probe got", len(d), "bytes from", a, "flags %04x" % struct.unpack(">H", d[2:4])[0])
print("probe: %d datagrams in 6 s" % n)
PY
    # 1. avahi-browse sees the other side's services
    local t0=$(date +%s.%N)
    timeout 30 avahi-browse -art -p -t >/tmp/browse.txt 2>/tmp/browse.err
    say "[$tag] avahi-browse -art: rc=$? in $(echo "$(date +%s.%N) - $t0" | bc) s, $(wc -l </tmp/browse.txt) lines"
    grep -a "W27" /tmp/browse.txt | head -14 | sayf
    grep -aq "^=;[^;]*;IPv4;W27.032Test.032Printer;" /tmp/browse.txt && say "[$tag] BROWSE-PRINTER OK" || say "[$tag] BROWSE-PRINTER FAILED"
    grep -aq "^=;[^;]*;IPv4;W27.032Web;" /tmp/browse.txt && say "[$tag] BROWSE-WEB OK" || say "[$tag] BROWSE-WEB FAILED"
    # our own services (multicast loopback): avahi announces the workstation, if configured
    grep -a "^=" /tmp/browse.txt | grep -av W27 | head -4 | sayf
    # 2. .local names through nss-mdns
    local g=$(getent hosts $PEER 2>&1)
    say "[$tag] getent hosts $PEER: $g"
    [ "${g%% *}" = 10.27.0.1 ] && say "[$tag] GETENT-PEER OK" || say "[$tag] GETENT-PEER FAILED"
    say "[$tag] avahi-resolve own name: $(timeout 10 avahi-resolve -4 -n "$(hostname).local" 2>&1)"
    # 3. the other side finds us
    local r=""
    for _ in $(seq 1 20); do r=$(peer resolved); [ -n "$r" ] && break; sleep 1; done
    say "[$tag] the peer resolved $(hostname).local: ${r:-nothing}"
    [ "$r" = 10.27.0.15 ] && say "[$tag] PEER-RESOLVES-US OK" || say "[$tag] PEER-RESOLVES-US FAILED"
    # 4. CUPS finds the printer by DNS-SD, and prints to it (IPP Everywhere)
    t0=$(date +%s.%N)
    timeout 40 lpinfo --include-schemes dnssd -v >/tmp/lpinfo.txt 2>&1
    say "[$tag] lpinfo dnssd (rc=$?, $(echo "$(date +%s.%N) - $t0" | bc) s):"
    head -5 /tmp/lpinfo.txt | sayf
    grep -aq "W27%20Test%20Printer" /tmp/lpinfo.txt && say "[$tag] CUPS-FINDS-PRINTER OK" || say "[$tag] CUPS-FINDS-PRINTER FAILED"
    if ! lpstat -v W27 >/dev/null 2>&1; then
        local uri=$(grep -ao 'dnssd://W27%20Test%20Printer[^ ]*' /tmp/lpinfo.txt | head -1)
        [ -n "$uri" ] || uri="ipp://$PEER:8631/ipp/print"
        t0=$(date +%s.%N)
        timeout 90 lpadmin -p W27 -E -v "$uri" -m everywhere >/tmp/lpadmin.txt 2>&1
        say "[$tag] lpadmin -m everywhere $uri: rc=$? in $(echo "$(date +%s.%N) - $t0" | bc) s $(head -c 300 /tmp/lpadmin.txt)"
    fi
    make_pdf
    local job=$(lp -d W27 -t "w27m-$tag" /tmp/w27m.pdf 2>&1)
    say "[$tag] lp: $job"
    local st=""
    for _ in $(seq 1 60); do
        st=$(lpstat -W not-completed -o W27 2>&1)
        [ -z "$st" ] && break
        sleep 1
    done
    say "[$tag] queue after: ${st:-empty}; completed: $(lpstat -W completed -o W27 2>&1 | tail -1)"
    peer "say?msg=printed-$tag" >/dev/null
    # cups-browsed's own queue for the printer (IPP Everywhere: no driver)
    sleep 2
    say "[$tag] queues: $(lpstat -v 2>&1 | tr '\n' ';')"
    say "[$tag] avahi's log (last lines):"
    grep -av "^Recv\|^Send" /var/log/w27m/avahi.log | tail -25 | cut -c1-200 | sayf
}

say "phase $PHASE ($(uname -r))"
case $PHASE in
base)
    fetch install-printing.sh
    t0=$(date +%s)
    bash /tmp/install-printing.sh --no-pdf 2>&1 | tail -6 | sayf
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends bc iproute2 >/tmp/apt2.log 2>&1
    say "extra tools: rc=$? $(tail -1 /tmp/apt2.log)"
    say "install took $(($(date +%s) - t0)) s"
    say "versions: $(dpkg-query -W -f='${Package}=${Version} ' cups cups-browsed avahi-daemon avahi-utils libnss-mdns cups-filters 2>&1)"
    say "nsswitch hosts: $(grep ^hosts /etc/nsswitch.conf)"
    ;;
disc1)
    say "address: waiting for DHCP"
    for _ in $(seq 1 30); do ip -4 addr show eth0 2>/dev/null | grep -q 10.27.0.15 && break; sleep 1; done
    # the multicast socket test (tests/linux/mcast_test.c) on this network, before the daemons
    if [ -e /tmp/mcast.elf ]; then
        cat /tmp/mcast.elf >/tmp/mcast && chmod 755 /tmp/mcast
        timeout 200 /tmp/mcast >/tmp/mcast.out 2>&1
        say "mcast test rc=$?: $(tail -1 /tmp/mcast.out)"
        grep -a "^FAIL" /tmp/mcast.out | sayf
    fi
    start_daemons
    checks before
    say "sockets before the restart: tcp $(grep -c ':' /proc/net/tcp) udp $(grep -c ':' /proc/net/udp) udp6 $(grep -c ':' /proc/net/udp6 2>/dev/null)"
    say "DISC1 DONE"
    ;;
disc2)
    # net-server was killed and restarted between the phases
    for _ in $(seq 1 30); do ip -4 addr show eth0 2>/dev/null | grep -q 10.27.0.15 && break; sleep 1; done
    say "after the restart: cupsd $(pgrep -x cupsd >/dev/null && echo running || echo gone), avahi-daemon $(pgrep -x avahi-daemon >/dev/null && echo running || echo gone), cups-browsed $(pgrep -x cups-browsed >/dev/null && echo running || echo gone)"
    say "cupsd on TCP 631: $(curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://127.0.0.1:631/ 2>&1)"
    say "cupsd on [::1]:631: $(curl -s -o /dev/null -w '%{http_code}' --max-time 10 'http://[::1]:631/' 2>&1)"
    say "sockets after the restart: tcp $(grep -c ':' /proc/net/tcp) udp $(grep -c ':' /proc/net/udp) udp6 $(grep -c ':' /proc/net/udp6 2>/dev/null)"
    checks after
    say "avahi log: $(tail -3 /var/log/syslog 2>/dev/null | tr '\n' ';')"
    say "DISC2 DONE"
    ;;
*) say "unknown phase $PHASE" ;;
esac
