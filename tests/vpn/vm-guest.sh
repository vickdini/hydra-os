#!/bin/bash
# The guest side of tests/vpn/vm-vpn.sh (w28-v): one phase, as root in the Ubuntu root.
#   bash vm-guest.sh PHASE URL     (URL: the host's http server with the test files)
# Lines "W28V <phase> PASS|FAIL <what>" and "W28V <phase> done: N passed, M failed".
P=${1:-tun}
U=${2:-http://10.0.2.2:18961}
W=/tmp/w28v
mkdir -p $W
cd $W
pass=0; fail=0
ok() { echo "W28V $P PASS $*"; pass=$((pass + 1)); }
bad() { echo "W28V $P FAIL $*"; fail=$((fail + 1)); }
t() { # t "what" command...: PASS when the command succeeds
    local what=$1; shift
    if "$@" >$W/last.out 2>&1; then ok "$what"; else bad "$what"; sed 's/^/W28V   | /' $W/last.out | tail -8; fi
}
note() { echo "W28V $P note $*"; }
show() { "$@" 2>&1 | sed "s/^/W28V   \$ /" | head -${N:-12}; }
# GET http://HOST/ through the system resolver (curl refuses .onion names, RFC 7686; Firefox
# with hydra-vpn's prefs and other programs do not): the status line, then the body
onion_get() { python3 - "$1" "$2" <<'PY'
import http.client, sys
c = http.client.HTTPConnection(sys.argv[1], 80, timeout=float(sys.argv[2]))
c.request("GET", "/", headers={"Host": sys.argv[1]})
r = c.getresponse()
print(r.status); print(r.read(4096).decode("utf-8", "replace"))
PY
}
export -f onion_get
fetch() { for f in "$@"; do curl -fsS -m 30 "$U/$f" -o "$W/$f" || { bad "fetch $f"; return 1; }; done; }
# The same for UDP to [fe80::2%eth0]:PORT (a link-local neighbour)
udp6_send() { python3 - "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
try:
    s.sendto(b"x", ("fe80::2", int(sys.argv[1]), 0, socket.if_nametoindex("eth0"))); print("sent")
except PermissionError: print("EPERM")
except OSError as e: print("error", e.errno)
PY
}
# EPERM from a UDP send to ADDR (the kill switch), "sent" when it went
udp_send() { python3 - "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto((sys.argv[2] if len(sys.argv) > 2 else "x").encode(), (sys.argv[1], 53)); print("sent")
except PermissionError: print("EPERM")
except OSError as e: print("error", e.errno)
PY
}
export -f udp_send udp6_send
tools() {
    fetch install-vpn.sh hydra-vpn hydra-tor-ctl resolvconf openvpn-dns wg-quick-fw hydra-vpn-import hydra-vpn-resolve hydra-vpn-switch hydra-vpn.desktop hydra-vpn-notify hydra-vpn-notify.desktop hydra-vpnctl.elf \
        hydra-vpn-tunnels hydra-vpn-hold hydra-vpn-exec hydra-vpn-appup hydra-vpn-run hydra-vpn-run.desktop hydra-vpn-run-servicemenu.desktop hydra-vpn-run-kickeraction.desktop || return 1
    NO_APT=${1:-1} bash $W/install-vpn.sh $W > $W/install.out 2>&1
    local rc=$?
    tail -3 $W/install.out | sed 's/^/W28V   | /'
    return $rc
}
finish() { echo "W28V $P done: $pass passed, $fail failed"; }

phase_base() {
    t "install-vpn.sh (apt: wireguard-tools wireguard-go openvpn tor tor-geoipdb)" tools 0
    for c in wg wg-quick wireguard-go openvpn tor hydra-vpn hydra-vpnctl hydra-tor-ctl; do
        t "installed: $c" command -v $c
    done
    show dpkg-query -W wireguard-tools wireguard-go openvpn tor
    command -v nft >/dev/null && note "nft is installed (wg-quick uses it)" || note "no nft (wg-quick uses iptables-restore)"
}

phase_tun() {
    fetch tun_test.elf || return
    chmod 755 $W/tun_test.elf
    timeout 600 $W/tun_test.elf > $W/tun.out 2>&1
    local rc=$?
    grep -a '^FAIL' $W/tun.out | sed 's/^/W28V tun-detail /'
    grep -a '^PASS\|^FAIL' $W/tun.out | sed 's/^/W28V tun-case /'
    tail -1 $W/tun.out | sed 's/^/W28V tun /'
    [ $rc = 0 ] && ok "tun_test (rc 0)" || { bad "tun_test rc $rc"; grep -a -B3 '^FAIL' $W/tun.out | sed 's/^/W28V   | /' | head -60; }
    grep -a '  child\|  note' $W/tun.out | sed 's/^/W28V   | /' | head -8
}

phase_wg() {
    tools || return
    fetch wg-split.conf wg-full.conf big.sha || return
    install -m 600 -o ${SUDO_UID:-0} $W/wg-split.conf $W/w28v.conf
    install -m 600 -o ${SUDO_UID:-0} $W/wg-full.conf $W/w28vf.conf
    hydra-vpn killswitch off >/dev/null
    # ---- split tunnel ----
    t "wg up (split tunnel, wg-quick + wireguard-go)" hydra-vpn wg up $W/w28v.conf
    N=30 show cat $W/last.out
    show ip -br link show w28v
    show ip -4 addr show dev w28v
    t "ping 10.66.0.1 through the tunnel" ping -c 3 -W 3 10.66.0.1
    t "the handshake happened" bash -c "wg show w28v latest-handshakes | awk '{exit !(\$2>0)}'"
    t "curl http://10.66.0.1:8088/ok" bash -c "curl -fsS -m 15 http://10.66.0.1:8088/ok | grep -q w28v-peer-ok"
    t "a 2 MB download through the tunnel is intact" bash -c "curl -fsS -m 60 http://10.66.0.1:8088/big.bin | sha256sum | grep -q $(cat $W/big.sha)"
    show bash -c "ip route get 10.66.0.1; ip route get 1.1.1.1"
    t "split: other addresses by the card" bash -c "ip route get 1.1.1.1 | grep -q 'dev eth0'"
    show wg show w28v
    # ---- a namespace: the interface moved into one, wireguard-go's socket stays outside ----
    # (in a mount namespace of its own: Hydra's first mount namespace takes no new mounts, and
    # `ip netns add` mounts /run/netns)
    rm -f $W/ns.*
    unshare -m bash -c "ip netns add w28vns && ip link set w28v netns w28vns && ip -n w28vns addr add 10.66.0.2/32 dev w28v && ip -n w28vns link set lo up && ip -n w28vns link set w28v up && ip -n w28vns route add 10.66.0.0/24 dev w28v && touch $W/ns.moved; ip netns exec w28vns curl -fsS -m 15 http://10.66.0.1:8088/ok > $W/ns.curl 2>&1; ip netns exec w28vns ip route get 1.1.1.1 > $W/ns.route 2>&1; ip netns del w28vns" > $W/ns.log 2>&1
    N=10 show cat $W/ns.log $W/ns.curl $W/ns.route
    t "move w28v into a network namespace" test -e $W/ns.moved
    t "curl from inside the namespace through the tunnel" grep -q w28v-peer-ok $W/ns.curl
    t "the namespace has its own routes (no card)" bash -c "test -e $W/ns.moved && ! grep -q eth0 $W/ns.route"
    sleep 2
    t "the namespace gone: wireguard-go ends with its interface" bash -c "for i in \$(seq 1 20); do pgrep -x wireguard-go >/dev/null || exit 0; sleep 0.5; done; exit 1"
    hydra-vpn off >/dev/null 2>&1
    # ---- full tunnel, DNS, kill switch ----
    cp /etc/resolv.conf $W/resolv.before
    hydra-vpn killswitch on --allow-lan >/dev/null
    t "wg up (full tunnel, DNS, kill switch)" hydra-vpn wg up $W/w28vf.conf
    N=30 show cat $W/last.out
    show ip -4 rule show
    show ip -4 route show table all
    show cat /etc/resolv.conf
    show hydra-vpnctl show
    t "the VPN's DNS server is in /etc/resolv.conf" grep -q "nameserver 10.66.0.1" /etc/resolv.conf
    t "wg-quick's rules (not fwmark ... lookup 51820, suppress_prefixlength 0)" bash -c "ip -4 rule show | grep -q 'not from all fwmark 0xca6c lookup 51820' && ip -4 rule show | grep -q 'suppress_prefixlength 0'"
    t "curl http://203.0.113.80:8088/ok (only the peer has it: the default route is the tunnel)" bash -c "curl -fsS -m 15 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok"
    t "DNS through the tunnel: vpn.test -> 203.0.113.80" bash -c "getent hosts vpn.test | grep -q 203.0.113.80"
    t "curl http://vpn.test:8088/ok" bash -c "curl -fsS -m 15 http://vpn.test:8088/ok | grep -q w28v-peer-ok"
    t "a 2 MB download through the full tunnel is intact" bash -c "curl -fsS -m 60 http://203.0.113.80:8088/big.bin | sha256sum | grep -q $(cat $W/big.sha)"
    local wgp; wgp=$(sed -n 's/^Endpoint = .*://p' $W/w28vf.conf)
    t "policy: mode vpn, kill switch, wg-quick's mark, the endpoint allowed" bash -c "hydra-vpnctl show | tr '\n' ' ' | grep -q 'mode=vpn killswitch=1 allow_lan=1.*marks=[^ ]*0xca6c.* allow=10.0.2.2/32:udp:$wgp'"
    t "with the tunnel up a UDP send to 1.1.1.1 goes (into the tunnel)" bash -c "[ \"\$(udp_send 1.1.1.1)\" = sent ]"
    t "the LAN stays reachable (allow-lan)" curl -fsS -m 10 -o /dev/null $U/big.sha
    t "K4: but not the LAN's DNS server (UDP 10.0.2.3:53: EPERM)" bash -c "[ \"\$(udp_send 10.0.2.3)\" = EPERM ]"
    hydra-vpn killswitch on --block-lan >/dev/null
    t "--block-lan: the LAN is blocked" bash -c "! curl -fsS -m 5 -o /dev/null $U/big.sha"
    t "--block-lan: the tunnel still works (its endpoint is allowed)" bash -c "curl -fsS -m 15 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok"
    hydra-vpn killswitch on --allow-lan >/dev/null
    # the tunnel drops (its link down): nothing leaks by the card
    ip link set w28vf down
    t "tunnel link down + kill switch: a UDP send to 1.1.1.1 is refused (EPERM)" bash -c "[ \"\$(udp_send 1.1.1.1)\" = EPERM ]"
    t "tunnel link down + kill switch: TCP to 1.1.1.1:80 fails" bash -c "! curl -sS -m 5 -o /dev/null http://1.1.1.1/"
    ip link set w28vf up
    t "wg down" hydra-vpn down
    t "the earlier /etc/resolv.conf is back" cmp -s /etc/resolv.conf $W/resolv.before
    t "wg-quick's rules are gone" bash -c "! ip -4 rule show | grep -q 51820"
    t "down with the kill switch on: still blocked (EPERM)" bash -c "[ \"\$(udp_send 1.1.1.1)\" = EPERM ]"
    t "off: the kill switch is off" bash -c "hydra-vpn off >/dev/null && [ \"\$(udp_send 1.1.1.1)\" = sent ]"
    show hydra-vpn status
    hydra-vpn killswitch off >/dev/null
}

phase_ovpn() {
    tools || return
    fetch client.ovpn big.sha || return
    install -m 600 -o ${SUDO_UID:-0} $W/client.ovpn $W/w28vo.ovpn
    cp /etc/resolv.conf $W/resolv.before
    hydra-vpn killswitch on --allow-lan >/dev/null
    t "openvpn up (redirect-gateway def1, pushed DNS, kill switch)" hydra-vpn openvpn up $W/w28vo.ovpn
    N=20 show cat $W/last.out
    N=40 show tail -25 /run/hydra-vpn/openvpn.log
    show ip -4 route
    show cat /etc/resolv.conf
    show hydra-vpnctl show
    t "def1 routes 0/1 and 128/1 by the tunnel" bash -c "ip -4 route | grep -q '^0.0.0.0/1 .*dev tun' && ip -4 route | grep -q '^128.0.0.0/1 .*dev tun'"
    t "the server by the card (a /32 via the old gateway)" bash -c "ip route get 10.0.2.2 | grep -q 'dev eth0'"
    t "the pushed DNS server is in /etc/resolv.conf" grep -q "nameserver 10.67.0.1" /etc/resolv.conf
    t "curl http://203.0.113.81:8089/ok through OpenVPN" bash -c "curl -fsS -m 15 http://203.0.113.81:8089/ok | grep -q w28v-peer-ok"
    t "DNS through OpenVPN: ovpn.test -> 203.0.113.81" bash -c "getent hosts ovpn.test | grep -q 203.0.113.81"
    t "a 2 MB download through OpenVPN is intact" bash -c "curl -fsS -m 90 http://203.0.113.81:8089/big.bin | sha256sum | grep -q $(cat $W/big.sha)"
    t "policy: mode vpn, kill switch, the server allowed" bash -c "hydra-vpnctl show | tr '\n' ' ' | grep -q 'mode=vpn killswitch=1.*allow=10.0.2.2/32:udp:'"
    t "openvpn down" hydra-vpn off
    t "the earlier /etc/resolv.conf is back" cmp -s /etc/resolv.conf $W/resolv.before
    t "the def1 routes are gone" bash -c "! ip -4 route | grep -q '^0.0.0.0/1'"
    hydra-vpn killswitch off >/dev/null
}

phase_tor() {
    tools || return
    fetch torstub.py || return
    local tuid; tuid=$(id -u debian-tor 2>/dev/null || echo 120)
    cp /etc/resolv.conf $W/resolv.before
    # ---- the plumbing with a stub Tor (TransPort + DNSPort): no internet needed ----
    python3 $W/torstub.py 9040 53 > $W/stub.out 2>&1 &
    local stub=$!
    sleep 1
    t "policy: Tor mode with a stub (TransPort 9040, DNSPort 53)" hydra-vpnctl set --mode tor --killswitch --allow-lan --tor-uid $tuid --trans-port 9040 --dns-port 53
    echo "nameserver 127.0.0.1" | resolvconf -a hydra-tor -x
    show hydra-vpnctl show
    t "a TCP connect to 198.51.100.9:1234 reaches the TransPort with SO_ORIGINAL_DST 198.51.100.9:1234" bash -c "curl -sS -m 10 http://198.51.100.9:1234/x | grep -q 'ORIG 198.51.100.9:1234'"
    t "getpeername shows the original destination" bash -c "python3 -c \"import socket;s=socket.create_connection(('198.51.100.9',4321),timeout=5);print(s.getpeername())\" | grep -q \"198.51.100.9', 4321\""
    t "DNS goes to the DNSPort (stub answers 100.64.0.7 for x.onion)" bash -c "getent hosts abcdefghijklmnop.onion | grep -q 100.64.0.7"
    t "a TCP connect to the virtual address (an .onion) is redirected too" bash -c "onion_get abcdefghijklmnop.onion 10 | grep -q 'ORIG 100.64.0.7:80'"
    t "UDP to 8.8.8.8:53 (a DNS leak) is refused (EPERM)" bash -c "[ \"\$(udp_send 8.8.8.8)\" = EPERM ]"
    t "Tor's own user may reach the card (no redirect, no EPERM)" bash -c "su -s /bin/bash debian-tor -c \"python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.sendto(b\\\"x\\\",(\\\"8.8.8.8\\\",53));print(\\\"sent\\\")'\" | grep -q sent"
    t "the LAN is not redirected (allow-lan)" curl -fsS -m 10 -o /dev/null $U/torstub.py
    t "K4: DNS to the LAN's resolver (UDP 10.0.2.3:53) is refused (EPERM)" bash -c "[ \"\$(udp_send 10.0.2.3)\" = EPERM ]"
    t "IPv6 has no route (nothing to leak)" bash -c "! curl -sS -6 -m 5 -o /dev/null http://[2606:4700:4700::1111]/"
    kill $stub 2>/dev/null
    resolvconf -d hydra-tor -f
    hydra-vpnctl off
    show cat $W/stub.out
    # ---- the real Tor (needs the internet) ----
    if ! curl -fsS -m 20 -o /dev/null https://check.torproject.org/api/ip; then
        note "SKIP real Tor: no internet in the VM (the plumbing above is what was proven)"
        return
    fi
    t "tor on (any country)" timeout 300 hydra-vpn tor on --country any
    N=30 show cat $W/last.out
    show hydra-vpn status --check
    t "check.torproject.org: IsTor true" bash -c "curl -fsS -m 60 https://check.torproject.org/api/ip | grep -q '\"IsTor\":true'"
    t "DNS through Tor (example.com resolves)" bash -c "getent hosts example.com"
    t "UDP to 8.8.8.8:53 is refused (EPERM)" bash -c "[ \"\$(udp_send 8.8.8.8)\" = EPERM ]"
    t "an .onion site (the Tor Project's) answers" bash -c "onion_get 2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion 120 | head -1 | grep -qE '^(200|301|302)'"
    N=40 show hydra-vpn tor exits
    t "tor country de" timeout 300 hydra-vpn tor country de
    N=10 show cat $W/last.out
    t "the exit is in Germany" bash -c "hydra-vpn status --check | grep -q 'country: de'"
    show hydra-vpn status --check
    t "a country without exits gives the clear error" bash -c "! timeout 200 hydra-vpn tor country aq > $W/aq.out 2>&1; grep -q 'could not build a circuit' $W/aq.out"
    show cat $W/aq.out
    t "tor off" hydra-vpn off
    t "the earlier /etc/resolv.conf is back" cmp -s /etc/resolv.conf $W/resolv.before
    t "no Tor redirect after off" bash -c "[ \"\$(udp_send 8.8.8.8)\" = sent ]"
}


# ---- review 1: imports (tools 1) ----
phase_sec() {
    tools || return
    local u=1000
    id -u hydra >/dev/null 2>&1 && u=$(id -u hydra)
    mkdir -p $W/sec; chmod 755 $W/sec
    cat > $W/sec/evilwg.conf <<'C'
[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.99.0.2/32
PostUp = touch /tmp/w28v-pwned
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 10.99.0.0/24
Endpoint = 10.0.2.2:51999
C
    rm -f /tmp/w28v-pwned
    t "a WireGuard file with PostUp is refused" bash -c "! hydra-vpn wg import $W/sec/evilwg.conf > $W/sec/o 2>&1 && grep -q 'PostUp runs a command' $W/sec/o && [ ! -e /etc/wireguard/evilwg.conf ]"
    t "wg up of it is refused too (nothing ran)" bash -c "! hydra-vpn wg up $W/sec/evilwg.conf >/dev/null 2>&1; [ ! -e /tmp/w28v-pwned ]"
    local d
    for d in "up /bin/sh" "script-security 3" "plugin /tmp/x.so" "config /etc/x.conf" "log /etc/passwd" "tls-verify /bin/sh" "route-up /bin/sh" "cd /etc" "setenv BASH_ENV /tmp/x" "management 127.0.0.1 7505"; do
        printf 'client\ndev tun\nremote 10.0.2.2 1194\n%s\n' "$d" > $W/sec/evilov.ovpn
        t "OpenVPN \"$d\" is refused" bash -c "! hydra-vpn openvpn import $W/sec/evilov.ovpn >/dev/null 2>&1 && [ ! -e /etc/openvpn/client/evilov.conf ]"
    done
    # review 2, W1: the reviewer's two ways past the block check (OpenVPN closes a block at
    # a line that only starts with the tag, and reads 256-byte pieces of a longer line)
    printf 'client\nremote 1.2.3.4 1194\n<ca>\n</ca> x\nplugin /tmp/evil.so\n<ca>\n</ca>\n' > $W/sec/w1a.ovpn
    t "W1: a closing tag with more after it is refused" bash -c "! hydra-vpn openvpn import $W/sec/w1a.ovpn >/dev/null 2>&1 && [ ! -e /etc/openvpn/client/w1a.conf ]"
    { printf 'client\nremote 1.2.3.4 1194\n<ca>\n'; head -c 255 /dev/zero | tr '\0' A; printf '\n</ca>\nroute-up /tmp/evil.sh\n</ca>\n'; } > $W/sec/w1b.ovpn
    t "W1: a 255-byte line in a block is refused" bash -c "! hydra-vpn openvpn import $W/sec/w1b.ovpn >/dev/null 2>&1 && [ ! -e /etc/openvpn/client/w1b.conf ]"
    printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n</ca> x\nplugin /tmp/evil.so\n<ca>\n-----END CERTIFICATE-----\n' > $W/sec/evilca.crt
    printf 'client\nremote 1.2.3.4 1194\nca evilca.crt\n' > $W/sec/w1c.ovpn
    chmod 644 $W/sec/*
    t "W1: a referenced ca.crt carrying the payload is refused" bash -c "! PKEXEC_UID=$u hydra-vpn openvpn import $W/sec/w1c.ovpn >/dev/null 2>&1 && [ ! -e /etc/openvpn/client/w1c.conf ]"
    fetch import_fuzz.py && t "W1: 398 hostile variants (tags, whitespace, tabs, NUL, control characters, long lines; WireGuard too) all refused" bash -c "python3 $W/import_fuzz.py /usr/local/lib/hydra-vpn/hydra-vpn-import > $W/sec/fz 2>&1"
    show cat $W/sec/fz
    printf 'client\ndev tun\nremote 10.0.2.2 1194\nca /etc/shadow\n' > $W/sec/shadow.ovpn
    t "an import as user $u cannot name a root-only file (ca /etc/shadow)" bash -c "! PKEXEC_UID=$u hydra-vpn openvpn import $W/sec/shadow.ovpn > $W/sec/o 2>&1 && grep -q 'readable by you' $W/sec/o && ! grep -q 'root:' $W/sec/o && [ ! -e /etc/openvpn/client/shadow.conf ]"
    printf -- '-----BEGIN CERTIFICATE-----\nMIIBw28v\n-----END CERTIFICATE-----\n' > $W/sec/ca.crt
    printf 'client\ndev tun\nproto udp\nremote 10.0.2.2\nport 1195\nca ca.crt\nuser nobody\ngroup nogroup\nauth-user-pass\nverb 3\n' > $W/sec/good.ovpn
    chmod 644 $W/sec/*
    t "an import as user $u: a file next to it is put inline" bash -c "PKEXEC_UID=$u hydra-vpn openvpn import $W/sec/good.ovpn > $W/sec/o 2>&1 && grep -q '^<ca>' /etc/openvpn/client/good.conf && grep -q MIIBw28v /etc/openvpn/client/good.conf && ! grep -q '^user ' /etc/openvpn/client/good.conf"
    show cat $W/sec/o
    t "the kept file is root's only (600)" bash -c "[ \"\$(stat -c %a /etc/openvpn/client/good.conf)\" = 600 ]"
    t "auth-user-pass without a file: openvpn up says so (exit 4)" bash -c "hydra-vpn openvpn up good > $W/sec/o 2>&1; [ \$? = 4 ] && grep -q 'credentials good' $W/sec/o"
    t "credentials kept (600)" bash -c "printf 'alice\nsecret\n' | hydra-vpn openvpn credentials good && [ \"\$(stat -c %a /etc/openvpn/client/good.auth)\" = 600 ]"
    t "W3: importing again forgets the old credentials" bash -c "PKEXEC_UID=$u hydra-vpn openvpn import $W/sec/good.ovpn >/dev/null 2>&1 && [ ! -e /etc/openvpn/client/good.auth ]"
    t "a bare name is only a kept one (not a file in the folder)" bash -c "cd $W/sec && ! hydra-vpn wg up evilwg > $W/sec/o 2>&1 && grep -q 'no configuration' $W/sec/o"
    t "the polkit rule: passwordless only for kept names, imports ask an administrator" bash -c "grep -q AUTH_ADMIN_KEEP /etc/polkit-1/rules.d/49-hydra-vpn.rules && grep -q command_line /etc/polkit-1/rules.d/49-hydra-vpn.rules"
    t "the boot unit is enabled" test -e /etc/systemd/system/multi-user.target.wants/hydra-vpn-boot.service
    rm -f /etc/openvpn/client/good.conf /etc/openvpn/client/good.auth
    hydra-vpn off >/dev/null 2>&1
}

# ---- review 1: switching between modes, failures, boot (tools 2-6, 12, 13; K4) ----
phase_switch() {
    tools || return
    fetch wg-full.conf client.ovpn big.sha || return
    install -m 600 -o ${SUDO_UID:-0} $W/wg-full.conf $W/w28vf.conf
    install -m 600 -o ${SUDO_UID:-0} $W/client.ovpn $W/w28vo.ovpn
    printf 'client\ndev tun\nproto udp\nremote 10.0.2.2 11999\nnobind\nconnect-retry-max 1\nverb 3\n' > $W/dead.ovpn
    hydra-vpn wg import $W/w28vf.conf >/dev/null 2>&1
    hydra-vpn openvpn import $W/w28vo.ovpn >/dev/null 2>&1
    hydra-vpn openvpn import $W/dead.ovpn >/dev/null 2>&1
    # (asked before any tunnel: the test peers have no internet behind them)
    NET=0; curl -fsS -m 20 -o /dev/null https://check.torproject.org/api/ip && NET=1
    hydra-vpn killswitch on --block-lan >/dev/null
    t "tools 12: kill switch on, nothing chosen: \"armed\"" bash -c "hydra-vpn status | grep -q 'kill switch: armed'"
    # blocked first: names still resolve for hydra-vpn (its marked resolver), not for others
    hydra-vpn wg up w28vf >/dev/null 2>&1; hydra-vpn down >/dev/null 2>&1
    t "down with the kill switch: blocked" bash -c "hydra-vpn status | grep -q '^mode: blocked' && [ \"\$(udp_send 1.1.1.1)\" = EPERM ]"
    t "blocked: other programs' DNS is refused" bash -c "! getent hosts example.com"
    t "blocked: hydra-vpn's resolver still gets an answer (its mark)" bash -c "/usr/local/lib/hydra-vpn/hydra-vpn-resolve example.com | grep -qE '^[0-9.]+$'"
    t "tools 2: from blocked, OpenVPN comes up (its server allowed first)" hydra-vpn openvpn up w28vo
    N=12 show cat $W/last.out
    t "  and works" bash -c "curl -fsS -m 15 http://203.0.113.81:8089/ok | grep -q w28v-peer-ok"
    t "tools 2: from OpenVPN, WireGuard comes up" hydra-vpn wg up w28vf
    t "  and works (the old tunnel is gone)" bash -c "curl -fsS -m 15 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok && ! ip link show tun0 >/dev/null 2>&1"
    N=10 show bash -c "wg show | grep -E 'interface|endpoint|handshake|transfer'; ip route get 203.0.113.80"
    if [ $NET = 1 ]; then
        t "from WireGuard, Tor comes up" timeout 300 hydra-vpn tor on --country any
        t "  IsTor" bash -c "curl -fsS -m 60 https://check.torproject.org/api/ip | grep -q '\"IsTor\":true'"
        t "tools 13: down in Tor mode is refused, Tor stays" bash -c "! hydra-vpn down >/dev/null 2>&1 && hydra-vpn status | grep -q '^mode: tor'"
        t "tools 2: from Tor, OpenVPN comes up (no redirect to a stopped Tor)" hydra-vpn openvpn up w28vo
        N=12 show cat $W/last.out
        t "  and works" bash -c "curl -fsS -m 15 http://203.0.113.81:8089/ok | grep -q w28v-peer-ok"
        t "from OpenVPN, Tor again" timeout 300 hydra-vpn tor on --country any
        t "tools 2: from Tor, WireGuard comes up" hydra-vpn wg up w28vf
        t "  and works" bash -c "curl -fsS -m 15 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok"
        # tools 5: Tor mode blocks UDP even with the kill switch setting off
        hydra-vpn killswitch off >/dev/null
        t "tools 5: Tor mode with the kill switch setting off still blocks UDP" bash -c "timeout 300 hydra-vpn tor on >/dev/null 2>&1; hydra-vpnctl show | grep -q killswitch=1 && [ \"\$(udp_send 1.1.1.1)\" = EPERM ]"
        # tools 6: a failed switch with the kill switch off: no old policy left (no Tor redirect)
        t "tools 6: from Tor, a VPN that cannot connect fails" bash -c "! timeout 120 hydra-vpn openvpn up dead"
        t "  then the policy is off (no Tor redirect, no block)" bash -c "hydra-vpnctl show | grep -q '^mode=off' && [ \"\$(udp_send 1.1.1.1)\" = sent ] && ! pgrep -x tor >/dev/null"
        hydra-vpn killswitch on --block-lan >/dev/null
    else
        note "SKIP the Tor steps: no internet in the VM"
    fi
    t "tools 3/6: with the kill switch on, a VPN that cannot connect leaves it blocking" bash -c "! timeout 120 hydra-vpn openvpn up dead >/dev/null 2>&1; hydra-vpnctl show | grep -q killswitch=1 && hydra-vpn status | grep -q '^mode: blocked' && [ \"\$(udp_send 1.1.1.1)\" = EPERM ]"
    # boot: the last choice comes back, stale DNS and Firefox settings go
    hydra-vpn wg up w28vf >/dev/null 2>&1
    echo 'pref("x", 1);' > /usr/lib/firefox/defaults/pref/hydra-tor.js 2>/dev/null
    rm -rf /run/hydra-vpn/wg /run/hydra-vpn/mode
    pkill -x wireguard-go; sleep 2
    hydra-vpnctl off
    t "tools 4: hydra-vpn boot brings the last choice (WireGuard) back" bash -c "timeout 200 hydra-vpn boot > $W/boot.out 2>&1; hydra-vpn status | grep -q '^mode: wg' && curl -fsS -m 15 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok"
    N=10 show cat $W/boot.out
    t "  with the kill switch" bash -c "hydra-vpnctl show | grep -q killswitch=1"
    t "  and the stale Firefox Tor settings are gone" bash -c "[ ! -e /usr/lib/firefox/defaults/pref/hydra-tor.js ]"
    t "off" hydra-vpn off
    t "off: the network is direct" bash -c "[ \"\$(udp_send 1.1.1.1)\" = sent ]"
    # review 2, W2: the user's Off while the boot unit retries a choice that cannot connect
    hydra-vpn openvpn up dead >/dev/null 2>&1
    hydra-vpn boot > $W/boot2.out 2>&1 &
    local B=$!
    sleep 8
    t "W2: Off during the boot retries is taken" timeout 150 hydra-vpn off
    wait $B
    N=12 show cat $W/boot2.out
    t "W2: the boot retries stopped, Off stays (mode, settings, policy)" bash -c "grep -q 'another choice was made meanwhile' $W/boot2.out && hydra-vpn status | grep -q '^mode: off' && ! grep -q dead /etc/hydra/vpn.conf && [ \"\$(udp_send 1.1.1.1)\" = sent ]"
    # review 2, W7: a boot that gives up says so (status, the switch, the session's notice)
    hydra-vpn openvpn up dead >/dev/null 2>&1
    t "W7: a boot that cannot connect gives up blocking" bash -c "! HYDRA_VPN_BOOT_TRIES=1 timeout 150 hydra-vpn boot > $W/boot3.out 2>&1; hydra-vpn status | grep -q '^mode: blocked'"
    t "W7: status names the failed choice" bash -c "hydra-vpn status | grep -q '^at boot: openvpn dead did not connect'"
    t "W7: the session notice says it" bash -c "PATH=/nonexistent:/usr/bin:/bin /usr/local/bin/hydra-vpn-notify | grep -q 'OpenVPN dead did not connect'"
    t "W7: a choice clears it" bash -c "hydra-vpn off >/dev/null && ! hydra-vpn status | grep -q '^at boot:'"
    hydra-vpn killswitch off --allow-lan >/dev/null
}

# ---- review 1, K5: a net-server restart keeps the kill switch (two halves around it) ----
phase_ksa() {
    tools || return
    t "kill switch set (mode vpn, blocked, LAN allowed)" hydra-vpnctl set --mode vpn --killswitch --allow-lan
    t "blocked before the restart" bash -c "[ \"\$(udp_send 1.1.1.1)\" = EPERM ]"
    echo "W28V ksa ready for the net-server restart"
}
phase_ksb() {
    sleep 5
    show hydra-vpnctl show
    t "K5/V1: after lx-net's and then net-server's restart the policy is back" bash -c "hydra-vpnctl show | grep -q killswitch=1"
    t "K5/V1: a UDP send to 1.1.1.1 is still refused" bash -c "[ \"\$(udp_send 1.1.1.1)\" = EPERM ]"
    t "K5/V1: TCP to 1.1.1.1:80 still fails" bash -c "! curl -sS -m 5 -o /dev/null http://1.1.1.1/"
    # review 2, V4: IPv6 link-local DNS (the router's resolver) refused with the LAN allowed
    show udp6_send 53; show udp6_send 5355
    t "V4: UDP to [fe80::2%eth0]:53 is refused (EPERM)" bash -c "[ \"\$(udp6_send 53)\" = EPERM ]"
    t "V4: UDP to [fe80::2%eth0]:5355 (LLMNR) is not refused by the policy" bash -c "[ \"\$(udp6_send 5355)\" = sent ]"
    t "K5: the LAN works (the network came back)" curl -fsS -m 10 -o /dev/null $U/vm-guest.sh
    t "off" bash -c "hydra-vpnctl off && [ \"\$(udp_send 1.1.1.1)\" = sent ]"
}

# ---- w29-p: per-app tunnels ----
# GET URL through tunnel T as the program "curl" (rc of curl)
via() { local t=$1; shift; hydra-vpn run --via "$t" -- "$@"; }
export -f via
vian() { local t=$1; shift; nsenter --net=/proc/$(cat /run/hydra-vpn/apps/$t/pid)/ns/net -- unshare --mount -- /usr/local/lib/hydra-vpn/hydra-vpn-exec /run/hydra-vpn/apps/$t/dns/resolv.conf 0 0 $t / PATH=/usr/bin:/bin -- "$@"; }
export -f vian
# (programs in a tunnel get only the environment hydra-vpn passes: helpers as files)
apps_helpers() {
    cat > $W/udp.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto((sys.argv[2] if len(sys.argv) > 2 else "x").encode(), (sys.argv[1], 53)); print("sent")
except PermissionError: print("EPERM")
except OSError as e: print("error", e.errno)
PY
    cat > $W/onion.py <<'PY'
import http.client, sys
c = http.client.HTTPConnection(sys.argv[1], 80, timeout=float(sys.argv[2]))
c.request("GET", "/", headers={"Host": sys.argv[1]})
r = c.getresponse()
print(r.status)
PY
    chmod 644 $W/udp.py $W/onion.py; chmod 755 $W
}
phase_apps() {
    tools || return
    fetch wg-full.conf wg-b.conf client.ovpn big.sha marks torstub.py || return
    local m; m=$(cat $W/marks)
    apps_helpers
    install -m 600 -o ${SUDO_UID:-0} $W/wg-full.conf $W/w29pa.conf; install -m 600 -o ${SUDO_UID:-0} $W/wg-b.conf $W/w29pb.conf; install -m 600 -o ${SUDO_UID:-0} $W/client.ovpn $W/w29po.ovpn
    hydra-vpn off >/dev/null 2>&1; hydra-vpn killswitch off >/dev/null 2>&1
    t "import A, B (WireGuard) and O (OpenVPN)" bash -c "hydra-vpn wg import $W/w29pa.conf && hydra-vpn wg import $W/w29pb.conf && hydra-vpn openvpn import $W/w29po.ovpn"
    t "tunnel add ta wg w29pa" hydra-vpn tunnel add ta wg w29pa
    t "tunnel add tb wg w29pb" hydra-vpn tunnel add tb wg w29pb
    t "tunnel add to openvpn w29po" hydra-vpn tunnel add to openvpn w29po
    # (the first one traced, with a time limit: a hang shows where)
    t "tunnel up ta" timeout 120 hydra-vpn tunnel up ta
    grep -q 'tunnel ta is up' $W/last.out || N=40 show tail -40 $W/last.out
    N=20 show cat $W/last.out
    N=8 show bash -c "cat /run/hydra-vpn/apps/ta/hold.err; ps -o pid,args -p \$(cat /run/hydra-vpn/apps/ta/pid); readlink /proc/\$(cat /run/hydra-vpn/apps/ta/pid)/ns/net; cat /run/hydra-vpn/apps/ta/ns; ls /run/hydra-vpn/apps/ta"
    t "tunnel up tb" timeout 120 hydra-vpn tunnel up tb
    t "tunnel up to (OpenVPN)" timeout 120 hydra-vpn tunnel up to
    N=20 show cat $W/last.out
    N=12 show tail -8 /run/hydra-vpn/apps/to/openvpn.log
    N=30 show hydra-vpn tunnel list
    # ---- three programs at once: A, B, OpenVPN, and one direct ----
    local a0 b0; a0=$(wg show hv-ta transfer 2>/dev/null | awk '{print $3}'); b0=$(wg show hv-tb transfer 2>/dev/null | awk '{print $3}')
    via ta curl -fsS -m 20 "http://203.0.113.80:8088/ok?w29pa$m" > $W/a.out 2>&1 &
    local pa=$!
    via tb curl -fsS -m 20 "http://203.0.113.82:8090/ok?w29pb$m" > $W/b.out 2>&1 &
    local pb=$!
    via to curl -fsS -m 20 "http://203.0.113.81:8089/ok?w29po$m" > $W/o.out 2>&1 &
    local po=$!
    curl -fsS -m 20 "$U/marks?w29pd$m" > $W/d.out 2>&1 &
    local pd=$!
    wait $pa; local ra=$?; wait $pb; local rb=$?; wait $po; local ro=$?; wait $pd; local rd=$?
    t "at once: the program in tunnel A reaches A's server" bash -c "[ $ra = 0 ] && grep -q w28v-peer-ok $W/a.out"
    t "at once: the program in tunnel B reaches B's server" bash -c "[ $rb = 0 ] && grep -q w28v-peer-ok $W/b.out"
    t "at once: the program in the OpenVPN tunnel reaches its server" bash -c "[ $ro = 0 ] && grep -q w28v-peer-ok $W/o.out"
    t "at once: the direct program reaches the LAN host" bash -c "[ $rd = 0 ] && grep -q $m $W/d.out"
    show cat $W/a.out $W/b.out $W/o.out
    t "counters: tunnel A's and B's WireGuard sent more" bash -c "[ \$(wg show hv-ta transfer | awk '{print \$3}') -gt ${a0:-0} ] && [ \$(wg show hv-tb transfer | awk '{print \$3}') -gt ${b0:-0} ]"
    show wg show all transfer
    t "a 2 MB download through tunnel A is intact" bash -c "via ta curl -fsS -m 60 http://203.0.113.80:8088/big.bin | sha256sum | grep -q $(cat $W/big.sha)"
    t "a 2 MB download through tunnel B is intact" bash -c "via tb curl -fsS -m 60 http://203.0.113.82:8090/big.bin | sha256sum | grep -q $(cat $W/big.sha)"
    # ---- each sees only its own tunnel ----
    t "A's program cannot reach B's server" bash -c "! via ta curl -fsS -m 6 -o /dev/null http://203.0.113.82:8090/ok"
    t "B's program cannot reach A's server" bash -c "! via tb curl -fsS -m 6 -o /dev/null http://203.0.113.80:8088/ok"
    t "A's program cannot reach the direct path (the LAN host)" bash -c "! via ta curl -fsS -m 6 -o /dev/null $U/marks"
    t "a direct program cannot reach A's or B's server" bash -c "! curl -fsS -m 6 -o /dev/null http://203.0.113.80:8088/ok && ! curl -fsS -m 6 -o /dev/null http://203.0.113.82:8090/ok"
    t "A's routes: only the tunnel" bash -c "via ta ip route | grep -q 'default dev hv-ta' && ! via ta ip route | grep -q eth0"
    show via ta ip -br addr
    t "unbound programs: the card, as before" bash -c "ip route get 1.1.1.1 | grep -q 'dev eth0'"
    # ---- DNS per tunnel ----
    t "DNS in A: A's server (vpn.test -> 203.0.113.80)" bash -c "via ta getent hosts vpn.test | grep -q 203.0.113.80"
    t "DNS in B: B's server (vpnb.test -> 203.0.113.82)" bash -c "via tb getent hosts vpnb.test | grep -q 203.0.113.82"
    t "DNS in O: the pushed server (ovpn.test -> 203.0.113.81)" bash -c "via to getent hosts ovpn.test | grep -q 203.0.113.81"
    t "B's DNS does not know A's name (no shared resolver)" bash -c "! via tb getent hosts vpn.test"
    # review 4 (1): OpenVPN's soft restart (SIGUSR1, as a ping-restart) keeps tunnel O and its
    # programs: one running in O gets its network back, a new start finds O up
    cat > $W/ovloop.py <<'PY'
import sys, time, urllib.request
for i in range(120):
    try:
        urllib.request.urlopen("http://203.0.113.81:8089/ok", timeout=3).read()
        print(f"{time.time():.1f} ok", flush=True)
    except Exception as e:
        print(f"{time.time():.1f} fail {e}", flush=True)
    time.sleep(1)
PY
    via to python3 -u $W/ovloop.py > $W/ovloop.out 2>&1 & local plo=$!
    sleep 6
    local ohold odm tusr; ohold=$(cat /run/hydra-vpn/apps/to/pid); odm=$(cat /run/hydra-vpn/apps/to/daemon.pid)
    t "R4-1: a program in O works before the restart" grep -q ' ok$' $W/ovloop.out
    tusr=$(date +%s); kill -USR1 $odm; sleep 1
    t "R4-1: run --via to while it reconnects: the same openvpn and holder (not torn down)" bash -c "via to true && [ \"\$(cat /run/hydra-vpn/apps/to/pid)\" = $ohold ] && [ \"\$(cat /run/hydra-vpn/apps/to/daemon.pid)\" = $odm ] && kill -0 $odm && kill -0 $ohold"
    sleep 4; N=30 show bash -c "date; nsenter --net=/proc/$ohold/ns/net sh -c 'ip -br link; ip -br addr; ip route'; pgrep -af '^openvpn'; tail -15 /run/hydra-vpn/apps/to/openvpn.log"
    t "R4-1: the program already in O gets its network back" bash -c "for i in \$(seq 120); do awk -v t=$tusr '\$1 > t + 2 && \$2 == \"ok\"' $W/ovloop.out | grep -q . && exit 0; sleep 1; done; exit 1"
    t "R4-1: a new start through O works" bash -c "via to curl -fsS -m 20 http://203.0.113.81:8089/ok | grep -q w28v-peer-ok"
    N=50 show bash -c "grep -c ' ok\$' $W/ovloop.out; grep -m3 fail $W/ovloop.out; tail -3 $W/ovloop.out; tail -25 /run/hydra-vpn/apps/to/openvpn.log
        for p in \$(pgrep -f '$W/ovloop.py'); do echo pid \$p \$(readlink /proc/\$p/ns/net) \$(readlink /proc/\$p/ns/mnt); done; echo holder \$(readlink /proc/$ohold/ns/net)
        p=\$(pgrep -f 'python3 -u $W/ovloop.py' | tail -1); [ -n \"\$p\" ] && nsenter --net=/proc/\$p/ns/net sh -c 'ip -br addr; ip route'"
    kill $plo 2>/dev/null; pkill -u ${SUDO_UID:-1000} -f "$W/ovloop.py" 2>/dev/null
    via ta getent hosts "w29qa$m.test" >/dev/null 2>&1; via tb getent hosts "w29qb$m.test" >/dev/null 2>&1
    t "the resolv.conf a tunnel's program sees" bash -c "via ta cat /etc/resolv.conf | grep -q 'nameserver 10.66.0.1' && via tb cat /etc/resolv.conf | grep -q 'nameserver 10.68.0.1'"
    t "unbound programs keep the system's resolv.conf" bash -c "! grep -q 'nameserver 10.6[68].0.1' /etc/resolv.conf"
    # (UDP to the LAN's resolver from A goes into tunnel A, like everything: the marker must
    # not be on the card; apps_check on the host)
    t "A's DNS to the LAN's resolver address goes into tunnel A (marker w29qz)" bash -c "[ \"\$(via ta python3 $W/udp.py 10.0.2.3 w29qz$m)\" = sent ]"
    # ---- IPv6 ----
    t "IPv6 from a tunnel: no route (nothing leaks)" bash -c "via ta python3 -c \"import socket;s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
try:
  s.sendto(b'x',('2606:4700:4700::1111',53)); print('sent'); raise SystemExit(1)
except OSError as e: print('error',e.errno)\""
    # ---- children inherit ----
    t "children: a grandchild of A's program is in A (reaches A, not B)" bash -c "via ta bash -c 'bash -c \"curl -fsS -m 10 http://203.0.113.80:8088/ok && ! curl -fsS -m 5 http://203.0.113.82:8090/ok\"' | grep -q w28v-peer-ok"
    t "children: the same network namespace as the tunnel" bash -c "[ \"\$(via ta bash -c 'sh -c \"readlink /proc/self/ns/net\"' 2>/dev/null)\" = \"\$(cat /run/hydra-vpn/apps/ta/ns)\" ]"
    # ---- as a user (pkexec/sudo's caller): the program runs as them ----
    local u; u=$(id -un 1000 2>/dev/null || echo hydra)
    t "run as the caller (SUDO_UID=1000): uid 1000, no capabilities (no raw socket)" bash -c "SUDO_UID=1000 hydra-vpn enter --via ta --env HOME=/home/$u --env PATH=/usr/bin:/bin -- python3 -c \"import os,socket
print(os.getuid())
try: socket.socket(socket.AF_INET, socket.SOCK_RAW, 1); print('raw')
except PermissionError: print('noraw')\" > $W/u.out; grep -qx 1000 $W/u.out && grep -qx noraw $W/u.out"
    show cat $W/u.out
    t "the user's program reaches A's server" bash -c "SUDO_UID=1000 hydra-vpn enter --via ta --env PATH=/usr/bin:/bin -- curl -fsS -m 10 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok"
    t "the user cannot leave the tunnel (ip link/route refused)" bash -c "! SUDO_UID=1000 hydra-vpn enter --via ta --env PATH=/usr/bin:/sbin:/bin -- ip route add 10.0.2.0/24 dev hv-ta 2>/dev/null"
    # ---- status: tunnels and their programs ----
    via ta sleep 60 & local ps=$!
    sleep 2
    N=40 show hydra-vpn status
    t "status shows every tunnel and the program in A" bash -c "hydra-vpn status > $W/st.out; grep -q '^tunnel ta: wg w29pa - up' $W/st.out && grep -q '^tunnel tb: wg w29pb - up' $W/st.out && grep -q '^tunnel to: openvpn w29po - up' $W/st.out && grep -q 'program: .* sleep 60' $W/st.out"
    kill $ps 2>/dev/null
    # ---- review 1 ----
    local U1="setpriv --reuid=1000 --regid=1000 --clear-groups --"
    # (2) a normal user's view: the holder and the daemons are root's
    t "R1-2: tunnel list as uid 1000: ta, tb, to up (not broken)" bash -c "$U1 env HOME=/tmp PATH=/usr/local/bin:/usr/bin:/bin hydra-vpn tunnel list > $W/ul.out 2>&1; grep -q '^tunnel ta: wg w29pa - up' $W/ul.out && grep -q '^tunnel tb: wg w29pb - up' $W/ul.out && grep -q '^tunnel to: openvpn w29po - up' $W/ul.out"
    show cat $W/ul.out
    # (4) the caller's folder
    t "R1-4: the program starts in the caller's folder" bash -c "cd $W && [ \"\$(via ta pwd)\" = $W ]"
    t "R1-4: as uid 1000 too (SUDO_UID)" bash -c "cd $W && [ \"\$(SUDO_UID=1000 hydra-vpn run --via ta -- pwd)\" = $W ]"
    t "R1-4: a folder the user cannot enter: their HOME instead" bash -c "mkdir -p -m 700 $W/priv && cd $W/priv && [ \"\$(SUDO_UID=1000 hydra-vpn enter --via ta --cwd $W/priv --env HOME=/tmp --env PATH=/usr/bin:/bin -- pwd)\" = /tmp ]"
    # (10) the system's resolv.conf changes while a tunnel's program runs: rewritten in place
    # (Hydra's resolvconf, a plain /etc/resolv.conf: the file bind stays), and the resolvconf
    # layout (/etc/resolv.conf -> /run/..., replaced by a rename: the folder is mounted over)
    N=3 show bash -c "ls -l /etc/resolv.conf; readlink -f /etc/resolv.conf"
    cp -p /etc/resolv.conf $W/resolv.sys
    via ta bash -c 'sleep 5; cat /etc/resolv.conf' > $W/rn.out 2>&1 &
    local prn=$!
    sleep 2; cat $W/resolv.sys > /etc/resolv.conf; wait $prn
    t "R1-10: the system's file rewritten in place: the tunnel's program still sees A's DNS" bash -c "grep -q 'nameserver 10.66.0.1' $W/rn.out"
    if [ ! -L /etc/resolv.conf ]; then
        mkdir -p /run/w29presolv; cp $W/resolv.sys /run/w29presolv/resolv.conf
        mv /etc/resolv.conf $W/resolv.plain; ln -s /run/w29presolv/resolv.conf /etc/resolv.conf
        via ta bash -c 'sleep 5; cat /etc/resolv.conf' > $W/rn2.out 2>&1 &
        prn=$!
        sleep 2; cp $W/resolv.sys /run/w29presolv/resolv.conf.new; mv -f /run/w29presolv/resolv.conf.new /run/w29presolv/resolv.conf; wait $prn
        rm -f /etc/resolv.conf; mv $W/resolv.plain /etc/resolv.conf; rm -rf /run/w29presolv
        t "R1-10: resolvconf's layout, replaced by a rename: the tunnel's program still sees A's DNS" bash -c "grep -q 'nameserver 10.66.0.1' $W/rn2.out && ! grep -q 'nameserver 10.0.2.3' $W/rn2.out"
        show cat $W/rn2.out
    fi
    t "R1-10: the system's resolv.conf is as before" cmp -s /etc/resolv.conf $W/resolv.sys
    # (9) a pid file that names another program: not taken for the daemon, not killed
    sleep 300 & local sp=$!
    cp /run/hydra-vpn/apps/tb/daemon.pid $W/tb.daemon
    echo $sp > /run/hydra-vpn/apps/tb/daemon.pid
    t "R1-9: a daemon.pid naming another program: tb broken" bash -c "hydra-vpn tunnel list | grep -q '^tunnel tb: .* - broken: its daemon is gone'"
    hydra-vpn tunnel down tb >/dev/null 2>&1
    t "R1-9: tunnel down did not kill that other program" kill -0 $sp
    t "R1-9: ... but stopped tb's real wireguard-go" bash -c "! pgrep -fx 'wireguard-go hv-tb' >/dev/null"
    kill $sp 2>/dev/null
    t "R1-9: tb up again" timeout 120 hydra-vpn tunnel up tb
    # (1) hydra-nm's copies never replace an administrator's configuration
    local H1="# written by hydra-nm for connection 11111111-2222-3333-4444-555555555555"
    local H2="# written by hydra-nm for connection 99999999-2222-3333-4444-555555555555"
    { echo "$H1"; cat $W/wg-full.conf; } > $W/w29pa.hdr
    install -m 600 -o ${SUDO_UID:-0} $W/w29pa.hdr $W/w29pa.conf
    t "R1-1: a file with hydra-nm's header under an administrator's name (w29pa) refused" bash -c "! hydra-vpn wg import $W/w29pa.conf && ! head -n1 /etc/wireguard/w29pa.conf | grep -q hydra-nm"
    install -m 600 -o ${SUDO_UID:-0} $W/wg-full.conf $W/nm-w29x.conf
    t "R1-1: an nm- name without hydra-nm's header refused" bash -c "! hydra-vpn wg import $W/nm-w29x.conf && [ ! -e /etc/wireguard/nm-w29x.conf ]"
    install -m 600 -o ${SUDO_UID:-0} $W/w29pa.hdr $W/nm-w29x.conf
    t "R1-1: hydra-nm's copy (nm-w29x, uuid 1) imported" bash -c "hydra-vpn wg import $W/nm-w29x.conf && head -n1 /etc/wireguard/nm-w29x.conf | grep -qxF '$H1'"
    { echo "$H2"; cat $W/wg-full.conf; } > $W/w29pa.hdr2; install -m 600 -o ${SUDO_UID:-0} $W/w29pa.hdr2 $W/nm-w29x.conf
    t "R1-1: another connection's copy (uuid 2) does not replace it" bash -c "! hydra-vpn wg import $W/nm-w29x.conf && head -n1 /etc/wireguard/nm-w29x.conf | grep -qxF '$H1'"
    install -m 600 -o ${SUDO_UID:-0} $W/w29pa.hdr $W/nm-w29x.conf
    t "R1-1: the same connection's copy again: replaced" hydra-vpn wg import $W/nm-w29x.conf
    rm -f /etc/wireguard/nm-w29x.conf
    install -m 600 -o ${SUDO_UID:-0} $W/wg-full.conf $W/w29pa.conf
    # (6) the polkit rule: tunnel add/remove ask an administrator
    t "R1-6: polkit: no password for tunnel up/down/list only" bash -c "grep -qF 'tunnel (list|(up|down|newnym) ' /etc/polkit-1/rules.d/49-hydra-vpn.rules && ! grep -q 'remove) ' /etc/polkit-1/rules.d/49-hydra-vpn.rules"
    # (nit) the per-app Tor's SOCKS port takes its own namespace only: checked with tt below
    # (7) a single-instance program already running outside the tunnel
    # (a stand-in named dolphin; Ubuntu's sleep is a multi-call binary that goes by its name)
    printf '#!/bin/bash\nexec -a "$0" python3 -c "import time; time.sleep(float(\\"$1\\"))"\n' > $W/dolphin; chmod 755 $W/dolphin
    $U1 $W/dolphin 60 & local pdl=$!
    sleep 1
    N=3 show bash -c "pgrep -af dolphin; cat /proc/$pdl/comm"
    t "R1-7: dolphin running outside: run --via refused, saying why" bash -c "! timeout -s KILL 20 $U1 env HOME=/tmp PATH=/usr/local/bin:/usr/bin:/bin hydra-vpn run --via ta -- $W/dolphin 1 < /dev/null > $W/si.out 2>&1 && grep -q 'already running outside tunnel ta' $W/si.out"
    show cat $W/si.out
    # review 2 (4, nit): an "env X=1 PROG" command; sudo's invoker; LibreOffice's soffice.bin
    t "R2-4: run -- env X=1 dolphin: dolphin found past env, refused" bash -c "! timeout -s KILL 20 $U1 env HOME=/tmp PATH=/usr/local/bin:/usr/bin:/bin hydra-vpn run --via ta -- env -u FOO X=1 $W/dolphin 1 < /dev/null > $W/si.out 2>&1 && grep -q 'dolphin is already running outside tunnel ta' $W/si.out"
    t "R2-nit: sudo hydra-vpn run (SUDO_UID): the invoker's dolphin counts, refused" bash -c "! SUDO_UID=1000 SUDO_GID=1000 timeout -s KILL 20 hydra-vpn run --via ta -- $W/dolphin 1 < /dev/null > $W/si.out 2>&1 && grep -q 'dolphin is already running outside tunnel ta' $W/si.out"
    show cat $W/si.out
    kill $pdl 2>/dev/null
    cp $W/dolphin $W/soffice.bin
    $U1 $W/soffice.bin 60 & local pso=$!
    sleep 1
    t "R2-4: soffice.bin running outside: run -- libreoffice refused" bash -c "! timeout -s KILL 20 $U1 env HOME=/tmp PATH=/usr/local/bin:/usr/bin:/bin hydra-vpn run --via ta -- libreoffice --writer < /dev/null > $W/si.out 2>&1 && grep -q 'libreoffice is already running outside tunnel ta' $W/si.out"
    t "R2-4: ... and run -- lowriter too" bash -c "! timeout -s KILL 20 $U1 env HOME=/tmp PATH=/usr/local/bin:/usr/bin:/bin hydra-vpn run --via ta -- env X=1 lowriter < /dev/null > $W/si.out 2>&1 && grep -q 'lowriter is already running outside tunnel ta' $W/si.out"
    show cat $W/si.out
    kill $pso 2>/dev/null
    # review 2 (1): hydra-nm's forget verb checks the header's UUID
    local fu=0b5e2a3c-1d4e-4f60-8a9b-0c1d2e3f4a5b
    mkdir -p /etc/openvpn/client
    { echo "# written by hydra-nm for connection $fu"; cat $W/client.ovpn; } > /etc/openvpn/client/nm-w29f.conf
    printf 'u\np\n' > /etc/openvpn/client/nm-w29f.auth; chmod 600 /etc/openvpn/client/nm-w29f.*
    t "R2-1: forget with another UUID: refused, files kept" bash -c "! hydra-vpn openvpn forget nm-w29f 11111111-2222-4333-8444-555555555555 && [ -f /etc/openvpn/client/nm-w29f.conf ] && [ -f /etc/openvpn/client/nm-w29f.auth ]"
    t "R2-1: forget of a file without hydra-nm's name: refused" bash -c "! hydra-vpn openvpn forget w29po $fu && [ -f /etc/openvpn/client/w29po.conf ]"
    t "R2-1: forget with its UUID: .conf and .auth gone" bash -c "hydra-vpn openvpn forget nm-w29f $fu && [ ! -e /etc/openvpn/client/nm-w29f.conf ] && [ ! -e /etc/openvpn/client/nm-w29f.auth ]"
    t "R2-1: forget again: nothing kept, not an error" hydra-vpn openvpn forget nm-w29f $fu
    # review 3 (2, 3): forget is no user's choice (the boot's retries and notice stay); the
    # boot choice of a forgotten VPN becomes "blocked" with the kill switch on, never direct
    cp /etc/hydra/vpn.conf $W/vpn.conf.save
    { echo "# written by hydra-nm for connection $fu"; cat $W/client.ovpn; } > /etc/openvpn/client/nm-w29f.conf
    printf 'KILLSWITCH=1\nALLOW_LAN=1\nCOUNTRY=any\nLAST=openvpn\\ nm-w29f\n' > /etc/hydra/vpn.conf
    echo blocked > /run/hydra-vpn/mode
    printf 'openvpn nm-w29f\ntest\n' > /run/hydra-vpn/boot-failed
    local g0; g0=$(cat /run/hydra-vpn.gen 2>/dev/null || echo 0)
    t "R3-2: forget: the generation count unchanged, boot-failed kept" bash -c "hydra-vpn openvpn forget nm-w29f $fu && [ \"\$(cat /run/hydra-vpn.gen 2>/dev/null || echo 0)\" = '$g0' ] && [ -s /run/hydra-vpn/boot-failed ]"
    t "R3-3: the forgotten boot choice with the kill switch on: LAST=blocked" grep -qx 'LAST=blocked' /etc/hydra/vpn.conf
    show cat /etc/hydra/vpn.conf
    { echo "# written by hydra-nm for connection $fu"; cat $W/client.ovpn; } > /etc/openvpn/client/nm-w29f.conf
    printf 'KILLSWITCH=0\nALLOW_LAN=1\nCOUNTRY=any\nLAST=openvpn\\ nm-w29f\n' > /etc/hydra/vpn.conf
    rm -f /run/hydra-vpn/mode
    t "R3-3: ... kill switch off, not blocked: LAST cleared" bash -c "hydra-vpn openvpn forget nm-w29f $fu && grep -Eqx \"LAST=(''|)\" /etc/hydra/vpn.conf"
    t "R3-6: wireguard-go's log: errors only outside wgns" bash -c "[ ! -e /run/hydra-vpn-wg-verbose ] && ! grep -q DEBUG /run/hydra-vpn/apps/ta/wg.log"
    cp $W/vpn.conf.save /etc/hydra/vpn.conf; rm -f /run/hydra-vpn/boot-failed
    # (as a user, forget goes through sudo like every root verb: not tried here, sudo's
    # password prompt on the console is not killed by timeout on Hydra)
    # ---- the all-programs kill switch blocks unbound programs, not the bound ones ----
    # (blocked as after a VPN that did not connect: no tunnel for all programs)
    printf 'client\ndev tun\nproto udp\nremote 10.0.2.2 11999\nnobind\nconnect-retry-max 1\nverb 3\n' > $W/dead.ovpn
    hydra-vpn openvpn import $W/dead.ovpn >/dev/null 2>&1
    hydra-vpn killswitch on --allow-lan >/dev/null; timeout 150 hydra-vpn openvpn up dead >/dev/null 2>&1
    show hydra-vpn status
    show hydra-vpnctl show
    t "blocked: an unbound program is refused (EPERM)" bash -c "[ \"\$(udp_send 1.1.1.1)\" = EPERM ]"
    t "blocked: the programs in A and O still work (the tunnels' mark)" bash -c "via ta curl -fsS -m 15 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok && via to curl -fsS -m 15 http://203.0.113.81:8089/ok | grep -q w28v-peer-ok"
    hydra-vpn off >/dev/null; hydra-vpn killswitch off >/dev/null
    t "off again: unbound programs direct" bash -c "[ \"\$(udp_send 1.1.1.1)\" = sent ]"
    # ---- kill switch per tunnel: A down, then A's daemon gone ----
    ip netns 2>/dev/null >/dev/null
    nsenter --net=/proc/$(cat /run/hydra-vpn/apps/ta/pid)/ns/net ip link set hv-ta down
    t "A's link down: A's program gets no network (HTTP)" bash -c "! via ta curl -fsS -m 6 -o /dev/null 'http://203.0.113.80:8088/ok?w29px$m'"
    via ta getent hosts "w29qx$m.test" >/dev/null 2>&1
    t "A's link down: UDP from A is refused, not sent by the card" bash -c "[ \"\$(via ta python3 $W/udp.py 1.1.1.1)\" != sent ]"
    t "A's link down: B and the direct path still work" bash -c "via tb curl -fsS -m 10 http://203.0.113.82:8090/ok | grep -q w28v-peer-ok && curl -fsS -m 10 -o /dev/null $U/marks"
    nsenter --net=/proc/$(cat /run/hydra-vpn/apps/ta/pid)/ns/net ip link set hv-ta up
    nsenter --net=/proc/$(cat /run/hydra-vpn/apps/ta/pid)/ns/net ip route replace default dev hv-ta
    t "A's link up again: A works" bash -c "via ta curl -fsS -m 10 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok"
    # (no "via" until "tunnel up": it would bring the tunnel back up first)
    N=4 show bash -c "cat /run/hydra-vpn/apps/ta/daemon.pid; pgrep -af wireguard-go"
    local dpid; dpid=$(cat /run/hydra-vpn/apps/ta/daemon.pid)
    kill $dpid 2>/dev/null; sleep 3
    # (review 3: once the process stayed after its device went: shown when it does)
    kill -0 $dpid 2>/dev/null && N=10 show bash -c "echo wireguard-go $dpid still there 3 s after SIGTERM; grep -E '^(State|Threads)' /proc/$dpid/status; ls /proc/$dpid/task | tr '\n' ' '; echo; tail -4 /run/hydra-vpn/apps/ta/wg.log"
    t "A's wireguard-go gone: its interface is gone" bash -c "! nsenter --net=/proc/\$(cat /run/hydra-vpn/apps/ta/pid)/ns/net ip link show hv-ta"
    t "A's wireguard-go gone: a program started meanwhile has no network (not direct)" bash -c "! nsenter --net=/proc/\$(cat /run/hydra-vpn/apps/ta/pid)/ns/net curl -fsS -m 6 -o /dev/null 'http://203.0.113.80:8088/ok?w29px$m' && ! nsenter --net=/proc/\$(cat /run/hydra-vpn/apps/ta/pid)/ns/net curl -fsS -m 6 -o /dev/null $U/marks"
    t "status says A is broken" bash -c "hydra-vpn tunnel list | grep -q '^tunnel ta: .* - broken: its daemon is gone'"
    t "tunnel up ta again (the old namespace replaced)" hydra-vpn tunnel up ta
    N=20 show bash -c "via ta ip route; via ta ip -br addr; wg show hv-ta; ls /run/hydra-vpn/apps/ta; pgrep -af hydra-vpn-hold"
    t "A works again" bash -c "via ta curl -fsS -m 15 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok"
    # ---- a program started while its tunnel is down brings it up ----
    hydra-vpn tunnel down tb >/dev/null
    t "run --via tb while tb is down: it comes up first" bash -c "via tb curl -fsS -m 40 http://203.0.113.82:8090/ok | grep -q w28v-peer-ok"
    N=30 show bash -c "pgrep -af wireguard-go; for x in ta tb; do d=\$(cat /run/hydra-vpn/apps/\$x/daemon.pid); echo \$x daemon \$d; grep Uid /proc/\$d/status; tr '\\0' ' ' < /proc/\$d/cmdline; echo; readlink /proc/\$d/exe; done; wg show hv-tb; ls -l /var/run/wireguard"
    # ---- the per-app list (menu entries) ----
    mkdir -p /usr/share/applications
    printf '[Desktop Entry]\nType=Application\nName=W29P test\nComment=x\nExec=/usr/bin/curl -fsS %%u\nDBusActivatable=true\n' > /usr/share/applications/w29ptest.desktop
    t "apps add w29ptest.desktop ta (every user)" hydra-vpn apps add w29ptest.desktop ta
    show cat /usr/local/share/applications/w29ptest.desktop
    t "  its menu entry starts it through ta (Exec, no D-Bus activation)" bash -c "grep -q '^Exec=hydra-vpn run --via ta -- /usr/bin/curl -fsS %u' /usr/local/share/applications/w29ptest.desktop && ! grep -q DBusActivatable /usr/local/share/applications/w29ptest.desktop"
    t "  the chooser's command of the entry" bash -c "[ \"\$(/usr/local/bin/hydra-vpn-run --exec-of /usr/share/applications/w29ptest.desktop | sed '1,/^--\$/d' | tr '\n' ' ')\" = '/usr/bin/curl -fsS ' ]"
    t "  the list and status name it" bash -c "hydra-vpn apps list | grep -q '^w29ptest.desktop ta' && hydra-vpn status | grep -q 'app: w29ptest.desktop (system)'"
    t "  the entry's command runs through ta" bash -c "via ta \$(/usr/local/bin/hydra-vpn-run --exec-of /usr/share/applications/w29ptest.desktop | sed '1,/^--\$/d') http://203.0.113.80:8088/ok | grep -q w28v-peer-ok"
    t "apps remove: the override is gone" bash -c "hydra-vpn apps remove w29ptest.desktop && [ ! -e /usr/local/share/applications/w29ptest.desktop ]"
    # review 1 (3, 8, nit): own entries kept aside and put back; a hidden system binding shown
    printf '[Desktop Entry]\nType=Application\nName=W29P admin\nExec=/usr/bin/curl -fsS --admin-own %%u\n' > /usr/local/share/applications/w29ptest.desktop
    cp /usr/local/share/applications/w29ptest.desktop $W/admin.desktop
    t "R1-3: apps add over the administrator's own entry: bound from it" bash -c "hydra-vpn apps add w29ptest.desktop ta && grep -q '^Exec=hydra-vpn run --via ta -- /usr/bin/curl -fsS --admin-own' /usr/local/share/applications/w29ptest.desktop"
    t "R1-3: apps remove puts the administrator's entry back" bash -c "hydra-vpn apps remove w29ptest.desktop && cmp -s /usr/local/share/applications/w29ptest.desktop $W/admin.desktop"
    rm -f /usr/local/share/applications/w29ptest.desktop
    local UH=$W/uhome
    rm -rf $UH; mkdir -p $UH/.local/share/applications; chown -R 1000:1000 $UH
    printf '[Desktop Entry]\nType=Application\nName=W29P mine\nExec=/usr/bin/curl -fsS --mine %%u\n' > $UH/.local/share/applications/w29ptest.desktop
    chown 1000:1000 $UH/.local/share/applications/w29ptest.desktop; cp $UH/.local/share/applications/w29ptest.desktop $W/mine.desktop
    t "R1-3: apps add --user over the user's own entry: bound from it" bash -c "$U1 env HOME=$UH PATH=/usr/local/bin:/usr/bin:/bin hydra-vpn apps add w29ptest.desktop ta --user && grep -q '^Exec=hydra-vpn run --via ta -- /usr/bin/curl -fsS --mine' $UH/.local/share/applications/w29ptest.desktop"
    t "R1-3: apps remove --user puts the user's entry back" bash -c "$U1 env HOME=$UH PATH=/usr/local/bin:/usr/bin:/bin hydra-vpn apps remove w29ptest.desktop --user && cmp -s $UH/.local/share/applications/w29ptest.desktop $W/mine.desktop"
    t "R1 nit: a system binding under sudo with the user's HOME takes the system's entry, not theirs" bash -c "HOME=$UH hydra-vpn apps add w29ptest.desktop ta && grep -q '^Exec=hydra-vpn run --via ta -- /usr/bin/curl -fsS %u' /usr/local/share/applications/w29ptest.desktop"
    t "R1-8: the user's own entry hides the system binding: apps list says so" bash -c "$U1 env HOME=$UH PATH=/usr/local/bin:/usr/bin:/bin hydra-vpn apps list | grep -q '^w29ptest.desktop ta (system) - but your own menu entry'"
    hydra-vpn apps remove w29ptest.desktop >/dev/null 2>&1
    t "the desktop pieces are installed" bash -c "[ -x /usr/local/bin/hydra-vpn-run ] && [ -e /usr/share/applications/hydra-vpn-run.desktop ] && [ -e /usr/share/kio/servicemenus/hydra-vpn-run.desktop ] && grep -q 'hydra-vpn enter --via' /etc/polkit-1/rules.d/49-hydra-vpn.rules"
    rm -f /usr/share/applications/w29ptest.desktop
    # ---- Tor per app: the plumbing with a stub Tor, then the real one ----
    t "tunnel add tt tor any" hydra-vpn tunnel add tt tor any
    HYDRA_VPN_TOR_NOWAIT=1 hydra-vpn tunnel up tt > $W/tt.out 2>&1
    t "tunnel up tt (veth, Tor of its own, the redirection)" bash -c "grep -q 'tunnel tt is up' $W/tt.out"
    N=12 show cat $W/tt.out
    local ix; ix=$(cat /run/hydra-vpn/apps/tt/torix 2>/dev/null)
    show bash -c "nsenter --net=/proc/\$(cat /run/hydra-vpn/apps/tt/pid)/ns/net hydra-vpnctl nsredir show"
    t "R1 nit: tt's SOCKS port takes only its own namespace" bash -c "grep -qx 'SocksPolicy accept 10.201.$ix.0/30' /run/hydra-vpn/apps/tt/torrc && grep -qx 'SocksPolicy reject \*' /run/hydra-vpn/apps/tt/torrc"
    t "the redirection is set in tt's namespace only" bash -c "nsenter --net=/proc/\$(cat /run/hydra-vpn/apps/tt/pid)/ns/net hydra-vpnctl nsredir show | grep -q 'nsredir=10.201.$ix.1:9040' && hydra-vpnctl nsredir show 2>&1 | grep -qv 10.201"
    t "nsredir as a user in the namespace is refused" bash -c "! nsenter --net=/proc/\$(cat /run/hydra-vpn/apps/tt/pid)/ns/net setpriv --reuid=1000 --regid=1000 --clear-groups hydra-vpnctl nsredir 1.2.3.4:1 2>/dev/null"
    kill $(cat /run/hydra-vpn/apps/tt/tor.pid) 2>/dev/null; sleep 2
    python3 $W/torstub.py 9040 53 10.201.$ix.1 > $W/ttstub.out 2>&1 &
    local stub=$!
    # (the stub is no Tor to hydra-vpn (review 1, 9): "via" would start the tunnel again;
    # vian enters the namespace as "hydra-vpn enter" does, without that)
    sleep 1
    t "Tor tunnel: a TCP connect reaches its TransPort with SO_ORIGINAL_DST" bash -c "vian tt curl -sS -m 10 'http://198.51.100.9:1234/w29pt$m' | grep -q 'ORIG 198.51.100.9:1234'"
    t "Tor tunnel: getpeername shows the original destination" bash -c "vian tt python3 -c \"import socket;s=socket.create_connection(('198.51.100.9',4321),timeout=5);print(s.getpeername())\" | grep -q \"198.51.100.9', 4321\""
    t "Tor tunnel: DNS goes to its DNSPort (x.onion -> 100.64.0.7)" bash -c "vian tt getent hosts abcdefghijklmnop.onion | grep -q 100.64.0.7"
    t "Tor tunnel: UDP elsewhere has no route" bash -c "[ \"\$(vian tt python3 $W/udp.py 8.8.8.8)\" != sent ]"
    t "Tor tunnel: an unbound program is not redirected" bash -c "! curl -sS -m 5 http://198.51.100.9:1234/x 2>/dev/null | grep -q ORIG"
    t "Tor tunnel and WireGuard A at once" bash -c "vian tt curl -sS -m 10 http://198.51.100.9:80/ | grep -q ORIG && via ta curl -fsS -m 10 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok"
    kill $stub 2>/dev/null
    sleep 1
    local ttp; ttp=$(cat /run/hydra-vpn/apps/tt/pid)
    t "Tor tunnel with its Tor stopped: no network (connection refused, not direct)" bash -c "! nsenter --net=/proc/$ttp/ns/net curl -fsS -m 5 -o /dev/null http://198.51.100.9:1234/ && ! nsenter --net=/proc/$ttp/ns/net curl -fsS -m 5 -o /dev/null $U/marks"
    t "status: tt broken (its Tor is gone)" bash -c "hydra-vpn tunnel list | grep -q '^tunnel tt: .* - broken: its daemon is gone'"
    show cat $W/ttstub.out
    N=6 show bash -c "date; pgrep -af wireguard-go; cat /run/hydra-vpn/apps/ta/wg.log /run/hydra-vpn/apps/tb/wg.log"
    if curl -fsS -m 20 -o /dev/null https://check.torproject.org/api/ip; then
    N=6 show bash -c "date; pgrep -af wireguard-go; cat /run/hydra-vpn/apps/ta/wg.log /run/hydra-vpn/apps/tb/wg.log"
        t "real Tor: tunnel up tt" timeout 300 hydra-vpn tunnel up tt
        N=12 show cat $W/last.out
        hydra-vpn tunnel down tt >/dev/null 2>&1
        t "real Tor: tunnel up tt (again, clean)" timeout 300 hydra-vpn tunnel up tt
        t "real Tor: the program in tt is seen as Tor" bash -c "via tt curl -fsS -m 60 https://check.torproject.org/api/ip | tee $W/tor1.out | grep -q '\"IsTor\":true'"
        t "real Tor: an unbound program at the same time is not" bash -c "curl -fsS -m 30 https://check.torproject.org/api/ip | tee $W/tor2.out | grep -q '\"IsTor\":false'"
        show cat $W/tor1.out $W/tor2.out
        N=6 show bash -c "date; pgrep -af wireguard-go"
        t "real Tor: an .onion site through tt" bash -c "via tt python3 $W/onion.py 2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion 120 | head -1 | grep -qE '^(200|301|302)'"
    else
        note "SKIP real Tor: no internet in the VM"
    fi
    # ---- the end ----
    N=10 show bash -c "date; cat /run/hydra-vpn/apps/ta/wg.log /run/hydra-vpn/apps/tb/wg.log"
    N=30 show bash -c "pgrep -af wireguard-go; for x in ta tb; do d=\$(cat /run/hydra-vpn/apps/\$x/daemon.pid); echo \$x daemon \$d; grep Uid /proc/\$d/status; tr '\\0' ' ' < /proc/\$d/cmdline; echo; readlink /proc/\$d/exe; done; wg show hv-tb; ls -l /var/run/wireguard"
    N=40 show hydra-vpn status
    for x in ta tb to tt; do hydra-vpn tunnel remove $x >/dev/null 2>&1; done
    t "all tunnels removed: no holder, no daemon left" bash -c "sleep 2; ! pgrep -f '^hydra-vpn-hold-' >/dev/null && ! pgrep -x wireguard-go >/dev/null && [ -z \"\$(ls /run/hydra-vpn/apps 2>/dev/null)\" ]"
}

# w29-p: does the end of another namespace stop a per-app WireGuard tunnel? (diagnostics)
phase_wgns() {
    tools || return
    fetch wg-full.conf || return
    # (review 3: wireguard-go's verbose log for this phase only)
    touch /run/hydra-vpn-wg-verbose
    install -m 600 -o ${SUDO_UID:-0} $W/wg-full.conf $W/w29pa.conf
    hydra-vpn wg import $W/w29pa.conf >/dev/null 2>&1
    hydra-vpn tunnel add ta wg w29pa >/dev/null
    t "tunnel up ta" timeout 120 hydra-vpn tunnel up ta
    wgok() { pgrep -fx 'wireguard-go hv-ta' >/dev/null && via ta curl -fsS -m 10 http://203.0.113.80:8088/ok | grep -q w28v-peer-ok; }
    export -f wgok
    t "ta works" wgok
    # a plain namespace with a veth pair, ended
    unshare --net sleep 600 & local h=$!; sleep 1
    ip link add w29v0 type veth peer name eth0 netns $h; ip link set w29v0 up
    kill $h; sleep 3
    N=6 show bash -c "pgrep -af wireguard-go; cat /run/hydra-vpn/apps/ta/wg.log | tail -3"
    t "after a veth namespace ended: ta's wireguard-go runs, ta works" wgok
    # a plain namespace without links, ended
    unshare --net sleep 600 & h=$!; sleep 1; kill $h; sleep 3
    t "after a plain namespace ended: ta works" wgok
    # a Tor tunnel (no bootstrap wait) up and down
    hydra-vpn tunnel add tq tor any >/dev/null
    HYDRA_VPN_TOR_NOWAIT=1 timeout 120 hydra-vpn tunnel up tq >/dev/null 2>&1
    t "with Tor tunnel tq up: ta works" wgok
    hydra-vpn tunnel down tq >/dev/null 2>&1; sleep 3
    N=6 show bash -c "pgrep -af wireguard-go; tail -3 /run/hydra-vpn/apps/ta/wg.log"
    t "after tq down: ta works" wgok
    # a second WireGuard tunnel up and down
    hydra-vpn tunnel add tc wg w29pa >/dev/null
    timeout 120 hydra-vpn tunnel up tc >/dev/null 2>&1
    # (the same key: the peer follows tc's socket until ta's next keepalive, 5 s)
    hydra-vpn tunnel down tc >/dev/null 2>&1; sleep 8
    t "after a second WireGuard tunnel up and down: ta works" wgok
    # a Tor tunnel that connects to the real Tor network, stopped by hand, then up again and down
    if curl -fsS -m 20 -o /dev/null https://check.torproject.org/api/ip; then
        timeout 300 hydra-vpn tunnel up tq >/dev/null 2>&1
        t "real Tor tunnel tq up: ta works" wgok
        kill $(cat /run/hydra-vpn/apps/tq/tor.pid) 2>/dev/null; sleep 3
        t "tq's Tor killed: ta works" wgok
        local tap; tap=$(cat /run/hydra-vpn/apps/ta/pid)
        dgn() { N=8 show bash -c "date; pgrep -af wireguard-go; nsenter --net=/proc/$tap/ns/net ip -br link; readlink /proc/$tap/ns/net; cat /run/hydra-vpn/apps/ta/ns"; }
        dgn
        hydra-vpn tunnel down tq > $W/tqd.out 2>&1; sleep 3
        dgn
        t "broken tq down: ta works" wgok
        # (the steps of a Tor tunnel's start, one by one)
        unshare --net sleep 600 & local hq=$!; sleep 1
        t "step: a new namespace: ta works" wgok
        ip link add hvt-tq type veth peer name eth0 netns $hq; ip addr add 10.201.0.1/30 dev hvt-tq; ip link set hvt-tq up
        nsenter --net=/proc/$hq/ns/net ip addr add 10.201.0.2/30 dev eth0; nsenter --net=/proc/$hq/ns/net ip link set eth0 up
        t "step: its veth pair: ta works" wgok
        nsenter --net=/proc/$hq/ns/net hydra-vpnctl nsredir 10.201.0.1:9040
        t "step: its redirection: ta works" wgok
        hydra-vpnctl set --mode off --mark 0x48594150 --mark 0x48595452 --tor-uid $(id -u debian-tor) >/dev/null 2>&1
        t "step: the policy with Tor's mark: ta works" wgok
        hydra-vpnctl off >/dev/null 2>&1
        kill $hq; sleep 3; ip link del hvt-tq 2>/dev/null
        t "step: that namespace ended: ta works" wgok
        # (review 2: traced with times, and the moment ta's wireguard-go ends)
        local wp; wp=$(pgrep -fx 'wireguard-go hv-ta' | head -1)
        ( while kill -0 $wp 2>/dev/null; do sleep 0.02; done; echo "$EPOCHREALTIME" > $W/wgdeath ) &
        local mon=$!
        # (bash takes no PS4/SHELLOPTS from the environment as root: sourced, traced)
        timeout 300 bash -c 'PS4="+ \$EPOCHREALTIME \${BASH_SOURCE##*/}:\$LINENO "; set -x; . /usr/local/bin/hydra-vpn "$@"' /usr/local/bin/hydra-vpn tunnel up tq > $W/tqu.out 2> $W/tqu.x
        sleep 1; kill $mon 2>/dev/null
        local wd; wd=$(cat $W/wgdeath 2>/dev/null)
        N=3 show bash -c "echo wireguard-go $wp ended at: ${wd:-not}; wc -l < $W/tqu.x"
        [ -n "$wd" ] && N=40 show awk -v d="$wd" '$1=="+" || $1 ~ /^\++$/ { if ($2+0 <= d+0) l[n++ % 40]=$0 } END { for (i = n; i < n + 40; i++) if ((i % 40) in l) print l[i % 40] }' $W/tqu.x
        [ -n "$wd" ] && N=12 show awk -v d="$wd" '$1 ~ /^\++$/ && $2+0 > d+0 { print; if (++k == 12) exit }' $W/tqu.x
        N=16 show bash -c "grep -v -E 'Routine:|Sending|Received|keepalive|handshake' /run/hydra-vpn/apps/ta/wg.log | tail -16"
        [ -n "$wd" ] && N=14 show grep -B12 -m1 'Device closing' /run/hydra-vpn/apps/ta/wg.log
        dgn
        N=30 show cat $W/tqd.out $W/tqu.out
        t "tq up again: ta works" wgok
        N=6 show bash -c "date; pgrep -af wireguard-go"
        hydra-vpn tunnel down tq >/dev/null 2>&1; sleep 3
        t "real tq down: ta works" wgok
        N=6 show bash -c "date; pgrep -af wireguard-go; tail -3 /run/hydra-vpn/apps/ta/wg.log"
    fi
    # time
    sleep 120
    t "after two minutes: ta works" wgok
    N=6 show bash -c "pgrep -af wireguard-go; tail -5 /run/hydra-vpn/apps/ta/wg.log"
    for x in ta tq tc; do hydra-vpn tunnel remove $x >/dev/null 2>&1; done
}

# ---- w30-p: reproductions (bug 3: a per-app wireguard-go ending itself; bug 4: the first
# connection through a WireGuard tunnel just brought back up) ----
# inotify probe: watches on N unix sockets in /run (as wireguard-go's UAPI listener makes:
# IN_ATTRIB|IN_DELETE|IN_DELETE_SELF), then file churn elsewhere; any event on a watch is
# a false one (the sockets are not touched); a chmod of one socket at the end must show
w30_inoprobe() {
    cat > $W/ino.py <<'PY2'
import ctypes, os, socket, struct, sys, time, subprocess
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init1(os.O_NONBLOCK)
d = "/run/w30ino"; os.makedirs(d, exist_ok=True)
n = int(sys.argv[1]); socks = []; wds = {}
for i in range(n):
    p = f"{d}/s{i}.sock"
    try: os.unlink(p)
    except FileNotFoundError: pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(p); s.listen(); socks.append(s)
    wd = libc.inotify_add_watch(fd, p.encode(), 0x4 | 0x200 | 0x400)
    wds[wd] = p
print("watches:", len([w for w in wds if w > 0]), flush=True)
def drain(tag):
    evs = []
    while True:
        try: b = os.read(fd, 65536)
        except BlockingIOError: break
        o = 0
        while o + 16 <= len(b):
            wd, mask, ck, ln = struct.unpack_from("iIII", b, o); o += 16 + ln
            evs.append((wds.get(wd, wd), hex(mask)))
    print(f"{tag}: {len(evs)} events {evs[:6]}", flush=True)
    return evs
drain("before")
for cmd in sys.argv[2:]:
    subprocess.run(["bash", "-c", cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    drain("after " + cmd[:60])
os.chmod(f"{d}/s0.sock", 0o700); time.sleep(0.3)
try:
    r = os.read(fd, 0); print("read(0) with an event queued:", repr(r))
except OSError as e: print("read(0) with an event queued: errno", e.errno)
drain("control chmod")
PY2
    python3 $W/ino.py ${1:-300} \
        "mkdir -p /var/lib/w30c; for i in \$(seq 1 400); do f=/var/lib/w30c/f\$i; echo x > \$f; chmod 600 \$f; chown 1000 \$f; done" \
        "rm -rf /var/lib/w30c" \
        "mkdir -p /run/w30d; for i in \$(seq 1 400); do f=/run/w30d/f\$i; echo x > \$f; chmod 600 \$f; chown 1000 \$f; done; rm -rf /run/w30d" \
        "for i in \$(seq 1 50); do install -d -o debian-tor -g debian-tor -m 700 /var/lib/w30t/d\$i; done; rm -rf /var/lib/w30t" \
        "mkdir -p /tmp/w30x; for i in \$(seq 1 400); do f=/tmp/w30x/f\$i; echo x > \$f; chmod 600 \$f; done; rm -rf /tmp/w30x" 2>&1 | sed 's/^/W28V   ino: /'
    rm -rf /run/w30ino
}
phase_w30rep() {
    tools || return
    fetch wg-full.conf wg-b.conf || return
    touch /run/hydra-vpn-wg-verbose
    w30_inoprobe 300
    install -m 600 -o ${SUDO_UID:-0} $W/wg-full.conf $W/w29pa.conf; install -m 600 -o ${SUDO_UID:-0} $W/wg-b.conf $W/w29pb.conf
    t "import A and B" bash -c "hydra-vpn wg import $W/w29pa.conf && hydra-vpn wg import $W/w29pb.conf"
    hydra-vpn tunnel add ta wg w29pa >/dev/null; hydra-vpn tunnel add tb wg w29pb >/dev/null
    t "tunnel up ta" timeout 120 hydra-vpn tunnel up ta
    t "tunnel up tb" timeout 120 hydra-vpn tunnel up tb
    t "tb works" bash -c "via tb curl -fsS -m 20 http://203.0.113.82:8090/ok | grep -q w28v-peer-ok"
    local i rc t0 t1
    for i in $(seq 1 ${REP4:-10}); do
        hydra-vpn tunnel down tb >/dev/null 2>&1
        t0=$EPOCHREALTIME
        # (the program's start: hydra-vpn's lines and their times; the tunnel's counters
        # each second, in the background)
        ( for k in $(seq 1 45); do echo "$EPOCHREALTIME $(wg show hv-tb transfer 2>/dev/null | awk '{print $2, $3}') hs=$(wg show hv-tb latest-handshakes 2>/dev/null | awk '{print $2}')"; sleep 1; done ) > $W/r4.ctr 2>&1 & local cp=$!
        via tb curl -sS -o /dev/null -w '%{time_connect} %{http_code}' -m 40 "http://203.0.113.82:8090/ok?w30r$i" > $W/r4.out 2> >(while IFS= read -r l; do echo "$EPOCHREALTIME $l"; done > $W/r4.err); rc=$?
        t1=$EPOCHREALTIME
        kill $cp 2>/dev/null
        sleep 0.2
        note "bug4 run $i: rc=$rc out=$(cat $W/r4.out) start=$t0 end=$t1 hs=$(wg show hv-tb latest-handshakes 2>/dev/null | awk '{print $2}') err=$(grep -v ' hydra-vpn' $W/r4.err | tail -1)"
        N=8 show cat $W/r4.err
        [ $rc != 0 ] && N=46 show cat $W/r4.ctr
        if [ $rc != 0 ]; then
            N=40 show bash -c "grep -vE 'Routine|UAPI|kernel|wireguard.com|^.[│┌└]' /run/hydra-vpn/apps/tb/wg.log | tail -25; wg show hv-tb | grep -E 'endpoint|handshake|transfer'; nsenter --net=/proc/\$(cat /run/hydra-vpn/apps/tb/pid)/ns/net ip -s link show hv-tb"
            t "bug4 run $i: the next connection through tb" bash -c "via tb curl -fsS -m 20 http://203.0.113.82:8090/ok | grep -q w28v-peer-ok"
        else
            N=10 show bash -c "grep -vE 'Routine: (decryption|encryption|sequential)' /run/hydra-vpn/apps/tb/wg.log | head -24 | tail -10"
        fi
    done
    # bug 3: real Tor tunnel cycles next to ta; ta's wireguard-go must stay
    if curl -fsS -m 20 -o /dev/null https://check.torproject.org/api/ip; then
        hydra-vpn tunnel add tq tor any >/dev/null
        local wp mp sp
        # (what ends it: inotify events on its UAPI socket (wireguard-go ends on any), and
        # the signals it gets (strace, if there))
        cat > $W/inomon.py <<'PY2'
import ctypes, os, struct, sys, time
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init1(0)
wd = libc.inotify_add_watch(fd, sys.argv[1].encode(), 0x4 | 0x200 | 0x400)
print(time.time(), "watch", wd, flush=True)
while True:
    b = os.read(fd, 4096)
    o = 0
    while o + 16 <= len(b):
        w, mask, ck, ln = struct.unpack_from("iIII", b, o); o += 16 + ln
        print(f"{time.time():.3f} event mask {mask:#x}", flush=True)
PY2
        for i in $(seq 1 ${REP3:-8}); do
            wp=$(pgrep -fx 'wireguard-go hv-ta' | head -1)
            python3 -u $W/inomon.py /var/run/wireguard/hv-ta.sock > $W/inomon.out 2>&1 & mp=$!
            sp=; command -v strace >/dev/null && { strace -f -tt -e trace=kill,tgkill,tkill,exit_group,close -e signal=all -p $wp -o $W/wg.strace 2>/dev/null & sp=$!; }
            timeout 300 hydra-vpn tunnel up tq > $W/tqu.out 2>&1
            kill $(cat /run/hydra-vpn/apps/tq/tor.pid 2>/dev/null) 2>/dev/null; sleep 2
            hydra-vpn tunnel down tq >/dev/null 2>&1
            timeout 300 hydra-vpn tunnel up tq >> $W/tqu.out 2>&1
            sleep 2
            kill $mp $sp 2>/dev/null
            if kill -0 "$wp" 2>/dev/null; then ok "bug3 cycle $i: ta's wireguard-go $wp alive"
                grep -q 'event' $W/inomon.out && N=4 show cat $W/inomon.out
            else
                bad "bug3 cycle $i: ta's wireguard-go $wp ended"
                N=8 show cat $W/inomon.out
                [ -s $W/wg.strace ] && N=30 show bash -c "grep -vE 'close\(' $W/wg.strace | tail -30"
                N=40 show bash -c "grep -vE 'Routine: (decryption|encryption|sequential)|Sending|Received|keepalive' /run/hydra-vpn/apps/ta/wg.log | tail -25; ls -la /var/run/wireguard; tail -5 $W/tqu.out"
                hydra-vpn tunnel up ta >/dev/null 2>&1
            fi
            hydra-vpn tunnel down tq >/dev/null 2>&1
        done
    else
        note "no internet: bug 3 cycles skipped"
    fi
    for x in ta tb tq; do hydra-vpn tunnel remove $x >/dev/null 2>&1; done
}

# ---- w30-p: the start menu's entries, new connections, a stuck OpenVPN, NEWNYM ----
execof() { /usr/local/bin/hydra-vpn-run --exec-of "$1"; }
export -f execof
# a UDP relay in the guest (127.0.0.1:LPORT -> HOST:PORT), so a test can take the OpenVPN
# server away from the client and give it a new address
w30_relay() {
    cat > $W/relay.py <<'PY2'
import socket, sys, select
lp, host, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); a.bind(("127.0.0.1", lp))
b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); b.connect((host, port))
peer = None
while True:
    r, _, _ = select.select([a, b], [], [])
    if a in r:
        d, peer = a.recvfrom(65535); b.send(d)
    if b in r:
        d = b.recv(65535)
        if peer: a.sendto(d, peer)
PY2
}
phase_w30() {
    tools || return
    fetch wg-full.conf wg-b.conf client.ovpn || return
    local m=w30$RANDOM
    install -m 600 -o ${SUDO_UID:-0} $W/wg-full.conf $W/w29pa.conf; install -m 600 -o ${SUDO_UID:-0} $W/wg-b.conf $W/w29pb.conf
    t "import A and B" bash -c "hydra-vpn wg import $W/w29pa.conf && hydra-vpn wg import $W/w29pb.conf"
    # ---- (1) the start menu's action and how entries are read ----
    t "kickeraction installed (plasma/kickeractions, Exec hydra-vpn-run %f)" bash -c "grep -qx 'Exec=/usr/local/bin/hydra-vpn-run %f' /usr/share/plasma/kickeractions/hydra-vpn-run.desktop && grep -qx 'Actions=hydravpnrun;' /usr/share/plasma/kickeractions/hydra-vpn-run.desktop && grep -qx 'Type=Service' /usr/share/plasma/kickeractions/hydra-vpn-run.desktop"
    t "install-vpn.sh says when the entry shows" grep -qE 'Run through VPN.*(after the next login|is in the start menu)' $W/install.out
    local A=$W/apps; mkdir -p $A
    cat > $A/plain.desktop <<'DE'
[Desktop Entry]
Type=Application
Name=Plain
Icon=plain-icon
Exec=/usr/bin/printf "%%s|" "q\\"x" 100%% %U %i %c --k=%k
DE
    t "Exec: quoting, escapes, %U dropped, %i %c %k %% filled in" bash -c "[ \"\$(execof $A/plain.desktop | sed '1,/^--\$/d' | tr '\n' '#')\" = '/usr/bin/printf#%s|#q\"x#100%#--icon#plain-icon#Plain#--k=$A/plain.desktop#' ]"
    show execof $A/plain.desktop
    printf '[Desktop Entry]\nType=Application\nName=Flat\nExec=/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=foo org.example.Foo @@u %%U @@\n' > $A/flat.desktop
    t "Flatpak: its app id known, @@ markers dropped" bash -c "execof $A/flat.desktop | grep -qx flatpak=org.example.Foo && ! execof $A/flat.desktop | grep -q '@@' && execof $A/flat.desktop | grep -qx org.example.Foo"
    printf '[Desktop Entry]\nType=Application\nName=Snappy\nExec=env BAMF_DESKTOP_FILE_HINT=/var/lib/snapd/desktop/applications/snappy_snappy.desktop /snap/bin/snappy %%U\n' > $A/snap1.desktop
    printf '[Desktop Entry]\nType=Application\nName=Snappy2\nExec=/snap/bin/snappy.tool %%U\n' > $A/snap2.desktop
    t "Snap: its name known (/snap/bin/NAME.app)" bash -c "execof $A/snap2.desktop | grep -qx snap=snappy"
    printf '[Desktop Entry]\nType=Application\nName=Term\nTerminal=true\nPath=/tmp\nExec=/usr/bin/top\n' > $A/term.desktop
    t "Terminal=true: known, with its Path" bash -c "execof $A/term.desktop | grep -qx terminal=1 && execof $A/term.desktop | grep -qx path=/tmp"
    t "Terminal=true: runs in a terminal of its own (konsole --separate -e / x-terminal-emulator -e)" bash -c "HYDRA_VPN_RUN_PRINT=1 /usr/local/bin/hydra-vpn-run $A/term.desktop | tr '\n' ' ' | grep -qE '^(konsole --separate -e|x-terminal-emulator -e) /usr/bin/top'"
    printf '[Desktop Entry]\nType=Application\nName=Dbus only\nDBusActivatable=true\n' > $A/dbus.desktop
    t "no Exec (D-Bus activation only): refused with the reason" bash -c "! execof $A/dbus.desktop > $W/e.out; grep -q 'D-Bus activation' $W/e.out"
    t "hydra-vpn's own entries refuse it" bash -c "! execof /usr/share/applications/hydra-vpn.desktop >/dev/null && ! execof /usr/share/applications/hydra-vpn-run.desktop > $W/e.out; grep -q \"Hydra's VPN tools\" $W/e.out"
    printf '[Desktop Entry]\nType=Application\nName=Gone\nTryExec=/nonexistent/prog\nExec=/nonexistent/prog\n' > $A/gone.desktop
    t "TryExec missing: refused (not installed)" bash -c "! execof $A/gone.desktop > $W/e.out; grep -q 'not installed' $W/e.out"
    printf '[Desktop Entry]\nType=Link\nName=Web\nURL=https://example.org\n' > $A/link.desktop
    t "Type=Link: refused" bash -c "! execof $A/link.desktop >/dev/null"
    printf '[Desktop Entry]\nType=Application\nName=Bound\nX-Hydra-VPN=ta\nExec=hydra-vpn run --via ta -- /usr/bin/curl -fsS %%u\n' > $A/bound.desktop
    t "an entry bound by apps add: its own command, its tunnel preselected" bash -c "execof $A/bound.desktop | grep -qx tunnel=ta && [ \"\$(execof $A/bound.desktop | sed '1,/^--\$/d' | tr '\n' ' ')\" = '/usr/bin/curl -fsS ' ]"
    printf '[Desktop Entry]\nType=Application\nName=Env\nExec=env FOO=1 /usr/bin/curl -fsS %%u\n' > $A/env.desktop
    # ---- (2) new connections ----
    t "tunnel add tb wg w29pb; up" bash -c "hydra-vpn tunnel add tb wg w29pb && timeout 120 hydra-vpn tunnel up tb"
    t "new connection with tb's WireGuard key while tb is up: refused (one connection per key)" bash -c "! hydra-vpn tunnel new wg:w29pb > $W/n.out 2>&1; grep -q 'already used by tunnel tb' $W/n.out"
    hydra-vpn tunnel down tb >/dev/null 2>&1
    t "run --new wg:w29pb: a new connection, the program runs through it" bash -c "hydra-vpn run --new wg:w29pb -- curl -fsS -m 30 'http://203.0.113.82:8090/ok?$m-n1' > $W/n1.out 2> $W/n1.err; grep -q w28v-peer-ok $W/n1.out"
    show cat $W/n1.err
    local nt; nt=$(sed -n 's/^hydra-vpn: new connection: //p' $W/n1.err | tail -1)
    t "  its name: wg-N, and the log says it" bash -c "[[ '$nt' =~ ^wg-[0-9]+\$ ]] && grep -q 'new connection $nt: wg w29pb' /run/hydra-vpn/apps.log"
    t "  removed once its last program ended (no holder, no definition, not in the list)" bash -c "for i in \$(seq 1 30); do [ ! -e /run/hydra-vpn/apps/$nt ] && break; sleep 1; done; [ ! -e /run/hydra-vpn/apps/$nt ] && [ ! -e /run/hydra-vpn/new/$nt ] && ! pgrep -f '^hydra-vpn-hold-$nt\$' >/dev/null && ! hydra-vpn tunnel list | grep -q '^tunnel $nt:' && grep -q 'new connection $nt removed' /run/hydra-vpn/apps.log"
    show tail -4 /run/hydra-vpn/apps.log
    hydra-vpn run --new wg:w29pb -- sleep 50 > $W/n2.out 2> $W/n2.err & local sp=$!
    sleep 12
    nt=$(sed -n 's/^hydra-vpn: new connection: //p' $W/n2.err | tail -1)
    t "a new connection with a long program: listed as one, with its program" bash -c "hydra-vpn tunnel list | grep -A3 '^tunnel $nt: wg w29pb - up' | grep -q 'new connection: removed when its last program ends'"
    t "  a second program through it (run --via NAME) works" bash -c "via $nt curl -fsS -m 20 'http://203.0.113.82:8090/ok?$m-n2' | grep -q w28v-peer-ok"
    t "  still there after that one ended (the first runs)" bash -c "sleep 8; [ -e /run/hydra-vpn/apps/$nt/ready ]"
    # (review 1: a browser profile of the connection, under its id)
    local hh st; hh=$(getent passwd 1000 | cut -d: -f6); st=$nt.$(cat /run/hydra-vpn/new/$nt/id)
    t "  its own random id (store name NAME.ID)" bash -c "grep -qxE '[0-9a-f]{16}' /run/hydra-vpn/new/$nt/id"
    runuser -u \#1000 -- mkdir -p "$hh/.mozilla/hydra-vpn/$st" 2>/dev/null || { mkdir -p "$hh/.mozilla/hydra-vpn/$st"; chown -R 1000 "$hh/.mozilla"; }
    t "  fails closed: tunnel down, its program has no network (not direct)" bash -c "hydra-vpn tunnel down $nt >/dev/null; ! nsenter --net=/proc/\$(pgrep -fx 'sleep 50' | head -1)/ns/net curl -fsS -m 5 -o /dev/null $U/marks"
    t "  after tunnel down its program still counts (review 1): not removed, profile kept" bash -c "sleep 15; [ -s /run/hydra-vpn/new/$nt/def ] && [ -d '$hh/.mozilla/hydra-vpn/$st' ] && pgrep -f '[h]ydra-vpn reap $nt' >/dev/null"
    wait $sp
    t "  then its profile goes with it" bash -c "for i in \$(seq 1 30); do [ ! -e /run/hydra-vpn/new/$nt ] && break; sleep 1; done; [ ! -e '$hh/.mozilla/hydra-vpn/$st' ]"
    t "  gone after its programs ended" bash -c "for i in \$(seq 1 30); do [ ! -e /run/hydra-vpn/new/$nt ] && break; sleep 1; done; [ ! -e /run/hydra-vpn/new/$nt ] && ! hydra-vpn tunnel list | grep -q '^tunnel $nt:'"
    # review 1: a failed revive keeps the namespace (its programs) and the connection
    hydra-vpn run --new wg:w29pb -- sleep 70 > /dev/null 2> $W/n4.err & sp=$!
    sleep 12; nt=$(sed -n 's/^hydra-vpn: new connection: //p' $W/n4.err | tail -1)
    local h4 id4; h4=$(cat /run/hydra-vpn/apps/$nt/pid); id4=$(cat /run/hydra-vpn/new/$nt/id)
    kill $(cat /run/hydra-vpn/apps/$nt/daemon.pid); sleep 2
    mv /etc/wireguard/w29pb.conf $W/w29pb.aside
    t "a new connection's revive that fails: refused, fails closed" bash -c "! via $nt curl -fsS -m 10 -o /dev/null http://203.0.113.82:8090/ok"
    mv $W/w29pb.aside /etc/wireguard/w29pb.conf
    t "  not removed meanwhile (its program in the namespace counts)" bash -c "sleep 12; [ -s /run/hydra-vpn/new/$nt/def ]"
    t "  the next run --via revives it in the same namespace (same holder), the program has its network" bash -c "via $nt curl -fsS -m 30 http://203.0.113.82:8090/ok | grep -q w28v-peer-ok && [ \"\$(cat /run/hydra-vpn/apps/$nt/pid)\" = $h4 ] && nsenter --net=/proc/\$(pgrep -fx 'sleep 70' | head -1)/ns/net curl -fsS -m 10 http://203.0.113.82:8090/ok | grep -q w28v-peer-ok"
    t "tunnel add with a live new connection's name: refused" bash -c "! hydra-vpn tunnel add $nt tor any 2>/dev/null && ! grep -q '^$nt ' /etc/hydra/vpn-tunnels.conf"
    kill $sp 2>/dev/null; wait $sp 2>/dev/null
    t "  removed after its program ended" bash -c "for i in \$(seq 1 30); do [ ! -e /run/hydra-vpn/new/$nt ] && break; sleep 1; done; [ ! -e /run/hydra-vpn/new/$nt ]"
    hydra-vpn run --new wg:w29pb -- sleep 8 > /dev/null 2> $W/n5.err & sp=$!
    sleep 6
    t "the same name again later: another id (review 1: no earlier profile or Tor data)" bash -c "[ \"\$(sed -n 's/^hydra-vpn: new connection: //p' $W/n5.err | tail -1)\" = $nt ] && [ -s /run/hydra-vpn/new/$nt/id ] && [ \"\$(cat /run/hydra-vpn/new/$nt/id)\" != $id4 ]"
    wait $sp
    t "  removed after it (before the next checks use the same key)" bash -c "for i in \$(seq 1 30); do [ ! -e /run/hydra-vpn/new/$nt ] && break; sleep 1; done; [ ! -e /run/hydra-vpn/new/$nt ]"
    t "run --new ... --keep tk: kept as a tunnel" bash -c "hydra-vpn run --new wg:w29pb --keep tk -- curl -fsS -m 30 http://203.0.113.82:8090/ok | grep -q w28v-peer-ok && sleep 10 && grep -qx 'tk wg w29pb' /etc/hydra/vpn-tunnels.conf && [ -e /run/hydra-vpn/apps/tk/ready ]"
    t "  --keep with a name in use: refused" bash -c "! hydra-vpn tunnel new wg:w29pa --keep tk 2>/dev/null"
    hydra-vpn tunnel remove tk >/dev/null 2>&1
    hydra-vpn run --new wg:w29pb -- sleep 20 > /dev/null 2> $W/n3.err & sp=$!
    sleep 10; nt=$(sed -n 's/^hydra-vpn: new connection: //p' $W/n3.err | tail -1)
    st=$nt.$(cat /run/hydra-vpn/new/$nt/id); mkdir -p "$hh/.mozilla/hydra-vpn/$st"; chown -R 1000 "$hh/.mozilla"
    t "tunnel keep NAME: a new connection stays after its program" bash -c "hydra-vpn tunnel keep $nt && grep -qx '$nt wg w29pb' /etc/hydra/vpn-tunnels.conf"
    wait $sp; sleep 10
    t "  still up 10 s after its program ended" bash -c "[ -e /run/hydra-vpn/apps/$nt/ready ] && hydra-vpn tunnel list | grep -q '^tunnel $nt: wg w29pb - up'"
    t "  its id and profile stay with it (review 1: never removed by a reaper)" bash -c "[ \"\$(cat /var/lib/hydra-vpn-store/$nt)\" = '${st#*.}' ] && [ -d '$hh/.mozilla/hydra-vpn/$st' ]"
    # review 2: "run" as the user (the chooser's way) finds the kept id: the same profile
    local un; un=$(getent passwd 1000 | cut -d: -f1)
    t "  run as uid 1000 (not root) picks the kept profile NAME.ID" bash -c "cd /tmp; timeout -k 5 30 setsid -w runuser -u $un -- env -u DISPLAY -u WAYLAND_DISPLAY SUDO_ASKPASS=/bin/false hydra-vpn run --via $nt -- firefox < /dev/null > $W/ff.out 2>&1; grep -qF 'uses a profile of its own ($hh/.mozilla/hydra-vpn/$st)' $W/ff.out"
    show cat $W/ff.out
    t "  the id store: root's, readable by all (755, ids 644)" bash -c "[ \"\$(stat -c '%U %a' /var/lib/hydra-vpn-store)\" = 'root 755' ] && [ \"\$(stat -c '%U %a' /var/lib/hydra-vpn-store/$nt)\" = 'root 644' ]"
    # review 2: tunnel add gives a new name an id; remove + add again: another profile
    ( umask 077; hydra-vpn tunnel add tz tor de >/dev/null )
    local z1; z1=$(cat /var/lib/hydra-vpn-store/tz 2>/dev/null)
    t "tunnel add (umask 077): the name gets an id, readable (644; hydra-vpn sets umask 022)" bash -c "[[ '$z1' =~ ^[0-9a-f]{16}\$ ]] && [ \"\$(stat -c %a /var/lib/hydra-vpn-store/tz)\" = 644 ] && [ \"\$(stat -c %a /etc/hydra/vpn-tunnels.conf)\" = 644 ]"
    t "  redefining it keeps its id" bash -c "hydra-vpn tunnel add tz tor any >/dev/null && [ \"\$(cat /var/lib/hydra-vpn-store/tz)\" = '$z1' ]"
    hydra-vpn tunnel remove tz >/dev/null
    t "  removed: its id goes" bash -c "[ ! -e /var/lib/hydra-vpn-store/tz ]"
    ( umask 000; hydra-vpn tunnel add tz tor de >/dev/null )
    t "  added again (umask 000): another id, so another profile; nothing world-writable" bash -c "z2=\$(cat /var/lib/hydra-vpn-store/tz); [ -n \"\$z2\" ] && [ \"\$z2\" != '$z1' ] && [ \"\$(stat -c %a /var/lib/hydra-vpn-store/tz)\" = 644 ] && [ \"\$(stat -c %a /etc/hydra/vpn-tunnels.conf)\" = 644 ] && cd /tmp && timeout -k 5 30 setsid -w runuser -u $un -- env -u DISPLAY -u WAYLAND_DISPLAY SUDO_ASKPASS=/bin/false hydra-vpn run --via tz -- firefox < /dev/null 2>&1 | grep -qF \"hydra-vpn/tz.\$z2)\""
    hydra-vpn tunnel remove tz >/dev/null
    hydra-vpn tunnel remove $nt >/dev/null 2>&1
    # review 3: a tunnel without an id (defined before wave 30) keeps its NAME profile when
    # redefined; and the programs get the caller's umask, hydra-vpn's files 022
    hydra-vpn tunnel add tw wg w29pb >/dev/null; rm -f /var/lib/hydra-vpn-store/tw
    t "redefining a tunnel without an id (w29's): no id made, its profile stays NAME" bash -c "hydra-vpn tunnel add tw wg w29pa >/dev/null && [ ! -e /var/lib/hydra-vpn-store/tw ] && cd /tmp && timeout -k 5 30 setsid -w runuser -u $un -- env -u DISPLAY -u WAYLAND_DISPLAY SUDO_ASKPASS=/bin/false hydra-vpn run --via tw -- firefox < /dev/null 2>&1 | grep -qF 'hydra-vpn/tw)'"
    t "a damaged id file is made again (for a new name)" bash -c "hydra-vpn tunnel remove tw >/dev/null; echo junk > /var/lib/hydra-vpn-store/tw; hydra-vpn tunnel add tw wg w29pa >/dev/null && grep -qxE '[0-9a-f]{16}' /var/lib/hydra-vpn-store/tw"
    hydra-vpn tunnel remove tw >/dev/null
    hydra-vpn tunnel down tb >/dev/null 2>&1
    t "run with the caller's umask 077: the program has 0077" bash -c "[ \"\$(umask 077; hydra-vpn run --via tb -- sh -c umask 2>/dev/null)\" = 0077 ]"
    t "  the tunnel it brought up has hydra-vpn's modes (022: resolv.conf 644)" bash -c "[ \"\$(stat -c %a /run/hydra-vpn/apps/tb/dns/resolv.conf)\" = 644 ]"
    t "  and umask 002 gives 0002" bash -c "[ \"\$(umask 002; hydra-vpn run --via tb -- sh -c umask 2>/dev/null)\" = 0002 ]"
    t "  enter refuses a bad --umask" bash -c "! hydra-vpn enter --via tb --umask 999 -- true 2>/dev/null"
    t "the command lock is root's only (600: no user can flock it)" bash -c "[ \"\$(stat -c '%U %a' /run/hydra-vpn.lock)\" = 'root 600' ]"
    t "a new connection's spec checked (bad country, unknown configuration)" bash -c "! hydra-vpn tunnel new tor:xyz 2>/dev/null && ! hydra-vpn tunnel new wg:nosuch 2>/dev/null && ! hydra-vpn tunnel new bogus 2>/dev/null"
    t "enter never takes --new (the polkit rule lets 'enter --via NAME' pass)" bash -c "! hydra-vpn enter --via tb --new tor -- true 2>/dev/null"
    t "polkit: newnym without a password, tunnel new/keep not listed (an administrator)" bash -c "grep -qF 'tunnel (list|(up|down|newnym) ' /etc/polkit-1/rules.d/49-hydra-vpn.rules && grep -qF 'tor newnym' /etc/polkit-1/rules.d/49-hydra-vpn.rules && ! grep -qE 'tunnel (new|keep)' /etc/polkit-1/rules.d/49-hydra-vpn.rules"
    # ---- (3) bug 5: an OpenVPN stuck reconnecting ----
    w30_relay
    python3 $W/relay.py 11951 10.0.2.2 11940 & local r1=$!
    sed 's/^remote .*/remote 127.0.0.1 11951/' $W/client.ovpn > $W/w30o.ovpn; chown ${SUDO_UID:-0} $W/w30o.ovpn; chmod 600 $W/w30o.ovpn
    t "OpenVPN w30o (through a relay in the guest): import, tunnel add to, up" bash -c "hydra-vpn openvpn import $W/w30o.ovpn && hydra-vpn tunnel add to openvpn w30o && timeout 120 hydra-vpn tunnel up to"
    cat > $W/ovloop.py <<'PY2'
import sys, time, urllib.request
for i in range(240):
    try:
        urllib.request.urlopen("http://203.0.113.81:8089/ok", timeout=3).read()
        print(f"{time.time():.1f} ok", flush=True)
    except Exception as e:
        print(f"{time.time():.1f} fail {e}", flush=True)
    time.sleep(1)
PY2
    via to python3 -u $W/ovloop.py > $W/ovloop.out 2>&1 & local plo=$!
    sleep 5
    local ohold; ohold=$(cat /run/hydra-vpn/apps/to/pid)
    t "a program in to works" bash -c "grep -q ' ok' $W/ovloop.out"
    kill $r1; sleep 1
    kill -USR1 $(cat /run/hydra-vpn/apps/to/daemon.pid)
    sleep 8
    t "OpenVPN restarting (server gone): still counted as up for a while (programs keep their tunnel)" bash -c "HYDRA_VPN_OVPN_STUCK=30 hydra-vpn tunnel list | grep -q '^tunnel to: openvpn w30o - up'"
    sleep 25
    t "after 30 s restarting: counted as stuck (broken: reconnecting for N s)" bash -c "HYDRA_VPN_OVPN_STUCK=30 hydra-vpn tunnel list | tee $W/to.list | grep -q '^tunnel to: openvpn w30o - broken: its OpenVPN has been reconnecting for [0-9]* s'"
    show cat $W/to.list
    # (the server's new address: the kept file's remote changed, as a DNS name now resolving elsewhere)
    python3 $W/relay.py 11952 10.0.2.2 11940 & local r2=$!
    sed -i 's/^remote 127.0.0.1 11951/remote 127.0.0.1 11952/' /etc/openvpn/client/w30o.conf
    t "run --via to: OpenVPN started again in the same namespace, the program runs" bash -c "HYDRA_VPN_OVPN_STUCK=30 hydra-vpn run --via to -- curl -fsS -m 30 http://203.0.113.81:8089/ok > $W/o2.out 2> $W/o2.err; grep -q w28v-peer-ok $W/o2.out && grep -q 'its OpenVPN has been reconnecting for' $W/o2.err"
    show cat $W/o2.err
    t "  the same namespace holder (programs not orphaned)" bash -c "[ \"\$(cat /run/hydra-vpn/apps/to/pid)\" = $ohold ]"
    t "  the program already in to has its network back" bash -c "sleep 6; tail -3 $W/ovloop.out | grep -q ' ok'"
    show bash -c "grep -c fail $W/ovloop.out; tail -2 $W/ovloop.out"
    kill $plo $r2 2>/dev/null
    hydra-vpn tunnel remove to >/dev/null 2>&1
    # ---- (4) a WireGuard daemon gone: revived in its namespace ----
    t "tunnel up tb" timeout 120 hydra-vpn tunnel up tb
    via tb python3 -u -c "
import time, urllib.request
for i in range(60):
    try: urllib.request.urlopen('http://203.0.113.82:8090/ok', timeout=3).read(); print(f'{time.time():.1f} ok', flush=True)
    except Exception as e: print(f'{time.time():.1f} fail {e}', flush=True)
    time.sleep(1)" > $W/wbloop.out 2>&1 & local pwl=$!
    sleep 4
    local bhold; bhold=$(cat /run/hydra-vpn/apps/tb/pid)
    kill $(cat /run/hydra-vpn/apps/tb/daemon.pid); sleep 3
    t "tb's wireguard-go killed: run --via tb starts it again in the same namespace" bash -c "via tb curl -fsS -m 30 http://203.0.113.82:8090/ok > $W/b2.out 2> $W/b2.err; grep -q w28v-peer-ok $W/b2.out && grep -q 'the daemon starts again' $W/b2.err && [ \"\$(cat /run/hydra-vpn/apps/tb/pid)\" = $bhold ]"
    show cat $W/b2.err
    t "  the program already in tb has its network back" bash -c "sleep 6; tail -3 $W/wbloop.out | grep -q ' ok'"
    kill $pwl 2>/dev/null
    # ---- (5) Tor: a new connection of its own, two at once, NEWNYM ----
    if curl -fsS -m 20 -o /dev/null https://check.torproject.org/api/ip; then
        # (check.torproject.org through a Tor just connected sometimes cuts TLS off: a second try)
        t "run --new tor:any: the program is seen as Tor" bash -c "timeout 400 hydra-vpn run --new tor:any -- sh -c 'curl -fsS -m 90 https://check.torproject.org/api/ip || { sleep 5; curl -fsS -m 90 https://check.torproject.org/api/ip; }' > $W/t1.out 2> $W/t1.err; grep -q '\"IsTor\":true' $W/t1.out"
        N=20 show cat $W/t1.err $W/t1.out
        hydra-vpn run --new tor:any -- sleep 200 > /dev/null 2> $W/t2.err & local s2=$!
        hydra-vpn run --new tor:any -- sleep 200 > /dev/null 2> $W/t3.err & local s3=$!
        local i; for i in $(seq 1 60); do grep -q '^hydra-vpn: running' $W/t2.err && grep -q '^hydra-vpn: running' $W/t3.err && break; sleep 3; done
        local n2 n3; n2=$(sed -n 's/^hydra-vpn: new connection: //p' $W/t2.err); n3=$(sed -n 's/^hydra-vpn: new connection: //p' $W/t3.err)
        t "two new Tor connections at once: two tunnels, two Tors" bash -c "[ -n '$n2' ] && [ -n '$n3' ] && [ '$n2' != '$n3' ] && [ \"\$(pgrep -u debian-tor -x tor | wc -l)\" -ge 2 ]"
        N=8 show cat $W/t2.err $W/t3.err
        t "  each answers as Tor" bash -c "via $n2 curl -fsS -m 90 https://check.torproject.org/api/ip | tee $W/x2 | grep -q '\"IsTor\":true' && via $n3 curl -fsS -m 90 https://check.torproject.org/api/ip | tee $W/x3 | grep -q '\"IsTor\":true'"
        show cat $W/x2 $W/x3
        [ "$(sed 's/.*"IP":"\([^"]*\)".*/\1/' $W/x2)" != "$(sed 's/.*"IP":"\([^"]*\)".*/\1/' $W/x3)" ] && note "the two new Tor connections exit at different addresses" || note "the two exits were the same address this time (chance)"
        local d2 d3; d2=/var/lib/hydra-vpn-tor/$n2.$(cat /run/hydra-vpn/new/$n2/id); d3=/var/lib/hydra-vpn-tor/$n3.$(cat /run/hydra-vpn/new/$n3/id)
        t "  fresh: no guards copied (no state file of another Tor); data under the connection's id" bash -c "[ -d $d2 ] && [ -d $d3 ] && ! cmp -s $d2/state $d3/state"
        t "tunnel newnym $n2: a new identity" bash -c "hydra-vpn tunnel newnym $n2 | grep -q 'new Tor identity'"
        # (a new circuit's exit sometimes cuts check.torproject.org's TLS off: up to 3 tries)
        t "  still Tor after it" bash -c "sleep 3; for k in 1 2 3; do via $n2 curl -fsS -m 90 https://check.torproject.org/api/ip > $W/x4 2>&1 && break; sleep 5; done; grep -q '\"IsTor\":true' $W/x4"
        show cat $W/x4
        t "tunnel newnym of a WireGuard tunnel: refused" bash -c "! hydra-vpn tunnel newnym tb 2>/dev/null"
        kill $s2 $s3 2>/dev/null; wait $s2 $s3 2>/dev/null
        t "  both removed after their programs ended, with their Tor data" bash -c "for i in \$(seq 1 30); do [ ! -e /run/hydra-vpn/new/$n2 ] && [ ! -e /run/hydra-vpn/new/$n3 ] && break; sleep 1; done; [ ! -e /run/hydra-vpn/new/$n2 ] && [ ! -e /run/hydra-vpn/new/$n3 ] && [ ! -e $d2 ] && [ ! -e $d3 ] && ! pgrep -u debian-tor -x tor >/dev/null"
    else
        note "SKIP real Tor: no internet in the VM"
    fi
    N=20 show cat /run/hydra-vpn/apps.log
    for x in tb to tk; do hydra-vpn tunnel remove $x >/dev/null 2>&1; done
    t "all tunnels removed: no holder, no reaper left" bash -c "sleep 4; ! pgrep -f '^hydra-vpn-hold-' >/dev/null && ! pgrep -f '[h]ydra-vpn reap' >/dev/null"
    N=12 show bash -c "pgrep -af '[h]ydra-vpn'; ls /run/hydra-vpn/apps /run/hydra-vpn/new 2>&1; tail -3 /run/hydra-vpn/apps.log"
}

case "$P" in
    base) phase_base ;;
    tun) phase_tun ;;
    wg) phase_wg ;;
    ovpn) phase_ovpn ;;
    tor) phase_tor ;;
    sec) phase_sec ;;
    switch) phase_switch ;;
    ksa) phase_ksa ;;
    ksb) phase_ksb ;;
    apps) phase_apps ;;
    wgns) phase_wgns ;;
    w30rep) phase_w30rep ;;
    w30) phase_w30 ;;
    all) P=tun; phase_tun; P=wg; phase_wg; P=ovpn; phase_ovpn; P=tor; phase_tor; P=all ;;
esac
finish
