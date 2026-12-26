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
    s.sendto(b"x", (sys.argv[1], 53)); print("sent")
except PermissionError: print("EPERM")
except OSError as e: print("error", e.errno)
PY
}
export -f udp_send udp6_send
tools() {
    fetch install-vpn.sh hydra-vpn hydra-tor-ctl resolvconf openvpn-dns wg-quick-fw hydra-vpn-import hydra-vpn-resolve hydra-vpn-switch hydra-vpn.desktop hydra-vpn-notify hydra-vpn-notify.desktop hydra-vpnctl.elf || return 1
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
    t "policy: mode vpn, kill switch, wg-quick's mark, the endpoint allowed" bash -c "hydra-vpnctl show | tr '\n' ' ' | grep -q 'mode=vpn killswitch=1 allow_lan=1.*marks=[^ ]*0xca6c.* allow=10.0.2.2/32:udp:51888'"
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
    all) P=tun; phase_tun; P=wg; phase_wg; P=ovpn; phase_ovpn; P=tor; phase_tor; P=all ;;
esac
finish
