#!/bin/bash
# w26-k "units" phase (tests/containers/vm-docker.sh units): network namespaces, veth,
# bridges, nftables (DROP, counters, CAP_NET_ADMIN), forwarding and masquerade from a
# namespace to the QEMU host (10.0.2.2). Runs as root; one PASS/FAIL line per check.
URL=$1
# (review 1: only in a test VM, started by vm-guest.sh)
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
HOSTPORT=${URL##*:}
pass=0 fail=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); }
# check NAME CMD...: passes when CMD succeeds
check() { local n=$1; shift; if "$@" >/tmp/u.out 2>&1; then ok "$n"; else bad "$n: $(head -c 300 /tmp/u.out | tr '\n' ';')"; fi; }
# refused NAME CMD...: passes when CMD fails
refused() { local n=$1; shift; if "$@" >/tmp/u.out 2>&1; then bad "$n: not refused"; else ok "$n ($(head -c 120 /tmp/u.out | tr '\n' ';'))"; fi; }
ms() { local t=${EPOCHREALTIME/./}; echo $((t / 1000)); }

# `ip netns` bind-mounts namespace files: Hydra's first mount namespace is fixed, so the
# whole test runs in a private one (as dockerd does)
if [ -z "$W26K_INNER" ]; then
    exec unshare -m --propagation private env W26K_INNER=1 bash "$0" "$@"
fi

echo "uname: $(uname -r)"
check "nft list ruleset (empty)" nft list ruleset
check "iptables -L" iptables -L
check "ip netns add a b c" bash -c 'ip netns add a && ip netns add b && ip netns add c'
check "ip netns list" bash -c 'ip netns list | grep -q "^a"'
check "ip netns exec a: own loopback" bash -c 'ip netns exec a ip -o link | grep -q lo && ! ip netns exec a ip -o link | grep -q eth0'

# --- veth across namespaces
check "veth pair, one end into a" bash -c 'ip link add w0 type veth peer name w1 && ip link set w1 netns a'
check "addresses + up" bash -c 'ip addr add 10.200.0.1/24 dev w0 && ip link set w0 up && ip -n a addr add 10.200.0.2/24 dev w1 && ip -n a link set w1 up && ip -n a link set lo up'
t0=$(ms)
check "ping host -> a" ping -c 1 -W 3 10.200.0.2
check "ping a -> host" ip netns exec a ping -c 1 -W 3 10.200.0.1
echo "veth ping pair took $(( $(ms) - t0 )) ms"
check "veth peer with netns at creation" bash -c 'ip link add z0 type veth peer name z1 netns c && ip -n c -o link | grep -q z1'

# --- a bridge with two namespaces as ports
check "bridge add" bash -c 'ip link add wbr type bridge && ip addr add 10.201.0.1/24 dev wbr && ip link set wbr up'
check "ports b and c" bash -c 'ip link add x0 type veth peer name x1 netns b && ip link set x0 master wbr && ip link set x0 up &&
    ip link add y0 type veth peer name y1 netns c && ip link set y0 master wbr up &&
    ip -n b addr add 10.201.0.2/24 dev x1 && ip -n b link set x1 up && ip -n c addr add 10.201.0.3/24 dev y1 && ip -n c link set y1 up'
check "ip link shows master" bash -c 'ip -o link show x0 | grep -q "master wbr"'
check "bridge: b -> c" ip netns exec b ping -c 1 -W 3 10.201.0.3
check "bridge: c -> gateway" ip netns exec c ping -c 1 -W 3 10.201.0.1

# --- nftables
check "nft add table/chain/rule" bash -c "nft add table ip w26 && nft add chain ip w26 out '{ type filter hook output priority 0; policy accept; }' && nft add rule ip w26 out ip daddr 10.200.0.2 counter drop"
refused "DROP drops (ping a)" ping -c 1 -W 2 10.200.0.2
check "counter counted" bash -c 'nft list chain ip w26 out | grep -E "counter packets [1-9]"'
check "nft -a list + delete rule" bash -c 'h=$(nft -a list chain ip w26 out | sed -n "s/.*drop # handle //p"); nft delete rule ip w26 out handle $h'
check "after delete: ping a" ping -c 1 -W 3 10.200.0.2
check "nft delete table" nft delete table ip w26
check "iptables DROP + -D" bash -c 'iptables -A OUTPUT -d 10.200.0.2 -j DROP && ! ping -c 1 -W 2 10.200.0.2 && iptables -D OUTPUT -d 10.200.0.2 -j DROP && ping -c 1 -W 3 10.200.0.2'
refused "unprivileged nft add table: EPERM" setpriv --reuid 65534 --regid 65534 --clear-groups nft add table ip nope
# (review 1: reads need CAP_NET_ADMIN too; a pin's or an opened namespace's number typed by
# hand names nothing; a user namespace's root may not join the first network namespace)
refused "unprivileged nft list ruleset: EPERM" setpriv --reuid 65534 --regid 65534 --clear-groups nft list ruleset
refused "typed kernel namespace number: no bind" bash -c 'touch /run/w26k-nsx && mount --bind /proc/2199023255552/ns/net /run/w26k-nsx'
umount /run/w26k-nsx 2>/dev/null; rm -f /run/w26k-nsx
check "user namespace root joins the first netns: EPERM" python3 -c '
import os, sys
fd = os.open("/proc/self/ns/net", os.O_RDONLY)
os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
try:
    os.setns(fd, os.CLONE_NEWNET)
except PermissionError:
    sys.exit(0)
sys.exit("setns into the first netns from a user namespace: allowed")'
check "root joins a named netns" ip netns exec a true
check "rules are per namespace" bash -c 'nft add table ip only0 && ! ip netns exec a nft list tables | grep -q only0 && nft delete table ip only0'

# --- forwarding and masquerade from namespace a to the QEMU host
check "ip_forward per namespace" bash -c 'echo 1 > /proc/sys/net/ipv4/ip_forward && [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] && [ "$(ip netns exec a cat /proc/sys/net/ipv4/ip_forward)" = 0 ]'
refused "unprivileged ip_forward write" setpriv --reuid 65534 --regid 65534 --clear-groups bash -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'
check "default route in a" ip -n a route add default via 10.200.0.1
refused "no masquerade: a cannot reach 10.0.2.2" ip netns exec a curl -s -m 4 -o /dev/null "http://10.0.2.2:$HOSTPORT/units.sh"
check "masquerade rule (iptables-nft)" iptables -t nat -A POSTROUTING -s 10.200.0.0/24 ! -o w0 -j MASQUERADE
t0=$(ms)
check "a -> 10.0.2.2 TCP through NAT" bash -c "ip netns exec a curl -sf -m 10 http://10.0.2.2:$HOSTPORT/units.sh | grep -q W26K_INNER"
echo "NAT fetch took $(( $(ms) - t0 )) ms"
check "a -> 10.0.2.2 ping through NAT" ip netns exec a ping -c 1 -W 3 10.0.2.2
check "a -> 10.0.2.3 DNS through NAT" bash -c 'ip netns exec a getent ahostsv4 example.com || ip netns exec a nslookup example.com 10.0.2.3'
t0=$(ms)
check "a -> 10.0.2.2 1 MB through NAT" bash -c "ip netns exec a curl -sf -m 30 -o /dev/null -w '%{size_download}' http://10.0.2.2:$HOSTPORT/big.bin | grep -q 1048576"
echo "1 MB through NAT took $(( $(ms) - t0 )) ms"
check "nft list ruleset shows the masquerade" bash -c 'nft list ruleset | grep -q masquerade'
check "iptables -t nat -S" bash -c 'iptables -t nat -S | grep -q MASQUERADE'
check "bridged ns b -> 10.0.2.2 through NAT" bash -c "ip -n b route add default via 10.201.0.1 && iptables -t nat -A POSTROUTING -s 10.201.0.0/24 ! -o wbr -j MASQUERADE && ip netns exec b curl -sf -m 10 http://10.0.2.2:$HOSTPORT/units.sh | grep -q W26K_INNER"

# --- clean up: the namespaces go, their veth pairs with them
check "cleanup" bash -c 'nft flush ruleset; echo 0 > /proc/sys/net/ipv4/ip_forward; ip link del wbr; ip netns del a && ip netns del b && ip netns del c'
# (namespace c held no TCP connection: its pairs go at once; a and b go when their closed
# connections' TIME_WAIT is over, as Linux keeps a namespace for its sockets)
check "veth pairs gone with namespace c" bash -c 'for i in $(seq 1 20); do ip -o link | grep -qE " (y0|z0)[@:]" || exit 0; sleep 0.5; done; ip -o link | cut -c1-60; exit 1'
check "and with a, b after TIME_WAIT" bash -c 'for i in $(seq 1 90); do ip -o link | grep -qE " (w0|x0)[@:]" || exit 0; sleep 1; done; ip -o link | cut -c1-60; exit 1'
echo "units: $pass passed, $fail failed"
