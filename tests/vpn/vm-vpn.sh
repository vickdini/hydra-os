#!/bin/bash
# VM tests of the VPN modes (w28-v; docs/vpn.md): boots Hydra in QEMU (KVM in WSL, the Hydra
# shell, user network) on qcow2 overlays of the pool and runs one phase of
# tests/vpn/vm-guest.sh per boot in the Ubuntu root:
#   base   installs the VPN packages (tools/vpn/install-vpn.sh: wireguard-tools,
#          wireguard-go, openvpn, tor, nftables) into a BASE overlay that later phases use as
#          their backing file; kept between runs (VPN_BASE=0 rebuilds it)
#   tun    tests/linux/tun_test.c (/dev/net/tun, ip rule, tables, netns) - no packages
#   wg     WireGuard with wg-quick + wireguard-go against a kernel WireGuard peer in a WSL
#          network namespace (split tunnel, full tunnel with DNS, kill switch, a namespace)
#   ovpn   OpenVPN (client, redirect-gateway def1, DNS) against an OpenVPN server in a WSL
#          network namespace
#   tor    Tor mode: transparent TCP, DNS through Tor, UDP blocked, exit country (needs the
#          internet; without it the phase says so and checks the plumbing only)
#   all    tun wg ovpn tor in one boot
#   apps   (w29-p) per-app tunnels: two WireGuard peers (A, B) and the OpenVPN server at once,
#          programs bound to each and one direct, a Tor tunnel (a stub, then the real Tor
#          if the VM has the internet), per-tunnel DNS, kill switch, children, IPv6; proven
#          by markers (HTTP paths, DNS names) that must appear only in the right tunnel's
#          decrypted capture (tcpdump on the peers' interfaces) and never in cleartext on
#          the VM's card (QEMU's filter-dump of every frame)
# Run as root in WSL with the tree built (dist/x86_64/kernel.iso, esp/bin/tun_test.elf):
#   bash tests/vpn/vm-vpn.sh [PHASE...]           (default: all)
# Results: scratch/vpn/vm-PHASE.txt (the W28V lines) and scratch/vpn/vm-PHASE.log.
# The host side (network namespaces w28v*, interface w28vwg, servers) is made per phase and
# removed afterwards, also on failure; the test keys and certificates are made per run in
# the VM directory and deleted with it. The pool is never booted or written; one VM at a
# time (vmslot).
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=${TAG:-$(basename "$TREE" | tr -d -c "a-z0-9")vpn}
D=$R/tmp/$TAG
PORT=${PORT:-18961}
WGPORT=${WGPORT:-51888}
OVPORT=${OVPORT:-11940}
OUT=$TREE/scratch/${OUTDIR:-vpn}
BASE=/root/pool/$TAG-base.qcow2
RUNOV=/root/pool/$TAG-run.qcow2
TOOLS=/tmp/$TAG-tools
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- all
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
mkdir -p $D/www $D/peer
cp "$TREE/dist/x86_64/kernel.iso" $D/kernel.iso
cp "$TREE/tests/vpn/vm-guest.sh" "$TREE"/tests/vpn/*.py $D/www/ 2>/dev/null
cp "$TREE"/tools/vpn/* $D/www/ 2>/dev/null
cp "$TREE/esp/bin/tun_test.elf" "$TREE/esp/bin/hydra-vpnctl.elf" $D/www/ 2>/dev/null

# ---- the host side ----
host_tools() {
    # wg and openvpn from Ubuntu 26.04's packages, unpacked (not installed) for the chroot
    [ -x $R$TOOLS/x/usr/bin/wg ] && [ -x $R$TOOLS/x/usr/sbin/openvpn ] && return 0
    rm -rf $R$TOOLS; mkdir -p $R$TOOLS
    chroot $R bash -c "cd $TOOLS && apt-get download wireguard-tools openvpn liblzo2-2 libpkcs11-helper1t64 libnl-genl-3-200 libnl-3-200 libcap-ng0 liblz4-1 >/dev/null 2>&1; for d in *.deb; do dpkg -x \$d x; done"
    [ -x $R$TOOLS/x/usr/bin/wg ]
}
CR="chroot $R env LD_LIBRARY_PATH=$TOOLS/x/usr/lib/x86_64-linux-gnu"
peer_down() {
    for p in $(cat $D/peer/pids 2>/dev/null); do kill $p 2>/dev/null; done
    rm -f $D/peer/pids
    ip link del w29pwgb 2>/dev/null
    umount $R/run/netns-w28vovpn 2>/dev/null; rm -f $R/run/netns-w28vovpn
    ip link del w28vwg 2>/dev/null
    for n in w28vpeer w28vovpn w29ppeerb; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done
    # (w29-p review 4: the next phase's peer must not meet this one's: a process still in a
    # namespace keeps it, and its WireGuard interface keeps the listening port)
    for n in w28vpeer w28vovpn w29ppeerb; do
        for _ in $(seq 1 50); do [ -z "$(ip netns pids $n 2>/dev/null)" ] && break; sleep 0.1; done
        ip netns pids $n 2>/dev/null | xargs -r kill -KILL 2>/dev/null
        ip netns del $n 2>/dev/null
    done
    for _ in $(seq 1 50); do ss -Huan "sport = :$WGPORT" 2>/dev/null | grep -q . || break; sleep 0.1; done
}
# the peers' web files (a 2 MB random file and its sum for the guest)
peer_www() {
    [ -s $D/www/big.sha ] && [ -s $D/peer/www/big.bin ] && return 0
    mkdir -p $D/peer/www; echo "w28v-peer-ok" > $D/peer/www/ok; head -c 2000000 /dev/urandom > $D/peer/www/big.bin
    sha256sum < $D/peer/www/big.bin | cut -d' ' -f1 > $D/www/big.sha
}
wg_peer_up() {
    host_tools || { echo "W28V-HOST no wg tool"; return 1; }
    WG="$CR $TOOLS/x/usr/bin/wg"
    umask 077
    $WG genkey > $D/peer/host.key; $WG pubkey < $D/peer/host.key > $D/peer/host.pub
    $WG genkey > $D/peer/guest.key; $WG pubkey < $D/peer/guest.key > $D/peer/guest.pub
    umask 022
    ip netns add w28vpeer || return 1
    ip link add w28vwg type wireguard || return 1
    $WG set w28vwg listen-port $WGPORT private-key /tmp/$TAG/peer/host.key peer "$(cat $D/peer/guest.pub)" allowed-ips 10.66.0.2/32 || return 1
    ip link set w28vwg netns w28vpeer
    ip -n w28vpeer addr add 10.66.0.1/24 dev w28vwg
    ip -n w28vpeer addr add 203.0.113.80/32 dev lo
    ip -n w28vpeer link set lo up
    ip -n w28vpeer link set w28vwg mtu 1420 up
    ip -n w28vpeer route add default dev w28vwg
    peer_www
    ip netns exec w28vpeer chroot $R python3 -m http.server 8088 --bind 0.0.0.0 --directory /tmp/$TAG/peer/www >$D/peer/http.log 2>&1 &
    echo $! >> $D/peer/pids
    ip netns exec w28vpeer chroot $R python3 /tmp/$TAG/www/dnsstub.py 10.66.0.1 vpn.test=203.0.113.80 >$D/peer/dns.log 2>&1 &
    echo $! >> $D/peer/pids
    # the guest's side of the configuration (served to it; test keys of this run only)
    cat > $D/www/wg-split.conf <<EOC
[Interface]
PrivateKey = $(cat $D/peer/guest.key)
Address = 10.66.0.2/32
[Peer]
PublicKey = $(cat $D/peer/host.pub)
Endpoint = 10.0.2.2:$WGPORT
AllowedIPs = 10.66.0.0/24
PersistentKeepalive = 5
EOC
    sed -e 's#^AllowedIPs = .*#AllowedIPs = 0.0.0.0/0, ::/0#' -e 's#^Address = .*#Address = 10.66.0.2/32, fd66::2/128\nDNS = 10.66.0.1#' $D/www/wg-split.conf > $D/www/wg-full.conf
    sleep 1
    echo "W28V-HOST wg peer up on udp $WGPORT"
}
# w29-p: a second WireGuard peer (B): 10.68.0.1, 203.0.113.82 (HTTP 8090), DNS vpnb.test
wgb_peer_up() {
    host_tools || return 1
    WG="$CR $TOOLS/x/usr/bin/wg"
    umask 077
    $WG genkey > $D/peer/hostb.key; $WG pubkey < $D/peer/hostb.key > $D/peer/hostb.pub
    $WG genkey > $D/peer/guestb.key; $WG pubkey < $D/peer/guestb.key > $D/peer/guestb.pub
    umask 022
    ip netns add w29ppeerb || return 1
    ip link add w29pwgb type wireguard || return 1
    $WG set w29pwgb listen-port $((WGPORT + 1)) private-key /tmp/$TAG/peer/hostb.key peer "$(cat $D/peer/guestb.pub)" allowed-ips 10.68.0.2/32 || return 1
    ip link set w29pwgb netns w29ppeerb
    ip -n w29ppeerb addr add 10.68.0.1/24 dev w29pwgb
    ip -n w29ppeerb addr add 203.0.113.82/32 dev lo
    ip -n w29ppeerb link set lo up
    ip -n w29ppeerb link set w29pwgb mtu 1420 up
    ip -n w29ppeerb route add default dev w29pwgb
    peer_www
    ip netns exec w29ppeerb chroot $R python3 -m http.server 8090 --bind 0.0.0.0 --directory /tmp/$TAG/peer/www >$D/peer/httpb.log 2>&1 &
    echo $! >> $D/peer/pids
    ip netns exec w29ppeerb chroot $R python3 /tmp/$TAG/www/dnsstub.py 10.68.0.1 vpnb.test=203.0.113.82 >$D/peer/dnsb.log 2>&1 &
    echo $! >> $D/peer/pids
    cat > $D/www/wg-b.conf <<EOC
[Interface]
PrivateKey = $(cat $D/peer/guestb.key)
Address = 10.68.0.2/32
DNS = 10.68.0.1
[Peer]
PublicKey = $(cat $D/peer/hostb.pub)
Endpoint = 10.0.2.2:$((WGPORT + 1))
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 5
EOC
    sleep 1
    echo "W28V-HOST wg peer B up on udp $((WGPORT + 1))"
}
# w29-p: decrypted captures on the peers' interfaces, and the markers the guest uses
apps_capture() {
    head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n' > $D/www/marks
    for c in "w28vpeer w28vwg capa" "w29ppeerb w29pwgb capb" "w28vovpn tun0 capo"; do
        set -- $c
        ip netns exec $1 tcpdump -i $2 -U -s 2048 -w $D/peer/$3.pcap >$D/peer/$3.log 2>&1 &
        echo $! >> $D/peer/pids
    done
    sleep 1
}
apps_check() { # the captures after the boot: which marker was seen where
    local m; m=$(cat $D/www/marks)
    sleep 1
    for p in $(cat $D/peer/pids 2>/dev/null); do kill -INT $p 2>/dev/null; done; sleep 2
    chk() { # chk WHAT FILE MARKER yes|no
        local seen=no; grep -aq "$3" "$2" 2>/dev/null && seen=yes
        if [ "$seen" = "$4" ]; then r=PASS; else r=FAIL; fi
        echo "W28V-HOST apps $r $1 (marker $3 seen: $seen, expected: $4)" | tee -a "$OUT/vm-apps.txt"
    }
    local card=$D/card.pcap
    ls -la $card $D/peer/cap*.pcap 2>&1 | sed 's/^/W28V-HOST   | /'
    chk "the capture of the card works: the direct program's request is on the card" $card "w29pd$m" yes
    chk "tunnel A's program (HTTP + DNS) is in tunnel A" $D/peer/capa.pcap "w29pa$m" yes
    chk "tunnel A's DNS name went through tunnel A" $D/peer/capa.pcap "w29qa$m" yes
    chk "tunnel B's program is in tunnel B" $D/peer/capb.pcap "w29pb$m" yes
    chk "tunnel B's DNS name went through tunnel B" $D/peer/capb.pcap "w29qb$m" yes
    chk "the OpenVPN tunnel's program is in it" $D/peer/capo.pcap "w29po$m" yes
    for k in a b o; do
        chk "no cleartext of tunnel $k's program on the card" $card "w29p$k$m" no
    done
    chk "no cleartext of tunnel A's DNS name on the card" $card "w29qa$m" no
    chk "no cleartext of tunnel B's DNS name on the card" $card "w29qb$m" no
    chk "tunnel A's program never in tunnel B" $D/peer/capb.pcap "w29pa$m" no
    chk "tunnel A's DNS never in tunnel B" $D/peer/capb.pcap "w29qa$m" no
    chk "tunnel B's program never in tunnel A" $D/peer/capa.pcap "w29pb$m" no
    chk "tunnel B's DNS never in tunnel A" $D/peer/capa.pcap "w29qb$m" no
    chk "the direct program never in a tunnel (A)" $D/peer/capa.pcap "w29pd$m" no
    chk "the direct program never in a tunnel (B)" $D/peer/capb.pcap "w29pd$m" no
    for f in $card $D/peer/capa.pcap $D/peer/capb.pcap $D/peer/capo.pcap; do
        chk "while tunnel A was down: its program's tries nowhere ($(basename $f))" $f "w29px$m" no
        chk "while tunnel A was down: its DNS tries nowhere ($(basename $f))" $f "w29qx$m" no
        chk "the Tor tunnel's program never in cleartext ($(basename $f))" $f "w29pt$m" no
    done
    chk "the DNS stub of B never asked A's name" $D/peer/dnsb.log "w29qa$m" no
    chk "A's UDP to the LAN resolver's address went into tunnel A" $D/peer/capa.pcap "w29qz$m" yes
    chk "A's UDP to the LAN resolver's address never on the card" $card "w29qz$m" no
}
# w30-p (bug 4): peer B's decrypted traffic and its encrypted UDP, as text with times
w30_capture() {
    ip netns exec w29ppeerb tcpdump -n -tt -l -i w29pwgb > $D/peer/capb.txt 2>&1 &
    echo $! >> $D/peer/pids
    tcpdump -n -tt -l -i any udp port $((WGPORT + 1)) > $D/peer/udpb.txt 2>&1 &
    echo $! >> $D/peer/pids
    sleep 1
}
# the capture lines around each failed first connection ("bug4 run N: rc=X ... start=S end=E")
w30_check() {
    local f=$OUT/vm-$1.txt
    sed -n 's/.*bug4 run \([0-9]*\): rc=\([0-9]*\) .* start=\([0-9.]*\) end=\([0-9.]*\).*/\1 \2 \3 \4/p' "$f" | while read -r n rc s e; do
        [ "$rc" = 0 ] && continue
        echo "W28V-HOST bug4 run $n failed ($s .. $e): peer B's tunnel (decrypted), then its UDP" | tee -a "$f"
        awk -v s="$s" -v e="$e" '$1+0 >= s-2 && $1+0 <= e+1' $D/peer/capb.txt | head -40 | sed 's/^/W28V-HOST   capb: /' | tee -a "$f"
        awk -v s="$s" -v e="$e" '$1+0 >= s-2 && $1+0 <= e+1' $D/peer/udpb.txt | head -40 | sed 's/^/W28V-HOST   udpb: /' | tee -a "$f"
    done
    ip netns exec w29ppeerb $CR $TOOLS/x/usr/bin/wg show w29pwgb 2>&1 | sed 's/^/W28V-HOST   peer B: /' | tee -a "$f"
}
ovpn_server_up() {
    peer_www
    host_tools && [ -x $R$TOOLS/x/usr/sbin/openvpn ] || { echo "W28V-HOST no openvpn"; return 1; }
    P=$D/peer/pki; mkdir -p $P
    ( cd $P && O="chroot $R openssl"
      $O req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=w28v-ca -keyout /tmp/$TAG/peer/pki/ca.key -out /tmp/$TAG/peer/pki/ca.crt 2>/dev/null
      for n in server client; do
        $O req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=w28v-$n -keyout /tmp/$TAG/peer/pki/$n.key -out /tmp/$TAG/peer/pki/$n.csr 2>/dev/null
        ext=$([ $n = server ] && echo "extendedKeyUsage=serverAuth" || echo "extendedKeyUsage=clientAuth")
        echo "$ext" > $P/$n.ext
        $O x509 -req -in /tmp/$TAG/peer/pki/$n.csr -CA /tmp/$TAG/peer/pki/ca.crt -CAkey /tmp/$TAG/peer/pki/ca.key -CAcreateserial -days 2 -extfile /tmp/$TAG/peer/pki/$n.ext -out /tmp/$TAG/peer/pki/$n.crt 2>/dev/null
      done )
    ip netns add w28vovpn || return 1
    touch $R/run/netns-w28vovpn; mount --bind /run/netns/w28vovpn $R/run/netns-w28vovpn
    ip -n w28vovpn link set lo up
    ip -n w28vovpn addr add 203.0.113.81/32 dev lo
    cat > $P/server.conf <<EOC
dev tun
proto udp
local 127.0.0.1
port 1194
topology subnet
server 10.67.0.0 255.255.255.0
push "redirect-gateway def1"
push "dhcp-option DNS 10.67.0.1"
ca /tmp/$TAG/peer/pki/ca.crt
cert /tmp/$TAG/peer/pki/server.crt
key /tmp/$TAG/peer/pki/server.key
dh none
keepalive 5 30
verb 3
EOC
    ip netns exec w28vovpn $CR $TOOLS/x/usr/sbin/openvpn --config /tmp/$TAG/peer/pki/server.conf >$D/peer/ovpn.log 2>&1 &
    echo $! >> $D/peer/pids
    for i in $(seq 1 20); do ip -n w28vovpn link show tun0 >/dev/null 2>&1 && break; sleep 0.5; done
    ip netns exec w28vovpn chroot $R python3 -m http.server 8089 --bind 0.0.0.0 --directory /tmp/$TAG/peer/www >$D/peer/http2.log 2>&1 &
    echo $! >> $D/peer/pids
    ip netns exec w28vovpn chroot $R python3 /tmp/$TAG/www/dnsstub.py 10.67.0.1 ovpn.test=203.0.113.81 >$D/peer/dns2.log 2>&1 &
    echo $! >> $D/peer/pids
    # the UDP relay from the first namespace (QEMU's 10.0.2.2:$OVPORT) to the server's
    chroot $R python3 /tmp/$TAG/www/udprelay.py $OVPORT /run/netns-w28vovpn 127.0.0.1 1194 >$D/peer/relay.log 2>&1 &
    echo $! >> $D/peer/pids
    cat > $D/www/client.ovpn <<EOC
client
dev tun
proto udp
remote 10.0.2.2 $OVPORT
nobind
<ca>
$(cat $P/ca.crt)
</ca>
<cert>
$(cat $P/client.crt)
</cert>
<key>
$(cat $P/client.key)
</key>
verb 3
EOC
    sleep 1
    echo "W28V-HOST openvpn server up (udp $OVPORT relayed)"
}
trap 'peer_down; kill $HTTP 2>/dev/null; [ "${KEEP_OVERLAY:-0}" = 1 ] || rm -f $R$RUNOV; rm -rf $D' EXIT

chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" >$D/http.log 2>&1 &
HTTP=$!
if [ "${VPN_BASE:-1}" = 0 ]; then rm -f $R$BASE; fi
needs_base=0
for p in "$@"; do [ "$p" = tun ] || needs_base=1; done
if [ ! -e $R$BASE ] && [ $needs_base = 1 ] && [ "$1" != base ]; then set -- base "$@"; fi
for name in "$@"; do
    phase=${name%%:*}
    name=${name//:/-}
    peer_down
    case $phase in
        wg|wgns) wg_peer_up ;;
        w30rep) wg_peer_up; wgb_peer_up; w30_capture ;;
        w30) wg_peer_up; wgb_peer_up; ovpn_server_up; w30_capture ;;
        ovpn) ovpn_server_up ;;
        all|switch) wg_peer_up; ovpn_server_up ;;
        apps) wg_peer_up; wgb_peer_up; ovpn_server_up; apps_capture ;;
    esac
    if [ "$phase" = base ]; then
        rm -f $R$BASE
        chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 $BASE
        DISK=$BASE
    elif [ "$phase" = tun ] && [ ! -e $R$BASE ]; then
        rm -f $R$RUNOV; chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 $RUNOV
        DISK=$RUNOV
    else
        rm -f $R$RUNOV; chroot $R qemu-img create -q -f qcow2 -F qcow2 -b $BASE $RUNOV
        DISK=$RUNOV
    fi
    PCAP=; [ "$phase" = apps ] && { rm -f $D/card.pcap; PCAP="--pcap /tmp/$TAG/card.pcap"; }
    RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso timeout ${VM_TIMEOUT:-3000} python3 tools/hydra_run.py --accel kvm --smp ${SMP:-2} --mem ${MEM:-6G} --shared-host --disk $DISK --log /tmp/$TAG/vm-$name.log --wait ${VM_WAIT:-2800} --until 'Powering off|CPU EXCEPTION|KERNEL PANIC' $PCAP ${VM_HARGS:-}"
    C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-guest.sh -o /tmp/g.sh;echo hydra|sudo -S bash /tmp/g.sh $phase http://10.0.2.2:$PORT 2>&1|grep --line-buffered W28V;echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'"
    CMDS=$(printf '%q' "$C")
    if [ "$phase" = nsrestart ]; then
        # review 1, K5: the kill switch set, net-server killed (the watchdog restarts it, as
        # after a crash), then checked; three commands with pauses between them
        CA="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-guest.sh -o /tmp/g.sh;echo hydra|sudo -S bash /tmp/g.sh ksa http://10.0.2.2:$PORT 2>&1|grep --line-buffered W28V'"
        CB="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-guest.sh -o /tmp/g.sh;echo hydra|sudo -S bash /tmp/g.sh ksb http://10.0.2.2:$PORT 2>&1|grep --line-buffered W28V;echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'"
        # (review 2, V1: lx-net killed first: the new instance takes the policy net-server
        # holds, then net-server's restart gets it back from that one)
        CMDS="$(printf '%q ' "$CA" "~75" "service kill lx_net" "~20" "service kill net_server" "~25" "$CB")"
    fi
    echo "== phase $name ($(date +%T))"
    t0=$(date +%s)
    rm -f $D/vm-$name.log
    chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $CMDS > /tmp/$TAG/harness-$name.txt 2>&1"
    cp $D/vm-$name.log "$OUT/vm-$name.log" 2>/dev/null; cp $D/harness-$name.txt "$OUT/harness-$name.txt" 2>/dev/null
    for f in ovpn.log relay.log dns.log dns2.log; do [ -e $D/peer/$f ] && cp $D/peer/$f "$OUT/host-$name-$f"; done
    tr -d '\000\r' <"$OUT/vm-$name.log" | grep -a 'W28V' | grep -av 'grep --line-buffered W28V' | sed 's/.*W28V/W28V/' >"$OUT/vm-$name.txt"
    cat "$OUT/vm-$name.txt"
    if [ "$phase" = nsrestart ]; then
        # (the guest's checks only mean something if net-server really restarted)
        for l in "Terminated process PID .* for service 'lx_net'" "\[lx-net\] started: net-server's egress policy \(kill switch\) kept for its restarts" "Terminated process PID .* for service 'net_server'" "\[lx-net\] net-server restarted: the egress policy \(kill switch\) set again"; do
            if tr -d '\000\r' <"$OUT/vm-$name.log" | grep -aqE "$l"; then r=PASS; else r=FAIL; fi
            echo "W28V-HOST nsrestart $r log: $l" | tee -a "$OUT/vm-$name.txt"
        done
    fi
    [ "$phase" = apps ] && apps_check
    case $phase in w30rep|w30) w30_check "$name" ;; esac
    echo "W28V-HOST phase $name took $(($(date +%s) - t0)) s" | tee -a "$OUT/vm-$name.txt"
    grep -aE 'CPU EXCEPTION|KERNEL PANIC' "$OUT/vm-$name.log" | head -3
done
