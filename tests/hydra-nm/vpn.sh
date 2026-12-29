#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# Inside /opt/u2604 (tests/hydra-nm/integration.sh), after restart.sh: wave 29 (29-P), the
# VPN connection types of hydra-nm (WireGuard, OpenVPN) against Ubuntu's nmcli and busctl.
# hydra-nm runs with its own bus, --test-polkit deny:0:network-control (other users may
# activate, not change settings or read secrets) and a stub hydra-vpn (--vpn-tool) that
# logs its arguments and PKEXEC_UID, keeps a copy of each configuration it is given, and
# answers `status` from its own state file. The keys are random test keys made here (the
# public keys are random too: nothing ever talks to a peer); nothing is kept.
# Prints one line per check and "vpn: N passed, M failed".
cd "$T"
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "  ok   $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL $1"; [ -n "${2:-}" ] && echo "$2" | sed 's/^/       /'; }
check() { # check NAME COMMAND...
    local n=$1
    shift
    local out
    if out=$("$@" 2>&1); then ok "$n"; else bad "$n" "$out"; fi
}
export LD_LIBRARY_PATH=$T/nm/usr/lib/x86_64-linux-gnu
NMCLI="$T/nm/usr/bin/nmcli"
nm() { timeout 60 "$NMCLI" "$@"; }
chmod 711 "$T"
sed -e "s|$T/sbus|$T/vbus|" bus.conf >vbus.conf
dbus-daemon --config-file="$T/vbus.conf" --fork --nopidfile
for i in $(seq 50); do [ -S vbus ] && break; sleep 0.1; done
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$T/vbus"
NM=org.freedesktop.NetworkManager
SET=/org/freedesktop/NetworkManager/Settings
denied() { # denied ARGS...: busctl as nobody (65534), refused by polkit
    local out
    out=$(setpriv --reuid=65534 --regid=65534 --clear-groups -- timeout 30 busctl --system call --timeout=25 $NM "$@" 2>&1) && { echo "allowed: $out"; return 1; }
    grep -q 'Not authorized' <<<"$out" || { echo "$out"; return 1; }
}
opath() { awk '{print $2}' | tr -d '"'; }

# the stub hydra-vpn (hydra-nm runs it as root with a clean environment)
S=$T/vstub
mkdir -p "$S"
cat >"$S/hydra-vpn" <<STUB
#!/bin/bash
D=$S
echo "uid=\$PKEXEC_UID args=\$*" >>\$D/calls
case "\$1" in
wg | openvpn)
    case "\$2" in
    import)
        b=\$(basename "\$3")
        cp "\$3" "\$D/got-\$b"
        stat -c '%a %u' "\$3" >"\$D/mode-\$b"
        [ -e "\$D/fail-import" ] && { echo "ERROR: test import refused"; exit 1; } ;;
    credentials) cat >"\$D/cred-\$3" ;;
    forget)
        # (review 3: a forget that waits, as one would on hydra-vpn's lock)
        [ -e "\$D/slow-forget" ] && sleep 6
        # (review 4: one refusal "its VPN runs now", as hydra-vpn's exit 3)
        [ -e "\$D/refuse-forget" ] && { rm -f "\$D/refuse-forget"; echo "forget-refused \$3" >>\$D/calls; echo "hydra-vpn: \$3 is the VPN running now: not removed"; exit 3; }
        echo "forget-end \$3" >>\$D/calls ;;
    up)
        [ -e "\$D/slow" ] && sleep 3
        if [ -e "\$D/fail-up" ]; then echo "connecting \$3"; echo "ERROR: test handshake failed"; exit 3; fi
        echo "\$1 \$3" >"\$D/state"
        [ "\$1" = openvpn ] && echo "LAST=openvpn\\\\ \$3" >"\$D/vpn.conf"
        [ "\$1" = wg ] && echo "LAST=wg\\\\ \$3" >"\$D/vpn.conf"
        echo "up: \$3" ;;
    esac ;;
down) rm -f "\$D/state"; echo "VPN down" ;;
status)
    if [ -s "\$D/state" ]; then
        read -r m n <"\$D/state"
        echo "mode: \$m"
        if [ "\$m" = wg ]; then echo "interface: \$n"; else echo "interface: tun0"; fi
    else
        echo "mode: off"
    fi ;;
esac
exit 0
STUB
chmod 755 "$S/hydra-vpn"
mkdir -p "$S/wgc" "$S/ovc"
printf '# none\n' >vnets
mkdir -m 700 vconns
start_nm() {
    ./hydra-nm -v --fake-wifi vnets --dir vconns --bus "$DBUS_SYSTEM_BUS_ADDRESS" --test-polkit "deny:0:${PKX:-network-control}" \
        --vpn-tool "$S/hydra-vpn" --vpn-settings "$S/vpn.conf" --vpn-run "$T/vrun" --vpn-copies "$S/wgc" "$S/ovc" --log vlog &
    NMPID=$!
    for i in $(seq 50); do busctl --system status $NM >/dev/null 2>&1 && break; sleep 0.1; done
}
stop_nm() {
    kill $NMPID 2>/dev/null
    wait $NMPID 2>/dev/null
}
waitfor() { # waitfor COMMAND...: up to 15 s until it succeeds
    for i in $(seq 60); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done
    return 1
}
active() { nm -t -f NAME,STATE con show --active | grep -qx "$1:activated"; }
calls() { cat "$S/calls" 2>/dev/null; }
start_nm
echo "vpn (wave 29: WireGuard and OpenVPN connections, the stub hydra-vpn)"

# --- WireGuard: nmcli's import (libnm reads the wg-quick file, AddConnection2)
key() { head -c 32 /dev/urandom | base64; }
PRIV=$(key)
PUB=$(key)
PSK=$(key)
cat >wgtest.conf <<WG
[Interface]
PrivateKey = $PRIV
Address = 10.66.0.2/24
DNS = 10.66.0.1
ListenPort = 51820

[Peer]
PublicKey = $PUB
PresharedKey = $PSK
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.org:51820
PersistentKeepalive = 25
WG
check "nmcli connection import type wireguard" nm connection import type wireguard file wgtest.conf
rm -f wgtest.conf
check "nmcli con: wgtest is a wireguard connection" bash -c "$NMCLI -t -f NAME,TYPE con show | grep -qx 'wgtest:wireguard'"
SHOW=$(nm -f all connection show wgtest 2>&1)
check "show: interface name wgtest" grep -Eq '^connection.interface-name: +wgtest$' <<<"$SHOW"
check "show: listen port 51820" grep -Eq '^wireguard.listen-port: +51820$' <<<"$SHOW"
check "show: the private key hidden" grep -Eq '^wireguard.private-key: +<hidden>$' <<<"$SHOW"
check "show: ipv4 manual 10.66.0.2/24" bash -c "grep -Eq '^ipv4.method: +manual\$' <<<\"\$1\" && grep -Eq '^ipv4.addresses: +10.66.0.2/24\$' <<<\"\$1\"" _ "$SHOW"
check "show: ipv4 dns 10.66.0.1" grep -Eq '^ipv4.dns: +10.66.0.1$' <<<"$SHOW"
check "show --show-secrets (root): the private key" bash -c "$NMCLI -s -g wireguard.private-key connection show wgtest | grep -qxF '$PRIV'"
KF=$(grep -l '^type=wireguard' vconns/*.nmconnection 2>/dev/null | head -1)
check "keyfile written, mode 600" bash -c "[ -n '$KF' ] && [ \"\$(stat -c %a '$KF')\" = 600 ]"
check "keyfile: the private key and the peer" bash -c "grep -qxF 'private-key=$PRIV' '$KF' && grep -qxF '[wireguard-peer.$PUB]' '$KF' && grep -qxF 'preshared-key=$PSK' '$KF'"
check "keyfile: allowed-ips, endpoint, keepalive" bash -c "grep -qxF 'allowed-ips=0.0.0.0/0;::/0;' '$KF' && grep -qxF 'endpoint=vpn.example.org:51820' '$KF' && grep -qxF 'persistent-keepalive=25' '$KF'"
WGU=$(nm -g connection.uuid connection show wgtest)
WGP=$(busctl --system call $NM $SET $NM.Settings GetConnectionByUuid s "$WGU" | opath)
# other users: the settings without the secrets, no GetSecrets, no changes
check "nobody: GetSettings without the keys" bash -c "out=\$(setpriv --reuid=65534 --regid=65534 --clear-groups -- busctl --system call $NM '$WGP' $NM.Settings.Connection GetSettings) && echo \"\$out\" | grep -qF '$PUB' && ! echo \"\$out\" | grep -qF -e '$PRIV' -e '$PSK'"
check "nobody: GetSecrets refused" denied "$WGP" $NM.Settings.Connection GetSecrets s wireguard
check "nobody: Delete refused" denied "$WGP" $NM.Settings.Connection Delete
check "nobody: Update refused" denied "$WGP" $NM.Settings.Connection Update 'a{sa{sv}}' 1 connection 2 id s wgtest type s wireguard
check "wgtest still there" bash -c "$NMCLI -t -f NAME con show | grep -qx wgtest"

# --- activation: hydra-vpn wg import DIR/wgtest.conf, wg up wgtest
: >"$S/calls"
check "nmcli connection up wgtest" nm connection up wgtest
check "wgtest active" active wgtest
check "hydra-vpn calls: wg import FILE, wg up wgtest (PKEXEC_UID=0)" bash -c "
    [ \$(wc -l <'$S/calls') = 2 ] && sed -n 1p '$S/calls' | grep -Eqx 'uid=0 args=wg import $T/vrun/job\.[A-Za-z0-9]+/nm-wgtest\.conf' &&
    sed -n 2p '$S/calls' | grep -qx 'uid=0 args=wg up nm-wgtest'"
check "the wg-quick file: mode 600, root's" grep -qx '600 0' "$S/mode-nm-wgtest.conf"
check "the wg-quick file: hydra-nm's header for this connection first (review 1)" bash -c "[ \"\$(head -n 1 '$S/got-nm-wgtest.conf')\" = '# written by hydra-nm for connection $WGU' ]"
check "the wg-quick file: [Interface]" bash -c "grep -qxF 'PrivateKey = $PRIV' '$S/got-nm-wgtest.conf' && grep -qx 'Address = 10.66.0.2/24' '$S/got-nm-wgtest.conf' && grep -qx 'DNS = 10.66.0.1' '$S/got-nm-wgtest.conf' && grep -qx 'ListenPort = 51820' '$S/got-nm-wgtest.conf'"
check "the wg-quick file: [Peer]" bash -c "grep -qxF 'PublicKey = $PUB' '$S/got-nm-wgtest.conf' && grep -qxF 'PresharedKey = $PSK' '$S/got-nm-wgtest.conf' && grep -qx 'AllowedIPs = 0.0.0.0/0,::/0' '$S/got-nm-wgtest.conf' && grep -qx 'Endpoint = vpn.example.org:51820' '$S/got-nm-wgtest.conf' && grep -qx 'PersistentKeepalive = 25' '$S/got-nm-wgtest.conf'"
check "the job directory removed" bash -c "[ -z \"\$(ls -A '$T/vrun')\" ]"
check "vpn_run: root's, 0711" bash -c "[ \"\$(stat -c '%a %u' '$T/vrun')\" = '711 0' ]"
: >"$S/calls"
check "nmcli connection down wgtest" nm connection down wgtest
check "hydra-vpn down" bash -c "grep -qx 'uid=0 args=down' '$S/calls'"
check "wgtest no longer active" bash -c "! $NMCLI -t -f NAME con show --active | grep -qx wgtest"

# not blocking: hydra-nm answers while hydra-vpn runs
touch "$S/slow"
AP=$(busctl --system call $NM /org/freedesktop/NetworkManager $NM ActivateConnection ooo "$WGP" / / | opath)
t0=$(date +%s%N)
check "while hydra-vpn runs: activating (1)" bash -c "busctl --system get-property $NM '$AP' $NM.Connection.Active State | grep -qx 'u 1'"
check "while hydra-vpn runs: the daemon answers at once" bash -c "busctl --system get-property $NM /org/freedesktop/NetworkManager $NM Version >/dev/null && [ \$(( (\$(date +%s%N) - $t0) / 1000000 )) -lt 1500 ]"
check "a second activation while busy reuses it" bash -c "[ \"\$(busctl --system call $NM /org/freedesktop/NetworkManager $NM ActivateConnection ooo '$WGP' / / | awk '{print \$2}' | tr -d '\"')\" = '$AP' ]"
check "after hydra-vpn: activated (2)" waitfor bash -c "busctl --system get-property $NM '$AP' $NM.Connection.Active State | grep -qx 'u 2'"
check "Vpn property false for WireGuard (a device connection in NetworkManager)" bash -c "busctl --system get-property $NM '$AP' $NM.Connection.Active Vpn | grep -qx 'b false'"
rm -f "$S/slow"
nm connection down wgtest >/dev/null 2>&1

# failing hydra-vpn: the activation fails, the reason and its last lines in the log
touch "$S/fail-up"
check "nmcli connection up fails when hydra-vpn up fails" bash -c "! timeout 60 $NMCLI connection up wgtest"
check "log: hydra-vpn's exit and last line" grep -q 'hydra-vpn wg up failed (exit 3).*ERROR: test handshake failed' vlog
check "failed: not active" bash -c "! $NMCLI -t -f NAME con show --active | grep -qx wgtest"
rm -f "$S/fail-up"
check "hydra-nm still running" kill -0 $NMPID

# a name hydra-vpn cannot take: refused with a clear error, hydra-vpn not run
printf '[Interface]\nPrivateKey = %s\nAddress = 10.67.0.2/24\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.67.0.0/24\nEndpoint = office.example.org:51820\n' \
    "$(key)" "$(key)" >office.conf
check "import office.conf" nm connection import type wireguard file office.conf
rm -f office.conf
check "nmcli connection modify: no interface name, id 'Office VPN'" nm connection modify office connection.interface-name "" connection.id "Office VPN"
: >"$S/calls"
urc=0
OUT=$(nm connection up "Office VPN" 2>&1) || urc=$?
check "bad name refused (nmcli fails)" bash -c "[ $urc != 0 ]"
check "bad name: the error says why" grep -q "'Office VPN' cannot name a VPN on Hydra" <<<"$OUT"
check "bad name: hydra-vpn not run" bash -c "[ ! -s '$S/calls' ]"
check "nmcli connection modify: a 13-character interface name" nm connection modify "Office VPN" connection.interface-name office1234567
OUT=$(nm connection up "Office VPN" 2>&1) && urc=0 || urc=$?
check "13 characters refused (nm- and the name must fit 15)" bash -c "[ $urc != 0 ] && grep -q '1-12 letters' <<<\"\$1\" && [ ! -s '$S/calls' ]" _ "$OUT"
check "nmcli connection modify: an interface name" nm connection modify "Office VPN" connection.interface-name office
check "with an interface name: up" nm connection up "Office VPN"
check "hydra-vpn wg up office" grep -qx 'uid=0 args=wg up nm-office' "$S/calls"
nm connection down "Office VPN" >/dev/null 2>&1
check "nmcli connection delete" nm connection delete "Office VPN"

# --- OpenVPN (no NetworkManager-openvpn plugin here: nmcli connection add type vpn)
check "nmcli connection add type vpn vpn-type openvpn" nm connection add type vpn con-name ovtest vpn-type openvpn \
    vpn.data "remote=vpn.example.org:1194, connection-type=password-tls, ca=/etc/hydra/test/ca.pem, cert=/etc/hydra/test/me.pem, key=/etc/hydra/test/me.key, cipher=AES-256-GCM, username=alice, password-flags=0" \
    vpn.secrets "password=test-only-pw"
check "show: vpn.service-type openvpn" bash -c "$NMCLI -g vpn.service-type connection show ovtest | grep -qx org.freedesktop.NetworkManager.openvpn"
check "show: the password hidden" bash -c "! $NMCLI -f all connection show ovtest | grep -q test-only-pw"
KO=$(grep -l '^service-type=org.freedesktop.NetworkManager.openvpn' vconns/*.nmconnection 2>/dev/null | head -1)
check "openvpn keyfile, mode 600, the password in [vpn-secrets]" bash -c "[ -n '$KO' ] && [ \"\$(stat -c %a '$KO')\" = 600 ] && grep -qx '\[vpn-secrets\]' '$KO' && grep -qx 'password=test-only-pw' '$KO'"
OVU=$(nm -g connection.uuid connection show ovtest)
OVP=$(busctl --system call $NM $SET $NM.Settings GetConnectionByUuid s "$OVU" | opath)
check "nobody: GetSettings without the password" bash -c "out=\$(setpriv --reuid=65534 --regid=65534 --clear-groups -- busctl --system call $NM '$OVP' $NM.Settings.Connection GetSettings) && echo \"\$out\" | grep -q vpn.example.org && ! echo \"\$out\" | grep -q test-only-pw"
check "nobody: GetSecrets refused (openvpn)" denied "$OVP" $NM.Settings.Connection GetSecrets s vpn
: >"$S/calls"
check "nmcli connection up ovtest" nm connection up ovtest
check "ovtest active" active ovtest
check "hydra-vpn calls: openvpn import, credentials, up (PKEXEC_UID=0)" bash -c "
    [ \$(wc -l <'$S/calls') = 3 ] && sed -n 1p '$S/calls' | grep -Eqx 'uid=0 args=openvpn import $T/vrun/job\.[A-Za-z0-9]+/nm-ovtest\.ovpn' &&
    sed -n 2p '$S/calls' | grep -qx 'uid=0 args=openvpn credentials nm-ovtest' && sed -n 3p '$S/calls' | grep -qx 'uid=0 args=openvpn up nm-ovtest'"
check "credentials on stdin: user, password" bash -c "[ \"\$(cat '$S/cred-nm-ovtest')\" = \"\$(printf 'alice\ntest-only-pw')\" ]"
G=$S/got-nm-ovtest.ovpn
check "the .ovpn: mode 600" grep -qx '600 0' "$S/mode-nm-ovtest.ovpn"
check "the .ovpn: client, dev tun, remote" bash -c "grep -qx client '$G' && grep -qx 'dev tun' '$G' && grep -qx 'remote vpn.example.org 1194' '$G'"
check "the .ovpn: ca, cert, key, cipher, auth-user-pass" bash -c "grep -qx 'ca \"/etc/hydra/test/ca.pem\"' '$G' && grep -qx 'cert \"/etc/hydra/test/me.pem\"' '$G' && grep -qx 'key \"/etc/hydra/test/me.key\"' '$G' && grep -q '^cipher AES-256-GCM' '$G' && grep -qx 'auth-user-pass' '$G'"
check "the .ovpn: no password in it" bash -c "! grep -q test-only-pw '$G'"
: >"$S/calls"
check "nmcli connection down ovtest" nm connection down ovtest
check "hydra-vpn down (ovtest)" grep -qx 'uid=0 args=down' "$S/calls"

# review 1 (bug 1): a VPN reroutes every user: activating one needs settings.modify.system
: >"$S/calls"
check "nobody: ActivateConnection of a VPN refused (network-control alone is not enough)" denied /org/freedesktop/NetworkManager $NM ActivateConnection ooo "$OVP" / /
check "refused: hydra-vpn not run" bash -c "[ ! -s '$S/calls' ]"
# other users allowed modify.system: PKEXEC_UID is the activating caller's, the .ovpn is theirs
stop_nm
PKX=network-control,settings.modify.system start_nm
OVP=$(busctl --system call $NM $SET $NM.Settings GetConnectionByUuid s "$OVU" | opath)
check "nobody: ActivateConnection (modify.system allowed)" bash -c "setpriv --reuid=65534 --regid=65534 --clear-groups -- busctl --system call $NM /org/freedesktop/NetworkManager $NM ActivateConnection ooo '$OVP' / /"
check "nobody's activation: activated" waitfor active ovtest
check "nobody's activation: PKEXEC_UID=65534" bash -c "grep -qx 'uid=65534 args=openvpn up nm-ovtest' '$S/calls' && ! grep -v 'args=status\$' '$S/calls' | grep -q '^uid=0'"
check "nobody's activation: the .ovpn is 65534's, mode 600" grep -qx '600 65534' "$S/mode-nm-ovtest.ovpn"
nm connection down ovtest >/dev/null 2>&1
stop_nm
start_nm
OVP=$(busctl --system call $NM $SET $NM.Settings GetConnectionByUuid s "$OVU" | opath)
WGP=$(busctl --system call $NM $SET $NM.Settings GetConnectionByUuid s "$WGU" | opath)
# review 2 (2): a running VPN's end changes every user's path too
AP=$(busctl --system call $NM /org/freedesktop/NetworkManager $NM ActivateConnection ooo "$OVP" / / | opath)
check "root: ovtest active again" waitfor active ovtest
check "nobody: DeactivateConnection of the VPN refused (modify.system)" denied /org/freedesktop/NetworkManager $NM DeactivateConnection o "$AP"
check "nobody: Delete of the running VPN refused" denied "$OVP" $NM.Settings.Connection Delete
check "still active" active ovtest
nm connection down ovtest >/dev/null 2>&1
check "nobody: AddConnection refused" denied $SET $NM.Settings AddConnection 'a{sa{sv}}' 2 connection 3 id s x type s wireguard interface-name s wgx wireguard 1 private-key s "$(key)"
check "a vpn service other than openvpn refused" bash -c "busctl --system call $NM $SET $NM.Settings AddConnection 'a{sa{sv}}' 2 connection 2 id s pptp type s vpn vpn 1 service-type s org.freedesktop.NetworkManager.pptp 2>&1 | grep -qi openvpn"
check "a vpn.data line break refused" bash -c "! busctl --system call $NM $SET $NM.Settings AddConnection 'a{sa{sv}}' 2 connection 2 id s inj type s vpn vpn 2 service-type s org.freedesktop.NetworkManager.openvpn data 'a{ss}' 2 remote 'h.example.org' cipher \"\$(printf 'AES\nscript-security 2')\""

# --- hydra-vpn status at start: a tunnel hydra-vpn runs by itself is shown as active
stop_nm
echo "wg nm-wgtest" >"$S/state"
start_nm
check "restart: wgtest shown as active (hydra-vpn status)" waitfor active wgtest
check "log: shown as active" grep -q 'wgtest: hydra-vpn runs nm-wgtest (wg): shown as active' vlog

# --- deleting: the keyfile goes, and hydra-vpn's copy (review 2, 1)
: >"$S/calls"
check "nmcli connection delete wgtest" nm connection delete wgtest
check "the wireguard keyfile removed" bash -c "[ ! -e '$KF' ]"
check "hydra-vpn wg forget nm-wgtest UUID (after its down)" waitfor bash -c "grep -n 'args=down' '$S/calls' | head -1 | cut -d: -f1 | { read d; f=\$(grep -nx 'uid=0 args=wg forget nm-wgtest $WGU' '$S/calls' | cut -d: -f1); [ -n \"\$f\" ] && [ \"\$f\" -gt \"\${d:-0}\" ]; }"
check "nmcli connection delete ovtest" nm connection delete ovtest
check "the openvpn keyfile removed" bash -c "[ ! -e '$KO' ]"
check "hydra-vpn openvpn forget nm-ovtest UUID" waitfor grep -qx "uid=0 args=openvpn forget nm-ovtest $OVU" "$S/calls"
# the same name again, a new connection: it activates (its own header)
printf '[Interface]\nPrivateKey = %s\nAddress = 10.66.0.2/24\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n' "$(key)" "$(key)" >wgtest.conf
check "import wgtest again (a new connection of the same name)" nm connection import type wireguard file wgtest.conf
rm -f wgtest.conf
WGU2=$(nm -g connection.uuid connection show wgtest)
: >"$S/calls"
check "the new wgtest activates" nm connection up wgtest
check "  hydra-vpn wg up nm-wgtest, the header of the new uuid" bash -c "grep -qx 'uid=0 args=wg up nm-wgtest' '$S/calls' && [ \"\$(head -n 1 '$S/got-nm-wgtest.conf')\" = '# written by hydra-nm for connection $WGU2' ] && [ '$WGU2' != '$WGU' ]"
# a rename: the copy under the old name goes
: >"$S/calls"
nm connection down wgtest >/dev/null 2>&1
check "rename wgtest's interface to wgren" nm connection modify wgtest connection.interface-name wgren
check "hydra-vpn wg forget nm-wgtest (the old name) after the rename" waitfor grep -qx "uid=0 args=wg forget nm-wgtest $WGU2" "$S/calls"
check "nmcli connection delete (renamed)" nm connection delete wgtest
check "hydra-vpn wg forget nm-wgren" waitfor grep -qx "uid=0 args=wg forget nm-wgren $WGU2" "$S/calls"

# --- review 3 (1): a forget waiting for hydra-vpn's lock holds up no down and no up
mkwg() {
    printf '[Interface]\nPrivateKey = %s\nAddress = 10.66.0.2/24\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n' "$(key)" "$(key)" >"$1.conf"
    nm connection import type wireguard file "$1.conf" >/dev/null
    rm -f "$1.conf"
}
notactive() { ! "$NMCLI" -t -f NAME con show --active | grep -qx "$1"; }
mkwg r3a
mkwg r3del
check "R3-1: r3a up" nm connection up r3a
touch "$S/slow-forget"
: >"$S/calls"
check "R3-1: delete r3del (its forget waits 6 s)" nm connection delete r3del
check "R3-1:   its forget runs" waitfor grep -q 'args=wg forget nm-r3del ' "$S/calls"
check "R3-1: r3a deactivated meanwhile: hydra-vpn down runs before that forget ends" bash -c "timeout 20 '$NMCLI' connection down r3a >/dev/null && grep -qx 'uid=0 args=down' '$S/calls' && ! grep -q 'forget-end nm-r3del\$' '$S/calls'"
check "R3-1:   r3a not active" notactive r3a
check "R3-1:   the forget ends" waitfor grep -qx 'forget-end nm-r3del' "$S/calls"
mkwg r3del2
check "R3-1: delete r3del2 (its forget waits 6 s)" nm connection delete r3del2
check "R3-1:   its forget runs" waitfor grep -q 'args=wg forget nm-r3del2 ' "$S/calls"
check "R3-1: r3a activated meanwhile: not busy, up before that forget ends" bash -c "timeout 20 '$NMCLI' connection up r3a >/dev/null && grep -qx 'uid=0 args=wg up nm-r3a' '$S/calls' && ! grep -q 'forget-end nm-r3del2' '$S/calls'"
check "R3-1:   the forget ends" waitfor grep -qx 'forget-end nm-r3del2' "$S/calls"
rm -f "$S/slow-forget"
# (4) the connected VPN's kept name cannot change
OUT=$(nm connection modify r3a connection.interface-name r3b 2>&1)
check "R3-4: renaming the connected r3a refused (disconnect first)" bash -c "[ $? != 0 ] && grep -q 'disconnect it first' <<<\"\$1\"" _ "$OUT"
check "R3-4:   its interface name unchanged, still active" bash -c "[ \"\$('$NMCLI' -g connection.interface-name connection show r3a)\" = r3a ] && '$NMCLI' -t -f NAME con show --active | grep -qx r3a"
nm connection down r3a >/dev/null 2>&1
check "R3-4: renaming it once down works" nm connection modify r3a connection.interface-name r3b
# (5) two connections of one kept name: the copy's owner, else every user's connection, wins
mkwg r3sys
mkwg r3priv
check "R3-5: a private connection (root's) named like r3sys" nm connection modify r3priv connection.interface-name r3sys connection.permissions user:root
SYSU=$(nm -g connection.uuid connection show r3sys)
PRIVU=$(nm -g connection.uuid connection show r3priv)
OUT=$(nm connection up r3priv 2>&1)
check "R3-5: no copy yet: the private one gives way (root is told which)" bash -c "grep -q \"both name the VPN nm-r3sys\" <<<\"\$1\" && grep -q r3sys <<<\"\$1\"" _ "$OUT"
check "R3-5: no copy yet: every user's r3sys activates" nm connection up r3sys
nm connection down r3sys >/dev/null 2>&1
echo "# written by hydra-nm for connection $PRIVU" >"$S/wgc/nm-r3sys.conf"
OUT=$(nm connection up r3sys 2>&1)
check "R3-5: the copy is r3priv's: r3sys refused, r3priv named to root" bash -c "grep -q \"'r3priv'\" <<<\"\$1\"" _ "$OUT"
stop_nm
PKX=network-control,settings.modify.system start_nm
SYSP=$(busctl --system call $NM $SET $NM.Settings GetConnectionByUuid s "$SYSU" | opath)
OUT=$(setpriv --reuid=65534 --regid=65534 --clear-groups -- busctl --system call $NM /org/freedesktop/NetworkManager $NM ActivateConnection ooo "$SYSP" / / 2>&1)
check "R3-5: nobody activating r3sys: refused, root's private connection not named" bash -c "grep -q 'another connection already names the VPN nm-r3sys' <<<\"\$1\" && ! grep -q r3priv <<<\"\$1\"" _ "$OUT"
stop_nm
start_nm
# review 4 (4): the copy's owner counts only while it still gives that name
check "R4-4: r3priv renamed (r3p2): its old copy no longer blocks r3sys" bash -c "timeout 60 '$NMCLI' connection modify r3priv connection.interface-name r3p2 && timeout 60 '$NMCLI' connection up r3sys"
nm connection down r3sys >/dev/null 2>&1
check "R4-4:   r3priv named r3sys again" nm connection modify r3priv connection.interface-name r3sys
echo "# written by hydra-nm for connection $SYSU" >"$S/wgc/nm-r3sys.conf"
check "R3-5: the copy is r3sys's: r3sys activates" nm connection up r3sys
nm connection down r3sys >/dev/null 2>&1
check "R3-5:   and r3priv gives way" bash -c "! timeout 60 '$NMCLI' connection up r3priv >/dev/null 2>&1"
# review 4 (2): a forget refused (its VPN runs) while a VPN change ends is retried at once
mkwg r4d
touch "$S/slow-forget" "$S/refuse-forget"
: >"$S/calls"
check "R4-2: delete r4d (its forget waits 6 s, then is refused once)" nm connection delete r4d
check "R4-2:   its forget runs" waitfor grep -q 'args=wg forget nm-r4d ' "$S/calls"
check "R4-2: r3a up and down while it runs" bash -c "timeout 20 '$NMCLI' connection up r3a >/dev/null && timeout 20 '$NMCLI' connection down r3a >/dev/null"
check "R4-2:   refused once" waitfor grep -qx 'forget-refused nm-r4d' "$S/calls"
rm -f "$S/slow-forget"
check "R4-2:   tried again without another VPN change" waitfor bash -c "[ \$(grep -c 'args=wg forget nm-r4d ' '$S/calls') = 2 ] && grep -qx 'forget-end nm-r4d' '$S/calls'"
# review 4 (3): a queued removal is dropped when the connection gives that name again
mkwg r4z
mkwg r4b
touch "$S/slow-forget"
: >"$S/calls"
check "R4-3: delete r4z (its forget waits 6 s: the next ones queue)" nm connection delete r4z
check "R4-3:   its forget runs" waitfor grep -q 'args=wg forget nm-r4z ' "$S/calls"
check "R4-3: r4b renamed r4c and back while it runs" bash -c "timeout 20 '$NMCLI' connection modify r4b connection.interface-name r4c && timeout 20 '$NMCLI' connection modify r4b connection.interface-name r4b"
rm -f "$S/slow-forget"
check "R4-3:   the old name's forget (nm-r4c) runs" waitfor grep -q 'args=wg forget nm-r4c ' "$S/calls"
check "R4-3:   nm-r4b's (the live name's) was dropped, never run" bash -c "sleep 2; ! grep -q 'args=wg forget nm-r4b ' '$S/calls' && grep -q 'queued removal of nm-r4b dropped' vlog"
# review 5 (1): a forget refused (its VPN runs) while the connection is renamed back to that
# name is dropped, not queued again
mkwg r5x
touch "$S/slow-forget" "$S/refuse-forget"
: >"$S/calls"
check "R5-1: rename r5x to r5y (the forget of nm-r5x waits 6 s, then is refused once)" nm connection modify r5x connection.interface-name r5y
check "R5-1:   its forget runs" waitfor grep -q 'args=wg forget nm-r5x ' "$S/calls"
check "R5-1: renamed back to r5x while it runs" nm connection modify r5x connection.interface-name r5x
check "R5-1:   refused once" waitfor grep -qx 'forget-refused nm-r5x' "$S/calls"
rm -f "$S/slow-forget"
check "R5-1:   dropped (log), not run again after a VPN change" bash -c "waitfor() { for i in \$(seq 60); do \"\$@\" >/dev/null 2>&1 && return 0; sleep 0.25; done; return 1; }; waitfor grep -q 'forget nm-r5x dropped: the connection names it again' vlog && timeout 20 '$NMCLI' connection up r3a >/dev/null && timeout 20 '$NMCLI' connection down r3a >/dev/null && sleep 2 && [ \$(grep -c 'args=wg forget nm-r5x ' '$S/calls') = 1 ]"
for c in r3a r3sys r3priv r4b r5x; do nm connection delete $c >/dev/null 2>&1; done
rm -f "$S/wgc/nm-r3sys.conf"
check "hydra-nm still running (end)" kill -0 $NMPID
stop_nm
echo "vpn: $pass passed, $fail failed"
if [ $fail != 0 ]; then
    echo "--- hydra-vpn stub calls"
    calls
    echo "--- hydra-nm log (tail)"
    tail -40 vlog
    exit 1
fi
