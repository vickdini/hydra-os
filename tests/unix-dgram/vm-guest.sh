#!/bin/bash
# The guest half of tests/unix-dgram/vm-test.sh (w26-n): run as root in Hydra's Ubuntu root
# from the Hydra console; every result line starts with W26N.
#   vm-guest.sh PHASE URL     PHASE: main | after
# URL serves unixdgram.elf (and install-services.sh); file:///DIR works too (on the NUC over
# SSH: copy esp/bin/unixdgram.elf and this script to /tmp/w26n, then as root
#   bash /tmp/w26n/vm-guest.sh main file:///tmp/w26n
# nothing is installed or switched there; cups is checked when it is installed).
say() { echo "W26N $*"; }
el() { awk -v a="$(date +%s.%N)" -v b="$1" 'BEGIN{printf "%.1f", a-b}'; }
PHASE=$1 URL=$2
say "phase $PHASE"
mgr() {
    if [ -e /run/hydra-systemd/manager ] && kill -0 "$(cat /run/hydra-systemd/manager)" 2>/dev/null; then
        say "manager: running (pid $(cat /run/hydra-systemd/manager))"
    else
        say "manager: not running"
    fi
    grep -a 'notification socket' /var/log/hydra-systemd/manager.log 2>/dev/null | tail -2 | sed 's/^/W26N manager.log: /'
}
# A Type=notify unit whose script says READY=1 after 6 s: activating before, active after
notify_unit() {
    cat >/etc/systemd/system/w26n-notify.service <<'U'
[Unit]
Description=w26-n Type=notify test
[Service]
Type=notify
NotifyAccess=all
ExecStart=/bin/bash -c 'sleep 6; systemd-notify --ready --status="w26n ready"; exec sleep 3600'
U
    systemctl daemon-reload 2>&1 | sed 's/^/W26N   /'
    local t0=$(date +%s.%N)
    (systemctl start w26n-notify.service; echo "W26N notify start returned rc=$? after $(el $t0) s") &
    sleep 3
    say "notify at 3 s: $(systemctl is-active w26n-notify.service 2>&1)"
    sleep 7
    say "notify at 10 s: $(systemctl is-active w26n-notify.service 2>&1) status=$(systemctl show -p StatusText --value w26n-notify.service 2>&1)"
    wait
    systemctl --no-pager status w26n-notify.service 2>&1 | head -8 | sed 's/^/W26N   /'
    systemctl stop w26n-notify.service
    rm -f /etc/systemd/system/w26n-notify.service
}
cups_check() {
    systemctl cat cups.service >/dev/null 2>&1 || { say "cups: not installed"; return; }
    say "cups Type: $(systemctl show -p Type --value cups.service 2>&1)"
    say "cups: $(systemctl is-active cups.service 2>&1) MainPID=$(systemctl show -p MainPID --value cups.service 2>&1)"
    say "lpstat -r: $(lpstat -r 2>&1)"
    grep -a -i 'notify\|ready\|simple' /var/log/hydra-systemd/cups.service.log 2>/dev/null | tail -4 | sed 's/^/W26N cups.log: /'
    systemctl stop cups.service cups.socket 2>/dev/null
    say "cups stopped: $(systemctl is-active cups.service 2>&1)"
    local t0=$(date +%s.%N)
    (systemctl start cups.service; echo "W26N cups start returned rc=$? after $(el $t0) s, then $(systemctl is-active cups.service)") &
    for i in 1 2 3 4 5 6 7 8 9 10; do
        s=$(systemctl is-active cups.service 2>&1)
        say "cups at ${i}x0.3 s: $s"
        [ "$s" = active ] && break
        sleep 0.3
    done
    wait
    say "lpstat -r again: $(lpstat -r 2>&1)"
}
syslog_check() {
    say "/dev/log: $(ls -l /dev/log 2>&1)"
    local tgt=$(readlink -f /dev/log)
    [ -n "$tgt" ] || tgt=/dev/log
    if [ -S "$tgt" ] && python3 -c "import socket,sys;s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM);s.connect(sys.argv[1])" "$tgt" 2>/dev/null; then
        say "/dev/log: a receiver is bound already ($tgt): not replaced"
        return
    fi
    mkdir -p "$(dirname "$tgt")"
    rm -f "$tgt"
    python3 - "$tgt" >/tmp/w26n-log.txt 2>&1 <<'P' &
import socket, sys, os
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(sys.argv[1]); os.chmod(sys.argv[1], 0o666)
s.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
s.settimeout(8)
print("bound", flush=True)
for i in range(8):
    try:
        m, anc, fl, a = s.recvmsg(4096, 64)
    except socket.timeout:
        print("timeout"); break
    cred = [__import__("struct").unpack("iII", d) for (l, t, d) in anc if t == 2]
    print("got", m.decode(errors="replace"), "cred", cred, flush=True)
P
    local rp=$!
    sleep 2
    logger -t w26n "hello from logger"
    su -s /bin/sh nobody -c "logger -t w26n-nobody 'from nobody'" 2>&1 | sed 's/^/W26N   /'
    python3 -c "import syslog; syslog.openlog('w26npy'); syslog.syslog('from python syslog(3)')"
    wait $rp
    sed 's/^/W26N log receiver: /' /tmp/w26n-log.txt
    rm -f "$tgt"
}
net_check() {
    say "/sys/class/net: $(ls /sys/class/net 2>&1 | tr '\n' ' ')"
    for i in $(ls /sys/class/net 2>/dev/null); do
        d=/sys/class/net/$i
        say "$i: ifindex=$(cat $d/ifindex) mtu=$(cat $d/mtu) operstate=$(cat $d/operstate) flags=$(cat $d/flags) type=$(cat $d/type) uevent=$(tr '\n' ' ' <$d/uevent)"
        say "$i: rx_bytes=$(cat $d/statistics/rx_bytes) rx_packets=$(cat $d/statistics/rx_packets) tx_bytes=$(cat $d/statistics/tx_bytes) tx_packets=$(cat $d/statistics/tx_packets) rx_errors=$(cat $d/statistics/rx_errors) rx_dropped=$(cat $d/statistics/rx_dropped) tx_errors=$(cat $d/statistics/tx_errors) tx_dropped=$(cat $d/statistics/tx_dropped)"
    done
    curl -s -o /dev/null --max-time 10 "$URL/vm-guest.sh"
    i=$(ls /sys/class/net | grep -v '^lo$' | head -1)
    [ -n "$i" ] && say "$i after a download: rx_bytes=$(cat /sys/class/net/$i/statistics/rx_bytes) tx_bytes=$(cat /sys/class/net/$i/statistics/tx_bytes)"
    say "/proc/net/dev: $(grep "$i:" /proc/net/dev | tr -s ' ')"
    # (review 1: Linux's attribute size from both paths, one inode, the uncounted files 0;
    # a name that is no counter or no interface: the kernel's answer)
    [ -n "$i" ] && say "stat: $(stat -c '%s %i' /sys/class/net/$i/statistics/rx_bytes /sys/devices/virtual/net/$i/statistics/rx_bytes | tr '\n' ' ') rx_crc_errors=$(cat /sys/class/net/$i/statistics/rx_crc_errors) size=$(stat -c %s /sys/class/net/$i/statistics/rx_crc_errors) bogus=$(stat -c %s /sys/class/net/$i/statistics/bogus 2>&1 | cut -c1-40) noif=$(stat -c %s /sys/class/net/nosuch0/statistics/rx_bytes 2>&1 | cut -c1-50)"
    say "ip -s link (first 12):"
    ip -s link 2>&1 | head -12 | sed 's/^/W26N   /'
}
case $PHASE in
main)
    say "max_dgram_qlen: $(cat /proc/sys/net/unix/max_dgram_qlen 2>&1)"
    curl -s "$URL/unixdgram.elf" -o /tmp/unixdgram && chmod 755 /tmp/unixdgram
    (cd /tmp && timeout 300 ./unixdgram >/tmp/unixdgram.out 2>&1; echo "W26N unixdgram rc=$?")
    grep -a FAIL /tmp/unixdgram.out | sed 's/^/W26N   /'
    say "$(tail -1 /tmp/unixdgram.out)"
    su -s /bin/sh nobody -c "cd /tmp && timeout 300 ./unixdgram" >/tmp/unixdgram.nobody 2>&1
    say "as nobody: $(tail -1 /tmp/unixdgram.nobody); FAIL: $(grep -a '^FAIL' /tmp/unixdgram.nobody | cut -d: -f1 | cut -c6- | tr '\n' ' ')"
    say "python /dev/null: $(python3 -c "open('/dev/null','w').write('x'); import os; f=open('/dev/null','w'); print('ok', os.fstat(f.fileno()).st_rdev)" 2>&1)"
    say "shell >/dev/null: $(echo x >/dev/null && echo ok)"
    net_check
    syslog_check
    # (the VM test's overlay only: on a real machine its settings stay, nothing is installed)
    [ "${W26N_VM:-0}" = 1 ] && rm -f /etc/hydra/systemd-system.conf
    if [ "${W26N_VM:-0}" = 1 ] && ! dpkg-query -W -f='${Status}' cups 2>/dev/null | grep -q 'install ok installed'; then
        curl -s "$URL/install-services.sh" -o /tmp/install-services.sh
        bash /tmp/install-services.sh cups 2>&1 | tail -12 | sed 's/^/W26N   /'
    fi
    mgr
    cups_check
    notify_unit
    mgr
    ;;
after)
    sleep 20
    mgr
    say "cups after boot: $(systemctl is-active cups.service 2>&1)"
    cups_check
    notify_unit
    ;;
esac
say "phase $PHASE done"
sync
