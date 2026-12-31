#!/bin/bash
# VM test of suspend to RAM (w26-p; docs/sleep-power.md). QEMU q35 with S3 offered
# (-global ICH9-LPC.disable_s3=0), the pool on AHCI, an e1000, xHCI with a USB keyboard,
# tablet and a USB stick; QMP's system_wakeup wakes the guest. One VM at a time (vmslot);
# an overlay of the pool, deleted at the end. Run as root in WSL with the tree built
# (dist/x86_64/kernel.iso):
#   bash tests/sleep/vm-sleep.sh [MODE...]        (default: shell fault kde)
# Modes:
#   shell   the Hydra shell: `suspend nos3` (everything but S3), then CYCLES (5) cycles of
#           `suspend` + system_wakeup; after each: a file written and synced on the pool,
#           `ping 10.0.2.2`, the USB stick listed (`usbdisk list`), typing (the USB keyboard)
#   fault   the Hydra shell: `suspend fail=ahci_driver` (the driver refuses: the sleep is
#           given up, everything runs on), `suspend fail=usb_driver` (a second driver),
#           `suspend flushfail=ahci_driver` (a disk's cache flush fails: given up too),
#           `slowsuspend=ahci_driver:4000` (a late answer within the limit: sleeps) and
#           `:30000` (past it: given up, the driver resumed late), then one good cycle
#   clock   the Hydra shell: tests/sleep/w26p-clock (static) arms wall-clock and boot-time
#           timers 45 s ahead; the guest sleeps 30 s (WAKE_DELAY); each must fire at its
#           wall time (late_ms within 2 s), the CANCEL_ON_SET timerfd gets ECANCELED, the
#           monotonic one fires ~30 s late (it does not count the sleep)
#   iommu   the shell mode's cycles (2) with QEMU's VT-d IOMMU (DMA remapping on: the
#           IOMMU's tables are set again at the wake)
#   kde     SDDM login into KDE; CYCLES cycles, alternately from KDE (login1 Suspend from the
#           session, as KDE's Sleep entry) and `systemctl suspend` (root, from the console);
#           after each: the screen redrew (a screendump that is not one colour), keyboard and
#           tablet events reach /dev/input, a file write + sync, ping, the stick in lsblk;
#           logind's PrepareForSleep and the screen locker's delay lock
#   rtc     (w27-a) the Hydra shell: 2 cycles of `suspend rtcwake=6`: no system_wakeup, the
#           battery clock's alarm must wake the guest ("woken by the RTC alarm"), then the
#           shell's checks; then hydra-sleep-test (tools/remote/root/usr/local/sbin) end to
#           end from the Linux side: `hydra-sleep-test 6 --check 10` must PASS
#   w30pool (w30-n) a Linux program writes+syncs a pool file through 2 cycles (the 2nd
#           with the disk's suspend 4 s late: syncs while held); each cycle's pool hold
#           and release logged, the release's TXG = the hold's + 1 (2nd: >= 1 sync waited)
#   w30hold (w30-n review 1) a sleep given up while its pool commit is slow: no hold
#           left; a stuck hold (keephold) ended and committed by a power-off
#   w30late (w30-n review 3) the late higher-half path (--high late): a shared mapping's
#           last unmap during a hold whose intent log is full (a dd writer meanwhile): its
#           write-back waits for the release and must reach the pool (checked after a
#           power-off, in a second boot)
#   w28net  (w28-f) the network across a sleep: (a) a sleep with Linux programs asking
#           net-server all the time (ip link, /proc/net/dev for 25 s, through the sleep; ping)
#           and the disk driver's suspend 4 s late (slowsuspend=ahci_driver:4000, so the
#           network drivers stay suspended a while): no service call to a suspended driver
#           may hold the system (no hand-off expiry, no "hand-off call ... took N ms" of a
#           second or more, no driver waiting for the wake inside a hand-off), and the test
#           must have happened (a 4-6 s disk suspend, the Linux loop ran 15 s or more);
#           (b) `suspend rxdead=net_driver` on an idle machine (no checks, no Linux traffic
#           after the wake): the e1000 receives nothing (its filter shut, the NUC's dead
#           receive path); net-server's wake probe (ARP for the gateway each second) gives
#           the watchdog its frames out: it must see it, re-init the adapter, and the path
#           comes back; then the usual checks. NIC=e1000e: the 82574 model (default e1000,
#           the 82540).
#   w28kill (w28-f) `killwait hold 70` (tests/linux/killwait_test.c: 20 parents waiting
#           for blocked children) across two sleeps: every child is killed after the
#           wakes (none over before them); every parent must see it at once ("KILLWAIT
#           PASS"); and the drivers' lines are in dmesg.
#   w29net  (w29-n) w28net's (b) with a second network card present (QEMU usb-net on a dead
#           hub: usb0 up after each wake, DHCP without a lease, as the NUC's Wi-Fi), then a
#           replug (QMP set_link off/on 4 s after a rxdead wake): the replug's re-init must
#           bring the path back before the watchdog; lsusb with a USB hub, keyboard and mouse
#   net     (w27-a) the display check's safety net, through hydra-sleep-test: `--fail once`
#           (the first check fails: one re-init, then OK: PASS), then `--fail always` (still
#           failing after the re-init: the machine must restart: a second boot)
# Results: scratch/w26p/vm-MODE.log (serial), vm-MODE.txt (the W26P lines) and the summary.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -dc a-z0-9)sleep
D=$R/tmp/$TAG
PORT=${PORT:-18960}
CYCLES=${CYCLES:-5}
OUT=$TREE/scratch/w26p
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- shell fault kde
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R/mnt/e
mountpoint -q $R/mnt/e || mount --bind /mnt/e $R/mnt/e
rm -rf $D
mkdir -p $D/www
cp "${ISO:-$TREE/dist/x86_64/kernel.iso}" $D/kernel.iso # (w28-f: ISO= another build, e.g. the base for a before/after)
cp "$TREE/tests/sleep/vm-guest.sh" $D/www/
cp "$TREE/tools/remote/root/usr/local/sbin/hydra-sleep-test" $D/www/ # w27-a
gcc -O2 -static -o $D/www/w30n-mmap "$TREE/tests/sleep/w30n-mmap.c" || echo "w30n-mmap not built"
gcc -O2 -static -pthread -o $D/www/w26p-clock "$TREE/tests/sleep/w26p-clock.c" -lrt || echo "w26p-clock not built"
WAKE_DELAY=${WAKE_DELAY:-3}
chroot $R qemu-img create -q -f raw /tmp/$TAG/stick.img 64M
[ "${KEEP_OVERLAY:-0}" = 1 ] && [ -e $R/root/pool/$TAG.qcow2 ] ||
    { rm -f $R/root/pool/$TAG.qcow2; chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2; }
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" >$D/http.log 2>&1 &
HTTP=$!
VM=
cleanup() {
    [ -n "$VM" ] && kill $VM 2>/dev/null
    kill $HTTP 2>/dev/null
    [ -n "$STAMPER" ] && { pkill -P $STAMPER; kill $STAMPER; } 2>/dev/null
    [ "${KEEP_OVERLAY:-0}" = 1 ] || rm -f $R/root/pool/$TAG.qcow2
    rm -rf $D
}
trap cleanup EXIT
EXTRA="-global ICH9-LPC.disable_s3=0 -drive if=none,id=stick,format=raw,file=/tmp/$TAG/stick.img -device usb-storage,bus=xhci.0,drive=stick"

# ---- the VM, driven by control files (tools/hydra_run.py --control) ----
LOG=
N=0
start_vm() { # $1 name, $2 extra hydra_run arguments
    LOG=$D/vm-$1.log
    rm -rf $D/ctl
    mkdir -p $D/ctl
    local run="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$EXTRA' timeout 3000 python3 tools/hydra_run.py --accel kvm --smp 2 --mem 4G --machine q35 --disk-bus ahci --usb --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm-$1.log --control /tmp/$TAG/ctl --wait 900 $2"
    chroot $R /usr/local/bin/vmslot /bin/bash -c "$run" >$D/harness-$1.txt 2>&1 &
    VM=$!
    # The serial lines with the host's clock (the times around the sleep)
    (
        for _ in $(seq 100); do [ -e $LOG ] && break; sleep 0.2; done
        exec tail -n +1 -F $LOG 2>/dev/null | while IFS= read -r l; do l=${l//$'\r'/}; echo "$(date +%s.%3N) ${l//$'\000'/}"; done
    ) >$OUT/vm-$1.stamps &
    STAMPER=$!
}
step() { # the arguments: one control step each; waits until done (60 s), prints .out
    N=$((N + 1))
    local f=$D/ctl/$(printf %04d $N)
    printf '%s\n' "$@" >$f.tmp
    mv $f.tmp $f.cmd
    for _ in $(seq 600); do
        [ -e $f.done ] && { cat $f.out 2>/dev/null; return 0; }
        kill -0 $VM 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}
size() { stat -c %s $LOG 2>/dev/null || echo 0; }
since() { tail -c +$(($1 + 1)) $LOG 2>/dev/null | tr -d '\000\r'; }
wait_log() { # $1 pattern (grep -E), $2 seconds, $3 offset: 0 when seen
    local end=$((SECONDS + $2))
    while [ $SECONDS -lt $end ]; do
        since $3 | grep -aqE "$1" && return 0
        kill -0 $VM 2>/dev/null || return 1
        sleep 0.25
    done
    return 1
}
qstatus() { step '?{"execute":"query-status"}' | grep -o "'status': '[a-z-]*'" | cut -d"'" -f4; }
now_ms() { date +%s%3N; }
W() { echo "W26P $*" | tee -a $SUMMARY; }

# Waits for the guest to be in S3, then wakes it after 3 s; prints the host's measures.
wake_after_sleep() { # $1 ms when the suspend was asked
    local t_s=0 st
    for _ in $(seq 240); do
        st=$(qstatus)
        [ "$st" = suspended ] && { t_s=$(now_ms); break; }
        sleep 0.25
    done
    [ $t_s = 0 ] && { W "  guest never reached S3 (status $st)"; return 1; }
    sleep $WAKE_DELAY
    local t_w=$(now_ms)
    step '?{"execute":"system_wakeup"}' >/dev/null
    echo "$((t_s - $1)) $t_w"
}

shell_boot() { # $1 name, $2 more hydra_run arguments
    start_vm $1 "$2"
    wait_log '\[\*\] Hydra shell \(|Logged in as' 300 0 || { W "$1: no shell"; cp $D/harness-$1.txt $OUT/ 2>/dev/null; return 1; }
    wait_log 'Logged in as' 90 0
    sleep 5
}
shell_checks() { # $1 cycle
    local m=$(size) ok=1
    step "write /w26p-$1.txt cycle$1" "~1" "sync" "~3" "cat /w26p-$1.txt" >/dev/null
    wait_log "^cycle$1" 20 $m && W "  pool write+sync+read: ok" || { W "  pool write+sync+read: FAIL"; ok=0; }
    m=$(size)
    step "ping 10.0.2.2" >/dev/null
    wait_log 'bytes from|Reply from|reply from|time=' 20 $m && W "  ping 10.0.2.2: ok" || { W "  ping 10.0.2.2: FAIL"; ok=0; }
    m=$(size)
    step "usbdisk list" >/dev/null
    wait_log 'QEMU|64 MiB|65 MB|67 MB' 20 $m && W "  USB stick listed: ok" || { W "  USB stick listed: FAIL"; ok=0; }
    m=$(size)
    step "echo typed-$1-ok" >/dev/null
    wait_log "^typed-$1-ok" 10 $m && W "  keyboard (typed command echoed): ok" || { W "  keyboard: FAIL"; ok=0; }
    return $((1 - ok))
}
clock_line() { # the wall clock and uptime of the Linux side, and the host's clock
    local m=$(size) h=$(date +%s)
    step "linux chroot /ubuntu /bin/sh -c 'echo CLOCK \$(date +%s) \$(cut -d\" \" -f1 /proc/uptime)'" >/dev/null
    wait_log '^CLOCK [0-9]' 30 $m
    echo "$(since $m | grep -a '^CLOCK [0-9]' | head -1) host $h"
}
shell_cycle() { # $1 cycle, $2 suspend words
    [ "${CLOCKCHECK:-1}" = 1 ] && W "  before: $(clock_line)"
    local m=$(size) t0=$(now_ms)
    step "suspend $2" >/dev/null
    local r
    r=$(wake_after_sleep $t0) || { since $m | grep -a '\[sleep\]' | tail -5 | tee -a $SUMMARY; return 1; }
    local to_sleep=${r% *} t_w=${r#* }
    wait_log '\[\*\] Resumed|Suspend failed|\[sleep\] RESUMED' 90 $m
    local t_b=$(now_ms)
    wait_log '\[\*\] Resumed' 30 $m
    local line=$(since $m | grep -a '\[sleep\] RESUMED' | tail -1 | sed 's/.*\[sleep\]/[sleep]/')
    W "cycle $1: host: to S3 $to_sleep ms, wake (sent at $t_w) to the RESUMED line $((t_b - t_w)) ms; $line"
    sleep 2
    [ "${CLOCKCHECK:-1}" = 1 ] && W "  after: $(clock_line)"
    [ "${NOCHECKS:-0}" = 1 ] || shell_checks $1 # (w28-f: NOCHECKS=1: no traffic after the wake)
}

for mode in "$@"; do
    SUMMARY=$OUT/vm-$mode.txt
    : >$SUMMARY
    N=0
    echo "== $mode ($(date +%T))"
    # the shell's answer to `suspend` (not just any "error": usb-printer's "error -110"
    # while the xHCI is down matched before and the checks ran in the middle of the sleep)
    SHELL_DONE='\[\*\] Resumed|\[\*\] The sleep was given up|Suspend failed'
    case $mode in
    shell)
        shell_boot shell || continue
        m=$(size)
        step "suspend nos3" >/dev/null
        wait_log "$SHELL_DONE" 120 $m
        sleep 2
        W "nos3: $(since $m | grep -a '\[sleep\] BACK' | tail -1 | sed 's/.*\[sleep\]/[sleep]/')"
        shell_checks 0
        pass=0
        for c in $(seq $CYCLES); do
            shell_cycle $c "" && pass=$((pass + 1))
        done
        W "shell: $pass/$CYCLES cycles passed"
        ;;
    iommu)
        shell_boot iommu "--iommu" || continue
        since 0 | grep -a '\[iommu\]' | head -3 | sed 's/^/W26P /' | tee -a $SUMMARY
        pass=0
        for c in 1 2; do
            shell_cycle $c "" && pass=$((pass + 1))
        done
        since 0 | grep -a 'IOMMU:\|\[iommu\].*fault' | head -5 | tee -a $SUMMARY
        W "iommu: $pass/2 cycles passed"
        ;;
    fault)
        shell_boot fault || continue
        m=$(size)
        step "suspend fail=ahci_driver" >/dev/null
        wait_log "$SHELL_DONE" 120 $m
        since $m | grep -a '\[sleep\]\|suspend refused' | sed 's/.*\(\[sleep\]\|\[ahci\)/\1/' | head -20 | tee -a $SUMMARY
        st=$(qstatus)
        since $m | grep -aq 'ABORTED: ahci_driver' && [ "$st" = running ] && W "fault: aborted cleanly (status $st)" || W "fault: NOT aborted as expected (status $st)"
        shell_checks 0 && W "fault: everything works after the abort"
        # review 1: a second driver refuses (xHCI), and a disk's cache flush fails
        for t in "fail=usb_driver usb_driver" "flushfail=ahci_driver ahci_driver"; do
            m=$(size)
            step "suspend ${t% *}" >/dev/null
            wait_log "$SHELL_DONE" 120 $m
            since $m | grep -a 'ABORTED\|refused\|flush' | sed 's/.*\(\[sleep\]\|\[ahci\|\[usb\)/\1/' | head -4 | tee -a $SUMMARY
            st=$(qstatus)
            since $m | grep -aq "ABORTED: ${t#* } did not suspend" && [ "$st" = running ] && W "fault ${t% *}: aborted cleanly (status $st)" || W "fault ${t% *}: NOT aborted as expected (status $st)"
            shell_checks 0 && W "fault ${t% *}: everything works after the abort"
        done
        # review 2: a driver that answers late: 4 s (within its limit, 25 s: the sleep goes
        # on), then 30 s (past it: given up; the driver still gets its resume once its
        # suspend is done, and everything runs on)
        m=$(size)
        CLOCKCHECK=0 shell_cycle 0 "slowsuspend=ahci_driver:4000" && since $m | grep -aq 'suspend ahci_driver: Suspended ([4-9][0-9][0-9][0-9] ms)' \
            && W "fault slowsuspend 4 s: slept and woke" || W "fault slowsuspend 4 s: FAIL"
        since $m | grep -a 'suspend ahci_driver:' | sed 's/.*\[sleep\]/[sleep]/' | head -2 | tee -a $SUMMARY
        m=$(size)
        step "suspend slowsuspend=ahci_driver:30000" >/dev/null
        wait_log "$SHELL_DONE" 150 $m
        sleep 3
        since $m | grep -a 'ABORTED\|resumed ahci_driver\|suspend ahci_driver' | sed 's/.*\[sleep\]/[sleep]/' | head -4 | tee -a $SUMMARY
        st=$(qstatus)
        since $m | grep -aq 'ABORTED: ahci_driver did not suspend (NoAnswer)' && since $m | grep -aq 'resumed ahci_driver (late, [0-9]* ms)' && [ "$st" = running ] \
            && W "fault slowsuspend 30 s: aborted, the late driver resumed (status $st)" || W "fault slowsuspend 30 s: NOT as expected (status $st)"
        shell_checks 0 && W "fault slowsuspend 30 s: everything works after the abort"
        shell_cycle 1 "" && W "fault: a good cycle after the abort: ok"
        ;;
    clock)
        shell_boot clock || continue
        step "linux chroot /ubuntu /bin/sh -c 'curl -s http://10.0.2.2:$PORT/w26p-clock -o /tmp/w26p-clock && chmod +x /tmp/w26p-clock && (nohup /tmp/w26p-clock 45 60 >/tmp/w26p-clock.out 2>&1 &)'" "~3" >/dev/null
        WAKE_DELAY=30
        shell_cycle 1 ""
        WAKE_DELAY=3
        # (T is 45 s after the start; the program ends 60 s after its last timer)
        sleep 40
        m=$(size)
        step "linux chroot /ubuntu /bin/cat /tmp/w26p-clock.out" >/dev/null
        wait_log 'W26PCLK done|W26PCLK cancel' 90 $m
        sleep 2
        since $m | grep -a '^W26PCLK' | sed 's/^/W26P   /' | tee -a $SUMMARY
        out=$(since $m | grep -a '^W26PCLK')
        ok=1
        for n in nanosleep ptimer timerfd boottime; do
            l=$(echo "$out" | grep "W26PCLK $n " | head -1 | sed -n 's/.*late_ms=\(-*[0-9]*\).*/\1/p')
            if [ -n "$l" ] && [ "$l" -ge -50 ] && [ "$l" -le 2000 ]; then W "  $n: on time ($l ms)"; else W "  $n: NOT on time (${l:-no line})"; ok=0; fi
        done
        echo "$out" | grep -q "W26PCLK cancel .*Operation canceled" && W "  cancel: ECANCELED" || { W "  cancel: no ECANCELED"; ok=0; }
        l=$(echo "$out" | grep "W26PCLK monotonic " | sed -n 's/.*late_ms=\([0-9]*\).*/\1/p')
        W "  monotonic: ${l:-?} ms after T (the time asleep is not counted)"
        W "clock: $([ $ok = 1 ] && echo PASS || echo FAIL)"
        ;;
    # w27-a begin
    rtc)
        shell_boot rtc || continue
        pass=0
        for c in 1 2; do
            m=$(size)
            step "suspend rtcwake=6" >/dev/null
            t_s=0
            for _ in $(seq 240); do
                [ "$(qstatus)" = suspended ] && { t_s=$(now_ms); break; }
                sleep 0.25
            done
            woke=0
            if [ $t_s != 0 ]; then
                for _ in $(seq 160); do
                    [ "$(qstatus)" = running ] && { woke=1; break; }
                    sleep 0.25
                done
            fi
            t_w=$(now_ms)
            wait_log '\[sleep\] RESUMED' 60 $m
            wait_log '\[\*\] Resumed' 30 $m
            sleep 2
            since $m | grep -a 'RTC alarm\|\[sleep\] RESUMED' | sed 's/.*\[sleep\]/[sleep]/' | tee -a $SUMMARY
            if [ $woke = 1 ] && since $m | grep -aq 'woken by the RTC alarm'; then
                W "rtc cycle $c: in S3 about $((t_w - t_s)) ms (alarm at 6 s), woken by the RTC alarm"
                # the keyboard is typed into only once it answers: a 5 s service stall just
                # after the wake (usb-printer's call into the restarted usb-driver) once ate
                # the keys of the pool check's command
                for i in 1 2 3 4; do
                    m=$(size); step "echo alive-$c-$i" >/dev/null
                    wait_log "^alive-$c-$i" 8 $m && break
                done
                shell_checks $c && pass=$((pass + 1))
            else
                W "rtc cycle $c: FAIL (reached S3: $([ $t_s != 0 ] && echo yes || echo no), woke by itself: $woke)"
                [ "$(qstatus)" = suspended ] && step '?{"execute":"system_wakeup"}' >/dev/null
            fi
        done
        W "rtc: $pass/2 cycles passed"
        m=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/hydra-sleep-test -o /tmp/hst && echo hydra | sudo -S bash /tmp/hst 6 --check 10 >/tmp/hst.out 2>&1; echo HST-RC \$?; cat /tmp/hst.out'" >/dev/null
        wait_log 'HST-RC [0-9]' 240 $m
        wait_log 'RESULT: ' 20 $m
        since $m | grep -a 'HST-RC\|^kernel: \|^wake: \|^display check\|^RESULT\|the suspend call' | sed 's/^/W26P   /' | tee -a $SUMMARY
        since $m | grep -aq 'HST-RC 0' && since $m | grep -aq 'RESULT: PASS' && W "rtc: hydra-sleep-test PASS" || W "rtc: hydra-sleep-test FAIL"
        ;;
    net)
        start_vm net "--allow-reboot"
        wait_log '\[\*\] Hydra shell \(|Logged in as' 300 0 || { W "net: no shell"; continue; }
        wait_log 'Logged in as' 90 0
        sleep 5
        m=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/hydra-sleep-test -o /tmp/hst && echo hydra | sudo -S bash /tmp/hst 6 --check 5 --fail once >/tmp/hst.out 2>&1; echo HST-RC \$?; cat /tmp/hst.out'" >/dev/null
        wait_log 'HST-RC [0-9]' 240 $m
        wait_log 'RESULT: ' 20 $m
        since $m | grep -a '\[sleep\] display check\|HST-RC\|^RESULT' | sed 's/.*\[sleep\]/[sleep]/' | tee -a $SUMMARY
        since $m | grep -aq 'display check: the display did not come back within 5 s.*displayfail' && since $m | grep -aq 'display check: no display driver.*after the re-init' && since $m | grep -aq 'RESULT: PASS' \
            && W "net once: the re-init path: PASS" || W "net once: FAIL"
        shell_checks 1 && W "net once: everything works after it"
        m=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'echo hydra | sudo -S bash /tmp/hst 6 --check 5 --fail always >/tmp/hst.out 2>&1; echo HST-RC \$?'" >/dev/null
        wait_log 'display check: still no display.*RESTARTING' 240 $m
        r1=$?
        wait_log '\[\*\] Hydra shell \(|Logged in as' 400 $m
        r2=$?
        since $m | grep -a '\[sleep\] display check\|\[power\] restart plan\|Hydra has stopped\|\[\*\] Hydra shell (' | sed 's/.*\(\[sleep\]\|\[power\]\)/\1/' | head -8 | tee -a $SUMMARY
        [ $r1 = 0 ] && [ $r2 = 0 ] && W "net always: the restart path: the machine restarted and came up again: PASS" || W "net always: FAIL (restart line: $r1, new boot: $r2)"
        ;;
    # w27-a end
    # w28-f begin
    w28net)
        shell_boot w28net "--nic ${NIC:-e1000}" || continue
        # (a) the stall
        # (review 1: the Linux programs run for 25 s, through the sleep; the loop's file says so.
        # It is in /dev/shm: on the pool its writes made zfs-server write to the disk while the
        # disk driver was in its 4 s suspend, a disk stall, not the network's)
        step "linux chroot /ubuntu /usr/bin/bash -c 'rm -f /dev/shm/w28loop; (e=\$((\$(date +%s)+25)); while [ \$(date +%s) -lt \$e ]; do ip -o link >/dev/null 2>&1; cat /proc/net/dev >/dev/null; date +%s >>/dev/shm/w28loop; done &) ; (timeout 8 ping -q -i 0.2 10.0.2.2 >/dev/null 2>&1 &)'" "~2" >/dev/null
        m=$(size)
        CLOCKCHECK=0 shell_cycle 1 "slowsuspend=ahci_driver:4000"
        sleep 15
        step "linux chroot /ubuntu /usr/bin/bash -c 'echo W28LOOP=\$(( \$(tail -1 /dev/shm/w28loop) - \$(head -1 /dev/shm/w28loop) ))s,\$(wc -l </dev/shm/w28loop)'" >/dev/null
        since $m | grep -a 'suspend [a-z_]*: \|hand-off call to\|inside a hand-off\|no reply (cpu\|\[handoff\] expired\|answered EAGAIN' | sed 's/.*\(\[sleep\]\|\[service\]\|\[handoff\]\|\[wifi\]\|\[usbnet\]\|\[bt\]\)/\1/' | head -24 | tee -a $SUMMARY
        loop=$(since $m | grep -a 'W28LOOP=[0-9]' | grep -av echo | tail -1 | sed 's/.*W28LOOP=//')
        W "  the Linux loop ran ${loop:-?} (seconds, rounds)"
        # (a disk write after the sleep's pool commit waits on the suspending AHCI driver: a
        # disk-path stall (also zfs-server's slow commit line), reported apart; the network's
        # calls are endpoints 0x22 0x28 0x2e 0x38 0x39 0x3a)
        held=$(since $m | grep -aE '\[handoff\] expired|inside a hand-off|took [0-9]{4,} ms|no reply \(.*Handoff\)')
        netheld=$(echo "$held" | grep -avE '(hand-off call to|endpoint) 0x2[01]\b|\[zfs-server\] slow commit' | grep -a .)
        if [ -n "$netheld" ] || since $m | grep -aqE 'suspend ahci_driver: Suspended \(([6-9][0-9]{3}|[0-9]{5,}) ms'; then
            W "w28net stall: FAIL (a call to the suspended network driver held the system)"
        elif ! since $m | grep -aqE 'suspend ahci_driver: Suspended \((4[0-9]{3}|5[0-9]{3}) ms' || [ "${loop%%s*}" -lt 15 ] 2>/dev/null || [ -z "$loop" ]; then
            W "w28net stall: FAIL (the test did not happen: no 4 s disk suspend, or the Linux programs did not run through the sleep)"
        else
            W "w28net stall: PASS (no call to a suspended network driver held the system)"
            [ -n "$held" ] && W "  NOTE: a disk call waited for the suspending disk driver (not the network's; see the lines above)"
        fi
        # (b) the dead receive path on an idle machine (review 1): nothing from Linux after the
        # wake; net-server's wake probe (ARP for the gateway) gives the watchdog its frames
        m=$(size)
        NOCHECKS=1 CLOCKCHECK=0 shell_cycle 2 "rxdead=net_driver"
        wait_log 'receive path back after' 150 $m
        since $m | grep -a 'e1000-driver\]' | grep -av counters | sed 's/.*\[e1000/[e1000/' | head -12 | tee -a $SUMMARY
        if since $m | grep -aq 'test (rxdead): the receive filter is shut' && since $m | grep -aq 'RECEIVE PATH DEAD' && since $m | grep -aq 'receive path back after 1 re-init'; then
            W "w28net rxdead (idle): the watchdog saw it and the re-init brought the network back"
        else
            W "w28net rxdead (idle): FAIL"
        fi
        shell_checks 3 && W "w28net: everything works after it"
        ;;
    w28kill)
        shell_boot w28kill "" || continue
        step "cp /bin/killwait.elf /ubuntu/tmp/killwait.elf" >/dev/null
        step "linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp;cat killwait.elf>killwait;chmod 755 killwait;(setsid ./killwait hold ${HOLD:-70} </dev/null >/tmp/kwh.out 2>&1 &);sleep 2;head -1 /tmp/kwh.out'" "~3" >/dev/null
        m=$(size)
        NOCHECKS=1 CLOCKCHECK=0 shell_cycle 1 ""
        NOCHECKS=1 CLOCKCHECK=0 shell_cycle 2 ""
        # (review 1: every child must still be alive after the second wake: killed after it)
        m2=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'echo KWEARLY=\$(grep -c -e \": ok\" -e \"FAIL (\" /tmp/kwh.out)'" >/dev/null
        wait_log 'KWEARLY=[0-9]' 30 $m2
        early=$(since $m2 | grep -a 'KWEARLY=[0-9]' | grep -av echo | tail -1 | sed 's/.*KWEARLY=//')
        W "  cases over before the second wake was done: ${early:-?}"
        sleep ${HOLD:-70}
        step "linux chroot /ubuntu /usr/bin/bash -c 'for i in \$(seq 60); do grep -q \"KILLWAIT [PF]\" /tmp/kwh.out && break; sleep 1; done; grep -a -e FAIL -e KILLWAIT /tmp/kwh.out'" "~3" >/dev/null
        wait_log 'KILLWAIT (PASS|FAIL)' 120 $m
        since $m | grep -a 'KILLWAIT\|FAIL (' | grep -av 'grep -a' | sed 's/^/W26P   /' | tee -a $SUMMARY
        if since $m | grep -av 'grep' | grep -aq 'KILLWAIT PASS' && [ "$early" = 0 ]; then
            W "w28kill: every parent saw its child killed after the sleeps: PASS"
        else
            W "w28kill: FAIL"
        fi
        # (item 5: the drivers' lines are in dmesg now)
        m=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'echo hydra | sudo -S dmesg 2>/dev/null | grep -a -c \"\\[e1000-driver\\]\\|\\[ahci\\]\" | sed s/^/DMESGDRV=/'" "~2" >/dev/null
        if since $m | grep -av grep | grep -aqE 'DMESGDRV=[1-9]'; then W "w28kill: driver lines in dmesg: PASS"; else W "w28kill: driver lines in dmesg: FAIL"; fi
        ;;
    # w28-f end
    # w29-n begin
    w29net)
        # A second network card next to the e1000, as the NUC's Wi-Fi (up, DHCP, no lease):
        # QEMU's usb-net on a hub port with nothing behind it (usb0: up after each wake, DHCP,
        # never a lease), behind a USB hub on the last free root port with a keyboard and a mouse
        # (lsusb, item 3; qemu-xhci has 4 USB 2 root ports, the harness uses 3)
        EXTRA="$EXTRA -device usb-hub,bus=xhci.0,port=4 -device usb-kbd,bus=xhci.0,port=4.1 -device usb-mouse,bus=xhci.0,port=4.2 -netdev hubport,id=deadnet,hubid=7 -device usb-net,bus=xhci.0,port=4.3,netdev=deadnet"
        shell_boot w29net "--nic ${NIC:-e1000}" || continue
        sleep 20
        m=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'echo LSUSB-BEGIN; lsusb; ls /dev/bus/usb/*/ | tr \"\\n\" \" \"; echo; ip -o link | cut -d: -f2 | tr \"\\n\" \" \"; echo; echo LSUSB-END'" >/dev/null
        wait_log '^LSUSB-END' 30 $m
        since $m | sed -n '/^LSUSB-BEGIN/,/^LSUSB-END/p' | grep -av 'LSUSB' | sed 's/^/W26P   /' | tee -a $SUMMARY
        n=$(since $m | sed -n '/^LSUSB-BEGIN/,/^LSUSB-END/p' | grep -ac '^Bus ')
        since $m | grep -aq 'ID 0627:0001\|QEMU USB Keyboard\|QEMU USB Mouse' && W "w29net lsusb: $n devices, the HID devices behind the hub listed" || W "w29net lsusb: $n devices, FAIL (no HID device listed)"
        since 0 | grep -aq 'usb0: adapter up' && W "w29net: usb0 (the second card) is up" || W "w29net: FAIL: no usb0"
        # (b) the dead receive path on an idle machine with the second card: the wake probe
        # and the watchdog must act
        m=$(size)
        NOCHECKS=1 CLOCKCHECK=0 shell_cycle 1 "rxdead=net_driver"
        wait_log 'receive path back after' 150 $m
        since $m | grep -a 'e1000-driver\]\|usb0\|wake probe' | grep -av counters | sed 's/.*\(\[e1000\|\[net-server\)/\1/' | head -16 | tee -a $SUMMARY
        if since $m | grep -aq 'test (rxdead): the receive filter is shut' && since $m | grep -aq 'RECEIVE PATH DEAD' && since $m | grep -aq 'receive path back after 1 re-init'; then
            W "w29net rxdead with a second card: the probe and the watchdog brought the network back: PASS"
        else
            W "w29net rxdead with a second card: FAIL"
        fi
        shell_checks 2 && W "w29net: everything works after it"
        # (c) the replug: dead receive path after the wake, the cable out and in 4 s later
        # (before the watchdog's 15 s): the replug's re-init must bring it back
        nicname=$(step '?{"execute":"human-monitor-command","arguments":{"command-line":"info network"}}' | grep -o "[a-z0-9.]*: index=[0-9]*,type=nic,model=${NIC:-e1000}" | head -1 | cut -d: -f1)
        W "  the NIC's name for set_link: ${nicname:-?}"
        m=$(size)
        t0=$(now_ms)
        step "suspend rxdead=net_driver" >/dev/null
        wake_after_sleep $t0 >/dev/null || W "  replug cycle: no S3"
        wait_log 'test \(rxdead\): the receive filter is shut' 120 $m
        sleep 4
        step "?{\"execute\":\"set_link\",\"arguments\":{\"name\":\"$nicname\",\"up\":false}}" >/dev/null
        sleep 3
        step "?{\"execute\":\"set_link\",\"arguments\":{\"name\":\"$nicname\",\"up\":true}}" >/dev/null
        wait_log '\[\*\] Resumed' 60 $m
        wait_log 're-init after the replug done' 60 $m
        sleep 8
        since $m | grep -a 'e1000-driver\]' | grep -av counters | sed 's/.*\[e1000/[e1000/' | head -12 | tee -a $SUMMARY
        if since $m | grep -aq 'the link came back (a replug)' && since $m | grep -aq 're-init after the replug done' && ! since $m | grep -aq 'RECEIVE PATH DEAD'; then
            W "w29net replug: the replug's re-init (no watchdog needed): PASS"
        else
            W "w29net replug: FAIL"
        fi
        shell_checks 4 && W "w29net: everything works after the replug"
        ;;
    # w29-n end
    # w30-n begin
    w30pool)
        # (w30-n) no pool write between the sleep's last commit and the wake: a Linux
        # program writes and syncs a file on the pool all through 2 cycles; each cycle's
        # hold (the commit before the drivers' suspend) and release (after the wake) must be
        # logged, the release's commit must be the hold's TXG + 1 (or the same: nothing
        # changed), so no TXG reached the disk in between; the waited syncs end after the
        # wake and the file has every line. (The writer fsyncs the file: sync(2) also flushes
        # the block devices, a call that waits for the disk driver's late suspend and the
        # wake without reaching the pool's hold.)
        shell_boot w30pool || continue
        step "linux chroot /ubuntu /usr/bin/bash -c 'rm -f /var/tmp/w30pool; (e=\$((\$(date +%s)+70)); while [ \$(date +%s) -lt \$e ]; do date +%s.%N >>/var/tmp/w30pool; dd if=/dev/null of=/var/tmp/w30pool oflag=append conv=notrunc,fsync 2>/dev/null; sleep 0.1; done &)'" "~2" >/dev/null
        pass=0
        for c in 1 2; do
            m=$(size)
            # cycle 2: the disk driver's suspend 4 s late, so the writer runs (and syncs) on
            # while the pool is held: its syncs must wait for the wake
            words=""; [ $c = 2 ] && words="slowsuspend=ahci_driver:4000"
            shell_cycle $c "$words" || continue
            h=$(since $m | grep -a '\[sleep\] pool committed (TXG #[0-9]*) and held' | tail -1)
            rl=$(since $m | grep -a '\[zfs-server\] sleep hold released' | tail -1)
            pr=$(since $m | grep -a '\[sleep\] pool released' | tail -1)
            n=$(echo "$h" | sed -n 's/.*TXG #\([0-9]*\).*/\1/p')
            k=$(echo "$rl" | sed -n 's/.*released: \([0-9]*\) commit.*/\1/p')
            mm=$(echo "$rl" | sed -n 's/.*committed as TXG #\([0-9]*\).*/\1/p')
            W "  hold: ${h##*\[sleep\] }"
            W "  release: ${rl##*\[zfs-server\] }; ${pr##*\[sleep\] }"
            if [ -n "$n" ] && [ -n "$k" ] && { [ -z "$mm" ] || [ "$mm" = $((n + 1)) ]; } && { [ $c = 1 ] || { [ "$k" -ge 1 ] && [ -n "$mm" ]; }; }; then
                W "w30pool cycle $c: held at TXG #$n, $k commit request(s) refused meanwhile, released as TXG #${mm:-$n}: PASS"
                pass=$((pass + 1))
            else
                W "w30pool cycle $c: FAIL (hold '$n', waited '$k', release TXG '$mm')"
            fi
        done
        sleep 5
        m=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'echo W30POOL lines=\$(wc -l </var/tmp/w30pool) span=\$(( \$(tail -1 /var/tmp/w30pool | cut -d. -f1) - \$(head -1 /var/tmp/w30pool | cut -d. -f1) ))s'" >/dev/null
        wait_log '^W30POOL lines' 30 $m
        m2=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'awk \"NR>1{print \\\$1-p, p} {p=\\\$1}\" /var/tmp/w30pool | sort -rn | head -3 | sed s/^/W30GAP:/'" >/dev/null
        wait_log '^W30GAP:' 20 $m2
        sleep 1
        since $m2 | grep -a '^W30GAP:' | sed 's/^W30GAP:/W26P   writer gap (s, after): /' | tee -a $SUMMARY
        W "  writer: $(since $m | grep -a '^W30POOL lines' | head -1)"
        since 0 | grep -aq 'sleep hold: not released after' && W "w30pool: FAIL: a hold expired"
        # (w30-n item 5) the page-fault counts, with their numbers (the suite only checks PASS)
        m=$(size)
        step "cp /bin/faultcount.elf /ubuntu/tmp/faultcount.elf" "~2" "linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp; cat faultcount.elf >faultcount; chmod 755 faultcount; timeout 120 ./faultcount 2>&1 | sed s/^/W30F:/'" >/dev/null
        wait_log '^W30F:FAULTCOUNT' 150 $m
        since $m | grep -a '^W30F:' | sed 's/^W30F:/W26P   /' | tee -a $SUMMARY
        W "w30pool: $pass/2 cycles passed"
        ;;
    w30late)
        # (w30-n review 3) the kernel heap at its low identity address (late path): a held
        # write-back from it must not be taken for a user buffer (EFAULT lost the page)
        shell_boot w30late "--high late" || continue
        since 0 | grep -a '\[boot\] higher half:' | head -1 | sed 's/.*\[boot\]/W26P   [boot]/' | tee -a $SUMMARY
        step "linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/w30n-mmap -o /tmp/w30n-mmap && chmod +x /tmp/w30n-mmap && rm -f /var/tmp/w30m /var/tmp/w30m.out /var/tmp/w30bulk && sync && (nohup /tmp/w30n-mmap write /var/tmp/w30m 43 >/var/tmp/w30m.out 2>&1 &) && (e=\$((\$(date +%s)+60)); while [ \$(date +%s) -lt \$e ]; do dd if=/dev/zero of=/var/tmp/w30bulk bs=1M count=32 conv=notrunc 2>/dev/null; done >/dev/null 2>&1 &)'" "~1" >/dev/null
        m=$(size)
        shell_cycle 1 "slowsuspend=ahci_driver:15000"
        rl=$(since $m | grep -a '\[zfs-server\] sleep hold released' | tail -1)
        W "  release: ${rl##*\[zfs-server\] }"
        sleep 30
        m=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'cat /var/tmp/w30m.out; rm -f /var/tmp/w30bulk'" "~1" "sync" "~2" >/dev/null
        wait_log '^W30M wrote' 20 $m
        wl=$(since $m | grep -a '^W30M wrote' | head -1)
        W "  writer: $wl"
        # (the writer's last unmap is due about 8 s into the hold: it waited when it took
        # seconds and the release line counts refused write requests)
        u=$(echo "$wl" | sed -n 's/.*unmap_ms=\([0-9]*\).*/\1/p')
        if [ "${u:-0}" -ge 1000 ] && echo "$rl" | grep -q 'write request'; then W "  the write-back waited for the hold: exercised"; else W "  the write-back did not wait (path not exercised)"; fi
        m=$(size)
        step "poweroff" >/dev/null
        wait_log 'Powering off' 90 $m
        sleep 3
        kill $VM 2>/dev/null; wait $VM 2>/dev/null; VM=
        pkill -P $STAMPER 2>/dev/null; kill $STAMPER 2>/dev/null
        cp $LOG $OUT/vm-w30late-1.log 2>/dev/null
        shell_boot w30late2 || continue
        m=$(size)
        step "linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/w30n-mmap -o /tmp/w30n-mmap && chmod +x /tmp/w30n-mmap && /tmp/w30n-mmap check /var/tmp/w30m'" "~1" >/dev/null
        wait_log '^W30M check' 30 $m
        c=$(since $m | grep -a '^W30M check' | head -1)
        W "  after a power-off and a new boot: $c"
        if echo "$c" | grep -q 'check ok' && [ -n "$rl" ]; then W "w30late: PASS"; else W "w30late: FAIL"; fi
        ;;
    w30hold)
        # (w30-n review 1) (a) a sleep given up while its pool commit is slow (slowcommit:
        # the commit waits 35 s, the sleep gives up at 30 s): the late commit must not hold
        # the pool (a plain commit), so the pool commits at once afterwards; (b) a stuck hold
        # (keephold: the release after the sleep skipped), a pool change, then a power-off:
        # the power-off ends the hold and commits the change before the power goes
        shell_boot w30hold || continue
        m=$(size)
        step "suspend nos3 slowcommit=35000" >/dev/null
        wait_log "$SHELL_DONE" 90 $m
        wait_log 'given-up sleep.s pool' 30 $m
        since $m | grep -a '\[sleep\]' | sed 's/.*\[sleep\]/[sleep]/' | head -8 | sed 's/^/W26P   /' | tee -a $SUMMARY
        if since $m | grep -aq 'not sleeping' && since $m | grep -aq "given-up sleep's pool" && ! since $m | grep -aq 'and held: no pool write'; then
            W "w30hold abandoned: given up, the late commit held nothing: PASS"
        else
            W "w30hold abandoned: FAIL"
        fi
        m=$(size); t0=$(now_ms)
        step "write /w30h.txt held-check" "~1" "sync" "~1" "cat /w30h.txt" >/dev/null
        if wait_log '^held-check' 20 $m; then W "  a pool write+sync after it: ok ($(( $(now_ms) - t0 )) ms)"; else W "w30hold: FAIL: the pool write+sync after it waited"; fi
        m=$(size)
        step "suspend nos3 keephold" >/dev/null
        wait_log "$SHELL_DONE" 90 $m
        since $m | grep -a 'keephold\|and held' | sed 's/.*\[sleep\]/[sleep]/' | sed 's/^/W26P   /' | tee -a $SUMMARY
        sleep 2
        m=$(size)
        # (the Hydra shell's poweroff: sudo syncs its timestamp file, which waits for the hold)
        step "linux chroot /ubuntu /usr/bin/bash -c 'echo w30k >/var/tmp/w30k'" "~2" "poweroff" >/dev/null
        wait_log 'Powering off' 90 $m
        sleep 2
        since $m | grep -a 'still held\|sleep hold released\|\[power\]' | head -6 | sed 's/^/W26P   /' | tee -a $SUMMARY
        if since $m | grep -aq '\[power\] the pool was still held' && since $m | grep -aq 'sleep hold released: .*committed as TXG' && ! since $m | grep -aq 'pool commit failed'; then
            W "w30hold stuck hold at power-off: released and committed: PASS"
        else
            W "w30hold stuck hold at power-off: FAIL"
        fi
        ;;
    # w30-n end
    kde)
        start_vm kde "--no-cancel --login="
        wait_log 'Starting KDE Plasma|sddm-greeter|hydra-logind: session [0-9]+ for sddm' 300 0
        sleep 90
        # the password at the greeter (again when a keystroke got lost: PAM says so)
        for try in 1 2 3; do
            m=$(size)
            step "%ret" "~3" "@hydra" "%ret" >/dev/null
            wait_log 'hydra-logind: session [0-9]+ for hydra|Authentication failure' 60 $m
            since $m | grep -aq 'Authentication failure' || break
            W "login: the greeter refused the password (try $try): typing it again"
            sleep 10
        done
        sleep 120
        # The console (VT1): the guest script runs the cycles in the background and asks the
        # host for each wake-up and input event through W26P-HOST lines
        step "!sendkey ctrl-alt-f1" "~4" "hydra" "~2" "hydra" "~3" >/dev/null
        step "linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-guest.sh -o /tmp/g.sh; T=\$(tty); echo hydra|sudo -S nohup bash /tmp/g.sh $CYCLES hydra \$T >/dev/null 2>&1 &'" "~3" >/dev/null
        # back to the desktop's VT: the session must be the active one (polkit's allow_active)
        step "!sendkey ctrl-alt-f2" "~2" >/dev/null
        handled=0
        end=$((SECONDS + 300 * CYCLES + 300))
        while [ $SECONDS -lt $end ]; do
            kill -0 $VM 2>/dev/null || break
            req=$(since 0 | grep -a 'W26P-HOST ' | sed -n "$((handled + 1))p")
            if [ -z "$req" ]; then
                if [ "$(qstatus)" = suspended ]; then
                    sleep 3
                    step '?{"execute":"system_wakeup"}' >/dev/null
                    W "host: woke the guest at $(date +%T)"
                fi
                sleep 0.5
                continue
            fi
            handled=$((handled + 1))
            case $req in
            *W26P-HOST\ key*) step "?{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"down\":true,\"key\":{\"type\":\"qcode\",\"data\":\"shift\"}}}]}}" "~0.2" \
                "?{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"down\":false,\"key\":{\"type\":\"qcode\",\"data\":\"shift\"}}}]}}" >/dev/null ;;
            *W26P-HOST\ mouse*) for x in 100 400 800 1200; do
                    step "?{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"abs\",\"data\":{\"axis\":\"x\",\"value\":$((x * 20))}},{\"type\":\"abs\",\"data\":{\"axis\":\"y\",\"value\":$((x * 15))}}]}}" "~0.2" >/dev/null
                done ;;
            *W26P-HOST\ screen*) f=$(echo "$req" | sed 's/.*screen //' | tr -dc 'a-z0-9-')
                step "?{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"/tmp/$TAG/$f.ppm\"}}" >/dev/null
                sleep 1
                v=$(python3 - "$D/$f.ppm" <<'EOF'
import sys
d = open(sys.argv[1], "rb").read()
# P6 header: magic, width, height, maxval
parts = d.split(b"\n", 3)
px = parts[3]
step = max(3, (len(px) // 3 // 4000) * 3)
samples = {px[i:i + 3] for i in range(0, len(px) - 2, step)}
print(len(samples))
EOF
)
                cp $D/$f.ppm $OUT/ 2>/dev/null
                W "screen $f: $v distinct colours in the screendump" ;;
            *W26P-HOST\ done*) break ;;
            esac
        done
        tr -d '\000\r' <$LOG | grep -a 'W26P ' | grep -av 'W26P-HOST' | sed 's/.*W26P /W26P /' >>$SUMMARY
        ;;
    esac
    step "quit" >/dev/null 2>&1
    sleep 3
    kill $VM 2>/dev/null
    wait $VM 2>/dev/null
    VM=
    pkill -P $STAMPER 2>/dev/null
    kill $STAMPER 2>/dev/null
    cp $LOG $OUT/vm-$mode.log 2>/dev/null
    grep -aE 'CPU EXCEPTION|KERNEL PANIC' $OUT/vm-$mode.log | head -3 | tee -a $SUMMARY
    echo "-- $mode summary:"
    cat $SUMMARY
done
