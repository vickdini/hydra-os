#!/bin/bash
# Steam stage S4 checks (wave 31, group 31-Q). Run INSIDE the Ubuntu root as the desktop
# user (not root), after install-proton.sh --wintests:
#
#   s4-test.sh [--proton|--wine] [--wined3d] [--xvfb] [--secs N] [--quick]
#
#   --proton   through hydra-proton (Proton 11 in Steam Linux Runtime 4; the default when
#              /opt/steam-s4/proton exists)
#   --wine     through Hydra's /opt/wine (Wine 11) instead
#   --wined3d  D3D over OpenGL (the NUC: crocus); otherwise Proton uses DXVK (Vulkan) and
#              plain Wine uses WineD3D anyway
#   --xvfb     start a private Xvfb :71 (software GL/Vulkan) instead of using $DISPLAY
#   --secs N   seconds per D3D demo (default 10)
#   --quick    ntsync on only (no comparison run)
#
# Each program runs with ntsync on and then off (Proton: PROTON_NO_NTSYNC=1, so fsync;
# Wine: /dev/ntsync hidden in a bwrap mount namespace, so wineserver sync). Output lines:
#   S4: check <what> ok|FAIL ...
#   S4: <mode> <program> rc=N: <its last line>     e.g. "D3D9DEMO: 64-bit adapter ... fps, readback OK"
#   S4-TEST-DONE pass=P fail=F                     (the last line)
set -u
S4=/opt/steam-s4
W=$S4/wintests
MODE=""
WD3D=0 XVFB=0 SECS=10 QUICK=0
while [ $# -gt 0 ]; do
    case $1 in
    --proton) MODE=proton ;;
    --wine) MODE=wine ;;
    --wined3d) WD3D=1 ;;
    --xvfb) XVFB=1 ;;
    --secs) SECS=$2; shift ;;
    --quick) QUICK=1 ;;
    *) echo "usage: s4-test.sh [--proton|--wine] [--wined3d] [--xvfb] [--secs N] [--quick]"; exit 2 ;;
    esac
    shift
done
[ -n "$MODE" ] || { [ -x $S4/proton/proton ] && MODE=proton || MODE=wine; }
[ "$(id -u)" != 0 ] || { echo "run as the desktop user, not root"; exit 2; }
PASS=0 FAIL=0
ok() { echo "S4: check $1 ok ${2:-}"; PASS=$((PASS + 1)); }
bad() { echo "S4: check $1 FAIL ${2:-}"; FAIL=$((FAIL + 1)); }

[ -c /dev/ntsync ] && ok ntsync-device "$(stat -c '%t:%T %a' /dev/ntsync)" || bad ntsync-device
hn=$(ulimit -Hn); { [ "$hn" = unlimited ] || [ "$hn" -ge 524288 ]; } && ok nofile-hard "$hn" || bad nofile-hard "$hn"
unshare -Ur true 2>/dev/null && ok userns || bad userns "unshare -Ur failed"
if [ $MODE = proton ]; then
    out=$($S4/SteamLinuxRuntime_4/run -- sh -c '. /etc/os-release; echo "$PRETTY_NAME"' 2>/tmp/s4-rt.log | tail -1)
    [ -n "$out" ] && ok pressure-vessel "$out" || bad pressure-vessel "$(tail -3 /tmp/s4-rt.log | tr '\n' ' ')"
fi
[ -f $W/synctest64.exe ] || { bad wintests "no $W (install-proton.sh --wintests)"; echo "S4-TEST-DONE pass=$PASS fail=$FAIL"; exit 1; }

XPID=""
if [ $XVFB = 1 ]; then
    # a lock left by an Xvfb that died with the machine (the Ubuntu root's /tmp is on disk)
    [ -f /tmp/.X71-lock ] && ! kill -0 "$(tr -d ' ' < /tmp/.X71-lock)" 2>/dev/null && rm -f /tmp/.X71-lock /tmp/.X11-unix/X71
    Xvfb :71 -screen 0 1280x800x24 >/tmp/s4-xvfb.log 2>&1 &
    XPID=$!
    export DISPLAY=:71
    sleep 2
fi
[ -n "${DISPLAY:-}" ] || { bad display "no DISPLAY (use --xvfb or run in the desktop session)"; echo "S4-TEST-DONE pass=$PASS fail=$FAIL"; exit 1; }
command -v glxinfo >/dev/null && echo "S4: GL renderer: $(glxinfo -B 2>/dev/null | grep -m1 'renderer string' | cut -d: -f2-)"

PFX=$HOME/.local/share/hydra-proton/s4test
mkdir -p $PFX
NONT=/tmp/s4-nontsync
[ -e $NONT ] || { : > $NONT; chmod 000 $NONT; }
run() { # run NTSYNC(on|off) PROGRAM ARGS...
    local nt=$1; shift
    local opts=(--prefix $PFX)
    [ $WD3D = 1 ] && opts+=(--wined3d)
    if [ $MODE = proton ]; then
        [ $nt = off ] && opts+=(--no-ntsync)
        WINEDEBUG=-all timeout 600 hydra-proton "${opts[@]}" "$@"
    else
        opts+=(--wine)
        if [ $nt = off ]; then
            WINEDEBUG=-all timeout 600 bwrap --dev-bind / / --ro-bind $NONT /dev/ntsync hydra-proton "${opts[@]}" "$@"
        else
            WINEDEBUG=-all timeout 600 hydra-proton "${opts[@]}" "$@"
        fi
    fi
}
kill_server() {
    if [ $MODE = wine ]; then WINEPREFIX=$PFX/pfx /opt/wine/bin/wineserver -k 2>/dev/null; fi
    sleep 1
}
# the first start makes the prefix (a minute or more)
run on cmd /c ver >/tmp/s4-first.log 2>&1
echo "S4: prefix ready rc=$? ($PFX)"
[ $QUICK = 1 ] && NTS="on" || NTS="on off"
cd $W
for nt in $NTS; do
    kill_server
    for p in synctest64 synctest32 d3d9demo64 d3d9demo32 d3d11demo64 d3d11demo32; do
        case $p in synctest*) a=""; want="SYNCTEST PASS" ;; *) a=$SECS; want="readback OK" ;; esac
        # (the program's result lines: its own file too, Proton's steam.exe gives it a new
        # console; Z: is the host's / in the prefix)
        OUT=$HOME/.cache/s4-$p.txt
        mkdir -p $HOME/.cache; rm -f $OUT
        export DXVK_LOG_PATH=$HOME/.cache/s4-dxvk
        mkdir -p $DXVK_LOG_PATH; rm -f $DXVK_LOG_PATH/${p}_*.log
        S4_OUT="Z:$OUT" run $nt $W/$p.exe $a >/tmp/s4-$p.log 2>&1
        rc=$?
        [ -f $OUT ] && cat $OUT >>/tmp/s4-$p.log
        last=$(grep -a -E "^(SYNCTEST (PASS|FAIL) |D3D9DEMO|D3D11DEMO)" /tmp/s4-$p.log | tail -1)
        echo "S4: $MODE ntsync=$nt$([ $WD3D = 1 ] && echo ' wined3d') $p rc=$rc: $last"
        case $p in synctest*) grep -a "^SYNCTEST: .*/s\|^SYNCTEST NOTE" /tmp/s4-$p.log | sed "s/^/S4:   /" ;; esac
        if [ $rc = 0 ] && echo "$last" | grep -q "$want"; then PASS=$((PASS + 1)); else
            FAIL=$((FAIL + 1))
            grep -a -i "err\|fail" /tmp/s4-$p.log | grep -v fixme | tail -4 | sed "s/^/S4:   /"
            [ -f $OUT ] && tail -3 $OUT | sed "s/^/S4:   out: /"
            # DXVK's own log
            for l in $DXVK_LOG_PATH/${p}_d3d11.log $DXVK_LOG_PATH/${p}_dxgi.log $DXVK_LOG_PATH/${p}_d3d9.log; do
                [ -f $l ] && grep -a "err:\|warn:" $l | tail -4 | sed "s/^/S4:   dxvk: /"
            done
        fi
    done
done
kill_server
[ -n "$XPID" ] && kill $XPID
echo "S4-TEST-DONE pass=$PASS fail=$FAIL"
