#!/bin/bash
# w29-a VM test: big apps step 1 (docs/apps-probe-w29.md). Boots this tree's ISO in QEMU
# (KVM in WSL, KDE session, QEMU's user network) on qcow2 overlays and runs stages of
# tests/apps/apps-check.sh in the Ubuntu root:
#   base   installs VS Code (Microsoft's APT repository), a Chromium snapshot, OneDrive,
#          rclone, a JRE, the Android SDK command-line tools (unpacked only) and Antigravity
#          (.deb) into a BASE overlay of the pool that the other boots use as their backing
#          file; kept between runs (APPS_BASE=0 rebuilds it)
#   run    one boot of a fresh overlay of BASE: usernsexec, Chromium's chrome://sandbox
#          (headless), then in the KDE session Chromium's window, VS Code (an edit saved
#          with ctrl-s, a command in the integrated terminal), the probes, Antigravity's window
# Run as root in WSL with the tree built (dist/x86_64/kernel.iso):
#   bash tests/apps/vm-apps.sh [base] [run]          (default: base-if-missing run)
# Results: scratch/w29a/vm-NAME.log (serial), vm-NAME.txt (the W29A lines), shots/*.png and
# the files the guest sent back (up/). The pool itself is never booted or written; one VM at
# a time (vmslot); the run overlay is deleted at the end.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=${TAG:-$(basename "$TREE" | tr -d -c "a-z0-9")apps}
D=$R/tmp/$TAG
PORT=${PORT:-18961}
OUT=$TREE/scratch/w29a
BASE=/root/pool/$TAG-base.qcow2
RUNOV=/root/pool/$TAG-run.qcow2
mkdir -p "$OUT/shots" "$OUT/up"
[ $# -gt 0 ] || set -- run
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
rm -rf $D; mkdir -p $D/www/up
cp "$TREE/dist/x86_64/kernel.iso" $D/kernel.iso
cp "$TREE/tests/apps/apps-check.sh" $D/www/
cp "$TREE/esp/bin/usernsexec.elf" $D/www/ 2>/dev/null
# (GET from www/, PUT into www/up/: logs the guest sends back)
cat > $D/srv.py <<'PY'
import http.server, os, sys
class H(http.server.SimpleHTTPRequestHandler):
    def do_PUT(self):
        n = os.path.basename(self.path)
        with open(os.path.join("up", n), "wb") as f:
            f.write(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(201); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 ../srv.py $PORT" > $D/http.log 2>&1 &
HTTP=$!
trap 'kill $HTTP 2>/dev/null; [ "${KEEP_OVERLAY:-0}" = 1 ] || rm -f $R$RUNOV; rm -rf $D' EXIT
[ "${APPS_BASE:-1}" = 0 ] && rm -f $R$BASE
if [ ! -e $R$BASE ] && [ "$1" != base ]; then set -- base "$@"; fi
G="curl -sf http://10.0.2.2:$PORT/apps-check.sh -o /tmp/ac.sh;echo hydra|sudo -S bash /tmp/ac.sh"
C() { echo "@linux chroot /ubuntu /usr/bin/bash -c '$G $1 http://10.0.2.2:$PORT 2>&1|grep --line-buffered W29A${2:-}'"; }
SHOT() { echo "!screendump /tmp/$TAG/$1.ppm"; }
CONSOLE=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4')
LOGIN=('%ctrl-alt-f2' '~6' '%shift' '~2' '@hydra' '%ret' '~110')
TOGUI=('%ctrl-alt-f2' '~5')
OFF="@linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'"
for name in "$@"; do
    if [ "$name" = base ]; then
        rm -f $R$BASE
        chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 $BASE
        DISK=$BASE
        # (one typed line: the power-off follows the install at once)
        STEPS=("${CONSOLE[@]}" "@linux chroot /ubuntu /usr/bin/bash -c '$G base http://10.0.2.2:$PORT 2>&1|grep --line-buffered W29A;echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'")
        WAIT=2700
        HARGS=""
    else
        [ "${KEEP_OVERLAY:-0}" = 1 ] && [ -e $R$RUNOV ] ||
            { rm -f $R$RUNOV; chroot $R qemu-img create -q -f qcow2 -F qcow2 -b $BASE $RUNOV; }
        DISK=$RUNOV
        # (the session part is one background start, `gui`, which powers off at its end. The
        # harness runs with --prompt "W29A SYNC": a step without "@" waits for the guest's next
        # SYNC line, so screenshots and typing follow the apps; every other step has "@")
        A=(); for x in "${CONSOLE[@]}" "${LOGIN[@]}"; do case $x in @*) A+=("$x");; *) A+=("@$x");; esac; done
        STEPS=("${A[@]:0:7}"
          "$(C unit)" '@~60'
          "$(C chromium)" '@~150'
          "${A[@]:7}" '@%ctrl-alt-f1' '@~4'
          "$(C gui ' &')" '@~3' '@%ctrl-alt-f2'
          '~1' "@$(SHOT chromium-sandbox)"
          # (VS Code up, its AI/sign-in pages off by settings: a click into the editor's text
          # area, a line typed at the start of a.txt, ctrl-s)
          '~1' "@$(SHOT code-start)" '@>click 640 300' '@~2'
          '@%ctrl-home' '@~1' '@W29EDIT typed in the editor' '@~2' '@%ctrl-s'
          # (the integrated terminal: ctrl-`; its working directory is the folder)
          '~1' "@$(SHOT code-edit)" '@%ctrl-grave_accent'
          '~1' '@echo W29TERM-$((6*7)) > term.txt'
          '~1' "@$(SHOT code-terminal)"
          '~1' "@$(SHOT antigravity)")
        HARGS="--prompt 'W29A SYNC' --prompt-timeout 900"
        WAIT=2400
    fi
    RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso timeout $((WAIT + 300)) python3 tools/hydra_run.py --accel kvm --smp ${SMP:-4} --mem ${MEM:-8G} --shared-host --disk $DISK --log /tmp/$TAG/vm-$name.log --no-cancel --wait $WAIT --until 'Powering off|CPU EXCEPTION|KERNEL PANIC' $HARGS"
    ARGS=""
    for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
    echo "== $name ($(date +%T))"
    chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness-$name.txt 2>&1"
    cp $D/vm-$name.log "$OUT/vm-$name.log" 2>/dev/null
    cp $D/harness-$name.txt "$OUT/harness-$name.txt" 2>/dev/null
    for f in $D/*.ppm; do [ -f "$f" ] && chroot $R python3 $TREE/tools/ppm2png.py /tmp/$TAG/$(basename $f) $OUT/shots/$(basename $f .ppm).png >/dev/null && rm -f "$f"; done
    cp $D/www/up/* "$OUT/up/" 2>/dev/null
    tr -d '\000\r' < "$OUT/vm-$name.log" | grep -a 'W29A' | grep -av 'grep --line-buffered' | sed 's/.*W29A/W29A/' > "$OUT/vm-$name.txt"
    cat "$OUT/vm-$name.txt"
    grep -aE 'CPU EXCEPTION|KERNEL PANIC' "$OUT/vm-$name.log" | head -3
done
