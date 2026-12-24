#!/bin/bash
# vm-sandbox.sh: application sandboxes in KDE (wave 27, group 27-C): Firefox's content
# sandbox (about:support, process seccomp/namespace state) and VS Code's Chromium sandbox
# without --no-sandbox. Runs in WSL as root like tests/hydra-systemd-user/vm-test.sh: boots
# this tree's ISO into KDE on a fresh overlay of the pool (deleted afterwards).
# Guest side: sandbox-check.sh. Output: scratch/sbtest.log, scratch/sbtest-*.png, SBCHK lines.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')sb
D=$R/tmp/$TAG
PORT=${PORT:-18955}
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in d c e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
rm -rf $D; mkdir -p $D/www
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
cp $TREE/tests/containers/sandbox-check.sh $D/www/
rm -f $R/root/pool/$TAG.qcow2
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
# (GET from www/, PUT into up/: the guest sends its about:support screenshot back)
cat > $D/srv.py <<'PY'
import http.server, os, sys
class H(http.server.SimpleHTTPRequestHandler):
    def do_PUT(self):
        n = os.path.basename(self.path)
        with open(os.path.join("../up", n), "wb") as f:
            f.write(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(201); self.end_headers()
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
mkdir -p $D/up
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 ../srv.py $PORT" > $D/http.log 2>&1 &
HTTP=$!
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso timeout 2400 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm.log --no-cancel --wait 40 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/sandbox-check.sh -o /tmp/sb.sh;echo hydra|sudo -S bash /tmp/sb.sh"
SHOT() { echo "!screendump /tmp/$TAG/$1.ppm"; }
LOGIN=('%ctrl-alt-f2' '~6' '%shift' '~2' '@hydra' '%ret' '~110')
TOGUI=('%ctrl-alt-f2' '~5')
STEPS=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4'
  "@$C prep $PORT 2>&1|grep SBCHK'" '~720'
  "${LOGIN[@]}" '%ctrl-alt-f1' '~4'
  "@$C firefox $PORT 2>&1|grep SBCHK &'" '~8' "${TOGUI[@]}" '~45' "$(SHOT ff1)"
  '%ctrl-alt-f1' '~25' "@$C ffend $PORT 2>&1|grep SBCHK'" '~15'
  "@$C code $PORT 2>&1|grep SBCHK &'" '~8' "${TOGUI[@]}" '~45' "$(SHOT code1)"
  '%ctrl-alt-f1' '~50'
  "@linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S /sbin/poweroff -f'")
ARGS=""; for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness.txt 2>&1"
kill $HTTP 2>/dev/null
cp $D/vm.log $TREE/scratch/sbtest.log
cp $D/harness.txt $TREE/scratch/sbtest-harness.txt 2>/dev/null
for f in $D/*.ppm; do [ -f "$f" ] && chroot $R python3 $TREE/tools/ppm2png.py /tmp/$TAG/$(basename $f) $TREE/scratch/sbtest-$(basename $f .ppm).png >/dev/null; done
for f in $D/up/*; do [ -f "$f" ] && cp "$f" $TREE/scratch/sbtest-up-$(basename $f); done
rm -f $R/root/pool/$TAG.qcow2; rm -rf $D
tr -d '\000\r' < $TREE/scratch/sbtest.log | grep -a 'SBCHK' | grep -av "grep SBCHK" | sed 's/.*SBCHK/SBCHK/'
