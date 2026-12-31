#!/bin/bash
# w30-d: the screen that comes after the start (src/video/late.rs), in QEMU. Run in WSL as
# root after a build:   bash tests/latescreen/vm-late.sh [SECS]
# A start without a screen (--gop none: the firmware's GOP taken away, as on the NUC with
# the monitor off), the boot as for the desktop (--no-cancel); SECS (default 40) seconds
# after the boot's end the standard VGA comes up as a late screen (fw_cfg
# opt/hydra/latescreen): the console must come on it, then display-server, then the desktop
# the start held back (SDDM's greeter). Screendumps every 20 s -> /opt/u2604/tmp/TAG/late/.
# On an overlay of the pool (tools/lxbench/vm.sh: one VM slot, deleted afterwards).
SECS=${1:-40}
TREE=$(cd "$(dirname "$0")/../.." && pwd); TAG=${TAG:-$(basename "$TREE" | tr -d -)}
R=/opt/u2604; D=/tmp/$TAG/late
mkdir -p $R/tmp/$TAG; rm -rf $R$D; mkdir -p $R$D
cp "$TREE/dist/x86_64/kernel.iso" $R/tmp/$TAG/w30d-late.iso
A=( "!screendump $D/s00.ppm" )
for i in $(seq 1 12); do A+=( "~20" "!screendump $D/s$(printf %02d $i).ppm" ); done
bash "$TREE/tools/lxbench/vm.sh" late w30d-late.iso 600 "--gop none --late-screen $SECS --no-cancel --login= --wait 330 --until 'KERNEL PANIC|CPU EXCEPTION'" "${A[@]}"
L="$TREE/scratch/lxbench/late.log"
ok=0; n=0
chk() { n=$((n+1)); if tr -d '\000\r' < "$L" | grep -a -q -E "$2"; then ok=$((ok+1)); echo "PASS $1"; else echo "FAIL $1 (no /$2/)"; fi; }
chk "a start without a screen" 'no screen: this start runs headless'
chk "the desktop held back for the screen" 'the desktop starts when a monitor is lit'
chk "the late screen installed" '\[late-screen\] the screen came after the start: 1280x800'
chk "the console's write-combining view" '\[video\] late framebuffer at 0x[0-9a-f]+ .*write-combining view'
chk "display-server started late" '\[late-screen\] display-server started in'
chk "display-server serves the late screen" '\[display\] serving /dev/dri/card0: 1280x800'
chk "the held desktop started" 'starting the desktop held back for it'
chk "SDDM's greeter session" 'hydra-logind: session [0-9]+ for sddm'
chk "the display service took the screen" 'display service mapped the screen'
if tr -d '\000\r' < "$L" | grep -a -q -E 'KERNEL PANIC|CPU EXCEPTION'; then echo "FAIL a panic or exception"; else ok=$((ok+1)); echo "PASS no panic"; fi; n=$((n+1))
for f in $R$D/s*.ppm; do [ -f "$f" ] && python3 "$TREE/tools/ppm2png.py" "$f" "${f%.ppm}.png" >/dev/null 2>&1; done
echo "screendumps: $R$D"
echo "late screen: $ok/$n"
