#!/bin/bash
# w29-n: the login screen's start under QEMU, from `linux plasma` to SDDM's greeter with its
# background: screendumps every 0.5 s (their mtimes are the times; tools/lxbench/greeter.py
# reads them), the kernel's profile of the start (`linux prof`), and the greeter's own
# counters from /proc (CPU time, page faults, its start). Run in WSL as root:
#   greeter.sh NAME ISO [BG]
# BG=nuc: a pre-scaled 1920x1080 PNG as breeze's background in theme.conf.user (made with
# Pillow in the chroot); BG=lock: the NUC's start (remote desktop and autologin on: the
# session starts locked); BG empty: the pool as it is. w30-d: BG=lock-fast, lock-color (below);
# a 1920x1080 screen: HYDRA_QEMU_EXTRA="-global VGA.xres=1920 -global VGA.yres=1080".
# Screendumps -> /opt/u2604/tmp/TAG/greeter-NAME/*.ppm.
NAME=$1; ISO=$2; BG=${3:-}
TREE=$(cd "$(dirname "$0")/../.." && pwd); TAG=${TAG:-$(basename "$TREE" | tr -d -)}
D=/tmp/$TAG/greeter-$NAME
R=/opt/u2604
rm -rf $R$D; mkdir -p $R$D
A=( "linux chroot /ubuntu /usr/bin/bash -c 'echo GREETER-CONF; grep -h -i -e ^background -e ^type /usr/share/sddm/themes/breeze/theme.conf /usr/share/sddm/themes/breeze/theme.conf.user 2>/dev/null; grep -rh -i -e ^Current -e ^DisplayServer -e ^User= /etc/sddm.conf /etc/sddm.conf.d 2>/dev/null; echo GREETER-CONF-END'" "~3" )
GPW=${GPW:-hydra} # the test pool's desktop user's password (tools/test_session.py)
if [ -n "$BG" ]; then
    # The set-up runs as root in the guest (`linux chroot` runs as the desktop user): a
    # script served over QEMU's network, run with sudo
    PORT=${PORT:-18977}
    W=$R/tmp/$TAG/www
    rm -rf $W; mkdir -p $W
    case $BG in
    nuc)
        # (Pillow is not in the pool: the picture is made here; the theme's own picture is
        # in the pool, not here: a photo-like 1920x1080 picture instead, smooth colour
        # fields with fine noise, which compresses about like a photo)
        chroot $R python3 -c "
from PIL import Image, ImageFilter
im = Image.effect_noise((1920, 1080), 60).convert('RGB')
g = Image.linear_gradient('L').resize((1920, 1080))
im = Image.merge('RGB', (Image.blend(im.getchannel(0), g, 0.6), Image.blend(im.getchannel(1), g.rotate(180), 0.6), im.getchannel(2).filter(ImageFilter.GaussianBlur(2))))
im.save('/tmp/$TAG/www/bg1920.png')
import os
print('BG made: a photo-like 1920x1080 PNG of', os.path.getsize('/tmp/$TAG/www/bg1920.png'), 'bytes')"
        cat > $W/g.sh <<EOS
curl -s http://10.0.2.2:$PORT/bg1920.png -o /usr/share/sddm/themes/breeze/bg1920.png
printf '[General]\nbackground=/usr/share/sddm/themes/breeze/bg1920.png\ntype=image\n' > /usr/share/sddm/themes/breeze/theme.conf.user
ls -la /usr/share/sddm/themes/breeze/bg1920.png; cat /usr/share/sddm/themes/breeze/theme.conf.user
EOS
        ;;
    lock | lock-sw | lock-fast | lock-color)
        # (w30-d: the set-up's sudo calls wait for the host name's lookup in the VM, and
        # lock-fast scales a picture: the next command waits GWAIT s, else its keys are lost)
        GWAIT=${GWAIT:-40}
        # the NUC's start: remote desktop and SDDM's autologin on, so the session starts at
        # boot and locks at once; the "login screen" is then the screen locker's
        # (kscreenlocker_greet), with the desktop's start beside it
        cat > $W/g.sh <<EOS
hydra-rdp on hydra; hydra-rdp autologin on; hydra-rdp status
grep -h -A4 -i -e greeter -e daemon /home/hydra/.config/kscreenlockerrc
EOS
        # lock-sw: the same with Qt Quick's own software renderer in the session (no GL on
        # the processor for the screen locker and the shell; KWin itself unchanged)
        [ "$BG" = lock-sw ] && echo "echo export QT_QUICK_BACKEND=software > /etc/xdg/plasma-workspace/env/zz-w29n-test.sh; cat /etc/xdg/plasma-workspace/env/zz-w29n-test.sh" >> $W/g.sh
        # w30-d: lock-fast: the same with tools/remote/w30d-login-background.sh (wallpaper
        # pictures of the screen's size, SIZE, default 1920x1080); lock-color: the locker's
        # background a plain colour (the floor: no picture to decode at all)
        if [ "$BG" = lock-fast ]; then
            cp "$TREE/tools/remote/w30d-login-background.sh" $W/lb.sh
            echo "curl -s http://10.0.2.2:$PORT/lb.sh -o /tmp/lb.sh && bash /tmp/lb.sh install ${SIZE:-1920x1080} && bash /tmp/lb.sh status" >> $W/g.sh
        fi
        [ "$BG" = lock-color ] && echo "sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Greeter --key WallpaperPlugin org.kde.color; sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Greeter --group Wallpaper --group org.kde.color --group General --key Color 30,40,60; cat /home/hydra/.config/kscreenlockerrc" >> $W/g.sh
        ;;
    esac
    cp "$TREE/tools/remote/w29n-login-measure.sh" $W/m.sh
    chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" >/dev/null 2>&1 &
    HTTP=$!
    trap 'kill $HTTP 2>/dev/null' EXIT
    A+=( "linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/g.sh -o /tmp/g.sh && echo $GPW | sudo -S -p \"\" bash /tmp/g.sh'" "~${GWAIT:-6}" )
fi
# (NOPROF=1: no profile: its slow-poll lines on the console garble the typed commands of a
# whole desktop's start)
[ "${NOPROF:-0}" = 1 ] || A+=( "@linux prof reset" "~1" "@linux prof on" "~1" )
A+=(
     "linux chroot /ubuntu /usr/bin/bash -c 'echo GREETER-T0 \$(cut -d\" \" -f1 /proc/uptime)'" "~1"
     "!screendump $D/g000.ppm" "linux plasma" )
for i in $(seq 1 ${FRAMES:-90}); do A+=( "!screendump $D/g$(printf %03d $i).ppm" "~0.5" ); done
A+=( "!sendkey ctrl-alt-f1" "~4" )
# the NUC's measurement script (tools/remote/w29n-login-measure.sh) as the lead runs it
[ -n "$BG" ] && A+=( "linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/m.sh -o /tmp/m.sh && echo $GPW | sudo -S -p \"\" bash /tmp/m.sh'" "~15" )
[ "${NOPROF:-0}" = 1 ] || A+=( "@linux prof off" "~2" "@linux prof show 60" "~8" )
A+=( "linux chroot /ubuntu /usr/bin/bash -c 'echo GREETER-UPTIME \$(cut -d\" \" -f1 /proc/uptime) HZ \$(getconf CLK_TCK); for p in /proc/[0-9]*; do [ -r \$p/stat ] && echo PSTAT \${p#/proc/} \$(sed \"s/.*) //\" \$p/stat | cut -d\" \" -f8,10,12,13,20) \$(tr -d \"\\n\" < \$p/comm); done; for p in \$(pgrep sddm-greeter; pgrep kscreenlocker; pgrep -x kwin_wayland; pgrep -x plasmashell); do echo GMAPS \$(tr -d \"\\n\" < /proc/\$p/comm): \$(grep -o -e \"[a-z0-9_]*_dri[.]so\" -e \"libgallium[^ ]*\" -e \"libvulkan_[a-z]*\" /proc/\$p/maps | sort -u | tr \"\\n\" \" \"); done; echo GREETER-E\"\"ND'" )
bash "$(dirname "$0")/vm.sh" greeter-$NAME $ISO ${GREETER_TO:-900} "--wait 300 --gap 0.3 --until GREETER-END ${GREETER_ARGS:-}" "${A[@]}"
echo "screendumps: $R$D"
python3 "$(dirname "$0")/greeter.py" "$R$D" "$TREE/scratch/lxbench/greeter-$NAME.log" || true
