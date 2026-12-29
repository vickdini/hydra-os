#!/bin/bash
# w29-n (docs/nuc-fixes-w29.md, section 5): where the seconds of the login screen's start go
# on an installed Hydra (the NUC). Run over SSH right after a boot that showed the login
# screen (the screen locker's on an autologin machine, SDDM's greeter otherwise), before
# anyone unlocks, as the lab user (sudo for the other users' /proc files):
#
#   scp tools/remote/w29n-login-measure.sh USER@HOST: && ssh USER@HOST 'sudo bash w29n-login-measure.sh'
#
# Prints (all read-only):
# - which login screen this is: SDDM's autologin and the locked start (kscreenlockerrc), the
#   SDDM theme's background, the screen locker's wallpaper, and those pictures' sizes;
# - every process of the session's start with its start (seconds after boot and after
#   SDDM's start), CPU time (user, system) and state, in start order;
# - the GL/Vulkan drivers the compositor, the greeter and the screen locker mapped
#   (llvmpipe = drawn on the processor);
# - the render-node and DRM devices, KWIN_COMPOSE and QT_QUICK_BACKEND of the session;
# - SDDM's log lines with their times and the kernel's lines of the desktop start.
# Ends with W29N-MEASURE-END.
set -u
HZ=$(getconf CLK_TCK)
UP=$(cut -d' ' -f1 /proc/uptime)
echo "uptime now: $UP s"
echo "== the login screen's set-up"
grep -rh -A4 '^\[Autologin\]' /etc/sddm.conf /etc/sddm.conf.d 2>/dev/null | grep -i -e '^\[' -e '^Session' -e '^Relogin' | sed 's/^/  sddm: /'
grep -rh -i -e '^DisplayServer' -e '^Current' /etc/sddm.conf /etc/sddm.conf.d 2>/dev/null | sed 's/^/  sddm: /'
for f in /usr/share/sddm/themes/breeze/theme.conf /usr/share/sddm/themes/breeze/theme.conf.user; do
    [ -f "$f" ] && grep -h -i -e '^background' -e '^type' "$f" | sed "s|^|  $(basename "$f"): |"
done
for h in /home/*; do
    k=$h/.config/kscreenlockerrc
    [ -f "$k" ] || continue
    echo "  $k:"
    grep -v '^$' "$k" | sed 's/^/    /'
done
pic_size() { # a picture's file size and, for a PNG, its width x height
    local f=$1
    [ -f "$f" ] || { echo "$f: missing"; return; }
    local wh=""
    if [ "$(head -c 8 "$f" | od -An -tx1 | tr -d ' \n')" = 89504e470d0a1a0a ]; then
        wh=$(od -An -tu1 -j16 -N8 "$f" | awk '{printf "%dx%d", $1*16777216+$2*65536+$3*256+$4, $5*16777216+$6*65536+$7*256+$8}')
    fi
    echo "$f: $(stat -c %s "$f") bytes $wh"
}
for f in $(grep -rh -i '^background=' /usr/share/sddm/themes/breeze/theme.conf* 2>/dev/null | cut -d= -f2-) \
         $(grep -rh '^Image=' /home/*/.config/kscreenlockerrc /home/*/.config/plasma-org.kde.plasma.desktop-appletsrc 2>/dev/null | cut -d= -f2- | sed 's|^file://||' | sort -u); do
    if [ -d "$f" ]; then
        echo "  a wallpaper package: $f ($(ls "$f/contents/images" 2>/dev/null | tr '\n' ' '))"
    else
        echo "  $(pic_size "$f")"
    fi
done
echo "== the session's processes (start: s after boot; +s after SDDM's start; CPU user+system)"
T0=$(for p in $(pgrep -x sddm); do echo $(( $(sed 's/.*) //' /proc/$p/stat | cut -d' ' -f20) )); done | sort -n | head -1)
for p in /proc/[0-9]*; do
    [ -r $p/stat ] || continue
    s=$(sed 's/.*) //' $p/stat 2>/dev/null) || continue
    set -- $s
    # (after the comm: 1 state ... 12 utime 13 stime ... 20 starttime)
    st=${20}; ut=${12}; sy=${13}
    [ -n "${T0:-}" ] && [ "$st" -lt "$T0" ] && continue
    echo "$st $(tr -d '\n' < $p/comm 2>/dev/null) ${p#/proc/} $ut $sy $1"
done | sort -n | awk -v hz=$HZ -v t0=${T0:-0} '{printf "  %7.2f s  +%6.2f s  %-18s pid %-6s CPU %6.2f + %5.2f s  %s\n", $1/hz, ($1-t0)/hz, $2, $3, $4/hz, $5/hz, $6}'
echo "== GL/Vulkan drivers mapped"
for n in kwin_wayland sddm-greeter-qt6 sddm-greeter kscreenlocker_greet plasmashell Xorg; do
    for p in $(pgrep -x "$n" 2>/dev/null) $( [ "$n" = kscreenlocker_greet ] && pgrep kscreenlocker 2>/dev/null); do
        echo "  $n ($p): $(grep -o -e '[a-z0-9_]*_dri[.]so' -e 'libgallium[^ ]*' -e 'libvulkan_[a-z]*' -e 'libEGL_mesa[^ ]*' /proc/$p/maps 2>/dev/null | sort -u | tr '\n' ' ')"
        echo "    env: $(tr '\0' '\n' < /proc/$p/environ 2>/dev/null | grep -e '^KWIN_COMPOSE' -e '^QT_QUICK_BACKEND' -e '^QSG_' -e '^LIBGL' -e '^MESA' -e '^GALLIUM' | tr '\n' ' ')"
    done
done | awk '!seen[$0]++'
echo "  devices: $(ls /dev/dri 2>/dev/null | tr '\n' ' ')"
echo "== Qt's compiled-QML caches (empty or missing: every start compiles the QML again)"
for d in /var/lib/sddm/.cache /home/*/.cache; do
    for c in "$d"/*/qmlcache "$d"/qmlcache; do
        [ -d "$c" ] && echo "  $c: $(ls "$c" | wc -l) files, $(du -sk "$c" | cut -f1) KiB, newest $(ls -t --full-time "$c" 2>/dev/null | sed -n 2p | awk '{print $6, $7}')"
    done
done
[ -d /var/lib/sddm ] && echo "  /var/lib/sddm: $(stat -c '%U:%G %a' /var/lib/sddm); .cache: $(stat -c '%U:%G %a' /var/lib/sddm/.cache 2>&1)"
echo "== SDDM's log (times as logged)"
grep -h -e 'DAEMON' -e 'HELPER' -e 'GREETER' /var/log/sddm.log 2>/dev/null | tail -40 | sed 's/^/  /'
echo "== the kernel's lines of the desktop start"
dmesg 2>/dev/null | grep -i -e 'login screen' -e 'Starting KDE' -e 'hydra-session' -e 'intel-gpu.*\(mode\|plane\|modeset\)' | head -20 | sed 's/^/  /'
echo W29N-MEASURE-END
