# Written by Hydra's install-rdp.sh (wave16 GV): KWin shares the screen (screen casts, remote
# desktop) only when it draws with OpenGL; Hydra's sessions draw in software (KWIN_COMPOSE=Q in
# /etc/environment) unless the GPU may be used. So the session of the user remote desktop is on
# for draws with OpenGL: on the GPU where Hydra drives it, else on the processor (Mesa's
# llvmpipe). Empty: KWin tries OpenGL first and falls back to software by itself.
if [ -f /etc/hydra/rdp/enabled ] && [ "$(cat /etc/hydra/rdp/user 2>/dev/null)" = "$(id -un)" ]; then
    export KWIN_COMPOSE=
fi
# w27-f: the locked start (hydra-rdp autologin on: kscreenlockerrc LockOnStart) is for the
# session SDDM's autologin starts at boot. A login at SDDM's greeter (after a logout) has
# just asked for the password: locking it at once asked a second time (NUC, 2026-12-25). This
# runs before the screen locker reads its settings; a session whose PAM service logind's
# session file does not tell keeps the lock. (loginctl itself refuses to work without
# systemd as PID 1: hydra-logind's /run/systemd/sessions/ID is read instead.)
if [ -f /etc/sddm.conf.d/zz-hydra-rdp-autologin.conf ] && [ "$(cat /etc/hydra/rdp/user 2>/dev/null)" = "$(id -un)" ] && command -v kwriteconfig6 >/dev/null 2>&1; then
    hydra_rdp_sf=/run/systemd/sessions/${XDG_SESSION_ID:-none}
    [ -f "$hydra_rdp_sf" ] || hydra_rdp_sf=$(grep -l "^USER=$(id -un)\$" /run/systemd/sessions/* 2>/dev/null | xargs -r ls -t 2>/dev/null | head -1)
    hydra_rdp_svc=$(sed -n 's/^SERVICE=//p' "$hydra_rdp_sf" 2>/dev/null)
    case $hydra_rdp_svc in
    sddm-autologin) kwriteconfig6 --file kscreenlockerrc --group Daemon --key LockOnStart --type bool true ;;
    "") ;;
    *) kwriteconfig6 --file kscreenlockerrc --group Daemon --key LockOnStart --type bool false ;;
    esac
    unset hydra_rdp_svc hydra_rdp_sf
fi
