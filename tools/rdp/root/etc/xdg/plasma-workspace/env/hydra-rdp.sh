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
# runs before the screen locker reads its settings. The session is the one this process runs
# in (XDG_SESSION_ID, else the session-N.scope of its control group); its PAM service is
# SERVICE= in hydra-logind's /run/systemd/sessions/N (loginctl refuses to work without
# systemd as PID 1). Only a greeter login (service sddm) starts unlocked: any other or an
# unknown service keeps the locked start (review 1: the setting is persistent, so an
# unreadable session file must not leave the next autologin desktop open).
if [ -f /etc/sddm.conf.d/zz-hydra-rdp-autologin.conf ] && [ "$(cat /etc/hydra/rdp/user 2>/dev/null)" = "$(id -un)" ] && command -v kwriteconfig6 >/dev/null 2>&1; then
    hydra_rdp_id=${XDG_SESSION_ID:-$(sed -n 's/.*\/session-\([^/]*\)\.scope.*/\1/p' /proc/self/cgroup 2>/dev/null | head -1)}
    hydra_rdp_svc=
    [ -n "$hydra_rdp_id" ] && hydra_rdp_svc=$(sed -n 's/^SERVICE=//p' "/run/systemd/sessions/$hydra_rdp_id" 2>/dev/null)
    if [ "$hydra_rdp_svc" = sddm ]; then
        kwriteconfig6 --file kscreenlockerrc --group Daemon --key LockOnStart --type bool false
    else
        kwriteconfig6 --file kscreenlockerrc --group Daemon --key LockOnStart --type bool true
    fi
    unset hydra_rdp_svc hydra_rdp_id
fi
