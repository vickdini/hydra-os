#!/bin/bash
# session_check.sh PHASE [USER]: the guest side of tools/test_session.py (wave 18,
# group 18-A), run from the Hydra console as the desktop user (`linux chroot /ubuntu`),
# fetched over QEMU's user network. Each phase prints "CHECK <name> ok|FAIL <why>" lines and
# ends with "PHASE-<phase>-DONE".
# Steps that need root use sudo: passwordless sudo when the account has it (the NUC's lab
# account, hydra-lab), otherwise the password in the environment variable SC_PW (the QEMU
# test's throwaway account), never on a command line. On a real machine over ssh:
#   ssh HOST 'bash -s -- check vick' < tools/session/session_check.sh
#   ssh HOST 'sudo -u vick bash -s -- restart vick' < tools/session/session_check.sh
#
#   setup      (shell boot) remote desktop on + autologin on (the desktop starts at boot,
#              locked: the NUC's setup), and group directories as an earlier boot leaves them
#   setup-login  (shell boot) the same with autologin off (a normal login at SDDM's greeter)
#   check      the desktop's processes are in their login session's scope or the user's
#              slice (not 0::/), the session's cgroup.procs lists them, logind's session file
#              names the scope, and the polkit KDE agent runs
#   pkexec     starts `pkexec` as USER from the scope of the desktop's plasmashell (as a
#              program started from the menu runs, e.g. gparted): the polkit agent must ask for
#              the password (the test types it into the dialog)
#   pkresult   what that pkexec did (ran its command: the agent was registered and the
#              password accepted)
#   restart    KDE's Restart (plasma-shutdown's logoutAndReboot on the session bus), as the
#              logout dialog's button
#   shutdown   KDE's Shut Down (logoutAndShutdown)
#   logout     KDE's Log Out (logout), as the logout dialog's button
#   locked     (w27-f) after a logout and a login at the greeter: the new session is not
#              locked (one password screen), and logind's PAM service of it is sddm
U=${2:-hydra}
root() {
    if sudo -n true 2>/dev/null; then
        sudo -n "$@" 2>/dev/null
    else
        printf '%s\n' "${SC_PW:-}" | sudo -S -p '' "$@" 2>/dev/null
    fi
}
ok() { echo "CHECK $1 ok${2:+ ($2)}"; }
bad() { echo "CHECK $1 FAIL $2"; }
cg() { cat "/proc/$1/cgroup" 2>/dev/null | sed -n 's/^0:://p'; }
# The desktop session's environment (as hydra-rdp's in_session)
session_env() {
    local p
    p=$(pgrep -u "$U" -x plasmashell | head -1)
    [ -n "$p" ] || return 1
    { cat "/proc/$p/environ" 2>/dev/null || root cat "/proc/$p/environ"; } | tr '\0' '\n' | grep -E '^(WAYLAND_DISPLAY|XDG_RUNTIME_DIR|DBUS_SESSION_BUS_ADDRESS|DISPLAY|XDG_SESSION_TYPE|XDG_CURRENT_DESKTOP|KDE_FULL_SESSION|HOME|USER|LOGNAME|PATH|LANG)='
}

case $1 in
setup | setup-login)
    if [ "$1" = setup ]; then
        root bash -c "hydra-rdp on $U >/dev/null && hydra-rdp autologin on"
        # w27-f: the tree's session start script (the locked start only for the autologin
        # session), served by test_session.py
        if [ -n "${SC_URL:-}" ] && curl -sf "$SC_URL/rdp/etc/xdg/plasma-workspace/env/hydra-rdp.sh" -o /tmp/hydra-rdp-env.sh; then
            root install -m 644 /tmp/hydra-rdp-env.sh /etc/xdg/plasma-workspace/env/hydra-rdp.sh && echo "env script: the tree's"
        fi
    else
        root bash -c "hydra-rdp autologin off >/dev/null 2>&1; rm -f /etc/sddm.conf.d/zz-hydra-rdp-autologin.conf"
    fi
    # What an earlier boot leaves: the pool keeps the directories, the kernel's table of
    # groups starts empty (before wave 18 these stayed plain directories without
    # interface files, and nothing could be moved into them)
    root mkdir -p "/sys/fs/cgroup/user.slice/user-1000.slice/session-1.scope" \
        "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service" \
        "/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope"
    find /sys/fs/cgroup -type d | wc -l | sed 's/^/groups: /'
    ;;
check)
    S=$(grep -l "^USER=$U\$" /run/systemd/sessions/* 2>/dev/null | head -1)
    SCOPE=$(sed -n 's/^SCOPE=//p' "$S" 2>/dev/null)
    [ -n "$SCOPE" ] && ok session-file "$S $SCOPE" || bad session-file "no logind session file for $U"
    UID_=$(id -u "$U")
    DIR=/sys/fs/cgroup/user.slice/user-$UID_.slice/$SCOPE
    [ -f "$DIR/cgroup.procs" ] && ok scope-files "$DIR" || bad scope-files "$DIR/cgroup.procs missing"
    for n in startplasma-wayland kwin_wayland ksmserver; do
        # (the kernel's comm is 15 bytes: startplasma-wayland is "startplasma-way")
        p=$(pgrep -u "$U" -x "${n:0:15}" | head -1)
        g=$(cg "$p")
        case $g in
            "/user.slice/user-$UID_.slice/$SCOPE") ok "cgroup-$n" "$p $g" ;;
            *) bad "cgroup-$n" "pid '$p' in '$g'" ;;
        esac
        grep -qx "$p" "$DIR/cgroup.procs" 2>/dev/null && ok "procs-$n" || bad "procs-$n" "$p not in $DIR/cgroup.procs"
    done
    p=$(pgrep -u "$U" -x plasmashell | head -1)
    g=$(cg "$p")
    case $g in
        "/user.slice/user-$UID_.slice/$SCOPE" | "/user.slice/user-$UID_.slice/user@$UID_.service/"*) ok cgroup-plasmashell "$p $g" ;;
        *) bad cgroup-plasmashell "pid '$p' in '$g'" ;;
    esac
    # The taskbar's launch entry lasts until the window shows (KDE's 5 s ended it before a
    # slow start's window appeared on Hydra: the entry went and came back)
    t=$(HOME=$(getent passwd "$U" | cut -d: -f6) kreadconfig6 --file klaunchrc --group TaskbarButtonSettings --key Timeout --default 5 2>/dev/null)
    [ "${t:-5}" -ge 30 ] 2>/dev/null && ok launch-feedback "Timeout=$t" || bad launch-feedback "Timeout=${t:-?} (KDE's 5 s)"
    a=$(pgrep -u "$U" -f 'polkit-kde-authentication-agent-1' | head -1)
    [ -n "$a" ] && ok polkit-agent "$a $(cg "$a")" || bad polkit-agent "not running"
    ;;
pkexec)
    rm -f /tmp/pk.out
    p=$(pgrep -u "$U" -x plasmashell | head -1)
    G=/sys/fs/cgroup$(cg "$p")
    mapfile -t E < <(session_env)
    # (root puts the shell into plasmashell's group; the user's pkexec is born there)
    Q=$(printf '%q ' "${E[@]}")
    root bash -c "echo \$\$ > $(printf %q "$G/cgroup.procs") && exec sudo -u $(printf %q "$U") env $Q pkexec --disable-internal-agent /bin/sh -c 'echo PKEXEC-RAN uid=\$(id -u)'" > /tmp/pk.out 2>&1 &
    sleep 3
    if pgrep -u 0 -x pkexec >/dev/null || pgrep -x pkexec >/dev/null; then ok pkexec-waits "for the password"; else bad pkexec-waits "$(cat /tmp/pk.out)"; fi
    ;;
pkresult)
    for i in $(seq 20); do grep -q PKEXEC-RAN /tmp/pk.out 2>/dev/null && break; sleep 1; done
    grep -q "PKEXEC-RAN uid=0" /tmp/pk.out && ok pkexec-ran "$(cat /tmp/pk.out)" || bad pkexec-ran "$(cat /tmp/pk.out 2>/dev/null)"
    rm -f /tmp/pk.out
    ;;
locked)
    # w27-f: after a logout and a login at SDDM's greeter: the new session is not locked (no
    # second password screen); the session's PAM service as logind has it
    S=$(grep -l "^USER=$U\$" /run/systemd/sessions/* 2>/dev/null | tail -1)
    id=${S##*/}
    svc=$(sed -n 's/^SERVICE=//p' "$S" 2>/dev/null)
    echo "session $id service '$svc' LockOnStart=$(HOME=$(getent passwd "$U" | cut -d: -f6) kreadconfig6 --file kscreenlockerrc --group Daemon --key LockOnStart 2>/dev/null)"
    mapfile -t E < <(session_env)
    a=$(env "${E[@]}" dbus-send --session --print-reply --dest=org.freedesktop.ScreenSaver /ScreenSaver org.freedesktop.ScreenSaver.GetActive 2>&1 | sed -n 's/.*boolean //p')
    g=$(pgrep -u "$U" -x kscreenlocker_g | head -1)
    if [ "$a" = false ] && [ -z "$g" ]; then ok unlocked-after-login "ScreenSaver active: $a"; else bad unlocked-after-login "ScreenSaver active: '${a}', kscreenlocker_greet '${g}'"; fi
    [ "$svc" = sddm ] && ok login-service "$svc" || bad login-service "'$svc' (want sddm)"
    ;;
restart | shutdown | logout)
    m=logoutAndReboot
    [ "$1" = shutdown ] && m=logoutAndShutdown
    [ "$1" = logout ] && m=logout
    mapfile -t E < <(session_env)
    echo "ASKING $m at $(cut -d' ' -f1 /proc/uptime)"
    env "${E[@]}" dbus-send --session --print-reply --dest=org.kde.Shutdown /Shutdown "org.kde.Shutdown.$m" >/dev/null 2>&1 &&
        ok "$1-asked" || bad "$1-asked" "dbus-send failed"
    ;;
esac
# (the copy the QEMU test fetched goes; the pkexec phase's output stays for pkresult)
[ "$0" = /tmp/sc.sh ] && rm -f /tmp/sc.sh
echo "PHASE-$1""-DONE"
