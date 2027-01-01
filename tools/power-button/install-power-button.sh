#!/bin/bash
# The power button opens KDE's logout screen (wave 31, group 31-M). Since wave 30 a press of
# the machine's power button reaches the desktop as the key KEY_POWER (docs/aml.md section
# 6), but nothing acted on it: Plasma handles that key in powerdevil, which is not in the
# pool (it also brings idle dimming and Sleep after an idle time: tools/services, opt-in).
# This adds one global shortcut instead, the smallest change: KDE's shortcut daemon
# (kglobalacceld, in KWin) reads the file below at login and runs
# /usr/local/libexec/hydra-power-button (dbus-send ... org.kde.LogoutPrompt.promptAll) on the key "Power Off" (Qt's name of KEY_POWER), the call Ctrl+Alt+Del makes: the logout
# screen with Sleep, Restart, Shut Down, Log Out and Cancel. Nothing is done without a
# choice on that screen. Sleep behaves as before (its button was on the Ctrl+Alt+Del
# screen already; where a polkit rule turns sleep off, as on the NUC, it stays off); no
# daemon, no idle action, no logind setting changes (hydra-logind's HandlePowerKey stays
# "ignore").
#
# Run as root inside Hydra's Ubuntu root; safe to run again. Takes effect at the next login.
# Writes /usr/share/kglobalaccel/org.hydra.powerbutton.desktop (not in the start menu: it is
# not under /usr/share/applications) and /usr/local/libexec/hydra-power-button. Each press
# adds "logout screen asked (call N)" to /run/user/UID/hydra-power-button.log. A user can change or clear the key in System Settings
# > Keyboard > Shortcuts > "Power Button". With powerdevil installed, powerdevil handles the
# button itself and this file is not written (install-services.sh powerdevil removes it).
#
# Usage: bash install-power-button.sh [--remove]
# The last line is HYDRA-POWER-BUTTON OK (or FAILED with the reason).
# Check (the desktop user, after logging in again):
#   qdbus6 org.kde.kglobalaccel /component/org_hydra_powerbutton_desktop \
#       org.kde.kglobalaccel.Component.shortcutNames        (prints ShowLogoutScreen)
set -u
umask 022
fail() { echo "HYDRA-POWER-BUTTON FAILED ($*)"; exit 1; }
[ "$(id -u)" = 0 ] || fail "not root"
F=/usr/share/kglobalaccel/org.hydra.powerbutton.desktop
H=/usr/local/libexec/hydra-power-button
if [ "${1:-}" = "--remove" ]; then
    rm -f $F $H
    echo "HYDRA-POWER-BUTTON OK (removed; from the next login)"
    exit 0
fi
if dpkg-query -W -f '${Status}' powerdevil 2>/dev/null | grep -q "install ok installed"; then
    rm -f $F $H
    echo "[power-button] powerdevil is installed: it handles the power button (its settings: System Settings > Power Management)"
    echo "HYDRA-POWER-BUTTON OK (powerdevil handles it)"
    exit 0
fi
[ -d /usr/share/kglobalaccel ] || fail "no /usr/share/kglobalaccel: KDE Plasma 6 not installed?"
command -v dbus-send > /dev/null || fail "no dbus-send"
# The helper the shortcut runs. It asks again when a call fails: the first call after the
# logout screen's program (ksmserver-logout-greeter) is started by D-Bus activation gets no
# screen on Hydra (VM 2027-01-01: the first press of a session showed nothing, the second
# showed the screen; Ctrl+Alt+Del's first press is the same). With --print-reply a lost call
# is an error (the object is not there yet), so it is asked again, at most 5 times; only for
# those errors (review 1: UnknownObject, UnknownMethod, ServiceUnknown: the call did not
# arrive), never after NoReply or another answer (the screen may be up: asking again could
# show it twice). One press at a time: a lock in $XDG_RUNTIME_DIR (flock -n); a press while
# another one's call runs is logged and dropped.
mkdir -p /usr/local/libexec
cat > $H.tmp <<'EOH'
#!/bin/sh
# Hydra (31-M, tools/power-button/install-power-button.sh): KDE's logout screen, as
# Ctrl+Alt+Del opens it; run by the "Power Off" key (the power button). One line per press
# in $XDG_RUNTIME_DIR/hydra-power-button.log (and the system log).
log() {
    [ -n "${XDG_RUNTIME_DIR:-}" ] && echo "$(date '+%F %T') $*" >> "$XDG_RUNTIME_DIR/hydra-power-button.log" 2>/dev/null
    logger -t hydra-power-button "$*" 9>&- 2>/dev/null
}
# (review 2: the session's own directory only, never a shared /tmp; a redirection that fails
# on exec ends the shell, so it is checked first)
if [ -z "${XDG_RUNTIME_DIR:-}" ] || [ ! -d "$XDG_RUNTIME_DIR" ] || [ ! -w "$XDG_RUNTIME_DIR" ]; then
    log "no usable XDG_RUNTIME_DIR: nothing asked"
    exit 1
fi
exec 9>"$XDG_RUNTIME_DIR/hydra-power-button.lock"
if ! flock -n 9; then
    log "press dropped: the last press's call is still running"
    exit 0
fi
i=1
while [ $i -le 5 ]; do
    # (9>&-: a bus daemon dbus-send might autolaunch must not inherit and hold the lock)
    if err=$(dbus-send --session --print-reply --reply-timeout=30000 --type=method_call --dest=org.kde.LogoutPrompt \
        /LogoutPrompt org.kde.LogoutPrompt.promptAll 2>&1 >/dev/null 9>&-); then
        log "logout screen asked (call $i)"
        exit 0
    fi
    case $err in
    *org.freedesktop.DBus.Error.UnknownObject* | *org.freedesktop.DBus.Error.UnknownMethod* | *org.freedesktop.DBus.Error.ServiceUnknown*)
        log "call $i not delivered: $err" ;;
    *)
        log "call $i failed, not asked again: $err"
        exit 1 ;;
    esac
    i=$((i + 1))
    sleep 1
done
exit 1
EOH
chmod 755 $H.tmp && mv $H.tmp $H || fail "$H not written"
# (the file's form is that of Plasma's own service shortcuts, e.g. the touchpad's: a
# NoDisplay=true entry is not loaded by kglobalacceld, VM 2027-01-01)
cat > $F.tmp <<'EOD'
[Desktop Entry]
# Hydra (31-M, tools/power-button/install-power-button.sh): the power button (KEY_POWER)
# opens the logout screen, as Ctrl+Alt+Del does
Type=Application
Name=Power Button
Icon=system-shutdown
Actions=ShowLogoutScreen
StartupNotify=false
X-KDE-GlobalShortcutType=Service

[Desktop Action ShowLogoutScreen]
Name=Show Logout Screen
Exec=/usr/local/libexec/hydra-power-button
X-KDE-Shortcuts=Power Off
EOD
mv $F.tmp $F || fail "$F not written"
echo "[power-button] $F written: from the next login the power button opens the logout screen"
echo "HYDRA-POWER-BUTTON OK"
