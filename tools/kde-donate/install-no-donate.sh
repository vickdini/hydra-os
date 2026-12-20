#!/bin/bash
# No "Donate to KDE" notification on Hydra (wave 22, group 22-S). Plasma 6.2 and later show
# a donation request once a year (in December) from the kded module donationmessage. This
# turns the module off image-wide: every user, new and existing. Run as root inside Hydra's
# Ubuntu root; safe to run again. Writes one block into /etc/xdg/kded5rc (the system default
# of KDE's daemon, kded6, which still reads kded5rc):
#
#   [Module-donationmessage]
#   autoload=false
#
# without KDE's [$i] mark, so a user who switches the module on again in their own
# ~/.config/kded5rc (System Settings > System > Background Services > "Donation Message")
# keeps it. The rest of /etc/xdg/kded5rc (an administrator's lines, other blocks such as
# tools/automount's) is left as it is; an administrator's own [Module-donationmessage] group
# there wins and nothing is added.
#
# Usage: bash install-no-donate.sh [--remove]
# The last line is HYDRA-NO-DONATE OK (or FAILED with the reason).
# Check, as the user in the desktop session (after logging in again):
#   qdbus6 org.kde.kded6 /kded org.kde.kded6.loadedModules | grep -x donationmessage
#   (no output: not loaded)
set -u
umask 022
fail() { echo "HYDRA-NO-DONATE FAILED ($*)"; exit 1; }
[ "$(id -u)" = 0 ] || fail "not root"
RC=/etc/xdg/kded5rc
MARK="# Hydra (22-S, tools/kde-donate/install-no-donate.sh)"
MARK_RE=$(printf '%s' "$MARK" | sed 's/[][\/.*^$]/\\&/g')
if [ "${1:-}" = "--remove" ]; then
    if [ -f $RC ] && grep -q "^$MARK_RE" $RC; then
        # (only our block: from the mark to the next blank line)
        sed -i "/^$MARK_RE/,/^\$/d" $RC
        [ -s $RC ] || rm -f $RC
    fi
    echo "HYDRA-NO-DONATE OK (removed)"
    exit 0
fi
if ! ls /usr/lib/*/qt6/plugins/kf6/kded/donationmessage.so /usr/lib/qt6/plugins/kf6/kded/donationmessage.so \
    /usr/lib64/qt6/plugins/kf6/kded/donationmessage.so 2>/dev/null | grep -q .; then
    echo "[no-donate] KDE's donationmessage module is not installed (Plasma before 6.2?): the setting is written anyway"
fi
mkdir -p /etc/xdg
touch $RC
if grep -q "^$MARK_RE" $RC; then
    echo "HYDRA-NO-DONATE OK (already there)"
    exit 0
fi
if grep -q '^\[Module-donationmessage\]' $RC; then
    echo "[no-donate] $RC has its own [Module-donationmessage] group: kept, nothing added"
    echo "HYDRA-NO-DONATE OK (administrator's setting kept)"
    exit 0
fi
[ -s $RC ] && [ -n "$(tail -c1 $RC)" ] && echo >> $RC
cat >> $RC <<EOB
$MARK: no yearly "Donate to KDE"
# notification for any user (a user's own kded5rc can switch it on again).
[Module-donationmessage]
autoload=false

EOB
grep -q '^\[Module-donationmessage\]' $RC || fail "$RC not written"
echo "HYDRA-NO-DONATE OK"
