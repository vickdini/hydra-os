#!/bin/bash
# nuc-push.sh: try a kernel on a Hydra machine once, safely (wave 16, group 16-R).
#
#   nuc-push.sh [-p PORT] [-k KEY] [-K KNOWN_HOSTS] [-l LOGHOST:PORT] [-w WAIT_S]
#               [-t TEST] [-n] HOST KERNEL.efi
#
# Copies KERNEL.efi to the machine, installs it as the trial kernel (hydra-trial install:
# BootNext, once), restarts the machine into it and waits until it answers on ssh again.
# Then it prints hydra-trial status: which kernel runs (the trial, or the good one after a
# fallback) and where the trial boot's log is. The good kernel stays the default; a trial
# that panics, hangs or does not come up within WAIT_S (600) falls back by itself.
# Make it the default afterwards with: nuc-run.sh HOST sudo hydra-trial promote
#
#   -l LOGHOST:PORT  the trial kernel sends its boot log there (run logcollect.py there)
#   -t TEST          hydra-trial's --test (hang=S, panic=S, noup): a deliberate failure;
#                    w18-c: gop=disconnect|noretry|none: the screen search's test words
#   -n               install only, no restart
# KEY / KNOWN_HOSTS as for nuc-run.sh.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
RUNOPTS=(); LOGTO=; WAIT=; TEST=; NOREBOOT=0
while getopts "p:k:K:l:w:t:n" o; do
    case $o in
        p|k|K) RUNOPTS+=("-$o" "$OPTARG") ;;
        l) LOGTO=$OPTARG ;; w) WAIT=$OPTARG ;; t) TEST=$OPTARG ;; n) NOREBOOT=1 ;;
        *) exit 2 ;;
    esac
done
shift $((OPTIND - 1))
[ $# = 2 ] || { sed -n '3,18p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
HOST=$1; K=$2
[ -r "$K" ] || { echo "nuc-push: no file $K" >&2; exit 2; }
run() { "$HERE/nuc-run.sh" "${RUNOPTS[@]}" "$HOST" "$@"; }
SUM=$(sha256sum "$K" | cut -d' ' -f1)
NAME=trial-$SUM.efi
echo "nuc-push: $K (sha256 $SUM) -> $HOST"
# Copy through ssh (no scp/sftp options needed), into hydra-lab's home, then check the sum there.
run "umask 077; cat > ~/$NAME.part && mv ~/$NAME.part ~/$NAME && sha256sum ~/$NAME" < "$K" | grep -q "^$SUM " \
    || { echo "nuc-push: the copy on $HOST is not the same file" >&2; exit 1; }
ARGS="install"
[ -n "$LOGTO" ] && ARGS="$ARGS --log-to $LOGTO"
[ -n "$WAIT" ] && ARGS="$ARGS --wait $WAIT"
[ -n "$TEST" ] && ARGS="$ARGS --test $TEST"
run "sudo hydra-trial $ARGS ~/$NAME; rc=\$?; rm -f ~/$NAME; exit \$rc" || { echo "nuc-push: hydra-trial install failed" >&2; exit 1; }
[ "$NOREBOOT" = 1 ] && { echo "nuc-push: installed; restart with: nuc-run.sh $HOST sudo hydra-trial reboot"; exit 0; }
# This boot: its boot id (when the kernel offers one) and its uptime
boot_of() { run "cat /proc/sys/kernel/random/boot_id 2>/dev/null; cut -d' ' -f1 /proc/uptime" 2>/dev/null | tr '\n' ' '; }
BEFORE=$(boot_of)
[ -n "$BEFORE" ] || { echo "nuc-push: $HOST does not answer" >&2; exit 1; }
read -r B_ID B_UP <<< "$BEFORE"
[ -n "$B_UP" ] || { B_UP=$B_ID; B_ID=; }
OUT=$(run "sudo hydra-trial reboot" </dev/null 2>&1)
echo "$OUT" | grep -v 'unable to resolve host'
echo "$OUT" | grep -q "HYDRA-TRIAL REBOOTING" || { echo "nuc-push: hydra-trial reboot did not start the restart" >&2; exit 1; }
echo "nuc-push: restarting $HOST; waiting for ssh (a fallback can take up to ${WAIT:-600} s plus two boots)"
LIMIT=$(( $(date +%s) + ${WAIT:-600} + 900 ))
sleep 20
# Back = a new boot: another boot id, or (without one) an uptime below the old one
new_boot() {
    local id up
    read -r id up <<< "$1"
    [ -n "$up" ] || { up=$id; id=; }
    [ -n "$up" ] || return 1
    if [ -n "$B_ID" ] && [ -n "$id" ]; then [ "$id" != "$B_ID" ]; return; fi
    awk -v a="$up" -v b="$B_UP" 'BEGIN { exit !(a + 0 < b + 0) }'
}
while :; do
    new_boot "$(boot_of)" && break
    [ "$(date +%s)" -lt "$LIMIT" ] || { echo "nuc-push: $HOST did not come back; the user has to look at it" >&2; exit 1; }
    sleep 10
done
echo "nuc-push: $HOST is back"
if [ -n "$TEST" ] && [ "${TEST#gop=}" = "$TEST" ]; then
    # A deliberate failure (w18-c: not the gop= words: that trial should come up): wait until the good kernel runs again
    echo "nuc-push: test $TEST: waiting for the fallback to the good kernel"
    while :; do
        IMG=$(run "cat /run/hydra/boot-image" 2>/dev/null)
        case "$IMG" in ''|*trial.efi*) ;; *) grep -q . <<< "$IMG" && break ;; esac
        [ "$(date +%s)" -lt "$LIMIT" ] || { echo "nuc-push: no fallback in time; the user has to look at it" >&2; exit 1; }
        sleep 10
    done
    echo "nuc-push: fell back: $IMG runs"
fi
run "sudo hydra-trial status"
