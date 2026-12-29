#!/bin/bash
# w29-n (docs/nuc-fixes-w29.md): the pool-side changes of wave 29 group N on an installed
# Hydra (the NUC). Run as root in Hydra's Ubuntu root from a copy of the tree's tools/ in a
# private directory of the lab user (not /tmp):
#
#   ssh USER@HOST 'rm -rf ~/w29n && mkdir -m 700 ~/w29n' &&
#       scp -r tools USER@HOST:w29n/ &&
#       ssh USER@HOST 'sudo bash ~/w29n/tools/remote/w29n-nuc-install.sh'
#
# 1. /usr/local/sbin/hydra-trial: status from per-boot records (boot ID, BootCurrent,
#    BootNext, the kernel's image and stamp); `hydra-trial note-boot`.
# 2. /usr/local/libexec/hydra-remote-start: the trial-up line carries the boot ID; each boot
#    is recorded (hydra-trial note-boot) before sshd starts.
# 3. /usr/sbin/hydra-update: /var/log/hydra-update.log lines in local time with the offset.
# The files of an installed hydra package are replaced in place; the next package of wave 29
# carries the same files. The kernel and the drivers (e1000, the RTC written in UTC) come with
# the boot files (nuc-stage-bin.sh or a package). The old files are kept as *.w29n-old.
# The current boot is recorded at once (note-boot), so `hydra-trial status` is right from now.
# Ends with W29N-INSTALL-OK.
set -u
H=$(cd "$(dirname "$0")/../.." && pwd)
T=$H/tools
[ "$(id -u)" = 0 ] || { echo "W29N-INSTALL-FAIL: run as root"; exit 1; }
put() { # $1 source, $2 target
    [ -f "$1" ] || { echo "W29N-INSTALL-FAIL: no $1"; exit 1; }
    # (review 1: the first run's backup is the original; a second run keeps it)
    [ -e "$2" ] && [ ! -e "$2.w29n-old" ] && cp -p "$2" "$2.w29n-old"
    install -D -m 755 "$1" "$2" || { echo "W29N-INSTALL-FAIL: $2"; exit 1; }
    echo "installed $2 ($(sha256sum "$2" | cut -c1-12))"
}
put "$T/remote/root/usr/local/sbin/hydra-trial" /usr/local/sbin/hydra-trial
put "$T/remote/root/usr/local/libexec/hydra-remote-start" /usr/local/libexec/hydra-remote-start
put "$T/updater/root/usr/sbin/hydra-update" /usr/sbin/hydra-update
/usr/local/sbin/hydra-trial note-boot && echo "this boot recorded: $(tail -n 1 /var/lib/hydra-trial/history 2>/dev/null)"
/usr/local/sbin/hydra-trial status
echo W29N-INSTALL-OK
