#!/bin/bash
# Hydra remote access (wave 16, group 16-R): installs the SSH server and Hydra's remote-test
# commands into the Ubuntu root of a Hydra pool. Run as root inside Hydra's Ubuntu chroot,
# online (the lead runs it at the deploy):
#
#   bash install-remote.sh PAYLOAD SHA256
#
# PAYLOAD is hydra-remote-files.tar.gz (tools/remote/make-payload.sh), a local path or an
# http(s) URL; SHA256 is its hash (64 hex digits). Nothing is enabled: the SSH server starts
# only after someone runs add-lab-key on the machine. Each step is safe to run again.
#   1. apt: openssh-server, openssh-sftp-server, rsync, mtools, efibootmgr (no service is
#      started: there is no systemd)
#   2. the host keys the package made are removed (unless remote access is on here): every
#      machine made from this pool makes its own (hydra-remote-start, add-lab-key)
#   3. the payload's files into /: hydra-trial, hydra-watchdog, hydra-shot,
#      hydra-remote-report, add-lab-key (/usr/local/sbin), hydra-remote-start
#      (/usr/local/libexec), /etc/hydra/remote/sshd_config
#   4. the last line is HYDRA-REMOTE OK (or HYDRA-REMOTE FAILED with the reason)
set -u
set -o pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
PAYLOAD=${1:?usage: install-remote.sh PAYLOAD SHA256}
SUM=${2:-}
fail() { echo "install-remote: $*"; echo "HYDRA-REMOTE FAILED ($*)"; exit 1; }
[[ $SUM =~ ^[0-9a-fA-F]{64}$ ]] || fail "the second argument must be the payload's SHA-256 (64 hex digits)"
[ "$(id -u)" = 0 ] || fail "run as root"
umask 022
W=$(mktemp -d /var/tmp/hydra-remote-install.XXXXXX) || fail "work folder"
trap 'rm -rf "$W"; rm -f /usr/sbin/policy-rc.d.hydra-remote' EXIT

# 1. Packages (no service starts while they are configured)
PKGS="openssh-server openssh-sftp-server rsync mtools efibootmgr"
missing=""
for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"; done
if [ -n "$missing" ]; then
    made_policy=0
    if [ ! -e /usr/sbin/policy-rc.d ]; then
        printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
        chmod 755 /usr/sbin/policy-rc.d
        made_policy=1
    fi
    apt-get update -q >/dev/null 2>&1
    apt-get install -y -q --no-install-recommends $missing > "$W/apt.log" 2>&1
    rc=$?
    [ $made_policy = 1 ] && rm -f /usr/sbin/policy-rc.d
    [ $rc = 0 ] || { tail -5 "$W/apt.log"; fail "apt-get install$missing"; }
fi
for c in /usr/sbin/sshd /usr/bin/ssh-keygen /usr/bin/rsync /usr/bin/mcopy /usr/bin/efibootmgr; do
    [ -x "$c" ] || fail "$c missing after the install"
done

# 2. No shared host keys in a pool image (a machine where remote access is on keeps its own)
if [ ! -f /etc/hydra/remote/enabled ]; then
    rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub
fi
# Ubuntu's own socket/service units would only matter under systemd; they stay disabled
rm -f /etc/systemd/system/sockets.target.wants/ssh.socket /etc/systemd/system/multi-user.target.wants/ssh.service 2>/dev/null

# 3. The payload
case $PAYLOAD in
    http://*|https://*) curl -fsSL --retry 3 --connect-timeout 30 -o "$W/p.tgz" "$PAYLOAD" || fail "download $PAYLOAD" ;;
    *) cp "$PAYLOAD" "$W/p.tgz" || fail "no $PAYLOAD" ;;
esac
GOT=$(sha256sum "$W/p.tgz" | cut -d' ' -f1)
[ "${GOT,,}" = "${SUM,,}" ] || fail "payload checksum $GOT is not $SUM"
mkdir "$W/x"
tar -xzf "$W/p.tgz" -C "$W/x" || fail "unpacking the payload"
[ -f "$W/x/root/etc/hydra/remote/sshd_config" ] || fail "the payload has no sshd_config"
# (enabled, the keys and the sudoers file are add-lab-key's: never in the payload)
cp -a "$W/x/root/." /
chmod 755 /usr/local/sbin/hydra-trial /usr/local/sbin/hydra-watchdog /usr/local/sbin/hydra-shot /usr/local/sbin/hydra-sleep-test /usr/local/sbin/hydra-remote-report /usr/local/sbin/add-lab-key /usr/local/libexec/hydra-remote-start
mkdir -p /etc/hydra/remote/authorized_keys /var/lib/hydra-trial
chmod 755 /etc/hydra /etc/hydra/remote /etc/hydra/remote/authorized_keys
# sudo looks the host name up: without it in /etc/hosts every sudo prints "unable to resolve host"
H=$(hostname 2>/dev/null)
if [ -n "$H" ] && ! grep -qE "[[:space:]]$H([[:space:]]|\$)" /etc/hosts 2>/dev/null; then
    printf '127.0.1.1\t%s\n' "$H" >> /etc/hosts
fi
/usr/sbin/sshd -t -f /etc/hydra/remote/sshd_config -o HostKey=/dev/null >/dev/null 2>&1 || true
echo "install-remote: installed; remote access is OFF until add-lab-key runs on the machine"
[ -f /etc/hydra/remote/enabled ] && echo "install-remote: (it was already enabled here: $(ls /etc/hydra/remote/authorized_keys))"
echo "HYDRA-REMOTE OK"
