#!/bin/bash
# w29-a: installs VS Code from Microsoft's APT repository on Hydra (the Ubuntu root), as the
# package itself does it: the repository key in /etc/apt/keyrings, the source list, `apt-get
# install code`. No licence or account is accepted here; VS Code's own first-run screens
# (Copilot sign-in, telemetry notice) are the user's to answer.
# Needs the user's OK before it runs on the NUC. Run as root:
#   sudo bash tools/apps/install-vscode.sh            (install or upgrade)
#   sudo bash tools/apps/install-vscode.sh --check    (only report what is there)
# Prints W29A-INSTALL lines; exit 0 when `code --version` answers afterwards.
set -u
o() { echo "W29A-INSTALL $*"; }
[ "$(id -u)" = 0 ] || { o "run as root"; exit 2; }
if [ "${1:-}" = --check ]; then
  o "code: $(dpkg-query -W code 2>&1 | tr '\n' ' ')"
  o "chrome-sandbox: $(stat -c '%A %U' /usr/share/code/chrome-sandbox 2>&1)"
  o "userns: max_user_namespaces=$(cat /proc/sys/user/max_user_namespaces 2>&1)"
  exit 0
fi
export DEBIAN_FRONTEND=noninteractive
# Microsoft's repository key (Microsoft (Release signing) <gpgsecurity@microsoft.com>): only
# a download with exactly this fingerprint is installed
MS_FPR=BC528686B50D79E339D3721CEB3E94ADBE1229CF
KEYRING=/etc/apt/keyrings/packages.microsoft.gpg
mkdir -p /etc/apt/keyrings
fprs() { gpg --show-keys --with-colons "$1" 2>/dev/null | awk -F: '$1 == "fpr" { print $10 }'; }
if [ ! -s $KEYRING ] || [ "$(fprs $KEYRING)" != "$MS_FPR" ]; then
  t=$(mktemp -d)
  # (built in a temporary directory and moved into place whole: a failed download or gpg
  # leaves nothing behind)
  if ! curl -fsS https://packages.microsoft.com/keys/microsoft.asc -o "$t/ms.asc"; then
    o "key download failed"; rm -rf "$t"; exit 1
  fi
  got=$(fprs "$t/ms.asc" | tr '\n' ' ' | sed 's/ $//')
  if [ "$got" != "$MS_FPR" ]; then
    o "key fingerprint mismatch: got '$got', want $MS_FPR"; rm -rf "$t"; exit 1
  fi
  if ! gpg --dearmor < "$t/ms.asc" > "$t/ms.gpg" || [ ! -s "$t/ms.gpg" ]; then
    o "gpg --dearmor failed"; rm -rf "$t"; exit 1
  fi
  chmod 644 "$t/ms.gpg"
  mv -f "$t/ms.gpg" $KEYRING
  rm -rf "$t"
fi
chmod 644 $KEYRING
o "key: $(fprs $KEYRING)"
echo "deb [arch=amd64 signed-by=$KEYRING] https://packages.microsoft.com/repos/code stable main" > /etc/apt/sources.list.d/vscode.list
chmod 644 /etc/apt/sources.list.d/vscode.list
# The package's postinst would add Microsoft's repository a second time (as
# vscode.sources, a deb822 file with its own key copy): told not to (debconf question
# code/add-microsoft-repo), the list above is the only one
echo "code code/add-microsoft-repo boolean false" | debconf-set-selections
timeout 900 apt-get update -q > /var/log/hydra-install-vscode.log 2>&1 || o "apt-get update rc=$? (see /var/log/hydra-install-vscode.log)"
timeout 1800 apt-get install -y -q code git >> /var/log/hydra-install-vscode.log 2>&1
rc=$?
o "apt-get install rc=$rc"
v=$(sudo -u "${SUDO_USER:-hydra}" HOME="$(getent passwd "${SUDO_USER:-hydra}" | cut -d: -f6)" timeout 60 code --version 2>&1 | head -1)
o "code --version: $v"
o "chrome-sandbox: $(stat -c '%A %U' /usr/share/code/chrome-sandbox 2>&1)"
[ $rc = 0 ] && [ -n "$v" ] && case "$v" in [0-9]*) exit 0;; esac
exit 1
