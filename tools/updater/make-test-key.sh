#!/bin/bash
# A TEST signing key for the updater's VM tests (w28-u; docs/updater.md). Never for a real
# repository, never in the git tree: GNUPGHOME must lie outside any git work tree (default
# /root/hydra-update-testkey in WSL). No passphrase (a test key). Prints its fingerprint;
# the public half goes to GNUPGHOME/hydra-test-archive.asc.
#
#   make-test-key.sh [GNUPGHOME]
set -euo pipefail
GH=${1:-/root/hydra-update-testkey}
die() { echo "make-test-key: $*" >&2; exit 1; }
mkdir -p "$GH"; chmod 700 "$GH"
GH=$(cd "$GH" && pwd)
git -C "$GH" rev-parse --is-inside-work-tree >/dev/null 2>&1 && die "$GH is inside a git work tree: keep keys out of the repository"
case $GH in /mnt/*) die "$GH is on a Windows drive: keep the test key on the WSL disk" ;; esac
UID_="Hydra TEST archive key (VM tests only, not for real use)"
if ! gpg --homedir "$GH" --batch --list-secret-keys "$UID_" >/dev/null 2>&1; then
    gpg --homedir "$GH" --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "$UID_" ed25519 sign 1y
fi
FPR=$(gpg --homedir "$GH" --batch --with-colons --fingerprint "$UID_" | awk -F: '/^fpr:/ {print $10; exit}')
gpg --homedir "$GH" --batch --armor --export "$FPR" > "$GH/hydra-test-archive.asc"
echo "test key $FPR in $GH (public: $GH/hydra-test-archive.asc)"
echo "$FPR"
