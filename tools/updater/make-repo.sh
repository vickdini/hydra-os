#!/bin/bash
# A signed APT repository of Hydra's packages (w28-u; docs/updater.md): a plain directory
# tree any static HTTP server (or file://) can serve.
#
#   make-repo.sh REPO GNUPGHOME KEYID DEB...
#
# The .debs go into REPO/pool/main/ (append-only: earlier versions stay, so
# `hydra-update rollback` can go back to them; the same file name with other bytes is
# refused). Then the index is made anew: dists/hydra/main/binary-amd64/Packages{,.gz,.xz}
# (apt-ftparchive), dists/hydra/Release (SHA256 and SHA512 sums) signed with KEYID from
# GNUPGHOME as InRelease (clear-signed) and Release.gpg (detached), and the public key as
# REPO/hydra-archive-keyring.asc. Clients: hydra-update setup URL KEYFILE [FINGERPRINT]
# (the key must reach them by a trusted way, not from the repository itself).
# Needs apt-ftparchive (apt-utils) and gpg. The private key never enters REPO.
set -euo pipefail
[ $# -ge 3 ] || { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
REPO=$1; GH=$2; KEY=$3; shift 3
die() { echo "make-repo: $*" >&2; exit 1; }
for c in apt-ftparchive gpg gzip xz; do command -v $c >/dev/null || die "$c is missing"; done
mkdir -p "$REPO/pool/main" "$REPO/dists/hydra/main/binary-amd64"
for d in "$@"; do
    b=$(basename "$d")
    case $b in hydra-*_*_*.deb) ;; *) die "not a Hydra package name: $b" ;; esac
    if [ -e "$REPO/pool/main/$b" ]; then
        cmp -s "$d" "$REPO/pool/main/$b" || die "$b is in the repository already with other contents (give a new version)"
        echo "make-repo: $b there already"
    else
        cp "$d" "$REPO/pool/main/$b.part" && mv "$REPO/pool/main/$b.part" "$REPO/pool/main/$b"
        echo "make-repo: added $b"
    fi
done
cd "$REPO"
P=dists/hydra/main/binary-amd64
apt-ftparchive packages pool/main > $P/Packages.new
gzip -9 -n -c $P/Packages.new > $P/Packages.gz.new
xz -9 -c $P/Packages.new > $P/Packages.xz.new
for f in Packages Packages.gz Packages.xz; do mv $P/$f.new $P/$f; done
printf 'Archive: hydra\nComponent: main\nOrigin: Hydra\nLabel: Hydra\nArchitecture: amd64\n' > $P/Release
apt-ftparchive -o APT::FTPArchive::Release::Origin=Hydra -o APT::FTPArchive::Release::Label=Hydra \
    -o APT::FTPArchive::Release::Suite=hydra -o APT::FTPArchive::Release::Codename=hydra \
    -o APT::FTPArchive::Release::Architectures="amd64 all" -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Description="Hydra OS's own packages" \
    -o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false \
    release dists/hydra > dists/hydra/Release.new
mv dists/hydra/Release.new dists/hydra/Release
G=(gpg --homedir "$GH" --batch --yes --pinentry-mode loopback --passphrase '' --digest-algo SHA512 --local-user "$KEY")
"${G[@]}" --clearsign -o dists/hydra/InRelease.new dists/hydra/Release
"${G[@]}" --armor --detach-sign -o dists/hydra/Release.gpg.new dists/hydra/Release
mv dists/hydra/InRelease.new dists/hydra/InRelease; mv dists/hydra/Release.gpg.new dists/hydra/Release.gpg
gpg --homedir "$GH" --batch --armor --export "$KEY" > hydra-archive-keyring.asc
grep -q "PRIVATE" hydra-archive-keyring.asc && die "a private key was exported (never)"
FPR=$(gpg --homedir "$GH" --batch --with-colons --fingerprint "$KEY" | awk -F: '/^fpr:/ {print $10; exit}')
echo "make-repo: $(grep -c '^Package:' $P/Packages) package versions; signed by $FPR"
echo "MAKE-REPO OK"
