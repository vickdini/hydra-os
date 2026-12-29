#!/bin/bash
# Wave 29 (29-W): cross-checks the Wi-Fi driver's WPA3 code against hostapd 2.11 (BSD).
#
#   bash tools/wifi/hostap-interop.sh [build|vectors|test|all]   (as root in WSL)
#
# build:   downloads hostapd-2.11.tar.gz (checked by its SHA-256) into $W (default
#          /root/w29w, on the WSL disk), builds tools/wifi/hostap-peer/hostap_peer.c
#          against it inside the Ubuntu 26.04 root /opt/u2604 (its gcc and libssl-dev;
#          a private mount namespace binds $W there, nothing is left in the root).
# vectors: writes tests/host-w29-w/vectors/hostapd-2.11.txt (40 SAE cases, half H2E, and
#          their AKM 8 PTK/MIC lines) made by hostapd for both ends.
# test:    prints the command that runs the live tests (cargo runs on Windows; it starts
#          the peer through wsl.exe): HYDRA_HOSTAP_PEER="wsl -u root -- $W/hostap-peer".
#
# No hostapd source goes into Hydra's tree. The SSIDs and passwords are made up.
set -euo pipefail
W=${W:-/root/w29w}
HV=hostapd-2.11
SHA=2b3facb632fd4f65e32f4bf82a76b4b72c501f995a4f62e330219fe7aed1747a
ROOT=/opt/u2604
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
what=${1:-all}

fetch() {
	mkdir -p "$W/src"
	cd "$W/src"
	[ -f $HV.tar.gz ] || curl -sSfLO https://w1.fi/releases/$HV.tar.gz
	echo "$SHA  $HV.tar.gz" | sha256sum -c --quiet
	[ -d $HV ] || tar xzf $HV.tar.gz
}

build() {
	fetch
	mkdir -p "$W/peer"
	cp "$HERE/hostap-peer/hostap_peer.c" "$HERE/hostap-peer/stubs.c" "$W/peer/"
	[ -f $ROOT/usr/include/openssl/evp.h ] || { echo "needs libssl-dev in $ROOT" >&2; exit 1; }
	[ -d $ROOT/mnt ] || { echo "no $ROOT/mnt" >&2; exit 1; }
	unshare -m bash -c "
		set -e
		mount --make-rprivate /
		mount --bind '$W' $ROOT/mnt
		chroot $ROOT /bin/bash -c '
			set -e
			cd /mnt
			S=src/$HV/src
			D=\"-DCONFIG_SAE -DCONFIG_ECC -DCONFIG_SHA256 -DCONFIG_SHA384 -DCONFIG_SHA512 \
			   -DCONFIG_IEEE80211W -DCONFIG_NO_RADIUS -DCONFIG_NO_ACCOUNTING -DCONFIG_NO_VLAN \
			   -DCONFIG_OPENSSL_CMAC -DCONFIG_CRYPTO_INTERNAL_NONE -DHOSTAPD -DCONFIG_NO_STDOUT_DEBUG_NOT \
			   -DCONFIG_DEBUG_FILE -DOPENSSL_API_COMPAT=0x10101000L -DOPENSSL_SUPPRESS_DEPRECATED\"
			I=\"-I\$S -I\$S/utils -I\$S/ap -Isrc/$HV/hostapd\"
			gcc -O1 -g -w \$D \$I -o hostap-peer peer/hostap_peer.c \
				\$S/common/sae.c \$S/common/dragonfly.c \$S/common/wpa_common.c \
				\$S/common/ieee802_11_common.c \
				\$S/ap/wpa_auth.c \$S/ap/wpa_auth_ie.c \$S/ap/pmksa_cache_auth.c \
				\$S/crypto/crypto_openssl.c \$S/crypto/dh_groups.c \$S/crypto/random.c \
				\$S/crypto/sha256-prf.c \$S/crypto/sha256-kdf.c \$S/crypto/sha384-prf.c \
				\$S/crypto/sha384-kdf.c \$S/crypto/sha512-kdf.c \$S/crypto/sha512-prf.c \
				\$S/crypto/sha1-prf.c \$S/crypto/aes-siv.c \$S/crypto/aes-ctr.c \
				\$S/utils/common.c \$S/utils/wpabuf.c \$S/utils/os_unix.c \
				\$S/utils/wpa_debug.c \$S/utils/bitfield.c \
				peer/stubs.c -lssl -lcrypto
		'
	"
	echo "built $W/hostap-peer"
}

vectors() {
	mkdir -p "$REPO/tests/host-w29-w/vectors"
	out="$REPO/tests/host-w29-w/vectors/hostapd-2.11.txt"
	{
		echo "# Made by hostapd 2.11's src/common/sae.c and wpa_common.c (BSD) for both ends:"
		echo "# tools/wifi/hostap-interop.sh vectors (wave 29, 29-W). Made-up SSIDs and passwords."
		run_peer vectors 40
	} > "$out.tmp"
	mv "$out.tmp" "$out"
	echo "wrote $out ($(grep -c '^sae' "$out") SAE cases)"
}

run_peer() {
	# the peer was linked inside the Ubuntu root: it runs there (a private mount namespace)
	unshare -m bash -c "mount --make-rprivate / && mount --bind '$W' $ROOT/mnt && exec chroot $ROOT /mnt/hostap-peer $*"
}

case $what in
build) build ;;
vectors) vectors ;;
run) shift; run_peer "$@" ;;
test) echo "cd tests/host-w29-w && HYDRA_HOSTAP_PEER='wsl -u root -- bash $REPO_WSL/tools/wifi/hostap-interop.sh run ap' cargo test --offline" ;;
all) build; vectors ;;
*) echo "usage: $0 [build|vectors|run ARGS|test|all]" >&2; exit 2 ;;
esac
