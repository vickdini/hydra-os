#!/bin/bash
# w31-q: builds Proton from Valve's public source with Valve's public Proton SDK image, with
# no Docker and no Steam login, and packs it for tools/steam/install-proton.sh --proton.
# As root on a Linux host with ~40 GB free (WSL: keep WORK on the WSL disk, not /mnt/*):
#   build-proton.sh WORK [TAG]        (TAG default proton-11.0-3)
# Output: WORK/proton-hydra-s4.tar.gz (top directory "dist": proton, files/, ...).
# The SDK image (registry.gitlab.steamos.cloud/proton/steamrt4/sdk, pulled anonymously, each
# layer's sha256 checked) runs through fakedocker.sh (unshare -m + chroot) instead of docker.
# Needs: git, curl, python3, make, tar, unshare. Takes hours (wine, dxvk, vkd3d-proton, ...).
set -e
D=$(cd "$(dirname "$0")" && pwd)
W=${1:?WORK directory}; TAG=${2:-proton-11.0-3}
mkdir -p "$W"; cd "$W"
[ -d proton-src ] || git clone --depth 1 --branch "$TAG" --recurse-submodules --shallow-submodules -j 6 https://github.com/ValveSoftware/Proton.git proton-src
IMG=$(sed -n 's/^\tSTEAMRT_IMAGE ?= \(registry[^ ]*x86_64:[^ ]*\)$/\1/p' proton-src/Makefile.in | head -1)
[ -n "$IMG" ] || { echo "no STEAMRT_IMAGE in Makefile.in"; exit 1; }
REPO=${IMG#registry.gitlab.steamos.cloud/}; REPO=${REPO%:*}; ITAG=${IMG##*:}
echo "SDK image: $REPO:$ITAG"
[ -f sdk.layers/config.json ] && [ -d sdk/usr ] || bash "$D/pull-sdk.sh" "$REPO" "$ITAG" "$W/sdk"
export FAKEDOCKER_ROOT=$W/sdk
install -m 755 "$D/fakedocker.sh" "$W/fakedocker"
mkdir -p pbuild; cd pbuild
[ -f Makefile ] || ../proton-src/configure.sh --container-engine="$W/fakedocker" --build-name=hydra-s4
make -j"$(nproc)" dist
cd ..
tar czf proton-hydra-s4.tar.gz -C pbuild dist
sha256sum proton-hydra-s4.tar.gz
echo BUILD-PROTON-OK
