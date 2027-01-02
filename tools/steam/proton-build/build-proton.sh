#!/bin/bash
# w31-q: builds Proton from Valve's public source with Valve's public Proton SDK image, with
# no Docker and no Steam login, and packs it for tools/steam/install-proton.sh --proton.
#   build-proton.sh WORK
# Output: WORK/proton-hydra-s4.tar.gz (top directory "dist": proton, files/, ...).
#
# Run it on a DISPOSABLE Linux (a throwaway WSL instance, not the one holding the pool or
# the QEMU chroot): it runs as root, unpacks a container image as root, and fakedocker.sh
# binds the host's /dev and /sys into that root for the build's commands.
# Needs ~40 GB on that instance's own disk (not /mnt/*), git, curl, python3, make, tar,
# unshare. Takes hours (wine, dxvk, vkd3d-proton, ...).
#
# Pinned (change all three together; the SDK image is the one the tag's Makefile.in names):
PROTON_TAG=proton-11.0-3
PROTON_COMMIT=e78e12322b45bb31e95420a98d41e9aa13c2c07f
SDK_REPO=proton/steamrt4/sdk/x86_64
SDK_TAG=4.0.20260714.251823-0
SDK_DIGEST=sha256:6c1789cad862fd8ed9d46d71bbf8752bb7cb2336ab5e9680c0f0e3e7c88d77f1
set -e
D=$(cd "$(dirname "$0")" && pwd)
W=${1:?WORK directory}
mkdir -p "$W"; cd "$W"
if [ ! -d proton-src/.git ]; then
    rm -rf proton-src
    git clone --depth 1 --branch "$PROTON_TAG" --recurse-submodules --shallow-submodules -j 6 https://github.com/ValveSoftware/Proton.git proton-src
fi
got=$(git -C proton-src rev-parse HEAD)
[ "$got" = "$PROTON_COMMIT" ] || { echo "build-proton: $PROTON_TAG is $got, pinned $PROTON_COMMIT" >&2; exit 1; }
grep -q "STEAMRT_IMAGE ?= registry.gitlab.steamos.cloud/$SDK_REPO:$SDK_TAG\$" proton-src/Makefile.in \
    || { echo "build-proton: Makefile.in names another SDK image than $SDK_REPO:$SDK_TAG" >&2; exit 1; }
# (always: it checks the pinned manifest, skips finished layers and redoes an interrupted one)
bash "$D/pull-sdk.sh" "$SDK_REPO" "$SDK_DIGEST" "$W/sdk"
export FAKEDOCKER_ROOT=$W/sdk
install -m 755 "$D/fakedocker.sh" "$W/fakedocker"
mkdir -p pbuild; cd pbuild
[ -f Makefile ] || ../proton-src/configure.sh --container-engine="$W/fakedocker" --build-name=hydra-s4
make -j"$(nproc)" dist
cd ..
# (packed aside, then renamed: an interrupted run leaves no tarball that looks finished)
tar czf proton-hydra-s4.tar.gz.part -C pbuild dist
mv proton-hydra-s4.tar.gz.part proton-hydra-s4.tar.gz
sha256sum proton-hydra-s4.tar.gz
echo BUILD-PROTON-OK
