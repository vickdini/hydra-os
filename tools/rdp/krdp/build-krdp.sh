#!/bin/bash
# Builds Hydra's KRdp package: Ubuntu 26.04's krdp 6.6.4 with input through libei
# (EiConnection.{h,cpp}, apply.py). Run as root in an Ubuntu 26.04 root with deb-src lines:
#
#   bash build-krdp.sh WORK_DIR [OUT_DIR]
#
# Installs krdp's build dependencies (apt-get build-dep), builds with dpkg-buildpackage and
# copies krdp_6.6.4-0ubuntu1hydra3_amd64.deb to OUT_DIR (default WORK_DIR). The build
# dependencies newly installed are listed in WORK_DIR/build-deps.new (remove them afterwards
# with: apt-get purge $(cat WORK_DIR/build-deps.new)).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=${1:?usage: build-krdp.sh WORK_DIR [OUT_DIR]}
OUT=${2:-$W}
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
mkdir -p "$W" "$OUT"
cd "$W"
dpkg-query -W -f '${Package}\n' | sort > build-deps.before
apt-get build-dep -y -q krdp > build-deps.log 2>&1
apt-get install -y -q --no-install-recommends libei-dev dpkg-dev fakeroot >> build-deps.log 2>&1
dpkg-query -W -f '${Package}\n' | sort > build-deps.after
comm -13 build-deps.before build-deps.after > build-deps.new
rm -rf krdp-6.6.4
apt-get source -q krdp=6.6.4-0ubuntu1 > source.log 2>&1
python3 "$HERE/apply.py" krdp-6.6.4
cd krdp-6.6.4
# (-b: binary only, the backport needs no source package; -d: build-dep was installed above)
DEB_BUILD_OPTIONS="nocheck parallel=$(nproc)" dpkg-buildpackage -b -uc -us -d > ../build.log 2>&1 || { tail -40 ../build.log; exit 1; }
# Unit test of the backport (mapToRegion) against the library just built
O=$(ls -d obj-*)
g++ -std=c++20 -fPIC -o ../test_eiconnection "$HERE/test_eiconnection.cpp" -Isrc -I"$O/src" \
    $(pkg-config --cflags Qt6Core) -L"$O/bin" -lKRdp $(pkg-config --libs Qt6Core)
QT_QPA_PLATFORM=offscreen LD_LIBRARY_PATH="$O/bin" ../test_eiconnection
cd ..
ls -la ./*.deb
cp krdp_6.6.4-0ubuntu1hydra3_amd64.deb "$OUT/"
sha256sum "$OUT/krdp_6.6.4-0ubuntu1hydra3_amd64.deb"
