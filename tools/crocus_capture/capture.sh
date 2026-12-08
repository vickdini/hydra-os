#!/bin/bash
# Captures crocus batches for tests/host-w14-r/captures (wave 14, Group R). Run as root in
# WSL: bash tools/crocus_capture/capture.sh MESA_TARBALL WHEEL_DIR
# Everything happens in /opt/u2604/tmp/os93-mesa (/tmp/os93-mesa inside the Ubuntu 26.04
# root, whose own Mesa 26.0.8 crocus is the one captured): the build tools come from pip
# wheels unpacked there (meson, ninja, mako, markupsafe, pyyaml), nothing is installed and
# apt is not touched. Only Mesa's Intel no-op drm-shim is built (crocus itself would need
# LLVM/CLC); it poses as the NUC's HD 5000 (0x0A26) and dumps every execbuffer.
# Delete the folder afterwards: rm -rf /opt/u2604/tmp/os93-mesa
set -e
TAR=$1; WHEELS=$2; REPO=$(cd "$(dirname "$0")/../.." && pwd)
R=/opt/u2604; W=/tmp/os93-mesa
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R$W/py $R$W/bin $R$W/cap
cd $R$W/py
for w in "$WHEELS"/*.whl; do python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall('.')" "$w"; done
chmod +x ninja-*.data/scripts/ninja
ln -sf $W/py/$(ls -d ninja-*.data)/scripts/ninja $R$W/bin/ninja
printf '#!/usr/bin/python3\nimport sys\nsys.path.insert(0, "%s/py")\nfrom mesonbuild.mesonmain import main\nsys.exit(main())\n' $W > $R$W/bin/meson
chmod +x $R$W/bin/meson
printf 'export PYTHONPATH=%s/py\nexport PATH=%s/bin:$PATH\n' $W $W > $R$W/env.sh
cd $R$W
[ -d mesa-26.0.8 ] || tar xJf "$TAR"
python3 "$REPO/tools/crocus_capture/patch_shim.py" $R$W/mesa-26.0.8
cp "$REPO/tests/linux/crocus_capture.c" $R$W/
chroot $R /bin/bash -c ". $W/env.sh; cd $W/mesa-26.0.8 && { [ -d build ] || meson setup build -Dbuildtype=debugoptimized -Dgallium-drivers= -Dvulkan-drivers= -Dplatforms= -Degl=disabled -Dgles2=disabled -Dgles1=disabled -Dopengl=false -Dglx=disabled -Dgbm=disabled -Dllvm=disabled -Dtools=drm-shim,intel -Dvalgrind=disabled -Dlibunwind=disabled -Dzstd=disabled; } && ninja -C build src/intel/tools/libintel_noop_drm_shim.so && cd $W && gcc -O1 -Wall -o crocus_capture crocus_capture.c -lEGL -lGLESv2 -lgbm"
rm -f $R$W/cap/*
for ph in clear draw blit query compute kwin; do
  chroot $R /bin/bash -c "cd $W && LD_PRELOAD=$W/mesa-26.0.8/build/src/intel/tools/libintel_noop_drm_shim.so INTEL_STUB_GPU_DEVICE_ID=0a26 HYDRA_BATCH_DUMP=$W/cap/$ph timeout 120 ./crocus_capture $ph 2>&1 | grep -v '^Unknown'"
  cp $R$W/cap/$ph.* "$REPO/tests/host-w14-r/captures/$ph.bin"
done
ls -l "$REPO/tests/host-w14-r/captures"
