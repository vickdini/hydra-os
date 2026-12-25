#!/bin/bash
# w27-f: renders install-bluetooth.sh's obexd wrapper and checks its start backoff
# Run from anywhere: bash tests/bluetooth/obexd_wrapper_test.sh (Linux or WSL; no Hydra needed).
set -e
cd "$(dirname "$0")/../.."
T=$(mktemp -d)
say() { echo "$*"; }; fail() { echo "FAIL $*"; exit 1; }
eval "$(sed -n '/^OBX_MARK=/p; /^set_obx() {/,/^}/p' tools/bluetooth/install-bluetooth.sh)"
OBX=$T/svc/org.bluez.obex.service; OBXW=$T/lib/obexd
set_obx
sed -i "s#/usr/libexec/bluetooth/obexd#$T/fake#g" $OBXW
printf '#!/bin/sh\nexit 0\n' > $T/fake; chmod 755 $T/fake
sh -n $OBXW
export XDG_RUNTIME_DIR=$T
for i in 1 2 3 4 5; do s=$(date +%s%N); $OBXW 2>>$T/err; e=$(date +%s%N); echo "start $i: $(( (e-s)/1000000 )) ms"; done
cat $T/err
rm -rf $T
