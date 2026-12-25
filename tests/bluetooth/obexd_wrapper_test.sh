#!/bin/bash
# w27-f: renders install-bluetooth.sh's obexd wrapper and checks its start backoff
# Run from anywhere: bash tests/bluetooth/obexd_wrapper_test.sh (Linux or WSL; no Hydra needed).
set -e
cd "$(dirname "$0")/../.."
T=$(mktemp -d)
touch $T/stamp; sleep 1  # (review 2: files in /tmp newer than this are this run's)
say() { echo "$*"; }; fail() { echo "FAIL $*"; exit 1; }
eval "$(sed -n '/^OBX_MARK=/p; /^set_obx() {/,/^}/p' tools/bluetooth/install-bluetooth.sh)"
OBX=$T/svc/org.bluez.obex.service; OBXW=$T/lib/obexd
set_obx
sed -i "s#/usr/libexec/bluetooth/obexd#$T/fake#g" $OBXW
printf '#!/bin/sh\nexit 0\n' > $T/fake; chmod 755 $T/fake
sh -n $OBXW
export XDG_RUNTIME_DIR=$T
ms=()
for i in 1 2 3 4 5; do s=$(date +%s%N); $OBXW 2>>$T/err; e=$(date +%s%N); ms+=($(( (e-s)/1000000 ))); echo "start $i: ${ms[-1]} ms"; done
cat $T/err
ok=1
for i in 0 1 2; do [ "${ms[$i]}" -lt 800 ] || { echo "FAIL start $((i+1)) waited ${ms[$i]} ms (want none)"; ok=0; }; done
[ "${ms[3]}" -ge 900 ] && [ "${ms[3]}" -lt 2500 ] || { echo "FAIL start 4: ${ms[3]} ms (want ~1 s)"; ok=0; }
[ "${ms[4]}" -ge 3900 ] && [ "${ms[4]}" -lt 5500 ] || { echo "FAIL start 5: ${ms[4]} ms (want ~4 s)"; ok=0; }
grep -q "start 5 within 60 s: waiting 4 s first" $T/err || { echo "FAIL no log line for start 5"; ok=0; }
# without XDG_RUNTIME_DIR: no state file, no wait
unset XDG_RUNTIME_DIR
s=$(date +%s%N); $OBXW 2>/dev/null; e=$(date +%s%N)
[ $(( (e-s)/1000000 )) -lt 800 ] || { echo "FAIL a start without XDG_RUNTIME_DIR waited"; ok=0; }
# (review 2: only files of this run: an older wrapper may have left some)
[ -n "$(find /tmp -maxdepth 1 -name 'hydra-obexd-starts*' -newer $T/stamp 2>/dev/null)" ] && { echo "FAIL a state file in /tmp"; ok=0; }
rm -rf $T
[ $ok = 1 ] && echo "OBEXD WRAPPER PASS" || { echo "OBEXD WRAPPER FAIL"; exit 1; }
