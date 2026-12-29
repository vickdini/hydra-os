#!/bin/bash
# Host tests of the NetworkManager stand-in hydra-nm (wave 23, 23-N).
#   unit:        tests/hydra-nm/nmcore_test.c (driver texts, keyfiles, the activation state
#                machine on the fake driver: scan, connect, wrong password, unplug)
#   integration: tests/hydra-nm/integration.sh, only when the Ubuntu 26.04 chroot /opt/u2604
#                is there (Ubuntu's real nmcli 1.54 and busctl against the stand-in): inner.sh,
#                security.sh, wpa3.sh (wave 24: AP paths, WPA2/WPA3, saved connections), restart.sh
#                (wave 25: driver restart, the Wi-Fi country), vpn.sh
#                (wave 29: WireGuard and OpenVPN connections, a stub hydra-vpn), wired
# Run from WSL as root:  bash tests/hydra-nm/run.sh
set -e
cd "$(dirname "$0")/../.."
OUT=$(mktemp -d /tmp/w23n-unit.XXXXXX)
trap 'rm -rf "$OUT"' EXIT
gcc -O1 -g -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -Wno-sign-compare -Wno-format-truncation \
    -fsanitize=address,undefined -o "$OUT/nmcore_test" tests/hydra-nm/nmcore_test.c
"$OUT/nmcore_test"
# the stand-in itself must build without warnings
gcc -O2 -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-format-truncation -Werror -o "$OUT/hydra-nm" \
    userland/hydra-nm/hydra-nm.c -I/usr/include/dbus-1.0 -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
# review 2 (M-B): the polkit test switches exist only in the -DHYDRA_NM_TEST build (the one
# the integration tests run); the shipped build has neither the code nor the strings
gcc -O2 -DHYDRA_NM_TEST -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-format-truncation -Werror \
    -o "$OUT/hydra-nm-test" userland/hydra-nm/hydra-nm.c -I/usr/include/dbus-1.0 \
    -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
echo "hydra-nm: builds without warnings (shipped and test builds)"
n=$(strings "$OUT/hydra-nm" | grep -c -e test-polkit -e no-polkit -e vpn-tool -e vpn-run -e vpn-settings || true)
[ "$n" = 0 ] || { echo "FAIL: the shipped hydra-nm build contains polkit or VPN test switches ($n)"; exit 1; }
for o in --no-polkit "--test-polkit allow" "--vpn-tool /bin/true"; do
    rc=0; "$OUT/hydra-nm" $o --bus unix:path=/nonexistent >/dev/null 2>&1 || rc=$?
    [ "$rc" = 2 ] || { echo "FAIL: the shipped hydra-nm accepts $o (rc $rc)"; exit 1; }
done
echo "hydra-nm: the shipped build has no polkit test switches (strings 0, $o refused)"
if [ -x /opt/u2604/usr/bin/dbus-daemon ] && [ "$(id -u)" = 0 ] && [ "${SKIP_INTEGRATION:-0}" != 1 ]; then
    bash tests/hydra-nm/integration.sh
else
    echo "integration: skipped (needs root and /opt/u2604)"
fi
