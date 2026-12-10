#!/bin/bash
# Hydra diagnostics stick (wave 16, group 16-D, review round 1): host tests of the shell
# helpers, run in any Linux (WSL) without a disk or a VM:
#
#   bash tools/diag/test-diag.sh          (as root also checks the installer's hash refusal
#                                          of a wrong payload; nothing is installed)
#
# A fake /sys/block holds a "drive" whose model and serial carry shell and markup text.
# Ends with "TEST-DIAG OK" or "TEST-DIAG FAILED (n)".
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FAIL=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
not() { ! "$@"; }
# no quote, $, backquote, backslash, < > & or control character in $1
plain() {
    local pat='['"'"'"$`\\<>&]'
    [[ ! $1 =~ $pat ]] && ! printf '%s' "$1" | LC_ALL=C grep -q '[[:cntrl:]]'
}

export HD_SYSBLOCK=$T/sys HD_UDEV=$T/udev HD_TEXT=1
mkdir -p "$HD_SYSBLOCK/sdz/device" "$HD_SYSBLOCK/sdy/device" "$HD_SYSBLOCK/loop7" "$HD_UDEV"
evil=$'WDC\'; touch '"$T"$'/pwned; echo \'$(id)`id`\\ <b>big</b> &amp; \e[2J\r\n'
printf '%s' "$evil" > "$HD_SYSBLOCK/sdz/device/model"
printf '%s' "SN'\$(touch $T/pwned2)<i>" > "$HD_SYSBLOCK/sdz/device/serial"
echo "8:250" > "$HD_SYSBLOCK/sdz/dev"
echo "8:240" > "$HD_SYSBLOCK/sdy/dev"
echo "7:7" > "$HD_SYSBLOCK/loop7/dev"
printf 'Samsung SSD 870 EVO 1TB' > "$HD_SYSBLOCK/sdy/device/model"
# shellcheck source=root/usr/local/lib/hydra-diag/lib.sh
. "$HERE/root/usr/local/lib/hydra-diag/lib.sh"

# 1 / 6: what the drive reports is cleaned before it is shown or used
m=$(hd_model sdz) s=$(hd_serial sdz)
check "model: no quotes, \$, backquote, backslash, < > &, control characters" plain "$m"
check "serial cleaned too" plain "$s"
check "(the raw model has them)" not plain "$evil"
check "a plain model is kept as it is" test "$(hd_model sdy)" = "Samsung SSD 870 EVO 1TB"
check "model at most 64 characters" test ${#m} -le 64
# the checkup's way: the text reaches bash -c only as a variable
export HD_DESC=$evil
bash -c 'printf "%s\n" "$HD_DESC" > /dev/null'
check "the drive's text runs nothing" test ! -e "$T/pwned" -a ! -e "$T/pwned2"
# and the old way would have run it (the test sees the attack)
bash -c "echo '$evil'" > /dev/null 2>&1
check "(the old checkup line would have run it)" test -e "$T/pwned"

# round 2, N6: no leading "-" (an option for kdialog or another program)
check "a leading - is removed" test "$(hd_clean '--help me')" = "help me"
# N4: control characters out of other programs' output, tabs and new lines kept
out=$(printf 'a\tb\e[2Jc\rd\n' | hd_noctl)
check "control characters removed (tab, new line kept)" test "$out" = "$(printf 'a\tb[2Jcd')"
# N8: new files only; a second one in the same minute gets a suffix; a link is never written through
f1=$(hd_newfile "$T/rep" .txt) && f2=$(hd_newfile "$T/rep" .txt)
check "a second report gets its own file" test "$f1" = "$T/rep.txt" -a "$f2" = "$T/rep-1.txt"
ln -s "$T/victim" "$T/lnk.txt"
f3=$(hd_newfile "$T/lnk" .txt)
check "a link left there is not written through" test "$f3" = "$T/lnk-1.txt" -a ! -e "$T/victim"

# 4: the system disk check fails closed
check "no udev record: counted as the system disk" hd_is_system sdz
echo "E:ID_SERIAL=x" > "$HD_UDEV/b8:250"
check "a record without UDISKS_SYSTEM: another disk" not hd_is_system sdz
echo "E:UDISKS_SYSTEM=1" >> "$HD_UDEV/b8:250"
check "a record with UDISKS_SYSTEM=1: the system disk" hd_is_system sdz
echo "E:ID_SERIAL=y" > "$HD_UDEV/b7:7"
check "a loop device: counted as the system disk" hd_is_system loop7
touch "$HD_UDEV/b8:240"; chmod 000 "$HD_UDEV/b8:240"
if [ "$(id -u)" != 0 ]; then check "an unreadable record: the system disk" hd_is_system sdy; fi

# 2: the installer refuses a payload without its hash, or with a hash over plain http
INST=$HERE/install-diag-tools.sh
echo payload > "$T/p.tar.gz"
out=$(bash "$INST" "$T/p.tar.gz" 2>&1)
check "installer: no hash, nothing installed" grep -q "FAILED (no payload checksum)" <<< "$out"
for h in http://example.invalid/p.sha256 https://example.invalid/p.sha256 "$T/p.sha256" abc; do
    out=$(bash "$INST" "$T/p.tar.gz" "$h" 2>&1)
    check "installer: '$h' as the hash refused" grep -q "FAILED (payload checksum not a hash)" <<< "$out"
done
if [ "$(id -u)" = 0 ]; then
    out=$(HD_DIAG_STATE=$T/state bash "$INST" "$T/p.tar.gz" "$(printf '0%.0s' {1..64})" 2>&1)
    check "installer: a wrong hash stops before apt" grep -q "FAILED (payload checksum)" <<< "$out"
    check "installer: its work folder is gone" bash -c '! ls -d /var/tmp/hydra-diag-install.* 2>/dev/null | grep -q .'
    out=$(HD_DIAG_STATE=$T/state bash "$INST" "$T/p.tar.gz" "$(sha256sum "$T/p.tar.gz" | cut -c1-64)" 2>&1 | head -3)
    check "installer: the right hash is accepted" grep -q "payload checksum OK" <<< "$out"
else
    echo "skip installer hash checks (not root)"
fi

# 13: the downloads loop reads its list on descriptor 3
check "installer: list read on descriptor 3" grep -q 'done 3< "\$P/downloads.txt"' "$INST"

for f in "$HERE"/root/usr/local/bin/hydra-diag-* "$HERE"/root/usr/local/lib/hydra-diag/lib.sh "$INST"; do
    bash -n "$f" || bad "syntax: $f"
done
if [ $FAIL = 0 ]; then echo "TEST-DIAG OK"; else echo "TEST-DIAG FAILED ($FAIL)"; exit 1; fi
