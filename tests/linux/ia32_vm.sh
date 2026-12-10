#!/bin/bash
# ia32_vm.sh (wave 16, group 16-I): the 32-bit checks inside the Ubuntu root of a test
# overlay, as root: the static test, the i386 install (tools/personality/install-i386.sh),
# the test again with the dynamic part, a PTRACE_SYSCALL tracer over it, then Ubuntu's own i386 bash and ls, unpacked from
# their packages into /tmp/r32 (never installed: the amd64 ones stay).
#   (esp/bin carries this file as ia32vm.chk and install-i386.sh as i386inst.chk: the boot
#   import takes ELF and .chk files) cp /bin/{ia32s.elf,ia32d.elf,ia32pt.elf,i386inst.chk,ia32vm.chk} /ubuntu/tmp/
#   linux chroot /ubuntu /usr/bin/bash -c 'echo hydra | sudo -S bash /tmp/ia32vm.chk'
# Prints "IA32VM PASS" or "IA32VM FAIL <what>" last.
cd /tmp || exit 1
FAILS=""
cat ia32s.elf > ia32s && chmod 755 ia32s
echo "== static, before the install"
timeout 300 ./ia32s > ia32s.out 2>&1; rc=$?
grep -a -E "FAIL|skip|IA32" ia32s.out || tail -5 ia32s.out
[ $rc = 0 ] || FAILS="$FAILS static"
echo "== install"
timeout 900 bash ./i386inst.chk 2>&1 | tail -4
dpkg --print-foreign-architectures
echo "== static + dynamic"
timeout 300 ./ia32s > ia32s2.out 2>&1; rc=$?
grep -a -E "FAIL|dynamic|IA32" ia32s2.out || tail -5 ia32s2.out
[ $rc = 0 ] && grep -q "ok dynamic" ia32s2.out || FAILS="$FAILS dynamic"
echo "== ptrace (a 64-bit PTRACE_SYSCALL tracer running the 32-bit test)"
if [ -f ia32pt.elf ]; then
    cat ia32pt.elf > ia32pt && chmod 755 ia32pt
    timeout 120 ./ia32pt ./ia32s || FAILS="$FAILS ptrace"
else
    echo "skip ptrace (no ia32pt.elf)"
fi
echo "== i386 bash and ls"
rm -rf /tmp/r32 /tmp/r32deb && mkdir -p /tmp/r32 /tmp/r32deb && cd /tmp/r32deb || exit 1
for p in bash libtinfo6 coreutils libselinux1 libpcre2-8-0 libacl1 libattr1; do
    timeout 300 apt-get download -q $p:i386 > dl.log 2>&1 || echo "no $p:i386 ($(tail -1 dl.log))"
done
for d in *.deb; do dpkg-deb -x "$d" /tmp/r32; done
L=/tmp/r32/lib/i386-linux-gnu:/tmp/r32/usr/lib/i386-linux-gnu
# (Ubuntu 26.04: bash in /usr/bin; no coreutils:i386, its ls is 64-bit Rust: the 32-bit
# bash then runs 64-bit programs too)
B32=/tmp/r32/usr/bin/bash
[ -x $B32 ] || B32=/tmp/r32/bin/bash
echo "$B32 ELF class $(od -An -tx1 -j4 -N1 $B32) (01 = 32-bit)"
LS=/tmp/r32/usr/bin/ls
[ -x $LS ] || LS=/tmp/r32/bin/ls
[ -x $LS ] || LS=/bin/ls
OUT=$(LD_LIBRARY_PATH=$L timeout 60 $B32 -c 'echo "bash $BASH_VERSION $(uname -m) class$(od -An -tx1 -j4 -N1 /proc/$$/exe)"; s=0; for i in $(seq 1 100); do s=$((s+i)); done; echo sum=$s; f() { echo "in f $1"; }; f x; trap "echo trapped" USR1; kill -USR1 $$; (exit 3); echo sub=$?; echo pipe | tr a-z A-Z; n=$('$LS' -1 / | wc -l); echo lsn=$n; '$LS' -la /tmp/r32 | head -3' 2>&1)
echo "$OUT"
echo "$OUT" | grep -q "sum=5050" && echo "$OUT" | grep -q "trapped" && echo "$OUT" | grep -q "sub=3" && echo "$OUT" | grep -q PIPE && echo "$OUT" | grep -q "lsn=[1-9]" && echo "$OUT" | grep -q "class 01" || FAILS="$FAILS bash32"
cd /tmp
if [ -z "$FAILS" ]; then echo "IA32VM PASS"; else echo "IA32VM FAIL$FAILS"; fi
