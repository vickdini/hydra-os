#!/bin/bash
# kyua_in.sh URL AREA...: runs inside Hydra (as root in the Ubuntu root). Installs FreeBSD's
# tests.txz into /freebsd, runs kyua on each AREA and uploads the results (PUT URL/up/...).
# AREA: a directory under /usr/tests (lib/libc, usr.bin/grep, ...) or bin-rest (bin without sh).
# Env: KYUA_TO per area (seconds, default 2400).
U=$1; shift
F="chroot /freebsd /usr/bin/env -i PATH=/sbin:/bin:/usr/sbin:/usr/bin HOME=/root TERM=dumb"
mkdir -p /freebsd/tmp /freebsd/root; chmod 1777 /freebsd/tmp
if [ ! -f /freebsd/usr/tests/Kyuafile ]; then
  curl -fsS -o /tmp/tests.txz $U/tests.txz && tar -xJf /tmp/tests.txz --numeric-owner -C /freebsd && echo tests.txz installed; rm -f /tmp/tests.txz
fi
up() { curl -fsS -T "$1" "$U/up/$2" || echo "upload of $2 failed"; }
for A in "$@"; do
  T=$(echo "$A" | tr '/' '_')
  if [ "$A" = bin-rest ]; then
    K=/usr/tests/bin/Kyuafile.rest
    { echo 'syntax(2)'; echo 'test_suite("FreeBSD")'
      for d in /freebsd/usr/tests/bin/*/; do b=$(basename $d); [ -f $d/Kyuafile ] && [ $b != sh ] && echo "include(\"$b/Kyuafile\")"; done; } > /freebsd$K
  else
    K=/usr/tests/$A/Kyuafile
  fi
  echo "==== kyua $A ($K)"
  rm -f /freebsd/tmp/r-$T.db
  T0=$(date +%s)
  timeout -s KILL ${KYUA_TO:-2400} $F /usr/bin/kyua test --results-file /tmp/r-$T.db -k $K > /tmp/kyua-$T.out 2>&1
  RC=$?
  T1=$(date +%s)
  # leftover test processes from a killed run would disturb the next area
  { [ $RC = 137 ] || [ $RC = 124 ]; } && pkill -9 -f "/usr/bin/kyua|/usr/tests/|atf-sh|/tmp/kyua.[A-Za-z0-9]*/" 2>/dev/null
  echo "area=$A rc=$RC seconds=$((T1-T0))" > /tmp/kyua-$T.sum
  for k in passed failed broken skipped xfail; do echo "$k $(grep -c "  ->  $k" /tmp/kyua-$T.out)" >> /tmp/kyua-$T.sum; done
  cat /tmp/kyua-$T.sum | tr '\n' ' '; echo
  timeout 300 $F /usr/bin/kyua report --results-file /tmp/r-$T.db --verbose --results-filter broken,failed > /tmp/kyua-$T.rep 2>&1
  up /tmp/kyua-$T.out kyua-$T.out; up /tmp/kyua-$T.sum kyua-$T.sum; up /tmp/kyua-$T.rep kyua-$T.rep
done
echo KYUA""-ALL-DONE
