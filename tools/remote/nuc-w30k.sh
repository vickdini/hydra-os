#!/bin/bash
# nuc-w30k.sh HOST (wave 30, group 30-K): the kernel fixes' checks on a Hydra machine over SSH.
# Run from the tree in WSL or Linux (tools/remote/nuc-run.sh as hydra-lab, sudo without a
# password; key options as nuc-run.sh's: HYDRA_LAB_KEY, HYDRA_LAB_KNOWN_HOSTS). Needs the
# w30-k kernel booted and esp/bin/ttykill.elf, esp/bin/sigthreads.elf in the tree.
#   1 ttykill in a pseudo-terminal (script): SIGKILL/EINTR/stop/SIGTERM of terminal reads, and
#     sudo's prompt under timeout -s KILL (hydra-lab's sudo needs no password: it just ends)
#   2 sigthreads as root (TUN read and the Go-like TUN epoll registration included)
#   3 wireguard-go (if installed): SIGTERM to exit time, 5 rounds (the 30-K item 4 probe)
#   4 the kernel's lock-order reports ([lockorder] in dmesg; any one fails the run)
# Last line: W30K OK or W30K FAIL.
set -u
TREE=$(cd "$(dirname "$0")/../.." && pwd)
H=${1:?usage: nuc-w30k.sh HOST}
RUN="$TREE/tools/remote/nuc-run.sh"
fail=0
for t in ttykill sigthreads; do
    f="$TREE/esp/bin/$t.elf"
    [ -f "$f" ] || { echo "missing $f"; exit 1; }
    s=$(sha256sum "$f" | cut -d' ' -f1)
    $RUN "$H" "mkdir -p ~/w30k && cat > ~/w30k/$t && chmod 755 ~/w30k/$t && sha256sum ~/w30k/$t" < "$f" | grep -q "^$s " || { echo "COPY FAILED: $t"; exit 1; }
done
echo "== 1 ttykill"
$RUN "$H" "cd ~/w30k && script -qec './ttykill 1000' /dev/null 2>&1 | tr -d '\r' | grep -av '^ok'" | tee /tmp/w30k_tty.txt
grep -q "TTYKILL PASS" /tmp/w30k_tty.txt || fail=1
echo "== 2 sigthreads (root)"
$RUN "$H" "cd ~/w30k && sudo timeout 300 ./sigthreads 3 2>&1 | grep -aE '^(FAIL|sigthreads:|ok   tun-epoll)|SIGTHREADS'" | tee /tmp/w30k_st.txt
grep -q "SIGTHREADS PASS" /tmp/w30k_st.txt || fail=1
echo "== 3 wireguard-go SIGTERM"
# (as root throughout: $! is the probe's own wireguard-go, never another one already running)
$RUN "$H" "cat > ~/w30k/wg.sh" <<'WG'
W=$(command -v wireguard-go) || { echo "wireguard-go not installed: SKIP"; exit 0; }
started=0
for r in 1 2 3 4 5; do
  WG_PROCESS_FOREGROUND=1 LOG_LEVEL=error $W -f w30k$r >/tmp/w30k-wg.out 2>&1 & p=$!
  sleep 3
  if ! kill -0 $p 2>/dev/null; then echo "round $r: did not start"; tail -3 /tmp/w30k-wg.out; continue; fi
  started=$((started + 1))
  th=$(ls /proc/$p/task | wc -l); s=$(date +%s%N); kill -TERM $p
  for i in $(seq 1 200); do st=$(cut -d" " -f3 /proc/$p/stat 2>/dev/null); [ -z "$st" -o "$st" = Z ] && break; sleep 0.05; done
  e=$(date +%s%N); echo "round $r: SIGTERM to exit $(( (e-s)/1000000 )) ms, threads $th, state ${st:-gone}"
  if [ -n "$st" ] && [ "$st" != Z ]; then
    for t in /proc/$p/task/*; do echo "  thread ${t##*/}: $(cut -d' ' -f3 $t/stat 2>/dev/null) syscall $(cat $t/syscall 2>/dev/null)"; done
    kill -KILL $p
  fi
  wait $p 2>/dev/null
done
[ $started -gt 0 ] || echo "wireguard-go never started: FAIL"
WG
$RUN "$H" "sudo bash ~/w30k/wg.sh" | tee /tmp/w30k_wg.txt
grep -qE "ms, .*state [RSDT]|never started: FAIL" /tmp/w30k_wg.txt && fail=1
echo "== 4 kernel log"
$RUN "$H" "sudo dmesg 2>/dev/null | grep -aE '\[lockorder\]' | tail -20; echo \"lockorder reports: \$(sudo dmesg 2>/dev/null | grep -ac '\[lockorder\]')\"" | tee /tmp/w30k_lo.txt
grep -q "^lockorder reports: 0$" /tmp/w30k_lo.txt || fail=1
$RUN "$H" "rm -rf ~/w30k"
[ $fail -eq 0 ] && echo "W30K OK" || echo "W30K FAIL"
