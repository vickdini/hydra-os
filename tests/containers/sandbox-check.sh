#!/bin/bash
# w27-c: the guest side of vm-sandbox.sh (root, Ubuntu chroot). sandbox-check.sh STAGE PORT
# Every line starts with SBCHK. Firefox's content sandbox and an Electron app's (VS Code from
# Microsoft's repository) Chromium sandbox, started WITHOUT --no-sandbox in the KDE session.
o() { echo "SBCHK $*"; }
u() { sudo -u hydra XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus WAYLAND_DISPLAY=wayland-0 "$@"; }
one() { tr '\n' ' ' | sed 's/  */ /g'; }
ns() { timeout 2 readlink /proc/$1/ns/$2 2>/dev/null || echo "t/o"; }
# each process of user hydra whose command line has $1: its type, seccomp mode, filters,
# no_new_privs, and which namespaces differ from the first (main) one's
procs() {
  local n=0 p cl ty d k base=""

  for p in $(ls /proc | grep -E '^[0-9]+$'); do
    [ "$(timeout 2 stat -c %U /proc/$p 2>/dev/null)" = hydra ] || continue
    cl=$(timeout 2 cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')
    case "$cl" in *"$1"*) ;; *) continue;; esac
    ty=$(echo "$cl" | grep -oE -- '--type=[a-z-]+|-contentproc|-isForBrowser' | head -1)
    [ -z "$ty" ] && ty=main
    case "$cl" in *-contentproc*) ty="content:$(echo "$cl" | grep -oE ' (tab|rdd|socket|utility|gpu|gmplugin|forkserver) ' | tr -d ' ')";; esac
    [ -z "$base" ] && base=$p
    d=""; for k in user pid net mnt ipc uts; do [ "$(ns $p $k)" != "$(ns $base $k)" ] && d="$d$k,"; done
    st=$(timeout 2 cat /proc/$p/status 2>/dev/null)
    if [ -z "$st" ]; then
      # w27-c: which /proc reads of this process do not answer (2 s each)
      local bad=""; for f in stat status statm cmdline environ maps io limits wchan; do timeout 2 cat /proc/$p/$f >/dev/null 2>&1; [ $? = 124 ] && bad="$bad$f,"; done
      o "  $p: /proc reads timing out: ${bad:-none} (state $(timeout 2 cut -d' ' -f3 /proc/$p/stat 2>/dev/null))"
    fi
    o "  $1 $p $(timeout 2 cat /proc/$p/comm) $ty seccomp=$(echo "$st" | awk '/^Seccomp:/{print $2}') filters=$(echo "$st" | awk '/^Seccomp_filters:/{print $2}') nnp=$(echo "$st" | awk '/^NoNewPrivs:/{print $2}') ns-vs-$base=${d:-same}"
    n=$((n+1)); [ $n -ge 16 ] && break
  done
}
case "$1" in
prep)
  sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Daemon --key Autolock false
  o "firefox: $(dpkg-query -W firefox 2>&1 | one)"
  o "userns: max_user_namespaces=$(cat /proc/sys/user/max_user_namespaces 2>&1) unpriv=$(cat /proc/sys/kernel/unprivileged_userns_clone 2>&1) apparmor_restrict=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>&1)"
  if ! command -v code >/dev/null; then
    mkdir -p /etc/apt/keyrings /tmp/sb
    curl -sS https://packages.microsoft.com/keys/microsoft.asc -o /tmp/sb/ms.asc 2>&1 | sed 's/^/SBCHK curl: /'
    gpg --dearmor < /tmp/sb/ms.asc > /etc/apt/keyrings/packages.microsoft.gpg
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/packages.microsoft.gpg] https://packages.microsoft.com/repos/code stable main" > /etc/apt/sources.list.d/vscode.list
    timeout 900 apt-get update -q >/tmp/sb/apt.log 2>&1; timeout 900 apt-get install -y -q code >>/tmp/sb/apt.log 2>&1
  fi
  o "code: $(dpkg-query -W code 2>&1 | one) chrome-sandbox: $(stat -c '%A %U' /usr/share/code/chrome-sandbox 2>&1)"
  command -v code >/dev/null || tail -5 /tmp/sb/apt.log | sed 's/^/SBCHK apt| /';;
firefox)
  rm -f /tmp/ff.log
  (u env MOZ_SANDBOX_LOGGING=1 timeout 100 firefox --new-window about:support > /tmp/ff.log 2>&1 &)
  sleep 60
  o "firefox processes:"; procs firefox
  o "firefox log lines: $(wc -l < /tmp/ff.log)"
  grep -iE 'sandbox|seccomp|namespace|chroot' /tmp/ff.log | grep -vE 'new policy|removing redundant' | sed 's/\[[0-9]*\]//' | sort | uniq -c | sort -rn | head -30 | sed 's/^/SBCHK ff| /';;
ffend)
  pkill -u hydra -x firefox; sleep 2; pkill -9 -u hydra -x firefox
  # (a headless --screenshot of about:support is taken before the page fills its values:
  # the process state above is the evidence)
  true;;
code)
  rm -f /tmp/code.log
  (u timeout 90 code --verbose --ozone-platform=wayland --new-window /tmp > /tmp/code.log 2>&1 &)
  sleep 60
  o "code processes:"; procs /usr/share/code/code
  o "code log lines: $(wc -l < /tmp/code.log)"
  grep -iE 'sandbox|seccomp|namespace|zygote|FATAL|ERROR' /tmp/code.log | sed 's/\[[0-9:./]*//' | cut -c1-200 | sort | uniq -c | sort -rn | head -25 | sed 's/^/SBCHK code| /'
  sleep 32; o "code done";;
esac
