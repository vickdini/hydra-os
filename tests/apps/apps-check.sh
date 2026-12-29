#!/bin/bash
# w29-a: guest side of tests/apps/vm-apps.sh (root, Ubuntu chroot): apps-check.sh STAGE URL
# Every line starts with W29A. Big apps step 1: the Chromium/Electron sandbox (namespace +
# seccomp-bpf, no --no-sandbox), VS Code, and a probe of OneDrive, rclone, the Android SDK
# tools and Antigravity. No account, sign-in or licence is accepted by this script: the
# Android SDK tools are only unpacked and asked for --version (sdkmanager --licenses is never
# run), Antigravity and OneDrive stop at their sign-in.
o() { echo "W29A $*"; }
URL=$2
H=/home/hydra
u() { sudo -u hydra XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus WAYLAND_DISPLAY=wayland-0 HOME=$H "$@"; }
one() { tr '\n' ' ' | sed 's/  */ /g'; }
ns() { timeout 2 readlink /proc/$1/ns/$2 2>/dev/null || echo "t/o"; }
CHROME=/opt/chromium/chrome-linux/chrome
# each process of user hydra whose command line has $1: its type, uid line, Cap/Seccomp/NNP,
# and which namespaces differ from the first (main) one's
procs() {
  local n=0 p cl ty d k base=""
  for p in $(ls /proc | grep -E '^[0-9]+$' | sort -n); do
    [ "$(timeout 2 stat -c %U /proc/$p 2>/dev/null)" = hydra ] || continue
    cl=$(timeout 2 cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')
    case "$cl" in *"$1"*) ;; *) continue;; esac
    ty=$(echo "$cl" | grep -oE -- '--type=[a-z-]+' | head -1); [ -z "$ty" ] && ty=main
    case "$cl" in *--utility-sub-type=*) ty="$ty/$(echo "$cl" | grep -oE -- '--utility-sub-type=[a-zA-Z.]+' | cut -d= -f2 | sed 's/.*\.//')";; esac
    [ -z "$base" ] && base=$p
    d=""; for k in user pid net mnt ipc uts; do [ "$(ns $p $k)" != "$(ns $base $k)" ] && d="$d$k,"; done
    st=$(timeout 2 cat /proc/$p/status 2>/dev/null)
    f() { echo "$st" | awk -v k="$1:" '$1==k{print $2}'; }
    o "  $p $ty seccomp=$(f Seccomp) filters=$(f Seccomp_filters) nnp=$(f NoNewPrivs) capeff=$(f CapEff) ns-vs-main=${d:-same} root=$(timeout 2 readlink /proc/$p/root 2>&1)"
    n=$((n+1)); [ $n -ge 24 ] && break
  done
  o "  ($n processes)"
}
case "$1" in
base)
  export DEBIAN_FRONTEND=noninteractive
  sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Daemon --key Autolock false
  o "userns: max_user_namespaces=$(cat /proc/sys/user/max_user_namespaces 2>&1) apparmor_restrict=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>&1)"
  mkdir -p /etc/apt/keyrings /tmp/w29a
  if ! command -v code >/dev/null; then
    curl -sS https://packages.microsoft.com/keys/microsoft.asc -o /tmp/w29a/ms.asc 2>&1 | sed 's/^/W29A curl: /'
    gpg --dearmor < /tmp/w29a/ms.asc > /etc/apt/keyrings/packages.microsoft.gpg
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/packages.microsoft.gpg] https://packages.microsoft.com/repos/code stable main" > /etc/apt/sources.list.d/vscode.list
  fi
  timeout 900 apt-get update -q > /tmp/w29a/apt.log 2>&1
  # (code; Chromium's own libraries; git for VS Code; unzip for the zips; the probes)
  timeout 1500 apt-get install -y -q code git unzip onedrive rclone default-jre-headless libnss3 libgbm1 libxkbcommon0 libxcomposite1 libxdamage1 libxrandr2 libpango-1.0-0 libcairo2 >> /tmp/w29a/apt.log 2>&1
  o "apt rc=$? $(tail -1 /tmp/w29a/apt.log)"
  for p in libasound2t64 libasound2 libcups2t64 libcups2 libatk-bridge2.0-0t64 libatk-bridge2.0-0 libatk1.0-0t64; do apt-get install -y -q $p >> /tmp/w29a/apt.log 2>&1; done
  o "code: $(dpkg-query -W code 2>&1 | one) chrome-sandbox: $(stat -c '%A %U' /usr/share/code/chrome-sandbox 2>&1)"
  # Chromium (the open-source snapshot build: its chrome_sandbox is not set-user-ID, so the
  # namespace sandbox is the one it can use)
  if [ ! -x $CHROME ]; then
    rev=$(curl -sf https://commondatastorage.googleapis.com/chromium-browser-snapshots/Linux_x64/LAST_CHANGE)
    o "chromium snapshot r$rev"
    curl -sf -o /tmp/w29a/chrome.zip "https://commondatastorage.googleapis.com/chromium-browser-snapshots/Linux_x64/$rev/chrome-linux.zip"
    mkdir -p /opt/chromium && unzip -q -o /tmp/w29a/chrome.zip -d /opt/chromium && rm -f /tmp/w29a/chrome.zip
  fi
  o "chromium: $($CHROME --version 2>&1 | head -1) missing libs: $(ldd $CHROME 2>/dev/null | grep -c 'not found')"
  ldd $CHROME 2>/dev/null | grep 'not found' | head -5 | sed 's/^/W29A ldd| /'
  # Android SDK command-line tools (Google's zip; unpacked only, no licence accepted)
  if [ ! -d /opt/android-sdk/cmdline-tools/latest ]; then
    z=$(curl -sf https://developer.android.com/studio | grep -oE 'commandlinetools-linux-[0-9]+_latest\.zip' | head -1)
    o "android zip: ${z:-not found on the page}"
    [ -n "$z" ] && curl -sf -o /tmp/w29a/cl.zip "https://dl.google.com/android/repository/$z" && mkdir -p /opt/android-sdk/cmdline-tools && unzip -q -o /tmp/w29a/cl.zip -d /opt/android-sdk/cmdline-tools && mv /opt/android-sdk/cmdline-tools/cmdline-tools /opt/android-sdk/cmdline-tools/latest; rm -f /tmp/w29a/cl.zip
    chown -R hydra:hydra /opt/android-sdk 2>/dev/null
  fi
  # Antigravity (Google's public .deb; the package install only, no sign-in)
  if ! dpkg-query -W antigravity >/dev/null 2>&1 && ! dpkg-query -W antigravity-app >/dev/null 2>&1; then
    d=$(curl -sfL https://antigravity.google/download/linux | grep -oE 'https://[^"]+\.deb' | head -1)
    o "antigravity deb: ${d:-not found}"
    [ -n "$d" ] && curl -sfL -o /tmp/w29a/ag.deb "$d" && timeout 900 apt-get install -y -q /tmp/w29a/ag.deb >> /tmp/w29a/apt.log 2>&1; rm -f /tmp/w29a/ag.deb
  fi
  o "antigravity: $(dpkg-query -W 'antigravity*' 2>&1 | one)"
  # A small project for VS Code
  mkdir -p $H/w29proj && printf 'hello from w29\n' > $H/w29proj/a.txt && printf '# w29\n' > $H/w29proj/README.md
  chown -R hydra:hydra $H/w29proj
  o "df: $(df -h / | tail -1 | one)"
  o "base done";;
unit)
  # usernsexec (as root: it drops to uid 1000 itself) and the namespace tests
  cd /tmp && curl -sf $URL/usernsexec.elf -o ux && chmod 755 ux && ./ux 1000 2>&1 | sed 's/^/W29A ux| /'
  o "usernsexec rc=${PIPESTATUS[0]}";;
chromium)
  # Chromium's own sandbox report (chrome://sandbox) and its log: no --no-sandbox
  rm -rf /tmp/cr && mkdir -p /tmp/cr && chown hydra /tmp/cr
  o "chromium: $($CHROME --version 2>&1)"
  ( u timeout 120 $CHROME --headless=new --enable-logging=stderr --v=1 --user-data-dir=/tmp/cr/prof --no-first-run --dump-dom chrome://sandbox > /tmp/cr/dom.html 2> /tmp/cr/log.txt; echo "rc=$?" > /tmp/cr/rc ) &
  sleep 40
  o "chromium processes (while it runs):"; procs /opt/chromium/chrome-linux/chrome
  wait
  o "dump rc: $(cat /tmp/cr/rc) dom bytes: $(wc -c < /tmp/cr/dom.html)"
  # (the page's table as text: "Layer 1 Sandbox  Namespace", "Seccomp-BPF sandbox  Yes", ...)
  sed -e 's/<[^>]*>/ /g' /tmp/cr/dom.html | tr -s ' \n' ' ' | sed 's/\(Yes\|No\|Namespace\|SUID\|None\) /\1\n/g' | grep -iE 'sandbox|namespace|seccomp|pid|net|adequately|not adequately|yama|tsync' | head -30 | sed 's/^/W29A page| /'
  grep -iE 'sandbox|seccomp|namespace|zygote|credentials|FATAL|chroot|Check failed' /tmp/cr/log.txt | sed 's/\[[0-9:./]*//' | cut -c1-220 | sort | uniq -c | sort -rn | head -40 | sed 's/^/W29A crlog| /'
  o "log lines: $(wc -l < /tmp/cr/log.txt)"
  curl -sf -T /tmp/cr/log.txt $URL/up/chromium-log.txt; curl -sf -T /tmp/cr/dom.html $URL/up/chromium-sandbox.html
  o "chromium done";;
chromegui)
  # The same page in a window of the KDE session (screenshot by the harness)
  rm -rf /tmp/crg && mkdir -p /tmp/crg && chown hydra /tmp/crg
  ( u timeout 100 $CHROME --ozone-platform=wayland --enable-logging=stderr --v=1 --user-data-dir=/tmp/crg/prof --no-first-run --no-default-browser-check chrome://sandbox > /tmp/crg/log.txt 2>&1 & )
  sleep 45
  o "chromium gui processes:"; procs /opt/chromium/chrome-linux/chrome
  grep -iE 'sandbox|seccomp|FATAL|Check failed' /tmp/crg/log.txt | sed 's/\[[0-9:./]*//' | cut -c1-200 | sort | uniq -c | sort -rn | head -15 | sed 's/^/W29A crglog| /'
  o "chromegui done";;
code)
  # VS Code (Electron) without --no-sandbox, the w29proj folder, a file opened for editing
  rm -f /tmp/code.log
  ( u timeout 400 code --verbose --enable-logging=stderr --v=1 --ozone-platform=wayland --new-window --disable-workspace-trust $H/w29proj $H/w29proj/a.txt > /tmp/code.log 2>&1 & )
  sleep 50
  o "code processes:"; procs /usr/share/code/code
  grep -iE 'sandbox|seccomp|namespace|zygote|FATAL|Check failed' /tmp/code.log | sed 's/\[[0-9:./]*//' | cut -c1-200 | sort | uniq -c | sort -rn | head -25 | sed 's/^/W29A codelog| /'
  o "code started";;
codecheck)
  # After the harness typed into the editor (ctrl-s) and the integrated terminal
  o "a.txt: $(head -c 200 $H/w29proj/a.txt | one)"
  o "term.txt: $(cat $H/w29proj/term.txt 2>&1 | one)"
  o "code processes now:"; procs /usr/share/code/code
  grep -iE 'pty|terminal|shell' /tmp/code.log | sed 's/\[[0-9:./]*//' | cut -c1-200 | sort | uniq -c | sort -rn | head -10 | sed 's/^/W29A codelog2| /'
  curl -sf -T /tmp/code.log $URL/up/code-log.txt
  o "codecheck done";;
probe)
  o "onedrive: $(timeout 30 u onedrive --version 2>&1 | head -1)"
  o "onedrive --help: $(timeout 30 u onedrive --help 2>&1 | head -3 | one)"
  # (a dry start: no account; it stops at the authorisation URL; stdin closed)
  o "onedrive --sync --dry-run: $(timeout 60 u onedrive --sync --dry-run </dev/null 2>&1 | grep -oE 'login.microsoftonline.com[^ ]{0,40}|Authorise this application|Successfully reached|ERROR[^.]*' | head -3 | one)"
  o "rclone: $(timeout 30 u rclone version 2>&1 | head -1) help: $(timeout 30 u rclone help 2>&1 | head -1)"
  o "rclone listremotes: $(timeout 30 u rclone listremotes 2>&1 | head -2 | one) (none configured)"
  o "java: $(java -version 2>&1 | head -1)"
  o "sdkmanager --version: $(timeout 120 u /opt/android-sdk/cmdline-tools/latest/bin/sdkmanager --version 2>&1 | tail -2 | one)"
  o "avdmanager list target: $(timeout 120 u /opt/android-sdk/cmdline-tools/latest/bin/avdmanager list target 2>&1 | tail -2 | one)"
  o "/dev/kvm: $(ls -la /dev/kvm 2>&1) cpu vmx/svm: $(grep -cwE 'vmx|svm' /proc/cpuinfo)"
  ag=$(command -v antigravity || ls /usr/share/antigravity/antigravity 2>/dev/null | head -1)
  o "antigravity bin: ${ag:-none} version: $([ -n "$ag" ] && timeout 60 u $ag --version 2>&1 | head -2 | one)"
  o "probe done";;
agui)
  ag=$(command -v antigravity)
  rm -f /tmp/ag.log
  [ -n "$ag" ] && ( u timeout 200 $ag --verbose --ozone-platform=wayland --new-window $H/w29proj > /tmp/ag.log 2>&1 & )
  sleep 60
  o "antigravity processes:"; procs antigravity
  grep -iE 'sandbox|FATAL|Check failed|sign' /tmp/ag.log | sed 's/\[[0-9:./]*//' | cut -c1-200 | sort | uniq -c | sort -rn | head -12 | sed 's/^/W29A aglog| /'
  o "agui done";;
esac
