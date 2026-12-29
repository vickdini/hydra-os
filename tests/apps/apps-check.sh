#!/bin/bash
# w29-a: guest side of tests/apps/vm-apps.sh (root, Ubuntu chroot): apps-check.sh STAGE URL
# Every line starts with W29A. Big apps step 1: the Chromium/Electron sandbox (namespace +
# seccomp-bpf, no --no-sandbox), VS Code, and a probe of OneDrive, rclone, the Android SDK
# tools and Antigravity. No account, sign-in or licence is accepted by this script: the
# Android SDK tools are not downloaded (licence page), Antigravity and OneDrive stop at
# their sign-in.
o() { echo "W29A $*"; }
# (Antigravity's .deb is the package antigravity-app; its launcher in /usr/bin or, failing
# that, the first executable the package installs named antigravity*)
agbin() { command -v antigravity || command -v antigravity-app ||
  for f in $(dpkg -L antigravity-app 2>/dev/null | grep -iE '/antigravity[^/]*$'); do [ -f "$f" ] && [ -x "$f" ] && { echo "$f"; break; }; done; }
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
    cl=$(timeout 2 cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')
    case "$cl" in *"$1"*) ;; *) continue;; esac
    ty=$(echo "$cl" | grep -oE -- '--type=[a-z-]+' | head -1); [ -z "$ty" ] && ty=main
    case "$cl" in *--utility-sub-type=*) ty="$ty/$(echo "$cl" | grep -oE -- '--utility-sub-type=[a-zA-Z.]+' | cut -d= -f2 | sed 's/.*\.//')";; esac
    st=$(timeout 2 cat /proc/$p/status 2>/dev/null)
    f() { echo "$st" | awk -v k="$1:" '$1==k{print $2}'; }
    [ -z "$st" ] || [ "$(f Uid)" = 1000 ] || continue
    [ -z "$base" ] && base=$p
    d=""; for k in user pid net mnt ipc uts; do [ "$(ns $p $k)" != "$(ns $base $k)" ] && d="$d$k,"; done
    o "  $p $ty seccomp=$(f Seccomp) filters=$(f Seccomp_filters) nnp=$(f NoNewPrivs) capeff=$(f CapEff) ns-vs-main=${d:-same} root=$(timeout 2 readlink /proc/$p/root 2>&1)"
    n=$((n+1)); [ $n -ge 24 ] && break
  done
  o "  ($n processes; /proc has $(ls /proc | grep -cE '^[0-9]+$') pids)"
}
case "$1" in
base)
  export DEBIAN_FRONTEND=noninteractive
  sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Daemon --key Autolock false
  # (no first-login welcome window and no KDE wallet dialog over the apps' windows: the
  # harness types into the focused window)
  sudo -u hydra kwriteconfig6 --file hydra-desktoprc --group Welcome --key Shown 1
  sudo -u hydra kwriteconfig6 --file kwalletrc --group Wallet --key Enabled false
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
  # Android SDK command-line tools: not downloaded. Google's zip sits behind its SDK licence
  # page and Ubuntu's google-android-*-installer packages accept that licence silently
  # (google-android-licenses): the user accepts it themselves (docs/apps-probe-w29.md)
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
  # (before the KDE login: as in base, for a base made before these lines)
  sudo -u hydra kwriteconfig6 --file hydra-desktoprc --group Welcome --key Shown 1
  sudo -u hydra kwriteconfig6 --file kwalletrc --group Wallet --key Enabled false
  # usernsexec (as root: it drops to uid 1000 itself) and the namespace tests
  cd /tmp && curl -sf $URL/usernsexec.elf -o ux && chmod 755 ux && ./ux 1000 2>&1 | sed 's/^/W29A ux| /'
  o "usernsexec rc=${PIPESTATUS[0]}";;
chromium)
  # Chromium's own sandbox report (chrome://sandbox) and its log: no --no-sandbox
  rm -rf /tmp/cr && mkdir -p /tmp/cr && chown hydra /tmp/cr
  o "chromium: $($CHROME --version 2>&1)"
  # (a second, idle headless instance stays up for the process listing)
  ( u timeout 90 $CHROME --headless=new --password-store=basic --user-data-dir=/tmp/cr/prof2 --no-first-run --remote-debugging-port=0 about:blank > /tmp/cr/idle.txt 2>&1 & )
  sleep 25
  o "chromium processes (idle headless instance):"; procs /opt/chromium/chrome-linux/chrome
  u timeout 120 $CHROME --headless=new --allow-chrome-scheme-url --password-store=basic --enable-logging=stderr --v=1 --user-data-dir=/tmp/cr/prof --no-first-run --dump-dom chrome://sandbox > /tmp/cr/dom.html 2> /tmp/cr/log.txt; echo "rc=$?" > /tmp/cr/rc
  o "dump rc: $(cat /tmp/cr/rc) dom bytes: $(wc -c < /tmp/cr/dom.html)"
  # (the page's table as text: "Layer 1 Sandbox  Namespace", "Seccomp-BPF sandbox  Yes", ...)
  sed -e 's/<[^>]*>/ /g' /tmp/cr/dom.html | tr -s ' \n' ' ' | sed 's/\(Yes\|No\|Namespace\|SUID\|None\) /\1\n/g' | grep -iE 'sandbox|namespace|seccomp|pid|net|adequately|not adequately|yama|tsync' | head -30 | sed 's/^/W29A page| /'
  grep -a -A3 'Histogram: Linux.SandboxStatus' /tmp/cr/log.txt | head -4 | sed 's/^/W29A status| /'
  grep -iE 'sandbox_linux|zygote|credentials|namespace_sandbox|FATAL|chroot|Check failed' /tmp/cr/log.txt | grep -v Histogram | sed 's/\[[0-9:./]*//' | cut -c1-220 | sort | uniq -c | sort -rn | head -40 | sed 's/^/W29A crlog| /'
  o "log lines: $(wc -l < /tmp/cr/log.txt)"
  curl -sf -T /tmp/cr/log.txt $URL/up/chromium-log.txt; curl -sf -T /tmp/cr/dom.html $URL/up/chromium-sandbox.html
  o "chromium done";;
gui)
  # Everything in the KDE session from one background start; ends with the logs sent back
  # and the power-off. vm-apps.sh runs the harness with --prompt "W29A SYNC": each of its
  # steps without "@" waits for the next "SYNC" line printed here, so the screenshots and
  # the typing follow what the apps are doing, not a fixed clock.
  sync_() { sleep 2; o "SYNC $1"; sleep "${2:-12}"; }
  rm -rf /tmp/crg && mkdir -p /tmp/crg && chown hydra /tmp/crg
  ( u timeout 300 $CHROME --ozone-platform=wayland --password-store=basic --allow-chrome-scheme-url --enable-logging=stderr --v=1 --user-data-dir=/tmp/crg/prof --no-first-run --no-default-browser-check chrome://sandbox > /tmp/crg/log.txt 2>&1 & )
  for i in $(seq 1 60); do grep -q 'process type: renderer' /tmp/crg/log.txt 2>/dev/null && break; sleep 3; done
  sleep 20
  sync_ chromium
  o "chromium gui processes:"; procs /opt/chromium/chrome-linux/chrome
  grep -a -A3 'Histogram: Linux.SandboxStatus' /tmp/crg/log.txt | head -4 | sed 's/^/W29A crgstatus| /'
  grep -iE 'sandbox_linux|FATAL|Check failed' /tmp/crg/log.txt | sed 's/\[[0-9:./]*//' | cut -c1-200 | sort | uniq -c | sort -rn | head -8 | sed 's/^/W29A crglog| /'
  pkill -u hydra -x chrome; sleep 3
  # VS Code: settings that keep its first-run pages out of the way (no AI/Copilot sign-in
  # page, no welcome editor, no workspace-trust question); nothing is signed in or accepted
  mkdir -p $H/.config/Code/User
  cat > $H/.config/Code/User/settings.json <<'JSON'
{
  "chat.disableAIFeatures": true,
  "workbench.startupEditor": "none",
  "workbench.tips.enabled": false,
  "security.workspace.trust.enabled": false,
  "window.restoreWindows": "none",
  "update.mode": "none",
  "extensions.autoCheckUpdates": false
}
JSON
  chown -R hydra:hydra $H/.config/Code
  rm -f /tmp/code.log $H/w29proj/term.txt
  printf 'hello from w29\n' > $H/w29proj/a.txt; chown hydra:hydra $H/w29proj/a.txt
  t0=$(date +%s)
  # (no --v=1: VS Code's own parser takes --v for --version; Chromium's sandbox lines
  # through --vmodule)
  ( u env ELECTRON_ENABLE_LOGGING=1 timeout 1500 code --verbose --vmodule='*sandbox*=1,*zygote*=1' --password-store=basic --ozone-platform=wayland --new-window $H/w29proj $H/w29proj/a.txt > /tmp/code.log 2>&1 & )
  for i in $(seq 1 120); do grep -q 'workbench#open\|Started local extension host' /tmp/code.log 2>/dev/null && break; sleep 3; done
  o "code: workbench after $(( $(date +%s) - t0 )) s"
  sleep 45
  o "code processes:"; procs /usr/share/code/code
  sync_ code-up 20
  for i in $(seq 1 40); do grep -q W29EDIT $H/w29proj/a.txt 2>/dev/null && break; sleep 3; done
  o "a.txt: $(head -c 200 $H/w29proj/a.txt | one)"
  sync_ edited 2
  # (the integrated terminal's shell: a bash below VS Code's pty host)
  for i in $(seq 1 40); do pgrep -u hydra -x bash >/dev/null && break; sleep 3; done
  sleep 8
  o "terminal shell: $(pgrep -u hydra -a -x bash 2>&1 | head -2 | one)"
  sync_ term-up 2
  for i in $(seq 1 40); do [ -s $H/w29proj/term.txt ] && break; sleep 3; done
  o "term.txt: $(cat $H/w29proj/term.txt 2>&1 | one)"
  sync_ term-done 10
  o "code processes now:"; procs /usr/share/code/code
  grep -iE 'sandbox_linux|zygote|FATAL|Check failed|pty' /tmp/code.log | sed 's/\[[0-9:./]*//' | cut -c1-200 | sort | uniq -c | sort -rn | head -12 | sed 's/^/W29A codelog| /'
  curl -sf -T /tmp/code.log $URL/up/code-log.txt; curl -sf -T /tmp/crg/log.txt $URL/up/chromium-gui-log.txt
  pkill -u hydra -x code; sleep 3
  bash "$0" probe "$URL"
  bash "$0" agui "$URL"
  sync_ antigravity 15
  o "gui done"
  sync; /sbin/poweroff -f;;
probe)
  o "onedrive: $(u timeout 30 onedrive --version 2>&1 | head -1)"
  o "onedrive --help: $(u timeout 30 onedrive --help 2>&1 | head -3 | one)"
  # (a dry start: no account; it stops at the authorisation URL; stdin closed)
  o "onedrive --sync --dry-run: $(u timeout 60 onedrive --sync --dry-run </dev/null 2>&1 | grep -oE 'login.microsoftonline.com[^ ]{0,40}|Authorise this application|Successfully reached|ERROR[^.]*' | head -3 | one)"
  o "rclone: $(u timeout 30 rclone version 2>&1 | head -1) help: $(u timeout 30 rclone help 2>&1 | head -1)"
  o "rclone listremotes: $(u timeout 30 rclone listremotes 2>&1 | head -2 | one) (none configured)"
  o "java: $(java -version 2>&1 | head -1)"
  o "android cmdline-tools: $(ls /opt/android-sdk/cmdline-tools 2>&1 | one) (not downloaded: licence page)"
  o "android: google-android-cmdline-tools installer depends: $(apt-cache depends google-android-cmdline-tools-13.0-installer 2>&1 | grep -i licen | one)"
  o "/dev/kvm: $(ls -la /dev/kvm 2>&1) cpu vmx/svm: $(grep -cwE 'vmx|svm' /proc/cpuinfo)"
  ag=$(agbin)
  o "antigravity bin: ${ag:-none} (package files in bin/: $(dpkg -L antigravity-app 2>/dev/null | grep -E '/bin/' | head -3 | one)) version: $([ -n "$ag" ] && u timeout 60 $ag --version 2>&1 | head -2 | one)"
  o "probe done";;
agui)
  ag=$(agbin)
  rm -f /tmp/ag.log
  [ -n "$ag" ] && ( u timeout 600 $ag --verbose --password-store=basic --ozone-platform=wayland --new-window $H/w29proj > /tmp/ag.log 2>&1 & )
  for i in $(seq 1 60); do grep -qiE 'workbench#open|extension host' /tmp/ag.log 2>/dev/null && break; sleep 3; done
  sleep 40
  o "antigravity processes:"; procs antigravity
  grep -iE 'sandbox|FATAL|Check failed|sign' /tmp/ag.log | sed 's/\[[0-9:./]*//' | cut -c1-200 | sort | uniq -c | sort -rn | head -12 | sed 's/^/W29A aglog| /'
  o "agui done";;
esac
