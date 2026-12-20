#!/bin/bash
# w22-s: the guest side of vm-test.sh (root, Ubuntu chroot). vm-check.sh STAGE PORT
# Every line starts with SDCHK.
o() { echo "SDCHK $*"; }
U=/home/hydra/.config/systemd/user
u() { sudo -u hydra XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "$@"; }
one() { tr '\n' ' ' | sed 's/  */ /g'; }
case "$1" in
install)
  mkdir -p /tmp/sd && cd /tmp/sd && for f in install-no-donate.sh w22s-simple.service w22s-crash.service; do curl -s "http://10.0.2.2:$2/$f" -o $f; done
  bash install-no-donate.sh 2>&1 | tail -1 | sed 's/^/SDCHK donate install: /'
  o "kded5rc: $(grep -A1 donationmessage /etc/xdg/kded5rc | one)"
  o "donate module file: $(ls /usr/lib/x86_64-linux-gnu/qt6/plugins/kf6/kded/ | grep -i dona | one)"
  o "donate strings: $(strings /usr/lib/x86_64-linux-gnu/qt6/plugins/kf6/kded/donationmessage.so 2>/dev/null | grep -iE '^(donationmessage|kded|lastNotif|Notified)' | sort -u | head -8 | one)"
  sudo -u hydra mkdir -p $U
  install -o hydra -g hydra -m 644 w22s-simple.service w22s-crash.service $U/
  rm -f /tmp/w22s-count
  sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Daemon --key Autolock false
  sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Daemon --key LockOnResume false
  # (enable without a manager: systemctl makes the links itself, as on Hydra)
  sudo -u hydra systemctl --user enable w22s-simple.service 2>&1 | one | sed 's/^/SDCHK enable: /'; echo
  o "link: $(readlink $U/default.target.wants/w22s-simple.service)"
  timeout 600 apt-get install -y -q onedrive inotify-tools >/tmp/sd/apt.log 2>&1; o "apt onedrive: rc=$? $(dpkg-query -W onedrive 2>&1)"
  o "onedrive unit: $(grep -E '^(ExecStart|Restart|After|Wants|WantedBy)' /usr/lib/systemd/user/onedrive.service | one)"
  o "pool user wants: $(ls -d /usr/lib/systemd/user/*.wants /etc/systemd/user/*.wants 2>/dev/null | one)"
  for d in /usr/lib/systemd/user/*.wants /etc/systemd/user/*.wants; do o "  $d: $(ls $d | one)"; done;;
session)
  # in the first desktop session
  o "users file: $(ls /run/systemd/users/ 2>&1 | one)"
  o "manager: $(pgrep -u hydra -af hydra-systemd-user | one)"
  o "greeter account: $(getent passwd sddm | cut -d: -f3,7) onedrive as sddm: $(pgrep -u sddm -xc onedrive)"
  o "simple active: $(u systemctl --user is-active w22s-simple.service)"
  o "default.target: $(u systemctl --user is-active default.target) graphical-session.target: $(u systemctl --user is-active graphical-session.target)"
  o "active services: $(u systemctl --user list-units --type=service --state=active --no-legend --plain | awk '{print $1}' | one)"
  o "failed: $(u systemctl --user list-units --state=failed --no-legend --plain | awk '{print $1}' | one)"
  u systemctl --user --no-pager status w22s-simple.service 2>&1 | head -14 | sed 's/^/SDCHK status| /'
  # Restart=on-failure: two crashes, then running
  u systemctl --user start w22s-crash.service; sleep 8
  o "crash: count $(cat /tmp/w22s-count) state $(u systemctl --user is-active w22s-crash.service) restarts $(u systemctl --user show -P NRestarts w22s-crash.service)"
  u systemctl --user stop w22s-crash.service
  # OneDrive's own unit, never authorised: it starts and waits for the sign-in or fails
  u /usr/local/bin/systemctl --user enable --now onedrive 2>&1 | one | sed 's/^/SDCHK onedrive enable --now: /'; echo
  sleep 20
  o "onedrive: $(u systemctl --user is-active onedrive) $(u systemctl --user is-enabled onedrive) restarts $(u systemctl --user show -P NRestarts onedrive) result $(u systemctl --user show -P Result onedrive)"
  u /usr/local/bin/systemctl --user --no-pager status onedrive 2>&1 | head -24 | sed 's/^/SDCHK onedrive status| /'
  o "onedrive exits: $(grep -a 'Main process exited' /run/user/1000/hydra-systemd/log/onedrive.service.log | sed 's/.*systemd\[[0-9]*\]: //' | sort | uniq -c | sort -rn | head -3 | one)"
  grep -av 'systemd\[' /run/user/1000/hydra-systemd/log/onedrive.service.log | grep -v '^ *$' | sort | uniq -c | sort -rn | head -8 | sed 's/^/SDCHK onedrive says| /'
  u /usr/local/bin/journalctl --user -u onedrive -n 8 --no-pager 2>&1 | sed 's/^/SDCHK onedrive journal| /'
  u journalctl --user -u w22s-simple -n 3 --no-pager 2>&1 | sed 's/^/SDCHK which journalctl| /'
  # Goal 3: the donation module
  o "kded donate loaded: $(u qdbus6 org.kde.kded6 /kded org.kde.kded6.loadedModules | grep -c donationmessage)"
  o "kded modules: $(u qdbus6 org.kde.kded6 /kded org.kde.kded6.loadedModules | one)"
  # Goal 2 files
  cat /proc/bus/input/devices | sed 's/^/SDCHK input| /'
  o "proc bus listing: $(ls /proc/bus /proc/bus/input | one) in /proc: $(ls /proc | grep -c '^bus$')"
  for c in /sys/bus/pci/devices/*/config; do o "pci config $c: $(stat -c '%s %a' $c) $(od -An -tx1 -N16 $c | one)"; done
  o "lspci: $(lspci -nn 2>&1 | head -5 | one)"
  o "user lspci: $(sudo -u hydra lspci -vnn -s 00:02.0 2>&1 | head -4 | one)"
  o "prctl ptracer: $(python3 -c 'import ctypes; l=ctypes.CDLL(None, use_errno=True); r=l.prctl(0x59616d61, 0, 0, 0, 0); print(r, ctypes.get_errno())')"
  echo hi > /tmp/w22s-open.txt; chmod 644 /tmp/w22s-open.txt
  (timeout 8 inotifywait -q -e open /tmp/w22s-open.txt > /tmp/w22s-inw1.txt 2>&1 &)
  (timeout 8 inotifywait -q -e open /tmp > /tmp/w22s-inw2.txt 2>&1 &)
  sleep 2; cat /tmp/w22s-open.txt >/dev/null; sleep 2
  o "inotify IN_OPEN file: $(cat /tmp/w22s-inw1.txt | one) dir: $(cat /tmp/w22s-inw2.txt | grep w22s-open | one)"
  sleep 5
  sleep 1000 & sp=$!
  echo 300 > /proc/$sp/oom_score_adj; o "oom_score_adj write: $? $(cat /proc/$sp/oom_score_adj)"
  python3 -c "import os; fd=os.open('/proc/$sp/oom_score_adj', os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o666); os.write(fd, b'200'); os.close(fd); print(open('/proc/$sp/oom_score_adj').read().strip())" 2>&1 | sed 's/^/SDCHK oom creat: /'
  python3 -c "import ctypes, os; l=ctypes.CDLL(None, use_errno=True); fd=l.creat(b'/proc/$sp/oom_score_adj', 0o666); e=ctypes.get_errno(); n=os.write(fd, b'100') if fd >= 0 else -1; print(fd >= 0, e, n, open('/proc/$sp/oom_score_adj').read().strip())" 2>&1 | sed 's/^/SDCHK oom creat(2): /'
  kill $sp;;
codeprep|code)
  # VS Code (Microsoft's repository) in the session: the zygote's OOM scores, crashpad's
  # prctl, pcilib's config reads (docs/apps-probe.md section 1)
  sudo -u hydra kwriteconfig6 --file kscreenlockerrc --group Daemon --key Autolock false
  if ! command -v code >/dev/null; then
    mkdir -p /etc/apt/keyrings /tmp/sd
    curl -sS https://packages.microsoft.com/keys/microsoft.asc -o /tmp/sd/ms.asc 2>&1 | sed 's/^/SDCHK curl: /'
    gpg --dearmor < /tmp/sd/ms.asc > /etc/apt/keyrings/packages.microsoft.gpg
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/packages.microsoft.gpg] https://packages.microsoft.com/repos/code stable main" > /etc/apt/sources.list.d/vscode.list
    timeout 900 apt-get update -q >/tmp/sd/apt2.log 2>&1; timeout 900 apt-get install -y -q code >>/tmp/sd/apt2.log 2>&1
  fi
  o "code: $(dpkg-query -W code 2>&1)"
  command -v code >/dev/null || tail -5 /tmp/sd/apt2.log | sed 's/^/SDCHK apt2| /'
  [ "$1" = codeprep ] && exit 0
  rm -f /tmp/code.log
  (u env WAYLAND_DISPLAY=wayland-0 timeout 70 code --verbose --ozone-platform=wayland --new-window /tmp > /tmp/code.log 2>&1 &)
  sleep 75
  o "code log lines: $(wc -l < /tmp/code.log)"
  o "code OOM: $(grep -c 'adjust OOM score' /tmp/code.log)"
  o "code prctl: $(grep -c 'prctl' /tmp/code.log)"
  o "code pcilib: $(grep -c 'pcilib\|Cannot open /sys' /tmp/code.log)"
  grep -iE 'oom|prctl|pcilib|/config|ERROR' /tmp/code.log | grep -v PolicyConfiguration | head -20 | sed 's/^/SDCHK code| /'
  o "user reads GPU config: $(sudo -u hydra od -An -tx1 -N4 /sys/bus/pci/devices/0000:00:02.0/config 2>&1 | one)"
  pkill -u hydra -f '/usr/share/code/code' 2>/dev/null; true;;
logout)
  u qdbus6 org.kde.Shutdown /Shutdown org.kde.Shutdown.logout >/dev/null 2>&1 &
  o "logout asked";;
loggedout)
  o "users file after logout: $(ls /run/systemd/users/ 2>&1 | one)"
  o "unit processes after logout: simple $(pgrep -fc 'w22s-simple-marker') onedrive $(pgrep -xc onedrive)"
  o "manager after logout: $(pgrep -u hydra -fc hydra-systemd-user)"
  tail -5 /run/user/1000/hydra-systemd/log/w22s-simple.service.log | sed 's/^/SDCHK simple log| /';;
relogin)
  o "users file: $(ls /run/systemd/users/ 2>&1 | one)"
  o "relogin simple: $(u systemctl --user is-active w22s-simple.service) enabled $(u systemctl --user is-enabled w22s-simple.service) processes $(pgrep -fc 'w22s-simple-marker')"
  o "relogin onedrive: $(u systemctl --user is-active onedrive) $(u systemctl --user is-enabled onedrive)"
  u /usr/local/bin/systemctl --user disable --now onedrive 2>&1 | one | sed 's/^/SDCHK onedrive disable --now: /'; echo
  o "after disable: $(u systemctl --user is-active onedrive) $(u systemctl --user is-enabled onedrive) processes $(pgrep -xc onedrive)"
  o "kded donate loaded: $(u qdbus6 org.kde.kded6 /kded org.kde.kded6.loadedModules | grep -c donationmessage)"
  o "end";;
esac
