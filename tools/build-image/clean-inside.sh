#!/bin/bash
# Runs INSIDE a throwaway copy of the Hydra pool, as root, in the Ubuntu system of the pool
# (build-image.sh starts it): removes everything personal so the pool can become the clean
# install image. What stays: the system, its apps and Hydra's default settings.
#
# It ends by printing CLEAN-OK (or CLEAN-FAILED) and powering the VM off.
set -u
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
say() { echo "[clean] $*"; }

# 0. What the installer needs on the live system (Group G's installer writes the target disk
#    with these: zstd for the image, sgdisk/sfdisk for the partitions, mkfs.vfat/mtools for the
#    EFI partition, efibootmgr for the boot entry). Installed before the apt lists go.
PKGS=""
for p in zstd gdisk fdisk dosfstools mtools efibootmgr; do
    dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null | grep -qx installed || PKGS="$PKGS $p"
done
if [ -n "$PKGS" ]; then
    say "installing:$PKGS"
    apt-get update -q >/dev/null 2>&1
    apt-get install -y -q --no-install-recommends $PKGS >/dev/null 2>&1 || say "WARNING: could not install$PKGS"
fi
for c in zstd sgdisk sfdisk mkfs.vfat mcopy efibootmgr; do command -v "$c" >/dev/null || say "WARNING: $c missing"; done

# 0b. wave17 17-C: the locales. Ubuntu's base system has only C.UTF-8; the installer sets the
#     language chosen there (en_US.UTF-8 by default) and hydra-firstboot generates it from the
#     sources of the `locales` package (/usr/share/i18n), offline. Without them every terminal
#     of an installed system warned "setlocale: LC_ALL: cannot change locale (en_US.UTF-8)".
#     en_US.UTF-8 is generated here already (also what Plasma falls back to). The tree's
#     first-start scripts go into the image with it (build-image.sh serves the tree).
if [ -n "${HYDRA_TREE_URL:-}" ]; then
    for f in userland/hydra-install/hydra-locale-ensure=/usr/libexec/hydra-locale-ensure \
             userland/hydra-install/hydra-firstboot=/usr/libexec/hydra-firstboot \
             userland/hydra-logind/hydra-session=/usr/libexec/hydra-session; do
        if curl -sSf -o "${f#*=}.new" "$HYDRA_TREE_URL/${f%%=*}"; then
            chmod 755 "${f#*=}.new" && mv -f "${f#*=}.new" "${f#*=}" && say "installed ${f#*=}"
        else
            rm -f "${f#*=}.new"; say "WARNING: could not fetch ${f%%=*}"
        fi
    done
fi
dpkg-query -W -f='${db:Status-Status}' locales 2>/dev/null | grep -qx installed || {
    say "installing: locales"
    [ -n "$PKGS" ] || apt-get update -q >/dev/null 2>&1
    apt-get install -y -q --no-install-recommends locales >/dev/null 2>&1 || say "WARNING: could not install locales"
}
if [ -x /usr/libexec/hydra-locale-ensure ]; then
    /usr/libexec/hydra-locale-ensure en_US.UTF-8 | sed 's/^/[clean] /'
elif [ -f /usr/share/i18n/locales/en_US ]; then
    if [ -f /etc/locale.gen ]; then
        sed -i 's/^# *\(en_US.UTF-8 UTF-8\)/\1/' /etc/locale.gen
        grep -q '^en_US.UTF-8 UTF-8' /etc/locale.gen || echo 'en_US.UTF-8 UTF-8' >> /etc/locale.gen
    fi
    locale -a | grep -qx en_US.utf8 || localedef -c -i en_US -f UTF-8 en_US.UTF-8
fi
locale -a | grep -qx en_US.utf8 && say "locales: $(locale -a | tr '\n' ' ')" || say "WARNING: en_US.UTF-8 missing"
command -v localedef >/dev/null && [ -f /usr/share/i18n/charmaps/UTF-8.gz ] || say "WARNING: no locale sources: installed systems keep C.UTF-8"
[ -x /usr/libexec/hydra-locale-ensure ] || say "WARNING: /usr/libexec/hydra-locale-ensure missing (deploy userland/hydra-install/hydra-locale-ensure)"

# 1. People's accounts (uid 1000-59999) and their homes, mail, cron jobs, access-control
#    records, AccountsService records
USERS=$(awk -F: '$3 >= 1000 && $3 < 60000 {print $1}' /etc/passwd)
for u in $USERS; do
    say "removing user $u"
    rm -f "/etc/hydra/access/subjects/$u" "/var/lib/AccountsService/users/$u" "/var/lib/AccountsService/icons/$u" \
          "/var/spool/cron/crontabs/$u" "/var/mail/$u" "/var/spool/mail/$u" "/etc/sudoers.d/$u"
    userdel --force --remove "$u" 2>/dev/null || userdel --force "$u"
    getent group "$u" >/dev/null && groupdel "$u" 2>/dev/null
done
# Names of removed people left as members of system groups (groupmems, usermod -aG)
for u in $USERS; do
    for f in /etc/group /etc/gshadow; do
        [ -f "$f" ] && sed -i -E "s/([:,])$u(,|\$)/\1\2/g; s/,,/,/g; s/:,/:/g; s/,\$//" "$f"
    done
done
rm -rf /home/* /home/.[!.]* 2>/dev/null
# Earlier copies of the account files (they still name the removed people)
rm -f /etc/passwd- /etc/shadow- /etc/group- /etc/gshadow- /etc/subuid- /etc/subgid-
rm -rf /var/backups/*
# The login screen remembers the last user and session
find /var/lib/sddm -mindepth 1 -delete 2>/dev/null

# 2. root's own files: only the stock shell settings stay
find /root -mindepth 1 -maxdepth 1 ! -name .bashrc ! -name .profile -exec rm -rf {} + 2>/dev/null

# 3. Identity of this computer: a new machine-id is made at the next boot (hydra-session)
: > /etc/machine-id
rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed
rm -f /etc/ssh/ssh_host_*

# 4. Logs, crash dumps
find /var/log -type f \( -name '*.gz' -o -name '*.[0-9]' -o -name '*.old' -o -name '*.xz' \) -delete 2>/dev/null
find /var/log -type f -exec truncate -s 0 {} + 2>/dev/null
rm -rf /var/log/journal/* /var/crash/* /var/lib/systemd/coredump/* 2>/dev/null

# 5. Package caches and lists (Hydra Apps fetches the lists again when they are missing)
apt-get clean
rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old 2>/dev/null
mkdir -p /var/lib/apt/lists/partial

# 6. Networks this computer knew, leases, Bluetooth pairings
rm -rf /etc/NetworkManager/system-connections/* /var/lib/NetworkManager/* /var/lib/dhcp/* /var/lib/bluetooth/* 2>/dev/null

# 7. sudo and polkit state of the removed people
rm -rf /var/lib/sudo/lectured/* /var/lib/sudo/ts/* 2>/dev/null

# 8. Temporary files (the X11/ICE socket directories come back at boot)
rm -rf /tmp/* /tmp/.[!.]* /var/tmp/* /var/tmp/.[!.]* /run/user/* 2>/dev/null

# 9. Files of the system still owned by a removed person's number (e.g. Wine Mono, unpacked
#    from an archive as uid 1000): root's now, or the first account made later would own them
find / -path /proc -prune -o -path /sys -prune -o -path /dev -prune -o -path /run -prune -o     \( -uid +999 -a -uid -60000 \) -exec chown -h root {} + 2>/dev/null
find / -path /proc -prune -o -path /sys -prune -o -path /dev -prune -o -path /run -prune -o     \( -gid +999 -a -gid -60000 \) -exec chgrp -h root {} + 2>/dev/null

# Check
left=$(awk -F: '$3 >= 1000 && $3 < 60000 {print $1}' /etc/passwd)
homes=$(ls -A /home)
if [ -z "$left" ] && [ -z "$homes" ] && [ ! -s /etc/machine-id ]; then
    say "users now: $(awk -F: '$3 >= 1000 {print $1}' /etc/passwd | tr '\n' ' ')"
    say "used: $(df -h / | tail -1)"
    echo CLEAN-OK
else
    say "left: users [$left] homes [$homes]"
    echo CLEAN-FAILED
fi
sync
/sbin/poweroff -f
