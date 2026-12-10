#!/bin/bash
# Hydra diagnostics stick (wave 16, group 16-D): installs the diagnostics and rescue tools
# (docs/diagnostics-live-plan.md, "Full tool catalogue"; docs/diagnostics-d3.md) into the
# Ubuntu root of a Hydra pool. Run as root inside Hydra's Ubuntu chroot, online:
#
#   bash install-diag-tools.sh PAYLOAD [PAYLOAD.sha256]
#
# PAYLOAD is hydra-diag-files.tar.gz (tools/diag/make-payload.sh), a local path or an http(s)
# URL; the .sha256 next to it is checked when given (or found next to a URL/path).
#
# What it does, each step safe to run again:
#   1. the payload: the package list, the pinned downloads list and the files (the
#      hydra-diag-* helpers, the "Diagnostics & Rescue" menu, the .desktop files)
#   2. apt: every package of packages.txt (--no-install-recommends); a package that fails
#      is retried alone and reported, the rest still go in
#   3. the pinned downloads (downloads.txt): checked against their SHA-256, never installed
#      unchecked
#   4. the payload's files into /, the ClamAV signatures (freshclam, when online)
#   5. a report: what is missing, the size added; the last line is HYDRA-DIAG-TOOLS OK
#      (or HYDRA-DIAG-TOOLS PARTIAL with the reason)
set -u
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
PAYLOAD=${1:?usage: install-diag-tools.sh PAYLOAD [PAYLOAD.sha256]}
SUMS=${2:-}
[ "$(id -u)" = 0 ] || { echo "install-diag-tools: run as root"; exit 1; }
W=/var/tmp/hydra-diag-install
STATE=/var/lib/hydra-diag
mkdir -p "$W" "$STATE"
LOG=$STATE/install.log
FAILED=()
say() { echo "[diag-install] $*" | tee -a "$LOG"; }
used_kib() { df -k --output=used / | tail -1 | tr -d ' '; }
BEFORE=$(cat "$STATE/size-before" 2>/dev/null || used_kib)
[ -f "$STATE/size-before" ] || echo "$BEFORE" > "$STATE/size-before"
T0=$(date +%s)
say "start $(date -u +%FT%TZ), / uses $((BEFORE / 1024)) MiB"

fetch() { # SRC DEST
    case $1 in
        http://*|https://*) curl -fsSL --retry 3 --connect-timeout 30 -o "$2.part" "$1" && mv "$2.part" "$2" ;;
        *) cp "$1" "$2" ;;
    esac
}

# 1. the payload
fetch "$PAYLOAD" "$W/payload.tar.gz" || { say "cannot fetch $PAYLOAD"; echo "HYDRA-DIAG-TOOLS FAILED (payload)"; exit 1; }
[ -n "$SUMS" ] || SUMS="$PAYLOAD.sha256"
if fetch "$SUMS" "$W/payload.sha256" 2>/dev/null; then
    want=$(cut -c1-64 "$W/payload.sha256")
    have=$(sha256sum "$W/payload.tar.gz" | cut -c1-64)
    [ "$want" = "$have" ] || { say "payload checksum mismatch ($have, want $want)"; echo "HYDRA-DIAG-TOOLS FAILED (payload checksum)"; exit 1; }
    say "payload checksum OK"
elif [ -n "${2:-}" ]; then
    say "cannot fetch the checksum $SUMS"; echo "HYDRA-DIAG-TOOLS FAILED (payload checksum)"; exit 1
else
    say "no checksum file next to the payload: not checked"
fi
rm -rf "$W/p" && mkdir -p "$W/p" && tar -xzf "$W/payload.tar.gz" -C "$W/p" --no-same-owner || { echo "HYDRA-DIAG-TOOLS FAILED (payload unpack)"; exit 1; }
P=$W/p

# 2. apt
# (answers the packages would ask: no setuid dumpcap, rEFInd not written to this system's
# EFI partition, no mdadm monitoring service)
debconf-set-selections <<'EOS'
wireshark-common wireshark-common/install-setuid boolean false
refind refind/install_to_esp boolean false
mdadm mdadm/autostart boolean false
mdadm mdadm/start_daemon boolean false
mdadm mdadm/autocheck boolean false
macchanger macchanger/automatically_run boolean false
EOS
PKGS=$(grep -v '^#' "$P/packages.txt" | cut -d: -f2- | tr '\n' ' ')
say "apt-get update"
apt-get update >> "$LOG" 2>&1 || say "apt-get update had errors (see $LOG)"
say "installing $(echo $PKGS | wc -w) packages"
APT="apt-get install -y --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
if ! $APT $PKGS >> "$LOG" 2>&1; then
    say "the whole set failed: configuring what is there, then one package at a time"
    dpkg --configure -a >> "$LOG" 2>&1
    for p in $PKGS; do
        dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" && continue
        $APT "$p" >> "$LOG" 2>&1 || { FAILED+=("apt:$p"); say "FAILED: $p"; dpkg --configure -a >> "$LOG" 2>&1; }
    done
fi

# 3. the pinned downloads
mkdir -p /opt/hydra-diag/wintools "$W/dl"
while read -r name kind sha url; do
    case $name in ''|'#'*) continue ;; esac
    done_mark=$STATE/dl-$name-$sha
    if [ -f "$done_mark" ]; then
        [ "$kind" != ventoy ] || [ -x /opt/ventoy/Ventoy2Disk.sh ] && continue
    fi
    f=$W/dl/${url##*/}
    if ! { [ -f "$f" ] && echo "$sha  $f" | sha256sum -c --status; }; then
        rm -f "$f"
        fetch "$url" "$f" || { FAILED+=("download:$name"); say "FAILED download: $name ($url)"; continue; }
        echo "$sha  $f" | sha256sum -c --status || { FAILED+=("checksum:$name"); say "FAILED checksum: $name ($url): not installed"; rm -f "$f"; continue; }
    fi
    ok=1
    case $kind in
        deb) $APT "$f" >> "$LOG" 2>&1 || ok=0 ;;
        ventoy)
            # (the tarball holds one folder, ventoy-VERSION, sometimes under "./")
            rm -rf /opt/ventoy "$W/vt" && mkdir -p "$W/vt" && tar -xzf "$f" -C "$W/vt" --no-same-owner || ok=0
            vd=$(dirname "$(find "$W/vt" -maxdepth 3 -name Ventoy2Disk.sh | head -1)")
            [ -x "$vd/Ventoy2Disk.sh" ] && mv "$vd" /opt/ventoy || ok=0
            rm -rf "$W/vt" ;;
        script) install -m 755 "$f" "/usr/local/bin/$name" || ok=0 ;;
        wintool)
            d=/opt/hydra-diag/wintools/$name
            rm -rf "$d" && mkdir -p "$d"
            case $f in
                *.zip) (cd "$d" && 7z x -y "$f" >/dev/null) || ok=0 ;;
                *) cp "$f" "$d/" || ok=0 ;;
            esac
            chmod -R a+rX "$d" ;;
        *) ok=0 ;;
    esac
    if [ $ok = 1 ]; then touch "$done_mark"; say "installed $name"; else FAILED+=("install:$name"); say "FAILED install: $name"; fi
    rm -f "$f"
done < "$P/downloads.txt"

# 4. the files, the menu, the signatures
# (existing directories keep their owner and mode: only files and new directories come in)
tar -C "$P/root" -cf - . | tar -C / -xf - --no-overwrite-dir --no-same-owner || FAILED+=("files")
chmod 755 /usr/local/bin/hydra-diag-* 2>/dev/null
chown root:root /etc/sudoers.d/hydra-diag && chmod 440 /etc/sudoers.d/hydra-diag
visudo -cf /etc/sudoers.d/hydra-diag >/dev/null || { rm -f /etc/sudoers.d/hydra-diag; FAILED+=("sudoers"); }
mkdir -p /media/hydra-diag
command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications 2>/dev/null
if command -v freshclam >/dev/null; then
    say "ClamAV signatures (freshclam)"
    timeout 1200 freshclam --stdout >> "$LOG" 2>&1 || say "freshclam failed (offline? it runs again at each start when online)"
fi
apt-get clean

# 5. the report
AFTER=$(used_kib)
for c in smartctl nvme gparted testdisk photorec ddrescue clamscan chntpw dislocker-fuse ntfs-3g nwipe stress-ng memtester inxi nmap wireshark bleachbit woeusb veracrypt rustdesk fuse2fs gnushred; do
    command -v "$c" >/dev/null 2>&1 || { [ -x "/usr/local/bin/$c" ] || FAILED+=("missing:$c"); }
done
[ -x /opt/ventoy/Ventoy2Disk.sh ] || FAILED+=("missing:ventoy")
say "done in $(( $(date +%s) - T0 )) s; / uses $((AFTER / 1024)) MiB, $(( (AFTER - BEFORE) / 1024 )) MiB more than before the first run"
echo "$(( (AFTER - BEFORE) / 1024 ))" > "$STATE/size-added-mib"
rm -rf "$W/p" "$W/payload.tar.gz" "$W/dl"
if [ ${#FAILED[@]} -eq 0 ]; then
    echo "HYDRA-DIAG-TOOLS OK (+$(( (AFTER - BEFORE) / 1024 )) MiB)" | tee -a "$LOG"
else
    echo "HYDRA-DIAG-TOOLS PARTIAL: ${FAILED[*]} (+$(( (AFTER - BEFORE) / 1024 )) MiB)" | tee -a "$LOG"
fi
