#!/bin/bash
# Hydra diagnostics stick (wave 16, group 16-D): installs the diagnostics and rescue tools
# (docs/diagnostics-live-plan.md, "Full tool catalogue"; docs/diagnostics-d3.md) into the
# Ubuntu root of a Hydra pool. Run as root inside Hydra's Ubuntu chroot, online:
#
#   bash install-diag-tools.sh PAYLOAD SHA256
#
# PAYLOAD is hydra-diag-files.tar.gz (tools/diag/make-payload.sh), a local path or an http(s)
# URL. SHA256 is required: the payload's hash itself (64 hex digits; the deploy passes the one
# make-payload.sh wrote), or a local .sha256 file, or an https URL of one. Without it, or with
# a plain-http hash for the payload, nothing is installed.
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
set -o pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
PAYLOAD=${1:?usage: install-diag-tools.sh PAYLOAD SHA256}
SUMS=${2:-}
# wave16 GD begin (review 16-D 2, 12): the payload's hash is required; root works in a new
# private folder (no fixed name in /var/tmp)
case $SUMS in
    "") echo "install-diag-tools: the payload's SHA-256 is required (second argument: the hash, or its .sha256 file)"
        echo "HYDRA-DIAG-TOOLS FAILED (no payload checksum)"; exit 1 ;;
    http://*) echo "install-diag-tools: a hash fetched over plain http proves nothing: give the hash itself"
        echo "HYDRA-DIAG-TOOLS FAILED (payload checksum over http)"; exit 1 ;;
esac
[ "$(id -u)" = 0 ] || { echo "install-diag-tools: run as root"; exit 1; }
umask 022
W=$(mktemp -d /var/tmp/hydra-diag-install.XXXXXX) || { echo "HYDRA-DIAG-TOOLS FAILED (work folder)"; exit 1; }
trap 'rm -rf "$W"' EXIT
# wave16 GD end
STATE=${HD_DIAG_STATE:-/var/lib/hydra-diag}   # (the tests use another folder)
mkdir -p "$STATE"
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
if [[ $SUMS =~ ^[0-9a-fA-F]{64}$ ]]; then
    want=${SUMS,,}
elif fetch "$SUMS" "$W/payload.sha256" 2>/dev/null; then
    want=$(cut -c1-64 "$W/payload.sha256" | tr A-F a-f)
else
    say "cannot fetch the checksum $SUMS"; echo "HYDRA-DIAG-TOOLS FAILED (payload checksum)"; exit 1
fi
[[ $want =~ ^[0-9a-f]{64}$ ]] || { say "not a SHA-256: $want"; echo "HYDRA-DIAG-TOOLS FAILED (payload checksum)"; exit 1; }
have=$(sha256sum "$W/payload.tar.gz" | cut -c1-64)
[ "$want" = "$have" ] || { say "payload checksum mismatch ($have, want $want)"; echo "HYDRA-DIAG-TOOLS FAILED (payload checksum)"; exit 1; }
say "payload checksum OK"
mkdir -p "$W/p" && tar -xzf "$W/payload.tar.gz" -C "$W/p" --no-same-owner || { echo "HYDRA-DIAG-TOOLS FAILED (payload unpack)"; exit 1; }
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
        [ "$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null)" = "install ok installed" ] && continue
        $APT "$p" >> "$LOG" 2>&1 || { FAILED+=("apt:$p"); say "FAILED: $p"; dpkg --configure -a >> "$LOG" 2>&1; }
    done
fi

# 3. the pinned downloads
mkdir -p /opt/hydra-diag/wintools "$W/dl"
# (wave16 GD, review 16-D 13, 14: the list is read on descriptor 3, the commands get no
# input from it; a done mark counts only while what it installed is still there)
while read -r name kind sha url <&3; do
    case $name in ''|'#'*) continue ;; esac
    done_mark=$STATE/dl-$name-$sha
    if [ -f "$done_mark" ]; then
        case $kind in
            deb) [ "$(dpkg-query -W -f='${Status}' "$name" 2>/dev/null)" = "install ok installed" ] && continue ;;
            ventoy) [ -x /opt/ventoy/Ventoy2Disk.sh ] && continue ;;
            script) [ -x "/usr/local/bin/$name" ] && continue ;;
            wintool) [ -n "$(ls -A "/opt/hydra-diag/wintools/$name" 2>/dev/null)" ] && continue ;;
        esac
        rm -f "$done_mark"
    fi
    f=$W/dl/${url##*/}
    if ! { [ -f "$f" ] && echo "$sha  $f" | sha256sum -c --status; }; then
        rm -f "$f"
        fetch "$url" "$f" < /dev/null || { FAILED+=("download:$name"); say "FAILED download: $name ($url)"; continue; }
        echo "$sha  $f" | sha256sum -c --status || { FAILED+=("checksum:$name"); say "FAILED checksum: $name ($url): not installed"; rm -f "$f"; continue; }
    fi
    ok=1
    case $kind in
        deb) $APT "$f" >> "$LOG" 2>&1 < /dev/null || ok=0 ;;
        ventoy)
            # (the tarball holds one folder, ventoy-VERSION, sometimes under "./"; the old
            # /opt/ventoy goes only once the new one is unpacked and complete)
            rm -rf "$W/vt" && mkdir -p "$W/vt" && tar -xzf "$f" -C "$W/vt" --no-same-owner || ok=0
            vd=$(dirname "$(find "$W/vt" -maxdepth 3 -name Ventoy2Disk.sh | head -1)")
            if [ $ok = 1 ] && [ -x "$vd/Ventoy2Disk.sh" ]; then
                rm -rf /opt/ventoy.new && mv "$vd" /opt/ventoy.new && rm -rf /opt/ventoy && mv /opt/ventoy.new /opt/ventoy || ok=0
            else
                ok=0
            fi
            rm -rf "$W/vt" ;;
        script) install -m 755 "$f" "/usr/local/bin/$name" || ok=0 ;;
        wintool)
            d=/opt/hydra-diag/wintools/$name
            rm -rf "$d" && mkdir -p "$d"
            case $f in
                *.zip) (cd "$d" && 7z x -y "$f" >/dev/null < /dev/null) || ok=0 ;;
                *) cp "$f" "$d/" || ok=0 ;;
            esac
            chmod -R a+rX "$d" ;;
        *) ok=0 ;;
    esac
    if [ $ok = 1 ]; then touch "$done_mark"; say "installed $name"; else FAILED+=("install:$name"); say "FAILED install: $name"; fi
    rm -f "$f"
done 3< "$P/downloads.txt"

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
# every package of the list (wave16 GD, review 16-D 14), then the commands that matter most
for p in $PKGS; do
    [ "$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null)" = "install ok installed" ] || FAILED+=("missing:$p")
done
for c in smartctl nvme gparted testdisk photorec ddrescue clamscan chntpw dislocker-fuse ntfs-3g nwipe stress-ng memtester inxi nmap wireshark bleachbit woeusb veracrypt rustdesk fuse2fs gnushred; do
    command -v "$c" >/dev/null 2>&1 || { [ -x "/usr/local/bin/$c" ] || FAILED+=("missing:$c"); }
done
[ -x /opt/ventoy/Ventoy2Disk.sh ] || FAILED+=("missing:ventoy")
say "done in $(( $(date +%s) - T0 )) s; / uses $((AFTER / 1024)) MiB, $(( (AFTER - BEFORE) / 1024 )) MiB more than before the first run"
echo "$(( (AFTER - BEFORE) / 1024 ))" > "$STATE/size-added-mib"
if [ ${#FAILED[@]} -eq 0 ]; then
    echo "HYDRA-DIAG-TOOLS OK (+$(( (AFTER - BEFORE) / 1024 )) MiB)" | tee -a "$LOG"
else
    echo "HYDRA-DIAG-TOOLS PARTIAL: ${FAILED[*]} (+$(( (AFTER - BEFORE) / 1024 )) MiB)" | tee -a "$LOG"
fi
