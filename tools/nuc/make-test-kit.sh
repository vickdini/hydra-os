#!/bin/bash
# Makes a NUC test kit (wave 14, Group I): a folder (and a zip of it) with this tree's kernel
# and the scripts that put it on the user's existing Hydra stick and take it off again.
# No stick image is built (a few MB instead of 8-15 GB).
#
#   bash tools/nuc/make-test-kit.sh NAME "WORDS" [OUTDIR]
#
# NAME: the kit's name (e.g. gpu-run1); WORDS: the start words the test adds to
# \hydra\options.txt (e.g. "igfxprobe"); OUTDIR: where the kit goes (default /mnt/e/hydra-nuc
# or /e/hydra-nuc). Needs dist/x86_64/bootx64.efi built from the tree (make build).
# KIT_BIN="esp/bin/a.elf ..." (paths in the tree) adds test programs: the kit's folder bin,
# which hydra-test-kernel puts into the stick's \hydra\test (wave 14, Group R).
set -eu
TREE=$(cd "$(dirname "$0")/../.." && pwd)
NAME=$1; WORDS=$2
OUT=${3:-}
if [ -z "$OUT" ]; then
  if [ -d /mnt/e ]; then OUT=/mnt/e/hydra-nuc; else OUT=/e/hydra-nuc; fi
fi
K=$OUT/kit-$NAME
EFI=$TREE/dist/x86_64/bootx64.efi
[ -f "$EFI" ] || { echo "no $EFI: run make build first"; exit 1; }
rm -rf "$K"; mkdir -p "$K"
cp "$EFI" "$K/BOOTX64.EFI"
for f in hydra-test-kernel.ps1 hydra-test-kernel.cmd hydra-test-restore.cmd read-hydra-logs.ps1 read-hydra-logs.cmd; do
  cp "$TREE/tools/nuc/$f" "$K/$f"
done
printf '%s\r\n' $WORDS > "$K/test-words.txt"
PROGS=
for f in ${KIT_BIN:-}; do
  mkdir -p "$K/bin"; cp "$TREE/$f" "$K/bin/"
  PROGS="${PROGS}program: hydra\\\\test\\\\$(basename "$f") sha256 $(sha256sum "$TREE/$f" | cut -c1-16)...\r\n"
done
# A worktree made by Windows git has a .git file naming a Windows path (gitdir: E:/os/...),
# which git under WSL cannot follow: point it at the /mnt/<drive> form of that path (with
# Windows git's line endings, or every CRLF file looks changed).
G() { git -c safe.directory='*' "$@"; }
if [ -f "$TREE/.git" ] && [ -d /mnt/c ]; then
  GD=$(sed -n 's/^gitdir: *//p' "$TREE/.git" | tr -d '\r')
  case "$GD" in [A-Za-z]:/*) GD=/mnt/$(echo "${GD%%:*}" | tr A-Z a-z)${GD#?:};; esac
  [ -d "$GD" ] && G() { GIT_DIR="$GD" GIT_WORK_TREE="$TREE" git -c safe.directory='*' -c core.autocrlf=true "$@"; }
fi
COMMIT=$(cd "$TREE" && G rev-parse --short HEAD 2>/dev/null || echo unknown)
DIRTY=$(cd "$TREE" && G status --porcelain --untracked-files=no 2>/dev/null | grep -v '^.. dist/' | head -1)
SUM=$(sha256sum "$K/BOOTX64.EFI" | cut -c1-16)
printf 'kit %s: kernel of commit %s%s, built %s, sha256 %s...\r\nstart words: %s\r\n%b' "$NAME" "$COMMIT" "${DIRTY:+ (with uncommitted changes)}" "$(date -r "$EFI" '+%Y-%m-%d %H:%M')" "$SUM" "$WORDS" "$PROGS" > "$K/kit.txt"
[ -f "$TREE/docs/nuc-gpu-checklist.md" ] && cp "$TREE/docs/nuc-gpu-checklist.md" "$K/CHECKLIST.md"
( cd "$OUT" && rm -f "kit-$NAME.zip" && (command -v zip >/dev/null && zip -qr "kit-$NAME.zip" "kit-$NAME" || python3 -c "import shutil,sys; shutil.make_archive(sys.argv[1], 'zip', '.', sys.argv[1])" "kit-$NAME") )
ls -la "$K" "$OUT/kit-$NAME.zip"
cat "$K/kit.txt"
