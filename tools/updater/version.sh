#!/bin/bash
# The Hydra package version of a git tree (w28-u): 0.YYYYMMDD.HHMMSS+gHASH from the commit
# (UTC committer time: dpkg orders newer commits later), plus .dEPOCH when tracked files
# have changes. Run where git works for the tree (Git Bash for E:\os-NNN worktrees: WSL's
# git cannot follow their .git file):
#   V=$(bash tools/updater/version.sh [TREE])
set -euo pipefail
TREE=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
H=$(git -C "$TREE" rev-parse --short=8 HEAD)
D=$(TZ=UTC git -C "$TREE" log -1 --date=format-local:'%Y%m%d.%H%M%S' --format=%cd HEAD)
V="0.$D+g$H"
if [ -n "$(git -C "$TREE" status --porcelain --untracked-files=no 2>/dev/null)" ]; then V="$V.d$(date +%s)"; fi
echo "$V"
