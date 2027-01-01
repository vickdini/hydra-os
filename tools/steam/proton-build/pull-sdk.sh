#!/bin/bash
# w31-q: pulls Proton's public build image (registry.gitlab.steamos.cloud, anonymous) into a
# root directory, checking each layer's sha256 digest. As root in WSL:
#   pull-sdk.sh REPO TAG DEST
set -e
REPO=$1; TAG=$2; DEST=$3
R=registry.gitlab.steamos.cloud
tok() { curl -s "https://gitlab.steamos.cloud/jwt/auth?service=container_registry&scope=repository:$REPO:pull" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])'; }
H="Authorization: Bearer $(tok)"
mkdir -p "$DEST.layers" "$DEST"
curl -sf -H "$H" -H "Accept: application/vnd.docker.distribution.manifest.v2+json" "https://$R/v2/$REPO/manifests/$TAG" > "$DEST.layers/manifest.json"
python3 -c 'import json,sys;m=json.load(open(sys.argv[1]));print(m["config"]["digest"]);[print(l["digest"]) for l in m["layers"]]' "$DEST.layers/manifest.json" > "$DEST.layers/digests"
cfg=$(head -1 "$DEST.layers/digests")
curl -sfL -H "$H" "https://$R/v2/$REPO/blobs/$cfg" > "$DEST.layers/config.json"
echo "${cfg#sha256:}  $DEST.layers/config.json" | sha256sum -c --quiet
tail -n +2 "$DEST.layers/digests" | while read d; do
    f="$DEST.layers/${d#sha256:}.tgz"
    [ -f "$DEST.layers/${d#sha256:}.done" ] && continue
    if ! echo "${d#sha256:}  $f" | sha256sum -c --quiet 2>/dev/null; then
        H="Authorization: Bearer $(tok)"   # tokens expire in minutes
        curl -sfL -H "$H" "https://$R/v2/$REPO/blobs/$d" -o "$f" || { echo "fetch of $d failed"; exit 1; }
        echo "${d#sha256:}  $f" | sha256sum -c --quiet
    fi
    # whiteouts: .wh.NAME removes NAME, .wh..wh..opq empties the directory
    tar tzf "$f" | { grep -E '(^|/)\.wh\.' || true; } | while read w; do
        dir=$(dirname "$w"); base=$(basename "$w")
        if [ "$base" = .wh..wh..opq ]; then rm -rf "$DEST/$dir"/* "$DEST/$dir"/.[!.]* 2>/dev/null || true
        else rm -rf "$DEST/$dir/${base#.wh.}"; fi
    done
    tar xzf "$f" -C "$DEST" --exclude='*.wh.*' --numeric-owner
    echo "layer $d done"
    touch "$DEST.layers/${d#sha256:}.done"
done
echo PULL-OK
