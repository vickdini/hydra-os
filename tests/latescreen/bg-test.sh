#!/bin/bash
# w30-d reviews 1-2: tools/remote/w30d-login-background.sh on a scratch tree (WSL root, no
# Qt needed: W30D_FAKE_SCALE copies instead of scaling). Root must never write, read or run
# anything a user planted:
# - a system package gets its picture, also with spaces in its name; undo removes it;
# - a user's wallpaper outside the system directory is skipped, and said so;
# - a link that appears where the picture goes (between the check and the move) is never
#   written through, and not replaced;
# - packages not owned by root alone (another owner, group- or other-writable), a linked
#   contents/images, a link leading out of the system directory: skipped;
# - undo removes nothing a list entry redirects elsewhere;
# - a PyQt6 planted in the working directory or the user site-packages never runs;
# - a FIFO or a link to /dev/zero as a user's configuration does not hang root.
set -u
S=$(cd "$(dirname "$0")/../.." && pwd)/tools/remote/w30d-login-background.sh
T=$(mktemp -d /tmp/w30d-bg.XXXXXX)
chmod 755 "$T"
trap 'rm -rf "$T"' EXIT
export W30D_WP=$T/usr/share/wallpapers W30D_HOMES=$T/home W30D_ETC=$T/etc W30D_LIST=$T/var/list W30D_FAKE_SCALE=1
pkg() { mkdir -p "$W30D_WP/$1/contents/images" && echo "$1" > "$W30D_WP/$1/contents/images/3840x2160.png"; }
mkdir -p "$T/home/u/.config" "$T/home/u/wp/Own/contents/images" "$T/etc/xdg" "$T/var" "$T/secret" "$T/outside/Pack/contents/images" "$T/cwd"
for p in Next "My Pack" Race Foreign GroupW OtherW LinkedImages; do pkg "$p"; done
echo own > "$T/home/u/wp/Own/contents/images/3840x2160.png"
echo out > "$T/outside/Pack/contents/images/3840x2160.png"
echo victim > "$T/secret/passwd"
chmod -R go-w "$T/usr"
chown -R nobody "$W30D_WP/Foreign"
chmod g+w "$W30D_WP/GroupW"
chmod o+w "$W30D_WP/OtherW/contents"
rm -rf "$W30D_WP/LinkedImages/contents/images"
ln -s "$T/outside/Pack/contents/images" "$W30D_WP/LinkedImages/contents/images"
ln -s "$T/outside/Pack" "$W30D_WP/Escape"
cfg() { printf 'Image=file://%s\n' "$@"; }
cfg "$T/home/u/wp/Own" "$W30D_WP/My Pack/" "$W30D_WP/Race" "$W30D_WP/Foreign" "$W30D_WP/GroupW" "$W30D_WP/OtherW" \
    "$W30D_WP/LinkedImages" "$W30D_WP/Escape" > "$T/home/u/.config/kscreenlockerrc"
# A second user: a FIFO and a link to /dev/zero as their configuration files
mkdir -p "$T/home/v/.config"
mkfifo "$T/home/v/.config/kscreenlockerrc"
ln -s /dev/zero "$T/home/v/.config/plasma-org.kde.plasma.desktop-appletsrc"
# Planted PyQt6: in the caller's working directory and in the user site-packages of the HOME
# sudo might keep
plant() { mkdir -p "$1/PyQt6" && printf 'open("%s/PWNED-%s", "w").write("x")\n' "$T" "$2" > "$1/PyQt6/__init__.py"; }
plant "$T/cwd" cwd
USITE=$(HOME=$T/home/u python3 -c 'import site; print(site.getusersitepackages())')
plant "$USITE" usersite
# (control: the plants work on a python3 that is not isolated)
(cd "$T/cwd" && python3 -c 'import PyQt6' 2>/dev/null)
[ -e "$T/PWNED-cwd" ] || { echo "control failed: the working-directory plant did not run"; exit 1; }
rm -f "$T"/PWNED-*
ok=0; bad=0
check() { if eval "$2"; then echo "PASS $1"; ok=$((ok+1)); else echo "FAIL $1"; bad=$((bad+1)); fi; }

# The link that appears for Race's picture between the check and the move
out=$(cd "$T/cwd" && HOME=$T/home/u timeout 60 bash "$S" install 1920x1080 2>&1); rc=$?
echo "$out" | sed 's/^/  | /'
check "install finished (no hang on the FIFO or /dev/zero)" '[ $rc = 0 ]'
check "Next got its picture" '[ -f "$W30D_WP/Next/contents/images/1920x1080.png" ] && [ ! -L "$W30D_WP/Next/contents/images/1920x1080.png" ]'
check "a package with a space in its name" '[ -f "$W30D_WP/My Pack/contents/images/1920x1080.png" ]'
check "the user's own wallpaper skipped and said so" '[ ! -e "$T/home/u/wp/Own/contents/images/1920x1080.png" ] && echo "$out" | grep -q "skipped (not a system wallpaper.*wp/Own"'
check "a package owned by another user skipped" '[ ! -e "$W30D_WP/Foreign/contents/images/1920x1080.png" ] && echo "$out" | grep -q "skipped (not owned by root alone).*Foreign"'
check "a group-writable package skipped" '[ ! -e "$W30D_WP/GroupW/contents/images/1920x1080.png" ] && echo "$out" | grep -q "skipped (not owned by root alone).*GroupW"'
check "an other-writable contents skipped" '[ ! -e "$W30D_WP/OtherW/contents/images/1920x1080.png" ] && echo "$out" | grep -q "skipped (not owned by root alone).*OtherW"'
check "a linked contents/images skipped (nothing written outside)" '[ ! -e "$T/outside/Pack/contents/images/1920x1080.png" ] && echo "$out" | grep -q "skipped (not owned by root alone).*LinkedImages"'
check "a link out of the system directory skipped" 'echo "$out" | grep -q "skipped (not a system wallpaper.*Escape"'
check "no planted PyQt6 ran (working directory, user site-packages)" '[ -z "$(ls "$T" | grep PWNED)" ]'
check "no temporary directories left" '[ -z "$(find "$W30D_WP" -name ".w30d.*")" ]'
check "the list holds exactly the three pictures (Next, My Pack, Race)" '[ "$(wc -l < "$W30D_LIST")" = 3 ]'

# The race: a link appears at Race's target after the check, before the move
rm -f "$W30D_WP/Race/contents/images/1920x1080.png"
out=$(cd "$T/cwd" && W30D_TEST_PLANT=$T/secret/passwd timeout 60 bash "$S" install 1920x1080 2>&1)
echo "$out" | sed 's/^/  | /'
check "the link that appeared is not written through" '[ "$(cat "$T/secret/passwd")" = victim ]'
check "the link that appeared is not replaced, and said so" '[ -L "$W30D_WP/Race/contents/images/1920x1080.png" ] && echo "$out" | grep -q "Race/contents/images/1920x1080.png appeared meanwhile: not replaced"'
check "the list still holds the same three entries" '[ "$(wc -l < "$W30D_LIST")" = 3 ]'

# Undo with list entries redirected elsewhere
printf '%s\n' "$T/secret/passwd" "$W30D_WP/Race/contents/images/1920x1080.png" >> "$W30D_LIST"
out=$(cd "$T/cwd" && timeout 60 bash "$S" undo 2>&1)
echo "$out" | sed 's/^/  | /'
check "undo removed the pictures it made" '[ ! -e "$W30D_WP/Next/contents/images/1920x1080.png" ] && [ ! -e "$W30D_WP/My Pack/contents/images/1920x1080.png" ]'
check "undo left the file outside alone" '[ "$(cat "$T/secret/passwd")" = victim ]'
check "undo left the link alone" '[ -L "$W30D_WP/Race/contents/images/1920x1080.png" ]'
check "the packages' own pictures stay" '[ -f "$W30D_WP/Next/contents/images/3840x2160.png" ] && [ -f "$W30D_WP/My Pack/contents/images/3840x2160.png" ]'
out=$(cd "$T/cwd" && timeout 30 bash "$S" status 2>&1); rc=$?
check "status finished (no hang on the FIFO)" '[ $rc = 0 ]'
rm -rf "$USITE/PyQt6"
echo "login background script: $ok/$((ok+bad))"
[ $bad = 0 ]
