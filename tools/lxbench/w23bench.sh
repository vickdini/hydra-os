#!/bin/bash
# wave23 23-D: readdir-plus measurements (docs/path-cache-design.md section 8), one scenario
# set per fresh boot. Run in the Ubuntu chroot (`linux chroot /ubuntu`) from /tmp with
# statbench.elf copied to /tmp/sb, on a pool with git, inotify-tools and the git tree
# /var/tmp/gtree (scratch/tools_setup.sh). Prints "SB sh SECONDS rc=N: COMMAND" lines.
#   w23bench.sh ls|find|du|inotify|tree
cd /tmp
case $1 in
ls)
    ./sb sh "ls -lR /usr/share >/dev/null 2>&1" "ls -lR /usr/share >/dev/null 2>&1" "ls -lR /usr/share >/dev/null 2>&1"
    ./sb sh "cd /var/tmp/gtree && git status --short | wc -l" "cd /var/tmp/gtree && git status --short | wc -l" "cd /var/tmp/gtree && git status --short | wc -l" ;;
find)
    ./sb sh "find /usr -printf '%s\n' >/dev/null 2>&1" "find /usr -printf '%s\n' >/dev/null 2>&1" "find /usr -printf '%s\n' >/dev/null 2>&1"
    ./sb sh "ls -l /usr/share/icons/*/* >/dev/null 2>&1" "ls -l /usr/share/icons/*/* >/dev/null 2>&1" ;;
du)
    ./sb sh "du -s /usr 2>/dev/null" "du -s /usr 2>/dev/null" "du -s /usr 2>/dev/null"
    ./sb sh "find /usr/share -type d >/dev/null 2>&1" "find /usr/share -type d >/dev/null 2>&1" ;;
inotify)
    # (-t 1: the watches are set up, then one second of waiting; subtract it)
    ./sb sh "inotifywait -r -qq -t 1 -e modify /usr/share 2>/dev/null" "inotifywait -r -qq -t 1 -e modify /usr/share 2>/dev/null" "inotifywait -r -qq -t 1 -e modify /usr/share 2>/dev/null"
    ./sb tree /usr/share w
    ./sb tree /usr/share w ;;
tree)
    ./sb tree /usr/share
    ./sb tree /usr/share
    ./sb tree /usr/share w
    ./sb 2000 ;;
esac
echo "W23BENCH $1 DONE"
