#!/bin/bash
# w27-c: overlayfs unit test in a VM (mount -t overlay in a private mount namespace: the
# initial one's layout is fixed). Layers as in tests/host-w27-c/src/ovl.rs. Lines "ok"/"FAIL";
# the RESULT line counts them.
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
exec unshare -m --propagation private bash -c '
B=/var/tmp/w27c-ovl
ok=0; bad=0
sx() { python3 -c "import os,sys; os.setxattr(sys.argv[1], sys.argv[2], sys.argv[3].encode())" "$@"; }
gx() { python3 -c "import os,sys; print(os.getxattr(sys.argv[1], sys.argv[2]).decode())" "$@" 2>/dev/null; }
lx() { python3 -c "import os,sys; print(*os.listxattr(sys.argv[1]), sep=chr(10))" "$@" 2>/dev/null; }
check() { if [ "$2" = "$3" ]; then ok=$((ok+1)); echo "ok   $1"; else bad=$((bad+1)); echo "FAIL $1: got [$2] want [$3]"; fi; }
rm -rf $B; mkdir -p $B/l1 $B/l2 $B/u $B/w $B/m
echo a2 > $B/l2/a; mkdir $B/l2/d; echo x2 > $B/l2/d/x; echo y2 > $B/l2/d/y; echo g > $B/l2/gone
mkdir $B/l2/od; echo o > $B/l2/od/old; cp /bin/true $B/l2/true
echo a1 > $B/l1/a; mkdir $B/l1/d; echo z1 > $B/l1/d/z; mknod $B/l1/gone c 0 0
mkdir $B/l1/od; sx $B/l1/od trusted.overlay.opaque y; echo n > $B/l1/od/new
echo u > $B/u/u
sx $B/l2/d/x user.k v
mount -t overlay overlay -o lowerdir=$B/l1:$B/l2,upperdir=$B/u,workdir=$B/w $B/m; check "mount" "$?" 0
check "mountinfo" "$(grep -c " $B/m " /proc/self/mountinfo)" 1
check "root listing" "$(ls $B/m | tr "\n" " ")" "a d od true u "
check "top layer wins" "$(cat $B/m/a)" a1
check "whiteout hides" "$(cat $B/m/gone 2>&1 | grep -c "No such file")" 1
check "merged dir" "$(ls $B/m/d | tr "\n" " ")" "x y z "
check "opaque dir" "$(ls $B/m/od | tr "\n" " ")" "new "
check "exec from a lower layer" "$($B/m/true && echo yes)" yes
check "stat through" "$(stat -c %s $B/m/d/x)" 3
# copy-up
echo more >> $B/m/d/x
check "append" "$(cat $B/m/d/x | tr "\n" " ")" "x2 more "
check "copied up" "$(cat $B/u/d/x | tr "\n" " ")" "x2 more "
check "lower unchanged" "$(cat $B/l2/d/x)" x2
check "xattr copied up" "$(gx $B/u/d/x user.k)" v
check "work dir: only work/, empty" "$(ls -A $B/w) $(ls -A $B/w/work | wc -l)" "work 0"
chmod 600 $B/m/od/new
check "chmod copies up" "$(stat -c %a $B/u/od/new)" 600
# remove: whiteouts
rm $B/m/a
check "unlink" "$(ls $B/m | tr "\n" " ")" "d od true u "
check "whiteout made" "$(stat -c %F:%t:%T $B/u/a)" "character special file:0:0"
echo new > $B/m/a
check "create over a whiteout" "$(cat $B/m/a)" new
rm $B/m/d/x $B/m/d/y $B/m/d/z && rmdir $B/m/d
check "rmdir merged" "$(ls $B/m | tr "\n" " ")" "a od true u "
mkdir $B/m/d
check "new dir over a whiteout is empty" "$(ls -A $B/m/d | wc -l)" 0
check "and opaque" "$(gx $B/u/d trusted.overlay.opaque)" y
check "private xattr hidden" "$(lx $B/m/d | grep -c overlay)" 0
# rename rules
mv $B/m/u $B/m/u2
check "rename a file" "$(cat $B/m/u2)" u
check "rename a merged dir: EXDEV" "$(perl -e "rename(q{$B/m/od}, q{$B/m/od2}) or print \$!+0")" 18
mkdir $B/m/nd; echo f > $B/m/nd/f
check "rename an upper dir" "$(perl -e "rename(q{$B/m/nd}, q{$B/m/nd2}) and print 0")" 0
check "mv of a merged dir (copies)" "$(mv $B/m/od $B/m/od3 && ls $B/m/od3 | tr "\n" " ")" "new "
ln $B/m/true $B/m/true2; check "hard link" "$($B/m/true2 && echo yes)" yes
ln -s a $B/m/sl; check "symlink" "$(cat $B/m/sl)" new
# a big file
dd if=/dev/urandom of=$B/l2/big bs=1M count=3 2>/dev/null
check "big read" "$(md5sum < $B/m/big)" "$(md5sum < $B/l2/big)"
echo x >> $B/m/big
check "big copy-up" "$(stat -c %s $B/u/big)" 3145730
# a caller other than root: the overlay checks the caller (it acts with the rights of the service)
nb() { setpriv --reuid=65534 --regid=65534 --clear-groups "$@"; }
check "non-root reads" "$(nb cat $B/m/u2)" u
check "non-root cannot write a root file" "$(nb sh -c "echo x >> $B/m/u2" 2>&1 | grep -c "Permission denied")" 1
check "non-root cannot create in a root dir" "$(nb touch $B/m/nb 2>&1 | grep -c "Permission denied")" 1
mkdir $B/m/tmp; chmod 1777 $B/m/tmp; echo r > $B/m/tmp/rootfile
nb sh -c "echo n > $B/m/tmp/nbfile"
check "non-root creates in a sticky dir, owned by it" "$(stat -c %u:%g $B/u/tmp/nbfile)" 65534:65534
check "sticky: cannot remove a root file" "$(nb rm -f $B/m/tmp/rootfile 2>&1 | grep -c "Operation not permitted")" 1
check "non-root cannot chmod a root file" "$(nb chmod 777 $B/m/u2 2>&1 | grep -c "Operation not permitted")" 1
check "non-root cannot read trusted xattrs" "$(nb python3 -c "import os; print(os.listxattr(\"$B/m/d\"))" 2>&1)" "[]"
# mounts on overlay directories (runc: tmpfs on <rootfs>/dev, devpts on <rootfs>/dev/pts)
mkdir $B/m/dev2; mount -t tmpfs tmpfs $B/m/dev2; check "tmpfs on an overlay dir" "$?:$(stat -f -c %T $B/m/dev2)" 0:tmpfs
mkdir $B/m/dev2/pts; check "mkdir in it goes to the tmpfs" "$(ls -A $B/u/dev2 | wc -l):$(ls $B/m/dev2)" 0:pts
mount -t devpts -o newinstance,ptmxmode=0666 devpts $B/m/dev2/pts; check "devpts below it" "$?" 0
exec 9<$B/m/dev2; mkdir $B/m/dev2/viafd 2>/dev/null
check "a dir made through the tmpfs path" "$(ls $B/m/dev2 | tr "\n" " ")" "pts viafd "
exec 9<&-
umount $B/m/dev2/pts; umount $B/m/dev2; check "umount both" "$?" 0
# as runc does it: the rootfs bound on itself, tmpfs on its /dev, devpts on /dev/pts through
# an O_PATH descriptor (/proc/self/fd/N)
mpy() { python3 -c "
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
fd = os.open(sys.argv[1], os.O_PATH | os.O_DIRECTORY)
r = libc.mount(sys.argv[2].encode(), (\"/proc/self/fd/%d\" % fd).encode(), sys.argv[3].encode(), 6, sys.argv[4].encode())
print(0 if r == 0 else ctypes.get_errno())
" "$@"; }
mount --rbind $B/m $B/m; check "rbind the overlay on itself" "$?" 0
mkdir $B/m/dev3; check "tmpfs through a descriptor" "$(mpy $B/m/dev3 tmpfs tmpfs mode=755)" 0
python3 -c "
import os, sys
r = os.open(sys.argv[1], os.O_PATH | os.O_DIRECTORY)
d = os.open(\"dev3\", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=r)
os.mkdir(\"pts\", 0o755, dir_fd=d)
" $B/m; check "mkdirat through descriptors lands in the tmpfs" "$(ls -A $B/u/dev3 | wc -l):$(ls $B/m/dev3)" 0:pts
python3 -c "
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
r = os.open(sys.argv[1], os.O_PATH | os.O_DIRECTORY)
how = ctypes.create_string_buffer(struct.pack(\"QQQ\", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, 0, 0x10 | 0x02))
d = libc.syscall(437, r, b\"dev3\", how, 24)
if d < 0: print(\"openat2 errno\", ctypes.get_errno()); sys.exit()
os.mkdir(\"pts2\", 0o755, dir_fd=d)
" $B/m; check "mkdirat below openat2(RESOLVE_IN_ROOT) lands in the tmpfs" "$(ls -A $B/u/dev3 | wc -l):$(ls $B/m/dev3 | tr "\n" " ")" "0:pts pts2 "
check "devpts through a descriptor" "$(mpy $B/m/dev3/pts devpts devpts newinstance,ptmxmode=0666)" 0
umount -R $B/m/dev3; umount $B/m; check "umount the bind" "$?" 0
# a mount namespace made after the overlay mount (as runc init makes): mounts on overlay dirs there
mkdir $B/m/dev4
check "tmpfs on an overlay dir in a newer namespace" "$(unshare -m --propagation private sh -c "mount -t tmpfs tmpfs $B/m/dev4 && mkdir $B/m/dev4/x && stat -f -c %T $B/m/dev4 && ls -A $B/u/dev4 | wc -l" | tr "\n" " ")" "tmpfs 0 "
# read-only overlay
mkdir -p $B/ro; mount -t overlay overlay -o lowerdir=$B/l1:$B/l2 $B/ro
check "read-only overlay" "$(cat $B/ro/a)" a1
check "read-only: EROFS" "$(touch $B/ro/x 2>&1 | grep -c "Read-only")" 1
umount $B/ro; check "umount ro" "$?" 0
umount $B/m; check "umount" "$?" 0
check "upper kept" "$(cat $B/u/a)" new
echo "RESULT overlay unit: ok $ok failed $bad"
rm -rf $B
'
