# w27-c: runc's mount sequence on an overlay rootfs, in small (run in a new mount namespace
# by runcseq.sh): rslave /, rbind the rootfs on itself, tmpfs on <rootfs>/dev through an
# O_PATH descriptor (/proc/thread-self/fd/N), then mkdir <rootfs>/dev/pts through descriptors
# opened from a new rootfs descriptor, devpts on it. Prints where things landed.
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
root, upper = sys.argv[1], sys.argv[2]
MS_BIND, MS_REC, MS_SLAVE, MS_NOSUID, MS_NOEXEC = 4096, 16384, 1 << 19, 2, 8

def mount(src, dst, fs, flags, data):
    r = libc.mount(src.encode() if src else None, dst.encode(), fs.encode() if fs else None, flags, data.encode() if data else None)
    return 0 if r == 0 else ctypes.get_errno()

def openat2(dirfd, path, flags):
    how = ctypes.create_string_buffer(struct.pack("QQQ", flags | os.O_CLOEXEC, 0, 0x10 | 0x02 | 0x04))
    return libc.syscall(437, dirfd, path.encode(), how, 24)

print("rslave /", mount(None, "/", None, MS_SLAVE | MS_REC, None))
print("rbind rootfs", mount(root, root, None, MS_BIND | MS_REC, None))
r = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
d = openat2(r, "dev", os.O_PATH | os.O_DIRECTORY)
print("openat2 dev", d)
if os.environ.get("W27C_FSMOUNT") == "1":
    # (the new mount API, as runc 1.4 makes tmpfs and other new mounts when it can)
    f = libc.syscall(430, b"tmpfs", 1)
    c = libc.syscall(431, f, 6, None, None, 0) if f >= 0 else -1
    m = libc.syscall(432, f, 1, 0) if c == 0 else -1
    mv = libc.syscall(429, m, b"", d, b"", 4 | 0x40) if m >= 0 else -1
    print("fsopen/fsmount/move_mount tmpfs /dev", f, c, m, mv, ctypes.get_errno())
else:
    print("tmpfs /dev", mount("tmpfs", "/proc/thread-self/fd/%d" % d, "tmpfs", MS_NOSUID, "mode=755,size=65536k"))
print("statfs type of the dev descriptor's path:", os.popen("stat -f -c %%T %s/dev" % root).read().strip())
r2 = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
d2 = openat2(r2, "dev", os.O_PATH | os.O_DIRECTORY)
try:
    os.mkdir("pts", 0o755, dir_fd=d2)
    print("mkdirat pts ok")
except OSError as e:
    print("mkdirat pts", e)
print("upper dev:", os.listdir(upper + "/dev") if os.path.isdir(upper + "/dev") else "-")
print("rootfs dev:", os.listdir(root + "/dev"))
p = openat2(r2, "dev/pts", os.O_PATH | os.O_DIRECTORY)
print("openat2 dev/pts", p)
print("devpts", mount("devpts", "/proc/thread-self/fd/%d" % p, "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"))
os.system("grep w27c /proc/self/mountinfo")
