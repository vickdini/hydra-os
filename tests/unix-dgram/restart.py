# The restart half of tests/unix-dgram/vm-test.sh (w26-n): datagrams queued while lx-ipc
# restarts stay (wave9 GX3 records): run once with "start" (queues, then waits for
# /tmp/w26n-go), lx-ipc is killed, the test goes on and prints W26N lines to /tmp/w26n-rst.txt
import os, socket, struct, sys, time
D = "/tmp/w26n-rst"
out = open("/tmp/w26n-rst.txt", "w", buffering=1)
def say(*a):
    print("W26N restart:", *a, file=out, flush=True)
os.makedirs(D, exist_ok=True)
for f in os.listdir(D):
    os.unlink(os.path.join(D, f))
AF, DG = socket.AF_UNIX, socket.SOCK_DGRAM
r = socket.socket(AF, DG); r.bind(D + "/r.sock")
r.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
ra = socket.socket(AF, DG); ra.bind("\0w26nrst")
s = socket.socket(AF, DG); s.bind(D + "/s.sock")
for i in range(3):
    s.sendto(b"p%d" % i, D + "/r.sock")
    s.sendto(b"a%d" % i, "\0w26nrst")
c = socket.socket(AF, DG); c.connect(D + "/r.sock"); c.send(b"connected")
x, y = socket.socketpair(AF, DG)
x.send(b"pair1"); x.send(b"pair2")
rp, wp = os.pipe()
s.sendmsg([b"fd"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", rp))], 0, D + "/r.sock")
os.close(rp)
say("queued, waiting")
open("/tmp/w26n-ready", "w").close()
for i in range(600):
    if os.path.exists("/tmp/w26n-go"):
        break
    time.sleep(0.5)
say("go after", i / 2, "s")
r.settimeout(5); ra.settimeout(5); y.settimeout(5)
def rx(sock, n=1):
    got = []
    for _ in range(n):
        try:
            m, anc, fl, a = sock.recvmsg(100, 256)
        except Exception as e:
            got.append("ERR %s" % e); break
        fds = [struct.unpack("i", d[:4])[0] for (l, t, d) in anc if t == socket.SCM_RIGHTS]
        cred = [struct.unpack("iII", d)[0] == os.getpid() for (l, t, d) in anc if t == socket.SCM_CREDENTIALS]
        extra = ""
        if fds:
            os.write(wp, b"through")
            extra = " fd->" + os.read(fds[0], 10).decode()
        got.append("%s from %r cred=%s%s" % (m.decode(), a, cred, extra))
    return got
say("path:", rx(r, 5))
say("abstract:", rx(ra, 3))
say("pair:", rx(y, 2))
# still working after the restart: new sends, a name lookup, the peer
s.sendto(b"after", D + "/r.sock"); c.send(b"after-c"); x.send(b"after-p")
say("after:", rx(r, 2), rx(y, 1))
r.setblocking(False)
try:
    r.recv(10); say("empty: data?")
except BlockingIOError:
    say("empty: EAGAIN")
r.close()
try:
    c.send(b"x"); say("peer closed: sent?")
except OSError as e:
    say("peer closed:", e.strerror)
say("done")
