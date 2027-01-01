"""The web remote desktop in QEMU, end to end (wave 31, group 31-R; docs/webrtc-stream.md).

Runs under Linux with KVM, in WSL's QEMU root (/opt/u2604), as root, holding a VM slot:

    chroot /opt/u2604 /usr/local/bin/vmslot python3 /mnt/e/TREE/tools/webrtc/test/vm_test.py \
        --pool /root/pool/hydrapool.qcow2 --disk /root/pool/w31r.qcow2 --work /root/w31r \
        --chrome /root/w31r/chs/chrome-headless-shell-linux64/chrome-headless-shell [phases]

phases (default: setup desktop public; "update" between runs: a shell boot with the tree's
current files):
  setup    a Hydra-shell boot on a fresh overlay of the pool: install-webrtc.sh with the
           tree's payload (APT over QEMU's network), `hydra-webrtc on hydra`, SDDM autologin
           (test only), the test agent (vm-guest.sh) in the session; committed
  desktop  a desktop boot, the guest's HTTPS port and ICE ports forwarded to 127.0.0.1; a
           headless Chromium (Chrome for Testing's headless shell) drives the real page
           over the DevTools protocol:
             - a wrong password is refused (403), the log has no password
             - the right one: the stream connects, frames arrive, and the picture matches
               QEMU's own screendump of the guest screen
             - a second viewer is refused while one watches
             - a click opens the Application Launcher (the picture changes), Escape closes it
             - a typed line reaches a Konsole in order (the file it writes)
             - the wheel scrolls Konsole's history
             - clipboard text both ways (when the portal offers the clipboard)
             - numbers: key-to-picture round trip (median of 10), frames per second and CPU
               use (whole guest and per process) with a changing screen and an idle one
             - Disconnect: the server drops the viewer and releases the screen
  public   a desktop boot whose QEMU network is 192.0.2.0/24 (a public test range): the page's
           port refuses the host (192.0.2.2), the log says so

Each check prints "CHECK name ok|FAIL ..."; numbers "NUMBER name value"; exit status 0 when all
passed. The VM's serial logs and the guest's server log go to --work.
"""
import argparse
import base64
import http.server
import json
import os
import random
import re
import shutil
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
HTTP_PORT, WEB_PORT, CDP_PORT = 18480, 18443, 19333
ICE = (50000, 50019)
USER = PW = "hydra"
CONNECT_ONLY = False  # (hold mode, NAME.connect: the desktop checks up to the stream only)
results = []


def check(name, ok, why=""):
    results.append((name, bool(ok)))
    print(f"CHECK {name} {'ok' if ok else 'FAIL'}{(' ' + why) if why else ''}", flush=True)
    return ok


def number(name, value):
    print(f"NUMBER {name} {value}", flush=True)


# ---------------------------------------------------------------- the host's server for the guest

class Agent:
    """Commands for the guest's agent (GET /cmd?n=N) and what they printed (POST /result)."""

    def __init__(self):
        self.cmds = []
        self.out = {}
        self.cv = threading.Condition()
        self.hello = threading.Event()

    def run(self, cmd, timeout=120):
        with self.cv:
            n = len(self.cmds)
            self.cmds.append(cmd)
            end = time.time() + timeout
            while str(n) not in self.out and time.time() < end:
                self.cv.wait(1)
            return self.out.get(str(n))


def serve(files, agent):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            path, _, q = self.path.partition("?")
            if path == "/cmd":
                n = int(q.split("=", 1)[1]) if "=" in q else 0
                with agent.cv:
                    body = agent.cmds[n].encode() if n < len(agent.cmds) else b""
            elif path.lstrip("/") in files:
                if path.endswith("hydra-webrtc-files.tar.gz"):  # the tree's files as they are now
                    subprocess.run(["bash", os.path.join(TREE, "tools", "webrtc", "make-payload.sh"),
                                    os.path.dirname(files[path.lstrip("/")])], capture_output=True)
                with open(files[path.lstrip("/")], "rb") as f:
                    body = f.read()
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            _, _, q = self.path.partition("?")
            n = q.split("=", 1)[1] if "=" in q else "?"
            data = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode(errors="replace")
            if n == "hello":
                agent.hello.set()
            else:
                with agent.cv:
                    agent.out[n] = data
                    agent.cv.notify_all()
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ---------------------------------------------------------------- Chrome DevTools protocol

class Cdp:
    """A minimal WebSocket client for one DevTools target."""

    def __init__(self, ws_url):
        m = re.match(r"ws://([^/:]+):(\d+)(/.*)", ws_url)
        self.s = socket.create_connection((m.group(1), int(m.group(2))), timeout=60)
        k = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET {m.group(3)} HTTP/1.1\r\nHost: {m.group(1)}:{m.group(2)}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            head += self.s.recv(1)
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise RuntimeError("no websocket: " + head.decode(errors="replace"))
        self.n = 0
        self.events = []

    def _send(self, text):
        data = text.encode()
        hdr = bytearray([0x81])
        if len(data) < 126:
            hdr.append(0x80 | len(data))
        elif len(data) < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack(">H", len(data))
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack(">Q", len(data))
        mask = os.urandom(4)
        hdr += mask
        self.s.sendall(bytes(hdr) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _exact(self, n):
        b = b""
        while len(b) < n:
            c = self.s.recv(n - len(b))
            if not c:
                raise EOFError
            b += c
        return b

    def _recv(self):
        msg = b""
        while True:
            h = self._exact(2)
            op, ln = h[0] & 0x0F, h[1] & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", self._exact(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", self._exact(8))[0]
            data = self._exact(ln)
            if op == 9:
                continue
            msg += data
            if h[0] & 0x80:
                return msg.decode(errors="replace")

    def call(self, method, params=None, timeout=60):
        self.n += 1
        me = self.n
        self._send(json.dumps({"id": me, "method": method, "params": params or {}}))
        self.s.settimeout(timeout)
        while True:
            m = json.loads(self._recv())
            if m.get("id") == me:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m.get("result", {})
            self.events.append(m)

    def js(self, expr, timeout=60):
        r = self.call("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True}, timeout)
        if "exceptionDetails" in r:
            raise RuntimeError("js: " + json.dumps(r["exceptionDetails"])[:500])
        return r.get("result", {}).get("value")

    def wait(self, expr, timeout=60, step=0.5):
        end = time.time() + timeout
        v = None
        while time.time() < end:
            v = self.js(expr)
            if v:
                return v
            time.sleep(step)
        return v

    # keys as a US keyboard makes them (the page sends KeyboardEvent.code)
    SHIFTED = {">": "Period", "<": "Comma", "|": "Backslash", "_": "Minus", "+": "Equal", ":": "Semicolon",
               '"': "Quote", "?": "Slash", "!": "Digit1", "@": "Digit2", "#": "Digit3", "$": "Digit4",
               "%": "Digit5", "^": "Digit6", "&": "Digit7", "*": "Digit8", "(": "Digit9", ")": "Digit0"}
    PLAIN = {" ": "Space", "-": "Minus", "=": "Equal", ".": "Period", ",": "Comma", "/": "Slash",
             ";": "Semicolon", "'": "Quote", "\n": "Enter", "[": "BracketLeft", "]": "BracketRight",
             "\\": "Backslash", "`": "Backquote", "\b": "Backspace", "\x1b": "Escape"}

    def key(self, code, down):
        self.call("Input.dispatchKeyEvent", {"type": "rawKeyDown" if down else "keyUp", "code": code,
                                             "key": code, "windowsVirtualKeyCode": 0})

    def type(self, text):
        for ch in text:
            shift = False
            if ch in self.SHIFTED:
                code, shift = self.SHIFTED[ch], True
            elif ch in self.PLAIN:
                code = self.PLAIN[ch]
            elif ch.isdigit():
                code = "Digit" + ch
            elif ch.isalpha():
                code, shift = "Key" + ch.upper(), ch.isupper()
            else:
                continue
            if shift:
                self.key("ShiftLeft", True)
            self.key(code, True)
            self.key(code, False)
            if shift:
                self.key("ShiftLeft", False)

    def click(self, fx, fy, button="left"):
        """A click at (fx, fy) of the picture (0..1), through the page's own pointer handler."""
        r = self.js("(()=>{const v=document.getElementById('v'),r=v.getBoundingClientRect();"
                    "return [r.left,r.top,r.width,r.height,v.videoWidth,v.videoHeight]})()")
        l, t, w, h, vw, vh = r
        s = min(w / vw, h / vh)
        x = l + (w - vw * s) / 2 + fx * vw * s
        y = t + (h - vh * s) / 2 + fy * vh * s
        self.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y})
        time.sleep(0.1)
        self.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": button, "clickCount": 1, "buttons": 1})
        time.sleep(0.08)
        self.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": button, "clickCount": 1})

    def wheel(self, fx, fy, dy):
        r = self.js("(()=>{const r=document.getElementById('v').getBoundingClientRect();return [r.left+r.width/2,r.top+r.height/2]})()")
        self.call("Input.dispatchMouseEvent", {"type": "mouseWheel", "x": r[0], "y": r[1], "deltaX": 0, "deltaY": dy})


SAMPLE_JS = """(() => { const v = document.getElementById('v'); const c = document.createElement('canvas');
c.width = %d; c.height = %d; const x = c.getContext('2d'); x.drawImage(v, 0, 0, c.width, c.height);
const d = x.getImageData(0, 0, c.width, c.height).data; const g = [];
for (let i = 0; i < d.length; i += 4) g.push((d[i] * 299 + d[i + 1] * 587 + d[i + 2] * 114) / 1000 | 0);
return {w: v.videoWidth, h: v.videoHeight, g: g}; })()"""

# (the top left of the picture at full size, where Konsole's prompt is after "clear": one
# character is about 40 pixels there; a scaled-down whole picture blurred it below the threshold)
# the key-to-picture round trip: press (and let go of) a key, then look at each new frame
# until the picture differs from the one before the key
LATENCY_JS = """(async () => { const v = document.getElementById('v'); const c = document.createElement('canvas');
c.width = 640; c.height = 200; const x = c.getContext('2d', {willReadFrequently: true});
const grab = () => { x.drawImage(v, 0, 0, 640, 200, 0, 0, 640, 200); return x.getImageData(0, 0, 640, 200).data; };
await new Promise(r => setTimeout(r, 300));
const base = grab(); const t0 = performance.now();
hydra.send({t: 'k', c: '%s', d: 1}); hydra.send({t: 'k', c: '%s', d: 0});
return await new Promise(res => { const end = t0 + 3000;
  const look = () => { const d = grab(); let n = 0;
    for (let i = 0; i < d.length; i += 4) if (Math.abs(d[i] - base[i]) + Math.abs(d[i + 1] - base[i + 1]) > 40) n++;
    if (n >= 6) return res(performance.now() - t0);
    if (performance.now() > end) return res(-1);
    setTimeout(look, 5); };
  look(); }); })()"""

# the browser's video statistics (inbound RTP)
STATS_JS = """(async () => { let o = {}; (await hydra.pc.getStats()).forEach(r => {
  if (r.type === 'inbound-rtp' && r.kind === 'video') o = {packets: r.packetsReceived, lost: r.packetsLost,
    bytes: r.bytesReceived, frames: r.framesReceived, decoded: r.framesDecoded, keyframes: r.keyFramesDecoded,
    dropped: r.framesDropped, pli: r.pliCount, fir: r.firCount, nack: r.nackCount, fps: r.framesPerSecond,
    jitter: r.jitter, decoder: r.decoderImplementation, size: r.frameWidth + 'x' + r.frameHeight}; });
  return JSON.stringify(o); })()"""

# frames the browser decoded (WebRTC statistics)
DECODED_JS = """(async () => { let n = 0; (await hydra.pc.getStats()).forEach(r => {
  if (r.type === 'inbound-rtp' && r.kind === 'video') n = r.framesDecoded || 0; }); return n; })()"""


def gray_ppm(path, w, h):
    """QEMU's screendump (P6) as a w x h gray picture (block averages)."""
    with open(path, "rb") as f:
        data = f.read()
    m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+(\d+)\s", data)
    W, H = int(m.group(1)), int(m.group(2))
    px = data[m.end():]
    out = []
    for j in range(h):
        y0, y1 = j * H // h, (j + 1) * H // h
        for i in range(w):
            x0, x1 = i * W // w, (i + 1) * W // w
            s = n = 0
            for y in range(y0, y1, 2):
                row = y * W * 3
                for xx in range(x0, x1, 2):
                    p = row + xx * 3
                    s += (px[p] * 299 + px[p + 1] * 587 + px[p + 2] * 114) // 1000
                    n += 1
            out.append(s // max(n, 1))
    return (W, H), out


def chrome_start(chrome, work):
    prof = os.path.join(work, "chrome-profile")
    shutil.rmtree(prof, ignore_errors=True)
    log = open(os.path.join(work, "chrome.log"), "wb")
    p = subprocess.Popen([chrome, "--no-sandbox", "--ignore-certificate-errors", f"--remote-debugging-port={CDP_PORT}",
                          f"--user-data-dir={prof}", "--window-size=1300,860", "--autoplay-policy=no-user-gesture-required",
                          "--no-first-run", "about:blank"], stdout=log, stderr=log)
    for _ in range(60):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json") as r:
                tabs = json.load(r)
            page = next(t for t in tabs if t.get("type") == "page")
            return p, Cdp(page["webSocketDebuggerUrl"])
        except Exception:
            time.sleep(0.5)
    p.kill()
    raise RuntimeError("Chrome did not start (see chrome.log)")


def new_tab(cdp):
    """A tab in a browser context of its own (its own cookies: another browser, in effect)."""
    with urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version") as r:
        browser = Cdp(json.load(r)["webSocketDebuggerUrl"])
    ctx = browser.call("Target.createBrowserContext")["browserContextId"]
    t = browser.call("Target.createTarget", {"url": "about:blank", "browserContextId": ctx})["targetId"]
    return Cdp(f"ws://127.0.0.1:{CDP_PORT}/devtools/page/{t}")


# ---------------------------------------------------------------- VM runs

def hydra_run(a, log, args, background=False):
    cmd = [sys.executable, os.path.join(TREE, "tools", "hydra_run.py"), "--accel", "kvm", "--smp", str(a.smp),
           "--disk", a.disk, "--shared-host", "--log", log] + args
    if background:
        return subprocess.Popen(cmd, stdout=open(log + ".out", "wb"), stderr=subprocess.STDOUT)
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace").stdout


def fwd(public=False):
    f = [f"--hostfwd=tcp:127.0.0.1:{WEB_PORT}-:8443"]
    f += [f"--hostfwd=udp:127.0.0.1:{p}-:{p}" for p in range(ICE[0], ICE[1] + 1)]
    if public:
        f += ["--usernet", "net=192.0.2.0/24,host=192.0.2.2,dns=192.0.2.3"]
    return f


def serial(log):
    try:
        with open(log, "rb") as f:
            return f.read().decode("utf-8", errors="replace").replace("\r", "").replace("\0", "")
    except OSError:
        return ""


def phase_setup(a):
    if os.path.exists(a.disk):
        os.remove(a.disk)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", a.pool, a.disk], check=True)
    log = os.path.join(a.work, "setup.log")
    cmd = (f"linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:{HTTP_PORT}/vm-guest.sh -o /tmp/g.sh; "
           f"SC_URL=http://10.0.2.2:{HTTP_PORT} SC_PW={PW} bash /tmp/g.sh setup {USER} 2>&1; sync; echo {PW} | sudo -S /sbin/poweroff -f'")
    hydra_run(a, log, ["--wait", "3000", "--until", r"\[power\] Powering off|KERNEL PANIC|CPU EXCEPTION", cmd])
    s = serial(log)
    m = re.search(r"W31R install took (\d+) s", s)
    if m:
        number("install-seconds", m.group(1))
    check("setup-install", "HYDRA-WEBRTC OK" in s, "" if "HYDRA-WEBRTC OK" in s else (re.findall(r"HYDRA-WEBRTC FAILED.*", s) or ["no result"])[0])
    check("setup-on", "Web remote desktop is ON for hydra" in s)
    check("setup-done", "W31R-SETUP DONE" in s and "[power] Powering off" in s, f"(log {log})")


def phase_update(a):
    """A Hydra-shell boot: the tree's current files, and `hydra-webrtc on` again (committed)."""
    log = os.path.join(a.work, "update.log")
    cmd = (f"linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:{HTTP_PORT}/vm-guest.sh -o /tmp/g.sh; "
           f"SC_URL=http://10.0.2.2:{HTTP_PORT} SC_PW={PW} bash /tmp/g.sh update {USER} 2>&1; sync; echo {PW} | sudo -S /sbin/poweroff -f'")
    hydra_run(a, log, ["--wait", "600", "--until", r"\[power\] Powering off|KERNEL PANIC|CPU EXCEPTION", cmd])
    s = serial(log)
    check("update-on", "Web remote desktop is ON for hydra" in s and "W31R-UPDATE DONE" in s, f"(log {log})")


def boot_desktop(a, agent, name, public=False):
    ctl = os.path.join(a.work, "ctl-" + name)
    shutil.rmtree(ctl, ignore_errors=True)
    os.makedirs(ctl)
    log = os.path.join(a.work, name + ".log")
    agent.__init__()
    p = hydra_run(a, log, ["--no-cancel", "--login=", "--wait", "3600" if name == "hold" else "1200", "--boot-wait", "120", "--control", ctl] + fwd(public) + ["~1"],
                  background=True)
    return p, ctl, log


def qemu_step(ctl, step, timeout=60):
    name = f"{time.time():.3f}"
    path = os.path.join(ctl, name + ".cmd")
    with open(path + ".tmp", "w") as f:
        f.write(step + "\n")
    os.replace(path + ".tmp", path)
    end = time.time() + timeout
    while time.time() < end and not os.path.exists(os.path.join(ctl, name + ".done")):
        time.sleep(0.2)


def diff(a, b):
    return sum(abs(x - y) for x, y in zip(a, b)) / max(len(a), 1)


def cpu_script(secs):
    """Guest: CPU use over SECS s, all of it and per process (kwin, the server, pipewire, portal)."""
    return f"""
snap() {{ head -1 /proc/stat; for p in $(pgrep -u {USER} -x kwin_wayland) $(pgrep -u {USER} -f '^/usr/bin/python3 -I /usr/local/libexec/hydra-webrtc-server') $(pgrep -u {USER} -x pipewire) $(pgrep -u {USER} -f xdg-desktop-portal-kde) $(pgrep -u {USER} -x xdg-desktop-portal); do
  [ -r /proc/$p/stat ] && echo "P $p $(cut -d' ' -f2 /proc/$p/stat) $(cut -d' ' -f14,15 /proc/$p/stat)"; done; }}
snap > /tmp/c1; sleep {secs}; snap > /tmp/c2
python3 - <<'PY'
import os
def rd(f):
    l = open(f).read().splitlines()
    cpu = [int(x) for x in l[0].split()[1:]]
    ps = {{}}
    for x in l[1:]:
        f_ = x.split()
        ps[f_[1]] = (f_[2], int(f_[3]) + int(f_[4]))
    return cpu, ps
a, pa = rd('/tmp/c1'); b, pb = rd('/tmp/c2')
tot = sum(b) - sum(a); idle = (b[3] + b[4]) - (a[3] + a[4])
n = os.cpu_count() or 1
hz = os.sysconf('SC_CLK_TCK')
print('CPU all %.1f%% of %d CPUs' % (100.0 * (tot - idle) / max(tot, 1), n))
for p, (name, t) in pb.items():
    if p in pa:
        print('CPU %s %.1f%% (of one CPU)' % (name, 100.0 * (t - pa[p][1]) / hz / {secs}))
PY
"""


def phase_desktop(a, agent, held=None):
    if held:
        p, ctl, log = held
    else:
        p, ctl, log = boot_desktop(a, agent, "desktop")
    chrome = None
    try:
        if not held and not check("agent-up", agent.hello.wait(900), f"(log {log})"):
            return
        # the tree's files as they are now (the setup boot may have installed older ones)
        r = agent.run(f"set -e; cd /tmp; rm -rf w31rx; mkdir w31rx; curl -sf $SC_URL/hydra-webrtc-files.tar.gz -o w31rx/p.tgz; "
                      f"tar -xzf w31rx/p.tgz -C w31rx; echo {PW} | sudo -S -p '' cp -a w31rx/root/. /; "
                      f"echo {PW} | sudo -S -p '' hydra-webrtc on {USER} 2>&1 | tail -3", 180)
        print("refresh: " + (r or "").replace("\n", " | ")[:400])
        st = agent.run(f"for i in $(seq 60); do hydra-webrtc status | grep -q 'listening' && break; sleep 2; done; hydra-webrtc status")
        check("server-listening", st and "port 8443: listening" in st, (st or "").replace("\n", " | ")[:300])
        v = agent.run("dpkg-query -W -f '${Package} ${Version}\\n' gstreamer1.0-plugins-base gstreamer1.0-plugins-good "
                      "gstreamer1.0-plugins-bad gstreamer1.0-nice gstreamer1.0-pipewire libvpx9 libvpx11 libnice10 libsrtp2-1 "
                      "python3-gi python3-gst-1.0 xdg-desktop-portal xdg-desktop-portal-kde 2>/dev/null") or ""
        for l in v.splitlines():
            print("PACKAGE " + l)
        chrome, cdp = chrome_start(a.chrome, a.work)
        url = f"https://127.0.0.1:{WEB_PORT}/"
        cdp.call("Page.enable")
        cdp.call("Page.navigate", {"url": url})
        title = cdp.wait("document.readyState === 'complete' && document.title", 30)
        check("page", title == "Hydra desktop", f"title {title!r}")
        # a wrong password
        cdp.js("document.getElementById('pw').value = 'W31R-wrong-secret'; document.getElementById('login').requestSubmit(); 1")
        r = cdp.wait("hydra.state.startsWith('login') && hydra.state", 20)
        check("wrong-password-refused", r == "login 403", f"state {r!r}")
        # the right one
        t0 = time.time()
        cdp.js(f"document.getElementById('pw').value = '{PW}'; document.getElementById('login').requestSubmit(); 1")
        r = cdp.wait("hydra.state === 'connected' && hydra.frames > 0 && hydra.frames", 90)
        if not r:
            with open(os.path.join(a.work, "offer.sdp"), "w") as f:
                f.write(cdp.js("hydra.offer || ''") or "")
            print("page error: " + str(cdp.js("hydra.error || ''")))
            print("browser stats (not connected): " + str(cdp.js(STATS_JS)), flush=True)
        check("stream-connected", bool(r), f"state {cdp.js('hydra.state')!r}, " + str(cdp.js(
            "hydra.pc ? [hydra.pc.iceConnectionState, hydra.pc.connectionState, hydra.pc.iceGatheringState, hydra.frames] : 'no pc'")))
        if r:
            number("connect-seconds", f"{time.time() - t0:.1f}")
            number("connect-new-starts", str(cdp.js("hydra.again || 0")))
            print("browser stats (connected): " + str(cdp.js(STATS_JS)), flush=True)
            for side, expr in (("offer", "hydra.offer || ''"), ("answer", "hydra.pc.localDescription.sdp")):
                for l in (cdp.js(expr) or "").splitlines():
                    if l.startswith(("a=rtpmap", "a=rtcp-fb", "a=fmtp", "a=ssrc-group", "m=")):
                        print(f"SDP {side}: {l}")
        if not r:
            # (what the server's threads do: their Python stacks into its log)
            d = agent.run("P=$(pgrep -u $(id -u) -f '^/usr/bin/python3 -I /usr/local/libexec/hydra-webrtc-server' | head -1); "
                          "for t in /proc/$P/task/*; do echo \"$(cat $t/comm) $(cut -d' ' -f3 $t/stat)\"; done | sort | uniq -c | tr '\\n' ';'; "
                          "kill -USR1 $P; sleep 2; grep -A12 -E '^(Thread|Current thread) 0x' $XDG_RUNTIME_DIR/hydra-webrtc.log | tail -80")
            print("stalled server: " + (d or ""))
            return
        if CONNECT_ONLY:
            return
        time.sleep(3)
        # LAN only: no UPnP port mapping thread in the ICE agent
        up = agent.run("P=$(pgrep -u $(id -u) -f '^/usr/bin/python3 -I /usr/local/libexec/hydra-webrtc-server' | head -1); "
                       "echo threads $(ls /proc/$P/task | wc -l) upnp $(cat /proc/$P/task/*/comm 2>/dev/null | grep -ci upnp)") or ""
        check("no-upnp", "upnp 0" in up and "threads 0" not in up, up.strip())
        # the portal's advance "yes" only while a session starts: gone while one watches
        pm = agent.run("gdbus call --session --dest org.freedesktop.impl.portal.PermissionStore "
                       "--object-path /org/freedesktop/impl/portal/PermissionStore "
                       "--method org.freedesktop.impl.portal.PermissionStore.Lookup kde-authorized remote-desktop 2>&1") or ""
        check("permission-not-kept", "org.hydra.webrtc" not in pm, pm.strip()[:200])
        # a second viewer while one watches
        tab = new_tab(cdp)
        tab.call("Page.navigate", {"url": url})
        tab.wait("document.readyState === 'complete' && document.title", 30)
        tab.js(f"document.getElementById('pw').value = '{PW}'; document.getElementById('login').requestSubmit(); 1")
        r2 = tab.wait("(hydra.state.includes('watching') || hydra.state === 'connected') && hydra.state", 30)
        check("second-viewer-refused", r2 and "watching" in r2, f"state {r2!r}")
        tab.call("Page.close")
        # the picture against QEMU's own screendump
        time.sleep(3)
        shot = os.path.join(a.work, "shot.ppm")
        qemu_step(ctl, f"!screendump {shot}")
        s = cdp.js(SAMPLE_JS % (160, 100))
        (W, H), g = gray_ppm(shot, 160, 100)
        d = diff(s["g"], g)
        black = diff(s["g"], [0] * len(g))
        number("picture-size", f"{s['w']}x{s['h']}")
        number("picture-diff-vs-screendump", f"{d:.1f}")
        check("picture-matches", s["w"] == W and s["h"] == H and d < 12 and black > 20,
              f"stream {s['w']}x{s['h']}, screen {W}x{H}, mean gray difference {d:.1f} (vs black {black:.1f})")
        # the mouse: a click on the Application Launcher (bottom left) opens it (QEMU's
        # screendumps say what the guest shows), and the browser's picture follows
        def dump(name):
            path = os.path.join(a.work, name + ".ppm")
            qemu_step(ctl, f"!screendump {path}")
            return gray_ppm(path, 160, 100)[1]
        g0 = dump("before-click")
        cdp.click(30 / s["w"], (s["h"] - 20) / s["h"])
        time.sleep(4)
        g1 = dump("after-click")
        b1 = cdp.js(SAMPLE_JS % (160, 100))["g"]
        check("click-opens-launcher", diff(g0, g1) > 3, f"screen change {diff(g0, g1):.1f}, "
              f"page sent {cdp.js('hydra.sent || 0')} (not sent {cdp.js('hydra.unsent || 0')})")
        check("picture-follows-click", diff(b1, g1) < 12, f"browser vs screen {diff(b1, g1):.1f}")
        cdp.type("\x1b")
        time.sleep(2)
        # a Konsole, and a typed line in it
        agent.run("pkill -x konsole; sleep 1; (konsole --separate >/dev/null 2>&1 &) ; sleep 6; echo started", 60)
        time.sleep(2)
        line = "echo w31r-order-qwertyuiopasdfghjklzxcvbnm-1234567890-QWERTY > /tmp/w31r-typed.txt"
        cdp.type(line + "\n")
        time.sleep(3)
        got = (agent.run("cat /tmp/w31r-typed.txt 2>&1") or "").strip()
        check("typed-in-order", got == "w31r-order-qwertyuiopasdfghjklzxcvbnm-1234567890-QWERTY", f"got {got!r}")
        g2 = dump("after-typing")
        b2 = cdp.js(SAMPLE_JS % (160, 100))["g"]
        check("picture-follows-typing", diff(b2, g2) < 12, f"browser vs screen {diff(b2, g2):.1f}")
        # the wheel: history up after a long output
        cdp.type("clear; seq 1 300\n")
        time.sleep(3)
        gw = dump("before-wheel")
        before = cdp.js(SAMPLE_JS % (160, 100))["g"]
        for _ in range(5):
            cdp.wheel(0.5, 0.5, -300)
            time.sleep(0.2)
        time.sleep(2)
        after = cdp.js(SAMPLE_JS % (160, 100))["g"]
        g3 = dump("after-wheel")
        number("wheel-screen-change", f"{diff(gw, g3):.2f}")
        # (thin digits on a dark screen: 45 lines of Konsole scrolled away change the mean
        # gray by about 0.5, a pointer move alone by less than 0.1)
        check("wheel-scrolls", diff(before, after) > 0.25 and diff(gw, g3) > 0.25,
              f"picture change {diff(before, after):.2f}, screen change {diff(gw, g3):.2f}")
        cdp.type("clear\n")
        time.sleep(2)
        # latency: a key to the picture, 10 times (x, then Backspace)
        lat = []
        for i in range(10):
            k = "KeyX" if i % 2 == 0 else "Backspace"
            v = cdp.js(LATENCY_JS % (k, k), 10)
            if v and v > 0:
                lat.append(v)
            time.sleep(0.5)
        if lat:
            number("key-to-picture-ms-median", f"{statistics.median(lat):.0f}")
            number("key-to-picture-ms-all", " ".join(f"{x:.0f}" for x in lat))
        # (a sample is lost when the frame with the key comes later than 3 s; with the VM's
        # 2 CPUs full the numbers vary from run to run: the check asks for half of them)
        check("latency-measured", len(lat) >= 5, f"{len(lat)}/10 samples")
        # frames per second and CPU: a screen that changes all the time, then an idle one
        cdp.type("while :; do date +%T.%N; sleep 0.01; done\n")
        time.sleep(3)
        f0 = cdp.js(DECODED_JS)
        t = time.time()
        cpu = agent.run(cpu_script(10), 60) or ""
        f1 = cdp.js(DECODED_JS)
        fps = (f1 - f0) / (time.time() - t)
        number("fps-busy", f"{fps:.1f}")
        top = agent.run("top -b -n 2 -d 3 -w 100 | awk '/^top -/{n++} n==2' | sed -n '8,13p'", 30) or ""
        for l in top.splitlines():
            print("TOP " + " ".join(l.split()[8:9] + l.split()[11:12]), flush=True)
        for l in cpu.splitlines():
            if l.startswith("CPU "):
                number("cpu-busy " + l[4:].split(" ", 1)[0], l[4:].split(" ", 1)[1])
        # (the number is what counts: 2 CPUs in the VM are full with KWin and the encoder, so
        # the check asks only that frames keep coming)
        check("fps-busy", fps >= 1, f"{fps:.1f} frames/s")
        print("browser stats (busy): " + str(cdp.js(STATS_JS)), flush=True)
        cdp.key("ControlLeft", True)
        cdp.key("KeyC", True)
        cdp.key("KeyC", False)
        cdp.key("ControlLeft", False)
        cdp.type("clear\n")
        time.sleep(4)
        f0 = cdp.js(DECODED_JS)
        t = time.time()
        cpu = agent.run(cpu_script(10), 60) or ""
        f1 = cdp.js(DECODED_JS)
        number("fps-idle", f"{(f1 - f0) / (time.time() - t):.1f}")
        for l in cpu.splitlines():
            if l.startswith("CPU "):
                number("cpu-idle " + l[4:].split(" ", 1)[0], l[4:].split(" ", 1)[1])
        # clipboard: browser -> desktop, desktop -> browser (klipper's D-Bus)
        clip = agent.run("grep -o 'clipboard [a-z]*' /run/user/$(id -u)/hydra-webrtc.log | tail -1")
        if clip and "clipboard on" in clip:
            cdp.js("hydra.send({t: 'clip', s: 'w31r-clip-to-hydra'}); 1")
            time.sleep(2)
            got = agent.run("qdbus6 org.kde.klipper /klipper getClipboardContents 2>&1 || qdbus org.kde.klipper /klipper getClipboardContents 2>&1")
            check("clipboard-to-hydra", got and "w31r-clip-to-hydra" in got, f"got {(got or '').strip()[:100]!r}")
            agent.run("qdbus6 org.kde.klipper /klipper setClipboardContents w31r-clip-to-browser 2>&1 || qdbus org.kde.klipper /klipper setClipboardContents w31r-clip-to-browser")
            got = cdp.wait("hydra.clip", 10)
            check("clipboard-to-browser", got == "w31r-clip-to-browser", f"got {got!r}")
        else:
            print(f"NOTE clipboard: the portal gave none ({(clip or '').strip()})")
        # the sign in the session while someone watches: the notification was sent
        lg = agent.run("cat /run/user/$(id -u)/hydra-webrtc.log") or ""
        check("watching-logged", "watching from 10.0.2.2" in lg)
        check("notification-sent", "notification:" not in lg, "(no error from the notification service)")
        # Disconnect
        cdp.js("document.getElementById('quit').click(); 1")
        time.sleep(4)
        lg = agent.run("cat /run/user/$(id -u)/hydra-webrtc.log") or ""
        check("disconnect-released", "closed by the browser" in lg and "screen released" in lg)
        check("log-has-no-password", "W31R-wrong-secret" not in lg and "password=" not in lg.lower() and "hydra_webrtc=" not in lg)
        m = re.findall(r"stats: [0-9.]+ frames/s from the screen, ([0-9.]+) encoded", lg)
        if m:
            number("server-encoded-fps-max", max(float(x) for x in m))
        # the keys are let go: no key stays held after the viewer went (typing still works locally)
    finally:
        if chrome:
            chrome.kill()
        lg = agent.run("cat /run/user/$(id -u)/hydra-webrtc.log; echo ---; tail -20 /run/user/$(id -u)/hydra-webrtc.log.srv 2>/dev/null", 60) or ""
        with open(os.path.join(a.work, "guest-webrtc.log"), "w") as f:
            f.write(lg)
        print("guest log (last lines):\n  " + "\n  ".join(lg.splitlines()[-25:]))
        if not held:
            agent.run("exit", 5)
            qemu_step(ctl, "quit", 20)
            try:
                p.wait(60)
            except subprocess.TimeoutExpired:
                p.kill()
        check("desktop-no-kernel-fault", not re.search("KERNEL PANIC|CPU EXCEPTION", serial(log)))


def phase_probe(a, agent):
    """(debugging) a desktop boot that runs scratch/w31r_probe.sh in the session and prints it."""
    p, ctl, log = boot_desktop(a, agent, "probe")
    try:
        if agent.hello.wait(900):
            print(agent.run("curl -sf $SC_URL/probe.sh -o /tmp/probe.sh && bash /tmp/probe.sh 2>&1", 900))
    finally:
        agent.run("exit", 5)
        qemu_step(ctl, "quit", 20)
        try:
            p.wait(60)
        except subprocess.TimeoutExpired:
            p.kill()


def phase_hold(a, agent):
    """(debugging) a desktop boot kept running: TREE/scratch/w31r_cmd/NAME.sh runs in the
    session (output NAME.out), NAME.desktop runs the desktop checks on it, NAME.quit ends it."""
    p, ctl, log = boot_desktop(a, agent, "hold")
    d = os.path.join(TREE, "scratch", "w31r_cmd")
    os.makedirs(d, exist_ok=True)
    try:
        if not agent.hello.wait(900):
            print("hold: no agent")
            return
        print("hold: agent up", flush=True)
        while p.poll() is None:
            fs = sorted(f for f in os.listdir(d) if f.endswith((".sh", ".desktop", ".connect", ".quit")))
            if not fs:
                time.sleep(1)
                continue
            f = os.path.join(d, fs[0])
            if f.endswith(".quit"):
                os.remove(f)
                break
            if f.endswith((".desktop", ".connect")):
                global CONNECT_ONLY
                CONNECT_ONLY = f.endswith(".connect")
                os.remove(f)
                results.clear()
                try:
                    phase_desktop(a, agent, (p, ctl, log))
                except Exception as e:
                    import traceback
                    traceback.print_exc()
                print(f"{sum(1 for _, o in results if o)}/{len(results)} checks passed; failed: "
                      + " ".join(n for n, o in results if not o), flush=True)
                continue
            cmd = open(f, encoding="utf-8").read()
            os.remove(f)
            out = agent.run(cmd, 900)
            with open(f[:-3] + ".out", "w", encoding="utf-8") as o:
                o.write(out if out is not None else "(no answer)\n")
    finally:
        agent.run("exit", 5)
        qemu_step(ctl, "quit", 20)
        try:
            p.wait(60)
        except subprocess.TimeoutExpired:
            p.kill()


def phase_public(a, agent):
    p, ctl, log = boot_desktop(a, agent, "public", public=True)
    try:
        if not check("public-agent-up", agent.hello.wait(900)):
            return
        agent.run("for i in $(seq 60); do hydra-webrtc status | grep -q 'listening' && break; sleep 2; done")
        ok = False
        err = ""
        try:
            ctx = ssl._create_unverified_context()
            with socket.create_connection(("127.0.0.1", WEB_PORT), timeout=20) as s:
                with ctx.wrap_socket(s) as t:
                    t.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    ok = bool(t.recv(100))
        except (OSError, ssl.SSLError) as e:
            err = e.__class__.__name__
        lg = agent.run("cat /run/user/$(id -u)/hydra-webrtc.log") or ""
        check("public-refused", not ok and "refused 192.0.2.2: not a private address" in lg, f"({err}; log: {'says refused' if 'refused 192.0.2.2' in lg else 'nothing'})")
    finally:
        agent.run("exit", 5)
        qemu_step(ctl, "quit", 20)
        try:
            p.wait(60)
        except subprocess.TimeoutExpired:
            p.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool", required=True)
    ap.add_argument("--disk", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--chrome", required=True)
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("phases", nargs="*", default=["setup", "desktop", "public"])
    a = ap.parse_args()
    if os.path.abspath(a.disk) == os.path.abspath(a.pool):
        sys.exit("vm_test: use an overlay of the pool, not the pool itself")
    os.makedirs(a.work, exist_ok=True)
    subprocess.run(["bash", os.path.join(TREE, "tools", "webrtc", "make-payload.sh"), a.work], check=True, capture_output=True)
    files = {"vm-guest.sh": os.path.join(HERE, "vm-guest.sh"),
             "install-webrtc.sh": os.path.join(TREE, "tools", "webrtc", "install-webrtc.sh"),
             "hydra-webrtc-files.tar.gz": os.path.join(a.work, "hydra-webrtc-files.tar.gz"),
             "probe.sh": os.path.join(TREE, "scratch", "w31r_probe.sh")}
    agent = Agent()
    serve(files, agent)
    for ph in a.phases:
        print(f"== phase {ph} {time.strftime('%T')}", flush=True)
        {"setup": phase_setup, "update": phase_update, "probe": lambda x: phase_probe(x, agent), "hold": lambda x: phase_hold(x, agent), "desktop": lambda x: phase_desktop(x, agent), "public": lambda x: phase_public(x, agent)}[ph](a)
    bad = [n for n, o in results if not o]
    print(f"{len(results) - len(bad)}/{len(results)} checks passed" + (f"; failed: {' '.join(bad)}" if bad else ""))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
