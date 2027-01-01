"""Host tests of hydra-webrtc-server's logic (wave 31, group 31-R): address rules and keys,
login and connection limits, Host/Origin checks, the SDP candidates, the input messages and
key table, held keys; then the HTTPS server itself on 127.0.0.1 with a fake desktop and a fake
password check (needs openssl for a throwaway certificate; skipped without it).

    python tools/webrtc/test/test_server.py
"""
import http.client
import importlib.machinery
import importlib.util
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True  # (no __pycache__ beside the server in the tree)
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRV = os.path.join(HERE, "..", "root", "usr", "local", "libexec", "hydra-webrtc-server")
SHARE = os.path.join(HERE, "..", "root", "usr", "local", "share", "hydra-webrtc")
_loader = importlib.machinery.SourceFileLoader("hws", SRV)
_spec = importlib.util.spec_from_loader("hws", _loader)
hws = importlib.util.module_from_spec(_spec)
_loader.exec_module(hws)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Addresses(unittest.TestCase):
    def test_allowed(self):
        for a in ("10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.50", "169.254.3.4", "127.0.0.1",
                  "::1", "fe80::1%eth0", "fd00::5", "::ffff:192.168.1.2"):
            self.assertTrue(hws.allowed(a), a)
        for a in ("8.8.8.8", "172.32.0.1", "192.0.2.2", "100.64.0.1", "2001:db8::1", "::ffff:8.8.8.8", "", "x", "::"):
            self.assertFalse(hws.allowed(a), a)

    def test_key(self):
        self.assertEqual(hws.key("::ffff:10.0.0.7"), "10.0.0.7")
        self.assertEqual(hws.key("fd00::1:2:3:4"), "fd00::/64")
        self.assertEqual(hws.key("fd00::9"), hws.key("fd00::1"))
        self.assertNotEqual(hws.key("10.0.0.1"), hws.key("10.0.0.2"))

    def test_host_origin(self):
        self.assertEqual(hws.host_of("192.168.1.5:8443"), "192.168.1.5")
        self.assertEqual(hws.host_of("[fe80::1]:8443"), "fe80::1")
        self.assertEqual(hws.host_of("hydra.local"), "hydra.local")
        self.assertEqual(hws.host_of(None), "")
        self.assertTrue(hws.same_origin("https://10.0.0.5:8443", "10.0.0.5:8443"))
        self.assertFalse(hws.same_origin("http://10.0.0.5:8443", "10.0.0.5:8443"))
        self.assertFalse(hws.same_origin("https://evil.example", "10.0.0.5:8443"))
        self.assertFalse(hws.same_origin(None, "10.0.0.5:8443"))
        self.assertFalse(hws.same_origin("null", "10.0.0.5:8443"))


class Limits(unittest.TestCase):
    def test_login_per_address(self):
        c = Clock()
        l = hws.Logins(per_addr=5, window=300, total=30, total_window=600, clock=c)
        for _ in range(5):
            self.assertTrue(l.may_try("a"))
            l.failed("a")
        self.assertFalse(l.may_try("a"))
        self.assertTrue(l.may_try("b"))
        c.t += 299
        self.assertFalse(l.may_try("a"))
        c.t += 2
        self.assertTrue(l.may_try("a"))

    def test_login_success_clears_address(self):
        c = Clock()
        l = hws.Logins(clock=c)
        for _ in range(4):
            l.failed("a")
        l.passed("a")
        self.assertTrue(l.may_try("a"))
        l.failed("a")
        self.assertTrue(l.may_try("a"))

    def test_login_total(self):
        c = Clock()
        l = hws.Logins(per_addr=5, total=30, clock=c)
        for i in range(30):
            l.failed(f"h{i}")
        self.assertFalse(l.may_try("fresh"))
        c.t += 601
        self.assertTrue(l.may_try("fresh"))

    def test_conns(self):
        c = Clock()
        n = hws.Conns(cap=2, rate=5, clock=c)
        self.assertTrue(n.enter("a"))
        self.assertTrue(n.enter("a"))
        self.assertFalse(n.enter("a"))
        n.leave("a")
        self.assertTrue(n.enter("a"))
        n.leave("a")
        n.leave("a")
        self.assertTrue(n.enter("a"))  # 4 so far
        n.leave("a")
        self.assertTrue(n.enter("a"))  # 5
        n.leave("a")
        self.assertFalse(n.enter("a"))  # rate
        c.t += 61
        self.assertTrue(n.enter("a"))


OFFER = ("v=0\r\no=- 1 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE video0 application1\r\n"
         "m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=mid:video0\r\na=rtpmap:96 VP8/90000\r\n"
         "m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:application1\r\n")


class Sdp(unittest.TestCase):
    def test_candidates_added(self):
        c1 = "candidate:1 1 UDP 2015363327 10.0.2.15 50000 typ host"
        out = hws.sdp_with_candidates(OFFER, [c1, c1], "127.0.0.1")
        lines = out.split("\r\n")
        self.assertEqual(lines.count("a=" + c1), 1)
        self.assertIn("a=candidate:990 1 UDP 2015363327 127.0.0.1 50000 typ host", lines)
        self.assertEqual(lines.count("a=end-of-candidates"), 1)
        # in the first media section, before the second m= line
        m2 = lines.index("m=application 0 UDP/DTLS/SCTP webrtc-datachannel")
        self.assertLess(lines.index("a=" + c1), m2)
        self.assertGreater(lines.index("a=" + c1), lines.index("m=video 9 UDP/TLS/RTP/SAVPF 96"))
        self.assertTrue(out.endswith("\r\n"))

    def test_no_extra_for_same_address_or_name(self):
        c1 = "candidate:1 1 UDP 2015363327 192.168.1.5 50000 typ host"
        out = hws.sdp_with_candidates(OFFER, [c1], "192.168.1.5")
        self.assertNotIn("candidate:99", out)
        out = hws.sdp_with_candidates(OFFER, [c1], None)
        self.assertNotIn("candidate:99", out)

    def test_webrtcbin_local_description(self):
        # as seen in the VM: the description already lists them, then end-of-candidates, and
        # the end-of-candidates signal's empty candidate
        c4 = "a=candidate:1 1 UDP 2015363327 10.0.2.15 50019 typ host"
        c6 = "a=candidate:4 1 UDP 2015363583 fe80::5054:ff:fe12:3456 50010 typ host"
        sdp = OFFER.replace("a=rtpmap:96 VP8/90000\r\n", "a=rtpmap:96 VP8/90000\r\n" + c4 + "\r\n" + c6 + "\r\na=end-of-candidates\r\n")
        out = hws.sdp_with_candidates(sdp, [c4[2:], c6[2:], ""], "127.0.0.1")
        lines = out.split("\r\n")
        self.assertNotIn("a=", lines)
        self.assertEqual(lines.count("a=end-of-candidates"), 1)
        self.assertIn("a=candidate:990 1 UDP 2015363327 127.0.0.1 50019 typ host", lines)
        self.assertNotIn("127.0.0.1 50010", out)  # an IPv6 candidate's port: not for an IPv4 address
        eoc = lines.index("a=end-of-candidates")
        self.assertLess(lines.index("a=candidate:990 1 UDP 2015363327 127.0.0.1 50019 typ host"), eoc)
        self.assertLess(eoc, lines.index("m=application 0 UDP/DTLS/SCTP webrtc-datachannel"))

    def test_existing_candidates_kept(self):
        c1 = "a=candidate:1 1 UDP 2015363327 10.0.2.15 50001 typ host"
        sdp = OFFER.replace("a=rtpmap:96 VP8/90000\r\n", "a=rtpmap:96 VP8/90000\r\n" + c1 + "\r\n")
        out = hws.sdp_with_candidates(sdp, [c1[2:]], "10.0.0.9")
        self.assertEqual(out.count(c1), 1)
        self.assertIn("10.0.0.9 50001 typ host", out)


class Input(unittest.TestCase):
    def test_keys(self):
        self.assertEqual(hws.parse_input('{"t":"k","c":"KeyA","d":1}'), ("key", 30, True))
        self.assertEqual(hws.parse_input('{"t":"k","c":"Enter","d":0}'), ("key", 28, False))
        self.assertIsNone(hws.parse_input('{"t":"k","c":"NoSuchKey","d":1}'))
        self.assertEqual(hws.KEYS["ShiftLeft"], 42)
        self.assertEqual(hws.KEYS["MetaLeft"], 125)
        self.assertEqual(len(set(hws.KEYS.values())), len(hws.KEYS))
        # every key from 1 to 88 except 84 and 85 (no such keys on a PC keyboard)
        self.assertEqual(sorted(v for v in hws.KEYS.values() if v <= 88), [v for v in range(1, 89) if v not in (84, 85)])

    def test_pointer(self):
        self.assertEqual(hws.parse_input('{"t":"m","x":0.5,"y":1}'), ("move", 0.5, 1.0))
        self.assertIsNone(hws.parse_input('{"t":"m","x":1.5,"y":0}'))
        self.assertIsNone(hws.parse_input('{"t":"m","x":"nan","y":0}'))
        self.assertIsNone(hws.parse_input('{"t":"m","x":0}'))
        self.assertEqual(hws.parse_input('{"t":"b","b":2,"d":1}'), ("button", 0x111, True))
        self.assertIsNone(hws.parse_input('{"t":"b","b":9,"d":1}'))
        self.assertEqual(hws.parse_input('{"t":"w","x":0,"y":-3}'), ("wheel", 0, -3))
        self.assertEqual(hws.parse_input('{"t":"w","x":0,"y":500}'), ("wheel", 0, 20))
        self.assertIsNone(hws.parse_input('{"t":"w","x":0,"y":0}'))

    def test_other(self):
        self.assertEqual(hws.parse_input('{"t":"r"}'), ("release",))
        self.assertEqual(hws.parse_input('{"t":"p"}'), ("ping",))
        self.assertEqual(hws.parse_input('{"t":"clip","s":"hi"}'), ("clip", "hi"))
        for bad in ("", "[]", "1", "{", '{"t":"clip","s":5}', '{"t":"x"}', "x" * 80000, None):
            self.assertIsNone(hws.parse_input(bad), bad)

    def test_pressed(self):
        p = hws.Pressed()
        self.assertTrue(p.note(("key", 30, True)))
        self.assertTrue(p.note(("button", 0x110, True)))
        self.assertFalse(p.note(("key", 31, False)))  # never pressed here
        self.assertTrue(p.note(("move", 0.1, 0.1)))
        self.assertEqual(p.release_all(), [("key", 30, False), ("button", 0x110, False)])
        self.assertEqual(p.release_all(), [])


class FakeDesktop:
    def __init__(self):
        self.viewers = {}
        self.calls = []

    def new_viewer(self, token, addr, host_ip):
        self.calls.append(("offer", addr, host_ip))
        if self.viewers:
            return None, "busy"
        self.viewers["v1"] = {"token": token}
        return "v1", "v=0\r\n"

    def answer(self, token, vid, sdp):
        self.calls.append(("answer", vid))
        return vid in self.viewers and self.viewers[vid]["token"] == token

    def bye(self, token, vid):
        if vid in self.viewers and self.viewers[vid]["token"] == token:
            del self.viewers[vid]


@unittest.skipUnless(shutil.which("openssl"), "no openssl")
class Https(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        crt, keyf = os.path.join(cls.dir, "c.crt"), os.path.join(cls.dir, "c.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=test", "-keyout", keyf, "-out", crt],
                       check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, keyf)

        class A:
            user, public, viewers, share = "u", False, 1, SHARE
        cls.desk = FakeDesktop()
        cls.app = hws.App(A, cls.desk, check=lambda pw: pw == "right")
        cls.app.fail_delay = 0
        cls.srv = hws.Server(0, ctx, cls.app)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def req(self, method, path, body=None, cookie=None, origin=True):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=ssl._create_unverified_context(), timeout=10)
        h = {"Content-Type": "application/json", "Host": f"127.0.0.1:{self.port}"}
        if origin:
            h["Origin"] = f"https://127.0.0.1:{self.port}" if origin is True else origin
        if cookie:
            h["Cookie"] = cookie
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, r.getheader("Set-Cookie"), data, r

    def test_page_and_headers(self):
        st, _, data, r = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn(b"Hydra desktop", data)
        self.assertIn("default-src 'self'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(self.req("GET", "/../etc/passwd")[0], 404)
        self.assertEqual(self.req("GET", "/app.js")[0], 200)

    def test_flow(self):
        self.app.logins = hws.Logins()
        st, _, _, _ = self.req("POST", "/offer", {})
        self.assertEqual(st, 401)
        st, ck, _, _ = self.req("POST", "/login", {"password": "wrong"})
        self.assertEqual(st, 403)
        self.assertIsNone(ck)
        st, _, _, _ = self.req("POST", "/login", {"password": "right"}, origin="https://evil.example")
        self.assertEqual(st, 403)
        st, _, _, _ = self.req("POST", "/login", {"password": "right"}, origin=False)
        self.assertEqual(st, 403)
        st, ck, _, _ = self.req("POST", "/login", {"password": "right"})
        self.assertEqual(st, 200)
        self.assertIn("HttpOnly", ck)
        self.assertIn("Secure", ck)
        self.assertIn("SameSite=Strict", ck)
        cookie = ck.split(";")[0]
        st, _, data, _ = self.req("POST", "/offer", {}, cookie=cookie)
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(data)["id"], "v1")
        self.assertEqual(self.desk.calls[-1], ("offer", "127.0.0.1", "127.0.0.1"))
        self.assertEqual(self.req("POST", "/offer", {}, cookie=cookie)[0], 409)  # one viewer
        self.assertEqual(self.req("POST", "/answer", {"id": "v1", "sdp": "x"}, cookie=cookie)[0], 200)
        self.assertEqual(self.req("POST", "/answer", {"id": "v1", "sdp": "x"}, cookie="hydra_webrtc=forged")[0], 401)
        self.assertEqual(self.req("POST", "/bye", {"id": "v1"}, cookie=cookie)[0], 200)
        self.assertEqual(self.desk.viewers, {})
        st, ck, _, _ = self.req("POST", "/logout", {}, cookie=cookie)
        self.assertEqual(st, 200)
        self.assertEqual(self.req("POST", "/offer", {}, cookie=cookie)[0], 401)

    def test_guessing_limited(self):
        self.app.logins = hws.Logins()
        for _ in range(5):
            self.assertEqual(self.req("POST", "/login", {"password": "nope"})[0], 403)
        self.assertEqual(self.req("POST", "/login", {"password": "right"})[0], 429)
        self.app.logins = hws.Logins()

    def test_public_refused(self):
        self.assertFalse(self.srv.verify_request(None, ("8.8.8.8", 1)))
        self.assertFalse(self.srv.verify_request(None, ("::ffff:192.0.2.2", 1, 0, 0)))
        self.assertTrue(self.srv.verify_request(None, ("192.168.1.9", 1)))
        self.srv.conns.leave(hws.key("192.168.1.9"))

    def test_bad_bodies(self):
        self.assertEqual(self.req("POST", "/login", [1, 2])[0], 400)
        self.assertEqual(self.req("POST", "/login", {"password": 5})[0], 400)
        self.assertEqual(self.req("POST", "/login", {"password": "x" * 2000})[0], 400)


if __name__ == "__main__":
    unittest.main(verbosity=1)
