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
import socket
import threading
import time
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
        # every loopback address is one key (any local user); link-local IPv6 by the address
        self.assertEqual(hws.key("127.0.0.5"), hws.key("127.0.0.1"))
        self.assertEqual(hws.key("::1"), "loopback")
        self.assertNotEqual(hws.key("fe80::1%eth0"), hws.key("fe80::2%eth0"))
        self.assertEqual(hws.key("fe80::1%eth0"), "fe80::1")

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
        l = hws.Logins(per_addr=5, total=30, throttle=10, clock=c)
        l.passed("owner")  # logged in before
        for i in range(30):
            l.failed(f"h{i}")
        # everyone else: one try every 10 s, not a lock-out
        self.assertTrue(l.may_try("fresh"))
        self.assertFalse(l.may_try("fresh2"))
        c.t += 10
        self.assertTrue(l.may_try("fresh2"))
        # an address that logged in before is not slowed down
        for _ in range(3):
            self.assertTrue(l.may_try("owner"))
        c.t += 601
        self.assertTrue(l.may_try("a"))
        self.assertTrue(l.may_try("b"))

    def test_login_in_flight(self):
        # tries still being checked count: 10 at once do not get 10 guesses
        l = hws.Logins(per_addr=5, clock=Clock())
        for _ in range(5):
            self.assertTrue(l.may_try("a"))
        self.assertFalse(l.may_try("a"))
        l.failed("a")
        self.assertFalse(l.may_try("a"))
        l.cancel("a")  # (one not made after all)
        self.assertTrue(l.may_try("a"))

    def test_login_turns_fair(self):
        # many attacking addresses take turns with the real user instead of every try
        c = Clock()
        l = hws.Logins(per_addr=1000, total=30, throttle=10, clock=c)
        for i in range(30):
            l.failed(f"h{i}")
        bots = [f"fe80::{i + 1}" for i in range(6)]
        user_at = None
        for sec in range(200):
            for b in bots:
                if l.may_try(b):
                    l.failed(b)
            if sec >= 5 and sec % 7 == 5 and l.may_try("192.168.1.50"):
                user_at = sec
                break
            c.t += 1
        self.assertIsNotNone(user_at)
        self.assertLess(user_at, 5 + 7 * 10 + 7)  # (within about one round of 7 turns)

    def test_login_link_local_share_a_place(self):
        # any number of made-up fe80 addresses hold one place in the line, not one each
        c = Clock()
        l = hws.Logins(per_addr=1000, total=30, throttle=10, clock=c)
        for i in range(30):
            l.failed(f"h{i}")
        got = None
        for sec in range(100):
            for i in range(500):
                b = f"fe80::{sec * 500 + i + 1:x}"
                if l.may_try(b):
                    l.failed(b)
            if l.may_try("192.168.1.50"):
                got = sec
                break
            c.t += 1
        self.assertIsNotNone(got)
        self.assertLessEqual(got, 21)  # (two turns at most)

    def test_login_silent_front_skipped(self):
        c = Clock()
        l = hws.Logins(total=30, throttle=10, skip=15, clock=c)
        for i in range(30):
            l.failed(f"h{i}")
        self.assertTrue(l.may_try("10.0.0.1"))
        l.failed("10.0.0.1")
        self.assertFalse(l.may_try("10.0.0.2"))  # (front of the line, not ready: then silent)
        c.t += 5
        v = l.may_try("10.0.0.3")
        self.assertFalse(v)
        self.assertGreater(v.wait, 10)  # (one place ahead of it)
        c.t += 11  # 10.0.0.2 silent for 16 s: no longer holds 10.0.0.3 up
        self.assertTrue(l.may_try("10.0.0.3"))

    def test_login_line_room_per_class(self):
        c = Clock()
        l = hws.Logins(total=30, throttle=10, room=2, clock=c)
        for i in range(30):
            l.failed(f"h{i}")
        l.last_grant = c.t  # (no try free now)
        self.assertFalse(l.may_try("10.0.0.1"))
        self.assertFalse(l.may_try("10.0.0.2"))
        v = l.may_try("10.0.0.3")
        self.assertFalse(v)
        self.assertNotIn("10.0.0.3", l.turns)  # IPv4's room is full
        self.assertFalse(l.may_try("fd00::1"))
        self.assertIn("fd00::/64", l.turns)  # IPv6 still joins

    def test_login_busy_gives_back(self):
        c = Clock()
        l = hws.Logins(total=30, throttle=10, clock=c)
        for i in range(30):
            l.failed(f"h{i}")
        self.assertTrue(l.may_try("x"))
        l.cancel("x")  # (refused as busy: no try was made)
        self.assertTrue(l.may_try("x"))
        self.assertFalse(l.may_try("y"))

    def test_login_known_by_full_address(self):
        l = hws.Logins(per_addr=5, clock=Clock())
        self.assertTrue(l.may_try("2001:db8::1"))
        l.passed("2001:db8::1")
        for _ in range(5):
            l.failed("2001:db8::2")  # a neighbour in the same /64
        self.assertFalse(l.may_try("2001:db8::3"))
        self.assertTrue(l.may_try("2001:db8::1"))
        self.assertTrue(l.is_known("2001:db8::1"))
        self.assertFalse(l.is_known("2001:db8::2"))

    def test_conns_reserve(self):
        n = hws.Conns(cap=8, rate=100, total=6, reserve=2, clock=Clock())
        for k in "abcd":
            self.assertTrue(n.enter(k))
        self.assertFalse(n.enter("e"))
        self.assertTrue(n.enter("owner", known=True))
        self.assertTrue(n.enter("owner", known=True))
        self.assertFalse(n.enter("owner", known=True))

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

    def test_conns_total(self):
        n = hws.Conns(cap=8, rate=100, total=4, reserve=0, clock=Clock())
        for k in "abcd":
            self.assertTrue(n.enter(k))
        self.assertFalse(n.enter("e"))
        n.leave("a")
        self.assertTrue(n.enter("e"))

    def test_log_limit(self):
        c = Clock()
        l = hws.LogLimit(n=2, window=60, clock=c)
        self.assertEqual(l.line("x", "one"), "one")
        self.assertEqual(l.line("x", "two"), "two")
        self.assertIsNone(l.line("x", "three"))
        self.assertIsNone(l.line("x", "four"))
        self.assertEqual(l.line("y", "other"), "other")
        c.t += 61
        self.assertEqual(l.line("x", "five"), "five (and 2 more like it left out of the log)")

    @unittest.skipUnless(os.name == "posix", "an open file is not renamed on Windows")
    def test_log_rotation(self):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "l.log")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.write(fd, b"x" * 100)
            self.assertFalse(hws._rotate(path, fd, limit=1000))
            os.write(fd, b"y" * 1000)
            self.assertTrue(hws._rotate(path, fd, limit=1000))
            os.write(fd, b"new")
            os.close(fd)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), b"new")
            self.assertEqual(os.path.getsize(path + ".1"), 1100)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class Pam(unittest.TestCase):
    def test_flags(self):
        # PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK: an empty password never lets anyone in
        self.assertEqual(hws.PAM_FLAGS, 0x8001)
        self.assertEqual(hws.PAM_DISALLOW_NULL_AUTHTOK, 0x0001)

    def test_passwd_status(self):
        self.assertTrue(hws.passwd_status("hydra P 2026-12-31 0 99999 7 -1\n"))
        self.assertFalse(hws.passwd_status("hydra NP 2026-12-31 0 99999 7 -1\n"))
        self.assertFalse(hws.passwd_status("hydra L 2026-12-31 0 99999 7 -1\n"))
        self.assertIsNone(hws.passwd_status(""))
        self.assertIsNone(hws.passwd_status("passwd: You may not view"))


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

    def test_answer_candidates_filtered(self):
        ans = ("v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
               "a=candidate:1 1 udp 2122260223 192.168.1.20 50000 typ host\r\n"
               "a=candidate:2 1 udp 1686052607 203.0.113.9 50001 typ srflx raddr 0.0.0.0 rport 0\r\n"
               "a=candidate:3 1 udp 2122260223 4f9a3c1e-0d2b-4b8e-9d7a-1c2b3d4e5f60.local 50002 typ host\r\n"
               "a=candidate:4 1 udp 2122260223 evil.example.com 50003 typ host\r\n"
               "a=candidate:5 1 udp 2122260223 fe80::1 50004 typ host\r\n"
               "a=mid:video0\r\n")
        out, cands, n = hws.lan_candidates(ans)
        self.assertEqual(n, 2)
        self.assertEqual(len(cands), 3)
        self.assertTrue(all(c in out for c in cands))
        self.assertIn("192.168.1.20", out)
        self.assertIn(".local 50002", out)
        self.assertIn("fe80::1", out)
        self.assertNotIn("203.0.113.9", out)
        self.assertNotIn("evil.example.com", out)
        self.assertIn("a=mid:video0", out)
        out, _, n = hws.lan_candidates(ans, public=True)
        self.assertEqual(n, 1)  # (a host name is never tried)
        self.assertIn("203.0.113.9", out)

    def test_answer_filter_not_bypassed(self):
        head = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
        bad = "a=candidate:2 1 udp 1686052607 203.0.113.9 50001 typ host"
        # a bare CR: splitlines() (and other parsers) would see a line the filter did not
        out, cands, _ = hws.lan_candidates(head + "a=x:y\r" + bad + "\r\n")
        self.assertIsNone(out)
        self.assertEqual(cands, [])
        # a tab inside the candidate: split() and libnice would read different fields
        out, _, _ = hws.lan_candidates(head + bad.replace(" 203.0.113.9", "\t192.168.1.2 203.0.113.9") + "\r\n")
        self.assertIsNone(out)
        # a candidate in another form (two spaces: split() sees a private address first)
        out, cands, n = hws.lan_candidates(head + "a=candidate:2 1 udp 1686052607  192.168.1.2 203.0.113.9 50001 typ host\r\n")
        self.assertEqual((cands, n), ([], 1))
        self.assertNotIn("203.0.113.9", out)
        # a space after "a=" (GstSdp skips it and would add the candidate)
        out, cands, n = hws.lan_candidates(head + bad.replace("a=", "a= ") + "\r\n")
        self.assertEqual((cands, n), ([], 1))
        self.assertNotIn("203.0.113.9", out)
        # non-ASCII digits are no digits to the strict form
        out, cands, n = hws.lan_candidates(head + bad.replace(" 1 udp", " \u0661 udp").replace("203.0.113.9", "192.168.1.2") + "\r\n")
        self.assertEqual((cands, n), ([], 1))
        # leading white space on the line: stripped, then filtered like any other
        out, cands, n = hws.lan_candidates(head + "  " + bad + "\r\n")
        self.assertEqual((cands, n), ([], 1))
        self.assertNotIn("203.0.113.9", out)
        ok = " a=candidate:1 1 udp 2122260223 192.168.1.20 50000 typ host generation 0 "
        out, cands, n = hws.lan_candidates(head + ok + "\r\n")
        self.assertEqual((cands, n), ([ok.strip()], 0))
        self.assertIn("\r\n" + ok.strip() + "\r\n", out + "\r\n")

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
        self.lock = threading.RLock()
        self.token_seen = {}
        self.token_alive = None
        self.before_still = None

    def new_viewer(self, token, addr, host_ip, still=None):
        self.calls.append(("offer", addr, host_ip))
        if self.before_still:  # (a logout between the handler's check and this one)
            self.before_still()
        if still is not None and not still():
            return None, "logged out"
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

    def drop_all(self, why):
        self.viewers.clear()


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
        cls.has_pw = True
        cls.app = hws.App(A, cls.desk, check=lambda pw: pw == "right", has_pw=lambda: cls.has_pw)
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

    def test_no_password_refused(self):
        # an account without a password: no login, whatever is typed, and every session ends
        self.app.logins = hws.Logins()
        st, ck, _, _ = self.req("POST", "/login", {"password": "right"})
        self.assertEqual(st, 200)
        cookie = ck.split(";")[0]
        type(self).has_pw = False
        try:
            self.assertEqual(self.req("POST", "/login", {"password": "right"})[0], 403)
            self.assertEqual(self.req("POST", "/login", {"password": "anything"})[0], 403)
            self.assertEqual(self.req("POST", "/offer", {}, cookie=cookie)[0], 401)
        finally:
            type(self).has_pw = True

    def test_session_idle_and_address(self):
        t = self.app.issue("192.168.1.7")
        self.assertEqual(self.app.valid(t, "192.168.1.7"), t)
        self.assertEqual(self.app.valid(t, "::ffff:192.168.1.7"), t)
        self.assertIsNone(self.app.valid(t, "192.168.1.8"))
        t6 = self.app.issue("fd00::1")
        self.assertIsNone(self.app.valid(t6, "fd00::2"))  # the full address, not the /64
        self.app.tokens[t][2] -= hws.TOKEN_IDLE + 1  # idle, no viewer
        self.desk.token_seen[t] = time.monotonic()  # ... but its viewer left just now
        self.assertEqual(self.app.valid(t, "192.168.1.7"), t)
        self.app.tokens[t][2] -= hws.TOKEN_IDLE + 1
        self.desk.token_seen[t] -= hws.TOKEN_IDLE + 1
        self.assertIsNone(self.app.valid(t, "192.168.1.7"))
        # a viewer's login past its 12 h: the desktop drops the viewer (_reap asks alive())
        self.assertIs(self.desk.token_alive.__func__, hws.App.alive)
        self.assertTrue(self.app.alive(t6))
        self.app.tokens[t6][1] = time.monotonic() - 1
        self.assertFalse(self.app.alive(t6))
        self.assertFalse(self.app.alive("nope"))

    def test_bad_password_text(self):
        # a password that does not encode (a lone surrogate) or holds NUL: 400, before the
        # guessing limits (it must not hold a place in the line nor give one back)
        self.app.logins = hws.Logins()
        for pw in ("\ud800", "a\x00b"):
            self.assertEqual(self.req("POST", "/login", {"password": pw})[0], 400)
        self.assertEqual(self.app.logins.inflight, {})
        self.assertEqual(self.app.logins.addr.seen, {})

    def test_check_error_counts_as_failure(self):
        self.app.logins = hws.Logins()
        old = self.app.check

        def boom(pw):
            raise RuntimeError("PAM broke")
        self.app.check = boom
        try:
            try:
                self.req("POST", "/login", {"password": "x"})
            except (OSError, http.client.HTTPException):
                pass
        finally:
            self.app.check = old
        self.assertEqual(len(self.app.logins.addr._times("loopback")), 1)
        self.assertEqual(self.app.logins.inflight, {})

    def test_logout_during_offer(self):
        self.app.logins = hws.Logins()
        st, ck, _, _ = self.req("POST", "/login", {"password": "right"})
        cookie = ck.split(";")[0]
        tok = cookie.split("=", 1)[1]
        self.desk.before_still = lambda: self.app.forget(tok)
        try:
            self.assertEqual(self.req("POST", "/offer", {}, cookie=cookie)[0], 401)
        finally:
            self.desk.before_still = None
        self.assertEqual(self.desk.viewers, {})

    def test_request_deadline(self):
        # a client that never finishes its request is cut at the deadline
        old = hws.REQUEST_DEADLINE
        hws.REQUEST_DEADLINE = 1.5
        try:
            ctx = ssl._create_unverified_context()
            s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
            t = ctx.wrap_socket(s)
            t.sendall(b"POST /login HTTP/1.1\r\nHost: x\r\n")
            t0 = time.time()
            try:
                got = t.recv(100)
            except (OSError, ssl.SSLError):
                got = b""
            self.assertEqual(got, b"")
            self.assertLess(time.time() - t0, 8)
            t.close()
        finally:
            hws.REQUEST_DEADLINE = old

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
