"""Unit tests of hydra-rdp-gate (wave 16, group 16-V): which addresses may connect, the rate
limit, and the relay itself on loopback sockets.

    python tools/rdp/test/test_gate.py
"""
import asyncio
import importlib.machinery
import importlib.util
import os
import socket
import sys
import unittest

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(HERE, "..", "root", "usr", "local", "libexec", "hydra-rdp-gate")
_loader = importlib.machinery.SourceFileLoader("hydra_rdp_gate", GATE)
_spec = importlib.util.spec_from_loader("hydra_rdp_gate", _loader)
gate = importlib.util.module_from_spec(_spec)
_loader.exec_module(gate)


class Allowed(unittest.TestCase):
    def test_private_networks(self):
        for a in ["10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.254", "192.168.1.20",
                  "169.254.3.4", "127.0.0.1", "::1", "fe80::1", "fe80::1%eth0", "fd12:3456::1",
                  "fc00::5", "::ffff:192.168.0.7", "::ffff:10.0.2.2"]:
            self.assertTrue(gate.allowed(a), a)

    def test_everything_else(self):
        for a in ["8.8.8.8", "172.15.255.255", "172.32.0.1", "192.169.0.1", "100.64.0.1",
                  "192.0.2.2", "11.0.0.1", "2001:db8::1", "2a00:1450::1", "::ffff:8.8.8.8",
                  "0.0.0.0", "255.255.255.255", "", "?", "not an address", "10.0.0.1.5"]:
            self.assertFalse(gate.allowed(a), a)


class RateLimit(unittest.TestCase):
    def test_per_address_window(self):
        now = [0.0]
        r = gate.Rate(3, 60.0, clock=lambda: now[0])
        self.assertEqual([r.ok("10.0.0.1") for _ in range(4)], [True, True, True, False])
        self.assertTrue(r.ok("10.0.0.2"))
        now[0] = 59.0
        self.assertFalse(r.ok("10.0.0.1"))
        now[0] = 61.0
        self.assertTrue(r.ok("10.0.0.1"))

    def test_forgets_quiet_addresses(self):
        now = [0.0]
        r = gate.Rate(1, 10.0, clock=lambda: now[0])
        for i in range(4097):
            r.ok(f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}")
        now[0] = 100.0
        r.ok("192.168.0.1")
        self.assertLessEqual(len(r.seen), 2)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Relay(unittest.TestCase):
    def test_passes_bytes_both_ways_and_ends(self):
        async def run():
            got = []

            async def echo(r, w):
                while True:
                    d = await r.read(65536)
                    if not d:
                        break
                    got.append(len(d))
                    w.write(d.upper())
                    await w.drain()
                w.close()

            back = await asyncio.start_server(echo, "127.0.0.1", 0)
            back_port = back.sockets[0].getsockname()[1]
            rate = gate.Rate(5)
            front = await asyncio.start_server(lambda r, w: gate.serve(back_port, rate, r, w), "127.0.0.1", 0)
            port = front.sockets[0].getsockname()[1]
            r, w = await asyncio.open_connection("127.0.0.1", port)
            blob = b"x" * 300000
            w.write(blob)
            await w.drain()
            w.write_eof()
            out = b""
            while True:
                d = await asyncio.wait_for(r.read(65536), 5)
                if not d:
                    break
                out += d
            w.close()
            front.close()
            back.close()
            return out, sum(got)

        out, n = asyncio.run(run())
        self.assertEqual(out, b"X" * 300000)
        self.assertEqual(n, 300000)

    def test_rate_limited_connection_is_closed(self):
        async def run():
            back = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
            rate = gate.Rate(1)
            front = await asyncio.start_server(lambda r, w: gate.serve(back.sockets[0].getsockname()[1], rate, r, w), "127.0.0.1", 0)
            port = front.sockets[0].getsockname()[1]
            res = []
            for _ in range(2):
                r, w = await asyncio.open_connection("127.0.0.1", port)
                res.append(await asyncio.wait_for(r.read(10), 5))
                w.close()
            front.close()
            back.close()
            return res

        self.assertEqual(asyncio.run(run()), [b"", b""])

    def test_no_server_behind_closes(self):
        async def run():
            front = await asyncio.start_server(lambda r, w: gate.serve(free_port(), gate.Rate(5), r, w), "127.0.0.1", 0)
            r, w = await asyncio.open_connection("127.0.0.1", front.sockets[0].getsockname()[1])
            d = await asyncio.wait_for(r.read(10), 5)
            w.close()
            front.close()
            return d

        self.assertEqual(asyncio.run(run()), b"")


if __name__ == "__main__":
    unittest.main(verbosity=2)
