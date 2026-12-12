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


class Key(unittest.TestCase):
    def test_normalized(self):
        self.assertEqual(gate.key("192.168.0.7"), "192.168.0.7")
        self.assertEqual(gate.key("::ffff:192.168.0.7"), "192.168.0.7")
        self.assertEqual(gate.key("fd12:3456:0:1::5"), "fd12:3456:0:1::/64")
        self.assertEqual(gate.key("fd12:3456:0:1:abcd::9"), "fd12:3456:0:1::/64")
        self.assertEqual(gate.key("fe80::1%eth0"), "fe80::/64")
        self.assertNotEqual(gate.key("fd12:3456:0:2::5"), gate.key("fd12:3456:0:1::5"))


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


class Concurrent(unittest.TestCase):
    def test_cap_per_address(self):
        r = gate.Rate(100, max_conn=2)
        self.assertEqual([r.enter("a"), r.enter("a"), r.enter("a"), r.enter("b")], [True, True, False, True])
        r.leave("a")
        self.assertTrue(r.enter("a"))
        for _ in range(3):
            r.leave("a")
        r.leave("b")
        self.assertEqual(r.active, {})

    def test_pending_counted_apart(self):
        r = gate.Rate(100, max_conn=1, max_pending=2)
        self.assertEqual([r.enter_pending("a"), r.enter_pending("a"), r.enter_pending("a")], [True, True, False])
        self.assertTrue(r.enter("a"))  # (slots of connections passed on are separate)
        r.leave_pending("a")
        r.leave_pending("a")
        r.leave("a")
        self.assertEqual((r.active, r.pending), ({}, {}))


async def read_closed(r):
    """What a closed connection reads: b"" (a reset, when the gate closed it with our bytes unread, counts as b"")."""
    try:
        return await asyncio.wait_for(r.read(10), 5)
    except ConnectionError:
        return b""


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
                w.write(b"x")
                res.append(await read_closed(r))
                w.close()
            front.close()
            back.close()
            return res

        self.assertEqual(asyncio.run(run()), [b"", b""])

    def test_no_server_behind_closes(self):
        async def run():
            front = await asyncio.start_server(lambda r, w: gate.serve(free_port(), gate.Rate(5), r, w), "127.0.0.1", 0)
            r, w = await asyncio.open_connection("127.0.0.1", front.sockets[0].getsockname()[1])
            w.write(b"hello")
            d = await read_closed(r)
            w.close()
            front.close()
            return d

        self.assertEqual(asyncio.run(run()), b"")

    def test_silent_client_is_dropped_before_the_server_sees_it(self):
        async def run():
            hits = []
            back = await asyncio.start_server(lambda r, w: (hits.append(1), w.close()), "127.0.0.1", 0)
            rate = gate.Rate(5)
            front = await asyncio.start_server(
                lambda r, w: gate.serve(back.sockets[0].getsockname()[1], rate, r, w, first=0.3), "127.0.0.1", 0)
            r, w = await asyncio.open_connection("127.0.0.1", front.sockets[0].getsockname()[1])
            d = await asyncio.wait_for(r.read(10), 5)
            w.close()
            await asyncio.sleep(0.05)
            front.close()
            back.close()
            return d, hits, dict(rate.active)

        self.assertEqual(asyncio.run(run()), (b"", [], {}))

    def test_concurrent_cap_and_release(self):
        async def run():
            async def hold(r, w):
                await r.read(65536)
                w.close()

            back = await asyncio.start_server(hold, "127.0.0.1", 0)
            rate = gate.Rate(50, max_conn=2)
            front = await asyncio.start_server(
                lambda r, w: gate.serve(back.sockets[0].getsockname()[1], rate, r, w), "127.0.0.1", 0)
            port = front.sockets[0].getsockname()[1]
            conns = []
            for _ in range(2):
                r, w = await asyncio.open_connection("127.0.0.1", port)
                w.write(b"x")
                conns.append((r, w))
            await asyncio.sleep(0.2)
            open_now = dict(rate.active)
            r3, w3 = await asyncio.open_connection("127.0.0.1", port)
            w3.write(b"x")
            third = await read_closed(r3)  # closed at once
            w3.close()
            for r, w in conns:
                w.write_eof()
                await asyncio.wait_for(r.read(10), 5)
                w.close()
            await asyncio.sleep(0.2)
            after = dict(rate.active)
            front.close()
            back.close()
            return open_now, third, after

        open_now, third, after = asyncio.run(run())
        self.assertEqual(open_now, {"127.0.0.1": 2})
        self.assertEqual(third, b"")
        self.assertEqual(after, {})

    def test_server_close_ends_a_half_open_client(self):
        async def run():
            async def hangup(r, w):
                await r.read(65536)
                w.close()  # the server ends the session (a refused login)

            back = await asyncio.start_server(hangup, "127.0.0.1", 0)
            rate = gate.Rate(50, max_conn=2)
            front = await asyncio.start_server(
                lambda r, w: gate.serve(back.sockets[0].getsockname()[1], rate, r, w), "127.0.0.1", 0)
            r, w = await asyncio.open_connection("127.0.0.1", front.sockets[0].getsockname()[1])
            w.write(b"x")  # and the client never closes its side
            d = await read_closed(r)
            for _ in range(80):
                if not rate.active:
                    break
                await asyncio.sleep(0.1)
            active = dict(rate.active)
            w.close()
            front.close()
            back.close()
            return d, active

        self.assertEqual(asyncio.run(run()), (b"", {}))

    def test_silent_clients_do_not_take_the_relayed_slots(self):
        async def run():
            async def echo(r, w):
                d = await r.read(65536)
                w.write(d)
                await w.drain()
                w.close()

            back = await asyncio.start_server(echo, "127.0.0.1", 0)
            rate = gate.Rate(50, max_conn=1, max_pending=3)
            front = await asyncio.start_server(
                lambda r, w: gate.serve(back.sockets[0].getsockname()[1], rate, r, w, first=5), "127.0.0.1", 0)
            port = front.sockets[0].getsockname()[1]
            silent = [await asyncio.open_connection("127.0.0.1", port) for _ in range(2)]
            await asyncio.sleep(0.2)
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"hi")
            got = await asyncio.wait_for(r.read(10), 5)
            w.close()
            for _, sw in silent:
                sw.close()
            front.close()
            back.close()
            return got

        self.assertEqual(asyncio.run(run()), b"hi")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux bind semantics (the gate runs on Linux)")
    def test_port_taken_exits_3(self):
        async def run():
            taken = await asyncio.start_server(lambda r, w: w.close(), "0.0.0.0", 0)
            port = taken.sockets[0].getsockname()[1]
            rc = await gate.main(["--listen", str(port), "--to", str(free_port())])
            taken.close()
            return rc

        self.assertEqual(asyncio.run(run()), 3)

    def test_keepalive_is_set(self):
        s = socket.socket()
        gate.keepalive(s)
        self.assertEqual(s.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE), 1)
        s.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
