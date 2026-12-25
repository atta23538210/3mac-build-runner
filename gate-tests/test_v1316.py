#!/usr/bin/env python3
"""v13.16 network-audit regressions: server slowloris total read
deadline, first-newline framing (trailing/pipelined bytes rejected,
trailing drip cannot hold rpc), rpc total deadline across
connect+send+read, per-server global connection rate bucket
(source-IP rotation cannot multiply handler CPU), parallel deduped
announce/discover, prepare peer scan crowd-out (cheap junk first
cannot hide genuine peers).
Run: python3 -m unittest -v test_v1316"""
import os
import socket
import tempfile
import threading
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import Phone, _Server, canonical, rpc


def silent_server():
    """TCP server that accepts and never replies (blackhole)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    conns = []

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            conns.append(c)
    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()


class FramingTest(unittest.TestCase):
    def test_server_slowloris_total_deadline(self):
        calls = []
        srv = _Server(lambda msg: calls.append(msg) or {"ok": True},
                      read_deadline=0.6)
        try:
            start = time.monotonic()
            with socket.create_connection(srv.addr, timeout=5) as s:
                s.settimeout(5)
                # drip one byte every 0.2s: each recv is well inside
                # the old per-recv 2s timeout, total exceeds 0.6s
                try:
                    for _ in range(20):
                        s.sendall(b"x")
                        time.sleep(0.2)
                except OSError:
                    pass
                s.settimeout(3)
                try:
                    data = s.recv(4096)
                except OSError:
                    data = b""
            elapsed = time.monotonic() - start
            self.assertLess(elapsed, 3.0)
            self.assertEqual(calls, [])       # handler never ran
            # slot freed: a normal request still works
            self.assertEqual(rpc(srv.addr, {"cmd": "x"}), {"ok": True})
        finally:
            srv.stop()

    def test_server_rejects_pipelined_trailing_bytes(self):
        calls = []
        srv = _Server(lambda msg: calls.append(msg) or {"ok": True})
        try:
            with socket.create_connection(srv.addr, timeout=5) as s:
                s.sendall(b'{"cmd":"x"}\n{"cmd":"y"}\n')
                s.settimeout(3)
                data = b""
                while not data.endswith(b"\n"):
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            self.assertIn(b"bad request", data)
            self.assertEqual(calls, [])
        finally:
            srv.stop()

    def test_rpc_trailing_drip_does_not_hold(self):
        # peer sends a complete line, then drips garbage with no
        # newline: rpc must return at the first newline
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        addr = srv.getsockname()

        def serve():
            conn, _ = srv.accept()
            conn.recv(65536)
            conn.sendall(b'{"ok":true}\n')
            time.sleep(0.3)   # line alone first; drip after it
            for _ in range(30):
                try:
                    conn.sendall(b"g")
                except OSError:
                    break
                time.sleep(0.2)
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        try:
            start = time.monotonic()
            self.assertEqual(rpc(addr, {"cmd": "x"}, timeout=2.0),
                             {"ok": True})
            self.assertLess(time.monotonic() - start, 1.0)
        finally:
            srv.close()

    def test_rpc_rejects_same_chunk_trailing(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        addr = srv.getsockname()

        def serve():
            conn, _ = srv.accept()
            conn.recv(65536)
            conn.sendall(b'{"ok":true}\n{"ok":false}\n')
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        try:
            with self.assertRaises(OSError):
                rpc(addr, {"cmd": "x"}, timeout=2.0)
        finally:
            srv.close()

    def test_global_rate_bucket_bounds_rotation(self):
        srv = _Server(lambda msg: {"ok": True})
        try:
            srv._global_burst = 3.0
            srv._global_per_sec = 0.0
            srv._global_rate = [3.0, time.monotonic()]
            self.assertTrue(srv._global_rate_allow())
            self.assertTrue(srv._global_rate_allow())
            self.assertTrue(srv._global_rate_allow())
            self.assertFalse(srv._global_rate_allow())
            # refill is time-based, not source-based
            srv._global_per_sec = 1000.0
            srv._global_rate[1] -= 1.0
            self.assertTrue(srv._global_rate_allow())
        finally:
            srv.stop()


class AnnounceDiscoverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.phone = Phone("customer-1", "customer",
                           state_path=os.path.join(self.tmp.name, "c.json"))
        self.servers = []

    def tearDown(self):
        self.phone.stop()
        for srv in self.servers:
            srv.close()
        self.tmp.cleanup()

    def test_announce_parallel_and_deduped(self):
        points = []
        for _ in range(8):
            srv, addr = silent_server()
            self.servers.append(srv)
            points.append(type("P", (), {"addr": addr})())
        points = points + points[:4]      # duplicates must not count
        start = time.monotonic()
        ok = self.phone.announce(points, "beni-suef")
        elapsed = time.monotonic() - start
        self.assertEqual(ok, 0)
        # parallel 1.5s timeouts, not 12 x 1.5s sequential
        self.assertLess(elapsed, 4.0)

    def test_discover_dedupes_points(self):
        srv, addr = silent_server()
        self.servers.append(srv)
        pt = type("P", (), {"addr": addr})()
        start = time.monotonic()
        with self.assertRaises(v13.Down):
            self.phone.discover([pt] * 16, "beni-suef")
        self.assertLess(time.monotonic() - start, 4.0)


class PrepareCrowdOutTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def test_cheap_junk_crowd_cannot_hide_genuine_peers(self):
        junk = [{"type": "beacon", "peer_id": "0" * 32}] * 300
        order = {**ORDER, "client_request_id": "v1316-crowd"}
        prep = self.customer.prepare(order, self.rest_b,
                                     junk + self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        self.assertGreaterEqual(len(prep["receipts"]), 2)


if __name__ == "__main__":
    unittest.main()
