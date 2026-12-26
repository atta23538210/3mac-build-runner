#!/usr/bin/env python3
"""v13.22 fix group E2: verification cache, network and server (L3, L4,
L10, L11, L12, L13 from attack round 3).

Each test fails on v13.21-work and passes on v13.22-scratch-E2
(verified by construction: the attack shape is the one round 3
proved live, or the exact code path the fix changes).

* L3 (low): verify-cache eviction -- a flood of once-verified valid
  signatures flushed a victim's cached signature (round 2: 1100
  sigs; re-verify 9.32ms vs 0.038ms cached).  Repeat verifications
  are now pinned and evicted last.
* L4 (low): verify-cache timing leak -- a hit returned in ~0.004ms
  vs ~6.4ms for a miss (round 2: 0.95ms vs 9.20ms over RPC), so
  timing alone told an attacker whether a signature was cached.
  Every verify() now takes at least VERIFY_MIN_SECONDS.
* L10 (low): MAX_CONN_PER_GROUP=24 refused a new arrival even when
  all 24 connections were talking and slots were free -- a
  legitimate burst of 30 simultaneous talking connections on
  loopback lost 6.  The group cap is now soft, with a burst
  allowance to 28 and 4 slots always reserved for other groups.
* L11 (low): the server was IPv4-only (socket.socket() defaults to
  AF_INET); bind_host="::1" failed, so no IPv6 listener existed
  even though the /64 group logic already handled IPv6.  The server
  now binds AF_INET6 for IPv6 hosts (dual-stack on "::").
* L12 (low): a corrupt meeting-point state file restarted empty and
  accepted any old beacon (fail-open).  The previous good state is
  now kept as .bak and used on restart; if the backup is corrupt
  too, the point starts in degraded mode and refuses beacons
  issued before the restart.
* L13 (low): P-256 scalar_mult called _jadd once per 1-bit, so the
  addition count equalled the secret scalar's Hamming weight
  (1.67ms low-weight vs 2.69ms high-weight).  A Montgomery ladder
  now does exactly 256 _jadd + 256 _jdouble per scalar.  Pure
  Python cannot be fully constant-time -- see the comment at
  scalar_mult and the test docstring; the ladder is the strongest
  practical mitigation, proven here by operation count.

Run: python3 -m unittest -v test_v1322_fix_E2
"""
import hashlib
import json
import os
import socket
import statistics
import tempfile
import threading
import time
import unittest

import v13
from v13 import (KeyPair, MeetingPoint, Phone, _Server, _host_group,
                 canonical, make_beacon, rpc, scalar_mult, verify, N, G, P)

VERIFY_FLOOR = getattr(v13, "VERIFY_MIN_SECONDS", None)


def _cache_key(pub_b64, data, sig_b64):
    return hashlib.sha256(
        len(pub_b64).to_bytes(4, "big") + pub_b64.encode()
        + len(data).to_bytes(8, "big") + data
        + len(sig_b64).to_bytes(4, "big")
        + sig_b64.encode()).digest()


def _clear_verify_cache():
    with v13._verify_cache_lock:
        v13._verify_cache.clear()
        v13._verify_cache_neg.clear()
        v13._verify_cache_pinned.clear()
        v13._verify_cache_hits.clear()


def _flood_unique_valid_sigs(n=1100):
    for i in range(n):
        k = KeyPair()
        d = b"flood-%d" % i
        assert verify(k.pub_b64, d, k.sign(d))


class L3Test(unittest.TestCase):
    def setUp(self):
        _clear_verify_cache()

    def tearDown(self):
        _clear_verify_cache()

    def test_repeated_signature_survives_valid_flood(self):
        victim = KeyPair()
        data, sig = b"victim-beacon", victim.sign(b"victim-beacon")
        for _ in range(3):  # repeat verification: a legit re-verified sig
            self.assertTrue(verify(victim.pub_b64, data, sig))
        _flood_unique_valid_sigs(1100)
        self.assertLessEqual(len(v13._verify_cache), 1024)
        key = _cache_key(victim.pub_b64, data, sig)
        # On v13.21 the victim is evicted (oldest positive); here it
        # is pinned by its repeat verifications and survives.
        self.assertIn(key, v13._verify_cache)
        self.assertIn(key, v13._verify_cache_pinned)
        self.assertTrue(verify(victim.pub_b64, data, sig))

    def test_once_verified_signature_is_still_evictable(self):
        # The boundary of the fix, stated plainly: pinning is earned
        # by a REPEAT verification.  A signature verified exactly
        # once has no such protection and is still flushed by a
        # flood -- otherwise every flood entry would pin itself.
        victim = KeyPair()
        data, sig = b"once-only", victim.sign(b"once-only")
        self.assertTrue(verify(victim.pub_b64, data, sig))
        _flood_unique_valid_sigs(1100)
        key = _cache_key(victim.pub_b64, data, sig)
        self.assertNotIn(key, v13._verify_cache_pinned)
        self.assertNotIn(key, v13._verify_cache)


class L4Test(unittest.TestCase):
    def setUp(self):
        _clear_verify_cache()

    def tearDown(self):
        _clear_verify_cache()

    def test_hit_and_miss_take_the_same_time(self):
        self.assertIsNotNone(VERIFY_FLOOR)
        k = KeyPair()
        data, sig = b"probe", k.sign(b"probe")
        verify(k.pub_b64, data, sig)
        verify(k.pub_b64, data, sig)  # warm + pin
        hits, misses = [], []
        for i in range(40):
            t0 = time.perf_counter()
            self.assertTrue(verify(k.pub_b64, data, sig))
            hits.append((time.perf_counter() - t0) * 1000)
            k2 = KeyPair()
            d2, s2 = b"miss-%d" % i, k2.sign(b"miss-%d" % i)
            t0 = time.perf_counter()
            self.assertTrue(verify(k2.pub_b64, d2, s2))
            misses.append((time.perf_counter() - t0) * 1000)
        hit_med = statistics.median(hits)
        miss_med = statistics.median(misses)
        # Pre-fix: hit ~0.004ms vs miss ~6.4ms (ratio ~0.001).  The
        # floor makes both ~VERIFY_MIN_SECONDS; the medians must be
        # close, and the hit must actually be padded (not instant).
        self.assertGreaterEqual(hit_med, VERIFY_FLOOR * 1000 * 0.9)
        self.assertLess(hit_med, 50.0)
        self.assertLess(miss_med, 50.0)
        ratio = hit_med / miss_med
        # Bounds are deliberately loose: this shared VM's load swings
        # the miss median (ladder + scheduling) run to run, while the
        # pre-fix ratio was ~0.001 -- three orders of magnitude away.
        self.assertGreater(ratio, 0.4)
        self.assertLess(ratio, 2.0)
        # Single-sample indistinguishability: a random hit is about
        # as likely to be slower than a random miss as not (0.5).
        import random
        random.seed(1)
        p = sum(1 for _ in range(2000)
                if random.choice(hits) > random.choice(misses)) / 2000
        self.assertGreater(p, 0.25)
        self.assertLess(p, 0.75)


class L10Test(unittest.TestCase):
    def test_talking_burst_past_soft_group_cap(self):
        # Sequential fill (deterministic): 30 talking connections,
        # opened one at a time with a settle so each line is
        # delivered before the next accept -- no silent pile-up.
        # Pre-fix: 24 accepted, 6 refused.  Post-fix the group
        # bursts to 28; the last 2 are refused by design (4 slots
        # of MAX_CONN=32 stay reserved for other groups).
        tmp = tempfile.mkdtemp(prefix="v13-e2-l10-")
        ph = Phone("srv-1", "peer",
                   state_path=os.path.join(tmp, "s.json"))
        orig = ph.server.handler

        def slow(msg):
            time.sleep(3.0)
            return {"ok": True}

        ph.server.handler = slow
        try:
            addr = ph.server.addr
            accepted = 0
            socks = []
            for _ in range(30):
                try:
                    s = socket.create_connection(addr, timeout=5)
                    s.sendall(canonical({"cmd": "ping"}) + b"\n")
                    s.settimeout(5)
                    socks.append(s)
                except OSError:
                    pass
                time.sleep(0.05)
            for s in socks:
                try:
                    buf = b""
                    while b"\n" not in buf:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    if buf:
                        # v13.27-fix (D, round-8 R7-L1): a refused
                        # socket now gets an explicit {"error":
                        # "busy"} line instead of a silent close --
                        # only an {"ok": true} reply counts as
                        # accepted; a busy line is a refusal.
                        try:
                            reply = json.loads(buf.decode("utf-8"))
                        except Exception:
                            reply = {}
                        if reply.get("ok") is True:
                            accepted += 1
                except OSError:
                    pass
                finally:
                    s.close()
            self.assertEqual(accepted, 28)
        finally:
            ph.server.handler = orig
            ph.stop()

    def test_talking_burst_simultaneous(self):
        # Same burst, all 30 at once (the real-world shape).  Loose
        # bounds on purpose: during a rapid open burst a few
        # connections can be displaced as silent before their line
        # is read (measured: group settles at 26-28), so the exact
        # count varies -- but it is always above the old hard cap
        # of 24 and never above the burst ceiling of 28.
        tmp = tempfile.mkdtemp(prefix="v13-e2-l10b-")
        ph = Phone("srv-1", "peer",
                   state_path=os.path.join(tmp, "s.json"))
        orig = ph.server.handler

        def slow(msg):
            time.sleep(3.0)
            return {"ok": True}

        ph.server.handler = slow
        try:
            addr = ph.server.addr
            results = []

            def one(i):
                try:
                    s = socket.create_connection(addr, timeout=5)
                    s.sendall(canonical({"cmd": "ping"}) + b"\n")
                    s.settimeout(5)
                    buf = b""
                    while b"\n" not in buf:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    results.append(bool(buf))
                    s.close()
                except Exception:
                    results.append(False)

            threads = [threading.Thread(target=one, args=(i,))
                       for i in range(30)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            accepted = sum(1 for b in results if b)
            self.assertGreater(accepted, 24)
            self.assertLessEqual(accepted, 28)
        finally:
            ph.server.handler = orig
            ph.stop()


class L11Test(unittest.TestCase):
    def test_bind_v6_loopback_and_real_v6_connection(self):
        srv = _Server(lambda m: {"ok": True}, bind_host="::1")
        try:
            self.assertEqual(srv.addr[0], "::1")
            self.assertEqual(len(srv.addr), 2)
            s = socket.create_connection(("::1", srv.addr[1]), timeout=3)
            try:
                s.sendall(canonical({"cmd": "ping"}) + b"\n")
                s.settimeout(3)
                self.assertIn(b"ok", s.recv(4096))
            finally:
                s.close()
        finally:
            srv.stop()

    def test_v6_grouping_is_per_64(self):
        self.assertEqual(_host_group(("::1", 1, 0, 0)), "loopback")
        self.assertEqual(_host_group(("2001:db8::1", 1, 0, 0)),
                         _host_group(("2001:db8::2", 1, 0, 0)))
        self.assertNotEqual(_host_group(("2001:db8::1", 1, 0, 0)),
                            _host_group(("2001:db8:1::1", 1, 0, 0)))

    def test_dual_stack_wildcard_serves_v4_and_v6(self):
        srv = _Server(lambda m: {"ok": True}, bind_host="::")
        try:
            for host in ("127.0.0.1", "::1"):
                s = socket.create_connection((host, srv.addr[1]),
                                             timeout=3)
                try:
                    s.sendall(canonical({"cmd": "ping"}) + b"\n")
                    s.settimeout(3)
                    self.assertIn(b"ok", s.recv(4096))
                finally:
                    s.close()
        finally:
            srv.stop()

    def test_meeting_point_announce_over_ipv6(self):
        tmp = tempfile.mkdtemp(prefix="v13-e2-l11-")
        mp = MeetingPoint("mp6", bind_host="::1")
        ph = Phone("rest-6", "restaurant", bind_host="::1",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            b = make_beacon(ph, "beni-suef")
            reply = rpc(mp.addr, {"cmd": "announce", "proto": 1,
                                  "beacon": b})
            self.assertTrue(reply.get("ok"), reply)
        finally:
            mp.stop()
            ph.stop()


class L12Test(unittest.TestCase):
    def test_corrupt_state_no_backup_rejects_old_beacon(self):
        tmp = tempfile.mkdtemp(prefix="v13-e2-l12-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            b = make_beacon(ph, "beni-suef")
            self.assertTrue(rpc(mp.addr, {"cmd": "announce",
                                          "proto": 1, "beacon": b}
                                ).get("ok"))
            self.assertFalse(os.path.exists(sp + ".bak"))  # first save
            mp.stop()
            with open(sp, "wb") as fh:
                fh.write(b"GARBAGE-NOT-JSON{{{")
            # Fake clock: the restart happens 120s after the beacon
            # was issued (beacon ttl 3600, so it is still valid --
            # only its freshness vs the corrupt restart is at issue).
            real_now = v13.now_s
            try:
                v13.now_s = lambda: real_now() + 120
                mp2 = MeetingPoint("mp", state_path=sp)
                try:
                    self.assertTrue(mp2._beacons_degraded)
                    r = rpc(mp2.addr, {"cmd": "announce", "proto": 1,
                                       "beacon": b})
                    # Pre-fix: {'ok': True} -- fail-open.
                    self.assertEqual(r.get("error"), "stale beacon", r)
                    # A fresh re-announce (issued after the restart)
                    # recovers legitimate traffic.  v13.23-fix-E
                    # (L12-new): degraded mode now requires issued >
                    # loaded_at (strict), so the fresh beacon must
                    # be minted in a LATER second than the restart
                    # -- the frozen fake clock is advanced 1s here.
                    # A beacon minted in the restart second itself
                    # is refused; see test_v1323_fix_E.L12Test.
                    v13.now_s = lambda: real_now() + 121
                    b2 = make_beacon(ph, "beni-suef")
                    r2 = rpc(mp2.addr, {"cmd": "announce", "proto": 1,
                                        "beacon": b2})
                    self.assertTrue(r2.get("ok"), r2)
                finally:
                    mp2.stop()
            finally:
                v13.now_s = real_now
        finally:
            ph.stop()

    def test_corrupt_primary_falls_back_to_backup(self):
        tmp = tempfile.mkdtemp(prefix="v13-e2-l12b-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            b1 = make_beacon(ph, "beni-suef")
            self.assertTrue(rpc(mp.addr, {"cmd": "announce",
                                          "proto": 1, "beacon": b1}
                                ).get("ok"))
            b2 = make_beacon(ph, "beni-suef")
            self.assertTrue(rpc(mp.addr, {"cmd": "announce",
                                          "proto": 1, "beacon": b2}
                                ).get("ok"))
            # The second save kept the first state as .bak.
            self.assertTrue(os.path.exists(sp + ".bak"))
            mp.stop()
            with open(sp, "wb") as fh:
                fh.write(b"GARBAGE-NOT-JSON{{{")
            mp2 = MeetingPoint("mp", state_path=sp)
            try:
                # Pre-fix: empty table, degraded silently.  Now the
                # backup restores the beacon table, not degraded.
                # candidate6 2026-12-26 (attack H5): .bak fallback
                # loads as degraded seq anchors, never served.
                self.assertTrue(mp2._beacons_degraded)
                self.assertIn(ph.peer_id, mp2.beacons)
                self.assertEqual(mp2.beacons[ph.peer_id]["seq"],
                                 b1["seq"])
            finally:
                mp2.stop()
        finally:
            ph.stop()


class L13Test(unittest.TestCase):
    def test_ladder_operation_count_independent_of_weight(self):
        # Deterministic proof (no wall-clock): the old double-and-add
        # loop called _jadd once per 1-bit (2 calls for weight 2,
        # ~128 for a random scalar).  The ladder must call _jadd and
        # _jdouble exactly 256 times each, whatever the scalar.
        orig_add, orig_dbl = v13._jadd, v13._jdouble
        counts = {"add": 0, "dbl": 0}

        def add(p1, p2):
            counts["add"] += 1
            return orig_add(p1, p2)

        def dbl(p):
            counts["dbl"] += 1
            return orig_dbl(p)

        try:
            v13._jadd, v13._jdouble = add, dbl
            for k in ((1 << 255) + 1,              # weight 2
                      ((1 << 256) - 1) % N,        # weight 89
                      12345):                       # small scalar
                counts["add"] = counts["dbl"] = 0
                self.assertIsNotNone(scalar_mult(k))
                self.assertEqual(counts["add"], 256, k)
                self.assertEqual(counts["dbl"], 256, k)
        finally:
            v13._jadd, v13._jdouble = orig_add, orig_dbl

    def test_ladder_correctness(self):
        self.assertIsNone(scalar_mult(N))           # n*G = infinity
        self.assertEqual(scalar_mult(N - 1),
                         (G[0], (-G[1]) % P))       # -G
        k = KeyPair()
        sig = k.sign(b"hello")
        self.assertTrue(verify(k.pub_b64, b"hello", sig))
        self.assertFalse(verify(k.pub_b64, b"hellx", sig))

    def test_timing_no_longer_tracks_weight(self):
        # Informational wall-clock check with a LOOSE bound: this
        # shared VM's scheduling noise alone swings same-input
        # medians by 3x, so the wall-clock can only show the old
        # systematic gap is gone, not prove constancy.  The proof
        # is the operation-count test above.  Pre-fix this fails
        # hard: low-weight ~1.67ms vs high-weight ~2.69ms (0.62x).
        def bench(k, n=15):
            ts = []
            for _ in range(n):
                t0 = time.perf_counter()
                scalar_mult(k)
                ts.append((time.perf_counter() - t0) * 1000)
            return statistics.median(ts)

        lo = bench((1 << 255) + 1)
        hi = bench(((1 << 256) - 1) % N)
        print("L13 timing: low-weight median %.2f ms, high-weight "
              "median %.2f ms, ratio %.2f" % (lo, hi, lo / hi))
        # The old bug made low-weight systematically FASTER (ratio
        # ~0.62, stable).  The ladder must not show that pattern:
        # low-weight must not be much faster than high-weight.
        self.assertGreater(lo / hi, 0.7)


if __name__ == "__main__":
    unittest.main()
