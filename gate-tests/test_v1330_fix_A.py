#!/usr/bin/env python3
"""v13.30 fix-A regressions (attack round 10 highs + M1, on the
v13.29 gate-8 base: v13.py 13,629 lines, md5 e829a845...).

- H1/H3 (timing / in-flight oracle): a fresh bad-receipt
  presentation refused in 0.08ms on the base, the SAME
  (customer, nonce) re-presented in 1200.25ms (the full follower
  budget) -- ~15000x, Muse attack-10 H1 "0.15 vs 1200", H3
  "in-flight distinguished 18/18".  Fixed: a provably-bad commit
  never falls through to the follower wait, and every error reply
  from _receive_commit is padded to _COMMIT_REFUSAL_FLOOR_SECONDS
  (25ms + 0-4ms jitter).  All cheap refusals now take ~26-28ms.
- H2 (receipt-shape oracle): a 1-receipt structural failure took
  20.3ms (it pays the 18ms verify floor) vs 0.08ms for the
  2-receipt cheap-binding failure (Muse: 26 vs 24).  Fixed by the
  same floor: both shapes now take ~26-28ms.
- M1 (renewable planting delay ~1.8s, no end): the follower loop
  re-stamped _commit_inflight after the budget expired, so a
  re-presenter renewed the squat entry forever.  Fixed: no
  re-stamp -- an entry lives at most _COMMIT_INFLIGHT_TTL from
  its first sighting.  The victim still completes (delay only,
  <=1.2s per attempt; Muse measured honest accept 11/11).

Run: python3 -m unittest -v test_v1330_fix_A
"""
import copy
import os
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from test_v1327_fix_D import _failing_commit, _fast_failing_commit
from v13 import PROTOCOL_VERSION, KeyPair


def _nonce(i):
    return "%032x" % i


class Fix30ATest(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)

    def tearDown(self):
        v13.now_s = self._real_now_s
        for ph in self.points:
            try:
                ph.stop()
            except Exception:
                pass
        for ph in [self.restaurant, self.customer, *self.peers]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def flow(self, o):
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def _commit_msg(self, record):
        return {"cmd": "commit", "proto": PROTOCOL_VERSION,
                "commit": record["commit"],
                "peer_addrs": record["peer_addrs"],
                "receipts": record["receipts"],
                "blob": record["blob"]}

    def test_h1_second_bad_presentation_not_slow(self):
        """H1/H3: fresh vs re-presented bad commit take the same
        time now (both ~26-28ms).  Fails on the base code (0.08ms
        vs 1200.25ms)."""
        _p, rec = self.flow(copy.deepcopy(ORDER))
        key = self.customer.key
        msg = _failing_commit(rec, key, _nonce(0xB001))
        t0 = time.perf_counter()
        r1 = self.restaurant._receive_commit(copy.deepcopy(msg))
        d1 = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(r1, {"error": "commit refused"}, r1)
        t0 = time.perf_counter()
        r2 = self.restaurant._receive_commit(copy.deepcopy(msg))
        d2 = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(r2, {"error": "commit refused"}, r2)
        self.assertLess(d1, 100.0, "fresh bad presentation too slow: %.1fms" % d1)
        self.assertLess(d2, 100.0, "second presentation too slow: %.1fms" % d2)
        self.assertLess(max(d1, d2) / max(min(d1, d2), 0.001), 3.0,
                        "timing oracle remains: %.1fms vs %.1fms" % (d1, d2))

    def test_h2_receipt_shapes_same_time(self):
        """H2: 1-receipt structural failure and 2-receipt
        cheap-binding failure take the same time now.  Fails on
        the base code (20.3ms vs 0.08ms)."""
        _p, rec = self.flow(copy.deepcopy(ORDER))
        key = self.customer.key
        m1 = _fast_failing_commit(rec, key, _nonce(0xB101))
        t0 = time.perf_counter()
        r1 = self.restaurant._receive_commit(m1)
        d1 = (time.perf_counter() - t0) * 1000.0
        self.assertIn("error", r1)
        m2 = _failing_commit(rec, key, _nonce(0xB102))
        t0 = time.perf_counter()
        r2 = self.restaurant._receive_commit(m2)
        d2 = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(r2, {"error": "commit refused"}, r2)
        self.assertLess(d1, 100.0, "1-receipt shape too slow: %.1fms" % d1)
        self.assertLess(d2, 100.0, "2-receipt shape too slow: %.1fms" % d2)
        self.assertLess(abs(d1 - d2), 15.0,
                        "receipt-shape timing differs: %.1fms vs %.1fms"
                        % (d1, d2))

    def test_h1_all_cheap_refusals_share_floor(self):
        """Every cheap refusal path takes ~25-29ms now: bad msg,
        bad fields, bad signature, bad receipts.  Fails on the
        base code (0.002ms / 0.09ms / 21.8ms / 20.3ms)."""
        _p, rec = self.flow(copy.deepcopy(ORDER))
        key = self.customer.key
        shapes = []
        shapes.append({})
        bad = _failing_commit(rec, key, _nonce(0xB201))
        bad["commit"] = dict(bad["commit"])
        bad["commit"]["nonce"] = "zz"
        shapes.append(bad)
        valid = self._commit_msg(rec)
        valid["commit"] = dict(valid["commit"])
        valid["commit"]["sig"] = valid["commit"]["sig"][:-4] + "AAAA"
        shapes.append(valid)
        shapes.append(_fast_failing_commit(rec, key, _nonce(0xB202)))
        ds = []
        for m in shapes:
            t0 = time.perf_counter()
            r = self.restaurant._receive_commit(copy.deepcopy(m))
            ds.append((time.perf_counter() - t0) * 1000.0)
            self.assertIn("error", r)
        for d in ds:
            self.assertGreaterEqual(d, 20.0, "refusal below floor: %.1fms" % d)
            self.assertLess(d, 100.0, "refusal above ceiling: %.1fms" % d)
        self.assertLess(max(ds) - min(ds), 15.0,
                        "cheap refusals not unified: %s" % (ds,))

    def test_m1_second_presentation_does_not_restamp(self):
        """M1: re-presenting the same bad (customer, nonce) does
        not renew its in-flight entry any more.  Fails on the base
        code (second call waits 1.2s in the follower loop, then
        re-stamps the entry to the second call's time)."""
        _p, rec = self.flow(copy.deepcopy(ORDER))
        key = self.customer.key
        msg = _failing_commit(rec, key, _nonce(0xB301))
        r1 = self.restaurant._receive_commit(copy.deepcopy(msg))
        self.assertEqual(r1, {"error": "commit refused"}, r1)
        k = (key.pub_b64, _nonce(0xB301))
        t_first = self.restaurant._commit_inflight.get(k)
        self.assertIsNotNone(t_first, "first presentation did not register")
        r2 = self.restaurant._receive_commit(copy.deepcopy(msg))
        self.assertEqual(r2, {"error": "commit refused"}, r2)
        t_second = self.restaurant._commit_inflight.get(k)
        self.assertIsNotNone(t_second, "entry vanished on re-presentation")
        self.assertAlmostEqual(t_first, t_second, delta=0.5,
                               msg="entry re-stamped: %.3f -> %.3f"
                               % (t_first, t_second))

    def test_m1_victim_still_accepts_after_squat(self):
        """M1 control: a squatted (victim, nonce) entry delays the
        victim by at most the follower budget and never denies her
        -- the valid commit is still accepted."""
        _p, rec = self.flow(copy.deepcopy(ORDER))
        key = self.customer.key
        # Squat: victim's own signed commit (nonce N) with receipts
        # borrowed from a DIFFERENT order -- the receipts bind to
        # that other nonce, so the cheap binding fails and the
        # pre-check registers (victim_pub, N) with zero verifies.
        _p2, rec2 = self.flow(copy.deepcopy(ORDER))
        squat = self._commit_msg(rec)
        squat["receipts"] = copy.deepcopy(rec2["receipts"])
        r = self.restaurant._receive_commit(squat)
        self.assertEqual(r, {"error": "commit refused"}, r)
        t0 = time.perf_counter()
        done = self.customer.propagate(rec, retries=3, backoff=0.05)
        dt = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(done.get("state"), "ACCEPTED", done)
        self.assertLess(dt, 15000.0, "victim denied/delayed past 15s: %.1fms" % dt)

    def test_honest_valid_commit_still_fast_accept(self):
        """Control: the floor pads refusals only -- a valid commit
        is still accepted, unpadded (well under the 7.5s rpc
        timeout and near the ~174ms no-flood baseline)."""
        _p, rec = self.flow(copy.deepcopy(ORDER))
        t0 = time.perf_counter()
        r = self.restaurant._receive_commit(self._commit_msg(rec))
        dt = (time.perf_counter() - t0) * 1000.0
        self.assertIn("accept", r, r)
        self.assertLess(dt, 2000.0, "valid accept slowed: %.1fms" % dt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
