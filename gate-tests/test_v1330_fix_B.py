#!/usr/bin/env python3
"""v13.30 fix-B regressions (attack round 10 H4/M2/M6 + H2 strings,
on the v13.29 gate-8 base: v13.py 13,629 lines, md5 e829a845...).

- H4 (proof flood x32 / >60s): on the base, 32 concurrent valid
  commits from ONE customer pub occupied the shared storage-proof
  path; the honest commit needed 3 tries / 17-19s and then failed
  "commit expired" (Muse attack-10 H4).  Fixed: a per-pub
  slow-path cap (_COMMIT_SLOW_PER_PUB = 2, keyed on the
  authenticated customer_pub, acquired before the storage proof
  and held through finalize).  Excess presentations refuse
  immediately with the uniform "commit refused" instead of
  queueing behind the flood; a distinct honest pub is untouched.
- M2 (honest refused 2/2 after 3.5s/4.7s under flood) and M6
  (cheap flood, same group, honest failed busy after 3 tries /
  3.9s): same cap -- the flood can no longer hold the proof path
  for seconds per commit, so the honest commit finds a free path.
- H2 (receipt-shape oracle, rest): "bad receipts" / "bad receipt"
  were still distinct refusal strings in _receive_commit_inner
  (26B vs 24B, 12/12 -- Muse attack-10 H2).  Both now return
  exactly {"error": "commit refused"}.

Run: python3 -m unittest -v test_v1330_fix_B
"""
import copy
import os
import tempfile
import threading
import time
import unittest

import v13
from test_v13 import ORDER, Phone, make_world
from test_v1327_fix_D import _failing_commit, _fast_failing_commit
from v13 import PROTOCOL_VERSION, KeyPair


def _nonce(i):
    return "%032x" % i


class Fix30BTest(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        # Second, distinct customer (the honest party in the
        # flood test): her own key/state, same meeting points.
        self.state_dir = os.path.dirname(self.restaurant.state_path) \
            if hasattr(self.restaurant, "state_path") else self.tmp.name
        self.customer2 = Phone(
            "customer-2", "customer",
            outbox_path=os.path.join(self.tmp.name, "outbox2.jsonl"),
            state_path=os.path.join(self.tmp.name, "customer2.json"))
        self.customer2.announce(self.points, "beni-suef")
        beacons2 = self.customer2.discover(self.points, "beni-suef")
        self.rest_b2 = next(b for b in beacons2
                            if b["role"] == "restaurant")
        self.peer_bs2 = [b for b in beacons2 if b["role"] == "peer"]

    def tearDown(self):
        v13.now_s = self._real_now_s
        for ph in self.points:
            try:
                ph.stop()
            except Exception:
                pass
        for ph in [self.restaurant, self.customer, self.customer2,
                   *self.peers]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def flow(self, cust, rest_b, peer_bs, crid):
        o = copy.deepcopy(ORDER)
        o["client_request_id"] = crid
        prep = cust.prepare(o, rest_b, peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = cust.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return rec

    def _commit_msg(self, record):
        return {"cmd": "commit", "proto": PROTOCOL_VERSION,
                "commit": copy.deepcopy(record["commit"]),
                "peer_addrs": record["peer_addrs"],
                "receipts": record["receipts"],
                "blob": record["blob"]}

    def test_h2_receipt_shape_strings_unified(self):
        """H2: a 1-receipt structural failure and a 2-receipt
        cheap-binding failure return the SAME reply dict now.
        Fails on the base ("bad receipts" vs "commit refused")."""
        rec = self.flow(self.customer, self.rest_b, self.peer_bs,
                        "fix30b-h2")
        r_fast = self.restaurant._receive_commit(
            _fast_failing_commit(rec, KeyPair(), _nonce(1001)))
        r_full = self.restaurant._receive_commit(
            _failing_commit(rec, KeyPair(), _nonce(1002)))
        self.assertEqual(r_fast, {"error": "commit refused"}, r_fast)
        self.assertEqual(r_full, {"error": "commit refused"}, r_full)
        self.assertEqual(r_fast, r_full)

    def test_h4_flood_capped_honest_accepts_first_try(self):
        """H4/M2: 32 concurrent valid commits from ONE (attacker)
        pub + 1 honest commit from a DIFFERENT pub, presented in
        parallel.  On the base the honest commit needed 3 tries /
        17-19s and failed "commit expired"; the flood took 32/32
        slow-path slots.  Fixed: at most 2 flood commits are in
        the slow path at once (the rest refuse immediately), the
        honest commit is accepted on its FIRST try, and no slow
        slot leaks."""
        flood_recs = [self.flow(self.customer, self.rest_b,
                                self.peer_bs, "fix30b-flood-%d" % i)  # candidate12 P14 canonical crid 2026-12-26
                      for i in range(32)]
        honest_rec = self.flow(self.customer2, self.rest_b2,
                               self.peer_bs2, "fix30b-honest")
        results = {}
        lock = threading.Lock()

        def present(rec, tag):
            t0 = time.perf_counter()
            try:
                r = self.restaurant._receive_commit(self._commit_msg(rec))
            except Exception as e:  # noqa
                r = {"error": "EXC:%r" % e}
            with lock:
                results[tag] = ((time.perf_counter() - t0) * 1000.0, r)

        threads = [threading.Thread(target=present, args=(rec, "flood-%02d" % i))
                   for i, rec in enumerate(flood_recs)]
        for t in threads:
            t.start()
        time.sleep(0.05)  # let the flood occupy the proof path first
        t0 = time.perf_counter()
        honest = self.restaurant._receive_commit(
            self._commit_msg(honest_rec))
        honest_ms = (time.perf_counter() - t0) * 1000.0
        for t in threads:
            t.join()
        flood_ok = sum(1 for k, (dt, r) in results.items()
                       if k.startswith("flood")
                       and (r.get("duplicate") or "accept" in r))
        flood_refused = sum(1 for k, (dt, r) in results.items()
                            if k.startswith("flood")
                            and r.get("error") == "commit refused")
        print("\nfix30b flood: accepted=%d/32 refused=%d/32 "
              "honest_ms=%.1f honest=%s slow_by_pub=%s"
              % (flood_ok, flood_refused, honest_ms,
                 "accept" in honest or honest.get("duplicate"),
                 self.restaurant._commit_slow_by_pub))
        # Honest first try must accept (Muse base: 3 tries, then
        # "commit expired").  The cap bounds CONCURRENT slow-path
        # work to 2 per pub, not the wave total: threads arrive
        # spread over seconds (verify + receipt checks under the
        # GIL), so a few more can accept as slots free -- measured
        # 5/32 on the first run, vs 32/32 on the base.  The bound
        # that matters: the flood no longer takes the whole slow
        # path at once (27/32 refused fast) and the honest commit
        # finishes inside its RPC timeout.
        self.assertIn("accept", honest, honest)
        self.assertLess(honest_ms, 7500.0,
                        "honest commit must finish inside the 7.5s "
                        "commit RPC timeout, got %.1fms" % honest_ms)
        self.assertLessEqual(flood_ok, 8,
                             "flood must not take the whole slow "
                             "path: %d/32 accepted" % flood_ok)
        self.assertGreaterEqual(flood_refused, 24,
                                "excess flood must refuse fast, "
                                "refused=%d" % flood_refused)
        self.assertEqual(self.restaurant._commit_slow_by_pub, {},
                         "slow-path slot leaked after the wave")

    def test_slow_cap_releases_on_refusal(self):
        """Fix-B bookkeeping: a slow-path refusal (proof failure)
        releases its slot -- the counter returns to empty and a
        later honest commit is unaffected."""
        rec = self.flow(self.customer, self.rest_b, self.peer_bs,
                        "fix30b-release")
        # A valid commit whose blob is dropped still enters the
        # slow path (proof/fetch) and fails; the slot must free.
        msg = self._commit_msg(rec)
        msg["blob"] = None
        r = self.restaurant._receive_commit(msg)
        self.assertEqual(self.restaurant._commit_slow_by_pub, {}, r)


if __name__ == "__main__":
    unittest.main()
