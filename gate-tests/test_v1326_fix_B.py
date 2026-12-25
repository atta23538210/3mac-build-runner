#!/usr/bin/env python3
"""v13.26 fix-B regressions (attack round 6: D1 medium + R6-L3 low,
on v13.25-work, gate 505/505 green).

D1: `_probe_cache` evicted the OLDEST expiry first with no regard
for who filled it, so one flood -- 512 fresh keys via direct probes,
or 256 real orders from one customer -- evicted the honest entry
and the next honest burst re-probed live 64 times. Fix: the cache
is attributed fair-share (see PROBE_CACHE_* in v13.py): an
unattributed flood may hold at most 128 entries, one customer at
most 64, a flood's freshest entries displace each other, and an
entry that served a real ACCEPTED commit is promoted to a 300s
expiry at accept time.

R6-L3: the 16-distinct-commit concurrent burst failed from the
client (0/16 seeing the accept) although the cache collapsed
correctly -- a cold-cache stampede: all 16 commits missed the
empty cache at once and ran 64 live probes against the 2s rpc
timeout. Fix: singleflight around _probe_peer -- concurrent
probes for the same (peer_id, addr) share one live probe.

Each test below FAILS on v13.25 and PASSES on the fixed code:
- test_d1_honest_entry_survives_direct_probe_flood: the round-6
  D1 probe shape (512 fresh attacker keys, direct probes).
- test_d1_per_customer_quota_bounds_commit_flood: the D1b shape
  at the policy level (one customer flooding with distinct keys
  cannot hold more than 64 entries, and the honest entry survives
  512 of them); the live D1b shape (256 real orders) is proven by
  probes/d1b_fixB.py, not repeated here -- it takes ~4 minutes.
- test_r6l3_distinct_commit_burst_stable: the cold-cache 16x
  burst, twice in fresh worlds (one cold burst passes on v13.25
  only ~2/8 of the time; two independent cold bursts ~1/16).

Run: python3 -m unittest -v test_v1326_fix_B
"""
import copy
import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

import v13
from test_v13 import ORDER, make_world
from v13 import Phone


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class Fix26BTest(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s  # never leak a fake clock
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.peer_by_id = {p.peer_id: p for p in self.peers}
        self.extra = []

    def tearDown(self):
        v13.now_s = self._real_now_s
        for ph in self.extra:
            try:
                ph.stop()
            except Exception:
                pass
        for p in self.points:
            try:
                p.stop()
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

    def burst16(self, tag):
        """16 distinct orders, concurrent propagate; returns
        (n_accepted, seconds, orders_received)."""
        records = [self.flow(order("fixB-%s-%d" % (tag, i)))[1]
                   for i in range(16)]
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(
                lambda r: self.customer.propagate(r, retries=3,
                                                  backoff=0.05),
                records))
        dt = time.monotonic() - t0
        n_ok = sum(1 for r in results if r["state"] == "ACCEPTED")
        return n_ok, dt, len(self.restaurant.orders_received), records

    # -- D1: honest entry survives a 512-key direct-probe flood --
    def test_d1_honest_entry_survives_direct_probe_flood(self):
        """Round-6 D1 (medium), live shape: an honest order is
        accepted first (so its probe entry is attributed to the
        honest customer and promoted), then 512 fresh attacker
        keys probe directly in batches of 64. On v13.25 the
        honest entry is evicted (oldest-expiry-first eviction)
        and the honest burst after the flood degrades; here it
        must survive, and the burst after the flood must accept
        16/16."""
        _, rec = self.flow(order("fixB-d1-base"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        r0 = rec["receipts"][0]
        key0 = (r0["peer_id"], tuple(r0["addr"]))
        self.assertIn(key0, self.restaurant._probe_cache,
                      "honest entry must be cached after its accept")
        # The honest entry must be attributed to the honest
        # customer (not an unattributed flood entry).
        self.assertEqual(
            self.restaurant._probe_cache[key0][1],
            rec["commit"]["customer_pub"],
            self.restaurant._probe_cache[key0])

        n_ok = 0
        for batch in range(8):
            batch_phones = []
            for i in range(64):
                p = Phone("fixB-atkf-%d-%d" % (batch, i), "peer",
                          state_path=os.path.join(
                              self.tmp.name,
                              "atkf%d-%d.json" % (batch, i)))
                batch_phones.append(p)
                self.extra.append(p)
                rr = {"peer_id": p.peer_id, "pub": p.key.pub_b64,
                      "addr": list(p.addr)}
                if self.restaurant._probe_peer(
                        rr, addr_mode="simulation"):
                    n_ok += 1
            for p in batch_phones:
                try:
                    p.stop()
                except Exception:
                    pass
            self.extra = [p for p in self.extra
                          if p not in batch_phones]
        self.assertEqual(n_ok, 512, "flood probes must all succeed")
        self.assertLessEqual(len(self.restaurant._probe_cache), 512)
        self.assertIn(
            key0, self.restaurant._probe_cache,
            "D1: honest entry evicted by the 512-key flood")
        # The flood itself is bounded: unattributed entries may
        # hold at most PROBE_CACHE_UNATTRIBUTED_MAX slots.
        n_unattr = sum(
            1 for (_e, _o) in self.restaurant._probe_cache.values()
            if _o is None)
        self.assertLessEqual(
            n_unattr, v13.PROBE_CACHE_UNATTRIBUTED_MAX,
            "unattributed flood must be capped at %d entries"
            % v13.PROBE_CACHE_UNATTRIBUTED_MAX)

        n_burst, dt, n_orders, _ = self.burst16("after-flood")
        self.assertEqual(n_burst, 16,
                         "honest burst after flood must accept 16/16")
        self.assertEqual(n_orders, 17)  # baseline + burst

    # -- D1b shape at the policy level: per-customer quota -------
    def test_d1_per_customer_quota_bounds_commit_flood(self):
        """Round-6 D1b (medium), policy level: one customer
        flooding with distinct keys cannot hold more than
        PROBE_CACHE_PER_CUSTOMER_MAX entries, and the honest
        entry (another customer) survives 512 of them. The live
        D1b shape (256 real attacker orders) is proven by
        probes/d1b_fixB.py; this test pins the quota itself in
        seconds. Fails on v13.25 (no fair-share store at all)."""
        self.assertTrue(
            hasattr(self.restaurant, "_probe_cache_store_locked"),
            "fair-share probe-cache store missing (v13.25)")
        _, rec = self.flow(order("fixB-d1b-base"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        r0 = rec["receipts"][0]
        key0 = (r0["peer_id"], tuple(r0["addr"]))
        honest_pub = rec["commit"]["customer_pub"]
        attacker_pub = "f" * 64  # a distinct customer_pub
        for i in range(512):
            self.restaurant._probe_cache_store_locked(
                ("atk-%04d" % i, ("127.0.0.1", 40000 + i)),
                attacker_pub)
        cache = self.restaurant._probe_cache
        self.assertIn(key0, cache,
                      "D1b: honest entry evicted by one customer's "
                      "512-entry flood")
        n_atk = sum(1 for (_e, _o) in cache.values()
                    if _o == attacker_pub)
        self.assertLessEqual(
            n_atk, v13.PROBE_CACHE_PER_CUSTOMER_MAX,
            "one customer must hold at most %d entries"
            % v13.PROBE_CACHE_PER_CUSTOMER_MAX)
        self.assertLessEqual(len(cache), v13.PROBE_CACHE_MAX)
        # The honest entry keeps its attribution and its promoted
        # (300s) expiry: it must still be live, not merely present
        # as a stale key.
        self.assertEqual(cache[key0][1], honest_pub)
        self.assertGreater(cache[key0][0],
                           time.monotonic() + 60,
                           "honest entry must carry the served "
                           "promotion, not the 10s default TTL")

    # -- R6-L3: cold-cache 16x distinct burst, stable ------------
    def test_r6l3_distinct_commit_burst_stable(self):
        """Round-6 R6-L3 (low): the 16-distinct-commit concurrent
        burst on a COLD cache must accept 16/16 -- twice, in two
        fresh worlds. On v13.25 a single cold burst passes only
        ~2/8 of the time (0/16 client-accepted, replies lost past
        the 2s rpc timeout although the restaurant executed all
        16); two independent cold bursts pass ~1/16. The cache
        must still collapse to one entry per distinct receipt
        peer actually used (the old regression's deterministic
        check, kept)."""
        for run in range(2):
            if run == 1:
                # Fresh world: a second genuinely cold cache, not
                # a warm-cache re-run.
                self.tearDown()
                self.setUp()
            n_ok, dt, n_orders, records = self.burst16(
                "cold-%d" % run)
            self.assertEqual(
                n_ok, 16,
                "R6-L3 run %d: cold-cache burst accepted %d/16 "
                "in %.2fs (orders=%d)" % (run, n_ok, dt, n_orders))
            self.assertEqual(n_orders, 16)
            used = {(r["peer_id"], tuple(r["addr"]))
                    for rec in records for r in rec["receipts"]}
            self.assertEqual(set(self.restaurant._probe_cache), used,
                             self.restaurant._probe_cache)


if __name__ == "__main__":
    unittest.main(verbosity=2)
