#!/usr/bin/env python3
"""v13.27 fix B regressions (attack round 7, R7-M2 medium):
_rebuild of the executed sidecar after a path migration wrote a
STALE summary anchor, bricking the phone.

Root cause: _save_state_inner computed the state's executed
summary (sidecar_sha / sidecar_records) from the OLD sidecar
before _flush_executed_sidecar, while a rebuild packed the index
SORTED by (ts, digest) -- but the normal append path writes
records in INSERTION order.  Whenever sort order differed from
insertion order (same-second accept ts ties, or a clock step
backwards), the first `sidecar_records` records of the rebuilt
sidecar no longer hashed to the anchored sha, and the next load
failed closed with "sidecar hash mismatch" (_state_corrupt,
executed=0).  A parallel burst of 8 accepts (only 2 distinct
accept ts values) bricked the same way, and deleting the sidecar
afterwards could not recover a phone past EXECUTED_TAIL_KEEP
(1024) digests, because the tail only bridges 1024.

Fix: (1) _pack_executed packs in insertion order, so a rebuild
reproduces the append order byte-for-byte and the pre-flush
anchor stays a valid prefix across the flush; (2) after a
rebuild flush, _save_state_inner re-anchors the state file to
the post-flush sidecar (new generation -- the tombstone keeps
one hash per generation), so the completed save is exact;
(3) a RUNNING phone whose sidecar file vanished rebuilds it
whole from its authoritative in-memory index on the next save
instead of refusing -- that is the recovery path past 1024,
since a fresh process can only rebuild <=1024 from the tail.

Tests b1/b2/b3/b5 FAIL on v13.27 (the un-fixed code); b4/b6
pin properties that must NOT change (the load-time guard still
fails closed on a missing sidecar past the tail, and a normal
append save still costs exactly one generation).

Run: python3 -m unittest -v test_v1327_fix_B
"""
import copy
import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (EXECUTED_TAIL_KEEP, Phone, _executed_sidecar_path,
                 now_s)

_HERE = os.path.dirname(os.path.abspath(__file__))


def load_json(path):
    with open(path) as fh:
        return json.load(fh)


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class Fix27BTest(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s  # never leak a fake clock
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
        v13.now_s = self._real_now_s
        for p in self.points + self.extra:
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

    def _fill(self, phone, n, ts_start=5000, prefix="b-fill"):
        """Record n digests with DECREASING ts (insertion order
        is the reverse of sort order), no saves in between unless
        the caller saves."""
        for i in range(n):
            phone._executed_record("%s-%06d" % (prefix, i),
                                   "%032x" % i, ts_start - i)

    def _migrate(self, phone, name="migrated.json"):
        new_state = os.path.join(self.tmp.name, name)
        phone.state_path = new_state
        phone._save_state()
        return new_state

    def _reload(self, label, state_path, key):
        r = Phone(label, "restaurant", state_path=state_path, key=key)
        self.extra.append(r)
        return r

    # -- R7-M2 (1): deterministic unsorted-ts migration ---------
    def test_b1_migration_with_unsorted_ts_reloads_clean(self):
        """R7-M2 deterministic proof: two digests recorded ts 200
        then 100 (sorted != insertion), saved, then the state
        path migrated and saved.  The reload must be clean with
        both digests, and the state's anchor must equal the hash
        of the rebuilt sidecar bytes exactly.  Fails on v13.27:
        RELOAD _state_corrupt=True, executed=0 (anchored sha
        559c0981... vs actual sidecar sha 75530022... in the
        attack report).  A second migration back must stay clean
        too (the re-anchor must compose)."""
        pub = self.restaurant.key.pub_b64
        self.restaurant._executed_record(pub, "11" * 16, 200)
        self.restaurant._save_state()
        self.restaurant._executed_record(pub, "22" * 16, 100)
        self.restaurant._save_state()
        sp = self._migrate(self.restaurant, "b1-migrated.json")
        state = load_json(sp)
        sidecar = open(sp + ".executed", "rb").read()
        self.assertEqual(
            state["executed"]["sidecar_sha"],
            hashlib.sha256(sidecar).hexdigest(),
            "anchor must describe the rebuilt sidecar bytes")
        self.assertEqual(state["executed"]["sidecar_records"],
                         len(sidecar) // 40)
        self.assertEqual(state["executed"]["count"], 2)
        r2 = self._reload("b1-reload", sp, self.restaurant.key)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 2)
        # migrate back to a third path: still clean.
        sp2 = self._migrate(r2, "b1-back.json")
        r3 = self._reload("b1-reload2", sp2, self.restaurant.key)
        self.assertFalse(r3._state_corrupt)
        self.assertEqual(len(r3._executed), 2)

    def test_b1b_sorted_control_still_clean(self):
        """Control for b1: ts 100 then 200 (sorted == insertion)
        migrates cleanly -- it did on v13.27 too; a fix that
        only special-cased the sorted order would pass b1 by
        accident, this pins the control."""
        pub = self.restaurant.key.pub_b64
        self.restaurant._executed_record(pub, "11" * 16, 100)
        self.restaurant._save_state()
        self.restaurant._executed_record(pub, "22" * 16, 200)
        self.restaurant._save_state()
        sp = self._migrate(self.restaurant, "b1b-migrated.json")
        r2 = self._reload("b1b-reload", sp, self.restaurant.key)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 2)

    # -- R7-M2 (1): real parallel burst then migration ----------
    def test_b2_parallel_burst_then_migration_reloads_clean(self):
        """R7-M2 live proof: 8 real orders propagated in
        parallel (only 2 distinct accept ts values across the
        8 accepts), then a path migration.  The reload must be
        clean with all 8 digests and all 8 orders, and a fresh
        order must still commit afterwards.  Fails on v13.27:
        RELOAD corrupt=True, executed=0."""
        recs = []
        for i in range(8):
            o = order("b2-burst-%d" % i)
            prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            rec = self.customer.confirm(prep, o)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
            recs.append(rec)
        results = [None] * 8

        def go(i):
            results[i] = self.customer.propagate(recs[i])

        ths = [threading.Thread(target=go, args=(i,)) for i in range(8)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        self.assertEqual([r["state"] for r in results],
                         ["ACCEPTED"] * 8, results)
        self.assertLess(len(set(self.restaurant._executed.values())),
                        8, "burst must share accept seconds (at "
                        "least one same-second tie), as in the "
                        "attack report")
        sp = self._migrate(self.restaurant, "b2-migrated.json")
        r2 = self._reload("b2-reload", sp, self.restaurant.key)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 8)
        self.assertEqual(len(r2.orders_received), 8)

    # -- R7-M2 (2): live-phone recovery past 1024 ---------------
    def test_b3_live_phone_recovers_past_1024_after_sidecar_delete(self):
        """R7-M2 recovery: 1100 digests with decreasing ts,
        saved, then the sidecar file is deleted while the phone
        is still RUNNING.  The next save on the live phone must
        rebuild the sidecar whole from the in-memory index (not
        refuse), and a reload must then be clean with all 1100
        digests.  Fails on v13.27: the save raises OSError
        'executed sidecar missing: refusing to save', and no
        fresh-process recovery exists past the 1024 tail."""
        self._fill(self.restaurant, 1100, ts_start=5000)
        self.restaurant._save_state()
        sp = self.restaurant.state_path
        sc = _executed_sidecar_path(sp)
        self.assertEqual(os.path.getsize(sc), 1100 * 40)
        os.unlink(sc)
        self.restaurant._save_state()  # must heal, not refuse
        self.assertTrue(os.path.lexists(sc))
        self.assertEqual(os.path.getsize(sc), 1100 * 40)
        state = load_json(sp)
        self.assertEqual(state["executed"]["count"], 1100)
        self.assertEqual(
            state["executed"]["sidecar_sha"],
            hashlib.sha256(open(sc, "rb").read()).hexdigest())
        r2 = self._reload("b3-reload", sp, self.restaurant.key)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 1100)

    # -- R7-M2 (2): the load-time guard must NOT move -----------
    def test_b4_fresh_load_missing_sidecar_past_tail_still_fails_closed(self):
        """Guard pin (passes on v13.27 too, by design): a FRESH
        process loading a state whose sidecar is gone and whose
        count (1100) exceeds the tail (1024) must still fail
        closed -- the tail cannot conjure the missing 76
        digests, and a forged summary must not be believed.
        The recovery in b3 works only because the live phone's
        memory still holds the full set; nothing here weakens
        the fresh-load count check."""
        self._fill(self.restaurant, 1100, ts_start=5000)
        self.restaurant._save_state()
        sp = self.restaurant.state_path
        os.unlink(_executed_sidecar_path(sp))
        r2 = self._reload("b4-reload", sp, self.restaurant.key)
        self.assertTrue(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 0)

    # -- R7-M2 (1): pending unsorted records at migration -------
    def test_b5_migration_with_pending_unsorted_records(self):
        """One digest saved (so the state anchors a real
        sidecar), then 4 more recorded with decreasing ts and
        NO intermediate save (all pending), then migration.
        The reload must be clean with all 5 digests.  Fails on
        v13.27: the rebuilt sidecar is sorted, so its first
        anchored record hashes differently from the anchor."""
        pub = self.restaurant.key.pub_b64
        self.restaurant._executed_record(pub, "aa" * 16, 900)
        self.restaurant._save_state()
        for i, ts in enumerate((800, 700, 600, 500)):
            self.restaurant._executed_record(
                pub, ("%02x" % (0xB0 + i)) * 16, ts)
        self.assertEqual(len(self.restaurant._executed_pending), 4)
        sp = self._migrate(self.restaurant, "b5-migrated.json")
        state = load_json(sp)
        self.assertEqual(
            state["executed"]["sidecar_sha"],
            hashlib.sha256(
                open(sp + ".executed", "rb").read()).hexdigest())
        r2 = self._reload("b5-reload", sp, self.restaurant.key)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 5)

    # -- D4 pinned: a normal append save costs one generation ---
    def test_b6_normal_append_save_costs_one_generation(self):
        """Pin: the re-anchor must fire ONLY on a rebuild, never
        on the per-accept append path (D4: steady save stays one
        small state rewrite).  One new digest + save must bump
        the generation by exactly 1 and leave the sidecar one
        record longer.  Passes on v13.27 too."""
        self.restaurant._executed_record("b6-cust", "%032x" % 7,
                                         now_s())
        self.restaurant._save_state()
        gen0 = self.restaurant._state_generation
        sc = _executed_sidecar_path(self.restaurant.state_path)
        size0 = os.path.getsize(sc)
        self.restaurant._executed_record("b6-cust", "%032x" % 8,
                                         now_s())
        self.restaurant._save_state()
        self.assertEqual(self.restaurant._state_generation, gen0 + 1)
        self.assertEqual(os.path.getsize(sc), size0 + 40)
        r2 = self._reload("b6-reload", self.restaurant.state_path,
                          self.restaurant.key)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 2)

    # -- pin: a fresh phone's first save costs one generation ----
    def test_b7_first_save_costs_one_generation(self):
        """Pin: the re-anchor must NOT fire when the pre-flush
        anchor is None (first save, legacy migration, tail
        rebuild) -- the loader already skips a None anchor, so
        there is nothing stale to fix, and the save must cost
        exactly one generation (test_v1322_fix_E1 L6/L8a pin
        generation counts across phones).  Passes on v13.27
        too."""
        import tempfile as _tf
        tmp = _tf.mkdtemp()
        sp = os.path.join(tmp, "b7.json")
        ph = Phone("b7-fresh", "restaurant", state_path=sp)
        self.extra.append(ph)
        self.assertEqual(ph._state_generation, 0)
        ph._executed_record(ph.key.pub_b64, "33" * 16, 300)
        ph._save_state()
        self.assertEqual(ph._state_generation, 1)
        r2 = self._reload("b7-reload", sp, ph.key)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 1)


if __name__ == "__main__":
    unittest.main()
