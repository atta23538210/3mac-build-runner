#!/usr/bin/env python3
"""v13.22 fix group D: L5 (outbox compaction follows a symlink),
L9 (stop() ignores in-flight client-thread saves), L7 (double-accept
of the same nonce after the 7-day retention horizon).

Each discriminating test fails on v13.21-work and passes on the fixed
scratch copy; guard tests pass on both and pin behaviour the fixes
must not change (normal compaction, the 5s stop bound, the quote
path, the raised caps of v13.21-fix8).

Run: python3 -m unittest -v test_v1322_fix_D
"""
import copy
import os
import stat
import tempfile
import threading
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import MAX_ACCEPTED, MAX_CLIENT_REVISIONS, Phone, now_s

REAL_NOW = v13.now_s


def _order(crid, rest_peer_id, total=9000, quote=None):
    o = {"restaurant": rest_peer_id,
         "items": copy.deepcopy(ORDER["items"]),
         "address": ORDER["address"],
         "total_piasters": total,
         "client_request_id": crid}
    if quote is not None:
        o["quote"] = quote
    return o


class _World(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)

    def tearDown(self):
        v13.now_s = REAL_NOW
        for p in self.points:
            try:
                p.stop()
            except Exception:
                pass
        for ph in [self.restaurant, self.customer, *self.peers,
                   *getattr(self, "extra", [])]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def _full_flow(self, crid, rest_b=None, peer_bs=None):
        """Honest prepare -> confirm -> propagate for one crid.
        Returns (record, propagate-result)."""
        rest_b = rest_b if rest_b is not None else self.rest_b
        peer_bs = peer_bs if peer_bs is not None else self.peer_bs
        o = _order(crid, rest_b["peer_id"])
        prep = self.customer.prepare(o, rest_b, peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return rec, self.customer.propagate(rec)

    def _reannounce(self, restaurant=None):
        """Re-announce + re-discover under the current (fake) clock;
        returns (rest_b, peer_bs)."""
        restaurant = restaurant if restaurant is not None \
            else self.restaurant
        for ph in [restaurant, *self.peers]:
            ph.announce(self.points, "beni-suef")
        beacons = self.customer.discover(self.points, "beni-suef")
        rest_b = next(b for b in beacons if b["role"] == "restaurant")
        peer_bs = [b for b in beacons if b["role"] == "peer"]
        return rest_b, peer_bs

    def _jump(self, seconds):
        v13.now_s = lambda: REAL_NOW() + seconds


class L5Test(_World):
    def _junk_outbox(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, ORDER)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        with open(self.outbox, "ab") as fh:
            for _ in range(5):
                fh.write(b"x" * 500 + b"\n")
        return rec

    def _compact_with_small_threshold(self):
        old = v13._OUTBOX_COMPACT_AT
        v13._OUTBOX_COMPACT_AT = 100
        try:
            return self.customer.compact_outbox()
        finally:
            v13._OUTBOX_COMPACT_AT = old

    def test_l5_symlink_tmp_refused(self):
        rec = self._junk_outbox()
        victim = os.path.join(self.tmp.name, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("VICTIM-DATA")
        os.symlink(victim, self.outbox + ".compact-tmp")
        # pre-fix: True, victim clobbered with 4,072 bytes of JSON,
        # outbox replaced by the symlink itself (later opens ELOOP).
        self.assertFalse(self._compact_with_small_threshold())
        with open(victim, "rb") as fh:
            self.assertEqual(fh.read(), b"VICTIM-DATA")
        self.assertFalse(os.path.islink(self.outbox))
        loaded = self.customer._load_outbox_unlocked()
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["commit"]["nonce"],
                         rec["commit"]["nonce"])

    def test_l5_tmp_created_0600(self):
        self._junk_outbox()
        seen = {}
        real_replace = os.replace

        def spy_replace(src, dst):
            seen["tmp_mode"] = stat.S_IMODE(os.stat(src).st_mode)
            return real_replace(src, dst)

        os.replace = spy_replace
        try:
            self.assertTrue(self._compact_with_small_threshold())
        finally:
            os.replace = real_replace
        # pre-fix: open(tmp, "wb") created 0660 here (0666 & ~umask).
        self.assertEqual(seen.get("tmp_mode"), 0o600)

    def test_l5_normal_compaction_still_works(self):
        rec = self._junk_outbox()
        self.assertTrue(self._compact_with_small_threshold())
        loaded = self.customer._load_outbox_unlocked()
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["commit"]["nonce"],
                         rec["commit"]["nonce"])
        self.assertLess(os.path.getsize(self.outbox), 4096)
        order2 = dict(ORDER, client_request_id="v1322-fixD-l5")
        order2["restaurant"] = self.rest_b["peer_id"]
        prep2 = self.customer.prepare(order2, self.rest_b, self.peer_bs)
        rec2 = self.customer.confirm(prep2, order2)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)

    def test_l5_stale_regular_tmp_reused(self):
        self._junk_outbox()
        with open(self.outbox + ".compact-tmp", "w") as fh:
            fh.write("stale junk from a crashed compaction")
        # a stale REGULAR tmp must not wedge compaction forever.
        self.assertTrue(self._compact_with_small_threshold())
        self.assertEqual(len(self.customer._load_outbox_unlocked()), 1)


class L9Test(_World):
    def _slow_customer_save(self, seconds):
        """Slow the customer's _save_state from inside (its final
        dir fsync) once; returns (started_event, ended_list)."""
        real_fsync_dir = v13._fsync_dir_strict
        started = threading.Event()
        ended = []
        done = []

        def slow(path):
            if path == self.customer.state_path and not done:
                done.append(True)
                started.set()
                time.sleep(seconds)
                ended.append(time.monotonic())
            return real_fsync_dir(path)

        v13._fsync_dir_strict = slow
        return started, ended, real_fsync_dir

    def test_l9_stop_waits_for_client_thread_save(self):
        started, ended, real_fsync_dir = self._slow_customer_save(1.5)
        order = _order("l9-d-1", self.rest_b["peer_id"])
        result = {}
        t = threading.Thread(
            target=lambda: result.setdefault(
                "r", self.customer.prepare(order, self.rest_b,
                                           self.peer_bs)))
        try:
            t.start()
            self.assertTrue(started.wait(timeout=10),
                            "customer save never started")
            t0 = time.monotonic()
            self.customer.stop()
            t1 = time.monotonic()
            # pre-fix: stop() returned after ~0.000s while the save
            # was still sleeping, finishing ~1.5s later.
            self.assertGreaterEqual(t1 - t0, 1.0,
                                    "stop() returned before the save")
            self.assertTrue(ended and ended[0] <= t1,
                            "save ended after stop() returned")
        finally:
            v13._fsync_dir_strict = real_fsync_dir
            t.join(timeout=15)
        self.assertFalse(t.is_alive())

    def test_l9_stop_bounded_at_5s(self):
        started, ended, real_fsync_dir = self._slow_customer_save(8.0)
        order = _order("l9-d-2", self.rest_b["peer_id"])
        result = {}
        t = threading.Thread(
            target=lambda: result.setdefault(
                "r", self.customer.prepare(order, self.rest_b,
                                           self.peer_bs)))
        try:
            t.start()
            self.assertTrue(started.wait(timeout=10),
                            "customer save never started")
            t0 = time.monotonic()
            self.customer.stop()
            t1 = time.monotonic()
            dur = t1 - t0
            # the wait shares the 5s bound of the handler wait:
            # stop() must return at ~5s, never hang, even though
            # the save still has ~3s to run.
            self.assertGreaterEqual(dur, 4.0)
            self.assertLess(dur, 7.0)
            self.assertFalse(ended, "save finished before the bound")
        finally:
            v13._fsync_dir_strict = real_fsync_dir
            t.join(timeout=15)
        self.assertFalse(t.is_alive())


class L7Test(_World):
    def test_l7_old_accept_pruned_at_load(self):
        rec, res = self._full_flow("c3b-1")
        self.assertEqual(res.get("state"), "ACCEPTED", res)
        nonce = rec["commit"]["nonce"]
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertIn(nonce, self.restaurant.accepted)
        # 7 days + 1h pass; the restaurant restarts under the new
        # clock and reloads its durable state.
        self._jump(7 * 86400 + 3600)
        key, sp = self.restaurant.key, self.restaurant.state_path
        self.restaurant.stop()
        self.extra = []
        restarted = Phone("restaurant-1", "restaurant", key=key,
                          state_path=sp)
        self.extra.append(restarted)
        self.restaurant = restarted
        # pre-fix: the 7-day-old record loaded fine (idx 1).
        self.assertNotIn(nonce, restarted.accepted)
        self.assertEqual(len(restarted.accepted), 0)
        # the executed order itself is retained, and the phone
        # still serves new orders.
        self.assertEqual(len(restarted.orders_received), 1)

    def test_l7_no_double_accept_no_restart(self):
        rec, res = self._full_flow("c3b-1")
        self.assertEqual(res.get("state"), "ACCEPTED", res)
        self._jump(7 * 86400 + 3600)
        rest_b, peer_bs = self._reannounce()
        # pure replay while the record lives: duplicate, no new order.
        _, res2 = self._full_flow("c3b-1", rest_b, peer_bs)
        self.assertEqual(res2.get("state"), "ACCEPTED", res2)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        # an intervening new order evicts the old record from the
        # in-memory index (finalize prune) ...
        _, res3 = self._full_flow("c3b-2", rest_b, peer_bs)
        self.assertEqual(res3.get("state"), "ACCEPTED", res3)
        self.assertEqual(len(self.restaurant.orders_received), 2)
        self.assertEqual(len(self.restaurant.accepted), 1)
        # ... then replaying the first order must NOT execute again.
        # pre-fix: ACCEPTED, orders 3, [c3b-1, c3b-2, c3b-1].
        _, res4 = self._full_flow("c3b-1", rest_b, peer_bs)
        self.assertNotEqual(res4.get("state"), "ACCEPTED", res4)
        self.assertEqual(len(self.restaurant.orders_received), 2)
        self.assertEqual(
            [o.get("client_request_id")
             for o in self.restaurant.orders_received],
            ["c3b-1", "c3b-2"])

    def test_l7_no_double_accept_after_restart(self):
        rec, res = self._full_flow("c3b-1")
        self.assertEqual(res.get("state"), "ACCEPTED", res)
        self._jump(7 * 86400 + 3600)
        key, sp = self.restaurant.key, self.restaurant.state_path
        self.restaurant.stop()
        self.extra = []
        restarted = Phone("restaurant-1", "restaurant", key=key,
                          state_path=sp)
        self.extra.append(restarted)
        self.restaurant = restarted
        self.assertEqual(len(restarted.accepted), 0)
        rest_b, peer_bs = self._reannounce(restarted)
        # record pruned at load: replay must not execute again.
        # pre-fix: ACCEPTED as new, orders 2 ([c3b-1, c3b-1]).
        _, res2 = self._full_flow("c3b-1", rest_b, peer_bs)
        self.assertNotEqual(res2.get("state"), "ACCEPTED", res2)
        self.assertEqual(len(restarted.orders_received), 1)
        _, res3 = self._full_flow("c3b-2", rest_b, peer_bs)
        self.assertEqual(res3.get("state"), "ACCEPTED", res3)
        self.assertEqual(len(restarted.orders_received), 2)
        _, res4 = self._full_flow("c3b-1", rest_b, peer_bs)
        self.assertNotEqual(res4.get("state"), "ACCEPTED", res4)
        self.assertEqual(len(restarted.orders_received), 2)
        self.assertEqual(
            [o.get("client_request_id")
             for o in restarted.orders_received],
            ["c3b-1", "c3b-2"])

    def test_l7_recent_accept_survives_load(self):
        rec, res = self._full_flow("c3b-1")
        self.assertEqual(res.get("state"), "ACCEPTED", res)
        nonce = rec["commit"]["nonce"]
        # only 1 day passes: the record is inside the horizon and
        # must still load (guards against over-aggressive pruning).
        self._jump(86400)
        key, sp = self.restaurant.key, self.restaurant.state_path
        self.restaurant.stop()
        self.extra = []
        restarted = Phone("restaurant-1", "restaurant", key=key,
                          state_path=sp)
        self.extra.append(restarted)
        self.restaurant = restarted
        self.assertIn(nonce, restarted.accepted)
        self.assertEqual(len(restarted.orders_received), 1)
        # (No replay assertion here: at +1 day the customer's
        # confirmed marker is still live, so confirm returns the
        # saved record pointing at the pre-restart address --
        # pre-existing client-side idempotency, out of scope.)

    def test_l7_day0_quote_still_refused_after_7d(self):
        # control: timed (quote) orders are unaffected by the
        # accepted-record prune -- re-preparing with a day-0 quote
        # after 7 days stays refused (ValueError), as in the report.
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=0, discount_piasters=9000,
            ttl=900, address=ORDER["address"])
        self.assertEqual(quote["total_piasters"], 0)
        self._jump(7 * 86400)
        rest_b, peer_bs = self._reannounce()
        o = _order("c3b-quote", rest_b["peer_id"], total=0, quote=quote)
        with self.assertRaises(ValueError):
            self.customer.prepare(o, rest_b, peer_bs)

    def test_l7_fix8_caps_intact(self):
        self.assertEqual(MAX_ACCEPTED, 65536)
        self.assertEqual(MAX_CLIENT_REVISIONS, 4096)


if __name__ == "__main__":
    unittest.main()
