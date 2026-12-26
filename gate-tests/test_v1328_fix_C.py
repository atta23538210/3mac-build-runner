#!/usr/bin/env python3
"""v13.28 fix-C regressions: attack round 8, retention/time family.

* R8-M7 (MEDIUM, documented residual re-measured): two colluding
  peers revive a quote expired 350s ago by backdating store_ts to
  now-359 (inside the 360s store gap).  Fix: a NEW acceptance must
  arrive within QUOTE_EXPIRY_ARRIVAL_GRACE (120s at v13.28,
  narrowed to 100s at v13.29-fix C) of the signed quote's expiry
  (finalize gate; duplicates never re-judged).  Definition pinned
  at v13.29: arrival - quote.expiry <= GRACE accepts, > GRACE
  refuses.  The v13.28 report's "refused from E=120" measured E
  nominally (prepare took ~1s, so true gap was ~121); the exact-E
  attack-9 probe measured E=120 accepted / E=121 refused under
  the 120 gate.  Measured new boundary (v13.29, exact E): revival
  works up to E=100s past expiry, refused from E=101s.
  Residual, stated honestly: quotes expired up to 100s ago can
  still be revived by two colluding peers; full closure still
  needs a signed device registry (same open decision as R5-M2
  variant B).  The 360s store gap itself is NOT tightened: it is
  the honest envelope for a 300s peer lag + 60s arrival skew.
* R8-M8 (MEDIUM): ghost accept -- an order evicted from the 256
  retention stayed ACCEPTED forever while absent from `orders`
  (re-presentation returned the cached duplicate with save_calls=0,
  across restarts).  Fix: re-presentations rehydrate the evicted
  order into orders_received (byte-identical, same nonce/crid) and
  save, with rollback on any save failure (including BaseException)
  so memory and disk never diverge.  NOTE: this deliberately
  reverses the round-4 N-B3 rule ("the evicted order must NOT come
  back", test_v1323_fix_B.py::test_n_b3_rehydrate_does_not_requeue_
  evicted_order and test_d_m1_replay_no_restart_no_requeue_no_fresh_
  accept) -- those two assertions pin the ghost behaviour; the
  executed index remains the exactly-once guard (no fresh accept
  is ever minted for the nonce), and the re-appended order is the
  SAME order visible again, not a second execution.  The tests are
  NOT deleted; their assertions need updating at merge (see the
  round-9 worker-C report).
* R8-L2 (LOW): a prepare under a +3600s clock jump poisoned its
  crid until the clock caught up (~3700s): the peer kept the
  jumped stored expiry (max(old, new)), so a fresh re-store after
  the return minted a receipt with a current store_ts but a
  future expiry (span 7200s > STORE_TTL + CLOCK_SKEW), which
  _receipt_valid refuses.  Fix (peer side, _store_impl): when the
  fresh store's expiry is EARLIER than the stored one (clock moved
  backward), re-anchor the stored expiry to the fresh expiry (a
  full STORE_TTL from the latest store) and force the save.
  The jumped receipts themselves are still refused at confirm.
* R8-L4 (LOW): 4097 future-dated seen entries (or 129 for one key)
  made the next load corrupt, because the quarantine did not count
  in the live fullness check.  Fix: quarantined entries count in
  the live fetch/proof fullness checks, and the load drops excess
  QUARANTINED entries (largest-ts first; live entries are never
  dropped) instead of going corrupt.  Side finding (measured here,
  unreported in round 8): the round-8 b2 reload was itself
  corrupt=True -- the same customer key held 130 entries (128
  quarantined + 1 fetch-back + 1 victim fetch), over the per-key
  128, and the journal load failed closed while leaving the
  state-file sets assigned (so the printed 128 hid the corrupt
  flag).  This fix loads that state healthy (126 quarantined +
  2 live = 128 per key, corrupt=False).
  Open question from round 8, answered here: after the clock
  catches up, the quarantine self-heals (entries fold back into
  the live window, then age out).

Run: PYTHONDONTWRITEBYTECODE=1 python3 -u -m unittest -v test_v1328_fix_C
"""
import copy
import os
import sys
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, Phone, KeyPair,
                 canonical, now_s, rpc, sha256_hex, sign_body)

REAL_NOW = v13.now_s


class FakeClock:
    def __init__(self, off):
        self.off = off
        self.real = v13.now_s

    def __enter__(self):
        real = self.real
        v13.now_s = lambda: real() + self.off
        return self

    def __exit__(self, *a):
        v13.now_s = self.real
        return False


class World(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.peer_by_id = {p.peer_id: p for p in self.peers}
        self.extra = []
        self.rest2 = None
        self._extra_points = []

    def tearDown(self):
        v13.now_s = self._real_now_s
        for p in self.points:
            try:
                p.stop()
            except Exception:
                pass
        for p in self._extra_points:
            try:
                p.stop()
            except Exception:
                pass
        phones = [self.restaurant, self.customer, *self.peers,
                  *self.extra]
        if self.rest2 is not None:
            phones.append(self.rest2)
        for ph in phones:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def _jump(self, seconds):
        v13.now_s = lambda: REAL_NOW() + seconds

    def _reannounce(self, restaurant=None, customer=None):
        restaurant = restaurant if restaurant is not None \
            else self.restaurant
        customer = customer if customer is not None else self.customer
        for ph in [restaurant, *self.peers]:
            ph.announce(self.points, "beni-suef")
        beacons = customer.discover(self.points, "beni-suef")
        rest_b = next(b for b in beacons if b["role"] == "restaurant")
        peer_bs = [b for b in beacons if b["role"] == "peer"]
        return rest_b, peer_bs

    def _quoted_order(self, crid, ttl=60):
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=2500, discount_piasters=0,
            ttl=ttl, address=ORDER["address"])
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": quote["total_piasters"],
                "quote": quote}, quote

    def _prepared_quoted(self, crid):
        o, quote = self._quoted_order(crid, ttl=60)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return o, quote, rec

    def _full_flow(self, crid):
        o = copy.deepcopy(ORDER)
        o["client_request_id"] = crid
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        done = self.customer.propagate(rec)
        return o, prep, rec, done


# ---------------------------------------------------------------- M7
class M7RevivalBound(World):
    def _attack_at_E(self, E, crid):
        """Backdate both receipts so live_at sits 5s before quote
        expiry (gap=E+5, inside the 360 store gap for E<=355),
        fresh commit ts.  E is EXACT here (v13.29-fix C): the
        clock is set to quote.expiry + E, not jumped E+60 from a
        prepare that takes seconds on a loaded machine (the old
        nominal jump made the true gap E, E+1 or E+2 depending on
        prepare duration, which flipped the E=100 boundary test
        when the grace narrowed 120 -> 100).  Returns True iff
        ACCEPTED."""
        o, quote, rec = self._prepared_quoted(crid)
        qexp = quote["expiry"]
        v13.now_s = lambda: qexp + E  # now == quote expiry + E
        jumped = v13.now_s()
        live_at = jumped - E - 5
        receipts = []
        for r in rec["receipts"]:
            body = {k: v for k, v in r.items() if k != "sig"}
            body["store_ts"] = live_at
            body["expiry"] = live_at + 3600
            body["sig"] = sign_body(self.peer_by_id[r["peer_id"]].key,
                                    body)
            receipts.append(body)
        commit = dict(rec["commit"])
        commit["ts"] = jumped
        commit["expiry"] = jumped + COMMIT_MAX_AGE
        commit.pop("sig", None)
        commit["sig"] = sign_body(self.customer.key, commit)
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": commit, "peer_addrs": rec["peer_addrs"],
               "receipts": receipts, "blob": rec["blob"]}
        reply = rpc(tuple(self.rest_b["addr"]), msg, timeout=7.0,
                    addr_mode="simulation")
        return "accept" in reply, reply

    def test_m7_attack_359_now_refused(self):
        """R8-M7, the round-8 proof: quote expired 350s ago,
        store_ts backdated to now-359.  Was ACCEPTED; now refused."""
        o, quote, rec = self._prepared_quoted("c9-m7-attack")
        self._jump(410)
        jumped = v13.now_s()
        receipts = []
        for r in rec["receipts"]:
            body = {k: v for k, v in r.items() if k != "sig"}
            body["store_ts"] = jumped - 359
            body["expiry"] = jumped - 359 + 3600
            body["sig"] = sign_body(self.peer_by_id[r["peer_id"]].key,
                                    body)
            receipts.append(body)
        commit = dict(rec["commit"])
        commit["ts"] = jumped
        commit["expiry"] = jumped + COMMIT_MAX_AGE
        commit.pop("sig", None)
        commit["sig"] = sign_body(self.customer.key, commit)
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": commit, "peer_addrs": rec["peer_addrs"],
               "receipts": receipts, "blob": rec["blob"]}
        reply = rpc(tuple(self.rest_b["addr"]), msg, timeout=7.0,
                    addr_mode="simulation")
        print("\n[M7-359 reply=%s orders=%d]"
              % (reply.get("error", "ACCEPTED"),
                 len(self.restaurant.orders_received)), flush=True)
        self.assertNotIn("accept", reply, reply)
        self.assertEqual(reply.get("error"), "commit expired", reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_m7_attack_via_fetch_path_now_refused(self):
        """Same revival without the direct blob (restaurant must
        fetch the ciphertext from the peers)."""
        o, quote, rec = self._prepared_quoted("c9-m7-fetch")
        self._jump(410)
        jumped = v13.now_s()
        receipts = []
        for r in rec["receipts"]:
            body = {k: v for k, v in r.items() if k != "sig"}
            body["store_ts"] = jumped - 355
            body["expiry"] = jumped - 355 + 3600
            body["sig"] = sign_body(self.peer_by_id[r["peer_id"]].key,
                                    body)
            receipts.append(body)
        commit = dict(rec["commit"])
        commit["ts"] = jumped
        commit["expiry"] = jumped + COMMIT_MAX_AGE
        commit.pop("sig", None)
        commit["sig"] = sign_body(self.customer.key, commit)
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": commit, "peer_addrs": rec["peer_addrs"],
               "receipts": receipts}
        reply = rpc(tuple(self.rest_b["addr"]), msg, timeout=7.0,
                    addr_mode="simulation")
        print("\n[M7-fetch reply=%s orders=%d]"
              % (reply.get("error", "ACCEPTED"),
                 len(self.restaurant.orders_received)), flush=True)
        self.assertNotIn("accept", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_m7_boundary_accept_inside_grace(self):
        """Measured new boundary (upper side): exact E=100 still
        accepts (inside the 100s grace, v13.29-fix C).  Exact E:
        _attack_at_E now sets the clock to quote.expiry + E, so
        no prepare-duration slop (the old nominal E=100 flipped
        to refuse after the 120 -> 100 narrowing because its true
        gap was 100..102)."""
        acc100, _ = self._attack_at_E(100, "c9-m7-e100")
        print("\n[M7-E100 accepted=%s orders=%d]"
              % (acc100, len(self.restaurant.orders_received)),
              flush=True)
        self.assertTrue(acc100)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_m7_boundary_refuse_past_grace(self):
        """Measured new boundary (lower side): E=150 refuses.
        Exact-E scan (attack round 9 probe p3): last accept E=100,
        first refuse E=101 under the v13.29 100s grace (the v13.28
        scan's 'last accept 119 / first refuse 120' was nominal E
        with ~1s of prepare slop under the old 120s grace)."""
        acc150, reply150 = self._attack_at_E(150, "c9-m7-e150")
        print("\n[M7-E150 accepted=%s reply=%s orders=%d]"
              % (acc150, reply150.get("error"),
                 len(self.restaurant.orders_received)), flush=True)
        self.assertFalse(acc150)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_m7_control_small_jump_100_accepted(self):
        """Honest control (round-8 control D): jump +100s, quote
        expired 40s ago, genuine receipts, fresh commit ->
        ACCEPTED (inside the 100s grace)."""
        o, quote, rec = self._prepared_quoted("c9-m7-ctrl-d")
        self._jump(100)
        jumped = v13.now_s()
        commit = dict(rec["commit"])
        commit["ts"] = jumped
        commit["expiry"] = jumped + COMMIT_MAX_AGE
        commit.pop("sig", None)
        commit["sig"] = sign_body(self.customer.key, commit)
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": commit, "peer_addrs": rec["peer_addrs"],
               "receipts": rec["receipts"], "blob": rec["blob"]}
        reply = rpc(tuple(self.rest_b["addr"]), msg, timeout=7.0,
                    addr_mode="simulation")
        print("\n[M7-ctrl-D reply=%s orders=%d]"
              % (reply.get("error", "ACCEPTED"),
                 len(self.restaurant.orders_received)), flush=True)
        self.assertIn("accept", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_m7_no_quote_order_unaffected(self):
        """Orders without a signed quote skip the expiry gate
        (nothing to judge against) and still accept fresh."""
        _o, _p, _r, done = self._full_flow("c9-m7-noquote")
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)


# ---------------------------------------------------------------- M8
class M8GhostAccept(World):
    def _evict(self, crid):
        """Accept one order, then evict it from the 256 retention
        with real trim + save + restart.  Returns (rec, done,
        order_dict, rest2)."""
        _o, _p, rec, done = self._full_flow(crid)
        self.assertEqual(done["state"], "ACCEPTED", done)
        order1 = None
        for od in self.restaurant.orders_received:
            if od.get("client_request_id") == crid:
                order1 = od
        self.assertIsNotNone(order1)
        for i in range(256):
            f = copy.deepcopy(order1)
            f["client_request_id"] = "c9-m8-fill-%d" % i  # candidate12 P14: canonical crid (2026-12-26)
            self.restaurant.orders_received.append(f)
            self.restaurant._orders_customer.append(
                self.customer.key.pub_b64)
        self.restaurant._trim_orders_received()
        self.restaurant._save_state()
        self.assertEqual(len(self.restaurant.orders_received), 256)
        self.assertNotIn(crid, [o.get("client_request_id") for o in
                                self.restaurant.orders_received])
        self.restaurant.stop()
        rest2 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.rest2 = rest2
        self.assertEqual(len(rest2.orders_received), 256)
        self.assertNotIn(crid, [o.get("client_request_id") for o in
                                rest2.orders_received])
        rec["restaurant_addr"] = list(rest2.addr)
        return rec, done, order1, rest2

    def test_m8_ghost_rehydrated_and_durable(self):
        """R8-M8: after eviction + save + restart, re-presentation
        returns ACCEPTED with the same ts AND the order is visible
        in `orders` in memory and after a second restart, with no
        duplicate execution (exactly one copy)."""
        rec, done, order1, rest2 = self._evict("c9-m8-ghost")
        ts0 = done["accept"]["ts"]
        r2 = self.customer.propagate(copy.deepcopy(rec), retries=1,
                                     backoff=0.05)
        self.assertEqual(r2.get("state"), "ACCEPTED", r2)
        self.assertEqual(r2["accept"]["ts"], ts0)
        crids = [o.get("client_request_id") for o in
                 rest2.orders_received]
        print("\n[M8 re-present#1 orders=%d o1_present=%s copies=%d]"
              % (len(rest2.orders_received),
                 "c9-m8-ghost" in crids,
                 crids.count("c9-m8-ghost")), flush=True)
        self.assertIn("c9-m8-ghost", crids)
        self.assertEqual(crids.count("c9-m8-ghost"), 1)
        self.assertEqual(len(rest2.orders_received), 256)
        rest2.stop()
        rest3 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.extra.append(rest3)
        crids3 = [o.get("client_request_id") for o in
                  rest3.orders_received]
        print("\n[M8 after 2nd restart orders=%d o1_present=%s]"
              % (len(rest3.orders_received),
                 "c9-m8-ghost" in crids3), flush=True)
        self.assertIn("c9-m8-ghost", crids3)
        self.assertEqual(crids3.count("c9-m8-ghost"), 1)
        rec["restaurant_addr"] = list(rest3.addr)
        r3 = self.customer.propagate(copy.deepcopy(rec), retries=1,
                                     backoff=0.05)
        self.assertEqual(r3.get("state"), "ACCEPTED", r3)
        self.assertEqual(r3["accept"]["ts"], ts0)
        crids3b = [o.get("client_request_id") for o in
                   rest3.orders_received]
        self.assertEqual(crids3b.count("c9-m8-ghost"), 1)

    def test_m8_rehydrate_save_ki_rolls_back_and_retries(self):
        """A BaseException in the rehydrate save must not escape
        with the append live in memory and nothing on disk, and
        must not drop the duplicate reply; the next
        re-presentation retries the recovery and persists it."""
        rec, done, order1, rest2 = self._evict("c9-m8-ki")
        ts0 = done["accept"]["ts"]
        calls = {"n": 0}

        def ki_save(*a, **k):
            calls["n"] += 1
            raise KeyboardInterrupt("injected")

        real_save = rest2._save_state
        rest2._save_state = ki_save
        try:
            r1 = self.customer.propagate(copy.deepcopy(rec), retries=1,
                                         backoff=0.05)
        finally:
            rest2._save_state = real_save
        print("\n[M8-KI re-present#1 state=%s save_calls=%d "
              "o1_present_mem=%s]"
              % (r1.get("state"), calls["n"],
                 "c9-m8-ki" in [o.get("client_request_id") for o in
                                rest2.orders_received]), flush=True)
        self.assertEqual(calls["n"], 1)
        # the duplicate reply still arrives, and the failed recovery
        # is rolled back (memory == disk: order absent in both)
        self.assertEqual(r1.get("state"), "ACCEPTED", r1)
        self.assertEqual(r1["accept"]["ts"], ts0)
        self.assertNotIn("c9-m8-ki",
                         [o.get("client_request_id") for o in
                          rest2.orders_received])
        r2 = self.customer.propagate(copy.deepcopy(rec), retries=1,
                                     backoff=0.05)
        self.assertEqual(r2.get("state"), "ACCEPTED", r2)
        self.assertEqual(r2["accept"]["ts"], ts0)
        self.assertIn("c9-m8-ki",
                      [o.get("client_request_id") for o in
                       rest2.orders_received])
        rest2.stop()
        rest3 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.extra.append(rest3)
        self.assertIn("c9-m8-ki",
                      [o.get("client_request_id") for o in
                       rest3.orders_received])

    def test_m8_rehydrate_adds_exactly_one_with_room(self):
        """With room in retention, re-presentation grows `orders`
        by exactly one (no duplicate execution)."""
        rec, done, order1, rest2 = self._evict("c9-m8-room")
        ts0 = done["accept"]["ts"]
        # make room: drop 10 fillers, save, restart -> 246 orders
        rest2.orders_received = rest2.orders_received[:-10]
        rest2._orders_customer = rest2._orders_customer[:-10]
        rest2._save_state()
        rest2.stop()
        rest3 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.extra.append(rest3)
        self.assertEqual(len(rest3.orders_received), 246)
        self.assertNotIn("c9-m8-room",
                         [o.get("client_request_id") for o in
                          rest3.orders_received])
        rec["restaurant_addr"] = list(rest3.addr)
        r = self.customer.propagate(copy.deepcopy(rec), retries=1,
                                    backoff=0.05)
        self.assertEqual(r.get("state"), "ACCEPTED", r)
        self.assertEqual(r["accept"]["ts"], ts0)
        crids = [o.get("client_request_id") for o in
                 rest3.orders_received]
        print("\n[M8-room orders=%d copies=%d]"
              % (len(rest3.orders_received),
                 crids.count("c9-m8-room")), flush=True)
        self.assertEqual(len(rest3.orders_received), 247)
        self.assertEqual(crids.count("c9-m8-room"), 1)

    def test_m8_live_fill_evicts_and_rehydrates(self):
        """The eviction path itself, with LIVE accepts (not
        synthetic fillers): 129 flows from customer A (target
        first) + 128 from customer B = 257 orders, so the fair
        trim evicts one order -- the target, A's oldest, because
        A holds the plurality (129 vs 128).  Its re-presentation
        then rehydrates it.  (A single customer cannot do this:
        the per-customer accept cap is 256, and 256 orders fit
        retention exactly, so nothing is evicted.)  The world
        here has 16 peers: each peer stores at most 64 blobs per
        customer, and 2 stores per flow over 5 peers would
        overflow that cap mid-fill (measured: prepare goes DRAFT
        'store refused'); 16 peers spread the 514 stores to
        ~32/peer/customer, safely under 64."""
        points, restaurant, peers, customer, rest_b, peer_bs = \
            make_world(n_peers=16,
                       outbox=os.path.join(self.tmp.name,
                                           "outbox-live.jsonl"))
        self.extra.extend([restaurant, customer, *peers])
        self._extra_points.extend(points)

        def flow(cust, crid):
            o = copy.deepcopy(ORDER)
            o["client_request_id"] = crid
            prep = cust.prepare(o, rest_b, peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            rec = cust.confirm(prep, o)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
            done = cust.propagate(rec)
            self.assertEqual(done["state"], "ACCEPTED", done)
            return rec

        target_rec = flow(customer, "c9-m8-live-0")
        for i in range(1, 129):
            flow(customer, "c9-m8-live-%d" % i)
        cust2 = Phone("customer-2", "customer",
                      outbox_path=os.path.join(self.tmp.name,
                                               "outbox2.jsonl"),
                      state_path=os.path.join(self.tmp.name,
                                              "customer2.json"))
        self.extra.append(cust2)
        for i in range(128):
            flow(cust2, "c9-m8-live-b%d" % i)
        self.assertEqual(len(restaurant.orders_received), 256)
        crids = [o.get("client_request_id") for o in
                 restaurant.orders_received]
        self.assertNotIn("c9-m8-live-0", crids)
        r = customer.propagate(copy.deepcopy(target_rec),
                               retries=1, backoff=0.05)
        self.assertEqual(r.get("state"), "ACCEPTED", r)
        crids2 = [o.get("client_request_id") for o in
                  restaurant.orders_received]
        print("\n[M8-live orders=%d first_back=%s copies=%d]"
              % (len(restaurant.orders_received),
                 "c9-m8-live-0" in crids2,
                 crids2.count("c9-m8-live-0")), flush=True)
        self.assertIn("c9-m8-live-0", crids2)
        self.assertEqual(crids2.count("c9-m8-live-0"), 1)
        self.assertEqual(len(restaurant.orders_received), 256)


# ---------------------------------------------------------------- L2
class L2JumpedPrepare(World):
    def test_l2_reprepare_same_crid_after_return_full_chain(self):
        """R8-L2: prepare under a +3600s jump, clock returns.
        Confirm of the jumped preparation is still DRAFT (jumped
        receipts refused), but a fresh re-prepare of the SAME crid
        works immediately: PREPARED -> CONFIRMED_LOCAL -> ACCEPTED,
        and the jumped order executes exactly once."""
        with FakeClock(3600):
            points, restaurant, peers, customer, rest_b, peer_bs = \
                make_world(outbox=os.path.join(self.tmp.name,
                                               "outbox2.jsonl"))
            self.extra.extend([restaurant, customer, *peers])
            self._extra_points.extend(points)
            o1 = copy.deepcopy(ORDER)
            o1["client_request_id"] = "c9-l2-jump"
            prep = customer.prepare(o1, rest_b, peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
        # clock back to real; fresh beacons from the JUMPED
        # world's own phones (not the setUp world's peers)
        for ph in [restaurant, customer, *peers]:
            ph.announce(points, "beni-suef")
        beacons = customer.discover(points, "beni-suef")
        rest_b2 = next(b for b in beacons if b["role"] == "restaurant")
        peer_bs2 = [b for b in beacons if b["role"] == "peer"]
        rec = customer.confirm(prep, o1)
        print("\n[L2 confirm-after-return state=%s]"
              % rec.get("state"), flush=True)
        self.assertEqual(rec.get("state"), "DRAFT", rec)
        prep3 = customer.prepare(o1, rest_b2, peer_bs2)
        print("\n[L2 re-prepare state=%s]"
              % prep3.get("state"), flush=True)
        self.assertEqual(prep3["state"], "PREPARED", prep3)
        rec3 = customer.confirm(prep3, o1)
        self.assertEqual(rec3["state"], "CONFIRMED_LOCAL", rec3)
        done = customer.propagate(rec3)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(restaurant.orders_received), 1)
        # the jumped order never executes twice: re-presenting the
        # same record is a duplicate with the same ts, orders stay 1
        again = customer.propagate(copy.deepcopy(rec3))
        self.assertEqual(again["state"], "ACCEPTED", again)
        self.assertEqual(again["accept"]["ts"],
                         done["accept"]["ts"])
        self.assertEqual(len(restaurant.orders_received), 1)
        # and a fresh order on the same world still works
        o2 = copy.deepcopy(ORDER)
        o2["client_request_id"] = "c9-l2-fresh"
        prep2 = customer.prepare(o2, rest_b2, peer_bs2)
        rec2 = customer.confirm(prep2, o2)
        done2 = customer.propagate(rec2)
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        self.assertEqual(len(restaurant.orders_received), 2)

    def test_l2_jumped_receipts_still_refused_on_represent(self):
        """The jumped receipts themselves are still refused when
        re-presented after the return (bad receipt, orders=0) --
        only the FRESH re-prepare works."""
        with FakeClock(3600):
            points, restaurant, peers, customer, rest_b, peer_bs = \
                make_world(outbox=os.path.join(self.tmp.name,
                                               "outbox3.jsonl"))
            self.extra.extend([restaurant, customer, *peers])
            self._extra_points.extend(points)
            o1 = copy.deepcopy(ORDER)
            o1["client_request_id"] = "c9-l2-jump2"
            prep = customer.prepare(o1, rest_b, peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            rec = customer.confirm(prep, o1)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        # clock back to real; fresh beacons from the JUMPED
        # world's own phones (not the setUp world's peers)
        for ph in [restaurant, customer, *peers]:
            ph.announce(points, "beni-suef")
        beacons = customer.discover(points, "beni-suef")
        rest_b2 = next(b for b in beacons if b["role"] == "restaurant")
        peer_bs2 = [b for b in beacons if b["role"] == "peer"]
        commit = dict(rec["commit"])
        commit["ts"] = v13.now_s()
        commit["expiry"] = v13.now_s() + COMMIT_MAX_AGE
        commit.pop("sig", None)
        commit["sig"] = sign_body(customer.key, commit)
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": commit, "peer_addrs": rec["peer_addrs"],
               "receipts": rec["receipts"], "blob": rec["blob"]}
        reply = rpc(tuple(rest_b2["addr"]), msg, timeout=7.0,
                    addr_mode="simulation")
        print("\n[L2 jumped re-present reply=%s orders=%d]"
              % (reply.get("error", "ACCEPTED"),
                 len(restaurant.orders_received)), flush=True)
        self.assertEqual(reply.get("error"), "commit refused", reply)
        self.assertEqual(len(restaurant.orders_received), 0)


# ---------------------------------------------------------------- L4
def _fetch_msg(customer, peer, order_id, req, ts):
    body = {"type": "fetch", "proto": PROTOCOL_VERSION,
            "order_id": order_id, "ts": ts, "req": req,
            "peer_id": peer.peer_id}
    return {"cmd": "fetch", "proto": PROTOCOL_VERSION,
            "order_id": order_id, "ts": ts, "req": req,
            "pub": customer.key.pub_b64,
            "sig": sign_body(customer.key, body),
            "peer_id": peer.peer_id}


class L4QuarantineCap(World):
    def _craft_journal(self, n_keys, per_key, tag):
        """Journal lines with the phone's OWN MAC (exactly what the
        phone itself writes during a jump): simulates legitimate
        accumulation, not remote forgery."""
        d = tempfile.mkdtemp(prefix="c9-l4-")
        p2 = Phone("c9-l4-" + tag, "peer",
                   state_path=os.path.join(d, "st.json"),
                   key=KeyPair())
        p2._save_state()
        p2._persist_seen(
            "fetch", (KeyPair().pub_b64, "%032x" % 1,
                      "ord-" + "%032x" % 1), v13.now_s() + 900)
        p2.stop()
        j = p2.state_path + ".seen"
        lines = []
        for k in range(n_keys):
            pub = KeyPair().pub_b64
            for i in range(per_key):
                e = ["fetch", pub, "%032x" % (k * 100000 + i),
                     "ord-" + "%032x" % (k * 100000 + i),
                     v13.now_s() + 900]
                lines.append(
                    canonical(e + [p2._seen_journal_mac(e)]) + b"\n")
        with open(j, "wb") as fh:
            fh.writelines(lines)
        r = Phone("c9-l4-rev-" + tag, "peer",
                  state_path=p2.state_path, key=p2.key)
        corrupt = r._state_corrupt
        q = len(r._seen_fetch_quarantined)
        live = len(r._seen_fetch)
        r.stop()
        print("\n[L4-%s entries=%d corrupt=%s quarantined=%d live=%d]"
              % (tag, n_keys * per_key, corrupt, q, live), flush=True)
        return corrupt, q, live

    def test_l4_4097_loads_healthy(self):
        """R8-L4: 4096 future entries load healthy (boundary);
        the 4097-entry case is test_l4_4097_one_extra_key."""
        corrupt, q, live = self._craft_journal(32, 128, "4096")
        self.assertFalse(corrupt)
        self.assertEqual(q, 4096)

    def test_l4_4097_one_extra_key(self):
        d = tempfile.mkdtemp(prefix="c9-l4-4097-")
        p3 = Phone("c9-l4-4097b", "peer",
                   state_path=os.path.join(d, "st.json"), key=KeyPair())
        p3._save_state()
        p3._persist_seen(
            "fetch", (KeyPair().pub_b64, "%032x" % 1,
                      "ord-" + "%032x" % 1), v13.now_s() + 900)
        p3.stop()
        j = p3.state_path + ".seen"
        lines = []
        for k in range(32):
            pub = KeyPair().pub_b64
            for i in range(128):
                e = ["fetch", pub, "%032x" % (k * 100000 + i),
                     "ord-" + "%032x" % (k * 100000 + i),
                     v13.now_s() + 900]
                lines.append(
                    canonical(e + [p3._seen_journal_mac(e)]) + b"\n")
        pub = KeyPair().pub_b64
        e = ["fetch", pub, "%032x" % 999999,
             "ord-" + "%032x" % 999999, v13.now_s() + 900]
        lines.append(canonical(e + [p3._seen_journal_mac(e)]) + b"\n")
        with open(j, "wb") as fh:
            fh.writelines(lines)
        r = Phone("c9-l4-rev-4097b", "peer",
                  state_path=p3.state_path, key=p3.key)
        print("\n[L4-4097b corrupt=%s quarantined=%d live=%d]"
              % (r._state_corrupt, len(r._seen_fetch_quarantined),
                 len(r._seen_fetch)), flush=True)
        self.assertFalse(r._state_corrupt)
        self.assertEqual(len(r._seen_fetch_quarantined), 4096)
        r.stop()

    def test_l4_129_one_key_loads_healthy(self):
        """129 entries under ONE key used to corrupt the load; now
        healthy with 128 kept in quarantine."""
        corrupt, q, live = self._craft_journal(1, 129, "129onekey")
        self.assertFalse(corrupt)
        self.assertEqual(q, 128)

    def test_l4_jump_128_of_129_and_honest_fetch_unaffected(self):
        """Under a +900s jump, 128/129 fetches still succeed (the
        per-key cap holds in memory, quarantine empty mid-jump);
        after the return + reload, an ordinary honest fetch (a key
        with a nearly empty window) still returns its blob."""
        o = copy.deepcopy(ORDER)
        o["client_request_id"] = "c9-l4-1"
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        peer = self.peers[0]
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        order_id = rec["commit"]["order_id"]
        n_ok = 0
        last = None
        with FakeClock(900):
            for i in range(129):
                m = _fetch_msg(self.customer, peer, order_id,
                               "%032x" % i, v13.now_s())
                last = peer._fetch(m)
                if "blob" in last:
                    n_ok += 1
                time.sleep(0.5)
        print("\n[L4-jump fetches ok=%d/129 last=%s]"
              % (n_ok, str(last)[:50]), flush=True)
        self.assertEqual(n_ok, 128)
        self.assertEqual(last.get("error"),
                         "fetch replay window full")
        peer._save_state()
        sp, pk = peer.state_path, peer.key
        peer.stop()
        rev = Phone("c9-l4-rev", "peer", state_path=sp, key=pk)
        self.extra.append(rev)
        print("\n[L4-reload corrupt=%s quarantined=%d live=%d]"
              % (rev._state_corrupt,
                 len(rev._seen_fetch_quarantined),
                 len(rev._seen_fetch)), flush=True)
        self.assertFalse(rev._state_corrupt)
        # the round-8 b2 reload was itself corrupt=True on the
        # unfixed code (130 entries for one key: 128 quarantined +
        # fetch-back + victim fetch); here the load is healthy and
        # the per-key total is exactly the 128 cap.
        total_key = sum(
            1 for k in list(rev._seen_fetch)
            + list(rev._seen_fetch_quarantined)
            if k[0] == self.customer.key.pub_b64)
        self.assertEqual(total_key, 128)
        # honest normal fetch: a fresh order, one fetch, tiny
        # window -- must return its blob.
        o2 = copy.deepcopy(ORDER)
        o2["client_request_id"] = "c9-l4-2"
        prep2 = self.customer.prepare(o2, self.rest_b, self.peer_bs)
        rec2 = self.customer.confirm(prep2, o2)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        peer2 = self.peers[1]
        m2 = _fetch_msg(self.customer, peer2,
                        rec2["commit"]["order_id"],
                        "%032x" % 777, v13.now_s())
        r2 = peer2._fetch(m2)
        print("\n[L4-honest-fetch blob=%s]" % ("blob" in r2), flush=True)
        self.assertIn("blob", r2)

    def test_l4_recovery_after_clock_catches_up(self):
        """Round-8 open question, answered: after the clock catches
        up with the quarantined timestamps, the entries fold back
        into the live window (then age out) -- the quarantine
        self-heals, no operator repair needed."""
        o = copy.deepcopy(ORDER)
        o["client_request_id"] = "c9-l4-rec"
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        peer = self.peers[0]
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        order_id = rec["commit"]["order_id"]
        with FakeClock(900):
            for i in range(128):
                m = _fetch_msg(self.customer, peer, order_id,
                               "%032x" % i, v13.now_s())
                last = peer._fetch(m)
                self.assertIn("blob", last, last)
                # pace at the proof-bucket refill (2/s): faster
                # pacing hits "not stored" rate refusals, which
                # would mask the window behaviour (same pacing as
                # the round-8 d5 b1 measurement).
                time.sleep(0.5)
        peer._save_state()
        sp, pk = peer.state_path, peer.key
        peer.stop()
        rev = Phone("c9-l4-rec1", "peer", state_path=sp, key=pk)
        self.assertFalse(rev._state_corrupt)
        q0 = len(rev._seen_fetch_quarantined)
        live0 = len(rev._seen_fetch)
        print("\n[L4-recovery at return: quarantined=%d live=%d]"
              % (q0, live0), flush=True)
        # 127, not 128: the same key also holds 1 LIVE entry (the
        # prepare-time fetch-back on this peer), so the per-key
        # total is 129 > the 128 cap and the trim drops the single
        # furthest-future quarantined entry.  The invariant is the
        # per-key TOTAL: 127 quarantined + 1 live = 128.
        self.assertEqual(q0, 127)
        self.assertEqual(live0, 1)
        self.assertEqual(q0 + live0, 128)
        rev.stop()
        # clock catches up: +1000s past the quarantined ts
        v13.now_s = lambda: REAL_NOW() + 1000
        try:
            rev2 = Phone("c9-l4-rec2", "peer", state_path=sp, key=pk)
        finally:
            v13.now_s = self._real_now_s
        print("\n[L4-recovery +1000s: corrupt=%s quarantined=%d "
              "live=%d]"
              % (rev2._state_corrupt,
                 len(rev2._seen_fetch_quarantined),
                 len(rev2._seen_fetch)), flush=True)
        self.assertFalse(rev2._state_corrupt)
        self.assertEqual(len(rev2._seen_fetch_quarantined), 0)
        self.assertEqual(len(rev2._seen_fetch), 128)
        rev2.stop()
        # ... and after the window passes they age out entirely
        v13.now_s = lambda: REAL_NOW() + 2000
        try:
            rev3 = Phone("c9-l4-rec3", "peer", state_path=sp, key=pk)
        finally:
            v13.now_s = self._real_now_s
        print("\n[L4-recovery +2000s: corrupt=%s quarantined=%d "
              "live=%d]"
              % (rev3._state_corrupt,
                 len(rev3._seen_fetch_quarantined),
                 len(rev3._seen_fetch)), flush=True)
        self.assertFalse(rev3._state_corrupt)
        self.assertEqual(len(rev3._seen_fetch_quarantined), 0)
        self.assertEqual(len(rev3._seen_fetch), 0)
        rev3.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
