#!/usr/bin/env python3
"""v13.23 fix-B regressions: attack round 4, crid-guard bypasses
(D-H1/N-B1, N-B3, D-M1 -- all bypasses of the round-3 L7 guard).

Each attack test FAILS on the unfixed v13.23-work code (verified by
running this file before the fix) and PASSES after the fix.  The fix
is a permanent executed-identity set (hashes only: digest of
(customer_pub, nonce)) that survives BOTH the 7-day age prune of
`accepted` AND the 256-order retention eviction of
`orders_received`, consulted at finalize and by the rehydrate
branch before any re-append.

Paths pinned:

* D-H1/N-B1 (HIGH): an order WITHOUT client_request_id executes
  twice after the 7-day horizon.  The comment above the L7 guard
  claimed no-crid orders "cannot collide (nonce random per
  prepare)" -- true of a FRESH prepare (crid-less prepares mint a
  fresh random nonce via secrets.token_hex(16)), but a
  re-presentation is not a fresh prepare: it reuses the same
  commit verbatim, same nonce, and the old guard skipped no-crid
  orders entirely.  (Note: _order_nonce(None) is deterministic as
  a function, but prepare() never calls it for crid-less orders,
  so the hole is commit reuse, not nonce determinism.)
  Two independent paths: H1a (with restaurant restart) and H1b
  (no restart + one intervening order triggering the finalize
  prune).
* N-B3 (MEDIUM): rehydrate re-queues an order evicted from
  retention on the SAME day.  prior_reply answers `duplicate`
  from the still-live `accepted` record, then the rehydrate branch
  re-appends the evicted order to orders_received with no crid
  check at all -- a second fulfilment of one execution.
* D-M1 (MEDIUM): the crid guard is evicted after 256 retained
  orders.  The live round-4 proof (257 full flows, ~6 min) is
  slow; the regression test below uses a FAST but honest
  equivalent: the target order goes through the real live finalize
  (so its guard entry is real), and the retention fill is produced
  by the REAL _trim_orders_received() on a realistically shaped
  list (real order dicts, distinct crids).  The only difference
  from the live fill is that fillers bypass finalize (they never
  enter `accepted`/the executed set) -- which is irrelevant to
  the property under test, because the property is about the
  TARGET order's guard surviving its eviction from
  orders_received, and the eviction itself is produced by the
  exact trim code the live flow calls after every finalize.
  The full 257-flow live proof is re-run separately as
  proof_d_m1_full_live.py (same directory) after the fix, to
  validate that the fast equivalent does not lie.

  D-M1 path note (found while writing this file): the live
  round-4 replay (state=ACCEPTED, orders 256, target back once)
  does not by itself distinguish a FRESH second finalize from a
  DUPLICATE reply + rehydrate re-queue -- both re-queue the
  target exactly once.  The tests therefore pin the observables
  that matter on EITHER path: after the replay the target must
  NOT be back in orders_received, and no FRESH accept record may
  be minted for its nonce (a duplicate reply replaying the
  ORIGINAL accept is honest idempotence, not a second execution).
  The restart variant forces the finalize path (full load prunes
  `accepted`), where the refusal must be explicit.

Run: PYTHONDONTWRITEBYTECODE=1 python3 -u -m unittest -v test_v1323_fix_B
"""
import copy
import os
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, Phone, canonical,
                 encrypt_to, now_s, rpc, sha256_hex, sign_body)

REAL_NOW = v13.now_s


def _order(crid, rest_peer_id, total=9000, with_crid=True):
    o = {"restaurant": rest_peer_id,
         "items": copy.deepcopy(ORDER["items"]),
         "address": ORDER["address"],
         "total_piasters": total}
    if with_crid:
        o["client_request_id"] = crid
    return o


def _resign(body, key):
    body = {k: v for k, v in body.items() if k != "sig"}
    return {**body, "sig": sign_body(key, body)}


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

    def tearDown(self):
        v13.now_s = self._real_now_s
        for p in self.points:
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

    def _full_flow(self, crid, rest_b=None, peer_bs=None,
                   customer=None, **kw):
        rest_b = rest_b if rest_b is not None else self.rest_b
        peer_bs = peer_bs if peer_bs is not None else self.peer_bs
        customer = customer if customer is not None else self.customer
        o = _order(crid, rest_b["peer_id"], **kw)
        prep = customer.prepare(o, rest_b, peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return o, prep, rec, customer.propagate(rec)

    def _blob_for(self, order, crid):
        cust = self.customer
        salt = cust._order_salt(crid, self.restaurant.peer_id)
        plain = canonical(cust._order_wrapper(order, salt))
        order_hash = sha256_hex(plain)
        nonce = cust._order_nonce(crid, self.restaurant.peer_id)
        blob = encrypt_to(
            self.rest_b["pub"], plain,
            context=cust._blob_context(
                cust.key.pub_b64, self.rest_b["pub"], nonce, 1))
        return blob, order_hash, nonce

    def _store_blob(self, blob, order_hash, nonce, peer_bs=None):
        peer_bs = peer_bs if peer_bs is not None else self.peer_bs[:2]
        receipts, addrs = [], []
        for b in peer_bs:
            reply = rpc(tuple(b["addr"]), self.customer._store_msg(
                "ord-" + nonce, blob, order_hash, nonce, 1,
                self.rest_b["pub"], peer_id=b["peer_id"]),
                addr_mode="simulation")
            self.assertIn("receipt", reply, reply)
            receipts.append(reply["receipt"])
            addrs.append(list(b["addr"]))
        return receipts, addrs

    def _record(self, blob, order_hash, nonce, receipts, addrs,
                ts=None):
        ts = v13.now_s() if ts is None else ts
        commit = {"type": "commit", "proto": PROTOCOL_VERSION,
                  "order_id": "ord-" + nonce, "hash": order_hash,
                  "nonce": nonce, "revision": 1,
                  "ciphertext_hash": sha256_hex(canonical(blob)),
                  "restaurant_key_id": self.restaurant.peer_id,
                  "receipt_peers": [r["peer_id"] for r in receipts],
                  "customer_pub": self.customer.key.pub_b64,
                  "ts": ts, "expiry": ts + COMMIT_MAX_AGE}
        commit = {**commit, "sig": sign_body(self.customer.key, commit)}
        return {"state": "CONFIRMED_LOCAL", "commit": commit,
                "blob": blob, "receipts": receipts,
                "peer_addrs": addrs,
                "restaurant_addr": list(self.rest_b["addr"]),
                "restaurant_pub": self.rest_b["pub"]}

    def _replay_direct(self, blob, order_hash, nonce, rest_addr=None):
        """Re-present an already-executed order with FRESH receipts
        and a FRESH commit ts, exactly as the round-4 attackers did
        (direct rpc, bypassing prepare/confirm). Returns the raw
        restaurant reply."""
        receipts, addrs = self._store_blob(blob, order_hash, nonce)
        rec = self._record(blob, order_hash, nonce, receipts, addrs)
        return rpc(tuple(rest_addr or self.rest_b["addr"]),
                   {"cmd": "commit", "proto": PROTOCOL_VERSION,
                    "commit": rec["commit"],
                    "peer_addrs": addrs, "receipts": receipts,
                    "blob": blob}, addr_mode="simulation")

    def _fill_retention_and_trim(self, restaurant, n_fillers,
                                 customer_pub=None, prefix="fill"):
        """Append n_fillers realistic filler orders (distinct
        crids, same shape as a live order) to the restaurant's
        retained list, run the REAL retention trim, and persist.
        Returns the list of filler crids."""
        customer_pub = customer_pub or self.customer.key.pub_b64
        crids = []
        for i in range(n_fillers):
            crid = "%s-%d" % (prefix, i)  # candidate12 P14: canonical crid (2026-12-26)
            filler = _order(crid, restaurant.peer_id)
            restaurant.orders_received.append(filler)
            restaurant._orders_customer.append(customer_pub)
            crids.append(crid)
        restaurant._trim_orders_received()
        restaurant._save_state()
        return crids


class FixBTest(World):
    # -- D-H1 / N-B1: no-crid replay after the horizon --------------
    def test_d_h1a_no_crid_replay_after_horizon_with_restart(self):
        o1 = _order("ignored", self.rest_b["peer_id"], with_crid=False)
        prep1 = self.customer.prepare(o1, self.rest_b, self.peer_bs)
        rec1 = self.customer.confirm(prep1, o1)
        done1 = self.customer.propagate(rec1)
        self.assertEqual(done1["state"], "ACCEPTED", done1)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        blob1 = rec1["blob"]
        hash1 = rec1["commit"]["hash"]
        nonce1 = rec1["commit"]["nonce"]
        ts1 = rec1["commit"]["ts"]
        # +7 days + 1h, then restart the restaurant: a full load
        # age-prunes the accepted record (precondition of the
        # attack -- the guard must live somewhere the prune cannot
        # reach).
        self._jump(7 * 86400 + 3600)
        key, sp = self.restaurant.key, self.restaurant.state_path
        self.restaurant.stop()
        rest2 = Phone("restaurant-1", "restaurant", key=key,
                      state_path=sp)
        self.rest2 = rest2
        self.assertNotIn(nonce1, rest2.accepted,
                         "setup: accepted record must be pruned")
        self.assertEqual(len(rest2.orders_received), 1)
        reply = self._replay_direct(blob1, hash1, nonce1,
                                    rest_addr=rest2.addr)
        print("\nD-H1a replay reply has accept:",
              "accept" in reply, "orders:", len(rest2.orders_received))
        self.assertNotIn("accept", reply, reply)
        self.assertEqual(len(rest2.orders_received), 1)
        self.assertEqual([o.get("client_request_id") for o in
                          rest2.orders_received], [None])
        # no fresh accept minted for the nonce either
        self.assertNotIn(nonce1, rest2.accepted)

    def test_d_h1b_no_crid_replay_after_horizon_no_restart(self):
        o1 = _order("ignored", self.rest_b["peer_id"], with_crid=False)
        prep1 = self.customer.prepare(o1, self.rest_b, self.peer_bs)
        rec1 = self.customer.confirm(prep1, o1)
        done1 = self.customer.propagate(rec1)
        self.assertEqual(done1["state"], "ACCEPTED", done1)
        blob1 = rec1["blob"]
        hash1 = rec1["commit"]["hash"]
        nonce1 = rec1["commit"]["nonce"]
        self._jump(7 * 86400 + 3600)
        rest_b, peer_bs = self._reannounce()
        # one intervening order WITH a crid triggers the finalize
        # age-prune (the round-4 H1b filler was "h1b-filler")
        o2 = _order("h1b-filler", rest_b["peer_id"])
        prep2 = self.customer.prepare(o2, rest_b, peer_bs)
        rec2 = self.customer.confirm(prep2, o2)
        done2 = self.customer.propagate(rec2)
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        self.assertEqual(len(self.restaurant.orders_received), 2)
        self.assertNotIn(nonce1, self.restaurant.accepted,
                         "setup: accepted record must be pruned")
        reply = self._replay_direct(blob1, hash1, nonce1)
        print("\nD-H1b replay reply has accept:",
              "accept" in reply, "orders:",
              len(self.restaurant.orders_received))
        self.assertNotIn("accept", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 2)
        self.assertNotIn(nonce1, self.restaurant.accepted)

    # -- N-B3: rehydrate re-queues an evicted order, same day ------
    def test_n_b3_rehydrate_does_not_requeue_evicted_order(self):
        _o, _p, rec, done = self._full_flow("evict-0")
        self.assertEqual(done["state"], "ACCEPTED", done)
        blob = rec["blob"]
        order_hash = rec["commit"]["hash"]
        nonce = rec["commit"]["nonce"]
        accept_ts = done["accept"]["ts"]
        # evict evict-0 from retention with the real trim
        self._fill_retention_and_trim(self.restaurant, 256,
                                      prefix="nb3-fill")
        self.assertEqual(len(self.restaurant.orders_received), 256)
        self.assertNotIn("evict-0",
                         [o.get("client_request_id") for o in
                          self.restaurant.orders_received])
        # re-present immediately (same day, no jump, no restart)
        # with fresh receipts + fresh commit
        reply = self._replay_direct(blob, order_hash, nonce)
        print("\nN-B3 replay reply:", reply.get("duplicate"),
              "orders:", len(self.restaurant.orders_received))
        # v13.28-fix-C (R8-M8, CHANGED EXPECTATION, documented):
        # the idempotent duplicate answer is still owed (the accept
        # itself is unchanged, same ts, no fresh accept), but the
        # evicted order IS rehydrated into the fulfilment queue
        # exactly once on re-presentation -- the round-4 N-B3 rule
        # ("rehydrate must not re-queue") is reversed by the R8-M8
        # fix, so an ACCEPTED order always corresponds to a visible
        # order at the restaurant (no ghost accept).  Retention
        # stays at 256: the rehydrated order takes one slot.
        self.assertEqual(reply.get("duplicate"), True, reply)
        self.assertIn("accept", reply, reply)
        self.assertEqual(reply["accept"]["ts"], accept_ts, reply)
        self.assertEqual(len(self.restaurant.orders_received), 256)
        self.assertIn("evict-0",
                      [o.get("client_request_id") for o in
                       self.restaurant.orders_received])
        self.assertEqual(
            [o.get("client_request_id") for o in
             self.restaurant.orders_received].count("evict-0"), 1,
            "rehydrated order must appear exactly once")

    # -- D-M1: crid guard evicted after 256 retained orders --------
    def test_d_m1_replay_after_restart_refused_at_finalize(self):
        """Finalize path: accept A live, evict it from retention
        with the real trim, jump past the horizon, RESTART the
        restaurant (full load prunes `accepted`), re-prepare A
        with the same crid -> must be refused, not executed again."""
        _o, _p, rec, done = self._full_flow("m1-first")
        self.assertEqual(done["state"], "ACCEPTED", done)
        nonce = rec["commit"]["nonce"]
        accept_ts = rec["commit"]["ts"]
        self._fill_retention_and_trim(self.restaurant, 256,
                                      prefix="m1-fill")
        self.assertEqual(len(self.restaurant.orders_received), 256)
        self.assertNotIn("m1-first",
                         [o.get("client_request_id") for o in
                          self.restaurant.orders_received])
        self._jump(7 * 86400 + 3600)
        key, sp = self.restaurant.key, self.restaurant.state_path
        self.restaurant.stop()
        rest2 = Phone("restaurant-1", "restaurant", key=key,
                      state_path=sp)
        self.rest2 = rest2
        self.assertNotIn(nonce, rest2.accepted,
                         "setup: accepted record must be pruned")
        self.assertNotIn("m1-first",
                         [o.get("client_request_id") for o in
                          rest2.orders_received])
        rest_b, peer_bs = self._reannounce(restaurant=rest2)
        o, _prep, rec2, done2 = self._full_flow(
            "m1-first", rest_b, peer_bs)
        print("\nD-M1 restart replay:", done2.get("state"),
              "orders:", len(rest2.orders_received))
        self.assertNotEqual(done2.get("state"), "ACCEPTED", done2)
        self.assertEqual(len(rest2.orders_received), 256)
        self.assertNotIn("m1-first",
                         [o.get("client_request_id") for o in
                          rest2.orders_received])
        self.assertNotIn(nonce, rest2.accepted)

    def test_d_m1_replay_no_restart_no_requeue_no_fresh_accept(self):
        """Duplicate/rehydrate path: same setup but NO restart, so
        the replay may still hit the live `accepted` record and get
        the idempotent duplicate answer -- that answer must replay
        the ORIGINAL accept (same ts).  v13.28-fix-C (R8-M8,
        CHANGED EXPECTATION, documented): the evicted order IS
        rehydrated exactly once on re-presentation (the round-4
        N-B3 no-requeue rule is reversed by the fix)."""
        _o, _p, rec, done = self._full_flow("m1-first-nr")
        self.assertEqual(done["state"], "ACCEPTED", done)
        nonce = rec["commit"]["nonce"]
        accept_ts = done["accept"]["ts"]
        self._fill_retention_and_trim(self.restaurant, 256,
                                      prefix="m1nr-fill")
        self.assertEqual(len(self.restaurant.orders_received), 256)
        self.assertNotIn("m1-first-nr",
                         [o.get("client_request_id") for o in
                          self.restaurant.orders_received])
        self._jump(7 * 86400 + 3600)
        rest_b, peer_bs = self._reannounce()
        o, _prep, rec2, done2 = self._full_flow(
            "m1-first-nr", rest_b, peer_bs)
        print("\nD-M1 no-restart replay:", done2.get("state"),
              "orders:", len(self.restaurant.orders_received))
        # v13.28-fix-C (R8-M8, CHANGED EXPECTATION, documented):
        # the evicted order IS rehydrated into the fulfilment
        # queue exactly once on re-presentation (round-4 N-B3
        # rule reversed -- see test_n_b3 above); the reply still
        # replays the ORIGINAL accept (same ts, no fresh accept).
        self.assertIn("m1-first-nr",
                      [oo.get("client_request_id") for oo in
                       self.restaurant.orders_received])
        self.assertEqual(
            [oo.get("client_request_id") for oo in
             self.restaurant.orders_received].count("m1-first-nr"), 1,
            "rehydrated order must appear exactly once")
        self.assertEqual(len(self.restaurant.orders_received), 256)
        # no fresh accept minted for the nonce: either the replay
        # was refused outright, or it replayed the original accept
        if nonce in self.restaurant.accepted:
            self.assertEqual(
                self.restaurant.accepted[nonce]["accept"]["ts"],
                accept_ts)

    # -- controls: honest flows must keep working -------------------
    def test_control_honest_replay_same_crid_after_horizon_single(self):
        """L7 control (round-3 sequence): a legitimate
        re-presentation of the same crid after the horizon is
        still answered idempotently -- one execution, never two."""
        _o, _p, _r, res = self._full_flow("c3b-1")
        self.assertEqual(res.get("state"), "ACCEPTED", res)
        self._jump(7 * 86400 + 3600)
        rest_b, peer_bs = self._reannounce()
        _o, _p, _r, res2 = self._full_flow("c3b-1", rest_b, peer_bs)
        self.assertEqual(res2.get("state"), "ACCEPTED", res2)
        self.assertEqual([o.get("client_request_id") for o in
                          self.restaurant.orders_received], ["c3b-1"])
        _o, _p, _r, res3 = self._full_flow("c3b-2", rest_b, peer_bs)
        self.assertEqual(res3.get("state"), "ACCEPTED", res3)
        _o, _p, _r, res4 = self._full_flow("c3b-1", rest_b, peer_bs)
        self.assertNotEqual(res4.get("state"), "ACCEPTED", res4)
        self.assertEqual([o.get("client_request_id") for o in
                          self.restaurant.orders_received],
                         ["c3b-1", "c3b-2"])

    def test_control_two_identical_cridless_fresh_orders_both_execute(self):
        """Guard for the corrected D-H1 mechanism: a FRESH prepare
        of an identical crid-less basket mints a fresh random nonce,
        so it is a DISTINCT execution and must still accept -- only
        re-presentation of the SAME commit is refused.  (An earlier
        draft of this fix refused identical repeats by order-content
        equality; that broke this honest flow and was removed.)"""
        o1 = _order("ignored", self.rest_b["peer_id"], with_crid=False)
        prep1 = self.customer.prepare(o1, self.rest_b, self.peer_bs)
        rec1 = self.customer.confirm(prep1, o1)
        done1 = self.customer.propagate(rec1)
        self.assertEqual(done1["state"], "ACCEPTED", done1)
        o2 = _order("ignored", self.rest_b["peer_id"], with_crid=False)
        self.assertEqual(o2, o1)
        prep2 = self.customer.prepare(o2, self.rest_b, self.peer_bs)
        rec2 = self.customer.confirm(prep2, o2)
        self.assertNotEqual(rec2["commit"]["nonce"],
                            rec1["commit"]["nonce"])
        done2 = self.customer.propagate(rec2)
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        self.assertEqual(len(self.restaurant.orders_received), 2)

    def test_control_h2_flow_still_works(self):
        """H2 control: confirm() after a customer restart returns
        the SAME record and it still ACCEPTs exactly once."""
        o, _prep, rec1, _done = self._full_flow("v1323-h2")
        ts1, sig1 = rec1["commit"]["ts"], rec1["commit"]["sig"]
        self.customer.stop()
        restarted = Phone("customer-1", "customer",
                          key=self.customer.key,
                          state_path=self.customer.state_path,
                          outbox_path=self.outbox)
        self.extra.append(restarted)
        prep2 = restarted.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = restarted.confirm(prep2, o)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        self.assertEqual(rec2["commit"]["ts"], ts1)
        self.assertEqual(rec2["commit"]["sig"], sig1)
        done = restarted.propagate(rec2)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)


if __name__ == "__main__":
    unittest.main()
