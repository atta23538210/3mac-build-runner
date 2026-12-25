#!/usr/bin/env python3
"""v13.22-fix-A regressions (attack round 3, group A: receipt and
quote verification) -- H1, M1, M2, M5, M6.

Every attack test below FAILS on the unmodified v13.21 base and
PASSES after the fix; every control test passes on both (it pins
the honest behaviour the fix must not break). Verified by running
this file against a pristine v13.21 copy in /tmp before the fix
(see the fix-A report for the numbers).

Fake clock: the same in-process technique the repo tests use
(test_v1311, test_v1320_fix7) -- v13.now_s is patched with an
offset for the duration of one attack, then restored. Real time
is never slept through; all time travel is the patch.

Run: python3 -m unittest -v test_v1322_fix_A
"""
import copy
import os
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, KeyPair, canonical,
                 encrypt_to, key_id_of, rpc, sha256_hex, sign_body,
                 _valid_order)


class _FakeClock:
    """Patch v13.now_s by +offset seconds; restore on exit."""

    def __init__(self, offset):
        self.offset = offset
        self.real = v13.now_s

    def __enter__(self):
        real = self.real
        v13.now_s = lambda: real() + self.offset
        return self

    def __exit__(self, *exc):
        v13.now_s = self.real
        return False


class FixATest(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s  # never leak a fake clock
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))
        self.peer_by_id = {p.peer_id: p for p in self.peers}
        self.extra = []

    def tearDown(self):
        v13.now_s = self._real_now_s
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers,
                   *self.extra]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    # -- helpers ----------------------------------------------------

    def free_order(self, crid, ttl=900):
        """Order whose total is 0 via a restaurant-signed quote:
        subtotal 9000 (ORDER items), no fees, discount 9000."""
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=0, discount_piasters=9000,
            ttl=ttl, address=ORDER["address"])
        self.assertEqual(quote["total_piasters"], 0)
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": 0, "quote": quote}, quote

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

    def _store_blob(self, blob, order_hash, nonce):
        """Store the blob honestly at the first two peers (real
        receipts, minted at the CURRENT now_s -- fake or real)."""
        receipts, addrs = [], []
        for b in self.peer_bs[:2]:
            reply = rpc(tuple(b["addr"]), self.customer._store_msg(
                "ord-" + nonce, blob, order_hash, nonce, 1,
                self.rest_b["pub"], peer_id=b["peer_id"]),
                addr_mode="simulation")
            self.assertIn("receipt", reply, reply)
            receipts.append(reply["receipt"])
            addrs.append(list(b["addr"]))
        return receipts, addrs

    def _resign(self, receipt, **changes):
        """Copy a receipt, apply field changes, re-sign with the
        peer key that owns it -- exactly what a peer-issued receipt
        with those fields would look like."""
        r = copy.deepcopy(receipt)
        r.update(changes)
        peer = self.peer_by_id[r["peer_id"]]
        body = {k: v for k, v in r.items() if k != "sig"}
        r["sig"] = sign_body(peer.key, body)
        return r

    def _record(self, blob, order_hash, nonce, receipts, addrs):
        commit = {"type": "commit", "proto": PROTOCOL_VERSION,
                  "order_id": "ord-" + nonce, "hash": order_hash,
                  "nonce": nonce, "revision": 1,
                  "ciphertext_hash": sha256_hex(canonical(blob)),
                  "restaurant_key_id": self.restaurant.peer_id,
                  "receipt_peers": [r["peer_id"] for r in receipts],
                  "customer_pub": self.customer.key.pub_b64,
                  "ts": v13.now_s(),
                  "expiry": v13.now_s() + COMMIT_MAX_AGE}
        commit = {**commit, "sig": sign_body(self.customer.key, commit)}
        return {"state": "CONFIRMED_LOCAL", "commit": commit,
                "blob": blob, "receipts": receipts,
                "peer_addrs": addrs,
                "restaurant_addr": list(self.rest_b["addr"]),
                "restaurant_pub": self.rest_b["pub"]}

    def _commit_msg(self, record):
        return {"cmd": "commit", "proto": PROTOCOL_VERSION,
                "commit": record["commit"],
                "peer_addrs": record["peer_addrs"],
                "receipts": record["receipts"],
                "blob": record["blob"]}

    # -- H1: self-signed receipts, direct blob, zero storage --------

    def test_h1_self_signed_receipts_direct_blob_refused(self):
        """H1, live proof (was code-read-only in round 3): client +
        restaurant only -- no peer ever stores anything. Two fresh
        attacker keys self-sign receipts with store_ts picked when
        the quote was live, commit carries the blob directly.
        Pre-fix: ACCEPTED, orders_received=1, total 0 (free order).
        Post-fix: refused at the restaurant, orders_received=0."""
        tmp = tempfile.TemporaryDirectory()
        (points, restaurant, peers, customer, rest_b,
         peer_bs) = make_world(n_peers=0, n_points=1,
                               outbox=os.path.join(tmp.name,
                                                   "outbox.jsonl"))
        self.extra += [restaurant, customer]
        try:
            self.assertEqual(peers, [])
            t0 = v13.now_s()
            items = copy.deepcopy(ORDER["items"])
            quote = restaurant.make_quote(
                items, customer.key.pub_b64,
                delivery_fee_piasters=0, discount_piasters=9000,
                ttl=900, address=ORDER["address"])
            order = {"restaurant": restaurant.peer_id, "items": items,
                     "address": ORDER["address"],
                     "client_request_id": "v1322-h1",
                     "total_piasters": 0, "quote": quote}
            with _FakeClock(2700):  # quote expired 1800s ago
                fake_now = v13.now_s()
                self.assertEqual(fake_now - t0, 2700)
                salt = customer._order_salt("v1322-h1",
                                            restaurant.peer_id)
                plain = canonical(customer._order_wrapper(order, salt))
                order_hash = sha256_hex(plain)
                nonce = customer._order_nonce("v1322-h1",
                                              restaurant.peer_id)
                blob = encrypt_to(
                    rest_b["pub"], plain,
                    context=customer._blob_context(
                        customer.key.pub_b64, rest_b["pub"], nonce, 1))
                ct_hash = sha256_hex(canonical(blob))
                receipts, addrs = [], []
                for port in (51001, 51002):
                    ak = KeyPair()  # fresh attacker key, unknown peer
                    store_ts = fake_now - 2700  # == t0, quote was live
                    receipt = {"type": "receipt",
                               "proto": PROTOCOL_VERSION,
                               "receipt_version": v13.RECEIPT_VERSION,
                               "order_id": "ord-" + nonce,
                               "order_hash": order_hash,
                               "ciphertext_hash": ct_hash,
                               "restaurant_key_id": restaurant.peer_id,
                               "customer_key_id": key_id_of(
                                   customer.key.pub_b64),
                               "revision": 1, "nonce": nonce,
                               "expiry": store_ts + v13.STORE_TTL,
                               "peer_id": key_id_of(ak.pub_b64),
                               "store_ts": store_ts,
                               "storage_policy": v13.STORAGE_POLICY,
                               "pub": ak.pub_b64,
                               "addr": ["127.0.0.1", port]}
                    receipt = {**receipt,
                               "sig": sign_body(ak, receipt)}
                    receipts.append(receipt)
                    addrs.append(["127.0.0.1", port])
                commit = {"type": "commit", "proto": PROTOCOL_VERSION,
                          "order_id": "ord-" + nonce,
                          "hash": order_hash, "nonce": nonce,
                          "revision": 1, "ciphertext_hash": ct_hash,
                          "restaurant_key_id": restaurant.peer_id,
                          "receipt_peers": [r["peer_id"]
                                            for r in receipts],
                          "customer_pub": customer.key.pub_b64,
                          "ts": fake_now,
                          "expiry": fake_now + COMMIT_MAX_AGE}
                commit = {**commit,
                          "sig": sign_body(customer.key, commit)}
                record = {"state": "CONFIRMED_LOCAL", "commit": commit,
                          "blob": blob, "receipts": receipts,
                          "peer_addrs": addrs,
                          "restaurant_addr": list(rest_b["addr"]),
                          "restaurant_pub": rest_b["pub"]}
                # the restaurant itself must refuse: no receipt
                # address serves the blob (nothing was ever stored).
                reply = restaurant._receive_commit(
                    {"cmd": "commit", "proto": PROTOCOL_VERSION,
                     "commit": commit, "peer_addrs": addrs,
                     "receipts": receipts, "blob": blob})
                self.assertIn("error", reply, reply)
                self.assertEqual(len(restaurant.orders_received), 0)
                result = customer.propagate(record)
                self.assertNotEqual(result["state"], "ACCEPTED", result)
                self.assertEqual(len(restaurant.orders_received), 0)
        finally:
            for p in points:
                p.stop()
            tmp.cleanup()

    def test_h1_honest_flow_still_accepted(self):
        """Control: the honest prepare/confirm/propagate flow --
        blob stored at two live peers, commit with direct blob --
        must still ACCEPT (the storage proof fetches it back)."""
        order, _q = self.free_order("v1322-h1-honest", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_h1_honest_flow_one_peer_down_still_accepted(self):
        """Control: one receipt peer dies between prepare and
        commit -- the proof needs only ONE receipt address to
        serve the blob, so the honest flow still accepts."""
        order, _q = self.free_order("v1322-h1-one-down", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        dead = self.peer_by_id[rec["receipts"][0]["peer_id"]]
        dead.stop()
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_h1_honest_flow_both_peers_down_refused(self):
        """v13.23-fix-A (round 4, R0) -- EXPECTATION CHANGED, and
        deliberately so: on v13.22 this test pinned the documented
        tradeoff "BOTH receipt peers unreachable => commit refused".
        Round 4 showed that tradeoff is a HIGH availability
        regression (6 honest flows break), so the gate was
        redesigned: with the receipt peers' live beacons carried in
        the record, both peers down now ACCEPTS via the beacon
        fallback. The refusal itself is still pinned, just where it
        belongs: test_v1323_fix_A.test_r0_no_beacons_no_fallback
        (same shape, beacons stripped => still refused) and
        test_h1_self_signed_receipts_direct_blob_refused (no
        beacons at all => still refused)."""
        order, _q = self.free_order("v1322-h1-both-down", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        for r in rec["receipts"]:
            self.peer_by_id[r["peer_id"]].stop()
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- M1: receipt without store_ts revives an expired quote -----

    def test_m1_receipt_without_store_ts_refused(self):
        """M1: quote (TTL 900) expired 1800s ago; the blob IS stored
        at both peers (so the H1 storage proof passes), but the
        receipts are the old v13.20 shape -- no store_ts, expiry
        picked by the caller (now+1350). The old fallback inferred
        issuance = expiry - STORE_TTL, i.e. while the quote was
        live. Pre-fix: ACCEPTED, orders_received=1. Post-fix: the
        restaurant refuses (bad receipt) and propagate refuses
        (bad record); orders_received=0."""
        order, quote = self.free_order("v1322-m1", ttl=900)
        with _FakeClock(2700):  # quote expired 1800s ago
            fake_now = v13.now_s()
            blob, order_hash, nonce = self._blob_for(
                order, "v1322-m1")
            receipts, addrs = self._store_blob(blob, order_hash, nonce)
            # strip store_ts, pick expiry like a v13.20 peer would
            # allow (any TTL 60..86400), re-sign with the peer keys
            forged = [self._resign(
                {k: v for k, v in r.items() if k != "store_ts"},
                expiry=fake_now + 1350) for r in receipts]
            record = self._record(blob, order_hash, nonce,
                                  forged, addrs)
            reply = self.restaurant._receive_commit(
                self._commit_msg(record))
            self.assertIn("error", reply, reply)
            self.assertEqual(reply.get("error"), "commit refused", reply)
            self.assertEqual(len(self.restaurant.orders_received), 0)
            result = self.customer.propagate(record)
            self.assertNotEqual(result["state"], "ACCEPTED", result)
            self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_m1_honest_fresh_receipts_expired_quote_refused(self):
        """Control for M1: same expired quote, but honest fresh
        receipts (store_ts=now, minted by the peers at fake time)
        -- refused on both versions: the quote was already dead
        when the receipts were minted. Pins the control the round-3
        report used."""
        order, quote = self.free_order("v1322-m1-ctrl", ttl=900)
        with _FakeClock(2700):  # quote expired 1800s ago
            blob, order_hash, nonce = self._blob_for(
                order, "v1322-m1-ctrl")
            receipts, addrs = self._store_blob(blob, order_hash, nonce)
            record = self._record(blob, order_hash, nonce,
                                  receipts, addrs)
            result = self.customer.propagate(record)
            self.assertNotEqual(result["state"], "ACCEPTED", result)
            self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_m1_honest_flow_fresh_receipts_accepted(self):
        """Control for M1: an honest flow with fresh receipts
        (which always carry store_ts) still accepts -- the
        store_ts requirement must not break the normal path."""
        order, _q = self.free_order("v1322-m1-honest", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- M2: one malicious peer drags receipt_issued back via min() -

    def test_m2_single_backdated_receipt_cannot_revive(self):
        """M2: quote expired 3800s ago. The blob IS stored at both
        peers at fake time (H1 proof passes). Receipt 1 is honest
        (store_ts=now); receipt 2 is re-signed by its own peer key
        with store_ts = expiry - 3900 (the band limit) and
        expiry = now+30. Pre-fix min() anchored liveness at the
        backdated receipt and the quote looked live: ACCEPTED.
        Post-fix max() anchors at the honest receipt: refused."""
        order, quote = self.free_order("v1322-m2", ttl=900)
        with _FakeClock(4700):  # quote expired 3800s ago
            fake_now = v13.now_s()
            blob, order_hash, nonce = self._blob_for(
                order, "v1322-m2")
            receipts, addrs = self._store_blob(blob, order_hash, nonce)
            forged = [receipts[0],
                      self._resign(receipts[1],
                                   expiry=fake_now + 30,
                                   store_ts=fake_now + 30 - 3900)]
            record = self._record(blob, order_hash, nonce,
                                  forged, addrs)
            reply = self.restaurant._receive_commit(
                self._commit_msg(record))
            self.assertIn("error", reply, reply)
            self.assertEqual(len(self.restaurant.orders_received), 0)
            result = self.customer.propagate(record)
            self.assertNotEqual(result["state"], "ACCEPTED", result)
            self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_m2_honest_receipts_expired_quote_refused(self):
        """Control for M2: same expired quote, both receipts honest
        -- refused on both versions."""
        order, quote = self.free_order("v1322-m2-ctrl", ttl=900)
        with _FakeClock(4700):  # quote expired 3800s ago
            blob, order_hash, nonce = self._blob_for(
                order, "v1322-m2-ctrl")
            receipts, addrs = self._store_blob(blob, order_hash, nonce)
            record = self._record(blob, order_hash, nonce,
                                  receipts, addrs)
            result = self.customer.propagate(record)
            self.assertNotEqual(result["state"], "ACCEPTED", result)
            self.assertEqual(len(self.restaurant.orders_received), 0)

    # -- M5: a lagging peer clock breaks fresh quotes --------------

    def _lagged_record(self, crid, lag, which):
        """Honest prepare/confirm, then re-sign `which` receipts
        ('one' or 'both') with store_ts = now - lag, as a peer
        whose clock lags `lag` seconds would mint them."""
        order, _q = self.free_order(crid, ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        now = v13.now_s()
        idx = (0,) if which == "one" else (0, 1)
        rec = copy.deepcopy(rec)
        for i in idx:
            rec["receipts"][i] = self._resign(
                rec["receipts"][i], store_ts=now - lag)
        return rec

    def test_m5_one_peer_lagging_120s_honest_flow_works(self):
        """M5 (single lagging peer): a fresh quote (issued seconds
        before prepare) with ONE receipt peer 120s behind must
        still accept. Pre-fix min() anchored at now-120 and the
        30s future-skew refused the quote; post-fix max() takes
        the on-time peer. Orders_received=1."""
        rec = self._lagged_record("v1322-m5-one", lag=120,
                                  which="one")
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_m5_both_peers_lagging_120s_honest_flow_works(self):
        """M5 (both lagging): BOTH receipt peers 120s behind must
        still accept a fresh quote -- this needs the unified skew
        (QUOTE_FUTURE_SKEW = CLOCK_SKEW = 300), not just max().
        Pre-fix: refused. Post-fix: ACCEPTED, orders_received=1."""
        rec = self._lagged_record("v1322-m5-both", lag=120,
                                  which="both")
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_m5_forged_revival_still_refused(self):
        """M5 guard: unifying the skew must NOT revive expired
        quotes -- quote expired 3800s ago, honest fresh receipts:
        still refused, orders_received=0."""
        order, quote = self.free_order("v1322-m5-revival", ttl=900)
        with _FakeClock(4700):  # quote expired 3800s ago
            blob, order_hash, nonce = self._blob_for(
                order, "v1322-m5-revival")
            receipts, addrs = self._store_blob(blob, order_hash, nonce)
            record = self._record(blob, order_hash, nonce,
                                  receipts, addrs)
            result = self.customer.propagate(record)
            self.assertNotEqual(result["state"], "ACCEPTED", result)
            self.assertEqual(len(self.restaurant.orders_received), 0)

    # -- M6: address-less quote transplanted to a far address ------

    def test_m6_make_quote_requires_address(self):
        """M6 (issuance): make_quote without an address must raise.
        Pre-fix it silently issued an address-less quote."""
        items = copy.deepcopy(ORDER["items"])
        with self.assertRaises(ValueError):
            self.restaurant.make_quote(
                items, self.customer.key.pub_b64,
                delivery_fee_piasters=500)

    def test_m6_addressless_quote_fails_validation(self):
        """M6 (validation): a restaurant-signed quote with the
        address stripped (re-signed, arithmetic intact) must fail
        _valid_order -- except inside the legacy migration window,
        where old durable state still loads (documented carve-out).
        Pre-fix it validated (the match was only enforced when the
        field was present)."""
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=500, address=ORDER["address"])
        order = {"restaurant": self.restaurant.peer_id,
                 "items": items, "address": ORDER["address"],
                 "total_piasters": quote["total_piasters"],
                 "quote": quote}
        kw = dict(restaurant_pub=self.restaurant.key.pub_b64,
                  customer_pub=self.customer.key.pub_b64,
                  require_quote=True, live_quote=True)
        self.assertTrue(_valid_order(order, **kw))
        stripped = {k: v for k, v in quote.items()
                    if k not in ("sig", "address")}
        stripped = {**stripped,
                    "sig": sign_body(self.restaurant.key, stripped)}
        self.assertFalse(_valid_order({**order, "quote": stripped},
                                      **kw))
        # legacy carve-out: loads only with allow_legacy (the
        # migration window), never on the live paths.
        self.assertTrue(_valid_order({**order, "quote": stripped},
                                     **{**kw, "allow_legacy": True}))

    def test_m6_address_bound_quote_flow_accepted(self):
        """Control for M6: the honest address-bound flow still
        accepts end to end."""
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=500, address=ORDER["address"])
        order = {"restaurant": self.restaurant.peer_id, "items": items,
                 "address": ORDER["address"],
                 "client_request_id": "v1322-m6-honest",
                 "total_piasters": quote["total_piasters"],
                 "quote": quote}
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_m6_transplant_to_far_address_refused(self):
        """Control for M6: a quote bound to a near address, used
        for a far address, is refused (the binding that already
        existed when the field was present)."""
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=500, address="near-street")
        order = {"restaurant": self.restaurant.peer_id,
                 "items": items, "address": "far-village-60km-away",
                 "total_piasters": quote["total_piasters"],
                 "quote": quote}
        kw = dict(restaurant_pub=self.restaurant.key.pub_b64,
                  customer_pub=self.customer.key.pub_b64,
                  require_quote=True, live_quote=True)
        self.assertFalse(_valid_order(order, **kw))
        with self.assertRaises(ValueError):
            self.customer.prepare(
                {**order, "client_request_id": "v1322-m6-far"},
                self.rest_b, self.peer_bs)


if __name__ == "__main__":
    unittest.main()
