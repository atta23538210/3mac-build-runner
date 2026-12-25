#!/usr/bin/env python3
"""v13.24 fix regressions (attack round 5 gate + Sybil/beacon report).

Two items, both measured on v13.23-work before the fix:

1. GATE BURST (HIGH regression, fix round 4): the 24-way duplicate
   commit burst regressed -- most replies arrived truncated/timed
   out (JSONDecodeError / TimeoutError) so the client saw
   CONFIRMED_LOCAL although the restaurant accepted exactly once.
   Root cause was a latency cascade, not corruption: every
   re-presentation re-ran receipt verifies + a state refresh under
   the file flock + storage-proof fetches/decrypts + a fresh accept
   signature + the commit-lock queue (handler p50 ~3.6s vs the 2.0s
   rpc timeout). The fix: (a) a fast duplicate path -- an
   already-accepted nonce whose digest is in the permanent
   `_executed` index is answered from the cache immediately, with
   no receipt re-validation, no state refresh, no storage proof,
   no decrypt/rehydration; (b) in-flight coalescing -- concurrent
   re-presentations of the same nonce poll the cached accept and
   return it as soon as it lands, reusing ONLY a duplicate accept,
   never an error; (c) deferred accept signing -- the fresh accept
   is minted only after the duplicate re-check inside the commit
   lock, so only the thread that actually accepts signs. Measured
   after the fix: 24/24 ACCEPTED in 1.42s (was 0-17/24 with
   timeouts); fetch_and_finalize n=1, storage_proof_ok n=1.

2. SYBIL + BEACONS (reported by a friend of Mahmoud's, with live
   proof claimed): two fresh attacker keys self-sign receipts AND
   beacons, nothing is stored anywhere, direct-blob commit ->
   ACCEPTED. REPRODUCED LIVE on v13.23-work, both variants:
   (A) live Sybil Phone objects -> ACCEPTED, orders_received=1;
   (B) bare keys with dead addrs, no server anywhere, correctly
   formed beacons -> ACCEPTED, orders_received=2. This is the
   DOCUMENTED residual test_documented_residual_sybil_plus_beacons
   (fix round 4, group A) -- not new, but real. It was NOT fixed
   in this round, and the reason is measured, not asserted: all
   three proposed options were tried in scratch copies against
   the 6 R0 tests + the honest flow:
     * option 1 (fetch the blob from >=1 receipt address even
       with a direct blob): attack refused, honest flows pass,
       but 6/6 R0 FAIL (dead peers / expired copies / deleted
       blob / partition / restart / chaos all need the fallback
       precisely when no peer serves a provable blob).
     * option 2 (peer_id must be in the restaurant's `known`
       with a live matching beacon): attack refused, honest
       flows pass, but 6/6 R0 FAIL -- the restaurant's `known`
       is EMPTY (measured 0 entries) in every R0 flow, and the
       partition test's fresh restaurant can only use the
       beacons carried in the records. AND option 2 is not even
       a real fix: if the attacker announces the Sybil beacons
       to the meeting points first (one RPC each) and the
       restaurant has discovered, the Sybils enter `known` and
       the attack PASSES again (measured: ACCEPTED).
     * option 3 (require_peer_diversity=True by default):
       attack refused, but the HONEST flow FAILS too -- every
       peer in simulation is on loopback, which is ONE host
       group, so the diversity check refuses every commit.
   The attack commit and the R0 partition commit are
   observationally identical to the restaurant (validly signed
   beacons + receipts presented inline, empty `known`); no gate
   change in this protocol can distinguish them. Closing it
   genuinely needs a trust anchor -- a signed registry of real
   devices, or a meeting point the restaurant itself queries
   live -- as the fix-A report already said. That is out of
   scope for this round; the gap stays pinned here (variant B,
   the exact acceptance-test setup) so it cannot silently
   regress into an unnoticed claim. Flip this test to assert
   refusal the day the trust anchor lands.

Run: python3 -m unittest -v test_v1324_fix
"""
import copy
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, KeyPair, Phone,
                 canonical, encrypt_to, key_id_of, make_beacon, now_s,
                 rpc, sha256_hex, sign_body)


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class Fix24Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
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

    def flow(self, o):
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def burst(self, rec, workers=24):
        """24 concurrent propagations of the same record."""
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(
                lambda _: self.customer.propagate(
                    rec, retries=3, backoff=0.05),
                range(workers)))

    # -- 1. gate burst: 24x, several rounds ------------------------

    def test_burst_24x_five_rounds(self):
        """Gate regression: 24 concurrent sends of the same commit,
        repeated for 5 fresh rounds. Every round: all 24 ACCEPTED,
        exactly 1 order at the restaurant, and every reply carries
        the SAME accept ts (the cached duplicate accept). On
        v13.23-work this was 0-17/24 with timeouts."""
        for round_no in range(5):
            _, rec = self.flow(order(f"burst24-{round_no}"))
            results = self.burst(rec)
            self.assertTrue(
                all(r["state"] == "ACCEPTED" for r in results),
                (round_no, results))
            self.assertEqual(len(self.restaurant.orders_received),
                             round_no + 1)
            accept_ts = {r["accept"]["ts"] for r in results}
            self.assertEqual(len(accept_ts), 1,
                             (round_no, accept_ts))

    # -- guards: the fast path must preserve fix-B behaviour --------

    def test_burst_after_eviction_no_requeue(self):
        """N-B3 guard under the burst: accept, evict the order from
        retention with the real trim (256 fillers), then re-present
        the same record 24x concurrently. Every reply must be the
        duplicate accept with the ORIGINAL accept ts.
        v13.28-fix-C (R8-M8, CHANGED EXPECTATION, documented):
        this test pinned the round-4 N-B3 rule ("the order must NOT
        come back into orders_received").  That rule is REVERSED
        by the R8-M8 fix: re-presentation now rehydrates the
        evicted order exactly once (retention stays 256 -- the
        rehydrated order takes one slot), so an ACCEPTED order
        always corresponds to a visible order at the restaurant
        (no ghost accept).  The duplicate replies still carry the
        original ts and no fresh accept / second execution occurs.
        See test_v1319.test_fair_trim_and_rehydrate (updated the
        same way)."""
        _, rec = self.flow(order("burst-evict"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        accept_ts = done["accept"]["ts"]
        for i in range(256):
            filler = order(f"burst-fill-{i:03d}")
            self.restaurant.orders_received.append(filler)
            self.restaurant._orders_customer.append(
                self.customer.key.pub_b64)
        self.restaurant._trim_orders_received()
        self.restaurant._save_state()
        self.assertEqual(len(self.restaurant.orders_received), 256)
        self.assertNotIn("burst-evict",
                         [o.get("client_request_id") for o in
                          self.restaurant.orders_received])
        results = self.burst(rec)
        self.assertTrue(
            all(r["state"] == "ACCEPTED" for r in results), results)
        self.assertTrue(
            all(r["accept"]["ts"] == accept_ts for r in results),
            results)
        self.assertEqual(len(self.restaurant.orders_received), 256)
        # v13.28-fix-C (R8-M8): rehydrated exactly once -- see the
        # docstring above.  The count pins "exactly once": the 24x
        # concurrent re-presentations must not re-queue 24 copies.
        self.assertIn("burst-evict",
                      [o.get("client_request_id") for o in
                       self.restaurant.orders_received])
        self.assertEqual(
            [o.get("client_request_id") for o in
             self.restaurant.orders_received].count("burst-evict"),
            1, "rehydrated order must appear exactly once")

    def test_legacy_record_falls_through_to_slow_path(self):
        """A legacy accepted record -- one whose digest never
        entered the permanent `_executed` index (as if accepted
        before fix B) -- must NOT take the fast path. It falls
        through to the slow path and is still answered as the
        duplicate accept with the same ts and exactly 1 order."""
        _, rec = self.flow(order("burst-legacy"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        accept_ts = done["accept"]["ts"]
        digest = v13.Phone._executed_digest(
            self.customer.key.pub_b64, rec["commit"]["nonce"])
        self.assertIn(digest, self.restaurant._executed)
        del self.restaurant._executed[digest]  # simulate legacy
        # re-present by direct rpc so the raw reply (with the
        # duplicate flag) is visible, not just propagate's record
        reply = rpc(tuple(self.rest_b["addr"]),
                    {"cmd": "commit", "proto": PROTOCOL_VERSION,
                     "commit": rec["commit"],
                     "peer_addrs": rec["peer_addrs"],
                     "receipts": rec["receipts"],
                     "blob": rec["blob"]},
                    addr_mode="simulation")
        self.assertIn("accept", reply, reply)
        self.assertEqual(reply["accept"]["ts"], accept_ts, reply)
        self.assertTrue(reply.get("duplicate"), reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_coalescing_follower_does_not_inherit_refusal(self):
        """Followers reuse ONLY a duplicate accept, never an error:
        24 concurrent presentations of the SAME commit with one
        receipt tampered (wrong ciphertext_hash, signature no
        longer valid) must ALL be refused -- no accept, 0 orders.
        A transient leader refusal must not be inherited as an
        accept, and no follower may time out waiting for an accept
        that never lands."""
        _, rec = self.flow(order("burst-refused"))
        bad = copy.deepcopy(rec)
        bad["receipts"][0]["ciphertext_hash"] = "0" * 64
        results = self.burst(bad)
        self.assertTrue(
            all(r["state"] != "ACCEPTED" for r in results), results)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    # -- 2. Sybil + beacons: documented residual (variant B) --------

    def test_sybil_bare_keys_direct_blob_documented_residual(self):
        """KNOWN RESIDUAL, documented honestly -- NOT a fix test.
        The parent's acceptance test, exact setup: client +
        restaurant only, two keys of ours (bare KeyPairs, dead
        addrs, NO server anywhere), two fake beacons, commit with
        the direct blob. Reproduced live on v13.23-work: ACCEPTED
        (orders_received=1 for this order), nothing stored
        anywhere. This test asserts the attack SUCCEEDS so the gap
        stays visible. See the module docstring for the measured
        reason no gate change in this protocol can close it
        without breaking the 6 R0 availability flows; flip this
        test to assert refusal when the device-registry trust
        anchor lands."""
        o = self._free_order("v1324-residual-b")
        blob, order_hash, nonce = self._blob_for(o, "v1324-residual-b")
        ct_hash = sha256_hex(canonical(blob))
        receipts, addrs, beacons = [], [], []
        for port in (51001, 51002):
            ak = KeyPair()
            pid = key_id_of(ak.pub_b64)
            receipt = {"type": "receipt", "proto": PROTOCOL_VERSION,
                       "receipt_version": v13.RECEIPT_VERSION,
                       "order_id": "ord-" + nonce,
                       "order_hash": order_hash,
                       "ciphertext_hash": ct_hash,
                       "restaurant_key_id": self.restaurant.peer_id,
                       "customer_key_id": key_id_of(
                           self.customer.key.pub_b64),
                       "revision": 1, "nonce": nonce,
                       "expiry": now_s() + v13.STORE_TTL,
                       "peer_id": pid, "store_ts": now_s(),
                       "storage_policy": v13.STORAGE_POLICY,
                       "pub": ak.pub_b64, "addr": ["127.0.0.1", port]}
            receipts.append({**receipt, "sig": sign_body(ak, receipt)})
            addrs.append(["127.0.0.1", port])
            b = {"type": "beacon", "proto": PROTOCOL_VERSION,
                 "peer_id": pid, "label": "phone", "role": "peer",
                 "region": "beni-suef", "addr": ["127.0.0.1", port],
                 "pub": ak.pub_b64, "issued": now_s(),
                 "expiry": now_s() + 3600, "seq": 1}
            beacons.append({**b, "sig": sign_body(ak, b)})
        record = self._record(blob, order_hash, nonce, receipts,
                              addrs)
        reply = self.restaurant._receive_commit(
            self._commit_msg(record, beacons=beacons))
        self.assertIn("accept", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- helpers for the Sybil test (mirrors test_v1323_fix_A) -------

    def _free_order(self, crid, ttl=900):
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=0, discount_piasters=9000,
            ttl=ttl, address=ORDER["address"])
        self.assertEqual(quote["total_piasters"], 0)
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": 0, "quote": quote}

    def _blob_for(self, ord_dict, crid, revision=1):
        cust = self.customer
        salt = cust._order_salt(crid, self.restaurant.peer_id)
        plain = canonical(cust._order_wrapper(ord_dict, salt))
        order_hash = sha256_hex(plain)
        nonce = cust._order_nonce(crid, self.restaurant.peer_id)
        blob = encrypt_to(
            self.rest_b["pub"], plain,
            context=cust._blob_context(
                cust.key.pub_b64, self.rest_b["pub"], nonce, revision))
        return blob, order_hash, nonce

    def _record(self, blob, order_hash, nonce, receipts, addrs,
                revision=1):
        commit = {"type": "commit", "proto": PROTOCOL_VERSION,
                  "order_id": "ord-" + nonce, "hash": order_hash,
                  "nonce": nonce, "revision": revision,
                  "ciphertext_hash": sha256_hex(canonical(blob)),
                  "restaurant_key_id": self.restaurant.peer_id,
                  "receipt_peers": [r["peer_id"] for r in receipts],
                  "customer_pub": self.customer.key.pub_b64,
                  "ts": now_s(), "expiry": now_s() + COMMIT_MAX_AGE}
        commit = {**commit, "sig": sign_body(self.customer.key, commit)}
        return {"state": "CONFIRMED_LOCAL", "commit": commit,
                "blob": blob, "receipts": receipts,
                "peer_addrs": addrs,
                "restaurant_addr": list(self.rest_b["addr"]),
                "restaurant_pub": self.rest_b["pub"]}

    def _commit_msg(self, record, beacons=None):
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": record["commit"],
               "peer_addrs": record["peer_addrs"],
               "receipts": record["receipts"],
               "blob": record["blob"]}
        if beacons is not None:
            msg["beacons"] = beacons
        return msg
