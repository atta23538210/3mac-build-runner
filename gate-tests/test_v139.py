#!/usr/bin/env python3
"""v13.9 crypto-audit regressions: blob transplant (AAD-bound v5),
salted order hash + customer-bound wrapper, mandatory peer_id,
128-bit request ids, nested-JSON rejection, challenge signing bound,
degenerate ephemeral fail-closed, legacy deadline, production pin,
verify-cache negative flood, small-point constants.
Run: python3 -m unittest -v test_v139"""
import copy
import os
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import (KeyPair, Phone, _is_small_point, _strict_json, canonical,
                 decrypt_with, encrypt_to, now_s, rpc, scalar_mult,
                 sha256_hex, verify)


def order(crid):
    return {**ORDER, "client_request_id": crid}


class WorldTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))
        self.extra = []

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers,
                   *self.extra]:
            ph.stop()
        self.tmp.cleanup()

    def flow(self, crid):
        o = order(crid)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return o, prep, rec

    def test_flow_accepted_order_unchanged_salted_hash(self):
        o, prep, rec = self.flow("v139-flow")
        self.assertEqual(prep["blob"]["v"], 5)
        # peers/commit see no deterministic basket hash to dictionary
        self.assertNotEqual(prep["hash"], sha256_hex(canonical(o)))
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received, [o])

    def test_blob_transplant_to_other_customer_refused(self):
        # audit exploit: captured victim blob+hash, re-stored under the
        # attacker's key with a fresh nonce, fresh receipts, fresh
        # attacker-signed commit -- must not be accepted
        _, prep, _ = self.flow("v139-victim")
        attacker = Phone("attacker", "customer")
        self.extra.append(attacker)
        nonce = "d" * 32
        receipts, addrs = [], []
        for peer in self.peers[:2]:
            msg = attacker._store_msg(
                "ord-" + nonce, prep["blob"], prep["hash"], nonce, 1,
                self.restaurant.key.pub_b64, peer_id=peer.peer_id)
            reply = rpc(peer.addr, msg)
            # v13.17: peers refuse the transplanted blob at store
            # time (AAD binds victim customer/nonce), so no receipt
            # is ever issued for it -- stronger than commit refusal
            self.assertIn("error", reply, reply)
            addrs.append(list(peer.addr))
        commit = {"type": "commit", "proto": 1, "order_id": "ord-" + nonce,
                  "hash": prep["hash"], "nonce": nonce, "revision": 1,
                  "ciphertext_hash": sha256_hex(canonical(prep["blob"])),
                  "restaurant_key_id": self.restaurant.peer_id,
                  "receipt_peers": [p.peer_id for p in self.peers[:2]],
                  "customer_pub": attacker.key.pub_b64,
                  "ts": now_s(), "expiry": now_s() + 86400}
        commit["sig"] = sign_body(attacker.key, commit)
        reply = rpc(self.restaurant.addr,
                    {"cmd": "commit", "proto": 1, "commit": commit,
                     "peer_addrs": addrs, "receipts": receipts,
                     "blob": prep["blob"]})
        self.assertIn("error", reply, reply)
        self.assertEqual(self.restaurant.orders_received, [])

    def test_customer_pub_mismatch_refused_at_prepare(self):
        bad = {**order("v139-custpub"),
               "customer_pub": KeyPair().pub_b64}
        with self.assertRaises(ValueError):
            self.customer.prepare(bad, self.rest_b, self.peer_bs)

    def test_peer_id_mandatory_and_cross_peer_replay_refused(self):
        _, prep, _ = self.flow("v139-peerid")
        peer = next(p for p in self.peers
                    if p.peer_id == prep["receipts"][0]["peer_id"])
        other = next(p for p in self.peers if p is not peer)
        # no peer_id: refused outside a legacy-migration window
        got = self.customer._signed_fetch(peer.addr, prep["order_id"])
        self.assertIn("error", got)
        # bound to peer, replayed at another peer: refused
        ts = now_s()
        body = {"type": "fetch", "proto": 1, "order_id": prep["order_id"], "ts": ts,
                "req": "ab" * 16, "peer_id": peer.peer_id}
        msg = {"cmd": "fetch", "proto": 1, "order_id": prep["order_id"], "ts": ts,
               "req": body["req"], "peer_id": peer.peer_id,
               "pub": self.customer.key.pub_b64,
               "sig": sign_body(self.customer.key, body)}
        self.assertIn("blob", rpc(peer.addr, msg))
        self.assertIn("error", rpc(other.addr, msg))
        # new request ids are 128-bit
        got = self.customer._signed_fetch(peer.addr, prep["order_id"],
                                          peer_id=peer.peer_id)
        self.assertIn("blob", got)
        self.assertTrue(any(len(k[1]) == 32 for k in peer._seen_fetch))

    def test_production_prepare_requires_pinned_restaurant(self):
        prod = Phone("prod-cust", "customer", addr_mode="production")
        self.extra.append(prod)
        # production-valid beacon (global addr, correctly signed)
        body = {"type": "beacon", "proto": 1, "peer_id": self.restaurant.peer_id,
                "label": "restaurant-1", "role": "restaurant",
                "region": "beni-suef", "addr": ["8.8.8.8", 8080],
                "pub": self.restaurant.key.pub_b64,
                "issued": now_s(), "expiry": now_s() + 3600, "seq": 1}
        beacon = {**body,
                  "sig": sign_body(self.restaurant.key, body)}
        with self.assertRaisesRegex(ValueError, "pin required"):
            prod.prepare(order("v139-prod"), beacon, [])


class CryptoUnitTest(unittest.TestCase):
    def test_aad_context_binding(self):
        rest = KeyPair()
        ctx = {"customer_pub": "c", "nonce": "n", "revision": 1}
        blob = encrypt_to(rest.pub_b64, b"order", context=ctx)
        self.assertEqual(blob["v"], 5)
        self.assertEqual(decrypt_with(rest, blob, context=ctx), b"order")
        for bad in (None, {**ctx, "nonce": "x"}, {**ctx, "revision": 2}):
            with self.assertRaises(ValueError):
                decrypt_with(rest, blob, context=bad)
        # unbound v4 cannot satisfy a bound context
        v4 = encrypt_to(rest.pub_b64, b"order")
        with self.assertRaises(ValueError):
            decrypt_with(rest, v4, context=ctx)
        self.assertEqual(decrypt_with(rest, v4), b"order")

    def test_degenerate_ephemeral_fails_closed(self):
        rest = KeyPair()
        real = v13.KeyPair
        v13.KeyPair = lambda priv=None: real(priv=1)   # eph pub == G
        try:
            with self.assertRaises(ValueError):
                encrypt_to(rest.pub_b64, b"order")
        finally:
            v13.KeyPair = real

    def test_small_point_constants(self):
        # v13.20 fix 8: the small-point bound moved from k<=16 to
        # k<=65536 -- 17 was previously (wrongly) asserted NOT small,
        # which pinned the very bug that let k=17/100/65536 recipient
        # keys through (blob brute-forced in ~0.01s).  The expectation
        # below now reflects the fixed bound; 65537 stays admissible.
        for k in (1, 2, 16, 17, 100, 65536):
            self.assertTrue(_is_small_point(scalar_mult(k)))
            self.assertTrue(_is_small_point(scalar_mult(v13.N - k)))
        self.assertFalse(_is_small_point(scalar_mult(65537)))
        self.assertFalse(_is_small_point(None))

    def test_nested_json_clean_rejection(self):
        deep = b"[" * 10000 + b"]" * 10000
        with self.assertRaises(ValueError):
            _strict_json(deep)
        # brackets inside strings do not count
        self.assertEqual(_strict_json(b'{"a": "[[[[[[[["}'),
                         {"a": "[[[[[[[["})

    def test_verify_cache_negative_flood_keeps_positive(self):
        key = KeyPair()
        sig = key.sign(b"legit-v139")
        self.assertTrue(verify(key.pub_b64, b"legit-v139", sig))
        for i in range(1100):
            verify(key.pub_b64, b"junk-v139-%d" % i, sig)
        self.assertLessEqual(len(v13._verify_cache), 1024)
        # positive entry survived the negative flood (still cached:
        # corrupting the sig copy does not matter, cache key is exact)
        self.assertTrue(verify(key.pub_b64, b"legit-v139", sig))

    def test_challenge_signing_rate_bounded(self):
        phone = Phone("chal", "peer")
        try:
            phone._challenge_rate = [2.0, v13.time.monotonic()]
            replies = [rpc(phone.addr, {"cmd": "challenge", "proto": 1,
                                        "challenge": "abcdefgh"})
                       for _ in range(10)]
            signed = [r for r in replies if "sig" in r]
            limited = [r for r in replies
                       if r.get("error") == "challenge rate limited"]
            self.assertLessEqual(len(signed), 4)   # burst + refill slack
            self.assertGreaterEqual(len(limited), 6)
        finally:
            phone.stop()

    def test_legacy_window_deadline(self):
        past = Phone("legacy-past", "peer", legacy_migration=True,
                     legacy_migration_until=now_s() - 10)
        future = Phone("legacy-future", "peer", legacy_migration=True,
                       legacy_migration_until=now_s() + 3600)
        try:
            self.assertFalse(past.legacy_migration)
            self.assertTrue(future.legacy_migration)
        finally:
            past.stop()
            future.stop()


if __name__ == "__main__":
    unittest.main()
