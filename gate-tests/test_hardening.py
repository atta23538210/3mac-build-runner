#!/usr/bin/env python3
"""Adversarial tests for hardened v13. Run:
python3 -m unittest -v test_hardening"""
import copy
import json
import os
import socket
import tempfile
import threading
import time
import unittest

from test_v13 import ORDER, make_world
from v13 import sign_body, verify_body
from v13 import (KeyPair, MeetingPoint, Phone, _b64e, beacon_ok, canonical,
                 decrypt_with, encrypt_to, make_beacon, now_s, pub_from_b64,
                 rpc, verify)


class CryptoHardeningTest(unittest.TestCase):
    def test_invalid_curve_pub_rejected(self):
        bad = _b64e(b"\x04" + (1).to_bytes(32, "big")
                    + (1).to_bytes(32, "big"))   # (1,1) not on P-256
        with self.assertRaises(Exception):
            pub_from_b64(bad)
        k = KeyPair()
        self.assertFalse(verify(bad, b"x", k.sign(b"x")))
        with self.assertRaises(Exception):
            encrypt_to(bad, b"secret")

    def test_high_s_malleability_rejected(self):
        from v13 import N, _b64d
        k = KeyPair()
        raw = _b64d(k.sign(b"hello"))
        r, s = raw[:32], int.from_bytes(raw[32:], "big")
        mauled = _b64e(r + (N - s).to_bytes(32, "big"))
        self.assertTrue(verify(k.pub_b64, b"hello", k.sign(b"hello")))
        self.assertFalse(verify(k.pub_b64, b"hello", mauled))

    def test_sig_and_key_strictness(self):
        k = KeyPair()
        sig = k.sign(b"hello")
        self.assertFalse(verify(k.pub_b64, b"hello", sig + "QQ"))  # longer
        self.assertFalse(verify(k.pub_b64, b"hello", sig + "="))   # padding
        self.assertFalse(verify(k.pub_b64 + "QQ", b"hello", sig))
        with self.assertRaises(Exception):
            KeyPair(priv=0)
        with self.assertRaises(Exception):
            KeyPair(priv=-5)

    def test_blob_tamper_and_wrong_key(self):
        rest, other = KeyPair(), KeyPair()
        blob = encrypt_to(rest.pub_b64, b"order")
        tampered = {**blob, "ct": _b64e(b"\x00" * 5)}
        with self.assertRaises(Exception):
            decrypt_with(rest, tampered)
        with self.assertRaises(Exception):
            decrypt_with(other, blob)
        with self.assertRaises(Exception):
            decrypt_with(rest, {**blob, "extra": 1})


class WorldHardeningTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def _prepared_confirmed(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED")
        rec = self.customer.confirm(prep, ORDER)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL")
        return prep, rec

    def test_impersonator_cannot_claim_restaurant_identity(self):
        evil = Phone("restaurant-1", "restaurant")   # same label+role
        try:
            self.assertNotEqual(evil.peer_id, self.restaurant.peer_id)
            evil.announce(self.points, "beni-suef")
            beacons = self.customer.discover(self.points, "beni-suef")
            rests = [b for b in beacons if b["role"] == "restaurant"]
            self.assertEqual(len(rests), 2)          # label is not identity
            # pinned key rejects the impostor; order addressed to the real
            # restaurant cannot even be prepared for the impostor
            evil_b = next(b for b in rests if b["peer_id"] == evil.peer_id)
            with self.assertRaises(Exception):
                self.customer.prepare(
                    ORDER, evil_b, self.peer_bs,
                    expected_restaurant_pub=self.restaurant.key.pub_b64)
            with self.assertRaises(Exception):
                self.customer.prepare(ORDER, evil_b, self.peer_bs)
        finally:
            evil.stop()

    def test_forged_beacon_and_stale_replay_rejected(self):
        b = make_beacon(self.restaurant, "beni-suef")
        forged = {**b, "addr": ["127.0.0.1", 9]}     # sig no longer matches
        self.assertFalse(beacon_ok(forged))
        reply = rpc(self.points[0].addr,
                    {"cmd": "announce", "proto": 1, "beacon": forged})
        self.assertIn("error", reply)
        newer = make_beacon(self.restaurant, "beni-suef")
        self.assertTrue(rpc(self.points[0].addr,
                            {"cmd": "announce", "proto": 1, "beacon": newer}).get("ok"))
        reply = rpc(self.points[0].addr, {"cmd": "announce", "proto": 1, "beacon": b})
        self.assertIn("error", reply)                # older seq replay
        far = {**newer, "expiry": newer["issued"] + 10 ** 9}
        far["sig"] = self.restaurant.key.sign(
            canonical({k: v for k, v in far.items() if k != "sig"}))
        self.assertFalse(beacon_ok(far))             # ttl cap even if signed

    def test_one_peer_cannot_fake_two_receipts(self):
        # receipt must be bound to the exact beacon peer+key chosen
        prep, _ = self._prepared_confirmed()
        receipt = prep["receipts"][0]
        other_beacon = next(b for b in self.peer_bs
                            if b["peer_id"] != receipt["peer_id"])
        self.assertFalse(Phone._receipt_valid(
            receipt, prep["order_id"], prep["hash"], prep["nonce"], 1,
            other_beacon))
        # duplicate beacons of one peer in the race list count once
        one = [self.peer_bs[0]] * 5
        prep2 = self.customer.prepare(ORDER, self.rest_b, one)
        self.assertEqual(prep2["state"], "DRAFT")
        self.assertEqual(len(prep2["receipts"]), 1)

    def test_need_below_two_refused(self):
        with self.assertRaises(Exception):
            self.customer.prepare(ORDER, self.rest_b, self.peer_bs, need=1)
        with self.assertRaises(Exception):
            self.customer.prepare(ORDER, self.rest_b, self.peer_bs, need=0)

    def test_store_overwrite_and_unauthorized_fetch_blocked(self):
        prep, rec = self._prepared_confirmed()
        peer = next(p for p in self.peers
                    if p.peer_id == prep["receipts"][0]["peer_id"])
        evil_blob = encrypt_to(self.restaurant.key.pub_b64, b"evil")
        reply = rpc(peer.addr, {
            "cmd": "store", "order_id": prep["order_id"], "blob": evil_blob,
            "hash": "0" * 64, "nonce": prep["nonce"], "revision": 1,
            "ttl": 3600, "customer_pub": self.customer.key.pub_b64,
            "restaurant_pub": self.restaurant.key.pub_b64})
        self.assertIn("error", reply)                # first write wins
        stranger = Phone("stranger", "peer")
        try:
            got = stranger._signed_fetch(peer.addr, prep["order_id"])
            self.assertIn("error", got)              # fetch needs auth key
        finally:
            stranger.stop()
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received, [ORDER])

    def test_peer_deletes_blob_propagate_heals(self):
        prep, rec = self._prepared_confirmed()
        for peer in self.peers:
            peer.stored.clear()                      # every peer lies/deletes
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED")  # re-stored from outbox
        self.assertEqual(self.restaurant.orders_received, [ORDER])

    def test_fake_accept_rejected(self):
        prep, rec = self._prepared_confirmed()
        fake = {"type": "accept", "proto": 1, "order_id": prep["order_id"],
                "nonce": prep["nonce"], "hash": prep["hash"],
                "restaurant": self.restaurant.peer_id,
                "pub": self.restaurant.key.pub_b64, "ts": now_s(),
                "sig": KeyPair().sign(b"fake")}
        self.assertFalse(Phone._accept_valid(fake, rec))
        # a lying "restaurant" endpoint returning a fake accept must not
        # flip the customer to ACCEPTED
        liar = Phone("liar", "restaurant")
        try:
            liar._handle = lambda msg: {"accept": fake}
            liar.server.handler = liar._handle
            rec2 = {**rec, "restaurant_addr": list(liar.addr)}
            result = self.customer.propagate(rec2)
            self.assertEqual(result["state"], "CONFIRMED_LOCAL")
        finally:
            liar.stop()

    def test_duplicate_confirm_idempotent(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        first = self.customer.confirm(prep, ORDER)
        second = self.customer.confirm(prep, ORDER)
        self.assertEqual(first, second)
        self.assertEqual(len(self.customer.load_outbox()), 1)

    def test_concurrent_duplicate_commit_accepted_once(self):
        prep, rec = self._prepared_confirmed()
        results = []
        threads = [threading.Thread(
            target=lambda: results.append(self.customer.propagate(rec)))
            for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertTrue(all(r["state"] == "ACCEPTED" for r in results))
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_nonce_conflict_rejected(self):
        prep, rec = self._prepared_confirmed()
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        evil = copy.deepcopy(rec)
        evil["commit"] = {**evil["commit"], "hash": "1" * 64}
        body = {k: v for k, v in evil["commit"].items() if k != "sig"}
        evil["commit"]["sig"] = sign_body(self.customer.key, body)
        reply = rpc(self.restaurant.addr, {
            "cmd": "commit", "commit": evil["commit"],
            "peer_addrs": evil["peer_addrs"]})
        self.assertIn("error", reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_expired_receipt_confirm_refused(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        old = copy.deepcopy(prep)
        for receipt in old["receipts"]:
            receipt["expiry"] = now_s() + 30         # inside min margin
            body = {k: v for k, v in receipt.items() if k != "sig"}
            peer = next(p for p in self.peers
                        if p.peer_id == receipt["peer_id"])
            receipt["sig"] = sign_body(peer.key, body)
        rec = self.customer.confirm(old, ORDER)
        self.assertEqual(rec["state"], "DRAFT")

    def test_torn_outbox_line_tolerated(self):
        prep, rec = self._prepared_confirmed()
        with open(self.outbox, "a", encoding="utf-8") as fh:
            fh.write('{"state": "CONFIRMED_LOCAL", "commit": {"non')  # torn
            fh.write("\nnot json at all\n")
        saved = self.customer.load_outbox()
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["commit"]["nonce"], prep["nonce"])
        # tampered record (bad commit sig) is dropped, not propagated
        bad = copy.deepcopy(rec)
        bad["commit"] = {**bad["commit"], "hash": "2" * 64}
        with open(self.outbox, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(bad) + "\n")
        self.assertEqual(len(self.customer.load_outbox()), 1)

    def test_restaurant_dedupe_survives_restart(self):
        state = os.path.join(self.tmp.name, "rest-state.json")
        rest = Phone("restaurant-1", "restaurant", state_path=state)
        try:
            ORDER["restaurant"] = rest.peer_id
            rest.announce(self.points, "beni-suef")
            beacons = self.customer.discover(self.points, "beni-suef")
            rest_b = next(b for b in beacons
                          if b["peer_id"] == rest.peer_id)
            prep = self.customer.prepare(ORDER, rest_b, self.peer_bs)
            rec = self.customer.confirm(prep, ORDER)
            self.assertEqual(self.customer.propagate(rec)["state"],
                             "ACCEPTED")
            key = rest.key
            rest.stop()
            rest2 = Phone("restaurant-1", "restaurant", state_path=state,
                          key=key)
            try:
                rec2 = {**rec, "restaurant_addr": list(rest2.addr)}
                self.assertEqual(self.customer.propagate(rec2)["state"],
                                 "ACCEPTED")
                self.assertEqual(len(rest2.orders_received), 1)
            finally:
                rest2.stop()
        finally:
            ORDER["restaurant"] = self.restaurant.peer_id
            rest.stop()

    def test_malformed_and_oversized_input_bounded(self):
        peer = self.peers[0]
        for payload in [b"not json\n", b"[1,2,3]\n", b'{"cmd": 5}\n',
                        b'{"cmd":"store"}\n',
                        b'{"cmd":"lookup","region":"x","region":"y"}\n']:
            with socket.create_connection(peer.addr, timeout=2) as sock:
                sock.sendall(payload)
                reply = sock.recv(65536)
            self.assertIn(b"error", reply)
        with socket.create_connection(peer.addr, timeout=5) as sock:
            sock.sendall(b'{"cmd":"store","blob":"' + b"A" * 300000 + b'"}\n')
            reply = sock.recv(65536)
        self.assertIn(b"error", reply)
        # phone still alive and honest after the abuse
        body = {"type": "challenge", "proto": 1, "peer_id": peer.peer_id,
                "challenge": "abcdefgh", "ts": now_s()}
        reply = rpc(peer.addr, {"cmd": "challenge", "proto": 1, "challenge": "abcdefgh"})
        self.assertTrue(verify_body(
            peer.key.pub_b64,
            {k: v for k, v in reply.items() if k != "sig"},
            reply["sig"]))

    def test_store_ttl_and_size_caps(self):
        prep, _ = self._prepared_confirmed()
        peer = self.peers[0]
        base = {"cmd": "store", "proto": 1, "order_id": "ord-" + "a" * 32,
                "blob": prep["blob"], "hash": prep["hash"],
                "nonce": "a" * 32, "revision": 1, "ttl": 3600,
                "customer_pub": self.customer.key.pub_b64,
                "restaurant_pub": self.restaurant.key.pub_b64}
        for bad in [{**base, "ttl": 10 ** 9}, {**base, "ttl": -1},
                    {**base, "ttl": "3600"}, {**base, "revision": 0},
                    {**base, "hash": "xyz"}, {**base, "nonce": "short"}]:
            self.assertIn("error", rpc(peer.addr, bad))

    def test_meeting_point_lies_filtered(self):
        liar = MeetingPoint("liar")
        try:
            good = make_beacon(self.restaurant, "beni-suef")
            forged = {**good, "addr": ["127.0.0.1", 9]}
            liar.beacons = {good["peer_id"]: forged,
                            "f" * 32: {"junk": True},
                            "e" * 32: "not-a-dict"}
            fresh = Phone("fresh", "customer")
            try:
                beacons = fresh.discover([liar], "beni-suef")
                self.assertEqual(beacons, [])        # nothing forged passes
            finally:
                fresh.stop()
        finally:
            liar.stop()

    def test_cross_restaurant_replay_rejected(self):
        prep, rec = self._prepared_confirmed()
        other = Phone("other-restaurant", "restaurant")
        try:
            reply = rpc(other.addr, {"cmd": "commit", "proto": 1, "commit": rec["commit"],
                                     "peer_addrs": rec["peer_addrs"]})
            self.assertIn("error", reply)
            self.assertEqual(other.orders_received, [])
        finally:
            other.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
