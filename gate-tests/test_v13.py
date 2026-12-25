#!/usr/bin/env python3
"""Tests for the v13 prototype. Run: python3 -m unittest -v test_v13"""
import json
import os
import statistics
import tempfile
import time
import unittest

from v13 import (Down, KeyPair, MeetingPoint, Phone, canonical, decrypt_with,
                 encrypt_to, scalar_mult, verify, G, N, P)


def make_world(n_peers=5, n_points=3, outbox=None):
    # v13.1: receipts require durable state_path+fsync, so every phone
    # in the world gets its own state file in a temp dir
    state_dir = tempfile.mkdtemp(prefix="v13-state-")
    points = [MeetingPoint(f"mp{i}") for i in range(n_points)]
    restaurant = Phone("restaurant-1", "restaurant",
                       state_path=os.path.join(state_dir, "restaurant.json"))
    ORDER["restaurant"] = restaurant.peer_id   # identity = key fingerprint
    peers = [Phone(f"peer-{i}", "peer",
                   state_path=os.path.join(state_dir, f"peer-{i}.json"))
             for i in range(n_peers)]
    customer = Phone("customer-1", "customer", outbox_path=outbox,
                     state_path=os.path.join(state_dir, "customer.json"))
    for phone in [restaurant, customer, *peers]:
        phone.announce(points, "beni-suef")
    beacons = customer.discover(points, "beni-suef")
    rest_b = next(b for b in beacons if b["role"] == "restaurant")
    peer_bs = [b for b in beacons if b["role"] == "peer"]
    return points, restaurant, peers, customer, rest_b, peer_bs


ORDER = {"restaurant": "restaurant-1",
         "items": [{"name": "koshari", "qty": 2, "price_piasters": 4500}],
         "address": "secret-address-xyz", "total_piasters": 9000}


class CryptoTest(unittest.TestCase):
    def test_curve_sanity(self):
        self.assertIsNone(scalar_mult(N))                 # n*G = infinity
        neg = scalar_mult(N - 1)
        self.assertEqual(neg, (G[0], (-G[1]) % P))

    def test_sign_verify_tamper(self):
        k = KeyPair()
        sig = k.sign(b"hello")
        self.assertTrue(verify(k.pub_b64, b"hello", sig))
        self.assertFalse(verify(k.pub_b64, b"hellx", sig))
        self.assertFalse(verify(KeyPair().pub_b64, b"hello", sig))

    def test_encrypt_only_restaurant_reads(self):
        rest, other = KeyPair(), KeyPair()
        blob = encrypt_to(rest.pub_b64, b"secret-address-xyz")
        self.assertEqual(decrypt_with(rest, blob), b"secret-address-xyz")
        with self.assertRaises(Exception):
            decrypt_with(other, blob)
        self.assertNotIn("secret", json.dumps(blob))


class FlowTest(unittest.TestCase):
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

    def test_full_flow_prepare_confirm_accept(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED")
        self.assertEqual(len(prep["receipts"]), 2)
        self.assertEqual(len({r["peer_id"] for r in prep["receipts"]}), 2)
        rec = self.customer.confirm(prep, ORDER)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL")
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received, [ORDER])

    def test_meeting_points_hold_no_orders(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        self.customer.confirm(prep, ORDER)
        for pt in self.points:
            dump = json.dumps(pt.beacons)
            self.assertNotIn("koshari", dump)
            self.assertNotIn("secret-address", dump)
            self.assertNotIn(prep["order_id"], dump)

    def test_peer_cannot_read_order(self):
        self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        for peer in self.peers:
            dump = json.dumps(peer.stored)
            self.assertNotIn("koshari", dump)
            self.assertNotIn("secret-address", dump)

    def test_confirm_is_local_even_if_everything_dies(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        for pt in self.points:
            pt.stop()
        self.restaurant.stop()
        for peer in self.peers:
            peer.stop()
        t0 = time.perf_counter()
        rec = self.customer.confirm(prep, ORDER)   # no network on this path
        ms = (time.perf_counter() - t0) * 1000
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL")
        self.assertLess(ms, 1000)
        # honest state: confirmed locally, NOT delivered
        result = self.customer.propagate(rec, retries=2, backoff=0.05)
        self.assertEqual(result["state"], "CONFIRMED_LOCAL")

    def test_basket_changed_after_prepare_refused(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        changed = {**ORDER, "total_piasters": 1}
        rec = self.customer.confirm(prep, changed)
        self.assertEqual(rec["state"], "DRAFT")

    def test_forged_and_expired_receipts_rejected(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        good = prep["receipts"][0]
        forged = {**good, "order_hash": "0" * 64}
        self.assertFalse(Phone._receipt_valid(
            forged, prep["order_id"], prep["hash"], prep["nonce"], 1))
        expired = {**good, "expiry": 1}
        self.assertFalse(Phone._receipt_valid(
            expired, prep["order_id"], prep["hash"], prep["nonce"], 1))

    def test_one_meeting_point_down_others_answer(self):
        self.points[0].stop()
        self.points[1].stop()
        fresh = Phone("customer-2", "customer")
        try:
            beacons = fresh.discover(self.points, "beni-suef")
            self.assertTrue(any(b["role"] == "restaurant" for b in beacons))
        finally:
            fresh.stop()

    def test_all_points_down_new_phone_fails_honestly_then_recovers(self):
        for pt in self.points:
            pt.stop()
        fresh = Phone("customer-3", "customer")
        try:
            with self.assertRaises(Down):
                fresh.discover(self.points, "beni-suef")
        finally:
            fresh.stop()
        # a point comes back -> discovery works again
        self.points.append(MeetingPoint("mp-back"))
        for phone in [self.restaurant, *self.peers]:
            phone.announce([self.points[-1]], "beni-suef")
        fresh2 = Phone("customer-4", "customer")
        try:
            beacons = fresh2.discover([self.points[-1]], "beni-suef")
            self.assertTrue(any(b["role"] == "restaurant" for b in beacons))
        finally:
            fresh2.stop()

    def test_order_never_lost_across_restart_and_outage(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, ORDER)
        # restaurant dies before propagation; customer "restarts"
        self.restaurant.stop()
        result = self.customer.propagate(rec, retries=2, backoff=0.05)
        self.assertEqual(result["state"], "CONFIRMED_LOCAL")
        saved = self.customer.load_outbox()
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["commit"]["order_id"], prep["order_id"])
        # restaurant returns (same identity key, new address); the saved
        # outbox commit still delivers after address refresh via discovery
        rest_key = self.restaurant.key
        self.restaurant = Phone("restaurant-1", "restaurant", key=rest_key)
        saved[0]["restaurant_addr"] = list(self.restaurant.addr)
        done = self.customer.propagate(saved[0], retries=3, backoff=0.05)
        self.assertEqual(done["state"], "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received, [ORDER])

    def test_duplicate_commit_accepted_once(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, ORDER)
        first = self.customer.propagate(rec)
        second = self.customer.propagate(rec)
        self.assertEqual(first["state"], "ACCEPTED")
        self.assertEqual(second["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_warm_prepare_and_confirm_timing(self):
        prep_ms, confirm_ms = [], []
        for _ in range(30):
            t0 = time.perf_counter()
            prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
            prep_ms.append((time.perf_counter() - t0) * 1000)
            self.assertEqual(prep["state"], "PREPARED")
            t0 = time.perf_counter()
            rec = self.customer.confirm(prep, ORDER)
            confirm_ms.append((time.perf_counter() - t0) * 1000)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL")
        prep_ms.sort(); confirm_ms.sort()
        p95 = lambda xs: xs[int(0.95 * len(xs)) - 1]
        print(f"\n[timing localhost] warm prepare ms: "
              f"p50={statistics.median(prep_ms):.1f} p95={p95(prep_ms):.1f} "
              f"max={prep_ms[-1]:.1f}")
        print(f"[timing localhost] local confirm ms: "
              f"p50={statistics.median(confirm_ms):.2f} "
              f"p95={p95(confirm_ms):.2f} max={confirm_ms[-1]:.2f}")
        self.assertLess(p95(prep_ms), 1000)
        self.assertLess(p95(confirm_ms), 1000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
