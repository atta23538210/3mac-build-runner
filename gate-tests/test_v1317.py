#!/usr/bin/env python3
"""v13.17 attack-pass regressions: degenerate known-private-key
identities, blob AAD binding at store/confirm, quote address
binding + single-use + timely-confirm accept after quote expiry,
legacy-migration deadline re-evaluated per access, refresh_record
highest-seq, receipt revision exact-int, line-reader framing.
Run: python3 -m unittest -v test_v1317"""
import copy
import os
import socket
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (KeyPair, Phone, _read_line_deadline, _valid_order,
                 beacon_ok, make_beacon, now_s, pub_from_b64, verify)


class SmallKeyIdentityTest(unittest.TestCase):
    def test_small_keys_rejected_everywhere(self):
        for k in (1, 2, 16, v13.N - 1):
            kp = KeyPair(k)
            with self.assertRaises(ValueError):
                pub_from_b64(kp.pub_b64)
            sig = kp.sign(b"x")
            self.assertFalse(verify(kp.pub_b64, b"x", sig))

    def test_small_key_beacon_and_quote_rejected(self):
        rest = Phone("restaurant-1", "restaurant", key=KeyPair(1))
        cust = Phone("customer-1", "customer")
        try:
            beacon = make_beacon(rest, "beni-suef")
            self.assertFalse(beacon_ok(beacon))
            items = [{"name": "koshari", "qty": 1,
                      "price_piasters": 4500}]
            quote = rest.make_quote(items, cust.key.pub_b64,
                                    discount_piasters=4500,
                                    address="a")
            order = {"restaurant": rest.peer_id, "items": items,
                     "address": "a", "total_piasters": 0,
                     "quote": quote}
            self.assertFalse(_valid_order(
                order, restaurant_pub=rest.key.pub_b64,
                customer_pub=cust.key.pub_b64, require_quote=True,
                live_quote=True))
        finally:
            rest.stop(); cust.stop()


class LegacyDeadlineTest(unittest.TestCase):
    def test_deadline_closes_without_restart(self):
        ph = Phone("peer-1", "peer", legacy_migration=True,
                   legacy_migration_until=now_s() + 1)
        try:
            self.assertTrue(ph.legacy_migration)
            time.sleep(1.2)
            self.assertFalse(ph.legacy_migration)
        finally:
            ph.stop()


class QuoteBindingTest(unittest.TestCase):
    def setUp(self):
        self.rest = Phone("restaurant-1", "restaurant")
        self.cust = Phone("customer-1", "customer")
        self.items = [{"name": "koshari", "qty": 2,
                       "price_piasters": 4500}]

    def tearDown(self):
        self.rest.stop(); self.cust.stop()

    def test_address_bound_quote(self):
        quote = self.rest.make_quote(
            self.items, self.cust.key.pub_b64,
            delivery_fee_piasters=0, address="near-street")
        base = {"restaurant": self.rest.peer_id,
                "items": copy.deepcopy(self.items),
                "total_piasters": quote["total_piasters"],
                "quote": quote}
        kw = dict(restaurant_pub=self.rest.key.pub_b64,
                  customer_pub=self.cust.key.pub_b64,
                  require_quote=True, live_quote=True)
        self.assertTrue(_valid_order(
            {**base, "address": "near-street"}, **kw))
        self.assertFalse(_valid_order(
            {**base, "address": "far-away"}, **kw))
        self.assertFalse(_valid_order(base, **kw))


class FlowV1317Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def quoted_order(self, crid, ttl=900):
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=100, discount_piasters=500,
            ttl=ttl, address=ORDER["address"])
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": quote["total_piasters"],
                "quote": quote}

    def test_quote_single_use(self):
        order1 = self.quoted_order("v1317-q1")
        # second order reuses the SAME quote object, new crid
        order2 = {**copy.deepcopy(order1),
                  "client_request_id": "v1317-q2"}
        recs = []
        for order in (order1, order2):
            prep = self.customer.prepare(order, self.rest_b,
                                         self.peer_bs)
            self.assertEqual(prep["state"], "PREPARED")
            rec = self.customer.confirm(prep, order)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL")
            recs.append(rec)
        self.assertEqual(self.customer.propagate(recs[0])["state"],
                         "ACCEPTED")
        # duplicate of the SAME record still returns the accept
        self.assertEqual(self.customer.propagate(recs[0])["state"],
                         "ACCEPTED")
        # but the quote cannot fund a second, different order
        self.assertNotEqual(self.customer.propagate(recs[1])["state"],
                            "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_timely_confirm_accepts_after_quote_expiry(self):
        order = self.quoted_order("v1317-timely", ttl=2)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL")
        time.sleep(2.5)          # restaurant "offline" past expiry
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")

    def test_store_rejects_wrong_aad_blob(self):
        order = {**copy.deepcopy(ORDER),
                 "restaurant": self.restaurant.peer_id,
                 "client_request_id": "v1317-aad"}
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED")
        # tamper AAD in a copy of the prepared blob: confirm refuses
        bad = copy.deepcopy(prep)
        bad["blob"] = {**bad["blob"], "aad": "00" * 32}
        self.assertEqual(self.customer.confirm(bad, order)["state"],
                         "DRAFT")


class RefreshSeqTest(unittest.TestCase):
    def test_stale_beacon_does_not_override_fresh(self):
        tmp = tempfile.TemporaryDirectory()
        points, restaurant, peers, customer, rest_b, peer_bs = \
            make_world(outbox=os.path.join(tmp.name, "o.jsonl"))
        try:
            order = {**copy.deepcopy(ORDER),
                     "restaurant": restaurant.peer_id,
                     "client_request_id": "v1317-refresh"}
            prep = customer.prepare(order, rest_b, peer_bs)
            rec = customer.confirm(prep, order)
            fresh = make_beacon(restaurant, "beni-suef")
            stale = copy.deepcopy(rest_b)
            self.assertGreater(fresh["seq"], stale["seq"])
            out = customer.refresh_record(rec, [fresh, stale])
            self.assertEqual(out["restaurant_addr"], fresh["addr"])
            out = customer.refresh_record(rec, [stale, fresh])
            self.assertEqual(out["restaurant_addr"], fresh["addr"])
        finally:
            for p in points:
                p.stop()
            for ph in [restaurant, customer, *peers]:
                ph.stop()
            tmp.cleanup()


class FramingTest(unittest.TestCase):
    def test_drip_and_trailing(self):
        a, b = socket.socketpair()
        try:
            b.sendall(b'{"x":1}')
            b.sendall(b"\n")
            line = _read_line_deadline(a, time.monotonic() + 2)
            self.assertEqual(line, b'{"x":1}\n')
        finally:
            a.close(); b.close()
        a, b = socket.socketpair()
        try:
            b.sendall(b'{"x":1}\n{"y":2}\n')
            with self.assertRaises(OSError):
                _read_line_deadline(a, time.monotonic() + 2)
        finally:
            a.close(); b.close()


if __name__ == "__main__":
    unittest.main()
