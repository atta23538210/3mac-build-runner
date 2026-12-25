#!/usr/bin/env python3
"""v13.10 money-invariant regressions: strict order schema, required
exact total, restaurant-signed quote (fees/discount/zero-price lines
only under a live bound quote), production/require_quote fail-closed,
legacy money schema only for durable-state load in migration window.
Run: python3 -m unittest -v test_v1310"""
import copy
import os
import tempfile
import unittest

from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import KeyPair, Phone, _valid_order, canonical, now_s


def order(crid=None, **kw):
    o = copy.deepcopy(ORDER)
    o["restaurant"] = "a" * 32   # schema tests: no world needed
    if crid:
        o["client_request_id"] = crid
    o.update(kw)
    return o


class SchemaTest(unittest.TestCase):
    def test_total_required_exact_and_schema_exact(self):
        self.assertTrue(_valid_order(order()))
        bad = [
            order(total_piasters=1),                 # stated != items
            order(total_piasters=9001),
            order(total_piasters=9000.0),            # float money
            order(total_piasters="9000"),            # string money
            order(total_piasters=True),              # bool money
            order(total_piasters=-9000),
            order(delivery_fee_piasters=2500),       # unknown fee field
            order(discount_piasters=9000),           # unknown discount
            order(service_fee_piasters=0),
            order(quote={"total_piasters": 1}),      # unsigned quote
            order(extra={"anything": 1}),            # unknown key
            order(items=[{"name": "x", "qty": 2,
                          "price_piasters": 0}], total_piasters=0),
            order(items=[{"name": "x", "qty": 1, "price_piasters": 1},
                         {"name": "x", "qty": 1,
                          "price_piasters": 8999}]),  # dup name, 2 prices
            order(items=[{"name": "x", "qty": 1000,
                          "price_piasters": 10 ** 9}] * 100,
                  total_piasters=10 ** 14),           # over money cap
        ]
        missing = order()
        del missing["total_piasters"]
        bad.append(missing)
        for o in bad:
            self.assertFalse(_valid_order(o), o)
        # legacy tolerance exists ONLY when explicitly requested
        # (durable-state load inside the migration window)
        self.assertTrue(_valid_order(missing, allow_legacy=True))
        self.assertFalse(_valid_order(order(), require_quote=True))


class QuoteTest(unittest.TestCase):
    def setUp(self):
        self.rest = Phone("restaurant-1", "restaurant")
        self.cust = Phone("customer-1", "customer")
        self.items = [{"name": "koshari", "qty": 2,
                       "price_piasters": 4500},
                      {"name": "free-drink", "qty": 1,
                       "price_piasters": 0}]
        self.quote = self.rest.make_quote(
            self.items, self.cust.key.pub_b64,
            delivery_fee_piasters=2500, service_fee_piasters=100,
            discount_piasters=600, address="secret-address-xyz")
        self.order = {"restaurant": self.rest.peer_id,
                      "items": copy.deepcopy(self.items),
                      "address": "secret-address-xyz",
                      "total_piasters": self.quote["total_piasters"],
                      "quote": self.quote}
        self.kw = dict(restaurant_pub=self.rest.key.pub_b64,
                       customer_pub=self.cust.key.pub_b64,
                       require_quote=True, live_quote=True)

    def tearDown(self):
        self.rest.stop()
        self.cust.stop()

    def test_signed_quote_arithmetic_and_zero_price_line(self):
        # 9000 + 2500 delivery + 100 service - 600 discount = 11000;
        # the zero-priced line is authorized by the signed quote
        self.assertEqual(self.quote["total_piasters"], 11000)
        self.assertTrue(_valid_order(self.order, **self.kw))

    def test_quote_tamper_transplant_expiry_all_fail_closed(self):
        def mutated(**kw):
            o = copy.deepcopy(self.order)
            o["quote"].update(kw)
            return o

        now = now_s()
        expired = mutated(issued=now - 2000, expiry=now - 1000)
        # re-sign the expired quote so ONLY expiry can refuse it
        body = {k: v for k, v in expired["quote"].items() if k != "sig"}
        expired["quote"]["sig"] = sign_body(self.rest.key, body)
        future = mutated(issued=now + 3600, expiry=now + 4500)
        body = {k: v for k, v in future["quote"].items() if k != "sig"}
        future["quote"]["sig"] = sign_body(self.rest.key, body)
        bad = [
            mutated(delivery_fee_piasters=0),        # fee tamper
            mutated(discount_piasters=11000),        # discount tamper
            mutated(total_piasters=1),
            mutated(subtotal_piasters=1),
            mutated(customer_pub=KeyPair().pub_b64),
            expired, future,
            {**self.order, "total_piasters": 9000},  # order != quote
            {**self.order, "items": [
                {"name": "koshari", "qty": 2, "price_piasters": 1},
                {"name": "free-drink", "qty": 1, "price_piasters": 0}]},
        ]
        for o in bad:
            self.assertFalse(_valid_order(o, **self.kw), o)
        # transplant: same quote presented by another customer, or
        # for another restaurant key, is refused
        other = Phone("other", "customer")
        try:
            self.assertFalse(_valid_order(
                self.order, **{**self.kw,
                               "customer_pub": other.key.pub_b64}))
            self.assertFalse(_valid_order(
                self.order, **{**self.kw,
                               "restaurant_pub": other.key.pub_b64}))
        finally:
            other.stop()
        # expired quote still validates structurally for state load
        self.assertTrue(_valid_order(
            expired, restaurant_pub=self.rest.key.pub_b64,
            customer_pub=self.cust.key.pub_b64, require_quote=True,
            live_quote=False))

    def test_make_quote_rejects_bad_money(self):
        for kw in (dict(delivery_fee_piasters=-1),
                   dict(discount_piasters=999999),
                   dict(service_fee_piasters=1.5),
                   dict(ttl=0), dict(ttl=10 ** 9)):
            with self.assertRaises(ValueError, msg=str(kw)):
                self.rest.make_quote(self.items, self.cust.key.pub_b64,
                                     **kw)
        with self.assertRaises(ValueError):
            self.cust.make_quote(self.items, self.cust.key.pub_b64)


class WorldQuoteTest(unittest.TestCase):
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

    def quoted_order(self, crid):
        items = [{"name": "koshari", "qty": 2, "price_piasters": 4500}]
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=2500, discount_piasters=500,
            address="secret-address-xyz")
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": "secret-address-xyz",
                "client_request_id": crid,
                "total_piasters": quote["total_piasters"],
                "quote": quote}

    def test_require_quote_flow_and_unquoted_refused(self):
        self.restaurant.require_quote = True
        self.customer.require_quote = True
        with self.assertRaisesRegex(ValueError, "signed quote required"):
            self.customer.prepare(order("v1310-unquoted"),
                                  self.rest_b, self.peer_bs)
        o = self.quoted_order("v1310-quoted")
        self.assertEqual(o["total_piasters"], 11000)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received, [o])

    def test_tampered_quote_refused_at_prepare(self):
        o = self.quoted_order("v1310-tamper")
        o["quote"] = {**o["quote"], "delivery_fee_piasters": 0}
        with self.assertRaises(ValueError):
            self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(self.restaurant.orders_received, [])

    def test_production_pinned_but_unquoted_refused(self):
        prod = Phone("prod-cust", "customer", addr_mode="production")
        self.extra.append(prod)
        self.assertTrue(prod.require_quote)
        body = {"type": "beacon", "proto": 1, "peer_id": self.restaurant.peer_id,
                "label": "restaurant-1", "role": "restaurant",
                "region": "beni-suef", "addr": ["8.8.8.8", 8080],
                "pub": self.restaurant.key.pub_b64,
                "issued": now_s(), "expiry": now_s() + 3600, "seq": 1}
        beacon = {**body,
                  "sig": sign_body(self.restaurant.key, body)}
        with self.assertRaisesRegex(ValueError, "signed quote required"):
            prod.prepare(order("v1310-prod"), beacon, [],
                         expected_restaurant_pub=self.restaurant.key.pub_b64)

    def test_legacy_order_state_load_only_in_migration_window(self):
        state = os.path.join(self.tmp.name, "rest.json")
        rest = Phone("restaurant-1", "restaurant", state_path=state)
        self.extra.append(rest)
        legacy = {"restaurant": rest.peer_id,
                  "items": [{"name": "x", "qty": 1,
                             "price_piasters": 500}],
                  "address": "old"}          # no total: pre-v13.10
        rest.orders_received.append(legacy)
        rest._save_state()
        closed = Phone("restaurant-1", "restaurant", state_path=state,
                       key=rest.key)
        self.extra.append(closed)
        self.assertTrue(closed._state_corrupt)   # fail closed
        opened = Phone("restaurant-1", "restaurant", state_path=state,
                       key=rest.key, legacy_migration=True,
                       legacy_migration_until=now_s() + 3600)
        self.extra.append(opened)
        self.assertFalse(opened._state_corrupt)
        self.assertEqual(opened.orders_received, [legacy])


if __name__ == "__main__":
    unittest.main()
