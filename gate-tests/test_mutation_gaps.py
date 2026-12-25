#!/usr/bin/env python3
"""Mutation-gap regressions (from MUTATION-COVERAGE-REPORT.md).

Each test is built so that removing/weakening ONE named guard makes
it fail -- the mutant-killing property the report found missing for
8 guards (M01b/M11/M16/M18/M23/M24/M25b/M27b).  Where a guard sits
behind a signature, the forged artifact is re-signed with the real
key so ONLY the guard under test can refuse it; a plain tamper test
would pass even with the guard deleted (signature check catches it).

Localhost simulation only; no absolute zero-hole claim.
"""
import copy
import os
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (CLOCK_SKEW, KeyPair, N, Phone, _is_int, _is_sig,
                 _items_subtotal, _strict_json, _valid_order,
                 _valid_record, beacon_ok, make_beacon, now_s,
                 sign_body, verify)

REST = "a" * 32          # syntactically valid restaurant key id


def order(items, total, **kw):
    o = {"restaurant": REST, "items": items, "total_piasters": total}
    o.update(kw)
    return o


def sig_bytes(r, s):
    return v13._b64e(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


class SigStructureTest(unittest.TestCase):
    """M01b: _is_sig low-s / range bound (structural state-load check;
    verify() enforcing low-s does not cover this path)."""

    def test_high_s_rejected_structurally(self):
        k = KeyPair()
        sig = k.sign(b"hello")
        raw = v13._b64d(sig)
        r = int.from_bytes(raw[:32], "big")
        s = int.from_bytes(raw[32:], "big")
        self.assertTrue(_is_sig(sig))
        # malleated twin (r, N-s): same r, high s.  Dropping the
        # low-s bound in _is_sig must fail here.
        high = sig_bytes(r, N - s)
        self.assertFalse(_is_sig(high))
        self.assertFalse(verify(k.pub_b64, b"hello", high))

    def test_sig_range_boundaries(self):
        self.assertTrue(_is_sig(sig_bytes(1, 1)))
        self.assertTrue(_is_sig(sig_bytes(N - 1, N // 2)))
        for r, s in ((0, 1), (N, 1), (1, 0), (1, N // 2 + 1),
                     (1, N - 1), (1, N)):
            self.assertFalse(_is_sig(sig_bytes(r, s)), (r, s))
        for junk in ("", "AAAA", None, 123, b"\x00" * 64):
            self.assertFalse(_is_sig(junk), junk)


class BoolIntTest(unittest.TestCase):
    """M11: bool is not an int (True == 1 must not pass money /
    sequence fields)."""

    def test_is_int_rejects_bool(self):
        self.assertFalse(_is_int(True))
        self.assertFalse(_is_int(False))
        self.assertFalse(_is_int(True, 0, 10))
        self.assertFalse(_is_int(False, 0, 10))
        self.assertTrue(_is_int(1, 0, 10))
        self.assertTrue(_is_int(0, 0, 10))

    def test_bool_money_fields_rejected(self):
        # Each basket sums correctly IF bool counted as 1, so only
        # the bool guard can refuse it.
        cases = [
            order([{"name": "x", "qty": True,
                    "price_piasters": 9000}], 9000),
            order([{"name": "x", "qty": 100,
                    "price_piasters": True}], 100),
            order([{"name": "x", "qty": 1,
                    "price_piasters": 1}], True),
            order([{"name": "x", "qty": 1,
                    "price_piasters": 100}], 100),
        ]
        for o in cases[:3]:
            self.assertFalse(_valid_order(o), o)
        self.assertTrue(_valid_order(cases[3]))   # control

    def test_bool_beacon_seq_rejected_when_resigned(self):
        phone = Phone("seq-bool", "peer")
        try:
            beacon = make_beacon(phone, "beni-suef")
            self.assertTrue(beacon_ok(beacon))
            body = {k: v for k, v in beacon.items() if k != "sig"}
            body["seq"] = True        # 1 <= True <= 2**53 in Python
            forged = {**body, "sig": sign_body(phone.key, body)}
            self.assertFalse(beacon_ok(forged))
        finally:
            phone.stop()


class StrictJsonTest(unittest.TestCase):
    """M16: duplicate keys (last-wins smuggling) + non-finite floats."""

    def test_duplicate_keys_rejected(self):
        for raw in (b'{"a": 1, "a": 2}',
                    b'{"a": 1, "a": 1}',
                    b'{"outer": {"b": 1, "b": 2}}',
                    b'[{"x": 1, "x": 2}]',
                    # duplicate only after unicode-escape decoding
                    b'{"a": 1, "\\u0061": 2}'):
            with self.assertRaises(ValueError, msg=raw):
                _strict_json(raw)

    def test_duplicate_looking_string_content_ok(self):
        # control: braces/quotes inside a string are not structure
        self.assertEqual(_strict_json(b'{"a": "\\"x\\":1,\\"x\\":2"}'),
                         {"a": '"x":1,"x":2'})
        self.assertEqual(_strict_json(b'{"a": 1, "b": 2}'),
                         {"a": 1, "b": 2})

    def test_nonfinite_float_rejected(self):
        # 1e999 overflows to inf without hitting parse_constant;
        # inf must never enter protocol/state structures.
        for raw in (b'{"a": 1e999}', b'{"a": -1e999}',
                    b'[1e400]', b'{"a": NaN}', b'{"a": Infinity}',
                    b'{"a": -Infinity}'):
            with self.assertRaises(ValueError, msg=raw):
                _strict_json(raw)


class BeaconFutureTest(unittest.TestCase):
    """M18: beacon issued far in the future (expired was tested,
    future was not).  Re-signed, TTL window itself is legal, so
    only the issued-vs-now guard can refuse."""

    def test_future_issued_beacon_rejected_when_resigned(self):
        phone = Phone("future-beacon", "peer")
        try:
            beacon = make_beacon(phone, "beni-suef")
            self.assertTrue(beacon_ok(beacon))
            body = {k: v for k, v in beacon.items() if k != "sig"}
            now = now_s()
            # boundary: issued exactly at the skew limit still passes
            edge = {**body, "issued": now + CLOCK_SKEW,
                    "expiry": now + CLOCK_SKEW + 600}
            self.assertTrue(beacon_ok(
                {**edge, "sig": sign_body(phone.key, edge)}))
            for ahead in (CLOCK_SKEW + 3600, 86400, 10 ** 9):
                future = {**body, "issued": now + ahead,
                          "expiry": now + ahead + 600}
                forged = {**future,
                          "sig": sign_body(phone.key, future)}
                self.assertFalse(beacon_ok(forged), ahead)
        finally:
            phone.stop()


class OrderMoneyGapTest(unittest.TestCase):
    """M23 qty=0 / M24 negative price, in baskets whose total still
    sums positive -- including the signed-quote path, where zero
    prices are legal and _items_subtotal is the only guard."""

    def test_qty_zero_rejected(self):
        items = [{"name": "koshari", "qty": 2, "price_piasters": 4500},
                 {"name": "free", "qty": 0, "price_piasters": 9999}]
        self.assertIsNone(_items_subtotal(items))
        self.assertFalse(_valid_order(order(items, 9000)))
        # negative qty compensated by a bigger line
        items = [{"name": "a", "qty": -1, "price_piasters": 1000},
                 {"name": "b", "qty": 1, "price_piasters": 10000}]
        self.assertIsNone(_items_subtotal(items))
        self.assertFalse(_valid_order(order(items, 9000)))

    def test_negative_price_rejected(self):
        items = [{"name": "a", "qty": 1, "price_piasters": 10000},
                 {"name": "b", "qty": 1, "price_piasters": -1000}]
        self.assertIsNone(_items_subtotal(items))
        self.assertFalse(_valid_order(order(items, 9000)))

    def _signed_quote_order(self, items, subtotal):
        """Order + restaurant-signed quote over exactly these items,
        signed by hand (make_quote itself refuses bad items, which
        is the guard under test -- a colluding/buggy restaurant
        signer must not be able to authorize them either).
        FIX-F (round-4 maintenance M6): the quote AND the order
        both carry the delivery address (ORDER["address"]) -- M6
        made "address" mandatory on a quote and requires it to
        match the order's address, so a hand-built quote without
        one is refused by _valid_order even for a legal zero-price
        order. The old helper (no address anywhere) was the stale
        expectation: it made the legal control fail at line 234,
        not because the product was wrong but because the helper
        predates M6 (report 3 updated 8 make_quote calls and
        missed this hand-built one)."""
        restaurant = Phone("quote-rest", "restaurant")
        customer = KeyPair()
        try:
            now = now_s()
            body = {"type": "quote", "proto": v13.PROTOCOL_VERSION,
                    "quote_id": "b" * 32,
                    "restaurant": restaurant.peer_id,
                    "restaurant_pub": restaurant.key.pub_b64,
                    "customer_pub": customer.pub_b64,
                    "items": copy.deepcopy(items),
                    "subtotal_piasters": subtotal,
                    "delivery_fee_piasters": 0,
                    "service_fee_piasters": 0,
                    "discount_piasters": 0,
                    "total_piasters": subtotal,
                    "issued": now, "expiry": now + 600,
                    "address": ORDER["address"]}
            quote = {**body, "sig": sign_body(restaurant.key, body)}
            o = {"restaurant": restaurant.peer_id,
                 "address": ORDER["address"],
                 "items": copy.deepcopy(items),
                 "total_piasters": subtotal, "quote": quote}
            return o, restaurant.key.pub_b64, customer.pub_b64
        finally:
            restaurant.stop()

    def test_bad_items_rejected_even_with_signed_quote(self):
        bad = [
            ([{"name": "a", "qty": 0, "price_piasters": 9999},
              {"name": "b", "qty": 1, "price_piasters": 9000}], 9000),
            ([{"name": "a", "qty": 1, "price_piasters": 10000},
              {"name": "b", "qty": 1, "price_piasters": -1000}], 9000),
            ([{"name": "a", "qty": True, "price_piasters": 9000}],
             9000),
        ]
        for items, subtotal in bad:
            o, rest_pub, cust_pub = self._signed_quote_order(
                items, subtotal)
            self.assertFalse(
                _valid_order(o, rest_pub, cust_pub, live_quote=True),
                items)
        # control: zero price WITH a signed quote is legal
        items = [{"name": "a", "qty": 1, "price_piasters": 9000},
                 {"name": "free", "qty": 1, "price_piasters": 0}]
        o, rest_pub, cust_pub = self._signed_quote_order(items, 9000)
        self.assertTrue(
            _valid_order(o, rest_pub, cust_pub, live_quote=True))


class ValidRecordGapTest(unittest.TestCase):
    """M25b/M27b: _valid_record alone (outbox load path) must refuse
    a 1-receipt-peer record and a forged commit signature.  The
    truncated record is re-signed by the customer so only the
    receipt-quorum guard can refuse it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        o = copy.deepcopy(ORDER)
        o["client_request_id"] = "mutation-gaps"
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        self.record = self.customer.confirm(prep, o)
        self.assertEqual(self.record["state"], "CONFIRMED_LOCAL",
                         self.record)

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def test_genuine_record_valid(self):
        self.assertTrue(_valid_record(copy.deepcopy(self.record)))
        self.assertGreaterEqual(
            len(self.record["commit"]["receipt_peers"]), 2)

    def test_one_receipt_peer_record_rejected_when_resigned(self):
        for keep in (1, 0):
            rec = copy.deepcopy(self.record)
            rec["commit"]["receipt_peers"] = \
                rec["commit"]["receipt_peers"][:keep]
            rec["receipts"] = rec["receipts"][:keep]
            rec["peer_addrs"] = rec["peer_addrs"][:max(keep, 1)]
            body = {k: v for k, v in rec["commit"].items()
                    if k != "sig"}
            rec["commit"]["sig"] = sign_body(self.customer.key, body)
            self.assertFalse(_valid_record(rec), keep)

    def test_forged_commit_signature_record_rejected(self):
        # attacker-signed commit over the genuine body
        rec = copy.deepcopy(self.record)
        body = {k: v for k, v in rec["commit"].items() if k != "sig"}
        rec["commit"]["sig"] = sign_body(KeyPair(), body)
        self.assertFalse(_valid_record(rec))
        # customer-signed but over a DIFFERENT body (replay)
        rec = copy.deepcopy(self.record)
        other = {**body, "revision": body["revision"] + 1}
        rec["commit"]["sig"] = sign_body(self.customer.key, other)
        self.assertFalse(_valid_record(rec))
        # high-s malleation of the genuine commit signature
        rec = copy.deepcopy(self.record)
        raw = v13._b64d(rec["commit"]["sig"])
        s = int.from_bytes(raw[32:], "big")
        rec["commit"]["sig"] = sig_bytes(
            int.from_bytes(raw[:32], "big"), N - s)
        self.assertFalse(_valid_record(rec))


if __name__ == "__main__":
    unittest.main()
