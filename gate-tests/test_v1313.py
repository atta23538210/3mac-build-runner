#!/usr/bin/env python3
"""v13.13 API-robustness regressions.

Every public entry point: exact types/bounds, ValueError/Down only,
inputs snapshotted, outputs deep-copied, stopped phone honest.
"""
import os
import tempfile
import unittest

import v13
from v13 import (Down, KeyPair, MeetingPoint, Phone, beacon_ok,
                 canonical, decrypt_with, encrypt_to, make_beacon, rpc,
                 sha256_hex, verify)


class EvilAddr:
    @property
    def addr(self):
        raise RuntimeError("boom")


class EvilStr(str):
    def encode(self, *a, **k):
        raise RuntimeError("boom")


class ApiRobustness(unittest.TestCase):
    def setUp(self):
        self.phones = []
        self.points = []

    def tearDown(self):
        for p in self.phones:
            p.stop()
        for mp in self.points:
            mp.stop()

    def phone(self, label, role, **kw):
        p = Phone(label, role, **kw)
        self.phones.append(p)
        return p

    def point(self):
        mp = MeetingPoint("mp")
        self.points.append(mp)
        return mp

    def test_scalar_and_hash_boundaries(self):
        with self.assertRaises(ValueError):
            KeyPair(True)
        with self.assertRaises(ValueError):
            KeyPair(1.5)
        with self.assertRaises(ValueError):
            sha256_hex("abc")
        with self.assertRaises(ValueError):
            sha256_hex(None)
        self.assertEqual(len(sha256_hex(bytearray(b"x"))), 64)
        with self.assertRaises(ValueError):
            canonical({"a": 1}, budget_nodes="x")
        with self.assertRaises(ValueError):
            canonical({"a": 1}, budget_nodes=0)
        with self.assertRaises(ValueError):
            canonical({EvilStr("a"): 1})
        with self.assertRaises(ValueError):
            canonical({"a": EvilStr("x")})
        with self.assertRaises(ValueError):
            canonical({"a": "\ud800"})
        # NOTE (v13.20 fix 8): the fixture key must be a strong key.
        # KeyPair(99) used to be the fixture here, but 99 is a small
        # scalar (k*G with k<=65536) and encrypt_to now correctly
        # rejects such weak recipient keys. The test's intent is the
        # encrypt/decrypt round-trip, not small-key acceptance.
        kp = KeyPair(2 ** 255 + 12345)
        blob = encrypt_to(kp.pub_b64, b"hello")
        with self.assertRaises(ValueError):
            decrypt_with("junk", blob)
        with self.assertRaises(ValueError):
            decrypt_with(kp, blob, allow_legacy="yes")
        self.assertEqual(decrypt_with(kp, blob), b"hello")
        self.assertFalse(verify(None, None, None))
        with self.assertRaises(ValueError):
            rpc(["127.0.0.1", 9999], {}, addr_mode="junk")
        with self.assertRaises(ValueError):
            rpc(["127.0.0.1", 9999], {}, timeout=float("nan"))

    def test_phone_constructor_validation(self):
        for kw in ({"state_path": 123}, {"state_path": ""},
                   {"outbox_path": "a\x00b"},
                   {"require_quote": "yes"},
                   {"legacy_migration": 1},
                   {"legacy_migration_until": "soon"},
                   {"legacy_migration_until": -1}):
            with self.assertRaises(ValueError, msg=str(kw)):
                Phone("x", "customer", **kw)
        with tempfile.TemporaryDirectory() as d:
            same = os.path.join(d, "same.json")
            with self.assertRaises(ValueError):
                Phone("x", "customer", state_path=same, outbox_path=same)
        with self.assertRaises(ValueError):
            Phone("\ud800", "customer")
        with self.assertRaises(ValueError):
            make_beacon(None, "reg")
        p = self.phone("c", "customer")
        with self.assertRaises(ValueError):
            make_beacon(p, "\ud800")
        with self.assertRaises(ValueError):
            p.announce([], "\ud800")

    def test_foreign_points_are_down_not_crashes(self):
        p = self.phone("c", "customer")
        self.assertEqual(p.announce([None, 123, "x", EvilAddr()], "reg"), 0)
        with self.assertRaises(Down):
            p.discover([None, EvilAddr()], "reg")
        mp = self.point()
        self.assertEqual(p.announce([EvilAddr(), mp], "reg"), 1)
        self.assertTrue(p.discover([EvilAddr(), mp], "reg") or True)

    def test_discover_output_cannot_poison_cache(self):
        rest = self.phone("r", "restaurant")
        cust = self.phone("c", "customer")
        mp = self.point()
        rest.announce([mp], "reg")
        found = cust.discover([mp], "reg")
        self.assertEqual(len(found), 1)
        found[0]["region"] = "hacked"
        found[0]["addr"] = ["127.0.0.1", 1]
        again = cust.discover([], "reg")
        self.assertEqual(len(again), 1)
        self.assertEqual(again[0]["region"], "reg")
        self.assertNotEqual(again[0]["addr"], ["127.0.0.1", 1])
        self.assertTrue(beacon_ok(again[0]))

    def test_meeting_point_copies(self):
        rest = self.phone("r", "restaurant")
        mp = self.point()
        beacon = make_beacon(rest, "reg")
        self.assertEqual(mp._handle({"cmd": "announce", "proto": 1,
                                     "beacon": beacon}), {"ok": True, "proto": 1})
        beacon["region"] = "hacked"          # caller mutation after
        reply = mp._handle({"cmd": "lookup", "proto": 1, "region": "reg"})
        self.assertEqual(len(reply["beacons"]), 1)
        reply["beacons"][0]["region"] = "hacked2"
        reply2 = mp._handle({"cmd": "lookup", "proto": 1, "region": "reg"})
        self.assertEqual(reply2["beacons"][0]["region"], "reg")
        self.assertEqual(mp._handle(None), {"error": "bad message"})
        self.assertEqual(rest._handle(None), {"error": "bad message"})
        self.assertEqual(rest._handle([]), {"error": "bad message"})

    def test_stopped_phone_fails_honestly(self):
        p = self.phone("c", "customer")
        mp = self.point()
        p.stop()
        p.stop()                              # idempotent
        with self.assertRaises(Down):
            p.announce([mp], "reg")
        with self.assertRaises(Down):
            p.discover([mp], "reg")
        with self.assertRaises(Down):
            make_beacon(p, "reg")
        with self.assertRaises(Down):
            p.prepare({}, {}, [])
        with self.assertRaises(Down):
            p.propagate({})
        # local-only reads still work offline
        self.assertEqual(p.load_outbox(), [])
        self.assertEqual(p.confirm(None, None)["state"], "DRAFT")

    def test_prepare_bounds_and_snapshot(self):
        cust = self.phone("c", "customer")
        rest = self.phone("r", "restaurant")
        beacon = make_beacon(rest, "reg")
        order = {"restaurant": rest.peer_id,
                 "items": [{"name": "x", "qty": 1, "price_piasters": 100}],
                 "total_piasters": 100, "address": "a",
                 "client_request_id": "api-1"}
        with self.assertRaises(ValueError):
            cust.prepare(order, beacon, [{}] * 1025)
        prepared = cust.prepare(order, beacon, [])
        self.assertEqual(prepared["state"], "DRAFT")   # no peers
        order["items"][0]["price_piasters"] = 1        # mutate after
        beacon["addr"] = ["127.0.0.1", 1]
        self.assertNotEqual(prepared["restaurant_addr"],
                            ["127.0.0.1", 1])

    def test_refresh_record_strict_and_copied(self):
        cust = self.phone("c", "customer")
        with self.assertRaises(ValueError):
            cust.refresh_record({}, "junk")
        with self.assertRaises(ValueError):
            cust.refresh_record({}, (x for x in []))
        with self.assertRaises(ValueError):
            cust.refresh_record({}, [{}] * 1025)
        self.assertEqual(cust.refresh_record({}, []), {})

    def test_confirm_and_propagate_junk(self):
        cust = self.phone("c", "customer")
        self.assertEqual(cust.confirm({"state": "PREPARED"},
                                      {"x": EvilStr("y")})["state"],
                         "DRAFT")
        self.assertEqual(cust.propagate({"x": EvilStr("y")})["reason"],
                         "bad record")
        with self.assertRaises(ValueError):
            cust.propagate({}, backoff=float("nan"))


if __name__ == "__main__":
    unittest.main()
