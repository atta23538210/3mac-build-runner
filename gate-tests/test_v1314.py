#!/usr/bin/env python3
"""v13.14 protocol-versioning regression tests.

Every wire envelope and signed body carries "proto": 1; signed bytes
are domain-separated by protocol version AND message type; unknown /
future / bool / float / missing versions fail closed; pre-versioning
signed bodies verify ONLY for durable commit/receipt/accept/quote
inside the explicit legacy-migration window; durable state carries a
schema version (absent = v0, migrated on next save, future = corrupt).
"""
import copy
import hashlib
import hmac
import json
import os
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (PROTOCOL_VERSION, KeyPair, Phone, _subkey, _valid_order,
                 beacon_ok, canonical, encrypt_to, make_beacon, now_s,
                 rpc, sign_body, verify_body)


def order(crid=None, **kw):
    o = copy.deepcopy(ORDER)
    if crid:
        o["client_request_id"] = crid
    o.update(kw)
    return o


class SignedBodyVersionTest(unittest.TestCase):
    def body(self, **kw):
        b = {"type": "beacon", "proto": PROTOCOL_VERSION, "x": 1}
        b.update(kw)
        return b

    def test_proto_matrix(self):
        key = KeyPair()
        good = self.body()
        sig = sign_body(key, good)
        self.assertTrue(verify_body(key.pub_b64, good, sig))
        for bad_proto in (2, 0, -1, True, 1.0, "1", None):
            bad = self.body(proto=bad_proto)
            self.assertFalse(verify_body(key.pub_b64, bad, sig), bad_proto)
            with self.assertRaises(ValueError):
                sign_body(key, bad)
        missing = self.body()
        del missing["proto"]
        self.assertFalse(verify_body(key.pub_b64, missing, sig))
        with self.assertRaises(ValueError):
            sign_body(key, missing)

    def test_cross_type_and_raw_signature_replay_refused(self):
        key = KeyPair()
        beacon = self.body()
        sig = sign_body(key, beacon)
        # same fields, different type: domain separation refuses
        other = {**beacon, "type": "challenge"}
        self.assertFalse(verify_body(key.pub_b64, other, sig))
        # pre-versioning raw-canonical signature never verifies as v1
        raw_sig = key.sign(canonical(beacon))
        self.assertFalse(verify_body(key.pub_b64, beacon, raw_sig))
        # unknown type fails closed even with a genuine key
        weird = self.body(type="beacon2")
        with self.assertRaises(ValueError):
            sign_body(key, weird)
        self.assertFalse(verify_body(key.pub_b64, weird, sig))

    def test_legacy_form_only_durable_types_in_window(self):
        key = KeyPair()
        commit = {"type": "commit", "order_id": "ord-" + "a" * 32}
        legacy_sig = key.sign(canonical(commit))   # pre-v13.14 form
        self.assertFalse(verify_body(key.pub_b64, commit, legacy_sig))
        self.assertTrue(verify_body(key.pub_b64, commit, legacy_sig,
                                     allow_legacy=True))
        # short-lived wire bodies get no legacy form, window or not
        beacon = {"type": "beacon", "x": 1}
        beacon_sig = key.sign(canonical(beacon))
        self.assertFalse(verify_body(key.pub_b64, beacon, beacon_sig,
                                     allow_legacy=True))
        # present-but-wrong proto is a downgrade attempt, never legacy
        downgrade = {**commit, "proto": 2}
        self.assertFalse(verify_body(key.pub_b64, downgrade, legacy_sig,
                                     allow_legacy=True))


class WorldVersionTest(unittest.TestCase):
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

    def flow(self, crid):
        o = order(crid)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def test_artifacts_carry_proto_and_flow_accepts(self):
        prep, rec = self.flow("v1314-flow")
        self.assertEqual(self.rest_b["proto"], PROTOCOL_VERSION)
        self.assertTrue(all(r["proto"] == PROTOCOL_VERSION
                            for r in prep["receipts"]))
        self.assertEqual(rec["commit"]["proto"], PROTOCOL_VERSION)
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(result["accept"]["proto"], PROTOCOL_VERSION)
        quote = self.restaurant.make_quote(
            ORDER["items"], self.customer.key.pub_b64,
            address=ORDER["address"])
        self.assertEqual(quote["proto"], PROTOCOL_VERSION)

    def test_envelope_version_gate(self):
        beacon = make_beacon(self.customer, "beni-suef")
        for bad_proto in (2, 0, True, "1"):
            reply = rpc(self.points[0].addr,
                        {"cmd": "announce", "proto": bad_proto,
                         "beacon": beacon})
            self.assertEqual(reply.get("error"),
                             "unsupported protocol version", reply)
            self.assertEqual(reply.get("proto"), PROTOCOL_VERSION)
            reply = rpc(self.peers[0].addr,
                        {"cmd": "challenge", "proto": bad_proto,
                         "challenge": "abcdefgh"})
            self.assertEqual(reply.get("error"),
                             "unsupported protocol version", reply)
        # missing proto is refused the same way (no silent downgrade)
        for addr, msg in (
                (self.points[0].addr,
                 {"cmd": "lookup", "region": "beni-suef"}),
                (self.peers[0].addr,
                 {"cmd": "challenge", "challenge": "abcdefgh"}),
                (self.restaurant.addr,
                 {"cmd": "commit", "commit": {}, "peer_addrs": [],
                  "receipts": []})):
            reply = rpc(addr, msg)
            self.assertEqual(reply.get("error"),
                             "unsupported protocol version", reply)
        # float version over a raw socket (rpc canonical refuses to
        # even encode it): server must not accept 1.0 as version 1
        import socket as _socket
        with _socket.create_connection(self.points[0].addr,
                                       timeout=5) as sock:
            sock.sendall(b'{"cmd":"lookup","proto":1.0,'
                         b'"region":"beni-suef"}\n')
            self.assertIn(b"error", sock.recv(65536))
        # genuine version still works everywhere
        self.assertTrue(rpc(self.points[0].addr,
                            {"cmd": "announce", "proto": 1,
                             "beacon": beacon}).get("ok"))
        self.assertIn("beacons", rpc(
            self.points[0].addr,
            {"cmd": "lookup", "proto": 1, "region": "beni-suef"}))

    def test_beacon_proto_tamper_refused(self):
        beacon = make_beacon(self.customer, "beni-suef")
        self.assertTrue(beacon_ok(beacon))
        for mutate in (lambda b: {**b, "proto": 2},
                       lambda b: {**b, "proto": True},
                       lambda b: {k: v for k, v in b.items()
                                  if k != "proto"}):
            self.assertFalse(beacon_ok(mutate(beacon)))

    def test_legacy_durable_record_only_in_migration_window(self):
        _, rec = self.flow("v1314-legacy")
        # rebuild the record exactly as pre-v13.14 code signed it:
        # no proto anywhere, raw-canonical signatures
        legacy = copy.deepcopy(rec)
        commit = {k: v for k, v in legacy["commit"].items()
                  if k not in ("sig", "proto")}
        legacy["commit"] = {
            **commit,
            "sig": self.customer.key.sign(canonical(commit))}
        receipts = []
        for receipt in legacy["receipts"]:
            peer = next(p for p in self.peers
                        if p.peer_id == receipt["peer_id"])
            body = {k: v for k, v in receipt.items()
                    if k not in ("sig", "proto")}
            receipts.append({**body,
                             "sig": peer.key.sign(canonical(body))})
        legacy["receipts"] = receipts
        # window closed: refused, nothing accepted
        result = self.customer.propagate(legacy)
        self.assertNotEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(self.restaurant.orders_received, [])
        # window explicitly open on both sides: the confirmed order
        # is not stranded by the upgrade
        self.customer.legacy_migration = True
        self.restaurant.legacy_migration = True
        try:
            result = self.customer.propagate(legacy)
        finally:
            self.customer.legacy_migration = False
            self.restaurant.legacy_migration = False
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_store_rejects_pre_v5_blob_outside_legacy(self):
        peer = self.peers[0]
        nonce = "d" * 32
        v4_blob = encrypt_to(self.restaurant.key.pub_b64, b"{}")
        self.assertEqual(v4_blob["v"], 4)
        msg = self.customer._store_msg(
            "ord-" + nonce, v4_blob, "c" * 64, nonce, 1,
            self.restaurant.key.pub_b64, peer_id=peer.peer_id)
        self.assertIn("error", rpc(peer.addr, msg))
        peer.legacy_migration = True
        try:
            self.assertIn("receipt", rpc(peer.addr, msg))
        finally:
            peer.legacy_migration = False

    def test_quote_proto_and_legacy_window(self):
        quote = self.restaurant.make_quote(
            ORDER["items"], self.customer.key.pub_b64,
            delivery_fee_piasters=100, address=ORDER["address"])
        o = order("v1314-quote", quote=quote,
                  total_piasters=ORDER["total_piasters"] + 100)
        self.assertTrue(_valid_order(
            o, restaurant_pub=self.restaurant.key.pub_b64,
            customer_pub=self.customer.key.pub_b64, live_quote=True))
        legacy_body = {k: v for k, v in quote.items()
                       if k not in ("sig", "proto")}
        legacy_quote = {**legacy_body, "sig": self.restaurant.key.sign(
            canonical(legacy_body))}
        o2 = {**o, "quote": legacy_quote}
        self.assertFalse(_valid_order(
            o2, restaurant_pub=self.restaurant.key.pub_b64,
            customer_pub=self.customer.key.pub_b64, live_quote=True))
        self.assertTrue(_valid_order(
            o2, restaurant_pub=self.restaurant.key.pub_b64,
            customer_pub=self.customer.key.pub_b64, live_quote=True,
            allow_legacy=True))
        future = {**quote, "proto": 2}
        self.assertFalse(_valid_order(
            {**o, "quote": future},
            restaurant_pub=self.restaurant.key.pub_b64,
            customer_pub=self.customer.key.pub_b64, live_quote=True,
            allow_legacy=True))

    def test_state_schema_version(self):
        state = os.path.join(self.tmp.name, "versioned.json")
        phone = Phone("peer-v", "peer", state_path=state)
        self.extra.append(phone)
        phone._save_state()
        with open(state, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["state_version"], v13.STATE_VERSION)

        def remac(body):
            body = {k: v for k, v in body.items() if k != "mac"}
            body["mac"] = hmac.new(
                _subkey(phone.key.priv, "state-mac-v2"),
                b"3mac-state-v2|" + canonical(
                    body, budget_nodes=v13.STATE_CANONICAL_BUDGET),
                hashlib.sha256).hexdigest()
            with open(state, "w", encoding="utf-8") as fh:
                fh.write(canonical(
                    body,
                    budget_nodes=v13.STATE_CANONICAL_BUDGET).decode())

        # future / bool schema version with a VALID mac: still corrupt
        for bad in (2, True, "1"):
            remac({**data, "state_version": bad})
            revived = Phone("peer-v", "peer", state_path=state,
                            key=phone.key)
            self.extra.append(revived)
            self.assertTrue(revived._state_corrupt, bad)
        # absent version = pre-versioning v0: loads, migrates on save
        v0 = {k: v for k, v in data.items() if k != "state_version"}
        remac(v0)
        revived = Phone("peer-v", "peer", state_path=state,
                        key=phone.key)
        self.extra.append(revived)
        self.assertFalse(revived._state_corrupt)
        revived._save_state()
        with open(state, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["state_version"],
                             v13.STATE_VERSION)


if __name__ == "__main__":
    unittest.main()
