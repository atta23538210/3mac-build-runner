#!/usr/bin/env python3
"""v13.11 privacy regressions: padded order plaintext (size buckets),
generic beacon label + second-aligned seq, uniform error replies
(no existence oracle for non-parties), retention caps (decrypted
orders, expired outbox commits, expired meeting-point beacons).
Run: python3 -m unittest -v test_v1311"""
import copy
import os
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import (PAD_BUCKETS, MAX_ORDERS_RETAINED, Phone, _b64d,
                 _strict_json, canonical, decrypt_with, make_beacon,
                 now_s, rpc)


def order(crid, **kw):
    return {**copy.deepcopy(ORDER), "client_request_id": crid, **kw}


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

    def flow(self, crid, **kw):
        o = order(crid, **kw)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return o, prep, rec

    # ---------------------------------------------------------- padding
    def test_order_plaintext_padded_to_bucket(self):
        _, prep, _ = self.flow("v1311-pad-small")
        ct_len = len(_b64d(prep["blob"]["ct"]))
        self.assertIn(ct_len, PAD_BUCKETS)
        self.assertEqual(ct_len, 1024)
        plain = decrypt_with(
            self.restaurant.key, prep["blob"],
            context=Phone._blob_context(
                self.customer.key.pub_b64, self.restaurant.key.pub_b64,
                prep["nonce"], prep["revision"]))
        self.assertEqual(len(plain), 1024)
        wrapper = _strict_json(plain)
        self.assertEqual(set(wrapper["pad"]), {"0"})
        self.assertEqual(wrapper["order"]["address"],
                         "secret-address-xyz")

    def test_different_order_sizes_same_bucket(self):
        # exact basket/address length must not leak via ciphertext size
        _, prep_a, _ = self.flow("v1311-pad-a", address="x")
        _, prep_b, _ = self.flow("v1311-pad-b", address="y" * 400)
        self.assertEqual(len(_b64d(prep_a["blob"]["ct"])),
                         len(_b64d(prep_b["blob"]["ct"])))

    def test_large_order_next_bucket_and_accepted(self):
        items = [{"name": f"item-{i}", "qty": 1, "price_piasters": 100}
                 for i in range(30)]
        o, prep, rec = self.flow(
            "v1311-pad-large", items=items, total_piasters=3000,
            address="z" * 512)
        ct_len = len(_b64d(prep["blob"]["ct"]))
        self.assertIn(ct_len, PAD_BUCKETS)
        self.assertGreater(ct_len, 1024)
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received[-1], o)

    # --------------------------------------------------- beacon privacy
    def test_beacon_label_generic_and_seq_second_aligned(self):
        phone = Phone("mahmoud-secret-label", "customer")
        self.extra.append(phone)
        beacon = make_beacon(phone, "beni-suef")
        self.assertEqual(beacon["label"], "phone")
        self.assertNotIn("mahmoud", canonical(beacon).decode())
        self.assertEqual(beacon["seq"] % 1000000, 0)

    # --------------------------------------------------- uniform errors
    def _signed_fetch(self, signer, peer, order_id, req):
        ts = now_s()
        body = {"type": "fetch", "proto": 1, "order_id": order_id, "ts": ts,
                "req": req, "peer_id": peer.peer_id}
        return rpc(peer.addr,
                   {"cmd": "fetch", "proto": 1, "order_id": order_id, "ts": ts,
                    "req": req, "peer_id": peer.peer_id,
                    "pub": signer.key.pub_b64,
                    "sig": sign_body(signer.key, body)})

    def test_fetch_no_existence_oracle_for_stranger(self):
        _, prep, _ = self.flow("v1311-oracle")
        receipt = prep["receipts"][0]
        peer = next(p for p in self.peers
                    if p.peer_id == receipt["peer_id"])
        stranger = Phone("stranger", "customer")
        self.extra.append(stranger)
        real = self._signed_fetch(stranger, peer, prep["order_id"],
                                  "a" * 32)
        fake = self._signed_fetch(stranger, peer, "ord-" + "0" * 32,
                                  "b" * 32)
        self.assertEqual(real, {"error": "not stored"})
        self.assertEqual(real, fake)   # indistinguishable

    def test_store_conflict_uniform_error(self):
        _, prep, _ = self.flow("v1311-store-conflict")
        receipt = prep["receipts"][0]
        peer = next(p for p in self.peers
                    if p.peer_id == receipt["peer_id"])
        # same nonce/revision, different hash: was "conflict: ..."
        msg = self.customer._store_msg(
            prep["order_id"], prep["blob"], "0" * 64, prep["nonce"],
            prep["revision"], self.restaurant.key.pub_b64,
            peer_id=peer.peer_id)
        self.assertEqual(rpc(peer.addr, msg),
                         {"error": "store refused"})

    def test_commit_failure_uniform_error(self):
        _, prep, rec = self.flow("v1311-commit-uniform")
        blob = copy.deepcopy(prep["blob"])
        blob["ct"] = ("A" if blob["ct"][0] != "A" else "B") \
            + blob["ct"][1:]
        reply = rpc(self.restaurant.addr,
                    {"cmd": "commit", "proto": 1, "commit": rec["commit"],
                     "peer_addrs": [list(self.customer.addr)],
                     "receipts": rec["receipts"], "blob": blob})
        self.assertEqual(reply, {"error": "commit refused"})
        self.assertEqual(self.restaurant.orders_received, [])

    # -------------------------------------------------------- retention
    def test_decrypted_orders_retention_cap(self):
        filler = order("v1311-filler")
        self.restaurant.orders_received = \
            [copy.deepcopy(filler)
             for _ in range(MAX_ORDERS_RETAINED + 44)]
        o, _, rec = self.flow("v1311-retention")
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received),
                         MAX_ORDERS_RETAINED)
        self.assertEqual(self.restaurant.orders_received[-1], o)

    def test_expired_outbox_commit_pruned_on_load(self):
        self.flow("v1311-outbox-expiry")
        self.assertEqual(len(self.customer.load_outbox()), 1)
        real_now = v13.now_s
        try:
            v13.now_s = lambda: real_now() + 8 * 86400
            self.assertEqual(self.customer.load_outbox(), [])
        finally:
            v13.now_s = real_now
        # not quarantined/destroyed: still there before expiry
        self.assertEqual(len(self.customer.load_outbox()), 1)

    def test_meeting_point_lookup_prunes_expired(self):
        point = self.points[0]
        beacon = make_beacon(self.customer, "beni-suef", ttl=60)
        beacon = {**beacon, "issued": now_s() - 7200,
                  "expiry": now_s() - 3600}
        beacon["sig"] = sign_body(
            self.customer.key,
            {k: v for k, v in beacon.items() if k != "sig"})
        with point._lock:
            point.beacons[beacon["peer_id"]] = beacon
        reply = rpc(point.addr, {"cmd": "lookup", "proto": 1, "region": "beni-suef"})
        self.assertNotIn(beacon["peer_id"],
                         [b["peer_id"] for b in reply["beacons"]])
        with point._lock:
            self.assertNotIn(beacon["peer_id"], point.beacons)


if __name__ == "__main__":
    unittest.main()
