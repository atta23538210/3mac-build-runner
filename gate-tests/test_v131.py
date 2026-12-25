#!/usr/bin/env python3
"""v13.1 regression tests: durable receipts, receipt binding, quarantine."""
import copy
import json
import os
import tempfile
import unittest

from v13 import sign_body
from v13 import Phone, canonical, rpc
from test_v13 import ORDER, make_world


class V131Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers, *self.extra]:
            ph.stop()
        self.tmp.cleanup()

    def test_no_receipt_without_durable_state(self):
        # exploit 1: peer with no state_path must never issue a receipt
        bare = [Phone(f"bare-{i}", "peer") for i in range(3)]
        self.extra += bare
        for b in bare:
            b.announce(self.points, "beni-suef")
        bs = [b for b in self.customer.discover(self.points, "beni-suef")
              if b["peer_id"] in {x.peer_id for x in bare}]
        prep = self.customer.prepare(ORDER, self.rest_b, bs)
        self.assertEqual(prep["state"], "DRAFT", prep)
        self.assertIn("durable storage required", prep["reason"])
        # direct store also refused, nothing stored
        nonce = "a" * 32
        msg = self.customer._store_msg("ord-" + nonce, prep["blob"],
                                       prep["hash"], nonce, 1,
                                       self.restaurant.key.pub_b64)
        reply = rpc(bare[0].addr, msg)
        self.assertEqual(reply, {"error": "durable storage required"})
        self.assertEqual(bare[0].stored, {})

    def test_receipt_bound_to_ciphertext_restaurant_customer(self):
        # exploit 2: even a peer-signed receipt is invalid if any bound
        # field (ciphertext/restaurant/customer/revision/nonce/expiry/
        # peer) does not match the expected order
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        good = prep["receipts"][0]
        peer = next(p for p in self.peers if p.peer_id == good["peer_id"])
        beacon = next(b for b in self.peer_bs
                      if b["peer_id"] == good["peer_id"])
        args = dict(blob=prep["blob"],
                    restaurant_pub=self.restaurant.key.pub_b64,
                    customer_pub=self.customer.key.pub_b64)
        self.assertTrue(Phone._receipt_valid(
            good, prep["order_id"], prep["hash"], prep["nonce"], 1,
            beacon, **args))
        for field, value in [("ciphertext_hash", "0" * 64),
                             ("restaurant_key_id", "0" * 32),
                             ("customer_key_id", "0" * 32),
                             ("revision", 2), ("nonce", "0" * 32),
                             ("order_hash", "0" * 64),
                             ("storage_policy", "memory")]:
            bad = {**good, field: value}
            body = {k: v for k, v in bad.items() if k != "sig"}
            bad["sig"] = sign_body(peer.key, body)  # peer re-signs
            self.assertFalse(Phone._receipt_valid(
                bad, prep["order_id"], prep["hash"], prep["nonce"], 1,
                beacon, **args), field)
        # receipt for this blob does not validate against another blob
        other = self.customer.prepare(
            {**ORDER, "client_request_id": "v131-other"},
            self.rest_b, self.peer_bs)
        self.assertFalse(Phone._receipt_valid(
            good, prep["order_id"], prep["hash"], prep["nonce"], 1,
            beacon, **{**args, "blob": other["blob"]}))

    def test_malformed_outbox_quarantined_valid_survives(self):
        # exploit 3: torn/forged outbox lines are quarantined (deduped),
        # the genuine record still loads, loading never crashes
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, ORDER)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL")
        forged = copy.deepcopy(rec)
        forged["commit"] = {**forged["commit"], "hash": "2" * 64}
        with open(self.outbox, "a", encoding="utf-8") as fh:
            fh.write('{"state": "CONFIRMED_LOCAL", "commit": {"non\n')
            fh.write("not json at all\n")
            fh.write(json.dumps(forged) + "\n")
        saved = self.customer.load_outbox()
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["commit"]["nonce"], prep["nonce"])
        qpath = self.outbox + ".quarantine"
        with open(qpath, encoding="utf-8") as fh:
            entries = [json.loads(line) for line in fh if line.strip()]
        self.assertEqual(len(entries), 3)
        self.assertTrue(all(len(e["sha256"]) == 64 for e in entries))
        # second load: same result, quarantine does not grow (deduped)
        self.assertEqual(len(self.customer.load_outbox()), 1)
        with open(qpath, encoding="utf-8") as fh:
            self.assertEqual(len([l for l in fh if l.strip()]), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
