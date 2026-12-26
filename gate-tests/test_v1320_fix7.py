#!/usr/bin/env python3
"""v13.20 regressions for attack-round-1 findings 7 and 8.

7 (medium): an expired confirmed marker blocked the same
   client_request_id forever -- re-prepare/re-confirm after the
   original order expired returned DRAFT ("already confirmed
   elsewhere") even though the original record was pruned from the
   outbox.  Markers must be expiry-checked at every read.
8 (medium): recipient keys k*G for k=17..65536 were accepted, so a
   blob to such a key could be brute-forced open (~0.01s for k=100).
   The small-point bound is now k<=65536.

Run: python3 -m unittest -v test_v1320_fix7
Localhost simulation only.
"""
import copy
import os
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (KeyPair, Phone, _is_small_point, decrypt_with,
                 encrypt_to, now_s, pub_from_b64, scalar_mult)


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class Fix7ExpiredMarker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []
        self._real_now = v13.now_s

    def tearDown(self):
        v13.now_s = self._real_now
        for p in self.points:
            try:
                p.stop()
            except Exception:
                pass
        for ph in [self.restaurant, self.customer, *self.peers,
                   *self.extra]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def test_reuse_client_request_id_after_expiry(self):
        # Full flow + confirm under the original id.
        o = order("v1320-fix7")
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        old_expiry = rec["commit"]["expiry"]
        self.assertEqual(len(self.customer.load_outbox()), 1)
        key, state_path = self.customer.key, self.customer.state_path

        # 8 days pass (commit/marker TTL is 7 days) and the phone
        # restarts: the original record is pruned from the outbox,
        # so the same client_request_id must be usable again.
        self.customer.stop()
        v13.now_s = lambda: self._real_now() + 8 * 86400
        try:
            customer2 = Phone("customer-1", "customer", key=key,
                              state_path=state_path,
                              outbox_path=self.outbox)
            self.extra.append(customer2)
            self.assertEqual(customer2.load_outbox(), [])
            # Old beacons expired too: re-announce under the new
            # clock, then discover fresh ones.
            for ph in [self.restaurant, *self.peers]:
                ph.announce(self.points, "beni-suef")
            beacons = customer2.discover(self.points, "beni-suef")
            rest_b = next(b for b in beacons
                          if b["role"] == "restaurant")
            peer_bs = [b for b in beacons if b["role"] == "peer"]
            prep2 = customer2.prepare(o, rest_b, peer_bs)
            self.assertEqual(prep2["state"], "PREPARED", prep2)
            rec2 = customer2.confirm(prep2, o)
            self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
            self.assertGreater(rec2["commit"]["expiry"], old_expiry)
            self.assertEqual(len(customer2.load_outbox()), 1)
        finally:
            v13.now_s = self._real_now


class Fix8WeakRecipientKeys(unittest.TestCase):
    def test_weak_keys_rejected(self):
        for k in (1, 2, 16, 17, 100, 1000, 65536):
            weak = KeyPair(priv=k)
            with self.assertRaises(ValueError, msg="k=%d" % k):
                pub_from_b64(weak.pub_b64)
            with self.assertRaises(ValueError, msg="k=%d" % k):
                encrypt_to(weak.pub_b64, b"order")
            self.assertTrue(_is_small_point(scalar_mult(k)))
            self.assertTrue(_is_small_point(scalar_mult(v13.N - k)))
        # candidate6 2026-12-26 (attack G10): 65537 is outside
        # the _is_small_point bound but inside the weak-key
        # BSGS bound (k <= 2**22), so it is now refused too.
        self.assertFalse(_is_small_point(scalar_mult(65537)))
        ok = KeyPair(priv=65537)
        with self.assertRaises(ValueError):
            pub_from_b64(ok.pub_b64)

    def test_random_key_still_accepted(self):
        good = KeyPair()
        self.assertIsNotNone(pub_from_b64(good.pub_b64))
        blob = encrypt_to(good.pub_b64, b"order")
        self.assertEqual(decrypt_with(good, blob), b"order")
        self.assertFalse(_is_small_point(good.pub))


if __name__ == "__main__":
    unittest.main()
