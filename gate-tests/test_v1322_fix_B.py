#!/usr/bin/env python3
"""v13.22 fix-B regressions: attack round 3, group B (confirm / outbox /
dead record).  Each test fails on v13.21-work and passes on the fixed
v13.22-scratch-B code (verified by running this file before the fix).

* H2 (HIGH, live): confirm() after a restart always refuses -- the
  confirmed marker is checked before the outbox is loaded, and
  _load_state never repopulates _confirmed from the outbox.  An honest
  confirm -> restart with the same key/state/outbox -> re-prepare ->
  confirm must return the SAME CONFIRMED_LOCAL record, not DRAFT
  "already confirmed elsewhere".  The twin guard (a twin with a
  DIFFERENT outbox must still be refused) is covered by the existing
  test_v1315 twin test, which must keep passing.
* M3 (MEDIUM, live; round-2 #6 still open): CONFIRMED_LOCAL for an
  undeliverable order -- a prepared whose blob does not decrypt to
  the committed hash.  The restaurant must answer with ONE distinct
  definitive refusal code, and propagate() on that code must drop
  the dead record (outbox + _confirmed + marker) and return DRAFT,
  so the same client_request_id can be re-prepared.  The definitive
  code must be identical for a hash mismatch and for a decrypt
  failure (no decryption oracle: one bit, "this record can never be
  delivered", never which check failed or anything about the
  plaintext).
* M4 (MEDIUM, live): confirm() returns a dead record with expired
  receipts and ignores a fresh re-prepare.  The prior branch must
  re-check record deliverability (live receipts + commit fresh
  enough for the restaurant's COMMIT_MAX_SKEW gate); a stale prior
  is dropped and a fresh commit is minted from the new prepared.

Time travel is simulated by re-signing receipts/commits with the
correct keys (the same technique attack round 3 used), never by
waiting hours.  Run: python3 -m unittest -v test_v1322_fix_B
"""
import copy
import os
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_SKEW, Phone, _b64d, _b64e, canonical, encrypt_to,
                 now_s, sha256_hex, sign_body)


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


def _resign(body, key):
    """Re-sign a signed body (receipt/commit) with its owner's key."""
    body = {k: v for k, v in body.items() if k != "sig"}
    return {**body, "sig": sign_body(key, body)}


class FixBTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.peer_by_id = {p.peer_id: p for p in self.peers}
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

    # -- shared builders -------------------------------------------------
    def _honest_flow(self, crid, **kw):
        o = order(crid, **kw)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return o, prep, rec

    def _prepare_only(self, crid, **kw):
        o = order(crid, **kw)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        return o, prep

    def _poisoned_prepared(self, prep_a, order_b):
        """Rebuild prep_a with blob(order_b) under the SAME nonce /
        revision / hash(A): the receipts are re-signed by the peers
        to bind the poisoned blob, exactly what a manual store of
        blob(B) with hash(A) at two peers yields.  confirm() cannot
        detect this (it has no restaurant key); propagate() must."""
        cust = self.customer
        crid = order_b["client_request_id"]
        nonce = prep_a["nonce"]
        revision = prep_a["revision"]
        salt = cust._order_salt(crid, self.restaurant.peer_id)
        plain_b = canonical(cust._order_wrapper(order_b, salt))
        blob_b = encrypt_to(
            self.rest_b["pub"], plain_b,
            context=cust._blob_context(
                cust.key.pub_b64, self.rest_b["pub"], nonce, revision))
        receipts = []
        for r in prep_a["receipts"]:
            forged = {**r, "ciphertext_hash": sha256_hex(canonical(blob_b))}
            receipts.append(_resign(
                forged, self.peer_by_id[r["peer_id"]].key))
        poisoned = copy.deepcopy(prep_a)
        poisoned["blob"] = blob_b
        poisoned["receipts"] = receipts
        return poisoned

    # -- H2 --------------------------------------------------------------
    def test_h2_confirm_after_restart_returns_own_record(self):
        o, _prep, rec1 = self._honest_flow("v1322-h2")
        nonce = rec1["commit"]["nonce"]
        ts1 = rec1["commit"]["ts"]
        self.assertEqual(len(self.customer.load_outbox()), 1)
        # Restart the customer phone: same key, same state, same
        # outbox.  _confirmed is empty in the fresh instance.
        self.customer.stop()
        restarted = Phone("customer-1", "customer",
                          key=self.customer.key,
                          state_path=self.customer.state_path,
                          outbox_path=self.outbox)
        self.extra.append(restarted)
        self.assertEqual(restarted._confirmed.get(nonce), None)
        self.assertIsNotNone(
            restarted._live_confirmed_marker(nonce))
        prep2 = restarted.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = restarted.confirm(prep2, o)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        self.assertEqual(rec2["commit"]["nonce"], nonce)
        # Idempotent: the SAME record (same commit ts/sig), not a
        # second local confirmation.
        self.assertEqual(rec2["commit"]["ts"], ts1)
        self.assertEqual(rec2["commit"]["sig"],
                         rec1["commit"]["sig"])
        done = restarted.propagate(rec2)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(self.restaurant.orders_received, [o])

    # -- M3 --------------------------------------------------------------
    def test_m3_definitive_refusal_heals_dead_record(self):
        o_a, prep_a = self._prepare_only("v1322-m3")
        order_b = order("v1322-m3",
                        items=[{"name": "koshari", "qty": 3,
                                "price_piasters": 4500}],
                        total_piasters=13500)
        poisoned = self._poisoned_prepared(prep_a, order_b)
        rec = self.customer.confirm(poisoned, o_a)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        # The dead record: the blob decrypts, but to hash(B), not
        # the committed hash(A) -- the restaurant must say so with
        # the ONE definitive code, not the uniform "commit refused".
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "DRAFT", done)
        self.assertEqual(done.get("reason"),
                         "commit rejected: blob/hash mismatch", done)
        # The dead record is gone everywhere: same crid is usable.
        self.assertEqual(self.customer.load_outbox(), [])
        self.assertNotIn(rec["commit"]["nonce"], self.customer._confirmed)
        self.assertIsNone(self.customer._live_confirmed_marker(
            rec["commit"]["nonce"]))
        self.assertEqual(self.restaurant.orders_received, [])
        # Re-prepare the ORIGINAL basket under the same crid: not a
        # nonce conflict any more, and it now accepts.
        prep2 = self.customer.prepare(o_a, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = self.customer.confirm(prep2, o_a)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        done2 = self.customer.propagate(rec2)
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        self.assertEqual(self.restaurant.orders_received, [o_a])

    def test_m3_reprepare_different_basket_after_heal(self):
        o_a, prep_a = self._prepare_only("v1322-m3b")
        order_b = order("v1322-m3b",
                        items=[{"name": "koshari", "qty": 3,
                                "price_piasters": 4500}],
                        total_piasters=13500)
        poisoned = self._poisoned_prepared(prep_a, order_b)
        rec = self.customer.confirm(poisoned, o_a)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "DRAFT", done)
        self.assertEqual(done.get("reason"),
                         "commit rejected: blob/hash mismatch", done)
        # The other basket under the same crid was a nonce conflict
        # while the dead record lived; after the heal it prepares.
        prep_b = self.customer.prepare(order_b, self.rest_b, self.peer_bs)
        self.assertEqual(prep_b["state"], "PREPARED", prep_b)
        rec_b = self.customer.confirm(prep_b, order_b)
        self.assertEqual(rec_b["state"], "CONFIRMED_LOCAL", rec_b)
        done_b = self.customer.propagate(rec_b)
        self.assertEqual(done_b["state"], "ACCEPTED", done_b)
        self.assertEqual(self.restaurant.orders_received, [order_b])

    def test_m3_decrypt_failure_same_code_as_hash_mismatch(self):
        """No decryption oracle: a blob that fails the tag check
        and a blob that decrypts to the wrong hash must produce
        the IDENTICAL refusal string."""
        o_a, prep_a = self._prepare_only("v1322-m3c")
        # Tamper one ciphertext byte of the honest blob (tag fails),
        # re-bind the receipts to the tampered blob.
        blob = copy.deepcopy(prep_a["blob"])
        raw = bytearray(_b64d(blob["ct"]))
        raw[0] ^= 0x01
        blob["ct"] = _b64e(bytes(raw))
        receipts = []
        for r in prep_a["receipts"]:
            forged = {**r, "ciphertext_hash": sha256_hex(canonical(blob))}
            receipts.append(_resign(
                forged, self.peer_by_id[r["peer_id"]].key))
        poisoned = copy.deepcopy(prep_a)
        poisoned["blob"] = blob
        poisoned["receipts"] = receipts
        rec = self.customer.confirm(poisoned, o_a)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "DRAFT", done)
        self.assertEqual(done.get("reason"),
                         "commit rejected: blob/hash mismatch", done)
        self.assertEqual(self.restaurant.orders_received, [])

    # -- M4 --------------------------------------------------------------
    def test_m4_stale_prior_replaced_by_fresh_prepare(self):
        o, _prep, rec1 = self._honest_flow("v1322-m4")
        nonce = rec1["commit"]["nonce"]
        aged = copy.deepcopy(rec1)
        aged["commit"]["ts"] -= 7200
        aged["commit"]["expiry"] -= 7200
        aged["commit"] = _resign(aged["commit"], self.customer.key)
        aged_receipts = []
        for r in aged["receipts"]:
            old = {**r, "store_ts": r.get("store_ts", r["expiry"] - 3600)
                   - 7200, "expiry": r["expiry"] - 7200}
            aged_receipts.append(_resign(
                old, self.peer_by_id[r["peer_id"]].key))
        aged["receipts"] = aged_receipts
        # Age the record in memory AND in the outbox (re-signed
        # with the correct keys, so both copies stay valid).
        self.customer._confirmed[nonce] = aged
        with open(self.outbox, "wb") as fh:
            fh.write(canonical(aged) + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        self.assertEqual(
            self.customer.load_outbox()[0]["commit"]["ts"],
            aged["commit"]["ts"])
        # Fresh re-prepare: live receipts.
        prep2 = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = self.customer.confirm(prep2, o)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        # NOT the dead record: a fresh commit, live receipts.
        self.assertGreater(rec2["commit"]["ts"], aged["commit"]["ts"])
        self.assertLessEqual(now_s() - rec2["commit"]["ts"],
                            COMMIT_MAX_SKEW)
        self.assertTrue(all(r["expiry"] > now_s()
                            for r in rec2["receipts"]))
        self.assertEqual(len(self.customer.load_outbox()), 1)
        self.assertEqual(self.customer.load_outbox()[0]["commit"]["ts"],
                         rec2["commit"]["ts"])
        done = self.customer.propagate(rec2)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(self.restaurant.orders_received, [o])

    def test_m4_idempotent_reconfirm_within_freshness_keeps_record(self):
        """Guard: the M4 freshness check must not break plain
        idempotence -- a second confirm seconds later returns the
        SAME record, it does not mint a new commit."""
        o, prep, rec1 = self._honest_flow("v1322-m4-idem")
        rec2 = self.customer.confirm(prep, o)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        self.assertEqual(rec2["commit"]["ts"], rec1["commit"]["ts"])
        self.assertEqual(rec2["commit"]["sig"], rec1["commit"]["sig"])
        self.assertEqual(len(self.customer.load_outbox()), 1)
        done = self.customer.propagate(rec2)
        self.assertEqual(done["state"], "ACCEPTED", done)


if __name__ == "__main__":
    unittest.main()
