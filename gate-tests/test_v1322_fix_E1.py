#!/usr/bin/env python3
"""v13.22 regressions, group E1 (state / restore / storage): attack
round 3, L1 + L2 + L6 + L8.

* L1 (round-3, medium-low, proven live): the 4096 cap on
  client_revisions evicted the oldest record, so re-preparing an
  older basket restarted at revision 1 while peers still held a
  higher revision and refused the store as a downgrade. Fix: a
  pinned latest-revision record per (client_request_id,
  restaurant), retained by age (peer stored-copy lifetime), not
  by count.
* L2 (round-3, medium-low, code read): v3 blobs carry no AAD and
  decrypt_with ignored context for them, so a captured v3 blob
  could be accepted under another customer's commit. Fix: v3
  decryption with a context checks the plaintext customer
  binding, order_from passes the context for v3 too, and
  customer-less bare legacy plaintexts are refused.
* L6 (round-3, low, proven live): sideways restore -- a twin
  phone with the same key and equal generation could replace
  another twin's state. Fix: a per-device lineage id in state,
  bound into the backup manifest; restore refuses a bundle whose
  device id differs from the target state's.
* L8 (round-3, low, proven live): restoring an old restaurant
  bundle re-spent an already consumed quote. Fix: the manifest
  fingerprints consumed_quotes, and restore merges the target's
  consumed quotes into the restored state (tombstone retargeted
  to the rewritten hash). Restoring onto truly fresh paths has
  no anchor to compare against and remains undetectable -- see
  test_l8c, which documents that residual instead of hiding it.

Each regression test fails on v13.21-work and passes on the
fixed copy. The guard/limitation tests pass on both and are
marked as such.

Run: python3 -m unittest -v test_v1322_fix_E1
"""
import copy
import hashlib
import hmac
import os
import shutil
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, MAX_CLIENT_REVISIONS,
                 PROTOCOL_VERSION, STORE_TTL, CLOCK_SKEW, KeyPair,
                 Phone, _blob_keys_v3_legacy, _b64d, _b64e, _keystream,
                 canonical, decrypt_with, encrypt_to, key_id_of,
                 now_s, restore_backup, rpc, scalar_mult, sha256_hex,
                 sign_body)
# New in the fix: fetched via getattr so this file still imports
# (and fails in the test bodies, not at import) on v13.21-work.
MAX_PINNED_REVISIONS = getattr(v13, "MAX_PINNED_REVISIONS", 65536)
PINNED_REVISION_MAX_AGE = getattr(
    v13, "PINNED_REVISION_MAX_AGE", STORE_TTL + 2 * CLOCK_SKEW)


def _v3_blob(rest_pub_b64, plain: bytes):
    """Hand-built pre-v13.7 v3 blob (same construction as
    test_v138.legacy_blob, arbitrary plaintext)."""
    eph = KeyPair()
    rest_pub = v13.pub_from_b64(rest_pub_b64)
    shared = scalar_mult(eph.priv, rest_pub)
    enc, mac = _blob_keys_v3_legacy(
        shared[0].to_bytes(32, "big"), rest_pub_b64, eph.pub_b64)
    ct = bytes(a ^ b for a, b in zip(plain, _keystream(enc, len(plain))))
    tag = hmac.new(mac, b"tag|" + eph.pub_b64.encode() + b"|" + ct,
                   hashlib.sha256).digest()
    return {"v": 3, "eph": eph.pub_b64, "ct": _b64e(ct),
            "tag": _b64e(tag)}


class E1Base(unittest.TestCase):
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
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def free_order(self, crid):
        """Zero-total quoted order (discount 9000), like the round-3
        proofs. Returns (order, quote)."""
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=0, discount_piasters=9000,
            ttl=900, address=ORDER["address"])
        self.assertEqual(quote["total_piasters"], 0)
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": 0, "quote": quote}, quote

    def accept_free_order(self, crid, restaurant_addr=None):
        """Full prepare/confirm/propagate for a zero-total order.
        If restaurant_addr is given, the commit is sent there by
        direct RPC instead of propagate (twin-restaurant flows)."""
        order, quote = self.free_order(crid)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        if restaurant_addr is None:
            done = self.customer.propagate(rec)
            self.assertEqual(done["state"], "ACCEPTED", done)
        else:
            done = rpc(restaurant_addr,
                       {"cmd": "commit", "proto": PROTOCOL_VERSION,
                        "commit": rec["commit"],
                        "peer_addrs": rec["peer_addrs"],
                        "receipts": rec["receipts"],
                        "blob": rec["blob"]})
            self.assertIn("accept", done, done)
        return order, quote, rec

    def store_blob(self, signer, blob, order_hash, nonce, revision,
                   peer_beacons):
        """Store a blob at peers exactly like _store_msg does
        (customer-signed, STORE_TTL expiry). Returns
        (receipts, addrs)."""
        receipts, addrs = [], []
        order_id = "ord-" + nonce
        for b in peer_beacons[:2]:
            ts = now_s()
            body = {"type": "store", "proto": PROTOCOL_VERSION,
                    "order_id": order_id, "hash": order_hash,
                    "nonce": nonce, "revision": revision, "blob": blob,
                    "ts": ts, "expiry": ts + STORE_TTL,
                    "customer_pub": signer.key.pub_b64,
                    "restaurant_pub": self.rest_b["pub"],
                    "peer_id": b["peer_id"]}
            msg = {"cmd": "store", "proto": PROTOCOL_VERSION,
                   "order_id": order_id, "hash": order_hash,
                   "nonce": nonce, "revision": revision, "blob": blob,
                   "ts": ts, "expiry": ts + STORE_TTL,
                   "customer_pub": signer.key.pub_b64,
                   "restaurant_pub": self.rest_b["pub"],
                   "peer_id": b["peer_id"],
                   "sig": sign_body(signer.key, body)}
            reply = rpc(tuple(b["addr"]), msg, addr_mode="simulation")
            if "receipt" in reply:
                receipts.append(reply["receipt"])
                addrs.append(list(b["addr"]))
        return receipts, addrs

    def commit_blob(self, signer, blob, order_hash, nonce, revision,
                    receipts, addrs, restaurant_addr):
        """Hand-craft and send a commit for a blob (the attacker's
        path: no plaintext order needed, only the observed hash)."""
        commit = {"type": "commit", "proto": PROTOCOL_VERSION,
                  "order_id": "ord-" + nonce, "hash": order_hash,
                  "nonce": nonce, "revision": revision,
                  "ciphertext_hash": sha256_hex(canonical(blob)),
                  "restaurant_key_id": key_id_of(self.rest_b["pub"]),
                  "receipt_peers": [r["peer_id"] for r in receipts],
                  "customer_pub": signer.key.pub_b64, "ts": now_s(),
                  "expiry": now_s() + COMMIT_MAX_AGE}
        commit = {**commit, "sig": sign_body(signer.key, commit)}
        return rpc(restaurant_addr,
                   {"cmd": "commit", "proto": PROTOCOL_VERSION,
                    "commit": commit, "peer_addrs": addrs,
                    "receipts": receipts, "blob": blob})


class L1Test(E1Base):
    def test_l1_pin_survives_cap_and_reprepare(self):
        # Basket A (rev 1), then edited basket B (rev 2), same crid.
        crid = "e1-l1-crid"
        order_a = {**copy.deepcopy(ORDER),
                   "restaurant": self.restaurant.peer_id,
                   "client_request_id": crid}
        order_b = {**copy.deepcopy(order_a),
                   "items": [{"name": "koshari", "qty": 3,
                              "price_piasters": 4500}],
                   "total_piasters": 13500}
        prep_a = self.customer.prepare(order_a, self.rest_b,
                                       self.peer_bs)
        self.assertEqual(prep_a["state"], "PREPARED", prep_a)
        self.assertEqual(prep_a["revision"], 1)
        prep_b = self.customer.prepare(order_b, self.rest_b,
                                       self.peer_bs)
        self.assertEqual(prep_b["state"], "PREPARED", prep_b)
        self.assertEqual(prep_b["revision"], 2)
        rev_key = crid + "|" + self.restaurant.peer_id
        # Fill the general table through the real save/cap path
        # (4096 entries): the oldest record -- this crid's -- is
        # evicted from client_revisions, exactly as in round 3.
        for i in range(MAX_CLIENT_REVISIONS):
            self.customer.client_revisions["e1-fill-%04d" % i] = {
                "revision": 1, "restaurant_id": "%032x" % (i + 1),
                "hash": sha256_hex(("e1-fill-%d" % i).encode())}
        with self.customer._state_file_lock(), self.customer._lock:
            self.customer._save_state()
        self.assertEqual(len(self.customer.client_revisions),
                         MAX_CLIENT_REVISIONS)
        self.assertNotIn(rev_key, self.customer.client_revisions)
        # ... but the pin survives the cap.
        pinned = getattr(self.customer, "_pinned_revisions", {})
        self.assertIn(rev_key, pinned)
        self.assertEqual(pinned[rev_key]["revision"], 2)
        # Restart the customer (same key, state, outbox).
        state_path = self.customer.state_path
        key = self.customer.key
        self.customer.stop()
        cust2 = Phone("customer-1", "customer",
                      outbox_path=os.path.join(self.tmp.name,
                                               "outbox.jsonl"),
                      state_path=state_path, key=key)
        self.extra.append(cust2)
        self.assertFalse(cust2._state_corrupt)
        self.assertNotIn(rev_key, cust2.client_revisions)
        self.assertIn(rev_key,
                      getattr(cust2, "_pinned_revisions", {}))
        # Re-prepare the OLD basket A: must count up from rev 2
        # (rev 3), not restart at 1 (peers would refuse the
        # downgrade against their stored rev 2).
        prep_a2 = cust2.prepare(order_a, self.rest_b, self.peer_bs)
        self.assertEqual(prep_a2["state"], "PREPARED", prep_a2)
        self.assertEqual(prep_a2["revision"], 3)
        rec = cust2.confirm(prep_a2, order_a)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        done = cust2.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(self.restaurant.orders_received, [order_a])

    def test_l1b_pin_pruned_by_age_not_by_count(self):
        # Unit complement: a pin older than the peer stored-copy
        # lifetime is dead evidence and drops on save; a fresh pin
        # survives the general table's cap.
        cust = self.customer
        rev_key = "e1-l1b|%s" % self.restaurant.peer_id
        cust._pinned_revisions = getattr(cust, "_pinned_revisions", {})
        cust._pinned_revisions[rev_key] = {
            "revision": 2, "restaurant_id": self.restaurant.peer_id,
            "hash": "ab" * 32, "ts": now_s()}
        cust._pinned_revisions["e1-l1b-old|%s"
                               % self.restaurant.peer_id] = {
            "revision": 1, "restaurant_id": self.restaurant.peer_id,
            "hash": "cd" * 32,
            "ts": now_s() - PINNED_REVISION_MAX_AGE - 10}
        for i in range(MAX_CLIENT_REVISIONS):
            cust.client_revisions["e1-fill-%04d" % i] = {
                "revision": 1, "restaurant_id": "%032x" % (i + 1),
                "hash": sha256_hex(("e1-fill-%d" % i).encode())}
        with cust._state_file_lock(), cust._lock:
            cust._save_state()
        pinned = getattr(cust, "_pinned_revisions", {})
        self.assertIn(rev_key, pinned)
        self.assertNotIn("e1-l1b-old|%s" % self.restaurant.peer_id,
                         pinned)
        self.assertEqual(len(cust.client_revisions),
                         MAX_CLIENT_REVISIONS)


class L2Test(E1Base):
    def setUp(self):
        super().setUp()
        # Legacy window open on the restaurant and the peers, so
        # v3 blobs can be stored and committed at all.
        # FIX-F (harness pin, round-4 E1): legacy is enabled on
        # ALL peers, not just peers[:2]. store_blob stores at
        # peer_bs[:2] -- discovery order, not self.peers order --
        # and the two orders differ in 1 of 5 worlds; then the
        # store went to a peer without the window open and was
        # refused with "bad ts/expiry/blob" (the CORRECT product
        # refusal), failing L2a/L2b at random. The old peers[:2]
        # was the stale expectation: it assumed the two orders
        # coincide. Enabling the window everywhere removes the
        # ordering dependence without changing what the tests
        # assert (stores still go to peer_bs[:2] only).
        self.restaurant.legacy_migration = True
        for peer in self.peers:
            peer.legacy_migration = True
        self.attacker = Phone(
            "attacker-1", "customer",
            state_path=os.path.join(self.tmp.name, "attacker.json"))
        self.extra.append(self.attacker)

    def test_l2a_v3_transplant_to_another_customer_refused(self):
        # Victim's bare order (pre-v13.9 shape: no customer_pub,
        # no quote) encrypted as v3. The attacker "captures" the
        # blob + its hash (both visible in the store message) and
        # presents it under their own commit.
        bare = {"restaurant": self.restaurant.peer_id,
                "items": copy.deepcopy(ORDER["items"]),
                "address": ORDER["address"], "total_piasters": 9000}
        plain = canonical(bare)
        blob = _v3_blob(self.rest_b["pub"], plain)
        order_hash = sha256_hex(plain)
        crid = "e1-l2-attacker"
        nonce = self.attacker._order_nonce(
            crid, self.restaurant.peer_id)
        receipts, addrs = self.store_blob(
            self.attacker, blob, order_hash, nonce, 1, self.peer_bs)
        # The store itself cannot bind a v3 blob (documented): the
        # peers issue receipts. The refusal must happen at commit.
        self.assertEqual(len(receipts), 2)
        reply = self.commit_blob(
            self.attacker, blob, order_hash, nonce, 1,
            receipts, addrs, self.restaurant.addr)
        self.assertNotIn("accept", reply, reply)
        self.assertEqual(self.restaurant.orders_received, [])

    def test_l2b_legit_v3_wrapper_still_accepted(self):
        # Same flow, but the blob is the victim's own order in the
        # wrapper form (customer_pub bound): must still accept
        # inside the window -- the fix must not break legit v3.
        crid = "e1-l2-legit"
        bare = {"restaurant": self.restaurant.peer_id,
                "items": copy.deepcopy(ORDER["items"]),
                "address": ORDER["address"], "total_piasters": 9000,
                "client_request_id": crid}
        salt = self.customer._order_salt(crid, self.restaurant.peer_id)
        plain = canonical(self.customer._order_wrapper(bare, salt))
        blob = _v3_blob(self.rest_b["pub"], plain)
        order_hash = sha256_hex(plain)
        nonce = self.customer._order_nonce(
            crid, self.restaurant.peer_id)
        receipts, addrs = self.store_blob(
            self.customer, blob, order_hash, nonce, 1, self.peer_bs)
        self.assertEqual(len(receipts), 2)
        reply = self.commit_blob(
            self.customer, blob, order_hash, nonce, 1,
            receipts, addrs, self.restaurant.addr)
        self.assertIn("accept", reply, reply)
        self.assertEqual(self.restaurant.orders_received, [bare])

    def test_l2c_legit_v3_bare_with_customer_accepted(self):
        # Bare order that DOES name its customer: also still
        # accepted (the fix refuses only customer-less plaintext).
        crid = "e1-l2-legit-bare"
        bare = {"restaurant": self.restaurant.peer_id,
                "items": copy.deepcopy(ORDER["items"]),
                "address": ORDER["address"], "total_piasters": 9000,
                "customer_pub": self.customer.key.pub_b64}
        plain = canonical(bare)
        blob = _v3_blob(self.rest_b["pub"], plain)
        order_hash = sha256_hex(plain)
        nonce = self.customer._order_nonce(
            crid, self.restaurant.peer_id)
        receipts, addrs = self.store_blob(
            self.customer, blob, order_hash, nonce, 1, self.peer_bs)
        self.assertEqual(len(receipts), 2)
        reply = self.commit_blob(
            self.customer, blob, order_hash, nonce, 1,
            receipts, addrs, self.restaurant.addr)
        self.assertIn("accept", reply, reply)
        self.assertEqual(self.restaurant.orders_received, [bare])

    def test_l2d_decrypt_with_v3_context_binding(self):
        # Unit level: a v3 blob decrypts under its own context
        # and refuses a transplanted one; with no context the old
        # behaviour is preserved (test_v138 / test_v1321 fix 6c).
        crid = "e1-l2-unit"
        bare = {"restaurant": self.restaurant.peer_id,
                "items": copy.deepcopy(ORDER["items"]),
                "address": ORDER["address"], "total_piasters": 9000,
                "client_request_id": crid}
        salt = self.customer._order_salt(crid, self.restaurant.peer_id)
        plain = canonical(self.customer._order_wrapper(bare, salt))
        blob = _v3_blob(self.rest_b["pub"], plain)
        nonce = self.customer._order_nonce(
            crid, self.restaurant.peer_id)
        ctx_own = Phone._blob_context(
            self.customer.key.pub_b64, self.rest_b["pub"], nonce, 1)
        ctx_other = Phone._blob_context(
            self.attacker.key.pub_b64, self.rest_b["pub"], nonce, 1)
        self.assertEqual(decrypt_with(
            self.restaurant.key, blob, allow_legacy=True), plain)
        self.assertEqual(decrypt_with(
            self.restaurant.key, blob, allow_legacy=True,
            context=ctx_own), plain)
        with self.assertRaises(ValueError):
            decrypt_with(self.restaurant.key, blob,
                         allow_legacy=True, context=ctx_other)


class L6Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.key = KeyPair()
        self.state_a = os.path.join(self.tmp.name, "a.json")
        self.state_b = os.path.join(self.tmp.name, "b.json")
        self.phone_a = Phone("twin-a", "restaurant",
                             state_path=self.state_a, key=self.key)
        self.phone_b = Phone("twin-b", "restaurant",
                             state_path=self.state_b, key=self.key)
        self.extra = []

    def tearDown(self):
        for ph in [self.phone_a, self.phone_b, *self.extra]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def test_l6_sideways_restore_refused(self):
        # Twins: same key, different paths, equal generation (1),
        # each with a different confirmed marker.
        self.assertTrue(self.phone_a._persist_confirmed_marker(
            "aa" * 16, "11" * 32, now_s() + 3600))
        self.assertTrue(self.phone_b._persist_confirmed_marker(
            "bb" * 16, "22" * 32, now_s() + 3600))
        self.assertEqual(self.phone_a._state_generation, 1)
        self.assertEqual(self.phone_b._state_generation, 1)
        self.assertNotEqual(getattr(self.phone_a, "_device_id", None),
                            getattr(self.phone_b, "_device_id", None))
        bundle_a = os.path.join(self.tmp.name, "bundle-a")
        bundle_b = os.path.join(self.tmp.name, "bundle-b")
        manifest_a = self.phone_a.export_backup(bundle_a)
        manifest_b = self.phone_b.export_backup(bundle_b)
        self.assertIn("device_id", manifest_a)
        self.assertIn("device_id", manifest_b)
        self.assertNotEqual(manifest_a["device_id"],
                            manifest_b["device_id"])
        self.phone_a.stop()
        # Sideways restore: B's bundle over A's paths is refused.
        with self.assertRaises(ValueError):
            restore_backup(bundle_b, self.state_a, None, self.key)
        # The refusal leaves the target intact.
        a2 = Phone("twin-a2", "restaurant", state_path=self.state_a,
                   key=self.key)
        self.extra.append(a2)
        self.assertFalse(a2._state_corrupt)
        self.assertIn("aa" * 16, a2._confirmed_markers)
        self.assertNotIn("bb" * 16, a2._confirmed_markers)
        a2.stop()
        # Legit restore of A's own bundle onto A's paths succeeds.
        restore_backup(bundle_a, self.state_a, None, self.key)
        a3 = Phone("twin-a3", "restaurant", state_path=self.state_a,
                   key=self.key)
        self.extra.append(a3)
        self.assertFalse(a3._state_corrupt)
        self.assertIn("aa" * 16, a3._confirmed_markers)
        a3.stop()

    def test_l6c_fresh_path_restore_still_allowed_documented(self):
        # DOCUMENTED RESIDUAL (passes before and after the fix):
        # with no surviving target state there is no device id to
        # compare against, so a twin bundle restores onto fresh
        # paths exactly like a reinstall. Nothing in the bundle
        # can distinguish the two without an external anchor.
        self.assertTrue(self.phone_b._persist_confirmed_marker(
            "bb" * 16, "22" * 32, now_s() + 3600))
        bundle_b = os.path.join(self.tmp.name, "bundle-b")
        self.phone_b.export_backup(bundle_b)
        self.phone_b.stop()
        fresh = os.path.join(self.tmp.name, "fresh.json")
        restore_backup(bundle_b, fresh, None, self.key)
        b2 = Phone("twin-b2", "restaurant", state_path=fresh,
                   key=self.key)
        self.extra.append(b2)
        self.assertFalse(b2._state_corrupt)
        self.assertIn("bb" * 16, b2._confirmed_markers)


class L8Test(E1Base):
    def test_l8a_restore_merges_target_consumed_quotes(self):
        # Order 1 (quote Q1) accepted on R1.
        _o1, q1, _r1 = self.accept_free_order("e1-l8-o1")
        rest1 = self.restaurant
        self.assertEqual(set(rest1._consumed_quotes),
                         {q1["quote_id"]})
        gen_a = rest1._state_generation
        # R2: same key, same device lineage (state files copied),
        # on different paths -- the same-device path-migration
        # case. It loads Q1 as consumed.
        p2_dir = os.path.join(self.tmp.name, "r2")
        os.mkdir(p2_dir)
        state2 = os.path.join(p2_dir, "state.json")
        for suffix in ("", ".lock", ".seen"):
            src = rest1.state_path + suffix
            if os.path.lexists(src):
                shutil.copyfile(src, state2 + suffix)
        rest2 = Phone("restaurant-2", "restaurant",
                      state_path=state2, key=rest1.key)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        self.assertEqual(getattr(rest2, "_device_id", None),
                         getattr(rest1, "_device_id", None))
        self.assertEqual(set(rest2._consumed_quotes),
                         {q1["quote_id"]})
        # Order 2 (quote Q2) accepted on R2 (commit sent to R2
        # directly, bypassing propagate's recorded address).
        _o2, q2, _r2 = self.accept_free_order(
            "e1-l8-o2", restaurant_addr=rest2.addr)
        self.assertEqual(set(rest2._consumed_quotes),
                         {q1["quote_id"], q2["quote_id"]})
        self.assertEqual(len(rest2.orders_received), 2)
        # Bring R1's generation level with R2's so the rollback
        # check passes and only the merge is under test.
        with rest1._state_file_lock(), rest1._lock:
            rest1._save_state()
        self.assertEqual(rest1._state_generation,
                         rest2._state_generation)
        bundle1 = os.path.join(self.tmp.name, "bundle-r1")
        manifest = rest1.export_backup(bundle1)
        self.assertIn("consumed_quotes_fp", manifest)
        rest2.stop()
        # Restore R1's older bundle (consumed {Q1}) over R2's
        # paths (consumed {Q1, Q2}): the merge must keep Q2.
        returned = restore_backup(bundle1, state2, None, rest1.key)
        with open(state2, "rb") as fh:
            restored_raw = fh.read()
        self.assertEqual(returned["files"]["state"]["sha256"],
                         sha256_hex(restored_raw))
        rest3 = Phone("restaurant-3", "restaurant",
                      state_path=state2, key=rest1.key)
        self.extra.append(rest3)
        self.assertFalse(rest3._state_corrupt)
        self.assertEqual(set(rest3._consumed_quotes),
                         {q1["quote_id"], q2["quote_id"]})
        # Money proof: a third order reusing Q2 is refused now
        # (prepare/confirm still pass -- the refusal is at commit,
        # as in test_v1317).
        order3, _q3 = self.free_order("e1-l8-o3")
        order3 = {**order3, "quote": q2,
                  "total_piasters": q2["total_piasters"]}
        prep3 = self.customer.prepare(order3, self.rest_b,
                                      self.peer_bs)
        self.assertEqual(prep3["state"], "PREPARED", prep3)
        rec3 = self.customer.confirm(prep3, order3)
        self.assertEqual(rec3["state"], "CONFIRMED_LOCAL", rec3)
        done3 = rpc(rest3.addr,
                    {"cmd": "commit", "proto": PROTOCOL_VERSION,
                     "commit": rec3["commit"],
                     "peer_addrs": rec3["peer_addrs"],
                     "receipts": rec3["receipts"],
                     "blob": rec3["blob"]})
        self.assertNotIn("accept", done3, done3)
        # v13.23-fix-D (D-M2 margin): the restore now ALSO merges
        # the target's executed orders into the restored state, so
        # rest3 keeps R2's o2 instead of dropping it. The old
        # expectation (== 1) encoded the vulnerable behaviour
        # itself -- a restore that silently discards an execution
        # lets that client_request_id re-execute afterwards -- and
        # is updated here, not the code. See
        # test_v1323_fix_D.DBWorld.test_dm2_orders_merge_closes_crid_replay
        # for the live proof that the re-presentation is now refused.
        self.assertEqual(len(rest3.orders_received), 2)

    def test_l8b_same_path_old_bundle_refused_by_rollback_guard(self):
        # GUARD (passes before and after): restoring a bundle
        # exported before an acceptance onto the SAME paths is
        # already refused by the tombstone generation check.
        bundle = os.path.join(self.tmp.name, "bundle")
        self.restaurant.export_backup(bundle)
        self.accept_free_order("e1-l8b-o1")
        self.restaurant.stop()
        with self.assertRaises(ValueError) as ctx:
            restore_backup(bundle, self.restaurant.state_path, None,
                           self.restaurant.key)
        self.assertIn("rollback", str(ctx.exception))

    def test_l8c_fresh_path_restore_loses_consumption_documented(self):
        # DOCUMENTED RESIDUAL (passes before and after the fix):
        # the round-3 proof restored the pre-acceptance bundle
        # onto FRESH paths, where no tombstone or target state
        # survives to merge from or compare against. Without an
        # external monotonic anchor that replay is undetectable,
        # and this test records that instead of claiming otherwise.
        bundle = os.path.join(self.tmp.name, "bundle")
        self.restaurant.export_backup(bundle)
        _o1, q1, _r1 = self.accept_free_order("e1-l8c-o1")
        self.assertIn(q1["quote_id"],
                      self.restaurant._consumed_quotes)
        self.restaurant.stop()
        fresh = os.path.join(self.tmp.name, "fresh.json")
        restore_backup(bundle, fresh, None, self.restaurant.key)
        rest2 = Phone("restaurant-2", "restaurant",
                      state_path=fresh, key=self.restaurant.key)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        self.assertEqual(rest2._consumed_quotes, {})


if __name__ == "__main__":
    unittest.main()
