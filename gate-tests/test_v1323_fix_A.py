#!/usr/bin/env python3
"""v13.23-fix-A regressions (attack round 4, group A: redesign of the
_storage_proof_ok gate) -- R0 (availability regression) + N-A1/N-A2
(stub bypass of H1).

Design under test (see the fix-A report in the scratch dir):
  * strong path: a fetched blob must DECRYPT (restaurant holds the
    key) to the committed plaintext hash -- a stub that encrypts
    garbage, or another order, under the same context fails here;
  * stub hard-fail: a blob that decrypts cleanly to the WRONG
    plaintext hash is positive evidence of fake content, so the
    commit is refused outright -- no beacon fallback;
  * beacon fallback: when NO peer serves a provable blob (both
    receipt peers dead, copies expired, blob deleted, partition,
    restart, chaos) the commit is still accepted IF every receipt
    peer is attested as a real advertiser -- a live, signature-valid
    beacon for that peer_id/pub, presented in the commit message or
    already in the restaurant's known cache.

Every R0 test below FAILS on the unmodified v13.23-work base (the
v13.22 gate refuses with "commit refused") and PASSES after the
fix. Every N-A1/N-A2 test FAILS on the base (the stub is accepted)
and PASSES after the fix. The H1 zero-storage tests PASS on both
(the attack stays closed); the no-beacons control PASSES on both
(the fallback needs attestation). The Sybil+beacons residual test
documents a KNOWN remaining gap: it PASSES after the fix (the
attack succeeds) and FAILS on the base (unknown "beacons" key) --
it is counted separately in the report, never as a fix.

Run: python3 -m unittest -v test_v1323_fix_A
"""
import copy
import os
import random
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, KeyPair, MeetingPoint,
                 Phone, canonical, encrypt_to, key_id_of, make_beacon,
                 now_s, rpc, sha256_hex, sign_body)


def order(crid=None, **kw):
    o = copy.deepcopy(ORDER)
    o.update(kw)
    if crid:
        o["client_request_id"] = crid
    return o


class FixATest(unittest.TestCase):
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

    # -- helpers ----------------------------------------------------

    def free_order(self, crid, ttl=900):
        """Order whose total is 0 via a restaurant-signed quote."""
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=0, discount_piasters=9000,
            ttl=ttl, address=ORDER["address"])
        self.assertEqual(quote["total_piasters"], 0)
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": 0, "quote": quote}, quote

    def confirmed(self, o=None):
        o = o or order()
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def restart(self, phone, state_path=None, outbox_path=None):
        key, label, role = phone.key, phone.label, phone.role
        phone.stop()
        new = Phone(label, role, key=key,
                    state_path=state_path or phone.state_path,
                    outbox_path=outbox_path or phone.outbox_path)
        self.extra.append(new)
        return new

    def rediscover(self, phones):
        for ph in phones:
            ph.announce(self.points, "beni-suef")
        return self.customer.discover(self.points, "beni-suef")

    def _blob_for(self, ord_dict, crid, revision=1):
        cust = self.customer
        salt = cust._order_salt(crid, self.restaurant.peer_id)
        plain = canonical(cust._order_wrapper(ord_dict, salt))
        order_hash = sha256_hex(plain)
        nonce = cust._order_nonce(crid, self.restaurant.peer_id)
        blob = encrypt_to(
            self.rest_b["pub"], plain,
            context=cust._blob_context(
                cust.key.pub_b64, self.rest_b["pub"], nonce, revision))
        return blob, order_hash, nonce, plain

    def _forge_receipt(self, peer, order_id, order_hash, ct_hash,
                       nonce, revision=1, store_ts=None):
        """A receipt signed by `peer`'s own key binding the given
        ciphertext hash -- exactly what a peer-issued receipt with
        those fields looks like. Used for attacker-owned peers whose
        stored bytes do not match the receipt they sign (N-A1/N-A2:
        the peer stores a stub while its receipt claims the real
        ciphertext)."""
        ts = store_ts if store_ts is not None else now_s()
        receipt = {"type": "receipt", "proto": PROTOCOL_VERSION,
                   "receipt_version": v13.RECEIPT_VERSION,
                   "order_id": order_id, "order_hash": order_hash,
                   "ciphertext_hash": ct_hash,
                   "restaurant_key_id": self.restaurant.peer_id,
                   "customer_key_id": key_id_of(
                       self.customer.key.pub_b64),
                   "revision": revision, "nonce": nonce,
                   "expiry": ts + v13.STORE_TTL,
                   "peer_id": peer.peer_id, "store_ts": ts,
                   "storage_policy": v13.STORAGE_POLICY,
                   "pub": peer.key.pub_b64, "addr": list(peer.addr)}
        return {**receipt, "sig": sign_body(peer.key, receipt)}

    def _record(self, blob, order_hash, nonce, receipts, addrs,
                revision=1):
        commit = {"type": "commit", "proto": PROTOCOL_VERSION,
                  "order_id": "ord-" + nonce, "hash": order_hash,
                  "nonce": nonce, "revision": revision,
                  "ciphertext_hash": sha256_hex(canonical(blob)),
                  "restaurant_key_id": self.restaurant.peer_id,
                  "receipt_peers": [r["peer_id"] for r in receipts],
                  "customer_pub": self.customer.key.pub_b64,
                  "ts": now_s(), "expiry": now_s() + COMMIT_MAX_AGE}
        commit = {**commit, "sig": sign_body(self.customer.key, commit)}
        return {"state": "CONFIRMED_LOCAL", "commit": commit,
                "blob": blob, "receipts": receipts,
                "peer_addrs": addrs,
                "restaurant_addr": list(self.rest_b["addr"]),
                "restaurant_pub": self.rest_b["pub"]}

    def _commit_msg(self, record, beacons=None):
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": record["commit"],
               "peer_addrs": record["peer_addrs"],
               "receipts": record["receipts"],
               "blob": record["blob"]}
        if beacons is not None:
            msg["beacons"] = beacons
        return msg

    # -- R0: the six regression flows (round 4, section 1) ---------

    def test_r0_both_receipt_peers_dead(self):
        """R0 mirror of test_chaos: both receipt peers dead, the
        customer alive with its copy -- must ACCEPT via the beacon
        fallback. Base v13.22: CONFIRMED_LOCAL "commit refused"."""
        prep, rec = self.confirmed()
        for r in rec["receipts"]:
            self.peer_by_id[r["peer_id"]].stop()
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_r0_expired_peer_copies(self):
        """R0 mirror of test_chaos: both peer copies expired -- the
        fetch refuses them, the fallback must still accept."""
        prep, rec = self.confirmed()
        for peer in self.peers:
            for stored in peer.stored.values():
                stored["expiry"] = now_s() - 1
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_r0_peer_deletes_blob(self):
        """R0 mirror of test_hardening: every peer deletes the blob
        -- the customer's direct blob + beacon attestation must
        still deliver exactly once."""
        prep, rec = self.confirmed()
        for peer in self.peers:
            peer.stored.clear()
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(self.restaurant.orders_received, [ORDER])

    def test_r0_partition_queue_then_heal(self):
        """R0 mirror of test_stress: points + restaurant + 3 peers
        die, 5 records queue honestly, then the restaurant returns
        (same key, fresh object, points still dead) -- all 5 must
        accept exactly once. Note the restaurant here never
        announced anywhere, so the fallback can only use the
        beacons carried in the records."""
        records = [self.confirmed(order(f"partition-{i}"))[1]
                   for i in range(5)]
        for pt in self.points:
            pt.stop()
        self.restaurant.stop()
        for p in self.peers[:3]:
            p.stop()
        for rec in records:
            result = self.customer.propagate(rec, retries=1)
            self.assertEqual(result["state"], "CONFIRMED_LOCAL")
        self.assertEqual(len(self.customer.load_outbox()), 5)
        rest = Phone("restaurant-1", "restaurant",
                     key=self.restaurant.key)
        self.extra.append(rest)
        self.restaurant = rest
        for rec in records:
            rec["restaurant_addr"] = list(rest.addr)
            done = self.customer.propagate(rec, retries=3, backoff=0.05)
            self.assertEqual(done["state"], "ACCEPTED", done)
        for rec in records:
            self.customer.propagate(rec)
        self.assertEqual(len(rest.orders_received), 5)

    def test_r0_all_devices_restart(self):
        """R0 mirror of test_chaos: every device restarts at once
        (new points, new addresses) -- refresh + propagate must
        accept exactly once."""
        prep, rec = self.confirmed()
        for pt in self.points:
            pt.stop()
        self.points = [MeetingPoint(f"mp-r{i}") for i in range(3)]
        self.extra += self.points
        self.restaurant = self.restart(self.restaurant)
        self.peers = [self.restart(p) for p in self.peers]
        self.customer = self.restart(self.customer,
                                     outbox_path=self.outbox)
        beacons = self.rediscover([self.restaurant, *self.peers])
        saved = self.customer.load_outbox()
        self.assertEqual(len(saved), 1)
        rec2 = self.customer.refresh_record(saved[0], beacons)
        self.assertEqual(self.customer.propagate(rec2)["state"],
                         "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_r0_random_chaos_rounds(self):
        """R0 mirror of test_chaos: 10 rounds, random massacre after
        each confirm (seeded) -- exactly one order per round."""
        rng = random.Random(20261222)
        rest_state = os.path.join(self.tmp.name, "rest-chaos.json")
        self.restaurant.state_path = rest_state
        for round_no in range(10):
            o = order(crid=f"chaos-{round_no}")
            prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
            self.assertEqual(prep["state"], "PREPARED", round_no)
            rec = self.customer.confirm(prep, o)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", round_no)
            if rng.random() < 0.5:
                for pt in self.points:
                    pt.stop()
                self.points = [MeetingPoint(f"mp-c{round_no}-{i}")
                               for i in range(3)]
                self.extra += self.points
            killed_peers = [p for p in self.peers if rng.random() < 0.5]
            for p in killed_peers:
                p.stop()
            rest_killed = rng.random() < 0.5
            if rest_killed:
                self.restaurant.stop()
            result = self.customer.propagate(rec, retries=1)
            if rest_killed:
                self.assertEqual(result["state"], "CONFIRMED_LOCAL",
                                 round_no)
            self.peers = [self.restart(p) if p in killed_peers else p
                          for p in self.peers]
            if rest_killed:
                self.restaurant = self.restart(self.restaurant,
                                               state_path=rest_state)
            beacons = self.rediscover([self.restaurant, *self.peers])
            self.rest_b = next(
                b for b in beacons
                if b["peer_id"] == self.restaurant.peer_id)
            self.peer_bs = [b for b in beacons if b["role"] == "peer"]
            rec2 = self.customer.refresh_record(rec, beacons)
            done = self.customer.propagate(rec2, retries=3, backoff=0.05)
            self.assertEqual(done["state"], "ACCEPTED", round_no)
            self.assertEqual(len(self.restaurant.orders_received),
                             round_no + 1, round_no)

    def test_r0_outbox_strips_beacons_refresh_reattaches(self):
        """Outbox-size guard for the beacon fallback: the durable
        outbox line must NOT carry the beacons (they would bloat
        every record past the compaction bound -- test_8a / L5),
        while a record reloaded from the outbox regains them in
        refresh_record from fresh discovery -- so the fallback
        still works after a restart with both receipt peers dead."""
        import json
        prep, rec = self.confirmed()
        self.assertIn("peer_beacons", rec)
        with open(self.outbox, encoding="utf-8") as fh:
            line = fh.readline()
        self.assertNotIn("peer_beacons", line)
        self.assertLess(len(line), 4096)
        # restart the customer, reload from the outbox, refresh,
        # then kill both receipt peers: the fallback must still
        # accept via the freshly attached beacons.
        self.customer = self.restart(self.customer,
                                     outbox_path=self.outbox)
        saved = self.customer.load_outbox()
        self.assertEqual(len(saved), 1)
        self.assertNotIn("peer_beacons", saved[0])
        beacons = self.rediscover([self.restaurant, *self.peers])
        rec2 = self.customer.refresh_record(saved[0], beacons)
        self.assertIn("peer_beacons", rec2)
        self.assertEqual(len(rec2["peer_beacons"]), 2)
        for r in rec2["receipts"]:
            self.peer_by_id[r["peer_id"]].stop()
        self.assertEqual(self.customer.propagate(rec2)["state"],
                         "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- H1 zero-storage attack stays closed ------------------------

    def test_h1_zero_storage_still_refused(self):
        """H1 (round 3) re-proven: two fresh attacker keys self-sign
        receipts, nothing is ever stored anywhere, no beacons are
        presented -- must stay refused before AND after the fix."""
        o, _q = self.free_order("v1323-h1", ttl=900)
        blob, order_hash, nonce, _plain = self._blob_for(o, "v1323-h1")
        ct_hash = sha256_hex(canonical(blob))
        receipts, addrs = [], []
        for port in (51001, 51002):
            ak = KeyPair()
            receipt = {"type": "receipt", "proto": PROTOCOL_VERSION,
                       "receipt_version": v13.RECEIPT_VERSION,
                       "order_id": "ord-" + nonce,
                       "order_hash": order_hash,
                       "ciphertext_hash": ct_hash,
                       "restaurant_key_id": self.restaurant.peer_id,
                       "customer_key_id": key_id_of(
                           self.customer.key.pub_b64),
                       "revision": 1, "nonce": nonce,
                       "expiry": now_s() + v13.STORE_TTL,
                       "peer_id": key_id_of(ak.pub_b64),
                       "store_ts": now_s(),
                       "storage_policy": v13.STORAGE_POLICY,
                       "pub": ak.pub_b64, "addr": ["127.0.0.1", port]}
            receipts.append({**receipt,
                             "sig": sign_body(ak, receipt)})
            addrs.append(["127.0.0.1", port])
        record = self._record(blob, order_hash, nonce, receipts, addrs)
        reply = self.restaurant._receive_commit(
            self._commit_msg(record))
        self.assertIn("error", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)
        result = self.customer.propagate(record)
        self.assertNotEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_r0_no_beacons_no_fallback(self):
        """Control pinning the fallback's price: an honest record
        whose receipt peers are both dead, with the beacons
        STRIPPED from the commit message, must still be refused --
        attestation is what opens the fallback, not the direct blob
        alone. Passes on the base and after the fix."""
        prep, rec = self.confirmed()
        for r in rec["receipts"]:
            self.peer_by_id[r["peer_id"]].stop()
        stripped = copy.deepcopy(rec)
        stripped.pop("peer_beacons", None)
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": stripped["commit"],
               "peer_addrs": stripped["peer_addrs"],
               "receipts": stripped["receipts"],
               "blob": stripped["blob"]}
        reply = self.restaurant._receive_commit(msg)
        self.assertIn("error", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    # -- N-A1/N-A2: stub bypass --------------------------------------

    def _stub_world(self, stub_plain, crid):
        """Build the N-A1/N-A2 shape: a real order Y (live quote),
        two attacker-owned peers that store ONLY a stub blob
        (valid v5 under Y's context, encrypting `stub_plain`),
        and forged receipts binding the REAL ciphertext hash.
        Returns (record, beacons) where beacons are the peers'
        genuine beacons (the attacker can mint them)."""
        o, _q = self.free_order(crid, ttl=900)
        blob, order_hash, nonce, _plain = self._blob_for(o, crid)
        ct_hash = sha256_hex(canonical(blob))
        stub = encrypt_to(
            self.rest_b["pub"], stub_plain,
            context=self.customer._blob_context(
                self.customer.key.pub_b64, self.rest_b["pub"],
                nonce, 1))
        receipts, addrs = [], []
        for peer in self.peers[:2]:
            reply = rpc(tuple(peer.addr), self.customer._store_msg(
                "ord-" + nonce, stub, order_hash, nonce, 1,
                self.rest_b["pub"], peer_id=peer.peer_id),
                addr_mode="simulation")
            self.assertIn("receipt", reply, reply)
            # the peer stored the stub and minted a receipt for the
            # STUB's ciphertext; the attack forges a second receipt
            # binding the REAL ciphertext hash instead.
            receipts.append(self._forge_receipt(
                peer, "ord-" + nonce, order_hash, ct_hash, nonce))
            addrs.append(list(peer.addr))
            stored = peer.stored.get("ord-" + nonce)
            self.assertIsNotNone(stored)
            self.assertEqual(stored["blob"], stub)
        record = self._record(blob, order_hash, nonce, receipts, addrs)
        beacons = [make_beacon(p, "beni-suef") for p in self.peers[:2]]
        return record, beacons

    def test_na1_stub_blobs_refused(self):
        """N-A1: both receipt peers store a stub only -- a valid v5
        blob under the right context encrypting garbage, with the
        claimed hash equal to the real order hash. The gate must
        decrypt the fetched blob and refuse: the real blob was
        never stored anywhere. Base v13.22: ACCEPTED (gate checks
        the claimed hash only)."""
        record, _beacons = self._stub_world(b"garbage-not-an-order",
                                            "v1323-na1")
        reply = self.restaurant._receive_commit(
            self._commit_msg(record))
        self.assertIn("error", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)
        result = self.customer.propagate(record)
        self.assertNotEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_na1_stub_blobs_refused_even_with_beacons(self):
        """N-A1, stronger: the stub peers ALSO present valid live
        beacons for their keys. The stub hard-fail must precede
        the beacon fallback -- attestation never rescues content
        proven fake. Base v13.22: ACCEPTED."""
        record, beacons = self._stub_world(b"garbage-not-an-order",
                                           "v1323-na1b")
        reply = self.restaurant._receive_commit(
            self._commit_msg(record, beacons=beacons))
        # exact reason, not just any error: on the base the unknown
        # "beacons" key is refused as "bad commit msg" -- this pins
        # the refusal to the gate's stub hard-fail instead.
        self.assertEqual(reply, {"error": "commit refused"}, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_na2_swapped_basket_refused(self):
        """N-A2: the stored blob encrypts a DIFFERENT order X under
        Y's context, stored under Y's order_id with Y's hash
        claimed -- the gate must decrypt and refuse. Base v13.22:
        ACCEPTED."""
        other = order(crid="v1323-na2-x",
                      items=[{"name": "taameya", "qty": 9,
                              "price_piasters": 1000}],
                      total_piasters=9000)
        _xb, _xh, _xn, x_plain = self._blob_for(other, "v1323-na2-x")
        record, _beacons = self._stub_world(x_plain, "v1323-na2")
        reply = self.restaurant._receive_commit(
            self._commit_msg(record))
        self.assertIn("error", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)
        result = self.customer.propagate(record)
        self.assertNotEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_na2_swapped_basket_refused_even_with_beacons(self):
        """N-A2 with attacker beacons presented as well -- still
        refused (stub hard-fail precedes the fallback)."""
        other = order(crid="v1323-na2b-x",
                      items=[{"name": "taameya", "qty": 9,
                              "price_piasters": 1000}],
                      total_piasters=9000)
        _xb, _xh, _xn, x_plain = self._blob_for(other, "v1323-na2b-x")
        record, beacons = self._stub_world(x_plain, "v1323-na2b")
        reply = self.restaurant._receive_commit(
            self._commit_msg(record, beacons=beacons))
        # exact reason (see the N-A1 beacons variant above).
        self.assertEqual(reply, {"error": "commit refused"}, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    # -- documented residual: Sybil + beacons -----------------------

    def test_documented_residual_sybil_plus_beacons(self):
        """KNOWN RESIDUAL, documented honestly -- NOT a fix test.
        An attacker who mints two fresh keys, self-signs receipts
        AND beacons for them, and runs no server and stores
        nothing, passes the beacon fallback: a presented beacon
        proves key control, not an independent device, and the
        meeting points are dead or unconsulted in the partition
        case, so no third-party attestation exists to consult.
        This test asserts the attack SUCCEEDS (ACCEPTED) so the
        gap stays visible and cannot silently regress into an
        unnoticed claim. Closing it needs a registry of real
        devices or a meeting point the restaurant itself queries
        live -- both out of scope for this round."""
        o, _q = self.free_order("v1323-residual", ttl=900)
        blob, order_hash, nonce, _plain = self._blob_for(
            o, "v1323-residual")
        ct_hash = sha256_hex(canonical(blob))
        receipts, addrs, beacons = [], [], []
        for i in range(2):
            sybil = Phone(f"sybil-{i}", "peer")
            self.extra.append(sybil)
            receipt = {"type": "receipt", "proto": PROTOCOL_VERSION,
                       "receipt_version": v13.RECEIPT_VERSION,
                       "order_id": "ord-" + nonce,
                       "order_hash": order_hash,
                       "ciphertext_hash": ct_hash,
                       "restaurant_key_id": self.restaurant.peer_id,
                       "customer_key_id": key_id_of(
                           self.customer.key.pub_b64),
                       "revision": 1, "nonce": nonce,
                       "expiry": now_s() + v13.STORE_TTL,
                       "peer_id": sybil.peer_id,
                       "store_ts": now_s(),
                       "storage_policy": v13.STORAGE_POLICY,
                       "pub": sybil.key.pub_b64,
                       "addr": list(sybil.addr)}
            receipts.append({**receipt,
                             "sig": sign_body(sybil.key, receipt)})
            addrs.append(list(sybil.addr))
            beacons.append(make_beacon(sybil, "beni-suef"))
        record = self._record(blob, order_hash, nonce, receipts, addrs)
        reply = self.restaurant._receive_commit(
            self._commit_msg(record, beacons=beacons))
        self.assertIn("accept", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- guards: H2, M3, one-peer-down ------------------------------

    def test_h2_reprepare_old_commit_accepted(self):
        """H2 guard: restart the customer, re-prepare (peers now
        store a re-encrypted blob, same revision/context), confirm
        returns the SAME record, propagate must ACCEPT -- the gate
        decrypts the re-encrypted peer copy with the commit
        context and its plaintext hash still matches."""
        o, _prep, rec1 = None, None, None
        oo, _q = self.free_order("v1323-h2", ttl=900)
        prep1 = self.customer.prepare(oo, self.rest_b, self.peer_bs)
        self.assertEqual(prep1["state"], "PREPARED", prep1)
        rec1 = self.customer.confirm(prep1, oo)
        self.assertEqual(rec1["state"], "CONFIRMED_LOCAL", rec1)
        nonce = rec1["commit"]["nonce"]
        ts1 = rec1["commit"]["ts"]
        self.customer.stop()
        restarted = Phone("customer-1", "customer",
                          key=self.customer.key,
                          state_path=self.customer.state_path,
                          outbox_path=self.outbox)
        self.extra.append(restarted)
        prep2 = restarted.prepare(oo, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = restarted.confirm(prep2, oo)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        self.assertEqual(rec2["commit"]["nonce"], nonce)
        self.assertEqual(rec2["commit"]["ts"], ts1)
        self.assertEqual(rec2["commit"]["sig"],
                         rec1["commit"]["sig"])
        done = restarted.propagate(rec2)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(self.restaurant.orders_received, [oo])

    def test_m3_poisoned_direct_blob_still_definitive(self):
        """M3 guard: a direct blob that decrypts to a different
        basket than the commit hash must still end in the ONE
        definitive refusal (DRAFT + "commit rejected: blob/hash
        mismatch"), never in a beacon-fallback accept."""
        o_a, _q = self.free_order("v1323-m3", ttl=900)
        prep_a = self.customer.prepare(o_a, self.rest_b, self.peer_bs)
        self.assertEqual(prep_a["state"], "PREPARED", prep_a)
        o_b = order(crid="v1323-m3",
                    items=[{"name": "koshari", "qty": 3,
                            "price_piasters": 4500}],
                    total_piasters=13500)
        salt = self.customer._order_salt("v1323-m3",
                                         self.restaurant.peer_id)
        plain_b = canonical(
            self.customer._order_wrapper(o_b, salt))
        blob_b = encrypt_to(
            self.rest_b["pub"], plain_b,
            context=self.customer._blob_context(
                self.customer.key.pub_b64, self.rest_b["pub"],
                prep_a["nonce"], prep_a["revision"]))
        poisoned = copy.deepcopy(prep_a)
        poisoned["blob"] = blob_b
        poisoned["receipts"] = [
            self._forge_receipt(self.peer_by_id[r["peer_id"]],
                                prep_a["order_id"], prep_a["hash"],
                                sha256_hex(canonical(blob_b)),
                                prep_a["nonce"], prep_a["revision"])
            for r in prep_a["receipts"]]
        rec = self.customer.confirm(poisoned, o_a)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "DRAFT", done)
        self.assertEqual(done.get("reason"),
                         "commit rejected: blob/hash mismatch", done)
        self.assertEqual(self.restaurant.orders_received, [])

    def test_h1_one_peer_down_honest_still_accepted(self):
        """Control: one receipt peer down, the other live -- the
        strong fetch path (not the fallback) must accept."""
        o, _q = self.free_order("v1323-one-down", ttl=900)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        dead = self.peer_by_id[rec["receipts"][0]["peer_id"]]
        dead.stop()
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
