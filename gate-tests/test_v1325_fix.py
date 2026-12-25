#!/usr/bin/env python3
"""v13.25 fix regressions (attack round 5: 0 high + 4 medium + 10 low
+ 1 informational, on v13.24-work, gate 484/484 green).

Each fix below is proven live by a probe in probes/ before the test
was written, and each test fails on the unpatched v13.24 code.

Run: python3 -m unittest -v test_v1325_fix
"""
import copy
import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, KeyPair, MeetingPoint,
                 Phone, _host_group, canonical, decrypt_with, encrypt_to,
                 key_id_of, make_beacon, now_s, rpc, sha256_hex, sign_body)


class _FakeClock:
    """Patch v13.now_s by +offset seconds; restore on exit."""

    def __init__(self, offset):
        self.offset = offset
        self.real = v13.now_s

    def __enter__(self):
        real = self.real
        v13.now_s = lambda: real() + self.offset
        return self

    def __exit__(self, *exc):
        v13.now_s = self.real
        return False


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class Fix25Test(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s  # never leak a fake clock
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.peer_by_id = {p.peer_id: p for p in self.peers}
        self.extra = []

    def tearDown(self):
        v13.now_s = self._real_now_s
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

    def flow(self, o):
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def _commit_msg(self, record, beacons=None):
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": record["commit"],
               "peer_addrs": record["peer_addrs"],
               "receipts": record["receipts"],
               "blob": record["blob"]}
        if beacons is not None:
            msg["beacons"] = beacons
        return msg

    # -- R5-M1: prior_reply hands the victim's signed accept to a
    #    different customer (no customer_pub check) -----------------
    def test_m1_other_customer_cannot_collect_victim_accept(self):
        """Attack round 5, R5-M1 (medium, proven live 5/5 by two
        reviewers): any presenter who knows the victim's nonce +
        hash re-signs the commit under his own key and is handed the
        victim's signed accept as duplicate=True -- via the follower
        and slow paths (the fast path already checked _executed).
        Fix: prior_reply refuses when the recorded accept's
        customer_pub differs from the presenter's. The legitimate
        owner re-presenting must STILL get the duplicate accept."""
        _, rec = self.flow(order("m1-victim-1"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        accept_ts = done["accept"]["ts"]

        # Attacker: different key, victim's commit fields, own sig.
        attacker = Phone("attacker-1", "customer",
                         state_path=os.path.join(self.tmp.name,
                                                 "attacker.json"))
        self.extra.append(attacker)
        commit = copy.deepcopy(rec["commit"])
        commit["customer_pub"] = attacker.key.pub_b64
        body = {k: v for k, v in commit.items() if k != "sig"}
        commit["sig"] = sign_body(attacker.key, body)
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": commit, "peer_addrs": rec["peer_addrs"],
               "receipts": rec["receipts"], "blob": rec["blob"]}
        reply = self.restaurant._receive_commit(msg)
        self.assertEqual(reply, {"error": "commit refused"}, reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)

        # The legitimate owner still collects the duplicate accept.
        reply2 = self.restaurant._receive_commit(
            self._commit_msg(rec))
        self.assertTrue(reply2.get("duplicate"), reply2)
        self.assertEqual(reply2["accept"]["ts"], accept_ts)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- R5-M3: two colluding peers backdate store_ts together ----
    def _resign(self, receipt, **changes):
        """Copy a receipt, apply field changes, re-sign with the
        peer key that owns it."""
        r = copy.deepcopy(receipt)
        r.update(changes)
        peer = self.peer_by_id[r["peer_id"]]
        body = {k: v for k, v in r.items() if k != "sig"}
        r["sig"] = sign_body(peer.key, body)
        return r

    def _free_order(self, crid, ttl=900):
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=0, discount_piasters=9000,
            ttl=ttl, address=ORDER["address"])
        self.assertEqual(quote["total_piasters"], 0)
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": 0, "quote": quote}

    def test_m3_two_colluding_peers_cannot_revive_expired_quote(self):
        """Attack round 5, R5-M3 (medium, round-5 P3a proven live):
        the M2 max() fix stops ONE backdated peer, but TWO
        colluding peers backdating store_ts together revive an
        expired quote (free order). Fix: the receipt anchor must
        be fresh against the restaurant's own clock -- receipts
        minted more than MAX_STORE_TO_COMMIT_GAP (360s) before
        arrival are refused. Here the gap is ~1900s."""
        order = self._free_order("m3-victim-1", ttl=900)
        t0 = v13.now_s()
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        with _FakeClock(2700):  # quote expired ~1800s ago
            fake_now = v13.now_s()
            backdated_ts = fake_now - 1900
            self.assertTrue(t0 <= backdated_ts <= t0 + 900)
            receipts = [self._resign(
                r, store_ts=backdated_ts,
                expiry=backdated_ts + v13.STORE_TTL)
                for r in rec["receipts"]]
            commit = copy.deepcopy(rec["commit"])
            commit["ts"] = fake_now
            commit["expiry"] = fake_now + COMMIT_MAX_AGE
            body = {k: v for k, v in commit.items() if k != "sig"}
            commit["sig"] = sign_body(self.customer.key, body)
            msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
                   "commit": commit, "peer_addrs": rec["peer_addrs"],
                   "receipts": receipts, "blob": rec["blob"]}
            reply = self.restaurant._receive_commit(msg)
            self.assertEqual(reply, {"error": "commit expired"}, reply)
            self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_m3_both_peers_lagging_300s_honest_flow_works(self):
        """Control for the M3 gate: BOTH receipt peers lagging 300s
        (the worst clock lag the protocol's own CLOCK_SKEW permits)
        must still ACCEPT a fresh quote -- the 360s threshold is
        exactly the spec-legal honest envelope (300s lag + 60s
        commit skew). Pins the pass side of the threshold."""
        order = self._free_order("m3-lag-300", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        now = v13.now_s()
        rec = copy.deepcopy(rec)
        rec["receipts"] = [self._resign(
            r, store_ts=now - 300,
            expiry=now - 300 + v13.STORE_TTL)
            for r in rec["receipts"]]
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_m3_both_peers_lagging_400s_refused(self):
        """Boundary for the M3 gate: BOTH receipt peers lagging
        400s is outside the spec-legal envelope (300s max lag +
        60s max commit skew = 360s), so the commit is refused.
        Pins the refuse side of the threshold."""
        order = self._free_order("m3-lag-400", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        now = v13.now_s()
        rec = copy.deepcopy(rec)
        rec["receipts"] = [self._resign(
            r, store_ts=now - 400,
            expiry=now - 400 + v13.STORE_TTL)
            for r in rec["receipts"]]
        result = self.customer.propagate(rec)
        self.assertNotEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    # -- R5-M2: nonce squatting (documented residual) --------------
    def _attacker_store(self, attacker, victim_nonce, order,
                        candidate_bs):
        """Attacker stores HIS blob under the victim's nonce at the
        given peer beacons. Returns (receipts, addrs) for the peers
        that accepted (a peer holding the victim's blob refuses)."""
        salt = attacker._order_salt("m2-attacker-1",
                                    self.restaurant.peer_id)
        plain = canonical(attacker._order_wrapper(order, salt))
        order_hash = sha256_hex(plain)
        blob = encrypt_to(
            self.rest_b["pub"], plain,
            context=attacker._blob_context(
                attacker.key.pub_b64, self.rest_b["pub"],
                victim_nonce, 1))
        receipts, addrs = [], []
        for b in candidate_bs:
            reply = rpc(tuple(b["addr"]), attacker._store_msg(
                "ord-" + victim_nonce, blob, order_hash,
                victim_nonce, 1, self.rest_b["pub"],
                peer_id=b["peer_id"]), addr_mode="simulation")
            if "receipt" not in reply:
                continue
            receipts.append(reply["receipt"])
            addrs.append(list(b["addr"]))
            if len(receipts) >= 2:
                break
        return receipts, addrs, blob, order_hash

    def _attacker_record(self, attacker, victim_nonce, receipts,
                         addrs, blob, order_hash):
        commit = {"type": "commit", "proto": PROTOCOL_VERSION,
                  "order_id": "ord-" + victim_nonce,
                  "hash": order_hash, "nonce": victim_nonce,
                  "revision": 1,
                  "ciphertext_hash": sha256_hex(canonical(blob)),
                  "restaurant_key_id": self.restaurant.peer_id,
                  "receipt_peers": [r["peer_id"] for r in receipts],
                  "customer_pub": attacker.key.pub_b64,
                  "ts": v13.now_s(),
                  "expiry": v13.now_s() + COMMIT_MAX_AGE}
        commit = {**commit, "sig": sign_body(attacker.key, commit)}
        return {"state": "CONFIRMED_LOCAL", "commit": commit,
                "blob": blob, "receipts": receipts,
                "peer_addrs": addrs,
                "restaurant_addr": list(self.rest_b["addr"]),
                "restaurant_pub": self.rest_b["pub"]}

    def test_m2_squat_blocked_when_victim_covers_all_peers(self):
        """R5-M2 guard: with the DEFAULT prepare (all discovered
        peers attempted -- the batch fans out to 8 and in-flight
        stores land), the victim's blob is at every peer, so the
        attacker finds no free peer to store under her nonce and
        the squat fails. The victim's own order ACCEPTS. This pins
        the peer-side first-store refusal that already works."""
        _, rec = self.flow(order("m2-victim-cover"))
        victim_nonce = rec["commit"]["nonce"]
        used_ids = {r["peer_id"] for r in rec["receipts"]}
        free_bs = [b for b in self.peer_bs
                   if b["peer_id"] not in used_ids]
        attacker = Phone("attacker-1", "customer",
                         state_path=os.path.join(self.tmp.name,
                                                 "attacker.json"))
        self.extra.append(attacker)
        receipts, _addrs, _b, _h = self._attacker_store(
            attacker, victim_nonce, order("m2-victim-cover"),
            free_bs)
        self.assertEqual(receipts, [])
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_documented_residual_m2_nonce_squat(self):
        """DOCUMENTED RESIDUAL (attack round 5, R5-M2, medium,
        proven live): when the victim's prepare leaves >=2 peers
        unattempted, an attacker who learned her nonce from
        traffic stores his own blob under it at 2 free peers and
        commits first with valid receipts -- ACCEPTED -- and the
        victim's own commit for that crid is then refused
        (prior_reply hash mismatch). The victim recovers only with
        a new crid. Prevention needs a global first-store registry
        (trust anchor, same as Sybil+beacons) or a protocol break
        in the nonce derivation (rejected: it would make crid
        unpredictability load-bearing). This test PINS the residual
        so it cannot silently change: flip it to assert refusal
        the day the trust anchor lands."""
        o = order("m2-victim-limited")
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs[:2])
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        victim_nonce = rec["commit"]["nonce"]
        used_ids = {r["peer_id"] for r in rec["receipts"]}
        free_bs = [b for b in self.peer_bs
                   if b["peer_id"] not in used_ids]
        self.assertGreaterEqual(len(free_bs), 2)
        attacker = Phone("attacker-1", "customer",
                         state_path=os.path.join(self.tmp.name,
                                                 "attacker.json"))
        self.extra.append(attacker)
        receipts, addrs, blob, order_hash = self._attacker_store(
            attacker, victim_nonce, o, free_bs)
        self.assertEqual(len(receipts), 2)
        atk_record = self._attacker_record(
            attacker, victim_nonce, receipts, addrs, blob, order_hash)
        reply = self.restaurant._receive_commit(
            self._commit_msg(atk_record))
        self.assertIn("accept", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        # The victim's own commit for that crid is now refused.
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "CONFIRMED_LOCAL", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- R5-L1: coalescing follower bypasses the fast-path guards --
    def test_l1_follower_refuses_ancient_duplicate(self):
        """Attack round 5, R5-L1 (low, proven live by probes/
        probe_l1.py): the coalescing follower loop returned ANY
        cached duplicate without the fast path's guards, so an
        ancient commit collected a signed accept here that the
        fast path would have refused. Fix: the follower applies
        the same two guards (_executed_contains + not ancient)
        and otherwise breaks out to the slow path, which refuses
        the ancient commit. _max_seen_ts is advanced directly
        (the value a week of newer commits produces); accepting
        a real order 8 days in the future would prune order 1's
        accept record on reload and hide the follower path."""
        _, rec = self.flow(order("l1-order-1"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.restaurant._max_seen_ts = \
            v13.now_s() + 8 * 86400 + 3600
        self.assertIn(rec["commit"]["nonce"],
                      self.restaurant.accepted)
        self.restaurant._commit_inflight[rec["commit"]["nonce"]] = \
            time.monotonic()
        reply = self.restaurant._receive_commit(
            self._commit_msg(rec))
        self.assertEqual(reply, {"error": "commit refused"}, reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_l1_follower_still_returns_fresh_duplicate(self):
        """Control for the L1 fix: a NON-ancient follower
        re-presentation must still collect the duplicate accept.
        The digest is removed from the executed index (a legacy
        record whose digest never entered it), so the fast path
        declines and the presentation genuinely enters the
        follower loop; the guard then breaks out to the slow
        path, which returns the duplicate through its rehydration
        branch. The guard must not break normal coalescing."""
        _, rec = self.flow(order("l1-order-2"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        digest = self.restaurant._executed_digest(
            rec["commit"]["customer_pub"], rec["commit"]["nonce"])
        self.restaurant._executed.pop(digest, None)
        self.assertFalse(self.restaurant._executed_contains(
            rec["commit"]["customer_pub"], rec["commit"]["nonce"]))
        self.restaurant._commit_inflight[rec["commit"]["nonce"]] = \
            time.monotonic()
        reply = self.restaurant._receive_commit(
            self._commit_msg(rec))
        self.assertTrue(reply.get("duplicate"), reply)
        self.assertIn("accept", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)


    # -- R5-L2: wrong-context blob escapes the stub hard-fail -----
    def test_l2_wrong_context_blob_hard_fails(self):
        """Attack round 5, R5-L2 (low, proven live by probes/
        probe_l2.py): a fetched blob that claims the commit's hash
        but fails decryption under the commit's context used to be
        "inconclusive" and fall through to the beacon tier, which
        valid beacons pass -- ACCEPTED. Fix: it is a hard fail
        (like a cleanly-decrypting stub). The genuine re-encryption
        theory does not survive the code (see _storage_proof_ok
        docstring), so no honest peer can serve such a blob."""
        _, rec = self.flow(order("l2-order-1"))
        commit = rec["commit"]
        nonce = commit["nonce"]
        revision = commit["revision"]
        order_id = commit["order_id"]
        genuine_ctx = self.restaurant._blob_context(
            self.customer.key.pub_b64, self.restaurant.key.pub_b64,
            nonce, revision)
        plain = decrypt_with(self.restaurant.key, rec["blob"],
                             allow_legacy=False,
                             context=genuine_ctx)
        wrong_ctx = self.restaurant._blob_context(
            self.customer.key.pub_b64, self.restaurant.key.pub_b64,
            nonce, revision + 1)
        wrong_blob = encrypt_to(self.restaurant.key.pub_b64, plain,
                                context=wrong_ctx)
        with self.assertRaises(Exception):
            decrypt_with(self.restaurant.key, wrong_blob,
                         allow_legacy=False, context=genuine_ctx)
        receipt_ids = [r["peer_id"] for r in rec["receipts"]]
        self.assertEqual(len(receipt_ids), 2)
        for pid in receipt_ids:
            peer = self.peer_by_id[pid]
            stored = peer.stored.get(order_id)
            self.assertIsNotNone(stored)
            self.assertEqual(stored["hash"], commit["hash"])
            stored["blob"] = wrong_blob
            peer._save_state()
        msg = self._commit_msg(rec, beacons=self.peer_bs)
        reply = self.restaurant._receive_commit(msg)
        self.assertEqual(reply, {"error": "commit refused"}, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_l2_genuine_blob_still_accepts(self):
        """Control for the L2 fix: the untouched flow (genuine
        blobs at both receipt peers) must still ACCEPT -- the
        hard fail must fire only on a blob that actually fails
        decryption, never on a healthy one."""
        _, rec = self.flow(order("l2-order-2"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)


    # -- R5-L3 + R5-L10: unauthenticated _commit_inflight registry --
    def test_l3_attacker_cannot_squat_victim_nonce(self):
        """Attack round 5, R5-L3 + R5-L10 (low, proven live by
        probes/probe_l3.py): the _commit_inflight registry was
        keyed by nonce alone, so any key could register any nonce
        right after the commit-signature check -- an attacker
        squatting the victim's nonce made her a follower waiting
        the full 1.2s coalescing budget (measured 1.30s), and a
        rejected presentation (valid signature, bad receipts)
        delayed the honest presentation the same way. Fix: the
        registry is keyed by (customer_pub, nonce), so the
        attacker's entry is under his key and the victim proceeds
        immediately (measured 0.12s)."""
        _, rec = self.flow(order("l3-order-1"))
        nonce = rec["commit"]["nonce"]
        attacker = Phone("attacker-l3", "customer",
                         state_path=os.path.join(self.tmp.name,
                                                 "attacker.json"))
        self.extra.append(attacker)
        atk_commit = copy.deepcopy(rec["commit"])
        atk_commit["customer_pub"] = attacker.key.pub_b64
        body = {k: v for k, v in atk_commit.items() if k != "sig"}
        atk_commit["sig"] = sign_body(attacker.key, body)
        atk_msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
                   "commit": atk_commit, "peer_addrs": rec["peer_addrs"],
                   "receipts": rec["receipts"], "blob": rec["blob"]}
        atk_reply = self.restaurant._receive_commit(atk_msg)
        self.assertEqual(atk_reply, {"error": "commit refused"},
                         atk_reply)
        self.assertIn((attacker.key.pub_b64, nonce),
                      self.restaurant._commit_inflight)
        self.assertNotIn(nonce, self.restaurant._commit_inflight)
        t0 = time.monotonic()
        done = self.customer.propagate(rec)
        dt = time.monotonic() - t0
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertLess(dt, 1.0,
                        "victim must not wait the 1.2s budget on "
                        "an attacker's squat (took %.2fs)" % dt)

    def test_l3_inflight_entry_popped_on_accept(self):
        """Control for the L3 fix: once the accept lands, the
        presenter's inflight registration is popped, so a later
        presentation does not wait on a leader that already
        finished."""
        _, rec = self.flow(order("l3-order-2"))
        nonce = rec["commit"]["nonce"]
        key = (rec["commit"]["customer_pub"], nonce)
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertNotIn(key, self.restaurant._commit_inflight)


    # -- R5-L7: fast duplicate path skips the corrupt-state check --
    def test_l7_fast_path_fails_closed_on_corrupt_state(self):
        """Attack round 5, R5-L7 (low, proven live by probes/
        probe_l7.py): the fast duplicate path ran right after the
        commit-signature check with no _refresh_state() and no
        _state_corrupt check, so a phone whose state file
        corrupted after a clean load re-issued a cached accept
        for a duplicate commit. Fix: prior_reply() refuses with
        "corrupt state: fail closed" (in-memory flag only -- no
        flock/full validation on the fast path), and the fast path
        returns that refusal at once. No new execution and no
        double charge: the decision was already made, only the
        re-issue is now closed. NOTE (round-6 completion): the
        simulation must corrupt the FILE on disk too, not just
        set the flag -- a refresh after an operator repair heals
        the flag (see _load_state: "a later operator repair to
        a fully valid file clears the flag on the next refresh"),
        so a flag-only simulation would be healed by the refresh
        and prove nothing about the real scenario (file corrupted
        after a clean load). The valid bytes are restored in the
        finally, with the flag cleared."""
        _, rec = self.flow(order("l7-order-1"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        state_path = self.restaurant.state_path
        self.assertTrue(state_path)
        with open(state_path, "rb") as fh:
            valid_bytes = fh.read()
        self.restaurant._state_corrupt = True
        try:
            with open(state_path, "wb") as fh:
                fh.write(b"garbage-not-json{{{")
            reply = self.restaurant._receive_commit(
                self._commit_msg(rec))
        finally:
            with open(state_path, "wb") as fh:
                fh.write(valid_bytes)
            self.restaurant._state_corrupt = False
        self.assertEqual(reply, {"error": "corrupt state: fail closed"},
                         reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)


    # -- R5-L6: the "permanent" executed index aged out after
    #    65,536 executions ---------------------------------------
    def test_l6_executed_index_survives_65536_later_executions(self):
        """Attack round 5, R5-L6 (low, proven live by probes/
        probe_l6.py, which also reproduces the hole on v13.24):
        the executed index was FIFO-capped at 65,536, so after
        65,536 later acceptances + the 7-day horizon + eviction
        from the 256-order retention, a verbatim re-presentation
        re-executed (new accept, new ts). Fix: the index cap is
        now MAX_EXECUTED_INDEX (1,000,000) -- at the round-5
        attack scale the victim's digest survives and the
        re-presentation is refused. Quantified residual: past
        1,000,000 lifetime executions the oldest digests age out
        (FIFO); the no-crid twin (P9c, no digest-independent
        identity at all) is documented, not fixed."""
        _, rec = self.flow(order("l6-order-1"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        nonce = rec["commit"]["nonce"]
        pub = rec["commit"]["customer_pub"]
        now = v13.now_s()
        for i in range(65536):
            self.restaurant._executed_record("filler-%06d" % i,
                                            "%032x" % i, now)
        self.assertTrue(self.restaurant._executed_contains(pub, nonce),
                        "victim digest must survive 65,536 fillers")
        # Simulate the 7-day horizon (accepted age-pruned) and the
        # 256-order retention trim, exactly as round-5 probe9 did.
        self.restaurant.accepted.pop(nonce, None)
        self.restaurant.orders_received = []
        self.restaurant._orders_customer = []
        reply = self.restaurant._receive_commit(
            self._commit_msg(rec))
        self.assertEqual(reply, {"error": "commit refused"}, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    # -- R5-I1: rate buckets keyed by IPv6 /64 -------------------
    def test_i1_host_group_distinct_ipv6_slash64(self):
        """Attack round 5, R5-I1 (informational, code-reading only
        in the round): rate-limit buckets are keyed by host group
        -- an IPv6 /64 -- so an attacker holding several /64
        prefixes (e.g. a /56 from the provider) gets one bucket
        per /64 and only the aggregate 60/s bucket stands in the
        way. This pins the _host_group unit the report asked for:
        privacy addresses rotating inside one /64 are ONE group,
        and two /64s under the same /56 are TWO groups (plus the
        IPv4 /24 sanity check)."""
        self.assertEqual(
            _host_group(["2001:db8:1:2::10", 5001]),
            _host_group(["2001:db8:1:2::abcd", 5002]))
        self.assertNotEqual(
            _host_group(["2001:db8:1:2::10", 5001]),
            _host_group(["2001:db8:1:3::10", 5001]))
        self.assertEqual(
            _host_group(["192.0.2.10", 5001]),
            _host_group(["192.0.2.200", 5001]))
        self.assertNotEqual(
            _host_group(["192.0.2.10", 5001]),
            _host_group(["192.0.3.10", 5001]))


    # -- R5-L8: discover window rotation depends on stable n -----
    def test_l8_varying_forged_count_still_finds_genuine(self):
        """Attack round 5, R5-L8 (low, code-reading only in the
        round: the discover rotation used a numeric cursor,
        off = cursor % n, so an attacker varying the forged count
        every round moved the window and delayed the genuine peer
        further). Fix: the cursor is a peer ID -- the window is
        the next cap peer_ids in lexicographic peer_id order after
        it, so count churn cannot move it backwards. The forged
        count varies 12 -> 16 -> 7 (the round-5 shape 512 -> 300
        -> 700, scaled to a monkeypatched cap of 4); the genuine
        restaurant must be found within ceil(max_n / cap) + 1 =
        6 rounds."""
        point = MeetingPoint("fix25-l8")
        self.extra.append(point)
        genuine = Phone("rest-l8", "restaurant")
        self.extra.append(genuine)
        seeker = Phone("cust-l8", "customer")
        self.extra.append(seeker)
        forged_ids = []

        def set_forged_count(target):
            # Add (announce) or remove (white-box pop) forged
            # restaurant beacons until the point holds `target`.
            nonlocal forged_ids
            nxt = 1000
            while len(forged_ids) < target:
                stub = _StubPhone(nxt, role="restaurant")
                nxt += 1
                reply = point._handle(
                    {"cmd": "announce", "proto": PROTOCOL_VERSION,
                     "beacon": make_beacon(stub, "beni-suef")})
                self.assertTrue(reply.get("ok") is True, reply)
                forged_ids.append(stub.peer_id)
            while len(forged_ids) > target:
                pid = forged_ids.pop()
                point.beacons.pop(pid, None)
                point._beacon_first_seen.pop(pid, None)
                point._beacon_presence.pop(pid, None)

        # Forged beacons first, the genuine restaurant LAST: in
        # priority order it sorts last, so the old numeric cursor
        # has the longest walk to it (the new id cursor does not
        # care about priority position at all).
        set_forged_count(12)
        self.assertEqual(genuine.announce([point], "beni-suef"), 1)

        saved_cap = v13.MAX_DISCOVER_PEERS_PER_ROUND
        v13.MAX_DISCOVER_PEERS_PER_ROUND = 4
        try:
            counts = [12, 16, 7]
            found_round = None
            for rnd in range(6):
                set_forged_count(counts[rnd]
                                 if rnd < len(counts) else 7)
                beacons = seeker.discover([point], "beni-suef")
                if any(b["peer_id"] == genuine.peer_id
                       for b in beacons):
                    found_round = rnd + 1
                    break
            self.assertIsNotNone(
                found_round,
                "genuine restaurant never found in 6 rounds "
                "under varying forged counts")
            self.assertLessEqual(found_round, 6)
        finally:
            v13.MAX_DISCOVER_PEERS_PER_ROUND = saved_cap


    def test_probe_cache_collapses_distinct_commit_burst(self):
        """Round-6 completion regression (NOT an attack-round-5
        vuln): the round-5 L9 probe made 16 concurrent DISTINCT
        commits fail on v13.25 (2.17s OK on v13.24, 9.35s with
        1/16 ACCEPTED on v13.25 -- the restaurant executed all 16
        but the replies never reached the customers: the probe
        costs a full challenge RTT with two P-256 sign/verify
        pairs per receipt peer, each distinct commit probed each
        receipt twice, so 16 commits probed the same two peers 64
        times and the batch blew past the client's 2s rpc
        timeout). Fix: successful probes are cached for
        PROBE_CACHE_TTL seconds, keyed by (peer_id, addr), only
        successes (a failed probe is re-attempted every time).
        The test asserts the burst accepts all 16 AND the cache
        collapsed the probes to one entry per receipt peer (the
        two peers in this world) -- a deterministic check of the
        mechanism, not a timing assertion. The L9 probe still
        guards the fetch (probes/probe_l9.py reports FIXED on
        this code), and the probe is still live for a fresh
        (peer_id, addr) pair after the TTL."""
        records = [self.flow(order(f"probe-cache-{i}"))[1]
                   for i in range(16)]
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(
                lambda r: self.customer.propagate(r, retries=3,
                                                  backoff=0.05),
                records))
        self.assertTrue(all(r["state"] == "ACCEPTED" for r in results),
                        results)
        self.assertEqual(len(self.restaurant.orders_received), 16)
        # The cache collapsed the probes to one entry per distinct
        # receipt peer actually used across all 16 orders (the
        # customer may pick different peer pairs per order, so the
        # count is the union, not records[0]'s pair alone) -- a
        # deterministic check of the mechanism, not a timing
        # assertion.
        used = {(r["peer_id"], tuple(r["addr"]))
                for rec in records for r in rec["receipts"]}
        self.assertEqual(set(self.restaurant._probe_cache), used,
                         self.restaurant._probe_cache)

class _StubPhone:
    """Minimal phone-like object for minting Sybil beacons cheaply
    (same shape as the one in test_v1322_fix_C.py)."""

    def __init__(self, i, role="peer"):
        self.key = KeyPair()
        self.peer_id = self.key.key_id
        self.label = "sybil-%d" % i
        self.role = role
        self.addr = ("127.0.0.1", 40000 + i)
        self._lock = threading.Lock()
        self._beacon_seq = 0


class Fix25M4Test(unittest.TestCase):
    """R5-M4: first-flood pin occupation (medium, proven live 0/3
    by probe_m4.py on v13.24: a 512-first flood + 1025 more
    evicted the genuine restaurant every time)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        # Monkeypatch the vesting thresholds down so a pin can vest
        # in seconds instead of 120s; the production values are
        # exercised by the numbers, not by waiting (the prober,
        # eviction order and pin gating are the same code paths).
        # getattr with a sentinel (not a hard getattr) so the tests
        # still RUN -- and fail behaviourally -- on code without the
        # fix (v13.24): there the prober never classifies a beacon
        # and _pin_eligible/_eviction_key do not exist.
        self._missing = object()
        self._saved = {
            name: getattr(v13, name, self._missing)
            for name in ("MEETING_PIN_MIN_AGE",
                         "MEETING_PIN_MIN_ANNOUNCES",
                         "MEETING_PIN_BUCKET")}
        v13.MEETING_PIN_MIN_AGE = 2
        v13.MEETING_PIN_MIN_ANNOUNCES = 3
        v13.MEETING_PIN_BUCKET = 1
        self.points = []
        self.phones = []

    def tearDown(self):
        for p in self.points:
            try:
                p.stop()
            except Exception:
                pass
        for ph in self.phones:
            try:
                ph.stop()
            except Exception:
                pass
        for name, value in self._saved.items():
            if value is self._missing:
                try:
                    delattr(v13, name)
                except AttributeError:
                    pass
            else:
                setattr(v13, name, value)
        self.tmp.cleanup()

    def _flood(self, point, start, count):
        ok = 0
        for i in range(start, start + count):
            reply = point._handle(
                {"cmd": "announce", "proto": PROTOCOL_VERSION,
                 "beacon": make_beacon(
                     _StubPhone(i, role="restaurant"), "beni-suef")})
            if reply.get("ok") is True:
                ok += 1
        return ok

    def _seed_flood_512(self, point):
        # 2026-12-25 decision A: white-box seed of an ESTABLISHED
        # 512 group (members older than the newcomer burst
        # window), so the m4 eviction/pin battle is preserved
        # without demanding dead-Sybil admission over the 300
        # burst cap from an empty group (angle 26).
        first = self._flood(point, 0, 1)
        point._newcomer_admissions.pop(
            ("restaurant", "beni-suef"), None)
        return first + self._flood(point, 1, 511)

    def _wait_live(self, point, pid, timeout=60):
        """Wait until the prober has classified pid (live != -1)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            entry = point._beacon_presence.get(pid)
            if isinstance(entry, dict) and entry.get("live") != -1:
                return entry["live"]
            time.sleep(0.05)
        self.fail("prober never classified %s within %ss"
                  % (pid, timeout))

    def _wait_flood_classified(self, point, count, timeout=60):
        """Wait until at least `count` flood beacons are dead."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            dead = sum(
                1 for e in point._beacon_presence.values()
                if isinstance(e, dict) and e.get("live") == 0)
            if dead >= count:
                return dead
            time.sleep(0.1)
        self.fail("prober classified only %d flood beacons within "
                  "%ss" % (dead, timeout))

    def _discoverable(self, point, pid):
        fresh = Phone("fresh-m4", "customer")
        self.phones.append(fresh)
        for _ in range(20):
            beacons = fresh.discover([point], "beni-suef")
            if any(b["peer_id"] == pid for b in beacons):
                return True
        return False

    def test_m4_flood_first_legit_survives_and_vests_pin(self):
        """Flood first (512 restaurant beacons, filling the group
        quota), then the genuine restaurant announces and
        re-announces across 3 one-second buckets; 1025 more flood
        beacons follow. The restaurant must survive, hold a vested
        pin, and stay discoverable. Pre-fix (v13.24) it survived
        0/3 probe rounds."""
        point = MeetingPoint("fix25-m4-vest")
        self.points.append(point)
        self.assertEqual(self._seed_flood_512(point), 512)  # 2026-12-25 decision A white seed, see helper
        self._wait_flood_classified(point, 500)
        restaurant = Phone("rest-m4-vest", "restaurant")
        self.phones.append(restaurant)
        self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
        self.assertEqual(
            self._wait_live(point, restaurant.peer_id), 1)
        # Re-announce across 3 distinct 1s buckets (age >= 2s).
        time.sleep(1.1)
        self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
        time.sleep(1.1)
        self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
        beacon = point.beacons[restaurant.peer_id]
        self.assertTrue(point._pin_eligible(beacon, now_s()),
                        "vested restaurant must hold a pin")
        self.assertEqual(self._flood(point, 512, 1025), 1025)
        self.assertIn(restaurant.peer_id, point.beacons)
        self.assertTrue(
            point._pin_eligible(point.beacons[restaurant.peer_id],
                                now_s()),
            "pin must survive the flood")
        self.assertTrue(self._discoverable(point, restaurant.peer_id))

    def test_m4_flood_first_legit_survives_without_vesting(self):
        """Same flood-first shape, but the genuine restaurant
        announces ONCE (no re-announce cadence, so it cannot vest
        a pin). It must still survive the 1025-beacon flood on the
        liveness eviction order alone (proven live, flood proven
        dead), and stay discoverable. This pins the first layer:
        the pin is defence in depth, not the only protection."""
        point = MeetingPoint("fix25-m4-once")
        self.points.append(point)
        self.assertEqual(self._seed_flood_512(point), 512)  # 2026-12-25 decision A white seed, see helper
        self._wait_flood_classified(point, 500)
        restaurant = Phone("rest-m4-once", "restaurant")
        self.phones.append(restaurant)
        self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
        self.assertEqual(
            self._wait_live(point, restaurant.peer_id), 1)
        self.assertFalse(
            point._pin_eligible(point.beacons[restaurant.peer_id],
                                now_s()),
            "one-shot announcer must NOT hold a pin")
        self.assertEqual(self._flood(point, 512, 1025), 1025)
        self.assertIn(restaurant.peer_id, point.beacons)
        self.assertTrue(self._discoverable(point, restaurant.peer_id))

    def test_m4_live_server_without_reannounce_does_not_pin(self):
        """Liveness alone does not vest a pin: a live server that
        announces once and never re-announces has 1 bucket and
        must stay unpinned even after it is old enough. This pins
        the continuity leg -- without it, a patient attacker with
        one live server could occupy a pin by merely existing."""
        point = MeetingPoint("fix25-m4-nopin")
        self.points.append(point)
        restaurant = Phone("rest-m4-nopin", "restaurant")
        self.phones.append(restaurant)
        self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
        self.assertEqual(
            self._wait_live(point, restaurant.peer_id), 1)
        time.sleep(2.5)
        self.assertFalse(
            point._pin_eligible(point.beacons[restaurant.peer_id],
                                now_s()),
            "live but never re-announced must NOT hold a pin")

    def test_m4_eviction_order_dead_before_unknown_before_live(self):
        """White-box pin on _eviction_key: the victim is the
        minimum key -- proven-dead first, then never-probed, then
        proven-live; within one class the newest arrival dies
        first. A genuine endpoint that announced first is the
        oldest of its class, so a flood arriving later dies before
        it does."""
        point = MeetingPoint("fix25-m4-order")
        self.points.append(point)
        live = Phone("rest-m4-order-live", "restaurant")
        self.phones.append(live)
        self.assertEqual(live.announce([point], "beni-suef"), 1)
        self.assertEqual(self._wait_live(point, live.peer_id), 1)
        # Two flood beacons: one classified dead by the prober,
        # one left unprobed (live == -1) by hand.
        self._flood(point, 0, 2)
        flood_ids = [pid for pid in point.beacons
                     if pid != live.peer_id]
        self.assertEqual(len(flood_ids), 2)
        self._wait_flood_classified(point, 2)
        unknown = flood_ids[0]
        point._beacon_presence[unknown]["live"] = -1
        point._beacon_presence[unknown]["live_at"] = 0
        dead = flood_ids[1]
        now = now_s()
        keys = {pid: point._eviction_key(point.beacons[pid], now)
                for pid in (dead, unknown, live.peer_id)}
        self.assertLess(keys[dead], keys[unknown])
        self.assertLess(keys[unknown], keys[live.peer_id])
        victim = min(point.beacons.values(),
                     key=lambda b: point._eviction_key(b, now))
        self.assertEqual(victim["peer_id"], dead)

if __name__ == "__main__":
    unittest.main()
