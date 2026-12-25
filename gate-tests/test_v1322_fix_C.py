#!/usr/bin/env python3
"""v13.22 fix group C (attack round 3, M7/M8/M9/M10): discovery, probe
and meeting-point hardening.

Each test FAILS on v13.21-work and PASSES on the fixed copy (verified
by construction: the attack shape is the one round 3 proved live, or
the exact code path the fix changes).

* M7 (medium, code-read in round 3): the SIGNED probe bucket is shared
  by all requesters -- one key floods 10 signed challenges and
  _probe_peer breaks for ~10s afterwards. Fix: one probe bucket per
  requester key, with known requesters' buckets pinned in the table.
* M8 (medium, code-read): the discovery verify budget is burned by
  many DIFFERENT forged peer_ids (each 4 beacons) before a genuine
  beacon arriving late is reached. Fix: two-pass verification -- pass 1
  spends one verification per peer_id in priority order (known first,
  then non-peer roles, then newest seq) with a cap on peer_ids
  attempted per round; pass 2 spends the leftover budget on extra
  tries. A crowd of forged peer_ids can no longer starve a genuine
  peer of its first attempt.
* M9 (medium, code-read): a same-role Sybil flood (1024 restaurant
  beacons) evicts the legit restaurant, which is the oldest beacon in
  the region. Fix: a per-(role, region) quota (half the point) with
  random within-group eviction that pins the group's oldest beacon,
  plus random (not oldest-first) eviction in the full-point fallback.
* M10 (medium, code-read confirmed): seq bracketing on both sides
  (3 higher-seq forgeries + 1 lower-seq forgery) covers all 4 tries
  for one peer_id, so the genuine middle-seq beacon is never tried.
  Fix: the middle tries are a random sample of the middle beacons
  instead of the top 3, so the genuine beacon is reached within a few
  rounds.

Run: python3 -m unittest -v test_v1322_fix_C
"""
import copy
import os
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (KeyPair, MeetingPoint, Phone, _Server, make_beacon,
                 now_s, rpc, sign_body)


class StubPhone:
    """Minimal phone-like object for minting Sybil beacons cheaply."""

    def __init__(self, i, role="peer"):
        self.key = KeyPair()
        self.peer_id = self.key.key_id
        self.label = "sybil-%d" % i
        self.role = role
        self.addr = ("127.0.0.1", 40000 + i)
        import threading
        self._lock = threading.Lock()
        self._beacon_seq = 0


def _signed_challenge(key, target_peer_id, challenge):
    body = {"type": "challenge-request", "proto": 1,
            "challenge": challenge, "target": target_peer_id}
    return {"cmd": "challenge", "proto": 1, "challenge": challenge,
            "pub": key.pub_b64, "sig": sign_body(key, body)}


class FixCM7Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def test_m7_signed_probe_flood_starves_probe(self):
        # Live proof (round-3 M7): one attacker key floods signed
        # challenges to a peer; pre-fix the shared probe bucket is
        # empty afterwards and a legit _probe_peer fails; post-fix
        # the attacker only drains its own bucket.
        # The flood drains until one challenge is limited -- that
        # reply proves the bucket is empty RIGHT NOW -- and the
        # legit probe follows immediately, inside the 1s refill
        # window, so the pre-fix failure is not timing luck: a
        # fixed flood of exactly 10 is refill-sensitive because
        # each RPC takes ~150ms and the bucket refills 1/s.
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        receipt = prep["receipts"][0]
        peer = next(p for p in self.peers
                    if p.peer_id == receipt["peer_id"])
        self.assertTrue(self.customer._probe_peer(receipt))
        attacker = KeyPair()
        ok = limited = 0
        for i in range(15):
            reply = rpc(peer.addr,
                        _signed_challenge(attacker, peer.peer_id,
                                          "flood-%04d-abcd" % i))
            if "error" in reply:
                limited += 1
                break
            ok += 1
        print("\nm7: attacker signed flood ok=%d limited=%d"
              % (ok, limited))
        self.assertGreaterEqual(ok, 9, (ok, limited))
        self.assertEqual(limited, 1, (ok, limited))
        # the 11th+ signed challenge from the same key stays bounded
        # (the attacker's own bucket is what is drained now)
        self.assertTrue(self.customer._probe_peer(receipt),
                        "signed probe flood starved _probe_peer")

    def test_m7b_known_requester_bucket_pinned(self):
        # Reserved minimum: a known requester's probe bucket is never
        # evicted from the per-requester table by fresh keys churning
        # it, so a known requester cannot be crowded out.
        peer = self.peers[0]
        peer.known[self.customer.peer_id] = {
            "peer_id": self.customer.peer_id,
            "pub": self.customer.key.pub_b64,
            "role": "customer", "region": "beni-suef"}
        self.assertTrue(
            peer._probe_rate_allow(self.customer.key.pub_b64))
        for i in range(v13.MAX_PROBE_RATE_KEYS):
            peer._probe_rate_allow("attacker-pub-%04d" % i)
        for i in range(300):
            peer._probe_rate_allow("churn-pub-%04d" % i)
        self.assertIn(self.customer.key.pub_b64, peer._probe_buckets)
        self.assertTrue(
            peer._probe_rate_allow(self.customer.key.pub_b64))


class FixCM8Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def test_m8_many_forged_peer_ids_burn_budget(self):
        # Live proof (round-3 M8): a hostile point returns 100 forged
        # peer_ids (4 beacons each, invalidly signed so every try
        # burns a verification, seqs higher than the genuine one)
        # and the genuine restaurant beacon arrives last. Pre-fix the
        # shared 384 budget burns on 96 forged peer_ids (96*4) and
        # the genuine beacon is never attempted; post-fix its first
        # attempt happens in pass 1 and it is found.
        attacker = KeyPair()
        genuine_rest = copy.deepcopy(self.rest_b)
        base_seq = genuine_rest["seq"]
        forged = []
        for _ in range(100):
            fk = KeyPair()
            for _ in range(4):
                b = copy.deepcopy(genuine_rest)
                b["peer_id"] = fk.key_id
                b["pub"] = fk.pub_b64
                b["seq"] = base_seq + 1 + len(forged)
                body = {k: v for k, v in b.items() if k != "sig"}
                b["sig"] = sign_body(attacker, body)
                forged.append(b)
        chunks = [forged[i:i + 128] for i in range(0, len(forged), 128)]
        chunks[-1].append(genuine_rest)
        servers = []
        points = []
        real_beacon_ok = v13.beacon_ok
        calls = []

        def counting(b, addr_mode="simulation", paired_hosts=()):
            r = real_beacon_ok(b, addr_mode, paired_hosts)
            calls.append((b.get("peer_id"), r))
            return r

        try:
            for lst in chunks:
                srv = _Server(
                    lambda msg, lst=lst: (
                        {"proto": 1, "beacons": lst}
                        if msg.get("cmd") == "lookup"
                        else {"error": "unknown cmd"}))
                servers.append(srv)

                class FakePoint:
                    addr = srv.addr

                points.append(FakePoint())
            v13.beacon_ok = counting
            fresh = Phone("cust-m8", "customer")
            try:
                found = fresh.discover(points, "beni-suef")
            finally:
                fresh.stop()
        finally:
            v13.beacon_ok = real_beacon_ok
            for srv in servers:
                srv.stop()
        found_ids = {b["peer_id"] for b in found}
        genuine_calls = [i + 1 for i, (pid, r) in enumerate(calls)
                         if pid == self.restaurant.peer_id]
        print("\nm8: beacon_ok calls=%d (budget=%d) genuine attempted "
              "at call(s)=%s found=%s"
              % (len(calls), v13.MAX_DISCOVER_VERIFY, genuine_calls,
                 self.restaurant.peer_id in found_ids))
        self.assertIn(self.restaurant.peer_id, found_ids,
                      "genuine restaurant never attempted: budget "
                      "burned by forged peer_ids")


class FixCM9Test(unittest.TestCase):
    def test_m9_restaurant_role_flood_evicts_restaurant(self):
        # Live proof (round-3 M9): the legit restaurant announces
        # first, then 1025 Sybil beacons with role "restaurant" fill
        # the point. Pre-fix the oldest beacon in the region -- the
        # restaurant -- is evicted by the first post-full announce;
        # post-fix the role quota caps the flood at half the point
        # and the oldest beacon of the group is pinned, so the
        # restaurant stays stored and findable.
        point = MeetingPoint("fixC-m9")
        restaurant = Phone("restaurant-fixC-m9", "restaurant")
        try:
            self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
            self.assertIn(restaurant.peer_id, point.beacons)
            n_sybil = 1025
            t0 = time.perf_counter()
            ok = 0
            for i in range(n_sybil):
                reply = point._handle(
                    {"cmd": "announce", "proto": v13.PROTOCOL_VERSION,
                     "beacon": make_beacon(StubPhone(i, role="restaurant"),
                                           "beni-suef")})
                if reply.get("ok") is True:
                    ok += 1
            fill_s = time.perf_counter() - t0
            group = [v for v in point.beacons.values()
                     if (v.get("role") or "peer") == "restaurant"
                     and v.get("region") == "beni-suef"]
            share_cap = getattr(v13, "MAX_MEETING_ROLE_SHARE",
                                v13.MAX_MEETING_BEACONS)
            print("\nm9: sybil announces ok=%d/%d fill=%.2fs stored=%d "
                  "(cap=%d) restaurant-group=%d (share cap=%d)"
                  % (ok, n_sybil, fill_s, len(point.beacons),
                     v13.MAX_MEETING_BEACONS, len(group), share_cap))
            # 2026-12-25 decision A (angle26 vs dead-Sybil count):
            # dead newcomers over the 300 burst cap are refused;
            # invariant is honest survival, not dead admission.
            self.assertLessEqual(ok, 300)
            self.assertLessEqual(len(point.beacons),
                                 v13.MAX_MEETING_BEACONS)
            if hasattr(v13, "MAX_MEETING_ROLE_SHARE"):
                self.assertLessEqual(len(group),
                                     v13.MAX_MEETING_ROLE_SHARE)
            self.assertTrue(restaurant.peer_id in point.beacons,
                            "restaurant beacon evicted by same-role "
                            "Sybil flood")
            fresh = Phone("fresh-fixC-m9", "customer")
            try:
                found = False
                for _ in range(20):
                    beacons = fresh.discover([point], "beni-suef")
                    if any(b["peer_id"] == restaurant.peer_id
                           for b in beacons):
                        found = True
                        break
                self.assertTrue(found, "restaurant never surfaced in "
                                       "repeated network lookups")
            finally:
                fresh.stop()
            self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
            self.assertTrue(restaurant.peer_id in point.beacons)
        finally:
            restaurant.stop()
            point.stop()

    def test_m9b_flood_first_then_genuine_announces(self):
        # Brief order: the point is flooded first, then the genuine
        # restaurant announces -- it must still get in (its announce
        # evicts a flood beacon, never itself) and stay findable.
        point = MeetingPoint("fixC-m9b")
        restaurant = Phone("restaurant-fixC-m9b", "restaurant")
        try:
            n_sybil = 1025
            ok = 0
            for i in range(n_sybil):
                reply = point._handle(
                    {"cmd": "announce", "proto": v13.PROTOCOL_VERSION,
                     "beacon": make_beacon(StubPhone(i, role="restaurant"),
                                           "beni-suef")})
                if reply.get("ok") is True:
                    ok += 1
            # 2026-12-25 decision A (angle26 vs dead-Sybil count):
            # dead newcomers over the 300 burst cap are refused;
            # invariant is honest survival, not dead admission.
            self.assertLessEqual(ok, 300)
            self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
            self.assertTrue(restaurant.peer_id in point.beacons)
            fresh = Phone("fresh-fixC-m9b", "customer")
            try:
                found = False
                for _ in range(20):
                    beacons = fresh.discover([point], "beni-suef")
                    if any(b["peer_id"] == restaurant.peer_id
                           for b in beacons):
                        found = True
                        break
                self.assertTrue(found, "restaurant never surfaced in "
                                       "repeated network lookups")
            finally:
                fresh.stop()
        finally:
            restaurant.stop()
            point.stop()


class FixCM10Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def test_m10_bracketed_seq_hides_middle_beacon(self):
        # Live proof (round-3 M10): 3 higher-seq forgeries + 1
        # lower-seq forgery cover all 4 tries for the restaurant's
        # peer_id, so the genuine middle-seq beacon is never tried.
        # Pre-fix it is never found in any round; post-fix the middle
        # tries are a random sample, so it is found within a few
        # rounds.
        attacker = KeyPair()
        genuine_rest = copy.deepcopy(self.rest_b)
        genuine_peer = copy.deepcopy(self.peer_bs[0])
        base_seq = genuine_rest["seq"]

        def forged(seq):
            b = copy.deepcopy(genuine_rest)
            b["seq"] = seq
            body = {k: v for k, v in b.items() if k != "sig"}
            b["sig"] = sign_body(attacker, body)
            return b

        lst = [genuine_peer, forged(base_seq + 3), forged(base_seq + 2),
               forged(base_seq + 1), genuine_rest, forged(base_seq - 1)]
        srv = _Server(
            lambda msg: ({"proto": 1, "beacons": lst}
                         if msg.get("cmd") == "lookup"
                         else {"error": "unknown cmd"}))
        try:

            class FakePoint:
                addr = srv.addr

            fresh = Phone("cust-m10", "customer")
            try:
                found = False
                rounds = 0
                for rounds in range(1, 11):
                    beacons = fresh.discover([FakePoint()], "beni-suef")
                    if any(b["peer_id"] == self.restaurant.peer_id
                           for b in beacons):
                        found = True
                        break
                print("\nm10: genuine middle-seq beacon found after "
                      "%d round(s)" % rounds)
                self.assertTrue(
                    found, "middle-seq genuine beacon never tried in "
                           "10 rounds (seq bracketed from both sides)")
            finally:
                fresh.stop()
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
