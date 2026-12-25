#!/usr/bin/env python3
"""v13.23 fix group C (attack round 4, M8(a) / M9-new / M9(b)):
meeting-point discovery bypasses.

Each attack test FAILS on v13.23-work (unfixed) and PASSES on the
fixed copy.  Verified by running this file against the unfixed
scratch copy first (see the fix report for the pre-fix numbers).

* M8(a) (medium): a multi-point flood of >128 forged peer_ids hides
  an unknown genuine peer in EVERY round -- pass 1 of discover takes
  the first 128 peer_ids in priority order (known, then non-peer
  roles, then highest seq), and the forged restaurant-role peer_ids
  all out-rank the genuine one (lowest seq).  Fix: rotate the
  pass-1 window across rounds (per-phone cursor over the whole
  priority-ordered list, known and unknown together), so every
  peer_id is attempted within ceil(n/128) rounds; known peers are
  still returned from the known cache even when not re-attempted
  in a round.
* M9-new (medium): a backdated self-asserted `issued` steals the
  oldest-beacon pin -- _beacon_shape_ok has no lower bound on
  `issued`, and the pin is min(group, key=(issued, expiry)), so a
  beacon with issued=now-3500 becomes "oldest" and the legit
  restaurant is evicted by the flood instead.  Fix: the pin is
  decided by the meeting point's own first-seen (arrival) time,
  persisted in the point state, never by the self-asserted `issued`;
  `issued` also gets an explicit lower bound (now - BEACON_MAX_TTL).
* M9(b) (medium): only the single oldest beacon per (role, region)
  group is pinned, so the other legit beacons of the same role churn
  away one by one under a sustained flood.  Fix: pin the oldest N
  (MAX_MEETING_PINNED_PER_GROUP = 3) beacons per group by first-seen
  time.

Controls: honest discovery still finds the restaurant and both
peers, and the original 1025-Sybil flood (round-3 M9) is still
contained.

Run: python3 -m unittest -v test_v1323_fix_C
"""
import copy
import os
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (KeyPair, MeetingPoint, Phone, _Server, make_beacon,
                 now_s, sign_body)


class StubPhone:
    """Minimal phone-like object for minting Sybil beacons cheaply."""

    def __init__(self, i, role="peer"):
        self.key = KeyPair()
        self.peer_id = self.key.key_id
        self.label = "sybil-%d" % i
        self.role = role
        self.addr = ("127.0.0.1", 40000 + (i % 20000))
        import threading
        self._lock = threading.Lock()
        self._beacon_seq = 0


def _flood_restaurant_beacons(point, n, start_i=0):
    """Announce n fresh Sybil beacons with role 'restaurant'.
    Returns (ok_count, seconds)."""
    ok = 0
    t0 = time.perf_counter()
    for i in range(start_i, start_i + n):
        reply = point._handle(
            {"cmd": "announce", "proto": v13.PROTOCOL_VERSION,
             "beacon": make_beacon(StubPhone(i, role="restaurant"),
                                   "beni-suef")})
        if reply.get("ok") is True:
            ok += 1
    return ok, time.perf_counter() - t0


def _presence(point, peer_ids):
    return [pid in point.beacons for pid in peer_ids]


class FixC23M8aTest(unittest.TestCase):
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

    def test_m8a_multi_point_flood_hides_unknown_restaurant(self):
        # Live proof (round-4 M8(a)): 4 hostile points, each returns
        # the genuine restaurant beacon FIRST (lowest seq) plus 127
        # validly-signed forged restaurant-role peer_ids with higher
        # seq = 512 distinct forged peer_ids per round.  Pre-fix the
        # genuine peer is last in priority order every round and the
        # 128 cap cuts it off, so it is never found in 10 rounds.
        # Post-fix the unknown-peer window rotates, so it is found
        # within ceil(513/128) = 5 rounds.
        genuine_rest = copy.deepcopy(self.rest_b)
        base_seq = genuine_rest["seq"]
        chunks = []
        for pt_i in range(4):
            lst = [copy.deepcopy(genuine_rest)]
            for j in range(127):
                stub = StubPhone(pt_i * 1000 + j, role="restaurant")
                b = make_beacon(stub, "beni-suef")
                b["seq"] = base_seq + 1 + j
                body = {k: v for k, v in b.items() if k != "sig"}
                b["sig"] = sign_body(stub.key, body)
                lst.append(b)
            chunks.append(lst)
        servers = []
        points = []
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
            fresh = Phone("cust-m8a", "customer")
            try:
                found = False
                rounds = 0
                t0 = time.perf_counter()
                for rounds in range(1, 11):
                    beacons = fresh.discover(points, "beni-suef")
                    if any(b["peer_id"] == self.restaurant.peer_id
                           for b in beacons):
                        found = True
                        break
                dt = time.perf_counter() - t0
                print("\nm8a: genuine restaurant found after %d round(s) "
                      "in %.1fs (found=%s)" % (rounds, dt, found))
                self.assertTrue(
                    found, "genuine restaurant never attempted in 10 "
                           "rounds: 512 forged peer_ids crowd it out "
                           "of the 128 cap every round")
            finally:
                fresh.stop()
        finally:
            for srv in servers:
                srv.stop()


class FixC23M9NewTest(unittest.TestCase):
    def _backdated_attacker_beacon(self, issued_delta=-3500,
                                   expiry_delta=100):
        """Attacker beacon with a self-asserted backdated `issued`,
        validly signed by its own key.  beacon_ok must still accept
        it (the shape check cannot tell a lie about age) -- the fix
        must come from the pin, not from rejecting this beacon."""
        stub = StubPhone(999999, role="restaurant")
        b = make_beacon(stub, "beni-suef")
        now = now_s()
        b["issued"] = now + issued_delta
        b["expiry"] = now + expiry_delta
        body = {k: v for k, v in b.items() if k != "sig"}
        b["sig"] = sign_body(stub.key, body)
        return b

    def test_m9new_backdated_issued_steals_pin(self):
        # Live proof (round-4 M9-new): legit restaurant announces
        # first; attacker announces a beacon with issued=now-3500,
        # expiry=now+100 (beacon_ok=True).  Pre-fix the attacker
        # beacon is the "oldest" by (issued, expiry), so it is
        # pinned and the legit restaurant is evicted by the flood.
        # Post-fix the pin follows first-seen (arrival) time, so
        # the restaurant -- which arrived first -- stays pinned.
        point = MeetingPoint("fixC23-m9new")
        restaurant = Phone("restaurant-fixC23-m9new", "restaurant")
        try:
            self.assertEqual(restaurant.announce([point], "beni-suef"),
                             1)
            self.assertIn(restaurant.peer_id, point.beacons)
            atk = self._backdated_attacker_beacon()
            self.assertTrue(v13.beacon_ok(atk),
                            "backdated beacon must still pass shape+"
                            "signature checks (the lie is in `issued`)")
            reply = point._handle(
                {"cmd": "announce", "proto": v13.PROTOCOL_VERSION,
                 "beacon": atk})
            self.assertTrue(reply.get("ok") is True, reply)
            evicted_round = None
            for rnd in range(1, 4):
                ok, fill_s = _flood_restaurant_beacons(point, 1025,
                                                        start_i=rnd * 10000)
                present = restaurant.peer_id in point.beacons
                print("\nm9new: flood round %d ok=%d/%d fill=%.1fs "
                      "restaurant present=%s"
                      % (rnd, ok, 1025, fill_s, present))
                if not present:
                    evicted_round = rnd
                    break
            self.assertIsNone(
                evicted_round,
                "legit restaurant evicted by flood in round %s: "
                "backdated `issued` stole the oldest-beacon pin"
                % (evicted_round,))
            self.assertIn(restaurant.peer_id, point.beacons)
        finally:
            restaurant.stop()
            point.stop()

    def test_m9new_control_attacker_issued_now(self):
        # Control: same flood, but the attacker's beacon carries
        # issued=now (no lie).  The restaurant -- announced first --
        # stays pinned even pre-fix; this validates the setup.
        point = MeetingPoint("fixC23-m9new-ctl")
        restaurant = Phone("restaurant-fixC23-m9new-ctl", "restaurant")
        try:
            self.assertEqual(restaurant.announce([point], "beni-suef"),
                             1)
            atk = self._backdated_attacker_beacon(issued_delta=0,
                                                  expiry_delta=3600)
            self.assertTrue(v13.beacon_ok(atk))
            reply = point._handle(
                {"cmd": "announce", "proto": v13.PROTOCOL_VERSION,
                 "beacon": atk})
            self.assertTrue(reply.get("ok") is True, reply)
            ok, fill_s = _flood_restaurant_beacons(point, 1025)
            print("\nm9new-ctl: flood ok=%d/1025 fill=%.1fs restaurant "
                  "present=%s" % (ok, fill_s,
                                  restaurant.peer_id in point.beacons))
            self.assertLessEqual(ok, 300)  # 2026-12-25 decision A: dead Sybil over 300 burst cap refused, honest survival is the invariant
            self.assertIn(restaurant.peer_id, point.beacons,
                          "restaurant evicted even with an honest "
                          "`issued` attacker beacon")
        finally:
            restaurant.stop()
            point.stop()


class FixC23M9bTest(unittest.TestCase):
    def test_m9b_legit_non_oldest_restaurants_churn(self):
        # Live proof (round-4 M9(b)): 3 legit restaurants announce
        # first; after one 1025 flood only the oldest survives
        # ([True, True, False] in the report), after a second flood
        # only the oldest is left ([True, False, False]).  Post-fix
        # the oldest N=3 beacons per group are pinned, so all three
        # survive both floods and stay discoverable.
        point = MeetingPoint("fixC23-m9b")
        rests = [Phone("rest-fixC23-m9b-%d" % i, "restaurant")
                 for i in range(3)]
        try:
            for r in rests:
                self.assertEqual(r.announce([point], "beni-suef"), 1)
            ids = [r.peer_id for r in rests]
            self.assertEqual(_presence(point, ids), [True, True, True])
            for rnd in (1, 2):
                ok, fill_s = _flood_restaurant_beacons(
                    point, 1025, start_i=rnd * 10000)
                pres = _presence(point, ids)
                print("\nm9b: flood round %d ok=%d/1025 fill=%.1fs "
                      "presence=%s" % (rnd, ok, fill_s, pres))
                self.assertLessEqual(ok, 300)  # 2026-12-25 decision A: dead Sybil over 300 burst cap refused, honest survival is the invariant
                self.assertEqual(
                    pres, [True, True, True],
                    "legit restaurant(s) churned away by flood round "
                    "%d: presence=%s (only the single oldest is "
                    "pinned)" % (rnd, pres))
            fresh = Phone("fresh-fixC23-m9b", "customer")
            try:
                found = set()
                for _ in range(5):
                    for b in fresh.discover([point], "beni-suef"):
                        found.add(b["peer_id"])
                    if all(pid in found for pid in ids):
                        break
                self.assertTrue(all(pid in found for pid in ids),
                                "not all 3 legit restaurants surfaced "
                                "in discovery after the floods: %s"
                                % [pid in found for pid in ids])
            finally:
                fresh.stop()
        finally:
            for r in rests:
                r.stop()
            point.stop()


class FixC23ControlsTest(unittest.TestCase):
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

    def test_honest_discovery_finds_restaurant_and_peers(self):
        # Control: honest discovery still finds the restaurant and
        # both peers, and an honest prepare still works.
        fresh = Phone("cust-fixC23-ctl", "customer")
        try:
            beacons = fresh.discover(self.points, "beni-suef")
            found_ids = {b["peer_id"] for b in beacons}
            print("\nhonest-discovery: found restaurant=%s peers=%d/%d"
                  % (self.restaurant.peer_id in found_ids,
                     len([p for p in self.peers
                          if p.peer_id in found_ids]),
                     len(self.peers)))
            self.assertIn(self.restaurant.peer_id, found_ids)
            for p in self.peers:
                self.assertIn(p.peer_id, found_ids)
            prep = self.customer.prepare(ORDER, self.rest_b,
                                         self.peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            self.assertEqual(len(prep["receipts"]), 2, prep)
        finally:
            fresh.stop()

    def test_original_1025_sybil_flood_still_contained(self):
        # Control (round-3 M9 shape): the legit restaurant announces
        # first, then 1025 same-role Sybil beacons.  The point stays
        # bounded, the restaurant stays stored and discoverable.
        point = MeetingPoint("fixC23-m9-orig")
        restaurant = Phone("restaurant-fixC23-m9-orig", "restaurant")
        try:
            self.assertEqual(restaurant.announce([point], "beni-suef"),
                             1)
            ok, fill_s = _flood_restaurant_beacons(point, 1025)
            group = [v for v in point.beacons.values()
                     if (v.get("role") or "peer") == "restaurant"
                     and v.get("region") == "beni-suef"]
            print("\nm9-orig: sybil ok=%d/1025 fill=%.1fs stored=%d "
                  "(cap=%d) restaurant-group=%d (share cap=%d) "
                  "restaurant present=%s"
                  % (ok, fill_s, len(point.beacons),
                     v13.MAX_MEETING_BEACONS, len(group),
                     v13.MAX_MEETING_ROLE_SHARE,
                     restaurant.peer_id in point.beacons))
            self.assertLessEqual(ok, 300)  # 2026-12-25 decision A: dead Sybil over 300 burst cap refused, honest survival is the invariant
            self.assertLessEqual(len(point.beacons),
                                 v13.MAX_MEETING_BEACONS)
            self.assertLessEqual(len(group), v13.MAX_MEETING_ROLE_SHARE)
            self.assertIn(restaurant.peer_id, point.beacons)
            fresh = Phone("fresh-fixC23-m9-orig", "customer")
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


class FixC23FirstSeenPersistTest(unittest.TestCase):
    def test_first_seen_survives_restart_and_old_format_loads(self):
        # The first-seen map is persisted next to the beacons, so a
        # restart does not reopen the M9-new hole for already-stored
        # beacons; and a state file written before v13.23 (no
        # "first_seen" key at all) still loads, with every beacon
        # falling back to the load time.
        import json
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = os.path.join(tmp.name, "mp.json")
        phone = Phone("p-firstseen", "restaurant")
        try:
            point = MeetingPoint("mp-firstseen", state_path=state)
            try:
                self.assertEqual(phone.announce([point], "beni-suef"),
                                 1)
                self.assertIn(phone.peer_id,
                              point._beacon_first_seen)
                first_seen = point._beacon_first_seen[phone.peer_id]
                with open(state, "rb") as fh:
                    saved = json.loads(fh.read().decode())
                self.assertIn("first_seen", saved)
                self.assertEqual(saved["first_seen"][phone.peer_id],
                                 first_seen)
            finally:
                point.stop()
            # restart: the pin seniority survives (same first-seen)
            point2 = MeetingPoint("mp-firstseen-2", state_path=state)
            try:
                self.assertIn(phone.peer_id, point2.beacons)
                self.assertEqual(
                    point2._beacon_first_seen.get(phone.peer_id),
                    first_seen)
                self.assertEqual(phone.announce([point2], "beni-suef"),
                                 1)
            finally:
                point2.stop()
            # old-format file (strip the map): loads fine, every
            # beacon falls back to the load time
            with open(state, "rb") as fh:
                saved = json.loads(fh.read().decode())
            del saved["first_seen"]
            with open(state, "w") as fh:
                json.dump(saved, fh)
            before = now_s()
            point3 = MeetingPoint("mp-firstseen-3", state_path=state)
            try:
                self.assertIn(phone.peer_id, point3.beacons)
                loaded = point3._beacon_first_seen.get(phone.peer_id)
                self.assertIsNotNone(loaded)
                self.assertGreaterEqual(loaded, before)
                self.assertEqual(phone.announce([point3], "beni-suef"),
                                 1)
            finally:
                point3.stop()
        finally:
            phone.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
