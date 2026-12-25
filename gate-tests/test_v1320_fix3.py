#!/usr/bin/env python3
"""Regression test for v13.20 fix 3 (attack round 1, vuln 3):
a Sybil flood must not evict a legit restaurant beacon from a full
meeting point.

Scenario (mirrors the report): a legit restaurant announces first,
then 1025 Sybil "peer" beacons fill the point (MAX_MEETING_BEACONS
= 1024).  Before the fix the oldest beacon in the region -- the
restaurant -- was evicted.  After the fix peer-role beacons are
evicted first and a non-peer beacon is evicted only when no peer
beacon is left, so the restaurant must stay stored, stay findable
through repeated network lookups (rotating window), and its
re-announce must succeed.

Run against the copy under test:
    cd /tmp/fix3 && python3 -m unittest -v test_v1320_fix3
Run the same file against the frozen original (proves it fails pre-fix):
    cd /tmp/fix3 && V13_DIR=/home/hatch/workspace/3mac-serverless-v13/\
3mac-serverless-v13.19-308-of-310 python3 -m unittest -v test_v1320_fix3
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.environ.get(
    "V13_DIR", os.path.dirname(os.path.abspath(__file__))))

import v13
from v13 import KeyPair, MeetingPoint, Phone, make_beacon


class StubPhone:
    """Minimal phone-like object for minting Sybil beacons cheaply."""

    def __init__(self, i):
        self.key = KeyPair()
        self.peer_id = self.key.key_id
        self.label = "sybil-%d" % i
        self.role = "peer"
        self.addr = ("127.0.0.1", 40000 + i)
        import threading
        self._lock = threading.Lock()
        self._beacon_seq = 0


class Fix3Test(unittest.TestCase):
    def test_sybil_flood_keeps_restaurant_beacon(self):
        point = MeetingPoint("fix3")
        restaurant = Phone("restaurant-fix3", "restaurant")
        try:
            # 1. legit restaurant announces first, over the network path
            self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
            self.assertIn(restaurant.peer_id, point.beacons)

            # 2. flood: 1025 Sybil peer beacons, direct _handle (fast
            # path: same signature checks as the network path, no TCP
            # per beacon).  One flood beacon also goes over the network
            # below to prove the network path accepts announces while
            # the point is filling.
            n_sybil = 1025
            t0 = time.perf_counter()
            ok = 0
            for i in range(n_sybil):
                reply = point._handle(
                    {"cmd": "announce", "proto": v13.PROTOCOL_VERSION,
                     "beacon": make_beacon(StubPhone(i), "beni-suef")})
                if reply.get("ok") is True:
                    ok += 1
            fill_s = time.perf_counter() - t0
            print("\nfix3: sybil announces ok=%d/%d fill=%.2fs "
                  "stored=%d (cap=%d)"
                  % (ok, n_sybil, fill_s, len(point.beacons),
                     v13.MAX_MEETING_BEACONS))

            # 3. the point is full and the restaurant survived the flood
            # 2026-12-25 decision A (angle26 vs dead-Sybil count):
            # dead newcomers over the 300 burst cap are refused;
            # invariant is honest survival, not dead admission.
            self.assertLessEqual(ok, 300)
            self.assertLess(ok, n_sybil)
            self.assertLessEqual(len(point.beacons),
                                 v13.MAX_MEETING_BEACONS)
            self.assertTrue(restaurant.peer_id in point.beacons,
                            "restaurant beacon evicted by Sybil flood")

            # 4. one more dead Sybil announce over the real network
            # path must be refused above the burst cap (2026-12-25
            # decision A); the live restaurant re-announce in (6)
            # proves the point stays usable for honest members.
            late = StubPhone(2000)   # port 42000, still a fresh peer_id
            reply = v13.rpc(
                point.addr,
                {"cmd": "announce", "proto": v13.PROTOCOL_VERSION,
                 "beacon": make_beacon(late, "beni-suef")}, timeout=3)
            self.assertTrue(reply.get("error"), reply)
            # ... and the restaurant still survives that one too
            self.assertTrue(restaurant.peer_id in point.beacons,
                            "restaurant evicted by late network announce")

            # 5. the restaurant is findable over the network: lookups
            # rotate a 128-beacon window over the 1024 stored, so a
            # fresh customer must see it within a few repeated lookups
            fresh = Phone("fresh-fix3", "customer")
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

            # 6. re-announce of the restaurant (same peer_id, higher
            # seq) still succeeds over the network after the flood
            self.assertEqual(restaurant.announce([point], "beni-suef"), 1)
            self.assertIn(restaurant.peer_id, point.beacons)
        finally:
            restaurant.stop()
            point.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
