"""v13.26-fix-A (round-6 D3b): a live-first flood must not evict a
genuine restaurant that announces ONCE.

D3b, proven live by attack-round-6/probes/d3b_patient_pin.py: 512
live Sybil phones (real keys) announce first, re-announce in 3
distinct 60s buckets, and the genuine restaurant announces once.
Under v13.25 the restaurant was the minimum victim inside the
live eviction class (fewest buckets, then newest first_seen) and
was evicted before it could ever vest a pin:
  RESULT rest_present=False discoverable=False.
The fix (v13.26-fix-A) inverts the bucket term of
MeetingPoint._eviction_key: within one liveness class the beacon
with the MOST distinct announce buckets is evicted first, so
manufactured continuity is a liability, not a shield, and the
single-announce live beacon survives.

These tests FAIL on v13.25 and PASS on the fixed code.  Thresholds
are monkeypatched down (as Fix25M4Test does) so the 3-bucket
vesting runs in seconds, and the group quota is monkeypatched
down to 6 so the D3b shape runs with 6 live Sybils instead of
512; the code paths (prober, eviction order, pin gating) are the
same.  No existing test is touched and no old expectation is
changed.
"""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import v13
from v13 import (MeetingPoint, Phone, now_s, PROTOCOL_VERSION,
                 make_beacon)

REGION = "beni-suef"


class Fix26D3bTest(unittest.TestCase):
    """Round-6 D3b: live-first flood vs single-announce restaurant."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._missing = object()
        self._saved = {
            name: getattr(v13, name, self._missing)
            for name in ("MEETING_PIN_MIN_AGE",
                         "MEETING_PIN_MIN_ANNOUNCES",
                         "MEETING_PIN_BUCKET",
                         "MAX_MEETING_ROLE_SHARE")}
        v13.MEETING_PIN_MIN_AGE = 2
        v13.MEETING_PIN_MIN_ANNOUNCES = 3
        v13.MEETING_PIN_BUCKET = 1
        # Small group: the D3b shape (flood fills the group, then
        # the restaurant displaces one member) with 6 live Sybils
        # instead of 512.
        v13.MAX_MEETING_ROLE_SHARE = 6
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

    def _wait_live(self, point, pids, timeout=60):
        """Wait until every pid is classified live (live == 1)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with point._lock:
                got = [
                    pid for pid in pids
                    if isinstance(point._beacon_presence.get(pid),
                                  dict)
                    and point._beacon_presence[pid].get("live") == 1]
            if len(got) == len(pids):
                return got
            time.sleep(0.05)
        self.fail("prober never marked live: %s (got %d/%d)"
                  % (pids, len(got), len(pids)))

    def _discoverable(self, point, pid):
        fresh = Phone("fresh-d3b26", "customer")
        self.phones.append(fresh)
        for _ in range(20):
            beacons = fresh.discover([point], REGION)
            if any(b["peer_id"] == pid for b in beacons):
                return True
        return False

    def test_d3b_single_announce_restaurant_survives_live_first_flood(self):
        """D3b shape, scaled down: 6 live Sybil restaurant-phones
        announce first and fill the group quota; the genuine
        restaurant announces ONCE (so it can never vest a pin);
        the flood re-announces across 3 one-second buckets and
        vests; then the Sybil evicted by the restaurant's arrival
        re-announces.  The restaurant must survive and stay
        discoverable.  On v13.25 it is evicted (the minimum of
        the live class: 1 bucket, newest) and the test fails."""
        point = MeetingPoint("fix26-d3b")
        self.points.append(point)
        sybils = [Phone("fix26-d3b-syb-%d" % i, "restaurant")
                  for i in range(6)]
        self.phones.extend(sybils)
        for s in sybils:
            self.assertEqual(s.announce([point], REGION), 1)
        self.assertEqual(len(point.beacons), 6)
        restaurant = Phone("fix26-d3b-rest", "restaurant")
        self.phones.append(restaurant)
        self.assertEqual(restaurant.announce([point], REGION), 1)
        self.assertIn(restaurant.peer_id, point.beacons)
        evicted = [s for s in sybils
                   if s.peer_id not in point.beacons]
        self.assertEqual(len(evicted), 1,
                         "restaurant arrival must displace exactly "
                         "one flood member")
        evicted = evicted[0]
        in_table = [s for s in sybils
                    if s.peer_id in point.beacons]
        # Let the prober classify everyone live before the flood
        # re-announces: the eviction that follows must be decided
        # between live beacons only (the D3b shape), not by an
        # unprobed member absorbing it.
        self._wait_live(point, [s.peer_id for s in in_table]
                        + [restaurant.peer_id])
        # Flood re-announces across 2 more distinct 1s buckets
        # (age >= 2s): it vests; the restaurant stays 1 bucket.
        for _ in (1, 2):
            time.sleep(1.1)
            for s in in_table:
                self.assertEqual(s.announce([point], REGION), 1)
        now = now_s()
        for s in in_table:
            self.assertTrue(
                point._pin_eligible(point.beacons[s.peer_id], now),
                "flood member must have vested by the trigger")
        self.assertFalse(
            point._pin_eligible(point.beacons[restaurant.peer_id],
                                now),
            "one-shot announcer must NOT hold a pin (D3b: the "
            "protection has to come from the eviction order, not "
            "the pin)")
        # Trigger: the evicted Sybil re-announces and must displace
        # a flood member, not the restaurant.
        self.assertEqual(evicted.announce([point], REGION), 1)
        self.assertIn(restaurant.peer_id, point.beacons,
                      "D3b: single-announce restaurant evicted by "
                      "the live-first flood")
        self.assertTrue(self._discoverable(point, restaurant.peer_id),
                        "D3b: restaurant must stay discoverable")
        # One more fresh arrival (mirrors the probe's extra
        # announce): the restaurant must still be there.
        # v13.28-fix-B (CHANGED EXPECTATION, documented): this
        # arrival may now be REFUSED (announce 0) -- after the
        # returning Sybil re-enters, every non-core member is
        # shielded (the restaurant, admitted by eviction, and
        # the Sybil, re-admitted by eviction, both hold TTL
        # shields no other eviction spends), so the newcomer is
        # refused instead of killing a protected member (R8-M3).
        # The restaurant's survival is the pinned property.
        extra = Phone("fix26-d3b-extra", "restaurant")
        self.phones.append(extra)
        self.assertIn(extra.announce([point], REGION), (0, 1),
                      "D3b extra: admitted by shedding a flood "
                      "member, or refused (all non-core shielded)")
        self.assertIn(restaurant.peer_id, point.beacons)
        self.assertTrue(self._discoverable(point, restaurant.peer_id))

    def test_eviction_key_most_buckets_first_within_live_class(self):
        """White-box pin on the inverted bucket term: inside the
        live class a beacon with MORE distinct announce buckets
        is evicted BEFORE one with fewer; the liveness classes
        themselves are unchanged (dead < unknown < live).  Fails
        on v13.25, where fewest buckets sort first."""
        point = MeetingPoint("fix26-d3b-key")
        self.points.append(point)
        now = now_s()
        first_seen = now - 200
        point._beacon_first_seen = {"a": first_seen, "b": first_seen}
        point._beacon_presence = {
            "a": {"buckets": [1, 2, 3], "live": 1, "live_at": now},
            "b": {"buckets": [1], "live": 1, "live_at": now},
        }
        beacons = {
            "a": {"peer_id": "a", "issued": 1000, "expiry": 10 ** 9},
            "b": {"peer_id": "b", "issued": 1000, "expiry": 10 ** 9},
        }
        key_a = point._eviction_key(beacons["a"], now)
        key_b = point._eviction_key(beacons["b"], now)
        self.assertLess(
            key_a, key_b,
            "3-bucket live beacon must sort before 1-bucket live "
            "beacon (D3b: manufactured continuity dies first)")
        victim = min(beacons.values(),
                     key=lambda b: point._eviction_key(b, now))
        self.assertEqual(victim["peer_id"], "a")
        # Liveness classes unchanged: a dead beacon still sorts
        # before any live one, whatever its buckets.
        point._beacon_presence["b"]["live"] = 0
        self.assertLess(point._eviction_key(beacons["b"], now),
                        point._eviction_key(beacons["a"], now))


if __name__ == "__main__":
    unittest.main()
