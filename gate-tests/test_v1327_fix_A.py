"""v13.27-fix-A (round-7 R7-M1): the D3b inversion moved the victim
class instead of closing it.

Round-6 D3b inverted MeetingPoint._eviction_key to (live_rank,
-n_buckets, -first_seen): inside the top liveness class the beacon
with the MOST distinct announce buckets dies first, then the
NEWEST.  Round-7 proved live (attack-round-7-report.md, R7-M1)
that this makes the restaurant the live minimum whenever the
flood arrived FIRST and took the 3 pin slots:
  * mirror (d3b_mirror2.py): 512 live phones announce ONCE, the
    restaurant announces ONCE in a strictly newer second, wait
    all-live, one fresh trigger -> rest_present=False.
  * re-announcing flood (d3b_c2_sharp.py): flood first, 3 buckets;
    restaurant 3 buckets in a newer second; wait 512/512 live;
    one trigger -> rest_present=False, died_is_restaurant=True.
  * established 4th (p2d_fourth_pin.py): 3 old restaurants hold
    the pins, a 4th established restaurant (3 buckets) is evicted
    5/10 on v13.26 vs 0/10 on v13.25.
No order on (liveness, buckets, first_seen) alone can close this:
the mirror and the legit-first shape are the same vector with the
labels swapped, and so are the D3b shape (flood 3 buckets must die
before restaurant 1 bucket) and the P2d shape (flood 1 bucket must
die before restaurant 3 buckets).

v13.28-fix-B (round-8 R8-M1..M5) REDESIGNS _choose_evictim again:
bucket counts no longer order victims (tenure order: liveness
tiers, then NEWEST first_seen first); shields end only by
MEETING_SHIELD_TTL and are never spent by another member's
eviction (_consume_shields deleted); and when no member may be
evicted the newcomer is refused instead of killing a protected
member.  Three expectations in this file were updated for that
redesign (documented at each site): the white-box fallback now
returns None, the fresh order sheds the newest member, and the
p2d / late-flood arrival loops tolerate refusal once every
non-core member is shielded.  No test is deleted; the survival
assertions are unchanged and stricter than before.

The fix (v13.27-fix-A) adds two
pieces of point-observed history to victim selection, in
MeetingPoint._choose_evictim:
  * SENIORITY CORE: the OLDEST 4 beacons of the (role, region)
    group are never evicted (the 3 pin slots plus the next
    established endpoint -- the P2d 4th).  This is what saves a
    1-bucket established restaurant against a later fresh flood:
    it is older than the flood, so the flood sheds its own
    members first.
  * SEAT SHIELD: a beacon admitted by displacing another beacon
    while the group was full is never the victim while its shield
    holds; the shield is spent when an eviction sheds a beacon of
    the same bucket-count class.
  * ORDER BY NEWCOMER: a RETURNING newcomer (peer_id this point
    evicted before) displaces by _eviction_key (most buckets,
    then newest -- the D3b order); a FRESH newcomer displaces by
    _fresh_eviction_key (fewest buckets, then oldest).
_eviction_key itself is unchanged, so test_v1326_fix_A (2/2) and
Fix25M4Test (4/4) still pass.

These tests FAIL on v13.27-work (the un-fixed base) and PASS on
the fixed code.  Thresholds are monkeypatched down (as
Fix26D3bTest does) so the 3-bucket vesting runs in seconds, and
the group quota is monkeypatched down so the shapes run with a
dozen live phones instead of 512; the code paths (prober,
eviction order, pin gating, seniority core, shield) are the same.  No
existing test is touched and no old expectation is changed.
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


class Fix27R7M1Test(unittest.TestCase):
    """Round-7 R7-M1, scaled down: flood-first shapes."""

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
        # 12 live Sybils instead of 512; the code paths are the
        # same, and 12 leaves enough unpinned flood members that
        # 6 fresh triggers never have to touch the restaurant.
        v13.MAX_MEETING_ROLE_SHARE = 12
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

    def _wait_live(self, point, pids, timeout=90):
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
        self.fail("prober never marked live: got %d/%d"
                  % (len(got), len(pids)))

    def _discoverable(self, point, pid):
        fresh = Phone("fresh-r7m1", "customer")
        self.phones.append(fresh)
        for _ in range(20):
            beacons = fresh.discover([point], REGION)
            if any(b["peer_id"] == pid for b in beacons):
                return True
        return False

    def _announce_all(self, point, phones):
        ok = 0
        for ph in phones:
            if ph.announce([point], REGION) == 1:
                ok += 1
        return ok

    def test_mirror_single_announce_restaurant_survives_fresh_triggers(self):
        """Mirror (d3b_mirror2, scaled): 12 live phones announce
        ONCE first, then the restaurant announces ONCE in a
        strictly newer second (1.5s sleep crosses a second
        boundary), wait all-live, then 6 FRESH trigger announces.
        On v13.27 the restaurant is the live minimum (1 bucket,
        newest) and dies on trigger 1; on the fixed code the
        seat shield + oldest-first fresh order shed flood members
        instead, and the restaurant stays discoverable."""
        point = MeetingPoint("fix27-mirror")
        self.points.append(point)
        sybils = [Phone("fix27-mirror-syb-%d" % i, "restaurant")
                  for i in range(12)]
        self.phones.extend(sybils)
        self.assertEqual(self._announce_all(point, sybils), 12)
        last_fs = max(point._beacon_first_seen.values())
        time.sleep(1.5)
        restaurant = Phone("fix27-mirror-rest", "restaurant")
        self.phones.append(restaurant)
        self.assertEqual(restaurant.announce([point], REGION), 1)
        rest_fs = point._beacon_first_seen[restaurant.peer_id]
        self.assertGreater(
            rest_fs, last_fs,
            "restaurant must land in a strictly newer second "
            "than every flood member (mirror premise)")
        in_table = [s for s in sybils
                    if s.peer_id in point.beacons]
        self._wait_live(point, [s.peer_id for s in in_table]
                        + [restaurant.peer_id])
        for i in range(6):
            extra = Phone("fix27-mirror-trg-%d" % i, "restaurant")
            self.phones.append(extra)
            self.assertEqual(extra.announce([point], REGION), 1)
            self.assertIn(
                restaurant.peer_id, point.beacons,
                "mirror: restaurant evicted by fresh trigger %d" % i)
        self.assertTrue(
            self._discoverable(point, restaurant.peer_id),
            "mirror: restaurant must stay discoverable")

    def test_c2_reannouncing_restaurant_survives_flood_first(self):
        """Re-announcing flood, flood first (d3b_c2_sharp, scaled):
        12 live phones announce first, the restaurant announces in
        a strictly newer second, both sides re-announce across 3
        one-second buckets, wait all-live, then 3 FRESH triggers.
        On v13.27 the restaurant is the live minimum (3 buckets,
        newest) and dies on trigger 1; on the fixed code the seat
        shield + oldest-first fresh order shed flood members."""
        point = MeetingPoint("fix27-c2")
        self.points.append(point)
        sybils = [Phone("fix27-c2-syb-%d" % i, "restaurant")
                  for i in range(12)]
        self.phones.extend(sybils)
        self.assertEqual(self._announce_all(point, sybils), 12)
        last_fs = max(point._beacon_first_seen.values())
        time.sleep(1.5)
        restaurant = Phone("fix27-c2-rest", "restaurant")
        self.phones.append(restaurant)
        self.assertEqual(restaurant.announce([point], REGION), 1)
        self.assertGreater(
            point._beacon_first_seen[restaurant.peer_id], last_fs,
            "restaurant must land in a strictly newer second")
        in_table = [s for s in sybils
                    if s.peer_id in point.beacons]
        for _ in (1, 2):
            time.sleep(1.1)
            self.assertEqual(self._announce_all(point, in_table),
                             len(in_table))
            self.assertEqual(restaurant.announce([point], REGION), 1)
        self._wait_live(point, [s.peer_id for s in in_table]
                        + [restaurant.peer_id])
        for i in range(3):
            extra = Phone("fix27-c2-trg-%d" % i, "restaurant")
            self.phones.append(extra)
            self.assertEqual(extra.announce([point], REGION), 1)
            self.assertIn(
                restaurant.peer_id, point.beacons,
                "c2: restaurant evicted by fresh trigger %d" % i)
        self.assertTrue(
            self._discoverable(point, restaurant.peer_id),
            "c2: restaurant must stay discoverable")

    def test_p2d_established_fourth_restaurant_survives(self):
        """Established 4th (p2d_fourth_pin, scaled): 3 OLD live
        restaurants (3 buckets, first_seen now-300) hold the 3 pin
        slots; the victim restaurant (3 buckets, first_seen
        now-200) is pin-eligible but 4th in line; 2 live fillers
        (1 bucket) complete the group of 6.  10 fresh flood
        announces follow, re-announcing the victim if evicted.
        On v13.27 the victim is the live minimum (most buckets)
        and is evicted ~5/10; on the fixed code the fresh order
        (fewest buckets first) sheds the 1-bucket flood phones
        and the victim is never evicted.
        (Note: this shape needs the quota at 6 -- the group of 6
        must be full -- so the test narrows MAX_MEETING_ROLE_SHARE
        from the class-wide 12 down to 6 here.)"""
        v13.MAX_MEETING_ROLE_SHARE = 6
        point = MeetingPoint("fix27-p2d")
        self.points.append(point)
        olds = [Phone("fix27-p2d-old-%d" % i, "restaurant")
                for i in range(3)]
        victim = Phone("fix27-p2d-victim", "restaurant")
        fillers = [Phone("fix27-p2d-fil-%d" % i, "restaurant")
                   for i in range(2)]
        customer = Phone("fix27-p2d-cust", "customer")
        self.phones.extend(olds + [victim] + fillers + [customer])
        cur = now_s() // v13.MEETING_PIN_BUCKET

        def _announce(ph):
            return point._handle(
                {"cmd": "announce", "proto": PROTOCOL_VERSION,
                 "beacon": make_beacon(ph, REGION)}).get("ok") is True

        def _set_live(ph, buckets, first_seen):
            with point._lock:
                entry = point._presence_entry(ph.peer_id, now_s())
                entry["live"] = 1
                entry["live_at"] = now_s()
                entry["buckets"] = list(buckets)
                point._beacon_first_seen[ph.peer_id] = first_seen

        for o in olds:
            self.assertTrue(_announce(o))
            _set_live(o, [cur - 2, cur - 1, cur], now_s() - 300)
        self.assertTrue(_announce(victim))
        _set_live(victim, [cur - 2, cur - 1, cur], now_s() - 200)
        for f in fillers:
            self.assertTrue(_announce(f))
            _set_live(f, [cur], now_s())
        with point._lock:
            now = now_s()
            group = [b for b in point.beacons.values()
                     if (b.get("role") or "peer") == "restaurant"
                     and b.get("region") == REGION]
            elig = [b for b in group if point._pin_eligible(b, now)]
            pinned = sorted(
                elig, key=lambda b: point._pin_key(b, now))[:3]
            pinned_ids = {b["peer_id"] for b in pinned}
        self.assertNotIn(
            victim.peer_id, pinned_ids,
            "victim must be the 4th eligible (no pin slot)")
        evictions = 0
        present = 0
        admitted = 0
        for r in range(10):
            x = Phone("fix27-p2d-x-%d" % r, "restaurant")
            self.phones.append(x)
            try:
                # v13.28-fix-B (CHANGED EXPECTATION, documented):
                # once the two fillers are shed, every non-core
                # member is shielded (the newcomers admitted by
                # eviction hold TTL shields that no other
                # member's eviction spends), so later arrivals
                # are REFUSED instead of killing a protected
                # member (R8-M3).  The first two rounds must
                # still be admitted (the fillers are evictable);
                # the victim must survive all 10 rounds either
                # way.  Under v13.27 the later rounds were
                # admitted only because each eviction SPENT the
                # previous newcomer's shield -- the rule R8-M1
                # proved unsafe.
                if _announce(x):
                    admitted += 1
                    _set_live(x, [cur], now_s())
            finally:
                x.stop()
            if victim.peer_id in point.beacons:
                present += 1
            else:
                evictions += 1
                self.assertTrue(_announce(victim))
                _set_live(victim, [cur - 2, cur - 1, cur],
                          now_s() - 200)
        self.assertGreaterEqual(
            admitted, 2,
            "p2d: the two evictable fillers must be shed by "
            "admitted newcomers")
        self.assertEqual(evictions, 0,
                         "p2d: established 4th restaurant evicted "
                         "%d/10 rounds" % evictions)
        self.assertEqual(present, 10)
        hits = 0
        for _ in range(4):
            beacons = customer.discover([point], REGION)
            if any(b["peer_id"] == victim.peer_id for b in beacons):
                hits += 1
        self.assertEqual(hits, 4, "victim must stay discoverable")

    def test_choose_evictim_seniority_shield_and_orders(self):
        """White-box pin on _choose_evictim: the seniority core
        (oldest 4, here patched to 1 so the order logic is
        exercised) is never the victim; a shielded beacon is
        never the victim while its shield holds; every newcomer
        -- fresh or returning -- sheds by the tenure order
        (liveness tiers, then NEWEST first_seen first); and
        when the whole pool is seniority, there is NO fallback
        victim: _choose_evictim returns None and the caller
        refuses the newcomer instead of killing a protected
        member (v13.28-fix-B, R8-M3).
        CHANGED EXPECTATIONS (v13.28-fix-B, documented -- the
        redesign retires the v13.27 orders): (a) the whole-pool
        fallback used to shed the newest 1-bucket member; now
        None.  (b) a FRESH newcomer used to shed the oldest
        1-bucket member ("old1"); now the newest ("new1") --
        oldest-first tenure would kill the established
        restaurant, which IS the oldest non-core member
        (R8-M2 fresh control / P2d shape).  (c) without the
        shield, a returning newcomer used to displace the
        3-bucket beacon first (D3b order preserved); now the
        newest member ("new1") -- bucket counts no longer
        order victims (R8-M4).  Fails on v13.27 (no
        _choose_evictim)."""
        point = MeetingPoint("fix27-key")
        self.points.append(point)
        now = now_s()
        point._beacon_first_seen = {
            "founder": now - 300, "shielded": now - 200,
            "old1": now - 100, "new1": now}
        point._beacon_presence = {
            "founder": {"buckets": [1], "live": 1, "live_at": now},
            "shielded": {"buckets": [1, 2, 3], "live": 1,
                         "live_at": now},
            "old1": {"buckets": [1], "live": 1, "live_at": now},
            "new1": {"buckets": [1], "live": 1, "live_at": now},
        }
        beacons = {
            pid: {"peer_id": pid, "role": "restaurant",
                  "region": REGION, "issued": 1000,
                  "expiry": 10 ** 9}
            for pid in ("founder", "shielded", "old1", "new1")}
        point._seat_shield = {"shielded"}
        pool = list(beacons.values())
        # Default core (4) covers the whole 4-member pool:
        # v13.28 -- no fallback victim anymore.  The caller
        # refuses the newcomer instead of killing a core or
        # shielded member (R8-M3: the old fallback killed a
        # core restaurant here).
        seniority4 = point._seniority_ids(pool, now)
        self.assertEqual(
            seniority4, {"founder", "shielded", "old1", "new1"})
        victim = point._choose_evictim(pool, "fresh-new",
                                       seniority4, now)
        self.assertIsNone(
            victim,
            "v13.28: whole-pool core => no victim (refuse), "
            "never a fallback kill of a core member")
        # Core of 1 (only the founder): exercise the orders.
        saved_k = v13.MEETING_SENIORITY_SHIELD
        v13.MEETING_SENIORITY_SHIELD = 1
        try:
            seniority = point._seniority_ids(pool, now)
            self.assertEqual(seniority, {"founder"})
            # Fresh newcomer, v13.28 tenure order (liveness,
            # then NEWEST first): the shielded 3-bucket beacon
            # and the founder are out, so the NEWEST 1-bucket
            # member dies.  (v13.27 shed the oldest here; that
            # order is retired -- the established restaurant is
            # the oldest non-core member, so oldest-first would
            # kill it on the first fresh trigger.)
            victim = point._choose_evictim(
                pool, "fresh-new", seniority, now)
            self.assertEqual(victim["peer_id"], "new1")
            # Returning newcomer: the same tenure order among
            # the unshielded, founder excluded -- the shield
            # still protects the 3-bucket beacon, so a 1-bucket
            # member dies, newest first.
            point._evicted_peer_ids = {"returning-peer": True}
            victim = point._choose_evictim(
                pool, "returning-peer", seniority, now)
            self.assertEqual(victim["peer_id"], "new1")
            # Without the shield, a returning newcomer now sheds
            # by the same tenure order (v13.28: the D3b bucket
            # order is retired -- it killed the established
            # 3-bucket restaurant in one returning re-announce,
            # R8-M2), so the newest member dies, not the
            # 3-bucket one.
            point._seat_shield = set()
            victim = point._choose_evictim(
                pool, "returning-peer", seniority, now)
            self.assertEqual(victim["peer_id"], "new1")
        finally:
            v13.MEETING_SENIORITY_SHIELD = saved_k


class Fix27LateFloodTest(unittest.TestCase):
    """Late flood (requirement 2): the restaurant announces FIRST
    and re-announces to 3 buckets, but is NOT pin-eligible yet
    (age 60s < MEETING_PIN_MIN_AGE 120s, real thresholds -- no
    patching here); the flood arrives LATER with 1 bucket each.
    On v13.27 the restaurant is the live minimum (most buckets)
    and dies on the first late-flood arrival once the pool is
    all-live; on the fixed code the seniority core protects it and
    the flood sheds its own oldest non-seniority member instead."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._missing = object()
        self._saved = {
            name: getattr(v13, name, self._missing)
            for name in ("MAX_MEETING_ROLE_SHARE",)}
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

    def _wait_live(self, point, pids, timeout=90):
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
        self.fail("prober never marked live: got %d/%d"
                  % (len(got), len(pids)))

    def test_late_flood_dies_restaurant_first_survives(self):
        point = MeetingPoint("fix27-late")
        self.points.append(point)
        restaurant = Phone("fix27-late-rest", "restaurant")
        self.phones.append(restaurant)
        self.assertEqual(restaurant.announce([point], REGION), 1)
        # Established shape without a pin: 3 buckets, live, but
        # only 60s old (pin needs 120s).
        cur = now_s() // v13.MEETING_PIN_BUCKET
        with point._lock:
            entry = point._presence_entry(restaurant.peer_id,
                                          now_s())
            entry["live"] = 1
            entry["live_at"] = now_s()
            entry["buckets"] = [cur - 2, cur - 1, cur]
            point._beacon_first_seen[restaurant.peer_id] = \
                now_s() - 60
        self.assertFalse(
            point._pin_eligible(
                point.beacons[restaurant.peer_id], now_s()),
            "restaurant must NOT hold a pin here (age 60 < 120)")
        sybils = [Phone("fix27-late-syb-%d" % i, "restaurant")
                  for i in range(5)]
        self.phones.extend(sybils)
        for s in sybils:
            self.assertEqual(s.announce([point], REGION), 1)
        self._wait_live(point, [s.peer_id for s in sybils]
                        + [restaurant.peer_id])
        # Three late arrivals: each must shed a flood member,
        # never the first-announced restaurant.
        # v13.28-fix-B (CHANGED EXPECTATION, documented): the
        # first two arrivals shed the two non-core flood members;
        # the third finds every non-core member shielded (the two
        # admitted newcomers hold TTL shields no other eviction
        # spends) and is REFUSED instead of killing a protected
        # member (R8-M3).  The restaurant must survive all three
        # arrivals either way.
        admitted = 0
        for i in range(3):
            extra = Phone("fix27-late-trg-%d" % i, "restaurant")
            self.phones.append(extra)
            if extra.announce([point], REGION) == 1:
                admitted += 1
            self.assertIn(
                restaurant.peer_id, point.beacons,
                "late flood evicted the first-announced "
                "restaurant on arrival %d" % i)
        self.assertEqual(
            admitted, 2,
            "late flood: the two evictable flood members must be "
            "shed by admitted newcomers; the third arrival is "
            "refused (all non-core shielded)")
        # The tenure order sheds the NEWEST non-seniority flood
        # members first (v13.28: newest-first; the seniority core
        # -- the restaurant plus the 3 oldest flood members --
        # is never shed).
        for s in sybils[3:]:
            self.assertNotIn(
                s.peer_id, point.beacons,
                "late flood did not shed its newest non-seniority "
                "member")
        fresh = Phone("fix27-late-cust", "customer")
        self.phones.append(fresh)
        found = False
        for _ in range(20):
            beacons = fresh.discover([point], REGION)
            if any(b["peer_id"] == restaurant.peer_id
                   for b in beacons):
                found = True
                break
        self.assertTrue(found, "restaurant must stay discoverable")


if __name__ == "__main__":
    unittest.main()
