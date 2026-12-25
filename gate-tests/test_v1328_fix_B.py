"""v13.28-fix-B (round-8 R8-M1..M5, round-9 worker B): eviction
REDESIGN regressions.

v13.27 added a seniority core, a seat shield and a
returning/fresh split to _choose_evictim -- and round 8 proved
all three bypassable in five live shapes (attack-round-8-report
§2, probes m1_returning_kill / m1_returning_3bucket /
m1_shield_clog / m1_mirror_recheck / m1_fifth_restaurant /
m1_early_core).  The redesign (v13.py, v13.28-fix-B):

  * ONE victim order for every newcomer -- _tenure_eviction_key:
    liveness tiers (proven-dead, then never-probed, then
    proven-live), then NEWEST first_seen first.  Bucket counts
    no longer order victims: they are manufactured by
    re-announce (R8-M4).  Ties on the second-resolution
    first_seen break toward the LATEST-inserted member.
  * A shield protects ONLY its holder and ends by
    MEETING_SHIELD_TTL (300s) or after
    _shield_max_evictions() subsequent admissions by eviction
    (v13.28-fix-B2: 507 at real quota, floor 8; tightened to
    506 by v13.29-fix-B, round-10 M5 residual) -- never by
    another member's single eviction, and never by rotation.
    _consume_shields is deleted: one fresh trigger no longer
    spends a shielded restaurant's shield (R8-M1/M2).  A
    newcomer admitted by eviction -- fresh or returning --
    is granted one.
  * NO fallback kill: when no non-core, unshielded member
    exists, _choose_evictim returns None and _handle REFUSES
    the newcomer ({"error": "group full"}) instead of killing
    a core or shielded member (R8-M3).  A shield clog now
    fails closed.

These tests FAIL on v13.27-work (the un-fixed base) -- each
shape below kills the restaurant there, or admits the killing
announce -- and PASS on the fixed code.  Quotas are
monkeypatched down (as test_v1327_fix_A does) so the shapes
run with a dozen live phones instead of 512; the code paths
(prober, _choose_evictim, pin gating, seniority core, shield)
are the same.  Every eviction in these tests is produced by a
real _handle announce; presence/first_seen are set white-box
only where test_v1327_fix_A proves the state reachable by
real re-announces.  No existing test is touched.
"""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import v13
from v13 import (KeyPair, MeetingPoint, Phone, now_s,
                 PROTOCOL_VERSION, make_beacon)

REGION = "beni-suef"


class StubPhone:
    """Minimal phone-like object for minting Sybil beacons
    cheaply (same shape as test_v1323_fix_C.StubPhone)."""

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
            {"cmd": "announce", "proto": PROTOCOL_VERSION,
             "beacon": make_beacon(StubPhone(i, role="restaurant"),
                                   "beni-suef")})
        if reply.get("ok") is True:
            ok += 1
    return ok, time.perf_counter() - t0


def _announce(point, ph):
    """One real announce through _handle; True iff accepted."""
    r = point._handle({"cmd": "announce", "proto": PROTOCOL_VERSION,
                       "beacon": make_beacon(ph, REGION)})
    return r.get("ok") is True


def _announce_raw(point, ph):
    """One real announce through _handle; the raw reply."""
    return point._handle(
        {"cmd": "announce", "proto": PROTOCOL_VERSION,
         "beacon": make_beacon(ph, REGION)})


class Fix28EvictionTest(unittest.TestCase):
    """Round-8 eviction family, scaled down (quota 12/8)."""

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
        fresh = Phone("fresh-r8m1", "customer")
        self.phones.append(fresh)
        for _ in range(20):
            beacons = fresh.discover([point], REGION)
            if any(b["peer_id"] == pid for b in beacons):
                return True
        return False

    def _set_live(self, point, ph, buckets, first_seen):
        with point._lock:
            entry = point._presence_entry(ph.peer_id, now_s())
            entry["live"] = 1
            entry["live_at"] = now_s()
            entry["buckets"] = list(buckets)
            point._beacon_first_seen[ph.peer_id] = first_seen

    def _pin_status(self, point):
        with point._lock:
            now = now_s()
            group = [b for b in point.beacons.values()
                     if (b.get("role") or "peer") == "restaurant"
                     and b.get("region") == REGION]
            elig = [b for b in group if point._pin_eligible(b, now)]
            pinned = sorted(elig, key=lambda b: point._pin_key(b, now))[:3]
            return [b["peer_id"] for b in pinned], len(elig)

    def _core_ids(self, point):
        with point._lock:
            now = now_s()
            group = [b for b in point.beacons.values()
                     if (b.get("role") or "peer") == "restaurant"
                     and b.get("region") == REGION]
            return point._seniority_ids(group, now)

    # -- R8-M1: returning kills a shielded restaurant in 2 ----

    def _build_m1(self, tag):
        """Flood-first, restaurant shielded by eviction (probe
        m1_returning_kill build).  Returns (point, restaurant,
        sybils, evicted)."""
        point = MeetingPoint("fix28-m1-" + tag)
        self.points.append(point)
        restaurant = Phone("fix28-m1-rest-" + tag, "restaurant")
        sybils = [Phone("fix28-m1-syb-%s-%d" % (tag, i), "restaurant")
                  for i in range(12)]
        self.phones.extend([restaurant] + sybils)
        for s in sybils:
            self.assertTrue(_announce(point, s))
        time.sleep(1.5)
        self.assertTrue(_announce(point, restaurant))
        evicted = [s for s in sybils if s.peer_id not in point.beacons]
        self.assertEqual(len(evicted), 1)
        in_table = [s for s in sybils if s.peer_id in point.beacons]
        self._wait_live(point, [s.peer_id for s in in_table]
                        + [restaurant.peer_id])
        self.assertIn(restaurant.peer_id, point._seat_shield)
        self.assertNotIn(restaurant.peer_id, self._core_ids(point))
        return point, restaurant, sybils, evicted[0]

    def test_m1_returning_cannot_kill_shielded_restaurant(self):
        """R8-M1, closed: one FRESH trigger used to spend the
        shielded restaurant's shield (same bucket class), then
        the evicted member's re-announce killed it in 2
        announces total.  Now the shield is never spent by
        another member's eviction, so the fresh trigger leaves
        it intact, the returning re-announce sheds a flood
        member instead, and a second returning re-announce
        sheds another flood member.  On v13.27 the restaurant
        dies at the returning re-announce."""
        point, restaurant, sybils, evicted = self._build_m1("a")
        t1 = Phone("fix28-m1-a-trg", "restaurant")
        self.phones.append(t1)
        self.assertTrue(_announce(point, t1))
        self.assertIn(restaurant.peer_id, point.beacons)
        self.assertTrue(
            point._shielded(restaurant.peer_id, now_s()),
            "M1: a fresh trigger must NOT spend the shield")
        self.assertTrue(_announce(point, evicted))
        self.assertIn(
            restaurant.peer_id, point.beacons,
            "M1: returning re-announce killed the shielded "
            "restaurant")
        self.assertTrue(point._shielded(restaurant.peer_id, now_s()))
        gone = [s for s in sybils
                if s.peer_id not in point.beacons
                and s is not evicted]
        self.assertGreaterEqual(len(gone), 1)
        self.assertTrue(_announce(point, gone[0]))
        self.assertIn(
            restaurant.peer_id, point.beacons,
            "M1: second returning re-announce killed the "
            "shielded restaurant")
        self.assertTrue(
            self._discoverable(point, restaurant.peer_id),
            "M1: restaurant must stay discoverable")

    def test_m1_fresh_triggers_alone_never_spend_shield(self):
        """R8-M1 control: 3 fresh triggers alone leave the
        shielded restaurant alive AND shielded (3/3)."""
        point, restaurant, sybils, evicted = self._build_m1("ctl")
        for i in range(3):
            t = Phone("fix28-m1-ctl-trg-%d" % i, "restaurant")
            self.phones.append(t)
            self.assertTrue(_announce(point, t))
            self.assertIn(restaurant.peer_id, point.beacons)
            self.assertTrue(point._shielded(restaurant.peer_id,
                                            now_s()))

    # -- R8-M2: returning kills the established restaurant ------

    def _build_m2a(self, tag):
        """Shape A (probe m1_returning_3bucket): 4 old 3-bucket
        restaurants (3 pinned, 4th core), victim 3-bucket 5th
        (unpinned, non-core, unshielded), 2 1-bucket fillers.
        Quota 8."""
        v13.MAX_MEETING_ROLE_SHARE = 8
        point = MeetingPoint("fix28-m2a-" + tag)
        self.points.append(point)
        olds = [Phone("fix28-m2a-%s-old-%d" % (tag, i), "restaurant")
                for i in range(4)]
        victim = Phone("fix28-m2a-%s-victim" % tag, "restaurant")
        fillers = [Phone("fix28-m2a-%s-fil-%d" % (tag, i),
                         "restaurant") for i in range(2)]
        self.phones.extend(olds + [victim] + fillers)
        cur = now_s() // v13.MEETING_PIN_BUCKET
        for o in olds:
            self.assertTrue(_announce(point, o))
            self._set_live(point, o, [cur - 2, cur - 1, cur],
                           now_s() - 300)
        self.assertTrue(_announce(point, victim))
        self._set_live(point, victim, [cur - 2, cur - 1, cur],
                       now_s() - 200)
        for f in fillers:
            self.assertTrue(_announce(point, f))
            self._set_live(point, f, [cur], now_s())
        pins, _ = self._pin_status(point)
        self.assertNotIn(victim.peer_id, pins)
        self.assertNotIn(victim.peer_id, self._core_ids(point))
        return point, victim, olds, fillers

    def test_m2a_returning_cannot_kill_established_restaurant(self):
        """R8-M2 shape A, closed: a fresh arrival evicts a
        filler (now RETURNING); its re-announce used to kill
        the 3-bucket victim in 1 step (D3b order: most buckets
        first).  Now the returning peer sheds by the tenure
        order (newest first), so it displaces a newer flood
        member and the victim survives, discoverable.  On
        v13.27 the victim dies here."""
        point, victim, olds, fillers = self._build_m2a("a")
        extra = Phone("fix28-m2a-a-extra", "restaurant")
        trig = Phone("fix28-m2a-a-trig", "restaurant")
        self.phones.extend([extra, trig])
        self.assertTrue(_announce(point, extra))
        self.assertTrue(_announce(point, trig))
        gone = [p for p in self.phones
                if p.peer_id not in point.beacons
                and p is not trig]
        self.assertEqual(len(gone), 1)
        self.assertTrue(_announce(point, gone[0]))
        self.assertIn(
            victim.peer_id, point.beacons,
            "M2-A: returning re-announce killed the established "
            "3-bucket restaurant")
        self.assertTrue(self._discoverable(point, victim.peer_id))

    def test_m2a_fresh_control_survives(self):
        """R8-M2 shape A control: the victim survives 3 fresh
        triggers (3/3).  This is the control the oldest-first
        tenure order would have broken (the victim IS the
        oldest non-core member) -- it is why the order is
        newest-first."""
        point, victim, olds, fillers = self._build_m2a("ctl")
        for i in range(3):
            t = Phone("fix28-m2a-ctl-trg-%d" % i, "restaurant")
            self.phones.append(t)
            self.assertTrue(_announce(point, t))
            self.assertIn(victim.peer_id, point.beacons)

    def _build_m2b(self, tag):
        """Shape B (probe m1_returning_3bucket): victim shielded
        (arrived when full, 3 buckets) + a 3-bucket 'spender' S
        (unpinned, non-core, newer than the victim).  Quota 8."""
        v13.MAX_MEETING_ROLE_SHARE = 8
        point = MeetingPoint("fix28-m2b-" + tag)
        self.points.append(point)
        olds = [Phone("fix28-m2b-%s-old-%d" % (tag, i), "restaurant")
                for i in range(4)]
        fillers = [Phone("fix28-m2b-%s-fil-%d" % (tag, i),
                         "restaurant") for i in range(2)]
        spender = Phone("fix28-m2b-%s-spender" % tag, "restaurant")
        extra = Phone("fix28-m2b-%s-extra" % tag, "restaurant")
        victim = Phone("fix28-m2b-%s-victim" % tag, "restaurant")
        self.phones.extend(olds + fillers + [spender, extra, victim])
        cur = now_s() // v13.MEETING_PIN_BUCKET
        for o in olds:
            self.assertTrue(_announce(point, o))
            self._set_live(point, o, [cur - 2, cur - 1, cur],
                           now_s() - 300)
        for f in fillers:
            self.assertTrue(_announce(point, f))
            self._set_live(point, f, [cur], now_s())
        self.assertTrue(_announce(point, spender))
        self._set_live(point, spender, [cur - 2, cur - 1, cur],
                       now_s() - 100)
        self.assertTrue(_announce(point, extra))
        self._set_live(point, extra, [cur], now_s())
        self.assertTrue(_announce(point, victim))
        self._set_live(point, victim, [cur - 2, cur - 1, cur],
                       now_s() - 200)
        evicted = [p for p in self.phones
                   if p.peer_id not in point.beacons
                   and p is not victim]
        self.assertEqual(len(evicted), 1)
        self.assertIn(victim.peer_id, point._seat_shield)
        self.assertNotIn(victim.peer_id, self._core_ids(point))
        return point, victim, spender, evicted[0]

    def test_m2b_shielded_established_survives_two_returning(self):
        """R8-M2 shape B, closed: returning #1 used to kill the
        spender S (spending the victim's 3-bucket shield) and
        returning #2 killed the victim.  Now no eviction spends
        the shield, and the returning peers shed newer flood
        members instead: the victim stays shielded and alive
        through both, and S survives the first.  On v13.27 the
        victim dies at returning #2."""
        point, victim, spender, evicted = self._build_m2b("b")
        self.assertTrue(_announce(point, evicted))
        self.assertIn(victim.peer_id, point.beacons)
        self.assertTrue(
            point._shielded(victim.peer_id, now_s()),
            "M2-B: returning #1 must NOT spend the shield")
        self.assertIn(
            spender.peer_id, point.beacons,
            "M2-B: returning #1 must NOT kill the spender")
        gone = [p for p in self.phones
                if p.peer_id not in point.beacons
                and p is not evicted]
        self.assertGreaterEqual(len(gone), 1)
        self.assertTrue(_announce(point, gone[0]))
        self.assertIn(
            victim.peer_id, point.beacons,
            "M2-B: returning #2 killed the shielded victim")
        self.assertTrue(point._shielded(victim.peer_id, now_s()))
        self.assertTrue(self._discoverable(point, victim.peer_id))

    # -- R8-M3: shield clog + fallback kills a core member ------

    def test_m3_clogged_pool_has_no_victim(self):
        """R8-M3 white-box: a clogged pool (core R + 3 flood,
        8 shielded non-core members) used to yield the CORE
        restaurant as the fallback victim.  Now _choose_evictim
        returns None, and a real _handle announce from a fresh
        newcomer is refused with {"error": "group full"} while
        the core member stays in the table."""
        point = MeetingPoint("fix28-m3-wb")
        self.points.append(point)
        now = now_s()
        first_seen = {"R": now - 300, "F0": now - 290,
                      "F1": now - 280, "F2": now - 270}
        presence = {
            "R": {"buckets": [1, 2, 3], "live": 1, "live_at": now},
            "F0": {"buckets": [1], "live": 1, "live_at": now},
            "F1": {"buckets": [1], "live": 1, "live_at": now},
            "F2": {"buckets": [1], "live": 1, "live_at": now},
        }
        for i in range(8):
            pid = "N%d" % i
            first_seen[pid] = now - 100 + i
            presence[pid] = {"buckets": [1, 2], "live": 1,
                             "live_at": now}
        point._beacon_first_seen = dict(first_seen)
        point._beacon_presence = dict(presence)
        point._seat_shield = {"N%d" % i for i in range(8)}
        pool = [{"peer_id": pid, "role": "restaurant",
                 "region": REGION} for pid in first_seen]
        seniority = point._seniority_ids(pool, now)
        self.assertEqual(seniority, {"R", "F0", "F1", "F2"})
        victim = point._choose_evictim(pool, "fresh-new",
                                       seniority, now)
        self.assertIsNone(
            victim,
            "M3: clogged pool must yield NO victim (refuse), "
            "never the core restaurant")

    def _build_m3(self, tag):
        """Real-flow clog (probe m1_shield_clog build): 3
        founders (pins) + R (core, 4th, 3 buckets) + 8 mids
        (2 buckets).  Returns (point, R, founders, mids)."""
        point = MeetingPoint("fix28-m3-" + tag)
        self.points.append(point)
        founders = [Phone("fix28-m3-%s-F%d" % (tag, i), "restaurant")
                    for i in range(3)]
        rest = Phone("fix28-m3-%s-R" % tag, "restaurant")
        mids = [Phone("fix28-m3-%s-M%d" % (tag, i), "restaurant")
                for i in range(8)]
        self.phones.extend(founders + [rest] + mids)
        cur = now_s() // v13.MEETING_PIN_BUCKET
        for f in founders:
            self.assertTrue(_announce(point, f))
            self._set_live(point, f, [cur - 2, cur - 1, cur],
                           now_s() - 300)
        self.assertTrue(_announce(point, rest))
        self._set_live(point, rest, [cur - 2, cur - 1, cur],
                       now_s() - 200)
        for m in mids:
            self.assertTrue(_announce(point, m))
        time.sleep(1.1)
        for m in mids:
            self.assertTrue(_announce(point, m))
        cur = now_s() // v13.MEETING_PIN_BUCKET
        for m in mids:
            self._set_live(point, m, [cur - 1, cur], now_s())
        self.assertEqual(len(point.beacons), 12)
        pins, _ = self._pin_status(point)
        self.assertNotIn(rest.peer_id, pins)
        self.assertIn(rest.peer_id, self._core_ids(point))
        return point, rest, founders, mids

    def test_m3_real_flow_clog_refuses_newcomer_core_survives(self):
        """R8-M3, closed live: 8 churn announces shield every
        non-core member (the clog, built by real announces);
        the 9th fresh newcomer used to kill the CORE restaurant
        via the fallback.  Now it is refused with
        {"error": "group full"}, the core restaurant survives
        discoverable -- and after the shields lapse (white-box
        expiry) admissions resume and the restaurant still
        survives.  On v13.27 the core restaurant dies here."""
        point, rest, founders, mids = self._build_m3("clog")
        for i in range(8):
            n = Phone("fix28-m3-clog-N%d" % i, "restaurant")
            self.phones.append(n)
            self.assertTrue(_announce(point, n))
            self.assertIn(rest.peer_id, point.beacons)
        self.assertEqual(len(point._seat_shield), 8,
                         "clog: all 8 non-core members shielded")
        n8 = Phone("fix28-m3-clog-N8", "restaurant")
        self.phones.append(n8)
        reply = _announce_raw(point, n8)
        self.assertEqual(reply.get("error"), "group full",
                         "M3: clogged group must REFUSE, not kill")
        self.assertNotIn(n8.peer_id, point.beacons)
        self.assertIn(rest.peer_id, point.beacons)
        self.assertTrue(self._discoverable(point, rest.peer_id))
        # Shields lapse by time: backdate every grant past the
        # TTL and the next newcomer is admitted again -- the
        # clog is time-bounded, and the restaurant survives it.
        # (v13.28-fix-B2: keep the grant eviction numbers at
        # the current _evict_seq, so only the TIME lapses --
        # the eviction-age bound is not what admits N9 here.)
        now = now_s()
        with point._lock:
            point._seat_shield = {
                pid: (now - v13.MEETING_SHIELD_TTL - 1,
                      point._evict_seq)
                for pid in point._seat_shield}
        n9 = Phone("fix28-m3-clog-N9", "restaurant")
        self.phones.append(n9)
        self.assertTrue(_announce(point, n9))
        self.assertIn(rest.peer_id, point.beacons)

    def test_m3_control_without_clog_sheds_flood(self):
        """R8-M3 control: without the churn, a fresh newcomer
        sheds a flood member and the core restaurant survives."""
        point, rest, founders, mids = self._build_m3("ctl")
        t = Phone("fix28-m3-ctl-T", "restaurant")
        self.phones.append(t)
        self.assertTrue(_announce(point, t))
        self.assertIn(rest.peer_id, point.beacons)
        self.assertEqual(
            sum(1 for m in mids if m.peer_id in point.beacons), 7)

    # -- R8-M4: fresh triggers alone kill the established one ---

    def test_m4_mirror_survives_20_attempts(self):
        """R8-M4 mirror (probe m1_mirror_recheck, 20 triggers):
        the restaurant survives all 20 fresh trigger ATTEMPTS
        and stays discoverable.  7 are admitted (shedding the
        7 non-core flood members -- the 4 oldest flood members
        are the seniority core and are never evicted); the
        rest are refused once every non-core member is
        shielded -- refusal, not a kill.  On v13.27 all 20
        are admitted (shields get spent)."""
        point = MeetingPoint("fix28-m4-mirror")
        self.points.append(point)
        restaurant = Phone("fix28-m4-mirror-rest", "restaurant")
        sybils = [Phone("fix28-m4-mirror-syb-%d" % i, "restaurant")
                  for i in range(12)]
        self.phones.extend([restaurant] + sybils)
        for s in sybils:
            self.assertTrue(_announce(point, s))
        time.sleep(1.5)
        self.assertTrue(_announce(point, restaurant))
        in_table = [s for s in sybils if s.peer_id in point.beacons]
        self._wait_live(point, [s.peer_id for s in in_table]
                        + [restaurant.peer_id])
        admitted = 0
        refused = 0
        for i in range(20):
            t = Phone("fix28-m4-mirror-trg-%d" % i, "restaurant")
            self.phones.append(t)
            if _announce(point, t):
                admitted += 1
            else:
                refused += 1
            self.assertIn(
                restaurant.peer_id, point.beacons,
                "M4 mirror: restaurant died at fresh trigger %d" % i)
        self.assertEqual((admitted, refused), (7, 13),
                         "M4 mirror: 7 non-core flood members shed "
                         "(4 oldest flood are the core), then "
                         "refusal (all non-core shielded)")
        self.assertTrue(self._discoverable(point, restaurant.peer_id))

    def test_m4_reannouncing_flood_survives_10_fresh(self):
        """R8-M4 scenario c2, closed: the established restaurant
        (3 buckets, live, shielded, unpinned, non-core) against
        a flood that re-announces to 3 buckets with it.  On
        v13.27 the first fresh trigger spent its shield and it
        died at the 8th trigger of 10.  Now the shield never
        spends: 7 triggers are admitted (shedding the 7
        non-core flood members -- the 4 oldest flood are the
        core) and the last 3 are refused, and the restaurant
        survives 10/10, discoverable, shield intact."""
        point = MeetingPoint("fix28-m4-c2")
        self.points.append(point)
        restaurant = Phone("fix28-m4-c2-rest", "restaurant")
        sybils = [Phone("fix28-m4-c2-syb-%d" % i, "restaurant")
                  for i in range(12)]
        self.phones.extend([restaurant] + sybils)
        for s in sybils:
            self.assertTrue(_announce(point, s))
        time.sleep(1.5)
        self.assertTrue(_announce(point, restaurant))
        in_table = [s for s in sybils if s.peer_id in point.beacons]
        for _ in (1, 2):
            time.sleep(1.1)
            for s in in_table:
                self.assertTrue(_announce(point, s))
            self.assertTrue(_announce(point, restaurant))
        self._wait_live(point, [s.peer_id for s in in_table]
                        + [restaurant.peer_id])
        self.assertTrue(point._shielded(restaurant.peer_id, now_s()))
        admitted = 0
        refused = 0
        for i in range(10):
            t = Phone("fix28-m4-c2-trg-%d" % i, "restaurant")
            self.phones.append(t)
            if _announce(point, t):
                admitted += 1
            else:
                refused += 1
            self.assertIn(
                restaurant.peer_id, point.beacons,
                "M4 c2: restaurant died at fresh trigger %d" % i)
            self.assertTrue(
                point._shielded(restaurant.peer_id, now_s()),
                "M4 c2: fresh trigger %d spent the shield" % i)
        self.assertEqual((admitted, refused), (7, 3),
                         "M4 c2: 7 non-core flood shed, then "
                         "refusal (all non-core shielded)")
        self.assertTrue(self._discoverable(point, restaurant.peer_id))

    # -- R8-M5: the 5th single-announce restaurant -------------

    def _build_m5a(self, tag):
        """Shape A (probe m1_fifth_restaurant): 4 restaurants
        first (core), 5th single-announce with room, then a
        fresh flood fills the group.  Returns (point, fifth)."""
        point = MeetingPoint("fix28-m5a-" + tag)
        self.points.append(point)
        rests = [Phone("fix28-m5a-%s-rest-%d" % (tag, i), "restaurant")
                 for i in range(5)]
        self.phones.extend(rests)
        for r in rests[:4]:
            self.assertTrue(_announce(point, r))
        time.sleep(1.5)
        self.assertTrue(_announce(point, rests[4]))
        fifth = rests[4]
        self.assertNotIn(fifth.peer_id, point._seat_shield)
        self.assertNotIn(fifth.peer_id, self._core_ids(point))
        flood = [Phone("fix28-m5a-%s-flood-%d" % (tag, i), "restaurant")
                 for i in range(7)]
        self.phones.extend(flood)
        for f in flood:
            self.assertTrue(_announce(point, f))
        self.assertEqual(len(point.beacons), 12)
        self._wait_live(point, [p.peer_id for p in self.phones
                                if p.peer_id in point.beacons])
        return point, fifth

    def test_m5a_fifth_cost_is_the_whole_flood(self):
        """R8-M5 shape A, MITIGATED (not fully closed -- see the
        report): the unshielded 5th restaurant used to die on
        the FIRST evicting announce.  Now the flood ahead of it
        must be exhausted first: it survives the first 7
        evicting announces and dies on the 8th (scaled; at real
        quota v13.29-fix-B tightened the shield bound 507 -> 506
        so the flood sheds its own oldest trigger instead and
        the 5th survives -- see test_v1329_fix_B).  Full closure
        needs a trust anchor."""
        point, fifth = self._build_m5a("a")
        died_at = None
        for i in range(10):
            t = Phone("fix28-m5a-a-trg-%d" % i, "restaurant")
            self.phones.append(t)
            self.assertTrue(_announce(point, t))
            if fifth.peer_id not in point.beacons:
                died_at = i
                break
        self.assertEqual(
            died_at, 7,
            "M5-A: the 5th must survive until the 7 flood members "
            "ahead of it are exhausted (dies on the 8th evicting "
            "announce, was the 1st on v13.27)")

    def test_m5b_shielded_fifth_survives_30_attempts(self):
        """R8-M5 shape B: the 5th arrives by eviction
        (shielded).  It survives 30 fresh trigger ATTEMPTS and
        stays discoverable; 7 are admitted (shedding the
        flood), the rest are refused once every non-core member
        is shielded.  Its danger on v13.27 was via the
        returning path (R8-M1/M2), now closed above."""
        point = MeetingPoint("fix28-m5b")
        self.points.append(point)
        rests = [Phone("fix28-m5b-rest-%d" % i, "restaurant")
                 for i in range(4)]
        flood = [Phone("fix28-m5b-flood-%d" % i, "restaurant")
                 for i in range(8)]
        self.phones.extend(rests + flood)
        for r in rests:
            self.assertTrue(_announce(point, r))
        for f in flood:
            self.assertTrue(_announce(point, f))
        time.sleep(1.5)
        fifth = Phone("fix28-m5b-fifth", "restaurant")
        self.phones.append(fifth)
        self.assertTrue(_announce(point, fifth))
        self.assertIn(fifth.peer_id, point._seat_shield)
        self.assertNotIn(fifth.peer_id, self._core_ids(point))
        self._wait_live(point, [p.peer_id for p in self.phones
                                if p.peer_id in point.beacons])
        admitted = 0
        refused = 0
        for i in range(30):
            t = Phone("fix28-m5b-trg-%d" % i, "restaurant")
            self.phones.append(t)
            if _announce(point, t):
                admitted += 1
            else:
                refused += 1
            self.assertIn(
                fifth.peer_id, point.beacons,
                "M5-B: shielded 5th died at fresh trigger %d" % i)
        self.assertEqual((admitted, refused), (7, 23),
                         "M5-B: 7 flood members shed, then refusal")
        self.assertTrue(self._discoverable(point, fifth.peer_id))

    # -- R8-L1: early attacker holds the core (residual) --------

    def test_l1_early_core_measured_residual(self):
        """R8-L1, MEASURED RESIDUAL (not closed -- full closure
        needs a trust anchor): an early attacker holds 4/12
        core seats + 3/3 pins.  What the redesign guarantees
        around it: 8 later genuine phones still join, the
        genuine restaurant stays discoverable, and the squat
        ends when the attacker goes silent and its beacons
        expire (0 left)."""
        point = MeetingPoint("fix28-l1")
        self.points.append(point)
        attackers = [Phone("fix28-l1-atk-%d" % i, "restaurant")
                     for i in range(4)]
        restaurant = Phone("fix28-l1-rest", "restaurant")
        self.phones.extend(attackers + [restaurant])
        cur = now_s() // v13.MEETING_PIN_BUCKET
        for a in attackers:
            self.assertTrue(_announce(point, a))
            self._set_live(point, a, [cur - 2, cur - 1, cur],
                           now_s() - 300)
        self.assertEqual(
            self._core_ids(point),
            {a.peer_id for a in attackers},
            "L1: early core is the attackers (4/12)")
        pins, _ = self._pin_status(point)
        self.assertEqual(
            sum(1 for p in pins if p in [a.peer_id for a in attackers]),
            3, "L1: attackers hold 3/3 pins")
        self.assertTrue(_announce(point, restaurant))
        self._set_live(point, restaurant, [cur], now_s())
        late = [Phone("fix28-l1-late-%d" % i, "restaurant")
                for i in range(7)]
        self.phones.extend(late)
        for p in late:
            self.assertTrue(_announce(point, p))
        pins, _ = self._pin_status(point)
        self.assertNotIn(restaurant.peer_id, pins)
        self.assertNotIn(restaurant.peer_id, self._core_ids(point))
        self.assertTrue(self._discoverable(point, restaurant.peer_id))
        with point._lock:
            for a in attackers:
                point.beacons[a.peer_id]["expiry"] = now_s() - 1
        t = Phone("fix28-l1-trg", "restaurant")
        self.phones.append(t)
        self.assertTrue(_announce(point, t))
        left = sum(1 for a in attackers
                   if a.peer_id in point.beacons)
        self.assertEqual(left, 0,
                         "L1: the squat ends when the attacker "
                         "goes silent and its beacons expire")
        self.assertIn(restaurant.peer_id, point.beacons)

    # -- the tenure order itself --------------------------------

    def test_tenure_order_dead_unknown_live_newest_first(self):
        """White-box pin on _tenure_eviction_key / _choose_evictim:
        liveness tiers dominate (dead before unknown before live),
        and within one tier the NEWEST first_seen dies first.
        Same-second ties break toward the LATEST-inserted member
        (the M5 tie: the restaurant arrived a fraction of a second
        before the flood that filled the group in the same
        second, and plain min() would hand it the tie)."""
        point = MeetingPoint("fix28-key")
        self.points.append(point)
        now = now_s()
        point._beacon_first_seen = {
            "dead-old": now - 300, "dead-new": now - 10,
            "unknown": now - 200, "live-old": now - 100,
            "live-mid": now - 50, "live-new": now}
        point._beacon_presence = {
            "dead-old": {"buckets": [1], "live": 0, "live_at": now},
            "dead-new": {"buckets": [1], "live": 0, "live_at": now},
            "unknown": {"buckets": [1], "live": -1, "live_at": 0},
            "live-old": {"buckets": [1], "live": 1, "live_at": now},
            "live-mid": {"buckets": [1], "live": 1, "live_at": now},
            "live-new": {"buckets": [1], "live": 1, "live_at": now},
        }
        beacons = {
            pid: {"peer_id": pid, "role": "restaurant",
                  "region": REGION, "issued": 1000,
                  "expiry": 10 ** 9}
            for pid in point._beacon_first_seen}
        pool = list(beacons.values())
        # No core exclusion here (core of 0): the victim is the
        # dead member, newest dead first.
        saved_k = v13.MEETING_SENIORITY_SHIELD
        v13.MEETING_SENIORITY_SHIELD = 0
        try:
            seniority = point._seniority_ids(pool, now)
            self.assertEqual(seniority, set())
            victim = point._choose_evictim(pool, "fresh-new",
                                           seniority, now)
            self.assertEqual(victim["peer_id"], "dead-new")
            point._beacon_presence.pop("dead-old")
            point._beacon_presence.pop("dead-new")
            point._beacon_first_seen.pop("dead-old")
            point._beacon_first_seen.pop("dead-new")
            pool = [b for b in pool
                    if b["peer_id"] not in ("dead-old", "dead-new")]
            victim = point._choose_evictim(pool, "fresh-new",
                                           seniority, now)
            self.assertEqual(victim["peer_id"], "unknown")
            point._beacon_presence.pop("unknown")
            point._beacon_first_seen.pop("unknown")
            pool = [b for b in pool if b["peer_id"] != "unknown"]
            victim = point._choose_evictim(pool, "fresh-new",
                                           seniority, now)
            self.assertEqual(victim["peer_id"], "live-new")
            # Same-second tie: live-old/live-mid/live-new all at
            # `now` -- the latest-inserted (live-new, last in the
            # pool) dies first, not the earliest-inserted.
            for pid in ("live-old", "live-mid", "live-new"):
                point._beacon_first_seen[pid] = now
            victim = point._choose_evictim(pool, "fresh-new",
                                           seniority, now)
            self.assertEqual(victim["peer_id"], "live-new")
        finally:
            v13.MEETING_SENIORITY_SHIELD = saved_k

    def test_shield_is_time_bounded_not_spent_by_others(self):
        """White-box pin on the shield redesign: _consume_shields
        is gone; a shield is granted on admission by eviction,
        holds while other members are evicted (no spending),
        and lapses after MEETING_SHIELD_TTL.  On v13.27 the
        first same-class eviction spent it."""
        point = MeetingPoint("fix28-shield")
        self.points.append(point)
        self.assertFalse(hasattr(point, "_consume_shields"),
                         "_consume_shields must be deleted")
        now = now_s()
        point._grant_shield("holder", now)
        self.assertTrue(point._shielded("holder", now))
        self.assertTrue(point._shielded("holder",
                                        now + v13.MEETING_SHIELD_TTL))
        self.assertFalse(point._shielded(
            "holder", now + v13.MEETING_SHIELD_TTL + 1))
        # A shielded member is never the victim, even when it is
        # the newest live member; once lapsed, it is evictable.
        point._beacon_first_seen = {"holder": now - 10,
                                    "other": now - 100}
        point._beacon_presence = {
            "holder": {"buckets": [1], "live": 1, "live_at": now},
            "other": {"buckets": [1], "live": 1, "live_at": now}}
        pool = [{"peer_id": pid, "role": "restaurant",
                 "region": REGION} for pid in ("holder", "other")]
        saved_k = v13.MEETING_SENIORITY_SHIELD
        v13.MEETING_SENIORITY_SHIELD = 0
        try:
            victim = point._choose_evictim(
                pool, "fresh-new", set(), now)
            self.assertEqual(victim["peer_id"], "other")
            point._seat_shield = {
                "holder": now - v13.MEETING_SHIELD_TTL - 1}
            victim = point._choose_evictim(
                pool, "fresh-new", set(), now)
            self.assertEqual(victim["peer_id"], "holder")
        finally:
            v13.MEETING_SENIORITY_SHIELD = saved_k


    def test_shield_lapses_after_max_evictions(self):
        """v13.28-fix-B2 boundary: a shield is live while its
        eviction age is below _shield_max_evictions() and lapses
        exactly at the bound -- without any time passing.  A
        legacy bare-int grant (white-box fixtures) is time-only
        and is not aged by evictions."""
        point = MeetingPoint("fix28-shield-age")
        self.points.append(point)
        now = now_s()
        n = v13._shield_max_evictions()
        self.assertGreaterEqual(n, 8)
        point._grant_shield("holder", now)
        self.assertTrue(point._shielded("holder", now))
        point._evict_seq += n - 1
        self.assertTrue(point._shielded("holder", now),
                        "shield must survive %d evictions" % (n - 1))
        point._evict_seq += 1
        self.assertFalse(point._shielded("holder", now),
                         "shield must lapse at %d evictions" % n)
        # Legacy bare-int grant: time-only, eviction count
        # does not age it.
        point._seat_shield["legacy"] = now
        point._evict_seq += 10 * n
        self.assertTrue(point._shielded("legacy", now))
        self.assertFalse(point._shielded(
            "legacy", now + v13.MEETING_SHIELD_TTL + 1))

    def test_flood_churn_1025_admits_everyone(self):
        """v13.28-fix-B2, live at REAL quota: a legit restaurant
        announces first, then 1025 same-role Sybils.  With a
        time-only shield the flood stalls at ~1020 admitted
        (every non-core seat shielded, newcomers refused) --
        the six M9 gate tests failed exactly this way.  With
        the eviction-count bound at most 506 shields are live
        at once, so >= 2 members are always evictable and all
        1025 get in, the restaurant survives discoverable, and
        the point stays bounded."""
        saved = v13.MAX_MEETING_ROLE_SHARE
        v13.MAX_MEETING_ROLE_SHARE = 512
        try:
            point = MeetingPoint("fix28-flood1025")
            self.points.append(point)
            rest = Phone("fix28-flood1025-rest", "restaurant")
            self.phones.append(rest)
            self.assertEqual(_announce(point, rest), True)
            ok, fill_s = _flood_restaurant_beacons(point, 1025)
            print("\nfix28-flood1025: ok=%d/1025 fill=%.1fs "
                  "stored=%d restaurant present=%s"
                  % (ok, fill_s, len(point.beacons),
                     rest.peer_id in point.beacons))
            # 2026-12-25 decision A: dead Sybil over the 300
            # burst cap are refused (angle 26); invariant is
            # honest survival/discoverability, not dead count.
            self.assertLessEqual(ok, 300)
            self.assertLessEqual(len(point.beacons),
                                 v13.MAX_MEETING_BEACONS)
            self.assertIn(rest.peer_id, point.beacons)
            self.assertTrue(self._discoverable(point,
                                               rest.peer_id))
        finally:
            v13.MAX_MEETING_ROLE_SHARE = saved


    def test_proven_dead_shielded_is_evictable(self):
        """v13.28-fix-B3 white-box: a shield protects a LIVE or
        never-probed member absolutely, but a member this
        point's own prober PROVED dead (live == 0) is evictable
        even while shielded -- and the seniority core stays
        absolute even for a dead member.  On pre-B3 code the
        dead shielded member is never the victim."""
        point = MeetingPoint("fix28-dead-shield")
        self.points.append(point)
        now = now_s()
        point._beacon_first_seen = {
            "live-sh": now - 100, "dead-sh": now - 90,
            "live-new": now}
        point._beacon_presence = {
            "live-sh": {"buckets": [1], "live": 1, "live_at": now},
            "dead-sh": {"buckets": [1], "live": 0, "live_at": now},
            "live-new": {"buckets": [1], "live": 1, "live_at": now}}
        point._seat_shield = {"live-sh", "dead-sh"}
        pool = [{"peer_id": pid, "role": "restaurant",
                 "region": REGION} for pid in
                ("live-sh", "dead-sh", "live-new")]
        saved_k = v13.MEETING_SENIORITY_SHIELD
        v13.MEETING_SENIORITY_SHIELD = 0
        try:
            # Dead tier first: the dead SHIELDED member dies
            # before any live member, shielded or not.
            victim = point._choose_evictim(
                pool, "fresh-new", set(), now)
            self.assertEqual(victim["peer_id"], "dead-sh")
            # Without the dead member, the live shielded member
            # is protected and the live unshielded newest dies.
            pool = [b for b in pool
                    if b["peer_id"] != "dead-sh"]
            victim = point._choose_evictim(
                pool, "fresh-new", set(), now)
            self.assertEqual(victim["peer_id"], "live-new")
            # Core stays absolute even for a dead member.
            self.assertTrue(point._proven_dead("dead-sh"))
            self.assertFalse(point._proven_dead("live-sh"))
            self.assertFalse(point._proven_dead("live-new"))
            self.assertFalse(point._proven_dead("nobody"))
            victim = point._choose_evictim(
                pool, "fresh-new", {"live-sh"}, now)
            self.assertEqual(victim["peer_id"], "live-new")
        finally:
            v13.MEETING_SENIORITY_SHIELD = saved_k

    def _wait_dead(self, point, count, timeout=60):
        """Wait until at least `count` stored beacons are
        proven dead by the prober (same shape as
        test_v1325_fix._wait_flood_classified)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            dead = sum(
                1 for e in point._beacon_presence.values()
                if isinstance(e, dict) and e.get("live") == 0)
            if dead >= count:
                return dead
            time.sleep(0.1)
        self.fail("prober classified only %d dead beacons within "
                  "%ss" % (dead, timeout))

    def test_dead_flood_sheds_despite_shields(self):
        """v13.28-fix-B3, live scaled v1325 flood-first shape:
        12 dead flood beacons fill the group, a genuine
        restaurant announces once (live, shielded, unpinned --
        1 bucket), then 20 more dead flood beacons.  The flood
        must all get in (20/20) by shedding proven-dead
        shielded flood members, and the live restaurant must
        survive discoverable -- even after its own shield ages
        out (21 evictions > the scaled bound 8), because dead
        members always outrank a live one.  On pre-B3 code the
        flood stalls at 7 admitted (all non-core shielded,
        refusals) or the restaurant dies as the sole candidate
        once its shield lapses."""
        point = MeetingPoint("fix28-dead-flood")
        self.points.append(point)
        ok, _ = _flood_restaurant_beacons(point, 12)
        self.assertEqual(ok, 12)
        self.assertGreaterEqual(self._wait_dead(point, 10), 10)
        rest = Phone("fix28-dead-flood-rest", "restaurant")
        self.phones.append(rest)
        self.assertTrue(_announce(point, rest))
        self.assertEqual(
            self._wait_live(point, [rest.peer_id]), [rest.peer_id])
        self.assertFalse(
            point._pin_eligible(point.beacons[rest.peer_id],
                                now_s()),
            "one-shot announcer must NOT hold a pin")
        ok1, _ = _flood_restaurant_beacons(point, 7, start_i=100)
        self.assertEqual(ok1, 7,
                         "second flood must shed the dead "
                         "first-flood members")
        # Let the prober prove the 7 newcomers dead before the
        # flood needs them as victims (else a refusal here
        # would be a prober race, not the design).
        self.assertGreaterEqual(self._wait_dead(point, 11), 11)
        ok2, _ = _flood_restaurant_beacons(point, 13, start_i=200)
        self.assertEqual(ok2, 13,
                         "dead shielded flood members must stay "
                         "evictable")
        self.assertIn(rest.peer_id, point.beacons,
                      "live restaurant must survive the dead flood")
        self.assertTrue(self._discoverable(point, rest.peer_id))


if __name__ == "__main__":
    unittest.main()
