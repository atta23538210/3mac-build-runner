#!/usr/bin/env python3
"""Regression tests for v13.29 fix group B (attack round 10,
attack-9 angles 2 / 4 / M5 residual).

 1. Lookup offset (angle 2, medium): the lookup window was a shared
    deterministic rotation (+64/lookup), so an attacker calibrated
    the phase with 2-7 lookups and forced the NEXT (honest) lookup
    into a miss window while the restaurant was still in the table
    (5/5 honest misses, live).  Now every lookup draws a fresh
    window: the 8 most senior beacons are always visible and the
    rest is a fresh SystemRandom sample, so no sequence of lookups
    reveals the next window.
 2. Rehydration evicts another customer (angle 4, medium):
    _rehydrate_on_duplicate appended then ran the plain fair trim,
    so under fragmented retention one Sybil replay evicted a legit
    order (legit-0..3, 4/4, live).  Now the rehydration trim sheds
    ONLY the re-presenter's own share.
 3. Fifth-restaurant eviction (M5 residual, low): the unshielded
    5th died on trigger 508 (attack 9, live) because the shield
    bound of 507 left exactly one evictable member -- the
    established endpoint itself.  The bound is now 506, so the
    flood sheds its own oldest trigger instead.

Run against the copy under test:
    cd v13.29-work-B && python3 -m unittest -v test_v1329_fix_B
Run the same file against the pristine copy (proves the tests fail
pre-fix -- lookup calibration, scaled replays, M5 trigger count):
    cd v13.29-work-B && V13_DIR=../v13.29-work \
        python3 -m unittest -v test_v1329_fix_B
"""
import copy
import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.environ.get(
    "V13_DIR", os.path.dirname(os.path.abspath(__file__))))

import v13
from test_v13 import ORDER, make_world
from v13 import KeyPair, MeetingPoint, Phone, make_beacon


class StubPhone:
    """Minimal phone-like object for minting beacons cheaply."""

    def __init__(self, i, role="restaurant", port_base=40000):
        self.key = KeyPair()
        self.peer_id = self.key.key_id
        self.label = "stub-%d" % i
        self.role = role
        self.addr = ("127.0.0.1", port_base + i)
        self._lock = threading.Lock()
        self._beacon_seq = 0


def _announce(point, stub, region="r1"):
    reply = point._handle(
        {"cmd": "announce", "proto": v13.PROTOCOL_VERSION,
         "beacon": make_beacon(stub, region)})
    assert reply.get("ok") is True, reply
    return reply


def _lookup(point, region="r1"):
    reply = point._handle(
        {"cmd": "lookup", "proto": v13.PROTOCOL_VERSION,
         "region": region})
    assert "beacons" in reply, reply
    return reply["beacons"]


def _fill_512(point):
    """Attack-9 probe-2 shape: 4 elders, restaurant 5th, then a
    507-beacon flood fills the (restaurant, r1) group to 512.
    Returns (elders, restaurant, flood) stubs.  The prober is
    frozen and every verdict forced proven-live, so the shape
    measures the eviction/count mechanism only -- no prober
    noise (a live prober marks stub addrs dead and the flood
    then sheds its own dead first, which hides the boundary)."""
    elders = [StubPhone(i, port_base=40000) for i in range(4)]
    for s in elders:
        _announce(point, s)
    rest = StubPhone(4, port_base=40000)
    _announce(point, rest)
    # 2026-12-25 decision A: white-box seed -- the 5 elders/rest
    # are an established group older than the newcomer burst
    # window, so filling to 512 measures lookup/eviction, not
    # dead-Sybil admission over the 300 burst cap (angle 26).
    point._newcomer_admissions.pop(("restaurant", "r1"), None)
    flood = [StubPhone(10 + i, port_base=40100) for i in range(507)]
    for s in flood:
        _announce(point, s)
    assert len(point.beacons) == 512, len(point.beacons)
    point._probe_stop.set()
    try:
        point._probe_thread.join(timeout=5)
    except Exception:
        pass
    now = v13.now_s()
    with point._lock:
        for pid in list(point.beacons):
            e = point._beacon_presence.get(pid)
            if isinstance(e, dict):
                e["live"] = 1
                e["live_at"] = now
            else:
                point._beacon_presence[pid] = {
                    "live": 1, "live_at": now,
                    "buckets": [now // 60]}
    return elders, rest, flood


# ------------------------------------------------------------------ angle 2
class LookupOffsetTest(unittest.TestCase):
    def test_senior_anchor_always_visible(self):
        """The 8 most senior beacons are in EVERY lookup reply,
        whatever the flood: the 5th restaurant can never be
        hidden by offset manipulation."""
        point = MeetingPoint("fix29-off-anchor")
        try:
            elders, rest, flood = _fill_512(point)
            oldest8 = [s.peer_id for s in elders] \
                + [rest.peer_id] + [s.peer_id for s in flood[:3]]
            self.assertEqual(len(oldest8), 8)
            for _ in range(30):
                got = {b["peer_id"] for b in _lookup(point)}
                self.assertEqual(len(got), 128)
                for pid in oldest8:
                    self.assertIn(pid, got,
                                  "senior beacon missing from window")
        finally:
            point.stop()

    def test_calibration_cannot_force_honest_miss(self):
        """The probe-2 calibration loop (lookups until hit then
        miss, then one honest lookup), 5 cycles: the honest
        lookup finds the restaurant every time.  Pre-fix the
        honest lookup missed 5/5 while the restaurant was in
        the table."""
        point = MeetingPoint("fix29-off-calib")
        try:
            elders, rest, flood = _fill_512(point)

            def present(beacons):
                return any(b["peer_id"] == rest.peer_id
                           for b in beacons)
            for cyc in range(5):
                n = 0
                seen_hit = False
                while True:  # calibrate: hit then miss
                    p = present(_lookup(point))
                    n += 1
                    if p:
                        seen_hit = True
                    elif seen_hit:
                        break
                    if n > 20:
                        break
                honest = _lookup(point)
                self.assertTrue(present(honest),
                                "cycle %d: honest lookup missed the "
                                "restaurant after %d attacker lookups"
                                % (cyc, n))
                self.assertIn(rest.peer_id, point.beacons)
        finally:
            point.stop()

    def test_late_member_still_found_over_repeated_lookups(self):
        """The random remainder still converges: the NEWEST flood
        member (no seniority anchor) surfaces within 60 repeated
        lookups.  Expected hits ~14; P(0 in 60) ~ 2e-7."""
        point = MeetingPoint("fix29-off-late")
        try:
            elders, rest, flood = _fill_512(point)
            late = flood[-1].peer_id
            found = False
            for _ in range(60):
                if any(b["peer_id"] == late for b in _lookup(point)):
                    found = True
                    break
            self.assertTrue(found, "late member never surfaced in "
                                   "60 lookups")
        finally:
            point.stop()


# ------------------------------------------------------------------ angle 4
class RehydrateTrimTest(unittest.TestCase):
    def _restaurant(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        rest = Phone("restaurant-trim", "restaurant",
                     state_path=os.path.join(tmp.name, "rest.json"))
        self.addCleanup(rest.stop)
        return rest

    def test_trim_plain_still_evicts_oldest_tied(self):
        """Real-scale trim check (probe4): 256 distinct customers
        + 1 appended attacker, plain trim 257 -> 256 evicting
        the oldest tied order (s-0), attacker stays visible."""
        rest = self._restaurant()
        rest.orders_received = [
            {"client_request_id": "s-%d" % i} for i in range(256)]
        rest._orders_customer = ["cust-%d" % i for i in range(256)]
        rest.orders_received.append({"client_request_id": "atk-0"})
        rest._orders_customer.append("atk")
        rest._trim_orders_received()
        self.assertEqual(len(rest.orders_received), 256)
        crids = {o["client_request_id"] for o in rest.orders_received}
        self.assertIn("atk-0", crids)
        self.assertNotIn("s-0", crids)

    def test_trim_only_customer_sheds_presenter_only(self):
        """Restricted trim evicts the presenter's oldest and
        touches nobody else; a presenter holding nothing stops
        the trim instead of shedding someone else's order."""
        rest = self._restaurant()
        rest.orders_received = [
            {"client_request_id": "a-%d" % i} for i in range(9)] + [
            {"client_request_id": "b-%d" % i} for i in range(8)]
        rest._orders_customer = ["A"] * 9 + ["B"] * 8
        saved = v13.MAX_ORDERS_RETAINED
        v13.MAX_ORDERS_RETAINED = 16
        try:
            rest._trim_orders_received(only_customer="B")
        finally:
            v13.MAX_ORDERS_RETAINED = saved
        self.assertEqual(len(rest.orders_received), 16)
        crids = [o["client_request_id"] for o in rest.orders_received]
        self.assertEqual(crids.count("a-0"), 1)
        self.assertNotIn("b-0", crids)
        self.assertEqual(
            sorted(c for c in crids if c.startswith("a-")),
            ["a-%d" % i for i in range(9)])
        # presenter holds nothing while the list is over cap:
        # the trim stops instead of shedding someone else's order
        rest.orders_received.append({"client_request_id": "a-9"})
        rest._orders_customer.append("A")
        self.assertEqual(len(rest.orders_received), 17)
        v13.MAX_ORDERS_RETAINED = 16
        try:
            rest._trim_orders_received(only_customer="C")
        finally:
            v13.MAX_ORDERS_RETAINED = saved
        self.assertEqual(len(rest.orders_received), 17)
        crids = [o["client_request_id"] for o in rest.orders_received]
        self.assertIn("a-9", crids)
        self.assertEqual(
            sorted(c for c in crids if c.startswith("b-")),
            ["b-%d" % i for i in range(1, 8)])

    def test_trim_only_customer_sheds_own_appended_when_alone(self):
        """Fragmented retention: 16 legit singles + the
        presenter's just-appended order (its only order).  The
        restricted trim sheds the appended order itself --
        legit lose nothing."""
        rest = self._restaurant()
        rest.orders_received = [
            {"client_request_id": "legit-%d" % i} for i in range(16)]
        rest._orders_customer = ["cust-%d" % i for i in range(16)]
        rest.orders_received.append({"client_request_id": "atk-0"})
        rest._orders_customer.append("atk")
        saved = v13.MAX_ORDERS_RETAINED
        v13.MAX_ORDERS_RETAINED = 16
        try:
            rest._trim_orders_received(only_customer="atk")
        finally:
            v13.MAX_ORDERS_RETAINED = saved
        self.assertEqual(len(rest.orders_received), 16)
        crids = {o["client_request_id"] for o in rest.orders_received}
        self.assertNotIn("atk-0", crids)
        self.assertEqual(
            sorted(c for c in crids if c.startswith("legit-")),
            sorted("legit-%d" % i for i in range(16)))

    def test_rehydrate_real_scale_sheds_only_presenter(self):
        """Real-scale (256) cross-eviction check with live accept
        + synthetic fillers: A holds 128 (target + 127 fillers),
        B holds 128.  Plain trim evicts the target (A oldest);
        re-presenting it rehydrates it by shedding A's oldest
        filler -- B loses nothing."""
        tmp = tempfile.TemporaryDirectory()
        points, extra = [], []
        try:
            points, restaurant, peers, customer, rest_b, peer_bs = \
                make_world(n_peers=4, outbox=os.path.join(
                    tmp.name, "outbox.jsonl"))
            extra = [restaurant, customer, *peers]
            cust2 = Phone("customer-2", "customer",
                          outbox_path=os.path.join(tmp.name, "outbox2.jsonl"),
                          state_path=os.path.join(tmp.name, "customer2.json"))
            extra.append(cust2)
            for ph in [restaurant, customer, cust2, *peers]:
                ph.announce(points, "beni-suef")
            o = copy.deepcopy(ORDER)
            o["client_request_id"] = "c9-b4-target"
            prep = customer.prepare(o, rest_b, peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            rec = customer.confirm(prep, o)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
            done = customer.propagate(rec)
            self.assertEqual(done["state"], "ACCEPTED", done)
            order1 = next(od for od in restaurant.orders_received
                          if od.get("client_request_id")
                          == "c9-b4-target")
            a_pub = customer.key.pub_b64
            b_pub = cust2.key.pub_b64
            for i in range(127):
                f = copy.deepcopy(order1)
                f["client_request_id"] = "c9-b4-a%03d" % i
                restaurant.orders_received.append(f)
                restaurant._orders_customer.append(a_pub)
            for i in range(128):
                f = copy.deepcopy(order1)
                f["client_request_id"] = "c9-b4-b%03d" % i
                restaurant.orders_received.append(f)
                restaurant._orders_customer.append(b_pub)
            self.assertEqual(len(restaurant.orders_received), 256)
            # one more A filler tips the list to 257; plain trim
            # evicts the plurality holder's oldest: the target
            f = copy.deepcopy(order1)
            f["client_request_id"] = "c9-b4-a127"
            restaurant.orders_received.append(f)
            restaurant._orders_customer.append(a_pub)
            restaurant._trim_orders_received()
            self.assertEqual(len(restaurant.orders_received), 256)
            crids = [od.get("client_request_id") for od in
                     restaurant.orders_received]
            self.assertNotIn("c9-b4-target", crids)
            self.assertEqual(
                sum(c.startswith("c9-b4-b") for c in crids), 128)
            restaurant._save_state()
            r2 = customer.propagate(copy.deepcopy(rec), retries=1,
                                    backoff=0.05)
            self.assertEqual(r2.get("state"), "ACCEPTED", r2)
            self.assertEqual(r2["accept"]["ts"], done["accept"]["ts"])
            crids2 = [od.get("client_request_id") for od in
                      restaurant.orders_received]
            print("\n[B4 real-scale orders=%d target_back=%s "
                  "b_fillers=%d a_fillers=%d]"
                  % (len(restaurant.orders_received),
                     "c9-b4-target" in crids2,
                     sum(c.startswith("c9-b4-b") for c in crids2),
                     sum(c.startswith("c9-b4-a") for c in crids2)),
                  flush=True)
            self.assertIn("c9-b4-target", crids2)
            self.assertEqual(crids2.count("c9-b4-target"), 1)
            self.assertEqual(len(restaurant.orders_received), 256)
            self.assertEqual(
                sum(c.startswith("c9-b4-b") for c in crids2), 128,
                "rehydration must not evict B's orders")
            self.assertEqual(
                sum(c.startswith("c9-b4-a") for c in crids2), 127)
        finally:
            for p in points:
                try:
                    p.stop()
                except Exception:
                    pass
            for ph in extra:
                try:
                    ph.stop()
                except Exception:
                    pass
            tmp.cleanup()

    def test_rehydrate_scaled_live_legit_lose_nothing(self):
        """Probe-4 scaled shape, live: MAX_ORDERS_RETAINED 16,
        4 attacker keys x 1 order, then 16 legit singles fill
        retention (attackers evicted).  Each attacker
        re-presents its stockpiled record: legit lose 0, and
        the replays revive nothing (each sheds its own
        just-appended order).  Pre-fix: legit-0..3 evicted 4/4."""
        saved = v13.MAX_ORDERS_RETAINED
        v13.MAX_ORDERS_RETAINED = 16
        tmp = tempfile.TemporaryDirectory()
        points, extra = [], []
        try:
            points, restaurant, peers, customer, rest_b, peer_bs = \
                make_world(n_peers=4, outbox=os.path.join(
                    tmp.name, "outbox.jsonl"))
            extra = [restaurant, customer, *peers]
            customers = [customer]
            for i in range(1, 20):
                c = Phone("customer-%d" % i, "customer",
                          outbox_path=os.path.join(
                              tmp.name, "outbox-%d.jsonl" % i),
                          state_path=os.path.join(
                              tmp.name, "customer-%d.json" % i))
                customers.append(c)
                extra.append(c)
            for ph in extra:
                ph.announce(points, "beni-suef")
            beacons = customer.discover(points, "beni-suef")
            rest_b = next(b for b in beacons
                          if b["role"] == "restaurant")
            peer_bs = [b for b in beacons if b["role"] == "peer"]

            def flow(cust, crid):
                o = copy.deepcopy(ORDER)
                o["restaurant"] = restaurant.peer_id
                o["client_request_id"] = crid
                prep = cust.prepare(o, rest_b, peer_bs)
                self.assertEqual(prep["state"], "PREPARED",
                                 (crid, prep))
                rec = cust.confirm(prep, o)
                self.assertEqual(rec["state"], "CONFIRMED_LOCAL",
                                 (crid, rec))
                done = cust.propagate(rec)
                self.assertEqual(done["state"], "ACCEPTED",
                                 (crid, done))
                return rec, done

            atk, legit = customers[:4], customers[4:]
            recs, ts = {}, {}
            for i, c in enumerate(atk):
                rec, done = flow(c, "atk-%d" % i)
                recs["atk-%d" % i] = rec
                ts["atk-%d" % i] = done["accept"]["ts"]
            for i, c in enumerate(legit):
                flow(c, "legit-%d" % i)
            vis = [o.get("client_request_id") for o in
                   restaurant.orders_received]
            self.assertEqual(len(vis), 16)
            self.assertTrue(all(v.startswith("legit-") for v in vis))
            cross = 0
            revived = 0
            for i in range(4):
                crid = "atk-%d" % i
                before = {o.get("client_request_id") for o in
                          restaurant.orders_received}
                done = atk[i].propagate(copy.deepcopy(recs[crid]))
                after = {o.get("client_request_id") for o in
                         restaurant.orders_received}
                self.assertEqual(done["state"], "ACCEPTED", done)
                self.assertEqual(done["accept"]["ts"], ts[crid])
                evicted = before - after
                cross += sum(e.startswith("legit-") for e in evicted)
                revived += 1 if crid in after else 0
            print("\n[B4 scaled cross_evicted_legit=%d revived=%d/4 "
                  "final_visible=%d]"
                  % (cross, revived,
                     len(restaurant.orders_received)), flush=True)
            self.assertEqual(cross, 0,
                             "rehydration evicted legit orders")
            self.assertEqual(revived, 0,
                             "replay must not revive by shedding a "
                             "legit order; it sheds its own order")
            final = sorted(o.get("client_request_id") for o in
                           restaurant.orders_received)
            self.assertEqual(final, sorted("legit-%d" % i
                                           for i in range(16)))
        finally:
            v13.MAX_ORDERS_RETAINED = saved
            for p in points:
                try:
                    p.stop()
                except Exception:
                    pass
            for ph in extra:
                try:
                    ph.stop()
                except Exception:
                    pass
            tmp.cleanup()


# ------------------------------------------------------------------ M5
class ShieldBoundTest(unittest.TestCase):
    def test_shield_max_evictions_is_506(self):
        """The bound tightened 507 -> 506 at real quota (two
        fewer than the non-core seats, so >= 2 members are
        always evictable); the floor of 8 is unchanged, so a
        scaled quota still sees 8."""
        self.assertEqual(v13._shield_max_evictions(), 506)
        saved = v13.MAX_MEETING_ROLE_SHARE
        v13.MAX_MEETING_ROLE_SHARE = 12
        try:
            self.assertEqual(v13._shield_max_evictions(), 8)
        finally:
            v13.MAX_MEETING_ROLE_SHARE = saved

    def test_m5_fifth_survives_560_triggers_all_live(self):
        """Frozen-diag shape, live _handle path: 512 beacons all
        proven-live, then 560 fresh trigger announces.  Pre-fix
        (bound 507) the 5th restaurant died on trigger ~506-508
        (attack 9: 508; frozen diag on pristine: 506).  With
        bound 506 the oldest trigger's shield lapses one
        eviction earlier, so the flood sheds its own oldest
        trigger instead: the 5th survives all 560, every
        trigger is admitted (M9: no stall), and the core holds."""
        point = MeetingPoint("fix29-m5")
        try:
            elders, rest, flood = _fill_512(point)
            self.assertEqual(point._evict_seq, 0)
            admitted = 0
            for i in range(560):
                t = StubPhone(1000 + i, port_base=41000)
                reply = point._handle(
                    {"cmd": "announce", "proto": v13.PROTOCOL_VERSION,
                     "beacon": make_beacon(t, "r1")})
                if reply.get("ok") is True:
                    admitted += 1
                self.assertIn(rest.peer_id, point.beacons,
                              "5th restaurant died at trigger %d" % i)
            print("\n[B4 M5 admitted=%d/560 evict_seq=%d table=%d "
                  "elders=%d]"
                  % (admitted, point._evict_seq, len(point.beacons),
                     sum(1 for s in elders
                         if s.peer_id in point.beacons)), flush=True)
            self.assertEqual(admitted, 560,
                             "trigger flood must not stall (M9)")
            self.assertEqual(point._evict_seq, 560)
            self.assertEqual(len(point.beacons), 512)
            self.assertEqual(
                sum(1 for s in elders if s.peer_id in point.beacons),
                4)
        finally:
            point.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
