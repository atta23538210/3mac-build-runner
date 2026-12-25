#!/usr/bin/env python3
"""v13.27 fix-C regressions (round-8 R7-M3): forward clock jumps must
not brick phones that announced while jumped.

- test_jump_*: FAIL on v13.27-work (all phones corrupt after reload),
  PASS on the fixed tree (clean reload, executed/orders preserved,
  fresh order still ACCEPTED, duplicate stays duplicate).
- test_absurd_*: GUARD tests -- they PASS on both trees (an absurd
  value must still fail closed); they pin the fail-closed side of the
  widened horizon bounds, i.e. they would FAIL if the fix had opened
  the bounds instead of widening them to the 7-day commit horizon.
  The horizon-edge halves (exactly at the bound) load clean, proving
  the bound itself -- not some other check -- decides.
- test_jump_900_*: D11b behaviour unchanged (+900s stays clean).

Run: python3 -m unittest -v test_v1327_fix_C"""
import copy
import hashlib
import hmac
import json
import os
import tempfile
import unittest

from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, MAX_TTL, KeyPair, Phone, canonical,
                 now_s, _subkey)


class FakeClock:
    """Shift v13.now_s forward by `off` seconds (jump), restore after."""

    def __init__(self, off):
        self.off = off
        self.real = None

    def __enter__(self):
        import v13
        self.real = v13.now_s
        real = self.real
        v13.now_s = lambda: real() + self.off
        return self

    def __exit__(self, *a):
        import v13
        v13.now_s = self.real
        return False


def order(crid):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    return o


class JumpRecoveryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        self.points = []
        self.extra = []

    def tearDown(self):
        for p in self.points:
            try:
                p.stop()
            except Exception:
                pass
        for ph in self.extra:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def _world_under_jump(self, jump, crid):
        """Full order flow under FakeClock(+jump); return the world."""
        with FakeClock(jump):
            points, restaurant, peers, customer, rest_b, peer_bs = \
                make_world(outbox=self.outbox)
            o = order(crid)
            prep = customer.prepare(o, rest_b, peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            rec = customer.confirm(prep, o)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
            done = customer.propagate(rec)
            self.assertEqual(done["state"], "ACCEPTED", done)
            self.assertEqual(len(restaurant._executed), 1)
            self.assertEqual(len(restaurant.orders_received), 1)
        self.points = points
        world = {"points": points, "restaurant": restaurant,
                 "peers": peers, "customer": customer,
                 "prep": prep, "rec": rec, "order": o}
        return world

    def _reload_all(self, world, tag):
        """Stop the phones, reload each at real time, same files+keys."""
        phones = [("restaurant", world["restaurant"], "restaurant"),
                  ("customer", world["customer"], "customer")] + \
                 [(f"peer-{i}", p, "peer")
                  for i, p in enumerate(world["peers"])]
        for _n, ph, _r in phones:
            ph.stop()
        revived = {}
        for name, ph, role in phones:
            r = Phone(f"c27-{tag}-{name}", role,
                      state_path=ph.state_path, key=ph.key)
            self.extra.append(r)
            revived[name] = r
        return revived

    def _assert_jump_recovers(self, jump, tag):
        world = self._world_under_jump(jump, "c27-%s" % tag)
        revived = self._reload_all(world, tag)
        for name, r in revived.items():
            self.assertFalse(r._state_corrupt,
                             "%s corrupt after +%ds jump" % (name, jump))
        rest = revived["restaurant"]
        # No amnesia: the jumped order's dedupe + order survive.
        self.assertEqual(len(rest._executed), 1)
        self.assertEqual(len(rest.orders_received), 1)
        # The revived world still works end to end at real time.
        for r in revived.values():
            r.announce(self.points, "beni-suef")
        cust = revived["customer"]
        bs = cust.discover(self.points, "beni-suef")
        rb = next((b for b in bs if b["role"] == "restaurant"), None)
        pb = [b for b in bs if b["role"] == "peer"]
        self.assertIsNotNone(rb)
        self.assertGreaterEqual(len(pb), 2)
        o2 = order("c27-%s-fresh" % tag)
        prep2 = cust.prepare(o2, rb, pb)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = cust.confirm(prep2, o2)
        done2 = cust.propagate(rec2)
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        self.assertEqual(len(rest.orders_received), 2)
        # Re-propagating the jumped order must not execute twice.
        cust.propagate(world["rec"])
        self.assertEqual(len(rest.orders_received), 2)
        self.assertEqual(len(rest._executed), 2)

    def test_jump_1500_beacon_reloads_clean_orders_preserved(self):
        # R7-M3 core: +1500s bricked every phone on v13.27.
        self._assert_jump_recovers(1500, "j1500")

    def test_jump_3600_beacon_reloads_clean(self):
        self._assert_jump_recovers(3600, "j3600")

    def test_jump_86400_day_reloads_clean(self):
        # One day: also crosses the old stored-blob expiry bound
        # (bricked peers past ~83100s even without beacon_seq).
        self._assert_jump_recovers(86400, "j86400")

    def test_jump_7days_reloads_clean(self):
        # Full commit horizon: the widened bounds end here.
        self._assert_jump_recovers(604800, "j7d")

    def test_jump_900_d11b_still_clean(self):
        # D11b scenario unchanged: +900s was already under the old
        # ~1300s threshold and stays clean.
        self._assert_jump_recovers(900, "j900")


class AbsurdValueGuardTest(unittest.TestCase):
    """Absurd clock values must still fail closed (guard tests)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.json")
        self.key = KeyPair()
        self.extra = []

    def tearDown(self):
        for ph in self.extra:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def _phone(self, **kw):
        ph = Phone("peer-x", "peer", state_path=self.path,
                   key=self.key, **kw)
        self.extra.append(ph)
        return ph

    def _save(self, ph):
        with ph._state_file_lock(), ph._lock:
            ph._save_state()

    def _remac_write(self, data):
        data.pop("mac", None)
        data["mac"] = hmac.new(
            _subkey(self.key.priv, "state-mac-v2"),
            b"3mac-state-v2|" + canonical(data),
            hashlib.sha256).hexdigest()
        with open(self.path, "wb") as fh:
            fh.write(canonical(data))

    def _read_state(self):
        with open(self.path, "rb") as fh:
            return json.loads(fh.read())

    def test_absurd_beacon_seq_fails_closed(self):
        ph = self._phone()
        self._save(ph)
        ph.stop()
        data = self._read_state()
        # +10**9 seconds ahead: ~31 years, far past the 7-day horizon.
        data["beacon_seq"] = (now_s() + 10 ** 9) * 1000000
        self._remac_write(data)
        self.assertTrue(self._phone()._state_corrupt)

    def test_beacon_seq_at_horizon_edge_loads_clean(self):
        ph = self._phone()
        self._save(ph)
        ph.stop()
        data = self._read_state()
        data["beacon_seq"] = (now_s() + COMMIT_MAX_AGE) * 1000000
        self._remac_write(data)
        self.assertFalse(self._phone()._state_corrupt)

    def test_absurd_stored_expiry_fails_closed(self):
        outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        points, restaurant, peers, customer, rest_b, peer_bs = \
            make_world(outbox=outbox)
        self.points = points
        self.extra += [restaurant, customer, *peers]
        try:
            o = order("c27-absurd-expiry")
            prep = customer.prepare(o, rest_b, peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            peer = peers[0]
            self.assertTrue(peer.stored,
                            "peer must hold a stored blob to poison")
            peer.stop()
            with open(peer.state_path, "rb") as fh:
                data = json.loads(fh.read())
            oid = next(iter(data["stored"]))
            data["stored"][oid]["expiry"] = now_s() + 10 ** 9
            data.pop("mac", None)
            data["mac"] = hmac.new(
                _subkey(peer.key.priv, "state-mac-v2"),
                b"3mac-state-v2|" + canonical(data),
                hashlib.sha256).hexdigest()
            with open(peer.state_path, "wb") as fh:
                fh.write(canonical(data))
            revived = Phone("c27-absurd-peer", "peer",
                            state_path=peer.state_path, key=peer.key)
            self.extra.append(revived)
            self.assertTrue(revived._state_corrupt)
        finally:
            for p in points:
                try:
                    p.stop()
                except Exception:
                    pass

    def test_stored_expiry_at_horizon_edge_loads_clean(self):
        outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        points, restaurant, peers, customer, rest_b, peer_bs = \
            make_world(outbox=outbox)
        self.points = points
        self.extra += [restaurant, customer, *peers]
        try:
            o = order("c27-edge-expiry")
            prep = customer.prepare(o, rest_b, peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            peer = peers[0]
            self.assertTrue(peer.stored)
            peer.stop()
            with open(peer.state_path, "rb") as fh:
                data = json.loads(fh.read())
            oid = next(iter(data["stored"]))
            # Exactly the widened bound: max TTL + full horizon.
            data["stored"][oid]["expiry"] = \
                now_s() + MAX_TTL + COMMIT_MAX_AGE
            data.pop("mac", None)
            data["mac"] = hmac.new(
                _subkey(peer.key.priv, "state-mac-v2"),
                b"3mac-state-v2|" + canonical(data),
                hashlib.sha256).hexdigest()
            with open(peer.state_path, "wb") as fh:
                fh.write(canonical(data))
            revived = Phone("c27-edge-peer", "peer",
                            state_path=peer.state_path, key=peer.key)
            self.extra.append(revived)
            self.assertFalse(revived._state_corrupt)
            self.assertEqual(len(revived.stored), 1)
        finally:
            for p in points:
                try:
                    p.stop()
                except Exception:
                    pass


if __name__ == "__main__":
    unittest.main()
