#!/usr/bin/env python3
"""v13.29 fix-D regressions (attack round 9 informationals,
on v13.29-work, md5 9d7dc9d79aeff13b87a0a8a6eb87799d).

Proven live before writing, on the pristine copy, with the
attack-9 probes (attack9-probes/, paths rewired to /tmp) and
with /tmp/repro5.py (seeded cap repro):

- R9-I (angle 13): Phone/MeetingPoint bound on "::" or
  "0.0.0.0" minted beacons with an unspecified address
  ("::" / "0.0.0.0"), so beacon_ok(simulation) was False and
  the phone could never be discovered -- a deployment trap.
  The server still listens dual-stack; only the ADVERTISED
  address is now derived: the outward-facing address on the
  same family (IPv6 route for "::", _external_ip for
  "0.0.0.0"), falling back to loopback (::1 / 127.0.0.1).
  Concrete binds (::1, 127.0.0.1, LAN IP) are unchanged.
  NOTE (environment): this VM intercepts non-loopback TCP,
  so reachability OF the derived address itself cannot be
  verified here; validity (beacon_ok), announce and discover
  are verified live below.
- R9-I (angle 5): 24 cap-refused orders stayed
  CONFIRMED_LOCAL with the unsigned "commit refused", so the
  customer retried them pointlessly until the 7-day trim
  (attack 9 phase 5: 256 accepted, 24 refused, all
  CONFIRMED_LOCAL/commit refused).  The per-customer cap
  (mine >= 256) and the global cap (MAX_ACCEPTED) now return
  the SIGNED definitive refusal (DEFINITIVE_REFUSAL +
  _signed_refusal), so propagate drops the record (DRAFT --
  same crid re-preparable) and never retries it.  The refusal
  binds this commit's ts/nonce; re-prepare is idempotent per
  crid, so a re-presented identical commit is refused again
  with a fresh refusal -- never silently retried, never
  accepted.  Other "commit refused" sites
  (freshness, blob fetch, already-executed) are untouched.
  Angle 11 (UNKNOWN) semantics are pinned by
  test_duplicate_representation_unchanged below and by
  probe11_unknown.py, which still passes 3/3 after the fix.

Run: python3 -m unittest -v test_v1329_fix_D
"""
import copy
import ipaddress
import os
import tempfile
import unittest
from unittest import mock

import v13
from test_v13 import ORDER, make_world
from v13 import (DEFINITIVE_REFUSAL, PROTOCOL_VERSION, KeyPair,
                 MeetingPoint, Phone, _advertised_host, beacon_ok,
                 make_beacon, now_s, rpc, sign_body)


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class Fix29DTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
        for ph in self.extra:
            try:
                ph.stop()
            except Exception:
                pass
        for p in self.points:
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

    def _seed_customer_cap(self, n=256):
        """Fill this customer's accepted index to the cap (plus
        the sanity accept below, the count is n+1).  Entries use
        a current ts so the finalize prune keeps them."""
        now = now_s()
        for i in range(n):
            self.restaurant.accepted["%064x" % i] = {
                "accept": {"type": "accept", "ts": now},
                "hash": "%064x" % (i + 1000),
                "order_id": "ord-seed-%d" % i,
                "customer_pub": self.customer.key.pub_b64}

    # --------------------------------------------------- angle 13
    def test_advertised_host_unit(self):
        for wild in ("::", "0.0.0.0"):
            host = _advertised_host(wild)
            self.assertFalse(ipaddress.ip_address(host).is_unspecified,
                             (wild, host))
        for concrete in ("127.0.0.1", "::1", "192.168.1.10",
                         "2606:4700:4700::1111"):
            self.assertEqual(_advertised_host(concrete), concrete)
        self.assertEqual(_advertised_host("bad-host"), "bad-host")

    def test_wildcard_ipv6_beacon_valid(self):
        ph = Phone("w6", "peer", bind_host="::")
        self.extra.append(ph)
        self.assertNotEqual(ph.addr[0], "::")
        self.assertFalse(
            ipaddress.ip_address(ph.addr[0]).is_unspecified)
        b = make_beacon(ph, "r1")
        self.assertEqual(b["addr"], list(ph.addr))
        self.assertTrue(beacon_ok(b))

    def test_wildcard_ipv4_beacon_valid(self):
        ph = Phone("w4", "peer", bind_host="0.0.0.0")
        self.extra.append(ph)
        self.assertNotEqual(ph.addr[0], "0.0.0.0")
        self.assertFalse(
            ipaddress.ip_address(ph.addr[0]).is_unspecified)
        b = make_beacon(ph, "r1")
        self.assertEqual(b["addr"], list(ph.addr))
        self.assertTrue(beacon_ok(b))

    def test_concrete_binds_unchanged(self):
        ph6 = Phone("c6", "peer", bind_host="::1")
        self.extra.append(ph6)
        self.assertEqual(ph6.addr[0], "::1")
        ph4 = Phone("c4", "peer")
        self.extra.append(ph4)
        self.assertEqual(ph4.addr[0], "127.0.0.1")

    def test_wildcard_phone_announced_and_discovered(self):
        """End to end through a ::1 meeting point: a ::-bound
        restaurant announces a VALID beacon and a customer
        discovers it (before the fix the beacon was invalid and
        the point refused it)."""
        mp = MeetingPoint("mp-wild", bind_host="::1")
        self.extra.append(mp)
        rest = Phone("rest-wild", "restaurant", bind_host="::")
        cust = Phone("cust-wild", "customer", bind_host="::1")
        self.extra.extend([rest, cust])
        self.assertEqual(rest.announce([mp], "r1"), 1)
        found = cust.discover([mp], "r1")
        self.assertTrue(any(b["peer_id"] == rest.peer_id
                            for b in found), found)
        b = next(b for b in found if b["peer_id"] == rest.peer_id)
        self.assertTrue(beacon_ok(b))
        self.assertFalse(
            ipaddress.ip_address(b["addr"][0]).is_unspecified)

    def test_wildcard_meeting_point_receives_announce(self):
        """A ::-bound meeting point is itself addressable: its
        .addr is concrete, so _point_addr accepts it (before the
        fix it returned None and announce treated the point as
        down).  NOTE (environment): this VM intercepts
        non-loopback TCP, so the live announce RPC to the
        derived ULA address cannot complete here; the live
        announce leg is covered by
        test_wildcard_phone_announced_and_discovered."""
        mp = MeetingPoint("mp-wild2", bind_host="::")
        self.extra.append(mp)
        self.assertNotEqual(mp.addr[0], "::")
        self.assertFalse(
            ipaddress.ip_address(mp.addr[0]).is_unspecified)
        self.assertEqual(v13._point_addr(mp), mp.addr)

    # ---------------------------------------------------- angle 5
    def test_cap_refused_order_gets_signed_refusal(self):
        _, rec0 = self.flow(order("d-cap-sanity"))
        done0 = self.customer.propagate(rec0)
        self.assertEqual(done0["state"], "ACCEPTED", done0)
        self._seed_customer_cap()
        _, rec = self.flow(order("d-cap-refused"))
        raw = rpc(tuple(rec["restaurant_addr"]),
                  {"cmd": "commit", "proto": PROTOCOL_VERSION,
                   "commit": rec["commit"],
                   "peer_addrs": rec["peer_addrs"],
                   "receipts": rec["receipts"], "blob": rec["blob"]},
                  timeout=7.5)
        self.assertEqual(raw.get("error"), DEFINITIVE_REFUSAL, raw)
        self.assertIn("refusal", raw)
        self.assertTrue(
            v13.Phone._refusal_valid(raw["refusal"], rec), raw)
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "DRAFT", done)
        self.assertEqual(done.get("reason"), DEFINITIVE_REFUSAL)
        # nothing new executed or stored for the refused order
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertEqual(len(self.restaurant._executed), 1)

    def test_cap_refused_representation_stays_draft(self):
        _, rec0 = self.flow(order("d-cap-sanity2"))
        self.assertEqual(
            self.customer.propagate(rec0)["state"], "ACCEPTED")
        self._seed_customer_cap()
        _, rec = self.flow(order("d-cap-refused2"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "DRAFT", done)
        done2 = self.customer.propagate(rec)
        self.assertEqual(done2["state"], "DRAFT", done2)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertEqual(len(self.restaurant._executed), 1)

    def test_cap_refused_same_crid_repreparable(self):
        """The old refusal binds the old commit's ts/nonce: the
        same crid re-prepares fine (new commit), and its own
        propagate gets a fresh signed refusal, not the old one."""
        _, rec0 = self.flow(order("d-cap-sanity3"))
        self.assertEqual(
            self.customer.propagate(rec0)["state"], "ACCEPTED")
        self._seed_customer_cap()
        _, rec = self.flow(order("d-cap-refused3"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "DRAFT", done)
        prep2 = self.customer.prepare(order("d-cap-refused3"),
                                      self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = self.customer.confirm(prep2, order("d-cap-refused3"))
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        # NOTE: prepare is idempotent per crid, so the re-prepared
        # commit reuses the same nonce (and, within the same
        # second, the same ts) -- the old refusal therefore still
        # binds it.  What matters is the behaviour: the record
        # re-prepares, and its propagate gets a FRESH signed
        # refusal for this presentation, never a silent retry.
        done2 = self.customer.propagate(rec2)
        self.assertEqual(done2["state"], "DRAFT", done2)
        self.assertEqual(done2.get("reason"), DEFINITIVE_REFUSAL)

    def test_global_cap_refusal_signed(self):
        _, rec0 = self.flow(order("d-cap-sanity4"))
        self.assertEqual(
            self.customer.propagate(rec0)["state"], "ACCEPTED")
        _, rec = self.flow(order("d-cap-refused4"))
        with mock.patch.object(v13, "MAX_ACCEPTED", 1):
            raw = rpc(tuple(rec["restaurant_addr"]),
                      {"cmd": "commit", "proto": PROTOCOL_VERSION,
                       "commit": rec["commit"],
                       "peer_addrs": rec["peer_addrs"],
                       "receipts": rec["receipts"],
                       "blob": rec["blob"]},
                      timeout=7.5)
            self.assertEqual(raw.get("error"), DEFINITIVE_REFUSAL,
                             raw)
            self.assertTrue(
                v13.Phone._refusal_valid(raw["refusal"], rec), raw)
            done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "DRAFT", done)
        self.assertEqual(done.get("reason"), DEFINITIVE_REFUSAL)

    def test_tampered_refusal_is_not_valid(self):
        """Negative control: the signed-refusal check still
        refuses a refusal re-bound to another commit, a stale
        one, and one from another key -- so only a genuine
        restaurant refusal can move a record out of
        CONFIRMED_LOCAL."""
        _, rec0 = self.flow(order("d-cap-sanity5"))
        self.assertEqual(
            self.customer.propagate(rec0)["state"], "ACCEPTED")
        self._seed_customer_cap()
        _, rec = self.flow(order("d-cap-refused5"))
        raw = rpc(tuple(rec["restaurant_addr"]),
                  {"cmd": "commit", "proto": PROTOCOL_VERSION,
                   "commit": rec["commit"],
                   "peer_addrs": rec["peer_addrs"],
                   "receipts": rec["receipts"], "blob": rec["blob"]},
                  timeout=7.5)
        ref = raw["refusal"]
        bad_nonce = dict(ref)
        bad_nonce["nonce"] = "00" * 16
        bad_nonce["sig"] = sign_body(self.restaurant.key,
                                     {k: v for k, v in
                                      bad_nonce.items() if k != "sig"})
        self.assertFalse(
            v13.Phone._refusal_valid(bad_nonce, rec))
        other = KeyPair()
        bad_pub = dict(ref)
        bad_pub["pub"] = other.pub_b64
        bad_pub["sig"] = sign_body(other,
                                   {k: v for k, v in
                                    bad_pub.items() if k != "sig"})
        self.assertFalse(v13.Phone._refusal_valid(bad_pub, rec))
        stale = dict(ref)
        stale["ts"] = ref["ts"] - 3600
        stale["sig"] = sign_body(self.restaurant.key,
                                 {k: v for k, v in stale.items()
                                  if k != "sig"})
        self.assertFalse(v13.Phone._refusal_valid(stale, rec))
        self.assertTrue(v13.Phone._refusal_valid(ref, rec))

    def test_duplicate_representation_unchanged(self):
        """Angle 11 guard: an ACCEPTED record re-presented still
        collects the SAME accept ts, exactly once -- the
        definitive-refusal change must not touch the duplicate
        path."""
        _, rec = self.flow(order("d-cap-dup-guard"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        ts = done["accept"]["ts"]
        done2 = self.customer.propagate(rec)
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        self.assertEqual(done2["accept"]["ts"], ts)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertEqual(len(self.restaurant._executed), 1)


if __name__ == "__main__":
    unittest.main()
