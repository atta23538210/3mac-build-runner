#!/usr/bin/env python3
"""v13.21 regressions: attack round 2 fixes (v13.20-work -> v13.21-work).

Each test fails on v13.20-work and passes on v13.21-work (verified by
construction: the attack shape is the one round 2 proved live, or the
exact code path the fix changes).

* fix 1 (j2-1, HIGH): customer-chosen receipt TTL reviving an expired
  quote -- the peer now enforces expiry == ts + STORE_TTL exactly and
  signs store_ts into the receipt; the restaurant anchors quote
  liveness on store_ts and belts expiry vs commit ts, and re-checks
  freshness at finalize.
* fix 2 (j2-2, HIGH): production mode unusable end-to-end -- phones
  can now bind a real external address and production accepts
  explicitly paired local addresses; full flow proven live.
* fix 3 (j2-3): discovery verify budget burned by forged beacons for
  one peer_id -- per-peer verify cap (3 + lowest-seq fallback).
* fix 4 (j2-4): stop() returns while handlers still run -- it now
  waits (bounded 5s) for in-flight handlers.
* fix 5 (j2-5): unauthenticated challenge bucket drained, breaking
  _probe_peer -- signed probe challenges use a separate bucket.
* fix 6 (j2-7): legacy v3 window with no deadline -- max 7 days,
  enforced at construction and on every access.
* fix 7 (j2-13/14): _read_line_deadline overshoot + RST on refused
  connections + listen backlog -- strict limit, clean close, 1024.
* fix 8 (defensive #3/#5/#6/#9): 8192 cap refusing all new orders,
  outbox with no compaction, revisions cap 256, outbox/marker skew.
* fix 9 (vuln 9): IPv6 rotation defeating per-IP limits -- rate and
  live-connection buckets keyed by host group.
* fix 10 (vuln 10): stale beacon replay after meeting-point restart --
  beacons persist to disk.
* fix 11 (vuln 11): outbox_path == state_path + ".restore" bricking
  the phone -- ".restore" is now a reserved suffix / durable path.

Run: python3 -m unittest -v test_v1321_fix
"""
import copy
import hashlib
import hmac
import os
import socket
import tempfile
import threading
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from test_v138 import legacy_blob
from v13 import (COMMIT_MAX_AGE, MAX_ACCEPTED,
                 MAX_CLIENT_REVISIONS, MAX_MSG, PROTOCOL_VERSION,
                 STORE_TTL, MeetingPoint, Phone, _Server,
                 _host_group, _read_line_deadline, _valid_addr, beacon_ok,
                 canonical, encrypt_to, make_beacon, now_s, rpc,
                 sha256_hex, sign_body)
# New in v13.21: fetched via getattr so this file still imports on
# v13.20 (where the tests using them fail instead of passing).
LEGACY_MAX_WINDOW = getattr(v13, "LEGACY_MAX_WINDOW", None)
_external_ip = getattr(v13, "_external_ip", None)


def _sleep_until(t):
    while now_s() < t:
        time.sleep(0.05)


class Fix1Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))
        self.peer_by_id = {p.peer_id: p for p in self.peers}

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def free_order(self, crid, ttl):
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=0, discount_piasters=9000,
            ttl=ttl, address=ORDER["address"])
        self.assertEqual(quote["total_piasters"], 0)
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": 0, "quote": quote}, quote

    def _store_forged_ttl(self, order, crid, ttl):
        """Store with a customer-chosen TTL (expiry = ts + ttl),
        signed by the customer key -- exactly what _store_msg does,
        except the TTL is not STORE_TTL. Returns (receipts, addrs)."""
        cust = self.customer
        salt = cust._order_salt(crid, self.restaurant.peer_id)
        plain = canonical(cust._order_wrapper(order, salt))
        order_hash = sha256_hex(plain)
        nonce = cust._order_nonce(crid, self.restaurant.peer_id)
        blob = encrypt_to(
            self.rest_b["pub"], plain,
            context=cust._blob_context(
                cust.key.pub_b64, self.rest_b["pub"], nonce, 1))
        order_id = "ord-" + nonce
        receipts, addrs = [], []
        for b in self.peer_bs[:2]:
            ts = now_s()
            body = {"type": "store", "proto": PROTOCOL_VERSION,
                    "order_id": order_id, "hash": order_hash,
                    "nonce": nonce, "revision": 1, "blob": blob,
                    "ts": ts, "expiry": ts + ttl,
                    "customer_pub": cust.key.pub_b64,
                    "restaurant_pub": self.rest_b["pub"],
                    "peer_id": b["peer_id"]}
            msg = {"cmd": "store", "proto": PROTOCOL_VERSION,
                   "order_id": order_id, "hash": order_hash,
                   "nonce": nonce, "revision": 1, "blob": blob,
                   "ts": ts, "expiry": ts + ttl,
                   "customer_pub": cust.key.pub_b64,
                   "restaurant_pub": self.rest_b["pub"],
                   "peer_id": b["peer_id"],
                   "sig": sign_body(cust.key, body)}
            reply = rpc(tuple(b["addr"]), msg, addr_mode="simulation")
            if "receipt" in reply:
                receipts.append(reply["receipt"])
                addrs.append(list(b["addr"]))
        return receipts, addrs

    def test_1a_short_ttl_store_refused_no_revival(self):
        order, quote = self.free_order("v1321-fix1-a", ttl=1)
        _sleep_until(quote["expiry"] + 2.5)   # the offer is dead
        receipts, _ = self._store_forged_ttl(order, "v1321-fix1-a", 60)
        self.assertEqual(receipts, [])
        # the peers are alive: an honest TTL=3600 store still works
        cust = self.customer
        salt = cust._order_salt("v1321-fix1-a", self.restaurant.peer_id)
        plain = canonical(cust._order_wrapper(order, salt))
        order_hash = sha256_hex(plain)
        nonce = cust._order_nonce("v1321-fix1-a", self.restaurant.peer_id)
        blob = encrypt_to(
            self.rest_b["pub"], plain,
            context=cust._blob_context(
                cust.key.pub_b64, self.rest_b["pub"], nonce, 1))
        reply = rpc(tuple(self.peer_bs[0]["addr"]), cust._store_msg(
            "ord-" + nonce, blob, order_hash, nonce, 1,
            self.rest_b["pub"], peer_id=self.peer_bs[0]["peer_id"]),
            addr_mode="simulation")
        self.assertIn("receipt", reply, reply)

    def test_1b_honest_flow_still_accepted(self):
        order, _q = self.free_order("v1321-fix1-b", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_1c_receipt_carries_peer_signed_store_ts(self):
        order, _q = self.free_order("v1321-fix1-c", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        for r in prep["receipts"]:
            self.assertIn("store_ts", r)
            self.assertIsInstance(r["store_ts"], int)
            self.assertLessEqual(r["store_ts"], r["expiry"])
            self.assertLessEqual(r["expiry"] - r["store_ts"],
                                 STORE_TTL + v13.CLOCK_SKEW)
        # backdate store_ts by 2h and re-sign with the peer key:
        # the receipt must no longer validate, and confirm refuses it
        bad = copy.deepcopy(prep)
        r0 = bad["receipts"][0]
        r0["store_ts"] -= 7200
        peer = self.peer_by_id[r0["peer_id"]]
        body = {k: v for k, v in r0.items() if k != "sig"}
        r0["sig"] = sign_body(peer.key, body)
        self.assertFalse(Phone._receipt_valid(
            r0, bad["order_id"], bad["hash"], bad["nonce"],
            bad["revision"], bad["peer_beacons"][0], blob=bad["blob"],
            restaurant_pub=bad["restaurant_pub"],
            customer_pub=self.customer.key.pub_b64,
            addr_mode="simulation"))
        self.assertEqual(
            self.customer.confirm(bad, order)["state"], "DRAFT")

    def test_1d_receipt_expiry_belt_vs_commit_ts(self):
        order, _q = self.free_order("v1321-fix1-d", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        # forge receipts whose expiry outlives commit ts by
        # STORE_TTL + CLOCK_SKEW + 1 (store_ts kept consistent):
        # the belt in _receive_commit must refuse them.
        ts = rec["commit"]["ts"]
        for r in rec["receipts"]:
            r["expiry"] = ts + STORE_TTL + v13.CLOCK_SKEW + 1
            r["store_ts"] = ts + 1
            peer = self.peer_by_id[r["peer_id"]]
            body = {k: v for k, v in r.items() if k != "sig"}
            r["sig"] = sign_body(peer.key, body)
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": rec["commit"], "peer_addrs": rec["peer_addrs"],
               "receipts": rec["receipts"], "blob": rec["blob"]}
        reply = self.restaurant._receive_commit(msg)
        self.assertIn("error", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_1e_finalize_rechecks_freshness(self):
        # control: receipts expiring in 1s, fast fetch -> ACCEPTED
        order, _q = self.free_order("v1321-fix1-e1", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        for r in rec["receipts"]:
            r["expiry"] = now_s() + 1
            peer = self.peer_by_id[r["peer_id"]]
            body = {k: v for k, v in r.items() if k != "sig"}
            r["sig"] = sign_body(peer.key, body)
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": rec["commit"], "peer_addrs": rec["peer_addrs"],
               "receipts": rec["receipts"]}   # no blob: forces fetch
        reply = self.restaurant._receive_commit(msg)
        self.assertIn("accept", reply, reply)
        # attack: same shape, but the fetch takes 2s, so the receipts
        # expire DURING the fetch -- finalize must refuse.
        order2, _q2 = self.free_order("v1321-fix1-e2", ttl=900)
        prep2 = self.customer.prepare(order2, self.rest_b, self.peer_bs)
        rec2 = self.customer.confirm(prep2, order2)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        for r in rec2["receipts"]:
            r["expiry"] = now_s() + 1
            peer = self.peer_by_id[r["peer_id"]]
            body = {k: v for k, v in r.items() if k != "sig"}
            r["sig"] = sign_body(peer.key, body)
        orig_fetch = self.restaurant._signed_fetch

        def slow_fetch(*args, **kwargs):
            time.sleep(2.0)
            return orig_fetch(*args, **kwargs)

        self.restaurant._signed_fetch = slow_fetch
        try:
            msg2 = {"cmd": "commit", "proto": PROTOCOL_VERSION,
                    "commit": rec2["commit"],
                    "peer_addrs": rec2["peer_addrs"],
                    "receipts": rec2["receipts"]}
            reply2 = self.restaurant._receive_commit(msg2)
        finally:
            self.restaurant._signed_fetch = orig_fetch
        self.assertIn("error", reply2, reply2)
        self.assertEqual(len(self.restaurant.orders_received), 1)


class Fix2Test(unittest.TestCase):
    """Production mode end-to-end (loopback + explicitly paired host;
    this sandbox blocks TCP to non-loopback addresses, so the LAN-IP
    bind is verified at socket level in test_2c, and the full flow
    runs on the paired loopback host)."""

    def _prod_world(self):
        tmp = tempfile.TemporaryDirectory()
        host = "127.0.0.1"
        mp = MeetingPoint("mp-prod", addr_mode="production",
                          bind_host=host, paired_addrs=[host])
        rest = Phone("rest-prod", "restaurant",
                     state_path=os.path.join(tmp.name, "rest.json"),
                     addr_mode="production", bind_host=host,
                     paired_addrs=[host])
        peers = [Phone(f"peer{i}", "peer",
                       state_path=os.path.join(tmp.name, f"p{i}.json"),
                       addr_mode="production", bind_host=host,
                       paired_addrs=[host]) for i in range(2)]
        cust = Phone("cust-prod", "customer",
                     outbox_path=os.path.join(tmp.name, "outbox.jsonl"),
                     state_path=os.path.join(tmp.name, "cust.json"),
                     addr_mode="production", bind_host=host,
                     paired_addrs=[host])
        world = (tmp, mp, rest, peers, cust)
        return world

    def _stop_world(self, world):
        tmp, mp, rest, peers, cust = world
        for p in [mp, rest, cust, *peers]:
            try:
                p.stop()
            except Exception:
                pass
        tmp.cleanup()

    def test_2a_production_e2e_accepted(self):
        world = self._prod_world()
        tmp, mp, rest, peers, cust = world
        try:
            self.assertEqual(rest.announce([mp], "beni-suef"), 1)
            self.assertEqual(peers[0].announce([mp], "beni-suef"), 1)
            self.assertEqual(peers[1].announce([mp], "beni-suef"), 1)
            found = cust.discover([mp], "beni-suef")
            rest_b = next(b for b in found
                          if b["peer_id"] == rest.peer_id)
            peer_bs = [b for b in found if b["role"] == "peer"]
            self.assertEqual(len(peer_bs), 2)
            items = copy.deepcopy(ORDER["items"])
            quote = rest.make_quote(
                items, cust.key.pub_b64, delivery_fee_piasters=2500,
                discount_piasters=0, ttl=900, address=ORDER["address"])
            order = {"restaurant": rest.peer_id, "items": items,
                     "address": ORDER["address"],
                     "client_request_id": "v1321-prod-1",
                     "total_piasters": quote["total_piasters"],
                     "quote": quote}
            prep = cust.prepare(
                order, rest_b, peer_bs,
                expected_restaurant_pub=rest.key.pub_b64)
            self.assertEqual(prep["state"], "PREPARED", prep)
            rec = cust.confirm(prep, order)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
            result = cust.propagate(rec)
            self.assertEqual(result["state"], "ACCEPTED", result)
            self.assertEqual(len(rest.orders_received), 1)
        finally:
            self._stop_world(world)

    def test_2b_production_policy_paired_only(self):
        self.assertFalse(_valid_addr(["127.0.0.1", 40000],
                                     min_port=1024,
                                     addr_mode="production"))
        self.assertTrue(_valid_addr(["127.0.0.1", 40000],
                                    min_port=1024, addr_mode="production",
                                    paired_hosts={"127.0.0.1"}))
        self.assertTrue(_valid_addr(["8.8.8.8", 40000],
                                    min_port=1024,
                                    addr_mode="production"))
        self.assertFalse(_valid_addr(["192.168.1.10", 40000],
                                     min_port=1024,
                                     addr_mode="production"))
        self.assertTrue(_valid_addr(["192.168.1.10", 40000],
                                    min_port=1024, addr_mode="production",
                                    paired_hosts={"192.168.1.10"}))
        # unpaired production phones cannot announce at all
        mp = MeetingPoint("mp-nopair", addr_mode="production",
                          bind_host="127.0.0.1")
        rest = Phone("rest-nopair", "restaurant",
                     addr_mode="production", bind_host="127.0.0.1")
        try:
            self.assertEqual(rest.announce([mp], "beni-suef"), 0)
        finally:
            mp.stop()
            rest.stop()

    def test_2c_bind_host_auto_and_validation(self):
        lan = _external_ip()
        self.assertIsNotNone(lan)
        srv = _Server(lambda msg: {"ok": True}, bind_host="auto")
        try:
            self.assertEqual(srv.addr[0], lan)
            self.assertNotEqual(srv.addr[0], "127.0.0.1")
        finally:
            srv.stop()
        with self.assertRaises(ValueError):
            _Server(lambda msg: {"ok": True}, bind_host="999.1.1.1")
        with self.assertRaises(ValueError):
            _Server(lambda msg: {"ok": True}, bind_host="not-an-ip")


if __name__ == "__main__":
    unittest.main()


class Fix3Test(unittest.TestCase):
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

    def test_3_discover_survives_forged_flood_same_peer(self):
        # 4 hostile points: point 1 returns the genuine restaurant
        # + peer beacons plus 126 forgeries; points 2-4 return 128
        # forgeries each (510 forged beacons for the restaurant's
        # peer_id, all with higher seq than the genuine one).
        # Pre-fix the shared 384 budget burns on forgeries and
        # neither genuine beacon is found; post-fix both appear.
        import v13 as v13mod
        attacker = v13mod.KeyPair()
        genuine_rest = copy.deepcopy(self.rest_b)
        genuine_peer = copy.deepcopy(self.peer_bs[0])
        base_seq = genuine_rest["seq"]

        def forged(i):
            b = copy.deepcopy(genuine_rest)
            b["seq"] = base_seq + 1 + i
            body = {k: v for k, v in b.items() if k != "sig"}
            b["sig"] = sign_body(attacker, body)
            return b

        lists = []
        first = [genuine_rest, genuine_peer] + [forged(i) for i in range(126)]
        lists.append(first)
        n = 126
        for _ in range(3):
            lists.append([forged(n + i) for i in range(128)])
            n += 128
        servers = []
        points = []
        try:
            for lst in lists:
                srv = _Server(
                    lambda msg, lst=lst: (
                        {"proto": 1, "beacons": lst}
                        if msg.get("cmd") == "lookup"
                        else {"error": "unknown cmd"}))
                servers.append(srv)

                class FakePoint:
                    addr = srv.addr

                points.append(FakePoint())
            fresh = Phone("cust3", "customer")
            try:
                found = fresh.discover(points, "beni-suef")
            finally:
                fresh.stop()
            found_ids = {b["peer_id"] for b in found}
            self.assertIn(self.restaurant.peer_id, found_ids)
            self.assertIn(self.peer_bs[0]["peer_id"], found_ids)
            rest_found = next(b for b in found
                              if b["peer_id"] == self.restaurant.peer_id)
            self.assertEqual(rest_found["seq"], base_seq)
        finally:
            for srv in servers:
                srv.stop()


class Fix4Test(unittest.TestCase):
    def test_4_stop_waits_for_inflight_handlers(self):
        calls = []
        srv = _Server(
            lambda msg: (time.sleep(1.5), calls.append(1),
                         {"ok": True})[2])
        errors = []

        def _call():
            try:
                rpc(srv.addr, {"cmd": "x", "proto": 1}, timeout=3.0)
            except Exception as exc:  # noqa: BLE001 - thread noise
                errors.append(exc)

        t = threading.Thread(target=_call)
        t.start()
        time.sleep(0.3)   # handler started (sleeping 1.5s)
        t0 = time.monotonic()
        srv.stop()
        elapsed = time.monotonic() - t0
        t.join(timeout=5)
        # the handler's side effect landed BEFORE stop returned,
        # and stop took ~the handler's remaining time, not ~0ms
        self.assertEqual(calls, [1])
        self.assertGreaterEqual(elapsed, 0.9, elapsed)


class Fix5Test(unittest.TestCase):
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

    def test_5_probe_survives_challenge_flood(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        receipt = prep["receipts"][0]
        peer = next(p for p in self.peers
                    if p.peer_id == receipt["peer_id"])
        self.assertTrue(self.customer._probe_peer(receipt))
        # drain the PUBLIC (unsigned) challenge bucket: 40 unsigned
        # challenges, 30 succeed, 10 rate-limited (round-2 numbers)
        ok = limited = 0
        for _ in range(40):
            reply = rpc(peer.addr,
                        {"cmd": "challenge", "proto": 1,
                         "challenge": "ab" * 8})
            if "error" in reply:
                limited += 1
            else:
                ok += 1
        self.assertEqual(ok, 30, (ok, limited))
        self.assertEqual(limited, 10, (ok, limited))
        # the signed probe must still work (separate bucket)
        self.assertTrue(self.customer._probe_peer(receipt))
        # and the probe bucket itself is bounded: 15 rapid signed
        # probes. Burst is 10, but two tokens were already spent by
        # the two _probe_peer calls above, so ~8 remain (plus ~1s of
        # refill during this loop).
        ok2 = limited2 = 0
        for _ in range(15):
            ch = "cd" * 8
            body = {"type": "challenge-request", "proto": 1,
                    "challenge": ch, "target": peer.peer_id}
            reply = rpc(peer.addr,
                        {"cmd": "challenge", "proto": 1, "challenge": ch,
                         "pub": self.customer.key.pub_b64,
                         "sig": sign_body(self.customer.key, body)})
            if "error" in reply:
                limited2 += 1
            else:
                ok2 += 1
        self.assertGreaterEqual(ok2, 7)
        self.assertLessEqual(ok2, 11)
        self.assertGreaterEqual(limited2, 4)
        self.assertEqual(ok2 + limited2, 15)


class Fix6Test(unittest.TestCase):
    def test_6a_window_max_7_days(self):
        with self.assertRaises(ValueError):
            Phone("legacy-long", "peer", legacy_migration=True,
                  legacy_migration_until=now_s() + 8 * 86400)
        ph = Phone("legacy-7d", "peer", legacy_migration=True,
                   legacy_migration_until=now_s() + 7 * 86400)
        try:
            self.assertTrue(ph.legacy_migration)
        finally:
            ph.stop()

    def test_6b_open_ended_window_bounded_to_7_days(self):
        ph = Phone("legacy-open", "peer", legacy_migration=True)
        try:
            self.assertTrue(ph.legacy_migration)
            self.assertIsNotNone(ph._legacy_opened_at)
            # simulate 8 days passing: the window must close
            ph._legacy_opened_at = now_s() - 8 * 86400
            self.assertFalse(ph.legacy_migration)
        finally:
            ph.stop()

    def test_6c_v3_only_inside_window(self):
        # build the v3 blob against a standalone key
        import v13 as v13mod
        rest_key = v13mod.KeyPair()
        blob = legacy_blob(rest_key, b"legacy-order")
        from v13 import decrypt_with
        ph_open = Phone("legacy-open2", "peer", legacy_migration=True,
                        legacy_migration_until=now_s() + 3600)
        ph_closed = Phone("legacy-closed2", "peer")
        try:
            self.assertEqual(
                decrypt_with(rest_key, blob,
                             allow_legacy=ph_open.legacy_migration),
                b"legacy-order")
            self.assertFalse(ph_closed.legacy_migration)
            with self.assertRaises(ValueError):
                decrypt_with(rest_key, blob,
                             allow_legacy=ph_closed.legacy_migration)
        finally:
            ph_open.stop()
            ph_closed.stop()


class Fix7Test(unittest.TestCase):
    def _line_via_socketpair(self, payload):
        a, b = socket.socketpair()
        # the sender runs in its own thread: a payload larger than
        # the socket buffer would block sendall forever if nobody
        # was reading yet (a same-thread sendall deadlocks).
        def _send():
            try:
                b.sendall(payload)
            except OSError:
                pass
            finally:
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        t = threading.Thread(target=_send)
        t.start()
        try:
            return _read_line_deadline(a, time.monotonic() + 5.0)
        finally:
            # unblock the sender (it may still be blocked in sendall
            # after the reader refused the line), then join it
            try:
                a.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            t.join(timeout=5)
            a.close()
            b.close()

    def test_7a_line_limit_is_strict(self):
        # exactly MAX_MSG total (content + newline): accepted
        got = self._line_via_socketpair(b"x" * (MAX_MSG - 1) + b"\n")
        self.assertEqual(len(got), MAX_MSG)
        # one byte over MAX_MSG total: refused (pre-fix: accepted)
        with self.assertRaises(OSError):
            self._line_via_socketpair(b"x" * MAX_MSG + b"\n")
        # MAX_MSG + 65535 content bytes + newline: refused
        # (round-2 measured it accepted pre-fix)
        with self.assertRaises(OSError):
            self._line_via_socketpair(b"x" * (MAX_MSG + 65535) + b"\n")
        # any bytes after the newline are trailing data -- even
        # whitespace (pre-fix: trailing spaces were accepted)
        with self.assertRaises(OSError):
            self._line_via_socketpair(b'{"a":1}\n   ')
        with self.assertRaises(OSError):
            self._line_via_socketpair(b'{"a":1}\nX')

    def test_7b_listen_backlog_is_1024(self):
        # This sandbox's ss(8)/proc do not report the configured
        # backlog at all (a plain listen(1024) socket shows
        # Send-Q 0), so record the backlog argument the server
        # actually passes to listen() instead: it must be 1024
        # (was 64 pre-fix; round 2 measured ~277 conn/s vs
        # ~70-130/s under burst).
        seen = []
        real_listen = socket.socket.listen

        def _recording(self, backlog):
            seen.append(backlog)
            return real_listen(self, backlog)

        socket.socket.listen = _recording
        srv = None
        try:
            srv = _Server(lambda msg: {"ok": True})
        finally:
            socket.socket.listen = real_listen
        try:
            self.assertIn(1024, seen, seen)
        finally:
            if srv is not None:
                srv.stop()

    def test_7c_refused_connection_gets_fin_not_rst(self):
        # v13.22-fix-E2 (L10) UPDATED this test's premise: the
        # loopback host-group cap is now a SOFT cap (24) with a burst
        # allowance to 28, so 28 talking connections fill the group
        # and the 29th, which sends a line first, must see a clean
        # EOF, not ConnectionResetError (round-2 measured RST 10/10).
        # The old version filled 24 and expected the 25th refused;
        # that behaviour is exactly what L10 fixed (a legitimate
        # burst of 30 lost 6).  The FIN-not-RST property itself is
        # unchanged -- only the count moved 24 -> 28.
        # Holders are opened until the server's group count actually
        # reaches 28: during a rapid open burst a few connections
        # can be displaced as silent before their line is read
        # (measured: the count settles at 26-28), so opening exactly
        # 28 sockets does not guarantee 28 live connections.
        srv = _Server(
            lambda msg: (time.sleep(4), {"ok": True})[1])
        holders = []
        try:
            for _ in range(60):
                if srv._per_group.get("loopback", 0) >= 28:
                    break
                s = socket.create_connection(srv.addr, timeout=2.0)
                s.sendall(b'{"cmd":"x","proto":1}\n')
                holders.append(s)
                time.sleep(0.05)
            time.sleep(0.5)  # all handlers started, slots full
            self.assertEqual(srv._per_group.get("loopback", 0), 28)
            probe = socket.create_connection(srv.addr, timeout=2.0)
            try:
                probe.sendall(b'{"cmd":"x","proto":1}\n')
                probe.settimeout(2.0)
                data = probe.recv(65536)
                # v13.27-fix (D, round-8 R7-L1): refusal above
                # the cap is now an explicit {"error": "busy"}
                # line, not a silent close -- the FIN-not-RST
                # property this test guards is unchanged (a busy
                # reply is still followed by a clean close).
                self.assertIn(data, (b"", b'{"error": "busy"}\n'))
            finally:
                probe.close()
        finally:
            for s in holders:
                try:
                    s.close()
                except OSError:
                    pass
            srv.stop()


class Fix8Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def test_8a_outbox_compaction_reclaims_space(self):
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, ORDER)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        with open(self.outbox, "ab") as fh:
            for _ in range(5):
                fh.write(b"x" * 500 + b"\n")  # invalid junk lines
        old = v13._OUTBOX_COMPACT_AT
        v13._OUTBOX_COMPACT_AT = 100
        try:
            self.assertTrue(self.customer.compact_outbox())
        finally:
            v13._OUTBOX_COMPACT_AT = old
        loaded = self.customer._load_outbox_unlocked()
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["commit"]["nonce"],
                         rec["commit"]["nonce"])
        self.assertLess(os.path.getsize(self.outbox), 4096)
        # a new confirm still works after compaction
        order2 = dict(ORDER, client_request_id="v1321-fix8-a")
        prep2 = self.customer.prepare(order2, self.rest_b, self.peer_bs)
        rec2 = self.customer.confirm(prep2, order2)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)

    def test_8b_accepted_cap_raised_to_65536(self):
        self.assertEqual(MAX_ACCEPTED, 65536)
        self.assertEqual(MAX_CLIENT_REVISIONS, 4096)
        rest = self.restaurant
        body0 = {"type": "accept", "proto": 1, "order_id": "ord-" + "0" * 32,
                 "nonce": "0" * 32, "hash": "0" * 64,
                 "restaurant": rest.peer_id, "pub": rest.key.pub_b64,
                 "ts": now_s()}
        sig0 = sign_body(rest.key, body0)
        entries = {}
        for i in range(9000):
            nonce = "%032x" % i
            h = hashlib.sha256(str(i).encode()).hexdigest()
            accept = {"type": "accept", "proto": 1,
                      "order_id": "ord-" + nonce, "nonce": nonce,
                      "hash": h, "restaurant": rest.peer_id,
                      "pub": rest.key.pub_b64, "ts": now_s(),
                      "sig": sig0}
            entries[nonce] = {"accept": accept, "hash": h,
                              "order_id": "ord-" + nonce}
        rest.accepted = entries
        rest._save_state()  # pre-fix: OSError (len > 8192)
        reopened = Phone("rest-reopen", "restaurant",
                         state_path=rest.state_path, key=rest.key)
        try:
            self.assertFalse(reopened._state_corrupt)
            self.assertEqual(len(reopened.accepted), 9000)
        finally:
            reopened.stop()

    def test_8c_expired_record_not_reloaded(self):
        # a record whose commit expired 60s ago must not be
        # reloaded (pre-fix the load kept it: expiry < now - 300s
        # was the skip threshold; the marker threshold is expiry
        # < now, and the load now matches it).
        prep = self.customer.prepare(ORDER, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, ORDER)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        expired = copy.deepcopy(rec)
        expired["commit"]["ts"] = now_s() - 120
        expired["commit"]["expiry"] = now_s() - 60
        body = {k: v for k, v in expired["commit"].items() if k != "sig"}
        expired["commit"]["sig"] = sign_body(self.customer.key, body)
        fresh_outbox = os.path.join(self.tmp.name, "outbox2.jsonl")
        with open(fresh_outbox, "wb") as fh:
            fh.write(canonical(expired) + b"\n")
        # same key as the customer: the record belongs to this phone,
        # so only the expiry threshold decides whether it loads
        cust2 = Phone("cust2", "customer", outbox_path=fresh_outbox,
                      state_path=os.path.join(self.tmp.name, "c2.json"),
                      key=self.customer.key)
        try:
            self.assertEqual(cust2._load_outbox_unlocked(), [])
        finally:
            cust2.stop()
        # the live record still loads
        self.assertEqual(len(self.customer._load_outbox_unlocked()), 1)


class Fix9Test(unittest.TestCase):
    def test_9_rate_keyed_by_host_group(self):
        self.assertEqual(_host_group(("2001:db8::1", 40000)),
                         _host_group(("2001:db8::2", 40000)))
        self.assertNotEqual(_host_group(("2001:db8::1", 40000)),
                            _host_group(("2001:db8:1::1", 40000)))
        srv = _Server(lambda msg: {"ok": True})
        try:
            # _rate_allow takes the host-GROUP key: callers pass the
            # group, never the raw source IP (see _serve, where the
            # parameter is aliased ip = key). A raw IP string is a
            # different key by contract, so the test passes groups.
            g1 = _host_group(("2001:db8::1", 40000))
            g2 = _host_group(("2001:db8:1::1", 40000))
            for _ in range(240):  # drain the /64 burst
                self.assertTrue(srv._rate_allow(g1))
            # same /64, different address: no fresh bucket (pre-fix
            # the rotated address got a fresh bucket -> True)
            self.assertFalse(srv._rate_allow(g1))
            # different /64: fresh bucket
            self.assertTrue(srv._rate_allow(g2))
        finally:
            srv.stop()


    def test_9b_live_group_shared_across_loopback_aliases(self):
        # live path through _loop/_serve: two loopback aliases
        # (127.0.0.2, 127.0.0.3) are ONE host group, so draining the
        # bucket from one starves the other. Pre-fix each literal IP
        # had its own bucket and the second alias got a fresh burst.
        # RATE_PER_SEC is patched to 0 for the test so refill cannot
        # smuggle a token back in between drain and probe.
        import v13 as v13mod
        srv = _Server(lambda msg: {"ok": True})
        try:
            old_burst, old_rate = v13mod.RATE_BURST, v13mod.RATE_PER_SEC
            v13mod.RATE_BURST, v13mod.RATE_PER_SEC = 5, 0.0
            try:
                def _ask(src):
                    s = socket.socket()
                    s.bind((src, 0))
                    s.settimeout(2.0)
                    s.connect(srv.addr)
                    s.sendall(b'{"cmd":"x","proto":1}\n')
                    try:
                        return s.recv(4096)
                    finally:
                        s.close()
                for _ in range(5):
                    self.assertTrue(_ask("127.0.0.2").startswith(b"{"))
                # same alias, bucket drained: refused -- v13.28-fix-A
                # (R8-M6, CHANGED EXPECTATION, documented): the
                # refusal is now an explicit {"error": "busy"}
                # reply instead of a silent EOF.  The pinned
                # property (the bucket is shared, so the alias
                # gets no fresh burst) is unchanged.
                self.assertEqual(_ask("127.0.0.2"),
                                 b'{"error": "busy"}\n')
                # different alias, SAME /24 group: also refused
                # (pre-fix: fresh bucket, reply ok)
                self.assertEqual(_ask("127.0.0.3"),
                                 b'{"error": "busy"}\n')
            finally:
                v13mod.RATE_BURST, v13mod.RATE_PER_SEC = old_burst, old_rate
        finally:
            srv.stop()


class Fix10Test(unittest.TestCase):
    def test_10_restarted_point_rejects_old_beacon(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = os.path.join(tmp.name, "mp.json")
        phone = Phone("p10", "peer")
        try:
            point = MeetingPoint("mp10", state_path=state)
            try:
                self.assertEqual(phone.announce([point], "beni-suef"), 1)
                # a beacon minted between the two announces: its seq
                # is older than the second announce's beacon (the
                # seq is a per-phone monotonic counter) and it is
                # still unexpired, so it is exactly the replay
                # shape a restart used to accept.
                b_old = make_beacon(phone, "beni-suef")
                self.assertEqual(phone.announce([point], "beni-suef"), 1)
                reply = rpc(point.addr,
                            {"cmd": "lookup", "proto": 1,
                             "region": "beni-suef"})
                seqs = [b["seq"] for b in reply.get("beacons", [])
                        if b["peer_id"] == phone.peer_id]
                self.assertEqual(len(seqs), 1)
                stored_seq = seqs[0]
                self.assertGreater(stored_seq, b_old["seq"])
            finally:
                point.stop()
            # restart: the point reloads the newest beacon
            point2 = MeetingPoint("mp10b", state_path=state)
            try:
                reply = rpc(point2.addr,
                            {"cmd": "lookup", "proto": 1,
                             "region": "beni-suef"})
                seqs = [b["seq"] for b in reply.get("beacons", [])
                        if b["peer_id"] == phone.peer_id]
                self.assertEqual(seqs, [stored_seq])
                # the old (still unexpired) beacon must be stale now
                reply = rpc(point2.addr,
                            {"cmd": "announce", "proto": 1, "beacon": b_old})
                self.assertIn("error", reply, reply)
                # a newer beacon is still accepted
                b_new = make_beacon(phone, "beni-suef")
                self.assertGreater(b_new["seq"], stored_seq)
                reply = rpc(point2.addr,
                            {"cmd": "announce", "proto": 1, "beacon": b_new})
                self.assertTrue(reply.get("ok"), reply)
            finally:
                point2.stop()
        finally:
            phone.stop()


class Fix11Test(unittest.TestCase):
    def test_11_restore_suffix_refused(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = os.path.join(tmp.name, "state.json")
        with self.assertRaises(ValueError):
            Phone("x", "peer", state_path=state,
                  outbox_path=state + ".restore")
        with self.assertRaises(ValueError):
            Phone("x", "peer",
                  outbox_path=os.path.join(tmp.name, "o.restore"))
        ok = Phone("x", "peer", state_path=state,
                   outbox_path=os.path.join(tmp.name, "o.jsonl"))
        try:
            self.assertFalse(ok._state_corrupt)
        finally:
            ok.stop()


if __name__ == "__main__":
    unittest.main()
