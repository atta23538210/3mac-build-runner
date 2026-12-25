#!/usr/bin/env python3
"""Stress / attack / outage / restart tests for v13.

Mahmoud asked for pressure, attacks, outage and restart testing on top of
the chaos pass. Localhost simulation only: this measures load behaviour,
flood resistance and recovery of the prototype logic, not carrier NAT.

Run: python3 -m unittest -v test_stress
"""
import copy
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

import v13
from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import (Down, KeyPair, MeetingPoint, Phone, canonical, encrypt_to,
                 make_beacon, now_s, rpc)


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class StubPhone:
    """Minimal phone-like object for minting Sybil beacons cheaply."""

    def __init__(self, i):
        self.key = KeyPair()
        self.peer_id = self.key.key_id
        self.label = f"sybil-{i}"
        self.role = "peer"
        self.addr = ("127.0.0.1", 40000 + i)
        self._lock = threading.Lock()
        self._beacon_seq = 0


class StressTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
        for p in self.points + self.extra:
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

    def flow(self, customer, o, rest_b=None, peer_bs=None):
        prep = customer.prepare(o, rest_b or self.rest_b,
                                peer_bs or self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    # ---------------- load ----------------
    def test_many_customers_concurrent_orders_exactly_once(self):
        customers = [Phone(f"cust-{i}", "customer") for i in range(8)]
        self.extra += customers
        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(self.flow, c, order(f"load-{i}"))
                    for i, c in enumerate(customers)]
            records = [f.result()[1] for f in futs]
            futs = [pool.submit(c.propagate, r, retries=3, backoff=0.05)
                    for c, r in zip(customers, records)]
            results = [f.result() for f in futs]
        elapsed = time.perf_counter() - t0
        print(f"\n[stress] 8 customers concurrent full flow: {elapsed:.2f}s")
        self.assertTrue(all(r["state"] == "ACCEPTED" for r in results),
                        results)
        self.assertEqual(len(self.restaurant.orders_received), 8)
        self.assertEqual(
            len({r["commit"]["nonce"] for r in records}), 8)

    def test_concurrent_distinct_commits_all_accepted_once(self):
        records = [self.flow(self.customer, order(f"distinct-{i}"))[1]
                   for i in range(16)]
        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(
                lambda r: self.customer.propagate(r, retries=3,
                                                  backoff=0.05), records))
        elapsed = time.perf_counter() - t0
        print(f"\n[stress] 16 concurrent distinct commits: {elapsed:.2f}s")
        self.assertTrue(all(r["state"] == "ACCEPTED" for r in results),
                        results)
        self.assertEqual(len(self.restaurant.orders_received), 16)

    def test_duplicate_commit_burst_accepted_once(self):
        _, rec = self.flow(self.customer, order("burst-1"))
        with ThreadPoolExecutor(max_workers=24) as pool:
            results = list(pool.map(
                lambda _: self.customer.propagate(rec, retries=3,
                                                  backoff=0.05),
                range(24)))
        self.assertTrue(all(r["state"] == "ACCEPTED" for r in results),
                        results)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_slow_peer_addr_does_not_block_commit_with_blob(self):
        # a commit whose peer_addrs point at a slow/blackhole endpoint
        # must not head-of-line block the restaurant when the customer
        # already supplied the (hash-checked) ciphertext directly
        _, rec = self.flow(self.customer, order("slow-peer-1"))
        slow = Phone("slow", "peer")
        self.extra.append(slow)

        def delay(msg, orig):
            time.sleep(3)
            return orig(msg)
        orig = slow._handle
        slow._handle = lambda msg: delay(msg, orig)
        slow.server.handler = slow._handle
        rec2 = {**rec, "peer_addrs": [list(slow.addr)]}
        t0 = time.perf_counter()
        done = self.customer.propagate(rec2, retries=1)
        elapsed = time.perf_counter() - t0
        print(f"\n[stress] commit with slow peer addr: {elapsed:.2f}s")
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertLess(elapsed, 1.0)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_many_peers_discovery_and_prepare(self):
        peers = [Phone(f"extra-peer-{i}", "peer", state_path=os.path.join(self.tmp.name, f"extra-{i}.json")) for i in range(19)]
        self.extra += peers
        for p in peers:
            p.announce(self.points, "beni-suef")
        beacons = self.customer.discover(self.points, "beni-suef")
        self.assertGreaterEqual(
            len([b for b in beacons if b["role"] == "peer"]), 24)
        peer_bs = [b for b in beacons if b["role"] == "peer"]
        _, rec = self.flow(self.customer, order("many-peers-1"),
                           peer_bs=peer_bs)
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")

    def test_large_order_near_cap_and_oversized_refused(self):
        big = order("big-1", items=[{"name": "x" * 120, "qty": 1,
                                     "price_piasters": 100}
                                    for _ in range(100)],
                    address="a" * 512, total_piasters=10000)
        self.assertLessEqual(len(canonical(big)), v13.MAX_ORDER)
        _, rec = self.flow(self.customer, big)
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        huge = order("huge-1", items=[{"name": "y" * 128, "qty": 1,
                                       "price_piasters": 100}
                                      for _ in range(100)],
                     address="b" * 512,
                     note="z" * 60000)
        with self.assertRaises(Exception):
            self.customer.prepare(huge, self.rest_b, self.peer_bs)

    # ---------------- flood / attack ----------------
    def test_malformed_flood_then_legit_order(self):
        peer = self.peers[0]
        payloads = [b"not json\n", b"[1,2,3]\n", b'{"cmd":5}\n',
                    b'{"cmd":"store"}\n',
                    b'{"cmd":"lookup","region":"x","region":"x"}\n',
                    b"[" * 5000 + b"]" * 5000 + b"\n",
                    b'{"cmd":"challenge","challenge":"' + b"A" * 100000
                    + b'"}\n',
                    b'{"x":' + b"9" * 100000 + b"}\n"]

        def blast(i):
            try:
                with socket.create_connection(peer.addr, timeout=3) as s:
                    s.sendall(payloads[i % len(payloads)])
                    return s.recv(65536)
            except OSError:
                return b"error"
        with ThreadPoolExecutor(max_workers=24) as pool:
            replies = list(pool.map(blast, range(120)))
        self.assertTrue(all(b"error" in r for r in replies))
        _, rec = self.flow(self.customer, order("after-flood-1"))
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")

    def test_slow_loris_connections_recover(self):
        peer = self.peers[0]
        socks = []
        try:
            for _ in range(40):            # more than MAX_CONN, partial
                s = socket.create_connection(peer.addr, timeout=3)
                s.sendall(b'{"cmd":"challenge"')   # never completed
                socks.append(s)
            time.sleep(0.3)
        finally:
            for s in socks:
                s.close()
        # after the flood drains the phone must serve again (no leaked
        # semaphore slots / dead server)
        deadline = time.time() + 5
        while True:
            try:
                reply = rpc(peer.addr, {"cmd": "challenge", "proto": 1,
                                        "challenge": "abcdefgh"},
                            timeout=1)
                if "sig" in reply:
                    break
            except Exception:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
        _, rec = self.flow(self.customer, order("after-loris-1"))
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")

    def test_unsigned_and_replayed_store_refused(self):
        prep, _ = self.flow(self.customer, order("store-auth-1"))
        peer = self.peers[0]
        nonce = "b" * 32
        unsigned = {"cmd": "store", "proto": 1, "order_id": "ord-" + nonce,
                    "blob": prep["blob"], "hash": prep["hash"],
                    "nonce": nonce, "revision": 1, "ttl": 3600,
                    "customer_pub": self.customer.key.pub_b64,
                    "restaurant_pub": self.restaurant.key.pub_b64}
        self.assertIn("error", rpc(peer.addr, unsigned))
        # a captured signed store replayed later must not extend expiry
        # (blob AAD must bind this nonce, v13.17: prep blob is bound
        # to its own nonce and would be refused here)
        blob = encrypt_to(
            self.restaurant.key.pub_b64, b"{}",
            context=self.customer._blob_context(
                self.customer.key.pub_b64,
                self.restaurant.key.pub_b64, nonce, 1))
        msg = self.customer._store_msg("ord-" + nonce, blob,
                                       prep["hash"], nonce, 1,
                                       self.restaurant.key.pub_b64,
                                       peer_id=peer.peer_id)
        first = rpc(peer.addr, msg)
        self.assertIn("receipt", first)
        expiry1 = peer.stored["ord-" + nonce]["expiry"]
        time.sleep(1.1)
        rpc(peer.addr, msg)                # replay, identical bytes
        self.assertEqual(peer.stored["ord-" + nonce]["expiry"], expiry1)

    def test_store_flood_one_customer_quota_legit_still_served(self):
        prep, _ = self.flow(self.customer, order("quota-seed"))
        peer = self.peers[0]
        attacker = Phone("attacker", "customer")
        self.extra.append(attacker)
        accepted = 0
        for i in range(90):
            nonce = f"{i:032x}"
            blob = encrypt_to(
                self.restaurant.key.pub_b64, b"{}",
                context=attacker._blob_context(
                    attacker.key.pub_b64,
                    self.restaurant.key.pub_b64, nonce, 1))
            msg = attacker._store_msg("ord-" + nonce, blob,
                                      prep["hash"], nonce, 1,
                                      self.restaurant.key.pub_b64,
                                      peer_id=peer.peer_id)
            if "receipt" in rpc(peer.addr, msg):
                accepted += 1
        print(f"\n[stress] attacker stores accepted: {accepted}/90")
        self.assertLessEqual(accepted, v13.MAX_STORED_PER_CUSTOMER)
        # a different legit customer can still store on the same peer
        _, rec = self.flow(self.customer, order("quota-legit"))
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")

    def test_fetch_replay_refused(self):
        prep, _ = self.flow(self.customer, order("fetch-replay-1"))
        peer = next(p for p in self.peers
                    if p.peer_id == prep["receipts"][0]["peer_id"])
        ts = now_s()
        body = {"type": "fetch", "proto": 1, "order_id": prep["order_id"], "ts": ts,
                "req": "0123456789abcdef", "peer_id": peer.peer_id}
        msg = {"cmd": "fetch", "proto": 1, "order_id": prep["order_id"], "ts": ts,
               "req": body["req"], "peer_id": peer.peer_id,
               "pub": self.customer.key.pub_b64,
               "sig": sign_body(self.customer.key, body)}
        first = rpc(peer.addr, msg)
        self.assertIn("blob", first)
        second = rpc(peer.addr, msg)       # captured replay
        self.assertIn("error", second)

    def test_invalid_commit_flood_legit_still_accepted(self):
        _, rec = self.flow(self.customer, order("commit-flood-1"))
        evil = copy.deepcopy(rec)
        evil["commit"] = {**evil["commit"], "sig": KeyPair().sign(b"x")}

        def blast(_):
            try:
                return rpc(self.restaurant.addr,
                           {"cmd": "commit", "proto": 1, "commit": evil["commit"],
                            "peer_addrs": evil["peer_addrs"]}, timeout=3)
            except Exception as exc:
                return {"error": type(exc).__name__}
        with ThreadPoolExecutor(max_workers=20) as pool:
            replies = list(pool.map(blast, range(40)))
        self.assertTrue(all("error" in r for r in replies))
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_invalid_beacon_flood_then_discovery(self):
        good = make_beacon(self.restaurant, "beni-suef")
        forged = {**good, "addr": ["127.0.0.1", 9]}

        def blast(_):
            try:
                return rpc(self.points[0].addr,
                           {"cmd": "announce", "proto": 1, "beacon": forged}, timeout=3)
            except Exception as exc:
                return {"error": type(exc).__name__}
        with ThreadPoolExecutor(max_workers=20) as pool:
            replies = list(pool.map(blast, range(60)))
        self.assertTrue(all("error" in r for r in replies))
        beacons = self.customer.discover(self.points, "beni-suef")
        self.assertTrue(any(b["peer_id"] == self.restaurant.peer_id
                            for b in beacons))

    def test_sybil_crowd_restaurant_found_on_repeat_lookup(self):
        point = MeetingPoint("crowded")
        self.extra.append(point)
        stubs = [StubPhone(i) for i in range(150)]
        with ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(
                lambda s: rpc(point.addr,
                              {"cmd": "announce", "proto": 1,
                               "beacon": make_beacon(s, "beni-suef")}),
                stubs))
        self.restaurant.announce([point], "beni-suef")
        for p in self.peers:
            p.announce([point], "beni-suef")
        fresh = Phone("fresh", "customer")
        self.extra.append(fresh)
        found = False
        for _ in range(10):                # rotating lookup windows
            beacons = fresh.discover([point], "beni-suef")
            if any(b["peer_id"] == self.restaurant.peer_id
                   for b in beacons):
                found = True
                break
        self.assertTrue(found, "restaurant crowded out of lookup forever")

    # ---------------- outage / partition / restart loops ----------------
    def test_partition_queue_then_heal_exactly_once(self):
        records = [self.flow(self.customer, order(f"partition-{i}"))[1]
                   for i in range(5)]
        for pt in self.points:
            pt.stop()
        self.restaurant.stop()
        for p in self.peers[:3]:
            p.stop()
        for rec in records:                # honest queueing, no false ok
            result = self.customer.propagate(rec, retries=1)
            self.assertEqual(result["state"], "CONFIRMED_LOCAL")
        self.assertEqual(len(self.customer.load_outbox()), 5)
        # heal: restaurant returns (same key), peers return
        rest = Phone("restaurant-1", "restaurant", key=self.restaurant.key)
        self.extra.append(rest)
        self.restaurant = rest
        for rec in records:
            rec["restaurant_addr"] = list(rest.addr)
            done = self.customer.propagate(rec, retries=3, backoff=0.05)
            self.assertEqual(done["state"], "ACCEPTED", done)
        for rec in records:                # duplicate sweep: still once
            self.customer.propagate(rec)
        self.assertEqual(len(rest.orders_received), 5)

    def test_restart_loops_restaurant_peer_customer(self):
        state = os.path.join(self.tmp.name, "rest-state.json")
        rest = Phone("restaurant-1", "restaurant", state_path=state)
        self.extra.append(rest)
        ORDER["restaurant"] = rest.peer_id
        try:
            rest.announce(self.points, "beni-suef")
            beacons = self.customer.discover(self.points, "beni-suef")
            rest_b = next(b for b in beacons
                          if b["peer_id"] == rest.peer_id)
            old_rec = None
            for cycle in range(8):
                o = order(f"restart-loop-{cycle}")
                prep = self.customer.prepare(o, rest_b, self.peer_bs)
                self.assertEqual(prep["state"], "PREPARED")
                rec = self.customer.confirm(prep, o)
                self.assertEqual(
                    self.customer.propagate(rec)["state"], "ACCEPTED")
                if old_rec is not None:    # dedupe survives every restart
                    dup = {**old_rec,
                           "restaurant_addr": list(rest.addr)}
                    self.assertEqual(
                        self.customer.propagate(dup)["state"], "ACCEPTED")
                old_rec = rec
                key = rest.key
                rest.stop()
                rest = Phone("restaurant-1", "restaurant",
                             state_path=state, key=key)
                self.extra.append(rest)
                rest.announce(self.points, "beni-suef")
                beacons = self.customer.discover(self.points, "beni-suef")
                rest_b = next(b for b in beacons
                              if b["peer_id"] == rest.peer_id)
            self.assertEqual(len(rest.orders_received), 8)
        finally:
            ORDER["restaurant"] = self.restaurant.peer_id

    def test_half_peers_killed_mid_concurrent_prepare(self):
        customers = [Phone(f"mid-{i}", "customer") for i in range(6)]
        self.extra += customers
        killer = threading.Thread(
            target=lambda: (time.sleep(0.05),
                            [p.stop() for p in self.peers[:2]]))
        killer.start()
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(self.flow, c, order(f"midkill-{i}"))
                    for i, c in enumerate(customers)]
            records = [f.result()[1] for f in futs]
        killer.join()
        for c, rec in zip(customers, records):
            done = c.propagate(rec, retries=3, backoff=0.05)
            self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 6)

    def test_server_stop_closes_inflight_connection(self):
        peer = self.peers[0]

        def delay(msg, orig):
            time.sleep(2)
            return orig(msg)
        orig = peer._handle
        peer._handle = lambda msg: delay(msg, orig)
        peer.server.handler = peer._handle
        outcome = {}

        def call():
            try:
                outcome["reply"] = rpc(
                    peer.addr, {"cmd": "challenge", "proto": 1,
                                "challenge": "abcdefgh"}, timeout=5)
            except Exception as exc:
                outcome["error"] = type(exc).__name__
        t = threading.Thread(target=call)
        t.start()
        time.sleep(0.3)                    # request is in flight
        peer.stop()                        # device dies mid-request
        t.join(timeout=5)
        self.assertFalse(t.is_alive())
        self.assertIn("error", outcome)    # no success from a dead phone

    def test_state_save_failure_rolls_back(self):
        # v13.4 creates missing private parents, so simulate an
        # unwritable state target with a directory in place of the file
        bad_state = os.path.join(self.tmp.name, "bad-state.json")
        os.mkdir(bad_state)
        bad_peer = Phone("badstate", "peer", state_path=bad_state)
        self.extra.append(bad_peer)
        prep, _ = self.flow(self.customer, order("save-fail-seed"))
        nonce = "c" * 32
        msg = self.customer._store_msg("ord-" + nonce, prep["blob"],
                                       prep["hash"], nonce, 1,
                                       self.restaurant.key.pub_b64,
                                       peer_id=bad_peer.peer_id)
        reply = rpc(bad_peer.addr, msg)
        self.assertIn("error", reply)
        self.assertEqual(bad_peer.stored, {})   # no phantom receipt state

    def test_tampered_local_blob_heal_does_not_poison_peers(self):
        from v13 import encrypt_to
        prep, rec = self.flow(self.customer, order("poison-1"))
        bad = copy.deepcopy(rec)
        bad["blob"] = encrypt_to(self.restaurant.key.pub_b64, b"garbage")
        self.restaurant.stop()
        result = self.customer.propagate(bad, retries=1)
        self.assertEqual(result["state"], "CONFIRMED_LOCAL")
        for peer in self.peers:            # genuine copies untouched
            if prep["order_id"] in peer.stored:
                self.assertEqual(peer.stored[prep["order_id"]]["blob"],
                                 rec["blob"])
        rest = Phone("restaurant-1", "restaurant", key=self.restaurant.key)
        self.extra.append(rest)
        bad["restaurant_addr"] = list(rest.addr)
        done = self.customer.propagate(bad, retries=1)
        self.assertEqual(done["state"], "ACCEPTED", done)  # via peers
        self.assertEqual(len(rest.orders_received), 1)

    def test_memory_caps_prepared_confirmed_known(self):
        for i in range(1200):
            self.customer._prepared_cache[f"old-{i}"] = {"state": "DRAFT"}
            self.customer._confirmed[f"{i:032x}"] = {"state": "X"}
        _, rec = self.flow(self.customer, order("caps-1"))
        self.assertLessEqual(len(self.customer._prepared_cache),
                             v13.MAX_PREPARED_CACHE)
        self.assertLessEqual(len(self.customer._confirmed),
                             v13.MAX_CONFIRMED_CACHE)
        now = now_s()
        for i in range(2000):
            self.customer.known[f"{i:032x}"] = {
                "peer_id": f"{i:032x}", "region": "beni-suef",
                "expiry": now + 3600, "seq": i}
        self.customer.discover(self.points, "beni-suef")
        self.assertLessEqual(len(self.customer.known), v13.MAX_KNOWN)

    def test_accepted_dedupe_prunes_expired_when_full(self):
        _, rec = self.flow(self.customer, order("prune-1"))
        old_ts = now_s() - v13.COMMIT_MAX_AGE - 1000
        for i in range(4):
            nonce = f"{1000 + i:032x}"
            self.restaurant.accepted[nonce] = {
                "accept": {"ts": old_ts}, "hash": "0" * 64,
                "order_id": "ord-" + nonce}
        saved = v13.MAX_ACCEPTED
        v13.MAX_ACCEPTED = 4
        try:
            done = self.customer.propagate(rec)
        finally:
            v13.MAX_ACCEPTED = saved
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
