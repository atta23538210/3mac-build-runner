#!/usr/bin/env python3
"""Chaos/failure tests for v13: device crash, restart, forged receipts,
duplicate orders, network cut at every stage (discovery, prepare,
confirm, deliver, accept). Run: python3 -m unittest -v test_chaos

Honest scope: localhost simulation. Killing a Phone = stopping its TCP
server; restart = new Phone with same key (new address), optionally same
outbox/state files. This cannot prove carrier NAT or Android behavior.
"""
import copy
import json
import os
import random
import tempfile
import threading
import time
import unittest

from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import (Down, KeyPair, MeetingPoint, Phone, canonical,
                 encrypt_to, make_beacon, now_s, rpc)


def order(crid=None, **kw):
    o = copy.deepcopy(ORDER)
    o.update(kw)
    if crid:
        o["client_request_id"] = crid
    return o


class ChaosTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []          # phones/points created mid-test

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

    # ---------- helpers ----------
    def prepared(self, o=None):
        prep = self.customer.prepare(o or order(), self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        return prep

    def confirmed(self, o=None):
        o = o or order()
        prep = self.prepared(o)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def restart(self, phone, state_path=None, outbox_path=None):
        """Crash + restart: same identity key, new address."""
        key, label, role = phone.key, phone.label, phone.role
        phone.stop()
        new = Phone(label, role, key=key,
                    state_path=state_path or phone.state_path,
                    outbox_path=outbox_path or phone.outbox_path)
        self.extra.append(new)
        return new

    def rediscover(self, phones):
        for ph in phones:
            ph.announce(self.points, "beni-suef")
        return self.customer.discover(self.points, "beni-suef")

    def wrap_handler(self, phone, fn):
        orig = phone._handle
        phone._handle = lambda msg: fn(msg, orig)
        phone.server.handler = phone._handle
        return orig

    # ---------- stage: discovery ----------
    def test_points_die_after_discovery_flow_continues(self):
        for pt in self.points:
            pt.stop()
        prep, rec = self.confirmed()
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_points_restart_empty_reannounce_recovers(self):
        for pt in self.points:
            pt.stop()
        self.points = [MeetingPoint(f"mp-new{i}") for i in range(3)]
        self.extra += self.points
        fresh = Phone("fresh", "customer")
        self.extra.append(fresh)
        self.assertEqual(fresh.discover(self.points, "beni-suef"), [])
        beacons = self.rediscover([self.restaurant, *self.peers])
        self.assertTrue(any(b["role"] == "restaurant" for b in beacons))
        self.assertEqual(len([b for b in beacons if b["role"] == "peer"]), 5)

    def test_restarted_phone_beacon_outranks_precrash(self):
        # regression: beacon seq used to reset to 0 on restart, so meeting
        # points rejected the new beacon as stale and kept the dead addr
        old_addr = list(self.restaurant.addr)
        self.restaurant = self.restart(self.restaurant)
        self.assertNotEqual(list(self.restaurant.addr), old_addr)
        beacons = self.rediscover([self.restaurant])
        rest = [b for b in beacons if b["peer_id"] == self.restaurant.peer_id]
        self.assertEqual(len(rest), 1)
        self.assertEqual(rest[0]["addr"], list(self.restaurant.addr))

    def test_only_lying_point_up_no_trusted_restaurant(self):
        for pt in self.points:
            pt.stop()
        liar = MeetingPoint("liar")
        self.extra.append(liar)
        good = make_beacon(self.restaurant, "beni-suef")
        liar.beacons = {good["peer_id"]: {**good, "addr": ["127.0.0.1", 9]}}
        fresh = Phone("fresh2", "customer")
        self.extra.append(fresh)
        self.assertEqual(fresh.discover([liar], "beni-suef"), [])

    # ---------- stage: prepare ----------
    def test_most_peers_dead_prepare_uses_survivors(self):
        for peer in self.peers[:3]:
            peer.stop()
        prep = self.prepared()
        self.assertEqual(len(prep["receipts"]), 2)

    def test_all_peers_dead_draft_then_recovery(self):
        for peer in self.peers:
            peer.stop()
        prep = self.customer.prepare(order(), self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "DRAFT")
        self.assertEqual(prep["receipts"], [])
        self.assertEqual(self.customer.confirm(prep, order())["state"],
                         "DRAFT")          # no false confirm
        self.peers = [self.restart(p) for p in self.peers]
        beacons = self.rediscover(self.peers)
        self.peer_bs = [b for b in beacons if b["role"] == "peer"]
        prep, rec = self.confirmed()
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")

    def test_peer_crashes_after_store_before_receipt(self):
        def crash_after_store(msg, orig):
            reply = orig(msg)
            if msg.get("cmd") == "store":
                raise ConnectionError("crash before receipt")
            return reply
        for peer in self.peers[:3]:
            self.wrap_handler(peer, crash_after_store)
        prep = self.prepared()             # other 2 peers carry it
        self.assertEqual(len(prep["receipts"]), 2)

    def test_peer_crashes_on_fetchback_receipt_not_counted(self):
        def crash_on_fetch(msg, orig):
            if msg.get("cmd") == "fetch":
                raise ConnectionError("crash on fetch-back")
            return orig(msg)
        for peer in self.peers[:3]:
            self.wrap_handler(peer, crash_on_fetch)
        prep = self.prepared()
        good_ids = {p.peer_id for p in self.peers[3:]}
        self.assertEqual({r["peer_id"] for r in prep["receipts"]}, good_ids)

    def test_lying_peer_receipt_without_possession_not_counted(self):
        def lie(msg, orig):
            if msg.get("cmd") == "store":
                receipt = {"type": "receipt", "proto": 1, "order_id": msg["order_id"],
                           "hash": msg["hash"], "nonce": msg["nonce"],
                           "revision": msg["revision"],
                           "peer_id": liar.peer_id, "pub": liar.key.pub_b64,
                           "expiry": now_s() + 3600}
                return {"receipt": {**receipt, "sig": liar.key.sign(
                    canonical(receipt))}}
            return {"error": "not stored"}   # fetch-back exposes the lie
        for liar in self.peers[:3]:
            self.wrap_handler(liar, lie)
        prep = self.prepared()
        good_ids = {p.peer_id for p in self.peers[3:]}
        self.assertEqual({r["peer_id"] for r in prep["receipts"]}, good_ids)

    def test_slow_peer_does_not_block_prepare(self):
        def slow(msg, orig):
            if msg.get("cmd") == "store":
                time.sleep(1.2)
            return orig(msg)
        for peer in self.peers[:3]:
            self.wrap_handler(peer, slow)
        t0 = time.perf_counter()
        prep = self.prepared()
        elapsed = time.perf_counter() - t0
        self.assertEqual(len(prep["receipts"]), 2)
        self.assertLess(elapsed, 1.0)      # race: never wait on slow peer

    def test_forged_receipt_battery(self):
        prep = self.prepared()
        r0, r1 = prep["receipts"]
        b0 = prep["peer_beacons"][0]
        args = (prep["order_id"], prep["hash"], prep["nonce"], 1)
        # replayed receipt from another order
        prep2 = self.prepared(order(crid="other-order"))
        self.assertFalse(Phone._receipt_valid(prep2["receipts"][0], *args))
        # swapped peer beacon
        self.assertFalse(Phone._receipt_valid(
            r0, *args, prep["peer_beacons"][1]))
        # expiry extended without re-signing
        self.assertFalse(Phone._receipt_valid(
            {**r0, "expiry": now_s() + 86400}, *args, b0))
        # revision / hash / nonce tampered
        for bad in [{**r0, "revision": 2}, {**r0, "hash": "0" * 64},
                    {**r0, "nonce": "0" * 32}]:
            self.assertFalse(Phone._receipt_valid(bad, *args, b0))
        # attacker key signing while claiming the real peer_id
        atk = KeyPair()
        forged = {k: v for k, v in r0.items() if k != "sig"}
        forged["pub"] = atk.pub_b64        # peer_id no longer matches key
        forged["sig"] = sign_body(atk, forged)
        self.assertFalse(Phone._receipt_valid(forged, *args, b0))
        # same receipt twice is not two receipts
        dup = {**prep, "receipts": [r0, r0],
               "peer_beacons": [b0, b0]}
        self.assertEqual(self.customer.confirm(dup, order())["state"],
                         "DRAFT")
        # the genuine pair still confirms
        self.assertEqual(self.customer.confirm(prep, order())["state"],
                         "CONFIRMED_LOCAL")

    # ---------- stage: confirm ----------
    def test_confirm_offline_customer_restart_then_deliver(self):
        prep, rec = self.confirmed()
        self.customer = self.restart(self.customer,
                                     outbox_path=self.outbox)
        saved = self.customer.load_outbox()
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["commit"]["nonce"], prep["nonce"])
        done = self.customer.propagate(saved[0])
        self.assertEqual(done["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_crash_mid_confirm_append_torn_line_reconfirm(self):
        prep = self.prepared()
        with open(self.outbox, "a", encoding="utf-8") as fh:
            fh.write('{"state":"CONFIRMED_LOCAL","commit":{"nonce":"'
                     + prep["nonce"] + '","ha')   # torn write, crash
        rec = self.customer.confirm(prep, order())
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL")
        self.assertEqual(len(self.customer.load_outbox()), 1)
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_concurrent_confirm_same_record_one_outbox_line(self):
        prep = self.prepared()
        results = []
        threads = [threading.Thread(
            target=lambda: results.append(
                self.customer.confirm(prep, order())))
            for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertTrue(all(r["state"] == "CONFIRMED_LOCAL" for r in results))
        self.assertEqual(len({r["commit"]["sig"] for r in results}), 1)
        self.assertEqual(len(self.customer.load_outbox()), 1)

    def test_double_tap_same_client_request_id_one_order(self):
        o = order(crid="tap-1")
        prep1 = self.customer.prepare(o, self.rest_b, self.peer_bs)
        prep2 = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep1["nonce"], prep2["nonce"])
        self.assertEqual(prep1["order_id"], prep2["order_id"])
        rec = self.customer.confirm(prep2, o)
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)
        # a genuinely new request (new id) is a second order
        o2 = order(crid="tap-2")
        prep3 = self.customer.prepare(o2, self.rest_b, self.peer_bs)
        rec3 = self.customer.confirm(prep3, o2)
        self.assertEqual(self.customer.propagate(rec3)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 2)

    def test_crash_after_prepare_reprepare_same_request_dedupes(self):
        o = order(crid="crash-prepare-1")
        prep1 = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep1["state"], "PREPARED")
        # customer crashes before confirm; prepared state was in memory
        self.customer = self.restart(self.customer,
                                     outbox_path=self.outbox)
        beacons = self.rediscover([self.restaurant, *self.peers])
        self.rest_b = next(b for b in beacons
                           if b["peer_id"] == self.restaurant.peer_id)
        self.peer_bs = [b for b in beacons if b["role"] == "peer"]
        prep2 = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED")
        self.assertEqual(prep2["nonce"], prep1["nonce"])   # same order
        rec = self.customer.confirm(prep2, o)
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_same_request_id_different_basket_conflict(self):
        o = order(crid="conflict-1")
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED")
        changed = order(crid="conflict-1", address="different-address")
        prep2 = self.customer.prepare(changed, self.rest_b, self.peer_bs)
        # v13.2: a newer customer-signed revision supersedes an
        # uncommitted draft (cart edit); exactly one basket can confirm
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        self.assertEqual(prep2["revision"], prep["revision"] + 1)
        rec = self.customer.confirm(prep2, changed)
        self.assertEqual(self.customer.confirm(prep, o)["state"], "DRAFT")
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received, [changed])

    # ---------- stage: deliver ----------
    def test_restaurant_dead_at_deliver_then_restart_refresh(self):
        prep, rec = self.confirmed()
        self.restaurant.stop()
        result = self.customer.propagate(rec, retries=2, backoff=0.05)
        self.assertEqual(result["state"], "CONFIRMED_LOCAL")  # honest
        self.restaurant = self.restart(self.restaurant)
        beacons = self.rediscover([self.restaurant])
        rec2 = self.customer.refresh_record(rec, beacons)
        self.assertEqual(rec2["restaurant_addr"],
                         list(self.restaurant.addr))
        self.assertEqual(self.customer.propagate(rec2)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_both_receipt_peers_dead_direct_blob_fallback(self):
        prep, rec = self.confirmed()
        for peer in self.peers:
            peer.stop()
        # customer alive with its copy; restaurant alive: must not stall
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_peer_restart_with_state_keeps_ciphertext(self):
        prep, rec = self.confirmed()
        receipt_ids = {r["peer_id"] for r in prep["receipts"]}
        new_addrs = []
        for i, peer in enumerate(self.peers):
            if peer.peer_id in receipt_ids:
                state = os.path.join(self.tmp.name, f"peer{i}.json")
                peer.state_path = state
                peer._save_state()
                new = self.restart(peer, state_path=state)
                new_addrs.append(list(new.addr))
        # customer dies too: restaurant must fetch from restarted peers,
        # no direct-blob fallback in this raw commit
        reply = rpc(self.restaurant.addr,
                    {"cmd": "commit", "proto": 1, "commit": rec["commit"],
                     "peer_addrs": new_addrs,
                     "receipts": rec["receipts"]})
        self.assertIn("accept", reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_network_flaps_during_propagate_retries(self):
        prep, rec = self.confirmed()
        attempts = {"n": 0}

        def flap(msg, orig):
            if msg.get("cmd") == "commit":
                attempts["n"] += 1
                if attempts["n"] <= 2:
                    return {"error": "network cut"}
            return orig(msg)
        self.wrap_handler(self.restaurant, flap)
        done = self.customer.propagate(rec, retries=3, backoff=0.05)
        self.assertEqual(done["state"], "ACCEPTED")
        self.assertEqual(done["attempts"], 3)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_stale_restaurant_address_refresh_recovers(self):
        # restaurant restarts after discovery; prepared record points at
        # the dead address, delivery fails honestly, refresh fixes it
        self.restaurant = self.restart(self.restaurant)
        prep, rec = self.confirmed()       # rest_b still has old addr
        result = self.customer.propagate(rec, retries=1)
        self.assertEqual(result["state"], "CONFIRMED_LOCAL")
        beacons = self.rediscover([self.restaurant])
        rec2 = self.customer.refresh_record(rec, beacons)
        self.assertEqual(self.customer.propagate(rec2)["state"], "ACCEPTED")

    def test_expired_peer_copies_healed_on_propagate(self):
        prep, rec = self.confirmed()
        for peer in self.peers:
            for stored in peer.stored.values():
                stored["expiry"] = now_s() - 1     # TTL passed everywhere
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # ---------- stage: accept / duplicates ----------
    def test_accept_reply_lost_retry_duplicate_once(self):
        prep, rec = self.confirmed()
        state = {"dropped": False}

        def drop_first_accept(msg, orig):
            reply = orig(msg)              # restaurant accepts + persists
            if msg.get("cmd") == "commit" and not state["dropped"]:
                state["dropped"] = True
                return {"error": "reply lost"}   # customer never sees it
            return reply
        self.wrap_handler(self.restaurant, drop_first_accept)
        first = self.customer.propagate(rec, retries=1)
        self.assertEqual(first["state"], "CONFIRMED_LOCAL")
        second = self.customer.propagate(rec, retries=1)
        self.assertEqual(second["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_restaurant_crash_after_accept_restart_duplicate(self):
        state = os.path.join(self.tmp.name, "rest.json")
        self.restaurant.state_path = state
        prep, rec = self.confirmed()
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.restaurant = self.restart(self.restaurant, state_path=state)
        beacons = self.rediscover([self.restaurant])
        rec2 = self.customer.refresh_record(rec, beacons)
        self.assertEqual(self.customer.propagate(rec2)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_two_customer_instances_same_account_one_order(self):
        prep, rec = self.confirmed()
        twin = Phone("customer-1", "customer", key=self.customer.key,
                     outbox_path=self.outbox)
        self.extra.append(twin)
        results = []
        threads = [threading.Thread(
            target=lambda ph=ph: results.append(ph.propagate(rec)))
            for ph in (self.customer, twin) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertTrue(all(r["state"] == "ACCEPTED" for r in results))
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_forged_accept_battery(self):
        prep, rec = self.confirmed()
        good = self.customer.propagate(rec)["accept"]
        self.assertTrue(Phone._accept_valid(good, rec))
        atk = KeyPair()
        variants = [
            {**good, "nonce": "0" * 32},
            {**good, "hash": "0" * 64},
            {**good, "order_id": "ord-" + "0" * 32},
            {**good, "ts": now_s() + 100000},
            {**good, "sig": atk.sign(b"accept")},
            {**good, "pub": atk.pub_b64,
             "restaurant": atk.key_id,
             "sig": atk.sign(canonical(
                 {k: v for k, v in good.items()
                  if k not in ("sig", "pub", "restaurant")} |
                 {"pub": atk.pub_b64, "restaurant": atk.key_id}))},
        ]
        for bad in variants:
            self.assertFalse(Phone._accept_valid(bad, rec), bad)

    def test_expired_and_future_commit_rejected(self):
        prep, rec = self.confirmed()
        for ts, expiry in [(now_s() - 8 * 86400, now_s() - 86400),
                           (now_s() + 100000, now_s() + 200000)]:
            commit = {**rec["commit"], "ts": ts, "expiry": expiry}
            body = {k: v for k, v in commit.items() if k != "sig"}
            commit["sig"] = sign_body(self.customer.key, body)
            reply = rpc(self.restaurant.addr,
                        {"cmd": "commit", "proto": 1, "commit": commit,
                         "peer_addrs": rec["peer_addrs"],
                         "blob": rec["blob"]})
            self.assertIn("error", reply)
        self.assertEqual(self.restaurant.orders_received, [])
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")

    def test_tampered_outbox_record_dropped_original_survives(self):
        prep, rec = self.confirmed()
        bad_receipts = copy.deepcopy(rec)
        bad_receipts["receipts"][0]["hash"] = "3" * 64
        bad_blob = copy.deepcopy(rec)
        bad_blob["blob"] = encrypt_to(self.restaurant.key.pub_b64,
                                      b"garbage order")
        with open(self.outbox, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(bad_receipts) + "\n")
        saved = self.customer.load_outbox()
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["blob"], rec["blob"])
        # tampered blob in memory: restaurant falls back to the genuine
        # peer copies (hash-checked), so the genuine order is accepted
        # exactly once -- never the garbage, never twice. (Stress pass:
        # commit now tries direct blob, then peers, instead of healing
        # peers with the local blob before committing.)
        result = self.customer.propagate(bad_blob, retries=1)
        self.assertEqual(result["state"], "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received, [ORDER])
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # ---------- everything crashes at once ----------
    def test_all_devices_restart_simultaneously(self):
        prep, rec = self.confirmed()
        for pt in self.points:
            pt.stop()
        self.points = [MeetingPoint(f"mp-r{i}") for i in range(3)]
        self.extra += self.points
        self.restaurant = self.restart(self.restaurant)
        self.peers = [self.restart(p) for p in self.peers]
        self.customer = self.restart(self.customer,
                                     outbox_path=self.outbox)
        beacons = self.rediscover([self.restaurant, *self.peers])
        saved = self.customer.load_outbox()
        self.assertEqual(len(saved), 1)
        rec2 = self.customer.refresh_record(saved[0], beacons)
        self.assertEqual(self.customer.propagate(rec2)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_customer_dies_permanently_after_confirm_honest_limit(self):
        # LIMIT, asserted honestly: commit lives only in customer outbox
        # until propagated. If that phone never returns, restaurant has
        # no order and nobody claims otherwise. Recovery = phone returns.
        prep, rec = self.confirmed()
        self.customer.stop()
        self.assertEqual(self.restaurant.orders_received, [])
        self.customer = self.restart(self.customer,
                                     outbox_path=self.outbox)
        saved = self.customer.load_outbox()
        self.assertEqual(self.customer.propagate(saved[0])["state"],
                         "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_random_chaos_rounds_exactly_one_order_each(self):
        rng = random.Random(20261222)
        rest_state = os.path.join(self.tmp.name, "rest-chaos.json")
        self.restaurant.state_path = rest_state  # production requirement:
        # dedupe/orders must persist across restaurant restart
        for round_no in range(10):
            o = order(crid=f"chaos-{round_no}")
            prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
            self.assertEqual(prep["state"], "PREPARED", round_no)
            rec = self.customer.confirm(prep, o)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", round_no)
            # random massacre after confirm
            if rng.random() < 0.5:
                for pt in self.points:
                    pt.stop()
                self.points = [MeetingPoint(f"mp-c{round_no}-{i}")
                               for i in range(3)]
                self.extra += self.points
            killed_peers = [p for p in self.peers if rng.random() < 0.5]
            for p in killed_peers:
                p.stop()
            rest_killed = rng.random() < 0.5
            if rest_killed:
                self.restaurant.stop()
            result = self.customer.propagate(rec, retries=1)
            if rest_killed:
                self.assertEqual(result["state"], "CONFIRMED_LOCAL",
                                 round_no)
            # recovery: restart the dead (same keys), re-announce, refresh
            self.peers = [self.restart(p) if p in killed_peers else p
                          for p in self.peers]
            if rest_killed:
                self.restaurant = self.restart(self.restaurant,
                                               state_path=rest_state)
            beacons = self.rediscover([self.restaurant, *self.peers])
            self.rest_b = next(
                b for b in beacons
                if b["peer_id"] == self.restaurant.peer_id)
            self.peer_bs = [b for b in beacons if b["role"] == "peer"]
            rec2 = self.customer.refresh_record(rec, beacons)
            done = self.customer.propagate(rec2, retries=3, backoff=0.05)
            self.assertEqual(done["state"], "ACCEPTED", round_no)
            self.assertEqual(len(self.restaurant.orders_received),
                             round_no + 1, round_no)


if __name__ == "__main__":
    unittest.main(verbosity=2)
