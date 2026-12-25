#!/usr/bin/env python3
"""Deep-audit tests for v13: formal-ish invariants, fuzzing random
inputs, property tests, race/thread, crypto misuse, Sybil mitigation.

Invariants under test:
  I1 confirm returns a record only for the exact basket hash prepared
  I2 restaurant accepts only with 2 distinct signed receipts matching
     the commit (no prepare bypass)
  I3 exactly one accepted order per nonce
  I4 no false success state, malformed input never crashes a phone
  I5 canonical signing bytes are unambiguous (strict JSON types)
  I6 peer receipts are host-diverse when distinct hosts are available

Run: python3 -m unittest -v test_audit
"""
import copy
import json
import os
import random
import socket
import tempfile
import threading
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import sign_body, verify_body
from v13 import (G, KeyPair, MeetingPoint, Phone, _b64e, _host_group,
                 _valid_addr, _valid_order, canonical, decrypt_with,
                 encrypt_to, make_beacon, now_s, rpc, sha256_hex, verify)


def order(crid=None, **kw):
    o = copy.deepcopy(ORDER)
    if crid:
        o["client_request_id"] = crid
    o.update(kw)
    return o


class AuditWorld(unittest.TestCase):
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

    def flow(self, o=None, peer_bs=None):
        o = o or order()
        prep = self.customer.prepare(o, self.rest_b, peer_bs or self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec


class InvariantTest(AuditWorld):
    def test_confirm_different_basket_same_crid_never_returns_old(self):
        # I1: same client_request_id, different basket after confirm --
        # prepare itself must conflict (v13.2 confirmed-nonce guard),
        # never silently return or replace the first order
        o = order("audit-conflict")
        _, rec = self.flow(o)
        fresh = [Phone(f"fresh-{i}", "peer", state_path=os.path.join(self.tmp.name, f"fresh-{i}.json")) for i in range(3)]
        self.extra += fresh
        for f in fresh:
            f.announce(self.points, "beni-suef")
        bs = [b for b in self.customer.discover(self.points, "beni-suef")
              if b["peer_id"] in {f.peer_id for f in fresh}]
        o2 = order("audit-conflict", address="a-different-address")
        prep2 = self.customer.prepare(o2, self.rest_b, bs)
        self.assertEqual(prep2["state"], "DRAFT", prep2)
        self.assertEqual(prep2["nonce"], rec["commit"]["nonce"])
        self.assertIn("conflict", prep2["reason"])
        # original still delivers exactly once (I3)
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_restaurant_rejects_commit_without_receipts(self):
        # I2: direct commit+blob, no prepare at all -> rejected
        o = order()
        plain = canonical(o)
        nonce = "ab" * 16
        commit = {"type": "commit", "proto": 1, "order_id": "ord-" + nonce,
                  "hash": sha256_hex(plain), "nonce": nonce, "revision": 1,
                  "receipt_peers": ["a" * 32, "b" * 32],
                  "customer_pub": self.customer.key.pub_b64,
                  "ts": now_s(), "expiry": now_s() + 3600}
        commit["sig"] = sign_body(self.customer.key, commit)
        blob = encrypt_to(self.restaurant.key.pub_b64, plain)
        for receipts in ([], [{"type": "receipt"}], None):
            msg = {"cmd": "commit", "proto": 1, "commit": commit,
                   "peer_addrs": [self.peer_bs[0]["addr"]], "blob": blob}
            if receipts is not None:
                msg["receipts"] = receipts
            reply = rpc(self.restaurant.addr, msg)
            self.assertIn("error", reply, reply)
        self.assertEqual(self.restaurant.orders_received, [])

    def test_restaurant_rejects_forged_or_swapped_receipts(self):
        _, rec = self.flow(order("audit-receipts"))
        base = {"cmd": "commit", "proto": 1, "commit": rec["commit"],
                "peer_addrs": rec["peer_addrs"], "blob": rec["blob"]}
        variants = []
        forged = copy.deepcopy(rec["receipts"])
        forged[0] = {**forged[0], "expiry": forged[0]["expiry"] + 100000}
        variants.append(forged)                       # sig now invalid
        variants.append([rec["receipts"][0], rec["receipts"][0]])  # dup
        swapped = copy.deepcopy(rec["receipts"])
        swapped[0]["addr"] = ["127.0.0.1", 40001]
        variants.append(swapped)                      # addr not signed
        for receipts in variants:
            reply = rpc(self.restaurant.addr,
                        {**base, "receipts": receipts})
            self.assertIn("error", reply, reply)
        self.assertEqual(self.restaurant.orders_received, [])
        # genuine receipts still accepted exactly once
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_total_mismatch_and_item_schema_rejected(self):
        for bad in (order(total_piasters=1),
                    order(total_piasters=9001),
                    order(items=[{"name": "x", "qty": 1,
                                  "price_piasters": 5, "extra": 1}]),
                    order(items=[{"name": "x", "qty": 1.5,
                                  "price_piasters": 5}]),
                    order(customer_pub="not-a-key")):
            self.assertFalse(_valid_order(bad), bad)
            with self.assertRaises(Exception):
                self.customer.prepare(bad, self.rest_b, self.peer_bs)

    def test_same_crid_different_restaurant_distinct_nonce(self):
        other = Phone("restaurant-2", "restaurant")
        self.extra.append(other)
        other.announce(self.points, "beni-suef")
        beacons = self.customer.discover(self.points, "beni-suef")
        other_b = next(b for b in beacons if b["peer_id"] == other.peer_id)
        o1 = order("shared-crid")
        prep1 = self.customer.prepare(o1, self.rest_b, self.peer_bs)
        o2 = order("shared-crid", restaurant=other.peer_id)
        prep2 = self.customer.prepare(o2, other_b, self.peer_bs)
        self.assertEqual(prep1["state"], "PREPARED")
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        self.assertNotEqual(prep1["nonce"], prep2["nonce"])

    def test_propagate_expired_commit_honest_no_attempts(self):
        _, rec = self.flow(order("audit-expired"))
        commit = {**rec["commit"], "ts": now_s() - 8 * 86400,
                  "expiry": now_s() - 86400}
        body = {k: v for k, v in commit.items() if k != "sig"}
        commit["sig"] = sign_body(self.customer.key, body)
        result = self.customer.propagate({**rec, "commit": commit})
        self.assertEqual(result["state"], "CONFIRMED_LOCAL")
        self.assertEqual(result["reason"], "commit expired")
        self.assertEqual(result["attempts"], 0)
        self.assertEqual(self.restaurant.orders_received, [])


class CanonicalCryptoTest(unittest.TestCase):
    def test_canonical_strict_types(self):
        for bad in ({1: "a"}, {"a": 1.0}, {"a": (1, 2)}, {"a": b"x"},
                    {"a": float("nan")}, {"a": 2 ** 63},
                    {"a": "\ud800"}, {True: 1}):
            with self.assertRaises(Exception, msg=repr(bad)):
                canonical(bad)
        deep = cur = {}
        for _ in range(100):
            cur["a"] = {}
            cur = cur["a"]
        with self.assertRaises(Exception):
            canonical(deep)
        # unambiguous: distinct objects, distinct bytes
        self.assertNotEqual(canonical({"a": 1}), canonical({"a": "1"}))
        self.assertNotEqual(canonical({"a": True}), canonical({"a": 1}))
        self.assertEqual(canonical({"b": 1, "a": [True, None, "x"]}),
                         b'{"a":[true,null,"x"],"b":1}')

    def test_sign_verify_property_random_mutations(self):
        rng = random.Random(20261222)
        key = KeyPair()
        for i in range(60):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(64)))
            sig = key.sign(data)
            self.assertTrue(verify(key.pub_b64, data, sig))
            self.assertEqual(sig, key.sign(data))      # deterministic
            mutated = bytearray(data or b"x")
            mutated[0] ^= 1
            self.assertFalse(verify(key.pub_b64, bytes(mutated), sig))
            self.assertFalse(verify(KeyPair().pub_b64, data, sig))

    def test_encrypt_property_and_degenerate_ephemeral(self):
        rng = random.Random(7)
        rest = KeyPair()
        for _ in range(25):
            plain = bytes(rng.randrange(256)
                          for _ in range(rng.randrange(1, 500)))
            blob = encrypt_to(rest.pub_b64, plain)
            self.assertEqual(decrypt_with(rest, blob), plain)
            for field in ("ct", "tag", "eph"):
                bad = dict(blob)
                raw = bytearray(bad[field].encode())
                raw[0] = ord("A") if raw[0] != ord("A") else ord("B")
                bad[field] = raw.decode()
                with self.assertRaises(Exception):
                    decrypt_with(rest, bad)
        # eph == G: shared secret would be the recipient's public key
        g_b64 = _b64e(b"\x04" + G[0].to_bytes(32, "big")
                      + G[1].to_bytes(32, "big"))
        blob = encrypt_to(rest.pub_b64, b"order")
        with self.assertRaises(Exception):
            decrypt_with(rest, {**blob, "eph": g_b64})
        with self.assertRaises(Exception):
            decrypt_with(rest, {**blob, "eph": rest.pub_b64})
        with self.assertRaises(Exception):
            decrypt_with(rest, {**blob, "v": 2})       # old version dead

    def test_dangerous_addresses_rejected(self):
        for addr in (["0.0.0.0", 8080], ["169.254.169.254", 8080],
                     ["224.0.0.1", 8080], ["255.255.255.255", 8080],
                     ["::", 8080], ["fe80::1", 8080],
                     ["::ffff:169.254.169.254", 8080],
                     ["127.0.0.1", 80], ["example.com", 8080]):
            self.assertFalse(_valid_addr(addr, min_port=1024), addr)
        self.assertTrue(_valid_addr(["127.0.0.1", 8080], min_port=1024))
        self.assertTrue(_valid_addr(["8.8.8.8", 443]))  # meeting points


class FuzzTest(AuditWorld):
    def test_random_bytes_and_mutated_json_never_crash_phones(self):
        rng = random.Random(42)
        targets = [self.peers[0].addr, self.restaurant.addr,
                   self.points[0].addr]
        seeds = [b'{"cmd":"store","order_id":"ord-x"}\n',
                 b'{"cmd":"commit","commit":{}}\n',
                 b'{"cmd":"fetch","order_id":"x"}\n',
                 b'{"cmd":"announce","beacon":{}}\n',
                 b'{"cmd":"lookup","region":"beni-suef"}\n',
                 b'{"cmd":"challenge","challenge":"abcdefgh"}\n']
        sent = 0
        for i in range(300):
            if i % 3 == 0:
                payload = bytes(rng.randrange(256)
                                for _ in range(rng.randrange(200))) + b"\n"
            else:
                payload = bytearray(rng.choice(seeds))
                for _ in range(rng.randrange(1, 8)):
                    if payload:
                        payload[rng.randrange(len(payload))] = \
                            rng.randrange(32, 127)
                if not payload.endswith(b"\n"):
                    payload += b"\n"
            try:
                with socket.create_connection(targets[i % 3], timeout=2) as s:
                    s.settimeout(2)
                    s.sendall(bytes(payload))
                    reply = s.recv(65536)
                    if reply:
                        parsed = json.loads(reply)
                        self.assertIsInstance(parsed, dict)
                sent += 1
            except (OSError, ValueError):
                sent += 1          # closed/garbled reply is acceptable
        self.assertEqual(sent, 300)
        # every phone still honest and functional after the fuzz
        _, rec = self.flow(order("after-fuzz"))
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_malformed_local_api_inputs_no_crash(self):
        rng = random.Random(1)
        junk = [None, 0, "x", [], {}, {"state": "PREPARED"},
                {"state": "PREPARED", "hash": "0" * 64,
                 "receipts": [1, 2], "peer_beacons": [1, 2]},
                {"state": []}, 3.5, True]
        for bad in junk:
            result = self.customer.confirm(bad, order())
            self.assertIn(result["state"], ("DRAFT", "PREPARED"))
            result = self.customer.propagate(bad)
            self.assertEqual(result["state"], "CONFIRMED_LOCAL")
        for bad_peers in (None, 5, "peers", {"a": 1}):
            with self.assertRaises(ValueError):
                self.customer.prepare(order(), self.rest_b, bad_peers)
        # random dict fuzz into confirm: always a state, never raises
        for _ in range(100):
            fake = {rng.choice(["state", "hash", "nonce", "receipts",
                                "peer_beacons", "blob"]):
                    rng.choice([None, 1, "x", [], {}, True])
                    for _ in range(rng.randrange(6))}
            fake["state"] = "PREPARED"
            self.assertEqual(
                self.customer.confirm(fake, order())["state"], "DRAFT")

    def test_commit_mutation_property_never_accepts(self):
        _, rec = self.flow(order("audit-mutate"))
        rng = random.Random(99)
        fields = ["hash", "nonce", "order_id", "revision", "ts", "expiry",
                  "customer_pub", "sig"]
        for i in range(40):
            commit = copy.deepcopy(rec["commit"])
            field = rng.choice(fields)
            commit[field] = rng.choice([0, 1, "x" * 32, "0" * 64, None,
                                        [], {}, True, -1, 2 ** 40])
            reply = rpc(self.restaurant.addr,
                        {"cmd": "commit", "proto": 1, "commit": commit,
                         "peer_addrs": rec["peer_addrs"],
                         "receipts": rec["receipts"], "blob": rec["blob"]})
            self.assertIn("error", reply, (field, reply))
        self.assertEqual(self.restaurant.orders_received, [])


class RaceTest(AuditWorld):
    def test_concurrent_prepare_same_crid_all_prepared_same_nonce(self):
        o = order("audit-race-prepare")
        results, errors = [], []

        def run():
            try:
                results.append(self.customer.prepare(
                    o, self.rest_b, self.peer_bs))
            except Exception as exc:            # pragma: no cover
                errors.append(exc)
        threads = [threading.Thread(target=run) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual([r["state"] for r in results], ["PREPARED"] * 8)
        self.assertEqual(len({r["nonce"] for r in results}), 1)

    def test_two_instances_same_outbox_one_confirm_line(self):
        o = order("audit-two-instances")
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        twin = Phone("customer-twin", "customer",
                     outbox_path=self.outbox, key=self.customer.key)
        self.extra.append(twin)
        results = []
        threads = [threading.Thread(
            target=lambda ph=ph: results.append(ph.confirm(prep, o)))
            for ph in (self.customer, twin)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual([r["state"] for r in results],
                         ["CONFIRMED_LOCAL"] * 2)
        self.assertEqual(results[0]["commit"]["sig"],
                         results[1]["commit"]["sig"])
        with open(self.outbox, encoding="utf-8") as fh:
            self.assertEqual(len([ln for ln in fh if ln.strip()]), 1)

    def test_concurrent_discover_and_prepare(self):
        errors = []

        def discover():
            try:
                for _ in range(5):
                    self.customer.discover(self.points, "beni-suef")
            except Exception as exc:            # pragma: no cover
                errors.append(exc)

        def prepare(i):
            try:
                prep = self.customer.prepare(order(f"audit-par-{i}"),
                                             self.rest_b, self.peer_bs)
                assert prep["state"] == "PREPARED", prep
            except Exception as exc:            # pragma: no cover
                errors.append(exc)
        threads = ([threading.Thread(target=discover) for _ in range(3)]
                   + [threading.Thread(target=prepare, args=(i,))
                      for i in range(6)])
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])


class SybilTest(AuditWorld):
    def test_peer_selection_host_diversity(self):
        def beacon(host, port):
            return {"addr": [host, port]}
        peers = [beacon("10.0.0.1", 5001), beacon("10.0.0.2", 5002),
                 beacon("10.0.1.1", 5003), beacon("10.0.2.1", 5004),
                 beacon("192.168.1.1", 5005)]
        selected = Phone._select_peers(peers, need=2)
        groups = [_host_group(b["addr"]) for b in selected]
        self.assertEqual(len(groups), len(set(groups)))   # one per /24
        self.assertGreaterEqual(len(groups), 2)
        same = [beacon("127.0.0.1", 5000 + i) for i in range(5)]
        self.assertEqual(len(Phone._select_peers(same, need=2)), 5)
        # prepared reports host diversity honestly (localhost = 1)
        prep, _ = self.flow(order("audit-diversity"))
        self.assertEqual(prep["peer_hosts"], 1)

    def test_meeting_point_full_not_permanent_lockout(self):
        point = self.points[0]
        now = now_s()
        with point._lock:
            point.beacons = {
                f"{i:032x}": {"peer_id": f"{i:032x}", "region": "beni-suef",
                              "issued": now - 1000 + i,
                              "expiry": now + 3600}
                for i in range(v13.MAX_MEETING_BEACONS)}
        newcomer = Phone("newcomer", "peer")
        self.extra.append(newcomer)
        self.assertEqual(newcomer.announce([point], "beni-suef"), 1)
        with point._lock:
            self.assertIn(newcomer.peer_id, point.beacons)
            self.assertLessEqual(len(point.beacons),
                                 v13.MAX_MEETING_BEACONS)

    def test_store_per_restaurant_quota_bounds_sybil_flood(self):
        peer = self.peers[0]
        old = v13.MAX_STORED_PER_RESTAURANT
        v13.MAX_STORED_PER_RESTAURANT = 2
        try:
            replies = []
            for i in range(3):
                nonce = f"{i:032x}"
                msg = self.customer._store_msg(
                    "ord-" + nonce,
                    encrypt_to(self.restaurant.key.pub_b64, b"{}",
                               context=self.customer._blob_context(
                                   self.customer.key.pub_b64,
                                   self.restaurant.key.pub_b64,
                                   nonce, 1)),
                    "a" * 64, nonce, 1, self.restaurant.key.pub_b64,
                    peer_id=peer.peer_id)
                replies.append(rpc(peer.addr, msg))
            self.assertIn("receipt", replies[0])
            self.assertIn("receipt", replies[1])
            self.assertEqual(replies[2].get("error"), "store refused")  # uniform oracle
            # a different restaurant is still served by the same peer
            other = KeyPair()
            nonce = "f" * 32
            msg = self.customer._store_msg(
                "ord-" + nonce,
                encrypt_to(other.pub_b64, b"{}",
                           context=self.customer._blob_context(
                               self.customer.key.pub_b64, other.pub_b64,
                               nonce, 1)),
                "b" * 64, nonce, 1, other.pub_b64, peer_id=peer.peer_id)
            self.assertIn("receipt", rpc(peer.addr, msg))
        finally:
            v13.MAX_STORED_PER_RESTAURANT = old

    def test_known_cache_cap_protects_restaurant(self):
        cust = self.customer
        with cust._lock:
            cust.known = {self.restaurant.peer_id: self.rest_b}
            for i in range(v13.MAX_KNOWN + 50):
                cust.known[f"{i:032x}"] = {"peer_id": f"{i:032x}",
                                           "role": "peer",
                                           "region": "beni-suef",
                                           "expiry": now_s() + 3600}
            cust._cap_known(protected={self.restaurant.peer_id})
            self.assertLessEqual(len(cust.known), v13.MAX_KNOWN)
            self.assertIn(self.restaurant.peer_id, cust.known)


    def test_restaurant_can_require_host_diverse_receipts(self):
        strict = Phone("restaurant-1", "restaurant",
                       key=self.restaurant.key,
                       require_peer_diversity=True)
        self.extra.append(strict)
        _, rec = self.flow(order("audit-strict-diversity"))
        # localhost receipts share one host group -> strict rejects
        reply = rpc(strict.addr,
                    {"cmd": "commit", "proto": 1, "commit": rec["commit"],
                     "peer_addrs": rec["peer_addrs"],
                     "receipts": rec["receipts"], "blob": rec["blob"]})
        self.assertEqual(reply.get("error"),
                         "receipt peers not host-diverse")
        self.assertEqual(strict.orders_received, [])


class StateTamperTest(AuditWorld):
    def test_tampered_state_accept_and_stored_dropped(self):
        # v13.4 fail-closed: one tampered record corrupts the whole
        # durable state (no silent drop of dedupe evidence, no partial
        # load); repairing the file to the valid snapshot recovers.
        _, rec = self.flow(order("audit-state"))
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        state = os.path.join(self.tmp.name, "rest-state.json")
        self.restaurant.state_path = state
        self.restaurant._save_state()
        with open(state, encoding="utf-8") as fh:
            valid = json.load(fh)
        data = json.loads(json.dumps(valid))
        fake_nonce = "cd" * 16
        data["accepted"][fake_nonce] = {
            "accept": {"type": "accept", "proto": 1, "order_id": "ord-" + fake_nonce,
                       "nonce": fake_nonce, "hash": "e" * 64,
                       "restaurant": self.restaurant.peer_id,
                       "pub": self.restaurant.key.pub_b64, "ts": now_s(),
                       "sig": KeyPair().sign(b"forged")},
            "hash": "e" * 64, "order_id": "ord-" + fake_nonce}
        data["stored"]["ord-" + fake_nonce] = {
            "blob": encrypt_to(self.restaurant.key.pub_b64, b"{}"),
            "hash": "e" * 64, "nonce": fake_nonce, "revision": 1,
            "expiry": now_s() + 99999999,
            "customer_pub": self.customer.key.pub_b64,
            "restaurant_pub": self.restaurant.key.pub_b64}
        with open(state, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        revived = Phone("restaurant-1", "restaurant", state_path=state,
                        key=self.restaurant.key)
        self.extra.append(revived)
        self.assertTrue(revived._state_corrupt)
        self.assertNotIn(fake_nonce, revived.accepted)
        self.assertNotIn("ord-" + fake_nonce, revived.stored)
        reply = rpc(revived.addr,
                    {"cmd": "commit", "proto": 1, "commit": rec["commit"],
                     "peer_addrs": rec["peer_addrs"],
                     "receipts": rec["receipts"], "blob": rec["blob"]})
        self.assertEqual(reply.get("error"),
                         "corrupt state: fail closed")
        # operator repair to the valid snapshot: next commit refresh
        # recovers and dedupe returns the original accept exactly once
        with open(state, "w", encoding="utf-8") as fh:
            json.dump(valid, fh)
        reply = rpc(revived.addr,
                    {"cmd": "commit", "proto": 1, "commit": rec["commit"],
                     "peer_addrs": rec["peer_addrs"],
                     "receipts": rec["receipts"], "blob": rec["blob"]})
        self.assertTrue(reply.get("duplicate"), reply)
        self.assertFalse(revived._state_corrupt)
        self.assertIn(rec["commit"]["nonce"], revived.accepted)
        self.assertEqual(len(revived.orders_received), 1)
    def test_outbox_record_of_other_customer_ignored(self):
        _, rec = self.flow(order("audit-outbox-owner"))
        stranger = Phone("stranger", "customer", outbox_path=self.outbox)
        self.extra.append(stranger)
        self.assertEqual(stranger.load_outbox(), [])
        self.assertEqual(len(self.customer.load_outbox()), 1)

    def test_challenge_reply_has_expiry_and_verifies(self):
        reply = rpc(self.peers[0].addr,
                    {"cmd": "challenge", "proto": 1, "challenge": "abcdefgh123"})
        self.assertIn("expiry", reply)
        self.assertLessEqual(reply["expiry"] - reply["ts"], 60)
        body = {k: v for k, v in reply.items() if k != "sig"}
        self.assertTrue(verify_body(self.peers[0].key.pub_b64, body,
                                    reply["sig"]))

    def test_verify_cache_flood_does_not_flush_all(self):
        key = KeyPair()
        sig = key.sign(b"legit")
        self.assertTrue(verify(key.pub_b64, b"legit", sig))
        for i in range(1100):
            verify(key.pub_b64, b"junk-%d" % i, sig)
        self.assertLessEqual(len(v13._verify_cache), 1024)
        # legit entry may have been evicted as oldest, but cache was
        # never clear-all emptied by the flood
        self.assertGreater(len(v13._verify_cache), 500)
        self.assertTrue(verify(key.pub_b64, b"legit", sig))


if __name__ == "__main__":
    unittest.main()
