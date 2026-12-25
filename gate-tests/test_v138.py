#!/usr/bin/env python3
"""v13.8 regression tests: legacy-migration window isolation, lock
stress/total order, seen-journal exception unification, KeyPair.sign
inside the class, strict production address mode.
Run: python3 -m unittest -v test_v138"""
import hashlib
import hmac
import json
import os
import tempfile
import threading
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import (KeyPair, MeetingPoint, Phone, _blob_keys_v3_legacy,
                 _b64e, _file_lock, _keystream, _sign, _subkey,
                 _valid_addr, beacon_ok, canonical, decrypt_with,
                 encrypt_to, make_beacon, now_s, rpc, scalar_mult)


def legacy_blob(rest, plain=b"legacy-order"):
    eph = KeyPair()
    shared = scalar_mult(eph.priv, rest.pub)
    enc, mac = _blob_keys_v3_legacy(
        shared[0].to_bytes(32, "big"), rest.pub_b64, eph.pub_b64)
    ct = bytes(a ^ b for a, b in zip(plain, _keystream(enc, len(plain))))
    tag = hmac.new(mac, b"tag|" + eph.pub_b64.encode() + b"|" + ct,
                   hashlib.sha256).digest()
    return {"v": 3, "eph": eph.pub_b64, "ct": _b64e(ct),
            "tag": _b64e(tag)}


class KeyPairSignTest(unittest.TestCase):
    def test_sign_defined_inside_class(self):
        self.assertIn("sign", KeyPair.__dict__)
        key = KeyPair()
        sig = key.sign(b"hello")
        self.assertEqual(sig, key.sign(b"hello"))   # RFC6979 deterministic
        self.assertEqual(sig, _sign(key, b"hello"))  # wrapper delegates
        self.assertTrue(v13.verify(key.pub_b64, b"hello", sig))
        with self.assertRaises(ValueError):
            key.sign("not-bytes")
        with self.assertRaises(ValueError):
            _sign(object(), b"hello")


class ProductionAddrTest(unittest.TestCase):
    def test_production_only_global_unicast(self):
        good = [["8.8.8.8", 8080], ["1.1.1.1", 8080],
                ["2001:4860:4860::8888", 8080],
                ["::ffff:8.8.8.8", 8080]]
        bad = [["127.0.0.1", 8080], ["10.0.0.5", 8080],
               ["172.16.0.5", 8080], ["192.168.1.5", 8080],
               ["100.64.1.1", 8080],          # CGNAT shared space
               ["169.254.169.254", 8080],     # link-local/metadata
               ["192.0.2.1", 8080],           # documentation
               ["198.51.100.1", 8080], ["203.0.113.1", 8080],
               ["198.18.0.1", 8080],          # benchmark
               ["0.0.0.0", 8080], ["224.0.0.1", 8080],
               ["255.255.255.255", 8080], ["::1", 8080],
               ["fe80::1", 8080], ["fd00::1", 8080],
               ["2001:db8::1", 8080], ["64:ff9b::808:808", 8080],
               ["::ffff:127.0.0.1", 8080], ["::ffff:192.168.1.1", 8080],
               ["2002:a9fe:a9fe::1", 8080]]
        for addr in good:
            self.assertTrue(_valid_addr(addr, 1024, "production"), addr)
        for addr in bad:
            self.assertFalse(_valid_addr(addr, 1024, "production"), addr)
        # simulation default unchanged; unknown mode never passes
        self.assertTrue(_valid_addr(["127.0.0.1", 8080], 1024))
        self.assertTrue(_valid_addr(["192.168.1.5", 8080], 1024))
        self.assertFalse(_valid_addr(["8.8.8.8", 8080], 1024, "bogus"))

    def test_production_beacon_rpc_and_meeting_point(self):
        phone = Phone("peer-x", "peer")
        point = MeetingPoint("mp-prod", addr_mode="production")
        try:
            beacon = make_beacon(phone, "beni-suef")   # loopback addr
            self.assertTrue(beacon_ok(beacon))
            self.assertFalse(beacon_ok(beacon, "production"))
            body = {k: v for k, v in beacon.items() if k != "sig"}
            body["addr"] = ["8.8.8.8", 8080]
            global_beacon = {**body,
                             "sig": sign_body(phone.key, body)}
            self.assertTrue(beacon_ok(global_beacon, "production"))
            # rpc in production mode refuses loopback before connecting
            with self.assertRaises(OSError):
                rpc(phone.addr, {"cmd": "challenge", "proto": 1,
                                 "challenge": "abcd1234"},
                    addr_mode="production")
            # production meeting point refuses a loopback beacon
            reply = rpc(point.addr, {"cmd": "announce", "proto": 1,
                                     "beacon": beacon})
            self.assertEqual(reply.get("error"), "bad beacon")
            with self.assertRaises(ValueError):
                Phone("x", "peer", addr_mode="bogus")
            with self.assertRaises(ValueError):
                MeetingPoint("x", addr_mode="bogus")
        finally:
            phone.stop()
            point.stop()


class LegacyWindowTest(unittest.TestCase):
    def test_legacy_blob_closed_by_default(self):
        rest = KeyPair()
        blob = legacy_blob(rest)
        with self.assertRaises(ValueError):
            decrypt_with(rest, blob)
        self.assertEqual(
            decrypt_with(rest, blob, allow_legacy=True), b"legacy-order")
        self.assertEqual(decrypt_with(rest, encrypt_to(rest.pub_b64, b"v4")),
                         b"v4")

    def _state_fixture(self, tmp):
        path = os.path.join(tmp, "state.json")
        key = KeyPair()
        phone = Phone("peer-x", "peer", state_path=path, key=key)
        with phone._state_file_lock(), phone._lock:
            phone._save_state()
        phone.stop()
        return path, key

    def _rewrite_mac(self, path, key, legacy, mutate=lambda d: None,
                     fix_tombstone=True):
        with open(path) as fh:
            data = json.loads(fh.read())
        data.pop("mac", None)
        mutate(data)
        if legacy:
            data["mac"] = hmac.new(
                key.priv.to_bytes(32, "big"),
                b"3mac-state-v1|" + canonical(
                    data, budget_nodes=v13.STATE_CANONICAL_BUDGET),
                hashlib.sha256).hexdigest()
        else:
            data["mac"] = hmac.new(
                _subkey(key.priv, "state-mac-v2"),
                b"3mac-state-v2|" + canonical(
                    data, budget_nodes=v13.STATE_CANONICAL_BUDGET),
                hashlib.sha256).hexdigest()
        raw = canonical(data, budget_nodes=v13.STATE_CANONICAL_BUDGET)
        with open(path, "wb") as fh:
            fh.write(raw)
        if fix_tombstone:
            with open(path + ".lock", "w") as fh:
                fh.write("%d %s" % (data.get("generation", 0),
                                    hashlib.sha256(raw).hexdigest()))

    def _reload_corrupt(self, path, key, **kw):
        phone = Phone("peer-x", "peer", state_path=path, key=key, **kw)
        corrupt = phone._state_corrupt
        phone.stop()
        return corrupt

    def test_legacy_mac_closed_window_is_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, key = self._state_fixture(tmp)
            self._rewrite_mac(path, key, legacy=True)
            self.assertTrue(self._reload_corrupt(path, key))
            self.assertFalse(self._reload_corrupt(
                path, key, legacy_migration=True))

    def test_legacy_mac_no_tombstone_bypass(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, key = self._state_fixture(tmp)
            # valid legacy MAC, but tombstone still names the old
            # bytes: legacy must not bypass the rollback hash check
            self._rewrite_mac(path, key, legacy=True,
                              fix_tombstone=False)
            self.assertTrue(self._reload_corrupt(
                path, key, legacy_migration=True))

    def test_legacy_mac_no_signature_skip(self):
        nonce = "c" * 32
        for legacy, expect_corrupt in ((True, True), (False, False)):
            with self.subTest(legacy=legacy), \
                    tempfile.TemporaryDirectory() as tmp:
                path, key = self._state_fixture(tmp)
                accept = {"type": "accept", "proto": 1, "order_id": "ord-" + nonce,
                          "nonce": nonce, "hash": "d" * 64,
                          "restaurant": key.key_id, "pub": key.pub_b64,
                          "ts": now_s(),
                          # well-formed shape, wrong signature
                          "sig": key.sign(canonical({"x": 1}))}
                rec = {"accept": accept, "hash": "d" * 64,
                       "order_id": "ord-" + nonce}
                self._rewrite_mac(
                    path, key, legacy=legacy,
                    mutate=lambda d: d.__setitem__(
                        "accepted", {nonce: rec}))
                self.assertEqual(
                    self._reload_corrupt(path, key,
                                         legacy_migration=True),
                    expect_corrupt)

    def test_legacy_nonce_ignored_when_window_closed(self):
        tmp = tempfile.TemporaryDirectory()
        points, restaurant, peers, customer, rest_b, peer_bs = \
            make_world(outbox=os.path.join(tmp.name, "outbox.jsonl"))
        try:
            legacy = customer._order_nonce("crid-1", rest_b["peer_id"],
                                           legacy=True)
            customer._confirmed[legacy] = {"commit": {"hash": "0" * 64}}
            order = {**ORDER, "client_request_id": "crid-1"}
            prepared = customer.prepare(order, rest_b, peer_bs)
            self.assertEqual(prepared["state"], "PREPARED")
            self.assertNotEqual(prepared["nonce"], legacy)
        finally:
            for p in points:
                p.stop()
            for phone in [restaurant, customer, *peers]:
                phone.stop()
            tmp.cleanup()

    def test_legacy_store_and_reload_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "peer.json")
            peer_key = KeyPair()
            peer = Phone("peer-x", "peer", state_path=path, key=peer_key)
            customer = Phone("cust", "customer")
            rest = KeyPair()
            nonce = "a" * 32
            try:
                msg = customer._store_msg(
                    "ord-" + nonce, legacy_blob(rest), "b" * 64, nonce,
                    1, rest.pub_b64, peer_id=peer.peer_id)
                reply = rpc(peer.addr, msg)      # window closed
                self.assertNotIn("receipt", reply)
                peer.legacy_migration = True      # open the window
                msg = customer._store_msg(
                    "ord-" + nonce, legacy_blob(rest), "b" * 64, nonce,
                    1, rest.pub_b64, peer_id=peer.peer_id)
                reply = rpc(peer.addr, msg)
                self.assertIn("receipt", reply)
            finally:
                peer.stop()
                customer.stop()
            # restart with the window closed: stored v3 is corruption,
            # restart with it open: loads cleanly
            self.assertTrue(self._reload_corrupt(path, peer_key))
            self.assertFalse(self._reload_corrupt(
                path, peer_key, legacy_migration=True))


class SeenExceptionsTest(unittest.TestCase):
    def _fixture(self, tmp):
        path = os.path.join(tmp, "state.json")
        key = KeyPair()
        phone = Phone("peer-x", "peer", state_path=path, key=key)
        with phone._state_file_lock(), phone._lock:
            phone._save_state()
            entry_key = (KeyPair().pub_b64, "0123456789abcdef",
                         "ord-" + "e" * 32)
            phone._seen_fetch[entry_key] = now_s()
            phone._persist_seen("fetch", entry_key, now_s())
        phone.stop()
        return path, key

    def test_expected_error_in_journal_is_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, key = self._fixture(tmp)
            original = Phone._seen_journal_mac
            Phone._seen_journal_mac = lambda self, e: (_ for _ in ()).throw(
                KeyError("malformed"))
            try:
                phone = Phone("peer-x", "peer", state_path=path, key=key)
                try:
                    self.assertTrue(phone._state_corrupt)
                finally:
                    phone.stop()
            finally:
                Phone._seen_journal_mac = original

    def test_programming_error_in_journal_surfaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, key = self._fixture(tmp)
            original = Phone._seen_journal_mac
            Phone._seen_journal_mac = lambda self, e: (_ for _ in ()).throw(
                RuntimeError("bug"))
            try:
                with self.assertRaises(RuntimeError):
                    Phone("peer-x", "peer", state_path=path, key=key)
            finally:
                Phone._seen_journal_mac = original


class LockStressTest(unittest.TestCase):
    def test_canonical_order_stress_exact_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, "state.json.lock"),
                     os.path.join(tmp, "outbox.jsonl"),
                     os.path.join(tmp, "outbox.jsonl.quarantine"),
                     os.path.join(tmp, "state.json.seen")]
            counter, errors = [0], []

            def worker():
                try:
                    for _ in range(40):
                        with _file_lock(paths[0], os.O_RDWR), \
                                _file_lock(paths[1],
                                           os.O_RDWR | os.O_APPEND), \
                                _file_lock(paths[2],
                                           os.O_RDWR | os.O_APPEND), \
                                _file_lock(paths[3],
                                           os.O_RDWR | os.O_APPEND):
                            counter[0] += 1
                except BaseException as exc:      # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker)
                       for _ in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertFalse(any(t.is_alive() for t in threads),
                             "lock stress deadlocked")
            self.assertEqual(errors, [])
            self.assertEqual(counter[0], 12 * 40)

    def test_equal_rank_total_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = os.path.join(tmp, "a-outbox")
            b = os.path.join(tmp, "b-outbox")
            with _file_lock(a, os.O_RDWR):        # canonical order
                with _file_lock(b, os.O_RDWR):
                    pass
            with _file_lock(b, os.O_RDWR):        # inversion refused
                with self.assertRaises(RuntimeError):
                    with _file_lock(a, os.O_RDWR):
                        pass

    def test_inversion_storm_releases_locks(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state.json.lock")
            seen = os.path.join(tmp, "state.json.seen")
            outcomes = []

            def worker():
                try:
                    with _file_lock(seen, os.O_RDWR | os.O_APPEND):
                        with _file_lock(state, os.O_RDWR):
                            outcomes.append("acquired")
                except RuntimeError:
                    outcomes.append("refused")

            threads = [threading.Thread(target=worker)
                       for _ in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertFalse(any(t.is_alive() for t in threads))
            self.assertEqual(outcomes, ["refused"] * 16)
            with _file_lock(state, os.O_RDWR):    # nothing leaked
                with _file_lock(seen, os.O_RDWR | os.O_APPEND):
                    pass

    def test_concurrent_phone_saves_same_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            key = KeyPair()
            phones = [Phone("peer-x", "peer", state_path=path, key=key)
                      for _ in range(6)]
            errors = []

            def worker(phone):
                try:
                    for _ in range(10):
                        with phone._state_file_lock(), phone._lock:
                            phone._refresh_state()
                            phone._save_state()
                except BaseException as exc:      # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(p,))
                       for p in phones]
            try:
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=60)
                self.assertFalse(any(t.is_alive() for t in threads),
                                 "phone save stress deadlocked")
                self.assertEqual(errors, [])
            finally:
                for p in phones:
                    p.stop()
            reloaded = Phone("peer-x", "peer", state_path=path, key=key)
            try:
                self.assertFalse(reloaded._state_corrupt)
            finally:
                reloaded.stop()


if __name__ == "__main__":
    unittest.main()
