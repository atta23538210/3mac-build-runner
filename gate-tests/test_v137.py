#!/usr/bin/env python3
"""v13.7 regression tests: HKDF subkeys/domain separation, structural
checks despite state MAC, seen-journal corruption fails closed, file
lock order/reentrancy, narrowed exceptions, quarantine digest index,
rate-bucket eviction.  Run: python3 -m unittest -v test_v137"""
import hashlib
import hmac
import json
import os
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (KeyPair, Phone, _blob_keys_v3_legacy, _b64e, _file_lock,
                 _hkdf, _keystream, _subkey, canonical, decrypt_with,
                 encrypt_to, now_s, scalar_mult, sha256_hex)


class HkdfSubkeyTest(unittest.TestCase):
    def test_hkdf_rfc5869_vector(self):
        okm = _hkdf(bytes.fromhex("0b" * 22),
                    bytes.fromhex("000102030405060708090a0b0c"),
                    bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), length=42)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56"
            "ecc4c5bf34007208d5b887185865")

    def test_subkeys_domain_separated(self):
        priv = KeyPair().priv
        keys = {_subkey(priv, p) for p in
                ("state-mac-v2", "order-nonce-v2", "seen-journal-v1")}
        self.assertEqual(len(keys), 3)
        self.assertNotIn(priv.to_bytes(32, "big"), keys)

    def test_blob_v4_and_legacy_v3_decrypt(self):
        rest = KeyPair()
        blob = encrypt_to(rest.pub_b64, b"order-plain")
        self.assertEqual(blob["v"], 4)
        self.assertEqual(decrypt_with(rest, blob), b"order-plain")
        # hand-built pre-v13.7 v3 blob still decrypts (migration)
        eph = KeyPair()
        shared = scalar_mult(eph.priv, rest.pub)
        enc, mac = _blob_keys_v3_legacy(
            shared[0].to_bytes(32, "big"), rest.pub_b64, eph.pub_b64)
        plain = b"legacy-order"
        ct = bytes(a ^ b for a, b in zip(plain, _keystream(enc, len(plain))))
        tag = hmac.new(mac, b"tag|" + eph.pub_b64.encode() + b"|" + ct,
                       hashlib.sha256).digest()
        legacy = {"v": 3, "eph": eph.pub_b64, "ct": _b64e(ct),
                  "tag": _b64e(tag)}
        self.assertEqual(decrypt_with(rest, legacy,
                                      allow_legacy=True), plain)
        # v4 tag transplanted onto v3 (domain confusion) must fail
        with self.assertRaises(ValueError):
            decrypt_with(rest, {**legacy, "v": 4})


class StateMacStructuralTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.json")
        self.key = KeyPair()
        self.phone = Phone("peer-x", "peer", state_path=self.path,
                           key=self.key)
        with self.phone._state_file_lock(), self.phone._lock:
            self.phone._save_state()
        self.phone.stop()

    def tearDown(self):
        self.tmp.cleanup()

    def _rewrite(self, mutate, legacy_mac=False):
        with open(self.path) as fh:
            data = json.loads(fh.read())
        data.pop("mac", None)
        mutate(data)
        if legacy_mac:
            data["mac"] = hmac.new(
                self.key.priv.to_bytes(32, "big"),
                b"3mac-state-v1|" + canonical(
                    data, budget_nodes=v13.STATE_CANONICAL_BUDGET),
                hashlib.sha256).hexdigest()
        else:
            data["mac"] = hmac.new(
                _subkey(self.key.priv, "state-mac-v2"),
                b"3mac-state-v2|" + canonical(
                    data, budget_nodes=v13.STATE_CANONICAL_BUDGET),
                hashlib.sha256).hexdigest()
        with open(self.path, "wb") as fh:
            fh.write(canonical(data,
                                budget_nodes=v13.STATE_CANONICAL_BUDGET))

    def _reload(self):
        phone = Phone("peer-x", "peer", state_path=self.path,
                      key=self.key)
        corrupt = phone._state_corrupt
        phone.stop()
        return corrupt

    def test_mac_valid_but_binding_broken_is_corrupt(self):
        cust, rest = KeyPair(), KeyPair()
        blob = encrypt_to(rest.pub_b64, b"{}")
        nonce = "a" * 32
        rec = {"blob": blob, "hash": "b" * 64, "nonce": nonce,
               "revision": 1, "expiry": now_s() + 3600,
               "customer_pub": cust.pub_b64,
               "restaurant_pub": rest.pub_b64,
               "ciphertext_hash": "0" * 64,      # wrong binding
               "customer_key_id": cust.key_id,
               "restaurant_key_id": rest.key_id}
        self._rewrite(lambda d: d.__setitem__(
            "stored", {"ord-" + nonce: rec}))
        self.assertTrue(self._reload())

    def test_mac_valid_but_accept_sig_malformed_is_corrupt(self):
        nonce = "c" * 32
        accept = {"type": "accept", "proto": 1, "order_id": "ord-" + nonce,
                  "nonce": nonce, "hash": "d" * 64,
                  "restaurant": self.key.key_id,
                  "pub": self.key.pub_b64, "ts": now_s(),
                  "sig": "not-a-sig"}
        rec = {"accept": accept, "hash": "d" * 64,
               "order_id": "ord-" + nonce}
        self._rewrite(lambda d: d.__setitem__("accepted", {nonce: rec}))
        self.assertTrue(self._reload())

    def test_legacy_mac_loads_and_migrates_on_save(self):
        self._rewrite(lambda d: None, legacy_mac=True)
        with open(self.path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        with open(self.path + ".lock", "w") as fh:
            fh.write("1 " + digest)
        phone = Phone("peer-x", "peer", state_path=self.path,
                      key=self.key, legacy_migration=True)
        try:
            self.assertFalse(phone._state_corrupt)
            with phone._state_file_lock(), phone._lock:
                phone._save_state()
        finally:
            phone.stop()
        with open(self.path) as fh:
            data = json.loads(fh.read())
        mac = data.pop("mac")
        expect = hmac.new(
            _subkey(self.key.priv, "state-mac-v2"),
            b"3mac-state-v2|" + canonical(
                data, budget_nodes=v13.STATE_CANONICAL_BUDGET),
            hashlib.sha256).hexdigest()
        self.assertEqual(mac, expect)
        self.assertFalse(self._reload())


class SeenJournalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.json")
        self.key = KeyPair()
        self.pub = KeyPair().pub_b64

    def tearDown(self):
        self.tmp.cleanup()

    def _phone_with_entry(self):
        phone = Phone("peer-x", "peer", state_path=self.path,
                      key=self.key)
        with phone._state_file_lock(), phone._lock:
            phone._save_state()
            key = (self.pub, "0123456789abcdef", "ord-" + "e" * 32)
            phone._seen_fetch[key] = now_s()
            phone._persist_seen("fetch", key, now_s())
        phone.stop()
        return key

    def _reload_corrupt(self):
        phone = Phone("peer-x", "peer", state_path=self.path,
                      key=self.key)
        corrupt = phone._state_corrupt
        seen = dict(phone._seen_fetch)
        phone.stop()
        return corrupt, seen

    def test_valid_journal_reloads(self):
        key = self._phone_with_entry()
        corrupt, seen = self._reload_corrupt()
        self.assertFalse(corrupt)
        self.assertIn(key, seen)

    def test_malformed_torn_and_tampered_journal_fail_closed(self):
        for poison in (b"garbage\n", b'["fetch"', None):
            with self.subTest(poison=poison):
                for suffix in ("", ".lock", ".seen"):
                    try:
                        os.unlink(self.path + suffix)
                    except OSError:
                        pass
                self._phone_with_entry()
                jpath = self.path + ".seen"
                if poison is None:      # tamper ts inside MACed line
                    with open(jpath, "rb") as fh:
                        raw = fh.read().replace(b'"ord-', b'"ordX', 1)
                    with open(jpath, "wb") as fh:
                        fh.write(raw)
                else:
                    with open(jpath, "ab") as fh:
                        fh.write(poison)
                corrupt, _seen = self._reload_corrupt()
                self.assertTrue(corrupt)


class LockOrderTest(unittest.TestCase):
    def test_same_path_nesting_and_inversion_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_lock = os.path.join(tmp, "state.json.lock")
            quarantine = os.path.join(tmp, "outbox.jsonl.quarantine")
            with _file_lock(state_lock, os.O_RDWR):
                with _file_lock(state_lock, os.O_RDWR):   # reentrant
                    pass
                with _file_lock(quarantine, os.O_RDWR | os.O_APPEND):
                    pass
            with _file_lock(quarantine, os.O_RDWR | os.O_APPEND):
                with self.assertRaises(RuntimeError):
                    with _file_lock(state_lock, os.O_RDWR):
                        pass


class RateEvictionTest(unittest.TestCase):
    def test_active_bucket_never_evicted(self):
        server = v13._Server(lambda msg: {})
        old = v13.MAX_RATE_IPS
        v13.MAX_RATE_IPS = 2
        try:
            now = time.monotonic()
            server._rate = {"1.1.1.1": [0.0, now],
                            "2.2.2.2": [0.0, now]}   # active, depleted
            self.assertFalse(server._rate_allow("3.3.3.3"))
            self.assertEqual(set(server._rate), {"1.1.1.1", "2.2.2.2"})
            # one bucket fully refills (idle): it, and only it, goes
            server._rate["1.1.1.1"] = [float(v13.RATE_BURST), now - 100]
            self.assertTrue(server._rate_allow("3.3.3.3"))
            self.assertIn("2.2.2.2", server._rate)
            self.assertNotIn("1.1.1.1", server._rate)
        finally:
            v13.MAX_RATE_IPS = old
            server.stop()


class QuarantineIndexTest(unittest.TestCase):
    def test_index_dedupe_exact_and_tail_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            outbox = os.path.join(tmp, "outbox.jsonl")
            phone = Phone("cust", "customer", outbox_path=outbox)
            try:
                phone._quarantine_outbox_line("bad-a")
                size = os.path.getsize(outbox + ".quarantine")
                phone._quarantine_outbox_line("bad-a")   # deduped
                self.assertEqual(
                    os.path.getsize(outbox + ".quarantine"), size)
                # digest of bad-b inside another line's CONTENT is
                # not a dedupe hit for bad-b itself
                digest_b = sha256_hex(b"bad-b")
                with open(outbox + ".quarantine", "ab") as fh:
                    fh.write(canonical({"sha256": "f" * 64,
                                        "line": digest_b}) + b"\n")
                phone._quarantine_outbox_line("bad-b")
                self.assertGreater(
                    os.path.getsize(outbox + ".quarantine"), size)
                # external append is picked up via tail refresh
                digest_c = sha256_hex(b"bad-c")
                with open(outbox + ".quarantine", "ab") as fh:
                    fh.write(canonical({"sha256": digest_c,
                                        "line": "bad-c"}) + b"\n")
                size = os.path.getsize(outbox + ".quarantine")
                phone._quarantine_outbox_line("bad-c")
                self.assertEqual(
                    os.path.getsize(outbox + ".quarantine"), size)
            finally:
                phone.stop()


class NarrowExceptionsTest(unittest.TestCase):
    def test_programming_error_surfaces_expected_error_drafts(self):
        phone = Phone("cust", "customer")
        try:
            def boom(prepared, order):
                raise RuntimeError("bug")
            phone._confirm = boom
            with self.assertRaises(RuntimeError):
                phone.confirm({}, {})
            def expected(prepared, order):
                raise ValueError("malformed")
            phone._confirm = expected
            self.assertEqual(phone.confirm({}, {})["state"], "DRAFT")
        finally:
            phone.stop()


class LegacyNonceGuardTest(unittest.TestCase):
    def test_legacy_confirmed_nonce_conflicts_not_duplicates(self):
        tmp = tempfile.TemporaryDirectory()
        outbox = os.path.join(tmp.name, "outbox.jsonl")
        points, restaurant, peers, customer, rest_b, peer_bs = \
            make_world(outbox=outbox)
        try:
            customer.legacy_migration = True   # open the window
            legacy = customer._order_nonce("crid-1", rest_b["peer_id"],
                                           legacy=True)
            customer._confirmed[legacy] = {
                "commit": {"hash": "0" * 64}}
            order = {**ORDER, "client_request_id": "crid-1"}
            prepared = customer.prepare(order, rest_b, peer_bs)
            self.assertEqual(prepared["state"], "DRAFT")
            self.assertEqual(prepared["nonce"], legacy)
        finally:
            for p in points:
                p.stop()
            for phone in [restaurant, customer, *peers]:
                phone.stop()
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
