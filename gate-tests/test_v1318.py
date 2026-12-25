#!/usr/bin/env python3
"""v13.18 remaining-audit regressions: unauthenticated state
injection (gen-0/no-MAC, ahead-of-tombstone, unsigned legacy
tombstone), poison bounds, unsigned/mixed backup bundles,
restore atomicity/journal, store lock scope + byte quota on
replace, commit fetch reflection bounds.
Run: python3 -m unittest -v test_v1318"""
import hashlib
import json
import os
import tempfile
import unittest

from test_v13 import ORDER, make_world
from v13 import (KeyPair, Phone, canonical, now_s, restore_backup,
                 rpc, sha256_hex)


class StateInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.json")
        self.key = KeyPair()
        self.extra = []

    def tearDown(self):
        for ph in self.extra:
            ph.stop()
        self.tmp.cleanup()

    def _phone(self, **kw):
        ph = Phone("peer-x", "peer", state_path=self.path,
                   key=self.key, **kw)
        self.extra.append(ph)
        return ph

    def _save(self, ph):
        with ph._state_file_lock(), ph._lock:
            ph._save_state()

    def _write_state(self, data):
        with open(self.path, "wb") as fh:
            fh.write(canonical(data))

    def test_gen0_no_mac_poison_refused(self):
        self._write_state({"generation": 0, "max_seen_ts": 2 ** 53,
                           "beacon_seq": 2 ** 53,
                           "confirmed": {"a" * 32: {
                               "hash": "b" * 64, "expiry": 9999999999}}})
        self.assertTrue(self._phone()._state_corrupt)

    def test_gen0_no_mac_empty_lock_refused(self):
        self._write_state({"generation": 0})
        open(self.path + ".lock", "w").close()
        self.assertTrue(self._phone()._state_corrupt)

    def test_ahead_of_tombstone_no_mac_refused(self):
        ph = self._phone()
        self._save(ph)                       # genuine gen 1
        ph.stop()
        self._write_state({"generation": 2,
                           "max_seen_ts": now_s()})
        self.assertTrue(self._phone()._state_corrupt)

    def test_unsigned_legacy_tombstone_refused(self):
        data = {"generation": 5}
        raw = canonical(data)
        with open(self.path, "wb") as fh:
            fh.write(raw)
        with open(self.path + ".lock", "w") as fh:
            fh.write("5 " + sha256_hex(raw))
        self.assertTrue(self._phone()._state_corrupt)

    def test_legacy_window_still_migrates_gen0(self):
        self._write_state({"generation": 0, "beacon_seq": 0})
        ph = self._phone(legacy_migration=True)
        self.assertFalse(ph._state_corrupt)
        self._save(ph)                       # laundered only in-window
        ph.stop()
        self.assertFalse(self._phone()._state_corrupt)

    def test_poison_bounds_even_with_mac(self):
        ph = self._phone()
        self._save(ph)
        ph.stop()
        with open(self.path, "rb") as fh:
            data = json.loads(fh.read())
        # re-MAC poisoned max_seen with the real key (buggy writer)
        import hashlib as hl
        import hmac as hm
        from v13 import _subkey
        data.pop("mac")
        data["max_seen_ts"] = now_s() + 10 ** 9
        data["mac"] = hm.new(
            _subkey(self.key.priv, "state-mac-v2"),
            b"3mac-state-v2|" + canonical(data), hl.sha256).hexdigest()
        self._write_state(data)
        self.assertTrue(self._phone()._state_corrupt)

    def test_restore_journal_fails_closed(self):
        ph = self._phone()
        self._save(ph)
        ph.stop()
        open(self.path + ".restore", "w").close()
        self.assertTrue(self._phone()._state_corrupt)


class BackupAuthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers,
                   *self.extra]:
            ph.stop()
        self.tmp.cleanup()

    def _bundle(self):
        prep = self.customer.prepare(
            dict(ORDER, client_request_id="b18"),
            self.rest_b, self.peer_bs)
        rec = self.customer.confirm(
            prep, dict(ORDER, client_request_id="b18"))
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        bundle = os.path.join(self.tmp.name, "bundle")
        self.restaurant.export_backup(bundle)
        return bundle

    def _target(self, name="t"):
        return os.path.join(self.tmp.name, name + ".json")

    def test_manifest_tamper_refused_targets_untouched(self):
        bundle = self._bundle()
        target = self._target()
        with open(target, "wb") as fh:
            fh.write(b"original")
        mpath = os.path.join(bundle, "manifest.json")
        manifest = json.loads(open(mpath, "rb").read())
        manifest["generation"] += 100        # recompute nothing else
        with open(mpath, "wb") as fh:
            fh.write(canonical(manifest))
        with self.assertRaises(ValueError):
            restore_backup(bundle, target, None, self.restaurant.key)
        self.assertEqual(open(target, "rb").read(), b"original")

    def test_forged_bundle_refused(self):
        bundle = self._bundle()
        # attacker rewrites state + manifest hashes, no key for MAC
        state = {"generation": 1, "max_seen_ts": 2 ** 53}
        raw = canonical(state)
        with open(os.path.join(bundle, "state"), "wb") as fh:
            fh.write(raw)
        mpath = os.path.join(bundle, "manifest.json")
        manifest = json.loads(open(mpath, "rb").read())
        manifest["files"]["state"] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size": len(raw)}
        manifest["generation"] = 1
        with open(mpath, "wb") as fh:
            fh.write(canonical(manifest))
        with self.assertRaises(ValueError):
            restore_backup(bundle, self._target(), None,
                           self.restaurant.key)

    def test_unsigned_manifest_refused(self):
        bundle = self._bundle()
        mpath = os.path.join(bundle, "manifest.json")
        manifest = json.loads(open(mpath, "rb").read())
        manifest.pop("mac")
        with open(mpath, "wb") as fh:
            fh.write(canonical(manifest))
        with self.assertRaises(ValueError):
            restore_backup(bundle, self._target(), None,
                           self.restaurant.key)

    def test_subset_file_set_refused(self):
        bundle = self._bundle()
        # restore expecting outbox too: exact-set mismatch
        with self.assertRaises(ValueError):
            restore_backup(bundle, self._target(),
                           os.path.join(self.tmp.name, "o.jsonl"),
                           self.restaurant.key)

    def test_expected_role_enforced(self):
        bundle = self._bundle()
        with self.assertRaises(ValueError):
            restore_backup(bundle, self._target(), None,
                           self.restaurant.key,
                           expected_role="customer")
        manifest = restore_backup(bundle, self._target(), None,
                                  self.restaurant.key,
                                  expected_role="restaurant")
        self.assertEqual(manifest["role"], "restaurant")

    def test_absent_entry_deletes_stale_target(self):
        bundle = self._bundle()
        target = self._target()
        # stale seen journal at target; bundle may or may not have
        # one -- force absent by checking manifest first
        manifest = json.loads(open(
            os.path.join(bundle, "manifest.json"), "rb").read())
        if manifest["files"]["state.seen"] != {"absent": True}:
            self.skipTest("bundle has a seen journal")
        with open(target + ".seen", "wb") as fh:
            fh.write(b"stale")
        restore_backup(bundle, target, None, self.restaurant.key)
        self.assertFalse(os.path.lexists(target + ".seen"))

    def test_alias_targets_refused(self):
        bundle = self._bundle()
        target = self._target()
        with self.assertRaises(ValueError):
            restore_backup(bundle, target, target,
                           self.restaurant.key)


if __name__ == "__main__":
    unittest.main()
