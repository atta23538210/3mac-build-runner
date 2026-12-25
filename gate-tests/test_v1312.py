#!/usr/bin/env python3
"""v13.12 recovery/backup regressions: dual-slot MACed tombstone
(torn slot recovers, empty/missing tombstone cannot bypass
rollback), seen-journal and outbox deletion anchors, fast-path
rollback check, failed save keeps generation, backup bundle
export/restore with hash manifest + rollback/wrong-key refusal.
Run: python3 -m unittest -v test_v1312"""
import os
import shutil
import tempfile
import unittest

from test_v13 import ORDER, make_world
from v13 import (KeyPair, Phone, now_s, restore_backup, rpc,
                 TOMBSTONE_SLOT_BYTES)


class TombstoneRecoveryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.json")
        self.key = KeyPair()
        self.extra = []

    def tearDown(self):
        for ph in self.extra:
            ph.stop()
        self.tmp.cleanup()

    def _phone(self):
        ph = Phone("peer-x", "peer", state_path=self.path, key=self.key)
        self.extra.append(ph)
        return ph

    def _save(self, ph):
        with ph._state_file_lock(), ph._lock:
            ph._save_state()

    def test_torn_legacy_tombstone_recovers_and_rewrites(self):
        ph = self._phone()
        self._save(ph)
        ph.stop()
        with open(self.path + ".lock", "w") as fh:
            fh.write("1 abc")          # crash-torn legacy write
        again = self._phone()
        self.assertFalse(again._state_corrupt)
        self._save(again)              # rewrites a MACed slot
        again.stop()
        third = self._phone()
        self.assertFalse(third._state_corrupt)
        self.assertEqual(third._state_file_generation, 2)

    def test_torn_newest_slot_falls_back(self):
        ph = self._phone()
        self._save(ph)
        self._save(ph)
        ph.stop()
        with open(self.path + ".lock", "rb") as fh:
            raw = bytearray(fh.read())
        self.assertEqual(len(raw), 2 * TOMBSTONE_SLOT_BYTES)
        # tear whichever slot holds generation 2
        for idx in range(2):
            chunk = bytes(raw[idx * TOMBSTONE_SLOT_BYTES:
                              (idx + 1) * TOMBSTONE_SLOT_BYTES])
            if chunk.split()[:1] == [b"2"]:
                raw[idx * TOMBSTONE_SLOT_BYTES:
                    idx * TOMBSTONE_SLOT_BYTES + 40] = b"2 torn" + b" " * 34
        with open(self.path + ".lock", "wb") as fh:
            fh.write(bytes(raw))
        again = self._phone()
        # state gen2 > fallback tombstone gen1: recovery, not brick
        self.assertFalse(again._state_corrupt)
        self.assertEqual(again._state_file_generation, 2)

    def test_empty_or_missing_tombstone_rollback_refused(self):
        ph = self._phone()
        self._save(ph)
        backup = self.path + ".bak"
        shutil.copyfile(self.path, backup)
        self._save(ph)                 # generation 2 anchored
        ph.stop()
        shutil.copyfile(backup, self.path)   # rollback to gen 1
        open(self.path + ".lock", "w").close()   # empty tombstone
        self.assertTrue(self._phone()._state_corrupt)
        os.unlink(self.path + ".lock")          # missing tombstone
        self.assertTrue(self._phone()._state_corrupt)

    def test_fast_path_rollback_to_cached_bytes_refused(self):
        ph = self._phone()
        self._save(ph)                 # gen1 cached in this instance
        with open(self.path, "rb") as fh:
            gen1 = fh.read()
        other = self._phone()
        self._save(other)              # gen2 + tombstone gen2
        other.stop()
        with open(self.path, "wb") as fh:
            fh.write(gen1)   # restore cached bytes
        self.assertFalse(ph._refresh_state())
        self.assertTrue(ph._state_corrupt)

    def test_failed_save_keeps_generation(self):
        ph = self._phone()
        self._save(ph)
        gen = ph._state_generation
        ph.orders_received = [{"x": "y" * 1000}] * 100000
        with self.assertRaises(OSError):
            self._save(ph)
        self.assertEqual(ph._state_generation, gen)
        ph.orders_received = []
        self._save(ph)
        self.assertEqual(ph._state_file_generation, gen + 1)

    def test_seen_journal_deletion_fails_closed_and_repairs(self):
        ph = self._phone()
        pub = KeyPair().pub_b64
        with ph._state_file_lock(), ph._lock:
            ph._save_state()
            key = (pub, "0123456789abcdef", "ord-" + "e" * 32)
            ph._seen_fetch[key] = now_s()
            ph._persist_seen("fetch", key, now_s())
        ph.stop()
        os.unlink(self.path + ".seen")
        again = self._phone()
        self.assertTrue(again._state_corrupt)
        again.stop()
        # operator repair after replay window: empty private journal
        fd = os.open(self.path + ".seen", os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        repaired = self._phone()
        self.assertFalse(repaired._state_corrupt)


class OutboxAnchorTest(unittest.TestCase):
    def test_deleted_outbox_raises_in_instance_and_anchored(self):
        with tempfile.TemporaryDirectory() as tmp:
            outbox = os.path.join(tmp, "outbox.jsonl")
            state = os.path.join(tmp, "state.json")
            key = KeyPair()
            ph = Phone("cust", "customer", outbox_path=outbox,
                       state_path=state, key=key)
            open(outbox, "w").close()
            self.assertEqual(ph.load_outbox(), [])
            os.unlink(outbox)
            with self.assertRaises(ValueError):
                ph.load_outbox()
            ph.stop()
            # anchored across restart: save state with outbox present
            open(outbox, "w").close()
            ph = Phone("cust", "customer", outbox_path=outbox,
                       state_path=state, key=key)
            with ph._state_file_lock(), ph._lock:
                ph._save_state()
            ph.stop()
            os.unlink(outbox)
            again = Phone("cust", "customer", outbox_path=outbox,
                          state_path=state, key=key)
            try:
                with self.assertRaises(ValueError):
                    again.load_outbox()
            finally:
                again.stop()


class BackupBundleTest(unittest.TestCase):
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

    def _accepted_record(self):
        prep = self.customer.prepare(
            dict(ORDER, client_request_id="backup-1"),
            self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED")
        rec = self.customer.confirm(
            prep, dict(ORDER, client_request_id="backup-1"))
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL")
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        return rec

    def test_export_delete_restore_dedupe_and_outbox(self):
        rec = self._accepted_record()
        rest_dir = os.path.join(self.tmp.name, "rest-backup")
        cust_dir = os.path.join(self.tmp.name, "cust-backup")
        manifest = self.restaurant.export_backup(rest_dir)
        self.assertIn("state", manifest["files"])
        self.assertIn("state.lock", manifest["files"])
        self.customer.export_backup(cust_dir)
        rest_state, rest_key = (self.restaurant.state_path,
                                self.restaurant.key)
        cust_state, cust_key = (self.customer.state_path,
                                self.customer.key)
        self.restaurant.stop()
        self.customer.stop()
        for path in (rest_state, rest_state + ".lock",
                     rest_state + ".seen", cust_state,
                     cust_state + ".lock", cust_state + ".seen",
                     self.outbox):
            if os.path.lexists(path):
                os.unlink(path)
        restore_backup(rest_dir, rest_state, None, rest_key)
        restore_backup(cust_dir, cust_state, self.outbox, cust_key)
        rest2 = Phone("restaurant-1", "restaurant",
                      state_path=rest_state, key=rest_key)
        cust2 = Phone("customer-1", "customer",
                      outbox_path=self.outbox, state_path=cust_state,
                      key=cust_key)
        self.extra += [rest2, cust2]
        self.assertFalse(rest2._state_corrupt)
        self.assertEqual(len(rest2.orders_received), 1)
        self.assertEqual(len(cust2.load_outbox()), 1)
        reply = rpc(rest2.addr, {"cmd": "commit", "proto": 1,
                                 "commit": rec["commit"],
                                 "peer_addrs": rec["peer_addrs"],
                                 "receipts": rec["receipts"],
                                 "blob": rec["blob"]})
        self.assertIn("accept", reply)          # duplicate deduped
        self.assertEqual(len(rest2.orders_received), 1)

    def test_restore_refuses_rollback_tamper_and_wrong_key(self):
        self._accepted_record()
        bundle = os.path.join(self.tmp.name, "bundle")
        self.restaurant.export_backup(bundle)
        state, key = self.restaurant.state_path, self.restaurant.key
        with self.restaurant._state_file_lock(), self.restaurant._lock:
            self.restaurant._save_state()       # newer generation
        with self.assertRaises(ValueError):     # rollback refused
            restore_backup(bundle, state, None, key)
        with self.assertRaises(ValueError):     # wrong key refused
            restore_backup(bundle, state, None, KeyPair())
        with open(os.path.join(bundle, "state"), "ab") as fh:
            fh.write(b"x")                      # tamper
        with self.assertRaises(ValueError):
            restore_backup(bundle, state, None, key)


if __name__ == "__main__":
    unittest.main()
