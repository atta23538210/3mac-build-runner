#!/usr/bin/env python3
"""v13.20 fix 5+6 regressions: restore_backup refuses a live phone
(vuln 5) and refuses rollback past a torn tombstone generation hint
(vuln 6). Run: python3 -m unittest -v test_v1320_fix5"""
import os
import tempfile
import unittest

from test_v13 import ORDER, make_world
from v13 import KeyPair, Phone, restore_backup, rpc


class RestoreLivePhoneTest(unittest.TestCase):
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

    def _accept(self, crid):
        order = dict(ORDER, client_request_id=crid)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        return rec

    def _replay(self, rec):
        return rpc(self.restaurant.addr, {
            "cmd": "commit", "proto": 1, "commit": rec["commit"],
            "peer_addrs": rec["peer_addrs"],
            "receipts": rec["receipts"], "blob": rec["blob"]})

    def test_restore_refused_over_live_phone(self):
        # vuln 5, isolated: same-generation backup, so the old
        # rollback check would NOT refuse -- only the live-phone
        # refusal may.  Before the fix the restore succeeds and the
        # live phone's next refresh rewinds its memory.
        rec = self._accept("fix5-live")
        bundle = os.path.join(self.tmp.name, "bundle-live")
        self.restaurant.export_backup(bundle)
        gen = self.restaurant._state_file_generation
        with self.assertRaises(ValueError):
            restore_backup(bundle, self.restaurant.state_path, None,
                           self.restaurant.key)
        # nothing was rewound: state intact, replay still deduped
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertEqual(self.restaurant._state_file_generation, gen)
        self.assertTrue(self.restaurant._refresh_state())
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertTrue(self._replay(rec).get("duplicate"))

    def test_restore_refused_over_live_phone_torn_tombstone(self):
        # vuln 5 + 6 combined: older backup + torn tombstone used to
        # slip past the rollback check AND the live phone; the
        # restore must now be refused while the phone is running.
        bundle = os.path.join(self.tmp.name, "bundle-old")
        self.restaurant.export_backup(bundle)
        rec = self._accept("fix5-live-torn")
        self.assertEqual(self.restaurant._state_file_generation, 2)
        with open(self.restaurant.state_path + ".lock", "wb") as fh:
            fh.write(b"2 " + b"x" * 100)     # torn tombstone, hint 2
        with self.assertRaises(ValueError):
            restore_backup(bundle, self.restaurant.state_path, None,
                           self.restaurant.key)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertEqual(self.restaurant._state_file_generation, 2)
        self.assertTrue(self._replay(rec).get("duplicate"))

    def test_restore_succeeds_after_stop(self):
        # control: the same restore is still allowed once the phone
        # is stopped -- the fix refuses live phones, not restores.
        rec = self._accept("fix5-stopped")
        bundle = os.path.join(self.tmp.name, "bundle-stopped")
        self.restaurant.export_backup(bundle)
        state, key = (self.restaurant.state_path,
                      self.restaurant.key)
        self.restaurant.stop()
        manifest = restore_backup(bundle, state, None, key)
        self.assertEqual(manifest["generation"],
                         self.restaurant._state_file_generation)
        rest2 = Phone("restaurant-1", "restaurant", state_path=state,
                      key=key)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        self.assertEqual(len(rest2.orders_received), 1)


class TornTombstoneRollbackTest(unittest.TestCase):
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

    def test_rollback_refused_with_torn_tombstone(self):
        # vuln 6: phone at generation 3, backup at generation 1,
        # tombstone torn to a bare generation hint ("3 " + junk).
        # The hint alone must refuse the rollback; before the fix
        # the restore silently succeeded and the phone went to gen 1.
        ph = self._phone()
        self._save(ph)                       # generation 1
        bundle = os.path.join(self.tmp.name, "bundle-gen1")
        ph.export_backup(bundle)
        self._save(ph)                       # generation 2
        self._save(ph)                       # generation 3
        self.assertEqual(ph._state_file_generation, 3)
        ph.stop()
        with open(self.path + ".lock", "wb") as fh:
            fh.write(b"3 " + b"x" * 100)     # torn tombstone, hint 3
        with self.assertRaises(ValueError):
            restore_backup(bundle, self.path, None, self.key)
        # generation 3 intact on disk, loads fine (torn hint 3
        # matches the state generation, verified MAC)
        again = self._phone()
        self.assertFalse(again._state_corrupt)
        self.assertEqual(again._state_file_generation, 3)


if __name__ == "__main__":
    unittest.main()
