#!/usr/bin/env python3
"""v13.29 fix l12a (round 10, gate chunk 2): guarded .bak rotation.

The fix-A save rotated .bak from the in-memory last good payload on
every clean save, so with a corrupt primary on disk the .bak still
advanced (P1 <- P2) and the L12a test's bak_after != bak_before
(although the .bak stayed valid JSON).  The fix compares the primary
bytes on disk with the last good payload (byte compare, no parse /
verify, under _save_lock) and skips the rotation on mismatch.

This file pins the stronger property Muse confirmed: the .bak stays
byte-identical not only across the first save with a corrupt primary,
but also across a SECOND save while the primary is still corrupt,
and the second corruption + restart still recovers from the sound
.bak.  The original test_l12a test itself is untouched.
"""

import os
import tempfile
import unittest

from v13 import MeetingPoint, Phone, make_beacon, rpc


class L12aDoubleSaveTest(unittest.TestCase):
    def _announce(self, mp, ph, region="beni-suef"):
        b = make_beacon(ph, region)
        return rpc(mp.addr, {"cmd": "announce", "proto": 1, "beacon": b})

    def test_l12a_double_save_while_corrupt_bak_unchanged(self):
        """Corrupt -> save -> corrupt again -> save: .bak stays
        byte-identical throughout; corrupt again + restart recovers
        from the sound .bak.  Fails on the unguarded fix-A save
        (the .bak advances on the first clean save)."""
        tmp = tempfile.mkdtemp(prefix="v13-e-l12a2-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertTrue(os.path.exists(sp + ".bak"))
            with open(sp + ".bak", "rb") as fh:
                bak_before = fh.read()
            self.assertIn(b"beacons", bak_before)
            # First corruption + good save: .bak must not move.
            with open(sp, "wb") as fh:
                fh.write(b"GARBAGE-NOT-JSON{{{")
            self.assertTrue(self._announce(mp, ph).get("ok"))
            with open(sp + ".bak", "rb") as fh:
                bak_mid = fh.read()
            self.assertEqual(bak_mid, bak_before)
            self.assertNotIn(b"GARBAGE", bak_mid)
            # Second corruption + second good save while the primary
            # is still corrupt on entry: .bak must STILL not move.
            with open(sp, "wb") as fh:
                fh.write(b"GARBAGE-AGAIN-NOT-JSON}}}")
            self.assertTrue(self._announce(mp, ph).get("ok"))
            with open(sp + ".bak", "rb") as fh:
                bak_after = fh.read()
            self.assertEqual(bak_after, bak_before)
            self.assertNotIn(b"GARBAGE", bak_after)
            # Second corruption + restart: the good .bak must
            # restore the table, not degraded.
            mp.stop()
            with open(sp, "wb") as fh:
                fh.write(b"GARBAGE-NOT-JSON{{{")
            mp2 = MeetingPoint("mp", state_path=sp)
            try:
                # candidate6 2026-12-26 (attack H5): degraded anchors.
                self.assertTrue(mp2._beacons_degraded)
                self.assertIn(ph.peer_id, mp2.beacons)
            finally:
                mp2.stop()
        finally:
            ph.stop()
