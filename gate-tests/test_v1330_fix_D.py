#!/usr/bin/env python3
"""v13.30 fix-D regressions (attack round 10 M7, on the v13.29
gate-8 base: v13.py 13,629 lines, md5 e829a845...).

M7 (beacon persistence): (a) two overlapping writers on the
same state_path: the version guard only knew each process's OWN
last write, so a stale writer overwrote a newer primary with
its stale snapshot -- 16/32 acked beacons lost (Muse
attack-10 M7).  Fixed: _save_beacons reads the on-disk version
(plain JSON, no beacon re-verify) and, when the disk is newer,
merges the disk beacons into memory and rebuilds the payload
from the merged table instead of overwriting it.  (b) A failed
persist used to be swallowed and the announce still replied
ok, so a crash lost acked beacons (3/10 crash cases in Muse
attack-10 M7).  Fixed: _save_beacons returns True only when
the payload actually landed (replace + fsync); the announce
branch refuses ("state save failed") instead of acking an
unpersisted beacon.

Run: python3 -m unittest -v test_v1330_fix_D
"""
import json
import os
import tempfile
import unittest

import v13
from v13 import KeyPair, MeetingPoint, rpc


def _beacon(key, idx, role="peer", region="r1"):
    now = v13.now_s()
    body = {"type": "beacon", "proto": 1, "peer_id": key.key_id,
            "label": "phone", "role": role, "region": region,
            "addr": ["127.%d.%d.1" % (idx // 256, idx % 256), 20000],
            "pub": key.pub_b64, "issued": now, "expiry": now + 3600,
            "seq": now * 1000000 + idx}
    return {**body, "sig": v13.sign_body(key, body)}


class Fix30DTest(unittest.TestCase):
    def test_m7_two_overlapping_writers_lose_nothing(self):
        """M7: 16 announces to writer A + 16 to writer B on the
        SAME state_path, interleaved, every reply ok; after both
        stop, a reload must hold all 32.  On the base the stale
        writer overwrote the newer primary and 16 acked beacons
        were lost."""
        tmp = tempfile.mkdtemp(prefix="mp30d-")
        state = os.path.join(tmp, "state.json")
        mp1 = MeetingPoint("mp30d-1", state_path=state)
        mp2 = MeetingPoint("mp30d-2", state_path=state)
        try:
            keys = [KeyPair() for _ in range(32)]
            for i, k in enumerate(keys):
                mp = mp1 if i % 2 == 0 else mp2
                r = rpc(mp.addr, {"cmd": "announce", "proto": 1,
                                  "beacon": _beacon(k, i)},
                        timeout=5)
                self.assertTrue(r.get("ok"), (i, r))
            # mp2 (last writer) merged everything: 32 in memory.
            # mp1's memory legitimately lags by the final announce
            # to mp2 (i=31), which landed after mp1's last save --
            # the RELOAD below is the durability check for it.
            self.assertEqual(len(mp2.beacons), 32, "mp2 memory")
            self.assertEqual(len(mp1.beacons), 31, "mp1 memory")
        finally:
            mp1.stop()
            mp2.stop()
        mp3 = MeetingPoint("mp30d-3", state_path=state)
        try:
            got = set(mp3.beacons)
            want = {k.key_id for k in keys}
            print("\n[fix30d reload: %d/32 beacons]" % len(got & want),
                  flush=True)
            self.assertEqual(got, want)
        finally:
            mp3.stop()

    def test_m7_failed_save_is_not_acked(self):
        """M7: when the persist cannot land (state dir made
        read-only after start), the announce is REFUSED, not
        acked -- an acked beacon is never one a crash could
        lose.  On the base the announce replied ok and the
        beacon was lost."""
        tmp = tempfile.mkdtemp(prefix="mp30d-ro-")
        state = os.path.join(tmp, "state.json")
        mp = MeetingPoint("mp30d-ro", state_path=state)
        try:
            k0 = KeyPair()
            r0 = rpc(mp.addr, {"cmd": "announce", "proto": 1,
                               "beacon": _beacon(k0, 1)},
                     timeout=5)
            self.assertTrue(r0.get("ok"), r0)
            # Force the persist to fail: plant a DIRECTORY at the
            # .tmp path (chmod cannot fail a write for root, so a
            # read-only dir does not fail the save here).
            os.mkdir(state + ".tmp")
            k1 = KeyPair()
            r1 = rpc(mp.addr, {"cmd": "announce", "proto": 1,
                               "beacon": _beacon(k1, 2)},
                     timeout=5)
            print("\n[fix30d blocked-save announce reply: %s]" % (r1,),
                  flush=True)
            self.assertEqual(r1.get("error"), "state save failed", r1)
        finally:
            try:
                os.rmdir(state + ".tmp")
            except OSError:
                pass
            mp.stop()
        mp2 = MeetingPoint("mp30d-ro2", state_path=state)
        try:
            # The refused beacon is absent after reload; the
            # acked one is present.
            self.assertIn(k0.key_id, mp2.beacons)
            self.assertNotIn(k1.key_id, mp2.beacons)
        finally:
            mp2.stop()


if __name__ == "__main__":
    unittest.main()
