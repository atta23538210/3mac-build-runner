#!/usr/bin/env python3
"""v13.29 fix version (round-10, beacon-state snapshot ordering):
independent proofs for the three required properties.

The beacon-state snapshot carries a monotonically increasing
"version" (see _beacon_state_payload / _save_beacons /
_load_beacons in v13.py): the version is assigned under the point
lock while the payload is built, a save under _save_lock refuses
any snapshot not newer than the last version actually written
(and records "written" only after a successful replace + fsync),
and a load resumes the counter from the file and never lets an
older file downgrade newer in-memory state.  A snapshot written
before versioning has no version field and loads as version 0.

These tests are deterministic: the concurrent test's final state
(version 2, both beacons) holds whichever order the two saves
land in -- if the v1 save lands first the v2 save overwrites it,
if the v2 save lands first the v1 save is refused -- and the
stale-write proofs inject an older snapshot directly into
_save_beacons instead of depending on a timing race.
"""

import json
import os
import tempfile
import threading
import unittest

from v13 import MeetingPoint, Phone, canonical, make_beacon, rpc


def _announce(mp, ph, region="beni-suef"):
    b = make_beacon(ph, region)
    return rpc(mp.addr, {"cmd": "announce", "proto": 1, "beacon": b})


def _read_version(path):
    with open(path, "rb") as fh:
        return json.loads(fh.read())["version"]


def _read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def _read_data(path):
    return json.loads(_read_bytes(path))


class BeaconVersionTest(unittest.TestCase):
    def test_concurrent_announces_older_never_overwrites_newer(self):
        """(a) Two announces released at the same instant (barrier)
        take distinct consecutive versions and the file ends at the
        newest (version 2, both beacons) no matter which save lands
        first.  An older snapshot injected directly into the save
        path afterwards -- and a re-save of the current snapshot --
        are no-ops: the file bytes and the written marker do not
        move."""
        tmp = tempfile.mkdtemp(prefix="v13-ver-conc-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph1 = Phone("rest-1", "restaurant",
                    state_path=os.path.join(tmp, "r1.json"))
        ph2 = Phone("rest-2", "restaurant",
                    state_path=os.path.join(tmp, "r2.json"))
        try:
            bar = threading.Barrier(2)
            res = {}

            def ann(ph, key):
                bar.wait()
                res[key] = _announce(mp, ph)

            t1 = threading.Thread(target=ann, args=(ph1, "a"))
            t2 = threading.Thread(target=ann, args=(ph2, "b"))
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            self.assertTrue(res["a"].get("ok"), res["a"])
            self.assertTrue(res["b"].get("ok"), res["b"])
            self.assertEqual(_read_version(sp), 2)
            self.assertEqual(mp._beacon_state_version, 2)
            self.assertEqual(mp._last_written_beacon_version, 2)
            data = _read_data(sp)
            self.assertIn(ph1.peer_id, data["beacons"])
            self.assertIn(ph2.peer_id, data["beacons"])
            # Direct stale injection: an older snapshot offered to
            # the save path after the newer one is on disk.
            stale = canonical({**data, "version": 1}) + b"\n"
            before = _read_bytes(sp)
            mp._save_beacons(stale)
            self.assertEqual(_read_bytes(sp), before)
            self.assertEqual(mp._last_written_beacon_version, 2)
            # Re-saving the current snapshot is a no-op too.
            mp._save_beacons(before)
            self.assertEqual(_read_bytes(sp), before)
            self.assertEqual(mp._last_written_beacon_version, 2)
        finally:
            mp.stop()
            ph1.stop()
            ph2.stop()

    def test_version_resumes_after_restart(self):
        """(b) The version resumes from the loaded file after a
        restart -- it never resets to 0/1.  Two announces (v2),
        restart, the counters resume at 2, the next announce lands
        as v3 (not v1), the table is intact, and a stale v1
        snapshot injected after the restart is still refused."""
        tmp = tempfile.mkdtemp(prefix="v13-ver-restart-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            self.assertTrue(_announce(mp, ph).get("ok"))
            self.assertTrue(_announce(mp, ph).get("ok"))
            self.assertEqual(_read_version(sp), 2)
            mp.stop()
            mp2 = MeetingPoint("mp", state_path=sp)
            try:
                self.assertEqual(mp2._beacon_state_version, 2)
                self.assertEqual(mp2._last_written_beacon_version, 2)
                self.assertIn(ph.peer_id, mp2.beacons)
                self.assertTrue(_announce(mp2, ph).get("ok"))
                self.assertEqual(_read_version(sp), 3)
                self.assertEqual(mp2._last_written_beacon_version, 3)
                data = _read_data(sp)
                stale = canonical({**data, "version": 1}) + b"\n"
                before = _read_bytes(sp)
                mp2._save_beacons(stale)
                self.assertEqual(_read_bytes(sp), before)
                self.assertEqual(mp2._last_written_beacon_version, 3)
            finally:
                mp2.stop()
        finally:
            ph.stop()

    def test_legacy_snapshot_without_version_loads(self):
        """(c) A snapshot with no version field (written by a
        version before versioning) loads successfully as version
        0: the beacons survive, the point is not degraded, and
        the next save starts the numbering at 1."""
        tmp = tempfile.mkdtemp(prefix="v13-ver-legacy-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            self.assertTrue(_announce(mp, ph).get("ok"))
            self.assertTrue(_announce(mp, ph).get("ok"))
            self.assertEqual(_read_version(sp), 2)
            data = _read_data(sp)
            legacy = {k: v for k, v in data.items()
                      if k != "version"}
            self.assertNotIn("version", legacy)
            self.assertEqual(
                mp._parse_beacon_state(
                    canonical(legacy) + b"\n")[3], 0)
            with open(sp, "wb") as fh:
                fh.write(canonical(legacy) + b"\n")
            mp.stop()
            mp2 = MeetingPoint("mp", state_path=sp)
            try:
                self.assertFalse(mp2._beacons_degraded)
                self.assertIn(ph.peer_id, mp2.beacons)
                self.assertEqual(mp2._beacon_state_version, 0)
                self.assertEqual(mp2._last_written_beacon_version, 0)
                self.assertTrue(_announce(mp2, ph).get("ok"))
                self.assertEqual(_read_version(sp), 1)
                self.assertEqual(mp2._last_written_beacon_version, 1)
            finally:
                mp2.stop()
        finally:
            ph.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
