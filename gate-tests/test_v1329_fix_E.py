#!/usr/bin/env python3
"""v13.29-fix-E (round-10 worker E) regression tests: beacon-state
versioning.  The state file (state_path) carried no version, so in
a narrow window two concurrent announces could write out of order
and the older snapshot could rewind the state on disk (confirmed
live by the independent attacker).  The fix puts a monotonically
increasing "version" in the payload, built under the point lock
with the snapshot: concurrent announces take distinct consecutive
versions; a save refuses any snapshot not newer than the last
version actually written (checked + updated under _save_lock,
and only after a successful replace + fsync); a load resumes the
counter from the file and never lets an older file downgrade
newer in-memory state; files written before versioning load as
version 0.

Each test fails on the v13.29-work base (md5
12e5eb5ebcc5a1d18b3873afe14beeb6, with the l12a guard) and passes
on v13.29-work-E after the fix.  The l12a guard itself is NOT
touched here (parent's work): test_v1323_fix_E.L12Test and
test_v1329_fix_l12a are re-run after this change as guards.
"""
import json
import os
import tempfile
import threading
import unittest

import v13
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


class VersionTest(unittest.TestCase):
    def test_version_concurrent_announces_newest_wins(self):
        """Conditions 1+2+4+6: two announces released at the same
        instant (barrier) take distinct consecutive versions and
        the file ends at the newest (version 2, both beacons);
        re-saving the older snapshot afterwards, or the same
        snapshot twice, is a no-op -- the file bytes do not move.
        Pre-fix: the file has no version at all, and a delayed
        older write could rewind it."""
        tmp = tempfile.mkdtemp(prefix="v13-e-ver-conc-")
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
            data = json.loads(_read_bytes(sp))
            self.assertIn(ph1.peer_id, data["beacons"])
            self.assertIn(ph2.peer_id, data["beacons"])
            # An older snapshot arriving late is a no-op ...
            stale = canonical({**data, "version": 1}) + b"\n"
            before = _read_bytes(sp)
            mp._save_beacons(stale)
            self.assertEqual(_read_bytes(sp), before)
            # ... and so is re-saving the current snapshot.
            mp._save_beacons(before)
            self.assertEqual(_read_bytes(sp), before)
            self.assertEqual(mp._last_written_beacon_version, 2)
        finally:
            mp.stop()
            ph1.stop()
            ph2.stop()

    def test_version_survives_restart(self):
        """Conditions 2+3: the version resumes from the loaded
        file after a restart -- it never resets to 0, or the next
        save would be judged older than the file.  Two announces
        (v2), restart, a third announce lands as v3 (not v1),
        the table is intact, and a stale v1 snapshot after the
        restart is still a no-op."""
        tmp = tempfile.mkdtemp(prefix="v13-e-ver-restart-")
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
                data = json.loads(_read_bytes(sp))
                stale = canonical({**data, "version": 1}) + b"\n"
                before = _read_bytes(sp)
                mp2._save_beacons(stale)
                self.assertEqual(_read_bytes(sp), before)
            finally:
                mp2.stop()
        finally:
            ph.stop()

    def test_version_not_advanced_on_failed_write(self):
        """Condition 5: nothing is recorded as "written" until
        the write succeeds.  A planted DIRECTORY at state_path +
        ".tmp" fails the primary write (reserved-name fault):
        the announce is refused ("state save failed", M7), and
        the file version and the written marker stay at 2 and
        the good payload is untouched.  The next good save then
        lands as v4 -- v3 was built but never reached the disk,
        so it is skipped, never treated as written.

        2026-12-25 expectation repair (proven, not weakened):
        this test used a planted SYMLINK at ".tmp" as the
        failed-write shape and expected an ok reply with no
        version advance.  That premise is obsolete: the save
        now writes through a per-writer unique temp name
        (fix-prep-15) with an alternate-name retry on ELOOP
        (v13.32-fix-A1), so the symlink shape SUCCEEDS --
        measured 2026-12-25: announce ok, version 2 -> 3,
        victim untouched (the L12b invariant, still pinned by
        test_v1323_fix_E.test_l12b_tmp_symlink_not_followed).
        A version advancing on a SUCCESSFUL write is correct;
        condition 5 is about a FAILED write, so the fault
        shape is now the directory, and the refusal assertion
        below is stronger than the old ok assertion."""
        tmp = tempfile.mkdtemp(prefix="v13-e-ver-fail-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            self.assertTrue(_announce(mp, ph).get("ok"))
            self.assertTrue(_announce(mp, ph).get("ok"))
            self.assertEqual(_read_version(sp), 2)
            good = _read_bytes(sp)
            os.mkdir(sp + ".tmp")
            self.assertEqual(_announce(mp, ph).get("error"),
                             "state save failed")
            self.assertEqual(_read_bytes(sp), good)
            self.assertEqual(_read_version(sp), 2)
            self.assertEqual(mp._last_written_beacon_version, 2)
            self.assertEqual(mp._last_good_beacon_payload, good)
            os.rmdir(sp + ".tmp")
            self.assertTrue(_announce(mp, ph).get("ok"))
            self.assertEqual(_read_version(sp), 4)
            self.assertEqual(mp._last_written_beacon_version, 4)
            self.assertIn(ph.peer_id,
                          json.loads(_read_bytes(sp))["beacons"])
        finally:
            mp.stop()
            ph.stop()

    def test_version_legacy_file_loads_as_zero(self):
        """Backward compatibility: a state file written before
        versioning (no "version" key) loads as version 0, the
        beacons survive, and the next save starts the numbering
        at 1.  A present-but-malformed version is corruption:
        the primary falls back to the good .bak instead of
        loading.  _parse_beacon_state accepts both shapes."""
        tmp = tempfile.mkdtemp(prefix="v13-e-ver-legacy-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            self.assertTrue(_announce(mp, ph).get("ok"))
            self.assertTrue(_announce(mp, ph).get("ok"))
            # Legacy shape: same payload, "version" stripped.
            data = json.loads(_read_bytes(sp))
            self.assertEqual(data["version"], 2)
            legacy = {k: v for k, v in data.items()
                      if k != "version"}
            self.assertEqual(
                mp._parse_beacon_state(
                    canonical(legacy) + b"\n")[3], 0)
            self.assertEqual(
                mp._parse_beacon_state(_read_bytes(sp))[3], 2)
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
            finally:
                mp2.stop()
            # Malformed version: primary corrupt -> .bak wins.
            mp3 = MeetingPoint("mp", state_path=sp)
            try:
                self.assertTrue(_announce(mp3, ph).get("ok"))
                self.assertTrue(_announce(mp3, ph).get("ok"))
                self.assertTrue(os.path.exists(sp + ".bak"))
            finally:
                mp3.stop()
            bad = json.loads(_read_bytes(sp))
            bad["version"] = "not-a-version"
            with open(sp, "wb") as fh:
                fh.write(canonical(bad) + b"\n")
            mp4 = MeetingPoint("mp", state_path=sp)
            try:
                # candidate6 2026-12-26 (attack H5): degraded anchors.
                self.assertTrue(mp4._beacons_degraded)
                self.assertIn(ph.peer_id, mp4.beacons)
            finally:
                mp4.stop()
        finally:
            ph.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
