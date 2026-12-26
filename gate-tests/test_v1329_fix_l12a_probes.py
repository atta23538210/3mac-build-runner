#!/usr/bin/env python3
"""v13.29 fix l12a probes (round 10, Muse deeper review --
group message m_ade7c66a121242db, 05:57:57Z -- replying to the
first probes' results sent 05:56:34Z; NOT ChatGPT: his only group
message so far is "هراجع النقطة وأرد عليك بالمطلوب" 05:37:07Z).

Three probes on the .bak guard, added as tests (no existing test
touched):
(a) primary corruption WEAKER than plain garbage: zero bytes,
    truncated mid-way, same-length corrupt bytes (non-UTF-8), and an
    older .bak -- with md5 hashes before/after proving the .bak stays
    byte-identical while the primary is corrupt, and restart recovers
    from it.
(b) a 626-byte match is ONE case: md5 of payload vs file, boundaries
    0 / 1 / n-1 / n / n+1 (n = len(payload), 626 here), full chunk vs
    chunk+1, zero and non-UTF-8 primaries -- only the exact n-byte
    match rotates the .bak.
(c) a .bak write error must be VISIBLE and recorded (counter +
    last error on the point), the primary must still advance
    (version + md5 prove the newest), and a repair attempt after the
    fault clears must rotate the .bak again.

Probes (a) and (b) pin the guard; probe (c) needs the visibility
change in _save_beacons (counter _bak_write_errors + _last_bak_error)
-- without it the test fails on the missing attributes.
"""

import hashlib
import json
import os
import tempfile
import unittest

from v13 import MeetingPoint, Phone, make_beacon, rpc


def md5(b):
    return hashlib.md5(b).hexdigest()


def read_bytes(p):
    with open(p, "rb") as fh:
        return fh.read()


class _ProbeBase(unittest.TestCase):
    def _announce(self, mp, ph, region="beni-suef"):
        b = make_beacon(ph, region)
        return rpc(mp.addr, {"cmd": "announce", "proto": 1, "beacon": b})

    def _setup(self):
        tmp = tempfile.mkdtemp(prefix="v13-probe-l12a-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        return tmp, sp, mp, ph

    def _two_announces(self, mp, ph, sp):
        self.assertTrue(self._announce(mp, ph).get("ok"))
        self.assertTrue(self._announce(mp, ph).get("ok"))
        self.assertTrue(os.path.exists(sp + ".bak"),
                        "no .bak after two announces")
        return read_bytes(sp + ".bak")


class L12aProbeATest(_ProbeBase):
    def test_a_primary_corruption_variants_bak_byte_identical(self):
        """Zero bytes / truncated / same-length non-UTF-8 garbage /
        older .bak: the .bak md5 must not move while the primary is
        corrupt, and restart must recover from it."""
        tmp, sp, mp, ph = self._setup()
        try:
            bak0 = self._two_announces(mp, ph, sp)
            bak0_hash = md5(bak0)
            # Variant 1: zero bytes.
            with open(sp, "wb") as fh:
                fh.write(b"")
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertEqual(md5(read_bytes(sp + ".bak")), bak0_hash,
                             "zero-byte primary moved the .bak")
            self.assertIn(ph.peer_id,
                          json.loads(read_bytes(sp).decode())["beacons"])
            # Variant 2: truncated mid-way.
            cur = read_bytes(sp)
            with open(sp, "wb") as fh:
                fh.write(cur[:len(cur) // 2])
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertEqual(md5(read_bytes(sp + ".bak")), bak0_hash,
                             "truncated primary moved the .bak")
            # Variant 3: same-length corrupt bytes, non-UTF-8.
            cur = read_bytes(sp)
            with open(sp, "wb") as fh:
                fh.write(b"\xff" * len(cur))
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertEqual(md5(read_bytes(sp + ".bak")), bak0_hash,
                             "same-length garbage primary moved the .bak")
            self.assertNotIn(b"\xff", read_bytes(sp + ".bak"))
            # Variant 4: older .bak -- restore the ORIGINAL .bak
            # bytes (an earlier valid state), corrupt the primary,
            # restart: the older state must load, not degraded.
            with open(sp + ".bak", "wb") as fh:
                fh.write(bak0)
            with open(sp, "wb") as fh:
                fh.write(b"GARBAGE-NOT-JSON{{{")
            mp.stop()
            mp2 = MeetingPoint("mp", state_path=sp)
            try:
                # candidate6 2026-12-26 (attack H5): older .bak
                # loads as degraded seq anchors, never served.
                self.assertTrue(mp2._beacons_degraded,
                                "restart from older .bak not degraded")
                self.assertIn(ph.peer_id, mp2.beacons)
                self.assertEqual(mp2._last_good_beacon_payload, bak0,
                                 "loaded raw != older .bak bytes")
                self.assertEqual(md5(read_bytes(sp + ".bak")), bak0_hash,
                                 "restart moved the older .bak")
                self.assertTrue(self._announce(mp2, ph).get("ok"))
            finally:
                mp2.stop()
        finally:
            ph.stop()
            try:
                mp.stop()
            except Exception:
                pass


class L12aProbeBTest(_ProbeBase):
    def test_b_byte_compare_boundaries(self):
        """md5(payload) == md5(file); boundaries 0 / 1 / n-1 / n /
        n+1 around the exact payload length n (626 here); full chunk
        vs chunk+1; zero and non-UTF-8 primaries."""
        tmp, sp, mp, ph = self._setup()
        try:
            bak0 = self._two_announces(mp, ph, sp)
            bak0_hash = md5(bak0)
            good = mp._last_good_beacon_payload
            n = len(read_bytes(sp))
            self.assertEqual(len(good), n, "payload len != file len")
            self.assertEqual(md5(good), md5(read_bytes(sp)),
                             "payload md5 != file md5")
            self.assertGreater(n, 100, "payload implausibly small")
            # Boundaries that must NOT rotate: 0, 1, n-1, n+1.
            cases = {
                0: b"",
                1: b"X",
                n - 1: good[:n - 1],
                n + 1: good + b"X",  # chunk+1: correct prefix + 1 byte
            }
            for length, blob in sorted(cases.items()):
                self.assertEqual(len(blob), length)
                with open(sp, "wb") as fh:
                    fh.write(blob)
                self.assertTrue(self._announce(mp, ph).get("ok"),
                                "announce failed at boundary %d" % length)
                self.assertEqual(md5(read_bytes(sp + ".bak")), bak0_hash,
                                 "boundary %d rotated the .bak" % length)
                self.assertEqual(read_bytes(sp),
                                 mp._last_good_beacon_payload,
                                 "primary != last good at boundary %d"
                                 % length)
            # Non-UTF-8, same length: must not rotate either.
            with open(sp, "wb") as fh:
                fh.write((bytes(range(256)) * (n // 256 + 1))[:n])
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertEqual(md5(read_bytes(sp + ".bak")), bak0_hash,
                             "non-UTF-8 same-length primary moved .bak")
            # Positive control, full chunk: exact n bytes on disk
            # MUST rotate -- the .bak advances to the payload that
            # was on disk (proves the compare matched in practice).
            cur = read_bytes(sp)
            self.assertEqual(cur, mp._last_good_beacon_payload)
            with open(sp, "wb") as fh:
                fh.write(cur)
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertEqual(read_bytes(sp + ".bak"), cur,
                             "exact n-byte primary did NOT rotate .bak")
        finally:
            ph.stop()
            try:
                mp.stop()
            except Exception:
                pass


class L12aProbeCTest(_ProbeBase):
    def test_c_bak_write_error_visible_primary_advances_repair(self):
        """A .bak write error must be recorded (counter + last error),
        the primary must still advance (version + md5 prove the
        newest), and clearing the fault + saving again must repair
        the rotation."""
        tmp, sp, mp, ph = self._setup()
        try:
            self._two_announces(mp, ph, sp)
            v0 = mp._last_written_beacon_version
            err0 = getattr(mp, "_bak_write_errors", None)
            self.assertIsNotNone(err0, "_bak_write_errors missing: "
                                 "visibility change not applied")
            # Fault 1: .bak is a directory -> os.replace fails.
            os.unlink(sp + ".bak")
            os.mkdir(sp + ".bak")
            self.assertTrue(self._announce(mp, ph).get("ok"))
            prim = read_bytes(sp)
            self.assertEqual(mp._last_written_beacon_version, v0 + 1,
                             "primary did not advance past .bak fault")
            self.assertEqual(prim, mp._last_good_beacon_payload,
                             "primary md5 != last good after .bak fault")
            self.assertGreater(mp._bak_write_errors, err0,
                               ".bak write error was NOT recorded")
            self.assertTrue(mp._last_bak_error,
                            "_last_bak_error empty after .bak fault")
            self.assertFalse(os.path.lexists(sp + ".bak.tmp"),
                             "stale .bak.tmp left after failed rotation")
            # Repair attempt: clear the fault, save again -- the
            # rotation must work again (the .bak is recreated from
            # the previous good payload).
            os.rmdir(sp + ".bak")
            prev_prim = prim
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertTrue(os.path.exists(sp + ".bak"),
                            ".bak not recreated by repair save")
            self.assertEqual(read_bytes(sp + ".bak"), prev_prim,
                             "repair save did not rotate .bak to prev")
            self.assertEqual(mp._last_written_beacon_version, v0 + 2)
            # Fault 2: .bak.tmp is a directory -> _open_private fails.
            err1 = mp._bak_write_errors
            os.mkdir(sp + ".bak.tmp")
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertEqual(read_bytes(sp),
                             mp._last_good_beacon_payload,
                             "primary did not advance past .bak.tmp fault")
            self.assertGreater(mp._bak_write_errors, err1,
                               ".bak.tmp error was NOT recorded")
            self.assertTrue(mp._last_bak_error)
            os.rmdir(sp + ".bak.tmp")
            # And the rotation recovers after this fault too.
            prev_prim = read_bytes(sp)
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertEqual(read_bytes(sp + ".bak"), prev_prim,
                             "rotation did not recover after .bak.tmp")
        finally:
            ph.stop()
            try:
                mp.stop()
            except Exception:
                pass


if __name__ == "__main__":
    unittest.main()
