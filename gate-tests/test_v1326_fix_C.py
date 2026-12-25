#!/usr/bin/env python3
"""v13.26 fix C regressions (attack round 6, D4 medium, merged
R6-L2): the 1,000,000 cap on _executed could never be saved --
every accept re-serialized the whole index (~78 bytes per digest),
so save passed the 2s rpc timeout at ~400-500k, hit the 64MB state
cap at ~860k, and failed the 2M-node canonical budget at exactly
1M.  Fix: the index lives in a packed append-only sidecar
(state_path + ".executed", 40 bytes per digest); the state file
carries only a bounded summary (newest 1024 digests + count +
sidecar hash/count anchor).  The FIFO cap is gone, so the D-H1
property (a crid re-prepare years later is still refused) now
holds with no lifetime bound at all.

Each test below fails on v13.25 (no sidecar file, flat "executed"
dict in the state file, _flush_executed_sidecar absent) except
test_c2 / test_c5, which pin properties that hold there too at
small scale and are included so a future regression is caught
here, not in a probe.

Run: python3 -m unittest -v test_v1326_fix_C
"""
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (EXECUTED_TAIL_KEEP, N, KeyPair, Phone,
                 _executed_sidecar_path, now_s, restore_backup)

_HERE = os.path.dirname(os.path.abspath(__file__))
_V1325 = os.path.join(os.path.expanduser("~"),
                      "workspace/3mac-serverless-v13/v13.25-work")
LEGACY_SEED = b"v1326-fix-C legacy test key"


def legacy_key():
    k = int.from_bytes(hashlib.sha256(LEGACY_SEED).digest(),
                       "big") % (N - 1) + 1
    return KeyPair(k)


def load_json(path):
    with open(path) as fh:
        return json.load(fh)


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class Fix26CTest(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s  # never leak a fake clock
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
        v13.now_s = self._real_now_s
        for p in self.points + self.extra:
            try:
                p.stop()
            except Exception:
                pass
        for ph in [self.restaurant, self.customer, *self.peers]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def flow(self, o):
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def _commit_msg(self, record):
        return {"cmd": "commit", "proto": v13.PROTOCOL_VERSION,
                "commit": record["commit"],
                "peer_addrs": record["peer_addrs"],
                "receipts": record["receipts"],
                "blob": record["blob"]}

    def _fill(self, phone, n, prefix="c6-filler"):
        now = now_s()
        for i in range(n):
            phone._executed_record("%s-%06d" % (prefix, i),
                                   "%032x" % i, now)

    # -- D4: state stays small, save stays fast --------------------
    def test_c1_state_stays_small_and_save_fast_at_scale(self):
        """Round 6 D4: at 5,000 digests the v13.25 state file is
        already ~390KB and growing ~78 bytes per digest; the fix
        keeps it at the bounded tail (~80KB) however large the
        index grows, and the per-accept save is a 40-byte append
        plus a small state rewrite.  Fails on v13.25: no sidecar
        file exists, and the state file holds the flat dict."""
        self._fill(self.restaurant, 5000)
        self.restaurant._save_state()
        sp = self.restaurant.state_path
        sc = _executed_sidecar_path(sp)
        self.assertTrue(os.path.lexists(sc), "sidecar must exist")
        self.assertEqual(os.path.getsize(sc), 5000 * 40)
        self.assertLess(os.path.getsize(sp), 200 * 1024,
                        "state file must stay bounded, not grow "
                        "with the index")
        state = load_json(sp)
        self.assertEqual(state["executed"]["v"], 2)
        self.assertEqual(state["executed"]["count"], 5000)
        self.assertLessEqual(len(state["executed"]["tail"]),
                             EXECUTED_TAIL_KEEP)
        # steady-state save: one new digest, the per-accept shape
        import time
        self.restaurant._executed_record("c6-steady", "%032x" % 999999,
                                         now_s())
        t0 = time.perf_counter()
        self.restaurant._save_state()
        self.assertLess(time.perf_counter() - t0, 0.5,
                        "steady save must stay far under the 2s "
                        "rpc timeout at scale")
        self.assertEqual(os.path.getsize(sc), 5001 * 40)

    # -- D4: old duplicate refused after restart at scale ----------
    def test_c2_old_duplicate_refused_after_restart_at_scale(self):
        """The baseline order's digest must survive 20,000 later
        executions AND a restart (sidecar reload + hash check),
        and its re-presentation must be answered duplicate with
        no new order -- the property the sidecar exists to keep
        at 1M+ (proven live at 1,000,001 by probes/d4_1m_C.py).
        Pins the property at small scale too; it also holds on
        v13.25 at this size (the scale is what differs)."""
        _, rec = self.flow(order("c6-base"))
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        nonce = rec["commit"]["nonce"]
        pub = rec["commit"]["customer_pub"]
        self._fill(self.restaurant, 20000)
        self.restaurant._save_state()
        sp, key = self.restaurant.state_path, self.restaurant.key
        r2 = Phone("c6-reload", "restaurant", state_path=sp, key=key)
        self.extra.append(r2)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 20001)
        self.assertTrue(r2._executed_contains(pub, nonce))
        before = len(r2.orders_received)
        reply = r2._receive_commit(self._commit_msg(rec))
        self.assertIn("accept", reply, reply)
        self.assertTrue(reply.get("duplicate"), reply)
        self.assertEqual(len(r2.orders_received), before)

    # -- D4: crash window + tamper fail closed ----------------------
    def test_c3_crash_window_tail_bridges_torn_sidecar(self):
        """A crash between the state replace and the sidecar
        append leaves the newest digest in the state's tail but
        not in the sidecar (simulated by truncating the last
        40-byte record).  Reload must stay clean, keep the
        digest via the tail, and re-append it on the next save.
        Fails on v13.25: there is no sidecar file to truncate."""
        _, rec = self.flow(order("c6-crash-base"))
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        self._fill(self.restaurant, 100)
        self.restaurant._save_state()
        sp = self.restaurant.state_path
        sc = _executed_sidecar_path(sp)
        n_before = len(self.restaurant._executed)
        with open(sc, "r+b") as fh:
            fh.seek(0, os.SEEK_END)
            fh.truncate(fh.tell() - 40)
        r2 = Phone("c6-crash", "restaurant", state_path=sp,
                   key=self.restaurant.key)
        self.extra.append(r2)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), n_before)
        self.assertEqual(len(r2._executed_pending), 1)
        r2._save_state()
        self.assertEqual(os.path.getsize(sc), n_before * 40)
        r3 = Phone("c6-crash2", "restaurant", state_path=sp,
                   key=self.restaurant.key)
        self.extra.append(r3)
        self.assertFalse(r3._state_corrupt)
        self.assertEqual(len(r3._executed), n_before)
        reply = r3._receive_commit(self._commit_msg(rec))
        self.assertIn("accept", reply, reply)
        self.assertEqual(len(r3.orders_received),
                         len(self.restaurant.orders_received))

    def test_c3b_sidecar_truncation_fails_closed(self):
        """The same torn file, but deeper: removing ANCHORED
        records (past the tail) must fail the state closed on
        load, not silently drop dedupe evidence and re-execute
        old orders.  Fails on v13.25: no sidecar, no anchor."""
        self._fill(self.restaurant, 5000)
        self.restaurant._save_state()
        sp = self.restaurant.state_path
        sc = _executed_sidecar_path(sp)
        with open(sc, "r+b") as fh:
            fh.seek(0, os.SEEK_END)
            fh.truncate(fh.tell() - 2000 * 40)
        r2 = Phone("c6-tamper", "restaurant", state_path=sp,
                   key=self.restaurant.key)
        self.extra.append(r2)
        self.assertTrue(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 0)

    # -- D4: flush failure rolls back cleanly -----------------------
    def test_c4_flush_failure_rolls_back_and_retry_executes_once(self):
        """An OSError in the sidecar flush (after the state file
        already landed) must answer 'state save failed', leave
        memory with no order, and let the retry execute exactly
        once -- a third presentation is a duplicate.  Fails on
        v13.25: _flush_executed_sidecar does not exist, so the
        patch is a no-op and the first commit ACCEPTS."""
        _, rec = self.flow(order("c6-fail-base"))
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        o2 = order("c6-fail-1")
        _, rec2 = self.flow(o2)
        msg = self._commit_msg(rec2)
        real = self.restaurant._flush_executed_sidecar

        def boom():
            raise OSError("injected sidecar failure")

        self.restaurant._flush_executed_sidecar = boom
        try:
            reply = self.restaurant._receive_commit(msg)
        finally:
            self.restaurant._flush_executed_sidecar = real
        self.assertEqual(reply, {"error": "state save failed"}, reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        retry = self.restaurant._receive_commit(msg)
        self.assertIn("accept", retry, retry)
        self.assertEqual(len(self.restaurant.orders_received), 2)
        third = self.restaurant._receive_commit(msg)
        self.assertTrue(third.get("duplicate"), third)
        self.assertEqual(len(self.restaurant.orders_received), 2)

    # -- D4: the tail bound must not lose digests -------------------
    def test_c5_tail_bound_does_not_lose_digests(self):
        """With EXECUTED_TAIL_KEEP monkeypatched to 8, 50 digests
        must all survive a save + restart: the tail is only the
        crash-window bridge, the sidecar holds everything.  Also
        pins the state's summary shape (v 2, tail <= keep).
        Fails on v13.25: the state file holds the flat dict, not
        a v-2 summary."""
        real_keep = v13.EXECUTED_TAIL_KEEP
        v13.EXECUTED_TAIL_KEEP = 8
        try:
            self._fill(self.restaurant, 50)
            self.restaurant._save_state()
            state = load_json(self.restaurant.state_path)
            self.assertEqual(state["executed"]["v"], 2)
            self.assertEqual(len(state["executed"]["tail"]), 8)
            self.assertEqual(state["executed"]["count"], 50)
            r2 = Phone("c6-tail", "restaurant",
                       state_path=self.restaurant.state_path,
                       key=self.restaurant.key)
            self.extra.append(r2)
            self.assertFalse(r2._state_corrupt)
            self.assertEqual(len(r2._executed), 50)
        finally:
            v13.EXECUTED_TAIL_KEEP = real_keep

    # -- D4: legacy (v13.25) state migrates -------------------------
    def test_c6_legacy_state_file_migrates_to_sidecar(self):
        """A genuine v13.25 state file (flat 2000-digest
        "executed" dict, no sidecar) must load cleanly, keep all
        2000 digests, and rebuild the sidecar on the next save;
        a restart then keeps them all.  Fails on v13.25: the
        loader has no sidecar concept and the new-format asserts
        fail."""
        outdir = os.path.join(self.tmp.name, "legacy")
        proc = subprocess.run(
            [sys.executable,
             os.path.join(_HERE, "probes", "make_legacy_state.py"),
             outdir],
            cwd=_V1325, capture_output=True, text=True, timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("OK executed=2000", proc.stdout, proc.stdout)
        sp = os.path.join(outdir, "state.json")
        self.assertFalse(os.path.lexists(sp + ".executed"))
        r = Phone("c6-legacy", "restaurant", state_path=sp,
                  key=legacy_key())
        self.extra.append(r)
        self.assertFalse(r._state_corrupt)
        self.assertEqual(len(r._executed), 2000)
        self.assertTrue(r._executed_sidecar_rebuild)
        r._save_state()
        sc = sp + ".executed"
        self.assertTrue(os.path.lexists(sc))
        self.assertEqual(os.path.getsize(sc), 2000 * 40)
        state = load_json(sp)
        self.assertEqual(state["executed"]["v"], 2)
        self.assertEqual(state["executed"]["count"], 2000)
        r2 = Phone("c6-legacy2", "restaurant", state_path=sp,
                   key=legacy_key())
        self.extra.append(r2)
        self.assertFalse(r2._state_corrupt)
        self.assertEqual(len(r2._executed), 2000)

    # -- D4: backup/restore keeps the index -------------------------
    def test_c7_backup_restore_merges_executed_index(self):
        """DM2 pattern: rest1's bundle (o1 + 500 fillers) restored
        over rest2's paths (same key, o2's digest recorded after
        the copy) must merge the executed index -- the restored
        phone refuses re-presentations of BOTH orders.  Fails on
        v13.25: the merge caps the union at 1M in the state file
        and writes no sidecar, so the restored state's
        "executed" is a flat dict (asserted v 2 here)."""
        _, rec1 = self.flow(order("c7-o1"))
        self.assertEqual(self.customer.propagate(rec1)["state"],
                         "ACCEPTED")
        self._fill(self.restaurant, 500)
        self.restaurant._save_state()
        p2_dir = os.path.join(self.tmp.name, "r2")
        os.mkdir(p2_dir)
        state2 = os.path.join(p2_dir, "state.json")
        for suffix in ("", ".lock", ".seen", ".executed"):
            src = self.restaurant.state_path + suffix
            if os.path.lexists(src):
                shutil.copyfile(src, state2 + suffix)
        rest2 = Phone("restaurant-2", "restaurant",
                      state_path=state2, key=self.restaurant.key)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        self.assertEqual(len(rest2._executed), 501)
        # an execution that happens on the TARGET after the copy
        rest2._executed_record("c7-target-cust", "%032x" % 424242,
                               now_s())
        rest2._save_state()
        with self.restaurant._state_file_lock(), self.restaurant._lock:
            self.restaurant._save_state()
        self.assertEqual(self.restaurant._state_generation,
                         rest2._state_generation)
        bundle = os.path.join(self.tmp.name, "bundle-r1")
        self.restaurant.export_backup(bundle)
        rest2.stop()
        restore_backup(bundle, state2, None, self.restaurant.key)
        self.assertTrue(os.path.lexists(state2 + ".executed"))
        rest3 = Phone("restaurant-3", "restaurant",
                      state_path=state2, key=self.restaurant.key)
        self.extra.append(rest3)
        self.assertFalse(rest3._state_corrupt)
        self.assertEqual(len(rest3._executed), 502)
        self.assertTrue(rest3._executed_contains(
            "c7-target-cust", "%032x" % 424242))
        state = load_json(state2)
        self.assertEqual(state["executed"]["v"], 2)
        self.assertEqual(state["executed"]["count"], 502)
        reply = rest3._receive_commit(self._commit_msg(rec1))
        self.assertIn("accept", reply, reply)
        # rest2 never accepted a real order (only a recorded
        # digest), so the merged orders are [o1] alone -- the
        # merge is about the INDEX (502 digests), asserted above.
        self.assertEqual(len(rest3.orders_received), 1)

    def test_c8_legacy_bundle_restores_and_rebuilds_sidecar(self):
        """A v13.25 backup bundle (no "state.executed" entry at
        all) restores onto fresh paths and rebuilds the sidecar
        from the bundle state's own flat index -- the restored
        phone keeps all 2000 digests.  Fails on v13.25: the
        manifest file-set check refuses a bundle whose set does
        not match, and there is no sidecar rebuild."""
        outdir = os.path.join(self.tmp.name, "legacy-b")
        proc = subprocess.run(
            [sys.executable,
             os.path.join(_HERE, "probes", "make_legacy_state.py"),
             outdir],
            cwd=_V1325, capture_output=True, text=True, timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        bundle = os.path.join(outdir, "bundle")
        manifest = load_json(os.path.join(bundle, "manifest.json"))
        self.assertNotIn("state.executed", manifest["files"])
        target_dir = os.path.join(self.tmp.name, "restored")
        os.mkdir(target_dir)
        state_t = os.path.join(target_dir, "state.json")
        outbox_t = os.path.join(target_dir, "outbox.jsonl")
        restore_backup(bundle, state_t, outbox_t, legacy_key())
        self.assertTrue(os.path.lexists(state_t + ".executed"))
        r = Phone("c8-restored", "restaurant", state_path=state_t,
                  key=legacy_key())
        self.extra.append(r)
        self.assertFalse(r._state_corrupt)
        self.assertEqual(len(r._executed), 2000)
        self.assertTrue(r._executed_contains("legacy-0001",
                                             "%032x" % 1))

    # -- D4 (round-7 merge): missing sidecar + tail rebuild -------
    def test_c9_missing_sidecar_rebuilds_from_tail_when_small(self):
        """Round-7 merge regression: a v2 state file copied
        without its sidecar (same-device path migration copies
        state + .lock + .seen only -- see test_v1322_fix_E1
        L8a) must still load when the index fits in the tail --
        the tail IS the complete set then -- and must fail closed
        when it does not.  With EXECUTED_TAIL_KEEP monkeypatched
        to 2: 2 digests load clean from the tail (and the next
        save rebuilds the sidecar); 3 digests fail closed.
        Fails on v13.25: no sidecar concept (no sidecar file to
        delete, and the load path differs entirely)."""
        real_keep = v13.EXECUTED_TAIL_KEEP
        v13.EXECUTED_TAIL_KEEP = 2
        try:
            # Small index: fits in the tail -> rebuild, load clean.
            self._fill(self.restaurant, 2)
            self.restaurant._save_state()
            sp = self.restaurant.state_path
            sc = _executed_sidecar_path(sp)
            self.assertTrue(os.path.lexists(sc))
            os.unlink(sc)
            r2 = Phone("c9-small", "restaurant", state_path=sp,
                       key=self.restaurant.key)
            self.extra.append(r2)
            self.assertFalse(r2._state_corrupt)
            self.assertEqual(len(r2._executed), 2)
            r2._save_state()
            self.assertTrue(os.path.lexists(sc))
            r3 = Phone("c9-small-2", "restaurant", state_path=sp,
                       key=self.restaurant.key)
            self.extra.append(r3)
            self.assertFalse(r3._state_corrupt)
            self.assertEqual(len(r3._executed), 2)
            # Large index: tail is partial -> fail closed.
            self._fill(self.restaurant, 1, prefix="c9-extra")
            self.restaurant._save_state()
            state = load_json(sp)
            self.assertEqual(state["executed"]["count"], 3)
            self.assertEqual(len(state["executed"]["tail"]), 2)
            os.unlink(sc)
            r4 = Phone("c9-large", "restaurant", state_path=sp,
                       key=self.restaurant.key)
            self.extra.append(r4)
            self.assertTrue(r4._state_corrupt)
        finally:
            v13.EXECUTED_TAIL_KEEP = real_keep


if __name__ == "__main__":
    unittest.main()
