#!/usr/bin/env python3
"""v13.29-fix-A (round-10 worker A) regression tests: attack round 9
angles 12 (high: meeting-point lock + state_path save), 1 (refused
dripper serialization), 6 (CGNAT shared-bucket starvation), 12-CPU
(late-failing commit flood).  Each test pins the live probe
measurement before/after: the numbers in the docstrings are the
probe12/probe1/probe6 runs on v13.28 (before) and v13.29-work-A
(after), same box.

Before (v13.28, pristine copy):
  A12 announce@512: 12.77s, honest lookup 1/6 (timeout 1.5s)
  A1  honest behind 4 refused drippers: 1.29s (report 1.47-1.72s)
  A6  honest same-group lookup under flood: 0/32 (report 1/32)
  A12-CPU honest challenge p50 0.60s, flood 0.57 cores
After (v13.29-work-A):
  A12 announce@512: 0.136s, honest lookup 6/6 (<=0.044s)
  A1  honest behind 4 refused drippers: 0.195s (OK, slots free)
  A6  honest same-group lookup under flood: 7/32
  A12-CPU honest challenge p50 0.061s, flood 0.08 cores
"""
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import v13
from v13 import KeyPair, MeetingPoint, Phone, _Server, rpc


def _beacon(key, idx, role="restaurant", region="r1"):
    now = v13.now_s()
    body = {"type": "beacon", "proto": 1, "peer_id": key.key_id,
            "label": "phone", "role": role, "region": region,
            "addr": ["127.%d.%d.1" % (idx // 256, idx % 256), 20000],
            "pub": key.pub_b64, "issued": now, "expiry": now + 3600,
            "seq": now * 1000000 + idx}
    return {**body, "sig": v13.sign_body(key, body)}


def _raw_request(dest, msg, timeout=5.0):
    t0 = time.perf_counter()
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect(dest)
        s.sendall((json.dumps(msg) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        s.close()
        return (json.loads(buf.split(b"\n")[0]) if buf else None,
                time.perf_counter() - t0, "")
    except Exception as e:
        return None, time.perf_counter() - t0, "%s: %s" % (
            type(e).__name__, e)


class FixA12Test(unittest.TestCase):
    def test_a12_announce_fast_and_lookup_live_with_state_path(self):
        """Angle 12 high: with state_path and 200 stored beacons,
        one announce must NOT hold the point lock for seconds.
        Before: the save re-parsed + re-verified every stored
        beacon under the lock (~20ms each even cached -- the L4
        floor): 512 beacons = 12.77s announce, honest lookup
        timeout at 1.5s.  After: announce < 1.0s and a lookup
        started mid-announce answers OK inside 1.5s."""
        tmp = tempfile.mkdtemp(prefix="mp29a12-")
        state = os.path.join(tmp, "state.json")
        n_pre = 200
        beacons = {}
        for i in range(n_pre):
            k = KeyPair()
            b = _beacon(k, i)
            beacons[b["peer_id"]] = b
        with open(state, "w") as f:
            json.dump({"beacons": beacons,
                       "first_seen": {p: v13.now_s() for p in beacons},
                       "presence": {}}, f)
        mp = MeetingPoint("mp29a12", state_path=state)
        self.addCleanup(mp.stop)
        self.assertEqual(len(mp.beacons), n_pre)
        atk = KeyPair()
        ab = _beacon(atk, 2000, role="peer", region="other")
        res = []
        t = threading.Thread(
            target=lambda: res.append(_raw_request(
                mp.addr, {"cmd": "announce", "proto": 1, "beacon": ab},
                timeout=30)), daemon=True)
        t0 = time.perf_counter()
        t.start()
        time.sleep(0.05)
        honest, dt, err = _raw_request(
            mp.addr, {"cmd": "lookup", "proto": 1, "region": "r1"},
            timeout=1.5)
        t.join(30)
        ann_s = time.perf_counter() - t0
        self.assertTrue(res and res[0][0] and res[0][0].get("ok"),
                        res)
        self.assertLess(ann_s, 1.0, "announce took %.2fs" % ann_s)
        self.assertTrue(honest and "beacons" in honest,
                        "lookup during announce: %r %s" % (honest, err))
        self.assertLess(dt, 1.5)
        # durability unchanged: the new beacon is on disk, and a
        # restart loads it (the save still runs before ok).
        with open(state) as f:
            saved = json.load(f)
        self.assertIn(atk.key_id, saved["beacons"])
        mp2 = MeetingPoint("mp29a12b", state_path=state)
        try:
            self.assertIn(atk.key_id, mp2.beacons)
        finally:
            mp2.stop()

    def test_a12_bak_chain_without_reparse(self):
        """The .bak fallback still holds the previous GOOD state
        after the re-parse removal: the backup now comes from the
        last payload this point wrote, not from re-reading the
        file.  Announce A, announce B, corrupt the primary:
        a restart must load A from .bak (and not B)."""
        tmp = tempfile.mkdtemp(prefix="mp29a12bak-")
        state = os.path.join(tmp, "state.json")
        mp = MeetingPoint("mp29a12bak", state_path=state)
        self.addCleanup(mp.stop)
        ka, kb = KeyPair(), KeyPair()
        ra = rpc(mp.addr, {"cmd": "announce", "proto": 1,
                           "beacon": _beacon(ka, 1, "peer", "other")},
                 timeout=5)
        rb = rpc(mp.addr, {"cmd": "announce", "proto": 1,
                           "beacon": _beacon(kb, 2, "peer", "other")},
                 timeout=5)
        self.assertTrue(ra.get("ok") and rb.get("ok"), (ra, rb))
        self.assertTrue(os.path.exists(state + ".bak"))
        with open(state, "w") as f:
            f.write("corrupt{{{")
        mp.stop()
        mp2 = MeetingPoint("mp29a12bak2", state_path=state)
        try:
            # candidate6 2026-12-26 (attack H5): degraded anchors.
            self.assertTrue(mp2._beacons_degraded)
            self.assertIn(ka.key_id, mp2.beacons)
            self.assertNotIn(kb.key_id, mp2.beacons)
        finally:
            mp2.stop()


class FixA1Test(unittest.TestCase):
    def test_a1_refused_drippers_do_not_delay_honest(self):
        """Angle 1: four refused drippers must not serialize the
        honest reply through the accept loop.  Before: each
        refused dripper's 0.5s _close_clean drain ran in the
        accept loop, so the honest busy reply took 1.29s (report
        1.47-1.72s), near the 1.5s discover timeout.  After: the
        drain runs on the background closer thread and the honest
        reply lands in < 1.0s.  Slots are filled deterministically
        with a blocking handler (not via announces), so this test
        isolates the refusal path from the angle-12 fix."""
        def slow_handler(msg):
            time.sleep(3.0)
            return {"ok": True}

        srv = _Server(slow_handler)
        self.addCleanup(srv.stop)
        holders = []
        try:
            for _ in range(60):
                if srv._per_group.get("loopback", 0) >= 28:
                    break
                s = socket.create_connection(srv.addr, timeout=2.0)
                s.sendall(b'{"cmd":"x","proto":1}\n')
                holders.append(s)
                time.sleep(0.05)
            time.sleep(0.5)
            self.assertEqual(srv._per_group.get("loopback", 0), 28)
            # 4 refused drippers: partial line, keep dripping.
            drip_stop = threading.Event()
            drip_socks = []

            def dripper():
                try:
                    s = socket.create_connection(srv.addr, timeout=5)
                    s.sendall(b"x")
                    drip_socks.append(s)
                    while not drip_stop.is_set():
                        try:
                            s.sendall(b"x")
                        except OSError:
                            break
                        time.sleep(0.01)
                except OSError:
                    pass

            dths = [threading.Thread(target=dripper, daemon=True)
                    for _ in range(4)]
            for t in dths:
                t.start()
            time.sleep(0.3)   # let the refusals queue up
            t0 = time.perf_counter()
            r, dt, err = _raw_request(
                srv.addr, {"cmd": "x", "proto": 1}, timeout=5)
            total = time.perf_counter() - t0
            self.assertEqual(r, {"error": "busy"},
                             "honest reply: %r %s" % (r, err))
            self.assertLess(total, 1.0,
                            "honest busy reply took %.2fs" % total)
            drip_stop.set()
            for s in drip_socks:
                try:
                    s.close()
                except OSError:
                    pass
        finally:
            for s in holders:
                try:
                    s.close()
                except OSError:
                    pass


class FixA6Test(unittest.TestCase):
    def test_a6_burst_then_busy_still_deterministic(self):
        """The lottery must NOT disturb the deterministic
        burst-then-busy behaviour pinned by test_v132: with
        burst 3 and no refill, 3 lookups pass and the next 2
        are busy -- far below the 32-denial lottery streak."""
        point = MeetingPoint("v1329a6-det")
        self.addCleanup(point.stop)
        old_burst, old_rate = v13.RATE_BURST, v13.RATE_PER_SEC
        try:
            v13.RATE_BURST, v13.RATE_PER_SEC = 3, 0.0
            ok = busy = 0
            for _ in range(5):
                reply = rpc(point.addr, {"cmd": "lookup", "proto": 1,
                                         "region": "r1"}, timeout=2)
                if "beacons" in reply:
                    ok += 1
                elif reply.get("error") == "busy":
                    busy += 1
            self.assertEqual((ok, busy), (3, 2))
        finally:
            v13.RATE_BURST, v13.RATE_PER_SEC = old_burst, old_rate

    def test_a6_lottery_admits_under_sustained_flood(self):
        """Angle 6 leg A: after the per-group burst is exhausted
        and denials sustain, cheap read-only requests are
        admitted probabilistically.  Before: 0/32 honest lookups
        under an 8-thread flood (first-come-first-served refill).
        After (live probe6): 7/32.  Sequential version here:
        burn 240 tokens, then 100 lookups -- expect >= 8 OK
        (lottery p ~0.25 once the 32-denial streak is reached;
        P(<8 of 100 at p=0.2) is negligible)."""
        point = MeetingPoint("v1329a6-lot")
        self.addCleanup(point.stop)
        for _ in range(240):
            rpc(point.addr, {"cmd": "lookup", "proto": 1,
                             "region": "r1"}, timeout=2)
        ok = busy = 0
        for _ in range(100):
            reply = rpc(point.addr, {"cmd": "lookup", "proto": 1,
                                     "region": "r1"}, timeout=2)
            if "beacons" in reply:
                ok += 1
            elif reply.get("error") == "busy":
                busy += 1
        self.assertGreaterEqual(
            ok, 8, "lottery admitted only %d/100 (busy %d)" % (ok, busy))

    def test_a6_lottery_never_admits_commit(self):
        """Lottery scope: only lookup/challenge.  After the burst
        is exhausted and the denial streak is long, a commit
        must still be refused busy, never lottery-admitted into
        the expensive handler path.  Refill is patched to 0 so
        no token can be smuggled back in between drain and probe
        (same technique as test_v132)."""
        point = MeetingPoint("v1329a6-scope")
        self.addCleanup(point.stop)
        old_burst, old_rate = v13.RATE_BURST, v13.RATE_PER_SEC
        try:
            v13.RATE_BURST, v13.RATE_PER_SEC = 240, 0.0
            for _ in range(240):
                rpc(point.addr, {"cmd": "lookup", "proto": 1,
                                 "region": "r1"}, timeout=2)
            for _ in range(40):   # push the streak well past 32
                rpc(point.addr, {"cmd": "lookup", "proto": 1,
                                 "region": "r1"}, timeout=2)
            reply = rpc(point.addr, {"cmd": "commit", "proto": 1},
                        timeout=2)
            self.assertEqual(reply.get("error"), "busy", reply)
        finally:
            v13.RATE_BURST, v13.RATE_PER_SEC = old_burst, old_rate


class FixA12CpuTest(unittest.TestCase):
    def _bad_receipt_commit(self, ph, customer, nonce, mismatch=True):
        peer_keys = [KeyPair(), KeyPair()]
        receipts = []
        for j, pk in enumerate(peer_keys):
            now = v13.now_s()
            body = {"type": "receipt", "proto": 1,
                    "receipt_version": 1,
                    "order_id": "ord-" + nonce,
                    "order_hash": "ab" * 32,
                    "ciphertext_hash": "cd" * 32 if j == 0
                    else ("ef" * 32 if mismatch else "cd" * 32),
                    "restaurant_key_id": ph.peer_id,
                    "customer_key_id": customer.key_id, "revision": 1,
                    "nonce": nonce, "expiry": now + 3600,
                    "store_ts": now,
                    "peer_id": pk.key_id,
                    "storage_policy": v13.STORAGE_POLICY,
                    "pub": pk.pub_b64,
                    "addr": ["127.0.0.1", 20000 + j]}
            receipts.append({**body, "sig": v13.sign_body(pk, body)})
        now = v13.now_s()
        body = {"type": "commit", "proto": 1, "order_id": "ord-" + nonce,
                "hash": "ab" * 32, "nonce": nonce, "revision": 1,
                "ciphertext_hash": "cd" * 32,
                "restaurant_key_id": ph.peer_id,
                "receipt_peers": [k.key_id for k in peer_keys],
                "customer_pub": customer.pub_b64, "ts": now,
                "expiry": now + 3600}
        commit = {**body, "sig": v13.sign_body(customer, body)}
        return {"cmd": "commit", "proto": 1, "commit": commit,
                "peer_addrs": [["127.0.0.1", 20000]],
                "receipts": receipts}

    def test_a12cpu_bad_receipt_commit_is_cheap(self):
        """Angle 12-CPU: a commit whose second receipt's
        ciphertext_hash does not match the commit must be
        refused BEFORE any signature verify.  Before: 3 EC
        verifies per commit (~0.7s of GIL time each under a
        16-way flood; 279 replies in 12.63s, 0.57 cores, honest
        challenge p50 0.60s).  After: 0 verifies, 281 replies
        in 7.64s, 0.08 cores, honest challenge p50 0.061s.
        Sequential check here: 20 such commits, all
        'bad receipt', in < 1.5s total (was ~4s+)."""
        ph = Phone("rest29a12cpu", "restaurant")
        self.addCleanup(ph.stop)
        customer = KeyPair()
        t0 = time.perf_counter()
        for i in range(20):
            msg = self._bad_receipt_commit(ph, customer, "%032x" % (i + 1))
            r, _, _ = _raw_request(ph.addr, msg, timeout=5)
            self.assertEqual(r.get("error"), "commit refused", r)
        dt = time.perf_counter() - t0
        self.assertLess(dt, 1.5, "20 bad-receipt commits took %.2fs" % dt)

    def test_a12cpu_matching_receipts_pass_precheck(self):
        """The pre-check is a necessary condition only: receipts
        that DO bind must pass it and reach the normal path
        (here they fail later on peer diversity/proof, never
        with 'bad receipt'), and the helper itself must agree
        with _receipt_valid's field checks."""
        ph = Phone("rest29a12cpu2", "restaurant")
        self.addCleanup(ph.stop)
        customer = KeyPair()
        msg = self._bad_receipt_commit(ph, customer, "%032x" % 999,
                                       mismatch=False)
        r, _, _ = _raw_request(ph.addr, msg, timeout=5)
        self.assertNotEqual(r.get("error"), "bad receipt", r)
        # helper unit checks on the same receipts
        commit = msg["commit"]
        cid = v13.key_id_of(commit["customer_pub"])
        self.assertTrue(Phone._receipt_binds_cheap(
            msg["receipts"][0], commit, cid, ph.peer_id,
            addr_mode=ph.addr_mode, paired_hosts=ph._paired_hosts))
        bad = dict(msg["receipts"][1])
        bad["ciphertext_hash"] = "ef" * 32
        self.assertFalse(Phone._receipt_binds_cheap(
            bad, commit, cid, ph.peer_id,
            addr_mode=ph.addr_mode, paired_hosts=ph._paired_hosts))
        malformed = dict(msg["receipts"][0])
        del malformed["store_ts"]
        self.assertFalse(Phone._receipt_binds_cheap(
            malformed, commit, cid, ph.peer_id,
            addr_mode=ph.addr_mode, paired_hosts=ph._paired_hosts))


if __name__ == "__main__":
    unittest.main(verbosity=2)
