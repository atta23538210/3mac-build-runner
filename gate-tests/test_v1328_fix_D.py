#!/usr/bin/env python3
"""v13.28 fix-D regressions (attack round 8 lows + informationals,
on v13.27-work, md5 e79634b05776fb19fc943bebf96dbe8e).

Each test below is proven live by a probe before the test was
written (probes-fixD/d4_singleflight.py, d3_ttl_races.py,
d3b_percust_cap.py, m2_anchor_tamper_new.py, b3_challenge_bucket.py
-- copies of the round-8 attack probes, paths rewired to this
directory; the originals in attack-round-8/ are untouched).
Tests fail on the unpatched base code except where noted (I1 pins
documented behaviour that stays as designed).

- R8-L5: a cache-store failure during singleflight leader cleanup
  used to kill the leader before it released the key: every later
  call for that key waited the full 5.0s and returned False until
  restart.  The cleanup is now try/finally and the store failure
  is swallowed (the cache is best-effort).
- R8-L6: a leader that fails fast used to release at once, so the
  followers woke one by one and EACH became a leader in turn (5
  live probes for one retry round, not 2).  The failed leader now
  holds its entry for _PROBE_FAIL_GRACE (0.1s) before announcing,
  so every concurrent caller attaches as a follower and exactly
  one registers as the retry leader.
- R8-L7: a duplicate arriving after the 1.2s coalesce budget used
  to redo the full storage proof (proof_entries=2, fetches=4 at
  +0.5s/+4.9s/+5.1s).  Completed proof results are now cached for
  5.0s and an in-flight proof is shared (see
  _storage_proof_cached); exactly-once and the D14c / 32-per-
  customer quotas are unchanged.
- R8-I1: challenge reuse stays BY DESIGN (no used-challenge set):
  the honest flows never reuse a challenge (fresh token_hex(16)
  per call), the verifier's fresh challenge + 60s expiry is the
  real replay protection (fresh accepted, stale rejected), and a
  strict used-set was MEASURED to break the unsigned-bucket
  contract (test_5_probe_survives_challenge_flood: ok=1, not 30
  -- see the fix report).  This test pins the by-design behaviour.
- R8-I3: a ts-only tamper of a past-anchor sidecar record loaded
  cleanly; once the digest ages out of the state tail (newest
  1024) and its accepted record is pruned (7 days), the forged ts
  reaches memory (measured on the base code: ts=99999999 in
  memory).  At load, ts values outside the anchor's plausible
  window are now clamped (see _load_executed_union); digests are
  never touched, so dedup is unchanged.

Run: python3 -m unittest -v test_v1328_fix_D
"""
import copy
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (PROTOCOL_VERSION, KeyPair, Phone,
                 _executed_sidecar_path, _pack_executed_record,
                 _subkey, canonical, now_s, rpc, sign_body,
                 verify_body)


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


def _failing_commit(rec, customer_key, nonce_hex):
    """Clone a real signed commit, swap in a fresh nonce, re-sign;
    keep the (now mismatched) receipts so receipt validation
    fails AFTER registration (the round-7 P3 shape)."""
    commit = copy.deepcopy(rec["commit"])
    commit["nonce"] = nonce_hex
    commit["order_id"] = "ord-" + nonce_hex
    commit["customer_pub"] = customer_key.pub_b64
    body = {k: v for k, v in commit.items() if k != "sig"}
    commit["sig"] = sign_body(customer_key, body)
    return {"cmd": "commit", "proto": PROTOCOL_VERSION, "commit": commit,
            "peer_addrs": rec["peer_addrs"],
            "receipts": rec["receipts"], "blob": rec["blob"]}


class Fix28DTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
        for ph in self.extra:
            try:
                ph.stop()
            except Exception:
                pass
        for p in self.points:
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
        return {"cmd": "commit", "proto": PROTOCOL_VERSION,
                "commit": record["commit"],
                "peer_addrs": record["peer_addrs"],
                "receipts": record["receipts"],
                "blob": record["blob"]}

    def _probe_5(self, receipt, patch_live=None, patch_store=None):
        """5 concurrent _probe_peer calls for one receipt (the d4
        probe shape); returns (outs, wall)."""
        orig_live = v13.Phone._probe_peer_live
        orig_store = v13.Phone._probe_cache_store_locked
        if patch_live is not None:
            v13.Phone._probe_peer_live = patch_live
        if patch_store is not None:
            v13.Phone._probe_cache_store_locked = patch_store
        self.restaurant._probe_cache.clear()
        try:
            outs = [None] * 5
            t0 = time.monotonic()

            def go(i):
                outs[i] = self.restaurant._probe_peer(
                    receipt, timeout=1.0,
                    addr_mode=self.restaurant.addr_mode,
                    paired_hosts=self.restaurant._paired_hosts,
                    owner=self.customer.key.pub_b64)

            ths = [threading.Thread(target=go, args=(i,))
                   for i in range(5)]
            for t in ths:
                t.start()
            for t in ths:
                t.join(timeout=30)
            return outs, time.monotonic() - t0
        finally:
            v13.Phone._probe_peer_live = orig_live
            v13.Phone._probe_cache_store_locked = orig_store

    # -- R8-L5: leader death in cleanup --------------------------
    def test_l5_leader_death_in_cleanup_does_not_brick_key(self):
        """RuntimeError injected once into _probe_cache_store_locked
        after a successful live probe: the leader must still return
        True (the store is best-effort), the followers True, no
        inflight entry left, and a later probe for the SAME key
        must return True fast -- not False after 5.0s.  Fails on
        the base code (outs=[None, False x4], entry left, later
        call False after 5.00s, healed only by restart)."""
        _p, rec = self.flow(order("fix28-l5-1"))
        receipt = rec["receipts"][0]
        orig_store = v13.Phone._probe_cache_store_locked
        state = {"n": 0, "lock": threading.Lock()}

        def dying_store(self, key, owner):
            with state["lock"]:
                state["n"] += 1
                n = state["n"]
            if n == 1:
                raise RuntimeError("injected leader-cleanup death")
            return orig_store(self, key, owner)

        outs, dt = self._probe_5(receipt, patch_store=dying_store)
        self.assertEqual(outs, [True] * 5, outs)
        self.assertEqual(state["n"], 1)
        key = (receipt["peer_id"], tuple(receipt["addr"]))
        self.assertNotIn(key, self.restaurant._probe_inflight)
        t0 = time.monotonic()
        again = self.restaurant._probe_peer(
            receipt, timeout=1.0, addr_mode=self.restaurant.addr_mode,
            paired_hosts=self.restaurant._paired_hosts,
            owner=self.customer.key.pub_b64)
        wall = time.monotonic() - t0
        self.assertTrue(again)
        self.assertLess(wall, 1.0,
                        "same-key probe stalled %.2fs (bricked)" % wall)
        self.assertLess(dt, 5.0)

    # -- R8-L6: fast-failing leader ------------------------------
    def test_l6_fast_failing_leader_coalesces_retry_round(self):
        """5 concurrent probes, leader fails always and instantly:
        outs=[False x5] but exactly 2 live probes (one per round),
        not 5.  And when the leader fails once then succeeds:
        outs=[False, True x4] with 2 live probes.  Fails on the
        base code (live_probes=5 in the always-fail case)."""
        _p, rec = self.flow(order("fix28-l6-1"))
        receipt = rec["receipts"][0]
        orig_live = v13.Phone._probe_peer_live
        state = {"n": 0, "lock": threading.Lock()}

        def fail_once(self, receipt_, addr, timeout, addr_mode,
                      paired_hosts):
            with state["lock"]:
                state["n"] += 1
                n = state["n"]
            if n == 1:
                return False
            return orig_live(self, receipt_, addr, timeout, addr_mode,
                             paired_hosts)

        outs, _dt = self._probe_5(receipt, patch_live=fail_once)
        self.assertEqual(outs, [False] + [True] * 4, outs)
        self.assertEqual(state["n"], 2,
                         "fail-once must cost 2 live probes")

        def fail_always(self, receipt_, addr, timeout, addr_mode,
                        paired_hosts):
            with state["lock"]:
                state["n"] += 1
            return False

        state["n"] = 0
        outs, dt = self._probe_5(receipt, patch_live=fail_always)
        self.assertEqual(outs, [False] * 5, outs)
        self.assertEqual(state["n"], 2,
                         "fail-always must cost 2 live probes, not 5")
        self.assertLess(dt, 2.0)

    # -- R8-L7: proof cache + in-flight sharing ------------------
    def _race(self, tag, dup_delay, proof_sleep=6.0):
        """One duplicate race (the d3 probe shape): the leader's
        proof sleeps `proof_sleep` once; the duplicate arrives at
        +dup_delay.  Returns (counter, orders_before, orders_after,
        outs)."""
        _p, rec = self.flow(order("fix28-l7-%s" % tag))
        msg = self._commit_msg(rec)
        orders_before = len(self.restaurant.orders_received)
        orig_proof = v13.Phone._storage_proof_ok
        orig_fetch = v13.Phone._signed_fetch
        counter = {"proof": 0, "fetch": 0}
        lock = threading.Lock()

        def counting_proof(self, receipts, commit, beacons=None):
            with lock:
                counter["proof"] += 1
            if counter["proof"] == 1:
                time.sleep(proof_sleep)
            return orig_proof(self, receipts, commit, beacons)

        def counting_fetch(self, addr, order_id, timeout=2.0,
                           peer_id=None):
            with lock:
                counter["fetch"] += 1
            return orig_fetch(self, addr, order_id, timeout, peer_id)

        v13.Phone._storage_proof_ok = counting_proof
        v13.Phone._signed_fetch = counting_fetch
        try:
            outs = [None, None]

            def go(i, delay):
                if delay:
                    time.sleep(delay)
                outs[i] = self.restaurant._receive_commit(
                    copy.deepcopy(msg))

            t1 = threading.Thread(target=go, args=(0, 0))
            t2 = threading.Thread(target=go, args=(1, dup_delay))
            t1.start()
            t2.start()
            t1.join(timeout=30)
            t2.join(timeout=30)
        finally:
            v13.Phone._storage_proof_ok = orig_proof
            v13.Phone._signed_fetch = orig_fetch
        orders_after = len(self.restaurant.orders_received)
        return counter, orders_before, orders_after, outs

    def test_l7_duplicate_reuses_completed_proof(self):
        """Duplicate at +0.5s and at +5.1s past a 6.0s proof: both
        ACCEPTED, exactly-once (orders +1 each), proof_entries=1
        and fetches<=2 per race -- the duplicate waits for the
        leader's in-flight proof and reuses it instead of redoing
        P-256 + fetches.  Fails on the base code (proof=2,
        fetches=4 per race)."""
        for tag, delay in (("05", 0.5), ("51", 5.1)):
            counter, before, after, outs = self._race(tag, delay)
            self.assertTrue(all("accept" in o for o in outs), outs)
            self.assertEqual(counter["proof"], 1,
                             "duplicate redid the proof: %r" % counter)
            self.assertLessEqual(counter["fetch"], 2, counter)
            self.assertEqual(after, before + 1,
                             "exactly-once broken: %d -> %d"
                             % (before, after))

    def test_l7_d14c_victim_survives_failing_burst(self):
        """D14c inside the TTL, pinned next to the proof cache: the
        victim entry planted, registry filled to 256, then 32 real
        failing commits from other customers -- the victim must
        survive, the registry stay 256, orders 0.  Fails only if
        the proof cache (or anything else) disturbs the inflight
        quotas; it passes on the base code too when the seeds are
        fresh (the probe's own numbers vary with seed timing)."""
        _p, rec = self.flow(order("fix28-l7-d14c"))
        victim_pub = self.customer.key.pub_b64
        victim_nonce = "c" * 32
        self.restaurant._commit_inflight[(victim_pub, victim_nonce)] = \
            time.monotonic()
        for i in range(255):
            ak = KeyPair()
            self.restaurant._commit_inflight[
                (ak.pub_b64, "%032x" % i)] = time.monotonic()
        self.assertEqual(len(self.restaurant._commit_inflight), 256)
        # Re-stamp the victim: the 255 KeyPair generations above
        # took real time, and the victim must be judged fresh.
        self.restaurant._commit_inflight[(victim_pub, victim_nonce)] = \
            time.monotonic()
        for i in range(32):
            ak = KeyPair()
            r = self.restaurant._receive_commit(
                _failing_commit(rec, ak, "%032x" % i))
            # "bad receipt" normally; "commit refused" when the
            # nonce is already registered for another customer
            # (the R6-L1 oracle closing -- the seeded entries use
            # the same nonces under other keys).  Either way the
            # presentation fails and executes nothing.
            self.assertIn(r.get("error"),
                          ("bad receipt", "commit refused"), r)
        self.assertIn((victim_pub, victim_nonce),
                      self.restaurant._commit_inflight,
                      "victim entry evicted by other customers")
        self.assertEqual(len(self.restaurant._commit_inflight), 256)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    # -- R8-I1: challenge reuse, by design -----------------------
    def test_i1_challenge_reuse_is_by_design(self):
        """Pins the R8-I1 decision (no used-challenge set): the same
        unsigned challenge asked 3x is signed 3x with an identical
        signature -- by design, because the honest flows never
        reuse a challenge (fresh token_hex(16) per call in
        _probe_peer_live / _probe_beacon) and the verifier's fresh
        challenge + 60s expiry is the real replay protection: a
        fresh reply is accepted, an already-expired reply for the
        same challenge is refused.  Passes on the base code too;
        it pins the boundary, and the fix report records the
        measurement that a strict used-set breaks the bucket
        contract (ok=1, not 30)."""
        ch = "reuse-i1-" + "x" * 7
        replies = [rpc(self.restaurant.addr,
                       {"cmd": "challenge", "proto": PROTOCOL_VERSION,
                        "challenge": ch})
                   for _ in range(3)]
        self.assertTrue(all("sig" in r for r in replies), replies)
        self.assertEqual(replies[0].get("sig"), replies[1].get("sig"))
        self.assertEqual(replies[1].get("sig"), replies[2].get("sig"))

        receipt = {"peer_id": self.restaurant.peer_id,
                   "pub": self.restaurant.key.pub_b64}
        orig_rpc = v13.rpc
        orig_token_hex = secrets.token_hex

        def run_with(reply_obj):
            secrets.token_hex = lambda n=16: ch  # noqa: ARG005
            v13.rpc = lambda *a, **k: dict(reply_obj)
            try:
                return self.customer._probe_peer(
                    receipt, timeout=2.0, addr=self.restaurant.addr)
            finally:
                secrets.token_hex = orig_token_hex
                v13.rpc = orig_rpc

        def signed_reply(ts, expiry):
            body = {"type": "challenge", "proto": PROTOCOL_VERSION,
                    "peer_id": self.restaurant.peer_id,
                    "challenge": ch, "ts": ts, "expiry": expiry}
            return {**body,
                    "sig": sign_body(self.restaurant.key, body)}

        self.customer._probe_cache.clear()
        fresh = run_with(signed_reply(now_s(), now_s() + 60))
        self.assertTrue(fresh, "fresh challenge reply refused")
        self.customer._probe_cache.clear()
        stale = run_with(signed_reply(now_s() - 61, now_s() - 1))
        self.assertFalse(stale, "expired challenge reply accepted")

    # -- R8-I3: ts clamp at load ---------------------------------
    def _accept_four(self, tag):
        recs = []
        for i in range(4):
            _p, rec = self.flow(order("fix28-i3-%s-%d" % (tag, i)))
            d = self.customer.propagate(rec)
            self.assertEqual(d["state"], "ACCEPTED", d)
            recs.append((rec, d))
        return recs

    def _reload_with_tampered_last_ts(self, tag, tamper_ts):
        """4 accepts, then tamper the last (past-anchor) sidecar
        record's ts and drop that digest from the MACed tail (re-
        MACed), so the sidecar ts is the only source left for it
        apart from the accepted record.  Returns (rev, digest,
        anchor_floor)."""
        recs = self._accept_four(tag)
        sc = _executed_sidecar_path(self.restaurant.state_path)
        with open(sc, "rb") as fh:
            orig = fh.read()
        self.assertEqual(len(orig), 160)
        records = [orig[i:i + 40] for i in range(0, len(orig), 40)]
        digest = records[-1][:32].hex()
        anchor_floor = max(int.from_bytes(r[32:], "big")
                           for r in records[:-1])
        self.restaurant.stop()
        with open(sc, "wb") as fh:
            fh.write(b"".join(records[:-1])
                     + _pack_executed_record(digest, tamper_ts))
        sp = self.restaurant.state_path
        with open(sp) as fh:
            data = json.load(fh)
        self.assertIn(digest, data["executed"]["tail"])
        del data["executed"]["tail"][digest]
        data.pop("mac", None)
        body = canonical(data)
        data["mac"] = hmac.new(
            _subkey(self.restaurant.key.priv, "state-mac-v2"),
            b"3mac-state-v2|" + body, hashlib.sha256).hexdigest()
        with open(sp, "wb") as fh:
            fh.write(canonical(data))
        rev = Phone("restaurant-1", "restaurant",
                    key=self.restaurant.key, state_path=sp)
        self.extra.append(rev)
        return rev, recs, digest, anchor_floor

    def test_i3_past_anchor_ts_tamper_repaired(self):
        """ts 99999999 (1973) on the past-anchor record, tail
        dropped: on the base code the forged ts reaches memory
        (measured: _executed[digest]==99999999 once the digest
        also leaves the accepted records).  Now the load clamps
        it to the anchor floor: corrupt=False, orders=4,
        executed=4, digest still present (dedup untouched), and
        re-presenting the order returns the stored duplicate with
        orders still 4."""
        rev, recs, digest, floor = \
            self._reload_with_tampered_last_ts("past", 99999999)
        self.assertFalse(rev._state_corrupt)
        self.assertEqual(len(rev.orders_received), 4)
        self.assertEqual(len(rev._executed), 4)
        self.assertIn(digest, rev._executed)
        self.assertNotEqual(rev._executed[digest], 99999999)
        self.assertGreaterEqual(rev._executed[digest], floor)
        self.assertLessEqual(rev._executed[digest],
                             now_s() + v13.CLOCK_SKEW)
        self.assertGreaterEqual(rev._executed_ts_repaired, 1)
        rec1, d1 = recs[-1]
        rec1["restaurant_addr"] = list(rev.addr)
        again = self.customer.propagate(rec1)
        self.assertEqual(again["state"], "ACCEPTED", again)
        self.assertEqual(again["accept"]["ts"], d1["accept"]["ts"])
        self.assertEqual(len(rev.orders_received), 4)

    def test_i3_future_ts_tamper_repaired(self):
        """Same shape, ts far in the future (now+100000): the load
        clamps it to now instead of loading a future ts."""
        rev, _recs, digest, _floor = \
            self._reload_with_tampered_last_ts(
                "future", now_s() + 100000)
        self.assertFalse(rev._state_corrupt)
        self.assertEqual(len(rev.orders_received), 4)
        self.assertEqual(len(rev._executed), 4)
        self.assertIn(digest, rev._executed)
        self.assertLessEqual(rev._executed[digest],
                             now_s() + v13.CLOCK_SKEW)
        self.assertGreaterEqual(rev._executed_ts_repaired, 1)

    def test_i3_honest_load_keeps_ts(self):
        """Control: an honest reload repairs nothing and changes
        no ts value."""
        self._accept_four("honest")
        before = dict(self.restaurant._executed)
        sp = self.restaurant.state_path
        self.restaurant.stop()
        rev = Phone("restaurant-1", "restaurant",
                    key=self.restaurant.key, state_path=sp)
        self.extra.append(rev)
        self.assertFalse(rev._state_corrupt)
        self.assertEqual(rev._executed_ts_repaired, 0)
        self.assertEqual(rev._executed, before)
        self.assertEqual(len(rev.orders_received), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
