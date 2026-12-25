#!/usr/bin/env python3
"""v13.26 fix-D regressions (attack round 6 lows + informationals,
on v13.25-work, gate 505/505 green).

Each code fix below is proven live by an adapted probe in probes/
before the test was written, and each test fails on the unpatched
v13.25 code (the probes' *_control.log files show the old behaviour).

Run: python3 -m unittest -v test_v1326_fix_D
"""
import copy
import os
import socket
import tempfile
import threading
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, KeyPair, Phone,
                 _Server, _strict_json, canonical,
                 make_beacon, restore_backup, rpc, sign_body)


class _FakeClock:
    """Patch v13.now_s by +offset seconds; restore on exit."""

    def __init__(self, offset):
        self.offset = offset
        self.real = v13.now_s

    def __enter__(self):
        real = self.real
        v13.now_s = lambda: real() + self.offset
        return self

    def __exit__(self, *exc):
        v13.now_s = self.real
        return False


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class _Stub:
    """Minimal phone-like object that can mint a real beacon (same
    shape as the coordinator's c03d Stub)."""

    def __init__(self, key, role="peer"):
        self.key = key
        self.peer_id = key.key_id
        self.label = "stub"
        self.role = role
        self.addr = ("127.0.0.1", 40000)
        self._lock = threading.Lock()
        self._beacon_seq = 0


class FixDTest(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s  # never leak a fake clock
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.peer_by_id = {p.peer_id: p for p in self.peers}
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

    def _commit_msg(self, record, beacons=None):
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": record["commit"],
               "peer_addrs": record["peer_addrs"],
               "receipts": record["receipts"],
               "blob": record["blob"]}
        if beacons is not None:
            msg["beacons"] = beacons
        return msg

    def _resign(self, receipt, **changes):
        """Copy a receipt, apply field changes, re-sign with the
        peer key that owns it."""
        r = copy.deepcopy(receipt)
        r.update(changes)
        peer = self.peer_by_id[r["peer_id"]]
        body = {k: v for k, v in r.items() if k != "sig"}
        r["sig"] = sign_body(peer.key, body)
        return r

    def _free_order(self, crid, ttl=900):
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=0, discount_piasters=9000,
            ttl=ttl, address=ORDER["address"])
        self.assertEqual(quote["total_piasters"], 0)
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": 0, "quote": quote}

    def _attacker_msg(self, attacker, rec):
        commit = copy.deepcopy(rec["commit"])
        commit["customer_pub"] = attacker.key.pub_b64
        body = {k: v for k, v in commit.items() if k != "sig"}
        commit["sig"] = sign_body(attacker.key, body)
        return {"cmd": "commit", "proto": PROTOCOL_VERSION,
                "commit": commit, "peer_addrs": rec["peer_addrs"],
                "receipts": rec["receipts"], "blob": rec["blob"]}

    # -- R6-L1: M1 error string non-deterministic in flight -------
    def test_r6l1_attacker_same_refusal_in_flight_and_after_accept(self):
        """Attack round 6, R6-L1 (low, proven live by reviewer-A
        r6a_m1.py): the same attacker, same nonce, got "bad receipt"
        while the victim leader was in flight and "commit refused"
        after the accept landed -- the string + timing revealed
        whether the victim's accept had landed (accept oracle).
        Cause: the inflight registry is keyed by (customer_pub,
        nonce), so a different customer was never a follower and
        failed receipt validation before reaching prior_reply.
        Fix: a different customer presenting a nonce that is in
        flight under another customer gets "commit refused"
        immediately, on every path. The accept itself was never
        leaked; only the string is unified.
        v13.29-fix (leak closure, D14c point 6): the refusal is now
        uniform "commit refused" for EVERY failing presenter --
        the "bad receipt" branch is gone at both sites, so the
        stranger learns nothing from the string in any state."""
        _, rec = self.flow(order("r6l1-victim-1"))
        attacker = Phone("attacker-r6l1", "customer",
                         state_path=os.path.join(self.tmp.name,
                                                 "attacker.json"))
        self.extra.append(attacker)

        real_proof = self.restaurant._storage_proof_ok
        calls = {"n": 0}

        def slow_proof(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                time.sleep(1.0)
            return real_proof(*a, **kw)

        self.restaurant._storage_proof_ok = slow_proof
        leader_result = {}
        t = threading.Thread(
            target=lambda: leader_result.__setitem__(
                "reply", self.restaurant._receive_commit(
                    self._commit_msg(rec))))
        try:
            t.start()
            time.sleep(0.3)  # leader inside _storage_proof_ok now
            t0 = time.monotonic()
            atk_flight = self.restaurant._receive_commit(
                self._attacker_msg(attacker, rec))
            dt_flight = time.monotonic() - t0
            t.join()
        finally:
            self.restaurant._storage_proof_ok = real_proof
        self.assertTrue(leader_result["reply"].get("accept"),
                        leader_result)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertNotIn("accept", atk_flight)
        self.assertEqual(atk_flight, {"error": "commit refused"},
                         atk_flight)
        self.assertLess(dt_flight, 0.8,
                        "in-flight attacker must be refused at once, "
                        "not after the leader's work (took %.2fs)"
                        % dt_flight)

        # Owner re-presenting still collects the duplicate accept.
        own = self.restaurant._receive_commit(self._commit_msg(rec))
        self.assertTrue(own.get("duplicate"), own)
        self.assertEqual(own["accept"]["ts"],
                         leader_result["reply"]["accept"]["ts"])
        self.assertEqual(len(self.restaurant.orders_received), 1)

        # Attacker after the accept: the same string.
        atk_after = self.restaurant._receive_commit(
            self._attacker_msg(attacker, rec))
        self.assertEqual(atk_after, {"error": "commit refused"},
                         atk_after)
        self.assertEqual(len(self.restaurant.orders_received), 1)

        # Attacker after the nonce was evicted from _commit_inflight
        # by 256 other commits: still the same string (the accept
        # record, not the inflight entry, decides).
        for i in range(256):
            dummy = Phone("dummy-r6l1-%d" % i, "customer",
                          state_path=os.path.join(self.tmp.name,
                                                  "d%d.json" % i))
            self.extra.append(dummy)
            c = copy.deepcopy(rec["commit"])
            c["nonce"] = "evict-%04d" % i
            c["customer_pub"] = dummy.key.pub_b64
            body = {k: v for k, v in c.items() if k != "sig"}
            c["sig"] = sign_body(dummy.key, body)
            self.restaurant._receive_commit(
                {"cmd": "commit", "proto": PROTOCOL_VERSION, "commit": c,
                 "peer_addrs": rec["peer_addrs"],
                 "receipts": rec["receipts"], "blob": rec["blob"]})
        atk_evicted = self.restaurant._receive_commit(
            self._attacker_msg(attacker, rec))
        self.assertEqual(atk_evicted, {"error": "commit refused"},
                         atk_evicted)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- R6-C1: discovery verify-budget burn ----------------------
    def test_r6c1_discovery_negative_cache(self):
        """Attack round 6, R6-C1 (low, proven live by coordinator
        c03e): a flood of shape-valid bad-signature beacons burned
        ~4s of verify CPU per discovery round (~24s to reach the
        genuine peer in round 6). Fix: _discover_beacon_ok caches
        SIGNATURE failures by (peer_id, seq, sig) -- the same bytes
        always fail again. A genuine beacon verifies and is never
        cached; a shape failure (time-dependent) is never cached.
        The live timing proof is probes/c03e_D.py (control ~2.7s
        per round, fixed rounds 2+ collapse); this test pins the
        cache behaviour deterministically by counting verify calls."""
        k = KeyPair()
        bad = make_beacon(_Stub(k, "peer"), "beni-suef")
        bad["seq"] = bad["seq"] + 1000000  # mutate after signing
        cust = self.customer
        self.assertFalse(cust._discover_beacon_ok(bad))
        key = (bad["peer_id"], bad["seq"], bad["sig"])
        self.assertIn(key, cust._discover_bad)

        calls = {"n": 0}
        real_beacon_ok = v13.beacon_ok

        def counting(*a, **kw):
            calls["n"] += 1
            return real_beacon_ok(*a, **kw)

        v13.beacon_ok = counting
        try:
            self.assertFalse(cust._discover_beacon_ok(bad))
        finally:
            v13.beacon_ok = real_beacon_ok
        self.assertEqual(calls["n"], 0,
                         "cached failure must not re-verify")

        good = make_beacon(self.restaurant, "beni-suef")
        self.assertTrue(cust._discover_beacon_ok(good))
        self.assertNotIn((good["peer_id"], good["seq"], good["sig"]),
                         cust._discover_bad)

        shape_bad = copy.deepcopy(bad)
        shape_bad["seq"] = "not-an-int"
        self.assertFalse(cust._discover_beacon_ok(shape_bad))
        self.assertNotIn((shape_bad["peer_id"], shape_bad["seq"],
                          shape_bad["sig"]), cust._discover_bad)

    # -- D11b: transient clock jump poisons the .seen journal -----
    def test_d11b_clock_jump_quarantines_future_seen_entries(self):
        """Attack round 6, D11b (low, proven live by probes/
        d11b_clock_poison.py): a commit accepted under a transient
        +900s clock jump made peers record .seen entries at the
        fake time; after the clock returned, _load_seen_journal /
        _load_state saw ts > now+300 and set _state_corrupt, so
        peers refused stores (2 poisoned commits -> 4/5 peers
        corrupt, new prepares DRAFT). Fix: future-dated entries are
        QUARANTINED (skipped on load) instead of corrupting the
        whole phone -- the entries are MACed under the phone's own
        key, so a future ts proves a local clock jump, not
        tampering. Genuine corruption (bad MAC / garbage line) must
        still fail closed."""
        peer_by_id = {x.peer_id: x for x in self.peers}
        for n in (1, 2):
            o = order("d11b-%d" % n)
            prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            rec = self.customer.confirm(prep, o)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
            with _FakeClock(900):
                receipts = []
                for r in rec["receipts"]:
                    r2 = copy.deepcopy(r)
                    r2["store_ts"] = v13.now_s() - 300
                    r2["expiry"] = v13.now_s() - 300 + v13.STORE_TTL
                    peer = peer_by_id[r2["peer_id"]]
                    body = {k: v for k, v in r2.items() if k != "sig"}
                    r2["sig"] = sign_body(peer.key, body)
                    receipts.append(r2)
                commit = copy.deepcopy(rec["commit"])
                commit["ts"] = v13.now_s()
                commit["expiry"] = v13.now_s() + COMMIT_MAX_AGE
                body = {k: v for k, v in commit.items() if k != "sig"}
                commit["sig"] = sign_body(self.customer.key, body)
                reply = self.restaurant._receive_commit(
                    {"cmd": "commit", "proto": PROTOCOL_VERSION,
                     "commit": commit, "peer_addrs": rec["peer_addrs"],
                     "receipts": receipts, "blob": rec["blob"]})
            self.assertIn("accept", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 2)
        # Fresh prepare at real time must work: no peer corrupt.
        o3 = order("d11b-3")
        prep3 = self.customer.prepare(o3, self.rest_b, self.peer_bs)
        self.assertEqual(prep3["state"], "PREPARED", prep3)
        self.assertFalse(any(p._state_corrupt for p in self.peers),
                         [p._state_corrupt for p in self.peers])
        rec3 = self.customer.confirm(prep3, o3)
        done3 = self.customer.propagate(rec3)
        self.assertEqual(done3["state"], "ACCEPTED", done3)
        self.assertEqual(len(self.restaurant.orders_received), 3)
        # Fail-closed side: a genuinely tampered .seen line still
        # corrupts the phone.
        victim = self.peers[0]
        with open(victim.state_path + ".seen", "ab") as fh:
            fh.write(b"GARBAGE-NOT-A-JOURNAL-LINE\n")
        victim._refresh_state()
        self.assertTrue(victim._state_corrupt)

    # -- D14c: _commit_inflight FIFO eviction across customers -----
    def test_d14c_inflight_entry_survives_other_customers(self):
        """Attack round 6, D14c (low, proven live by probes/
        d9c_d10c_d11c_d14c.py): the victim's _commit_inflight entry
        vanished after 256 commits from other customers (flat FIFO
        eviction) -- delay only, she becomes leader again and
        redoes the work. Fix: per-customer quotas -- a customer
        evicts only her OWN oldest entry; when the registry is full
        of other customers' entries a presenter simply does not
        register (she still does the full work as leader)."""
        _, rec = self.flow(order("d14c-1"))
        victim_pub = self.customer.key.pub_b64
        victim_nonce = "a" * 32
        self.restaurant._commit_inflight[
            (victim_pub, victim_nonce)] = time.monotonic()
        self.assertIn((victim_pub, victim_nonce),
                      self.restaurant._commit_inflight)
        # v13.27-fix (D, round-8 R7-L2): entries now expire after
        # _COMMIT_INFLIGHT_TTL (5.0s), so a ~12s flood would let
        # the victim entry lapse by TIME, not by eviction -- and
        # this test's property is "not evicted by OTHERS". Fill
        # the registry to its 256 cap with fresh entries first
        # (fast direct inserts), then flood with real commits
        # from other customers inside the TTL window: the victim
        # must still survive a full registry.
        for i in range(255):
            ak = KeyPair()
            self.restaurant._commit_inflight[
                (ak.pub_b64, "%032x" % i)] = time.monotonic()
        self.assertEqual(len(self.restaurant._commit_inflight), 256)
        for i in range(32):
            ak = KeyPair()
            commit = copy.deepcopy(rec["commit"])
            commit["customer_pub"] = ak.pub_b64
            commit["nonce"] = "%032x" % i
            commit["order_id"] = "ord-" + commit["nonce"]
            commit["ts"] = v13.now_s()
            commit["expiry"] = v13.now_s() + COMMIT_MAX_AGE
            body = {k: v for k, v in commit.items() if k != "sig"}
            commit["sig"] = sign_body(ak, body)
            self.restaurant._receive_commit(
                {"cmd": "commit", "proto": PROTOCOL_VERSION,
                 "commit": commit, "peer_addrs": rec["peer_addrs"],
                 "receipts": rec["receipts"], "blob": rec["blob"]})
        self.assertIn((victim_pub, victim_nonce),
                      self.restaurant._commit_inflight)
        self.assertLessEqual(len(self.restaurant._commit_inflight), 256)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_d14c_inflight_per_customer_cap_self_evicts(self):
        """Control for the D14c fix: the per-customer cap still
        bounds ONE customer -- 33 distinct commits from the same
        customer keep at most _COMMIT_INFLIGHT_PER_CUSTOMER entries,
        evicting her own oldest, never anyone else's."""
        _, rec = self.flow(order("d14c-self"))
        pub = self.customer.key.pub_b64
        for i in range(33):
            commit = copy.deepcopy(rec["commit"])
            commit["nonce"] = "%032x" % i
            commit["order_id"] = "ord-" + commit["nonce"]
            commit["ts"] = v13.now_s()
            commit["expiry"] = v13.now_s() + COMMIT_MAX_AGE
            body = {k: v for k, v in commit.items() if k != "sig"}
            commit["sig"] = sign_body(self.customer.key, body)
            self.restaurant._receive_commit(
                {"cmd": "commit", "proto": PROTOCOL_VERSION,
                 "commit": commit, "peer_addrs": rec["peer_addrs"],
                 "receipts": rec["receipts"], "blob": rec["blob"]})
        own = [k for k in self.restaurant._commit_inflight
               if isinstance(k, tuple) and k[0] == pub]
        self.assertEqual(len(own), v13._COMMIT_INFLIGHT_PER_CUSTOMER)
        self.assertNotIn((pub, "%032x" % 0),
                         self.restaurant._commit_inflight)
        self.assertIn((pub, "%032x" % 32),
                      self.restaurant._commit_inflight)

    # -- D7: Slowloris read deadline ------------------------------
    def test_d7_server_read_deadline_is_two_seconds(self):
        """Attack round 6, D7 (low, proven live by probes/
        d7_slowloris.py): 20/20 legit orders accepted under 2 slow
        drips + 16 silent holders, but 3-5x slower on a loaded box.
        Fix: SERVER_READ_DEADLINE 4.0s -> 2.0s -- no in-protocol
        caller waits longer than 2.0s (every rpc() call site uses
        a timeout of 2.0s or less), so a first line not complete in
        2.0s belongs to a client that has already given up, and the
        extra 2.0s only served drips holding slots. The live
        before/after is probes/d7_D.py; this test pins the value
        and the live kill below."""
        self.assertEqual(v13.SERVER_READ_DEADLINE, 2.0)

    def test_d7_slow_drip_killed_at_default_deadline(self):
        """A partial-line drip on a server with the default deadline
        is killed at ~2s (not 4s), and a normal request still works
        right after -- the slot is freed, not held."""
        srv = _Server(lambda msg: {"ok": True})
        try:
            s = socket.create_connection(srv.addr, timeout=5)
            try:
                s.settimeout(5)
                t0 = time.monotonic()
                s.sendall(b'{"cmd": "challenge", "proto": 1, "x')
                closed = False
                try:
                    while time.monotonic() - t0 < 5:
                        chunk = s.recv(4096)
                        if chunk == b"":
                            closed = True
                            break
                        if b"bad request" in chunk:
                            closed = True
                            break
                except OSError:
                    closed = True
                dt = time.monotonic() - t0
                self.assertTrue(closed, "slow drip never killed")
                self.assertLess(dt, 3.5,
                                "drip lived %.2fs (deadline is 2.0s)"
                                % dt)
            finally:
                s.close()
            self.assertEqual(rpc(srv.addr, {"cmd": "x"}), {"ok": True})
        finally:
            srv.stop()

    # -- R6-I1: honest envelope is ~301s, not 360s ----------------
    def test_r6i1_receipt_quote_skew_boundary_302_refused(self):
        """Attack round 6, R6-I1 (informational, proven live by
        reviewer-A r6a_m3_boundary.py): the round-5 comment claimed
        the 360s gate was exactly the spec-legal honest envelope
        (300s peer lag + 60s commit skew). Measured: it is not --
        _valid_quote(live_at=receipt_issued) requires the quote to
        have been issued no more than QUOTE_FUTURE_SKEW (300s) after
        the receipt's claimed store time, so gap 300 accepts and gap
        302 refuses. The 360s gate bites only on delay AFTER
        issuance (gap 357 accepts, 361 refuses "commit expired").
        This test pins the 302 side of the tighter bound; the code
        change is the corrected comment at MAX_STORE_TO_COMMIT_GAP."""
        order = self._free_order("r6i1-302", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        # Anchor the gap on the quote's OWN issued ts, not on now:
        # prepare latency varies with box load, so now-based gaps
        # are timing-slop (a slow prepare shrinks the gap below
        # the bound and the test passes for the wrong reason).
        qissued = order["quote"]["issued"]
        rec = copy.deepcopy(rec)
        rec["receipts"] = [self._resign(
            r, store_ts=qissued - 302,
            expiry=qissued - 302 + v13.STORE_TTL)
            for r in rec["receipts"]]
        result = self.customer.propagate(rec)
        self.assertNotEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_r6i1_receipt_quote_skew_boundary_300_accepted(self):
        """Control for the R6-I1 boundary: gap 300 (inside
        QUOTE_FUTURE_SKEW) still ACCEPTS -- the tighter bound is
        301s, not 0s; honest flows at the skew limit keep working."""
        order = self._free_order("r6i1-300", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        # Same anchor as the 302 test (see above): gap exactly 300.
        qissued = order["quote"]["issued"]
        rec = copy.deepcopy(rec)
        rec["receipts"] = [self._resign(
            r, store_ts=qissued - 300,
            expiry=qissued - 300 + v13.STORE_TTL)
            for r in rec["receipts"]]
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- B-I1: unexpected save error must roll back ---------------
    def test_bi1_unexpected_save_error_rolls_back(self):
        """Attack round 6, B-I1 (informational, proven live by
        reviewer-B r6b_probes.py): a RuntimeError from _save_state
        escaped the `except _EXPECTED_ERRORS` rollback in finalize,
        killed the handler thread, and left the accept live in
        memory only (23/24 ACCEPTED, 0 orders after restart).
        Fix: the finalize save point catches ANY failure kind and
        rolls back exactly like an OSError -- the invariant is "no
        accept without a durable save". The global _EXPECTED_ERRORS
        set is deliberately NOT widened (its other sites must keep
        surfacing programming errors)."""
        _, rec = self.flow(order("r6b-bi1-1"))
        real_save = self.restaurant._save_state

        def broken_save(*a, **k):
            raise RuntimeError("injected unexpected save failure")

        self.restaurant._save_state = broken_save
        try:
            results = []
            barrier = threading.Barrier(24)

            def _go():
                barrier.wait()
                results.append(self.customer.propagate(rec))

            threads = [threading.Thread(target=_go) for _ in range(24)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            # Drain: a burst thread whose client-side rpc timed out
            # may still have a server-side handler in flight; let
            # it finish (and roll back -- the save is still broken)
            # before the save is restored below.
            time.sleep(5)
        finally:
            self.restaurant._save_state = real_save
        n_acc = sum(1 for r in results if r.get("state") == "ACCEPTED")
        self.assertEqual(n_acc, 0, results)
        self.assertEqual(len(self.restaurant.orders_received), 0)
        # The phone is not wedged: with saving restored, the burst
        # order accepts normally.  Note the race this tail accounts
        # for: a burst thread whose client-side rpc timed out may
        # still have a server-side handler in flight when the save
        # is restored, and that handler then accepts the burst
        # order legitimately (save works again, exactly-once via
        # the executed guard).  So re-present the burst order first
        # -- ACCEPTED either fresh or as a duplicate -- and then
        # expect BOTH orders present exactly once, in either order
        # of arrival, rather than asserting a strict count of 1.
        done1 = self.customer.propagate(rec)
        self.assertEqual(done1["state"], "ACCEPTED", done1)
        _, rec2 = self.flow(order("r6b-bi1-2"))
        done2 = self.customer.propagate(rec2)
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        got = sorted(o.get("client_request_id")
                     for o in self.restaurant.orders_received)
        self.assertEqual(got, ["r6b-bi1-1", "r6b-bi1-2"])

    # -- B-I3: misleading .lock message ---------------------------
    def test_bi3_garbage_lock_equal_generations_names_tombstone(self):
        """Attack round 6, B-I3 (informational, proven live by
        reviewer-B LOCK-8): a bundle exported AFTER the accept has
        the SAME generation as the target state, yet a garbage .lock
        refused the restore with "target generation is newer" --
        false; the real cause is the unreadable-tombstone closed
        sentinel (2**53). Fix: that path now names the tombstone.
        Behaviour is unchanged (still fail-closed); only the message
        is corrected. A genuinely newer target generation still
        reports "target generation is newer"."""
        o = self._free_order("r6b-bi3-1")
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        bundle = os.path.join(self.tmp.name, "bundle-lock")
        self.restaurant.export_backup(bundle)
        with open(os.path.join(bundle, "state"), "rb") as fh:
            bundle_gen = _strict_json(fh.read())["generation"]
        with open(self.restaurant.state_path, "rb") as fh:
            target_gen = _strict_json(fh.read())["generation"]
        self.assertEqual(bundle_gen, target_gen)
        self.restaurant.stop()
        with open(self.restaurant.state_path + ".lock", "wb") as fh:
            fh.write(b"GARBAGE-NOT-A-TOMBSTONE")
        with self.assertRaises(ValueError) as ctx:
            restore_backup(bundle, self.restaurant.state_path, None,
                           self.restaurant.key)
        msg = str(ctx.exception)
        self.assertIn("tombstone", msg.lower(), msg)
        self.assertNotIn("is newer", msg, msg)

    # -- D10c: legacy_migration closed by default -----------------
    def test_d10c_legacy_migration_closed_by_default(self):
        """Attack round 6, D10c (informational, proven live by
        probes/d9c_d10c_d11c_d14c.py): legacy_migration=True re-opens
        v3 blob acceptance BY DESIGN. This test pins that the window
        is CLOSED by default -- a security decision, not a
        compatibility switch (see the property docstring). No code
        change; the live v3 gates are proven by the probe."""
        ph = Phone("plain-1", "customer",
                   state_path=os.path.join(self.tmp.name, "plain.json"))
        self.extra.append(ph)
        self.assertFalse(ph.legacy_migration)
        mig = Phone("mig-1", "customer",
                    state_path=os.path.join(self.tmp.name, "mig.json"),
                    legacy_migration=True)
        self.extra.append(mig)
        self.assertTrue(mig.legacy_migration)


if __name__ == "__main__":
    unittest.main(verbosity=2)
