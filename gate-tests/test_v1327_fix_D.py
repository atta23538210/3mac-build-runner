#!/usr/bin/env python3
"""v13.27 fix-D regressions (attack round 7 lows + informationals,
on v13.26-work == v13.27-work base, md5 ef...ce961).

Each test below is proven live by an adapted probe in probes-D/
before the test was written.  Tests fail on the unpatched base
code except where noted (I1/I5 pin documented behaviour that was
already true; I3's anchor-tamper half documents the limit).

- R7-L1: 16-distinct-commit burst under load + the "busy" reply
  and retry backoff that keep retries from piling past the
  connection caps (commit rpc timeout 5.0 -> 7.0s).
- R7-L2: _commit_inflight TTL + sweep (failed entries expire).
- R7-L3: singleflight followers wait for the leader's actual
  completion (one _PROBE_FOLLOWER_WAIT budget).
- R7-L4: D11b-quarantined fetch/proof ids stay visible to the
  replay check across reload + save + reload.
- R7-I1: read deadline 2.0s, documented only (drip pin).
- R7-I2: BaseException in the finalize save rolls back AND is
  re-raised (no phantom ACCEPTED).
- R7-I3: sidecar tamper past the anchor heals by trimming;
  tampering inside the anchor still fails closed.
- R7-I5: export_backup's save is serialized (premise correction:
  the locks were already held -- this test pins it).

Run: python3 -m unittest -v test_v1327_fix_D
"""
import copy
import hashlib
import hmac
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

import v13
from test_v13 import ORDER, make_world
from v13 import (PROTOCOL_VERSION, KeyPair, Phone, _Server,
                 _executed_sidecar_path, _pack_executed_record,
                 _subkey, canonical, now_s, rpc, sign_body)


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


def _fast_failing_commit(rec, customer_key, nonce_hex):
    """Same registration, faster failure: a receipts/peers length
    mismatch fails structurally ("bad receipts") without the two
    receipt signature verifies, so filling the registry is quick.
    The entry still registers (registration precedes the check)
    and is never popped (failure precedes finalize)."""
    msg = _failing_commit(rec, customer_key, nonce_hex)
    msg["receipts"] = msg["receipts"][:1]
    return msg


class Fix27DTest(unittest.TestCase):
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

    def _reannounce(self, restaurant=None):
        restaurant = restaurant or self.restaurant
        restaurant.announce(self.points, "beni-suef")
        beacons = self.customer.discover(self.points, "beni-suef")
        rest_b = next(b for b in beacons if b["role"] == "restaurant")
        peer_bs = [b for b in beacons if b["role"] == "peer"]
        return rest_b, peer_bs

    # -- R7-L1: burst + busy reply + retry backoff ---------------
    def test_l1_commit_rpc_timeout_is_seven_seconds(self):
        """The commit rpc uses _COMMIT_RPC_TIMEOUT (7.5s), not the
        old 5.0s: a concurrent distinct commit costs up to ~4.7s
        of server work at load ~8, so 5.0s left no margin and first
        attempts timed out into retry pile-ups.  Fails on the base
        code (5.0s).
        v13.28-fix-A (R8-L3, CHANGED EXPECTATION, documented):
        the constant is 7.5s, not 7.0s: the effective timeout was
        measured at ~6.6s (7.0s minus the local round-trip), so a
        slow commit executed while the client saw a timeout.  The
        7.5s value restores a true ~7s client-visible window.
        The test name keeps "seven_seconds" (the client-visible
        window); only the pinned constant changed."""
        self.assertEqual(getattr(v13, "_COMMIT_RPC_TIMEOUT", None), 7.5)
        seen = {"timeouts": []}
        real_rpc = v13.rpc
        _p, rec = self.flow(order("fix27-l1-timeout"))  # real rpcs first

        def spy(addr, msg, timeout=2.0, **kw):
            seen["timeouts"].append(timeout)
            return {"error": "busy"}

        v13.rpc = spy
        try:
            done = self.customer.propagate(rec, retries=1, backoff=0.05)
            self.assertEqual(done["state"], "CONFIRMED_LOCAL")
            self.assertEqual(done["reason"], "busy")
        finally:
            v13.rpc = real_rpc
        # First rpc of propagate is the commit attempt (7.5s);
        # the heal afterwards uses shorter timeouts (0.5s fetch).
        self.assertTrue(seen["timeouts"], "propagate made no rpc")
        self.assertEqual(seen["timeouts"][0], 7.5, seen["timeouts"])

    def test_l1_busy_and_transport_errors_wait_before_retry(self):
        """A reply-less attempt or an explicit {"error": "busy"}
        waits _COMMIT_BUSY_BACKOFF (1.0s) before the next attempt,
        instead of the caller's 0.05s: the old retry fired while
        the first attempt's handler was still running, piling 16
        retries onto 16 live handlers past the 28-connection cap.
        Fails on the base code (~0.1s for two attempts)."""
        _p, rec = self.flow(order("fix27-l1-backoff"))
        real_rpc = v13.rpc

        def busy_rpc(addr, msg, timeout=2.0, **kw):
            return {"error": "busy"}

        v13.rpc = busy_rpc
        try:
            t0 = time.monotonic()
            done = self.customer.propagate(rec, retries=2, backoff=0.05)
            dt_busy = time.monotonic() - t0
            self.assertEqual(done["attempts"], 2)
            self.assertEqual(done["reason"], "busy")
        finally:
            v13.rpc = real_rpc
        self.assertGreaterEqual(
            dt_busy, 0.9,
            "busy retry waited only %.2fs (floor is 1.0s)" % dt_busy)

        def dead_rpc(addr, msg, timeout=2.0, **kw):
            raise TimeoutError("injected")

        v13.rpc = dead_rpc
        try:
            t0 = time.monotonic()
            done = self.customer.propagate(rec, retries=2, backoff=0.05)
            dt_dead = time.monotonic() - t0
            self.assertEqual(done["attempts"], 2)
            self.assertEqual(done["reason"], "TimeoutError")
        finally:
            v13.rpc = real_rpc
        self.assertGreaterEqual(
            dt_dead, 0.9,
            "transport-error retry waited only %.2fs" % dt_dead)

    def test_l1_over_cap_arrival_gets_busy_reply(self):
        """A server whose connection slots are all busy refuses a
        new arrival WITH {"error": "busy"}, not a silent close:
        the client can tell saturation from a crash and backs off.
        Fails on the base code (refused connections get EOF)."""
        def slow_handler(msg):
            time.sleep(2.0)
            return {"ok": True}

        srv = _Server(slow_handler)
        try:
            results = [None] * 30
            lock = threading.Lock()

            def dial(i):
                try:
                    s = socket.create_connection(srv.addr, timeout=5)
                    s.settimeout(5)
                    s.sendall(b'{"cmd": "x"}\n')
                    try:
                        data = s.recv(4096)
                    except OSError:
                        data = b"<ERR>"
                    with lock:
                        results[i] = data
                    s.close()
                except OSError as exc:
                    with lock:
                        results[i] = ("<ERR %s>" % exc).encode()

            threads = [threading.Thread(target=dial, args=(i,))
                       for i in range(30)]
            for t in threads:
                t.start()
                time.sleep(0.05)  # let each line land (talking)
            for t in threads:
                t.join(timeout=10)
            oks = sum(1 for r in results
                      if isinstance(r, bytes) and b'"ok"' in r)
            busy = sum(1 for r in results
                       if isinstance(r, bytes) and b'"busy"' in r)
            eof = sum(1 for r in results if r == b"")
            self.assertGreaterEqual(oks, 24, results)
            self.assertGreaterEqual(
                busy, 1, "no busy reply among %r" % (results,))
            self.assertEqual(eof, 0, "silent EOF refusals: %r" % (results,))
        finally:
            srv.stop()

    def test_l1_distinct_commit_burst_stable(self):
        """Cold-cache 16x distinct-commit burst via propagate
        (retries=3): 16/16 ACCEPTED, orders 16.  Guard test -- it
        also passes on the base code when the box is quiet; its
        value is pinning the burst under the new timeout/backoff
        (see probes-D/d_l1_burst.py for the loaded runs)."""
        records = [self.flow(order("fix27-l1-burst-%d" % i))[1]
                   for i in range(16)]
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(
                lambda r: self.customer.propagate(r, retries=3,
                                                  backoff=0.05),
                records))
        dt = time.monotonic() - t0
        n_ok = sum(1 for r in results if r["state"] == "ACCEPTED")
        self.assertEqual(n_ok, 16,
                         "burst accepted %d/16 in %.2fs" % (n_ok, dt))
        self.assertEqual(len(self.restaurant.orders_received), 16)

    # -- R7-L2: _commit_inflight TTL + sweep ----------------------
    def test_l2_inflight_failed_entries_expire(self):
        """8 failing presentations register 8 entries; after the
        5.0s TTL a 9th presentation sweeps them (inflight == 1).
        Fails on the base code (inflight == 9, entries never
        expire).  Quotas are unchanged: 33 failing presentations
        from one customer still leave exactly her 32."""
        _p, rec = self.flow(order("fix27-l2-seed"))
        for i in range(8):
            r = self.restaurant._receive_commit(
                _failing_commit(rec, self.customer.key,
                                "%032x" % (0xA0 + i)))
            self.assertEqual(r.get("error"), "commit refused", r)
        self.assertEqual(len(self.restaurant._commit_inflight), 8)
        time.sleep(6)
        r = self.restaurant._receive_commit(
            _failing_commit(rec, self.customer.key, "%032x" % 0xB0))
        self.assertEqual(r.get("error"), "commit refused", r)
        self.assertEqual(len(self.restaurant._commit_inflight), 1,
                         "expired entries were not swept")
        # Per-customer quota still holds (32, self-evicting).
        for i in range(33):
            self.restaurant._receive_commit(
                _fast_failing_commit(rec, self.customer.key,
                                     "%032x" % (0x2000 + i)))
        own = [k for k in self.restaurant._commit_inflight
               if isinstance(k, tuple) and len(k) == 2
               and k[0] == self.customer.key.pub_b64]
        self.assertEqual(len(own), 32)

    def test_l2_full_registry_recovers_and_coalesces(self):
        """8 attacker keys x 32 failing presentations fill the
        registry on the base code (256, forever) so a concurrent
        duplicate runs the full slow path twice (proof_entries=2,
        fetches=4).  With the TTL the entries age out during the
        fill, the duplicate coalesces again (proof_entries=1,
        fetches=2, orders=1)."""
        _p, rec = self.flow(order("fix27-l2-fill-seed"))
        for k in range(8):
            ak = KeyPair()
            for i in range(32):
                self.restaurant._receive_commit(
                    _fast_failing_commit(rec, ak,
                                         "%032x" % (0x1000 + k * 64 + i)))
        _p, rec2 = self.flow(order("fix27-l2-dup"))
        msg2 = self._commit_msg(rec2)
        orig_proof = v13.Phone._storage_proof_ok
        orig_fetch = v13.Phone._signed_fetch
        counter = {"fetch": 0, "proof": 0}
        lock = threading.Lock()

        def counting_proof(self, receipts, commit, beacons=None):
            with lock:
                counter["proof"] += 1
            return orig_proof(self, receipts, commit, beacons)

        def counting_fetch(self, addr, order_id, timeout=2.0, peer_id=None):
            with lock:
                counter["fetch"] += 1
            return orig_fetch(self, addr, order_id, timeout, peer_id)

        v13.Phone._storage_proof_ok = counting_proof
        v13.Phone._signed_fetch = counting_fetch
        try:
            outs = [None, None]

            def go(i):
                outs[i] = self.restaurant._receive_commit(
                    copy.deepcopy(msg2))

            ths = [threading.Thread(target=go, args=(i,))
                   for i in range(2)]
            for t in ths:
                t.start()
            for t in ths:
                t.join()
        finally:
            v13.Phone._storage_proof_ok = orig_proof
            v13.Phone._signed_fetch = orig_fetch
        self.assertTrue(all("accept" in o for o in outs), outs)
        self.assertEqual(counter["proof"], 1,
                         "duplicate did not coalesce: %r" % counter)
        self.assertEqual(counter["fetch"], 2, counter)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    # -- R7-L3: singleflight slow leader -------------------------
    def test_l3_singleflight_follower_waits_for_slow_leader(self):
        """5 concurrent _probe_peer calls, leader sleeps 2.5s then
        succeeds: all 5 must return True with 1 live probe.
        Fails on the base code (outs=[True, False x4])."""
        _p, rec = self.flow(order("fix27-l3-1"))
        receipt = rec["receipts"][0]
        orig = v13.Phone._probe_peer_live
        state = {"n": 0, "lock": threading.Lock()}

        def slow(self, receipt_, addr, timeout, addr_mode, paired_hosts):
            with state["lock"]:
                state["n"] += 1
                n = state["n"]
            if n == 1:
                time.sleep(2.5)
            return orig(self, receipt_, addr, timeout, addr_mode,
                        paired_hosts)

        v13.Phone._probe_peer_live = slow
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
                t.join(timeout=20)
            dt = time.monotonic() - t0
        finally:
            v13.Phone._probe_peer_live = orig
        self.assertEqual(outs, [True] * 5, outs)
        self.assertEqual(state["n"], 1)
        self.assertLess(dt, 10)

    # -- R7-L4: quarantined fetch id does not replay -------------
    def _fetch_msg(self, peer, order_id, req, ts):
        body = {"type": "fetch", "proto": PROTOCOL_VERSION,
                "order_id": order_id, "ts": ts, "req": req,
                "peer_id": peer.peer_id}
        return {"cmd": "fetch", "proto": PROTOCOL_VERSION,
                "order_id": order_id, "ts": ts, "req": req,
                "pub": self.customer.key.pub_b64,
                "sig": sign_body(self.customer.key, body),
                "peer_id": peer.peer_id}

    def _fetch_replay_after_jump(self, jump):
        _p, rec = self.flow(order("fix27-l4-%d" % jump))
        peer = next(p for p in self.peers
                    if p.peer_id == rec["receipts"][0]["peer_id"])
        order_id = rec["commit"]["order_id"]
        req = "ab" * 16
        with _FakeClock(jump):
            m1 = self._fetch_msg(peer, order_id, req, v13.now_s())
            r1 = peer._fetch(m1)
            self.assertIn("blob", r1, r1)
            key = (self.customer.key.pub_b64, req, order_id)
            self.assertIn(key, peer._seen_fetch)
            peer._save_state()  # save INSIDE the (jumped) window
        sp, pkey = peer.state_path, peer.key
        peer.stop()
        rev = Phone("fix27-l4-rev1", "peer", state_path=sp, key=pkey)
        self.extra.append(rev)
        quarantined = key in getattr(rev, "_seen_fetch_quarantined", set())
        rev._save_state()
        rev.stop()
        rev2 = Phone("fix27-l4-rev2", "peer", state_path=sp, key=pkey)
        self.extra.append(rev2)
        m2 = self._fetch_msg(rev2, order_id, req, v13.now_s())
        r2 = rev2._fetch(m2)
        return quarantined, r2

    def test_l4_fetch_id_under_clock_jump_does_not_replay(self):
        """Fetch id minted under a +900s jump, saved inside the
        window: after reload + save + reload the same req must be
        refused 'fetch replay'.  Fails on the base code (the blob
        is served again).  The no-jump control must refuse too."""
        quarantined, r_jump = self._fetch_replay_after_jump(900)
        self.assertTrue(quarantined,
                        "jumped entry was not quarantined on load")
        self.assertEqual(r_jump, {"error": "fetch replay"}, r_jump)
        _q, r_ctl = self._fetch_replay_after_jump(0)
        self.assertEqual(r_ctl, {"error": "fetch replay"}, r_ctl)

    # -- R7-I1: read deadline, documented only -------------------
    def test_i1_read_deadline_documents_slow_honest_client(self):
        """Pins the documented R7-I1 trade-off (no behaviour
        change): SERVER_READ_DEADLINE is 2.0s; a challenge line
        dripped in ~1.8s is answered, the same line stalled 2.5s
        is refused {"error": "bad request"} + close.  An honest
        client stalled past 2.0s therefore fails that one rpc
        attempt; the order itself is not lost."""
        self.assertEqual(v13.SERVER_READ_DEADLINE, 2.0)
        srv = _Server(lambda msg: {"challenge": "x", "ok": True})
        try:
            ch = "z" * 16
            req = ('{"cmd": "challenge", "proto": %d, "challenge": "%s"}\n'
                   % (PROTOCOL_VERSION, ch)).encode()
            # Fast drip: 3 chunks, 0.6s gaps, total ~1.8s < 2.0.
            s = socket.create_connection(srv.addr, timeout=5)
            s.settimeout(5)
            for chunk in (req[:20], req[20:45], req[45:]):
                s.sendall(chunk)
                time.sleep(0.6)
            data = s.recv(4096)
            s.close()
            self.assertIn(b"challenge", data, data)
            # Slow drip: 2.5s gap between halves -> refused.
            s = socket.create_connection(srv.addr, timeout=5)
            s.settimeout(5)
            s.sendall(req[:30])
            time.sleep(2.5)
            s.sendall(req[30:])
            data = s.recv(4096)
            s.close()
            self.assertIn(b"bad request", data, data)
        finally:
            srv.stop()

    # -- R7-I2: BaseException in the finalize save ---------------
    def test_i2_baseexception_in_finalize_save_rolls_back(self):
        """KeyboardInterrupt injected into _save_state during a 24x
        duplicate burst: the rollback runs AND the exception is
        re-raised, so no client holds ACCEPTED (0/24), orders in
        memory are 0, orders after restart are 0; re-presentation
        then accepts exactly once.  Fails on the base code
        (23/24 ACCEPTED, orders in memory 1, after restart 0)."""
        _p, rec = self.flow(order("fix27-i2-1"))
        real_save = self.restaurant._save_state
        calls = {"n": 0}

        def ki_save(*a, **k):
            calls["n"] += 1
            raise KeyboardInterrupt("injected")

        self.restaurant._save_state = ki_save
        try:
            results = []
            barrier = threading.Barrier(24)

            def _go():
                barrier.wait()
                try:
                    results.append(self.customer.propagate(rec))
                except BaseException as exc:  # noqa: BLE001
                    results.append({"state": "EXC:" + type(exc).__name__})

            threads = [threading.Thread(target=_go) for _ in range(24)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        finally:
            self.restaurant._save_state = real_save
        n_acc = sum(1 for r in results if r.get("state") == "ACCEPTED")
        self.assertEqual(n_acc, 0, results)
        self.assertEqual(len(self.restaurant.orders_received), 0)
        self.restaurant.stop()
        rest2 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.extra.append(rest2)
        self.assertEqual(len(rest2.orders_received), 0)
        rec["restaurant_addr"] = list(rest2.addr)
        again = self.customer.propagate(rec)
        self.assertEqual(again["state"], "ACCEPTED", again)
        self.assertEqual(len(rest2.orders_received), 1)
        rest2.stop()
        rest3 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.extra.append(rest3)
        self.assertEqual(len(rest3.orders_received), 1)

    # -- R7-I3: sidecar trim recovery ----------------------------
    def _accept_two(self, tag):
        recs = []
        for i in range(2):
            _p, rec = self.flow(order("fix27-i3-%s-%d" % (tag, i)))
            d = self.customer.propagate(rec)
            self.assertEqual(d["state"], "ACCEPTED", d)
            recs.append((rec, d))
        return recs

    def test_i3_sidecar_forged_append_heals(self):
        """Appending one forged 40-byte record to the sidecar used
        to brick the phone (corrupt, orders 0).  The trim heals
        it: reload is clean with orders 2, executed 2; a next
        accept restores the sidecar; re-presenting the first order
        returns the stored duplicate (same ts, orders stay 3).
        Fails on the base code (corrupt=True, orders=0)."""
        recs = self._accept_two("a")
        sc = _executed_sidecar_path(self.restaurant.state_path)
        with open(sc, "rb") as _fh:
            orig = _fh.read()
        self.assertEqual(len(orig), 80)
        self.restaurant.stop()
        fake = _pack_executed_record(
            hashlib.sha256(b"planted-victim-digest").hexdigest(), now_s())
        with open(sc, "ab") as fh:
            fh.write(fake)
        rest2 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        self.assertTrue(rest2._executed_sidecar_trimmed)
        self.assertEqual(len(rest2.orders_received), 2)
        self.assertEqual(len(rest2._executed), 2)
        self.assertEqual(os.path.getsize(sc), 40)  # anchor only
        self.rest_b, self.peer_bs = self._reannounce(rest2)
        _p, rec3 = self.flow(order("fix27-i3-a-3"))
        rec3["restaurant_addr"] = list(rest2.addr)
        d3 = self.customer.propagate(rec3)
        self.assertEqual(d3["state"], "ACCEPTED", d3)
        self.assertEqual(os.path.getsize(sc), 120)
        rec1, d1 = recs[0]
        rec1["restaurant_addr"] = list(rest2.addr)
        again = self.customer.propagate(rec1)
        self.assertEqual(again["state"], "ACCEPTED", again)
        self.assertEqual(again["accept"]["ts"], d1["accept"]["ts"])
        self.assertEqual(len(rest2.orders_received), 3)
        rest2.stop()
        rest3 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.extra.append(rest3)
        self.assertFalse(rest3._state_corrupt)
        self.assertEqual(len(rest3.orders_received), 3)
        self.assertEqual(len(rest3._executed), 3)

    def test_i3_sidecar_replace_last_record_heals(self):
        """Replacing the LAST sidecar record (past the anchor)
        with a forged digest heals the same way: the tail
        restores the genuine digest.  Fails on the base code
        (corrupt=True)."""
        self._accept_two("b")
        sc = _executed_sidecar_path(self.restaurant.state_path)
        with open(sc, "rb") as _fh:
            orig = _fh.read()
        self.restaurant.stop()
        fake = _pack_executed_record(
            hashlib.sha256(b"replace-last-record").hexdigest(), now_s())
        with open(sc, "r+b") as fh:
            fh.seek(len(orig) - 40)
            fh.write(fake)
        rest2 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        self.assertTrue(rest2._executed_sidecar_trimmed)
        self.assertEqual(len(rest2.orders_received), 2)
        self.assertEqual(len(rest2._executed), 2)

    def test_i3_sidecar_anchor_tamper_still_fails_closed(self):
        """Documented limit: replacing the FIRST record (inside
        the anchor) still bricks the phone -- the state MAC cannot
        prove what the genuine record was, so no trim is safe.
        Passes on the base code too; it pins the boundary."""
        self._accept_two("c")
        sc = _executed_sidecar_path(self.restaurant.state_path)
        with open(sc, "rb") as _fh:
            orig = _fh.read()
        self.restaurant.stop()
        fake = _pack_executed_record(
            hashlib.sha256(b"replace-first-record").hexdigest(), now_s())
        with open(sc, "r+b") as fh:
            fh.seek(0)
            fh.write(fake)
        rest2 = Phone("restaurant-1", "restaurant",
                      key=self.restaurant.key,
                      state_path=self.restaurant.state_path)
        self.extra.append(rest2)
        self.assertTrue(rest2._state_corrupt)
        self.assertFalse(getattr(rest2, "_executed_sidecar_trimmed", False))
        self.assertEqual(len(rest2.orders_received), 0)

    # -- R7-I5: export save serialization (premise correction) ---
    def test_i5_export_save_is_serialized(self):
        """Round-7 R7-I5 claimed export_backup's save runs without
        the state lock.  It does not: the ExitStack holds
        _state_file_lock() and _lock for the whole export.  This
        test proves it live -- the export-time save runs with
        _lock held by the calling thread -- and pins the
        end-to-end property (concurrent export + accepts leave a
        consistent set).  Passes on the base code too: it pins an
        invariant the report misread, it does not change it."""
        _p, rec = self.flow(order("fix27-i5-0"))
        d = self.customer.propagate(rec)
        self.assertEqual(d["state"], "ACCEPTED", d)
        # Force the export-time save branch: rewrite the state
        # file WITHOUT device_id, re-MACed under the phone key,
        # then restart -- the fresh load mints a new in-memory
        # device id, so filed (absent) != memory and export saves.
        sp = self.restaurant.state_path
        with open(sp) as _fh:
            data = json.load(_fh)
        data.pop("device_id", None)
        data.pop("mac", None)
        body_bytes = canonical(data)
        data["mac"] = hmac.new(
            _subkey(self.restaurant.key.priv, "state-mac-v2"),
            b"3mac-state-v2|" + body_bytes, hashlib.sha256).hexdigest()
        with open(sp, "wb") as fh:
            fh.write(canonical(data))
        self.restaurant.stop()
        restaurant = Phone("restaurant-1", "restaurant",
                           key=self.restaurant.key, state_path=sp)
        self.extra.append(restaurant)
        self.restaurant = restaurant
        seen = {}
        real_inner = restaurant._save_state_inner

        def inner_probe(*a, **k):
            held = not restaurant._lock.acquire(blocking=False)
            if not held:
                restaurant._lock.release()
            seen.setdefault("lock_held", []).append(held)
            return real_inner(*a, **k)

        restaurant._save_state_inner = inner_probe
        try:
            restaurant.export_backup(os.path.join(self.tmp.name, "b1"))
        finally:
            restaurant._save_state_inner = real_inner
        self.assertEqual(seen.get("lock_held"), [True],
                         "export save ran without _lock held")
        # Concurrent export + accepts: consistent afterwards.
        self.rest_b, self.peer_bs = self._reannounce(restaurant)
        dest = os.path.join(self.tmp.name, "b2")
        errs = []

        def do_export():
            try:
                restaurant.export_backup(dest)
            except Exception as exc:  # noqa: BLE001
                errs.append(repr(exc))

        t_exp = threading.Thread(target=do_export)
        recs = []
        for i in range(4):
            _p, rr = self.flow(order("fix27-i5-c%d" % i))
            rr["restaurant_addr"] = list(restaurant.addr)
            recs.append(rr)
        t_exp.start()
        outs = [None] * 4

        def go(i):
            outs[i] = self.customer.propagate(recs[i], retries=3,
                                              backoff=0.05)

        ths = [threading.Thread(target=go, args=(i,)) for i in range(4)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        t_exp.join()
        self.assertEqual(errs, [], errs)
        self.assertEqual(
            sum(1 for x in outs if x.get("state") == "ACCEPTED"), 4, outs)
        self.assertEqual(len(restaurant.orders_received), 5)
        restaurant.stop()
        rest2 = Phone("restaurant-1", "restaurant",
                      key=restaurant.key, state_path=sp)
        self.extra.append(rest2)
        sc = _executed_sidecar_path(sp)
        self.assertFalse(rest2._state_corrupt)
        self.assertEqual(len(rest2.orders_received), 5)
        self.assertEqual(len(rest2._executed), 5)
        self.assertEqual(os.path.getsize(sc) % 40, 0)

    # -- D14c point 6 leak closure: unified refusal ----------------
    def test_leak_unified_refusal_stranger_same_string_all_states(self):
        # Leak closure, D14c point 6: a stranger's refusal reply
        # must be identical in all three claim states.
        # (Proposal appendix adjustment, documented in the evidence:
        # Phone() requires a role -- see test_v1326_fix_D.py:151.)
        attacker = Phone("leak-attacker", "customer",
                         state_path=os.path.join(self.tmp.name,
                                                 "leak-attacker.json"))
        self.extra.append(attacker)
        # (i) recorded accept by another customer.
        _p, rec = self.flow(order("leak-unify-seed"))
        # (Proposal appendix adjustment: propagate() returns a dict
        # on success AND on failure, so assertTrue() on it is
        # vacuous; assert the ACCEPTED state, as this file does
        # everywhere else -- otherwise case (i) could be vacuous.)
        self.assertEqual(
            self.customer.propagate(rec, retries=3,
                                    backoff=0.05).get("state"),
            "ACCEPTED")
        # (ii) in-flight entry by another customer.
        nonce2 = "%032x" % 0x1EA600
        leader = _failing_commit(rec, self.customer.key, nonce2)
        leader_reply = self.restaurant._receive_commit(leader)
        # Branch (b) unification: the leader's own failing shape
        # also gets "commit refused" on the FIXED code (it is
        # "bad receipt" on the current code -- this line pins the
        # change of the stranger-facing string).
        self.assertEqual(leader_reply, {"error": "commit refused"})
        # (iii) no claim at all -- fresh nonce.
        nonce3 = "%032x" % 0x1EA700
        replies = []
        orig_verify = v13.verify_body
        n_verify = [0]

        def _count(body, *a, **kw):
            n_verify[0] += 1
            return orig_verify(body, *a, **kw)

        v13.verify_body = _count
        try:
            cmt1 = _failing_commit(rec, attacker.key, rec["commit"]["nonce"])
            r1 = self.restaurant._receive_commit(cmt1)
            cmt2 = _failing_commit(rec, attacker.key, nonce2)
            r2 = self.restaurant._receive_commit(cmt2)
            cmt3 = _failing_commit(rec, attacker.key, nonce3)
            r3 = self.restaurant._receive_commit(cmt3)
        finally:
            v13.verify_body = orig_verify
        replies = [r1, r2, r3]
        self.assertEqual(r1, {"error": "commit refused"})
        self.assertEqual(r2, {"error": "commit refused"})
        self.assertEqual(r3, {"error": "commit refused"})
        self.assertEqual(r1, r2)
        self.assertEqual(r2, r3)
        self.assertEqual(n_verify[0], 0)
        # Controls: owner still accepted, and re-present still
        # returns the duplicate accept.
        _p2, own_rec = self.flow(order("leak-unify-own"))
        self.assertEqual(
            self.customer.propagate(own_rec, retries=3,
                                    backoff=0.05).get("state"),
            "ACCEPTED")
        dup = self.restaurant._receive_commit(self._commit_msg(own_rec))
        self.assertTrue(dup.get("duplicate") or dup.get("has_accept"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
