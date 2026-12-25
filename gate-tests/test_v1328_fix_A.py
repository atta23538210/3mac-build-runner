#!/usr/bin/env python3
"""v13.28 fix A regressions (attack round 8, R8-H1 / R8-M6 / R8-L3 /
R8-I2 -- the network/timeout family).

R8-H1 (HIGH): one refused connection dripping 1 byte every 10ms froze
  the whole accept loop: every _refuse_busy ran inside
  _Server._loop while holding _conns_lock, and _close_clean's second
  drain loop had only a 0.05s PER-RECV timeout and NO total deadline.
  Fix: (1) both drain loops in _close_clean now share one TOTAL
  0.5s deadline; (2) _loop only DECIDES under the lock -- the busy
  reply + drain run after the lock is released.
R8-M6 (MEDIUM): the rate-bucket refusal in _serve returned a silent
  EOF, starving honest clients 0/38 under a valid-line flood with no
  signal at all.  Fix: an explicit {"error": "busy"} reply (bounded
  0.25s send, no handler CPU), which propagate() already treats as
  "saturated, back off and retry".
R8-L3 (LOW): the effective commit acceptance boundary was ~6.6s, not
  7.0s -- a fixed 0.24-0.37s of client-side overhead above the server
  handler time.  Fix: _COMMIT_RPC_TIMEOUT 7.0 -> 7.5s, covering the
  worst measured overhead plus margin.  The server-side alternative
  (refuse instead of executing late) was measured and rejected: the
  slow part in the D2 probe sits INSIDE the execute step (the
  _save_state sleep), so a pre-execution deadline check would pass
  and the commit would still execute late.
R8-I2 (INFO): the L10 soft cap "gave ok=30, not the expected 28" in
  a 40-way burst.  Measured, not fixed: the binding limit in that
  burst is the unauthenticated challenge bucket (burst 30, refill
  2/s), not the L10 connection cap -- the cap itself admits exactly
  28 concurrently (slow-handler probe: ok=28/40, peak=28, twice)
  and the real-Phone burst peaks at 2-4 concurrent.  30 is correct;
  the old "expect ~28" in the B2b probe comment was wrong, and this
  test pins the corrected expectation.

Run: python3 -m unittest -v test_v1328_fix_A
"""
import copy
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import Phone, _Server, _close_clean, rpc

_HERE = os.path.dirname(os.path.abspath(__file__))
CH = "z" * 16


def _fresh_record(customer, rest_b, peer_bs, tag):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = "v1328a-%s" % tag
    prep = customer.prepare(o, rest_b, peer_bs)
    assert prep["state"] == "PREPARED", prep
    rec = customer.confirm(prep, o)
    assert rec["state"] == "CONFIRMED_LOCAL", rec
    return rec


def _classify_challenge(addr, timeout=2.0):
    try:
        r = rpc(addr, {"cmd": "challenge", "proto": v13.PROTOCOL_VERSION,
                       "challenge": CH}, timeout=timeout)
        if "sig" in r:
            return "sig"
        if r.get("error") == "busy":
            return "busy"
        if "challenge rate limited" in str(r):
            return "rate_limited"
        return "other:" + str(r)[:60]
    except Exception as e:
        return "EXC:" + type(e).__name__


class Fix1328ATest(unittest.TestCase):
    # ---- R8-H1 ------------------------------------------------------
    def test_h1_close_clean_drain_is_totally_bounded(self):
        # A peer dripping 1 byte every 10ms must not hold
        # _close_clean past its total deadline (was: unbounded --
        # the loop only had a 0.05s per-recv timeout).
        a, b = socket.socketpair()
        stop = threading.Event()
        first_byte = threading.Event()

        def drip():
            try:
                b.sendall(b"x")
                first_byte.set()
            except OSError:
                return
            while not stop.is_set():
                try:
                    b.sendall(b"x")
                except OSError:
                    return
                stop.wait(0.01)
        threading.Thread(target=drip, daemon=True).start()
        try:
            # Handshake: at least one byte must be queued before
            # the close, or the non-blocking first drain can exit
            # instantly with drained=False and the test would
            # measure thread-start latency, not the drain bound.
            self.assertTrue(first_byte.wait(timeout=5.0),
                            "drip thread never sent")
            t0 = time.monotonic()
            _close_clean(a)
            dt = time.monotonic() - t0
        finally:
            stop.set()
            try:
                b.close()
            except OSError:
                pass
        self.assertLess(dt, 2.0, "drain took %.2fs, deadline is 0.5s" % dt)
        # Lower bound is only 0.04s: with the handshake the timed
        # second drain definitely runs at least one 0.05s recv, but
        # under shared-box load the dripper can starve past one
        # recv timeout and end the drain early -- the pin is the
        # UPPER bound (was: unbounded).
        self.assertGreaterEqual(dt, 0.04, "drain returned in %.2fs, "
                                 "deadline loop did not engage" % dt)

    def test_h1_dripping_refusal_cannot_freeze_accept_loop(self):
        # Bare _Server, handler sleeps: fill 28 slots (the burst
        # ceiling), then a refused connection that drips 1 byte
        # every 10ms.  While it drips, the accept lock must be
        # free and an honest arrival must get a prompt reply
        # (busy -- the server is full), never a timeout.  On
        # v13.27 this froze: lock held 10/10 samples, honest
        # challenge TimeoutError x3.
        def slow_handler(msg):
            time.sleep(60.0)
            return {"ok": True}
        srv = _Server(slow_handler)
        holders = []
        drip_sock = None
        stop_drip = threading.Event()
        try:
            def silent_now():
                return sum(srv._silent_per_group.values())
            # Adaptive batches of 4 (as in d1b): wait for each
            # batch to turn talking before the next, so the
            # silent caps do not self-displace the fill.  Under
            # shared-box load thread starts can lag, so each batch
            # waits up to 15s, and afterwards top-up connections
            # fill any gap one at a time (also as in d1b) -- the
            # 60s handler sleep keeps every fill connection alive
            # however long the fill takes.
            for b in range(7):
                for _ in range(4):
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.connect(srv.addr)
                    s.settimeout(5)
                    s.sendall(b'{"cmd": "x"}\n')
                    holders.append(s)
                for _ in range(300):
                    if silent_now() == 0 and len(srv._conns) >= (b + 1) * 4:
                        break
                    time.sleep(0.05)
            for _ in range(12):
                if len(srv._conns) >= 28:
                    break
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.connect(srv.addr)
                s.settimeout(5)
                s.sendall(b'{"cmd": "x"}\n')
                holders.append(s)
                before = len(srv._conns)
                for _ in range(100):
                    if len(srv._conns) > before and silent_now() == 0:
                        break
                    time.sleep(0.05)
            self.assertGreaterEqual(len(srv._conns), 28,
                                    "fill reached %d" % len(srv._conns))
            # Refused connection: full line, read the busy reply,
            # drip from the moment of sendall.
            drip_sock = socket.create_connection(srv.addr, timeout=2.0)
            drip_sock.sendall(b'{"cmd": "x"}\n')

            def drip():
                while not stop_drip.is_set():
                    try:
                        drip_sock.sendall(b"x")
                    except OSError:
                        return
                    stop_drip.wait(0.01)
            threading.Thread(target=drip, daemon=True).start()
            drip_sock.settimeout(2.0)
            first = b""
            try:
                while b"\n" not in first:
                    chunk = drip_sock.recv(4096)
                    if not chunk:
                        break
                    first += chunk
            except OSError:
                pass
            self.assertEqual(first, b'{"error": "busy"}\n',
                             "refused arrival did not get a busy line: %r"
                             % first)
            time.sleep(0.5)  # let the drain loop engage
            # Direct freeze detector (as in d1b): a non-blocking
            # acquire tells us whether the accept loop holds
            # _conns_lock right now.
            held = []
            for _ in range(5):
                locked = srv._conns_lock.acquire(blocking=False)
                if locked:
                    srv._conns_lock.release()
                    held.append(False)
                else:
                    held.append(True)
            self.assertEqual(held, [False] * 5,
                             "accept lock held during drip: %r" % held)
            # Honest arrival during the drip: prompt reply, no
            # TimeoutError (server is full, so the reply is busy).
            for _ in range(3):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2.0)
                t0 = time.monotonic()
                try:
                    s.connect(srv.addr)
                    s.sendall(b'{"cmd": "x"}\n')
                    data = b""
                    while b"\n" not in data:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                finally:
                    s.close()
                dt = time.monotonic() - t0
                self.assertEqual(data, b'{"error": "busy"}\n',
                                 "honest arrival during drip got %r" % data)
                self.assertLess(dt, 2.0, "honest reply took %.2fs" % dt)
        finally:
            stop_drip.set()
            if drip_sock is not None:
                try:
                    drip_sock.close()
                except OSError:
                    pass
            for s in holders:
                try:
                    s.close()
                except OSError:
                    pass
            srv.stop()

    # ---- R8-M6 ------------------------------------------------------
    def test_m6_rate_limit_replies_busy_not_silent_eof(self):
        # Control: honest 10/10 signed.  Under a 4-thread
        # valid-line flood, every honest attempt must still get
        # an EXPLICIT reply (sig, busy, or challenge-rate-limited)
        # -- never a silent EOF/timeout.  On v13.27 the honest
        # client was 0/38 with 3436 silent EOFs in the flood.
        ph = Phone("v1328a-m6", "restaurant")
        try:
            control = [_classify_challenge(ph.addr) for _ in range(10)]
            self.assertEqual(control.count("sig"), 10,
                             "control not 10/10 sig: %r" % (control,))
            stop_evt = threading.Event()

            def flooder():
                while not stop_evt.is_set():
                    try:
                        rpc(ph.addr, {"cmd": "challenge",
                                      "proto": v13.PROTOCOL_VERSION,
                                      "challenge": CH}, timeout=2.0)
                    except Exception:
                        pass
            threads = [threading.Thread(target=flooder, daemon=True)
                       for _ in range(4)]
            for t in threads:
                t.start()
            try:
                time.sleep(1.0)
                during = []
                t0 = time.monotonic()
                while time.monotonic() - t0 < 5:
                    # 5.0s honest timeout under flood: the point is
                    # explicit-vs-silent, not speed -- under shared
                    # box load the accept loop can take >2s to
                    # answer while the flood threads pile on.
                    during.append(_classify_challenge(ph.addr, timeout=5.0))
                    time.sleep(0.5)
            finally:
                stop_evt.set()
                for t in threads:
                    t.join(timeout=5)
            silent = [c for c in during if c.startswith("EXC")]
            self.assertEqual(silent, [],
                             "honest got silent EOF/timeout under flood: "
                             "%r (all: %r)" % (silent, during))
            self.assertTrue(any(c == "busy" for c in during),
                            "no honest attempt saw an explicit busy reply "
                            "under flood: %r" % (during,))
        finally:
            ph.stop()

    # ---- R8-L3 ------------------------------------------------------
    def test_l3_commit_timeout_covers_fixed_overhead(self):
        # Boundary (d2 method: calibrate the quiet wall, then
        # sleep the remainder inside _save_state): a 6.9s commit
        # is ACCEPTED with its reply (on v13.27 it timed out at
        # 7.88s while the server executed late); a 7.8s commit
        # still times out client-side, but the server executes
        # exactly once and re-presentation converges to the same
        # accept with orders stable.
        self.assertEqual(v13._COMMIT_RPC_TIMEOUT, 7.5)
        tmp = tempfile.TemporaryDirectory()
        (points, restaurant, peers, customer, rest_b,
         peer_bs) = make_world(outbox=os.path.join(tmp.name,
                                                   "outbox.jsonl"))
        try:
            rec0 = _fresh_record(customer, rest_b, peer_bs, "calib")
            t0 = time.monotonic()
            r0 = customer.propagate(copy.deepcopy(rec0), retries=1,
                                    backoff=0.05)
            t_base = time.monotonic() - t0
            self.assertEqual(r0.get("state"), "ACCEPTED")
            self.assertEqual(len(restaurant.orders_received), 1)
            real_save = restaurant._save_state

            def run_slow(tag, target_wall):
                rec = _fresh_record(customer, rest_b, peer_bs, tag)
                sleep_s = max(0.0, target_wall - t_base)

                def slow_save(*a, **k):
                    time.sleep(sleep_s)
                    return real_save(*a, **k)
                restaurant._save_state = slow_save
                try:
                    t0 = time.monotonic()
                    res = customer.propagate(copy.deepcopy(rec), retries=1,
                                             backoff=0.05)
                    wall = time.monotonic() - t0
                finally:
                    restaurant._save_state = real_save
                return rec, res, wall

            n0 = len(restaurant.orders_received)
            # 6.9s commit: ACCEPTED with its reply.  The wall is
            # server work + load-dependent overhead, so under
            # shared-box load one attempt can spill past 7.5s even
            # though the boundary moved (B6 measured a 7.88s wall
            # under load on v13.27, where the timeout was 7.0s) --
            # retry once with a fresh record; the pin is that the
            # boundary is 7.5s, asserted exactly on the constant
            # above and measured live in the d2 probe.
            walls69 = []
            res69 = None
            attempts69 = 0
            for attempt in range(2):
                rec69, res69, w69 = run_slow("slow69-%d" % attempt, 6.9)
                walls69.append(round(w69, 2))
                attempts69 += 1
                if res69.get("state") == "ACCEPTED":
                    break
            self.assertEqual(res69.get("state"), "ACCEPTED",
                             "6.9s commit timed out twice (walls %r)"
                             % (walls69,))
            # NOTE: a timed-out attempt still executes late, so
            # every attempt made adds exactly one order -- poll for
            # that count rather than assuming only the accepted one
            # did.
            for _ in range(50):
                if len(restaurant.orders_received) == n0 + attempts69:
                    break
                time.sleep(0.1)
            self.assertEqual(len(restaurant.orders_received),
                             n0 + attempts69,
                             "6.9s attempts did not execute exactly once "
                             "each (walls %r)" % (walls69,))
            n1 = len(restaurant.orders_received)
            rec78, res78, w78 = run_slow("slow78", 7.8)
            self.assertEqual(res78.get("state"), "CONFIRMED_LOCAL")
            self.assertEqual(res78.get("reason"), "TimeoutError",
                             "7.8s commit did not time out: %r" % (res78,))
            # Poll (not a fixed sleep) for the late handler to
            # land: under load its post-timeout tail can exceed 1s.
            for _ in range(50):
                if len(restaurant.orders_received) == n1 + 1:
                    break
                time.sleep(0.1)
            self.assertEqual(len(restaurant.orders_received), n1 + 1,
                             "7.8s commit did not execute exactly once")
            again = customer.propagate(copy.deepcopy(rec78), retries=3,
                                       backoff=0.05)
            self.assertEqual(again.get("state"), "ACCEPTED")
            self.assertEqual(len(restaurant.orders_received), n1 + 1,
                             "re-presentation executed twice")
        finally:
            for p in points:
                try:
                    p.stop()
                except Exception:
                    pass
            for ph in [restaurant, customer, *peers]:
                try:
                    ph.stop()
                except Exception:
                    pass
            tmp.cleanup()

    # ---- R8-I2 ------------------------------------------------------
    def test_i2_group_cap_admits_exactly_28_concurrently(self):
        # Slow handler kills churn: no handler can finish before
        # all 40 arrivals are decided, so ok must be exactly the
        # L10 burst ceiling (28) and peak concurrency exactly 28.
        def slow_handler(msg):
            time.sleep(0.6)
            return {"ok": True}
        srv = _Server(slow_handler)
        peak = [0]
        stop = threading.Event()

        def sampler():
            while not stop.is_set():
                n = len(srv._conns)
                if n > peak[0]:
                    peak[0] = n
                time.sleep(0.002)
        threading.Thread(target=sampler, daemon=True).start()
        results = []

        def one(i):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.connect(srv.addr)
                s.settimeout(5.0)
                s.sendall(b'{"cmd": "x"}\n')
                data = b""
                try:
                    while b"\n" not in data:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                except OSError:
                    data = b""
                results.append("ok" if data == b'{"ok":true}\n' else
                               "busy" if b"busy" in data else
                               "eof" if data == b"" else
                               "other:" + repr(data[:40]))
                s.close()
            except Exception as e:
                results.append("exc:" + type(e).__name__)
        try:
            threads = [threading.Thread(target=one, args=(i,))
                       for i in range(40)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            time.sleep(0.1)
            stop.set()
            self.assertEqual(results.count("ok"), 28,
                             "slow-handler burst ok != 28: %r" % (results,))
            self.assertEqual(peak[0], 28,
                             "peak concurrent != 28: %d" % peak[0])
        finally:
            srv.stop()

    def test_i2_burst_40_unsigned_challenges_sign_30(self):
        # Corrected expectation (was "expect ~28" in the B2b probe
        # comment): the binding limit in a 40-way UNSIGNED
        # challenge burst is the unauthenticated challenge bucket
        # (burst 30, refill 2/s), not the L10 connection cap --
        # the real-Phone burst peaks at 2-4 concurrent, far below
        # 28.  30 signed + the rest "challenge rate limited" is
        # correct, not a cap miscalculation.
        ph = Phone("v1328a-i2", "restaurant")
        peak = [0]
        stop = threading.Event()

        def sampler():
            while not stop.is_set():
                n = len(ph.server._conns)
                if n > peak[0]:
                    peak[0] = n
                time.sleep(0.002)
        threading.Thread(target=sampler, daemon=True).start()
        results = []

        def one(i):
            try:
                r = rpc(ph.addr, {"cmd": "challenge",
                                  "proto": v13.PROTOCOL_VERSION,
                                  "challenge": CH}, timeout=2.0)
                results.append("ok" if "sig" in r else "err:" + str(r)[:50])
            except Exception as e:
                results.append("exc:" + type(e).__name__)
        try:
            threads = [threading.Thread(target=one, args=(i,))
                       for i in range(40)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            time.sleep(0.1)
            stop.set()
            ok = results.count("ok")
            # 30 is the bucket burst; +1 is possible if the burst
            # spans a 2/s refill tick under load -- the invariant
            # is "the challenge bucket binds, the connection cap
            # does not".
            self.assertIn(ok, (30, 31), "burst ok=%d: %r" % (ok, results))
            non_ok = [r for r in results if r != "ok"]
            self.assertTrue(
                all("challenge rate limited" in r for r in non_ok),
                "non-ok replies are not all challenge-rate-limited: %r"
                % (non_ok,))
            self.assertLessEqual(peak[0], 28,
                                 "peak concurrent exceeded the L10 cap: %d"
                                 % peak[0])
        finally:
            ph.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
