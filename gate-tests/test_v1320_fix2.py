#!/usr/bin/env python3
"""v13.20 regression tests for attack-round-1 fixes 2 and 4.

Fix 2 (HIGH, slowloris): two sources drip one byte per second with
immediate reopen, filling all MAX_CONN slots; legitimate lookups must
still get through.  Original v13.19 measured 4/40 legit successes.

Fix 4 (MEDIUM-HIGH, CGNAT rate-limit burn): a flood of empty TCP
connections (connect + close immediately, no line sent) must not
consume the shared per-IP / global rate-limit tokens that legitimate
lookups need.  Original v13.19 measured 22/40 legit successes.

The "legitimate lookup" here is a direct rpc probe
({"cmd": "lookup", ...}) against a _Server with a trivial handler:
it measures exactly the availability the attacks target (a slot +
a rate token), without dragging in a full order flow.

Run against the FIXED tree:
    python3 test_v1320_fix2.py
Run against the ORIGINAL v13.19 (must FAIL):
    PYTHONPATH=/tmp/fix2/orig python3 test_v1320_fix2.py
"""
import select
import socket
import threading
import time
import unittest

from v13 import _Server, rpc

# A legit lookup must succeed at least this often while an attack runs.
MIN_LEGIT_RATE = 0.80


def _is_dead(sock):
    """True if the server is done with this connection: it closed it
    (EOF) or sent the terminal error reply.  A drip connection only
    ever receives data when the server kills it, so any readability
    means the connection is dead -- the error bytes must not be
    mistaken for a live socket, or the attacker would keep dead
    sockets forever and stop reopening."""
    try:
        r, _, _ = select.select([sock], [], [], 0)
        return bool(r)
    except OSError:
        return True


def _drip_flood(addr, src, stop, conns=16):
    """One slowloris source: hold `conns` connections from `src`,
    drip one byte per second on each, reopen any that die."""
    socks = []
    next_drip = time.monotonic()

    def open_one():
        s = socket.socket()
        s.bind((src, 0))
        s.settimeout(5)
        s.connect(addr)
        s.sendall(b"x")          # first byte immediately, then 1/sec
        return s

    while not stop.is_set():
        # prune dead, top up to `conns`
        alive = []
        for s in socks:
            if _is_dead(s):
                try:
                    s.close()
                except OSError:
                    pass
            else:
                alive.append(s)
        socks = alive
        while len(socks) < conns and not stop.is_set():
            try:
                socks.append(open_one())
            except OSError:
                break
        now = time.monotonic()
        if now >= next_drip:
            next_drip = now + 1.0
            for s in list(socks):
                try:
                    s.sendall(b"x")
                except OSError:
                    pass
        stop.wait(0.2)
    for s in socks:
        try:
            s.close()
        except OSError:
            pass


def _empty_flood(addr, stop):
    """Empty-connection flood: connect + close immediately, no line."""
    while not stop.is_set():
        try:
            s = socket.create_connection(addr, timeout=2)
            s.close()
        except OSError:
            pass


def _legit_probe(addr, seconds, interval=0.25):
    """Attempt rpc lookups for `seconds`; return (ok, total)."""
    ok = total = 0
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        total += 1
        try:
            reply = rpc(addr, {"cmd": "lookup", "region": "beni-suef"},
                        timeout=2.0)
            if reply.get("ok") is True:
                ok += 1
        except Exception:
            pass
        time.sleep(interval)
    return ok, total


class SlowlorisTest(unittest.TestCase):
    def test_legit_lookups_survive_slowloris(self):
        srv = _Server(lambda msg: {"ok": True})
        stop = threading.Event()
        try:
            attackers = []
            for src in ("127.0.0.1", "127.0.0.2"):
                t = threading.Thread(target=_drip_flood,
                                     args=(srv.addr, src, stop, 16),
                                     daemon=True)
                t.start()
                attackers.append(t)
            time.sleep(2.0)       # let the attack fill the slots first
            ok, total = _legit_probe(srv.addr, 15.0)
            print(f"\n[fix2] slowloris: legit lookups {ok}/{total}")
            self.assertGreaterEqual(ok / total, MIN_LEGIT_RATE)
        finally:
            stop.set()
            srv.stop()


class EmptyFloodTest(unittest.TestCase):
    def test_legit_lookups_survive_empty_flood(self):
        srv = _Server(lambda msg: {"ok": True})
        stop = threading.Event()
        try:
            flooders = []
            for _ in range(8):
                t = threading.Thread(target=_empty_flood,
                                     args=(srv.addr, stop), daemon=True)
                t.start()
                flooders.append(t)
            time.sleep(1.0)       # let the flood burn the buckets first
            ok, total = _legit_probe(srv.addr, 10.0)
            print(f"\n[fix2] empty flood: legit lookups {ok}/{total}")
            self.assertGreaterEqual(ok / total, MIN_LEGIT_RATE)
        finally:
            stop.set()
            srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
