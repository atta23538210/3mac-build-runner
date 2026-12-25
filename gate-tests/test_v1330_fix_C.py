#!/usr/bin/env python3
"""v13.30 fix-C regression (attack round 10 M8, on the v13.29
gate-8 base: v13.py 13,629 lines, md5 e829a845...).

M8 (seen quarantine blocks honest fetch): after a +1h forward
clock jump in which one pub fills its 128-entry per-key fetch
window, the clock returns and the phone reloads -- the 128
entries land in quarantine (ts > now + CLOCK_SKEW).  On the base,
_fetch counted live + quarantined toward the fullness check, so
an honest fetch for the SAME pub on the SAME peer was refused
"fetch replay window full" until T0+1501s (Muse attack-10 M8),
even though no replay was possible.  Fixed: the fullness check
counts only entries within one replay window of now
(_seen_near_count, ts <= now + 2*CLOCK_SKEW); the exact-key
replay check still consults the FULL live + quarantined sets,
so replay protection for the quarantined ids is unchanged, and
the load cap is still enforced at load by
_trim_quarantine_to_cap.

Run: python3 -m unittest -v test_v1330_fix_C
"""
import copy
import os
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, Phone, make_world
from v13 import PROTOCOL_VERSION, KeyPair, sign_body

REAL_NOW = v13.now_s


class FakeClock:
    def __init__(self, off):
        self.off = off
        self.real = v13.now_s

    def __enter__(self):
        real = self.real
        v13.now_s = lambda: real() + self.off
        return self

    def __exit__(self, *a):
        v13.now_s = self.real
        return False


def _fetch_msg(customer, peer, order_id, req, ts):
    body = {"type": "fetch", "proto": PROTOCOL_VERSION,
            "order_id": order_id, "ts": ts, "req": req,
            "peer_id": peer.peer_id}
    return {"cmd": "fetch", "proto": PROTOCOL_VERSION,
            "order_id": order_id, "ts": ts, "req": req,
            "pub": customer.key.pub_b64,
            "sig": sign_body(customer.key, body),
            "peer_id": peer.peer_id}


class Fix30CTest(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
        v13.now_s = self._real_now_s
        for ph in self.points:
            try:
                ph.stop()
            except Exception:
                pass
        for ph in [self.restaurant, self.customer, *self.peers,
                   *self.extra]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def test_m8_honest_fetch_same_peer_after_1h_jump(self):
        """M8: +3600s jump fills the pub's 128-entry window on
        peers[0]; clock returns, phone reloads (entries now
        quarantined); an honest fetch for a FRESH order on the
        SAME peer must return its blob immediately.  On the base
        it was refused "fetch replay window full" until T0+1501s.
        An exact replay of a jumped fetch must STILL be refused
        ("fetch replay") -- quarantine replay protection intact."""
        # Prepare + confirm UNDER the jumped clock (as in Muse's
        # angle): a record prepared before the jump has expired
        # receipts by +3600s and cannot be fetched at all.
        peer = self.peers[0]
        with FakeClock(3600):
            # Beacons discovered at normal time are expired under
            # the jumped clock: re-announce + re-discover first.
            for ph in [self.restaurant, *self.peers]:
                ph.announce(self.points, "beni-suef")
            beacons = self.customer.discover(self.points, "beni-suef")
            rest_b = next(b for b in beacons
                          if b["role"] == "restaurant")
            peer_bs = [b for b in beacons if b["role"] == "peer"]
            o = copy.deepcopy(ORDER)
            o["client_request_id"] = "fix30c-m8-1"
            prep = self.customer.prepare(o, rest_b, peer_bs)
            self.assertEqual(prep["state"], "PREPARED", prep)
            rec = self.customer.confirm(prep, o)
            self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        order_id = rec["commit"]["order_id"]
        n_ok = 0
        with FakeClock(3600):
            for i in range(128):
                m = _fetch_msg(self.customer, peer, order_id,
                               "%032x" % i, v13.now_s())
                last = peer._fetch(m)
                if "blob" in last:
                    n_ok += 1
                time.sleep(0.5)
        print("\n[fix30c jump fetches ok=%d/128 last=%s]"
              % (n_ok, str(last)[:60]), flush=True)
        # 127, not 128: confirm's fetch-back already recorded 1
        # entry for this pub on this peer under the jumped clock,
        # so the per-key window (128) fills at 127 loop fetches;
        # the 128th is refused "window full" (same shape as the
        # round-8 L4 test).
        self.assertEqual(n_ok, 127)
        self.assertEqual(last.get("error"),
                         "fetch replay window full")
        peer._save_state()
        sp, pk = peer.state_path, peer.key
        peer.stop()
        rev = Phone("fix30c-m8-rev", "peer", state_path=sp, key=pk)
        self.extra.append(rev)
        self.assertFalse(rev._state_corrupt)
        print("\n[fix30c reload quarantined=%d live=%d]"
              % (len(rev._seen_fetch_quarantined),
                 len(rev._seen_fetch)), flush=True)
        # Honest fetch, SAME peer, immediately after the clock
        # returns (base: "fetch replay window full"): a FRESH req
        # for the FIRST order -- that record IS stored on this
        # peer (fetched 127 times above), so the only question is
        # the window.  (A fresh order's receipt peers need not
        # include this peer, which would answer "not stored"
        # instead -- a different question.)
        m2 = _fetch_msg(self.customer, rev, order_id,
                        "%032x" % 777, v13.now_s())
        r2 = rev._fetch(m2)
        print("\n[fix30c honest same-peer fetch: %s]"
              % ("blob" if "blob" in r2 else r2), flush=True)
        self.assertIn("blob", r2, r2)
        # Exact replay of a jumped fetch is still refused.
        m3 = _fetch_msg(self.customer, rev, order_id,
                        "%032x" % 0, v13.now_s())
        r3 = rev._fetch(m3)
        self.assertEqual(r3.get("error"), "fetch replay", r3)

    def test_near_count_excludes_far_future(self):
        """_seen_near_count unit check: far-future entries (a
        full window ahead) do not count; near entries do."""
        pub = KeyPair().pub_b64
        now = REAL_NOW()
        window = {(pub, "%032x" % 1, "ord-1"): now,
                  (pub, "%032x" % 2, "ord-2"): now + 3600}
        qwindow = {(pub, "%032x" % 3, "ord-3"): now + 3600}
        own, total = Phone._seen_near_count(window, qwindow, pub, now)
        self.assertEqual((own, total), (1, 1))
        own2, _ = Phone._seen_near_count(window, qwindow, pub,
                                         now + 3600)
        self.assertEqual(own2, 3)


if __name__ == "__main__":
    unittest.main()
