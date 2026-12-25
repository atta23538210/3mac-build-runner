#!/usr/bin/env python3
"""v13.29 fix-C regressions: attack round 9, state/time/offer family.

* R9-M3 (MEDIUM, residual narrowed): two colluding peers revive an
  expired quote by backdating store_ts.  v13.28 set the arrival
  gate at 120s; the round-8 report claimed "E=120 refused" while
  the exact-E round-9 probe measured E=120 accepted / E=121
  refused -- the reports measured different E's (the round-8 scan
  jumped E+60 from a prepare that took ~1s, so nominal E=120 was
  a true gap of ~121).  Definition pinned here and in the code:
  arrival - quote.expiry <= GRACE accepts, > GRACE refuses.
  v13.29 narrows the grace 120 -> 100 (the +100s honest control
  still accepts at the boundary; the honest envelope is ~63s).
  Residual, stated honestly: quotes expired up to 100s ago can
  still be revived by two colluding peers; full closure still
  needs a signed device registry (same open decision as R5-M2
  variant B).
* R9-L7 (LOW): the restaurant's OWN clock jumping >7d forward
  during an accept, then returning + restart, bricked the phone
  (corrupt=True, orders=0) because the state shape bounds
  (max_seen_ts / beacon_seq / stored expiry, all now + 7d)
  rejected the MAC-authenticated jumped values.  Fix: the shape
  bounds now use the 365-day clock-jump repair horizon; the
  in-memory high-water mark is still clamped to now + CLOCK_SKEW
  at load, so no decision moves forward.  Absurd marks (now +
  10**9 s) still fail closed.
* R9-L10 (LOW): at the instant the clock catches up with a batch
  of future-dated seen entries, the journal fold rejoined them
  all into the live window at once (100 at T0 + 100 at T0+601 ->
  201 live vs the 128 per-key cap), and the trim raised -> the
  phone read corrupt=True for up to 300s (T0+301..T0+600, fetch
  "not stored", self-healing only at T0+601).  Fix: the journal
  load demotes excess live entries back to quarantine (smallest
  ts first) before trimming, so a fold can never read as
  corruption; a full window still answers "fetch replay window
  full" explicitly instead of serving, and replay of a
  quarantined req still answers "fetch replay".
* R9-I10 (INFO, outbox): a malformed outbox line turned away by
  the full quarantine file vanished silently.  Fix: every drop
  is counted + recorded (digest, reason) and exposed by
  outbox_quarantine_status(); the legit record still loads.
* R9-I10 (INFO, seed 4097): a 4097-entry future-dated seeded
  journal corrupted at its fold (live 4097 > 4096 cap).  Fixed by
  the same demote step; unreachable live after the L4 fix, but
  now loads healthy instead of bricking.

Run: PYTHONDONTWRITEBYTECODE=1 python3 -u -m unittest -v test_v1329_fix_C
"""
import copy
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, Phone, KeyPair,
                 canonical, now_s, rpc, sha256_hex, sign_body,
                 _subkey)

REAL_NOW = v13.now_s


class World(unittest.TestCase):
    def setUp(self):
        self._real_now_s = v13.now_s
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.peer_by_id = {p.peer_id: p for p in self.peers}
        self.extra = []
        self.rest2 = None

    def tearDown(self):
        v13.now_s = self._real_now_s
        for p in self.points:
            try:
                p.stop()
            except Exception:
                pass
        phones = [self.restaurant, self.customer, *self.peers,
                  *self.extra]
        if self.rest2 is not None:
            phones.append(self.rest2)
        for ph in phones:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def _jump(self, seconds):
        v13.now_s = lambda: REAL_NOW() + seconds

    def _reannounce(self):
        """Fresh beacons at the current (possibly jumped) clock:
        setUp beacons expire after BEACON_MAX_TTL."""
        for ph in [self.restaurant, *self.peers]:
            ph.announce(self.points, "beni-suef")
        beacons = self.customer.discover(self.points, "beni-suef")
        self.rest_b = next(
            b for b in beacons if b["role"] == "restaurant")
        self.peer_bs = [b for b in beacons if b["role"] == "peer"]
        return self.rest_b, self.peer_bs

    def _set_clock(self, t):
        v13.now_s = lambda: t

    def _restart(self, phone):
        label, role, key = phone.label, phone.role, phone.key
        state, outbox = phone.state_path, phone.outbox_path
        phone.stop()
        new = Phone(label, role, outbox_path=outbox, state_path=state,
                    key=key)
        self.extra.append(new)
        if phone is self.restaurant:
            self.restaurant = new
        elif phone is self.customer:
            self.customer = new
        else:
            self.peers = [new if p is phone else p for p in self.peers]
        return new

    def _quoted_order(self, crid, ttl=60, discount=1000):
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=2500, discount_piasters=discount,
            ttl=ttl, address=ORDER["address"])
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": quote["total_piasters"],
                "quote": quote}, quote

    def _prepared_quoted(self, crid, **kw):
        o, quote = self._quoted_order(crid, **kw)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return o, quote, rec

    def _full_flow(self, crid):
        o = copy.deepcopy(ORDER)
        o["client_request_id"] = crid
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        done = self.customer.propagate(rec)
        return o, prep, rec, done

    def _resign(self, rec, now, store_ts):
        """Colluding re-sign: fresh commit ts=now, both receipts
        re-signed with store_ts (the round-9 probe's attack)."""
        commit = {k: v for k, v in rec["commit"].items() if k != "sig"}
        commit["ts"] = now
        commit["expiry"] = now + COMMIT_MAX_AGE
        commit = {**commit, "sig": sign_body(self.customer.key, commit)}
        receipts = []
        for r in rec["receipts"]:
            body = {k: v for k, v in r.items() if k != "sig"}
            body["store_ts"] = store_ts
            body["expiry"] = store_ts + 3600
            receipts.append(
                {**body, "sig": sign_body(
                    self.peer_by_id[r["peer_id"]].key, body)})
        return commit, receipts

    def _deliver(self, rec, commit=None, receipts=None):
        msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
               "commit": commit or rec["commit"],
               "peer_addrs": rec["peer_addrs"],
               "receipts": receipts or rec["receipts"],
               "blob": rec["blob"]}
        return rpc(tuple(self.rest_b["addr"]), msg, timeout=7.0,
                   addr_mode="simulation")

    def _attack_at_exact_E(self, E, crid):
        """Exact-E revival (round-9 probe definition): prepare live,
        then deliver at arrival = quote.expiry + E exactly."""
        o, quote, rec = self._prepared_quoted(crid)
        qexp = quote["expiry"]
        now = qexp + E
        self._set_clock(now)
        commit, receipts = self._resign(rec, now, store_ts=qexp)
        reply = self._deliver(rec, commit=commit, receipts=receipts)
        return "accept" in reply, reply, o


# ---------------------------------------------------------------- M3
class M3RevivalGrace100(World):
    def test_p3_exact_boundary_100_accepts(self):
        """Pinned definition, upper side: arrival - expiry == 100
        ACCEPTS at the quoted (discounted) price."""
        acc, _, o = self._attack_at_exact_E(100, "c29-m3-e100")
        print("\n[M3-E100 accepted=%s orders=%d]"
              % (acc, len(self.restaurant.orders_received)), flush=True)
        self.assertTrue(acc)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertEqual(
            self.restaurant.orders_received[0]["total_piasters"],
            o["total_piasters"])

    def test_p3_exact_boundary_101_refuses(self):
        """Pinned definition, lower side: arrival - expiry == 101
        refuses 'commit expired', no order, no discount."""
        acc, reply, _o = self._attack_at_exact_E(101, "c29-m3-e101")
        print("\n[M3-E101 accepted=%s reply=%s orders=%d]"
              % (acc, reply.get("error"),
                 len(self.restaurant.orders_received)), flush=True)
        self.assertFalse(acc)
        self.assertEqual(reply.get("error"), "commit expired", reply)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_p3_harvest_119_now_refused(self):
        """Round-9 harvest, now dead: 5 distinct quotes delivered
        at E=119 -> 0/5 (was 5/5 under the 120 gate)."""
        recs = []
        for i in range(5):
            o, quote, rec = self._prepared_quoted("c29-m3-h%d" % i)
            recs.append((o, rec))
        now = recs[0][0]["quote"]["expiry"] + 119
        self._set_clock(now)
        ok = 0
        for o, rec in recs:
            commit, receipts = self._resign(
                rec, now, store_ts=o["quote"]["expiry"])
            ok += "accept" in self._deliver(
                rec, commit=commit, receipts=receipts)
        print("\n[M3-harvest-E119 accepted=%d/5 orders=%d]"
              % (ok, len(self.restaurant.orders_received)), flush=True)
        self.assertEqual(ok, 0)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_p3_honest_control_jump_100_accepts(self):
        """Honest control (round-8 control D): jump +100s, quote
        expired 40s ago, genuine receipts, fresh commit -> ACCEPTED."""
        o, quote, rec = self._prepared_quoted("c29-m3-ctrl")
        self._jump(100)
        jumped = v13.now_s()
        commit = dict(rec["commit"])
        commit["ts"] = jumped
        commit["expiry"] = jumped + COMMIT_MAX_AGE
        commit.pop("sig", None)
        commit["sig"] = sign_body(self.customer.key, commit)
        reply = self._deliver(rec, commit=commit)
        print("\n[M3-ctrl-D reply=%s orders=%d]"
              % (reply.get("error", "ACCEPTED"),
                 len(self.restaurant.orders_received)), flush=True)
        self.assertIn("accept", reply, reply)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_p3_no_quote_order_unaffected(self):
        """Orders without a signed quote skip the expiry gate and
        still accept fresh."""
        _o, _p, _r, done = self._full_flow("c29-m3-noquote")
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)


# ---------------------------------------------------------------- L7
class L7ClockJumpRepair(World):
    def test_p7_jump_8d_restart_heals_orders_intact(self):
        """Round-9 probe C: accept at clock+8d, clock returns,
        restart -> corrupt=False, the jumped order survives, and a
        fresh legit commit accepts (was: corrupt=True, orders=0,
        'corrupt state: fail closed')."""
        self._jump(8 * 86400)
        self._reannounce()
        _o, _p, rec, done = self._full_flow("c29-l7-jump")
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        v13.now_s = REAL_NOW
        rest2 = self._restart(self.restaurant)
        self.rest2 = rest2
        print("\n[L7-8d after-restart corrupt=%s orders=%d max_seen-T0=%s]"
              % (rest2._state_corrupt, len(rest2.orders_received),
                 rest2._max_seen_ts - REAL_NOW()), flush=True)
        self.assertFalse(rest2._state_corrupt)
        self.assertEqual(len(rest2.orders_received), 1)
        # in-memory mark repaired to ~now (clamped), not the jump
        self.assertLessEqual(rest2._max_seen_ts - REAL_NOW(), 300)
        # fresh legit flow works on the healed phone
        self._reannounce()
        _o2, _p2, rec2, done2 = self._full_flow("c29-l7-after")
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        self.assertEqual(len(self.restaurant.orders_received), 2)

    def test_p7_jump_sweep_604801_and_8d_load_clean(self):
        """Boundary sweep (probe D): J=604801 (first corrupt under
        the old 7d bound) and then J=8d both restart clean now,
        orders intact (two jump/return/restart cycles, one world)."""
        for J, crid in ((604801, "c29-l7-sweep1"),
                        (8 * 86400, "c29-l7-sweep2")):
            self._jump(J)
            self._reannounce()
            _o, _p, _r, done = self._full_flow(crid)
            self.assertEqual(done["state"], "ACCEPTED", done)
            v13.now_s = REAL_NOW
            rest2 = self._restart(self.restaurant)
            self.rest2 = rest2
            self.assertFalse(rest2._state_corrupt)
            self._reannounce()
        self.assertEqual(len(self.restaurant.orders_received), 2)

    def test_p7_absurd_max_seen_still_fails_closed(self):
        """Guard: the repair horizon is bounded, not unbounded --
        a re-MACed state with max_seen = now + 10**9 s still fails
        closed (same poison test as v13.18 / v13.27)."""
        ph = Phone("peer-x", "peer",
                   state_path=os.path.join(self.tmp.name, "absurd.json"),
                   key=self.customer.key)
        self.extra.append(ph)
        with ph._state_file_lock(), ph._lock:
            ph._save_state()
        ph.stop()
        with open(ph.state_path, "rb") as fh:
            data = json.loads(fh.read())
        data.pop("mac", None)
        data["max_seen_ts"] = now_s() + 10 ** 9
        data["mac"] = hmac.new(
            _subkey(self.customer.key.priv, "state-mac-v2"),
            b"3mac-state-v2|" + canonical(data),
            hashlib.sha256).hexdigest()
        with open(ph.state_path, "wb") as fh:
            fh.write(canonical(data))
        revived = Phone("peer-x", "peer", state_path=ph.state_path,
                        key=self.customer.key)
        self.extra.append(revived)
        self.assertTrue(revived._state_corrupt)

    def test_p7_external_commit_skew_still_bounded(self):
        """External poisoning still bounded (probe B): commit ts
        now+31 refused, max_seen does not advance past now+30."""
        o, quote, rec = self._prepared_quoted("c29-l7-ext")
        commit, _receipts = self._resign(rec, now_s() + 31,
                                         store_ts=now_s())
        # resign() also re-signs receipts with a fresh store_ts;
        # the commit-ts skew alone must refuse it.
        reply = self._deliver(rec, commit=commit)
        self.assertNotIn("accept", reply, reply)
        self.assertLessEqual(self.restaurant._max_seen_ts, now_s() + 30)


# ---------------------------------------------------------------- L10
class L10FoldCorrupt(World):
    def _fetch(self, peer, ts, req=None):
        req = req or secrets.token_hex(16)
        body = {"type": "fetch", "proto": PROTOCOL_VERSION,
                "order_id": self._oid, "ts": ts, "req": req,
                "peer_id": peer.peer_id}
        msg = {"cmd": "fetch", "proto": PROTOCOL_VERSION,
               "order_id": self._oid, "ts": ts, "req": req,
               "peer_id": peer.peer_id, "pub": self.customer.key.pub_b64,
               "sig": sign_body(self.customer.key, body)}
        peer._fetch_rate.clear()
        return peer._handle(msg)

    def _fill_seen(self, peer, ts, n):
        ok = 0
        for _ in range(n):
            ok += "blob" in self._fetch(peer, ts)
        return ok

    def test_p10_fold_window_never_corrupt(self):
        """Round-9 probe 1b: 100 fetches at T0 + 100 at T0+601,
        clock returns, restart.  At T0+301..T0+600 the phone must
        NOT go corrupt (was corrupt=True, fetch 'not stored', up
        to 300s); a fetch there answers the stored blob or the
        explicit 'fetch replay window full', and at T0+601 it
        serves the blob again.  A restart inside the window also
        stays clean with the stored blob intact."""
        t0 = REAL_NOW()
        self._set_clock(t0)
        _o, _p, rec = self._prepared_quoted("c29-l10-fold")
        peer = self.peers[0]
        self._oid = rec["commit"]["order_id"]
        peer._seen_fetch.clear()
        self.assertEqual(self._fill_seen(peer, t0, 100), 100)
        self._set_clock(t0 + 601)
        self.assertEqual(self._fill_seen(peer, t0 + 601, 100), 100)
        self._set_clock(t0)
        peer = self._restart(peer)
        self.assertFalse(peer._state_corrupt)
        first_req = secrets.token_hex(16)
        for dt in (300, 301, 450, 600):
            self._set_clock(t0 + dt)
            r = self._fetch(peer, t0 + dt)
            print("\n[L10-fold T0+%d reply=%s corrupt=%s live=%d quar=%d]"
                  % (dt, r.get("error", "BLOB"), peer._state_corrupt,
                     len(peer._seen_fetch),
                     len(peer._seen_fetch_quarantined)), flush=True)
            self.assertFalse(peer._state_corrupt)
            # never the old silent failure: blob, or the explicit
            # window-full state (the per-key window is genuinely
            # full here -- 128 live entries for this pub)
            self.assertIn(r.get("error", "BLOB"),
                          ("BLOB", "fetch replay window full"), r)
        self._set_clock(t0 + 601)
        r = self._fetch(peer, t0 + 601)
        self.assertIn("blob", r, r)
        self.assertFalse(peer._state_corrupt)
        # restart inside the former corrupt window stays clean
        self._set_clock(t0 + 450)
        peer = self._restart(peer)
        self.assertFalse(peer._state_corrupt)
        self.assertEqual(len(peer.stored), 1)

    def test_p10_quarantined_replay_still_refused(self):
        """A replayed quarantined req still answers 'fetch replay'
        after the fold fix (the demote keeps entries visible to
        the replay check)."""
        t0 = REAL_NOW()
        self._set_clock(t0)
        _o, _p, rec = self._prepared_quoted("c29-l10-replay")
        peer = self.peers[0]
        self._oid = rec["commit"]["order_id"]
        first_req = secrets.token_hex(16)
        r = self._fetch(peer, t0, first_req)
        self.assertIn("blob", r, r)
        self._set_clock(t0 + 900)
        self.assertEqual(self._fill_seen(peer, t0 + 900, 10), 10)
        self._set_clock(t0)
        peer = self._restart(peer)
        self.assertFalse(peer._state_corrupt)
        r = self._fetch(peer, t0, first_req)
        self.assertEqual(r.get("error"), "fetch replay", r)

    def test_p10_per_key_128_cap_unchanged(self):
        """The 128 per-key cap itself is untouched: 128 fetches at
        a +900 jump serve, the 129th is refused explicitly."""
        t0 = REAL_NOW()
        self._set_clock(t0)
        _o, _p, rec = self._prepared_quoted("c29-l10-cap")
        peer = self.peers[0]
        self._oid = rec["commit"]["order_id"]
        self._set_clock(t0 + 900)
        ok = self._fill_seen(peer, t0 + 900, 128)
        self.assertEqual(ok, 128)
        r = self._fetch(peer, t0 + 900)
        self.assertEqual(r.get("error"), "fetch replay window full", r)
        self.assertEqual(len(peer._seen_fetch), 128)

    def test_p10_seeded_4097_fold_loads_healthy(self):
        """Round-9 probe 3: a 4097-entry future-dated seeded
        journal (MACed with the peer key) loads healthy at T0
        (quarantined), folds healthy at T0+601 (was corrupt=True,
        live 0), and ages out cleanly at T0+1501."""
        import hashlib as _hl
        t0 = REAL_NOW()
        self._set_clock(t0)
        peer = self.peers[0]
        state, key = peer.state_path, peer.key
        peer._save_state()
        peer.stop()
        self.peers.remove(peer)
        pubs = [KeyPair().pub_b64 for _ in range(33)]
        lines = []
        for i in range(4097):
            req = _hl.sha256(("req-%d" % i).encode()).hexdigest()[:32]
            lines.append(["fetch", pubs[i // 128], req, "ord-seeded",
                          t0 + 900])
        tmp = Phone("tmp-mac", "peer", key=key)
        self.extra.append(tmp)
        try:
            raw = b"".join(
                canonical(e + [tmp._seen_journal_mac(e)]) + b"\n"
                for e in lines)
        finally:
            tmp.stop()
        with open(state + ".seen", "wb") as fh:
            fh.write(raw)
        os.chmod(state + ".seen", 0o600)
        p2 = Phone("peer-0", "peer", state_path=state, key=key)
        self.extra.append(p2)
        print("\n[L10-seed T0 corrupt=%s live=%d quar=%d]"
              % (p2._state_corrupt, len(p2._seen_fetch),
                 len(p2._seen_fetch_quarantined)), flush=True)
        self.assertFalse(p2._state_corrupt)
        self.assertEqual(len(p2._seen_fetch_quarantined), 4096)
        p2.stop()
        self._set_clock(t0 + 601)
        p3 = Phone("peer-0", "peer", state_path=state, key=key)
        self.extra.append(p3)
        print("\n[L10-seed T0+601 corrupt=%s live=%d quar=%d]"
              % (p3._state_corrupt, len(p3._seen_fetch),
                 len(p3._seen_fetch_quarantined)), flush=True)
        self.assertFalse(p3._state_corrupt)
        self.assertLessEqual(len(p3._seen_fetch), 4096)
        p3.stop()
        self._set_clock(t0 + 1501)
        p4 = Phone("peer-0", "peer", state_path=state, key=key)
        self.extra.append(p4)
        self.assertFalse(p4._state_corrupt)
        self.assertEqual(len(p4._seen_fetch), 0)
        p4.stop()


# ---------------------------------------------------------------- I10
class I10OutboxDropExplicit(World):
    def test_p10_outbox_drop_counted_and_legit_intact(self):
        """Round-9 probe 4, scaled cap: fill the quarantine, then
        a new malformed line is turned away -- now COUNTED with
        its digest + reason (was silent: size 8117->8117, no
        trace), while the legit outbox record still loads 1/1."""
        saved = v13.MAX_QUARANTINE_BYTES
        v13.MAX_QUARANTINE_BYTES = 8192
        try:
            _o, _p, rec = self._prepared_quoted("c29-i10-drop")
            cust = self.customer
            qpath = cust.outbox_path + ".quarantine"
            for i in range(200):
                cust._quarantine_outbox_line(
                    "malformed-%d-" % i + "x" * 200)
            size1 = os.path.getsize(qpath) if os.path.exists(qpath) \
                else 0
            # the fill itself already turned lines away -- those
            # drops are counted too; the NEW line must add exactly
            # one more, with reason quarantine-full
            base = cust.outbox_quarantine_status()["dropped"]
            self.assertGreaterEqual(base, 1)
            cust._quarantine_outbox_line(
                "malformed-NEW-evidence-" + "y" * 200)
            size2 = os.path.getsize(qpath) if os.path.exists(qpath) \
                else 0
            status = cust.outbox_quarantine_status()
            print("\n[I10-drop size=%d->%d dropped=%d->%d last=%s "
                  "legit=%d]" % (size1, size2, base, status["dropped"],
                                 status["last_drops"],
                                 len(cust.load_outbox())), flush=True)
            self.assertEqual(size1, size2)
            self.assertEqual(status["dropped"], base + 1)
            self.assertEqual(status["last_drops"][-1][1],
                             "quarantine-full")
            self.assertEqual(len(cust.load_outbox()), 1)
            self.assertFalse(cust._state_corrupt)
            # a duplicate of an already-kept line is dedupe, not a
            # drop: the counter must not move for it
            before = cust.outbox_quarantine_status()["dropped"]
            cust._quarantine_outbox_line("malformed-0-" + "x" * 200)
            self.assertEqual(
                cust.outbox_quarantine_status()["dropped"], before)
        finally:
            v13.MAX_QUARANTINE_BYTES = saved

    def test_p10_outbox_drop_zero_when_room(self):
        """Control: with room in the quarantine, a malformed line
        is kept and the drop counter stays 0."""
        _o, _p, rec = self._prepared_quoted("c29-i10-room")
        cust = self.customer
        cust._quarantine_outbox_line("malformed-once-" + "z" * 50)
        status = cust.outbox_quarantine_status()
        self.assertEqual(status["dropped"], 0)
        self.assertEqual(status["last_drops"], [])
        self.assertEqual(len(cust.load_outbox()), 1)


if __name__ == "__main__":
    unittest.main()
