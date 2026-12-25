#!/usr/bin/env python3
"""v13.15 state/races/chaos regressions.

Save-failure reconciliation, mutation-during-save detection, bounded
pools, accept-loop survival, slow-drip deadline, stop rechecks,
superseded-basket confirm, confirmed-evidence eviction, path aliasing.
Localhost simulation only.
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
from v13 import MeetingPoint, Phone, canonical, now_s, rpc, sign_body


def order(crid, **kw):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    o.update(kw)
    return o


class StateRacesChaos(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.extra = []

    def tearDown(self):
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

    def test_save_failure_after_replace_reconciles_on_refresh(self):
        # Tombstone write fails AFTER the atomic state replace: the
        # durable stored copy must become visible on next refresh,
        # not stay hidden behind the unchanged-hash fast path while
        # memory holds the rolled-back view.
        target = self.peers[0]
        orig = target._write_tombstone
        armed = [True]

        def flaky(**kw):
            if armed[0]:
                armed[0] = False
                raise OSError("simulated tombstone failure")
            return orig(**kw)

        target._write_tombstone = flaky
        try:
            prep = self.customer.prepare(
                order("v1315-savefail"), self.rest_b, self.peer_bs)
        finally:
            target._write_tombstone = orig
        self.assertEqual(prep["state"], "PREPARED", prep)
        self.assertEqual(target.stored, {})   # rolled back in memory
        with target._state_file_lock(), target._lock:
            self.assertTrue(target._refresh_state())
        self.assertIn(prep["order_id"], target.stored)
        self.assertFalse(target._state_corrupt)

    def test_state_mutation_during_save_refused_before_write(self):
        state = os.path.join(self.tmp.name, "solo.json")
        ph = Phone("solo", "peer", state_path=state)
        self.extra.append(ph)
        orig_canonical = v13.canonical
        calls = [0]

        def mutating(obj, budget_nodes=100000):
            out = orig_canonical(obj, budget_nodes=budget_nodes)
            if budget_nodes == v13.STATE_CANONICAL_BUDGET:
                calls[0] += 1
                if calls[0] == 2:
                    ph.client_revisions["evil"] = {
                        "revision": 1, "restaurant_id": "0" * 32,
                        "hash": "0" * 64}
            return out

        v13.canonical = mutating
        try:
            with ph._state_file_lock(), ph._lock:
                with self.assertRaises(OSError):
                    ph._save_state()
        finally:
            v13.canonical = orig_canonical
        self.assertFalse(os.path.exists(state))   # nothing written
        self.assertFalse(ph._state_corrupt)

    def test_slow_drip_connection_hits_total_deadline(self):
        sock = socket.create_connection(self.customer.addr, timeout=5)
        try:
            sock.settimeout(6)
            started = time.monotonic()
            closed = False
            for _ in range(8):
                try:
                    sock.sendall(b"x")     # never a newline
                    if sock.recv(1024) == b"":
                        closed = True
                        break
                except OSError:
                    closed = True
                    break
                time.sleep(0.8)
            elapsed = time.monotonic() - started
            self.assertTrue(closed, "slow-drip slot never released")
            self.assertLess(elapsed, 5.5)
        finally:
            sock.close()

    def test_thread_start_failure_does_not_kill_accept_loop(self):
        orig_start = threading.Thread.start
        armed = [True]

        def flaky_start(thread):
            if armed[0]:
                armed[0] = False
                raise RuntimeError("simulated thread exhaustion")
            return orig_start(thread)

        threading.Thread.start = flaky_start
        try:
            sock = socket.create_connection(self.customer.addr,
                                            timeout=5)
            sock.sendall(canonical(
                {"cmd": "challenge", "proto": v13.PROTOCOL_VERSION,
                 "challenge": "abcdefgh"}) + b"\n")
            sock.settimeout(3)
            try:
                sock.recv(4096)
            except OSError:
                pass
            sock.close()
            time.sleep(0.5)
        finally:
            threading.Thread.start = orig_start
        server = self.customer.server
        self.assertTrue(server.alive)
        self.assertEqual(server._conns, set())
        self.assertEqual(server._per_ip, {})
        self.assertEqual(server._sem._value, v13.MAX_CONN)
        # accept loop still serving afterwards
        reply = rpc(self.customer.addr,
                    {"cmd": "challenge", "proto": v13.PROTOCOL_VERSION,
                     "challenge": "abcdefgh"})
        self.assertIn("sig", reply)

    def test_stop_during_fetch_verify_returns_no_blob(self):
        prep = self.customer.prepare(
            order("v1315-stopfetch"), self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        peer = next(p for p in self.peers
                    if p.peer_id == prep["receipts"][0]["peer_id"])
        ts, req = now_s(), "ab" * 16
        body = {"type": "fetch", "proto": v13.PROTOCOL_VERSION,
                "order_id": prep["order_id"], "ts": ts, "req": req,
                "peer_id": peer.peer_id}
        msg = {"cmd": "fetch", "proto": v13.PROTOCOL_VERSION,
               "order_id": prep["order_id"], "ts": ts, "req": req,
               "peer_id": peer.peer_id, "pub": self.customer.key.pub_b64,
               "sig": sign_body(self.customer.key, body)}
        orig_verify = v13.verify_body

        def stopping_verify(pub, b, sig, **kw):
            result = orig_verify(pub, b, sig, **kw)
            peer.stop()
            return result

        v13.verify_body = stopping_verify
        try:
            reply = peer._fetch(msg)
        finally:
            v13.verify_body = orig_verify
        self.assertNotIn("blob", reply)
        self.assertFalse(peer.server.alive)

    def test_superseded_basket_cannot_confirm(self):
        o1 = order("v1315-edit")
        prep1 = self.customer.prepare(o1, self.rest_b, self.peer_bs)
        self.assertEqual(prep1["state"], "PREPARED", prep1)
        o2 = order("v1315-edit",
                   items=[{"name": "koshari", "qty": 3,
                           "price_piasters": 4500}],
                   total_piasters=13500)
        prep2 = self.customer.prepare(o2, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        stale = self.customer.confirm(prep1, o1)
        self.assertEqual(stale["state"], "DRAFT", stale)
        self.assertIn("superseded", stale["reason"])
        rec = self.customer.confirm(prep2, o2)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received, [o2])

    def test_confirmed_evidence_never_silently_evicted_no_outbox(self):
        # Fresh world whose customer has NO durable outbox: the
        # in-memory confirmed cache is the only dedupe evidence.
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=None)
        saved = v13.MAX_CONFIRMED_CACHE
        v13.MAX_CONFIRMED_CACHE = 2
        try:
            recs = []
            for i in range(2):
                o = order(f"v1315-cap-{i}")
                prep = self.customer.prepare(
                    o, self.rest_b, self.peer_bs)
                rec = self.customer.confirm(prep, o)
                self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
                recs.append((o, prep, rec))
            o3 = order("v1315-cap-3")
            prep3 = self.customer.prepare(o3, self.rest_b, self.peer_bs)
            third = self.customer.confirm(prep3, o3)
            self.assertEqual(third["state"], "DRAFT", third)
            self.assertIn("fail closed", third["reason"])
            # first evidence intact: same basket re-confirms as prior,
            # different basket under its crid still conflicts
            o, prep, rec = recs[0]
            again = self.customer.confirm(prep, o)
            self.assertEqual(again["commit"]["nonce"],
                             rec["commit"]["nonce"])
            changed = order("v1315-cap-0", address="elsewhere")
            prep_changed = self.customer.prepare(
                changed, self.rest_b, self.peer_bs)
            self.assertEqual(prep_changed["state"], "DRAFT",
                             prep_changed)
        finally:
            v13.MAX_CONFIRMED_CACHE = saved

    def test_durable_path_aliasing_rejected(self):
        d = self.tmp.name
        with self.assertRaises(ValueError):
            Phone("x", "customer",
                  outbox_path=os.path.join(d, "outbox.seen"))
        with self.assertRaises(ValueError):
            Phone("x", "customer",
                  state_path=os.path.join(d, "s.json"),
                  outbox_path=os.path.join(d, "s.json.lock"))
        with self.assertRaises(ValueError):
            Phone("x", "customer",
                  state_path=os.path.join(d, "s.json"),
                  outbox_path=os.path.join(d, "s.json.seen"))
        real = os.path.join(d, "real")
        os.mkdir(real)
        link = os.path.join(d, "link")
        os.symlink(real, link)
        with self.assertRaises(ValueError):
            Phone("x", "customer",
                  state_path=os.path.join(real, "s.json"),
                  outbox_path=os.path.join(link, "s.json"))

    def test_file_lock_symlink_alias_reentrant(self):
        real = os.path.join(self.tmp.name, "real2")
        os.mkdir(real)
        link = os.path.join(self.tmp.name, "link2")
        os.symlink(real, link)
        done = []

        def nested():
            with v13._file_lock(os.path.join(real, "f.lock"),
                                os.O_RDWR) as fh1:
                with v13._file_lock(os.path.join(link, "f.lock"),
                                    os.O_RDWR) as fh2:
                    done.append(fh1 is fh2)

        t = threading.Thread(target=nested, daemon=True)
        t.start()
        t.join(timeout=5)
        self.assertFalse(t.is_alive(), "symlink alias self-deadlocked")
        self.assertEqual(done, [True])

    def test_twin_instance_different_outbox_cannot_confirm_other_basket(self):
        o1 = order("v1315-twin")
        prep = self.customer.prepare(o1, self.rest_b, self.peer_bs)
        rec = self.customer.confirm(prep, o1)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        twin_outbox = os.path.join(self.tmp.name, "twin-outbox.jsonl")
        fd = os.open(twin_outbox, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        twin = Phone("customer-twin", "customer",
                     key=self.customer.key,
                     state_path=self.customer.state_path,
                     outbox_path=twin_outbox)
        self.extra.append(twin)
        changed = order("v1315-twin", address="elsewhere")
        prep_changed = twin.prepare(changed, self.rest_b,
                                    self.peer_bs)
        self.assertEqual(prep_changed["state"], "DRAFT", prep_changed)
        self.assertIn("nonce conflict", prep_changed["reason"])
        # Same basket: prepare may heal, but twin must not mint a
        # second local confirmation without the original record.
        prep_same = twin.prepare(o1, self.rest_b, self.peer_bs)
        self.assertEqual(prep_same["state"], "PREPARED", prep_same)
        again = twin.confirm(prep_same, o1)
        self.assertEqual(again["state"], "DRAFT", again)
        self.assertIn("already confirmed elsewhere", again["reason"])

    def test_confirm_after_stop_writes_nothing(self):
        o = order("v1315-stopconfirm")
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        self.customer.stop()
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "DRAFT", rec)
        self.assertIn("phone stopped", rec["reason"])
        # prepare's prior check may create the empty outbox file;
        # confirm-after-stop must append no record to it
        self.assertEqual(os.path.getsize(self.outbox), 0)

    def test_oversized_seen_journal_compacts_instead_of_bricking(self):
        state = os.path.join(self.tmp.name, "journal.json")
        key = v13.KeyPair()
        ph = Phone("journal", "peer", state_path=state, key=key)
        self.extra.append(ph)
        seen_key = (self.customer.key.pub_b64, "ab" * 16, "ord-x")
        ph._seen_fetch[seen_key] = now_s()
        with open(state + ".seen", "wb") as fh:
            fh.write(b"x" * (v13.MAX_SEEN_JOURNAL_BYTES + 1))
        proof_key = (self.customer.key.pub_b64, "cd" * 16, "ord-y")
        ph._persist_seen("proof", proof_key, now_s())
        self.assertLess(os.path.getsize(state + ".seen"),
                        v13.MAX_SEEN_JOURNAL_BYTES)
        ph2 = Phone("journal2", "peer", state_path=state, key=key)
        self.extra.append(ph2)
        self.assertFalse(ph2._state_corrupt)
        self.assertIn(seen_key, ph2._seen_fetch)
        self.assertIn(proof_key, ph2._seen_proof)

    def test_missing_state_still_loads_seen_journal(self):
        state = os.path.join(self.tmp.name, "missing.json")
        key = v13.KeyPair()
        ph = Phone("missing", "peer", state_path=state, key=key)
        self.extra.append(ph)
        seen_key = (self.customer.key.pub_b64, "ef" * 16, "ord-z")
        ph._persist_seen("fetch", seen_key, now_s())
        ph.stop()
        for suffix in ("", ".lock"):
            try:
                os.unlink(state + suffix)
            except OSError:
                pass
        ph2 = Phone("missing2", "peer", state_path=state, key=key)
        self.extra.append(ph2)
        self.assertFalse(ph2._state_corrupt)
        self.assertIn(seen_key, ph2._seen_fetch)

    def test_failed_save_restores_capped_revisions(self):
        state = os.path.join(self.tmp.name, "cap.json")
        ph = Phone("cap", "customer", state_path=state)
        self.extra.append(ph)
        for i in range(v13.MAX_CLIENT_REVISIONS + 1):
            ph.client_revisions[f"k{i:03d}"] = {
                "revision": 1, "restaurant_id": "0" * 32,
                "hash": "0" * 64}
        orig_canonical = v13.canonical

        def boom(obj, budget_nodes=100000):
            if budget_nodes == v13.STATE_CANONICAL_BUDGET:
                raise ValueError("simulated serialization failure")
            return orig_canonical(obj, budget_nodes=budget_nodes)

        v13.canonical = boom
        try:
            with ph._state_file_lock(), ph._lock:
                with self.assertRaises(ValueError):
                    ph._save_state()
        finally:
            v13.canonical = orig_canonical
        self.assertIn("k000", ph.client_revisions)
        self.assertEqual(len(ph.client_revisions),
                         v13.MAX_CLIENT_REVISIONS + 1)
        self.assertEqual(ph._state_generation, 0)

    def test_pool_queue_bounded_rejection(self):
        slots = v13._POOL_SLOTS[id(v13._HEAL_POOL)]
        acquired = 0
        try:
            while slots.acquire(blocking=False):
                acquired += 1
            self.assertGreater(acquired, 0)
            self.assertIsNone(
                v13._pool_submit(v13._HEAL_POOL, lambda: 1))
        finally:
            for _ in range(acquired):
                slots.release()
        fut = v13._pool_submit(v13._HEAL_POOL, lambda: 41 + 1)
        self.assertEqual(fut.result(timeout=5), 42)


if __name__ == "__main__":
    unittest.main(verbosity=2)
