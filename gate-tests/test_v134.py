#!/usr/bin/env python3
"""v13.4 checklist regressions: proof replay/rate, private creation,
fail-closed recovery, prepared-cache validity, bounded reads/appends,
beacon-seq locking."""
import copy
import json
import os
import stat
import tempfile
import threading
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import Phone, canonical, make_beacon, now_s, rpc


def order(crid):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    return o


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


class V134Test(unittest.TestCase):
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

    def proof_req(self, peer, receipt, req):
        ts = now_s()
        body = {"type": "receipt_proof_req", "proto": 1,
                "order_id": receipt["order_id"],
                "challenge": "b" * 32, "ts": ts, "req": req,
                "peer_id": peer.peer_id}
        return rpc(peer.addr,
                   {"cmd": "receipt_proof", "proto": 1,
                    "order_id": receipt["order_id"],
                    "challenge": "b" * 32, "ts": ts, "req": req,
                    "peer_id": peer.peer_id,
                    "pub": self.customer.key.pub_b64,
                    "sig": sign_body(self.customer.key, body)})

    def test_proof_replay_window_and_rate_are_separate_and_closed(self):
        prep = self.customer.prepare(order("v134-proof"), self.rest_b,
                                     self.peer_bs)
        receipt = prep["receipts"][0]
        peer = next(p for p in self.peers
                    if p.peer_id == receipt["peer_id"])
        old = (v13.PROOF_RATE_BURST, v13.PROOF_RATE_PER_SEC,
               v13.MAX_SEEN_PROOF_PER_KEY)
        try:
            v13.PROOF_RATE_BURST = 2
            v13.PROOF_RATE_PER_SEC = 0.0
            v13.MAX_SEEN_PROOF_PER_KEY = 10
            self.assertEqual(
                self.proof_req(peer, receipt, "1" * 16).get("type"),
                "receipt_proof")
            self.assertEqual(
                self.proof_req(peer, receipt, "1" * 16).get("error"),
                "receipt proof replay")
            self.assertEqual(
                self.proof_req(peer, receipt, "2" * 16).get("type"),
                "receipt_proof")
            # third fresh proof: rate-limited, and its req is not burned
            self.assertEqual(
                self.proof_req(peer, receipt, "3" * 16).get("error"),
                "not stored")  # uniform oracle
            self.assertNotIn(
                (self.customer.key.pub_b64, "3" * 16,
                 receipt["order_id"]), peer._seen_proof)
            # fetch replay window is separate: fetch still succeeds
            got = self.customer._signed_fetch(peer.addr,
                                              receipt["order_id"],
                                              peer_id=peer.peer_id)
            self.assertEqual(got.get("hash"), prep["hash"])
            # full per-key replay window fails closed, never evicts
            v13.PROOF_RATE_BURST = 100
            peer._proof_rate.clear()
            v13.MAX_SEEN_PROOF_PER_KEY = 2
            self.assertEqual(
                self.proof_req(peer, receipt, "4" * 16).get("error"),
                "receipt proof replay window full")
            self.assertEqual(
                self.proof_req(peer, receipt, "1" * 16).get("error"),
                "receipt proof replay")
        finally:
            (v13.PROOF_RATE_BURST, v13.PROOF_RATE_PER_SEC,
             v13.MAX_SEEN_PROOF_PER_KEY) = old

    def test_private_creation_dir_0700_files_0600_no_symlinks(self):
        base = os.path.join(self.tmp.name, "nested", "private")
        state = os.path.join(base, "peer.json")
        outbox = os.path.join(base, "outbox.jsonl")
        old_umask = os.umask(0)
        try:
            peer = Phone("private-peer", "peer", state_path=state,
                         outbox_path=outbox)
            self.extra.append(peer)
            with peer._state_file_lock(), peer._lock:
                peer._save_state()
            # confirm path creates outbox through the same boundary
            prep = self.customer.prepare(order("v134-private"),
                                         self.rest_b, self.peer_bs)
            cust = Phone("private-cust", "customer",
                         outbox_path=outbox, key=self.customer.key)
            self.extra.append(cust)
            self.assertEqual(cust.confirm(prep, order("v134-private"))
                             ["state"], "CONFIRMED_LOCAL")
        finally:
            os.umask(old_umask)
        self.assertEqual(mode(base), 0o700)
        self.assertEqual(mode(os.path.dirname(base)), 0o700)
        for path in (state, state + ".lock", outbox):
            self.assertEqual(mode(path), 0o600, path)
        # loose existing parent is tightened; symlinked state refused
        loose = os.path.join(self.tmp.name, "loose-dir")
        os.mkdir(loose)
        os.chmod(loose, 0o777)
        phone = Phone("loose-dir-peer", "peer",
                      state_path=os.path.join(loose, "s.json"))
        self.extra.append(phone)
        self.assertEqual(mode(loose), 0o700)
        target = os.path.join(self.tmp.name, "target.json")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("{}")
        link = os.path.join(self.tmp.name, "link-state.json")
        os.symlink(target, link)
        linked = Phone("linked", "peer", state_path=link)
        self.extra.append(linked)
        self.assertTrue(linked._state_corrupt)
        with self.assertRaises(OSError):
            v13._read_bounded(link, 1024)
        out_link = os.path.join(self.tmp.name, "link-outbox.jsonl")
        os.symlink(target, out_link)
        cust2 = Phone("linked-cust", "customer", outbox_path=out_link)
        self.extra.append(cust2)
        with self.assertRaises(OSError):
            cust2.load_outbox()

    def test_fail_closed_then_recovery_and_missing_state(self):
        prep = self.customer.prepare(order("v134-recover"), self.rest_b,
                                     self.peer_bs)
        state = os.path.join(self.tmp.name, "recover-peer.json")
        with open(state, "w", encoding="utf-8") as fh:
            fh.write("corrupt")
        peer = Phone("recover-peer", "peer", state_path=state)
        self.extra.append(peer)
        msg = self.customer._store_msg(
            prep["order_id"], prep["blob"], prep["hash"], prep["nonce"],
            prep["revision"], self.restaurant.key.pub_b64,
            peer_id=peer.peer_id)
        self.assertEqual(rpc(peer.addr, msg).get("error"),
                         "corrupt state: fail closed")
        with open(state, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "corrupt")  # never overwritten
        # operator repair: same process recovers on next refresh.
        # v13.18: repair must be a MACed generation>=1 state; a
        # bare "{}" is unauthenticated injection, not repair.
        import hashlib as _hl
        import hmac as _hm
        body = {"state_version": 1, "generation": 1}
        body["mac"] = _hm.new(
            v13._subkey(peer.key.priv, "state-mac-v2"),
            b"3mac-state-v2|" + v13.canonical(body),
            _hl.sha256).hexdigest()
        with open(state, "wb") as fh:
            fh.write(v13.canonical(body))
        peer._write_tombstone(
            generation=1,
            state_hash=v13.sha256_hex(v13.canonical(body)))
        reply = rpc(peer.addr, msg)
        self.assertIn("receipt", reply, reply)
        self.assertFalse(peer._state_corrupt)
        # disappearance of a seen durable file is corruption, and
        # restoring it recovers again
        with open(state, encoding="utf-8") as fh:
            saved = fh.read()
        os.unlink(state)
        self.assertEqual(rpc(peer.addr, msg).get("error"),
                         "corrupt state: fail closed")
        with open(state, "w", encoding="utf-8") as fh:
            fh.write(saved)
        self.assertIn("receipt", rpc(peer.addr, msg))

    def test_prepared_cache_validity_mutation_and_reproof(self):
        o = order("v134-cache")
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        # caller mutation of the returned record cannot poison cache
        prep["receipts"][0]["order_hash"] = "0" * 64
        again = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(again["state"], "PREPARED", again)
        self.assertEqual(again["revision"], prep["revision"])
        # malformed cache entry: evicted and re-prepared, no crash
        self.customer._prepared_cache["v134-cache"] = {"state": "PREPARED"}
        reprep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(reprep["state"], "PREPARED", reprep)
        self.assertEqual(reprep["revision"], again["revision"])  # v13.19 same-basket reuse
        # durably delete one cached peer copy: cache hit must re-prove,
        # fail, and re-prepare at a newer revision instead of trusting
        # the old signatures
        receipt = reprep["receipts"][0]
        victim = next(p for p in self.peers
                      if p.peer_id == receipt["peer_id"])
        with victim._state_file_lock(), victim._lock:
            victim.stored.pop(receipt["order_id"], None)
            victim._save_state()
        healed = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(healed["state"], "PREPARED", healed)
        self.assertEqual(healed["revision"], reprep["revision"])  # v13.19 reuse
        rec = self.customer.confirm(healed, o)
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_bounded_reads_and_exact_append_caps(self):
        # fstat size gate: oversized private file refused before load
        big = os.path.join(self.tmp.name, "big.bin")
        with open(big, "wb") as fh:
            fh.write(b"x" * 2048)
        with self.assertRaises(ValueError):
            v13._read_bounded(big, 1024)
        self.assertEqual(len(v13._read_bounded(big, 2048)), 2048)
        # outbox append: exact cap, no growth past it, honest DRAFT
        prep = self.customer.prepare(order("v134-bounded"), self.rest_b,
                                     self.peer_bs)
        old = v13.MAX_OUTBOX_BYTES
        try:
            v13.MAX_OUTBOX_BYTES = 64
            rec = self.customer.confirm(prep, order("v134-bounded"))
            self.assertEqual(rec["state"], "DRAFT", rec)
            self.assertIn("too large", rec["reason"])
            self.assertLessEqual(os.path.getsize(self.outbox), 64)
        finally:
            v13.MAX_OUTBOX_BYTES = old
        # quarantine append: exact cap
        cust = Phone("q-cust", "customer",
                     outbox_path=os.path.join(self.tmp.name, "q.jsonl"))
        self.extra.append(cust)
        old = v13.MAX_QUARANTINE_BYTES
        try:
            v13.MAX_QUARANTINE_BYTES = 128
            cust._quarantine_outbox_line("x" * 500)
            qpath = cust.outbox_path + ".quarantine"
            size = os.path.getsize(qpath) if os.path.exists(qpath) else 0
            self.assertLessEqual(size, 128)
        finally:
            v13.MAX_QUARANTINE_BYTES = old

    def test_beacon_seq_locked_persisted_and_fail_closed(self):
        peer = self.peers[0]
        seqs, errors = [], []

        def announce():
            try:
                seqs.append(make_beacon(peer, "beni-suef")["seq"])
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [threading.Thread(target=announce) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(set(seqs)), 16)
        with open(peer.state_path, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["beacon_seq"], max(seqs))
        # restart with same key/state: sequence never regresses
        revived = Phone(peer.label, "peer", state_path=peer.state_path,
                        key=peer.key)
        self.extra.append(revived)
        self.assertGreater(make_beacon(revived, "beni-suef")["seq"],
                           max(seqs))
        # corrupt state: no beacon is issued at all
        bad_state = os.path.join(self.tmp.name, "bad-beacon.json")
        with open(bad_state, "w", encoding="utf-8") as fh:
            fh.write("corrupt")
        bad = Phone("bad-beacon", "peer", state_path=bad_state)
        self.extra.append(bad)
        with self.assertRaises(OSError):
            make_beacon(bad, "beni-suef")


if __name__ == "__main__":
    unittest.main(verbosity=2)
