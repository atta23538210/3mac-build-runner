#!/usr/bin/env python3
"""v13.3 regression tests: receipt proof challenge, 0600 file perms,
fail-closed corrupt state, prepared-cache need, bounded file reads,
address-policy note."""
import copy
import os
import stat
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import Phone, _valid_addr, canonical, now_s, rpc


def order(crid=None, **kw):
    o = copy.deepcopy(ORDER)
    if crid:
        o["client_request_id"] = crid
    o.update(kw)
    return o


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


class V133Test(unittest.TestCase):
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

    def flow(self, o, need=2):
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs,
                                     need=need)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def proof_req(self, peer, receipt, signer=None, req="a" * 16,
                  challenge="b" * 32):
        signer = signer or self.customer
        ts = now_s()
        body = {"type": "receipt_proof_req", "proto": 1,
                "order_id": receipt["order_id"], "challenge": challenge,
                "ts": ts, "req": req, "peer_id": peer.peer_id}
        return rpc(peer.addr,
                   {"cmd": "receipt_proof", "proto": 1,
                    "order_id": receipt["order_id"],
                    "challenge": challenge, "ts": ts, "req": req,
                    "peer_id": peer.peer_id,
                    "pub": signer.key.pub_b64,
                    "sig": sign_body(signer.key, body)})

    def test_receipt_proof_challenge_replay_and_deleted_copy(self):
        prep, _ = self.flow(order("v133-proof"))
        receipt = prep["receipts"][0]
        peer = next(p for p in self.peers
                    if p.peer_id == receipt["peer_id"])
        # fresh proof verifies through the customer helper
        self.assertTrue(self.customer._prove_receipt(peer.addr, receipt))
        # one-time req: replaying the same signed proof request fails
        first = self.proof_req(peer, receipt)
        self.assertEqual(first.get("type"), "receipt_proof", first)
        self.assertEqual(first["challenge"], "b" * 32)
        self.assertEqual(first["ciphertext_hash"],
                         receipt["ciphertext_hash"])
        replay = self.proof_req(peer, receipt)
        self.assertEqual(replay.get("error"), "receipt proof replay")
        # a stranger key cannot elicit a proof
        stranger = Phone("stranger", "customer")
        self.extra.append(stranger)
        denied = self.proof_req(peer, receipt, signer=stranger,
                                req="c" * 16)
        # v13.11: uniform with the not-stored case (no existence oracle)
        self.assertEqual(denied.get("error"), "not stored")
        # copy durably deleted after receipt: fresh proof must fail
        # (memory-only deletion is not deletion; state refresh restores)
        with peer._state_file_lock(), peer._lock:
            peer.stored.pop(receipt["order_id"], None)
            peer._save_state()
        self.assertFalse(self.customer._prove_receipt(peer.addr, receipt))
        gone = self.proof_req(peer, receipt, req="d" * 16)
        self.assertEqual(gone.get("error"), "not stored")

    def test_prepare_excludes_peer_deleted_before_proof(self):
        victim = self.peers[0]
        original_fetch = self.customer._signed_fetch

        def fetch_then_delete(addr, order_id, timeout=2.0, **kwargs):
            got = original_fetch(addr, order_id, timeout=timeout, **kwargs)
            if list(addr) == list(victim.addr):
                with victim._state_file_lock(), victim._lock:
                    victim.stored.pop(order_id, None)
                    victim._save_state()
            return got

        self.customer._signed_fetch = fetch_then_delete
        try:
            prep = self.customer.prepare(order("v133-proof-race"),
                                         self.rest_b, self.peer_bs)
        finally:
            self.customer._signed_fetch = original_fetch
        self.assertEqual(prep["state"], "PREPARED", prep)
        self.assertNotIn(victim.peer_id,
                         {r["peer_id"] for r in prep["receipts"]})

    def test_state_outbox_lock_files_are_0600(self):
        old_umask = os.umask(0)
        try:
            self.flow(order("v133-perms"))
        finally:
            os.umask(old_umask)
        paths = [self.outbox, self.customer.state_path,
                 self.restaurant.state_path]
        paths += [p.state_path for p in self.peers]
        paths += [p + ".lock" for p in paths[1:] if os.path.exists(
            p + ".lock")]
        self.assertGreaterEqual(len(paths), 8)
        for path in paths:
            self.assertEqual(mode(path), 0o600, path)
        # pre-existing loose files are tightened on load
        loose_state = os.path.join(self.tmp.name, "loose-state.json")
        with open(loose_state, "w", encoding="utf-8") as fh:
            fh.write("{}")
        os.chmod(loose_state, 0o644)
        phone = Phone("loose", "peer", state_path=loose_state)
        self.extra.append(phone)
        self.assertEqual(mode(loose_state), 0o600)
        loose_outbox = os.path.join(self.tmp.name, "loose-outbox.jsonl")
        with open(loose_outbox, "w", encoding="utf-8") as fh:
            fh.write("not json\n")
        os.chmod(loose_outbox, 0o644)
        cust = Phone("loose-cust", "customer", outbox_path=loose_outbox)
        self.extra.append(cust)
        self.assertEqual(cust.load_outbox(), [])
        self.assertEqual(mode(loose_outbox), 0o600)
        self.assertEqual(mode(loose_outbox + ".quarantine"), 0o600)

    def test_corrupt_state_fails_closed_everywhere(self):
        # peer: corrupt state -> no receipt, file never overwritten
        peer_state = os.path.join(self.tmp.name, "corrupt-peer.json")
        with open(peer_state, "w", encoding="utf-8") as fh:
            fh.write("not json at all")
        peer = Phone("corrupt-peer", "peer", state_path=peer_state)
        self.extra.append(peer)
        self.assertTrue(peer._state_corrupt)
        prep, rec = self.flow(order("v133-corrupt"))
        msg = self.customer._store_msg(
            prep["order_id"], prep["blob"], prep["hash"], prep["nonce"],
            prep["revision"], self.restaurant.key.pub_b64,
            peer_id=peer.peer_id)
        self.assertEqual(rpc(peer.addr, msg).get("error"),
                         "corrupt state: fail closed")
        with open(peer_state, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "not json at all")
        # restaurant: wrongly-typed state -> commit refused, no order
        rest_state = os.path.join(self.tmp.name, "corrupt-rest.json")
        with open(rest_state, "w", encoding="utf-8") as fh:
            fh.write('{"accepted": []}')
        rest = Phone("restaurant-1", "restaurant", state_path=rest_state,
                     key=self.restaurant.key)
        self.extra.append(rest)
        self.assertTrue(rest._state_corrupt)
        reply = rpc(rest.addr, {"cmd": "commit", "proto": 1, "commit": rec["commit"],
                                "peer_addrs": rec["peer_addrs"],
                                "receipts": rec["receipts"],
                                "blob": rec["blob"]})
        self.assertEqual(reply.get("error"), "corrupt state: fail closed")
        self.assertEqual(rest.orders_received, [])
        # customer: corrupt state -> prepare is an honest DRAFT
        cust_state = os.path.join(self.tmp.name, "corrupt-cust.json")
        with open(cust_state, "w", encoding="utf-8") as fh:
            fh.write("[1,2,3]")
        cust = Phone("corrupt-cust", "customer", state_path=cust_state,
                     outbox_path=os.path.join(self.tmp.name, "c.jsonl"))
        self.extra.append(cust)
        draft = cust.prepare(order("v133-corrupt-cust"), self.rest_b,
                             self.peer_bs)
        self.assertEqual(draft["state"], "DRAFT", draft)
        self.assertIn("corrupt state", draft["reason"])

    def test_prepared_cache_respects_need(self):
        o = order("v133-need")
        prep2 = self.customer.prepare(o, self.rest_b, self.peer_bs,
                                      need=2)
        self.assertEqual(len(prep2["receipts"]), 2, prep2)
        # asking for more must re-prepare, not return the 2-receipt cache
        prep3 = self.customer.prepare(o, self.rest_b, self.peer_bs,
                                      need=3)
        self.assertEqual(prep3["state"], "PREPARED", prep3)
        self.assertEqual(len(prep3["receipts"]), 3, prep3)
        self.assertEqual(prep3["need"], 3)
        # asking for fewer may reuse the stronger cached prepare
        again = self.customer.prepare(o, self.rest_b, self.peer_bs,
                                      need=2)
        self.assertGreaterEqual(len(again["receipts"]), 2)
        # confirm refuses a prepared record trimmed below its need
        trimmed = {**prep3, "receipts": prep3["receipts"][:2],
                   "peer_beacons": prep3["peer_beacons"][:2],
                   "peer_addrs": prep3["peer_addrs"][:2]}
        self.assertEqual(self.customer.confirm(trimmed, o)["state"],
                         "DRAFT")
        rec = self.customer.confirm(prep3, o)
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_bounded_file_reads(self):
        # oversized state file: corrupt/fail-closed, not loaded
        big_state = os.path.join(self.tmp.name, "big-state.json")
        with open(big_state, "w", encoding="utf-8") as fh:
            fh.write('{"beacon_seq": 1, "pad": "' + "x" * 5000 + '"}')
        old = v13.MAX_STATE_BYTES
        try:
            v13.MAX_STATE_BYTES = 1024
            phone = Phone("big", "peer", state_path=big_state)
            self.extra.append(phone)
            self.assertTrue(phone._state_corrupt)
        finally:
            v13.MAX_STATE_BYTES = old
        # oversized outbox: load raises, prepare fails closed as DRAFT
        self.flow(order("v133-bounded"))
        old = v13.MAX_OUTBOX_BYTES
        try:
            v13.MAX_OUTBOX_BYTES = 16
            with self.assertRaises(ValueError):
                self.customer.load_outbox()
            draft = self.customer.prepare(order("v133-bounded-2"),
                                          self.rest_b, self.peer_bs)
            self.assertEqual(draft["state"], "DRAFT", draft)
            self.assertIn("fail closed", draft["reason"])
        finally:
            v13.MAX_OUTBOX_BYTES = old
        self.assertEqual(len(self.customer.load_outbox()), 1)
        # overlong outbox line: quarantined as bounded prefix only
        cust = Phone("long-line", "customer",
                     outbox_path=os.path.join(self.tmp.name, "long.jsonl"))
        self.extra.append(cust)
        with open(cust.outbox_path, "w", encoding="utf-8") as fh:
            fh.write("x" * (v13.MAX_MSG + 5000) + "\n")
        self.assertEqual(cust.load_outbox(), [])
        qsize = os.path.getsize(cust.outbox_path + ".quarantine")
        self.assertLessEqual(qsize, v13.MAX_MSG + 1024)
        # quarantine itself is capped
        old = v13.MAX_QUARANTINE_BYTES
        try:
            v13.MAX_QUARANTINE_BYTES = 16
            before = os.path.getsize(cust.outbox_path + ".quarantine")
            cust._quarantine_outbox_line("another bad line")
            self.assertEqual(
                os.path.getsize(cust.outbox_path + ".quarantine"), before)
        finally:
            v13.MAX_QUARANTINE_BYTES = old

    def test_address_policy_note(self):
        doc = _valid_addr.__doc__
        self.assertIn("NOT a production SSRF policy", doc)
        self.assertIn("private", doc)
        # prototype policy itself: loopback/private allowed for the
        # simulation, link-local/metadata and low phone ports refused
        self.assertTrue(_valid_addr(["127.0.0.1", 8080], min_port=1024))
        self.assertTrue(_valid_addr(["192.168.1.5", 8080], min_port=1024))
        self.assertFalse(_valid_addr(["169.254.169.254", 8080],
                                     min_port=1024))
        self.assertFalse(_valid_addr(["127.0.0.1", 22], min_port=1024))
        with open(os.path.join(os.path.dirname(__file__), "README.md"),
                  encoding="utf-8") as fh:
            self.assertIn("Address policy", fh.read())


if __name__ == "__main__":
    unittest.main(verbosity=2)
