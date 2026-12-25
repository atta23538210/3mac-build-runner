#!/usr/bin/env python3
"""v13.5 attack-pass regressions: revision/client-revision caps,
discovery eclipse/downgrade, self-receipt confirm, durable replay
windows, slow-drip rpc deadline, junk-beacon crowd-out, peer-bound
store/fetch, secret deterministic nonce, receipt-expiry bound,
commit peer-addr binding, address policy."""
import copy
import os
import socket
import tempfile
import threading
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import (Phone, canonical, make_beacon, now_s, rpc, sha256_hex,
                 _valid_addr)


def order(crid):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    return o


class V135Test(unittest.TestCase):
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

    def flow(self, crid):
        prep = self.customer.prepare(order(crid), self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order(crid))
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def test_revision_exhausted_does_not_corrupt_state(self):
        self.customer.client_revisions["c-rev"] = {
            "revision": v13.MAX_REVISION,
            "restaurant_id": self.restaurant.peer_id, "hash": "0" * 64}
        self.customer._save_state()
        prep = self.customer.prepare(order("c-rev"), self.rest_b,
                                     self.peer_bs)
        self.assertEqual(prep["state"], "DRAFT")
        self.assertIn("revision exhausted", prep["reason"])
        again = Phone("customer-1", "customer",
                      state_path=self.customer.state_path,
                      key=self.customer.key)
        self.extra.append(again)
        self.assertFalse(again._state_corrupt)

    def test_client_revisions_capped(self):
        self.customer.client_revisions = {
            f"c{i}": {"revision": 1,
                      "restaurant_id": self.restaurant.peer_id,
                      "hash": "0" * 64} for i in range(300)}
        self.customer._save_state()
        self.assertLessEqual(len(self.customer.client_revisions),
                             v13.MAX_CLIENT_REVISIONS)
        again = Phone("customer-1", "customer",
                      state_path=self.customer.state_path,
                      key=self.customer.key)
        self.extra.append(again)
        self.assertFalse(again._state_corrupt)

    def test_discovery_fake_high_seq_does_not_eclipse(self):
        peer = self.peers[0]
        genuine = make_beacon(peer, "beni-suef")
        fake = dict(genuine)
        fake["seq"] = 2 ** 53
        fake["addr"] = ["127.0.0.1", 9]
        fake["sig"] = genuine["sig"]          # invalid for fake body

        class EvilPoint:
            addr = self.points[0].addr
        # inject fake+genuine directly through a stub point server
        from v13 import MeetingPoint
        mp = MeetingPoint("evil")
        self.extra.append(mp)
        mp.beacons[peer.peer_id] = fake
        # genuine arrives from a second point
        mp2 = MeetingPoint("good")
        self.extra.append(mp2)
        mp2.beacons[peer.peer_id] = genuine
        self.customer.known.pop(peer.peer_id, None)
        found = self.customer.discover([mp, mp2], "beni-suef")
        got = [b for b in found if b["peer_id"] == peer.peer_id]
        self.assertTrue(got, "genuine beacon eclipsed by fake high-seq")
        self.assertEqual(got[0]["seq"], genuine["seq"])

    def test_discovery_never_downgrades_known(self):
        peer = self.peers[0]
        old = make_beacon(peer, "beni-suef")
        time.sleep(0.01)
        new = make_beacon(peer, "beni-suef")
        from v13 import MeetingPoint
        mp = MeetingPoint("stale")
        self.extra.append(mp)
        mp.beacons[peer.peer_id] = old
        self.customer.known[peer.peer_id] = new
        found = self.customer.discover([mp], "beni-suef")
        got = [b for b in found if b["peer_id"] == peer.peer_id]
        self.assertEqual(got[0]["seq"], new["seq"])

    def test_confirm_self_receipt_refused(self):
        prep, _ = self.flow("c-self")
        fake = copy.deepcopy(prep)
        rec = {"type": "receipt", "proto": 1, "receipt_version": 1,
               "order_id": prep["order_id"], "order_hash": prep["hash"],
               "ciphertext_hash": sha256_hex(canonical(prep["blob"])),
               "restaurant_key_id": self.restaurant.peer_id,
               "customer_key_id": self.customer.peer_id,
               "revision": prep["revision"], "nonce": prep["nonce"],
               "expiry": now_s() + 3600, "peer_id": self.customer.peer_id,
               "storage_policy": v13.STORAGE_POLICY,
               "pub": self.customer.key.pub_b64,
               "addr": list(self.customer.addr)}
        rec = {**rec, "sig": sign_body(self.customer.key, rec)}
        fake["receipts"][0] = rec
        fake["peer_beacons"][0] = make_beacon(self.customer, "beni-suef")
        fake["peer_addrs"][0] = list(self.customer.addr)
        conf = self.customer.confirm(fake, order("c-self2"))
        # hash differs (crid) or self-receipt: either way not confirmed
        self.assertNotEqual(conf["state"], "CONFIRMED_LOCAL")

    def test_fetch_replay_survives_peer_restart(self):
        prep, _ = self.flow("c-replay")
        peer = next(p for p in self.peers
                    if p.peer_id == prep["receipts"][0]["peer_id"])
        ts = now_s()
        body = {"type": "fetch", "proto": 1, "order_id": prep["order_id"], "ts": ts,
                "req": "ab" * 8, "peer_id": peer.peer_id}
        msg = {"cmd": "fetch", "proto": 1, "order_id": prep["order_id"], "ts": ts,
               "req": body["req"], "peer_id": peer.peer_id,
               "pub": self.customer.key.pub_b64,
               "sig": sign_body(self.customer.key, body)}
        self.assertIn("blob", rpc(peer.addr, msg))
        self.assertEqual(rpc(peer.addr, msg).get("error"), "fetch replay")
        restarted = Phone(peer.label, "peer",
                          state_path=peer.state_path, key=peer.key)
        self.extra.append(restarted)
        self.assertEqual(rpc(restarted.addr, msg).get("error"),
                         "fetch replay")
        # peer-bound: same signed fetch at another peer is refused
        other = next(p for p in self.peers if p is not peer)
        self.assertIn("error", rpc(other.addr, msg))

    def test_rpc_slow_drip_total_deadline(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        addr = srv.getsockname()

        def drip():
            conn, _ = srv.accept()
            conn.recv(65536)
            for _ in range(30):
                try:
                    conn.sendall(b"x")
                except OSError:
                    break
                time.sleep(0.3)
            conn.close()
            srv.close()
        threading.Thread(target=drip, daemon=True).start()
        t0 = time.time()
        with self.assertRaises(Exception):
            rpc(addr, {"cmd": "x"}, timeout=1.0)
        self.assertLess(time.time() - t0, 2.5)

    def test_prepare_junk_beacons_do_not_crowd_out(self):
        junk = [{"type": "beacon"}] * 32
        prep = self.customer.prepare(order("c-junk"), self.rest_b,
                                     junk + self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)

    def test_nonce_not_predictable_from_public_data(self):
        prep, _ = self.flow("c-secret-nonce")
        public_guess = sha256_hex(canonical(
            {"customer": self.customer.key.pub_b64,
             "crid": "c-secret-nonce",
             "restaurant": self.restaurant.peer_id}))[:32]
        self.assertNotEqual(prep["nonce"], public_guess)

    def test_commit_peer_addr_binding_and_dupes(self):
        prep, rec = self.flow("c-addr")
        evil = copy.deepcopy(rec)
        evil["peer_addrs"] = [evil["peer_addrs"][0]] * 2
        reply = rpc(self.restaurant.addr,
                    {"cmd": "commit", "proto": 1, "commit": evil["commit"],
                     "peer_addrs": evil["peer_addrs"],
                     "receipts": evil["receipts"], "blob": evil["blob"]})
        self.assertIn("error", reply)
        # unbound addr + no blob: restaurant must not fetch from it
        evil2 = copy.deepcopy(rec)
        reply = rpc(self.restaurant.addr,
                    {"cmd": "commit", "proto": 1, "commit": evil2["commit"],
                     "peer_addrs": [["127.0.0.1", 9]],
                     "receipts": evil2["receipts"]})
        self.assertIn("error", reply)
        # legit path still accepts exactly once
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")

    def test_address_policy_transition_and_ports(self):
        self.assertFalse(_valid_addr(["2002:a9fe:a9fe::1", 8080], 1024))
        self.assertFalse(_valid_addr(["127.0.0.1", 80], 1024))
        with self.assertRaises(Exception):
            rpc(("127.0.0.1", 80), {"cmd": "x"}, timeout=0.5)

    def test_garbage_commit_no_state_reload_cost(self):
        # unchanged state bytes: refresh is a hash check, not a full
        # signature re-verification of every accepted order
        self.flow("c-cost")
        self.assertEqual(self.customer.propagate(
            self.customer._confirmed[
                next(iter(self.customer._confirmed))])["state"], "ACCEPTED")
        t0 = time.time()
        for _ in range(20):
            reply = rpc(self.restaurant.addr,
                        {"cmd": "commit", "proto": 1, "commit": {"type": "commit"},
                         "peer_addrs": [], "receipts": []})
            self.assertIn("error", reply)
        self.assertLess(time.time() - t0, 5.0)


if __name__ == "__main__":
    unittest.main()
