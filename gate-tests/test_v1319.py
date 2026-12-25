#!/usr/bin/env python3
"""v13.19 audit regressions: unsigned peer_addrs reflection,
revision burn on retry, store idempotence, fair retention trim
+ duplicate-commit rehydrate, uniform store oracle.
Run: python3 -m unittest -v test_v1319"""
import copy
import os
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import Phone, rpc


def order(crid):
    o = copy.deepcopy(ORDER)
    o["client_request_id"] = crid
    return o


class V1319Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def _accepted(self, crid):
        prep = self.customer.prepare(order(crid), self.rest_b,
                                     self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order(crid))
        self.assertEqual(self.customer.propagate(rec)["state"],
                         "ACCEPTED")
        return prep, rec

    def test_unsigned_peer_addr_ignored(self):
        prep, rec = self._accepted("v1319-addr")
        reply = rpc(self.restaurant.addr,
                    {"cmd": "commit", "proto": 1,
                     "commit": rec["commit"],
                     "peer_addrs": [["127.0.0.1", 59999]],
                     "receipts": rec["receipts"]})
        self.assertTrue(reply.get("duplicate"), reply)  # addr ignored, no probe

    def test_revision_reused_same_basket(self):
        prep = self.customer.prepare(order("v1319-rev"), self.rest_b,
                                     self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rev = prep["revision"]
        # simulate cache eviction: re-prepare same basket
        self.customer._prepared_cache.clear()
        again = self.customer.prepare(order("v1319-rev"), self.rest_b,
                                      self.peer_bs)
        self.assertEqual(again["state"], "PREPARED", again)
        self.assertEqual(again["revision"], rev)

    def test_store_idempotent_no_state_rewrite(self):
        prep = self.customer.prepare(order("v1319-idem"), self.rest_b,
                                     self.peer_bs)
        peer = self.peers[0]
        msg = self.customer._store_msg(
            prep["order_id"], prep["blob"], prep["hash"],
            prep["nonce"], prep["revision"],
            self.restaurant.key.pub_b64, peer_id=peer.peer_id)
        reply = rpc(peer.addr, msg)
        self.assertIn("receipt", reply, reply)
        gen = peer._state_file_generation
        # identical re-store: receipt again, generation unchanged
        # (expiry in msg is the original; peer copy may be newer)
        reply2 = rpc(peer.addr, msg)
        self.assertIn("receipt", reply2, reply2)
        self.assertEqual(peer._state_file_generation, gen)

    def test_fair_trim_and_rehydrate(self):
        prep, rec = self._accepted("v1319-keep")
        rest = self.restaurant
        self.assertEqual(len(rest.orders_received), 1)
        # flood retention with another customer's orders
        flood = [order("flood-%d" % i)
                 for i in range(v13.MAX_ORDERS_RETAINED + 10)]
        with rest._lock:
            rest.orders_received.extend(flood)
            rest._orders_customer.extend(
                ["floodpub"] * len(flood))
            rest._trim_orders_received()
        self.assertLessEqual(len(rest.orders_received),
                             v13.MAX_ORDERS_RETAINED)
        kept = [o for o in rest.orders_received
                if o.get("client_request_id") == "v1319-keep"]
        self.assertEqual(len(kept), 1)   # flood evicted its own
        # evict manually, duplicate commit with blob rehydrates
        with rest._state_file_lock(), rest._lock:
            rest.orders_received = [
                o for o in rest.orders_received
                if o.get("client_request_id") != "v1319-keep"]
            rest._save_state()
        reply = rpc(rest.addr,
                    {"cmd": "commit", "proto": 1,
                     "commit": rec["commit"],
                     "peer_addrs": rec["peer_addrs"],
                     "receipts": rec["receipts"],
                     "blob": rec["blob"]})
        self.assertTrue(reply.get("duplicate"), reply)
        # v13.28-fix-C (R8-M8, CHANGED EXPECTATION, documented):
        # this test pinned the round-4 N-B3 rule ("the duplicate
        # reply is owed but the order must NOT come back").  That
        # rule is REVERSED by the R8-M8 fix: re-presentation now
        # rehydrates the evicted order exactly once, so an
        # ACCEPTED order always corresponds to a visible order at
        # the restaurant (no ghost accept).  The duplicate reply
        # is still owed (same ts, no fresh accept, no second
        # execution) -- only the re-queue rule changed.  See
        # test_v1323_fix_B (both N-B3 assertions updated the same
        # way by the merge).
        kept = [o for o in rest.orders_received
                if o.get("client_request_id") == "v1319-keep"]
        self.assertEqual(len(kept), 1)
        self.assertEqual(
            [o.get("client_request_id") for o in
             rest.orders_received].count("v1319-keep"), 1,
            "rehydrated order must appear exactly once")


if __name__ == "__main__":
    unittest.main()
