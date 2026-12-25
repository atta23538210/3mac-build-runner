#!/usr/bin/env python3
"""v13.20-fix1 regressions: attack round 1, vuln 1 -- a forged commit
ts reviving an expired quote (free order) / expired receipts.

The restaurant must judge freshness at ARRIVAL time, never at the
customer-signed commit["ts"]:

* (a) quote with a discount that makes the total 0, ttl=1s. The
  attacker runs the whole flow AFTER the quote expired (peers do not
  check quotes, so the blob stores fine and receipts are minted),
  then forges commit["ts"] back to the quote's issuance time and
  re-signs. v13.19 accepted it (quote judged live at the forged ts).
  Fixed code rejects it: quote liveness is anchored to the
  peer-attested receipt issuance (min receipt expiry - STORE_TTL),
  which is after the quote expired.
* (b) same shape for an expired receipt: honest prepare+confirm,
  then the receipts' expiry is moved to just after the forged commit
  ts (re-signed with the peers' keys, i.e. exactly what a peer-issued
  receipt with that expiry would look like) and the commit is
  backdated to issuance. v13.19 accepted it (receipt judged live at
  the forged ts). Fixed code rejects it: receipts must be live at
  arrival.
* (c) honest path, still accepted: commit arrives while the quote
  is live.
* (d) honest timely-confirm, still accepted (v1317): confirmed while
  the quote was live, propagated 2.5s after a 2s quote expired --
  the commit itself arrived within COMMIT_MAX_SKEW of its ts, only
  the delivery is late. The difference from (a) is WHEN the order
  was assembled (receipts minted while the quote was live), not
  when the restaurant got around to delivering it.

NOTE on (a): the receipts must be minted AFTER the quote expired.
If they were minted while it was live, the order would be the
honest timely-confirm case (d) -- the commit would be acceptable
with or without the forgery, so forging would prove nothing. The
round-1 exploit is precisely the post-expiry flow with a backdated
commit, because only the restaurant ever checks the quote.

Run: python3 -m unittest -v test_v1320_fix1
"""
import copy
import os
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, canonical, encrypt_to,
                 now_s, rpc, sha256_hex, sign_body)


def _sleep_until(t):
    while now_s() < t:
        time.sleep(0.05)


class Fix1Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))
        self.peer_by_id = {p.peer_id: p for p in self.peers}

    def tearDown(self):
        for p in self.points:
            p.stop()
        for ph in [self.restaurant, self.customer, *self.peers]:
            ph.stop()
        self.tmp.cleanup()

    def free_order(self, crid, ttl):
        """Order whose total is 0 via a restaurant-signed quote:
        subtotal 9000 (ORDER items), no fees, discount 9000."""
        items = copy.deepcopy(ORDER["items"])
        quote = self.restaurant.make_quote(
            items, self.customer.key.pub_b64,
            delivery_fee_piasters=0, discount_piasters=9000,
            ttl=ttl, address=ORDER["address"])
        self.assertEqual(quote["total_piasters"], 0)
        return {"restaurant": self.restaurant.peer_id, "items": items,
                "address": ORDER["address"],
                "client_request_id": crid,
                "total_piasters": 0, "quote": quote}, quote

    def _attack_record(self, order, crid, forged_ts):
        """Rebuild the prepare flow by hand AFTER the quote expired,
        exactly as an attacker controlling their own client can: the
        peers store any blob (they never see the quote), so receipts
        are minted post-expiry; the commit is then built with a
        backdated ts and signed with the customer key. Returns the
        forged CONFIRMED_LOCAL record."""
        cust = self.customer
        salt = cust._order_salt(crid, self.restaurant.peer_id)
        plain = canonical(cust._order_wrapper(order, salt))
        order_hash = sha256_hex(plain)
        nonce = cust._order_nonce(crid, self.restaurant.peer_id)
        revision = 1
        blob = encrypt_to(
            self.rest_b["pub"], plain,
            context=cust._blob_context(
                cust.key.pub_b64, self.rest_b["pub"], nonce, revision))
        order_id = "ord-" + nonce
        receipts, addrs = [], []
        for b in self.peer_bs[:2]:
            reply = rpc(tuple(b["addr"]), cust._store_msg(
                order_id, blob, order_hash, nonce, revision,
                self.rest_b["pub"], peer_id=b["peer_id"]),
                addr_mode="simulation")
            self.assertIn("receipt", reply, reply)
            receipts.append(reply["receipt"])
            addrs.append(list(b["addr"]))
        commit = {"type": "commit", "proto": PROTOCOL_VERSION,
                  "order_id": order_id, "hash": order_hash,
                  "nonce": nonce, "revision": revision,
                  "ciphertext_hash": sha256_hex(canonical(blob)),
                  "restaurant_key_id": self.restaurant.peer_id,
                  "receipt_peers": [r["peer_id"] for r in receipts],
                  "customer_pub": cust.key.pub_b64,
                  "ts": forged_ts,
                  "expiry": forged_ts + COMMIT_MAX_AGE}
        commit = {**commit, "sig": sign_body(cust.key, commit)}
        return {"state": "CONFIRMED_LOCAL", "commit": commit,
                "blob": blob, "receipts": receipts,
                "peer_addrs": addrs,
                "restaurant_addr": list(self.rest_b["addr"]),
                "restaurant_pub": self.rest_b["pub"]}

    def test_a_forged_ts_cannot_revive_expired_free_quote(self):
        order, quote = self.free_order("v1320-fix1-a", ttl=1)
        # 2.5s past expiry: the offer is dead.
        _sleep_until(quote["expiry"] + 2.5)
        rec = self._attack_record(order, "v1320-fix1-a",
                                  forged_ts=quote["issued"])
        result = self.customer.propagate(rec)
        self.assertNotEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_b_forged_ts_cannot_revive_expired_receipt(self):
        order, quote = self.free_order("v1320-fix1-b", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        # Expire the receipts just after the forged commit ts:
        # live at the forged ts, dead at arrival. Each re-signed
        # with its peer's key, as a peer-issued receipt would be.
        forged_ts = quote["issued"]
        for receipt in rec["receipts"]:
            receipt["expiry"] = forged_ts + 1
            peer = self.peer_by_id[receipt["peer_id"]]
            body = {k: v for k, v in receipt.items() if k != "sig"}
            receipt["sig"] = sign_body(peer.key, body)
        rec["commit"]["ts"] = forged_ts
        rec["commit"]["expiry"] = forged_ts + COMMIT_MAX_AGE
        body = {k: v for k, v in rec["commit"].items() if k != "sig"}
        rec["commit"]["sig"] = sign_body(self.customer.key, body)
        _sleep_until(forged_ts + 3.5)
        result = self.customer.propagate(rec)
        self.assertNotEqual(result["state"], "ACCEPTED", result)
        # race-fix-clock 2026-12-25: refusal unified to
        # "commit refused" (H2 oracle closure); stale "bad receipt".
        self.assertEqual(result.get("reason"), "commit refused", result)
        self.assertEqual(len(self.restaurant.orders_received), 0)

    def test_c_honest_commit_while_quote_live_accepted(self):
        order, quote = self.free_order("v1320-fix1-c", ttl=900)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)
        self.assertEqual(
            self.restaurant.orders_received[0]["total_piasters"], 0)

    def test_d_timely_confirm_accepted_after_quote_expiry(self):
        # v1317 timely-confirm, with a total-0 quote: confirmed while
        # live, propagated 2.5s after a 2s quote expired. The commit
        # arrived within COMMIT_MAX_SKEW of its ts; only delivery is
        # late, and the receipts prove assembly while live.
        order, quote = self.free_order("v1320-fix1-d", ttl=2)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        time.sleep(2.5)  # restaurant "offline" past expiry, as in v1317
        result = self.customer.propagate(rec)
        self.assertEqual(result["state"], "ACCEPTED", result)
        self.assertEqual(len(self.restaurant.orders_received), 1)


if __name__ == "__main__":
    unittest.main()
