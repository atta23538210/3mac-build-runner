#!/usr/bin/env python3
"""v13.2 regression tests: durable store across instances, revision
supersede, commit clock policy, announcement verification, fake host
diversity, dead-beacon batching, rate/connection limits."""
import copy
import hashlib
import json
import os
import socket
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import sign_body
from v13 import (KeyPair, MeetingPoint, Phone, _Server, _b64e, _host_group,
                 beacon_ok, canonical, encrypt_to, make_beacon, now_s, rpc)


def order(crid=None, **kw):
    o = copy.deepcopy(ORDER)
    if crid:
        o["client_request_id"] = crid
    o.update(kw)
    return o


class V132Test(unittest.TestCase):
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

    def flow(self, o):
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return prep, rec

    def test_store_cross_instance_reload_no_clobber(self):
        # two Phone objects/processes sharing one peer state file:
        # the second writer must merge, not clobber, the first store
        peer = self.peers[0]
        twin = Phone("peer-twin", "peer", key=peer.key,
                     state_path=peer.state_path)
        self.extra.append(twin)
        for target, nonce in ((peer, "a" * 32), (twin, "b" * 32)):
            blob = encrypt_to(
                self.restaurant.key.pub_b64, b"{}",
                context=self.customer._blob_context(
                    self.customer.key.pub_b64,
                    self.restaurant.key.pub_b64, nonce, 1))
            msg = self.customer._store_msg(
                "ord-" + nonce, blob, "c" * 64, nonce, 1,
                self.restaurant.key.pub_b64, peer_id=target.peer_id)
            self.assertIn("receipt", rpc(target.addr, msg))
        with open(peer.state_path, encoding="utf-8") as fh:
            stored = json.load(fh)["stored"]
        self.assertEqual(set(stored), {"ord-" + "a" * 32,
                                       "ord-" + "b" * 32})
        fresh = Phone("peer-fresh", "peer", key=peer.key,
                      state_path=peer.state_path)
        self.extra.append(fresh)
        self.assertEqual(set(fresh.stored), set(stored))

    def test_revision_supersedes_draft_but_not_confirmed(self):
        o1 = order("v132-edit")
        prep1 = self.customer.prepare(o1, self.rest_b, self.peer_bs)
        self.assertEqual(prep1["state"], "PREPARED", prep1)
        # cart edited before confirm: newer signed revision supersedes
        o2 = order("v132-edit",
                   items=[{"name": "koshari", "qty": 3,
                           "price_piasters": 4500}],
                   total_piasters=13500)
        prep2 = self.customer.prepare(o2, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        self.assertEqual(prep2["nonce"], prep1["nonce"])
        self.assertEqual(prep2["revision"], prep1["revision"] + 1)
        rec = self.customer.confirm(prep2, o2)
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(self.restaurant.orders_received, [o2])
        # after confirm, re-preparing the old basket must not replace
        # the confirmed order's peer copies or create a second order
        prep3 = self.customer.prepare(o1, self.rest_b, self.peer_bs)
        self.assertEqual(prep3["state"], "DRAFT", prep3)
        self.assertIn("already confirmed", prep3["reason"])
        self.assertEqual(self.customer.confirm(prep1, o1)["state"],
                         "DRAFT")
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_commit_future_skew_and_nonpositive_lifetime_rejected(self):
        _, rec = self.flow(order("v132-clock"))
        for ts, expiry in ((now_s() + 120, now_s() + 120 + 86400),
                           (now_s() - 10, now_s() - 10),
                           (now_s() - 10, now_s() - 20)):
            commit = {**rec["commit"], "ts": ts, "expiry": expiry}
            body = {k: v for k, v in commit.items() if k != "sig"}
            commit["sig"] = sign_body(self.customer.key, body)
            reply = rpc(self.restaurant.addr,
                        {"cmd": "commit", "proto": 1, "commit": commit,
                         "peer_addrs": rec["peer_addrs"],
                         "receipts": rec["receipts"], "blob": rec["blob"]})
            self.assertEqual(reply.get("error"), "commit expired", reply)
        self.assertEqual(self.restaurant.orders_received, [])
        self.assertEqual(self.customer.propagate(rec)["state"], "ACCEPTED")
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_announcement_id_curve_signature_verified(self):
        point = MeetingPoint("v132-announce")
        self.extra.append(point)
        peer = self.peers[0]
        good = make_beacon(peer, "beni-suef")
        self.assertTrue(beacon_ok(good))
        self.assertTrue(rpc(point.addr, {"cmd": "announce", "proto": 1,
                                         "beacon": good}).get("ok"))

        def resigned(**changes):
            body = {k: v for k, v in good.items() if k != "sig"}
            body.update(changes)
            return {**body, "sig": sign_body(peer.key, body)}

        bad_id = resigned(peer_id="0" * 32)      # id != key fingerprint
        off_curve_pub = _b64e(b"\x04" + (1).to_bytes(32, "big")
                              + (1).to_bytes(32, "big"))
        off_curve = resigned(
            pub=off_curve_pub,
            peer_id=hashlib.sha256(off_curve_pub.encode())
            .hexdigest()[:32])
        forged = {**good, "sig": KeyPair().sign(canonical(
            {k: v for k, v in good.items() if k != "sig"}))}
        expired = resigned(issued=now_s() - 7200, expiry=now_s() - 3600)
        for bad in (bad_id, off_curve, forged, expired):
            self.assertFalse(beacon_ok(bad), bad)
            reply = rpc(point.addr, {"cmd": "announce", "proto": 1, "beacon": bad})
            self.assertEqual(reply.get("error"), "bad beacon", reply)
        self.assertEqual(set(point.beacons), {peer.peer_id})
        # discovery and prepare likewise never surface/use them
        found = self.customer.discover([point], "beni-suef")
        found_ids = {b["peer_id"] for b in found}
        self.assertIn(peer.peer_id, found_ids)
        self.assertNotIn("0" * 32, found_ids)
        self.assertNotIn(off_curve["peer_id"], found_ids)
        prep = self.customer.prepare(order("v132-bad-peers"), self.rest_b,
                                     [bad_id, off_curve, forged, expired])
        self.assertEqual(prep["state"], "DRAFT", prep)
        self.assertEqual(prep["receipts"], [])

    def test_fake_host_diversity_normalized_and_strict_probe(self):
        # loopback aliases and mapped forms are one host, not many
        self.assertEqual(_host_group(["127.0.0.1", 5001]),
                         _host_group(["127.0.1.1", 5002]))
        self.assertEqual(_host_group(["::1", 5001]),
                         _host_group(["127.0.0.1", 5002]))
        self.assertEqual(_host_group(["::ffff:10.0.0.1", 5001]),
                         _host_group(["10.0.0.9", 5002]))
        strict = Phone("restaurant-1", "restaurant",
                       key=self.restaurant.key,
                       require_peer_diversity=True)
        self.extra.append(strict)
        _, rec = self.flow(order("v132-fake-diversity"))

        def resign_receipts(addrs):
            out = []
            for receipt, addr in zip(rec["receipts"], addrs):
                peer = next(p for p in self.peers
                            if p.peer_id == receipt["peer_id"])
                body = {k: v for k, v in receipt.items() if k != "sig"}
                body["addr"] = addr
                out.append({**body,
                            "sig": sign_body(peer.key, body)})
            return out

        for addrs in ([["127.0.0.1", 5001], ["127.0.1.1", 5002]],
                      [["192.0.2.1", 5001], ["198.51.100.1", 5002]]):
            reply = rpc(strict.addr,
                        {"cmd": "commit", "proto": 1, "commit": rec["commit"],
                         "peer_addrs": rec["peer_addrs"],
                         "receipts": resign_receipts(addrs),
                         "blob": rec["blob"]})
            self.assertEqual(reply.get("error"),
                             "receipt peers not host-diverse", reply)
        self.assertEqual(strict.orders_received, [])

    def test_prepare_batches_past_dead_fake_beacons(self):
        # 8 validly-signed but unreachable peer beacons first must not
        # sink prepare when genuine peers follow in the candidate list
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        dead_port = sock.getsockname()[1]
        sock.close()
        fake = []
        for i in range(8):
            key = KeyPair()
            body = {"type": "beacon", "proto": 1, "peer_id": key.key_id,
                    "label": f"fake-{i}", "role": "peer",
                    "region": "beni-suef", "addr": ["127.0.0.1", dead_port],
                    "pub": key.pub_b64, "issued": now_s(),
                    "expiry": now_s() + 3600, "seq": 1}
            fake.append({**body, "sig": sign_body(key, body)})
        self.assertTrue(all(beacon_ok(b) for b in fake))
        prep = self.customer.prepare(order("v132-dead-first"),
                                     self.rest_b, fake + self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        self.assertTrue({r["peer_id"] for r in prep["receipts"]}
                        <= {p.peer_id for p in self.peers})

    def test_no_prepare_without_durable_peers(self):
        bare = [Phone(f"bare-{i}", "peer") for i in range(2)]
        self.extra += bare
        bare_bs = [make_beacon(b, "beni-suef") for b in bare]
        # one durable + two memory-only peers: prepare must not count
        # the memory-only peers toward the receipt quorum
        prep = self.customer.prepare(order(), self.rest_b,
                                     [self.peer_bs[0]] + bare_bs)
        self.assertEqual(prep["state"], "DRAFT", prep)
        self.assertEqual(len(prep["receipts"]), 1)
        self.assertIn("durable storage required", prep["reason"])
        for b in bare:
            self.assertEqual(b.stored, {})
        prep2 = self.customer.prepare(order("v132-durable-ok"),
                                      self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)

    def test_rate_and_connection_limits(self):
        point = MeetingPoint("v132-limits")
        self.extra.append(point)
        old_burst, old_rate = v13.RATE_BURST, v13.RATE_PER_SEC
        try:
            v13.RATE_BURST, v13.RATE_PER_SEC = 3, 0.0
            ok = failed = busy = 0
            for _ in range(5):
                try:
                    reply = rpc(point.addr, {"cmd": "lookup", "proto": 1,
                                             "region": "beni-suef"},
                                timeout=1)
                    # v13.28-fix-A (R8-M6, CHANGED EXPECTATION,
                    # documented): a rate-limited request now gets
                    # an explicit {"error": "busy"} reply instead
                    # of a silent EOF, so it is counted as `busy`
                    # (an explicit refusal) rather than `failed`
                    # (a transport error).  The burst rule itself
                    # is unchanged: 3 allowed, then 2 limited.
                    if "beacons" in reply:
                        ok += 1
                    elif "error" in reply:
                        busy += 1
                    else:
                        failed += 1
                except Exception:
                    failed += 1
            self.assertEqual((ok, busy, failed), (3, 2, 0))
        finally:
            v13.RATE_BURST, v13.RATE_PER_SEC = old_burst, old_rate
        # per-source-IP concurrent connection cap (fresh server: the
        # rate bucket above is intentionally exhausted on the first)
        # FIX-F (round-4 maintenance L10): this part's premise is
        # UPDATED. The loopback host-group cap is now a SOFT cap
        # (24) with a burst allowance to 28 (v13.22-fix-E2), and
        # the burst allowance also gates the per-IP check in _loop
        # -- so 2 partial holders no longer make a 3rd connection
        # refused (the old expectation: the 3rd rpc raised
        # "Exception not raised" at line 274). That refusal is
        # exactly what L10 fixed (a legitimate burst of 30 lost 6).
        # The new expectation, same logic as test_7c in
        # test_v1321_fix.py: fill the group with talking
        # connections until it reaches the burst ceiling 28, and
        # the 29th -- which sends a line first -- must see a clean
        # EOF (FIN), not ConnectionResetError (RST). The FIN-not-RST
        # property itself is unchanged; only the count moved
        # 2 -> 28. A blocking handler holds the talking connections
        # live (a MeetingPoint replies at once and closes, so it
        # cannot hold 28); the same _Server the point wraps is used
        # directly. The MAX_CONN_PER_IP=2 patch is dropped: with
        # the burst allowance it no longer refuses a 3rd
        # connection, and the refusal at 28 is a group-ceiling
        # refusal either way.
        srv = _Server(lambda msg: (time.sleep(4), {"ok": True})[1])
        holders = []
        try:
            for _ in range(60):
                if srv._per_group.get("loopback", 0) >= 28:
                    break
                s = socket.create_connection(srv.addr, timeout=2.0)
                s.sendall(b'{"cmd":"x","proto":1}\n')
                holders.append(s)
                time.sleep(0.05)
            time.sleep(0.5)  # all handlers started, slots full
            self.assertEqual(srv._per_group.get("loopback", 0), 28)
            probe = socket.create_connection(srv.addr, timeout=2.0)
            try:
                probe.sendall(b'{"cmd":"x","proto":1}\n')
                probe.settimeout(2.0)
                data = probe.recv(65536)
                # v13.27-fix (D, round-8 R7-L1): refusal above
                # the cap is now an explicit {"error": "busy"}
                # line, not a silent close -- the FIN-not-RST
                # property this test guards is unchanged (a busy
                # reply is still followed by a clean close).
                self.assertIn(data, (b"", b'{"error": "busy"}\n'))
            finally:
                probe.close()
        finally:
            for s in holders:
                try:
                    s.close()
                except OSError:
                    pass
        # recovered, no leak: once the holders' handlers finish
        # (they are still in their 4s sleep; they wake, fail the
        # send to the closed sockets, and release their slots) the
        # group drains to 0 and a fresh connection on the SAME
        # server is served again.
        deadline = time.monotonic() + 8.0
        while (srv._per_group.get("loopback", 0) != 0
               and time.monotonic() < deadline):
            time.sleep(0.1)
        self.assertEqual(srv._per_group.get("loopback", 0), 0)
        try:
            reply = rpc(srv.addr, {"cmd": "x", "proto": 1}, timeout=6)
            self.assertEqual(reply, {"ok": True})
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
