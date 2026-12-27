#!/usr/bin/env python3
"""Handover codes survive app kill/reopen (hash-only durable state).

Run by run_gate.py discovery (gate-tests/test_*.py) via unittest.
"""
import pathlib
import tempfile
import time
import unittest

import v13 as v


class HandoverPersistTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="handover-persist-")
        self.state = str(pathlib.Path(self.tmp) / "cust.state")
        self.drv = v.Phone("drv", "driver")
        self.key = v.KeyPair()
        self.c = self.reopen()

    def tearDown(self):
        self.c.stop()
        self.drv.stop()

    def reopen(self):
        return v.Phone("cust", "customer", state_path=self.state,
                       key=self.key)

    def kill_reopen(self):
        self.c.stop()
        self.c = self.reopen()

    def test_persist_across_reopen(self):
        c, drv = self.c, self.drv
        iss = c.issue_delivery_code("ord-p1", drv.peer_id)
        self.assertEqual(iss["state"], "ISSUED")
        raw = pathlib.Path(self.state).read_bytes()
        self.assertNotIn(('"%s"' % iss["code"]).encode(), raw)
        self.assertIn(b"code_hash", raw)
        self.kill_reopen(); c = self.c
        ok = c.verify_handover_code("delivery", "ord-p1", drv.peer_id,
                                    iss["code"], iss["statement"])
        self.assertEqual(ok["state"], "ACCEPTED")
        self.kill_reopen(); c = self.c
        again = c.verify_handover_code("delivery", "ord-p1",
                                       drv.peer_id, iss["code"])
        self.assertEqual(again["state"], "REFUSED")
        self.assertIn("used", again["reason"])

        g = c.issue_delivery_code("ord-p2", drv.peer_id)
        bad = "000000" if g["code"] != "000000" else "111111"
        for _ in range(4):
            c.verify_handover_code("delivery", "ord-p2", drv.peer_id, bad)
        self.kill_reopen(); c = self.c
        last = c.verify_handover_code("delivery", "ord-p2", drv.peer_id,
                                      bad)
        self.assertIn("locked", last["reason"])
        self.kill_reopen(); c = self.c
        self.assertEqual(
            c.verify_handover_code("delivery", "ord-p2", drv.peer_id,
                                   g["code"])["state"], "REFUSED")

        e = c.issue_delivery_code("ord-p3", drv.peer_id, ttl=1)
        c.stop(); time.sleep(2.2); self.c = c = self.reopen()
        exp = c.verify_handover_code("delivery", "ord-p3", drv.peer_id,
                                     e["code"])
        self.assertEqual(exp["state"], "REFUSED")
        self.assertIn("expired", exp["reason"])

        r1 = c.issue_delivery_code("ord-p4", drv.peer_id)
        r2 = c.issue_delivery_code("ord-p4", drv.peer_id)
        while r2["code"] == r1["code"]:
            r2 = c.issue_delivery_code("ord-p4", drv.peer_id)
        self.kill_reopen(); c = self.c
        self.assertEqual(
            c.verify_handover_code("delivery", "ord-p4", drv.peer_id,
                                   r1["code"])["state"], "REFUSED")
        self.assertEqual(
            c.verify_handover_code("delivery", "ord-p4", drv.peer_id,
                                   r2["code"])["state"], "ACCEPTED")


if __name__ == "__main__":
    unittest.main()
