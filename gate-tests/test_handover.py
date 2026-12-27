#!/usr/bin/env python3
"""Pickup/delivery handover code tests (gate unittest, 16 checks)."""
import pathlib, sys, tempfile, time, unittest
sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import v13 as v


class HandoverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="handover-")
        self.rest = v.Phone("rest", "restaurant",
                            state_path=str(pathlib.Path(self.tmp) / "rest.state"))
        self.cust = v.Phone("cust", "customer",
                            state_path=str(pathlib.Path(self.tmp) / "cust.state"))
        self.driver = v.Phone("drv", "driver")
        self.other = v.Phone("drv2", "driver")

    def tearDown(self):
        for p in (self.rest, self.cust, self.driver, self.other):
            p.stop()

    def test_pickup_once(self):
        iss = self.rest.issue_pickup_code("ord-1", self.driver.peer_id)
        self.assertEqual(iss["state"], "ISSUED")
        self.assertEqual(len(iss["code"]), 6)
        self.assertTrue(iss["code"].isdigit())
        self.assertNotIn(iss["code"], str(iss["statement"]))
        ok = self.rest.verify_handover_code("pickup", "ord-1",
                                            self.driver.peer_id,
                                            iss["code"], iss["statement"])
        self.assertEqual(ok["state"], "ACCEPTED")
        again = self.rest.verify_handover_code("pickup", "ord-1",
                                               self.driver.peer_id,
                                               iss["code"], iss["statement"])
        self.assertEqual(again["state"], "REFUSED")
        self.assertIn("used", again["reason"])

    def test_delivery_binding(self):
        d = self.cust.issue_delivery_code("ord-2", self.driver.peer_id)
        self.assertEqual(d["state"], "ISSUED")
        self.assertEqual(self.cust.verify_handover_code(
            "delivery", "ord-OTHER", self.driver.peer_id,
            d["code"])["state"], "REFUSED")
        self.assertEqual(self.cust.verify_handover_code(
            "delivery", "ord-2", self.other.peer_id,
            d["code"])["state"], "REFUSED")
        self.assertEqual(self.cust.verify_handover_code(
            "delivery", "ord-2", self.driver.peer_id,
            d["code"], d["statement"])["state"], "ACCEPTED")

    def test_lock_after_five(self):
        g = self.rest.issue_pickup_code("ord-3", self.driver.peer_id)
        bad = "000000" if g["code"] != "000000" else "111111"
        last = None
        for _ in range(5):
            last = self.rest.verify_handover_code("pickup", "ord-3",
                                                  self.driver.peer_id, bad)
        self.assertIn("locked", last["reason"])
        self.assertEqual(self.rest.verify_handover_code(
            "pickup", "ord-3", self.driver.peer_id,
            g["code"])["state"], "REFUSED")

    def test_expiry(self):
        e = self.cust.issue_delivery_code("ord-4", self.driver.peer_id, ttl=1)
        time.sleep(2.2)
        exp = self.cust.verify_handover_code("delivery", "ord-4",
                                             self.driver.peer_id, e["code"])
        self.assertEqual(exp["state"], "REFUSED")
        self.assertIn("expired", exp["reason"])

    def test_tamper_and_forgery(self):
        t = self.rest.issue_pickup_code("ord-5", self.driver.peer_id)
        tampered = dict(t["statement"]); tampered["driver_id"] = self.other.peer_id
        self.assertEqual(self.rest.verify_handover_code(
            "pickup", "ord-5", self.driver.peer_id,
            t["code"], tampered)["state"], "REFUSED")
        forged = dict(t["statement"]); forged["sig"] = t["statement"]["sig"][::-1]
        self.assertEqual(self.rest.verify_handover_code(
            "pickup", "ord-5", self.driver.peer_id,
            t["code"], forged)["state"], "REFUSED")
        self.assertEqual(self.rest.verify_handover_code(
            "pickup", "ord-5", self.driver.peer_id,
            t["code"], t["statement"])["state"], "ACCEPTED")

    def test_role_gates_and_reissue(self):
        self.assertEqual(self.cust.issue_pickup_code(
            "ord-6", self.driver.peer_id)["state"], "REFUSED")
        self.assertEqual(self.rest.issue_delivery_code(
            "ord-6", self.driver.peer_id)["state"], "REFUSED")
        r1 = self.rest.issue_pickup_code("ord-7", self.driver.peer_id)
        r2 = self.rest.issue_pickup_code("ord-7", self.driver.peer_id)
        while r2["code"] == r1["code"]:
            r2 = self.rest.issue_pickup_code("ord-7", self.driver.peer_id)
        self.assertEqual(self.rest.verify_handover_code(
            "pickup", "ord-7", self.driver.peer_id,
            r1["code"])["state"], "REFUSED")
        self.assertEqual(self.rest.verify_handover_code(
            "pickup", "ord-7", self.driver.peer_id,
            r2["code"])["state"], "ACCEPTED")


if __name__ == "__main__":
    unittest.main()
