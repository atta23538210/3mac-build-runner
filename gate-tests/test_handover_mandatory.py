#!/usr/bin/env python3
"""Handover persistence is mandatory: no state_path, no code (gate unittest)."""
import pathlib, sys, unittest
sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import v13 as v


class HandoverMandatoryTest(unittest.TestCase):
    def setUp(self):
        self.rest = v.Phone("rest", "restaurant")   # no state_path
        self.cust = v.Phone("cust", "customer")     # no state_path
        self.driver = v.Phone("drv", "driver")

    def tearDown(self):
        for p in (self.rest, self.cust, self.driver):
            p.stop()

    def test_pickup_issue_without_state_path_refused(self):
        p = self.rest.issue_pickup_code("ord-m1", self.driver.peer_id)
        self.assertEqual(p["state"], "REFUSED")
        self.assertNotIn("code", p)

    def test_delivery_issue_without_state_path_refused(self):
        d = self.cust.issue_delivery_code("ord-m1", self.driver.peer_id)
        self.assertEqual(d["state"], "REFUSED")
        self.assertNotIn("code", d)

    def test_verify_without_state_path_refused(self):
        self.assertEqual(self.cust.verify_handover_code(
            "delivery", "ord-m1", self.driver.peer_id,
            "123456")["state"], "REFUSED")


if __name__ == "__main__":
    unittest.main()
