#!/usr/bin/env python3
"""Handover persistence is mandatory: no state_path, no code."""
import pathlib, sys
sys.dont_write_bytecode = True
_here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_here / "build") if (_here / "build").is_dir() else str(_here))
import v13 as v

fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)

rest = v.Phone("rest", "restaurant")   # no state_path
cust = v.Phone("cust", "customer")     # no state_path
driver = v.Phone("drv", "driver")

p = rest.issue_pickup_code("ord-m1", driver.peer_id)
check("pickup issue without state_path REFUSED",
      p["state"] == "REFUSED" and "code" not in p)
d = cust.issue_delivery_code("ord-m1", driver.peer_id)
check("delivery issue without state_path REFUSED",
      d["state"] == "REFUSED" and "code" not in d)
check("verify without state_path REFUSED",
      cust.verify_handover_code("delivery", "ord-m1", driver.peer_id,
                                "123456")["state"] == "REFUSED")
rest.stop(); cust.stop(); driver.stop()
print("TOTAL 3 FAIL %d" % len(fails))
sys.exit(1 if fails else 0)
