#!/usr/bin/env python3
"""Pickup/delivery handover code tests. Exit 0 iff all pass."""
import pathlib, sys, tempfile, time
sys.dont_write_bytecode = True
_here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_here / "build") if (_here / "build").is_dir() else str(_here))
import v13 as v

fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)

_tmp = tempfile.mkdtemp(prefix="handover-")
rest = v.Phone("rest", "restaurant",
               state_path=str(pathlib.Path(_tmp) / "rest.state"))
cust = v.Phone("cust", "customer",
               state_path=str(pathlib.Path(_tmp) / "cust.state"))
driver = v.Phone("drv", "driver")

# issue + correct code passes exactly once
iss = rest.issue_pickup_code("ord-1", driver.peer_id)
check("pickup issued 6-digit", iss["state"] == "ISSUED"
      and len(iss["code"]) == 6 and iss["code"].isdigit())
check("statement carries no code", iss["code"] not in str(iss["statement"]))
ok = rest.verify_handover_code("pickup", "ord-1", driver.peer_id,
                               iss["code"], iss["statement"])
check("correct pickup accepted", ok["state"] == "ACCEPTED")
again = rest.verify_handover_code("pickup", "ord-1", driver.peer_id,
                                  iss["code"], iss["statement"])
check("reuse refused", again["state"] == "REFUSED"
      and "used" in again["reason"])

# delivery code, wrong order / wrong driver refused
d = cust.issue_delivery_code("ord-2", driver.peer_id)
check("delivery issued", d["state"] == "ISSUED")
wrong_order = cust.verify_handover_code("delivery", "ord-OTHER",
                                        driver.peer_id, d["code"])
check("other order refused", wrong_order["state"] == "REFUSED")
other = v.Phone("drv2", "driver")
wrong_driver = cust.verify_handover_code("delivery", "ord-2",
                                         other.peer_id, d["code"])
check("wrong driver refused", wrong_driver["state"] == "REFUSED")
ok2 = cust.verify_handover_code("delivery", "ord-2", driver.peer_id,
                                d["code"], d["statement"])
check("correct delivery accepted after 1 wrong guess",
      ok2["state"] == "ACCEPTED")

# guessing locks after 5, even the right code then fails
g = rest.issue_pickup_code("ord-3", driver.peer_id)
bad = "000000" if g["code"] != "000000" else "111111"
last = None
for _ in range(5):
    last = rest.verify_handover_code("pickup", "ord-3",
                                     driver.peer_id, bad)
check("5th wrong guess locks", "locked" in last["reason"])
after = rest.verify_handover_code("pickup", "ord-3", driver.peer_id,
                                  g["code"])
check("right code refused after lock", after["state"] == "REFUSED")

# expiry
e = cust.issue_delivery_code("ord-4", driver.peer_id, ttl=1)
time.sleep(2.2)
exp = cust.verify_handover_code("delivery", "ord-4", driver.peer_id,
                                e["code"])
check("expired refused", exp["state"] == "REFUSED"
      and "expired" in exp["reason"])

# tampered statement signature / binding refused
t = rest.issue_pickup_code("ord-5", driver.peer_id)
tampered = dict(t["statement"]); tampered["driver_id"] = other.peer_id
tam = rest.verify_handover_code("pickup", "ord-5", driver.peer_id,
                                t["code"], tampered)
check("tampered statement refused", tam["state"] == "REFUSED")
forged = dict(t["statement"]); forged["sig"] = t["statement"]["sig"][::-1]
fg = rest.verify_handover_code("pickup", "ord-5", driver.peer_id,
                               t["code"], forged)
check("forged signature refused", fg["state"] == "REFUSED")
still = rest.verify_handover_code("pickup", "ord-5", driver.peer_id,
                                  t["code"], t["statement"])
check("untampered still accepted", still["state"] == "ACCEPTED")

# role gates + re-issue revokes old code
check("customer cannot issue pickup",
      cust.issue_pickup_code("ord-6", driver.peer_id)["state"] == "REFUSED")
check("restaurant cannot issue delivery",
      rest.issue_delivery_code("ord-6", driver.peer_id)["state"] == "REFUSED")
r1 = rest.issue_pickup_code("ord-7", driver.peer_id)
r2 = rest.issue_pickup_code("ord-7", driver.peer_id)
old = rest.verify_handover_code("pickup", "ord-7", driver.peer_id,
                                r1["code"]) if r1["code"] != r2["code"] else None
check("re-issue revokes old code",
      old is None or old["state"] == "REFUSED")
check("new code accepted",
      rest.verify_handover_code("pickup", "ord-7", driver.peer_id,
                                r2["code"])["state"] == "ACCEPTED")

print("TOTAL %d FAIL %d" % (16, len(fails)))
sys.exit(1 if fails else 0)
