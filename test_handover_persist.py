#!/usr/bin/env python3
"""Handover codes survive app kill/reopen (hash-only durable state)."""
import pathlib, sys, tempfile, time
sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "build"))
import v13 as v

fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)

tmp = tempfile.mkdtemp(prefix="handover-persist-")
state = str(pathlib.Path(tmp) / "cust.state")
drv = v.Phone("drv", "driver")
KEY = v.KeyPair()  # app-held identity key (Keystore), same across reopen

def reopen():
    return v.Phone("cust", "customer", state_path=state, key=KEY)

# issue -> kill -> reopen -> correct once -> reuse refused after reopen
c = reopen()
iss = c.issue_delivery_code("ord-p1", drv.peer_id)
check("issued", iss["state"] == "ISSUED")
raw = pathlib.Path(state).read_bytes()
check("code itself not in state file",
      ('"%s"' % iss["code"]).encode() not in raw
      and b"code_hash" in raw)
c.stop()
c = reopen()
ok = c.verify_handover_code("delivery", "ord-p1", drv.peer_id,
                            iss["code"], iss["statement"])
check("correct after reopen", ok["state"] == "ACCEPTED")
c.stop(); c = reopen()
again = c.verify_handover_code("delivery", "ord-p1", drv.peer_id,
                               iss["code"])
check("reuse refused after reopen", again["state"] == "REFUSED"
      and "used" in again["reason"])

# lock survives reopen: 4 wrong, reopen, 5th locks, right refused
g = c.issue_delivery_code("ord-p2", drv.peer_id)
bad = "000000" if g["code"] != "000000" else "111111"
for _ in range(4):
    c.verify_handover_code("delivery", "ord-p2", drv.peer_id, bad)
c.stop(); c = reopen()
last = c.verify_handover_code("delivery", "ord-p2", drv.peer_id, bad)
check("5th wrong after reopen locks", "locked" in last["reason"])
c.stop(); c = reopen()
check("right code refused after reopened lock",
      c.verify_handover_code("delivery", "ord-p2", drv.peer_id,
                             g["code"])["state"] == "REFUSED")

# expiry survives reopen
e = c.issue_delivery_code("ord-p3", drv.peer_id, ttl=1)
c.stop(); time.sleep(2.2); c = reopen()
exp = c.verify_handover_code("delivery", "ord-p3", drv.peer_id,
                             e["code"])
check("expired after reopen refused", exp["state"] == "REFUSED"
      and "expired" in exp["reason"])

# re-issue revocation survives reopen
r1 = c.issue_delivery_code("ord-p4", drv.peer_id)
r2 = c.issue_delivery_code("ord-p4", drv.peer_id)
c.stop(); c = reopen()
if r1["code"] != r2["code"]:
    check("old code revoked after reopen",
          c.verify_handover_code("delivery", "ord-p4", drv.peer_id,
                                 r1["code"])["state"] == "REFUSED")
else:
    check("old code revoked after reopen", True)
check("new code accepted after reopen",
      c.verify_handover_code("delivery", "ord-p4", drv.peer_id,
                             r2["code"])["state"] == "ACCEPTED")
c.stop(); drv.stop()
print("TOTAL 9 FAIL %d" % len(fails))
sys.exit(1 if fails else 0)
