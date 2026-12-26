import json, subprocess, sys

chunk = sys.argv[1]
mode = "validate"

# Wrapper only: probe (attack_100m.py) and candidate (v13.py) unchanged.
# Job logs need repo admin rights via API, so the compact summary is also
# emitted as workflow-command notices, readable via the public
# check-runs annotations API. Full SUMMARY_JSON still prints to the log.
proc = subprocess.Popen(
    [sys.executable, "-u", "attack_100m.py", mode, chunk, "4"],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
summary = None
for line in proc.stdout:
    sys.stdout.write(line)
    sys.stdout.flush()
    if line.startswith("SUMMARY_JSON "):
        try:
            summary = json.loads(line[len("SUMMARY_JSON "):])
        except Exception:
            summary = None
rc = proc.wait()

SEV = {"عالية": "high", "متوسطة": "medium", "منخفضة": "low"}


def notice(title, payload):
    msg = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
    msg = msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::notice title={title}::{msg}", flush=True)


if summary is None:
    notice("SUMMARY_COMPACT", {"mode": mode, "chunk": int(chunk),
                               "error": "no SUMMARY_JSON", "rc": rc})
    sys.exit(rc if rc else 1)

sev = {}
for k, v in (summary.get("reject_by_severity") or {}).items():
    sev[SEV.get(k, k)] = v
rows = [[r.get("subgroup"), SEV.get(r.get("severity"), r.get("severity")),
         r.get("reject"), r.get("accept")]
        for r in (summary.get("reject_rows") or [])]
high_examples = {}
examples = summary.get("examples") or {}
for name, s, _rej, _acc in rows:
    if s == "high" and examples.get(name):
        high_examples[name] = [str(x)[:300] for x in examples[name][:3]]

core = {
    "mode": summary.get("mode", mode), "chunk": summary.get("chunk"),
    "label": summary.get("label"), "candidate": summary.get("candidate"),
    "executed": summary.get("executed"), "accept": summary.get("accept"),
    "reject": summary.get("reject"), "reject_by_severity": sev,
    "equivalence_checked": summary.get("equivalence_checked"),
    "equivalence_mismatches": summary.get("equivalence_mismatches"),
    "md5": summary.get("md5") or summary.get("md5_before"),
    "md5_after": summary.get("md5_after"),
    "elapsed_s": summary.get("elapsed_s"),
    "finished_cairo": summary.get("finished_cairo"),
    "families_angles": summary.get("families_angles"),
    "families_distinct_candidate_calls":
        summary.get("families_distinct_candidate_calls"),
    "high_examples": high_examples,
}
notice("SUMMARY_COMPACT", core)
# Reject rows in batches so no single annotation is oversized.
batch, size = [], 0
idx = 0
for row in rows:
    piece = len(json.dumps(row, ensure_ascii=True))
    if batch and size + piece > 2500:
        notice(f"SUMMARY_ROWS_{idx}", {"chunk": summary.get("chunk"),
                                       "rows": batch})
        idx += 1
        batch, size = [], 0
    batch.append(row)
    size += piece
if batch or not rows:
    notice(f"SUMMARY_ROWS_{idx}", {"chunk": summary.get("chunk"),
                                   "rows": batch})
sys.exit(rc)
