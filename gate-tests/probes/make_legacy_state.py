#!/usr/bin/env python3
"""Fixture probe: generate a genuine-shape v13.25 (legacy) state.

Reconstructed for test_v1326_fix_C.test_c6 / test_c8, whose original
probe (and the v13.25 worktree it ran in) were not in the archive.

Usage: python3 make_legacy_state.py <outdir>

Writes into <outdir>:
  state.json        legacy state: "executed" is the flat
                    {digest_hex64: ts} dict (2000 entries), current
                    state-mac-v2 MAC, generation >= 1, NO sidecar
                    (state.json.executed does not exist)
  state.json.lock   tombstone anchoring the legacy state bytes
  state.json.seen / outbox.jsonl   as a real phone leaves them
  bundle/           export_backup bundle downgraded to the legacy
                    file set: manifest has NO "state.executed"
                    entry and no such file; bundle state is the
                    same legacy flat-dict bytes; manifest MAC and
                    tombstone re-anchored to those bytes

How: a real Phone (current v13.py, imported from gate-tests/, the
parent of this probes/ dir) records 2000 executions
("legacy-0001".."legacy-2000", nonce "%032x" % i, i = 1..2000 --
the identities test_c8 checks via _executed_contains), saves, and
exports a bundle.  The executed index is then written back into
the state file in its pre-v13.26 flat shape, the state is
re-MACed (state-mac-v2, the domain the current loader requires
outside a legacy-migration window), the tombstone is retargeted
to the new state hash, the sidecar is removed, and the bundle is
downgraded the same way.  Everything else (device_id, generation,
seen journal, consumed_quotes fingerprint, manifest fields) is
exactly what the real save/export produced.

The key is the test's legacy key: seed
b"v1326-fix-C legacy test key" -> sha256 -> KeyPair(k % (N-1) + 1),
identical to legacy_key() in test_v1326_fix_C.py.

Prints: OK executed=2000
"""
import hashlib
import hmac
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATE_TESTS = os.path.dirname(_HERE)
if _GATE_TESTS not in sys.path:
    sys.path.insert(0, _GATE_TESTS)

import v13  # noqa: E402
from v13 import (KeyPair, N, Phone, STATE_CANONICAL_BUDGET,  # noqa: E402
                 _retarget_tombstone_hash, _subkey, canonical,
                 now_s, sha256_hex)

LEGACY_SEED = b"v1326-fix-C legacy test key"
COUNT = 2000


def legacy_key():
    k = int.from_bytes(hashlib.sha256(LEGACY_SEED).digest(),
                       "big") % (N - 1) + 1
    return KeyPair(k)


def _write_private(path, raw):
    with open(path, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(path, 0o600)


def _legacy_state_bytes(raw, flat, key):
    """State file bytes with the flat legacy executed dict."""
    parsed = json.loads(raw.decode("utf-8"))
    summary = parsed.get("executed")
    assert isinstance(summary, dict) and summary.get("v") == 2, summary
    assert summary.get("count") == COUNT, summary
    assert parsed.get("generation", 0) >= 1, parsed.get("generation")
    parsed["executed"] = flat
    parsed.pop("mac", None)
    body_bytes = canonical(parsed,
                           budget_nodes=STATE_CANONICAL_BUDGET)
    parsed["mac"] = hmac.new(
        _subkey(key.priv, "state-mac-v2"),
        b"3mac-state-v2|" + body_bytes,
        hashlib.sha256).hexdigest()
    return canonical(parsed, budget_nodes=STATE_CANONICAL_BUDGET)


def main(argv):
    if len(argv) != 2:
        print("usage: make_legacy_state.py <outdir>",
              file=sys.stderr)
        return 2
    outdir = argv[1]
    os.makedirs(outdir, exist_ok=True)
    key = legacy_key()
    state_path = os.path.join(outdir, "state.json")
    outbox_path = os.path.join(outdir, "outbox.jsonl")
    bundle = os.path.join(outdir, "bundle")

    phone = Phone("legacy-restaurant", "restaurant",
                  outbox_path=outbox_path,
                  state_path=state_path, key=key)
    try:
        ts = now_s()
        for i in range(1, COUNT + 1):
            phone._executed_record("legacy-%04d" % i,
                                   "%032x" % i, ts)
        assert len(phone._executed) == COUNT
        assert phone._executed_contains("legacy-0001", "%032x" % 1)
        flat = dict(phone._executed)
        assert all(len(d) == 64 and isinstance(t, int)
                   for d, t in flat.items())
        phone._save_state()
        assert not phone._state_corrupt
        phone.export_backup(bundle)
    finally:
        try:
            phone.stop()
        except Exception:
            pass

    # Downgrade the top-level state to the legacy flat shape.
    with open(state_path, "rb") as fh:
        legacy_raw = _legacy_state_bytes(fh.read(), flat, key)
    _write_private(state_path, legacy_raw)
    state_hash = sha256_hex(legacy_raw)

    # Tombstone must anchor the bytes actually on disk.
    lock_path = state_path + ".lock"
    with open(lock_path, "rb") as fh:
        lock_raw = _retarget_tombstone_hash(fh.read(), key,
                                            state_hash)
    _write_private(lock_path, lock_raw)

    # Legacy phones have no sidecar.
    sidecar = state_path + ".executed"
    if os.path.lexists(sidecar):
        os.unlink(sidecar)
    assert not os.path.lexists(sidecar)

    # Downgrade the bundle: same legacy state/lock bytes, no
    # "state.executed" file or manifest entry, manifest re-MACed.
    bundle_sidecar = os.path.join(bundle, "state.executed")
    if os.path.lexists(bundle_sidecar):
        os.unlink(bundle_sidecar)
    _write_private(os.path.join(bundle, "state"), legacy_raw)
    _write_private(os.path.join(bundle, "state.lock"), lock_raw)
    manifest_path = os.path.join(bundle, "manifest.json")
    with open(manifest_path, "rb") as fh:
        manifest = json.loads(fh.read().decode("utf-8"))
    files = manifest["files"]
    files.pop("state.executed", None)
    assert "state.executed" not in files
    for name, raw in (("state", legacy_raw),
                      ("state.lock", lock_raw)):
        files[name] = {"sha256": sha256_hex(raw), "size": len(raw)}
    manifest.pop("mac", None)
    manifest["mac"] = hmac.new(
        _subkey(key.priv, "backup-manifest-v1"),
        b"3mac-backup-manifest-v1|" + canonical(manifest),
        hashlib.sha256).hexdigest()
    _write_private(manifest_path, canonical(manifest) + b"\n")

    print("OK executed=%d" % COUNT)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
