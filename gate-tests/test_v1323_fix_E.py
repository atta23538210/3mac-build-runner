#!/usr/bin/env python3
"""v13.23 fix group E: timing/crypto hardening + save-path hardening
(attack round 4, R4-A1, R4-A2, R4-A3, L12-new x3, D-L1, N-C1, SSRF).

Each test fails on v13.23-work (== v13.22-work, md5
9b02fbb052d47057b7a7781baaa125d7) and passes on v13.23-scratch-E
after the fix, except where marked GUARD (passes on both; it
pins behaviour the fix must not regress, or documents a
non-reproduction -- see the test docstring).

* R4-A1 (medium-low, proven live 2/3): a 3x flood (3 verifies per
  signature, 1100 signatures) filled the 512 pinned set and
  randomly demoted the victim's pinned signature, evicting it from
  the cache (~67% per flood). Fix: pin admission is rate-limited
  (64 new pins per 60s) so a flood cannot fill the pinned set in
  minutes, and demotion prefers the lowest-verified / most-recently
  pinned entries, so long-standing repeat verifications survive.
* R4-A2 (low, proven live on medians-OK/tail-bad): the L4 floor
  equalises medians (18.09/18.09ms) but the miss tail stayed
  distinguishable (report: >25ms 21.2% vs 5.2%, p90 55.75 vs
  18.32ms). NOTE -- non-reproduction on this VM: with
  pre-generated keys my 250+250 replication shows NO such tail,
  idle (miss p90 18.11ms, >25ms 1.2% vs 0.4%) or under 1-thread
  CPU load (miss p90 78.42ms vs hit 74.31ms -- sleep wakeups
  stretch under load too). The report's tail is load-regime
  dependent (4 parallel reviewers + full suite on the shared VM:
  the miss path's ~9ms of CPU stretches while the hit path only
  sleeps). What DOES reproduce robustly here is a small systematic
  shift: idle Mann-Whitney z=+9.49 (hits slower by ~0.02ms --
  the hit sleeps ~17.9ms, the miss sleeps only the remainder, and
  longer sleeps overshoot more). Fix: (a) a cache hit now does the
  same ~9ms of ladder work as a miss (a full _verify_uncached on
  a fixed well-formed-but-wrong signature, inside the 18ms floor
  -- unloaded wall time unchanged, loaded behaviour stretches
  like a miss), (b) the floor target gains uniform(0, 4ms) jitter
  on every path, drowning sub-ms systematic shifts. NOTE on load:
  under 1-2 burner threads the medians swing wildly run to run
  (pre-fix median ratio 0.88, 0.91, then 2.36 -- this shared VM's
  scheduling noise dominates), so no load-regime test is
  asserted here; the idle 250+250 protocol is the discriminator
  and the load numbers are reported, not tested.
* R4-A3 (low, proven live): a v3 blob has no AAD, so the same
  ciphertext re-stored under a higher revision was accepted and
  the superseded basket revived under the new revision (commit A
  rev 3 + rev-3 receipts -> ACCEPTED, orders == [bare_A]). The
  restaurant cannot bind a v3 plaintext to a revision (the v3 tag
  format has no AAD slot and the plaintext carries no revision;
  the salt is per (crid, restaurant), not per revision) -- the
  replay is observable only where the ciphertext is stored. Fix:
  each peer records, per order_id, the ciphertext hashes it has
  stored under each revision (ct_history, capped at 8, persisted
  in the stored record); presenting the SAME ciphertext under a
  DIFFERENT revision is refused at store time. A legitimate
  re-prepare always re-encrypts (fresh ephemeral key -> fresh
  ciphertext), so it never trips the rule. Residual: history
  lives as long as the stored copy (pruned with it); if the
  peer's state file itself is lost, the history is gone too
  (same class as the L8/D-M2 residuals).
* L12-new (a): _save_beacons copied the primary state file to
  .bak without validating it, so a corrupt primary + one good
  save poisoned the backup itself; a second corruption + restart
  then degraded with beacons=0. Fix: the previous bytes are
  parsed with _parse_beacon_state before they may become .bak;
  an unparseable primary is never backed up.
* L12-new (b): _save_beacons wrote state_path + ".tmp" with a
  plain open(), following a planted symlink and overwriting the
  victim file (and os.replace then made state_path itself the
  symlink). Fix: the .tmp write uses _open_private (0600 +
  O_NOFOLLOW), like the .bak.tmp path already did.
* L12-new (c): in degraded mode a beacon issued in the SAME
  second as the restart was accepted (issued == loaded_at), a
  <=1s replay window. Fix: degraded mode now requires issued >
  loaded_at (strict). Cost, stated plainly: a legitimate beacon
  minted in the exact restart second is refused once; the phone
  re-announces and recovers on its next announce. This also
  tightens test_v1322_fix_E2.L12Test, whose fake clock froze the
  restart and the fresh re-announce in the same second -- the
  test now advances the fake clock 1s for the fresh beacon.
* D-L1 (low, proven live): _ensure_private_parent lstat-checked
  only the direct parent, so export_backup through a symlinked
  grandparent (linkdir -> victim/, dest linkdir/backup) wrote
  the bundle inside the victim directory. Fix: every EXISTING
  ancestor component must be a real directory (symlinks
  refused); missing components are created as real directories
  under a checked ancestor. Ownership is still checked only for
  the direct parent (ancestors such as /tmp are legitimately
  owned by root).
* N-C1 (low, proven live): propagate() dropped a healthy record
  on ANY reply carrying the DEFINITIVE_REFUSAL string, which is
  unsigned -- a fake restaurant (or an injected reply) forced
  the drop. Fix: the restaurant signs the refusal (new signed
  body type "refusal", bound to order_id/nonce/hash/
  ciphertext_hash/revision/commit_ts, fresh ts); propagate()
  drops only on a refusal that verifies against the record's
  restaurant key and matches the record's commit exactly. An
  unsigned, forged, stale, or replayed refusal is treated as a
  transient failure: the record is kept and retried. NOTE on the
  report's side observation: "order not for this restaurant" is
  returned for ANY _valid_order failure (including an expired
  quote) and is in _DEFINITIVE_ORDER_ERRORS -- the set is
  UNCHANGED, deliberately: a record whose quote had already
  expired at assembly can never be delivered as committed
  either, so dropping it to DRAFT for a re-prepare with a fresh
  quote is the correct outcome; what the signature fixes is
  WHO may assert deadness, not the deadness judgement itself.
* SSRF (code read + live policy check, no live emission proof):
  in production, _valid_addr accepted any paired host on any
  port >= 1024 -- including the IPv4-mapped spelling of
  loopback (::ffff:127.0.0.1) when 127.0.0.1 was paired. There
  is no network path to inject paired_addrs (they come only
  from the operator via the Phone/MeetingPoint constructors --
  verified by grep in the test), so this is a spelling-confusion
  hardening, not a live exploit fix: a mapped loopback spelling
  is now refused in production even when paired (a real loopback
  peer announces 127.0.0.1 itself, which pairing already
  covers). Mapped private/global spellings of a paired host are
  unchanged (same host, no new access).

Run: python3 -m unittest -v test_v1323_fix_E
"""
import copy
import hashlib
import math
import os
import statistics
import tempfile
import time
import unittest

import v13
from test_v13 import ORDER, make_world
from test_v1322_fix_E1 import E1Base, _v3_blob
from v13 import (CLOCK_SKEW, COMMIT_MAX_AGE, DEFINITIVE_REFUSAL,
                 PROTOCOL_VERSION, STORE_TTL, KeyPair, MeetingPoint,
                 Phone, _valid_addr, canonical, encrypt_to, make_beacon,
                 now_s, rpc, sha256_hex, sign_body, verify)

VERIFY_FLOOR = getattr(v13, "VERIFY_MIN_SECONDS", 0.018)


def _cache_key(pub_b64, data, sig_b64):
    return hashlib.sha256(
        len(pub_b64).to_bytes(4, "big") + pub_b64.encode()
        + len(data).to_bytes(8, "big") + data
        + len(sig_b64).to_bytes(4, "big")
        + sig_b64.encode()).digest()


def _clear_verify_cache():
    with v13._verify_cache_lock:
        v13._verify_cache.clear()
        v13._verify_cache_neg.clear()
        v13._verify_cache_pinned.clear()
        v13._verify_cache_hits.clear()
        for name in ("_verify_pin_times", "_verify_pin_at",
                     "_verify_pin_hits"):
            obj = getattr(v13, name, None)
            if obj is not None:
                try:
                    obj.clear()
                except Exception:
                    pass


def _mann_whitney_z(xs, ys):
    """Two-sided z for Mann-Whitney U (xs vs ys), tie-averaged ranks."""
    n1, n2 = len(xs), len(ys)
    paired = sorted([(v, 0) for v in xs] + [(v, 1) for v in ys])
    r1 = 0.0
    i = 0
    while i < len(paired):
        j = i
        while j + 1 < len(paired) and paired[j + 1][0] == paired[i][0]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            if paired[k][1] == 0:
                r1 += avg
        i = j + 1
    u = r1 - n1 * (n1 + 1) / 2.0
    mu = n1 * n2 / 2.0
    sd = math.sqrt(n1 * n2 * (n1 + n2 + 1) / 12.0)
    return (u - mu) / sd if sd else 0.0


def _pct(sorted_vals, q):
    idx = min(len(sorted_vals) - 1, max(0, int(q * len(sorted_vals))))
    return sorted_vals[idx]


def _hit_miss_sample(n=250):
    """250 cache hits + 250 misses, keys pre-generated before any
    timing (no keygen inside the timed region). Returns
    (hits_ms, misses_ms)."""
    _clear_verify_cache()
    k = KeyPair()
    data, sig = b"probe", k.sign(b"probe")
    verify(k.pub_b64, data, sig)
    verify(k.pub_b64, data, sig)  # warm + pin
    misses = []
    for i in range(n):
        k2 = KeyPair()
        d2, s2 = b"miss-%d" % i, k2.sign(b"miss-%d" % i)
        misses.append((k2.pub_b64, d2, s2))
    hits, miss_times = [], []
    for i in range(n):
        t0 = time.perf_counter()
        assert verify(k.pub_b64, data, sig)
        hits.append((time.perf_counter() - t0) * 1000)
        pub, d2, s2 = misses[i]
        t0 = time.perf_counter()
        assert verify(pub, d2, s2)
        miss_times.append((time.perf_counter() - t0) * 1000)
    return hits, miss_times


def _summarise(label, hits, misses):
    sh, sm = sorted(hits), sorted(misses)
    med_h, med_m = statistics.median(hits), statistics.median(misses)
    p90_h, p90_m = _pct(sh, 0.90), _pct(sm, 0.90)
    over_h = 100.0 * sum(1 for x in hits if x > 25) / len(hits)
    over_m = 100.0 * sum(1 for x in misses if x > 25) / len(misses)
    z = _mann_whitney_z(hits, misses)
    print("A2 %-6s hit med %.2f p90 %.2f >25ms %.1f%% | miss med %.2f "
          "p90 %.2f >25ms %.1f%% | med ratio %.3f p90 ratio %.3f "
          "MW z %.2f" % (label, med_h, p90_h, over_h, med_m, p90_m,
                         over_m, med_h / med_m, p90_h / p90_m, z))
    return {"med_ratio": med_h / med_m, "p90_ratio": p90_h / p90_m,
            "over_diff_pp": abs(over_h - over_m), "z": z}


# ------------------------------------------------------------------ R4-A1 --
class R4A1Test(unittest.TestCase):
    def setUp(self):
        _clear_verify_cache()

    def tearDown(self):
        _clear_verify_cache()

    def test_a1_pin_admission_rate_limited(self):
        """Fast mechanism test: 70 distinct signatures verified 3x
        each in one burst must NOT all pin. Pre-fix: 70 pinned.
        Post-fix: at most the 64-per-60s admission budget pins."""
        for i in range(70):
            k = KeyPair()
            d, s = b"rate-%d" % i, k.sign(b"rate-%d" % i)
            for _ in range(3):
                self.assertTrue(verify(k.pub_b64, d, s))
        pinned = len(v13._verify_cache_pinned)
        print("A1 rate-limit: pinned=%d after 70 sigs x3" % pinned)
        self.assertLessEqual(pinned, 65)

    def test_a1_pinned_victim_survives_3x_flood(self):
        """Full attack-round-4 protocol: victim verified 3x
        (pinned), then 1100 unique valid signatures x3 verifies
        each, 3 attempts. Pre-fix: victim evicted in ~2/3 attempts
        (fails this test with ~96% probability: 1 - 0.33**3).
        Post-fix: the victim survives every attempt -- the flood
        pins at most ~85 entries in ~80s, far below the 512 cap,
        so no demotion ever runs. Slow (~4-6 min); that is the
        cost of the faithful protocol."""
        for attempt in (1, 2, 3):
            _clear_verify_cache()
            victim = KeyPair()
            data, sig = b"victim-beacon", victim.sign(b"victim-beacon")
            for _ in range(3):
                self.assertTrue(verify(victim.pub_b64, data, sig))
            key = _cache_key(victim.pub_b64, data, sig)
            self.assertTrue(key in v13._verify_cache_pinned,
                            "victim did not pin")
            t0 = time.perf_counter()
            for i in range(1100):
                k = KeyPair()
                d, s = b"flood-%d" % i, k.sign(b"flood-%d" % i)
                for _ in range(3):
                    self.assertTrue(verify(k.pub_b64, d, s))
            dt = time.perf_counter() - t0
            print("A1 attempt %d: flood 1100x3 in %.1fs cache=%d "
                  "pinned=%d victim_in_cache=%s victim_pinned=%s"
                  % (attempt, dt, len(v13._verify_cache),
                     len(v13._verify_cache_pinned),
                     key in v13._verify_cache,
                     key in v13._verify_cache_pinned))
            # assertTrue (not assertIn): the failure message must
            # not dump the whole 1024-entry cache dict.
            self.assertTrue(key in v13._verify_cache,
                            "victim evicted from cache")
            self.assertTrue(key in v13._verify_cache_pinned,
                            "victim lost its pin")
            self.assertLessEqual(len(v13._verify_cache), 1024)
            self.assertLessEqual(len(v13._verify_cache_pinned), 512)


# ------------------------------------------------------------------ R4-A2 --
class R4A2Test(unittest.TestCase):
    def setUp(self):
        _clear_verify_cache()

    def tearDown(self):
        _clear_verify_cache()

    def test_a2_idle_hit_miss_indistinguishable(self):
        """250 hits + 250 misses, idle. Pre-fix this fails on
        Mann-Whitney (measured z=+9.49 -- hits systematically
        slower by ~0.02ms, significant because both distributions
        are extremely tight); medians/p90/tails already match.
        Post-fix the jitter + equal-CPU hit path must bring |z|
        into noise while keeping medians and tails matched."""
        hits, misses = _hit_miss_sample(250)
        s = _summarise("idle", hits, misses)
        self.assertGreaterEqual(s["med_ratio"], 0.9)
        self.assertLessEqual(s["med_ratio"], 1.11)
        self.assertGreaterEqual(s["p90_ratio"], 0.8)
        self.assertLessEqual(s["p90_ratio"], 1.25)
        self.assertLess(s["over_diff_pp"], 8.0)
        self.assertLess(abs(s["z"]), 2.58)


# ------------------------------------------------------------------ R4-A3 --
class R4A3Test(E1Base):
    def setUp(self):
        super().setUp()
        # Legacy window open on the restaurant and on ALL peers:
        # store_blob stores at peer_bs[:2] (discovery order), which
        # is not necessarily peers[:2] -- the round-4 report §7.3
        # notes this harness mismatch made L2 tests flaky 1-in-5.
        self.restaurant.legacy_migration = True
        for peer in self.peers:
            peer.legacy_migration = True

    def _v3_order_blob(self, crid, qty=2, total=9000):
        """Wrapper-form v3 blob for one basket (same construction
        as L2Test.test_l2b), plus its order hash and nonce."""
        bare = {"restaurant": self.restaurant.peer_id,
                "items": [{"name": "koshari", "qty": qty,
                           "price_piasters": 4500}],
                "address": ORDER["address"],
                "total_piasters": total,
                "client_request_id": crid}
        salt = self.customer._order_salt(crid, self.restaurant.peer_id)
        plain = canonical(self.customer._order_wrapper(bare, salt))
        blob = _v3_blob(self.rest_b["pub"], plain)
        nonce = self.customer._order_nonce(
            crid, self.restaurant.peer_id)
        return bare, blob, sha256_hex(plain), nonce

    def test_a3_v3_replay_under_new_revision_refused(self):
        """Attack-round-4 PoC: store v3 basket A rev 1, store v3
        basket B rev 2, re-store A rev 3, commit A rev 3 with
        rev-3 receipts. Pre-fix: the rev-3 store earns 2 receipts
        and the commit is ACCEPTED with orders == [bare_A].
        Post-fix: the rev-3 store is refused (0 receipts) -- the
        same ciphertext under a different revision -- and the
        commit with the stale rev-1 receipts is refused too."""
        crid = "e-a3-crid"
        bare_a, blob_a, hash_a, nonce = self._v3_order_blob(crid, 2, 9000)
        bare_b, blob_b, hash_b, _ = self._v3_order_blob(crid, 3, 13500)
        receipts_a, addrs_a = self.store_blob(
            self.customer, blob_a, hash_a, nonce, 1, self.peer_bs)
        self.assertEqual(len(receipts_a), 2, receipts_a)
        receipts_b, addrs_b = self.store_blob(
            self.customer, blob_b, hash_b, nonce, 2, self.peer_bs)
        self.assertEqual(len(receipts_b), 2, receipts_b)
        # The replay: the SAME blob A ciphertext under revision 3.
        receipts_a3, _addrs_a3 = self.store_blob(
            self.customer, blob_a, hash_a, nonce, 3, self.peer_bs)
        self.assertEqual(len(receipts_a3), 0, receipts_a3)
        # Even with the stale rev-1 receipts, the commit must fail:
        # the receipts bind revision 1, the commit claims 3.
        reply = self.commit_blob(
            self.customer, blob_a, hash_a, nonce, 3,
            receipts_a, addrs_a, self.restaurant.addr)
        self.assertNotIn("accept", reply, reply)
        self.assertEqual(self.restaurant.orders_received, [])

    def test_a3_v3_legit_edit_and_reprepare_still_work(self):
        """Controls: a legitimate edit (fresh blob, rev 2) still
        commits, and re-preparing basket A afterwards (fresh
        encryption -> fresh ciphertext, rev 3) still commits --
        in a world where nothing was committed yet (once B is
        committed under this nonce, re-preparing A is a nonce
        conflict by design, not a store-rule failure). The
        history rule must only catch same-ciphertext replays,
        never fresh encryptions."""
        crid = "e-a3-legit"
        bare_a, blob_a, hash_a, nonce = self._v3_order_blob(crid, 2, 9000)
        bare_b, blob_b, hash_b, _ = self._v3_order_blob(crid, 3, 13500)
        receipts_a, _ = self.store_blob(
            self.customer, blob_a, hash_a, nonce, 1, self.peer_bs)
        self.assertEqual(len(receipts_a), 2)
        receipts_b, addrs_b = self.store_blob(
            self.customer, blob_b, hash_b, nonce, 2, self.peer_bs)
        self.assertEqual(len(receipts_b), 2)
        reply = self.commit_blob(
            self.customer, blob_b, hash_b, nonce, 2,
            receipts_b, addrs_b, self.restaurant.addr)
        self.assertIn("accept", reply, reply)
        self.assertEqual(self.restaurant.orders_received, [bare_b])
        # Second scenario (fresh crid, nothing committed yet):
        # A rev 1, edit to B rev 2, then re-prepare A -- a FRESH
        # encryption (fresh ephemeral key -> fresh ciphertext)
        # under rev 3 -- must still store and commit.
        crid2 = "e-a3-legit2"
        bare_a, blob_a, hash_a, nonce2 = self._v3_order_blob(crid2, 2, 9000)
        _bare_b, blob_b, hash_b, _ = self._v3_order_blob(crid2, 3, 13500)
        r1, _ = self.store_blob(
            self.customer, blob_a, hash_a, nonce2, 1, self.peer_bs)
        self.assertEqual(len(r1), 2)
        r2, _ = self.store_blob(
            self.customer, blob_b, hash_b, nonce2, 2, self.peer_bs)
        self.assertEqual(len(r2), 2)
        _bare_a2, blob_a2, hash_a2, _ = self._v3_order_blob(crid2, 2, 9000)
        self.assertNotEqual(sha256_hex(canonical(blob_a2)),
                            sha256_hex(canonical(blob_a)),
                            "re-encryption must give a fresh ciphertext")
        r3, addrs3 = self.store_blob(
            self.customer, blob_a2, hash_a2, nonce2, 3, self.peer_bs)
        self.assertEqual(len(r3), 2, r3)
        reply2 = self.commit_blob(
            self.customer, blob_a2, hash_a2, nonce2, 3,
            r3, addrs3, self.restaurant.addr)
        self.assertIn("accept", reply2, reply2)
        self.assertEqual(self.restaurant.orders_received,
                         [bare_b, bare_a])

    def test_a3_same_revision_restore_idempotent(self):
        """Control: re-storing the identical blob under the SAME
        revision (retry/restart) still earns receipts -- the rule
        fires only on a revision CHANGE for one ciphertext."""
        crid = "e-a3-same-rev"
        _bare, blob, order_hash, nonce = self._v3_order_blob(crid, 2, 9000)
        r1, _a1 = self.store_blob(
            self.customer, blob, order_hash, nonce, 1, self.peer_bs)
        self.assertEqual(len(r1), 2)
        r2, _a2 = self.store_blob(
            self.customer, blob, order_hash, nonce, 1, self.peer_bs)
        self.assertEqual(len(r2), 2, r2)


# ------------------------------------------------------------------- L12 ---
class L12Test(unittest.TestCase):
    def _announce(self, mp, ph, region="beni-suef"):
        b = make_beacon(ph, region)
        return rpc(mp.addr, {"cmd": "announce", "proto": 1, "beacon": b})

    def test_l12a_corrupt_primary_does_not_poison_bak(self):
        """Corrupt primary + a good save must NOT make .bak ==
        garbage; a second corruption + restart must then recover
        from the good .bak. Pre-fix: .bak becomes the garbage
        bytes and the restart degrades with beacons=0."""
        tmp = tempfile.mkdtemp(prefix="v13-e-l12a-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertTrue(self._announce(mp, ph).get("ok"))
            self.assertTrue(os.path.exists(sp + ".bak"))
            with open(sp + ".bak", "rb") as fh:
                bak_before = fh.read()
            self.assertIn(b"beacons", bak_before)
            # Corrupt the primary while the point runs, then save
            # again (a good announce): the .bak must stay good.
            with open(sp, "wb") as fh:
                fh.write(b"GARBAGE-NOT-JSON{{{")
            self.assertTrue(self._announce(mp, ph).get("ok"))
            with open(sp + ".bak", "rb") as fh:
                bak_after = fh.read()
            self.assertEqual(bak_after, bak_before)
            self.assertNotIn(b"GARBAGE", bak_after)
            # Corrupt the primary a second time + restart: the
            # good .bak must restore the table, not degraded.
            mp.stop()
            with open(sp, "wb") as fh:
                fh.write(b"GARBAGE-NOT-JSON{{{")
            mp2 = MeetingPoint("mp", state_path=sp)
            try:
                # candidate6 2026-12-26 (attack H5): degraded anchors.
                self.assertTrue(mp2._beacons_degraded)
                self.assertIn(ph.peer_id, mp2.beacons)
            finally:
                mp2.stop()
        finally:
            ph.stop()

    def test_l12b_tmp_symlink_not_followed(self):
        """A planted symlink at state_path + ".tmp" must not let
        _save_beacons overwrite the victim file. Pre-fix: the
        victim is replaced by beacon JSON and state_path itself
        becomes a symlink to it."""
        tmp = tempfile.mkdtemp(prefix="v13-e-l12b-")
        sp = os.path.join(tmp, "mp.json")
        victim = os.path.join(tmp, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("do-not-touch")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            self.assertTrue(self._announce(mp, ph).get("ok"))
            os.symlink(victim, sp + ".tmp")
            self.assertTrue(self._announce(mp, ph).get("ok"))
            with open(victim) as fh:
                self.assertEqual(fh.read(), "do-not-touch")
            self.assertFalse(os.path.islink(sp))
            # The point still works from memory and the next clean
            # save succeeds.  (The failed save's cleanup may
            # already have removed the planted link.)
            if os.path.lexists(sp + ".tmp"):
                os.unlink(sp + ".tmp")
            self.assertTrue(self._announce(mp, ph).get("ok"))
            with open(sp, "rb") as fh:
                self.assertIn(b"beacons", fh.read())
        finally:
            mp.stop()
            ph.stop()

    def test_l12c_degraded_same_second_beacon_refused(self):
        """In degraded mode a beacon issued in the SAME second as
        the restart (issued == loaded_at) is now refused -- the
        <=1s replay window is closed. A beacon minted one second
        later is accepted. Pre-fix: the same-second beacon is
        accepted (window open)."""
        tmp = tempfile.mkdtemp(prefix="v13-e-l12c-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            b = make_beacon(ph, "beni-suef")
            self.assertTrue(rpc(mp.addr, {"cmd": "announce", "proto": 1,
                                          "beacon": b}).get("ok"))
            mp.stop()
            with open(sp, "wb") as fh:
                fh.write(b"GARBAGE-NOT-JSON{{{")
            real_now = v13.now_s
            try:
                # Restart with the clock frozen at the beacon's own
                # issued second: loaded_at == issued, the exact
                # <=1s replay window.
                v13.now_s = lambda: b["issued"]
                mp2 = MeetingPoint("mp", state_path=sp)
                try:
                    self.assertTrue(mp2._beacons_degraded)
                    self.assertEqual(mp2._beacons_loaded_at, b["issued"])
                    r = rpc(mp2.addr, {"cmd": "announce", "proto": 1,
                                       "beacon": b})
                    self.assertEqual(r.get("error"), "stale beacon", r)
                    # One second later: a fresh beacon recovers.
                    v13.now_s = lambda: b["issued"] + 1
                    b2 = make_beacon(ph, "beni-suef")
                    r2 = rpc(mp2.addr, {"cmd": "announce", "proto": 1,
                                        "beacon": b2})
                    self.assertTrue(r2.get("ok"), r2)
                finally:
                    mp2.stop()
            finally:
                v13.now_s = real_now
        finally:
            ph.stop()


# ------------------------------------------------------------------ D-L1 ---
class DL1Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))

    def tearDown(self):
        for p in self.points:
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

    def test_d1_export_refuses_symlinked_ancestor(self):
        """export_backup to linkdir/backup, where linkdir is a
        symlink to a victim dir, must be refused and must write
        nothing into the victim. Pre-fix: allowed, and manifest/
        state/state.lock appeared inside the victim dir."""
        victim = os.path.join(self.tmp.name, "victim")
        os.mkdir(victim)
        linkdir = os.path.join(self.tmp.name, "linkdir")
        os.symlink(victim, linkdir)
        dest = os.path.join(linkdir, "backup")
        with self.assertRaises((ValueError, OSError)):
            self.restaurant.export_backup(dest)
        self.assertEqual(os.listdir(victim), [])
        self.assertFalse(os.path.lexists(dest))

    def test_d1_export_refuses_symlinked_mid_ancestor(self):
        """Same, with the symlink two levels up (a/b -> victim,
        dest a/b/backup). The check must walk ALL ancestors, not
        just the direct parent."""
        victim = os.path.join(self.tmp.name, "victim2")
        os.mkdir(victim)
        mid = os.path.join(self.tmp.name, "a")
        os.mkdir(mid)
        os.symlink(victim, os.path.join(mid, "b"))
        dest = os.path.join(mid, "b", "backup")
        with self.assertRaises((ValueError, OSError)):
            self.restaurant.export_backup(dest)
        self.assertEqual(os.listdir(victim), [])

    def test_d1_export_to_real_dir_still_works(self):
        """Control: a normal export into a real directory still
        succeeds (the ancestor walk must not break the honest
        path under /tmp)."""
        dest = os.path.join(self.tmp.name, "real-backup")
        manifest = self.restaurant.export_backup(dest)
        self.assertEqual(manifest["peer_id"], self.restaurant.peer_id)
        self.assertTrue(os.path.exists(os.path.join(dest, "manifest.json")))


# ------------------------------------------------------------------ N-C1 ---
class NC1Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)
        self.peer_by_id = {p.peer_id: p for p in self.peers}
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

    def _order(self, crid, **kw):
        o = copy.deepcopy(ORDER)
        o["client_request_id"] = crid
        o.update(kw)
        return o

    def _honest_record(self, crid):
        o = self._order(crid)
        prep = self.customer.prepare(o, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, o)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        return o, prep, rec

    def _poisoned_prepared(self, prep_a, order_b):
        """prep_a rebuilt with blob(order_b) under the SAME nonce /
        revision / hash(A), receipts re-signed by the peers -- the
        round-3 M3 shape (same builder as test_v1322_fix_B)."""
        cust = self.customer
        crid = order_b["client_request_id"]
        nonce = prep_a["nonce"]
        revision = prep_a["revision"]
        salt = cust._order_salt(crid, self.restaurant.peer_id)
        plain_b = canonical(cust._order_wrapper(order_b, salt))
        blob_b = encrypt_to(
            self.rest_b["pub"], plain_b,
            context=cust._blob_context(
                cust.key.pub_b64, self.rest_b["pub"], nonce, revision))
        receipts = []
        for r in prep_a["receipts"]:
            forged = {**r, "ciphertext_hash": sha256_hex(canonical(blob_b))}
            receipts.append({**{k: v for k, v in forged.items()
                                if k != "sig"},
                             "sig": sign_body(
                                 self.peer_by_id[r["peer_id"]].key,
                                 {k: v for k, v in forged.items()
                                  if k != "sig"})})
        poisoned = copy.deepcopy(prep_a)
        poisoned["blob"] = blob_b
        poisoned["receipts"] = receipts
        return poisoned

    def test_nc1_unsigned_refusal_does_not_drop_record(self):
        """Attack-round-4 PoC: a commit reply carrying the bare
        DEFINITIVE_REFUSAL string (no signature -- a fake
        restaurant / injected reply) must NOT drop a healthy
        record. Pre-fix: propagate -> DRAFT, outbox empty,
        _confirmed empty, marker gone, orders 0. Post-fix:
        CONFIRMED_LOCAL, record intact everywhere, and the same
        record then delivers honestly (ACCEPTED)."""
        _o, _prep, rec = self._honest_record("e-nc1-unsigned")
        nonce = rec["commit"]["nonce"]
        real_rpc = v13.rpc

        def fake_rpc(addr, msg, **kw):
            if isinstance(msg, dict) and msg.get("cmd") == "commit":
                return {"error": DEFINITIVE_REFUSAL}
            return real_rpc(addr, msg, **kw)

        try:
            v13.rpc = fake_rpc
            done = self.customer.propagate(rec)
        finally:
            v13.rpc = real_rpc
        self.assertEqual(done["state"], "CONFIRMED_LOCAL", done)
        self.assertNotEqual(done.get("reason"), DEFINITIVE_REFUSAL)
        self.assertEqual(len(self.customer.load_outbox()), 1)
        self.assertIn(nonce, self.customer._confirmed)
        self.assertIsNotNone(
            self.customer._live_confirmed_marker(nonce))
        self.assertEqual(self.restaurant.orders_received, [])
        done2 = self.customer.propagate(rec)
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        self.assertEqual(len(self.restaurant.orders_received), 1)

    def test_nc1_signed_refusal_still_heals(self):
        """Control: a REAL restaurant's signed definitive refusal
        for a genuinely poisoned record still heals (DRAFT + drop
        + same crid re-preparable), exactly as M3 requires. The
        signature must not break the honest heal path."""
        # (re)build honestly: prepare A, poison with B's blob.
        o_a = self._order("e-nc1-signed")
        prep_a = self.customer.prepare(o_a, self.rest_b, self.peer_bs)
        self.assertEqual(prep_a["state"], "PREPARED", prep_a)
        order_b = self._order(
            "e-nc1-signed",
            items=[{"name": "koshari", "qty": 3, "price_piasters": 4500}],
            total_piasters=13500)
        poisoned = self._poisoned_prepared(prep_a, order_b)
        rec = self.customer.confirm(poisoned, o_a)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "DRAFT", done)
        self.assertEqual(done.get("reason"), DEFINITIVE_REFUSAL, done)
        self.assertEqual(self.customer.load_outbox(), [])
        self.assertNotIn(rec["commit"]["nonce"], self.customer._confirmed)
        self.assertIsNone(self.customer._live_confirmed_marker(
            rec["commit"]["nonce"]))
        self.assertEqual(self.restaurant.orders_received, [])
        prep2 = self.customer.prepare(o_a, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = self.customer.confirm(prep2, o_a)
        done2 = self.customer.propagate(rec2)
        self.assertEqual(done2["state"], "ACCEPTED", done2)
        self.assertEqual(self.restaurant.orders_received, [o_a])

    def test_nc1_replayed_refusal_after_reprepare_rejected(self):
        """A signed refusal is bound to ONE commit (commit_ts):
        capture the real signed refusal for a poisoned record,
        re-prepare the same basket honestly (new commit, new ts),
        and replay the OLD refusal at the new record. Pre-fix
        behaviour (any string drops) and any ts-unbound design
        would drop the good record; post-fix the replay is an
        unverified refusal and the record survives, then delivers."""
        o_a = self._order("e-nc1-replay")
        prep_a = self.customer.prepare(o_a, self.rest_b, self.peer_bs)
        self.assertEqual(prep_a["state"], "PREPARED", prep_a)
        order_b = self._order(
            "e-nc1-replay",
            items=[{"name": "koshari", "qty": 3, "price_piasters": 4500}],
            total_piasters=13500)
        poisoned = self._poisoned_prepared(prep_a, order_b)
        rec = self.customer.confirm(poisoned, o_a)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        captured = {}
        real_rpc = v13.rpc

        def spy_rpc(addr, msg, **kw):
            reply = real_rpc(addr, msg, **kw)
            if isinstance(msg, dict) and msg.get("cmd") == "commit":
                captured["reply"] = copy.deepcopy(reply)
            return reply

        try:
            v13.rpc = spy_rpc
            done = self.customer.propagate(rec)
        finally:
            v13.rpc = real_rpc
        self.assertEqual(done["state"], "DRAFT", done)
        self.assertIn("refusal", captured.get("reply", {}),
                      captured)
        # Re-prepare the SAME basket honestly: same nonce/hash,
        # new commit ts, new receipts, new blob.
        # v13.24-fix (test-expectation fix, NOT a product change):
        # commit ts is second-resolution (now_s), so two commits
        # minted inside one wall-clock second legitimately share a
        # ts -- the old assertNotEqual below failed whenever the
        # re-prepare landed in the same second (flaky: 1 pass / 2
        # fails in 3 solo runs). The test genuinely needs distinct
        # ts values (the refusal is bound to commit_ts), so wait
        # for the next second before re-preparing.
        _t0 = now_s()
        while now_s() == _t0:
            time.sleep(0.05)
        prep2 = self.customer.prepare(o_a, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = self.customer.confirm(prep2, o_a)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        self.assertEqual(rec2["commit"]["nonce"],
                         rec["commit"]["nonce"])
        self.assertNotEqual(rec2["commit"]["ts"], rec["commit"]["ts"])

        def replay_rpc(addr, msg, **kw):
            if isinstance(msg, dict) and msg.get("cmd") == "commit":
                return copy.deepcopy(captured["reply"])
            return real_rpc(addr, msg, **kw)

        try:
            v13.rpc = replay_rpc
            done2 = self.customer.propagate(rec2)
        finally:
            v13.rpc = real_rpc
        self.assertEqual(done2["state"], "CONFIRMED_LOCAL", done2)
        self.assertEqual(len(self.customer.load_outbox()), 1)
        self.assertIn(rec2["commit"]["nonce"], self.customer._confirmed)
        done3 = self.customer.propagate(rec2)
        self.assertEqual(done3["state"], "ACCEPTED", done3)
        self.assertEqual(self.restaurant.orders_received, [o_a])


# ------------------------------------------------------------------ SSRF ---
class SSRFTest(unittest.TestCase):
    def test_mapped_loopback_refused_even_when_paired(self):
        """Production + 127.0.0.1 paired: the plain loopback spelling
        is allowed (that is what pairing means), but its IPv4-mapped
        IPv6 re-spelling ::ffff:127.0.0.1 is refused. Pre-fix: True.
        Post-fix: False."""
        paired = ("127.0.0.1",)
        self.assertTrue(_valid_addr(
            ["127.0.0.1", 5000], addr_mode="production",
            paired_hosts=paired))
        self.assertFalse(_valid_addr(
            ["::ffff:127.0.0.1", 5000], addr_mode="production",
            paired_hosts=paired))

    def test_mapped_loopback_refused_when_paired_as_mapped(self):
        """Even pairing the mapped spelling itself does not admit
        it: the embedded loopback is judged, not the spelling."""
        self.assertFalse(_valid_addr(
            ["::ffff:127.0.0.1", 5000], addr_mode="production",
            paired_hosts=("::ffff:127.0.0.1",)))

    def test_ssrf_policy_controls_unchanged(self):
        """Controls: cloud metadata stays refused even paired;
        a mapped global address stays allowed; a mapped paired
        private host stays allowed (same host, no new access);
        unpaired loopback/private stay refused."""
        self.assertFalse(_valid_addr(
            ["169.254.169.254", 5000], addr_mode="production",
            paired_hosts=("169.254.169.254",)))
        self.assertTrue(_valid_addr(
            ["::ffff:8.8.8.8", 5000], addr_mode="production",
            paired_hosts=()))
        self.assertTrue(_valid_addr(
            ["::ffff:192.168.1.10", 5000], addr_mode="production",
            paired_hosts=("192.168.1.10",)))
        self.assertFalse(_valid_addr(
            ["127.0.0.1", 5000], addr_mode="production",
            paired_hosts=()))
        self.assertFalse(_valid_addr(
            ["192.168.1.10", 5000], addr_mode="production",
            paired_hosts=()))
        self.assertTrue(_valid_addr(
            ["192.168.1.10", 5000], addr_mode="production",
            paired_hosts=("192.168.1.10",)))

    def test_paired_addrs_have_no_network_injection_path(self):
        """Code-read guard for the report's documented bound:
        paired_addrs reach _valid_addr only from the operator
        (Phone/MeetingPoint constructors), never from any wire
        message. Every call site of _normalize_paired_addrs /
        paired_hosts= in v13.py must be a constructor or an
        explicit operator parameter -- no msg/beacon field."""
        import re
        src = open(v13.__file__).read()
        for m in re.finditer(r"paired_hosts\s*=\s*([^\n]+)", src):
            rhs = m.group(1)
            self.assertNotIn('msg', rhs)
            self.assertNotIn('beacon', rhs)
            self.assertNotIn('receipt', rhs)
        self.assertIn("_normalize_paired_addrs", src)


# --------------------------------------------------------------- controls ---
class ControlTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.tmp.name, "outbox.jsonl")
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(outbox=self.outbox)

    def tearDown(self):
        for p in self.points:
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

    def test_honest_flow_still_accepts(self):
        """The full honest flow must be untouched by every fix in
        this group: prepare -> confirm -> propagate -> ACCEPTED,
        exactly one order received."""
        order = copy.deepcopy(ORDER)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        self.assertEqual(len(prep["receipts"]), 2)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        done = self.customer.propagate(rec)
        self.assertEqual(done["state"], "ACCEPTED", done)
        self.assertEqual(self.restaurant.orders_received, [order])

    def test_beacon_save_load_roundtrip(self):
        """A meeting point's beacon table survives a restart
        through the (now validated) .bak path."""
        tmp = tempfile.mkdtemp(prefix="v13-e-ctrl-")
        sp = os.path.join(tmp, "mp.json")
        mp = MeetingPoint("mp", state_path=sp)
        ph = Phone("rest-1", "restaurant",
                   state_path=os.path.join(tmp, "r.json"))
        try:
            b = make_beacon(ph, "beni-suef")
            self.assertTrue(rpc(mp.addr, {"cmd": "announce", "proto": 1,
                                          "beacon": b}).get("ok"))
            mp.stop()
            mp2 = MeetingPoint("mp", state_path=sp)
            try:
                self.assertFalse(mp2._beacons_degraded)
                self.assertIn(ph.peer_id, mp2.beacons)
            finally:
                mp2.stop()
        finally:
            ph.stop()


if __name__ == "__main__":
    unittest.main()
