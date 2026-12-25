#!/usr/bin/env python3
"""v13.23 regressions, group D (fix round 4): D-M2 + D-M3 + D-L2.

* D-M2 (round-4, medium, proven live H7/H8): the consumed_quotes
  merge was silently skipped whenever the target state could not be
  read, and the rollback guard itself died with the .lock file it
  reads -- deleting .lock let a pre-acceptance bundle restore, and
  deleting .lock AND corrupting the state file let the same quote
  spend twice. Fix: restore fails CLOSED when a surviving target
  state has no tombstone beside it, when the target state is
  unreadable/corrupt, or when the target generation is newer than
  the bundle's; a skipped merge is now a loud refusal, never a
  silent pass. The same fix also merges the target's executed
  orders (orders_received) into the restored state, so a restore
  can no longer drop an execution and let its client_request_id
  re-execute (the D-M2 margin note).
* D-M3 (round-4, medium, proven live H4): the device_id check
  (L6) was bypassed by re-signing the manifest -- the MAC key IS
  the phone key, and a twin holds the same key. Fix, part 1:
  stripping device_id from the manifest is now refused when the
  target state carries one (unless allow_legacy). Fix, part 2
  (honest documentation, no code can do it): rewriting the id
  and re-MACing still passes -- device_id is an ACCIDENT guard,
  not a security boundary against a deliberate key holder; the
  test below records that residual instead of claiming otherwise.
* D-L2 (round-4, low, documented residual, re-verified live
  here): replaying an old bundle onto FRESH paths still re-spends
  a quote -- D-M2 changes nothing there, because fresh paths have
  no surviving state or tombstone to anchor against. No external
  monotonic anchor exists in this model.

Tests that encode a fix fail on v13.23-work (== v13.22-work) and
pass on the fixed copy; guard/residual tests pass on both and are
marked as such.

Run: python3 -m unittest -v test_v1323_fix_D
"""
import copy
import hashlib
import hmac
import os
import shutil
import tempfile
import unittest

import v13
from test_v13 import ORDER, make_world
from v13 import (COMMIT_MAX_AGE, PROTOCOL_VERSION, KeyPair, Phone,
                 canonical, now_s, restore_backup, rpc, sha256_hex,
                 sign_body, _strict_json, _subkey)


def _free_order(rest, cust, crid):
    """Zero-total quoted order (discount 9000). Returns (order, quote)."""
    items = copy.deepcopy(ORDER["items"])
    quote = rest.make_quote(
        items, cust.key.pub_b64, delivery_fee_piasters=0,
        discount_piasters=9000, ttl=900, address=ORDER["address"])
    assert quote["total_piasters"] == 0
    return {"restaurant": rest.peer_id, "items": items,
            "address": ORDER["address"], "client_request_id": crid,
            "total_piasters": 0, "quote": quote}, quote


def _remac_state(path, key, mutate):
    """Rewrite a state file in place (parsed -> mutated -> re-MACed
    with the state-mac-v2 subkey), like _rebuild_state_with_consumed
    does. The tombstone is left stale on purpose: a valid state MAC
    is the loader's authority, so the file still loads."""
    with open(path, "rb") as fh:
        parsed = _strict_json(fh.read())
    mutate(parsed)
    parsed.pop("mac", None)
    body = canonical(parsed,
                     budget_nodes=v13.STATE_CANONICAL_BUDGET)
    parsed["mac"] = hmac.new(
        _subkey(key.priv, "state-mac-v2"),
        b"3mac-state-v2|" + body, hashlib.sha256).hexdigest()
    with open(path, "wb") as fh:
        fh.write(canonical(
            parsed, budget_nodes=v13.STATE_CANONICAL_BUDGET))


def _remac_manifest(bundle_dir, key, mutate):
    """Rewrite a bundle's manifest.json with a fresh MAC under the
    same phone key (what any key holder can do)."""
    path = os.path.join(bundle_dir, "manifest.json")
    with open(path, "rb") as fh:
        man = _strict_json(fh.read())
    mutate(man)
    man.pop("mac", None)
    man["mac"] = hmac.new(
        _subkey(key.priv, "backup-manifest-v1"),
        b"3mac-backup-manifest-v1|" + canonical(man),
        hashlib.sha256).hexdigest()
    with open(path, "wb") as fh:
        fh.write(canonical(man) + b"\n")


class DBWorld(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (self.points, self.restaurant, self.peers, self.customer,
         self.rest_b, self.peer_bs) = make_world(
            outbox=os.path.join(self.tmp.name, "outbox.jsonl"))
        self.extra = []

    def tearDown(self):
        for p in self.points:
            try:
                p.stop()
            except Exception:
                pass
        for ph in [self.restaurant, self.customer, *self.peers,
                   *self.extra]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def accept_free_order(self, crid, restaurant_addr=None):
        """Full prepare/confirm for a zero-total quoted order; commit
        goes via propagate, or by direct RPC when restaurant_addr is
        given (twin-restaurant flows). Returns (order, quote, rec)."""
        order, quote = _free_order(self.restaurant, self.customer,
                                   crid)
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        if restaurant_addr is None:
            done = self.customer.propagate(rec)
            self.assertEqual(done["state"], "ACCEPTED", done)
        else:
            done = rpc(restaurant_addr,
                       {"cmd": "commit", "proto": PROTOCOL_VERSION,
                        "commit": rec["commit"],
                        "peer_addrs": rec["peer_addrs"],
                        "receipts": rec["receipts"],
                        "blob": rec["blob"]})
            self.assertIn("accept", done, done)
        return order, quote, rec

    def accept_plain_order(self, crid, restaurant_addr=None):
        """Full prepare/confirm for a NO-QUOTE order (total ==
        subtotal, 9000). Returns (order, rec)."""
        order = {"restaurant": self.restaurant.peer_id,
                 "items": copy.deepcopy(ORDER["items"]),
                 "address": ORDER["address"],
                 "client_request_id": crid, "total_piasters": 9000}
        prep = self.customer.prepare(order, self.rest_b, self.peer_bs)
        self.assertEqual(prep["state"], "PREPARED", prep)
        rec = self.customer.confirm(prep, order)
        self.assertEqual(rec["state"], "CONFIRMED_LOCAL", rec)
        if restaurant_addr is None:
            done = self.customer.propagate(rec)
            self.assertEqual(done["state"], "ACCEPTED", done)
        else:
            done = rpc(restaurant_addr,
                       {"cmd": "commit", "proto": PROTOCOL_VERSION,
                        "commit": rec["commit"],
                        "peer_addrs": rec["peer_addrs"],
                        "receipts": rec["receipts"],
                        "blob": rec["blob"]})
            self.assertIn("accept", done, done)
        return order, rec

    def _resend_commit(self, rec, addr):
        """Resend a recorded commit verbatim (the re-presentation
        path: same nonce/hash/blob/receipts)."""
        return rpc(addr, {"cmd": "commit", "proto": PROTOCOL_VERSION,
                          "commit": rec["commit"],
                          "peer_addrs": rec["peer_addrs"],
                          "receipts": rec["receipts"],
                          "blob": rec["blob"]})

    # ---- D-M2: H7/H8 ---------------------------------------------
    def test_dm2_h7_lock_deleted_refused(self):
        # H7: bundle exported before acceptance; accept Q1; delete
        # ONLY the .lock file. Before the fix the restore was
        # ALLOWED (guard gone with the file; only the merge saved
        # the money). After: refused -- a surviving state file with
        # no tombstone beside it has no rollback anchor.
        bundle = os.path.join(self.tmp.name, "bundle-h7")
        self.restaurant.export_backup(bundle)
        _o1, q1, _r1 = self.accept_free_order("dm2-h7-o1")
        self.assertIn(q1["quote_id"],
                      self.restaurant._consumed_quotes)
        self.restaurant.stop()
        os.unlink(self.restaurant.state_path + ".lock")
        with open(self.restaurant.state_path, "rb") as fh:
            before = fh.read()
        with self.assertRaises(ValueError) as ctx:
            restore_backup(bundle, self.restaurant.state_path, None,
                           self.restaurant.key)
        self.assertIn("tombstone", str(ctx.exception))
        # The refusal touches nothing.
        with open(self.restaurant.state_path, "rb") as fh:
            self.assertEqual(fh.read(), before)
        self.assertFalse(os.path.lexists(
            self.restaurant.state_path + ".lock"))

    def test_dm2_h8_corrupt_state_refused(self):
        # H8: .lock deleted AND the state file replaced with garbage
        # bytes. Before the fix the restore was ALLOWED, the merge
        # silently kept nothing, and a second order with the same
        # quote Q1 was ACCEPTED (double spend). After: refused LOUD.
        bundle = os.path.join(self.tmp.name, "bundle-h8")
        self.restaurant.export_backup(bundle)
        _o1, q1, _r1 = self.accept_free_order("dm2-h8-o1")
        self.restaurant.stop()
        os.unlink(self.restaurant.state_path + ".lock")
        with open(self.restaurant.state_path, "wb") as fh:
            fh.write(b"GARBAGE-NOT-JSON")
        with self.assertRaises(ValueError) as ctx:
            restore_backup(bundle, self.restaurant.state_path, None,
                           self.restaurant.key)
        msg = str(ctx.exception)
        self.assertTrue("tombstone" in msg or "unreadable" in msg
                        or "corrupt" in msg, msg)
        # The refusal touches nothing: the garbage is still there
        # for the operator to deal with explicitly.
        with open(self.restaurant.state_path, "rb") as fh:
            self.assertEqual(fh.read(), b"GARBAGE-NOT-JSON")

    def test_dm2_corrupt_state_with_lock_refused_loud(self):
        # Same corruption, tombstone INTACT: the merge used to be
        # silently skipped (merged_consumed = None) and the restore
        # allowed. After: the unreadable target state is a loud
        # refusal -- the merge never silently skips again. (The
        # tombstone alone cannot save this case: it anchors a
        # generation, not the consumed-quotes map.)
        bundle = os.path.join(self.tmp.name, "bundle-h8b")
        self.restaurant.export_backup(bundle)
        _o1, q1, _r1 = self.accept_free_order("dm2-h8b-o1")
        self.restaurant.stop()
        with open(self.restaurant.state_path, "wb") as fh:
            fh.write(b"GARBAGE-NOT-JSON")
        with self.assertRaises(ValueError) as ctx:
            restore_backup(bundle, self.restaurant.state_path, None,
                           self.restaurant.key)
        self.assertIn("unreadable", str(ctx.exception))

    def test_dm2_malformed_consumed_quotes_refused_loud(self):
        # Merge-skip, unit-shaped: target state parses and its MAC
        # verifies, but consumed_quotes carries a malformed entry.
        # Before the fix the merge loop silently dropped the bad
        # entry and the restore was ALLOWED. After: refused -- a
        # state file _load_state would mark corrupt is not a merge
        # source. Generations are kept equal here so ONLY the
        # merge validation is under test (no rollback guard in the
        # way).
        _o1, q1, _r1 = self.accept_free_order("dm2-mal-o1")
        bundle = os.path.join(self.tmp.name, "bundle-mal")
        self.restaurant.export_backup(bundle)
        with open(os.path.join(bundle, "state"), "rb") as fh:
            bundle_gen = _strict_json(fh.read())["generation"]
        self.assertEqual(self.restaurant._state_generation, bundle_gen)
        self.restaurant.stop()
        _remac_state(self.restaurant.state_path, self.restaurant.key,
                     lambda d: d.update(
                         {"consumed_quotes":
                          {"zz" * 16: "not-an-int"}}))
        with self.assertRaises(ValueError) as ctx:
            restore_backup(bundle, self.restaurant.state_path, None,
                           self.restaurant.key)
        self.assertIn("consumed_quotes", str(ctx.exception))

    # ---- D-M2 margin: orders_received merge -----------------------
    def test_dm2_orders_merge_closes_crid_replay(self):
        # L8a shape, but the target-only order has NO quote, so the
        # consumed-quotes merge cannot save it: only the merged
        # orders_received (crid guard) can. R1 accepts quoted o1;
        # R2 (same key/lineage, copied state files) accepts plain
        # o2 (crid, no quote); R1's older bundle is restored over
        # R2. Before the fix the restore dropped o2 from
        # orders_received and re-presenting o2 was ACCEPTED a second
        # time. After: o2 survives the restore and the re-presentation
        # is refused.
        _o1, q1, _r1 = self.accept_free_order("dm2-ord-o1")
        rest1 = self.restaurant
        p2_dir = os.path.join(self.tmp.name, "r2")
        os.mkdir(p2_dir)
        state2 = os.path.join(p2_dir, "state.json")
        for suffix in ("", ".lock", ".seen"):
            src = rest1.state_path + suffix
            if os.path.lexists(src):
                shutil.copyfile(src, state2 + suffix)
        rest2 = Phone("restaurant-2", "restaurant",
                      state_path=state2, key=rest1.key)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        o2, rec2 = self.accept_plain_order(
            "dm2-ord-o2", restaurant_addr=rest2.addr)
        self.assertEqual([o.get("client_request_id")
                          for o in rest2.orders_received],
                         ["dm2-ord-o1", "dm2-ord-o2"])
        with rest1._state_file_lock(), rest1._lock:
            rest1._save_state()
        self.assertEqual(rest1._state_generation,
                         rest2._state_generation)
        bundle1 = os.path.join(self.tmp.name, "bundle-r1")
        rest1.export_backup(bundle1)
        rest2.stop()
        restore_backup(bundle1, state2, None, rest1.key)
        rest3 = Phone("restaurant-3", "restaurant",
                      state_path=state2, key=rest1.key)
        self.extra.append(rest3)
        self.assertFalse(rest3._state_corrupt)
        # The target's executed order survives the restore.
        self.assertEqual([o.get("client_request_id")
                          for o in rest3.orders_received],
                         ["dm2-ord-o1", "dm2-ord-o2"])
        # Re-presenting o2 verbatim is refused (crid guard), not
        # executed a second time.
        reply = self._resend_commit(rec2, rest3.addr)
        self.assertNotIn("accept", reply, reply)
        self.assertEqual([o.get("client_request_id")
                          for o in rest3.orders_received],
                         ["dm2-ord-o1", "dm2-ord-o2"])

    def test_dm2_legit_restore_and_merge_still_work(self):
        # Control (L8a shape, quoted orders): a legit restore of
        # R1's bundle over R2's paths still succeeds, the
        # consumed-quotes merge still keeps Q2 -- and now the
        # orders merge keeps o2 as well (before the fix orders
        # came back as [o1] only).
        _o1, q1, _r1 = self.accept_free_order("dm2-leg-o1")
        rest1 = self.restaurant
        p2_dir = os.path.join(self.tmp.name, "r2")
        os.mkdir(p2_dir)
        state2 = os.path.join(p2_dir, "state.json")
        for suffix in ("", ".lock", ".seen"):
            src = rest1.state_path + suffix
            if os.path.lexists(src):
                shutil.copyfile(src, state2 + suffix)
        rest2 = Phone("restaurant-2", "restaurant",
                      state_path=state2, key=rest1.key)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        _o2, q2, _r2 = self.accept_free_order(
            "dm2-leg-o2", restaurant_addr=rest2.addr)
        self.assertEqual(set(rest2._consumed_quotes),
                         {q1["quote_id"], q2["quote_id"]})
        with rest1._state_file_lock(), rest1._lock:
            rest1._save_state()
        self.assertEqual(rest1._state_generation,
                         rest2._state_generation)
        bundle1 = os.path.join(self.tmp.name, "bundle-r1")
        manifest = rest1.export_backup(bundle1)
        self.assertIn("consumed_quotes_fp", manifest)
        rest2.stop()
        restore_backup(bundle1, state2, None, rest1.key)
        rest3 = Phone("restaurant-3", "restaurant",
                      state_path=state2, key=rest1.key)
        self.extra.append(rest3)
        self.assertFalse(rest3._state_corrupt)
        self.assertEqual(set(rest3._consumed_quotes),
                         {q1["quote_id"], q2["quote_id"]})
        self.assertEqual([o.get("client_request_id")
                          for o in rest3.orders_received],
                         ["dm2-leg-o1", "dm2-leg-o2"])
        # Money proof (as in L8a): a third order reusing Q2 is
        # refused.
        order3, _q3 = _free_order(self.restaurant, self.customer,
                                  "dm2-leg-o3")
        order3 = {**order3, "quote": q2,
                  "total_piasters": q2["total_piasters"]}
        prep3 = self.customer.prepare(order3, self.rest_b,
                                      self.peer_bs)
        self.assertEqual(prep3["state"], "PREPARED", prep3)
        rec3 = self.customer.confirm(prep3, order3)
        self.assertEqual(rec3["state"], "CONFIRMED_LOCAL", rec3)
        done3 = rpc(rest3.addr,
                    {"cmd": "commit", "proto": PROTOCOL_VERSION,
                     "commit": rec3["commit"],
                     "peer_addrs": rec3["peer_addrs"],
                     "receipts": rec3["receipts"],
                     "blob": rec3["blob"]})
        self.assertNotIn("accept", done3, done3)

    # ---- D-M2 guards that must NOT change -------------------------
    def test_dm2_state_deleted_but_lock_survives_refused(self):
        # GUARD (passes before and after): the tombstone alone
        # still refuses the rollback when its file survives.
        bundle = os.path.join(self.tmp.name, "bundle-g1")
        self.restaurant.export_backup(bundle)
        self.accept_free_order("dm2-g1-o1")
        self.restaurant.stop()
        os.unlink(self.restaurant.state_path)
        with self.assertRaises(ValueError) as ctx:
            restore_backup(bundle, self.restaurant.state_path, None,
                           self.restaurant.key)
        self.assertIn("rollback", str(ctx.exception))

    def test_dm2_fully_wiped_target_is_fresh_path_documented(self):
        # DOCUMENTED RESIDUAL (passes before and after): state +
        # tombstone (+ seen) all deleted == a wiped device, which
        # is indistinguishable from a reinstall, so the restore is
        # allowed. The wipe itself is the explicit operator act
        # that discards the consumption history.
        bundle = os.path.join(self.tmp.name, "bundle-g2")
        self.restaurant.export_backup(bundle)
        _o1, q1, _r1 = self.accept_free_order("dm2-g2-o1")
        self.restaurant.stop()
        for suffix in ("", ".lock", ".seen"):
            p = self.restaurant.state_path + suffix
            if os.path.lexists(p):
                os.unlink(p)
        restore_backup(bundle, self.restaurant.state_path, None,
                       self.restaurant.key)
        rest2 = Phone("restaurant-2", "restaurant",
                      state_path=self.restaurant.state_path,
                      key=self.restaurant.key)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        self.assertEqual(rest2._consumed_quotes, {})

    # ---- D-L2: fresh-path replay, re-verified live ----------------
    def test_dl2_fresh_path_replay_unchanged_documented(self):
        # DOCUMENTED RESIDUAL (passes before and after -- D-M2
        # changes NOTHING here): bundle exported before acceptance,
        # restored onto FRESH paths, quote re-spent. D-M2's anchors
        # (surviving target state / tombstone) do not exist on
        # fresh paths, so there is nothing to compare against; no
        # anchor inside this model can detect this replay without
        # an external monotonic anchor.
        bundle = os.path.join(self.tmp.name, "bundle-dl2")
        self.restaurant.export_backup(bundle)
        _o1, q1, _r1 = self.accept_free_order("dm2-dl2-o1")
        self.assertIn(q1["quote_id"],
                      self.restaurant._consumed_quotes)
        self.restaurant.stop()
        fresh = os.path.join(self.tmp.name, "fresh.json")
        restore_backup(bundle, fresh, None, self.restaurant.key)
        rest2 = Phone("restaurant-2", "restaurant",
                      state_path=fresh, key=self.restaurant.key)
        self.extra.append(rest2)
        self.assertFalse(rest2._state_corrupt)
        self.assertEqual(rest2._consumed_quotes, {})
        self.assertEqual(rest2.orders_received, [])
        # Second order, same quote, on the fresh-path phone.
        o2 = {"restaurant": rest2.peer_id,
              "items": copy.deepcopy(ORDER["items"]),
              "address": ORDER["address"],
              "client_request_id": "dm2-dl2-o2",
              "total_piasters": 0, "quote": q1}
        prep2 = self.customer.prepare(o2, self.rest_b, self.peer_bs)
        self.assertEqual(prep2["state"], "PREPARED", prep2)
        rec2 = self.customer.confirm(prep2, o2)
        self.assertEqual(rec2["state"], "CONFIRMED_LOCAL", rec2)
        reply2 = rpc(rest2.addr,
                     {"cmd": "commit", "proto": PROTOCOL_VERSION,
                      "commit": rec2["commit"],
                      "peer_addrs": rec2["peer_addrs"],
                      "receipts": rec2["receipts"],
                      "blob": rec2["blob"]})
        self.assertIn("accept", reply2, reply2)
        self.assertEqual(len(rest2.orders_received), 1)


class DTwins(unittest.TestCase):
    """D-M3: twin phones, same key, different device lineage."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.key = KeyPair()
        self.state_a = os.path.join(self.tmp.name, "a.json")
        self.state_b = os.path.join(self.tmp.name, "b.json")
        self.phone_a = Phone("twin-a", "restaurant",
                             state_path=self.state_a, key=self.key)
        self.phone_b = Phone("twin-b", "restaurant",
                             state_path=self.state_b, key=self.key)
        self.extra = []

    def tearDown(self):
        for ph in [self.phone_a, self.phone_b, *self.extra]:
            try:
                ph.stop()
            except Exception:
                pass
        self.tmp.cleanup()

    def _bundles(self):
        self.assertTrue(self.phone_a._persist_confirmed_marker(
            "aa" * 16, "11" * 32, now_s() + 3600))
        self.assertTrue(self.phone_b._persist_confirmed_marker(
            "bb" * 16, "22" * 32, now_s() + 3600))
        bundle_a = os.path.join(self.tmp.name, "bundle-a")
        bundle_b = os.path.join(self.tmp.name, "bundle-b")
        manifest_a = self.phone_a.export_backup(bundle_a)
        manifest_b = self.phone_b.export_backup(bundle_b)
        self.assertIn("device_id", manifest_a)
        self.assertIn("device_id", manifest_b)
        self.assertNotEqual(manifest_a["device_id"],
                            manifest_b["device_id"])
        return bundle_a, bundle_b, manifest_a, manifest_b

    def test_dm3_control_sideways_still_refused(self):
        # GUARD (passes before and after): unmodified sideways
        # restore is refused -- the accident guard still works.
        bundle_a, bundle_b, _ma, _mb = self._bundles()
        self.phone_a.stop()
        with self.assertRaises(ValueError) as ctx:
            restore_backup(bundle_b, self.state_a, None, self.key)
        self.assertIn("device mismatch", str(ctx.exception))
        # The refusal leaves the target intact.
        a2 = Phone("twin-a2", "restaurant", state_path=self.state_a,
                   key=self.key)
        self.extra.append(a2)
        self.assertFalse(a2._state_corrupt)
        self.assertIn("aa" * 16, a2._confirmed_markers)
        self.assertNotIn("bb" * 16, a2._confirmed_markers)
        a2.stop()

    def test_dm3_attack2_stripped_device_id_refused(self):
        # D-M3 attack 2: delete device_id from B's manifest and
        # re-MAC with the same key. Before the fix this was ALLOWED
        # (the check was skipped when the manifest omitted the
        # field). After: refused -- a manifest that omits the id
        # while the target state carries one is inconsistent.
        _ba, bundle_b, _ma, _mb = self._bundles()
        stripped = os.path.join(self.tmp.name, "bundle-b-stripped")
        shutil.copytree(bundle_b, stripped)
        _remac_manifest(stripped, self.key,
                        lambda m: m.pop("device_id", None))
        self.phone_a.stop()
        with self.assertRaises(ValueError) as ctx:
            restore_backup(stripped, self.state_a, None, self.key)
        self.assertIn("device id", str(ctx.exception))

    def test_dm3_attack1_rewrite_still_allowed_documented(self):
        # DOCUMENTED RESIDUAL (passes before and after -- NO code
        # in this model can close it): rewrite B's manifest
        # device_id to A's and re-MAC with the same key. ALLOWED,
        # because the MAC key IS the phone key and the twin holds
        # it. device_id is an accident guard only: it stops a
        # mistaken sideways restore, not a deliberate restore by
        # a key holder. Closing this would need an anchor the key
        # holder does not control (external device identity), which
        # does not exist in this model.
        _ba, bundle_b, manifest_a, _mb = self._bundles()
        forged = os.path.join(self.tmp.name, "bundle-b-forged")
        shutil.copytree(bundle_b, forged)
        _remac_manifest(
            forged, self.key,
            lambda m: m.update({"device_id": manifest_a["device_id"]}))
        self.phone_a.stop()
        restore_backup(forged, self.state_a, None, self.key)
        a_check = Phone("twin-a3", "restaurant",
                        state_path=self.state_a, key=self.key)
        self.extra.append(a_check)
        self.assertFalse(a_check._state_corrupt)
        self.assertEqual(sorted(a_check._confirmed_markers),
                         ["bb" * 16])
        a_check.stop()

    def test_dm3_stripped_device_id_allowed_only_in_legacy_window(self):
        # The attack-2 refusal above has one explicit escape hatch:
        # inside the legacy-migration window (allow_legacy=True) a
        # pre-fix bundle without a device id is still restorable
        # over a target that carries one -- that is the migration
        # path, and it requires the operator to opt into it.
        _ba, bundle_b, _ma, _mb = self._bundles()
        stripped = os.path.join(self.tmp.name, "bundle-b-stripped2")
        shutil.copytree(bundle_b, stripped)
        _remac_manifest(stripped, self.key,
                        lambda m: m.pop("device_id", None))
        self.phone_a.stop()
        restore_backup(stripped, self.state_a, None, self.key,
                       allow_legacy=True)
        a_check = Phone("twin-a3", "restaurant",
                        state_path=self.state_a, key=self.key)
        self.extra.append(a_check)
        self.assertFalse(a_check._state_corrupt)
        self.assertEqual(sorted(a_check._confirmed_markers),
                         ["bb" * 16])
        a_check.stop()


if __name__ == "__main__":
    unittest.main()
