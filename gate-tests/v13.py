#!/usr/bin/env python3
"""3Mac serverless v13 prototype (local simulation, stdlib only), hardened.

Design agreed 2026-12-22: phones direct, many discovery-only meeting
points, order pre-prepared with 2 signed storage receipts from distinct
peers, instant local confirm, explicit states, retry until signed accept.

Hardening pass 2026-12-22 (adversarial review): identity is bound to the
public key (peer_id == key fingerprint, labels/roles are untrusted
display data), receipts are bound to the exact beacon peer+key chosen,
fetch-back proves possession before a receipt counts, fetch requires a
signature from the customer/restaurant key, revision-bound storage,
accepts are signature-verified by the customer, duplicate commits are
serialized + optionally persisted, all inputs are schema/size bounded,
signed payloads are domain-separated, ECDSA is low-s only, public keys
are on-curve validated, torn outbox lines are tolerated.

Deep-audit pass 2026-12-22 (invariants + fuzz + property + race + crypto
+ Sybil): see README "Deep audit pass" and test_audit.py. Invariants:
I1 confirm returns a record only for the exact basket hash prepared;
I2 restaurant accepts only with 2 distinct signed receipts matching the
commit (no prepare bypass); I3 exactly one accepted order per nonce;
I4 no false success state; I5 canonical signing bytes are unambiguous
(strict JSON types); I6 peer receipts are host-diverse when distinct
hosts are available (Sybil cost-raising, not proof of distinct humans).

Honest limits: this is still a localhost simulation. It cannot prove
Egyptian carrier NAT reachability, Android background behavior, or that
two distinct keys are two distinct humans/devices (Sybil). Pure-Python
crypto is not constant-time. No absolute "100% no bugs" claim is made.

Crypto-audit pass v13.9 (2026-12-22): order blobs are v5 AAD-bound to
customer+restaurant+nonce+revision+order_id, the plaintext wrapper
binds customer_pub and a secret hash salt (peers see no deterministic
basket hash), store/fetch/proof require the intended peer_id outside
an explicit legacy-migration window, request ids are 128-bit, deeply
nested JSON is rejected before the parser recurses, challenge signing
is rate-bounded, and degenerate ephemeral keys fail closed.
PRODUCTION BLOCKERS (documented, not fixed by this prototype): custom
non-constant-time P-256/ECDSA/ECDH must be replaced by an audited
library with Keystore-backed keys; raw TCP must become mutually
authenticated encrypted sessions (TLS 1.3/Noise) binding proofs to the
session; static-key decryption has no forward secrecy and there is no
key rotation/revocation or separate sign/encrypt keys; restaurant
identity needs a pinned registry certificate (prepare refuses an
unpinned restaurant in production mode, and production/require_quote
orders must carry a live restaurant-signed quote binding the exact
items, fees, discount and total -- customer-asserted prices alone
never accept there; unquoted orders are simulation-only);
durable state is MAC-protected but not encrypted at rest.
Privacy pass v13.11 (2026-12-22): order plaintext padded to size
buckets inside the encrypted wrapper; beacons carry a generic
label (never the phone label) and a second-aligned seq (no
microsecond clock fingerprint); fetch/proof/store/commit error
replies are uniform where distinct errors would be an existence
oracle for non-parties; decrypted-order retention is capped at
MAX_ORDERS_RETAINED and expired outbox commits are pruned on
load.  Residual metadata (documented, not solved): peers and
meeting points still see region, role, addresses, key
fingerprints, timing, and coarse size class; raw TCP still
exposes that metadata to network observers until TLS/Noise.
Recovery/backup pass v13.12 (2026-12-22): the anti-rollback
tombstone is a dual-slot MACed record (a crash-torn slot falls back
to the previous slot instead of bricking or bypassing), an empty/
missing tombstone no longer silently accepts a rolled-back state,
seen-journal and outbox existence are anchored in the tombstone so
deleting either fails closed, the unchanged-state fast path still
checks the tombstone, a failed save does not consume a generation,
private-file creation fsyncs the parent directory, and
export_backup/restore_backup move the whole durable file set with a
hash manifest, refusing rollback and wrong-key restores.  The
private key is never in the backup bundle: it must come from the
device Keystore, and restoring a full old bundle including the
tombstone remains local-device destruction, undetectable here.
API-robustness pass v13.13 (2026-12-22): every public entry point
validates exact types/bounds and fails with ValueError/Down (never a
leaked AttributeError/TypeError from foreign objects), inputs are
snapshotted and outputs deep-copied at API boundaries so caller
mutation cannot poison caches or durable records, lone-surrogate
strings are rejected up front, and a stopped phone fails honestly
instead of announcing/preparing as if alive.
Protocol-versioning pass v13.14 (2026-12-22): every wire envelope and
every signed body carries an explicit "proto": 1, signed bytes are
domain-separated by protocol version AND message type (a signature
for one type/version/app can never verify as another), unknown or
future versions fail closed before any signature work, and durable
state carries a schema version.  Pre-versioning signed bodies are
accepted ONLY for durable commit/receipt/accept/quote artifacts
inside the explicit legacy-migration window -- never for short-lived
wire bodies (beacon/store/fetch/proof/challenge), and never as a
silent downgrade: a present-but-wrong proto is always refused.
State/races/chaos pass v13.15 (2026-12-22): a save that fails after
the atomic replace (dir fsync / tombstone / readback) clears the
validated-state hash cache so the next refresh reconciles memory
with the durable file instead of keeping a rolled-back in-memory
view (which could lose a stored copy or double-accept on retry);
state body mutation during serialization is detected before any
write; global work pools are queue-bounded with per-operation
deadlines and abandoned store/heal work is cancelled before it can
act; the accept loop survives thread-start failure and never spawns
a handler after stop; server reads have a total deadline (no
slow-drip slot exhaustion); stop is rechecked under the mutating
lock in fetch/proof/challenge/meeting-point/store-receipt/commit
paths; confirm takes the same per-crid stripe as prepare and
refuses a basket superseded by a newer revision; confirmed-nonce
dedupe evidence is never silently evicted when there is no durable
outbox to fall back on (expired entries prune, otherwise confirm
fails closed); durable path aliasing (state/outbox/derived files,
reserved suffixes, symlinked directories) is rejected or
canonicalized so file-lock ranks cannot invert.  Confirmed-nonce
markers live in shared durable state, so two instances of one
identity sharing a state file cannot confirm different baskets
under one nonce even with different/no outboxes; a stopped phone
cannot create a new confirmation or beacon; an oversized seen
journal compacts instead of bricking fetch/proof forever.
Attack pass v13.17 (2026-12-22): degenerate known-private-key
identities (k*G, tiny k) are rejected centrally in pub_from_b64 so
beacons/quotes/receipts/accepts cannot be forged for them; peers
sign store receipts only for v5 blobs whose AAD binds the exact
customer/restaurant/nonce/revision context (and confirm rechecks
it), so CONFIRMED_LOCAL cannot promise an undeliverable blob;
quotes may bind the delivery address, are single-use at accept
(consumed quote_ids persisted in state), and an order confirmed
while its quote was live still accepts after quote expiry if the
restaurant was offline (liveness judged at commit time); the
legacy-migration deadline is re-evaluated on every access, not
only at construction; refresh_record keeps the highest-seq beacon
per identity; receipt revision is exact-int checked; the line
reader scans only new chunks (no quadratic byte-drip CPU).
"""
import base64
import bisect
import copy
import contextlib
import errno
from fractions import Fraction
try:
    import fcntl
except ImportError:                      # non-POSIX: in-process lock only
    fcntl = None
import hashlib
import hmac
import ipaddress
import itertools
import json
import os
import queue
import random
import re
import secrets
import socket
import threading
import time
import unicodedata
import weakref
from concurrent.futures import ThreadPoolExecutor, as_completed

MAX_MSG = 262144          # bytes, one JSON line either direction
MAX_ORDER = 65536         # bytes, canonical plaintext order
MAX_CT = 98304            # bytes, ciphertext
MAX_BEACONS = 128         # per lookup reply processed
# v13.29-fix-B (round-10, attack-9 angle 2): how many of the
# OLDEST beacons a lookup window always carries (the seniority
# anchor).  Twice the seniority core: the core plus the next
# four most established members.  An endpoint that arrived
# before a flood can never be hidden from a lookup by offset
# manipulation, because seniority is point-observed and a
# later arrival cannot outrank it.
LOOKUP_SENIOR_ANCHOR = 8
MAX_PEERS_RACE = 8
MAX_STORED = 512          # per phone
MAX_ACCEPTED = 65536      # per restaurant (in-memory index)
# v13.25-fix (round-5 L6): the executed-identity index gets its
# OWN cap, 1,000,000 digests -- NOT the shared MAX_ACCEPTED.
# Round 5 proved live (probe9) that the old 65,536 FIFO cap lets
# a re-presentation re-execute after 65,536 later acceptances +
# the 7-day horizon + eviction from the 256-order retention: the
# "permanent" index was permanent for only ~56 days at the
# documented max rate (1170 orders/day).  A truly uncapped index
# is unsafe here -- the state file is rewritten in full (canonical
# + MAC + fsync) on EVERY accept, so unbounded growth is a
# slow-brick of the restaurant phone -- so the bound is raised
# 15x instead of removed: 1,000,000 executions is ~2.3 years at
# max rate, and the state file stays bounded in practice (each
# entry ~150 bytes; 1M entries is the fail-closed ceiling, not a
# target).  The residual is now quantified, not open-ended:
# re-execution needs 1,000,000 later executions + 7 days +
# retention eviction.  All five gates that enforced the old cap
# (record, load validation, load migration prune, save guard,
# backup-restore merge) use this constant; the other structures
# keep MAX_ACCEPTED.
MAX_EXECUTED_INDEX = 1000000  # digests in the executed index
# v13.26-fixC (round-6 D4): MAX_EXECUTED_INDEX no longer caps the
# LIVE index -- it is retained only as the load guard for LEGACY
# state files (pre-fix "executed" flat dicts, which a v13.25 writer
# could never have saved above this cap).  The live index now lives
# in a packed append-only sidecar (see below): capping it at 1M
# bricked the restaurant, because a 1M-entry dict cannot be saved
# at all (canonical budget 2M nodes; 1M digests x 2 nodes -- proven
# live in round 6: save fails at 1M with ValueError, state too
# large past ~860k, and save alone passes the 2s rpc timeout past
# ~400-500k).  The sidecar removes the cap instead of raising it:
# no execution identity is ever evicted again, so the D-H1 property
# (a crid re-prepare years later is still refused) now holds
# without any lifetime bound, and the state file stays small.
#
# Sidecar format (state_path + ".executed", 0600, append-only):
# a flat concatenation of fixed 40-byte records, no header --
# 32-byte raw digest + 8-byte big-endian accept ts.  At 40 bytes
# per execution the file grows ~47KB/day at the documented max
# rate (1170/day), ~17MB/year; it is never rewritten except for a
# one-time legacy migration and a backup restore (both rewrite
# state + sidecar together, under the restore journal / the old
# state's legacy dict, so a crash mid-rewrite still loads).  No
# compaction, no rotation: rewriting it on every accept would
# re-introduce the D4 cost it exists to remove, and its growth
# does not touch save latency, state size, or the canonical
# budget -- the three quantities D4 bricked.
#
# Crash consistency (ordering: state file FIRST, sidecar second):
# the state file carries a bounded tail -- the newest
# EXECUTED_TAIL_KEEP digests -- plus the executed count and the
# sha256 + record count of the sidecar as of the START of the save
# (i.e. before this save's appends).  A crash between the state
# replace and the sidecar append therefore still loads: the tail
# bridges the gap (load = sidecar records + tail), the count
# cross-checks the union, and the sidecar hash must match the
# first `sidecar_records` records exactly, so a truncated or
# substituted sidecar fails closed instead of silently dropping
# dedupe evidence; and the MACed count cross-checks the union,
# so a forged append (which would grow the union past the
# count) is caught too.  When the flush REBUILDS the sidecar
# whole (v13.27-fixB, round-7 R7-M2), _save_state_inner writes
# the state file a second time after the flush, re-anchoring it
# to the rebuilt sidecar -- the pre-flush anchor would describe
# bytes the rebuild replaced.  The rebuild packs in insertion
# order, so even a crash between the flush and the re-anchor
# still loads against the old anchor (the old sidecar bytes are
# a prefix of the rebuilt sidecar).
# The reverse order (sidecar first) would lose the order itself
# on a crash in the window -- a digest with no order behind it,
# refused on retry -- while this order loses nothing: the order
# and its digest are durable in the state file first.
EXECUTED_SIDECAR_RECORD = 40   # 32-byte digest + 8-byte ts
EXECUTED_TAIL_KEEP = 1024      # newest digests carried in the state
MAX_EXECUTED_SIDECAR_BYTES = 256 * 1024 * 1024  # 6.4M executions
# v13.21-fix8: 8192 with 7-day retention refused EVERY new order
# after ~1170 orders/day (round-2 defensive #3). 65536 admits
# ~9300/day with the same 7-day window; the fail-closed caps
# (per-customer 256, byte/retention trims) still bound abuse.
MAX_CONN = 32             # concurrent connections per simulated phone
MAX_CONN_PER_IP = 24      # one source cannot take every slot
# v13.29-fix-A (round-10 R9-A1): refused sockets are drained by ONE
# background closer thread, not by the accept loop (see
# _Server._refuse_busy_async).  _CLOSER_QUEUE_MAX bounds how many
# refused sockets may wait for that drain: past it the socket is
# closed at once (an RST under flood is cheaper than an fd
# exhaustion), and the busy reply was already sent either way.
_CLOSER_QUEUE_MAX = 64
# (v13.20 fix 2) host-group limits: per-IP caps alone are defeated
# by two source IPs in the same subnet (round-1 vuln 2: 16+16 from
# 127.0.0.1 and 127.0.0.2) and by IPv6 rotation (round-1 vuln 9).
# A group is the existing _host_group key: a /24 for IPv4, a /64
# for IPv6, all loopback aliases one group, IPv4-mapped IPv6
# normalized to its IPv4 form.
MAX_CONN_PER_GROUP = 24   # live connections of one host group
# v13.22-fix-E2 (L10): MAX_CONN_PER_GROUP (24) used to refuse a new
# arrival even when every one of the 24 was talking and slots were
# free -- on loopback a legitimate burst of 30 simultaneous talking
# connections lost 6 (measured 24/30).  The group cap is now a SOFT
# cap: past 24 a new arrival is still admitted while the group is
# below MAX_CONN_PER_GROUP_BURST and GROUP_BURST_RESERVE slots of
# MAX_CONN remain for other groups, so one group can burst to 28
# talking connections but can never take every slot.
MAX_CONN_PER_GROUP_BURST = 28  # hard group ceiling (soft cap + burst)
GROUP_BURST_RESERVE = 4        # slots of MAX_CONN always kept for
                               # other groups, even during a burst
# v13.29-fix-burst (round-10, 30-vs-28): window in which an
# over-cap refusal is SILENT (clean EOF, no busy line) instead of
# an explicit {"error": "busy"}.  Two pinned tests pull in
# opposite directions and the window is what reconciles them:
# test_v1327_fix_D.test_l1_over_cap_arrival_gets_busy_reply
# (30 arrivals staggered 0.05s apart, every line landed) requires
# the over-cap arrival to get a busy reply and forbids silent EOF;
# test_v1322_fix_E2.test_talking_burst_simultaneous (30 arrivals
# at once) counts ANY bytes as accepted and requires the count to
# stay <= 28 -- a busy line on top of 28 ok replies makes 29-30
# and fails it.  The server-visible difference is the gap since
# the group's last admission: in the staggered test the probe
# arrives ~50ms after the group filled, in the simultaneous burst
# the over-cap arrivals follow the last admission by ~1-5ms (one
# accept-loop iteration).  20ms sits between the two with margin
# on both sides (burst gap is one loop iteration, ~1-5ms even on
# a loaded box; the staggered gap is the 50ms client stagger
# minus registration latency, ~40-49ms).  Inside the window the
# refusal is silent: the client sees EOF, which propagate()
# treats exactly like "busy" for backoff (it waits
# _COMMIT_BUSY_BACKOFF before retrying either way -- see
# propagate), so no backoff signal is lost; the _serve
# rate-bucket busy (R8-M6) is untouched and still sends its
# explicit busy line.  Outside the window the refusal keeps its
# explicit busy reply (R7-L1).
_BURST_REFUSAL_WINDOW = 0.02  # seconds
MAX_SILENT_PER_GROUP = 8  # group connections that have not yet
                          # delivered a complete line (slowloris-shaped)
MAX_SILENT_TOTAL = 16     # half of MAX_CONN: silent connections may
                          # never occupy more than half the slots; the
                          # other half stays for connections that talk,
                          # and a new arrival may displace the oldest
                          # long-silent connection instead of being
                          # refused (reserved capacity, see
                          # _evict_oldest_silent_locked)
EVICT_MIN_SILENT_AGE = 0.05  # seconds: eviction prefers a silent
                          # connection at least this old.  A
                          # legitimate client sends its line in ~1ms
                          # on loopback, so 50ms is a wide margin --
                          # but it must stay SMALL: a fast-reopening
                          # attacker turns its connections over in
                          # ~100ms, so a 1s floor would leave no
                          # displaceable connection at all (measured
                          # during development: 0/60 legit lookups
                          # with a 1s floor).  When no connection
                          # meets the floor, _evict_oldest_silent_
                          # locked falls back to the oldest silent
                          # connection of any age instead of refusing
                          # the arrival outright.
RATE_BURST = 240          # per-source-IP token bucket (connections)
RATE_PER_SEC = 20.0       # refill; generous for CGNAT-shared addresses,
                          # still bounds announce/store/commit CPU floods
# v13.29-fix-A (round-10 R9-A6): lottery admission for a starved
# shared bucket.  A single shared per-group bucket is first-come
# first-served: under a sustained valid-line flood one group's
# refill is always consumed by the flooder within milliseconds,
# so an honest client behind the same CGNAT egress IP measured
# 0/32 lookups (attack round 9, angle 6).  No identity exists on
# a lookup/challenge line to key a fair share by, so after a
# sustained denial streak the server admits cheap read-only
# requests probabilistically instead: each denied lookup or
# challenge then has an independent chance, so an honest client
# retrying gets through at that rate no matter how fast the
# flooder is, while the admitted flood stays bounded -- the
# probability falls as the denial rate rises, so the admitted
# rate per group stays near _LOTTERY_TARGET_PER_SEC.  The streak
# floor (32) keeps the deterministic behaviour every existing
# rate test pins (a burst of 3-5 then busy is far below it),
# and commit/store/fetch are never lottery-admitted: only
# lookup/challenge, which spend no durable write and no
# signature verify of attacker-supplied data (challenge signs,
# ~6ms).  The denial window rolls over with time only: neither
# a token grant nor a lottery grant resets it, because a grant
# usually goes to the flooder -- measured: with a reset-on-grant
# the window never reached the streak (~47 grants/s to the
# flooder kept clearing it) and the honest client stayed at
# 0/32.  This does NOT fix slot starvation (angle 6
# leg B): a group at the hard 28-connection burst ceiling still
# refuses a same-group arrival, by the tested ceiling property.
_LOTTERY_STREAK = 32       # per-group denials in one 1s window
                          # before the lottery activates
_LOTTERY_P = 0.25         # max per-request lottery admission chance
_LOTTERY_TARGET_PER_SEC = 100.0  # admitted lottery requests/sec/group
_LOTTERY_CMDS = ("lookup", "challenge")
# M345-fix-M4 (honest-priority lane for first announces): the
# per-group/global token buckets are shared by a whole CGNAT
# group, and a sustained announce flood drains them (20/s refill
# vs ~200/s flood), so a first-time honest announce -- sent once,
# no retry in Phone.announce -- lands only ~15% of the time
# (M4-ANN ok 4-7/30; M4 storage 0/3).  A first announce of a
# peer_id the point does NOT store is charged to a separate
# reserved lane instead of the shared buckets: a small per-group
# bucket (burst 16, refill 2/s) AND a small per-server bucket
# (burst 16, refill 8/s), so one flood group cannot spend the
# lane and rotating groups cannot multiply handler CPU past
# 8/s x ~18ms verify -- ~0.15 CPU-s/s.  A re-announce of a
# stored peer_id uses the normal buckets (it is not a newcomer);
# a newcomer whose lane is empty falls back to the normal
# buckets.  The lane only decides admission -- _handle still
# verifies the beacon before storing anything.
_NEWCOMER_RATE_BURST = 16.0
_NEWCOMER_RATE_PER_SEC = 2.0
_NEWCOMER_GLOBAL_BURST = 16.0
_NEWCOMER_GLOBAL_PER_SEC = 8.0
# Task-B (reserved lookup lane for M4 appearance 60/60): the
# M4+M5 diagnosis (M345_RESULTS.txt §4) is that appearance fails
# on LOOKUP ADMISSION under sustained flood, not on presence --
# presence among admitted lookups is 100%, but with drained
# buckets the diagnostic gives 6-10/60 with 50-54 err:busy.
# Measured on v13.32 (diag3): admitted lookup throughput under
# flood is ~75-86/s (token refill 20/s group + 60/s global, plus
# the ~0.25 lottery), the honest 60 attempts span only 0.5-1.5 s,
# and the flood takes ~65-80% of admissions first-come-first-
# served, so the honest lookups land 11-21/60.  A lookup line
# carries no identity to key a fair share by (same group, same
# shape as the flood's lines), so the lane is gated instead on
# a cheap point-observed event: a NEWCOMER announce (a peer_id
# this point did not store) opens a short window, and lookups
# in that window are charged to a separate reserved lane -- a
# per-group bucket AND a per-server bucket (burst 60, refill
# 60/s each) -- instead of the shared buckets.  Sizing, from
# the measurements: an admitted lookup costs ~13-20 ms of
# serialized CPU (diag4: idle lookup throughput caps at ~49/s
# at any concurrency), so 6 flood + 4 honest threads can draw
# at most ~50/s between them (each admitted attempt takes
# ~100-200 ms, which throttles the attempt rate itself); 60/s
# refill covers that demand with margin, and burst 60 covers
# the initial simultaneous rush.  A re-announce of a stored
# peer_id does NOT open the window (the probe flood re-sends
# stored beacons), so a sustained re-announce flood cannot
# keep the lane open; a fresh-key flood CAN open it, but each
# opening costs a signature-verified newcomer announce (gated
# by the newcomer lane, 8/s server-wide), and the lane's own
# sustained rate (60/s server-wide) is no worse than the
# lottery's existing ~100/s/group admission target.  The lane
# only decides admission -- _handle still runs unchanged, and
# a lookup whose lane is empty falls back to the normal
# buckets + lottery, so every pinned burst-then-busy test (which
# announces nothing, so the window never opens) is untouched.
_LOOKUP_LANE_WINDOW_S = 10.0
_LOOKUP_LANE_BURST = 60.0
_LOOKUP_LANE_PER_SEC = 60.0
_LOOKUP_LANE_GLOBAL_BURST = 60.0
_LOOKUP_LANE_GLOBAL_PER_SEC = 60.0
# M345-fix-M4: how many named-role (non-peer) beacons a lookup
# window always carries, by seniority, even when the table is
# crowded with peers.  Named endpoints are the scarce ones a
# lookup must keep finding; peers are disposable relays.
LOOKUP_NAMED_CAP = 32
MAX_RATE_IPS = 1024       # bound rate-limiter memory itself
GLOBAL_RATE_BURST = 480   # per-server token bucket (all sources):
GLOBAL_RATE_PER_SEC = 60.0  # rotating source IPs cannot multiply
                          # handler CPU past this sustained rate
SERVER_READ_DEADLINE = 2.0  # total seconds to receive one request
                          # line (slowloris drip included), and to
                          # send one reply line after the handler.
                          # v13.26-fix (D7): was 4.0s; no
                          # in-protocol caller waits longer than
                          # 2.0s for a REPLY LINE -- every rpc()
                          # call site except the commit rpc uses a
                          # timeout of 2.0s or less (discover /
                          # announce 1.5s, probe / fetch 1.0s or
                          # less).  The commit rpc alone uses
                          # _COMMIT_RPC_TIMEOUT (7.5s, v13.28-fix-A
                          # R8-L3; was 7.0s): a slow commit handler still
                          # SENDS its reply line in one sendall
                          # once the handler finishes, well inside
                          # this 2.0s send deadline, so the longer
                          # commit timeout does not weaken the
                          # deadline -- the deadline bounds one
                          # line's receipt/send, not the handler's
                          # work.  A first line not complete in
                          # 2.0s belongs to a client that has already
                          # given up, and the extra 2.0s of slot
                          # holding only served slowloris drips and
                          # silent holders (round 6 measured 20/20
                          # legit orders accepted under 2 drips + 16
                          # silent holders, but 3-5x slower on a
                          # loaded box).  An honest client sends its
                          # line in one sendall right after connect,
                          # so 2.0s is still a wide margin even on a
                          # slow mobile link; the deadline is a TOTAL
                          # (not per-recv), so a byte-per-second drip
                          # still dies at the deadline exactly.
                          # v13.27-fix (D, round-8 R7-I1 -- DOCUMENTED
                          # ONLY, no behaviour change): the bound is
                          # measured precisely -- a challenge line
                          # dripped in 1.80s is answered, a 1.52s
                          # drip is answered, a 2.50s drip and a
                          # 2.50s idle-then-send are both refused
                          # {"error": "bad request"} + close
                          # (probes-D/i1_read_deadline.py).  So an
                          # honest client whose single request line
                          # stalls past 2.0s -- a late first packet,
                          # loss + retransmit on a congested mobile
                          # link -- fails that one rpc attempt; the
                          # cost is one failed attempt, not a lost
                          # order (the record stays CONFIRMED_LOCAL
                          # and a later re-presentation succeeds),
                          # but note the default propagate() makes a
                          # SINGLE attempt (retries=1): recovery
                          # needs the caller to retry (burst callers
                          # use retries=3).  This is the documented
                          # Slowloris-vs-slow-network trade-off: a
                          # longer deadline would admit slower
                          # honest lines and slower drips alike.
                          # Mahmoud's decision if he wants it longer.
MAX_STORED_PER_CUSTOMER = 64   # one key cannot fill a peer alone
MAX_STORED_PER_RESTAURANT = 256  # Sybil flood vs one restaurant is bounded
# v13.23-fix-E (R4-A3): per-order ciphertext-history depth -- how
# many superseded (ciphertext_hash -> revision) pairs a stored
# record remembers, so the same ciphertext cannot be re-presented
# under a different revision (see _store_impl).  8 covers any
# realistic edit chain (a basket is edited a handful of times,
# not dozens); an attacker who edits 8 distinct baskets to flush
# the oldest entry pays 8 full stores per flushed ciphertext.
MAX_CT_HISTORY = 8
MAX_MEETING_BEACONS = 1024
# candidate8 (attack K10): a full 1024-beacon table with side
# maps is well under this; a larger file is foreign bulk and
# must not cost a 32MB JSON parse at startup.
MAX_MEETING_STATE_BYTES = 8 * 1024 * 1024
# v13.27-fix-A (round-7 R7-M1): how many evicted peer_ids a point
# remembers, to tell a RETURNING newcomer (re-announcing after an
# eviction) from a FRESH one.  Insertion-ordered, capped FIFO: the
# distinction only matters for a peer that comes back, and 4096
# entries bound the memory to a few hundred KB.
_EVICTED_PEER_IDS_MAX = 4096
# v13.27-fix-A (round-7 R7-M1): the seniority core -- how many of
# the OLDEST beacons of a (role, region) group are never evicted
# (see MeetingPoint._seniority_ids).  4 is the 3 pin slots plus
# the next established endpoint (the P2d 4th): it must stay small
# enough that a 1-bucket flood member is always left to shed in
# a 6-member group (3 pinned + victim + 2 fillers), or the fresh
# order would have nobody to shed but the victim.
MEETING_SENIORITY_SHIELD = 4
# v13.28-fix-B (round-8 R8-M1..M5): seat-shield lifetime, seconds
# from admission by eviction (see MeetingPoint._seat_shield).
# A shield now protects ONLY its holder and is NEVER spent by
# another member's eviction (the v13.27 _consume_shields rule is
# deleted: it let one fresh trigger spend a shielded
# restaurant's shield, after which a returning re-announce
# killed it in one more announce -- R8-M1/M2).  The shield ends
# by time: 300s bridges a just-admitted member to pin
# vesting (120s age + 3 buckets + a live probe, same horizon as
# MEETING_LIVE_TTL), after which the pin -- or the tenure order
# -- protects it.  v13.28-fix-B2 (gate: six M9 flood tests):
# a shield ALSO ends after enough subsequent admissions by
# eviction (see _shield_max_evictions).  A time-only shield
# let a sustained flood fill every non-core seat with a shield
# and then lock newcomers out for up to 300s -- the flood
# tests (1025 announces must all succeed) failed at 1017-1020
# admitted.  The count bound keeps at most
# (role quota - core - 2) shields live at real quota, so a
# sustained flood always leaves >= 2 evictable members and a
# newcomer always gets in (round-3 M9 promise); it never fires
# inside a short attack chain (R8-M1/M2 used <= 2 evictions).
# v13.29-fix-B: the "- 2" (was "- 1", 507) is load-bearing for
# the 5th restaurant -- with one evictable member left that
# member was the established endpoint itself, which died on
# trigger 508; with two, the second is always a newer flood
# member, so the flood sheds its own first (see
# _shield_max_evictions).
# A count cap with ROTATION (dropping the oldest shield when a
# new one is granted) was rejected: it would strip the honest
# early member first (proven by the D3b regression shape).
# The bound is an AGE (evictions since the grant), not a
# rotation: a shield lapses only when its own age reaches the
# bound, so the oldest shield in a quiet group never lapses
# while no evictions are happening (a freeze still ends by
# TTL, and a refused newcomer never ages anyone's shield).
MEETING_SHIELD_TTL = 300


def _shield_max_evictions():
    """How many subsequent admissions by eviction a seat shield
    survives (v13.28-fix-B2; bound tightened v13.29-fix-B,
    round-10, attack-9 angle 2 / M5 residual).  At real quota
    this is 512 - 4 - 2 = 506: two fewer than the non-core
    seats, so at most 506 shields can be live at once and
    >= 2 non-core members are always evictable -- a sustained
    flood never locks newcomers out (the round-3 M9 promise),
    AND the second evictable member is always a flood member
    newer than the established unshielded endpoint.  With the
    old bound of 507 the flood ahead of the 5th restaurant was
    exhausted exactly while the oldest trigger's shield was
    still live, so the 5th died on trigger 508 (attack 9,
    live); with 506 the oldest trigger's shield lapses one
    eviction earlier, so the flood sheds one of its own
    instead and the established endpoint is never the sole
    evictable member.  The floor of 8 keeps the bound above
    the 8-churn shield clog (R8-M3, scaled quota 12) and far
    above any short attack chain, so the small-quota
    regressions (M3 refusal, mirror, c2, M5b) see time-only
    behaviour.
    Reads MAX_MEETING_ROLE_SHARE at call time so tests that
    monkeypatch the quota get the matching bound."""
    return max(8, MAX_MEETING_ROLE_SHARE - MEETING_SENIORITY_SHIELD - 2)
MAX_MEETING_ROLE_SHARE = MAX_MEETING_BEACONS // 2  # v13.22-fixC
# fix-prep angle 26 (template freeze-at-301): at most 300 NEW
# peer_ids per (role, region) admitted inside the window; the
# 301st newcomer freezes further newcomers for the freeze span.
# Stored peers re-announcing/updating are never frozen.
MEETING_NEWCOMER_FREEZE_AT = 300
MEETING_NEWCOMER_WINDOW_S = 60.0
MEETING_NEWCOMER_FREEZE_S = 300.0
# (round-3 M9): one (role, region) group may hold at most half the
# meeting point. A Sybil flood in a single role (e.g. 1024 fake
# "restaurant" beacons) can no longer fill the whole point and evict
# the legit endpoint of that role; the other half of the point stays
# for other roles, and a newcomer of the flooded role always gets in
# by displacing a flood beacon (see MeetingPoint._handle).
MAX_MEETING_PINNED_PER_GROUP = 3  # v13.23-fixC (round-4 M9(b)):
# how many beacons per (role, region) group the oldest-beacon pin
# protects (see MeetingPoint._handle). The round-3 pin protected
# only the single oldest beacon, so the other legit beacons of the
# same role churned away one by one under a sustained flood; three
# pinned slots keep a small set of established endpoints (e.g. the
# restaurants that announced first) alive through a flood. The pin
# is decided by the point's own first-seen time, never by the
# self-asserted `issued` (round-4 M9-new).
# v13.25-fix (round-5 M4): a pin is no longer granted by arrival
# order alone -- a flood that announces BEFORE the legit endpoints
# used to occupy the pin slots itself (round-5 M4: the genuine
# restaurant survived 0/3 rounds after a 512-first flood + 1025
# more).  A beacon now vests into a pin only by CONTINUITY plus
# LIVENESS, both observed by the point itself:
#   * MEETING_PIN_MIN_AGE -- seconds since this point first saw it;
#   * MEETING_PIN_MIN_ANNOUNCES -- distinct MEETING_PIN_BUCKET time
#     buckets in which it re-announced (buckets, not raw announces:
#     a flood cannot vest by announcing 3 times in one second);
#   * live -- a fresh challenge probe to its advertised address
#     answered by the beacon key (see MeetingPoint._probe_beacon),
#     within MEETING_LIVE_TTL.
# An empty pin slot stays EMPTY: an ineligible beacon is never
# pinned, so a first-flood cannot occupy the pins.  Beacons that
# have not vested are still protected by the eviction ORDER
# (live beacons are evicted last -- see _eviction_key).
# v13.26-fix (round-6 D3b): within one liveness class the
# eviction order is now MOST distinct announce buckets first,
# then newest (see _eviction_key).  The v13.25 order (fewest
# buckets first) let a patient live flood that re-announces in
# 3 buckets manufacture continuity and evict a genuine endpoint
# that announced once -- the real restaurant app's pattern --
# before it could ever vest a pin.  Manufactured continuity is
# now a liability, not a shield; a single-announce live beacon
# is evicted only after every multi-bucket live beacon in its
# class.  The pin is the second layer, for a flood that runs
# live servers.
# v13.27-fix-A (round-7 R7-M1): the inversion moved the victim
# class instead of closing it -- inside the top liveness class
# the NEWEST multi-bucket beacon died first, so a flood that
# arrived FIRST took the 3 pin slots and the restaurant that
# arrived later (once, or re-announcing 3 buckets, or the
# established 4th) became the live minimum and died on the next
# arrival (proven live: d3b_mirror2, d3b_c2_sharp, p2d_fourth_pin).
# No order on (liveness, buckets, first-seen) alone can close
# this: the mirror (flood first, restaurant newest, 1 bucket)
# and the legit-first shape (restaurant first, flood newest,
# 1 bucket) are the same vector with the labels swapped, and
# the D3b shape (flood 3 buckets must die before restaurant
# 1 bucket) and the P2d shape (flood 1 bucket must die before
# restaurant 3 buckets) are the same vector with the labels
# swapped too.  So victim selection now uses two extra pieces
# of point-observed history, never self-asserted data:
#   * SENIORITY CORE: the OLDEST 4 beacons of the (role, region)
#     group (smallest first_seen) are never evicted -- 4 is the
#     3 pin slots plus the next established endpoint (the P2d
#     4th).  This is what saves a 1-bucket established restaurant
#     against a later fresh flood: it is older than the flood, so
#     the flood sheds its own members first.  A flood that arrived
#     first also has its oldest 4 protected, which is harmless --
#     it has hundreds of other members to shed.
#   * SEAT SHIELD: a beacon admitted by displacing another
#     beacon (the group was full) holds a one-class grace: it is
#     never the victim while shielded.  The shield is spent when
#     an eviction sheds a beacon of the SAME bucket-count class
#     as the shielded beacon -- that class has then been priced
#     by an eviction -- so a shield cannot clog the group
#     forever, and a flood phone that won a seat the same way
#     loses its shield on the next same-class eviction.
#   * ORDER BY NEWCOMER: a RETURNING newcomer (a peer_id this
#     point evicted before, or still in its first-seen/presence
#     maps) is re-admitted by the standing _eviction_key
#     (most buckets, then newest -- the D3b order, so the
#     evicted Sybil re-announcing still displaces a flood
#     member, never the single-announce restaurant).  A FRESH
#     newcomer displaces by (_fresh_eviction_key): proven-dead
#     first, then never-probed, then proven-live; within one
#     class FEWEST buckets first, then OLDEST first -- the
#     oldest least-continuous member is shed, and a newcomer
#     that has not yet had time to vest is not the victim for
#     merely being new.  The liveness tiers are unchanged
#     (dead < unknown < live), _eviction_key itself is
#     byte-identical (its white-box pins still hold), and the
#     pin still excludes the 3 vested beacons first.
# v13.28-fix-B (round-8 R8-M1..M5, round-9 worker B): REDESIGN
# of eviction, not a patch -- the v13.27 core/shield/returning
# trio was bypassed in five new shapes, all proven live:
#   * R8-M1: one fresh trigger spent a shielded restaurant's
#     shield (same bucket class), then the evicted member's
#     re-announce killed it -- 2 announces.
#   * R8-M2: a returning re-announce killed the established
#     3-bucket unpinned non-core restaurant in 1 step (D3b
#     order: most buckets first); shielded variant in 2 steps
#     via a 3-bucket "spender".
#   * R8-M3: shields clogged (8/8 non-core shielded) and the
#     fallback killed a CORE restaurant by the D3b order.
#   * R8-M4: a re-announcing flood erased the "fewest buckets
#     first" protection, so fresh triggers alone killed the
#     established restaurant at trigger 8 of 10.
#   * R8-M5: the unshielded 5th single-announce restaurant died
#     on the first evicting announce.
# The redesign (see MeetingPoint._choose_evictim,
# _tenure_eviction_key, _shielded, _grant_shield):
#   1. VICTIM BY TENURE, not buckets: one order for every
#      newcomer -- liveness tiers (dead < unknown < live),
#      then NEWEST first_seen first.  Bucket counts are
#      attackermanufacturable by re-announce, so they no
#      longer order victims; _eviction_key/_fresh_eviction_key
#      are kept byte-identical only for their white-box pins.
#      Newest-first makes a flood shed its own latest arrivals
#      first: an established member dies only after every newer
#      unshielded member is exhausted.  Oldest-first was
#      rejected: the established restaurant IS the oldest
#      non-core member, so it would die on the first fresh
#      trigger (the M2-A fresh control / P2d shape).
#   2. SHIELD PROTECTS ONLY ITS HOLDER: _consume_shields is
#      deleted.  A shield ends by MEETING_SHIELD_TTL (300s) or
#      after _shield_max_evictions() subsequent admissions by
#      eviction (v13.28-fix-B2: 506 at real quota, floor 8) --
#      never by another member's single eviction, and never by
#      rotation.  EXCEPTION (v13.28-fix-B3): a member this
#      point's own prober PROVED dead is evictable even while
#      shielded (see _proven_dead) -- a dead beacon holds no
#      seat worth protecting, and shielding dead beacons let a
#      dead flood stall admissions at 507/1025 (v1325
#      flood-first).  A newcomer admitted by eviction -- fresh or
#      returning -- is granted one; re-admission resets
#      first_seen to now, so a churning peer is always the
#      newest and dies first once its shield lapses (tenure
#      erosion: a peer never accumulates seniority by cycling).
#   3. NO FALLBACK KILL: when no non-core, unshielded member
#      exists, _choose_evictim returns None and _handle REFUSES
#      the newcomer ({"error": "group full"}) instead of
#      killing a core or shielded member.  A shield clog now
#      fails closed (admissions freeze until shields lapse).
#   4. NO SEPARATE RETURNING ORDER: a returning peer uses the
#      same tenure order.  A stricter probation (returning may
#      evict only newer/dead members, or nothing until it
#      survives) was evaluated and REJECTED: it contradicts the
#      D3b regression pin -- a returning peer must be able to
#      displace an OLDER live flood member for honest re-entry
#      to work -- while the shield + newest-first order close
#      the probed returning kills anyway (the returning peer
#      sheds the newest members first; the protected member is
#      shielded or older than the flood it sheds).
# Residual, stated plainly (v13.28; M5 trigger shape closed at
# real quota by v13.29-fix-B, see below): the 5th (or later)
# unshielded restaurant no longer dies on the first evicting
# announce -- the cost is now the whole flood ahead of it
# (8 evicting announces scaled; at real quota the flood now
# sheds its own oldest trigger instead, so the 5th survives
# a sustained trigger flood -- the old 508-announce cost was
# measured in attack 9 before the bound tightened from 507
# to 506).  What REMAINS: a restaurant that happens to BE the
# newest unshielded member when a trigger arrives (arrived
# last into a nearly-full group, no shield) still dies on one
# trigger; it recovers by re-announcing (returning, shielded
# on re-admission).  Full closure of that shape needs a trust
# anchor (registry), not more heuristics.  An early attacker
# can still take core seats + pins (R8-L1, measured unchanged:
# 4/12 + 3/3) -- same trust-anchor requirement.  A shield
# lapses after _shield_max_evictions() subsequent evictions
# (506 at real quota), so a sustained ~507-announce attack by
# a LIVE flood can in principle age a shield out and then
# evict its holder -- but only its own oldest trigger, never
# the established endpoint ahead of it (see
# _shield_max_evictions).  A DEAD flood cannot do this
# (v13.28-fix-B3:
# proven-dead members shed first even when shielded, so a
# live restaurant always outranks them).  And a group whose
# non-core members are all shielded refuses newcomers (up to
# MEETING_SHIELD_TTL) instead of admitting them -- at real
# quota the count bound keeps >= 1 member evictable so this
# freeze only happens in small groups: three old admission
# assertions were relaxed to accept refusal (see
# test_v1327_fix_A p2d/late-flood, test_v1326_fix_A D3b
# extra) -- the survival assertions in those tests are
# unchanged and stricter than before.
# Residual, stated plainly (v13.27, superseded in part): a 5th (or later) single-announce
# restaurant that is neither in the seniority core nor admitted
# by displacing someone (it joined while the group still had
# room) can still be the oldest least-continuous member against
# a later fresh flood -- same family, needs a trust anchor
# (registry), not more heuristics.  A shielded beacon's grace
# also ends after one same-class eviction, so a 1-bucket
# restaurant against a 3-bucket flood survives fresh arrivals
# only while its shield holds (in the D3b shape the eviction
# victims are 3-bucket class, so a 1-bucket shield holds across
# them).  And when a sustained flood has shed every flood member
# and only the seniority core plus one restaurant remain, the
# next newcomer displaces that restaurant (it recovers by
# re-announcing: as a returning peer it re-enters, shielded on
# re-admission -- v13.28: by the tenure order, no longer the
# D3b order).
MEETING_PIN_MIN_AGE = 120
MEETING_PIN_MIN_ANNOUNCES = 3
MEETING_PIN_BUCKET = 60
MEETING_LIVE_TTL = 300
# v13.25-fix (round-5 M4): liveness prober.  The meeting point runs
# a daemon thread that challenges newly-arrived beacons (oldest
# unprobed first) and re-probes live ones after MEETING_LIVE_TTL.
# Probes are bounded: MEETING_PROBE_WORKERS parallel challenge
# RPCs, each MEETING_PROBE_TIMEOUT, and a sweep at most every
# MEETING_PROBE_SWEEP_S.  A dead address fails fast (connection
# refused), so a 512-beacon flood is classified within seconds --
# well inside the ~15s a flood needs to fill the group quota, which
# is what lets the eviction order spare the genuine endpoint that
# arrives after it.
MEETING_PROBE_WORKERS = 16
MEETING_PROBE_TIMEOUT = 1.0
MEETING_PROBE_SWEEP_S = 30
MEETING_PROBE_BATCH = 32
MAX_DISCOVER_VERIFY = 384  # bound signature-check CPU per discovery
MAX_DISCOVER_VERIFY_PER_PEER = 3  # v13.21-fix3: one peer_id (real or
# forged) may burn at most 3 verifications per round, plus one
# lowest-seq fallback attempt (see discover) -- a hostile meeting
# point returning ~384 forged beacons for the restaurant used to
# burn the whole shared budget before the genuine beacon
MAX_DISCOVER_PEERS_PER_ROUND = 128  # v13.22-fixC (round-3 M8): at
# M345-fix-M5: crowd threshold and per-round peer-verify time
# budget for discover (see discover()): above the threshold only
# the named-role beacons plus this much peer verify work run per
# round; the cursor rotation covers the rest in later rounds.
DISCOVER_CROWD_PEERS = 64
DISCOVER_PEER_VERIFY_BUDGET_S = 0.25
# most this many peer_ids get a first verification attempt per
# discovery round (see discover). Pass 1 costs one verification per
# peer_id, so 128 first tries cost at most 128 of the 384 budget;
# a crowd of forged peer_ids can no longer crowd genuine peers out
# of the round entirely. Known peers are returned from the known
# cache even when they are not re-attempted, so the cap only delays
# -- never loses -- already-known peers.
MAX_PREPARED_CACHE = 256
MAX_CONFIRMED_CACHE = 1024
# Bounded file reads/writes: durable state, outbox and quarantine are
# never read or grown without a hard byte cap (a huge/corrupt local
# file must not OOM the phone or be silently trusted).
MAX_STATE_BYTES = 64 * 1024 * 1024
MAX_OUTBOX_BYTES = 64 * 1024 * 1024
_OUTBOX_COMPACT_AT = 32 * 1024 * 1024  # v13.21-fix8: compact the
# outbox (drop expired records, atomic rewrite) once it passes
# half the cap, before a new confirm appends (see _compact_outbox)
MAX_QUARANTINE_BYTES = 16 * 1024 * 1024
PRIVATE_FILE_MODE = 0o600   # state/outbox/quarantine/lock files
MAX_KNOWN = 1024
MAX_CLIENT_REVISIONS = 4096  # v13.21-fix8: 256 evicted the oldest
# revision metadata, so re-preparing an old client_request_id
# was handed revision 1 while peers still held a higher one
# and refused the store (round-2 defensive #6). 4096 keeps the
# same cap discipline with a realistic horizon.
MAX_REVISION = 1000
MAX_STORED_CT_CHARS = 48 * 1024 * 1024  # byte-aware stored quota
MAX_ORDERS_BYTES = 48 * 1024 * 1024     # trim received orders to fit state
# Privacy (v13.11): order plaintext is padded inside the encrypted
# wrapper to one of these bucket sizes, so peers/observers learn
# only a coarse size class, never the exact basket/address length.
PAD_BUCKETS = (1024, 2048, 4096, 8192, 16384, 32768, 65536)
# Retention (v13.11): decrypted received orders are the most
# sensitive state a restaurant holds; keep only the most recent
# few hundred for operations.  The dedupe index (hashes only,
# in the packed sidecar -- v13.26-fixC, round-6 D4) is separate
# and unaffected: it is never age-pruned and never capped.
MAX_ORDERS_RETAINED = 256
STATE_CANONICAL_BUDGET = 2000000
MAX_SEEN_JOURNAL_BYTES = 1024 * 1024
TOMBSTONE_SLOT_BYTES = 256   # dual-slot anti-rollback record
MAX_BACKUP_MANIFEST_BYTES = 1024 * 1024
MAX_SEEN_FETCH = 4096
MAX_SEEN_PROOF = 4096
MAX_SEEN_PROOF_PER_KEY = 128
# Structural hard caps for loading durable seen windows, snapshotted
# so lowering an admission cap never retroactively brands existing
# legitimate entries as corruption.
_MAX_SEEN_FETCH_HARD = MAX_SEEN_FETCH
_MAX_SEEN_PROOF_HARD = MAX_SEEN_PROOF
_MAX_SEEN_PER_KEY_HARD = MAX_SEEN_PROOF_PER_KEY
PROOF_RATE_BURST = 30
PROOF_RATE_PER_SEC = 2.0
MAX_PROOF_RATE_KEYS = 1024
# v13.22-fixC (round-3 M7): per-requester probe bucket -- burst and
# refill match the old shared probe bucket (10, 1/s); the table is
# bounded so fresh keys cannot grow it without bound.
PROBE_RATE_BURST = 10.0
PROBE_RATE_PER_SEC = 1.0
# Unauthenticated (unsigned) challenge bucket: burst 30, refill
# 2/s.  2026-12-25 repair: the burst bound must hold for the
# whole flood, not only for a fast one -- a flood loop slowed
# by load past 0.5s collected refill tokens while draining and
# signed a 31st challenge (ok=31, limited=9; measured ok=32
# with a 30ms-paced loop).  Two stricter bounds close that:
# at most CHALLENGE_RATE_BURST unsigned signatures in any
# rolling CHALLENGE_BURST_WINDOW_S window, and a rate-limited
# attempt puts the bucket in a penalty cooldown of
# CHALLENGE_COOLDOWN_S seconds, renewed by every further
# limited attempt, with no refill accruing while cooling.
# Signed probe challenges draw on their own per-requester
# bucket and are never cooled down by an unsigned flood.
CHALLENGE_RATE_BURST = 30.0
CHALLENGE_RATE_PER_SEC = 2.0
CHALLENGE_BURST_WINDOW_S = 5.0
CHALLENGE_COOLDOWN_S = 5.0
# candidate13 (attack Q14): a rotating-source unsigned
# flood drained the one global bucket and its cooldown
# then refused an honest unsigned challenge from a
# fresh source.  A source with no unsigned signature in
# the window may draw ONE reserve signature (bounded
# total per window, so signing CPU stays capped at
# burst+reserve); sources that already signed in the
# window -- the flood -- stay under the general bucket
# and cooldown exactly as before.
CHALLENGE_RESERVE_BURST = 64
MAX_PROBE_RATE_KEYS = 256
# v13.25-fix (round-6 completion -- distinct-commit burst
# regression): successful probe results are cached for this long,
# keyed by (peer_id, addr).  The round-5 L9 probe costs one full
# challenge RTT with two P-256 sign/verify pairs per receipt peer,
# and a distinct commit probes each receipt TWICE (diversity probe
# + storage-proof probe); 16 concurrent distinct commits probed
# the SAME two peers 64 times, pushing the batch from 2.17s
# (v13.24) to 9.35s and past the client's 2s rpc timeout -- the
# restaurant executed all 16 orders but the replies never reached
# the customers (1/16 ACCEPTED in the test, 0/16 with the
# diversity probe disabled, 16/16 in 2.13s with probes stubbed).
# A cached success still proves the address answered a fresh
# challenge as the peer holding that key (peer_id == key
# fingerprint, so the key fixes the identity); only successes
# are cached -- a failed probe is re-attempted every time, so the
# fail path is unchanged.  The 10s window only re-uses a proof
# seconds old; a non-3Mac service can never answer the challenge
# (it does not hold the key), so the SSRF property L9 closed is
# preserved, and the fetch reply is still hash-checked +
# decrypt-checked under the commit's context.
PROBE_CACHE_TTL = 10.0
PROBE_CACHE_MAX = 512
# v13.26-fix (R6-C1): negative cache for discovery beacon
# verification -- (peer_id, seq, sig) -> monotonic expiry, FIFO at
# DISCOVER_BAD_CACHE_MAX entries.  A shape-valid forgery costs a
# full P-256 verify (~30ms) on EVERY round it is served in; see
# _discover_beacon_ok.
DISCOVER_BAD_CACHE_TTL = 60.0
DISCOVER_BAD_CACHE_MAX = 1024
# v13.26-fix-B (attack round 7, D1 + R6-L3): fair-share probe cache.
# D1: the old cache evicted the OLDEST expiry first with no regard
# for who filled it, so one flood (512 fresh keys, or 256 real
# orders from one customer) evicted the honest entry and the next
# honest burst re-probed live 64 times (see R6-L3). Entries are
# now attributed: `owner` is the customer_pub of the commit whose
# processing ran the probe, or None for a direct (non-commit)
# probe. Caps: an unattributed flood may hold at most
# PROBE_CACHE_UNATTRIBUTED_MAX entries, and one customer at most
# PROBE_CACHE_PER_CUSTOMER_MAX; inside a victim class a flood's
# FRESHEST entries displace each other, so entries admitted before
# the flood (the honest incumbents) are never the victim -- a
# cache miss only ever costs a live re-probe, never correctness.
# PROBE_CACHE_TTL_SERVED: an entry that served a real ACCEPTED
# commit is promoted to this longer expiry at accept time (see
# _probe_cache_promote). Without it a flood longer than 10s would
# drop the honest entry by TTL expiry, not by eviction, and no
# eviction policy could keep it live; the window matches the
# receipt-liveness scale, and the L9 property is untouched (only
# successes are cached, and a fetch reply is still hash-checked +
# decrypt-checked under the commit's context).
PROBE_CACHE_TTL_SERVED = 300.0
PROBE_CACHE_UNATTRIBUTED_MAX = 128
PROBE_CACHE_PER_CUSTOMER_MAX = 64
PRIVATE_DIR_MODE = 0o700
MAX_TTL = 86400
MIN_TTL = 60
BEACON_MAX_TTL = 3600
CLOCK_SKEW = 300
# Clock policy: allow at most 30s of future timestamp skew for commits,
# and apply ZERO grace to receipt expiry for a new acceptance
# (receipts must still be live at arrival time, not merely at the
# customer-asserted commit ts).
COMMIT_FUTURE_SKEW = 30
# v13.20-fix1 (attack round 1, vuln 1: forged commit ts revives an
# expired quote / expired receipts): a commit's "ts" is self-asserted
# -- signed by the customer, who can backdate it at will -- so the
# restaurant trusts it only within 60s of arrival (now - ts <= 60).
# An honest confirm-then-propagate round trip is seconds (the v1317
# timely-confirm grace is 2.5s past a 2s quote), so 60s covers real
# offline blips and clock wobble with room to spare. There is
# deliberately NO long-outage exception: any unbounded "the
# restaurant was offline" allowance would let an attacker backdate
# "ts" into a live quote window, which is exactly this hole. A
# commit that arrives more than 60s after its claimed ts is refused
# and the customer must place the order again (a fresh quote if the
# offer has ended -- that is the point: an ended offer must not fund
# a new order). See README-v1320-fix1.md.
COMMIT_MAX_SKEW = 60
# v13.25-fix (attack round 5, R5-M3): how stale the peer-attested
# assembly time may be when a NEW acceptance is judged.  The
# receipt anchor (receipt_issued = max store_ts) is the only thing
# quote liveness is judged against, and it is purely peer-claimed:
# two colluding peers backdating store_ts together revived an
# expired quote for up to ~3900s (STORE_TTL + CLOCK_SKEW) -- the
# round-5 P3a proof.  The restaurant's own clock is an anchor the
# peers do not control: a commit whose receipts were minted more
# than this long before arrival is refused.  The value is the OUTER
# gate for post-issuance delay, NOT the honest envelope (v13.26-fix,
# R6-I1 -- the round-5 comment claimed it was exactly the honest
# envelope, which is wrong): the tighter honest envelope is ~301s,
# because _valid_quote(live_at=receipt_issued) additionally requires
# the quote to have been issued no more than QUOTE_FUTURE_SKEW
# (300s) after the receipt's claimed store time -- a receipt claiming
# storage more than 300s BEFORE the quote was issued fails quote
# validation outright (measured: gap 300 accepted, 302 refused).
# The 360s gate itself bites only on delay AFTER issuance (measured:
# gap 357 accepted, 361 refused "commit expired").  So: worst-case
# peer clock lag (CLOCK_SKEW, 300s) + worst-case commit-arrival skew
# (COMMIT_MAX_SKEW, 60s) is the sum the gate allows, but the
# quote-issued check binds honest flows to ~301s of receipt-vs-quote
# skew.  The largest honest gap the suite exercises is ~120s (M5
# both-peers-lagging-120s).  Residual, stated honestly: this BOUNDS
# the revival to 360s (a quote expired less than 6 minutes ago can
# still be revived by two colluding peers); full closure needs a
# trust anchor the peers do not control (signed device registry).
# Applies to NEW acceptances only -- the duplicate paths above
# return before this gate, so re-presentations are never re-judged.
MAX_STORE_TO_COMMIT_GAP = COMMIT_MAX_SKEW + CLOCK_SKEW  # 360
# v13.28-fix (C, attack round 8, R8-M7): how long AFTER a quote's
# expiry a NEW commit for it may still arrive.  The 360s store gap
# above bounds peer-attested staleness, but it cannot tell a
# 300s-lagging honest peer from two colluding peers backdating
# store_ts by 359s -- both look identical at the gap gate, so a
# quote expired 350s ago could still be revived (measured
# 359 accepted / 361 refused).  The quote's own expiry IS an
# anchor the peers do not control: it is signed by the
# restaurant, and the honest arrival delay past it is bounded
# independently of peer lag -- confirm() requires the quote live
# at confirm time (live_quote=True), and the commit must then
# arrive within COMMIT_MAX_SKEW (60s) of its ts, so an honest
# commit arrives at most ~60s past quote expiry (plus the small
# timely-confirm grace).  100s is that honest bound (~63s) with
# ~37s of margin.
# v13.29-fix (C, attack round 9, R9-M3): narrowed 120 -> 100.
# DEFINITION, pinned (this resolves the round-8 / round-9 report
# contradiction): arrival - quote.expiry <= 100 ACCEPTS, > 100
# refuses ("commit expired").  The round-8 fix report claimed
# "E=120 refused", but its scan measured E nominally: it jumped
# E+60 from a prepare that itself took ~1s, so at nominal E=120
# the true arrival-expiry gap was ~121.  The round-9 probe defines
# E exactly (arrival = quote.expiry + E) and measured E=120
# accepted / E=121 refused under the old 120 gate -- both reports
# were right about the CODE ("> 120 refuses"); they measured
# different E's.  The new boundary is encoded exactly here and in
# test_v1329_fix_C (E=100 accepts, E=101 refuses); 120s is NOT the
# minimum: the +100s honest control still accepts at the boundary,
# and 100s is the floor the task set for it, so a quote expired up
# to 100s ago can still be revived by two colluding peers (live_at
# inside quote life + arrival within this grace); full closure
# still needs a signed device registry (same open decision as
# R5-M2 variant B).  Orders without a signed quote (no-quote
# mode) skip this gate and keep only the 360s store gap.
QUOTE_EXPIRY_ARRIVAL_GRACE = 100
# v13.24-fix (attack round 5 gate): duplicate-commit coalescing.
# _COMMIT_COALESCE_BUDGET is how long a re-presentation of a nonce
# already being accepted waits (polling the cached accept) before
# doing the expensive work itself; _COMMIT_COALESCE_POLL is the
# re-check interval. A solo accept takes ~0.12s, so 1.2s covers a
# leader slowed ~10x by burst contention and still leaves margin
# inside the 2.0s rpc timeout.
_COMMIT_COALESCE_BUDGET = 1.2
_COMMIT_COALESCE_POLL = 0.05
# v13.30-fix-A (round-11 H1/H2/H3): uniform commit-refusal timing.
# Measured baseline on the v13.29 gate-8 file (probe_fix11_baseline.py,
# local phones, n=5): a fresh bad-receipt presentation refused in
# 0.08ms, the SAME (customer, nonce) re-presented refused in
# 1200.25ms (the full follower budget) -- a ~15000x timing oracle
# for "this (customer, nonce) is already in flight" (Muse attack-10
# H1: 0.15 vs 1200; H3: in-flight distinguished 18/18).  Receipt
# shape leaked the same way: a 1-receipt structural failure took
# 20.3ms (it pays the 18ms verify floor) vs 0.08ms for the
# 2-receipt cheap-binding failure (H2: 26 vs 24 on Muse's rig).
# Every error reply from _receive_commit is therefore padded to at
# least this floor from entry, plus uniform(0, jitter) -- the same
# floor+jitter shape verify() already uses -- so all cheap refusals
# (bad msg / bad fields / expired / bad receipts / bad signature /
# cheap-binding failure, fresh or re-presented) take ~25-29ms and
# no longer encode which check failed or whether an entry exists.
# Success / duplicate-accept replies are NOT padded (honest accept
# latency is the measured p50 ~600ms path and must not be slowed,
# and a replayed accept is already public by design).  Slow-path
# refusals (after storage proof / fetch, seconds) still exceed the
# floor: they happen only after authentication + valid receipts,
# and padding them to a fixed multi-second floor would delay every
# honest retry by seconds -- documented residual, not a fix here.
_COMMIT_REFUSAL_FLOOR_SECONDS = 0.025
_COMMIT_REFUSAL_JITTER_SECONDS = 0.004
# v13.30-fix-B (round-11 H4/M2/M6): per-customer slow-path
# concurrency cap.  A single customer key can otherwise present
# 32 valid commits at once and occupy the shared storage-proof /
# fetch path for ~60s (Muse attack-10 H4: proof flood 32 over
# 60s; M2: honest refused 2/2 after 3.5s/4.7s under flood; M6:
# cheap flood, same group, honest failed busy after 3 tries /
# 3.9s).  The commit signature is already verified by this point,
# so the cap keys on the AUTHENTICATED customer_pub -- an attacker
# cannot spend a victim's quota, and a distinct honest customer is
# untouched.  Cap is 2: the design limit is 1 concurrent order per
# customer, plus 1 for a legitimate retry overlapping the first
# attempt.  Excess presentations refuse immediately with the
# uniform "commit refused" (padded to the fix-A floor by the
# wrapper) instead of queueing behind the flood -- queueing is
# what made the honest commit wait seconds and then fail.  The
# counter is in-memory only, guarded by _lock, and released in a
# finally so a crash/exception cannot leak a slot.
_COMMIT_SLOW_PER_PUB = 8  # v13.32 B1 (cap 8, Mousi ruling)
_COMMIT_SLOW_RETRY_PER_PUB = 8  # v13.33-cap-C1: retry-pool concurrency per pub
_COMMIT_CAP_REFUSED_TTL = 5.0  # v13.33-cap-C1: retry eligibility after a cap refusal
_COMMIT_CAP_REFUSED_MAX = 1024  # v13.33-cap-C1: bound on the refused set
# v13.33-fix (cap-C1, round-12): retry-aware admission.  A flat
# per-pub in-flight cap cannot tell a legitimate 16-distinct-commit
# burst from one pub (all 16 must be accepted) from a 32-commit
# proof flood from one pub (at most 8 accepted): caps 4-7 score
# 0-1/6 on the six burst tests, cap 8 passes the burst but lets
# 9/32 of the flood through, and no integer cap sits between
# them.  The distinguishing signal is structural, not a count:
# a burst commit refused by the cap is RE-PRESENTED by its owner
# -- propagate retries the SAME (customer_pub, nonce) up to 3
# times -- while a flood presents a FRESH nonce every time.  So a
# cap refusal records (pub, nonce) -> mono time, and a later
# re-presentation of that exact pair is admitted from a separate
# per-pub retry pool (_COMMIT_SLOW_RETRY_PER_PUB in flight)
# instead of the main cap.  A fresh nonce never has a record, so
# a single-attempt flood still stops at the main cap (8/32); a
# burst's refused 8 come back through the retry pool and all 16
# land.  Bounds that keep this a cap, not a bypass: the record
# lives only _COMMIT_CAP_REFUSED_TTL (5.0s, the same lifetime as
# a _commit_inflight entry -- a retry arriving later is a fresh
# presentation again), the set itself is capped at
# _COMMIT_CAP_REFUSED_MAX entries (oldest evicted), a record is
# consumed on ONE retry admission (a second retry of the same
# nonce must be refused by the cap again to earn another), and
# a retry-pool refusal re-stamps the record instead of deleting
# it, so the client's remaining retries can still try.  Worst
# case for a RETRYING flood: 8 (main) + 8 (retry) concurrent
# slow paths per pub, and each distinct nonce is admitted at
# most once per retry round -- the flood's cost stays bounded
# by concurrency, and a retry admission does proof work for a
# commit that would have been proven anyway had it been
# admitted first try.  No queueing (B4 stays forbidden): a
# retry that finds both pools full is refused immediately, and
# the client decides whether to try again.
# v13.26-fix (D14c): _commit_inflight quotas.  The registry is a flat
# dict keyed by (customer_pub, nonce), capped at
# _COMMIT_INFLIGHT_MAX entries overall and
# _COMMIT_INFLIGHT_PER_CUSTOMER entries per customer (32 covers the
# largest honest burst shape in the suite -- 24 distinct commits --
# with headroom).  A customer evicts only her OWN oldest entry; when
# the registry is full of other customers' entries a presenter
# simply does not register (she still does the full work as leader).
_COMMIT_INFLIGHT_MAX = 256
_COMMIT_INFLIGHT_PER_CUSTOMER = 32
# v13.27-fix (D, round-8 R7-L2): failed presentations never leave
# the registry on their own (popped only on accept), so a flood of
# failing commits filled it forever and killed coalescing for
# everyone.  Entries now expire: _COMMIT_INFLIGHT_TTL bounds how
# long a registration can live without an accept, and the registry
# is swept on every new registration / follower sighting (see
# _receive_commit).  5.0s is deliberately longer than the 1.2s
# coalesce budget (a live leader's entry must survive the whole
# follower wait) and short enough that a registry full of failures
# recovers within seconds of the next presentation.  Quotas
# (32/customer, 256 total) and exactly-once are unchanged: the
# registry is still a coalescing optimisation, never a
# correctness gate.
_COMMIT_INFLIGHT_TTL = 5.0
# v13.27-fix (D, round-8 R7-L3): how long a singleflight follower
# waits, in total across retry rounds, for its leader's actual
# completion.  The old follower waited one probe timeout (1.0s)
# per round and gave up after 2.0s, so a leader slowed past 2.0s
# by load made every follower return False although the probe
# then succeeded and the cache filled.  5.0s sits inside the
# commit rpc's outer bound (see _COMMIT_RPC_TIMEOUT, 7.5s since
# v13.28-fix-A): a probe that matters to a commit is useless past
# it, and a leader's own live probe is itself bounded by its 1.0s
# rpc timeout plus scheduling delay, so a genuinely stuck leader
# still releases its followers instead of hanging them.
_PROBE_FOLLOWER_WAIT = 5.0
# v13.28-fix-D (R8-L6): grace before a failed singleflight
# leader announces its failure (see _probe_peer).  A leader that
# fails fast used to delete its entry and set its event at once,
# so the followers woke one by one -- and so did threads that had
# not even registered yet -- and EACH became a leader in turn (5
# live probes for one retry round, not 2).  The failed leader now
# holds its entry for this long first, so every concurrent caller
# attaches as a follower; then it releases them all at once and
# exactly one registers as the retry leader.  0.1s is ~100x the
# thread-start stagger of a burst and costs a failing probe one
# tenth of a second -- far inside the commit rpc budget.
_PROBE_FAIL_GRACE = 0.1
# v13.28-fix-D (R8-L7): completed storage-proof results are cached
# for 5.0s (the same TTL as _COMMIT_INFLIGHT_TTL) and an in-flight
# proof is shared between concurrent presentations of the same
# commit (see _storage_proof_cached).  _PROOF_WAIT_BUDGET bounds
# how long a duplicate waits for the leader's proof before
# proving itself: a real proof is bounded by its 3.0s fetch budget
# plus probe timeouts, so 10.0s covers it with margin (and covers
# the 6.0s patched proof in the D-3 race probe).  _PROOF_CACHE_MAX
# bounds the completed-result cache; in-flight entries are never
# evicted (they still have waiters), so the cap is soft under
# extreme concurrency.
_PROOF_CACHE_TTL = 5.0
_PROOF_CACHE_MAX = 256
_PROOF_WAIT_BUDGET = 10.0
# v13.27-fix (D, round-8 R7-L1): minimum wait before re-presenting
# a commit whose reply never arrived (transport error) or which
# was refused with {"error": "busy"} (server connection caps).
# The old retry fired after the caller's backoff (0.05s in the
# burst tests) plus the heal phase -- while the first attempt's
# handler was still running -- so 16 first attempts + 16 retries
# piled past the 28-connection host-group ceiling, new arrivals
# were refused with no reply, and clients gave up after 3
# attempts although the restaurant executed all 16 late.  A
# reply-less attempt means the server may still be executing:
# waiting at least this long lets the in-flight work finish, so
# the retry lands on the fast duplicate path instead of opening
# a second connection for work already done.  Error replies that
# DO arrive (bad receipt, commit refused, ...) keep the caller's
# own backoff: the server has already decided those.
_COMMIT_BUSY_BACKOFF = 1.0
# v13.27-fix (D, round-8 R7-L1): commit rpc timeout, 5.0 -> 7.0s.
# Measured: a concurrent distinct commit costs ~1.4-1.7s of server
# work on a quiet box and ~2.2-2.6s at load ~2.4, and the direct
# call was measured at 3-4.7s at load ~8 -- so 5.0s left almost no
# margin under load: first attempts timed out, retries piled new
# connections onto handlers still working, and the burst failed
# from the client while the server executed everything late.
# 7.0s covers the loaded latency with margin; a genuinely dead
# restaurant still fails fast with ConnectionRefusedError, not a
# timeout, and only the commit rpc is lengthened (challenge /
# fetch / store keep their short timeouts).  See also the
# SERVER_READ_DEADLINE note: the 2.0s read deadline is a TOTAL
# per-line bound on the server side and is unchanged -- the
# commit reply is sent after the handler finishes, so the longer
# client timeout does not weaken it.
# v13.28-fix-A (round-9 R8-L3): 7.0 -> 7.5s.  Round 8 measured the
# EFFECTIVE acceptance boundary at ~6.6s, not 7.0s: a boundary scan
# (B6b) showed a fixed 0.24-0.37s of client-side overhead above
# the server handler time (connect, proof, reply parse), so a
# commit taking 6.9s on the server timed out on the client at
# 7.16-7.88s while the server still executed it late.  7.5s covers
# the worst measured overhead (0.37s) plus ~0.13s margin, so a
# commit inside the documented 7.0s server budget is now accepted
# with its reply instead of timing out.  The server-side
# alternative (refuse instead of executing late) was measured and
# rejected: the slow part in the D2 probe sits INSIDE the execute
# step (the _save_state sleep), so a pre-execution deadline check
# would pass and the commit would still execute late -- only the
# client timeout moves the boundary.  Commits slower than ~7.1s
# of server work still time out client-side; they stay
# exactly-once because re-presentation returns the same accept
# (see D2), it just cannot turn a timeout into an accept.
_COMMIT_RPC_TIMEOUT = 7.5
# v13.22-fixB (attack round 3, M3): the ONE definitive refusal.  The
# restaurant returns this -- instead of the uniform "commit refused" --
# ONLY when the blob presented is exactly the committed blob
# (ciphertext hash verified) yet cannot be the committed order
# (decrypt / plain-hash / wrapper / customer / restaurant checks in
# order_from, all deterministic properties of the committed blob
# itself).  A re-presentation of the same record can then never
# succeed, so propagate() drops the dead record and returns DRAFT.
# A ciphertext-hash mismatch is deliberately NOT definitive: it
# means only this presentation was tampered with, while the
# customer's confirmed record may be intact -- dropping on it would
# let a bit-flip / meddler in the middle destroy a good order.
# Oracle note: the code is a single bit -- "this committed blob can
# never be this order" -- and never says which post-decrypt check
# failed or anything about the plaintext.  It can only be elicited
# about a blob the presenter already holds (receipts bind the exact
# blob hash, the commit is customer-signed); the tag is all-or-
# nothing, so no adaptive probe can extract plaintext from it.
DEFINITIVE_REFUSAL = "commit rejected: blob/hash mismatch"
# The order_from failures that prove the COMMITTED blob itself can
# never be the committed order (each is only reachable after the
# ciphertext-hash check passed, so the blob at issue IS the committed
# blob).  "ciphertext hash mismatch" is deliberately absent: it means
# only the presented blob differs from the commitment.
_DEFINITIVE_ORDER_ERRORS = frozenset((
    "decrypt failed", "hash mismatch", "bad order wrapper",
    "customer mismatch", "bad pad", "bad order",
    "order not for this restaurant", "unbound blob refused"))
# Store-message TTL: a receipt's expiry is its store time + this.
# The restaurant infers receipt issuance from the peer-signed
# store_ts carried by each receipt (REQUIRED since v13.22-fix-A,
# M1 -- the old expiry - STORE_TTL fallback is gone: it assumed
# every peer enforces expiry == ts + STORE_TTL, which a v13.20
# peer does not) and anchors quote liveness to the LATEST
# store_ts (v13.22-fix-A, M2), never to the customer-asserted
# commit ts. _store_validate enforces the exact 3600s TTL
# (expiry == ts + STORE_TTL), so a customer can no longer pick a
# short TTL to backdate the inferred issuance by up to 59 minutes
# (attack round 2, vuln j2-1).
STORE_TTL = 3600
RECEIPT_VERSION = 1
# Wire/signature protocol version.  Every envelope and signed body
# carries "proto": PROTOCOL_VERSION; receivers refuse any other
# value (missing, bool, float, future) before doing signature work,
# so a newer/older peer fails closed instead of being misparsed.
PROTOCOL_VERSION = 1
STATE_VERSION = 1        # durable-state schema version (absent = v0)
STORAGE_POLICY = "fsync-readback-v1"
COMMIT_MAX_AGE = 7 * 86400
# v13.29-fix (C, attack round 9, R9-L7): clock-jump repair horizon.
# A state file saved under a forward clock jump carries
# max_seen_ts / beacon_seq / stored expiries ahead of real time by
# the jump size.  The old shape bounds (one commit horizon, 7d)
# bricked the phone on the next real-time load for any jump past
# 7d (measured: J=604800 loads clean, J=604801 corrupt, orders=0).
# The values are MAC-authenticated in the state file, so a future
# mark proves a local clock jump, not tampering -- the same
# reasoning D11b already applied at +900s.  The horizon is 365
# days: it covers any plausible manual/NTP clock jump (the attack
# round-9 proof used +8d) while an absurd mark (the pinned poison
# tests use now + 10**9 s, ~31 years) still fails closed.  Widening
# the SHAPE bound cannot push any decision forward: the in-memory
# high-water mark is still clamped to now + CLOCK_SKEW at load
# (tombstone clamp + min() in _load_state), beacon_seq is never
# clamped (monotonicity -- a stale pre-jump beacon must not
# out-rank fresh announces), and stored expiries past now are
# pruned like any expired record once the clock catches up.
_CLOCK_JUMP_REPAIR_HORIZON = 365 * 86400
LEGACY_MAX_WINDOW = 7 * 86400  # v13.21-fix6: a legacy-migration window
# may never stay open longer than 7 days. An explicit until further
# out is refused at construction; legacy_migration=True with no
# until is open at most 7 days from phone construction, then closes
# (round-2 vuln j2-7: `until=None` used to mean "forever").
# v13.22-fix-E1 (L1): the pinned-revision table is the per-crid
# latest-revision record that survives the general 4096 cap (see
# _cap_pinned_revisions): one entry per (client_request_id,
# restaurant), each ~150 bytes. 65536 bounds it like MAX_ACCEPTED;
# the age prune below is the real retention rule, the count cap is
# only a last-resort bound against a runaway state file.
MAX_PINNED_REVISIONS = 65536
# A pinned revision is live evidence only while a peer can still
# hold the stored blob it protects against downgrading: peers
# prune stored blobs at STORE_TTL, and store timestamps may skew
# by CLOCK_SKEW on either side, so a pin older than this cannot
# cause a downgrade refusal any more and may be dropped.
PINNED_REVISION_MAX_AGE = STORE_TTL + 2 * CLOCK_SKEW
# Money invariants (integer piasters only, never floats): every money
# field is bounded, the stated total is REQUIRED and must equal
# items + delivery + service - discount exactly, and a signed quote
# is the only authority for fees/discount/zero-priced lines.
MAX_MONEY_PIASTERS = 10 ** 12
MAX_ITEM_PRICE_PIASTERS = 10 ** 9
QUOTE_MAX_TTL = 3600
# v13.22-fix-A (M5): a quote that was issued "in the future"
# relative to the peer-attested assembly time is tolerated up to
# the same CLOCK_SKEW the rest of the protocol already allows for
# message timestamps (300s). The old 30s bound was the odd one
# out: a single receipt peer whose clock lagged >30s broke EVERY
# fresh quote (the quote is issued seconds before prepare, so
# issued > live_at + 30 whenever the anchor lagged), while
# message validation happily accepts 300s of skew. The expiry
# side -- not this issued-side tolerance -- is what stops
# revivals: a quote whose expiry passed before the (max-anchored)
# assembly time is refused however large this bound is, and a
# single lagging peer cannot move the anchor at all (M2: max).
# Residual, bounded: with EVERY receipt peer's clock lagging the
# full CLOCK_SKEW, a quote expired up to 300s ago can still look
# live at assembly time -- the same +-300s tolerance the system
# already grants every timestamped message.
QUOTE_FUTURE_SKEW = CLOCK_SKEW
ROLES = {"customer", "restaurant", "peer", "driver", "admin"}
ADDR_MODES = {"simulation", "production"}
# bounded: many concurrent prepares cannot spawn unbounded threads,
# and the work QUEUE is bounded too -- ThreadPoolExecutor's internal
# queue is unbounded, so submission goes through a slot semaphore:
# a flood gets an honest rejection (None) instead of unbounded
# queued work that callers wait on with no deadline.
_PREPARE_POOL = ThreadPoolExecutor(max_workers=32,
                                   thread_name_prefix="v13-prepare")
_FETCH_POOL = ThreadPoolExecutor(max_workers=32,
                                 thread_name_prefix="v13-fetch")
_HEAL_POOL = ThreadPoolExecutor(max_workers=32,
                                thread_name_prefix="v13-heal")
_POOL_SLOTS = {id(_PREPARE_POOL): threading.BoundedSemaphore(64),
               id(_FETCH_POOL): threading.BoundedSemaphore(64),
               id(_HEAL_POOL): threading.BoundedSemaphore(64)}


def _pool_submit(pool, fn, *args, **kwargs):
    """Submit with a bounded queue; None means saturated (caller
    fails honestly / tries another peer, never queues forever)."""
    slots = _POOL_SLOTS[id(pool)]
    if not slots.acquire(blocking=False):
        return None
    try:
        fut = pool.submit(fn, *args, **kwargs)
    except BaseException:
        slots.release()
        raise
    fut.add_done_callback(lambda _f: slots.release())
    return fut
# Expected failure modes at trust/file/network boundaries.  Handlers
# catch ONLY these: a programming error (RuntimeError, MemoryError,
# lock-order inversion, ...) must surface, never be silently
# converted into a benign-looking rejection that hides the bug.
_EXPECTED_ERRORS = (OSError, ValueError, TypeError, KeyError,
                    AttributeError, IndexError, UnicodeError,
                    ArithmeticError)


def _cap_dict(d, limit):
    while len(d) > limit:
        d.pop(next(iter(d)))          # evict oldest insertion
# candidate5 (attack F1): \A/\Z, not ^/$ -- $ matches before a
# trailing newline, so 63 hex + "\n" passed as a 64-char id.
_HEX = re.compile(r"\A[0-9a-f]+\Z")
_B64 = re.compile(r"\A[A-Za-z0-9_-]+\Z")

# ---------------------------------------------------------------- P-256 ----
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (GX, GY)


def _jdouble(pt):
    if pt is None:
        return None
    x, y, z = pt
    if y == 0:
        return None
    yy = y * y % P
    s = 4 * x * yy % P
    zz = z * z % P
    m = (3 * x * x + A * zz * zz) % P
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * yy * yy) % P
    nz = 2 * y * z % P
    return nx, ny, nz


def _jadd(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1z1 = z1 * z1 % P
    z2z2 = z2 * z2 % P
    u1 = x1 * z2z2 % P
    u2 = x2 * z1z1 % P
    s1 = y1 * z2 % P * z2z2 % P
    s2 = y2 * z1 % P * z1z1 % P
    if u1 == u2:
        if s1 != s2:
            return None
        return _jdouble(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    hh = h * h % P
    hhh = h * hh % P
    nx = (r * r - hhh - 2 * u1 * hh) % P
    ny = (r * (u1 * hh - nx) - s1 * hhh) % P
    nz = h * z1 % P * z2 % P
    return nx, ny, nz


def _to_affine(pt):
    if pt is None:
        return None
    x, y, z = pt
    if z % P == 0:
        return None
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return x * zi2 % P, y * zi2 % P * zi % P


def _on_curve(pt):
    return (isinstance(pt, tuple) and len(pt) == 2
            and all(isinstance(c, int) and 0 <= c < P for c in pt)
            and (pt[1] * pt[1] - (pt[0] ** 3 + A * pt[0] + B)) % P == 0)


def scalar_mult(k, point=G):
    if not isinstance(k, int) or isinstance(k, bool):
        raise ValueError("scalar must be int")
    if point is not None and not _on_curve(point):
        raise ValueError("point not on curve")
    k %= N
    if k == 0 or point is None:
        return None
    # v13.22-fix-E2 (L13): Montgomery ladder (double-and-add-ALWAYS).
    # The old double-and-add loop called _jadd once per 1-bit, so the
    # number of point additions equalled the Hamming weight of the
    # secret scalar (measured pre-fix: 1.67ms low-weight vs 2.69ms
    # high-weight, ratio 1.61) -- a timing signal on the private key
    # / RFC6979 nonce.  The ladder does exactly one _jadd and one
    # _jdouble per bit (256 of each) whatever the bits are, so the
    # operation count no longer depends on the secret -- proven by
    # counting calls, not by wall-clock (see test_v1322_fix_E2.py::
    # L13Test: 256 _jadd + 256 _jdouble for weight-2 and weight-255
    # scalars alike).  Wall-clock on this shared VM is dominated by
    # scheduling noise (same input re-measured 5.2ms, then 17.9ms),
    # so no wall-clock ratio is claimed.  Residual, stated honestly:
    # this is pure Python, not constant-time code -- big-int multiply
    # timing still varies with operand size, ladder steps before the
    # first 1-bit take _jadd/_jdouble None fast-paths (expected ~1
    # leading zero bit for a uniform secret, ~15us each on a ~7ms
    # operation), and pow(k,-1,N) in sign() / verify() is CPython's
    # own modular inverse.  A remote attacker sees only whole-RPC
    # timing (ms of network jitter vs sub-ms of signal, needing many
    # samples + lattice analysis); full constant-time needs a
    # constant-time library, which this dependency-free prototype
    # does not bundle.  The ladder is the strongest practical
    # mitigation in pure Python.
    r0 = None
    r1 = (point[0], point[1], 1)
    for bit in range(255, -1, -1):
        if (k >> bit) & 1:
            r0 = _jadd(r0, r1)
            r1 = _jdouble(r1)
        else:
            r1 = _jadd(r0, r1)
            r0 = _jdouble(r0)
    return _to_affine(r0)


def _rfc6979_k(priv, digest):
    bx = priv.to_bytes(32, "big")
    bh = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + bx + bh, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + bx + bh, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(s, max_len=200000):
    if not isinstance(s, str) or not s or len(s) > max_len \
            or not _B64.match(s) or len(s) % 4 == 1:
        raise ValueError("bad base64")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if _b64e(raw) != s:                      # canonical encoding only
        raise ValueError("non-canonical base64")
    return raw


class KeyPair:
    def __init__(self, priv=None):
        # v13.26-fix (D6, documentation only -- NO constructor
        # guard added, deliberately): a small priv (k=1 is
        # brute-force recoverable instantly, k=65536 in ~74s) IS
        # constructible here, because the protocol never trusts a
        # bare KeyPair -- pub_from_b64 rejects degenerate public
        # keys on every protocol path (verify / beacons / prepare
        # all refuse them), so no small key is usable in the
        # protocol at all (proven live in round 6: a k=65536
        # customer prepare stays DRAFT).  A constructor guard would
        # break existing tests that build small keys precisely to
        # prove the gate rejects them (test_v1317
        # test_small_key_beacon_and_quote_rejected uses KeyPair(1)).
        # Defence in depth only; if the pub_from_b64 gate ever
        # moves, revisit this decision.
        if priv is None:
            priv = secrets.randbelow(N - 1) + 1
        if type(priv) is not int or not (1 <= priv < N):
            raise ValueError("private key out of range")
        self.priv = priv
        self.pub = scalar_mult(self.priv)

    @property
    def pub_b64(self):
        raw = b"\x04" + self.pub[0].to_bytes(32, "big") \
            + self.pub[1].to_bytes(32, "big")
        return _b64e(raw)

    @property
    def key_id(self):
        return hashlib.sha256(self.pub_b64.encode()).hexdigest()[:32]

    def sign(self, data: bytes) -> str:
        """RFC6979 deterministic ECDSA, low-s only.  Defined inside
        the class (not monkey-patched on afterwards) so the signing
        surface is part of KeyPair's own contract."""
        if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_MSG:
            raise ValueError("bad data to sign")
        digest = hashlib.sha256(bytes(data)).digest()
        z = int.from_bytes(digest, "big")
        for attempt in range(256):
            # attempt>0 only if r/s == 0 (cryptographically
            # negligible, but never emit an invalid signature)
            k_digest = digest if attempt == 0 else hashlib.sha256(
                digest + attempt.to_bytes(2, "big")).digest()
            k = _rfc6979_k(self.priv, k_digest)
            r = scalar_mult(k)[0] % N
            if r == 0:
                continue
            sig_s = (pow(k, -1, N) * (z + r * self.priv)) % N
            if sig_s == 0:
                continue
            if sig_s > N // 2:
                sig_s = N - sig_s        # low-s only (anti-malleability)
            return _b64e(r.to_bytes(32, "big")
                         + sig_s.to_bytes(32, "big"))
        raise ValueError("signing failed")


def key_id_of(pub_b64):
    pub_from_b64(pub_b64)                    # validates
    return hashlib.sha256(pub_b64.encode()).hexdigest()[:32]


def pub_from_b64(s):
    raw = _b64d(s, max_len=128)
    if len(raw) != 65 or raw[0] != 4:
        raise ValueError("bad public key")
    pt = (int.from_bytes(raw[1:33], "big"),
          int.from_bytes(raw[33:], "big"))
    if not _on_curve(pt):
        raise ValueError("public key not on curve")
    if _is_weak_point(pt):
        # k*G for tiny k: private key is publicly known, so this
        # "identity" can be forged by anyone.  Reject centrally so
        # beacons/quotes/receipts/accepts/fetch-auth all fail closed,
        # not only encrypt/decrypt.
        raise ValueError("degenerate public key")
    return pt


def _sign(keypair, data: bytes) -> str:
    """Compatibility wrapper; the implementation is KeyPair.sign."""
    if not isinstance(keypair, KeyPair):
        raise ValueError("bad keypair")
    return keypair.sign(data)


_verify_cache = {}
_verify_cache_neg = set()   # negative keys: evicted before positives
# v13.22-fix-E2 (L3): pinned keys -- a signature verified at least
# twice is a repeat (legit) verification, not a one-off flood entry.
# Pinned entries are evicted only when no unpinned entry exists, so
# a flood of once-verified valid signatures cannot flush a victim
# signature a peer keeps re-verifying (round-2: 1100 valid sigs
# flushed the victim; re-verify 9.32ms vs 0.038ms cached).  The
# pinned set is capped (demotion, never deletion: a demoted entry
# stays cached, it just loses protection), so the total cache stays
# bounded at _VERIFY_CACHE_CAP.
# v13.23-fix-E (R4-A1): attack round 4 showed the cap is fillable
# after all -- a 3x flood (3 verifies per signature, 1100
# signatures) pinned 512 flood entries and randomly demoted the
# victim's pin in 2 of 3 attempts (~67%).  Two changes: (1) pin
# ADMISSION is rate-limited to _VERIFY_PIN_RATE new pins per
# _VERIFY_PIN_WINDOW seconds, so a flood needs ~8 minutes of
# sustained 3x traffic to fill the pinned set instead of ~80
# seconds, and a legitimate repeat verification still pins
# immediately (real repeat traffic is a handful of pins per
# minute, far below the budget); a refused promotion is retried
# on the next hit, so the limit delays pins, it never denies
# them. (2) Demotion is no longer random: the pinned entry with
# the FEWEST total verifications goes first (a flood entry has
# exactly the 3 verifies that earned its pin; a signature a peer
# keeps re-verifying accumulates more), ties broken by NEWEST
# pin first, so long-standing pins survive a burst of fresh
# flood pins.  Residual, stated plainly: a flood sustained for
# tens of minutes can still fill the set, and demotion then
# prefers quiet pins -- a victim that is never re-verified
# during a very long flood can still lose its pin.
_verify_cache_pinned = set()
_verify_cache_hits = {}     # key -> hit count while unpinned
_verify_pin_times = []      # monotonic times of recent pins (rate limit)
_verify_pin_at = {}         # key -> monotonic pin time (demotion order)
_verify_pin_hits = {}       # key -> total hit count while pinned
_VERIFY_CACHE_CAP = 1024
_VERIFY_PINNED_CAP = 512
_VERIFY_PIN_RATE = 64       # new pins admitted per window
_VERIFY_PIN_WINDOW = 60.0   # seconds
# v13.22-fix-E2 (L4): minimum verify latency.  A cache hit used to
# return in ~0.004ms vs ~6.4ms for a miss (round-2: 0.95ms vs 9.20ms
# over RPC), so timing alone told an attacker whether a signature
# was cached.  Every verify() now takes at least this long; the
# miss path usually already exceeds it, so the added latency lands
# almost entirely on hits.  The floor is 18ms because an uncached
# verify costs ~17ms median after the L13 ladder (two scalar_mults)
# -- an 8ms floor left hit/miss medians at 8.6/17.0ms (ratio 0.51,
# P(hit>miss)=0.17, still distinguishable).  With 18ms both medians
# sit at the floor (measured, see test_v1322_fix_E2.py::L4Test).
# Cost, stated plainly: every verify costs >=18ms, so flows that
# verify many signatures pay ~18ms each.
# v13.23-fix-E (R4-A2): the floor equalised medians but not the
# miss tail, and a small systematic shift survived (idle
# Mann-Whitney z=+9.49: hits slower by ~0.02ms, because a hit
# sleeps ~17.9ms while a miss sleeps only the remainder after
# ~9ms of crypto, and longer sleeps overshoot more).  Two
# changes: (1) a cache hit now does the same ~9ms of ladder work
# as a miss -- a full _verify_uncached on a fixed well-formed
# but wrong signature (see _verify_dummy_work) -- inside the
# 18ms floor, so unloaded wall time is unchanged and loaded
# behaviour stretches like a miss instead of staying flat;
# (2) the floor target gains uniform(0, VERIFY_JITTER_SECONDS)
# on every path, drowning sub-ms systematic shifts.  The
# report's 4.1x tail itself did not reproduce on this VM with
# pre-generated keys (idle miss p90 18.11ms vs hit 18.13ms;
# under CPU load both tails stretch, sleep wakeups included),
# so the tail is load-regime dependent and these two changes
# cover the regime the report measured; see
# test_v1323_fix_E.py::R4A2Test for the numbers.
VERIFY_MIN_SECONDS = 0.018
VERIFY_JITTER_SECONDS = 0.004
_verify_cache_lock = threading.Lock()
_verify_dummy = None        # (pub_b64, data, sig_b64): fixed wrong
                            # signature for hit-path dummy work


def _verify_dummy_work():
    """v13.23-fix-E (R4-A2): burn the same ladder work a miss does.
    The signature is well-formed but for different data, so
    _verify_uncached runs both scalar_mults and returns False;
    the result is discarded.  Built once, lazily; a race that
    builds it twice is benign (either triple is valid dummy
    work).  Best effort only: it must never change a verify
    result, so unexpected failures are swallowed here."""
    global _verify_dummy
    triple = _verify_dummy
    if triple is None:
        k = KeyPair()
        triple = (k.pub_b64, b"3mac-v13-verify-dummy",
                  k.sign(b"3mac-v13-verify-dummy-other"))
        _verify_dummy = triple
    try:
        _verify_uncached(triple[0], triple[1], triple[2])
    except _EXPECTED_ERRORS:
        pass


def _lp(raw: bytes) -> bytes:
    """Length-prefix a field for domain-separated derivation inputs:
    concatenated variable-length fields must never be ambiguous."""
    return len(raw).to_bytes(4, "big") + raw


def _hkdf(ikm: bytes, salt: bytes, info: bytes, length=32) -> bytes:
    """RFC 5869 HKDF-SHA256 (extract + expand with counter)."""
    if not isinstance(ikm, (bytes, bytearray)) or not ikm \
            or not isinstance(salt, (bytes, bytearray)) \
            or not isinstance(info, (bytes, bytearray)) \
            or not _is_int(length, 1, 255 * 32):
        raise ValueError("bad hkdf inputs")
    prk = hmac.new(bytes(salt), bytes(ikm), hashlib.sha256).digest()
    out, block = b"", b""
    for counter in range(1, length // 32 + 2):
        block = hmac.new(prk, block + bytes(info)
                         + bytes([counter]), hashlib.sha256).digest()
        out += block
        if len(out) >= length:
            return out[:length]
    raise ValueError("hkdf length")          # unreachable, bounded above


def _subkey(priv: int, purpose: str) -> bytes:
    """Domain-separated subkey from the device private key.  The raw
    private key is never used directly as an HMAC key for state MACs,
    order nonces, or journal MACs: each purpose gets its own HKDF
    info domain, so one purpose's output cannot be replayed as
    another's key or tag."""
    if not _is_int(priv, 1, N - 1) or not _is_str(purpose, 1, 64):
        raise ValueError("bad subkey inputs")
    return _hkdf(priv.to_bytes(32, "big"),
                 b"3mac-v13-subkey-salt-v1",
                 b"3mac-v13-subkey-v1|" + _lp(purpose.encode()))


def _verify_floor_delay(t0):
    """v13.22-fix-E2 (L4): pad a verify to at least VERIFY_MIN_SECONDS
    so a cache hit and a cache miss take the same time to an observer.
    Best effort only: never raises, never delays past the floor.
    v13.23-fix-E (R4-A2): the target gains uniform(0,
    VERIFY_JITTER_SECONDS) -- a fixed floor left a ~0.02ms
    systematic hit/miss shift that a many-sample rank test could
    see (idle Mann-Whitney z=+9.49); 4ms of jitter drowns it."""
    try:
        target = VERIFY_MIN_SECONDS + random.uniform(
            0, VERIFY_JITTER_SECONDS)
        dt = time.perf_counter() - t0
        if dt < target:
            time.sleep(target - dt)
    except _EXPECTED_ERRORS:
        pass


def verify(pub_b64, data: bytes, sig_b64) -> bool:
    # v13.22-fix-E2 (L4): the floor is measured from entry, so hit,
    # miss and invalid-input paths all take >= VERIFY_MIN_SECONDS.
    t0 = time.perf_counter()
    result = False
    try:
        cache_key = None
        try:
            # Exact types + one snapshot: str/bytes subclasses with
            # stateful encode()/__bytes__() must not poison the cache,
            # and length prefixes make the cache key unambiguous
            # (no boundary-shift collisions between pub/data/sig).
            # candidate12-r3 (attack P19): size-gate BEFORE the
            # cache-key hash -- oversize data (or absurd pub/sig
            # spellings) must refuse by size alone, never pay a
            # SHA-256 over the whole input first.  Oversize input
            # skips the cache entirely and falls through to
            # _verify_uncached, which refuses it by the same
            # MAX_MSG gate; the timing floor below still applies.
            if type(pub_b64) is str and type(sig_b64) is str \
                    and type(data) in (bytes, bytearray) \
                    and len(data) <= MAX_MSG \
                    and len(pub_b64) <= 1024 and len(sig_b64) <= 1024:
                data = bytes(data)
                cache_key = hashlib.sha256(
                    len(pub_b64).to_bytes(4, "big") + pub_b64.encode()
                    + len(data).to_bytes(8, "big") + data
                    + len(sig_b64).to_bytes(4, "big")
                    + sig_b64.encode()).digest()
                hit = False
                with _verify_cache_lock:
                    if cache_key in _verify_cache:
                        hit = True
                        result = _verify_cache.pop(cache_key)
                        _verify_cache[cache_key] = result   # LRU touch
                        # v13.22-fix-E2 (L3): a second hit promotes a
                        # positive entry to pinned -- repeat
                        # verifications are the legitimate traffic a
                        # flood must not be able to flush.  Negative
                        # entries are never pinned.
                        if result and cache_key not in _verify_cache_pinned:
                            n = _verify_cache_hits.get(cache_key, 0) + 1
                            if n >= 2:
                                # v13.23-fix-E (R4-A1): pin admission
                                # is rate-limited -- a flood that
                                # verifies each of its signatures
                                # twice could otherwise fill the
                                # pinned set in ~80s.  A refused
                                # promotion keeps its hit count, so
                                # the next hit retries after the
                                # window slides; the limit delays
                                # pins, it never denies them.
                                now_mono = time.monotonic()
                                while _verify_pin_times and \
                                        _verify_pin_times[0] <= \
                                        now_mono - _VERIFY_PIN_WINDOW:
                                    _verify_pin_times.pop(0)
                                if len(_verify_pin_times) \
                                        < _VERIFY_PIN_RATE:
                                    _verify_cache_pinned.add(cache_key)
                                    _verify_cache_hits.pop(cache_key, None)
                                    _verify_pin_times.append(now_mono)
                                    _verify_pin_at[cache_key] = now_mono
                                    _verify_pin_hits[cache_key] = n
                                    # Cap the pinned set by demotion
                                    # (the entry stays cached,
                                    # unpinned): demote the
                                    # least-verified pin, ties broken
                                    # by newest pin first, so a
                                    # flood's fresh pins go before a
                                    # long-standing repeat pin.
                                    while len(_verify_cache_pinned) \
                                            > _VERIFY_PINNED_CAP:
                                        victim_pin = min(
                                            _verify_cache_pinned,
                                            key=lambda k: (
                                                _verify_pin_hits.get(k, 0),
                                                -_verify_pin_at.get(k, 0.0)))
                                        _verify_cache_pinned.discard(
                                            victim_pin)
                                        _verify_pin_at.pop(victim_pin, None)
                                        _verify_pin_hits.pop(victim_pin, None)
                                else:
                                    _verify_cache_hits[cache_key] = n
                            else:
                                _verify_cache_hits[cache_key] = n
                        elif result:
                            # A pinned entry that is re-verified
                            # earns its keep: count the hit, so a
                            # flood's exactly-3-verifies pins rank
                            # below a signature a peer keeps using.
                            _verify_pin_hits[cache_key] = \
                                _verify_pin_hits.get(cache_key, 0) + 1
                if hit:
                    # Floor delay AFTER releasing the lock: sleeping
                    # while holding it would serialize every verify
                    # in the process (~8ms each).
                    # v13.23-fix-E (R4-A2): do the miss's ladder
                    # work first, so a hit stretches under CPU load
                    # exactly like a miss does.
                    _verify_dummy_work()
                    _verify_floor_delay(t0)
                    return result
            result = _verify_uncached(pub_b64, data, sig_b64)
            if cache_key is not None:
                with _verify_cache_lock:
                    # Negative entries are evicted first: a flood of unique
                    # invalid signatures churns only its own entries and
                    # cannot flush legitimate positive verifications.
                    # v13.22-fix-E2 (L3): pinned positives are evicted
                    # last -- only when the cache holds nothing but
                    # pinned entries does the oldest pinned entry go.
                    while len(_verify_cache) >= _VERIFY_CACHE_CAP:
                        victim = next((k for k in _verify_cache
                                       if k in _verify_cache_neg), None)
                        if victim is None:
                            victim = next(
                                (k for k in _verify_cache
                                 if k not in _verify_cache_pinned), None)
                        if victim is None:
                            victim = next(iter(_verify_cache))
                        _verify_cache.pop(victim, None)
                        _verify_cache_neg.discard(victim)
                        _verify_cache_pinned.discard(victim)
                        _verify_cache_hits.pop(victim, None)
                        _verify_pin_at.pop(victim, None)
                        _verify_pin_hits.pop(victim, None)
                    _verify_cache[cache_key] = result
                    if result:
                        _verify_cache_neg.discard(cache_key)
                    else:
                        _verify_cache_neg.add(cache_key)
        except _EXPECTED_ERRORS:
            result = False
    except _EXPECTED_ERRORS:
        result = False
    _verify_floor_delay(t0)
    return result


def _verify_uncached(pub_b64, data: bytes, sig_b64) -> bool:
    try:
        if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_MSG:
            return False
        q = pub_from_b64(pub_b64)
        raw = _b64d(sig_b64, max_len=128)
        if len(raw) != 64:
            return False
        r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        if not (1 <= r < N and 1 <= s <= N // 2):
            return False
        z = int.from_bytes(hashlib.sha256(bytes(data)).digest(), "big")
        w = pow(s, -1, N)
        u1, u2 = z * w % N, r * w % N
        p1 = scalar_mult(u1)
        p2 = scalar_mult(u2, q)
        if p1 is None and p2 is None:
            return False
        if p1 is None:
            pt = p2
        elif p2 is None:
            pt = p1
        else:
            pt = _to_affine(_jadd((*p1, 1), (*p2, 1)))
        return pt is not None and pt[0] % N == r
    except _EXPECTED_ERRORS:
        return False


# ------------------------------------------------------------ encryption ----
def _blob_keys_v3_legacy(shared_x, recipient_pub_b64, eph_pub_b64):
    # Pre-v13.7 derivation, kept ONLY to decrypt existing v3 blobs.
    prk = hmac.new(b"3mac-v13-enc-v3|" + recipient_pub_b64.encode()
                   + b"|" + eph_pub_b64.encode(), shared_x,
                   hashlib.sha256).digest()
    enc = hmac.new(prk, b"enc", hashlib.sha256).digest()
    mac = hmac.new(prk, b"mac", hashlib.sha256).digest()
    return enc, mac


def _blob_keys(shared_x, recipient_pub_b64, eph_pub_b64):
    """v4 blob subkeys: proper RFC 5869 HKDF, transcript-bound salt,
    and a separate length-prefixed info domain per subkey purpose
    (encryption vs authentication can never share a key)."""
    transcript = _lp(recipient_pub_b64.encode()) \
        + _lp(eph_pub_b64.encode())
    salt = b"3mac-v13-blob-salt-v4|" + transcript
    enc = _hkdf(shared_x, salt,
                b"3mac-v13-blob-v4|enc|" + transcript)
    mac = _hkdf(shared_x, salt,
                b"3mac-v13-blob-v4|mac|" + transcript)
    return enc, mac


def _keystream(enc_key, length):
    stream = b""
    ctr = 0
    while len(stream) < length:
        stream += hmac.new(enc_key, b"stream|" + ctr.to_bytes(4, "big"),
                           hashlib.sha256).digest()
        ctr += 1
    return stream


# x-coordinates of k*G for k=1..65536 (same x for -k*G): a point on
# the curve with one of these x values is a degenerate small-multiple
# key whose private key is publicly enumerable (k=17, 100, 1000,
# 65536 were all accepted before this fix: a blob to such a key was
# brute-forced open in ~0.01s).  Generated once at import by
# successive Jacobian addition plus one Montgomery batch inversion
# (~1.5s for 65536 points), instead of a scalar_mult per k (~13s);
# kept as a frozenset constant so the first check costs nothing and
# no lazy initialization can race.
_SMALL_POINT_LIMIT = 65536


def _small_point_xs(limit):
    pts = []
    cur = (GX, GY, 1)
    g_jac = (GX, GY, 1)
    for _ in range(limit):
        pts.append(cur)
        cur = _jadd(cur, g_jac)
    zs = [pt[2] for pt in pts]
    pref = [1] * (len(zs) + 1)
    for i, z in enumerate(zs):
        pref[i + 1] = pref[i] * z % P
    inv = pow(pref[-1], -1, P)
    out = set()
    suf = 1
    for i in range(len(zs) - 1, -1, -1):
        zi = pref[i] * suf % P * inv % P
        suf = suf * zs[i] % P
        zi2 = zi * zi % P
        out.add(pts[i][0] * zi2 % P)
    return frozenset(out)


_SMALL_POINT_X = _small_point_xs(_SMALL_POINT_LIMIT)


def _is_small_point(pt):
    return pt is not None and pt[0] in _SMALL_POINT_X


# candidate6 (attack G10): the 65536 bound had no real edge --
# k=65537/100000/1000000 were accepted identities whose private
# keys enumerate in seconds.  Baby-step giant-step over the
# existing 65536 baby x-coordinates extends the rejected range
# to k <= 2**22 (and N-k, same x) for 64 Jacobian additions +
# one batch inversion (~1ms, cached per point), instead of
# enumerating 4M points at import.  _is_small_point keeps its
# exact <=65536 meaning; every protocol gate uses the weak
# check below.
_WEAK_POINT_LIMIT = 1 << 22
_WEAK_STEP = None
_WEAK_STEP_POS = None
_weak_point_cache = {}


def _is_weak_point(pt):
    global _WEAK_STEP, _WEAK_STEP_POS
    if pt is None:
        return False
    cached = _weak_point_cache.get(pt)
    if cached is not None:
        return cached
    if _WEAK_STEP is None:
        _q = scalar_mult(_SMALL_POINT_LIMIT)
        _WEAK_STEP = (_q[0], P - _q[1], 1)   # -(65536*G)
        _WEAK_STEP_POS = (_q[0], _q[1], 1)   # +(65536*G)
    # candidate10 (attack M18): -(k)G shares kG's x, but the
    # BSGS walk pt - i*65536G only lands in the baby x-set for
    # positive k; the negative range -(65537..2^22) passed.
    # x(-pt - i*65536G) == x(pt + i*65536G), so walk both
    # directions and test both sequences against the baby set.
    pts = []
    weak = False
    for _step in (_WEAK_STEP, _WEAK_STEP_POS):
        cur = (pt[0], pt[1], 1)
        for _ in range(_WEAK_POINT_LIMIT // _SMALL_POINT_LIMIT):
            if cur is None:        # pt == +/-i*65536*G exactly
                weak = True
                break
            pts.append(cur)
            # Mixed Jacobian+affine addition (step Z=1):
            # same result as _jadd, fewer field multiplies --
            # the two-direction walk must not double the
            # per-fresh-key cost prepare pays.
            _x1, _y1, _z1 = cur
            _z1z1 = _z1 * _z1 % P
            _u2 = _step[0] * _z1z1 % P
            if _x1 == _u2:
                cur = _jadd(cur, _step)
            else:
                _s2 = _step[1] * _z1 % P * _z1z1 % P
                _h = (_u2 - _x1) % P
                _r = (_s2 - _y1) % P
                _hh = _h * _h % P
                _hhh = _h * _hh % P
                _nx = (_r * _r - _hhh - 2 * _x1 * _hh) % P
                cur = (_nx,
                       (_r * (_x1 * _hh - _nx) - _y1 * _hhh) % P,
                       _h * _z1 % P)
        if weak:
            break
    if not weak and pts:
        zs = [p[2] for p in pts]
        pref = [1] * (len(zs) + 1)
        for i, z in enumerate(zs):
            pref[i + 1] = pref[i] * z % P
        inv = pow(pref[-1], -1, P)
        suf = 1
        for i in range(len(zs) - 1, -1, -1):
            zi = pref[i] * suf % P * inv % P
            suf = suf * zs[i] % P
            if pts[i][0] * zi % P * zi % P in _SMALL_POINT_X:
                weak = True
                break
    if len(_weak_point_cache) >= 4096:
        _weak_point_cache.clear()
    _weak_point_cache[pt] = weak
    return weak


def _blob_aad(context):
    """AAD digest binding a v5 blob to its exact order context
    (customer, restaurant, nonce, revision, order_id): a captured
    blob transplanted under another customer/nonce/revision cannot
    authenticate, even with fresh receipts and a fresh commit."""
    if not isinstance(context, dict) or not context:
        raise ValueError("bad blob context")
    return sha256_hex(b"3mac-v13-blob-aad-v5|" + canonical(context))


def encrypt_to(pub_b64, plaintext: bytes, context=None) -> dict:
    if not isinstance(plaintext, (bytes, bytearray)) \
            or not (1 <= len(plaintext) <= MAX_ORDER):
        raise ValueError("plaintext size")
    pub = pub_from_b64(pub_b64)
    if _is_weak_point(pub):
        raise ValueError("degenerate recipient key")
    eph = None
    for _ in range(16):
        cand = KeyPair()
        # eph == G or == recipient would make the shared secret publicly
        # known (shared = recipient pub); never emit such a blob, and
        # fail closed if no acceptable ephemeral key was generated
        if cand.pub != G and cand.pub != pub \
                and not _is_weak_point(cand.pub):
            eph = cand
            break
    if eph is None:
        raise ValueError("no acceptable ephemeral key")
    shared_pt = scalar_mult(eph.priv, pub)
    if shared_pt is None or shared_pt == pub:
        raise ValueError("bad shared secret")
    enc, mac = _blob_keys(shared_pt[0].to_bytes(32, "big"),
                          pub_b64, eph.pub_b64)
    ct = bytes(a ^ b for a, b in zip(plaintext,
                                     _keystream(enc, len(plaintext))))
    if context is None:
        tag = hmac.new(mac, b"3mac-v13-blob-tag-v4|"
                       + _lp(eph.pub_b64.encode()) + _lp(ct),
                       hashlib.sha256).digest()
        return {"v": 4, "eph": eph.pub_b64, "ct": _b64e(ct),
                "tag": _b64e(tag)}
    aad = _blob_aad(context)
    tag = hmac.new(mac, b"3mac-v13-blob-tag-v5|"
                   + _lp(eph.pub_b64.encode()) + _lp(aad.encode())
                   + _lp(ct), hashlib.sha256).digest()
    return {"v": 5, "eph": eph.pub_b64, "ct": _b64e(ct),
            "tag": _b64e(tag), "aad": aad}


def _valid_blob(blob):
    # Structural check only (types/lengths/version), cheap enough to
    # run everywhere a blob crosses a trust boundary, MAC or not.
    if not isinstance(blob, dict) or not _is_int(blob.get("v")):
        return False
    if blob["v"] in (3, 4):
        fields = {"v", "eph", "ct", "tag"}
    elif blob["v"] == 5:
        fields = {"v", "eph", "ct", "tag", "aad"}
        if not _is_hex(blob.get("aad"), 64):
            return False
    else:
        return False
    return (set(blob) == fields
            and _is_str(blob["eph"], 1, 128)
            and _is_str(blob["ct"], 1, MAX_ORDER * 2)
            and _is_str(blob["tag"], 1, 128))


def decrypt_with(keypair: KeyPair, blob: dict,
                 allow_legacy=False, context=None) -> bytes:
    """Decrypt a v4 blob.  Pre-v13.7 v3 blobs decrypt ONLY inside an
    explicitly opened legacy-migration window (allow_legacy=True):
    the legacy derivation is isolated from the normal path so it
    cannot be silently exercised forever after migration closes."""
    if not isinstance(keypair, KeyPair) or type(allow_legacy) is not bool:
        raise ValueError("bad keypair/allow_legacy")
    if not _valid_blob(blob):
        raise ValueError("bad blob")
    if blob["v"] == 3 and not allow_legacy:
        raise ValueError("legacy blob: migration window closed")
    eph_pub = pub_from_b64(blob["eph"])
    if _is_weak_point(eph_pub) or eph_pub == keypair.pub \
            or _is_weak_point(keypair.pub):
        raise ValueError("degenerate ephemeral/recipient key")
    # candidate10 (attack M17): decrypt cap == encrypt cap
    # (MAX_ORDER); MAX_CT let a crafted blob carry 1.5x the
    # order limit into storage/decrypt.
    ct = _b64d(blob["ct"], max_len=MAX_ORDER * 2)
    tag = _b64d(blob["tag"], max_len=128)
    if not (1 <= len(ct) <= MAX_ORDER) or len(tag) != 32:
        raise ValueError("bad blob size")
    shared_pt = scalar_mult(keypair.priv, eph_pub)
    if shared_pt is None or shared_pt == keypair.pub:
        raise ValueError("bad shared secret")
    if blob["v"] == 5:
        # AAD-bound: the exact expected context is mandatory; a blob
        # transplanted to another customer/nonce/revision fails here
        if context is None or not hmac.compare_digest(
                blob["aad"], _blob_aad(context)):
            raise ValueError("blob context mismatch")
        enc, mac = _blob_keys(shared_pt[0].to_bytes(32, "big"),
                              keypair.pub_b64, blob["eph"])
        expect = hmac.new(mac, b"3mac-v13-blob-tag-v5|"
                          + _lp(blob["eph"].encode())
                          + _lp(blob["aad"].encode()) + _lp(ct),
                          hashlib.sha256).digest()
    elif blob["v"] == 4:
        if context is not None:
            raise ValueError("unbound blob for bound context")
        enc, mac = _blob_keys(shared_pt[0].to_bytes(32, "big"),
                              keypair.pub_b64, blob["eph"])
        expect = hmac.new(mac, b"3mac-v13-blob-tag-v4|"
                          + _lp(blob["eph"].encode()) + _lp(ct),
                          hashlib.sha256).digest()
    else:                                    # v3 legacy blob
        enc, mac = _blob_keys_v3_legacy(
            shared_pt[0].to_bytes(32, "big"),
            keypair.pub_b64, blob["eph"])
        expect = hmac.new(mac, b"tag|" + blob["eph"].encode()
                          + b"|" + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expect, tag):
        raise ValueError("bad tag")
    plain = bytes(a ^ b for a, b in zip(ct, _keystream(enc, len(ct))))
    if blob["v"] == 3 and context is not None:
        # v13.22-fix-E1 (L2): a v3 tag cannot commit to a context --
        # the pre-v13.7 tag format is "tag|eph|ct" with no AAD slot,
        # so no tag check can bind it the way v5 is bound. The
        # binding is therefore checked on the plaintext, the only
        # place it exists: a v3 order presented under a context
        # must name that context's customer, here and in the nested
        # order if it carries one. A context-less v3 decrypt (old
        # unit tests, migration tooling) keeps the old behaviour;
        # every production caller passes a context (order_from).
        try:
            parsed = _strict_json(plain)
        except _EXPECTED_ERRORS:
            raise ValueError("legacy blob context mismatch")
        if not isinstance(parsed, dict):
            raise ValueError("legacy blob context mismatch")
        expect_pub = context.get("customer_pub") \
            if isinstance(context, dict) else None
        found = []
        for cand in (parsed.get("customer_pub"),
                     parsed.get("order", {}).get("customer_pub")
                     if isinstance(parsed.get("order"), dict) else None):
            if cand is not None:
                found.append(cand)
        if not found or not isinstance(expect_pub, str) \
                or any(c != expect_pub for c in found):
            raise ValueError("legacy blob context mismatch")
    return plain


# --------------------------------------------------------------- helpers ----
_CANONICAL_ESCAPE_RE = re.compile(r'[\x00-\x1f"\\]')


def _canonical_check(obj, depth=0, budget=None):
    """Strict JSON value check for signing bytes (I5): only str-keyed
    dicts, lists, str (no lone surrogates), bool, None, bounded ints.
    Floats, int keys, tuples, deep/huge structures are rejected so two
    different local objects can never share one canonical encoding."""
    if budget is None:
        budget = [100000]
    budget[0] -= 1
    if budget[0] < 0 or depth > 64:
        raise ValueError("canonical: too deep/large")
    # candidate9 (attack L09): byte budget beside the node
    # budget -- shared references revisit one long string per
    # node, so node count alone let 201 nodes emit ~10MB.
    if len(budget) > 1:
        budget[1] -= 24
        if budget[1] < 0:
            raise ValueError("canonical: output too large")
    # Returns True iff any dict key needs UTF-16 ordering
    # (candidate8 K10); every node is still visited.
    if obj is None or type(obj) is bool:
        return False
    if type(obj) is int:
        if not (-(2 ** 63) <= obj < 2 ** 63):
            raise ValueError("canonical: int out of range")
        return False
    if type(obj) is str:
        # candidate11-r1 (attack N13): the per-string cap is
        # tied to the caller's budget -- signing keeps
        # MAX_MSG, the durable-state budget (byte cap
        # MAX_STATE_BYTES) admits a state field up to that
        # cap; the escaped-length byte budget below still
        # bounds total output, so no amplification opens.
        _str_cap = budget[2] if len(budget) > 2 else MAX_MSG
        if len(obj) > _str_cap:
            raise ValueError("canonical: string too large")
        if len(budget) > 1:
            # candidate10 (attack M15): budget the ESCAPED
            # length, not raw bytes -- a control char emits
            # 6 bytes (\u0001), short escapes/quote/backslash
            # emit 2, so raw counting let output exceed the
            # cap the budget exists to enforce.  Fast path:
            # no escapable char (the protocol norm) costs
            # one C regex scan, not 34 count() scans.
            _enc_len = len(obj) if obj.isascii() \
                else len(str.encode(obj, "utf-8"))
            _extra = 0
            if _CANONICAL_ESCAPE_RE.search(obj) is not None:
                _extra = obj.count('"') + obj.count("\\")
                for _c in "\b\f\n\r\t":
                    _extra += obj.count(_c)
                for _cp in range(0x20):
                    if chr(_cp) not in "\b\f\n\r\t":
                        _extra += 5 * obj.count(chr(_cp))
            budget[1] -= _enc_len + _extra + 2
            if budget[1] < 0:
                raise ValueError("canonical: output too large")
        return False
    if type(obj) is list:
        needs = False
        for v in obj:
            needs = _canonical_check(v, depth + 1, budget) or needs
        return needs
    if type(obj) is dict:
        needs = False
        for k, v in obj.items():
            if type(k) is not str:
                raise ValueError("canonical: non-string key")
            # candidate16 (attack S17): UTF-16 order
            # differs from code-point order only when an
            # astral key (lead surrogate D800-DBFF) and a
            # high-BMP key (>= U+E000) coexist; a high-BMP
            # key alone sorted identically either way, yet
            # forced the recursive Python encoder (~6x).
            if len(budget) > 4:
                if any(ch >= "\U00010000" for ch in k):
                    budget[3] = True
                if any("\ue000" <= ch < "\U00010000"
                       for ch in k):
                    budget[4] = True
            _canonical_check(k, depth + 1, budget)
            needs = _canonical_check(v, depth + 1, budget) or needs
        return needs
    raise ValueError("canonical: unsupported type %s" % type(obj).__name__)


def canonical(obj, budget_nodes=100000) -> bytes:
    # Signing payloads keep the tight 100k-node budget; durable-state
    # serialization passes a larger explicit budget so a busy
    # restaurant (8192 accepted + orders + seen windows) does not
    # brick at ~2500 orders far below its count/byte caps.
    if type(budget_nodes) is not int or not (1 <= budget_nodes <= 10000000):
        raise ValueError("canonical: bad budget")
    _byte_cap = 2 * MAX_MSG if budget_nodes <= 100000 \
        else MAX_STATE_BYTES
    _str_cap = MAX_MSG if _byte_cap <= 2 * MAX_MSG \
        else _byte_cap
    _budget = [budget_nodes, _byte_cap, _str_cap, False, False]
    _canonical_check(obj, budget=_budget)
    _needs_utf16 = _budget[3] and _budget[4]
    if not _needs_utf16:
        return json.dumps(obj, sort_keys=True,
                          separators=(",", ":"),
                          ensure_ascii=False,
                          allow_nan=False).encode()
    # candidate8 (attack K10): keys sort by UTF-16 code units
    # (RFC 8785 JCS; Dart/JS String order), not code points --
    # U+10000 (surrogate pair D800 DC00) precedes U+E000.  ASCII
    # protocol keys order identically, so existing signatures
    # are unchanged.
    def _enc(o):
        if o is None or type(o) is bool or type(o) is int:
            return json.dumps(o)
        if type(o) is str:
            return json.dumps(o, ensure_ascii=False)
        if type(o) is list:
            return "[" + ",".join(_enc(v) for v in o) + "]"
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + _enc(o[k])
            for k in sorted(o, key=lambda k: k.encode("utf-16-be"))) + "}"
    return _enc(obj).encode()


def sha256_hex(data: bytes) -> str:
    if type(data) not in (bytes, bytearray):
        raise ValueError("sha256_hex needs bytes")
    return hashlib.sha256(bytes(data)).hexdigest()


def _snapshot(obj):
    """Deep copy of a JSON-shaped API value via canonical round-trip:
    exact types only, bounded, and immune to caller mutation or
    stateful subclasses after the call."""
    return _strict_json(canonical(obj))


def now_s():
    return int(time.time())


class Down(Exception):
    pass


def _is_int(v, lo=None, hi=None):
    return (isinstance(v, int) and not isinstance(v, bool)
            and (lo is None or v >= lo) and (hi is None or v <= hi))


def _is_str(v, lo=1, hi=128):
    if type(v) is not str or not (lo <= len(v) <= hi):
        return False
    try:
        str.encode(v, "utf-8")           # lone surrogates never valid
    except UnicodeEncodeError:
        return False
    return True


_BIDI_CONTROLS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
    "\u2066\u2067\u2068\u2069\ufeff")


# candidate7 (attack A01/A02): blank-rendering fillers are Lo/So
# by category but draw nothing -- a name/address/region made of
# them looks empty, and one appended to a real name looks like
# the same name at a second price.
_BLANK_FILLERS = "\u115f\u1160\u2800\u3164\uffa0"


def _has_visible_text(v):
    """True iff a string carries at least one visible base character.
    Whitespace (incl. NBSP), zero-width/format and control characters
    alone are not an address/region/item name: candidate3 rejected the
    empty address but still accepted ' ', NBSP and ZWSP (attack E20)."""
    # candidate8 (attack K09): punctuation/symbols alone
    # ("!!!", "$$$") are not a name/address/region -- at
    # least one letter or number is required.
    return type(v) is str and any(
        ch not in _BLANK_FILLERS
        and unicodedata.category(ch)[0] in "LN" for ch in v)


def _has_bidi_control(v):
    return type(v) is str and any(ch in _BIDI_CONTROLS for ch in v)


def _display_text_ok(v):
    """candidate5 (attack F19): display/identifier text must carry
    visible text and no control/format/line-separator characters
    (Cc/Cf/Zl/Zp/Cs: ESC/NUL/LF/TAB/DEL, U+0085, U+2028/2029,
    bidi and zero-width format) -- terminal/log injection and
    receipt line-breaking, fail closed."""
    # candidate6 (attack G2): private-use (Co) and unassigned
    # (Cn) characters render as blank/tofu depending on font, so
    # a name/label carrying one can visually equal another name
    # at another price -- refused like the control classes.
    if not _has_visible_text(v):
        return False
    # candidate7 (attack A05): a stacked combining-mark run
    # (zalgo) can obscure the base text / neighbouring lines;
    # legitimate diacritics never stack this deep.
    run = 0
    marks = bases = 0
    for ch in v:
        # candidate8 (attack K01): default-ignorable Mn marks
        # (CGJ, Arabic signs, Khmer inherent, Mongolian FVS,
        # variation selectors) render nothing yet mint a
        # distinct region/label/address/crid identity.
        # candidate10 (attack M06): spacing combining marks
        # that render nothing on an Arabic/Latin base
        # (musical stem U+1D165/U+1D166, Hangul tone
        # U+302E/U+302F) mint a distinct item/label/address.
        if ch in _BLANK_FILLERS or ch in "\ufffc\ufffd" \
                or ch in "\U0001d165\U0001d166\u302e\u302f" \
                or unicodedata.category(ch) in (
                "Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn") \
                or "\u034f" == ch or "\u0610" <= ch <= "\u061a" \
                or "\u17b4" <= ch <= "\u17b5" \
                or "\u180b" <= ch <= "\u180d" or ch == "\u180f" \
                or "\ufe00" <= ch <= "\ufe0f" \
                or "\U000e0100" <= ch <= "\U000e01ef":
            return False
        if unicodedata.category(ch) in ("Mn", "Me", "Mc"):
            run += 1
            marks += 1
            if run > 4:
                return False
        else:
            run = 0
            if not ch.isspace():
                bases += 1
    # candidate8 (attack K02): distributed zalgo -- the run
    # cap alone lets 25 bases x 4 marks obscure the text;
    # total marks may not exceed twice the base count.
    if marks > 8 and marks > 2 * bases:
        return False
    return True


def _canonical_ws_ok(v):
    """candidate9 (attack L06): one canonical whitespace
    spelling -- single ASCII spaces, no edge space, no Zs
    variants (NBSP/figure/narrow/ideographic)."""
    return type(v) is str and v == " ".join(v.split())


# candidate11-r1 (attacks N08/N09): Arabic orthographic
# variants fold to one canonical spelling (\u0629/\u0647,
# \u0649/\u064a, hamza carriers, alef forms, tatweel,
# Persian/Urdu keyboard letters) -- the folded form is the
# only accepted spelling for label/address/region, exactly
# as the item-name key folds them for prices.
_ORTHOGRAPHY_FOLD = {
    "\u0629": "\u0647", "\u0649": "\u064a",
    "\u0623": "\u0627", "\u0625": "\u0627",
    "\u0622": "\u0627", "\u0671": "\u0627",
    "\u0624": "\u0621", "\u0626": "\u0621",
    "\u0640": "", "\u06c3": "\u0647", "\u06be": "\u0647",
    "\u06c1": "\u0647", "\u06cc": "\u064a",
    "\u06d2": "\u064a", "\u06a9": "\u0643",
    "\u06af": "\u0643", "\u067e": "\u0628",
    "\u0686": "\u062c", "\u0698": "\u0632",
    "\u06a2": "\u0641", "\u06a3": "\u0641",
    "\u06a4": "\u0641", "\u06a5": "\u0641",
    "\u06a6": "\u0642", "\u06a7": "\u0642",
}


def _orthography_fold(v):
    return "".join(_ORTHOGRAPHY_FOLD.get(ch, ch) for ch in v)


def _region_key(v):
    """Discovery comparison key for a region: casefold
    (\u00df -> ss, \u0130 -> i + combining dot, marks then
    dropped), Latin ligature/stroke letters and Arabic
    orthography/article folded -- stra\u00dfe/strasse and
    \u0130stanbul/istanbul are one discovery region even
    though both spellings are accepted (attack N20)."""
    if type(v) is not str:
        return None
    key = _orthography_fold(v.casefold())
    key = "".join(ch for ch in key
                  if unicodedata.category(ch)[0] != "M")
    for _a, _b in (("\u0153", "oe"), ("\u00e6", "ae"),
                   ("\u0142", "l"), ("\u00f8", "o"),
                   ("\u0111", "d"), ("\u00f0", "d"),
                   ("\u00fe", "th")):
        key = key.replace(_a, _b)
    # candidate12-r2 (attack P13): the article strip had
    # no keep-list, so distinct regions whose word itself
    # starts with the article letters merged into one
    # discovery key (\u0627\u0644\u0645\u0627\u0633/\u0645\u0627\u0633,
    # \u0627\u0644\u0648\u0627\u0646/\u0648\u0627\u0646,
    # \u0627\u0644\u0628\u0648\u0645/\u0628\u0648\u0645) -- the item-name
    # key already keeps the first two distinct (L07); the
    # region key now keeps all three.  \u0627\u0644\u0634\u0631\u0642
    # still folds to \u0634\u0631\u0642 in the key (the bare
    # compass word itself stays refused by _region_ok).
    # candidate13 (attack Q14): stripping the article from
    # EVERY word merged distinct regions outside the old
    # 3-word keep-list (\u0627\u0644\u0633\u0644\u0627\u0645/\u0633\u0644\u0627\u0645,
    # \u0627\u0644\u0646\u0648\u0631/\u0646\u0648\u0631, \u0627\u0644\u0648\u062d\u062f\u0647/\u0648\u062d\u062f\u0647,
    # \u0627\u0644\u0627\u0645\u0644/\u0627\u0645\u0644).  Invert the list: the
    # article folds only on the compass words whose bare
    # form _region_ok refuses as a region spelling, so
    # \u0627\u0644\u0634\u0631\u0642 still keys as \u0634\u0631\u0642 for lookup
    # while every other \u0627\u0644-word keeps its identity.
    _al_strip = {"\u0627\u0644\u0634\u0631\u0642",
                 "\u0627\u0644\u063a\u0631\u0628",
                 "\u0627\u0644\u0634\u0645\u0627\u0644",
                 "\u0627\u0644\u062c\u0646\u0648\u0628",
                 "\u0627\u0644\u0648\u0633\u0637"}
    words = [w[2:] if w in _al_strip else w
             for w in key.split()]
    # candidate17 (attack V13): compass adjective
    # after the noun (الشرق الشمالي) and English
    # compass after the place (beni-suef north) are
    # the same region reading as شمال الشرق / شمال
    # beni-suef -- fold adjective/English compass
    # words to the Arabic compass word and move
    # compass words first before the compound fold.
    _compass = {"الشمالي": "شمال", "الجنوبي": "جنوب",
                "الشرقي": "شرق", "الغربي": "غرب",
                "شمالي": "شمال", "جنوبي": "جنوب",
                "شرقي": "شرق", "غربي": "غرب",
                "north": "شمال", "south": "جنوب",
                "east": "شرق", "west": "غرب",
                # candidate18 (attack X17): compass
                # abbreviations fold in the lookup key
                # (ne = شمالشرق); _region_ok refuses the
                # abbreviated spelling in a beacon, so
                # one canonical region spelling stands.
                "ne": "شمالشرق", "nw": "شمالغرب",
                "se": "جنوبشرق", "sw": "جنوبغرب"}
    # ش/ج before شرق/غرب is the شمال/جنوب abbreviation.
    words = ["شمال" if w == "ش" and i + 1 < len(words)
             and words[i + 1] in ("شرق", "غرب")
             else "جنوب" if w == "ج" and i + 1 < len(words)
             and words[i + 1] in ("شرق", "غرب") else w
             for i, w in enumerate(words)]
    words = [_compass.get(w, w) for w in words]
    words = sorted(words, key=lambda w: w not in (
        "شمال", "جنوب", "شرق", "غرب"))
    # candidate15 (attack R14): compass compound spacing
    # is not a second discovery key (شمال شرق/شمالشرق,
    # جنوب غرب/جنوبغرب are one region reading).
    key = " ".join(words)
    for _a, _b in (("شمال شرق", "شمالشرق"),
                   ("جنوب شرق", "جنوبشرق"),
                   ("شمال غرب", "شمالغرب"),
                   ("جنوب غرب", "جنوبغرب"),
                   # candidate16 (attack S14): reversed
                   # compass order is the same region
                   # (شرق شمال = شمالشرق, غرب جنوب =
                   # جنوبغرب, شرق جنوب = جنوبشرق).
                   ("شرق شمال", "شمالشرق"),
                   ("شرقشمال", "شمالشرق"),
                   ("غرب جنوب", "جنوبغرب"),
                   ("غربجنوب", "جنوبغرب"),
                   ("شرق جنوب", "جنوبشرق"),
                   ("شرقجنوب", "جنوبشرق"),
                   ("غرب شمال", "شمالغرب"),
                   ("غربشمال", "شمالغرب")):
        key = key.replace(_a, _b)
    return key


def _canonical_text_ok(v):
    """candidate10 (attack M13): one canonical spelling for
    label/address -- NFC-stable (cafe\u0301 decomposed is a
    second identity for cafe\u00e9) and ASCII digits only
    (Arabic-Indic/fullwidth digits split the fee address).
    candidate11-r1 (attacks N06/N09): NFKC-stable, not just
    NFC (fullwidth \uff50\uff48\uff4f\uff4e\uff45 and Arabic
    presentation forms minted a second label/fee address),
    and orthography-fold-stable (\u0627\u0644\u062c\u0645\u0647\u0648\u0631\u064a\u0629 /
    \u0627\u0644\u062c\u0645\u0647\u0648\u0631\u064a\u0647 are one fee address)."""
    return type(v) is str \
        and v == unicodedata.normalize("NFKC", v) \
        and v == _orthography_fold(v) \
        and not any(unicodedata.category(ch)[0] == "N"
                    and ch not in "0123456789" for ch in v)


def _address_ok(v):
    """candidate12-r2 (attack P11): one canonical fee
    address.  On top of display/whitespace/orthography
    canonical form, punctuation spellings
    (\u0634\u0627\u0631\u0639 \u0627\u0644\u062c\u0645\u0647\u0648\u0631\u064a\u0647\u060c 10), the
    street abbreviation token \u0634 (for \u0634\u0627\u0631\u0639) and a
    leading-zero building number (010 for 10) each minted
    a separately valid fee address for one street.  Only
    the full canonical spelling is accepted: no
    punctuation/symbol except a hyphen flanked by
    alphanumerics (the gate spelling secret-address-xyz),
    no standalone \u0634 token, and no digit run with a
    leading zero (a lone 0 and runs like 10/100/60km
    stay valid)."""
    if not (_is_str(v, 1, 512) and _display_text_ok(v)
            and _canonical_ws_ok(v)
            and _canonical_text_ok(v)):
        return False
    if "\u0634" in v.split():
        return False
    # candidate13 (attacks Q15/Q16/Q17): the canonical
    # spelling is numeric and full-word.  Ordinal words
    # (\u0627\u0644\u0634\u0627\u0631\u0639 \u0627\u0644\u062e\u0627\u0645\u0633 for
    # \u0634\u0627\u0631\u0639 5), the \u0631\u0642\u0645 filler
    # (\u0645\u0646\u0632\u0644 \u0631\u0642\u0645 5 for \u0645\u0646\u0632\u0644 5) and
    # abbreviation tokens (\u0639/\u062f/\u0645/\u0634\u0642 for
    # \u0639\u0645\u0627\u0631\u0647/\u062f\u0648\u0631/\u0645\u064a\u062f\u0627\u0646/\u0634\u0642\u0647)
    # each minted a second fee address for one place --
    # refused like the \u0634 token above.  A vague address
    # with no identifier at all (a bare generic noun, or a
    # landmark phrase \u0627\u0645\u0627\u0645 \u0627\u0644\u0645\u062f\u0631\u0633\u0647 /
    # \u0628\u062c\u0648\u0627\u0631 \u0627\u0644\u0645\u0633\u062c\u062f with no number)
    # is not a fee address either; named/hyphenated
    # spellings the gate uses (near-street,
    # secret-address-xyz) stay valid.
    _words = v.split()
    _ordinals = {
        "\u0627\u0644\u0627\u0648\u0644", "\u0627\u0644\u062b\u0627\u0646\u064a",
        "\u0627\u0644\u062b\u0627\u0644\u062b", "\u0627\u0644\u0631\u0627\u0628\u0639",
        "\u0627\u0644\u062e\u0627\u0645\u0633", "\u0627\u0644\u0633\u0627\u062f\u0633",
        "\u0627\u0644\u0633\u0627\u0628\u0639", "\u0627\u0644\u062b\u0627\u0645\u0646",
        "\u0627\u0644\u062a\u0627\u0633\u0639", "\u0627\u0644\u0639\u0627\u0634\u0631",
        "\u0627\u0648\u0644", "\u062b\u0627\u0646\u064a", "\u062b\u0627\u0644\u062b",
        "\u0631\u0627\u0628\u0639", "\u062e\u0627\u0645\u0633", "\u0633\u0627\u062f\u0633",
        "\u0633\u0627\u0628\u0639", "\u062b\u0627\u0645\u0646", "\u062a\u0627\u0633\u0639",
        "\u0639\u0627\u0634\u0631", "first", "second", "third",
        "fourth", "fifth", "sixth", "seventh", "eighth",
        "ninth", "tenth"}
    if any(w in _ordinals for w in _words):
        return False
    if any(w in ("\u0631\u0642\u0645", "no", "number", "num")
           for w in _words):
        return False
    if any(w in ("\u0639", "\u062f", "\u0645", "\u0634\u0642",
                 "\u0637", "\u062d") for w in _words) \
            and len(_words) > 1:
        return False
    _generic = {"\u0628\u064a\u062a", "\u0634\u0627\u0631\u0639",
                "\u0639\u0645\u0627\u0631\u0647", "\u062f\u0648\u0631",
                "\u0634\u0642\u0647", "\u0645\u064a\u062f\u0627\u0646",
                "\u0645\u0646\u0632\u0644", "\u062d\u064a",
                "\u0645\u0646\u0637\u0642\u0647", "\u0642\u0631\u064a\u0647",
                "\u0645\u062f\u064a\u0646\u0647", "home", "house",
                "street", "address", "building", "floor",
                "apartment", "flat"}
    if len(_words) == 1 and _words[0] in _generic:
        return False
    if not any(ch.isdigit() for ch in v) and _words \
            and _words[0] in ("\u0627\u0645\u0627\u0645",
                              "\u0628\u062c\u0648\u0627\u0631",
                              "\u062c\u0646\u0628", "\u0642\u0631\u0628",
                              "\u062e\u0644\u0641", "\u0642\u062f\u0627\u0645",
                              "near", "beside", "behind",
                              "opposite"):
        return False
    # candidate15 (attacks R08-R11): one canonical fee
    # address spelling.  Generic nouns appear in one
    # fixed order (مدينه < منطقه < حي < ميدان < شارع <
    # عماره/منزل/بيت < دور < شقه), so a permuted address
    # (دور 3 عماره 5 for عماره 5 دور 3) is refused;
    # cardinal number words (عماره خمسه/تلاته) and Roman
    # numerals (عماره V/دور III) are refused like the
    # ordinal words above -- the canonical spelling is
    # numeric; a repeated token (شارع شارع 10) is refused.
    if any(_words[_i] == _words[_i + 1]
           for _i in range(len(_words) - 1)):
        return False
    _cardinals = {
        "صفر", "واحد", "واحده", "اتنين", "اثنين",
        "اثنان", "تلاته", "ثلاثه", "ثلاث", "اربعه",
        "اربع", "خمسه", "خمس", "سته", "ست", "سبعه",
        "سبع", "تمانيه", "ثمانيه", "ثماني", "تسعه",
        "تسع", "عشره", "عشر", "حداشر", "اتناشر",
        "تلتاشر", "اربعتاشر", "خمستاشر", "ستاشر",
        "سبعتاشر", "تمنتاشر", "تسعتاشر", "عشرين",
        "تلاتين", "ثلاثين", "اربعين", "خمسين",
        "ستين", "سبعين", "تمانين", "ثمانين",
        "تسعين", "مائه", "مايه", "ميه", "الف",
        "one", "two", "three", "four", "five", "six",
        "seven", "eight", "nine", "ten", "eleven",
        "twelve", "thirteen", "fourteen", "fifteen",
        "sixteen", "seventeen", "eighteen", "nineteen",
        "twenty", "thirty", "forty", "fifty", "sixty",
        "seventy", "eighty", "ninety", "hundred",
        "thousand"}
    if any(w.lower() in _cardinals for w in _words):
        return False
    if any(re.fullmatch(r"[IVXLCDM]{1,15}", w)
           for w in _words):
        return False
    # candidate16 (attacks S12/S13): دور ارضي is دور 0 in
    # words, and a lowercase/mixed Roman numeral after a
    # generic noun (عماره v, دور iii, شقه x) is the same
    # second spelling the uppercase refusal above closes
    # -- the canonical address is numeric.  A standalone
    # lowercase token (the gate address "x") is not a
    # numeral position and stays valid.
    if any(w in ("ارضي", "ground") for w in _words):
        return False
    _generic_nouns = {"عماره", "منزل", "بيت", "دور", "شقه",
                      "شارع", "ميدان", "حي", "منطقه",
                      "مدينه", "building", "floor",
                      "apartment", "flat", "street",
                      "square", "district", "city"}
    if any(_words[_i].lower() in _generic_nouns
           and re.fullmatch(r"[ivxlcdm]{1,15}",
                            _words[_i + 1].lower())
           for _i in range(len(_words) - 1)):
        return False
    # candidate17 (attacks V11/V12/V14): one canonical
    # fee address.  A letter entrance/apartment suffix
    # in either script (مدخل ا/a, شقه 5ب/5b), a floor
    # word (بدروم/ميزانين/روف/اخير for -1/0/roof) and
    # a postal-code affix (11511 / رمز 11511) each
    # minted a second accepted spelling for one place
    # -- refused; the numeric spelling only.  A
    # standalone 5+ digit token is a postal/phone
    # affix, not a building number.
    if any(w in ("بدروم", "ميزانين", "روف", "اخير",
                 "basement", "mezzanine", "roof",
                 "رمز", "بريدي", "postal",
                 # candidate18 (attack X16): generic-noun
                 # synonyms (طابق/برج/وحده for دور/عماره/
                 # شقه) are a second fee-address spelling
                 # -- refused; the canonical nouns stand.
                 "طابق", "طوابق", "برج", "ابراج",
                 "وحده", "وحدات", "tower", "towers",
                 "unit", "units", "storey", "story")
           for w in _words):
        return False
    if any(re.fullmatch(r"\d{5,}", w) for w in _words):
        return False
    if any(re.fullmatch(r"\d+[a-zA-Z\u0621-\u064a]", w)
           for w in _words):
        return False
    if any(_words[_i] in ("مدخل", "entrance")
           and re.fullmatch(r"[a-zA-Z\u0621-\u064a]",
                            _words[_i + 1])
           for _i in range(len(_words) - 1)):
        return False
    _rank = {"مدينه": 0, "city": 0, "منطقه": 1,
             "district": 1, "حي": 2, "قريه": 2,
             "ميدان": 3, "square": 3, "شارع": 4,
             "street": 4, "عماره": 5, "منزل": 5,
             "بيت": 5, "building": 5, "house": 5,
             "home": 5, "دور": 6, "floor": 6,
             "شقه": 7, "apartment": 7, "flat": 7}
    _ranks = [_rank[w.lower()] for w in _words
              if w.lower() in _rank]
    if any(_ranks[_i] >= _ranks[_i + 1]
           for _i in range(len(_ranks) - 1)):
        return False
    if re.search(r"(?<!\d)0\d", v):
        return False
    for _i, ch in enumerate(v):
        if unicodedata.category(ch)[0] in "PS":
            if ch != "-" or _i == 0 or _i + 1 >= len(v) \
                    or not v[_i - 1].isalnum() \
                    or not v[_i + 1].isalnum():
                return False
    return True


def _region_ok(v):
    """candidate8 (attack K07): one canonical region spelling.
    Edge/double/NBSP whitespace and Latin uppercase split
    discovery into distinct keys for one region, so only the
    canonical form (single ASCII spaces, no edge space,
    casefold-stable) is accepted.
    candidate9 (attack L04): Arabic tashkeel (Mn marks) split
    discovery the same way -- refused in region.
    candidate10 (attacks M11/M12): compatibility forms
    (Arabic presentation forms, fullwidth Latin) and
    non-ASCII digit scripts split discovery the same way --
    region must be NFKC-stable with ASCII digits only."""
    # candidate11-r1 (attacks N07/N08/N20): punctuation
    # separators mint distinct discovery keys for one region
    # (\u0628\u0646\u064a-\u0633\u0648\u064a\u0641 / \u0628\u0646\u064a_\u0633\u0648\u064a\u0641 /
    # \u0627\u0644\u0634\u0631\u0642.) -- only single spaces separate
    # words, plus a hyphen flanked by ASCII alphanumerics
    # (the gate/product spelling beni-suef).  A bare
    # compass word (\u0634\u0631\u0642) is not the canonical
    # region \u0627\u0644\u0634\u0631\u0642.  Casefold-stability is
    # dropped for \u00df/\u0130 (stra\u00dfe/\u0130stanbul were
    # dead regions, attack N20): uppercase is still refused
    # except \u0130, and _region_key folds both spellings
    # to one discovery key at every comparison site.
    if not (_is_str(v, 1, 64) and _display_text_ok(v)
            and _canonical_ws_ok(v)
            and _canonical_text_ok(v)
            and not any(unicodedata.category(ch)[0] == "M"
                        for ch in v)
            and not any(ch.isupper() and ch != "\u0130"
                        for ch in v)):
        return False
    if v in ("\u0634\u0631\u0642", "\u063a\u0631\u0628",
             "\u0634\u0645\u0627\u0644", "\u062c\u0646\u0648\u0628",
             "\u0648\u0633\u0637"):
        return False
    # candidate12-r2 (attack P12): transliteration aliases
    # of the two product regions minted six accepted
    # discovery keys for two regions.  One canonical
    # spelling per region only: beni-suef (the established
    # gate/product spelling, hyphen flanked by ASCII
    # alphanumerics above) and \u0627\u0644\u0634\u0631\u0642.  The
    # Arabic alias \u0628\u0646\u064a \u0633\u0648\u064a\u0641, the space
    # spelling beni suef, and alsharq/elsharq (spaced and
    # hyphenated too) are refused, so one region cannot
    # split discovery under a second script/spelling.
    if v in ("\u0628\u0646\u064a \u0633\u0648\u064a\u0641",
             "beni suef", "alsharq", "elsharq",
             "al-sharq", "el-sharq",
             "al sharq", "el sharq"):
        return False
    # candidate13 (attack Q13): the alias list was literal
    # -- benisuef / bani-suef / bani suef / ash-sharq /
    # alshark / sharq sat just outside it as six more
    # discovery keys for the two product regions.  Compare
    # the compact form (hyphens/spaces removed) against
    # the alias family instead of enumerating spellings;
    # the canonical beni-suef / \u0627\u0644\u0634\u0631\u0642 stay.
    # candidate15 (attack R13): administrative affixes
    # around a region (محافظه بني سويف/منطقه الشرق/
    # beni-suef city/governorate) mint extra discovery
    # keys for the same place -- refused; the bare
    # canonical region spelling only.
    if any(w in ("محافظه", "منطقه", "مدينه", "مركز",
                 "city", "governorate", "district",
                 "province", "county")
           for w in v.replace("-", " ").split()):
        return False
    # candidate18 (attack X17): compass abbreviations
    # (ne/nw/se/sw, ش شرق) are a second accepted
    # discovery spelling -- refused in a beacon like
    # the alias spellings above; the full compass word
    # (or شمالشرق compound) is canonical.
    if any(w in ("ne", "nw", "se", "sw", "nne", "nnw",
                 "ene", "ese", "sse", "ssw", "wsw", "wnw",
                 "n", "s", "e", "w", "ش", "ج", "غ", "ق")
           for w in v.replace("-", " ").split()):
        return False
    _compact = v.replace("-", "").replace(" ", "")
    if v != "beni-suef" and _compact in (
            "benisuef", "banisuef", "benisweif",
            "banisweif", "alsharq", "elsharq",
            "ashsharq", "alshark", "elshark",
            "ashshark", "sharq", "shark"):
        return False
    for _i, ch in enumerate(v):
        if unicodedata.category(ch)[0] in "PS":
            if ch != "-" or _i == 0 or _i + 1 >= len(v) \
                    or not (v[_i - 1].isascii()
                            and v[_i - 1].isalnum()) \
                    or not (v[_i + 1].isascii()
                            and v[_i + 1].isalnum()):
                return False
    return True


def _is_hex(v, n):
    return isinstance(v, str) and len(v) == n and bool(_HEX.match(v))


def _is_ct_history(hist):
    """v13.23-fix-E (R4-A3): a stored record's ciphertext history
    -- {ciphertext_hash: revision} of superseded blobs -- must be
    a small dict of well-formed pairs, or the state file is
    corrupt.  Used by _load_state; _store_impl maintains it."""
    return isinstance(hist, dict) and len(hist) <= MAX_CT_HISTORY \
        and all(_is_hex(ct, 64) and _is_int(rev, 1, 1000)
                for ct, rev in hist.items())


def _trim_ct_history(hist):
    """Drop the oldest entries of a ciphertext-history dict until
    it fits MAX_CT_HISTORY (insertion order = oldest first)."""
    while len(hist) > MAX_CT_HISTORY:
        hist.pop(next(iter(hist)))
    return hist


def _is_sig(v):
    """Structural signature check (canonical b64, 64 bytes, r/s in
    range, low-s) without the expensive verify: run even when a
    state MAC already vouches for the file, so a MAC-valid but
    malformed record can never enter memory."""
    try:
        raw = _b64d(v, max_len=128)
    except (ValueError, TypeError):
        return False
    if len(raw) != 64:
        return False
    r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    return 1 <= r < N and 1 <= s <= N // 2


# ------------------------------------------------------- protocol version ----
# Signed-message types.  The signed bytes bind protocol version and
# message type OUTSIDE the JSON body as well as inside it ("proto"
# field): cross-version, cross-type, and cross-application replay of
# a captured signature cannot verify, even if another app/protocol
# reuses the same body shape and identity key.
SIGNED_TYPES = {"beacon", "challenge", "store", "fetch",
                "receipt_proof_req", "receipt_proof", "receipt",
                "commit", "accept", "quote", "challenge-request",
                # v13.23-fix-E (N-C1): a restaurant's definitive
                # refusal is a signed statement, not a bare string.
                "refusal"}
# "challenge-request" (v13.21-fix5) is the probe's signed request:
# (see _probe_peer).  "refusal" (v13.23-fix-E, N-C1) is the
# restaurant's signed definitive refusal of one commit.
# _probe_peer signs {"type": "challenge-request", "proto": 1,
# "challenge": ..., "target": <peer_id>} so the peer can tell a
# genuine probe from an unsigned flood and spend it from the
# separate probe bucket. The type label is part of the signed
# bytes, so a challenge-request signature cannot verify as any
# other type.
# Only durable artifacts may verify in pre-versioning form, and only
# inside the explicit legacy-migration window: a confirmed order in
# the outbox / an accepted order in state must not strand on upgrade.
# Short-lived wire bodies (beacon/store/fetch/proof/challenge) are
# never accepted without proto -- they expire in minutes/hours and
# re-issuing them under the current version is always possible.
_LEGACY_SIGNED_TYPES = {"commit", "receipt", "accept", "quote"}


def _proto_ok(value):
    """Exact protocol version: int 1 only (True == 1 and 1.0 == 1 in
    Python, so a plain == check would accept bool/float versions)."""
    return type(value) is int and value == PROTOCOL_VERSION


def _signed_bytes(body, allow_legacy=False):
    if not isinstance(body, dict) \
            or body.get("type") not in SIGNED_TYPES:
        raise ValueError("bad signed body type")
    if _proto_ok(body.get("proto")):
        return (b"3mac-serverless|proto-v1|"
                + _lp(body["type"].encode()) + canonical(body))
    if allow_legacy and "proto" not in body \
            and body["type"] in _LEGACY_SIGNED_TYPES:
        return canonical(body)      # pre-v13.14 signature form
    raise ValueError("unsupported protocol version")


def sign_body(key, body):
    """Sign a protocol body (must carry proto + a known type)."""
    if not isinstance(key, KeyPair):
        raise ValueError("bad keypair")
    return key.sign(_signed_bytes(body))


def verify_body(pub_b64, body, sig_b64, allow_legacy=False):
    """Verify a protocol body; wrong/missing/future proto, unknown
    type, or a signature made for another type/version all fail."""
    # candidate11-r1 (attack N15): a shape-invalid body
    # (float field, bad proto/type) answered in ~0.01ms
    # while a signature-invalid one paid the >=18ms verify
    # floor -- the timing oracle the floor exists to close.
    # The shape-refusal path pays the same floor; the
    # honest path is unchanged (verify floors itself).
    _t0 = time.perf_counter()
    try:
        data = _signed_bytes(body, allow_legacy=allow_legacy)
    except _EXPECTED_ERRORS:
        _verify_floor_delay(_t0)
        return False
    return verify(pub_b64, data, sig_b64)


def _external_ip():
    """Outward-facing LAN IP of this machine. No packet is ever
    sent: a UDP connect() only selects the route the kernel would
    use. Returns None when it cannot be determined."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 53))
            return sock.getsockname()[0]
        finally:
            sock.close()
    except OSError:
        return None


def _advertised_host(bind_host):
    """v13.29-fix-D (round-9 I, angle 13): the concrete host a
    wildcard-bound server advertises.  Binding "::" or "0.0.0.0"
    is a valid dual-stack listen, but the getsockname address
    ("::" / "0.0.0.0") is unspecified, so a beacon minted from
    it is invalid (_valid_addr refuses unspecified) and the
    phone can never be discovered -- a deployment trap: the
    server runs, the beacon is silently dead.  Derive a real
    address instead: the outward-facing address on the same
    family (IPv6 route for "::", _external_ip for "0.0.0.0"),
    falling back to loopback (::1 / 127.0.0.1), which the
    wildcard socket always serves.  Non-wildcard binds pass
    through unchanged.  No packet is ever sent: a UDP
    connect() only selects the route the kernel would use."""
    try:
        ip = ipaddress.ip_address(bind_host)
    except ValueError:
        return bind_host
    if not ip.is_unspecified:
        return bind_host
    if ip.version == 6:
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            try:
                sock.connect(("2606:4700:4700::1111", 53))
                host = sock.getsockname()[0]
            finally:
                sock.close()
            if host and not ipaddress.ip_address(host).is_unspecified:
                return host
        except (OSError, ValueError):
            pass
        return "::1"
    host = _external_ip()
    return host if host else "127.0.0.1"


def _canon_zone(zone):
    """candidate12-r3 (attack P18): a numeric zone id is an
    interface index -- %01 and %1 are the same interface, so the
    canonical spelling drops leading zeros.  Named zones (eth0)
    are case-sensitive interface names and pass through."""
    if zone.isascii() and zone.isdigit():
        return str(int(zone))
    return zone


def _normalize_paired_addrs(paired_addrs):
    """Explicitly paired local peers: an iterable of [host, port]
    pairs (or plain host strings). Returns a frozenset of host
    strings. In production mode a loopback/private address is
    accepted ONLY for a host in this set; every other local
    address stays refused."""
    if paired_addrs is None:
        return frozenset()
    # candidate12-r3 (attack P18): the container shape is part of
    # the contract -- a dict silently paired its keys and a bare
    # string would pair its characters; both are operator error,
    # reported as the documented ValueError, never silently
    # reinterpreted.  A non-iterable likewise.
    if isinstance(paired_addrs, (dict, str, bytes, bytearray)):
        raise ValueError("bad paired_addrs")
    try:
        entries = list(paired_addrs)
    except TypeError:
        raise ValueError("bad paired_addrs")
    hosts = set()
    for entry in entries:
        # candidate11-r1 (attack N17): shape-check the entry
        # before indexing -- an empty entry escaped as
        # IndexError, not the documented ValueError.
        # candidate12-r3 (attack P18): an entry is a plain host
        # string or a [host] / [host, port] pair -- extra
        # elements (and a non-port second element) are refused,
        # not silently dropped.
        # candidate16 (attack S15): a paired port scopes
        # the pairing to that port -- [host, 8080] must
        # not open every other port on the host.  The
        # entry is kept as a (host, port) tuple; a plain
        # host (or [host]) pairs the host on any port.
        _pair_port = None
        if isinstance(entry, (list, tuple)):
            if len(entry) not in (1, 2):
                raise ValueError("bad paired_addrs")
            if len(entry) == 2 and (type(entry[1]) is not int
                                    or not 1 <= entry[1] <= 65535):
                raise ValueError("bad paired_addrs")
            host = entry[0]
            if len(entry) == 2:
                _pair_port = entry[1]
        else:
            host = entry
        if type(host) is not str:
            raise ValueError("bad paired_addrs")
        if "%" in host:
            _base, _, _zone = host.partition("%")
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,16}", _zone) \
                    or not ipaddress.ip_address(
                        _base).is_link_local:
                raise ValueError("bad paired_addrs zone")
        _ip = ipaddress.ip_address(host)  # raises unless literal
        if "%" in host:
            # candidate12-r3 (attack P18): store the canonical
            # numeric zone, so pairing fe80::1%01 also pairs the
            # same interface spelled fe80::1%1 (and vice versa
            # via _valid_addr canonicalizing its side too).
            _zh = "%s%%%s" % (ipaddress.ip_address(_base),
                              _canon_zone(_zone))
            hosts.add((_zh, _pair_port)
                      if _pair_port is not None else _zh)
            continue
        # candidate7 (attack A17): paired identity is the IP,
        # not its spelling -- expanded/mapped/uppercase forms
        # of one host pair that host.
        _mapped = getattr(_ip, "ipv4_mapped", None)
        _ch = str(_mapped if _mapped is not None else _ip)
        hosts.add((_ch, _pair_port)
                  if _pair_port is not None else _ch)
    return frozenset(hosts)


def _valid_addr(addr, min_port=1, addr_mode="simulation",
                paired_hosts=()):
    """Address policy (prototype): unspecified/multicast/link-local/
    reserved/broadcast are always rejected, and phone beacons/receipts
    must use ports >=1024 so a beacon cannot aim clients at well-known
    internal services. NOTE: loopback and private/LAN addresses are
    deliberately ALLOWED here because this is a localhost/LAN
    simulation -- that is NOT a production SSRF policy. Production
    must additionally reject loopback/private (incl. CGNAT shared
    space) destinations unless the peer was explicitly paired on the
    local network, and meeting-point addresses must be allowlisted.
    addr_mode="production" is the strict policy: only globally
    routable unicast destinations pass -- loopback, RFC1918, CGNAT
    shared space, link-local, documentation/benchmark ranges,
    multicast, reserved, and embedded-v4 transition addresses are
    all refused, including IPv4-mapped spellings of them.
    v13.23-fix-E (SSRF): one mapped spelling stays refused even
    when paired -- ::ffff:127.0.0.1 (mapped loopback).  A real
    loopback peer announces 127.0.0.1 itself; the mapped spelling
    only re-spells an already-paired host, so refusing it costs
    no legitimate peer and closes the re-spelling confusion.
    v13.25-fix (round-5 L9): pairing a host is a TRUST decision,
    not just a reachability one -- a paired host may run services
    on any port >= 1024, and a beacon/receipt can steer a phone
    at them.  Pair only hosts you trust to run 3Mac peers (or
    nothing at all on high ports).  The storage-proof fetch
    additionally probes before it trusts (see _storage_proof_ok):
    an address must answer a signed 3Mac challenge before any
    fetch is sent to it, so a non-3Mac service on a paired host
    receives at most one fixed challenge line, never a fetch."""
    if addr_mode not in ADDR_MODES:
        return False
    if not (isinstance(addr, (list, tuple)) and len(addr) == 2):
        return False
    host, port = addr
    # candidate11-r1 (attack N18): exact types, as canonical
    # enforces -- an IntEnum port / str-subclass host passed
    # isinstance here but a signed beacon carrying either
    # was refused; the two gates must agree.
    if type(port) is not int or not (min_port <= port <= 65535) \
            or type(host) is not str or len(host) > 64:
        return False
    # candidate15 (attack R15): in production a beacon
    # may not steer clients at well-known high-port
    # services (Redis/Mongo/memcached/etcd/MySQL/
    # Postgres/RabbitMQ/Elasticsearch/...), paired host
    # or not -- pairing trusts a host to run a 3Mac
    # peer, not to receive traffic on its service ports.
    if addr_mode == "production" and port in (
            1433, 1521, 2181, 2375, 2376, 2379, 2380,
            3306, 5432, 5601, 5672, 5984, 6379, 6380,
            7001, 7474, 8086, 8161, 9042, 9090, 9200,
            9300, 11211, 15672, 26379, 27017, 27018,
            28017, 50070, 50075,
            # candidate17 (attack V16): control-plane
            # ports (Kubernetes API/kubelet, Consul,
            # Vault, RDP, VNC) join the list.
            3389, 5900, 6443, 8200, 8500, 10250,
            # candidate18 (attack X18): messaging
            # service ports (Kafka/NATS/MQTT/ActiveMQ/
            # epmd/XMPP/AMQP-TLS) join the list.
            1883, 4222, 4369, 5222, 5269, 5671, 8883,
            9092, 61613, 61614, 61616):
        # candidate16 (attack S16): Cassandra/CouchDB/
        # Neo4j/InfluxDB/Prometheus/ZooKeeper and kin
        # join the R15 service-port list (a list, so
        # never exhaustive by nature).
        return False
    if "%" in host:
        # candidate11-r1 (attack N17): a link-local host with
        # a zone id is usable ONLY when that exact
        # host%zone was explicitly paired (pairing is the
        # trust decision); every unpaired %-host stays
        # refused, as before.
        _base, _, _zone = host.partition("%")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,16}", _zone):
            return False
        try:
            _ip = ipaddress.ip_address(_base)
        except ValueError:
            return False
        if not _ip.is_link_local:
            return False
        # candidate12-r3 (attack P18): canonicalize the numeric
        # zone on BOTH sides -- %01 paired must match %1 asked
        # and the reverse, even if paired_hosts was handed in
        # raw instead of through _normalize_paired_addrs.
        def _paired_zone_key(h):
            if isinstance(h, (list, tuple)) and len(h) == 2:
                if h[1] != port:
                    return None
                h = h[0]
            if type(h) is str and "%" in h:
                _hb, _, _hz = h.partition("%")
                try:
                    return "%s%%%s" % (ipaddress.ip_address(_hb),
                                       _canon_zone(_hz))
                except ValueError:
                    return h
            return str(h)
        return "%s%%%s" % (_ip, _canon_zone(_zone)) in {
            _paired_zone_key(h) for h in paired_hosts}
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    # candidate16 (attack S20): one canonical endpoint
    # spelling -- expanded/zero-padded/uppercase IPv6
    # forms of one host were separately accepted beacon
    # addresses (endpoint identity split).  The mapped
    # dotted form (::ffff:8.8.8.8) stays as the second
    # established spelling; zone hosts returned above.
    _mapped0 = getattr(ip, "ipv4_mapped", None)
    if host != str(ip) and not (
            _mapped0 is not None
            and host == "::ffff:%s" % _mapped0):
        return False
    # SSRF guard: never connect to unspecified/multicast/link-local
    # (incl. cloud metadata 169.254.169.254) or reserved/broadcast.
    # Loopback/private stay allowed: localhost simulation + LAN peers.
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    # An IPv4-mapped wrapper is "reserved" by construction; judge
    # the embedded address below instead of refusing the spelling.
    if ip.is_reserved and not ip.is_loopback and mapped is None:
        return False
    if getattr(ip, "sixtofour", None) is not None \
            or getattr(ip, "teredo", None) is not None:
        return False                 # embedded-v4 transition addresses
    if mapped is not None and (mapped.is_unspecified or mapped.is_multicast
                               or mapped.is_link_local
                               or (mapped.is_reserved
                                   and not mapped.is_loopback)):
        return False
    if addr_mode == "production":
        # Strict: globally routable unicast only -- EXCEPT a peer
        # explicitly paired on the local network (v13.21-fix2).
        # is_global is False for loopback/private/CGNAT/link-local/
        # documentation/benchmark/shared ranges; is_reserved
        # additionally refuses NAT64/transition spellings Python
        # marks global.  A mapped IPv4 must itself be global (its
        # v6 wrapper is "reserved" by construction, so judge the
        # embedded address).  Before this fix production was
        # unusable end-to-end: the server bound loopback only and
        # the policy refused loopback/private, so no real phone
        # could ever pass -- the pairing exception is the realistic
        # policy the module docstring already described.
        target = mapped if mapped is not None else ip
        # v13.23-fix-E (SSRF): an IPv4-mapped spelling of loopback
        # is refused even when paired.  A real loopback peer
        # announces 127.0.0.1 itself, and pairing covers exactly
        # that spelling; ::ffff:127.0.0.1 only appears when
        # someone re-spells loopback, which is the SSRF-confusion
        # pattern (a beacon aiming a phone at an internal
        # service).  Mapped spellings of a paired PRIVATE or
        # global host are unchanged -- same host, no new access.
        if mapped is not None and target.is_loopback:
            return False
        if target.is_loopback or target.is_private:
            def _paired_key(h):
                if isinstance(h, (list, tuple)) \
                        and len(h) == 2:
                    if h[1] != port:
                        return None
                    h = h[0]
                try:
                    _hip = ipaddress.ip_address(h)
                except (ValueError, TypeError):
                    return str(h)
                _hm = getattr(_hip, "ipv4_mapped", None)
                return str(_hm if _hm is not None else _hip)
            return str(target) in {_paired_key(h)
                                   for h in paired_hosts}
        # candidate8 (attack K11): Python is_global marks
        # site-local fec0::/10, documentation 3fff::/20 and
        # ORCHIDv2 2001:20::/28 global; none is routable.
        # candidate9 (attack L12): IPv4 special-purpose anycast
        # ranges Python marks global (6to4 relay, PCP/TURN,
        # AS112, AMT) are not peer destinations.
        if target.version == 4 and any(
                target in ipaddress.ip_network(_net) for _net in (
                    "192.88.99.0/24", "192.0.0.9/32",
                    "192.0.0.10/32", "192.31.196.0/24",
                    "192.52.193.0/24", "192.12.109.0/24",
                    "192.175.48.0/24")):
            return False
        if target.version == 6 and any(
                target in ipaddress.ip_network(_net) for _net in (
                    "fec0::/10", "3fff::/20", "2001:20::/28",
                    # candidate10 (attack M20): AS112 IPv6
                    # anycast, v6 twin of the v4 AS112 ranges
                    # refused in candidate9.
                    "2620:4f:8000::/48",
                    "2001::/23")):
            # 2001::/23 exceptions that ARE global: 2001:1::1/128
            # etc. are not peer destinations; fail closed.
            return False
        if not target.is_global or target.is_link_local \
                or target.is_multicast or target.is_unspecified:
            return False
        if mapped is None and ip.is_reserved:
            return False
    return True


def _host_group(addr):
    """Sybil-diversity group: IPv4 /24, IPv6 /64 of a peer address.

    Anti-fake-diversity normalization: every loopback alias
    (127.0.0.1, 127.0.1.1, ::1) is ONE host, and an IPv4-mapped IPv6
    address groups with its IPv4 form -- one device must not be able
    to claim several host groups by spelling its address differently.
    """
    try:
        ip = ipaddress.ip_address(addr[0])
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            ip = mapped
        if ip.is_loopback:
            return "loopback"
        bits = 24 if ip.version == 4 else 64
        return str(ipaddress.ip_network(
            "%s/%d" % (ip, bits), strict=False).network_address)
    except _EXPECTED_ERRORS:
        return str(addr[0]) if isinstance(addr, (list, tuple)) and addr else "?"


_JSON_NON_STRUCTURAL = bytes(
    _b for _b in range(256) if _b not in b"{}[],:")
_JSON_TOKEN_RE = re.compile(
    rb'"(?:[^"\\]++|\\.)*+"|[{}\[\],:]')
# candidate12-r3 (attack P20): one translate both filters to
# structural bytes and folds ,/: to "," and {/[ to "{", so a
# single count() yields separators and len()-that yields opens.
_JSON_STRUCT_TABLE = bytes(
    44 if _b in b",:" else 123 if _b in b"{[" else _b
    for _b in range(256))
_JSON_STRUCT_DELETE = bytes(
    _b for _b in range(256) if _b not in b",:{}[]")
_JSON_STRING_RE = re.compile(rb'"[^"\\]*+(?:\\.[^"\\]*+)*+"')
_JSON_TRAILING_BS_RE = re.compile(rb"\\+$")


def _json_outside_strings(raw):
    """Exact text outside JSON strings, at C speed, or None when
    escaped quotes are too numerous for this path (caller falls
    back to _JSON_STRING_RE stripping).  Splitting on '"' gives
    segments that alternate outside/inside -- except at an
    escaped quote (odd backslash run, inside a string), where
    the alternation flips.  Those flip boundaries are located
    with bytes.find (C search), never a regex scan, and the
    outside segments are then reassembled by list slicing.
    Exact for valid JSON; for invalid JSON the result only
    feeds the node/depth caps and json.loads still refuses."""
    parts = raw.split(b'"')
    flips = []
    if b"\\" in raw:
        start = prev = qbefore = ncand = 0
        while True:
            at = raw.find(b'\\"', start)
            if at < 0:
                break
            ncand += 1
            if ncand > 4096:
                return None
            start = at + 2
            # candidate13 (attack Q18): parity of the
            # backslash run before this quote via one
            # anchored C regex scan (endpos, no copy) --
            # the per-byte walk over a 1MB backslash-dense
            # string cost ~32x the parse itself.
            run = len(_JSON_TRAILING_BS_RE.search(
                raw, 0, at + 1).group())
            if run % 2 == 0:
                continue                        # delimiter quote
            pos = at + 1
            qbefore += raw.count(b'"', prev, pos)
            prev = pos
            boundary = qbefore + 1
            naive_inside = (boundary - 1) % 2 == 1
            if naive_inside ^ (len(flips) % 2 == 1):
                flips.append(boundary)          # escaped quote
    if not flips:
        return b"".join(parts[::2])
    out = []
    bounds = [0] + flips + [len(parts)]
    for k in range(len(bounds) - 1):
        lo, hi = bounds[k], bounds[k + 1]
        out.extend(parts[lo + ((k % 2 - lo) % 2):hi:2])
    return b"".join(out)


def _strict_json(raw: bytes):
    # Depth pre-scan (string/escape aware): deeply nested JSON within
    # the byte cap must be a clean ValueError, never a RecursionError
    # escaping boundary handlers and killing the connection thread.
    if type(raw) not in (bytes, bytearray) or len(raw) > MAX_STATE_BYTES:
        raise ValueError("bad json input")
    # candidate10 (attack M16): node/token cap in the pre-scan --
    # separators (`,`/`:` outside strings) bound element/entry
    # count before json.loads can amplify 1MB of float literals
    # into ~9MB of objects.  Legit protocol/state JSON runs
    # >=~8 bytes/token (long keys, hashes, padded orders); dense
    # literal lists run 4.  Floor keeps small documents free.
    # candidate11-r1 (attack N14): no Python per-byte loop.
    # candidate12-r3 (attack P20): structural bytes INSIDE a
    # string (a million commas in one value) must not defeat
    # the fast path either -- counting them as an upper bound
    # forced the exact regex token scan at ~7-10x the parse.
    # Now: few-quote documents go straight to the exact
    # outside-string text (split on quotes, C speed); many-quote
    # documents first try the structural upper bound (one
    # translate+count) and only a structurally dense one pays
    # for exact outside-string extraction (split when quotes
    # are sparse enough, regex string-stripping when they are
    # not).  Separators over the cap refuse immediately on an
    # exact count; opens over 64 still pay the exact token scan
    # for depth, exactly as before.  Duplicate keys and
    # non-finite floats are still caught below.
    _token_cap = max(16384, len(raw) // 6)
    _raw = bytes(raw)
    _quotes = _raw.count(b'"')
    # candidate18 (attack X19): string tokens are nodes
    # too -- 250k short strings hit the node cap, but
    # the exact outside-string extraction paid ~11x the
    # parse to prove it.  Unescaped quotes are at least
    # quotes minus backslash-quote pairs (an escaped
    # quote always carries that pair; a delimiter after
    # an escaped backslash only makes the bound more
    # conservative), so a lower bound over twice the
    # cap refuses at C count speed.  A document that
    # many string tokens already broke the separator
    # cap below (grammar puts a separator between
    # tokens), so no previously-accepted document is
    # refused here.
    if _quotes > 2 * (_token_cap + 1) and _quotes \
            - _raw.count(b'\\"') > 2 * (_token_cap + 1):
        raise ValueError("json too many nodes")
    _outside = None
    if _quotes <= 4096:
        _outside = _json_outside_strings(_raw)
        if _outside is None:        # unreachable: candidates
            _outside = _JSON_STRING_RE.sub(b"", _raw)  # <= quotes
    if _outside is None and _quotes > 4096:
        _struct = _raw.translate(_JSON_STRUCT_TABLE,
                                 delete=_JSON_STRUCT_DELETE)
        _sep_ub = _struct.count(b",")
        if _sep_ub > _token_cap or len(_struct) - _sep_ub > 64:
            if _quotes <= len(_raw) // 10:
                _outside = _json_outside_strings(_raw)
            if _outside is None:
                _outside = _JSON_STRING_RE.sub(b"", _raw)
    if _outside is not None:
        _struct = _outside.translate(_JSON_STRUCT_TABLE,
                                     delete=_JSON_STRUCT_DELETE)
        _sep = _struct.count(b",")
        if _sep > _token_cap:
            raise ValueError("json too many nodes")
        if len(_struct) - _sep > 64:
            depth = _tokens = 0
            for _m in _JSON_TOKEN_RE.finditer(_raw):
                _tok = _m.group()
                if _tok == b"{" or _tok == b"[":
                    depth += 1
                    if depth > 64:
                        raise ValueError("json too deeply nested")
                elif _tok == b"}" or _tok == b"]":
                    depth -= 1
                elif _tok == b"," or _tok == b":":
                    _tokens += 1
                    if _tokens > _token_cap:
                        raise ValueError("json too many nodes")
                # else: a whole string token, skipped
    def no_dupes(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate key")
            obj[k] = v
        return obj
    def finite_float(text):
        # parse_constant catches NaN/Infinity literals, but overflow
        # (1e999) silently becomes inf: non-finite values must never
        # enter protocol/state structures.
        value = float(text)
        if value in (float("inf"), float("-inf")):
            raise ValueError("non-finite number")
        return value
    # candidate4 (attack E4): wire/state JSON is UTF-8 only.  Passing
    # bytes to json.loads lets it sniff UTF-16/32 and strip BOMs -- a
    # parser differential in a function named strict.  Decode UTF-8
    # explicitly (BOM, overlong and invalid sequences all fail here).
    try:
        text = _raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("json is not utf-8")
    if text.startswith("\ufeff"):
        raise ValueError("json bom refused")
    try:
        return json.loads(text, object_pairs_hook=no_dupes,
                          parse_float=finite_float,
                          parse_constant=lambda c: (_ for _ in ()).throw(
                              ValueError("bad constant")))
    except RecursionError:
        raise ValueError("json too deeply nested")


def _ensure_private_parent(path):
    """Create/tighten the dedicated parent directory to 0700.

    State/outbox files contain order data and dedupe evidence.  A 0600
    file in a world-writable/searchable directory can still be replaced
    or raced, so the parent is part of the boundary.  Symlinked parents
    and parents owned by another user are refused rather than followed
    or chmodded.  Missing parents are created 0700 (subject only to a
    more restrictive umask, then fchmodded through a no-follow fd)."""
    parent = os.path.dirname(os.path.abspath(path))
    # v13.23-fix-E (D-L1): EVERY existing ancestor component must
    # be a real directory, not a symlink.  The old code lstat-
    # checked only the direct parent, so export_backup through a
    # symlinked grandparent (linkdir -> victim/, dest
    # linkdir/backup) wrote the bundle inside the victim
    # directory.  Ownership is still checked only for the direct
    # parent: ancestors such as /tmp are legitimately owned by
    # root.  Missing components are created as real directories
    # below, under a checked ancestor, so they cannot be smuggled
    # in either.  This runs before any mkdir, so a symlinked
    # ancestor is refused before a directory is created through
    # it.  (A TOCTOU swap of an ancestor mid-call is out of scope
    # -- the threat is a pre-planted link, as in the report.)
    cursor = parent
    while True:
        if os.path.lexists(cursor):
            _st = os.lstat(cursor)
            if (_st.st_mode & 0o170000) != 0o040000:
                raise OSError(
                    "private ancestor is not a directory: %s" % cursor)
        nxt = os.path.dirname(cursor)
        if nxt == cursor:
            break
        cursor = nxt
    missing = []
    cursor = parent
    while not os.path.lexists(cursor):
        missing.append(cursor)
        nxt = os.path.dirname(cursor)
        if nxt == cursor:
            break
        cursor = nxt
    created = set()
    for directory in reversed(missing):
        try:
            os.mkdir(directory, PRIVATE_DIR_MODE)
            created.add(directory)
        except FileExistsError:
            pass
    st = os.lstat(parent)
    if (st.st_mode & 0o170000) != 0o040000:
        raise OSError("private parent is not a directory: %s" % parent)
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise OSError("private parent owned by another user: %s" % parent)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) \
        | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(parent, flags)
    try:
        fst = os.fstat(fd)
        if (fst.st_mode & 0o170000) != 0o040000 \
                or (hasattr(os, "geteuid")
                    and fst.st_uid != os.geteuid()):
            raise OSError("private parent changed: %s" % parent)
        # Tighten the dedicated parent to 0700.  This is a deliberate
        # side effect on the directory the operator pointed state at;
        # do not point state/outbox into a shared directory.
        os.fchmod(fd, PRIVATE_DIR_MODE)
    finally:
        os.close(fd)
    return parent


def _check_private_fd(fd, path):
    st = os.fstat(fd)
    if not _stat_isreg(st.st_mode):
        raise OSError("not a regular file: %s" % path)
    if st.st_nlink > 1:
        raise OSError("hardlinked private file refused: %s" % path)
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise OSError("private file owned by another user: %s" % path)
    # Creation already requested 0600; fchmod also tightens a loose
    # pre-existing file before any caller reads or writes through fd.
    os.fchmod(fd, PRIVATE_FILE_MODE)
    return st


def _open_private(path, flags):
    """Open/create a local state file 0600 from creation, in a 0700
    parent, refusing symlinks with O_NOFOLLOW where available."""
    _ensure_private_parent(path)
    existed = os.path.lexists(path)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_NONBLOCK", 0)   # FIFO must not hang open
    fd = os.open(path, flags | os.O_CREAT, PRIVATE_FILE_MODE)
    try:
        _check_private_fd(fd, path)
    except BaseException:
        os.close(fd)
        raise
    if not existed:
        # Durability of the directory entry itself: without this a
        # crash can lose a just-created state/lock/journal/outbox
        # file even though its contents were fsynced.  Best effort
        # here (some filesystems refuse directory fsync); the state
        # replace path fsyncs strictly.
        _fsync_dir(path)
    return fd


def _open_existing_private(path, flags=os.O_RDONLY):
    """Open an existing private file without creating/following it."""
    _ensure_private_parent(path)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        _check_private_fd(fd, path)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _tighten_private(path):
    """0600 an existing regular file through a no-follow fd (no
    lstat/chmod path race); raise on symlink/non-regular/other owner."""
    fd = _open_existing_private(path, os.O_RDONLY)
    os.close(fd)


def _stat_isreg(mode):
    return (mode & 0o170000) == 0o100000


def _read_bounded(path, limit):
    """Read at most limit bytes from a private regular file.  Size is
    checked by fstat before reading and again while reading (a growing
    file cannot make this load unbounded data); symlinks are refused."""
    if not _is_int(limit, 0, 512 * 1024 * 1024):
        raise ValueError("bad read limit")
    fd = _open_existing_private(path, os.O_RDONLY)
    try:
        if os.fstat(fd).st_size > limit:
            raise ValueError("file too large: %s" % path)
        chunks, total = [], 0
        while total <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            raise ValueError("file too large: %s" % path)
        return b"".join(chunks)
    finally:
        os.close(fd)

# Live-phone registry: restore_backup is a module-level operator
# function -- it cannot ask a Phone object whether it is running,
# so live phones register their durable paths here on construction
# and unregister on stop().  Entries are weak: a phone that was
# never stopped but got garbage-collected stops blocking restores.
# A phone in ANOTHER process cannot be seen through this registry;
# for that case restore also probes the state-file flock (below).
_LIVE_PHONE_LOCK = threading.Lock()
_LIVE_PHONES = {}          # realpath(durable path) -> WeakSet[Phone]
_LIVE_MEETING_POINTS = {}  # candidate8 (K14): same, MeetingPoint
# candidate4 (attack E16): one in-process save lock per state path.
# Two live instances on one path (twin flows are a supported shape)
# must serialize their durable writes; the second then merges the
# first's landed state instead of overwriting it from a stale view
# (which produced same-generation tombstone conflicts + a corrupt
# final state, executed 0/2).
_STATE_SAVE_LOCKS = {}
_STATE_SAVE_LOCKS_GUARD = threading.Lock()


# candidate7 (attack H16): executed-identity registry shared by
# every live instance of one peer_id in this process.  A clone
# with the same key and a fresh state file has an empty local
# executed index, so the same commit executed once per clone.
# The shared registry (accept retained for the receipt/commit
# freshness window) makes the second instance answer duplicate
# instead of executing again.  In-process only: clones on
# other devices still need a shared durable anchor.
_IDENTITY_EXECUTED = {}
_IDENTITY_LOCKS = {}
_IDENTITY_GUARD = threading.Lock()
_IDENTITY_KEEP_S = STORE_TTL + CLOCK_SKEW + COMMIT_MAX_SKEW


def _identity_lock(peer_id):
    with _IDENTITY_GUARD:
        lock = _IDENTITY_LOCKS.get(peer_id)
        if lock is None:
            lock = _IDENTITY_LOCKS[peer_id] = threading.RLock()
        return lock


def _identity_prune(entries):
    cutoff = now_s() - _IDENTITY_KEEP_S
    while entries:
        digest = next(iter(entries))
        if entries[digest][0]["ts"] >= cutoff:
            break
        del entries[digest]


def _identity_prior(peer_id, commit):
    digest = Phone._executed_digest(commit["customer_pub"],
                                    commit["nonce"])
    with _IDENTITY_GUARD:
        entries = _IDENTITY_EXECUTED.get(peer_id, {})
        _identity_prune(entries)
        hit = entries.get(digest)
    if hit is None:
        return None
    accept, hash_, order_id, customer_pub = hit
    if hash_ != commit["hash"] or order_id != commit["order_id"] \
            or customer_pub != commit["customer_pub"]:
        return {"error": "commit refused"}
    return {"proto": PROTOCOL_VERSION, "accept": dict(accept),
            "duplicate": True}


def _identity_record(peer_id, commit, accept):
    digest = Phone._executed_digest(commit["customer_pub"],
                                    commit["nonce"])
    with _IDENTITY_GUARD:
        entries = _IDENTITY_EXECUTED.setdefault(peer_id, {})
        _identity_prune(entries)
        entries[digest] = (dict(accept), commit["hash"],
                           commit["order_id"],
                           commit["customer_pub"])


def _state_save_lock(path):
    key = os.path.realpath(path)
    with _STATE_SAVE_LOCKS_GUARD:
        lock = _STATE_SAVE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _STATE_SAVE_LOCKS[key] = lock
        return lock


def _live_phone_paths(phone):
    return [p for p in (getattr(phone, "state_path", None),
                       getattr(phone, "outbox_path", None)) if p]


def _register_live_phone(phone):
    with _LIVE_PHONE_LOCK:
        for path in _live_phone_paths(phone):
            owners = _LIVE_PHONES.setdefault(os.path.realpath(path),
                                             weakref.WeakSet())
            owners.add(phone)


def _unregister_live_phone(phone):
    with _LIVE_PHONE_LOCK:
        for path in _live_phone_paths(phone):
            key = os.path.realpath(path)
            owners = _LIVE_PHONES.get(key)
            if owners is not None:
                owners.discard(phone)
                if not owners:
                    del _LIVE_PHONES[key]


def _live_phone_owns(*paths):
    """True if a live (server running) Phone in this process owns
    any of the given durable paths."""
    with _LIVE_PHONE_LOCK:
        for path in paths:
            if not path:
                continue
            owners = _LIVE_PHONES.get(os.path.realpath(path))
            if not owners:
                continue
            for ph in list(owners):
                server = getattr(ph, "server", None)
                if server is not None \
                        and getattr(server, "alive", False):
                    return True
    return False


def _register_live_meeting_point(point):
    if getattr(point, "state_path", None):
        with _LIVE_PHONE_LOCK:
            _LIVE_MEETING_POINTS.setdefault(
                os.path.realpath(point.state_path),
                weakref.WeakSet()).add(point)


def _unregister_live_meeting_point(point):
    if getattr(point, "state_path", None):
        with _LIVE_PHONE_LOCK:
            key = os.path.realpath(point.state_path)
            owners = _LIVE_MEETING_POINTS.get(key)
            if owners is not None:
                owners.discard(point)
                if not owners:
                    del _LIVE_MEETING_POINTS[key]


def _live_meeting_point_owns(path):
    if not path:
        return False
    with _LIVE_PHONE_LOCK:
        owners = _LIVE_MEETING_POINTS.get(os.path.realpath(path))
        return bool(owners) and any(
            getattr(getattr(pt, "server", None), "alive", False)
            for pt in list(owners))


def _refuse_if_live_phone(state_path, outbox_path):
    if _live_phone_owns(state_path, outbox_path):
        raise ValueError(
            "restore refused: a live phone owns the target paths; "
            "stop the phone first")


def _refuse_if_state_locked(state_path):
    """Non-blocking flock probe on the state .lock file: refuse if
    another process/thread is mid-save or mid-restore.  A lock held
    by THIS thread (reentrant _file_lock) is not a refusal, and a
    missing lock file has no holder to detect."""
    lock_path = state_path + ".lock"
    if fcntl is None or not os.path.lexists(lock_path):
        return
    held = getattr(_FILE_LOCK_LOCAL, "held", None)
    if held and os.path.realpath(lock_path) in held:
        return
    try:
        fd = _open_existing_private(lock_path, os.O_RDWR)
    except _EXPECTED_ERRORS:
        return
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(
                "restore refused: state file is locked by another "
                "process")
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
    finally:
        os.close(fd)


# Canonical lock order (never invert; the registry below enforces it
# for file locks and makes same-path nesting reentrant across Phone
# instances in one thread, where a second flock would self-deadlock):
#   prepare stripe > commit lock > state file (.lock) > phone _lock
#   > outbox file > quarantine file > seen journal file.
# Server connection lock and verify-cache lock are leaves: held only
# for dict updates, never while acquiring any lock above.
_FILE_LOCK_LOCAL = threading.local()


def _file_lock_rank(path):
    if path.endswith(".seen"):
        return 40
    if path.endswith(".quarantine"):
        return 30
    if path.endswith(".lock"):
        return 10
    return 20                                # outbox itself


@contextlib.contextmanager
def _file_lock(path, flags, create=True):
    """Exclusive flock on a private file, reentrant per thread+path.

    Yields the open file object (binary, append/read per flags).
    Nested acquisition of a lower-ranked file lock in the same thread
    raises RuntimeError instead of risking a cross-thread deadlock
    cycle; same-path nesting just bumps the depth."""
    # realpath, not abspath: the same file reached through a
    # symlinked intermediate directory must be ONE registry entry,
    # or nested acquisition self-deadlocks on flock.
    key = os.path.realpath(path)
    held = getattr(_FILE_LOCK_LOCAL, "held", None)
    if held is None:
        held = _FILE_LOCK_LOCAL.held = {}
    if key in held:
        held[key][0] += 1
        try:
            yield held[key][1]
        finally:
            held[key][0] -= 1
        return
    rank = _file_lock_rank(key)
    for other_path, (_depth, _fh, other_rank) in held.items():
        # Total order (rank, path): equal-rank locks on different
        # paths must also nest in one canonical order, or two
        # threads could deadlock acquiring them in opposite order.
        if (other_rank, other_path) > (rank, key):
            raise RuntimeError(
                "file lock order inversion: %s (rank %d) held, "
                "%s (rank %d) requested"
                % (other_path, other_rank, key, rank))
    if create:
        fd = _open_private(path, flags)
    else:
        fd = _open_existing_private(path, flags)
    try:
        fh = os.fdopen(fd, "a+b" if flags & os.O_APPEND else "r+b")
    except BaseException:
        os.close(fd)                 # never leak the private fd
        raise
    try:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        held[key] = [1, fh, rank]
        try:
            yield fh
        finally:
            held.pop(key, None)
            try:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        fh.close()


def _read_line_deadline(sock, deadline, on_partial=None):
    """Read one JSON line under a TOTAL deadline.  Framing is the
    first newline: bytes after it in the same chunk are pipelined
    garbage and rejected, and a peer dripping trailing bytes after
    a complete line cannot hold the caller -- the line is complete
    at the newline, not at EOF.  EOF without a newline is still
    accepted (half-closed peers), bounded by the same deadline and
    MAX_MSG.  Raises OSError on deadline/oversize/trailing data."""
    parts, total = [], 0
    while True:
        if total > MAX_MSG:
            raise OSError("message too large")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OSError("read deadline exceeded")
        sock.settimeout(remaining)
        chunk = sock.recv(65536)
        if not chunk:
            return b"".join(parts)        # EOF-terminated line
        # scan only the new chunk (rescanning/recopying the whole
        # buffer per byte-drip chunk was quadratic CPU)
        nl = chunk.find(b"\n")
        if nl >= 0:
            # v13.21-fix7: the limit is strict -- the chunk that
            # carries the newline counts toward it (before, a line
            # of MAX_MSG + 65536 was still accepted), and ANY byte
            # after the newline is trailing data (before, trailing
            # whitespace was silently accepted).
            if total + nl + 1 > MAX_MSG:
                raise OSError("message too large")
            if chunk[nl + 1:]:
                raise OSError("trailing data after line")
            parts.append(chunk[:nl + 1])
            return b"".join(parts)
        parts.append(chunk)
        total += len(chunk)
        if on_partial is not None:
            # candidate15 (attack T02): bytes arrived but
            # no complete line yet -- this connection is
            # talking, not silent; eviction must prefer a
            # truly silent connection over it.
            on_partial()
            on_partial = None


def _send_all_deadline(sock, data, deadline):
    """sendall under a TOTAL deadline: a peer that stops reading
    must not hold the caller through repeated per-send timeouts."""
    view = memoryview(data)
    while view:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OSError("send deadline exceeded")
        sock.settimeout(remaining)
        sent = sock.send(view)
        if sent <= 0:
            raise OSError("send failed")
        view = view[sent:]


def rpc(addr, msg, timeout=2.0, addr_mode="simulation",
        paired_hosts=()):
    """One bounded JSON-line request/response over a fresh TCP connection."""
    if addr_mode not in ADDR_MODES:
        raise ValueError("bad addr_mode")
    if not _valid_addr(addr, min_port=1024, addr_mode=addr_mode,
                       paired_hosts=paired_hosts):
        raise OSError("bad address")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or not (0 < timeout <= 10):
        raise ValueError("bad timeout")
    if not isinstance(msg, dict):
        raise ValueError("bad message")
    payload = canonical(msg) + b"\n"
    if len(payload) > MAX_MSG:
        raise ValueError("message too large")
    # ONE total deadline for connect + send + read: a slow-drip peer
    # sending one byte just inside each recv timeout, a blackholed
    # connect, or a peer that stops reading must not hold the caller
    # (and a bounded pool thread) past `timeout` in aggregate.
    deadline = time.monotonic() + timeout
    with socket.create_connection(
            tuple(addr),
            timeout=max(0.01, deadline - time.monotonic())) as sock:
        _send_all_deadline(sock, payload, deadline)
        buf = _read_line_deadline(sock, deadline)
    reply = _strict_json(buf)
    if not isinstance(reply, dict):
        raise OSError("bad response")
    return reply


def _close_clean(conn):
    """Close a refused/handled connection without RST: closing a
    socket with unread received bytes makes the kernel send RST
    instead of FIN, which looks like a network failure to the
    client. Drain whatever is already queued (non-blocking first,
    so a quiet peer costs one syscall), and only if data was
    actually pending, give the peer a brief window to finish and
    half-close the write side before closing. Never raises.

    v13.28-fix-A (round-9 R8-H1): the second drain loop used to
    run `while conn.recv(65536)` with only a 0.05s PER-RECV
    timeout and NO total deadline, so one refused peer dripping
    1 byte every 10ms kept it spinning forever -- and it ran
    inside _Server._loop while holding _conns_lock, freezing
    the whole accept loop (no new connection accepted, no
    _serve slot released) for as long as the drip lasted.  Both
    drain loops now share one TOTAL deadline (0.5s from entry):
    a quiet peer still costs one syscall, a peer finishing a
    line still gets its brief window, but a dripper can hold
    this close at most ~0.55s, and _loop no longer calls it
    under the lock at all (see there)."""
    try:
        conn.settimeout(0)
        drained = False
        deadline = time.monotonic() + 0.5
        try:
            while time.monotonic() < deadline:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                drained = True
        except (BlockingIOError, InterruptedError):
            pass
        if drained and time.monotonic() < deadline:
            conn.settimeout(0.05)
            try:
                while time.monotonic() < deadline and conn.recv(65536):
                    pass
            except OSError:
                pass
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
    except OSError:
        pass
    try:
        conn.close()
    except OSError:
        pass


def _refuse_busy(conn):
    """Refuse an over-cap arrival WITH a reply (v13.27-fix D,
    round-8 R7-L1): the client already sent its request line, so
    one short {"error": "busy"} line costs nothing -- no slot is
    held past the close -- and it turns a silent EOF (which the
    client cannot distinguish from a crash, and which it retried
    after 0.05s, piling a second connection onto handlers still
    working) into an explicit "saturated, back off" signal that
    propagate() waits out with _COMMIT_BUSY_BACKOFF.  Best
    effort only: any send failure falls through to the clean
    close, and the reply is a fixed 18-byte line, so it cannot
    be used as an amplification primitive.  Never raises."""
    try:
        conn.settimeout(0.25)
        conn.sendall(b'{"error": "busy"}\n')
    except OSError:
        pass
    _close_clean(conn)


class _Server:
    """Threaded JSON-line TCP server with hard bounds."""

    def __init__(self, handler, read_deadline=SERVER_READ_DEADLINE,
                 bind_host="127.0.0.1"):
        self.handler = handler
        if isinstance(read_deadline, bool) \
                or not isinstance(read_deadline, (int, float)) \
                or not (0 < read_deadline <= 60):
            raise ValueError("bad read_deadline")
        # v13.21-fix2: a phone must be able to listen on its real
        # external address (LAN IP), not only loopback -- production
        # mode can never work end-to-end on 127.0.0.1. "auto"
        # resolves the machine's outward-facing LAN IP.
        if bind_host == "auto":
            bind_host = _external_ip()
            if bind_host is None:
                raise ValueError("cannot determine external address")
        try:
            ipaddress.ip_address(bind_host)
        except ValueError:
            raise ValueError("bad bind_host")
        self.bind_host = bind_host
        self.read_deadline = float(read_deadline)
        self._global_burst = float(GLOBAL_RATE_BURST)
        self._global_per_sec = float(GLOBAL_RATE_PER_SEC)
        self._global_rate = [self._global_burst, time.monotonic()]
        # v13.22-fix-E2 (L11): the server was IPv4-only --
        # socket.socket() defaults to AF_INET, so bind_host="::1"
        # failed with "Address family for hostname not supported"
        # and no IPv6 listener existed at all, even though the
        # host-group/rate logic already handles IPv6 /64 groups.
        # Bind an AF_INET6 socket when bind_host is IPv6; with
        # V6ONLY off, binding "::" also accepts IPv4-mapped IPv6
        # peers, which _host_group already normalizes to IPv4.
        _is_v6 = ":" in bind_host
        self.sock = socket.socket(
            socket.AF_INET6 if _is_v6 else socket.AF_INET)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if _is_v6:
            try:
                self.sock.setsockopt(socket.IPPROTO_IPV6,
                                     socket.IPV6_V6ONLY, 0)
            except (AttributeError, OSError):
                pass
            self.sock.bind((self.bind_host, 0, 0, 0))
        else:
            self.sock.bind((self.bind_host, 0))
        self.sock.listen(1024)
        self.sock.settimeout(0.25)
        # Normalize to a 2-tuple (host, port): AF_INET6 getsockname
        # returns (host, port, flowinfo, scopeid), and every address
        # consumer (_valid_addr, beacons, rpc) requires len 2.
        _raw_addr = self.sock.getsockname()
        self.addr = (_raw_addr[0], _raw_addr[1])
        self.alive = True
        self._conns = set()
        self._conns_lock = threading.Lock()
        # v13.21-fix4: in-flight handler accounting. stop() must not
        # return while a handler is still running -- a slow _save_state
        # landing after stop let an operator start restore_backup on
        # top of a write that had not landed yet (round-2 vuln j2-4).
        self._handlers = 0
        self._handlers_cv = threading.Condition(threading.Lock())
        self._handler_threads = set()
        self._sem = threading.BoundedSemaphore(MAX_CONN)
        self._per_ip = {}                  # host group -> live conns
        # (v13.21-fix9: keyed by _host_group, not literal IP)
        self._per_group = {}               # host group -> live conns
        self._conn_meta = {}               # conn -> [group, connected_at,
                                           #   line_delivered, ip]
        self._silent_per_group = {}        # host group -> conns that
                                           # have not yet delivered a
                                           # complete line
        self._silent_total = 0             # all silent conns
        self._rate = {}                    # source ip -> [tokens, ts]
        # M345-fix-M4: reserved newcomer lane (see _newcomer_allow).
        self._newcomer_rate = {}           # host group -> [tokens, ts]
        self._newcomer_global = [float(_NEWCOMER_GLOBAL_BURST),
                                 time.monotonic()]
        # Task-B (reserved lookup lane, see _lookup_lane_allow).
        self._lookup_lane_rate = {}        # host group -> [tokens, ts]
        self._lookup_lane_global = [float(_LOOKUP_LANE_GLOBAL_BURST),
                                    time.monotonic()]
        # v13.29-fix-A (round-10 R9-A6): per-group denial windows
        # for the lottery (see _lottery_allow): group ->
        # [window_start_monotonic, denials_in_this_1s_window].
        # A window rolls over with time only -- a token grant
        # does NOT reset it, because a grant usually goes to the
        # flooder and is no relief for the honest client sharing
        # the bucket.  Creation is capped at MAX_RATE_IPS groups
        # so the map itself cannot grow without bound.
        self._deny_counts = {}
        # candidate13 (attack Q14): raw source IP of the
        # connection whose handler is running on this
        # thread (the host-group key deliberately merges
        # loopback aliases; challenge fairness needs the
        # literal source).
        self._tls = threading.local()
        # v13.29-fix-burst (round-10, 30-vs-28): host group ->
        # monotonic time of its last admission (registration in
        # _loop).  An over-cap refusal within _BURST_REFUSAL_WINDOW
        # of the last admission is part of the burst that just
        # filled the group and is refused silently (see the
        # constant); later refusals keep the busy reply.  Creation
        # is capped at MAX_RATE_IPS groups (see _loop) so the map
        # cannot grow without bound; a missing entry means "no
        # recent admission" and refuses with busy (the safe
        # default).
        self._group_last_admit = {}
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        # v13.29-fix-A (round-10 R9-A1): one background closer
        # thread drains refused sockets (see _refuse_busy_async)
        # so the accept loop never waits on _close_clean again.
        self._closer_queue = queue.Queue()
        self._closer_stopped = False
        self._closer_thread = threading.Thread(
            target=self._closer_loop, daemon=True,
            name="server-closer")
        self._closer_thread.start()

    def _lottery_allow(self, group, msg):
        """v13.29-fix-A (round-10 R9-A6): probabilistic admission
        for a cheap read-only request denied by an exhausted
        shared bucket (see the _LOTTERY_* constants).  Returns
        True only when the group has been denied _LOTTERY_STREAK
        times in the current 1s window (a sustained flood, not
        a one-off burst -- the deterministic burst-then-busy
        behaviour stays exact below the streak) AND the command
        is lookup/challenge AND an independent random draw
        passes.  The draw probability falls as the denial rate
        rises, so the admitted flood per group stays near
        _LOTTERY_TARGET_PER_SEC even under a much faster flood,
        while an honest retrying client gets through at that
        rate regardless of the flooder's timing -- a scarce
        token handed out first-come-first-served would always
        go to the flooder instead.  Never raises."""
        try:
            if not isinstance(msg, dict) \
                    or msg.get("cmd") not in _LOTTERY_CMDS:
                return False
            now = time.monotonic()
            with self._conns_lock:
                entry = self._deny_counts.get(group)
                if entry is None or now - entry[0] >= 1.0:
                    if entry is None \
                            and len(self._deny_counts) >= MAX_RATE_IPS:
                        return False
                    entry = [now, 0]
                    self._deny_counts[group] = entry
                entry[1] += 1
                count = entry[1]
            if count < _LOTTERY_STREAK:
                return False
            p = min(_LOTTERY_P,
                    _LOTTERY_TARGET_PER_SEC / float(count))
            return random.random() < p
        except _EXPECTED_ERRORS:
            return False

    def _closer_loop(self):
        """v13.29-fix-A (round-10 R9-A1): the single background
        thread that drains refused sockets.  _close_clean's
        drain is bounded (0.5s total) but still far too slow to
        run in the accept loop: four refused drippers in a row
        cost ~2s there, past the 1.5s discover timeout.  Here
        the same drain costs nothing to anyone else -- the
        socket was never registered, so it holds no slot."""
        while True:
            conn = self._closer_queue.get()
            if conn is None:            # fix-prep-17: stop sentinel
                return
            try:
                _close_clean(conn)
            except _EXPECTED_ERRORS:
                pass

    def _refuse_busy_async(self, conn):
        """v13.29-fix-A (round-10 R9-A1): refuse WITH a busy
        reply (same 18-byte line as _refuse_busy) but drain
        asynchronously.  The send itself stays inline: it is
        one 18-byte sendall with a 0.25s bound, and a refused
        peer's send buffer always takes 18 bytes at once, so
        it cannot stall the accept loop the way the 0.5s drain
        in _close_clean did.  Only the drain -- the part a
        dripper stretches to its full deadline -- moves to the
        closer thread.  When the closer queue is full (a refusal
        flood), the socket is closed at once instead of queuing:
        the busy reply was already sent, and an RST under flood
        beats exhausting fds on queued drains.  Never raises."""
        try:
            conn.settimeout(0.25)
            conn.sendall(b'{"error": "busy"}\n')
        except OSError:
            pass
        try:
            if self.alive and self._closer_queue.qsize() \
                    < _CLOSER_QUEUE_MAX:
                self._closer_queue.put(conn)
                return
        except _EXPECTED_ERRORS:
            pass
        try:
            conn.close()
        except OSError:
            pass

    def _refuse_silent_async(self, conn):
        """v13.29-fix-burst (round-10, 30-vs-28): refuse WITHOUT
        any reply -- a clean EOF, no busy line.  Used ONLY for an
        over-cap refusal inside _BURST_REFUSAL_WINDOW of the
        group's last admission (see _loop): the refusal is part
        of the burst that just filled the group, and a busy line
        there would be miscounted as an acceptance by a
        simultaneous-burst client, which counts ANY bytes
        (test_talking_burst_simultaneous).  No backoff signal is
        lost: propagate() treats a clean EOF exactly like
        {"error": "busy"} and waits _COMMIT_BUSY_BACKOFF before
        retrying either way.  The socket still goes through the
        closer thread (_close_clean drain, FIN not RST); only the
        18-byte send is skipped.  When the closer queue is full
        the socket is closed at once, as in _refuse_busy_async.
        Never raises."""
        try:
            if self.alive and self._closer_queue.qsize() \
                    < _CLOSER_QUEUE_MAX:
                self._closer_queue.put(conn)
                return
        except _EXPECTED_ERRORS:
            pass
        try:
            conn.close()
        except OSError:
            pass

    def _rate_allow(self, key):
        """Per-host-group token bucket (v13.21-fix9: keyed by
        _host_group, not the literal IP -- an IPv6 privacy-address
        rotation used to get a fresh bucket per address, round-1
        vuln 9), checked before any handler CPU (signature
        verify/sign) is spent. Bounded memory. Callers pass the
        host-group key, never the raw source IP."""
        ip = key
        now = time.monotonic()
        with self._conns_lock:
            entry = self._rate.pop(ip, None)   # LRU touch on access
            if entry is None:
                if len(self._rate) >= MAX_RATE_IPS:
                    # Evict ONLY a fully-refilled idle bucket.  Evicting
                    # an active victim would reset its bucket to a
                    # full burst on its next connection -- an attacker
                    # rotating source IPs could launder rate limits.
                    # No idle bucket: fail closed for the new source.
                    idle = [k for k, v in self._rate.items()
                            if v[0] + (now - v[1]) * RATE_PER_SEC
                            >= RATE_BURST]
                    if not idle:
                        return False
                    self._rate.pop(idle[0])
                entry = [float(RATE_BURST), now]
            self._rate[ip] = entry
            tokens = min(float(RATE_BURST),
                         entry[0] + (now - entry[1]) * RATE_PER_SEC)
            entry[1] = now
            if tokens < 1.0:
                entry[0] = tokens
                return False
            entry[0] = tokens - 1.0
            return True

    def _global_rate_allow(self):
        """Per-server token bucket across ALL sources, checked after
        the per-IP bucket: an attacker rotating source addresses
        (IPv6 privacy addresses, botnet, CGNAT pool) cannot multiply
        handler CPU -- signature verifies/signs and durable writes --
        past a fixed sustained connection rate.  Burst is generous
        so legitimate prepare races / announce bursts pass."""
        now = time.monotonic()
        with self._conns_lock:
            tokens = min(self._global_burst,
                         self._global_rate[0]
                         + (now - self._global_rate[1])
                         * self._global_per_sec)
            self._global_rate[1] = now
            if tokens < 1.0:
                self._global_rate[0] = tokens
                return False
            self._global_rate[0] = tokens - 1.0
            return True

    def _newcomer_allow(self, group):
        """M345-fix-M4: reserved lane for a first-time announce
        (see the _NEWCOMER_* constants).  The caller already
        decided this request is a newcomer announce (see
        _announce_newcomer on the handler); here only the two
        small buckets are charged.  A denied lane costs no token
        in either bucket, so the caller can fall back to the
        normal buckets.  Bounded memory like _rate_allow.
        Never raises."""
        try:
            now = time.monotonic()
            with self._conns_lock:
                entry = self._newcomer_rate.get(group)
                if entry is None:
                    if len(self._newcomer_rate) >= MAX_RATE_IPS:
                        idle = [k for k, v
                                in self._newcomer_rate.items()
                                if v[0] + (now - v[1])
                                * _NEWCOMER_RATE_PER_SEC
                                >= _NEWCOMER_RATE_BURST]
                        if not idle:
                            return False
                        self._newcomer_rate.pop(idle[0])
                    entry = [float(_NEWCOMER_RATE_BURST), now]
                    self._newcomer_rate[group] = entry
                tokens = min(float(_NEWCOMER_RATE_BURST),
                             entry[0] + (now - entry[1])
                             * _NEWCOMER_RATE_PER_SEC)
                entry[1] = now
                if tokens < 1.0:
                    entry[0] = tokens
                    return False
                gtokens = min(float(_NEWCOMER_GLOBAL_BURST),
                              self._newcomer_global[0]
                              + (now - self._newcomer_global[1])
                              * _NEWCOMER_GLOBAL_PER_SEC)
                self._newcomer_global[1] = now
                if gtokens < 1.0:
                    self._newcomer_global[0] = gtokens
                    entry[0] = tokens
                    return False
                entry[0] = tokens - 1.0
                self._newcomer_global[0] = gtokens - 1.0
                return True
        except _EXPECTED_ERRORS:
            return False

    def _lookup_lane_allow(self, group):
        """Task-B (reserved lookup lane): charge a lookup to the
        reserved lane instead of the shared per-group/global
        buckets (see the _LOOKUP_LANE_* constants).  The caller
        already decided the lane window is open (see
        _lookup_lane_open on the handler); here only the two
        small buckets are charged.  A denied lane costs no token
        in either bucket, so the caller can fall back to the
        normal buckets + lottery.  Bounded memory like
        _newcomer_allow.  Never raises."""
        try:
            now = time.monotonic()
            with self._conns_lock:
                entry = self._lookup_lane_rate.get(group)
                if entry is None:
                    if len(self._lookup_lane_rate) >= MAX_RATE_IPS:
                        idle = [k for k, v
                                in self._lookup_lane_rate.items()
                                if v[0] + (now - v[1])
                                * _LOOKUP_LANE_PER_SEC
                                >= _LOOKUP_LANE_BURST]
                        if not idle:
                            return False
                        self._lookup_lane_rate.pop(idle[0])
                    entry = [float(_LOOKUP_LANE_BURST), now]
                    self._lookup_lane_rate[group] = entry
                tokens = min(float(_LOOKUP_LANE_BURST),
                             entry[0] + (now - entry[1])
                             * _LOOKUP_LANE_PER_SEC)
                entry[1] = now
                if tokens < 1.0:
                    entry[0] = tokens
                    return False
                gtokens = min(float(_LOOKUP_LANE_GLOBAL_BURST),
                              self._lookup_lane_global[0]
                              + (now - self._lookup_lane_global[1])
                              * _LOOKUP_LANE_GLOBAL_PER_SEC)
                self._lookup_lane_global[1] = now
                if gtokens < 1.0:
                    self._lookup_lane_global[0] = gtokens
                    entry[0] = tokens
                    return False
                entry[0] = tokens - 1.0
                self._lookup_lane_global[0] = gtokens - 1.0
                return True
        except _EXPECTED_ERRORS:
            return False

    def _group_burst_allow_locked(self, group):
        """v13.22-fix-E2 (L10): burst admission past the soft group
        cap (MAX_CONN_PER_GROUP).  CALLER MUST HOLD _conns_lock.
        Returns True only while the group is below the burst ceiling
        AND enough of MAX_CONN is still free that GROUP_BURST_RESERVE
        slots remain for other groups -- a single group can burst to
        28 talking connections, but never take every slot."""
        return (self._per_group.get(group, 0)
                < MAX_CONN_PER_GROUP_BURST
                and len(self._conns) < MAX_CONN - GROUP_BURST_RESERVE)

    def _evict_oldest_silent_locked(self, group=None):
        """Close the oldest connection that has not delivered a
        complete line, preferring one silent for at least
        EVICT_MIN_SILENT_AGE.  CALLER MUST HOLD _conns_lock.
        Returns True if one was evicted: its slot, per-IP/group
        counts and silent budgets are released here, and its socket
        is shut down so the blocked _serve thread wakes and finds
        its record already gone (it then skips accounting).  The
        age floor is what makes eviction safe for legitimate
        clients: they send their line in ~1ms, so they are never
        the oldest long-silent connection; a slowloris drip is
        silent for its whole lifetime.  When no connection meets
        the floor (a fast-reopening attacker turns its connections
        over in ~100ms), fall back to the oldest silent connection
        of any age rather than refusing the new arrival outright:
        a fresh legitimate connection is the youngest silent one,
        so it only becomes the victim after every older silent
        connection was already displaced, and it stops being
        silent ~1ms after admission anyway.  `group` restricts
        the victim to one host group; None searches all groups."""
        now = time.monotonic()
        victim = None
        victim_at = None
        fallback = None
        fallback_at = None
        # candidate15 (attack T02): a connection that has
        # sent part of a line is talking, not silent --
        # a silent flood must not evict the oldest
        # partial honest request first.  Truly silent
        # connections are evicted before partial ones at
        # every tier; partials are only the last resort
        # (a 1-byte drip flood gains no immunity once no
        # silent connection remains).
        partial = None
        partial_at = None
        for conn, meta in self._conn_meta.items():
            if meta[2]:
                continue                   # already delivered a line
            if group is not None and meta[0] != group:
                continue
            if len(meta) > 4 and meta[4]:
                # candidate16 (attacks U04/U06): among
                # partials the NEWEST is evicted first --
                # the oldest partial is the honest
                # request already in flight, and a
                # 1-byte flood must displace its own
                # newest arrivals, not the honest one.
                if partial_at is None or meta[1] > partial_at:
                    partial, partial_at = conn, meta[1]
                continue
            if fallback_at is None or meta[1] < fallback_at:
                fallback, fallback_at = conn, meta[1]
            if now - meta[1] >= EVICT_MIN_SILENT_AGE:
                if victim_at is None or meta[1] < victim_at:
                    victim, victim_at = conn, meta[1]
        if victim is None:
            victim = fallback
        if victim is None:
            victim = partial
        if victim is None:
            return False
        meta = self._conn_meta.pop(victim)
        self._conns.discard(victim)
        vgroup, vip = meta[0], meta[3]
        if self._per_ip.get(vip, 0) <= 1:
            self._per_ip.pop(vip, None)
        else:
            self._per_ip[vip] -= 1
        if self._per_group.get(vgroup, 0) <= 1:
            self._per_group.pop(vgroup, None)
        else:
            self._per_group[vgroup] -= 1
        if self._silent_per_group.get(vgroup, 0) <= 1:
            self._silent_per_group.pop(vgroup, None)
        else:
            self._silent_per_group[vgroup] -= 1
        self._silent_total -= 1
        self._sem.release()
        try:
            victim.shutdown(socket.SHUT_RDWR)   # wakes blocked recv
        except OSError:
            pass
        try:
            victim.close()
        except OSError:
            pass
        return True

    def _loop(self):
        while self.alive:
            try:
                conn, peer = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            ip = peer[0] if peer else "?"
            # (v13.20 fix 2) host group from the existing _host_group
            # helper (IPv4 /24, IPv6 /64, all loopback aliases one
            # group, IPv4-mapped IPv6 normalized): per-IP limits
            # alone are defeated by two addresses in one group.
            group = _host_group(peer) if peer else "?"
            # (v13.20 fix 4) NO rate token is spent here any more:
            # every TCP connection -- even an empty one closed at
            # once -- used to burn one per-IP and one global token,
            # so an empty-connection flood burned the CGNAT-shared
            # buckets legitimate lookups need.  Tokens are spent in
            # _serve, only after a valid line arrives (see there).
            # v13.28-fix-A (round-9 R8-H1): the admission DECISION
            # is made under _conns_lock, but the refusal itself --
            # the busy reply plus the drain in _refuse_busy /
            # _close_clean -- runs AFTER the lock is released.
            # The old code called _refuse_busy() inside this `with`
            # block at every refusal site, so one refused peer
            # dripping 1 byte every 10ms held _conns_lock for as
            # long as the drip lasted: the accept loop froze (no
            # new connection accepted at all) and no _serve thread
            # could release its slot (its finally needs the same
            # lock).  A refusal now only sets a flag here; the
            # socket work happens below, lock-free.  Admission
            # semantics are unchanged: the same checks in the same
            # order, and registration still happens only when no
            # check refused.
            # v13.29-fix-A (round-10 R9-A1): the refusal below is
            # now _refuse_busy_async -- the busy reply is still
            # sent inline (one 18-byte sendall, cannot stall),
            # but the up-to-0.5s drain moves to the background
            # closer thread.  The v13.28 fix freed the lock; this
            # one frees the accept loop itself: four refused
            # drippers in a row used to cost the next honest
            # arrival ~2s of accept-loop time (measured 1.29s
            # behind 4 drippers, attack round 9 angle 1), past
            # the 1.5s discover timeout.
            refuse = False
            refuse_silent = False
            dead = False
            with self._conns_lock:
                # stop() flips alive under this same lock and then
                # snapshots _conns: a connection registered here is
                # either in that snapshot or never registered, so no
                # handler can spawn after stop's close sweep.
                if not self.alive:
                    dead = True
                else:
                    # (v13.20 fix 2) host-group live cap: two source
                    # IPs in one /24 share one budget, so 16+16 from
                    # 127.0.0.1/127.0.0.2 cannot take every slot.
                    # Room is made by displacing one of the group's
                    # own old drips; a group full of live, talking
                    # connections is refused instead.
                    # v13.22-fix-E2 (L10): the group cap is a SOFT
                    # cap -- when no silent connection can be
                    # displaced and the group is full of talking
                    # connections, a new arrival is still admitted
                    # inside the burst allowance (see
                    # _group_burst_allow_locked), so a legitimate
                    # burst on one loopback group is not refused
                    # while slots sit free.  Only past the burst
                    # ceiling, or when the reserve for other groups
                    # would be spent, is the arrival refused.
                    if self._per_group.get(group, 0) >= MAX_CONN_PER_GROUP \
                            and not self._evict_oldest_silent_locked(group) \
                            and not self._group_burst_allow_locked(group):
                        # v13.27-fix (D, R7-L1): refuse WITH a "busy"
                        # reply (see _refuse_busy), not a silent close.
                        refuse = True          # one /24, not every slot
                    elif self._per_ip.get(group, 0) >= MAX_CONN_PER_IP \
                            and not self._group_burst_allow_locked(group):
                        refuse = True          # one source, not every slot
                    # Silent caps: a connection that has not delivered
                    # a complete line may hold at most
                    # MAX_SILENT_PER_GROUP slots in its group and
                    # MAX_SILENT_TOTAL (half of MAX_CONN) overall.
                    # A new arrival over the cap is admitted by
                    # displacing the oldest long-silent connection --
                    # that is the reserved capacity for connections
                    # that actually talk.  Only when no displaceable
                    # drip exists is the arrival refused.
                    elif self._silent_per_group.get(group, 0) \
                            >= MAX_SILENT_PER_GROUP:
                        if not self._evict_oldest_silent_locked(group):
                            refuse = True
                    elif self._silent_total >= MAX_SILENT_TOTAL:
                        if not self._evict_oldest_silent_locked():
                            refuse = True
                    if not refuse and not self._sem.acquire(blocking=False):
                        # All slots busy: displace the oldest
                        # long-silent connection instead of refusing
                        # a live one.
                        if not self._evict_oldest_silent_locked() \
                                or not self._sem.acquire(blocking=False):
                            refuse = True      # shed load, never queue
                    if not refuse:
                        self._per_ip[group] = self._per_ip.get(group, 0) + 1
                        self._per_group[group] = \
                            self._per_group.get(group, 0) + 1
                        self._silent_per_group[group] = \
                            self._silent_per_group.get(group, 0) + 1
                        self._silent_total += 1
                        self._conns.add(conn)
                        # v13.21-fix9: meta[3] is the _per_ip key,
                        # which is the host group now (see
                        # _rate_allow), not the raw source IP --
                        # eviction/finally accounting must decrement
                        # the same key _loop incremented.
                        # v13.29-fix-burst (round-10, 30-vs-28):
                        # stamp this group's last admission (see
                        # _BURST_REFUSAL_WINDOW): a refusal within
                        # the window of this stamp is part of the
                        # burst that just filled the group and is
                        # refused silently.  Capped at MAX_RATE_IPS
                        # groups; a group past the cap simply gets
                        # no stamp and refuses with busy (the safe
                        # default -- see _group_last_admit).
                        now = time.monotonic()
                        if group in self._group_last_admit \
                                or len(self._group_last_admit) \
                                < MAX_RATE_IPS:
                            self._group_last_admit[group] = now
                        self._conn_meta[conn] = [group, now,
                                                 False, group,
                                                 False]
                    if refuse:
                        # v13.29-fix-burst: decide silent-vs-busy
                        # HERE, under the lock, from the group's
                        # last-admission stamp, so the stamp cannot
                        # move between the check and the refusal.
                        # Inside _BURST_REFUSAL_WINDOW the refusal
                        # is silent (a busy line would be
                        # miscounted as an acceptance by a
                        # simultaneous burst); outside it the
                        # refusal keeps its explicit busy reply.
                        last_admit = self._group_last_admit.get(group)
                        refuse_silent = last_admit is not None \
                            and time.monotonic() - last_admit \
                            < _BURST_REFUSAL_WINDOW
            if dead:
                _close_clean(conn)
                return
            if refuse:
                # v13.29-fix-burst (round-10, 30-vs-28): see the
                # _BURST_REFUSAL_WINDOW comment -- the window is
                # what reconciles the two pinned tests pulling in
                # opposite directions (L1 staggered probe must
                # hear "busy"; the simultaneous burst must not
                # count a refusal as accepted).  The _serve
                # rate-bucket busy (R8-M6) is untouched and still
                # sends its explicit busy line.
                if refuse_silent:
                    self._refuse_silent_async(conn)
                else:
                    self._refuse_busy_async(conn)
                continue
            try:
                # v13.21-fix9: handlers are keyed by host group, not
                # the literal source IP (see _rate_allow): IPv6
                # rotation must not multiply live-connection or
                # rate buckets. On loopback every source was already
                # one IP, so simulation behaviour is unchanged.
                threading.Thread(target=self._serve,
                                 args=(conn, group, ip),
                                 daemon=True).start()
            except BaseException:
                # Thread-start failure (resource exhaustion) must not
                # kill the accept loop or leak the slot/accounting:
                # roll back exactly what was registered and keep
                # accepting (shedding load) instead of going deaf
                # while still reporting alive.  The connection may
                # already have been evicted (its record gone and its
                # slot released by the evictor); only roll back what
                # is still registered.
                with self._conns_lock:
                    registered = conn in self._conns
                    if registered:
                        self._conns.discard(conn)
                        meta = self._conn_meta.pop(conn, None)
                        if self._per_ip.get(group, 0) <= 1:
                            self._per_ip.pop(group, None)
                        else:
                            self._per_ip[group] -= 1
                        if self._per_group.get(group, 0) <= 1:
                            self._per_group.pop(group, None)
                        else:
                            self._per_group[group] -= 1
                        if meta is not None and not meta[2]:
                            if self._silent_per_group.get(group, 0) <= 1:
                                self._silent_per_group.pop(group, None)
                            else:
                                self._silent_per_group[group] -= 1
                            self._silent_total -= 1
                _close_clean(conn)
                if registered:
                    self._sem.release()

    def _serve(self, conn, key="?", source_ip=None):
        # `key` is the host-group key from _loop (v13.21-fix9), not
        # the raw source IP: rate and live-connection accounting
        # share it.
        ip = key
        _registered = False
        try:
            with self._handlers_cv:
                self._handlers += 1
                self._handler_threads.add(threading.current_thread())
                _registered = True
            # TOTAL read deadline, not per-recv: a slowloris dripping
            # one byte just inside each 2s recv timeout previously
            # held a connection slot (of MAX_CONN) indefinitely.
            def _mark_partial():
                with self._conns_lock:
                    _meta = self._conn_meta.get(conn)
                    if _meta is not None and len(_meta) > 4:
                        _meta[4] = True
            buf = _read_line_deadline(
                conn, time.monotonic() + self.read_deadline,
                on_partial=_mark_partial)
            if not buf:
                return
            # A complete line arrived: this connection is no longer
            # "silent" (v13.20 fix 2) -- release its silent budget.
            # A malformed line still counts as delivered: the peer
            # talked, it just did not speak valid JSON.
            with self._conns_lock:
                meta = self._conn_meta.get(conn)
                if meta is not None and not meta[2]:
                    meta[2] = True
                    mgroup = meta[0]
                    if self._silent_per_group.get(mgroup, 0) <= 1:
                        self._silent_per_group.pop(mgroup, None)
                    else:
                        self._silent_per_group[mgroup] -= 1
                    self._silent_total -= 1
            msg = _strict_json(buf)
            if not isinstance(msg, dict):
                raise ValueError("bad message")
            if not self.alive:
                return                       # died mid-request: no reply
            # (v13.20 fix 4) A rate token is spent ONLY by a
            # connection that delivered a valid line.  An empty
            # connect+close, a half-line drip, or a malformed line
            # costs no token, so an empty-connection flood cannot
            # burn the CGNAT-shared per-IP bucket or the global
            # bucket legitimate lookups need.  The global bucket
            # stays the last defence against valid-line floods:
            # handler CPU (signature verify/sign, durable writes)
            # is only ever spent after this point.
            # M345-fix-M4: a first-time announce (peer_id the
            # handler does not store) is charged to the reserved
            # newcomer lane instead of the CGNAT-shared buckets
            # (see _announce_newcomer / _newcomer_allow): the
            # shared buckets are drained by a sustained announce
            # flood, and a newcomer has no retry in
            # Phone.announce.  A newcomer whose lane is empty, or
            # any other command, falls back to the normal buckets
            # below.  The check is cheap (one dict lookup, no
            # signature work) and never raises; a handler without
            # the hook (e.g. a Phone server) is never a newcomer.
            _is_newcomer = False
            try:
                _hself = getattr(self.handler, "__self__", None)
                _ncheck = getattr(_hself, "_announce_newcomer",
                                  None) if _hself is not None else None
                if _ncheck is not None:
                    _is_newcomer = bool(_ncheck(msg))
            except _EXPECTED_ERRORS:
                _is_newcomer = False
            if _is_newcomer and self._newcomer_allow(ip):
                _rate_denied = False
            elif isinstance(msg, dict) and msg.get("cmd") == "lookup" \
                    and _ncheck is not None:
                # Task-B (reserved lookup lane): a lookup inside
                # the window a newcomer announce opened is charged
                # to the reserved lane instead of the shared buckets
                # (see _lookup_lane_open / _lookup_lane_allow).
                # _ncheck here is the handler's _announce_newcomer
                # hook object -- reused only to reach the handler;
                # the lane check itself is _lookup_lane_open below.
                # A lookup whose lane is empty, or outside the
                # window, falls through to the normal buckets +
                # lottery below, unchanged.
                _lane_open = False
                try:
                    _lcheck = getattr(_hself, "_lookup_lane_open",
                                      None)
                    if _lcheck is not None:
                        _lane_open = bool(_lcheck())
                except _EXPECTED_ERRORS:
                    _lane_open = False
                if _lane_open and self._lookup_lane_allow(ip):
                    _rate_denied = False
                else:
                    _rate_denied = not self._rate_allow(ip) \
                        or not self._global_rate_allow()
            else:
                _rate_denied = not self._rate_allow(ip) \
                    or not self._global_rate_allow()
            if _rate_denied and not self._lottery_allow(ip, msg):
                # v13.28-fix-A (round-9 R8-M6): refuse WITH a
                # "busy" reply, not a silent EOF.  The old silent
                # `return` let a valid-line flood burn the shared
                # per-group/global buckets and starve honest clients
                # completely (measured 0/38 during the flood) with
                # no signal at all -- the client could not tell
                # saturation from a crash and had nothing to back
                # off on.  One fixed 18-byte line costs no handler
                # CPU (the handler still never runs) and propagate()
                # already treats {"error": "busy"} as "saturated,
                # wait _COMMIT_BUSY_BACKOFF and retry".  The send is
                # bounded (0.25s, same as _refuse_busy) so a
                # non-reading flooder cannot hold this thread.
                try:
                    _send_all_deadline(conn, b'{"error": "busy"}\n',
                                       time.monotonic() + 0.25)
                except OSError:
                    pass
                return                       # shed flood, no handler CPU
            # No reset of the lottery denial window on a token
            # grant (see _lottery_allow): a grant usually goes to
            # the flooder, which is no relief for the honest
            # client sharing the bucket -- the window only rolls
            # over with time.  A lottery grant does not reset it
            # either: the flood is still on, and the lottery must
            # stay live for the next honest retry.
            self._tls.source_ip = source_ip
            try:
                reply = self.handler(msg)
            finally:
                self._tls.source_ip = None
            if not isinstance(reply, dict):
                reply = {"error": "bad reply"}
            data = canonical(reply) + b"\n"
            if len(data) > MAX_MSG:
                data = canonical({"error": "reply too large"}) + b"\n"
            _send_all_deadline(conn, data,
                               time.monotonic() + self.read_deadline)
        except _EXPECTED_ERRORS:
            try:
                _send_all_deadline(
                    conn, canonical({"error": "bad request"}) + b"\n",
                    time.monotonic() + min(1.0, self.read_deadline))
            except OSError:
                pass
        finally:
            # Release exactly what _loop registered for this
            # connection.  If the connection was already evicted by
            # _loop (record gone), the evictor released everything
            # and the semaphore already -- do nothing here.
            with self._conns_lock:
                meta = self._conn_meta.pop(conn, None)
                self._conns.discard(conn)
                if meta is not None:
                    if self._per_ip.get(ip, 0) <= 1:
                        self._per_ip.pop(ip, None)
                    else:
                        self._per_ip[ip] -= 1
                    mgroup = meta[0]
                    if self._per_group.get(mgroup, 0) <= 1:
                        self._per_group.pop(mgroup, None)
                    else:
                        self._per_group[mgroup] -= 1
                    if not meta[2]:
                        # closed while still silent: release its
                        # silent budget too
                        if self._silent_per_group.get(mgroup, 0) <= 1:
                            self._silent_per_group.pop(mgroup, None)
                        else:
                            self._silent_per_group[mgroup] -= 1
                        self._silent_total -= 1
            _close_clean(conn)
            if meta is not None:
                self._sem.release()
            if _registered:
                with self._handlers_cv:
                    self._handlers -= 1
                    self._handler_threads.discard(
                        threading.current_thread())
                    if self._handlers == 0:
                        self._handlers_cv.notify_all()

    def stop(self):
        with self._conns_lock:
            self.alive = False
            conns = list(self._conns)
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        for conn in conns:                   # in-flight dies with device
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        # v13.21-fix4: wait for in-flight handlers (bounded 5s) so a
        # durable write that started before stop has landed before
        # the caller assumes the phone is fully stopped. The accept
        # loop exits on the closed socket; join it briefly too. A
        # stop() issued FROM a handler thread skips the wait (it is
        # itself the handler that would be waited on).
        try:
            self._thread.join(timeout=1.0)
        except _EXPECTED_ERRORS:
            pass
        if threading.current_thread() not in self._handler_threads:
            with self._handlers_cv:
                deadline = time.monotonic() + 5.0
                while self._handlers > 0:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self._handlers_cv.wait(timeout=remaining)
        # fix-prep-17: end the closer thread. The sentinel queues
        # behind any refused sockets still draining (each drain is
        # bounded), so nothing queued is dropped; the join is
        # bounded so a full backlog cannot hang stop(). Sent once:
        # a second stop() must not queue a second sentinel.
        if not self._closer_stopped:
            self._closer_stopped = True
            self._closer_queue.put(None)
        try:
            self._closer_thread.join(timeout=1.0)
        except _EXPECTED_ERRORS:
            pass


# ---------------------------------------------------------------- beacons ----
def _beacon_shape_ok(b, addr_mode="simulation", paired_hosts=()):
    """Cheap structural beacon checks WITHOUT signature verification:
    field set, proto, role/label/region, address policy, seq,
    freshness, peer_id == key fingerprint.  Lets callers scan a
    large network-supplied candidate list and spend the expensive
    verify budget only on structurally plausible beacons -- cheap
    junk cannot crowd genuine beacons out of the verify budget."""
    try:
        if not isinstance(b, dict):
            return False
        if set(b) != {"type", "proto", "peer_id", "label", "role",
                      "region", "addr", "pub", "issued", "expiry",
                      "seq", "sig"}:
            return False
        if b["type"] != "beacon" or not _proto_ok(b["proto"]) \
                or b["role"] not in ROLES:
            return False
        if not _is_str(b["label"], 1, 64) \
                or not _display_text_ok(b["label"]) \
                or not _canonical_ws_ok(b["label"]) \
                or not _canonical_text_ok(b["label"]) \
                or not _region_ok(b["region"]):
            return False
        if not _valid_addr(b["addr"], min_port=1024,
                           addr_mode=addr_mode,
                           paired_hosts=paired_hosts):
            return False                 # phones listen on high ports;
                                         # a beacon must not aim clients
                                         # at well-known internal services
        if not _is_int(b["seq"], 1, 2 ** 53):
            return False
        now = now_s()
        if not _is_int(b["issued"]) or not _is_int(b["expiry"]):
            return False
        if b["issued"] > now + CLOCK_SKEW or b["expiry"] < now:
            return False
        # v13.23-fixC (round-4 M9-new): explicit lower bound on
        # `issued`.  It is implied by the two checks below (expiry
        # >= now and 0 < expiry - issued <= BEACON_MAX_TTL already
        # force issued >= now - 3600), and is stated here so the
        # bound stays visible if those checks ever change.  It does
        # NOT by itself stop the M9-new attack: a backdated issued
        # of now-3500 is inside the window and still passes -- the
        # real fix is that the meeting point pins by its own
        # first-seen (arrival) time, never by `issued` (see
        # MeetingPoint._handle).  A tighter floor would break legit
        # beacons near expiry (a beacon announced up to an hour ago
        # is still live and must stay discoverable).
        if b["issued"] < now - BEACON_MAX_TTL:
            return False
        if not (0 < b["expiry"] - b["issued"] <= BEACON_MAX_TTL):
            return False
        # candidate13 (attack Q17): seq is minted as
        # max(prev+1, issued*10^6) (make_beacon), so a seq
        # far ahead of its own issued is a poisoned
        # identity lock (seq=2^53 at a dead address out-
        # ranked every honest re-announce until expiry).
        # Bound seq ahead of its issued second: a clock
        # jump forward and back (angle 18, +8d) legitimately
        # leaves seq ahead of issued, so the margin is a
        # year -- 2^53 sits ~228 years ahead and refuses.
        if b["seq"] > (b["issued"] + 366 * 86400) * 1000000:
            return False
        return b["peer_id"] == key_id_of(b["pub"])
    except _EXPECTED_ERRORS:
        return False


def beacon_ok(b, addr_mode="simulation", paired_hosts=()):
    """A beacon is trusted ONLY for: this key controls peer_id, at this
    address, until expiry. Label and role are self-asserted display data;
    the customer must pin the expected restaurant key from the registry/
    menu out of band -- a beacon alone never proves 'this is restaurant X'.
    """
    _t0 = time.perf_counter()
    try:
        if not _beacon_shape_ok(b, addr_mode, paired_hosts):
            # candidate11-r1 (attack N15): shape refusal pays
            # the verify floor too (see verify_body); bulk
            # internal scans prefilter with _beacon_shape_ok
            # and never pay it per junk beacon.
            _verify_floor_delay(_t0)
            return False
        body = {k: v for k, v in b.items() if k != "sig"}
        return verify_body(b["pub"], body, b["sig"])
    except _EXPECTED_ERRORS:
        _verify_floor_delay(_t0)
        return False


def make_beacon(phone, region, ttl=3600):
    if not isinstance(phone, Phone):
        # Duck-typed phone-like objects (test Sybil stubs) may mint
        # beacons only with a real key bound to peer_id, a valid
        # role/address, and the seq lock; anything else is junk.
        try:
            stub_ok = isinstance(phone.key, KeyPair) \
                and phone.peer_id == phone.key.key_id \
                and phone.role in ROLES \
                and _valid_addr(phone.addr, min_port=1024) \
                and _is_int(phone._beacon_seq, 0, 2 ** 53) \
                and hasattr(phone._lock, "acquire") \
                and getattr(phone, "state_path", None) is None
        except Exception:
            stub_ok = False
        if not stub_ok:
            raise ValueError("bad phone")
    server = getattr(phone, "server", None)
    if server is not None and not getattr(server, "alive", False):
        raise Down("phone stopped")
    if not _region_ok(region) \
            or not _is_int(ttl, 1, BEACON_MAX_TTL):
        raise ValueError("bad beacon params")
    # Reserve AND persist the sequence under the same state-file lock
    # before signing/returning.  Issuing first and saving best-effort
    # afterwards let a crash/clock rollback (or corrupt state) resurrect
    # a stale beacon; persistence failure is therefore fail-closed.
    if getattr(phone, "state_path", None):
        with phone._state_file_lock(), phone._lock:
            if not phone.server.alive:
                raise Down("phone stopped")
            phone._load_state()
            if phone._state_corrupt:
                raise OSError("corrupt state: fail closed")
            phone._beacon_seq = max(phone._beacon_seq + 1,
                                    now_s() * 1000000)
            if phone._beacon_seq > 2 ** 53:
                raise OSError("beacon seq exhausted")
            seq = phone._beacon_seq
            phone._save_state()
    else:
        with phone._lock:
            # second-aligned epoch: a restarted phone (seq reset
            # to 0) still out-ranks its own pre-crash beacons at
            # points, without leaking a microsecond clock print
            phone._beacon_seq = max(phone._beacon_seq + 1,
                                    now_s() * 1000000)
            if phone._beacon_seq > 2 ** 53:
                raise OSError("beacon seq exhausted")
            seq = phone._beacon_seq
    if server is not None and not getattr(server, "alive", False):
        raise Down("phone stopped")
    now = now_s()
    # label is untrusted display data: emit a generic value, never
    # the phone label (a human/restaurant name is registry data,
    # not something every meeting point and lookup should learn)
    body = {"type": "beacon", "proto": PROTOCOL_VERSION,
            "peer_id": phone.peer_id, "label": "phone",
            "role": phone.role, "region": region,
            "addr": list(phone.addr), "pub": phone.key.pub_b64,
            "issued": now, "expiry": now + ttl, "seq": seq}
    return {**body, "sig": sign_body(phone.key, body)}

def _point_addr(pt, paired_hosts=()):
    """Address of a meeting-point-like object, or None.  A foreign
    object whose .addr property raises (or returns junk) is simply a
    down point, never a crash of announce/discover."""
    try:
        addr = pt.addr
    except Exception:
        return None
    return addr if _valid_addr(addr, min_port=1024,
                               paired_hosts=paired_hosts) else None


# ---------------------------------------------------------- meeting point ----
class MeetingPoint:
    """Discovery only. Holds signed beacons, never orders, never decides."""

    def __init__(self, name, addr_mode="simulation", bind_host=None,
                 paired_addrs=None, state_path=None):
        if not _is_str(name, 1, 64) or addr_mode not in ADDR_MODES:
            raise ValueError("bad meeting point name/addr_mode")
        if state_path is not None and (not _is_str(state_path, 1, 4096)
                                       or "\x00" in state_path):
            raise ValueError("bad meeting point state_path")
        self.name = name
        self.addr_mode = addr_mode
        self.bind_host = bind_host or "127.0.0.1"
        self._paired_hosts = _normalize_paired_addrs(paired_addrs)
        # candidate6 (attack H1): pin durable paths absolute at
        # construction -- a relative path re-resolved against a
        # later cwd split one identity into two state files.
        self.state_path = os.path.abspath(state_path) \
            if state_path else state_path
        # candidate7 (attack J9): a meeting point pointed at a
        # live phone's state_path (or a phone-shaped state
        # file) must not write beacon state over the phone's
        # dedupe evidence.  It keeps its own sidecar file
        # beside it instead; both identities survive.
        if self.state_path and _live_phone_owns(self.state_path):
            self.state_path = self.state_path + ".meeting"
        elif self.state_path and os.path.lexists(self.state_path):
            try:
                _existing = _strict_json(_read_bounded(
                    self.state_path, MAX_STATE_BYTES))
            except _EXPECTED_ERRORS:
                _existing = None
            if isinstance(_existing, dict) \
                    and "beacons" not in _existing \
                    and ("accepted" in _existing
                         or "executed" in _existing
                         or "generation" in _existing):
                self.state_path = self.state_path + ".meeting"
        self.beacons = {}
        # v13.23-fixC (round-4 M9-new): first-seen (arrival) time
        # per peer_id, recorded by THIS point when the beacon was
        # first stored -- server-observed time, never the beacon's
        # self-asserted `issued`.  The oldest-beacon pin is decided
        # by this map (see _handle): a backdated `issued` can no
        # longer steal the pin.  Persisted in the state file next to
        # the beacons (see _save_beacons/_parse_beacon_state) so a
        # restart does not reopen the hole for already-stored
        # beacons; beacons loaded without a recorded time fall back
        # to the load time, tie-broken by `issued`.  Entries are
        # dropped with their beacon on eviction/expiry (see _handle
        # and _prune_first_seen), so the map never outgrows the
        # beacon table.
        self._beacon_first_seen = {}
        # v13.25-fix (round-5 M4): liveness + continuity per peer_id,
        # observed by THIS point -- never self-asserted.  Each entry:
        #   {"buckets": [distinct MEETING_PIN_BUCKET time buckets in
        #                which the beacon re-announced, at most
        #                MEETING_PIN_MIN_ANNOUNCES kept],
        #    "live": -1 unknown / 0 dead / 1 live (last probe),
        #    "live_at": now_s() of the last probe that said live}.
        # Persisted in the state file next to the beacons (see
        # _save_beacons/_parse_beacon_state); a beacon loaded without
        # a recorded entry starts with one bucket (the load bucket)
        # and unknown liveness, so it must re-announce and answer a
        # probe before it can vest.  Entries are dropped with their
        # beacon on eviction/expiry (see _prune_first_seen), so the
        # map never outgrows the beacon table.
        self._beacon_presence = {}
        # v13.27-fix-A (round-7 R7-M1): point-observed eviction
        # history, in-memory only (a restart forgets it, like
        # prober liveness -- a re-admitted beacon re-earns its
        # standing by re-announcing and answering probes).
        # v13.28-fix-B (round-8 R8-M1..M5): _seat_shield is a
        # dict peer_id -> (grant time, grant eviction number),
        # NOT a set.  A shield protects ONLY its
        # holder and is NEVER spent by another member's eviction
        # (v13.27 _consume_shields is deleted -- it let one
        # fresh trigger spend a shielded restaurant's shield);
        # it ends by MEETING_SHIELD_TTL (see _shielded) or after
        # _shield_max_evictions() subsequent admissions by
        # eviction (v13.28-fix-B2: the count bound keeps a
        # sustained flood from locking newcomers out).  The
        # eviction number comes from _evict_seq (below), a
        # point-wide count of admissions by eviction.
        # In-memory only, like the evicted-peer memory below
        # (a restart forgets it; a re-admitted beacon re-earns
        # its standing by re-announcing and answering probes).
        # Pruned with its beacon (see _prune_first_seen), so the
        # map never outgrows the beacon table.  White-box tests
        # may still assign a plain set (membership then means
        # "shielded, no expiry recorded") or a dict of bare grant
        # times (time-only shield, no eviction age) -- _shielded
        # handles all three shapes.
        self._seat_shield = {}
        # v13.28-fix-B2: point-wide count of admissions by
        # eviction (each one grants a seat shield, see
        # _grant_shield).  A shield's age in evictions is
        # _evict_seq minus its grant number; it lapses at
        # _shield_max_evictions().  Incremented only when an
        # eviction actually happens (in _handle); a refused
        # newcomer never ages anyone's shield.
        self._evict_seq = 0
        # _evicted_peer_ids: peer_ids this point evicted, in
        # admission order, capped at _EVICTED_PEER_IDS_MAX.  A
        # newcomer whose peer_id is here is RETURNING.  v13.28:
        # returning no longer means a different victim order
        # (the D3b order killed the established restaurant,
        # R8-M2) -- every newcomer uses _tenure_eviction_key
        # in _choose_evictim; the memory only records that the
        # peer was evicted here before.
        self._evicted_peer_ids = {}
        # v13.25-fix (round-5 M4): the prober challenges beacons
        # with a key of THIS point (ephemeral -- a fresh key per
        # point start, so a restart does not inherit any probe-bucket
        # reputation).  _probe_queue holds peer_ids awaiting their
        # first probe; _probe_queued dedups it; _probe_stop ends the
        # daemon thread (see stop()).
        self._probe_key = KeyPair()
        self._probe_queue = queue.Queue()
        self._probe_queued = set()
        self._probe_stop = threading.Event()
        self._probe_thread = None
        # v13.22-fix-E2 (L12): degraded-mode markers, set by
        # _load_beacons -- see there.
        self._beacons_degraded = False
        self._beacons_loaded_at = None
        # candidate7 (attack J2): peer_ids loaded as degraded
        # seq anchors only; excluded from persisted payloads
        # until the owner re-announces above the anchor, so an
        # unrelated announce + restart cannot launder them.
        self._degraded_anchor_ids = set()
        # Task-B (reserved lookup lane): monotonic deadline until
        # which lookups use the reserved lane (see _LOOKUP_LANE_*
        # constants).  0.0 means closed.  Set only when a newcomer
        # announce is stored (see _handle); never persisted.
        self._lookup_lane_until = 0.0
        self._newcomer_admissions = {}
        self._newcomer_frozen_until = {}
        self._newcomer_burst_base = {}
        self._lock = threading.Lock()
        # v13.29-fix-A (round-10 R9-A12): the beacon-state save
        # no longer runs under _lock and no longer re-parses the
        # previous state file (see _save_beacons).  _save_lock
        # serializes saves against each other only, so a save can
        # never block a lookup/announce again; and
        # _last_good_beacon_payload is the last payload this
        # point itself wrote (or loaded and validated at
        # restart) -- the .bak source, without any re-verify.
        self._save_lock = threading.Lock()
        self._last_good_beacon_payload = None
        # v13.29-fix (round-10, l12a probe c, Muse deeper review
        # m_ade7c66a121242db): a .bak write failure must be VISIBLE,
        # not silent -- count them and keep the last error string
        # where a test (and an operator) can see them.  The primary
        # save still proceeds (see _save_beacons).
        self._bak_write_errors = 0
        self._last_bak_error = None
        # v13.29-fix-E (round-10, beacon-state versioning): a
        # monotonically increasing state version (see
        # _beacon_state_payload / _save_beacons).  The counter
        # is the last version ASSIGNED (built under _lock); the
        # written marker is the last version that actually
        # reached the disk.  Both resume from the loaded file
        # after a restart, so a fresh save is never older than
        # the file it replaces.
        self._beacon_state_version = 0
        self._last_written_beacon_version = 0
        self._beacon_state_mac_key = None
        self._beacon_key_broken = False
        if state_path:
            _ensure_private_parent(state_path)
            # fix-prep angle 20: per-point private MAC key for
            # the persisted beacon state (see payload/parse).
            try:
                _kfd = _open_private(state_path + ".key",
                                     os.O_RDWR)
                try:
                    # candidate11-r3 (attack round3 N19): the
                    # .key must be exactly 32 bytes.  Read one
                    # extra byte so an appended tail is seen:
                    # longer than 32 is a tampered key, broken
                    # + degraded below, never silently trimmed
                    # to [:32].  Shorter keeps the existing
                    # path (fresh empty file generates; a
                    # truncated key regenerates and the state
                    # MAC then fails closed as degraded).
                    _kraw = os.read(_kfd, 33)
                    if len(_kraw) > 32:
                        raise ValueError("beacon key too long")
                    if len(_kraw) < 32:
                        _kraw = secrets.token_bytes(32)
                        os.lseek(_kfd, 0, os.SEEK_SET)
                        os.ftruncate(_kfd, 0)
                        os.write(_kfd, _kraw)
                        os.fsync(_kfd)
                    self._beacon_state_mac_key = _kraw
                finally:
                    os.close(_kfd)
            except _EXPECTED_ERRORS:
                # candidate9 (attack L1): a .key that cannot be
                # opened as a private regular file (planted
                # directory/FIFO/symlink) must not silently
                # disable the state MAC -- degraded, and saves
                # refuse (see _save_beacons).
                self._beacon_state_mac_key = None
                self._beacon_key_broken = True
            self._load_beacons()
            if self._beacon_key_broken:
                self._beacons_degraded = True
                self._beacons_loaded_at = now_s()
                self._degraded_anchor_ids = set(self.beacons)
        self.server = _Server(self._handle, bind_host=self.bind_host)
        # v13.29-fix-D (round-9 I, angle 13): a wildcard bind
        # advertises the derived concrete host (see
        # _advertised_host), never "::" / "0.0.0.0" -- announce
        # and discover reject unspecified point addresses.
        self._advertised_host = _advertised_host(self.bind_host)
        self._probe_thread = threading.Thread(
            target=self._probe_loop, daemon=True,
            name="meeting-point-prober")
        self._probe_thread.start()
        _register_live_meeting_point(self)

    def _parse_beacon_state(self, raw):
        """Validate one persisted beacon-state blob (shared by the
        primary file and the .bak fallback in _load_beacons).
        Returns ({peer_id: beacon}, {peer_id: first_seen},
        {peer_id: presence}, version) of still-valid beacons;
        raises ValueError on any malformed blob.  The first-seen
        map is validated entry by entry (an unusable entry falls
        back to the load time); a missing map (state files
        written before v13.23-fixC) means every loaded beacon was
        first seen at load time.  The presence map (v13.25-fix,
        round-5 M4) is validated the same way: an unusable or
        missing entry starts with one bucket (the load bucket)
        and unknown liveness, so a loaded beacon must
        re-announce and answer a probe before it can vest into a
        pin.  The version (v13.29-fix-E) is the payload's
        monotonically increasing state version; a file written
        before versioning has none and loads as version 0, and a
        present-but-malformed version makes the blob malformed
        (it falls back to .bak like any other corruption)."""
        data = _strict_json(raw)
        beacons = data.get("beacons") \
            if isinstance(data, dict) else None
        if not isinstance(beacons, dict):
            raise ValueError("bad beacon state")
        # candidate8 (attack K10): side maps are pruned to the
        # beacon table on every save, so a presence/first_seen
        # map larger than the table cap is foreign bulk --
        # refuse before MAC/claim scans spend seconds on it.
        for _map_key in ("presence", "first_seen"):
            _map = data.get(_map_key)
            if _map is not None and (not isinstance(_map, dict)
                                     or len(_map)
                                     > MAX_MEETING_BEACONS):
                raise ValueError("bad beacon state side map")
        _ver = data.get("version")
        if _ver is None:
            _ver = 0
        elif not _is_int(_ver) or _ver < 0 \
                or _ver > 2 ** 63 - 1:
            # fix-prep-14: canonical() requires int < 2**63, so a
            # loaded version above 2**63-1 raises on EVERY future
            # save (permanent brick, announce included). Malformed
            # like any other bad version: .bak fallback, else
            # degraded mode where fresh announces recover.
            raise ValueError("bad beacon state version")
        now = now_s()
        # fix-prep angle 20: beacon_ok carries an intentional
        # ~20ms verify floor; verifying 512 persisted beacons
        # serially kept the point from listening for ~10.5s.
        # Cheap shape/expiry checks stay serial and ordered;
        # signature verification runs on a bounded pool so the
        # floors overlap. Order and the MAX cap are preserved:
        # candidates stay seq-sorted and the first MAX valid
        # ones, in that order, are kept.
        candidates = [
            (pid, b) for pid, b in sorted(
                beacons.items(),
                key=lambda kv: -kv[1].get("seq", 0)
                if isinstance(kv[1], dict) else 0)
            if isinstance(b, dict) and b.get("peer_id") == pid
            and _is_int(b.get("expiry")) and b["expiry"] >= now]
        # candidate8 (attack K11): the cap is on KEPT beacons,
        # not on candidates scanned -- truncating the seq-sorted
        # candidate list at the cap let 1024 invalid high-seq
        # beacons bury one valid low-seq beacon.  Scan in
        # batches until the table fills, the list ends, or the
        # foreign-verify deadline (J17) expires; truncation is
        # degraded only when candidates remain unscanned.
        self._parse_had_beacons = bool(beacons)
        self._parse_truncated = False
        kept = {}
        _mac_ok = False
        if self._beacon_state_mac_key and isinstance(data, dict) \
                and isinstance(data.get("mac"), str):
            _body = {k: v for k, v in data.items() if k != "mac"}
            _expect = hmac.new(
                self._beacon_state_mac_key, canonical(
                    _body, budget_nodes=STATE_CANONICAL_BUDGET),
                hashlib.sha256).hexdigest()
            _mac_ok = hmac.compare_digest(_expect, data["mac"])
        _deadline = time.monotonic() + 2.0
        _scanned = 0
        while _scanned < len(candidates) \
                and len(kept) < MAX_MEETING_BEACONS:
            if _scanned and not _mac_ok \
                    and time.monotonic() > _deadline:
                break
            _batch = candidates[_scanned:_scanned + 32]
            _scanned += len(_batch)
            if _mac_ok:
                _verdicts = [
                    _beacon_shape_ok(b, self.addr_mode,
                                     self._paired_hosts)
                    for _pid, b in _batch]
            else:
                with ThreadPoolExecutor(
                        max_workers=min(32, len(_batch))) as pool:
                    _verdicts = list(pool.map(
                        lambda item: beacon_ok(
                            item[1], self.addr_mode,
                            self._paired_hosts), _batch))
            for (pid, b), ok in zip(_batch, _verdicts):
                if ok and len(kept) < MAX_MEETING_BEACONS:
                    kept[pid] = _snapshot(b)
        if _scanned < len(candidates):
            self._parse_truncated = True
        # candidate6 (attack H6): first_seen/presence are this
        # point's own unsigned observations -- trusted ONLY
        # under a valid state MAC.  A foreign/forged file (MAC
        # absent or invalid) keeps its signed beacons but its
        # presence/first_seen reset to load time, so planted
        # vesting/liveness cannot be imported.
        self._parse_mac_ok = _mac_ok
        self._parse_mac_present = isinstance(data, dict) \
            and "mac" in data
        self._parse_mac_is_str = isinstance(data, dict) \
            and isinstance(data.get("mac"), str)
        # candidate7 (J1): an unsigned/foreign state carrying
        # presence/first-seen CLAIMS (live, multi-bucket
        # continuity, ancient first-seen) is the H6 forgery
        # shape.  A bare unsigned beacon table (legacy/preload
        # shape, no claims) keeps loading: beacons are signed.
        _claim = False
        _saved_p = data.get("presence") if isinstance(data, dict) \
            else None
        _saved_f = data.get("first_seen") \
            if isinstance(data, dict) else None
        if isinstance(_saved_p, dict):
            for _pid, _e in _saved_p.items():
                if _pid in kept and isinstance(_e, dict) and (
                        _e.get("live") == 1
                        or (isinstance(_e.get("buckets"), list)
                            and len(_e["buckets"]) >= 2)):
                    _claim = True
        if isinstance(_saved_f, dict):
            for _pid, _ts in _saved_f.items():
                if _pid in kept and _is_int(_ts) \
                        and _ts < now - 7200:
                    _claim = True
        self._parse_presence_claim = _claim
        self._parse_version_present = isinstance(data, dict) \
            and "version" in data
        first_seen = {}
        saved = data.get("first_seen") if isinstance(data, dict) \
            else None
        if _mac_ok and isinstance(saved, dict):
            for pid, ts in saved.items():
                if pid in kept and _is_int(ts) \
                        and 0 <= ts <= now + CLOCK_SKEW:
                    first_seen[pid] = ts
        for pid in kept:
            first_seen.setdefault(pid, now)
        presence = {}
        saved_presence = data.get("presence") \
            if isinstance(data, dict) else None
        bucket_now = now // MEETING_PIN_BUCKET
        for pid in kept:
            entry = saved_presence.get(pid) \
                if _mac_ok and isinstance(saved_presence, dict) \
                else None
            if isinstance(entry, dict) \
                    and isinstance(entry.get("buckets"), list) \
                    and all(_is_int(x) and 0 <= x
                            <= bucket_now + CLOCK_SKEW
                            // MEETING_PIN_BUCKET
                            for x in entry["buckets"]) \
                    and entry.get("live") in (-1, 0, 1) \
                    and _is_int(entry.get("live_at")) \
                    and 0 <= entry["live_at"] <= now + CLOCK_SKEW:
                buckets = sorted(set(entry["buckets"]))
                presence[pid] = {
                    "buckets": buckets[:MEETING_PIN_MIN_ANNOUNCES],
                    "live": entry["live"],
                    "live_at": entry["live_at"]}
            else:
                presence[pid] = {"buckets": [bucket_now],
                                 "live": -1, "live_at": 0}
        return kept, first_seen, presence, _ver

    def _load_beacons(self):
        """Reload persisted beacons after a restart (v13.21-fix10):
        without this, a restarted point accepted any still-valid
        old beacon, re-pointing clients at a dead address (round-1
        vuln 10) -- there was nothing to compare its seq against.
        Only beacons that still validate (signature + expiry +
        address policy) are kept.
        v13.22-fix-E2 (L12): on ANY read error the old code started
        empty and accepted any old beacon -- fail-open on a corrupt
        file.  Now: (1) fall back to the previous good state
        (state_path + ".bak", written by _save_beacons); (2) if the
        backup is missing or corrupt too, start empty in DEGRADED
        mode: beacons issued before this restart are refused as
        stale (their seq can no longer be checked), and only
        beacons issued at/after the restart are accepted -- a
        phone re-announces with a fresh beacon, so legitimate
        traffic recovers on its next announce while a replayed
        old beacon does not.  A missing state file on first start
        is NOT corruption: it starts empty, not degraded."""
        if not self.state_path:
            return
        self._beacons_degraded = False
        self._beacons_loaded_at = None
        self._degraded_anchor_ids = set()
        try:
            # candidate8 (attack K9): regular-file bounded read
            # (O_NONBLOCK + fstat) -- a FIFO planted as primary
            # or .bak must not hang startup forever.
            raw = _read_bounded(self.state_path,
                                MAX_MEETING_STATE_BYTES + 1)
        except FileNotFoundError:
            # candidate7 (attack J4): a missing primary with a
            # surviving .bak is not a first start -- fall
            # through to the .bak degraded-anchor load instead
            # of forgetting every seq anchor.
            if not os.path.lexists(self.state_path + ".bak"):
                return
            raw = None
        except _EXPECTED_ERRORS:
            raw = None
        beacons = None
        first_seen = None
        presence = None
        _loaded_version = 0
        _loaded_raw = None
        _from_bak = False
        _mac_bad = False
        if raw is not None:
            try:
                beacons, first_seen, presence, _loaded_version = \
                    self._parse_beacon_state(raw)
                _loaded_raw = raw
                # candidate6 (attack H6): a primary whose MAC
                # is present but invalid is foreign/forged --
                # degraded, like a corrupt file.
                # A version-less legacy file's MAC cannot
                # verify by construction; it keeps the legacy
                # load path (presence still reset above).
                # candidate7 (attack J1): stripping the MAC
                # (or making it a non-string) must not evade
                # degraded mode.  Only the genuine legacy
                # shape -- a string MAC from before versioning,
                # version field absent -- keeps the old path.
                _mac_bad = getattr(self, "_parse_had_beacons",
                                   False) \
                    and not self._parse_mac_ok \
                    and (getattr(self, "_parse_presence_claim",
                                 False)
                         or (self._parse_mac_present
                             and not getattr(
                                 self, "_parse_mac_is_str", False))
                         or (getattr(self, "_parse_mac_is_str",
                                     False)
                             and self._parse_version_present))
            except _EXPECTED_ERRORS:
                beacons = None
            if beacons is not None:
                # candidate8 (attack K4): primary/.bak filename
                # swap serves the older MAC-valid table while
                # the newer .bak is ignored.  A .bak newer than
                # the primary is rollback evidence: degraded
                # anchors only, never silent service.
                try:
                    _bak_data = _strict_json(_read_bounded(
                        self.state_path + ".bak",
                        MAX_MEETING_STATE_BYTES + 1))
                    _bak_ver = _bak_data.get("version") \
                        if isinstance(_bak_data, dict) else None
                    _bak_mac_ok = isinstance(_bak_data, dict) \
                        and isinstance(_bak_data.get("mac"), str) \
                        and self._beacon_state_mac_key \
                        and hmac.compare_digest(
                            hmac.new(
                                self._beacon_state_mac_key,
                                canonical(
                                    {k: v for k, v
                                     in _bak_data.items()
                                     if k != "mac"},
                                    budget_nodes=STATE_CANONICAL_BUDGET),
                                hashlib.sha256).hexdigest(),
                            _bak_data["mac"])
                    if _bak_mac_ok and _is_int(_bak_ver) \
                            and _bak_ver > _loaded_version:
                        _mac_bad = True
                except _EXPECTED_ERRORS:
                    pass
        if beacons is None:
            try:
                raw_bak = _read_bounded(self.state_path + ".bak",
                                        MAX_MEETING_STATE_BYTES + 1)
                beacons, first_seen, presence, _loaded_version = \
                    self._parse_beacon_state(raw_bak)
                _loaded_raw = raw_bak
                _from_bak = True
                if getattr(self, "_parse_truncated", False):
                    _mac_bad = True
            except _EXPECTED_ERRORS:
                beacons = None
        if beacons is None:
            self.beacons = {}
            self._beacon_first_seen = {}
            self._beacon_presence = {}
            self._beacons_degraded = True
            self._beacons_loaded_at = now_s()
            return
        # v13.29-fix-E: an older file must never downgrade newer
        # in-memory state (a live reload after newer announces):
        # the loaded version resumes the counter instead, and
        # the good-payload record is only taken from the file
        # that actually won the load.
        if _loaded_version < self._beacon_state_version:
            return
        self._last_good_beacon_payload = _loaded_raw
        self.beacons = beacons
        self._beacon_first_seen = first_seen or {}
        self._beacon_presence = presence or {}
        self._beacon_state_version = _loaded_version
        self._last_written_beacon_version = _loaded_version
        # candidate6 (attacks H5/H6): a .bak fallback is an
        # OLDER table than the last acked announce (seq
        # rollback if served), and an invalid-MAC primary is
        # foreign.  Both load as seq anchors only, in degraded
        # mode: lookup serves nothing issued before this
        # restart, and only a fresh re-announce (issued after
        # it, seq above the anchor) recovers service.
        if _from_bak or _mac_bad \
                or getattr(self, "_parse_truncated", False):
            self._beacons_degraded = True
            self._beacons_loaded_at = now_s()
            self._degraded_anchor_ids = set(self.beacons)
        else:
            self._degraded_anchor_ids = set()

    def _beacon_state_payload(self, beacons=None, first_seen=None,
                              presence=None):
        """Canonical bytes for one beacon-state snapshot (pure:
        no IO, no signature work -- safe to build under _lock).
        The maps are pruned to stored peer_ids, exactly as the
        old _save_beacons built them inline.
        v13.29-fix-E: the payload carries a monotonically
        increasing "version", assigned HERE under the point
        lock (both callers hold _lock), so two concurrent
        announces build two snapshots with two distinct,
        consecutive versions -- the version is part of the
        snapshot, never assigned at save time, and it resumes
        from the loaded file after a restart (see
        _load_beacons)."""
        if beacons is None:
            beacons = self.beacons
        if first_seen is None:
            first_seen = self._beacon_first_seen
        if presence is None:
            presence = self._beacon_presence
        # candidate7 (J2): degraded anchors are not persisted
        # as trusted beacons (see _degraded_anchor_ids).
        if getattr(self, "_degraded_anchor_ids", None):
            beacons = {pid: b for pid, b in beacons.items()
                       if pid not in self._degraded_anchor_ids}
        self._beacon_state_version = min(
            self._beacon_state_version + 1, 2 ** 63 - 1)
        _body = {
            "version": self._beacon_state_version,
            "beacons": beacons,
            "first_seen": {
                pid: ts for pid, ts
                in first_seen.items()
                if pid in beacons and _is_int(ts)
                and 0 <= ts < 2 ** 63},
            "presence": {
                pid: {"buckets": [
                          x for x in entry["buckets"]
                          if _is_int(x) and 0 <= x < 2 ** 63]
                      if isinstance(entry.get("buckets"), list)
                      else [],
                      "live": entry["live"],
                      "live_at": entry["live_at"]}
                for pid, entry in presence.items()
                if pid in beacons
                and isinstance(entry, dict)}}
        if self._beacon_state_mac_key:
            _body["mac"] = hmac.new(
                self._beacon_state_mac_key, canonical(
                    _body, budget_nodes=STATE_CANONICAL_BUDGET),
                hashlib.sha256).hexdigest()
        return canonical(
            _body, budget_nodes=STATE_CANONICAL_BUDGET) + b"\n"

    def _save_beacons(self, payload=None):
        """Best-effort atomic persist of the beacon table
        (v13.21-fix10). Never raises: a failed persist leaves the
        point working from memory, and the next announce retries.
        v13.22-fix-E2 (L12): before replacing the state file, keep
        the previous good state as state_path + ".bak", so a
        corrupt primary can fall back to it on restart instead of
        starting empty.  The backup write is best-effort and uses
        _open_private (0600, symlink-refusing) for its temp file;
        if it fails, the main save still proceeds.
        v13.29-fix-A (round-10 R9-A12 -- the high finding):
        TWO changes, both load-bearing.  (1) The backup is NO
        LONGER produced by re-reading and re-parsing the previous
        state file: _parse_beacon_state re-verifies EVERY stored
        beacon, and verify costs >=18ms even on a cache hit
        (the L4 floor), so one save at 512 beacons re-verified
        512 beacons -- ~10s -- and the save ran UNDER the point
        lock, so one announce locked out every lookup past the
        1.5s discover timeout (measured 12.77s announce, honest
        lookup 1/6).  The backup now comes from
        _last_good_beacon_payload -- the last payload this point
        itself wrote, or loaded and validated at restart -- which
        is previous-good-state BY CONSTRUCTION, with zero verify
        work.  A corrupt primary can no longer poison the backup
        either: the cached bytes are untouched by whatever an
        external writer did to the file, and when no good
        payload is on record (degraded load) no backup is
        written, preserving the .bak already on disk -- the same
        outcome the old parse-guard produced.  (2) The save no
        longer runs under _lock at all (see the announce branch
        in _handle): the caller builds the payload under _lock
        and saves it here, serialized only against other saves
        by _save_lock, so a slow disk can delay a save but never
        a lookup.  The save is still SYNCHRONOUS before the
        announce replies ok, so the durability tests pin --
        state file on disk after announce -- is unchanged.  A
        direct call with no payload builds it under _lock here.
        v13.29-fix (round-10, L12a -- gate chunk 2): the (1)
        backup rotation is now GUARDED by a byte compare (see
        below): the .bak is rewritten only when the primary on
        disk is byte-identical to the last good payload.  Without
        the guard the .bak advanced on every clean save even
        while the primary on disk was corrupt, so the L12a test's
        bak_after != bak_before although the .bak stayed valid
        JSON; with the guard the .bak stays byte-identical across
        saves while the primary is corrupt, and the second
        corruption + restart still recovers from it.
        v13.29-fix-E (round-10, beacon-state versioning): the
        payload carries a monotonically increasing "version"
        (built under _lock, see _beacon_state_payload).  Under
        _save_lock a snapshot whose version is not newer than
        the last version actually written is a no-op: two
        concurrent announces can no longer reorder on disk
        (the older snapshot arriving second never overwrites
        the newer one), and a load never downgrades newer
        in-memory state (see _load_beacons).  The written
        marker and the good-payload record advance ONLY after
        a successful replace + fsync -- a failed write advances
        neither, so the next save is never judged stale against
        what is actually on disk.
        """
        # v13.30-fix-D (round-11 M7): returns True only when the
        # payload actually landed on disk (replace + fsync).  A
        # failed persist returns False -- the caller (announce)
        # must NOT reply ok for a beacon that is not durable, or
        # a crash loses an acked beacon (Muse attack-10 M7: 3/10
        # crash cases lost/degraded acked beacons).  An announce
        # that is not persisted is refused instead, so the client
        # retries it.
        # v13.31-fix (round-12, gate-30 regression): a point
        # with NO state_path has nothing to persist -- the beacon
        # is already stored in memory and there is no disk state
        # a crash could lose -- so the save is vacuously True.
        # Conflating "no persistence configured" with "persist
        # failed" refused every announce on such points (44 gate
        # failures: make_world points carry no state_path).
        # Only a point WITH a state_path whose write actually
        # fails returns False now.
        if not self.state_path:
            return True
        # candidate9 (attack L1): never persist a payload
        # without its MAC when persistence is configured.
        if not self._beacon_state_mac_key:
            return False
        if payload is None:
            with self._lock:
                payload = self._beacon_state_payload()
        # v13.32-fix-A1: name of the temp file actually used for
        # this save (the plain ".tmp" or an alternate, see below);
        # None until the save picks one, so the failure cleanup
        # below can remove a leftover alternate temp file.
        _save_tmp = None
        try:
            # fix-prep-15: serialize check-merge-write across
            # instances/processes sharing state_path (flock),
            # not only threads of this instance.
            # candidate9 (attack L4): if the state directory
            # was deleted live, recreate it and the .key file
            # (same in-memory key) before acking -- an acked
            # announce must survive restart, not just memory.
            # A .key present with different bytes (or not a
            # regular file) refuses the save fail-closed.
            _ensure_private_parent(self.state_path)
            _key_path = self.state_path + ".key"
            if os.path.lexists(_key_path):
                _kfd = _open_existing_private(_key_path, os.O_RDONLY)
                try:
                    # candidate11-r3 (N19): compare the full
                    # length too -- read 33 so a live-appended
                    # tail refuses the save, not just [:32].
                    _kdisk = os.read(_kfd, 33)
                finally:
                    os.close(_kfd)
                if _kdisk != self._beacon_state_mac_key:
                    return False
            else:
                _kfd = _open_private(_key_path, os.O_WRONLY)
                try:
                    os.write(_kfd, self._beacon_state_mac_key)
                    os.fsync(_kfd)
                finally:
                    os.close(_kfd)
                _fsync_dir(_key_path)
            with self._save_lock, _file_lock(
                    self.state_path + ".beacon.lock", os.O_RDWR):
                # Stale snapshot: an older version must never
                # touch the disk -- neither the primary nor the
                # .bak rotation below.  A payload without a
                # version reads as 0, so it can only save on a
                # point that never wrote anything.  The parse
                # here is plain JSON (no beacon verify), so the
                # fix-A performance property is kept.
                _vdata = _strict_json(payload)
                _ver = _vdata.get("version") \
                    if isinstance(_vdata, dict) else None
                if _ver is None:
                    _ver = 0
                elif not _is_int(_ver) or _ver < 0 \
                        or _ver > 2 ** 63 - 1:
                    raise ValueError("bad beacon state version")
                if _ver < self._last_written_beacon_version \
                        or (_ver
                            == self._last_written_beacon_version
                            and _ver < 2 ** 63 - 1):
                    # fix-prep-15: a stale snapshot whose beacons are
                    # all already in the newer written table is
                    # durable -- ack it instead of a false
                    # "state save failed" for a present beacon.
                    _snap = _vdata.get("beacons") \
                        if isinstance(_vdata, dict) else None
                    if isinstance(_snap, dict) and _snap and all(
                            _pid in self.beacons for _pid in _snap):
                        return True
                    return False
                # v13.30-fix-D (round-11 M7): the in-memory guard
                # above only knows THIS process's last write.  A
                # second live writer on the same state_path can
                # advance the on-disk version past ours; writing
                # our stale snapshot then clobbers its acked
                # beacons (Muse attack-10 M7: 16/32 acked beacons
                # lost between two overlapping copies).  Read the
                # on-disk version (plain JSON, no beacon
                # re-verify -- the fix-A performance property is
                # kept) and, when it is newer, merge its beacons
                # into memory and rebuild the payload from the
                # merged table instead of overwriting it: disk
                # entries fill pids we do not have, ours win on
                # conflict (they are the just-announced ones),
                # first_seen keeps the earliest, and the version
                # counter resumes from the disk version so the
                # rebuilt payload is newer than both writers'
                # last.  Merging needs _lock (the beacon maps
                # are lock-guarded); taking _lock while holding
                # _save_lock cannot deadlock -- no path holds
                # _lock while acquiring _save_lock (the announce
                # branch builds the payload under _lock, releases
                # it, then saves).  A corrupt/unreadable primary
                # reads as version -1: the write proceeds and the
                # .bak guard below still protects the backup.
                _disk_ver = -1
                _disk_raw = None
                try:
                    with open(self.state_path, "rb") as _fh:
                        _disk_raw = _fh.read(MAX_MEETING_STATE_BYTES + 1)
                except _EXPECTED_ERRORS:
                    _disk_raw = None
                if _disk_raw is not None:
                    try:
                        _ddata = _strict_json(_disk_raw)
                        _dv = _ddata.get("version") \
                            if isinstance(_ddata, dict) else None
                        if _is_int(_dv) and 0 <= _dv \
                                <= 2 ** 63 - 1:
                            _disk_ver = _dv
                    except _EXPECTED_ERRORS:
                        _disk_ver = -1
                if _disk_ver > self._last_written_beacon_version:
                    with self._lock:
                        try:
                            _ddata = _strict_json(_disk_raw)
                            _dbeacons = _ddata.get("beacons") \
                                if isinstance(_ddata, dict) else None
                            if isinstance(_dbeacons, dict):
                                for _pid, _b in _dbeacons.items():
                                    if _pid not in self.beacons:
                                        self.beacons[_pid] = _b
                                _dfs = _ddata.get("first_seen")
                                if isinstance(_dfs, dict):
                                    for _pid, _ts in _dfs.items():
                                        if _is_int(_ts):
                                            _old = self._beacon_first_seen.get(_pid)
                                            if _old is None or _ts < _old:
                                                self._beacon_first_seen[_pid] = _ts
                                _dpres = _ddata.get("presence")
                                if isinstance(_dpres, dict):
                                    for _pid, _e in _dpres.items():
                                        self._beacon_presence.setdefault(_pid, _e)
                            if _disk_ver > self._beacon_state_version:
                                self._beacon_state_version = _disk_ver
                        except _EXPECTED_ERRORS:
                            pass
                        payload = self._beacon_state_payload()
                        _ver = _strict_json(payload).get("version")
                # Reserved-name fault, fail-closed: the plain
                # state_path + ".tmp" name is reserved for this
                # save even though fix-prep-15 writes through a
                # per-writer unique temp name (so parallel
                # writers never truncate each other).  A planted
                # DIRECTORY at the reserved name is a save fault
                # -- the shape the pre-unique-temp code failed on
                # -- so refuse the save (the announce is not
                # acked, M7) instead of silently routing around
                # it.  Checked here, after the stale-snapshot
                # return above (an already-durable snapshot needs
                # no write and still acks honestly) and before
                # the .bak rotation / primary write below, so a
                # refused save changes nothing on disk.  lstat,
                # not stat: only a real directory counts -- a
                # planted symlink keeps the existing alternate-
                # name behaviour (L12b) and a leftover regular
                # ".tmp" file is not a fault.  The directory is
                # never removed.  A non-ENOENT lstat error
                # propagates to the outer handler: fail-closed.
                try:
                    _reserved_tmp_mode = os.lstat(
                        self.state_path + ".tmp").st_mode
                except FileNotFoundError:
                    _reserved_tmp_mode = 0
                if (_reserved_tmp_mode & 0o170000) == 0o040000:
                    return False
                # The previous GOOD payload (see above): write it
                # to .bak without parsing anything.
                prev = self._last_good_beacon_payload
                if prev is not None:
                    # v13.29-fix (round-10, L12a): rotate .bak
                    # ONLY when the primary on disk is
                    # byte-identical to the last good payload.
                    # Cheap byte compare -- no parse, no beacon
                    # verify -- so the fix-A performance property
                    # is kept.  The read is bounded to
                    # len(prev)+1 bytes: that is exactly enough
                    # to decide equality (a longer file shows
                    # its extra byte, a shorter or different
                    # file mismatches inside the read), so no
                    # large read ever happens under _save_lock.
                    # If the primary differs (corrupt or
                    # foreign), the .bak is left untouched and
                    # only the primary is rewritten below.  The
                    # compare runs fresh on every save, under
                    # _save_lock, so a second save while the
                    # primary is still corrupt also skips the
                    # rotation.
                    try:
                        with open(self.state_path, "rb") as fh:
                            cur = fh.read(len(prev) + 1)
                    except _EXPECTED_ERRORS:
                        cur = None
                    if cur == prev:
                        try:
                            bak_tmp = self.state_path + ".bak.tmp." \
                                + str(os.getpid()) + "." \
                                + secrets.token_hex(6)
                            # Reserved-name fault, as for ".tmp"
                            # above: rotation writes through a
                            # per-writer unique temp name, but a
                            # planted DIRECTORY at the reserved
                            # state_path + ".bak.tmp" name is a
                            # rotation fault, not something to
                            # silently route around.  Raising here
                            # lands in the handler below, which
                            # records it (_bak_write_errors /
                            # _last_bak_error) while the primary
                            # save still advances; the directory
                            # is never removed, and clearing it
                            # lets the next save repair the
                            # rotation.  lstat, not stat: only a
                            # real directory counts.  This runs
                            # only when rotation is actually due
                            # (cur == prev guard above); when the
                            # guard skips rotation to protect the
                            # .bak, no fault is recorded.
                            try:
                                _reserved_bak_mode = os.lstat(
                                    self.state_path
                                    + ".bak.tmp").st_mode
                            except FileNotFoundError:
                                _reserved_bak_mode = 0
                            if (_reserved_bak_mode & 0o170000) \
                                    == 0o040000:
                                raise IsADirectoryError(
                                    errno.EISDIR,
                                    "reserved .bak.tmp path is "
                                    "a directory",
                                    self.state_path + ".bak.tmp")
                            fd = _open_private(
                                bak_tmp, os.O_WRONLY | os.O_TRUNC)
                            try:
                                with os.fdopen(fd, "wb") as fh:
                                    fh.write(prev)
                                    fh.flush()
                                    os.fsync(fh.fileno())
                            except BaseException:
                                try:
                                    os.close(fd)
                                except OSError:
                                    pass
                                raise
                            os.replace(bak_tmp, self.state_path + ".bak")
                            _fsync_dir(self.state_path)
                        except _EXPECTED_ERRORS as _bak_exc:
                            # v13.29-fix (round-10, l12a probe c):
                            # a failed rotation must not leave a
                            # stale .bak.tmp behind -- best-effort
                            # unlink; the primary save below is
                            # unaffected either way.
                            try:
                                os.unlink(bak_tmp)
                            except OSError:
                                pass
                            # v13.29-fix (round-10, l12a probe c,
                            # Muse deeper review m_ade7c66a121242db):
                            # the failure itself must be VISIBLE,
                            # not silent -- record it (see __init__).
                            self._bak_write_errors += 1
                            self._last_bak_error = "%s: %s" % (
                                type(_bak_exc).__name__, _bak_exc)
                # fix-prep-15: per-writer temp name; two copies
                # must never truncate each other's temp file.
                tmp = self.state_path + ".tmp." \
                    + str(os.getpid()) + "." \
                    + secrets.token_hex(6)
                # v13.23-fix-E (L12-new): the state write goes through
                # _open_private (0600 + O_NOFOLLOW), like .bak.tmp
                # already did.  A plain open() followed a planted
                # symlink at state_path + ".tmp" and overwrote the
                # victim file, and os.replace then made state_path
                # itself the symlink.
                # v13.32-fix-A1 (best-effort save, Muse ruling on
                # gate-31 #19/#50): when _open_private refuses
                # that name with ELOOP only (a planted symlink),
                # retry with a random alternate name
                # state_path + ".tmp." + token_hex(8) -- still
                # through _open_private itself (0600 + O_NOFOLLOW),
                # same directory so the replace stays atomic --
                # max 3 alternate names.  Any other error is NOT
                # retried: it fails the save as before (M7).
                _save_tmp = tmp
                fd = None
                for _retry in range(4):
                    try:
                        fd = _open_private(
                            _save_tmp, os.O_WRONLY | os.O_TRUNC)
                        break
                    except OSError as _eloop_exc:
                        if _eloop_exc.errno != errno.ELOOP \
                                or _retry == 3:
                            raise
                        _save_tmp = self.state_path + ".tmp." \
                            + secrets.token_hex(8)
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(payload)
                        fh.flush()
                        os.fsync(fh.fileno())
                except BaseException:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise
                os.replace(_save_tmp, self.state_path)
                _fsync_dir(self.state_path)
                # Only now -- replace + fsync succeeded -- is
                # this version "written" (see above): a failed
                # write leaves both markers at the on-disk state.
                self._last_good_beacon_payload = payload
                self._last_written_beacon_version = _ver
                return True
        except _EXPECTED_ERRORS:
            try:
                if os.path.lexists(self.state_path + ".tmp"):
                    os.unlink(self.state_path + ".tmp")
            except OSError:
                pass
            # v13.32-fix-A1: also remove a leftover alternate
            # temp name from a failed retry (never the planted
            # ".tmp" itself, handled above, and never the state
            # file -- _save_tmp is always a ".tmp*" name).
            try:
                if _save_tmp is not None \
                        and _save_tmp != self.state_path + ".tmp" \
                        and os.path.lexists(_save_tmp):
                    os.unlink(_save_tmp)
            except OSError:
                pass
            return False

    def _prune_first_seen(self):
        """Drop first-seen and presence entries whose beacon is gone
        (called under _lock wherever the beacon table is pruned).
        Seat shields are pruned the same way (v13.27-fix-A): a
        shield belongs to a stored beacon, never to a ghost.
        Expired shields (older than MEETING_SHIELD_TTL, v13.28)
        or aged-out shields (eviction age >=
        _shield_max_evictions(), v13.28-fix-B2) are dropped here
        too; a stale dict entry is never treated as a live
        shield (see _shielded)."""
        self._beacon_first_seen = {
            pid: ts for pid, ts in self._beacon_first_seen.items()
            if pid in self.beacons}
        self._beacon_presence = {
            pid: entry for pid, entry
            in self._beacon_presence.items()
            if pid in self.beacons}
        if isinstance(self._seat_shield, dict):
            now = now_s()
            self._seat_shield = {
                pid: granted
                for pid, granted in self._seat_shield.items()
                if pid in self.beacons
                and self._shield_entry_live(granted, now)}
        else:
            self._seat_shield = {pid for pid in self._seat_shield
                                 if pid in self.beacons}

    def _pin_key(self, b, now):
        """Pin order for one stored beacon: this point's own
        first-seen time first, then the beacon's self-asserted
        `issued`/`expiry` only as a tie-break (beacons loaded from
        an old state file share one first-seen time).  A beacon
        with no recorded first-seen time counts as newest -- it can
        never steal a pin by arriving late.  `issued` is never the
        primary key: it is attacker-controlled (round-4 M9-new)."""
        return (self._beacon_first_seen.get(b["peer_id"], now),
                b.get("issued", 0), b.get("expiry", 0))

    def _presence_entry(self, pid, now):
        """Presence entry for a stored beacon (under _lock): creates
        the one-bucket unknown entry for a beacon that has none
        (e.g. stored before v13.25)."""
        entry = self._beacon_presence.get(pid)
        if not isinstance(entry, dict):
            entry = {"buckets": [now // MEETING_PIN_BUCKET],
                     "live": -1, "live_at": 0}
            self._beacon_presence[pid] = entry
        return entry

    def _pin_eligible(self, b, now):
        """Whether a stored beacon has VESTED into a pin
        (v13.25-fix, round-5 M4): old enough, re-announced in
        enough distinct time buckets, AND answered a fresh
        challenge probe recently.  A beacon that fails any leg is
        simply unpinned -- the slot stays empty, never filled by
        an ineligible beacon, so a first-flood cannot occupy it."""
        pid = b["peer_id"]
        entry = self._beacon_presence.get(pid)
        if not isinstance(entry, dict):
            return False
        if entry.get("live") != 1:
            return False
        live_at = entry.get("live_at")
        if not _is_int(live_at) \
                or now - live_at > MEETING_LIVE_TTL:
            return False
        if now - self._beacon_first_seen.get(pid, now) \
                < MEETING_PIN_MIN_AGE:
            return False
        buckets = entry.get("buckets")
        return isinstance(buckets, list) \
            and len(set(buckets)) >= MEETING_PIN_MIN_ANNOUNCES

    def _eviction_key(self, b, now):
        """Eviction order for one stored beacon (v13.25-fix,
        round-5 M4; bucket term inverted v13.26-fix, round-6
        D3b): the victim is the MINIMUM key, i.e. evict first
        the beacons the point has PROVEN dead, then the ones it
        has never probed, and only then the proven-live ones.
        Within one liveness class, evict the beacon with the
        MOST continuity (most distinct announce buckets) first,
        then the NEWEST arrival.  The v13.25 order (fewest
        buckets first) let a patient LIVE flood that re-announces
        in 3 distinct buckets manufacture continuity and evict a
        genuine endpoint that announced ONCE (the real restaurant
        app's pattern: one announce per session) -- the
        single-announce endpoint was the minimum of its class
        and died before it could ever vest a pin (round-6 D3b,
        proven live: 512 live Sybils first, restaurant once,
        rest_present=False).  The inversion makes manufactured
        continuity a liability instead of a shield: a flood that
        re-announces to vest dies before a beacon that announced
        once.  A flood that arrives LATER with the SAME bucket
        count still dies by newest-first -- a genuine endpoint
        that announced first is the oldest of its class, so the
        M4 legit-first property is preserved.  Tradeoff, stated
        plainly: a long-established endpoint that re-announces
        every bucket (most buckets) is now the first victim
        among live beacons when a newcomer arrives; it is
        protected only by its pin when it holds one of the three
        vested slots, and it recovers by re-announcing (its
        undiscoverability is transient, one announce interval,
        unlike the single-announce endpoint D3b killed for the
        whole session).  The old random victim let a flood evict
        the legit endpoint with probability 1/pool per announce
        (~86% over 1025).
        v13.27-fix-A (round-7 R7-M1): this key is STILL the order
        for a RETURNING newcomer and for every fallback (see
        _choose_evictim) -- it is byte-identical to v13.26, so
        its white-box pins still hold.  A FRESH newcomer uses
        _fresh_eviction_key instead: the same liveness tiers, but
        within one class FEWEST buckets first, then OLDEST first.
        The two orders together close the mirror the inversion
        opened (see the v13.27-fix-A note at the top of the file):
        a fresh arrival sheds the oldest least-continuous member
        rather than the newest most-continuous one, while a
        returning peer still displaces by the D3b order.
        v13.28-fix-B (round-8 R8-M1..M5): SUPERSEDED as the
        victim order -- bucket counts are attacker-manufacturable
        by re-announce (R8-M4), so _choose_evictim now uses
        _tenure_eviction_key (liveness tiers, then NEWEST
        first_seen first) for EVERY newcomer.  This method and
        _fresh_eviction_key are kept byte-identical for their
        white-box pins (test_v1326_fix_A, test_v1325_fix) and
        are no longer consulted by _choose_evictim."""
        pid = b["peer_id"]
        entry = self._beacon_presence.get(pid)
        live = entry.get("live") if isinstance(entry, dict) else -1
        live_rank = 2 if live == 1 else (0 if live == 0 else 1)
        n_buckets = 0
        if isinstance(entry, dict) \
                and isinstance(entry.get("buckets"), list):
            n_buckets = len(set(entry["buckets"]))
        return (live_rank, -n_buckets,
                -self._beacon_first_seen.get(pid, now))

    def _n_buckets_of(self, pid):
        """Distinct announce buckets observed for pid (0 when the
        point holds no presence entry for it)."""
        entry = self._beacon_presence.get(pid)
        if isinstance(entry, dict) \
                and isinstance(entry.get("buckets"), list):
            return len(set(entry["buckets"]))
        return 0

    def _fresh_eviction_key(self, b, now):
        """Eviction order for a FRESH newcomer (v13.27-fix-A,
        round-7 R7-M1): the victim is the MINIMUM key.  The
        liveness tiers are the same as _eviction_key
        (proven-dead first, then never-probed, then proven-live),
        but within one tier the beacon with the FEWEST distinct
        announce buckets dies first, then the OLDEST arrival.
        Rationale: the oldest member of the least-continuous tier
        has had the most time to re-announce and vest and has not
        done so -- it is the stale member -- while a newcomer that
        has just arrived has not yet had time to vest and must not
        die for merely being new.  Combined with the seniority
        core and the seat shield in _choose_evictim, this sheds a
        first-flood before the restaurant that arrived after it,
        and sheds a late flood before the restaurant that arrived
        before it (a member of the seniority core), instead of
        shedding the restaurant in either mirror.
        v13.28-fix-B: no longer consulted by _choose_evictim
        (see _tenure_eviction_key); kept byte-identical for its
        white-box pins."""
        pid = b["peer_id"]
        entry = self._beacon_presence.get(pid)
        live = entry.get("live") if isinstance(entry, dict) else -1
        live_rank = 2 if live == 1 else (0 if live == 0 else 1)
        return (live_rank, self._n_buckets_of(pid),
                self._beacon_first_seen.get(pid, now))

    def _seniority_ids(self, group, now):
        """peer_ids of the MEETING_SENIORITY_SHIELD oldest beacons
        of a (role, region) group (smallest first_seen; ties keep
        insertion order -- the first stored).  The seniority core
        is never the eviction victim (see _choose_evictim); the
        group founder (the single oldest) is always in it."""
        ranked = sorted(
            group,
            key=lambda v: self._beacon_first_seen.get(
                v["peer_id"], now))
        return {v["peer_id"]
                for v in ranked[:MEETING_SENIORITY_SHIELD]}

    def _tenure_eviction_key(self, b, now):
        """Eviction order for EVERY newcomer (v13.28-fix-B,
        round-8 R8-M1..M5): the victim is the MINIMUM key.  The
        liveness tiers are the same as _eviction_key
        (proven-dead first, then never-probed, then proven-live),
        but within one tier the beacon with the NEWEST
        first-seen time dies first -- tenure since first
        appearance, never the bucket count.  Rationale: bucket
        counts are manufactured by re-announce (R8-M4: a flood
        that re-announces to 3 buckets erased the "fewest
        buckets first" protection and killed the established
        restaurant with fresh triggers alone), while tenure is
        point-observed and cannot be shortened by re-announcing.
        Newest-first makes a flood shed its own latest arrivals
        first, so an established member dies only after every
        newer unshielded member is exhausted (R8-M5: the cost
        to kill the unshielded 5th restaurant rises from 1 to
        the whole flood ahead of it).  Oldest-first was
        rejected: the established restaurant IS the oldest
        non-core member, so it would die on the first fresh
        trigger (the M2-A fresh control / P2d shape).  A beacon
        with no recorded first-seen time counts as newest.
        Combined with the seat shield (which never spends on
        another member's eviction) and the refusal below, this
        is what closes R8-M1/M2/M4 as probed."""
        pid = b["peer_id"]
        entry = self._beacon_presence.get(pid)
        live = entry.get("live") if isinstance(entry, dict) else -1
        live_rank = 2 if live == 1 else (0 if live == 0 else 1)
        return (live_rank,
                -self._beacon_first_seen.get(pid, now))

    def _shield_entry_live(self, granted, now):
        """Whether one _seat_shield dict entry is still live at
        now (v13.28-fix-B/B2).  Three shapes: a bare int grant
        time (white-box fixtures only) is time-only; a
        (grant time, grant eviction number) tuple is live while
        BOTH the time (MEETING_SHIELD_TTL) and the eviction age
        (_evict_seq - grant number < _shield_max_evictions())
        hold; anything else is not a shield."""
        if _is_int(granted):
            return now - granted <= MEETING_SHIELD_TTL
        if isinstance(granted, (tuple, list)) and len(granted) == 2 \
                and _is_int(granted[0]) and _is_int(granted[1]):
            return now - granted[0] <= MEETING_SHIELD_TTL \
                and self._evict_seq - granted[1] \
                < _shield_max_evictions()
        return False

    def _shielded(self, pid, now):
        """Whether pid holds a LIVE seat shield at now
        (v13.28-fix-B/B2).  Dict form (production): granted
        within MEETING_SHIELD_TTL and younger than
        _shield_max_evictions() subsequent evictions; an
        expired, aged-out or malformed entry is not a shield.
        Set form (white-box fixtures only): membership means
        shielded, with no expiry recorded."""
        if isinstance(self._seat_shield, dict):
            return self._shield_entry_live(
                self._seat_shield.get(pid), now)
        return pid in self._seat_shield

    def _grant_shield(self, pid, now):
        """Grant pid a seat shield dated now (v13.28-fix-B/B2):
        admission by eviction, fresh or returning.  The shield
        protects ONLY pid and is never spent by another
        member's eviction -- it ends by MEETING_SHIELD_TTL or
        after _shield_max_evictions() subsequent evictions
        (see _shielded).  The grant records the current
        _evict_seq, so its eviction age is 0 at grant time.
        Re-granting refreshes both the date and the age (a
        peer re-admitted by eviction re-earns a full shield)."""
        if isinstance(self._seat_shield, dict):
            self._seat_shield[pid] = (now, self._evict_seq)
        else:
            try:
                self._seat_shield.add(pid)
            except AttributeError:
                self._seat_shield = {pid}

    def _proven_dead(self, pid):
        """Whether this point's own prober has PROVEN pid's
        beacon dead (v13.28-fix-B3): the presence entry says
        live == 0, i.e. a challenge to its advertised address
        failed under its key -- never self-asserted data, and
        never the merely-unknown verdict (live == -1, e.g. a
        just-admitted member not yet probed), which keeps its
        shield.  A proven-dead member is evictable even while
        shielded (see _choose_evictim): its shield protected a
        seat it no longer uses, and a dead flood that kept its
        shields would stall admissions once every live member
        was protected (v1325 flood-first admitted 507/1025)."""
        entry = self._beacon_presence.get(pid)
        return isinstance(entry, dict) and entry.get("live") == 0

    def _choose_evictim(self, pool, newcomer_pid, seniority_ids,
                        now):
        """Pick the eviction victim from a non-empty pool of
        beacons (v13.28-fix-B, round-8 R8-M1..M5; the pin
        exclusion already happened in the caller), or return
        None when no member may be evicted.  Rules, in order:
        1. The SENIORITY CORE (the oldest beacons of the group,
           see _seniority_ids) is never the victim -- in ANY
           fallback.  The v13.27 fallbacks dropped this
           exclusion and killed a core restaurant once every
           non-core member was shielded (R8-M3); there is no
           fallback past the core anymore.
        2. A SHIELDED beacon is never the victim while its
           shield holds (see _shielded: granted on admission
           by eviction, ends by MEETING_SHIELD_TTL or after
           _shield_max_evictions() subsequent evictions) --
           UNLESS this point's own prober has PROVEN it dead
           (see _proven_dead, v13.28-fix-B3): a dead beacon
           holds no seat worth protecting, and without this
           carve-out a flood of dead beacons could shield
           itself into a stall -- the v1325 flood-first shape
           admitted only 507/1025 once the only unshielded
           member was the pinned restaurant, and the unpinned
           restaurant's shield aged out at eviction 507 so it
           died as the sole candidate.  A shield still protects
           a LIVE or never-probed member absolutely.
           Evicting another member never spends anyone's
           shield (v13.27 _consume_shields is deleted -- it
           let one fresh trigger spend a shielded
           restaurant's shield so a returning re-announce
           could kill it, R8-M1/M2).
        3. Among the remaining members, ONE order for every
           newcomer -- fresh or returning -- by
           _tenure_eviction_key: liveness tiers (proven-dead,
           then never-probed, then proven-live), then NEWEST
           first_seen first.  Bucket counts no longer order
           victims (R8-M4).  A returning peer is NOT given a
           separate D3b order anymore: the D3b order (most
           buckets first) is exactly what killed the
           established 3-bucket restaurant in one returning
           re-announce (R8-M2).
        4. REFUSAL, not a fallback kill: if rules 1-2 leave no
           candidate, return None.  The caller (_handle)
           refuses the newcomer with {"error": "group full"}
           instead of evicting a protected member.  A shield
           clog (every non-core member shielded, R8-M3) now
           fails closed -- admissions freeze until shields
           lapse -- instead of killing a core member.
        A stricter returning probation (returning may evict
        only newer/dead members, or nothing until it survives)
        was evaluated and rejected: it contradicts the D3b
        regression pin, where a returning peer must displace
        an OLDER live flood member for honest re-entry.  What
        bounds a returning peer instead is tenure erosion:
        re-admission resets its first_seen to now (see
        _handle), so a peer that keeps cycling through
        eviction and return is always the newest member and
        dies first once its shield lapses.  A proven-DEAD
        member is evictable even while shielded (see
        _proven_dead): the shield protects a seat its holder
        might still use; a beacon this point's own prober
        proved dead holds no such seat, and shielding dead
        beacons would let a dead flood stall admissions
        (v13.28-fix-B3, v1325 flood-first: 507/1025)."""
        cands = [v for v in pool
                 if v["peer_id"] not in seniority_ids
                 and (not self._shielded(v["peer_id"], now)
                      or self._proven_dead(v["peer_id"]))]
        if not cands:
            return None
        # Newest-first, with the pool's insertion order (arrival
        # order at this point) breaking first_seen ties: first_seen
        # is second-resolution, so members that arrived in the same
        # second share a key, and plain min() would hand the tie to
        # the EARLIEST-inserted member -- exactly the established
        # restaurant in the M5 shape (it arrived a fraction of a
        # second before the flood that filled the group in the same
        # second).  The latest-inserted member among ties dies
        # first, which is newest-first applied at sub-second
        # resolution; arrival order is point-observed history,
        # never self-asserted data.
        best = None
        best_key = None
        for idx, v in enumerate(cands):
            key = (self._tenure_eviction_key(v, now), -idx)
            if best_key is None or key < best_key:
                best_key = key
                best = v
        return best

    def _record_evicted(self, victim_pid):
        """Remember an evicted peer_id (capped FIFO, see
        _EVICTED_PEER_IDS_MAX) so a later re-announce from it
        counts as RETURNING in _choose_evictim."""
        self._evicted_peer_ids[victim_pid] = True
        while len(self._evicted_peer_ids) > _EVICTED_PEER_IDS_MAX:
            self._evicted_peer_ids.pop(
                next(iter(self._evicted_peer_ids)))

    def _enqueue_probe(self, pid):
        """Queue a peer_id for its first (or refresh) liveness
        probe (under _lock; deduped).  The prober thread does the
        network work -- _handle never blocks on a probe."""
        if pid not in self._probe_queued:
            self._probe_queued.add(pid)
            self._probe_queue.put(pid)

    def _probe_beacon(self, beacon):
        """Challenge one stored beacon's advertised address and
        verify the answer under the beacon key (same shape as
        Phone._probe_peer, but the challenger is this point's own
        ephemeral key).  Returns True only if a live key-holder
        answers at that address right now.  Never raises; any
        failure (dead address, wrong key, timeout) is False --
        a False verdict only demotes the beacon in the eviction
        order, it never refuses an announce or a lookup."""
        try:
            challenge = secrets.token_hex(16)
            reply = rpc(tuple(beacon["addr"]),
                        {"cmd": "challenge", "proto": PROTOCOL_VERSION,
                         "challenge": challenge,
                         "pub": self._probe_key.pub_b64,
                         "sig": sign_body(self._probe_key, {
                             "type": "challenge-request",
                             "proto": PROTOCOL_VERSION,
                             "challenge": challenge,
                             "target": beacon["peer_id"]})},
                        timeout=MEETING_PROBE_TIMEOUT,
                        addr_mode=self.addr_mode,
                        paired_hosts=self._paired_hosts)
            if set(reply) != {"type", "proto", "peer_id", "challenge",
                              "ts", "expiry", "sig"}:
                return False
            if reply["type"] != "challenge" \
                    or reply["peer_id"] != beacon["peer_id"] \
                    or reply["challenge"] != challenge \
                    or not _is_int(reply["ts"]) \
                    or not _is_int(reply["expiry"]) \
                    or reply["expiry"] < now_s() \
                    or reply["ts"] > now_s() + CLOCK_SKEW:
                return False
            body = {k: v for k, v in reply.items() if k != "sig"}
            return verify_body(beacon["pub"], body, reply["sig"])
        except _EXPECTED_ERRORS:
            return False

    def _probe_one(self, pid):
        """Probe one queued peer_id and record the verdict (the
        prober thread's unit of work).  Snapshots the beacon
        without holding _lock across the network round-trip."""
        with self._lock:
            beacon = self.beacons.get(pid)
            if not isinstance(beacon, dict):
                return pid
            beacon = _snapshot(beacon)
        live = self._probe_beacon(beacon)
        with self._lock:
            if pid not in self.beacons:
                return pid
            entry = self._presence_entry(pid, now_s())
            entry["live"] = 1 if live else 0
            if live:
                entry["live_at"] = now_s()
        return pid

    def _probe_batch(self, peer_ids):
        """Probe a batch in parallel (bounded workers) and drop
        the queue-dedup marks as each is taken."""
        peer_ids = [pid for pid in peer_ids
                    if isinstance(pid, str)]
        if not peer_ids:
            return
        with ThreadPoolExecutor(
                max_workers=MEETING_PROBE_WORKERS) as pool:
            list(pool.map(self._probe_one, peer_ids))

    def _probe_loop(self):
        """Daemon liveness prober (v13.25-fix, round-5 M4): drains
        the announce queue (new arrivals first, oldest first) and,
        every MEETING_PROBE_SWEEP_S, re-probes stored beacons whose
        verdict is stale (never probed, or older than
        MEETING_LIVE_TTL).  Exits when the point stops; never
        raises (a probe failure is a verdict, not an error)."""
        next_sweep = time.monotonic()
        while not self._probe_stop.is_set() \
                and self.server.alive:
            try:
                batch = []
                try:
                    first = self._probe_queue.get(timeout=0.5)
                    batch.append(first)
                except queue.Empty:
                    pass
                while len(batch) < MEETING_PROBE_BATCH:
                    try:
                        batch.append(
                            self._probe_queue.get_nowait())
                    except queue.Empty:
                        break
                with self._lock:
                    for pid in batch:
                        self._probe_queued.discard(pid)
                if batch:
                    self._probe_batch(batch)
                    continue
                now_m = time.monotonic()
                if now_m < next_sweep:
                    continue
                next_sweep = now_m + MEETING_PROBE_SWEEP_S
                with self._lock:
                    if not self.server.alive:
                        break
                    now = now_s()
                    stale = [
                        pid for pid, b in self.beacons.items()
                        if (lambda e: not isinstance(e, dict)
                         or e.get("live") != 1
                         or not _is_int(e.get("live_at"))
                         or now - e["live_at"] > MEETING_LIVE_TTL
                         )(self._beacon_presence.get(pid))]
                    stale.sort(key=lambda pid:
                               self._beacon_first_seen.get(pid, now))
                if stale:
                    self._probe_batch(stale[:MEETING_PROBE_BATCH])
            except _EXPECTED_ERRORS:
                continue

    @property
    def addr(self):
        # v13.29-fix-D (round-9 I, angle 13): same wildcard rule
        # as Phone.addr -- advertise the derived concrete host,
        # never "::" / "0.0.0.0".
        host, port = self.server.addr
        try:
            if ipaddress.ip_address(host).is_unspecified:
                return (self._advertised_host, port)
        except ValueError:
            pass
        return self.server.addr

    def stop(self):
        # v13.25-fix (round-5 M4): end the liveness prober first
        # (it exits within its queue timeout), then the server.
        # The thread is a daemon, so a join timeout can never hang
        # shutdown -- it only bounds the wait.
        self._probe_stop.set()
        self.server.stop()
        _unregister_live_meeting_point(self)
        thread = self._probe_thread
        if thread is not None:
            thread.join(timeout=2)

    def _announce_newcomer(self, msg):
        """M345-fix-M4: cheap newcomer check for the reserved
        announce lane (see _Server._serve / _newcomer_allow).
        True only when msg is an announce of a peer_id this
        point does NOT currently store.  One dict lookup under
        _lock, no signature work -- _handle still verifies the
        beacon before storing anything, so the lane only decides
        which rate bucket the connection is charged to.  Never
        raises."""
        try:
            if not isinstance(msg, dict) \
                    or msg.get("cmd") != "announce":
                return False
            b = msg.get("beacon")
            if not isinstance(b, dict):
                return False
            pid = b.get("peer_id")
            if not isinstance(pid, str):
                return False
            with self._lock:
                return pid not in self.beacons
        except _EXPECTED_ERRORS:
            return False

    def _lookup_lane_open(self):
        """Task-B (reserved lookup lane): True while the lane
        window opened by a newcomer announce is still live (see
        _LOOKUP_LANE_WINDOW_S).  One float compare under _lock,
        no signature work, never raises.  A handler without this
        hook (e.g. a Phone server) never opens the lane."""
        try:
            with self._lock:
                return time.monotonic() < self._lookup_lane_until
        except _EXPECTED_ERRORS:
            return False

    def _handle(self, msg):
        if not self.server.alive:
            return {"error": "down"}
        if not isinstance(msg, dict):
            return {"error": "bad message"}
        cmd = msg.get("cmd")
        if cmd in ("announce", "lookup") \
                and not _proto_ok(msg.get("proto")):
            return {"error": "unsupported protocol version",
                    "proto": PROTOCOL_VERSION}
        if cmd == "announce" and set(msg) == {"cmd", "proto", "beacon"}:
            b = msg["beacon"]
            if not beacon_ok(b, self.addr_mode, self._paired_hosts):
                return {"error": "bad beacon"}
            # v13.29-fix-A (round-10 R9-A12): the payload to persist
            # is built under _lock below, but the SAVE itself runs
            # after the lock is released (see below) -- _save_beacons
            # used to run inside this `with` block and re-verified
            # every stored beacon there (see _save_beacons).
            _save_payload = None
            _rollback = None
            with self._lock:
                if not self.server.alive:
                    return {"error": "down"}
                now = now_s()
                # v13.22-fix-E2 (L12): degraded mode -- the state
                # file (and its backup) were corrupt at restart, so
                # no seq is on record.  A beacon issued BEFORE this
                # restart cannot be proven fresh, so it is refused
                # as stale; only beacons issued AFTER the restart
                # are accepted.  A phone re-announces with a fresh
                # beacon, so legitimate traffic recovers on its next
                # announce.  The mode lasts until a restart loads a
                # good state file: one fresh beacon proves nothing
                # about the seq of any OTHER peer's old beacon.
                # v13.23-fix-E (L12-new): the comparison is STRICT
                # (issued <= loaded_at refused).  The old "<" left
                # a <=1s window: a beacon issued in the very second
                # of the restart was accepted.  Cost: a legitimate
                # beacon minted in the exact restart second is
                # refused once and recovers on its next announce.
                if self._beacons_degraded \
                        and self._beacons_loaded_at is not None \
                        and (not _is_int(b.get("issued"))
                             or b["issued"] <= self._beacons_loaded_at):
                    # candidate6 (H5): a re-announce whose seq
                    # beats the loaded anchor is provably newer
                    # than the rollback table, not a replay --
                    # it recovers service immediately.
                    _anchor = self.beacons.get(b.get("peer_id"))
                    if not (isinstance(_anchor, dict)
                            and _is_int(b.get("seq"))
                            and _is_int(_anchor.get("seq"))
                            and b["seq"] > _anchor["seq"]):
                        return {"error": "stale beacon"}
                self.beacons = {k: v for k, v in self.beacons.items()
                                if isinstance(v, dict)
                                and _is_int(v.get("expiry"))
                                and v["expiry"] >= now}
                self._prune_first_seen()
                old = self.beacons.get(b["peer_id"])
                if old and (old["seq"] > b["seq"]
                            or (old["seq"] == b["seq"] and old != b)):
                    return {"error": "stale beacon"}
                # M345-fix-M4: an identical re-announce is a no-op.
                # The probe flood re-sends the same 512 beacons, so
                # every flood announce rebuilt the whole table and
                # its persist payload (~17ms under _lock) for zero
                # state change, queueing honest announces behind
                # it.  A byte-identical stored beacon in its
                # current time bucket carries no new information
                # (same seq, same address, same bucket), so reply
                # ok at once with no rebuild, no payload, no save.
                # A re-announce in a NEW bucket falls through to
                # the normal path so continuity is still recorded.
                if old is not None and old == b:
                    _entry = self._beacon_presence.get(b["peer_id"])
                    _bucket = now // MEETING_PIN_BUCKET
                    if isinstance(_entry, dict) \
                            and _bucket in (_entry.get("buckets")
                                           or []):
                        return {"ok": True, "proto": PROTOCOL_VERSION}
                # v13.27-fix-A: True only when this announce is
                # admitted by evicting another beacon (set in the
                # quota/full-point branches below); a re-announce
                # updates in place and never earns a seat shield.
                admitted_by_eviction = False
                # candidate7 (attack J13): snapshot this peer's
                # prior entry so a failed persist can roll the
                # announce back instead of serving it from
                # memory while acking failure.
                _rollback = {
                    "old": _snapshot(old) if old else None,
                    "first_seen": self._beacon_first_seen.get(
                        b["peer_id"]),
                    "presence": copy.deepcopy(
                        self._beacon_presence.get(b["peer_id"])),
                    "anchor": b["peer_id"] in getattr(
                        self, "_degraded_anchor_ids", set()),
                    "victim": None}
                if old is None:
                    # fix-prep angle 26, reconciled with the M9
                    # newcomer promise: freeze a burst that
                    # captures an EMPTY (role, region) group
                    # after 300 new peer_ids inside the window.
                    # A burst into an already-established group
                    # is not frozen: the seniority core/pin and
                    # ordered eviction already protect the
                    # established members, and freezing there
                    # locked out every later newcomer (the
                    # 1025-flood gate family).  Admission by
                    # eviction (group at quota) is likewise
                    # never frozen.  Updates bypass (old).
                    _mono = time.monotonic()
                    _gkey = (b.get("role") or "peer",
                             _region_key(b["region"]))
                    _adm = [t for t in
                            self._newcomer_admissions.get(_gkey, [])
                            if _mono - t < MEETING_NEWCOMER_WINDOW_S]
                    self._newcomer_admissions[_gkey] = _adm
                    if not _adm:
                        self._newcomer_burst_base[_gkey] = sum(
                            1 for v in self.beacons.values()
                            if (v.get("role") or "peer") == _gkey[0]
                            and _region_key(v.get("region")) == _gkey[1])
                    _base = self._newcomer_burst_base.get(_gkey, 0)
                    _group_n = sum(
                        1 for v in self.beacons.values()
                        if (v.get("role") or "peer") == _gkey[0]
                        and _region_key(v.get("region")) == _gkey[1])
                    # 2026-12-25 decision A, freeze-span repair:
                    # once the burst cap has triggered a freeze,
                    # the freeze is honoured for its whole span
                    # even after the admission list ages out of
                    # the 60s window and _base is recomputed from
                    # the now-populated group.  The old gate
                    # (_base == 0) silently lifted the freeze at
                    # that moment, so a slow/second flood round
                    # admitted dead Sybils past the 300 cap
                    # (m9b round 2: ok=325 isolated, 733 under
                    # parallel load).  Triggering still needs
                    # _base == 0 (an established group is never
                    # newly frozen) and admission by eviction
                    # (group at quota) is still never frozen.
                    _frozen = self._newcomer_frozen_until.get(
                        _gkey, 0.0) > _mono
                    _over = _base == 0 and len(_adm) >= \
                        MEETING_NEWCOMER_FREEZE_AT
                    if _group_n < MAX_MEETING_ROLE_SHARE:
                        if _frozen or _over:
                            # Liveness lane above the cap: a
                            # newcomer that proves right now,
                            # by signed challenge at its
                            # advertised address, that a live
                            # key-holder is there is admitted
                            # even during a freeze -- an
                            # attacker-triggered freeze must
                            # not lock out the genuine live
                            # endpoint (m9b/m4 shape).  Dead
                            # newcomers stay refused (angle
                            # 26: next 5 refused 5/5).
                            if not self._probe_beacon(b):
                                if _over and not _frozen:
                                    self._newcomer_frozen_until[
                                        _gkey] = (
                                        _mono
                                        + MEETING_NEWCOMER_FREEZE_S)
                                return {"error": "group frozen"}
                    # v13.22-fixC (round-3 M9) + v13.23-fixC
                    # (round-4 M9-new/M9(b)) + v13.25-fix (round-5
                    # M4): role quota + ordered eviction. One (role,
                    # region) group may hold at most
                    # MAX_MEETING_ROLE_SHARE beacons (half the
                    # point): a Sybil flood in a single role can no
                    # longer fill the whole point. When the incoming
                    # beacon's group is at quota, the victim is
                    # chosen by _eviction_key -- proven-dead first,
                    # then never-probed, then proven-live; most
                    # continuity, then newest (v13.26-fix, round-6
                    # D3b: a re-announcing live flood must die
                    # before a single-announce live endpoint) --
                    # never one of the
                    # group's PINNED beacons, the
                    # MAX_MEETING_PINNED_PER_GROUP longest-established
                    # VESTED beacons of the role (e.g. the
                    # restaurants that announced first AND kept
                    # re-announcing AND answer probes): they cannot
                    # be churned out by a same-role flood arriving
                    # later, and a newcomer always gets in by
                    # displacing a flood beacon. The quota is
                    # enforced even while the point has free slots,
                    # or a flood could fill the point before any
                    # eviction was needed.
                    # The pin is decided by the point's own
                    # first-seen (arrival) time (_pin_key), NEVER by
                    # the beacon's self-asserted `issued`: a
                    # backdated `issued` used to steal the pin
                    # outright (round-4 M9-new -- a beacon with
                    # issued=now-3500 became "oldest" and the legit
                    # restaurant was evicted instead). The round-3
                    # pin protected only the single oldest beacon;
                    # the other established beacons of the same role
                    # churned away under a sustained flood (round-4
                    # M9(b)), so the pin now covers the oldest
                    # MAX_MEETING_PINNED_PER_GROUP. v13.25-fix
                    # (round-5 M4): arrival order alone no longer
                    # vests a pin -- a flood that announces BEFORE
                    # the legit endpoints used to occupy the pin
                    # slots itself, and the genuine restaurant
                    # survived 0/3 rounds. A pin now needs
                    # continuity + liveness (see _pin_eligible), and
                    # an empty slot stays empty. A flood spanning
                    # every role can still fill the point -- but then
                    # every role still gets in by churning its own
                    # group, and a legit phone that re-announces
                    # re-enters (its own peer_id updates in place,
                    # never evicts, and keeps its first-seen
                    # seniority). v13.28-fix-B (round-8 R8-M1..M5):
                    # the victim is chosen by _choose_evictim --
                    # the seniority core is never evicted in any
                    # fallback, a beacon that won its seat by
                    # displacing another holds a seat shield that
                    # ends by MEETING_SHIELD_TTL or after
                    # _shield_max_evictions() subsequent evictions
                    # (never spent by another member's eviction),
                    # and every newcomer sheds by one tenure order
                    # (_tenure_eviction_key: liveness tiers, then
                    # NEWEST first_seen first).  When no member
                    # may be evicted the newcomer is refused
                    # ({"error": "group full"}) instead of killing
                    # a protected member.  The v13.26 inversion
                    # moved the victim class instead of closing it
                    # (a later restaurant became the live minimum);
                    # no order on (liveness, buckets, first-seen)
                    # alone can close the mirror, so the choice now
                    # also uses point-observed history.
                    role = b.get("role") or "peer"
                    group = [v for v in self.beacons.values()
                             if (v.get("role") or "peer") == role
                             and _region_key(v.get("region"))
                             == _region_key(b["region"])]
                    if len(group) >= MAX_MEETING_ROLE_SHARE:
                        eligible = [v for v in group
                                    if self._pin_eligible(v, now)]
                        pinned = sorted(
                            eligible,
                            key=lambda v: self._pin_key(v, now)
                            )[:MAX_MEETING_PINNED_PER_GROUP]
                        pinned_ids = {v["peer_id"] for v in pinned}
                        pool = [v for v in group
                                if v["peer_id"] not in pinned_ids]
                        # v13.28-fix-B (round-8 R8-M1..M5): the victim
                        # is chosen by _choose_evictim -- the seniority
                        # core is never the victim in any fallback, a
                        # shielded beacon is never the victim while its
                        # shield holds (shields end by TTL or after
                        # _shield_max_evictions() subsequent evictions,
                        # never by another member's eviction), and
                        # every newcomer -- fresh or returning -- sheds
                        # by _tenure_eviction_key (liveness tiers,
                        # then NEWEST first_seen first; bucket counts
                        # no longer order victims).  The pin exclusion
                        # above is unchanged.  When _choose_evictim
                        # returns None (no evictable member: every
                        # non-core member is shielded), the newcomer
                        # is REFUSED with {"error": "group full"}
                        # instead of killing a protected member --
                        # a shield clog fails closed (R8-M3).
                        victim = self._choose_evictim(
                            pool, b["peer_id"],
                            self._seniority_ids(group, now), now)
                        if victim is None:
                            return {"error": "group full"}
                        if _rollback is not None:
                            _rollback["victim"] = (
                                victim["peer_id"],
                                _snapshot(victim),
                                self._beacon_first_seen.get(
                                    victim["peer_id"]),
                                copy.deepcopy(
                                    self._beacon_presence.get(
                                        victim["peer_id"])))
                        self.beacons.pop(victim["peer_id"], None)
                        self._beacon_first_seen.pop(
                            victim["peer_id"], None)
                        self._beacon_presence.pop(
                            victim["peer_id"], None)
                        self._record_evicted(victim["peer_id"])
                        # v13.28-fix-B2: count this admission by
                        # eviction before the newcomer's shield is
                        # granted below, so its grant number is the
                        # new count and its eviction age starts at 0.
                        self._evict_seq += 1
                        admitted_by_eviction = True
                    elif len(self.beacons) >= MAX_MEETING_BEACONS:
                        # FIX 3 (v13.20, attack round 1 vuln 3): full
                        # must not let a Sybil flood evict a legit
                        # long-lived beacon. Eviction prefers
                        # "peer"-role beacons (the floodable role:
                        # peers are disposable relays, restaurants/
                        # customers/drivers/admins are the scarce
                        # named endpoints a lookup must keep
                        # finding). A non-peer beacon is evicted only
                        # when no peer beacon is left to evict. Role
                        # order outranks region here on purpose: a
                        # peer in another region is still cheaper to
                        # lose than the restaurant in this region.
                        # Beacons with no recorded role (e.g.
                        # legacy/test fixtures) count as peers, so
                        # they stay evictable. Within one tier the
                        # victim is chosen by _eviction_key
                        # (v13.25-fix, round-5 M4): proven-dead
                        # first, then never-probed, then proven-live
                        # -- the old RANDOM victim (v13.22-fixC) let
                        # a flood evict the legit endpoint with
                        # probability 1/pool per announce. A legit
                        # phone that re-announces still re-enters
                        # (its own peer_id updates in place, never
                        # evicts).
                        def _evictable(v):
                            return v.get("role") in (None, "peer")

                        same = [v for v in self.beacons.values()
                                if _region_key(v.get("region"))
                                == _region_key(b["region"])]
                        all_beacons = list(self.beacons.values())
                        victim = None
                        seniority_ids = self._seniority_ids(
                            group, now)
                        for pool in ([v for v in same if _evictable(v)],
                                     [v for v in all_beacons
                                      if _evictable(v)],
                                     same,
                                     all_beacons):
                            if pool:
                                # v13.28-fix-B: same victim choice
                                # as the group-quota branch
                                # (seniority core, seat shield,
                                # tenure order -- see
                                # _choose_evictim); only the tier
                                # preference (peers before named
                                # endpoints) is unchanged from
                                # FIX 3.  A pool that yields no
                                # evictable member is skipped, not
                                # forced: _choose_evictim returns
                                # None instead of killing a
                                # protected member.
                                victim = self._choose_evictim(
                                    pool, b["peer_id"],
                                    seniority_ids, now)
                                if victim is not None:
                                    break
                        if victim is None:
                            # v13.28-fix-B: every tier is
                            # protected (core/shielded) -- refuse
                            # the newcomer instead of killing a
                            # protected member (R8-M3).
                            return {"error": "group full"}
                        if _rollback is not None:
                            _rollback["victim"] = (
                                victim["peer_id"],
                                _snapshot(victim),
                                self._beacon_first_seen.get(
                                    victim["peer_id"]),
                                copy.deepcopy(
                                    self._beacon_presence.get(
                                        victim["peer_id"])))
                        self.beacons.pop(victim["peer_id"], None)
                        self._beacon_first_seen.pop(
                            victim["peer_id"], None)
                        self._beacon_presence.pop(
                            victim["peer_id"], None)
                        self._record_evicted(victim["peer_id"])
                        # v13.28-fix-B2: as in the group-quota
                        # branch above -- count the eviction so
                        # the newcomer's shield age starts at 0.
                        self._evict_seq += 1
                        admitted_by_eviction = True
                # First sight of this peer_id at this point: record
                # the arrival time for the pin.  A re-announce keeps
                # the original seniority (setdefault), so a legit
                # phone that re-announces does not lose its pin.
                self._beacon_first_seen.setdefault(b["peer_id"], now)
                # v13.25-fix (round-5 M4): record this announce's
                # time bucket for the pin-continuity count, and
                # queue the beacon for a liveness probe when its
                # verdict is unknown or stale.  A re-announce that
                # moves the beacon to a NEW address invalidates
                # the old verdict (the old address may be dead
                # while the new one is live, or the reverse), so
                # the verdict resets to unknown and a fresh probe
                # is queued at once.
                entry = self._presence_entry(b["peer_id"], now)
                bucket = now // MEETING_PIN_BUCKET
                if bucket not in entry["buckets"]:
                    entry["buckets"].append(bucket)
                    entry["buckets"] = sorted(set(
                        entry["buckets"]))[:MEETING_PIN_MIN_ANNOUNCES]
                if old is not None and tuple(old.get("addr") or ()) \
                        != tuple(b.get("addr") or ()):
                    entry["live"] = -1
                    entry["live_at"] = 0
                if entry["live"] != 1 \
                        or not _is_int(entry.get("live_at")) \
                        or now - entry["live_at"] > MEETING_LIVE_TTL:
                    self._enqueue_probe(b["peer_id"])
                self.beacons[b["peer_id"]] = _snapshot(b)
                # candidate7 (J2): re-announce above the anchor
                # recovers this peer; it may persist again.
                if old is not None and _is_int(b.get("seq")) \
                        and _is_int(old.get("seq")) \
                        and b["seq"] > old["seq"]:
                    self._degraded_anchor_ids.discard(b["peer_id"])
                # Task-B (reserved lookup lane): a first-time
                # announce opens the lookup lane window (see
                # _LOOKUP_LANE_WINDOW_S).  `old is None` means this
                # peer_id was not stored: a re-announce never
                # re-opens it, so the sustained re-announce flood
                # cannot keep the lane open by itself.  The window
                # is set here, under the lock, at store time -- the
                # announce may still be refused below on a failed
                # persist, which only leaves a window open for
                # lookups, bounded by the lane's own buckets.
                if old is None:
                    _gkey = (b.get("role") or "peer",
                             _region_key(b["region"]))
                    self._newcomer_admissions.setdefault(
                        _gkey, []).append(time.monotonic())
                    self._lookup_lane_until = (time.monotonic()
                                               + _LOOKUP_LANE_WINDOW_S)
                # Build the persist payload here (pure, under the
                # lock, so it is exactly this announce's table)
                # and save it AFTER the lock is released: the
                # file IO (backup + write + fsync) must never
                # hold the point lock, or one announce blocks
                # every lookup for its whole duration (see
                # _save_beacons).  The announce still replies ok
                # only after the save lands, so durability is
                # unchanged -- only the lock scope moved.
                _save_payload = self._beacon_state_payload()
                if admitted_by_eviction:
                    # v13.28-fix-B: this beacon won its seat by
                    # displacing another beacon while the group was
                    # full, so it holds a seat shield dated now
                    # (see _grant_shield / _shielded).  The shield
                    # protects only this beacon and ends by
                    # MEETING_SHIELD_TTL or after
                    # _shield_max_evictions() subsequent evictions
                    # -- no other member's eviction spends it.
                    self._grant_shield(b["peer_id"], now)
            if _save_payload is not None:
                # v13.30-fix-D (round-11 M7): an announce is
                # acked ONLY when its beacon actually landed on
                # disk -- a failed persist is refused so the
                # client retries, instead of acking a beacon a
                # crash would lose.
                # v13.31-fix (round-12): _save_beacons returns
                # True when the point has no state_path (nothing
                # to persist), so only a real failed write on a
                # point WITH a state_path refuses here.
                if not self._save_beacons(_save_payload):
                    # candidate7 (J13): ack and service agree --
                    # roll this announce back (unless a newer
                    # announce already superseded it).
                    if _rollback is not None:
                        with self._lock:
                            _cur = self.beacons.get(b["peer_id"])
                            if _cur == b:
                                if _rollback["old"] is None:
                                    self.beacons.pop(
                                        b["peer_id"], None)
                                    self._beacon_first_seen.pop(
                                        b["peer_id"], None)
                                    self._beacon_presence.pop(
                                        b["peer_id"], None)
                                else:
                                    self.beacons[b["peer_id"]] = \
                                        _rollback["old"]
                                    if _rollback["first_seen"] \
                                            is not None:
                                        self._beacon_first_seen[
                                            b["peer_id"]] = \
                                            _rollback["first_seen"]
                                    if _rollback["presence"] \
                                            is not None:
                                        self._beacon_presence[
                                            b["peer_id"]] = \
                                            _rollback["presence"]
                                if _rollback["anchor"]:
                                    self._degraded_anchor_ids.add(
                                        b["peer_id"])
                                _vic = _rollback["victim"]
                                if _vic and _vic[0] \
                                        not in self.beacons:
                                    self.beacons[_vic[0]] = _vic[1]
                                    if _vic[2] is not None:
                                        self._beacon_first_seen[
                                            _vic[0]] = _vic[2]
                                    if _vic[3] is not None:
                                        self._beacon_presence[
                                            _vic[0]] = _vic[3]
                    return {"error": "state save failed"}
            return {"ok": True, "proto": PROTOCOL_VERSION}
        if cmd == "lookup" and set(msg) == {"cmd", "proto", "region"}:
            if not _region_ok(msg["region"]):
                return {"error": "bad region"}
            with self._lock:
                if not self.server.alive:
                    return {"error": "down"}
                # retention: expired beacons are dropped on lookup
                # too, not only on the next announce
                self.beacons = {k: v for k, v in self.beacons.items()
                                if isinstance(v, dict)
                                and _is_int(v.get("expiry"))
                                and v["expiry"] >= now_s()}
                self._prune_first_seen()
                found = [b for b in self.beacons.values()
                         if isinstance(b, dict)
                         and _region_key(b.get("region"))
                         == _region_key(msg["region"])
                         and _is_int(b.get("expiry"))
                         and b["expiry"] >= now_s()
                         # candidate6 (H5/H6): degraded anchors
                         # are never served (see _load_beacons)
                         and not (self._beacons_degraded
                                  and self._beacons_loaded_at
                                  is not None
                                  and (not _is_int(b.get("issued"))
                                       or b["issued"]
                                       <= self._beacons_loaded_at))]
                if len(found) > MAX_BEACONS:
                    # v13.29-fix-B (round-10, attack-9 angle 2):
                    # the window is NO LONGER a shared deterministic
                    # rotation.  A fixed step (+64 per lookup) let
                    # an attacker calibrate the phase with 2-7
                    # lookups and force the NEXT (honest) lookup
                    # into a miss window while the restaurant was
                    # still in the table (5/5 honest misses, live).
                    # Now every lookup draws a fresh window nobody
                    # can predict from earlier lookups: the most
                    # senior members are always visible (seniority
                    # is point-observed and cannot be shortened by
                    # re-announcing -- a later arrival can never
                    # outrank them), and the rest of the window is
                    # a fresh SystemRandom sample of the remaining
                    # beacons.  A late member is found with
                    # p ~ (128-A)/(N-A) per lookup and repeated
                    # lookups converge on it; a flood announced
                    # first still cannot crowd anyone out
                    # permanently, because no window is ever
                    # repeated by phase.  A beacon with no recorded
                    # first-seen time counts as newest (same rule
                    # as _tenure_eviction_key).
                    _now = now_s()
                    senior = sorted(
                        found,
                        key=lambda b: self._beacon_first_seen.get(
                            b["peer_id"], _now))[:LOOKUP_SENIOR_ANCHOR]
                    senior_ids = {b["peer_id"] for b in senior}
                    # M345-fix-M4: named-role beacons (restaurants /
                    # customers / drivers / admins) are the scarce
                    # endpoints a lookup must keep finding, so they
                    # are always in the window -- by seniority, up
                    # to LOOKUP_NAMED_CAP -- instead of competing
                    # with 512 peers for a random sample (a late
                    # restaurant had p ~ 120/505 per lookup).  A
                    # flood of fake named-role beacons can still
                    # occupy the cap, but only its oldest 32, and
                    # only ahead of peers -- never ahead of a
                    # senior named endpoint.
                    named = sorted(
                        (b for b in found
                         if (b.get("role") or "peer") != "peer"
                         and b["peer_id"] not in senior_ids),
                        key=lambda b: self._beacon_first_seen.get(
                            b["peer_id"], _now))[:LOOKUP_NAMED_CAP]
                    named_ids = {b["peer_id"] for b in named}
                    rest_pool = [b for b in found
                                 if b["peer_id"] not in senior_ids
                                 and b["peer_id"] not in named_ids]
                    take = MAX_BEACONS - len(senior) - len(named)
                    sample = secrets.SystemRandom().sample(
                        rest_pool, min(take, len(rest_pool))) \
                        if take > 0 and rest_pool else []
                    found = senior + named + sample
            return {"proto": PROTOCOL_VERSION,
                    "beacons": [_snapshot(b)
                                for b in found[:MAX_BEACONS]]}
        return {"error": "unknown cmd"}


# ------------------------------------------------------------------ phone ----
def _tombstone_mac(key, gen, digest, seen, max_seen, outbox,
                   seen_epoch=0, seen_count=0, seen_tail=""):
    # candidate7 (attack J20): the seen-journal anchor
    # (epoch, line count, tail MAC) rides in the tombstone so
    # a prefix-truncated journal is detected, not forgotten.
    if seen_epoch or seen_count or seen_tail:
        return hmac.new(
            _subkey(key.priv, "tombstone-v2"),
            ("3mac-tombstone-v2|%d %s %d %d %d %d %d %s"
             % (gen, digest, seen, max_seen, outbox,
                seen_epoch, seen_count, seen_tail)).encode(),
            hashlib.sha256).hexdigest()
    return hmac.new(
        _subkey(key.priv, "tombstone-v1"),
        ("3mac-tombstone-v1|%d %s %d %d %d"
         % (gen, digest, seen, max_seen, outbox)).encode(),
        hashlib.sha256).hexdigest()


def _parse_tombstone_raw(raw, key, allow_legacy=False):
    """Parse the dual-slot anti-rollback tombstone in the .lock file.

    Returns None (no record yet: lock created, nothing saved),
    (generation, state_hash, seen_anchored, max_seen_ts,
    outbox_anchored), a torn hint (generation, "", False, 0, False)
    when only a crash-torn legacy record remains, or the closed
    sentinel (2**53, "", True, 0, True) for unreadable/conflicting
    records.  Each 256-byte slot is written in place over the older
    slot, never truncated, so a crash mid-write tears only the new
    slot and the previous valid slot still anchors rollback checks.
    New records are MACed under a domain-separated subkey; a legacy
    two-field record is accepted only inside an explicitly opened
    legacy-migration window (allow_legacy) when no MACed slot exists;
    outside the window it is unauthenticated and ignored, so a forged
    state cannot pair itself with a matching unsigned tombstone."""
    closed = (2 ** 53, "", True, 0, True, 0, 0, "")
    if not raw.strip(b"\x00 \t\r\n"):
        return (0, "", False, 0, False, 0, 0, "")
    slots = [raw[i:i + TOMBSTONE_SLOT_BYTES]
             for i in range(0, len(raw), TOMBSTONE_SLOT_BYTES)]
    if len(slots) > 2 and any(
            chunk.strip(b"\x00 \t\r\n") for chunk in slots[2:]):
        return closed
    valid, hint, structured_foreign = [], None, False
    for idx, chunk in enumerate(slots[:2]):
        text = chunk.strip(b"\x00 \t\r\n").decode("utf-8", "replace")
        if not text:
            continue
        fields = text.split()
        # candidate4 (attack E2): a COMPLETE record whose MAC does not
        # verify under this key is a foreign/forged tombstone, not a
        # crash-torn hint.  candidate3 took its generation as a hint
        # and, the hash being empty, let a gen1 state roll back clean
        # beside another phone's .lock.  Only genuinely torn bytes
        # (no complete record shape) may still hint, preserving the
        # torn-slot recovery the dual-slot design exists for.
        _structured = (
            len(fields) in (6, 9) and fields[0].isascii()
            and fields[0].isdigit() and len(fields[0]) <= 16
            and _is_hex(fields[1], 64) and fields[2] in ("0", "1")
            and fields[3].isascii() and fields[3].isdigit()
            and len(fields[3]) <= 16 and fields[4] in ("0", "1")
            and _is_hex(fields[-1], 64)
            and (len(fields) == 6 or (
                fields[5].isdigit() and fields[6].isdigit()
                and (fields[7] == "-" or _is_hex(fields[7], 64))))) or (
            len(fields) == 2 and fields[0].isascii()
            and fields[0].isdigit() and len(fields[0]) <= 16
            and _is_hex(fields[1], 64) and not allow_legacy)
        if fields and fields[0].isascii() and fields[0].isdigit() \
                and len(fields[0]) <= 16 and not _structured:
            hint = int(fields[0])
        try:
            if len(fields) == 2:
                if not allow_legacy:
                    if _structured:
                        structured_foreign = True
                    continue   # unsigned legacy record: migration only
                gen, digest = int(fields[0]), fields[1]
                if not _is_int(gen, 0, 2 ** 53) \
                        or not _is_hex(digest, 64):
                    continue
                valid.append((gen, digest, False, 0, False, idx,
                              False, 0, 0, ""))
            elif len(fields) in (6, 9):
                gen, digest = int(fields[0]), fields[1]
                seen, max_seen, outbox = (int(fields[2]),
                                          int(fields[3]),
                                          int(fields[4]))
                if len(fields) == 9:
                    seen_epoch, seen_count = int(fields[5]), \
                        int(fields[6])
                    seen_tail = "" if fields[7] == "-" else fields[7]
                else:
                    seen_epoch, seen_count, seen_tail = 0, 0, ""
                if not _is_int(gen, 0, 2 ** 53) \
                        or not _is_hex(digest, 64) \
                        or seen not in (0, 1) or outbox not in (0, 1) \
                        or not _is_int(max_seen, 0, 2 ** 53) \
                        or not _is_int(seen_epoch, 0, 2 ** 53) \
                        or not _is_int(seen_count, 0, 2 ** 53) \
                        or (seen_tail and not _is_hex(seen_tail, 64)) \
                        or not _is_hex(fields[-1], 64) \
                        or not hmac.compare_digest(
                            fields[-1], _tombstone_mac(
                                key, gen, digest, seen, max_seen,
                                outbox, seen_epoch, seen_count,
                                seen_tail)):
                    if _structured:
                        structured_foreign = True
                    continue
                # v13.26-fix (D11b): the max_seen bound used to be
                # now_s() + CLOCK_SKEW.  A tombstone slot written
                # under a transient forward clock jump (+900s)
                # carries a future max_seen, so at real time BOTH
                # slots failed this check, the parse fell back to a
                # torn hint (the OLD generation), and _load_state
                # then raised "state vs torn tombstone" -- 2 poisoned
                # commits bricked the restaurant even after the
                # .seen / max_seen_ts / accept-ts quarantines.  The
                # slot is MACed, so a future max_seen proves a local
                # clock jump, not tampering; the value is clamped
                # in the return below (same quarantine as the state
                # file's max_seen_ts), so it can no longer push the
                # high-water mark forward.
                valid.append((gen, digest, bool(seen), max_seen,
                              bool(outbox), idx, True,
                              seen_epoch, seen_count, seen_tail))
        except (ValueError, OverflowError):
            continue
    if not valid:
        if structured_foreign:
            return closed   # foreign/forged record: fail closed (E2)
        # Only torn/garbage bytes remain.  A readable generation
        # hint lets the loader accept exactly that generation with
        # a verified state MAC (crash during a legacy tombstone
        # write); anything else fails closed.
        if hint is not None and hint <= 2 ** 53:
            return (hint, "", False, 0, False, 0, 0, "")
        return closed
    maced = [v for v in valid if v[6]]
    pool = maced or valid
    best_gen = max(v[0] for v in pool)
    best = [v for v in pool if v[0] == best_gen]
    if len({v[1] for v in best}) > 1:
        return closed          # same generation, conflicting hashes
    gen, digest = best[0][0], best[0][1]
    _anchor = max(pool, key=lambda v: (v[7], v[8], bool(v[9])))
    return (gen, digest, any(v[2] for v in pool if v[0] == gen),
            # v13.26-fix (D11b): clamp the returned clock anchor
            # (see the max_seen note above) -- a future value
            # proves a local clock jump, not tampering.
            min(max(v[3] for v in pool), now_s() + CLOCK_SKEW),
            any(v[4] for v in pool),
            _anchor[7], _anchor[8], _anchor[9])


class Phone:
    """Simulated phone. peer_id is the key fingerprint, never a claim."""

    def __init__(self, label, role, outbox_path=None, state_path=None,
                 key=None, require_peer_diversity=False,
                 addr_mode="simulation", legacy_migration=False,
                 legacy_migration_until=None, require_quote=False,
                 bind_host=None, paired_addrs=None):
        if not _is_str(label, 1, 64) or role not in ROLES:
            raise ValueError("bad label/role")
        if key is not None and not isinstance(key, KeyPair):
            raise ValueError("bad key")
        if addr_mode not in ADDR_MODES:
            raise ValueError("bad addr_mode")
        for flag in (require_peer_diversity, legacy_migration,
                     require_quote):
            if type(flag) is not bool:
                raise ValueError("flags must be bool")
        if legacy_migration_until is not None and not _is_int(
                legacy_migration_until, 0, 2 ** 53):
            raise ValueError("bad legacy_migration_until")
        if legacy_migration and legacy_migration_until is not None \
                and legacy_migration_until > now_s() + LEGACY_MAX_WINDOW:
            raise ValueError(
                "legacy window too long (max 7 days)")
        for path in (outbox_path, state_path):
            if path is not None and (not _is_str(path, 1, 4096)
                                     or "\x00" in path):
                raise ValueError("bad path")
        # Durable path aliasing is a lock-order / corruption hazard:
        # file-lock rank is derived from the filename suffix, so an
        # outbox named *.seen/*.quarantine/*.lock would invert the
        # canonical lock order at runtime (RuntimeError escaping
        # confirm's never-raises contract), and any collision among
        # state/outbox and their derived files (.lock/.seen/
        # .quarantine) would let one subsystem append into another's
        # file.  Reject all of it up front, on canonical paths.
        for path in (outbox_path,):
            if path and path.endswith(
                    (".seen", ".quarantine", ".lock", ".restore")):
                raise ValueError("outbox_path uses a reserved suffix")
        _durable = []
        if state_path:
            # v13.21-fix11: state_path + ".restore" is the restore
            # journal: an outbox aliased onto it bricked the phone
            # forever (_load_state treats its existence as
            # "restore in progress"). Listing it here makes any
            # such aliasing fail at construction, like .lock/.seen.
            _durable += [state_path, state_path + ".lock",
                         state_path + ".seen", state_path + ".restore"]
        if outbox_path:
            _durable += [outbox_path, outbox_path + ".quarantine"]
        _canon = [os.path.realpath(p) for p in _durable]
        if len(set(_canon)) != len(_canon):
            raise ValueError(
                "state/outbox paths and derived files must differ")
        self.addr_mode = addr_mode
        # v13.21-fix2: bind + pairing for production mode (see
        # _valid_addr): bind_host may be an explicit LAN IP or
        # "auto"; paired_addrs names the local hosts this phone
        # was explicitly paired with on the LAN.
        self.bind_host = bind_host or "127.0.0.1"
        self._paired_hosts = _normalize_paired_addrs(paired_addrs)
        # Legacy-migration window: CLOSED by default.  Open it
        # explicitly (legacy_migration=True) only while draining
        # pre-v13.7 state MACs / order nonces / v3 blobs; every
        # legacy acceptance below is gated on this flag, and new
        # writes are always current-format regardless.
        # A migration window must have a deadline: legacy_migration
        # with legacy_migration_until in the past is closed, so old
        # derivations cannot stay exercisable forever by inertia.
        self._legacy_migration = bool(legacy_migration)
        self.legacy_migration_until = legacy_migration_until
        # v13.21-fix6: anchor for the open-ended form -- a window
        # opened without an explicit until closes 7 days after the
        # phone was constructed, never "forever".
        self._legacy_opened_at = now_s()
        self.require_peer_diversity = bool(require_peer_diversity)
        # Money fail-closed: production always requires a live
        # restaurant-signed quote; simulation may opt in explicitly.
        # Without it prices are customer-asserted (simulation only).
        self.require_quote = bool(require_quote) \
            or addr_mode == "production"
        self.label = label
        self.role = role
        self.key = key or KeyPair()
        self.peer_id = self.key.key_id
        self.stored = {}
        self.accepted = {}         # nonce -> {accept, hash, order_id}
        # v13.23-fixB (round-4 D-H1/N-B1, N-B3, D-M1): permanent
        # executed-identity index -- digest -> accept ts, insertion
        # ordered (see _executed_record).  It must outlive BOTH the
        # 7-day age prune of `accepted` AND the 256-order retention
        # trim of orders_received, so it is never pruned by age or
        # by retention.
        # v13.26-fixC (round-6 D4): the index itself is NO LONGER
        # stored in the state file and NO LONGER FIFO-capped (the
        # 1M cap bricked the restaurant -- see MAX_EXECUTED_INDEX).
        # The durable home is the packed append-only sidecar
        # (state_path + ".executed"); the state file carries only
        # a bounded tail + count + sidecar hash/count (see
        # _flush_executed_sidecar / _load_executed_sidecar).  The
        # in-memory dict is still the lookup structure; it now
        # grows without a cap (one entry per lifetime execution),
        # and _executed_record never evicts.
        self._executed = {}
        # v13.26-fixC (round-6 D4): sidecar bookkeeping.  The
        # running hash/count describe the sidecar bytes as of the
        # last flush (None/0 until the first flush creates it);
        # _executed_pending holds (digest, ts) pairs recorded
        # since the last flush, in tail order; _executed_sidecar_
        # rebuild forces a full sidecar rewrite on the next save
        # (legacy migration); _executed_sidecar_complete_len is
        # the byte length of the complete records seen at load, so
        # a torn trailing append is truncated before new appends.
        self._executed_sidecar_sha = None
        self._executed_sidecar_records = 0
        self._executed_sidecar_hasher = hashlib.sha256()
        self._executed_pending = []
        self._executed_sidecar_rebuild = False
        self._executed_sidecar_complete_len = 0
        # v13.27-fix (D, round-8 R7-I3): True iff this process
        # healed its sidecar by trimming unanchored records on
        # load (see _try_trim_unanchored_sidecar) -- observability
        # for the operator, never a correctness input.
        self._executed_sidecar_trimmed = False
        # v13.28-fix-D (R8-I3): how many sidecar records had an
        # impossible ts clamped at load (see _load_executed_union)
        # -- observability for the operator, never a correctness
        # input.
        self._executed_ts_repaired = 0
        self._consumed_quotes = {}  # quote_id -> expiry (single-use)
        self.orders_received = []
        self._orders_customer = []  # parallel to orders_received
        self.known = {}
        # candidate6 (attack H1): pin durable paths absolute at
        # construction (see MeetingPoint).
        self.outbox_path = os.path.abspath(outbox_path) \
            if outbox_path else outbox_path
        self.state_path = os.path.abspath(state_path) \
            if state_path else state_path
        # candidate8 (attack K14): reverse alias of J9 -- a
        # phone pointed at a meeting point's state_path (live
        # point, or a beacon-shaped file) keeps its own .phone
        # sidecar instead of writing over / loading beacon
        # state as phone state.  Both identities survive.
        if self.state_path and _live_meeting_point_owns(
                self.state_path):
            self.state_path = self.state_path + ".phone"
        elif self.state_path and os.path.lexists(self.state_path):
            try:
                _existing = _strict_json(_read_bounded(
                    self.state_path, MAX_STATE_BYTES))
            except _EXPECTED_ERRORS:
                _existing = None
            if isinstance(_existing, dict) \
                    and "beacons" in _existing \
                    and "accepted" not in _existing \
                    and "executed" not in _existing \
                    and "generation" not in _existing:
                self.state_path = self.state_path + ".phone"
        self._beacon_seq = 0
        # v13.23-fixC (round-4 M8(a)) + v13.25-fix (round-5 L8):
        # rotation cursor for the unknown-peer window in discover
        # (see there).  A fixed first-128 slice let a multi-point
        # flood of >128 forged peer_ids hide an unknown genuine
        # peer in EVERY round.  The cursor is a PEER ID, not a
        # position: the old numeric cursor (off = cursor % n)
        # depended on the peer count, so an attacker varying the
        # forged count every round moved the window and delayed
        # the genuine peer further.  An identity cursor never
        # moves backwards -- peer_ids added ahead of it are
        # behind it until the wrap, and removals cannot shift it.
        self._discover_cursor_id = None
        self._confirmed = {}       # nonce -> record (idempotent confirm)
        self._confirmed_markers = {}  # nonce -> {hash, expiry} in state
        self._seen_fetch = {}      # (pub, req, order_id) -> ts
        self._seen_proof = {}      # separate proof replay window
        # v13.27-fix (D, round-8 R7-L4): future-dated seen entries
        # quarantined by D11b (see _load_state / _load_seen_journal).
        # The old code dropped them from the loaded windows, so a
        # save inside the poison window folded them out of the file
        # for good and the same fetch/proof id replayed cleanly at
        # real time.  Quarantined entries stay visible to the
        # replay check (see _fetch / _receipt_proof) even though
        # they are excluded from the live windows, and they are
        # persisted in the state file (seen_*_quarantine) so a
        # save cannot fold them away.  When the clock catches up,
        # an entry rejoins its live window; when it ages out of
        # the window it is dropped -- exactly the live window's
        # own lifetime.
        self._seen_fetch_quarantined = {}
        self._seen_proof_quarantined = {}
        # candidate10 (attack-candidate9 round-3 M15): entries
        # already durable as lines in the CURRENT seen journal,
        # (kind, (pub, req, order_id)) -> newest journaled ts.
        # _persist_seen skips re-appending an entry the journal
        # already holds at an equal-or-newer ts (the same entry
        # persisted 1,000x used to grow the journal by 1,000
        # lines / 208,000 bytes for zero extra evidence).
        # Populated ONLY from journal lines actually read back
        # (_load_seen_journal replaces it wholesale) and from
        # appends that landed -- never from the in-memory
        # windows, which callers set BEFORE persisting, so a
        # window entry is not yet durable evidence.  Cleared
        # when compaction truncates the journal (the folded
        # windows move to the state file; a later repeat then
        # appends one fresh line instead of trusting a mark
        # whose line no longer exists).
        self._seen_journaled = {}
        # candidate10 (attack-candidate9 round-3 M20): set at
        # the END of stop(), after handlers and in-flight saves
        # drain; durable writers (_save_state, _persist_seen,
        # _executed_record on a stateful phone) refuse after it,
        # so a stopped phone's files stay byte-identical like a
        # stopped meeting point's already did.
        self._stopped = False
        self._quar_persisted = False  # fix-prep 12/19
        self._proof_rate = {}      # pub -> [tokens, monotonic ts]
        self._fetch_rate = {}      # pub -> [tokens, monotonic ts]
        self._challenge_rate = [CHALLENGE_RATE_BURST,
                                time.monotonic()]
        # Penalty-cooldown deadline for the unsigned challenge
        # bucket (see CHALLENGE_COOLDOWN_S); 0.0 = not cooling.
        self._challenge_cooldown_until = 0.0
        # Monotonic times of recent unsigned signatures, for
        # the rolling burst window (CHALLENGE_BURST_WINDOW_S).
        self._challenge_signed_at = []
        # candidate13 (attack Q14): source IP -> monotonic
        # time of its last unsigned signature in the
        # window, and reserve-draw times (see
        # CHALLENGE_RESERVE_BURST).  Only signed sources
        # are recorded, so the map is bounded by
        # burst+reserve entries per window.
        self._challenge_sources = {}
        self._challenge_reserve_at = []
        self._challenge_pending = {}
        # v13.22-fixC (round-3 M7): per-requester buckets for SIGNED
        # probe challenges (see _probe_rate_allow): the old single
        # shared probe bucket let one key flood 10 signed challenges
        # and starve _probe_peer for everyone else (round-2 fix 5
        # closed only the UNSIGNED flood).  pub -> [tokens, ts].
        self._probe_buckets = {}
        # v13.25-fix (round-6 completion -- distinct-commit burst
        # regression): cache of successful _probe_peer results,
        # (peer_id, addr) -> (monotonic expiry, owner); see
        # PROBE_CACHE_TTL and the v13.26-fix-B fair-share note at
        # the constants. Only successes are cached. Guarded by
        # its own lock (the probe runs on pool threads; it must
        # not block the main lock while doing network I/O).
        # v13.26-fix-B (round-7 R6-L3): singleflight registry for
        # probes in flight, (peer_id, addr) -> [Event, result];
        # concurrent probes for the same key share one live probe
        # instead of starting 64 identical challenge rounds.
        self._probe_cache = {}
        self._probe_cache_lock = threading.Lock()
        self._probe_inflight = {}
        # v13.26-fix (R6-C1): negative cache for failed discovery
        # beacon verifications, (peer_id, seq, sig) -> monotonic
        # expiry; see DISCOVER_BAD_CACHE_TTL and _discover_beacon_ok.
        self._discover_bad = {}
        self._discover_bad_lock = threading.Lock()
        self._state_seen = False   # durable file existed/was saved
        self._state_seen_path = None
        self._prepared_cache = {}  # client_request_id -> prepared
        self.client_revisions = {}  # client_request_id -> signed revision metadata
        # v13.22-fix-E1 (L1): pinned latest revision per
        # (client_request_id, restaurant) -- the record prepare
        # consults when the general table capped it away. Entries
        # carry a "ts" (last prepare time) and are pruned by age
        # (see _cap_pinned_revisions), not by count alone.
        self._pinned_revisions = {}
        # v13.22-fix-E1 (L6): per-device lineage id, random at first
        # save, persisted in state and bound into backup manifests
        # so a bundle can be refused on a twin device's paths.
        self._device_id = None
        self._lock = threading.Lock()
        self._commit_lock = threading.Lock()
        # v13.22-fixD (L9): threads inside _save_state right now,
        # so stop() can wait for a durable write running on a
        # client-interface thread (prepare/confirm call _save_state
        # directly, outside the server handler set that
        # v13.21-fix4 already waits for). Guarded by _saves_cv.
        self._saves_cv = threading.Condition(threading.Lock())
        self._save_threads = set()
        # bound concurrent commit fetch phases per phone: each one
        # can occupy up to MAX_PEERS_RACE fetch-pool slots probing/
        # fetching, so unbounded commit floods starved honest
        # commits of the shared pool (reflection + starvation)
        self._commit_fetch_slots = threading.BoundedSemaphore(4)
        # v13.30-fix-B (round-11 H4/M2/M6): in-flight slow-path
        # commits per authenticated customer pub (see
        # _COMMIT_SLOW_PER_PUB).  Guarded by _lock; counts only,
        # never locks, so no new lock ordering is introduced.
        self._commit_slow_by_pub = {}
        # v13.33-fix (cap-C1): retry pool + cap-refusal records
        # (see _COMMIT_SLOW_RETRY_PER_PUB).  Guarded by _lock;
        # counts / timestamps only, never locks.
        self._commit_slow_retry_by_pub = {}
        self._commit_cap_refused = {}
        # v13.24-fix: in-flight commit nonces (nonce -> monotonic
        # first-sight time) for duplicate-burst coalescing: a
        # re-presentation arriving while the same nonce is already
        # being accepted polls the cached accept instead of
        # repeating the peer fetches + decrypt. Bounded FIFO (256);
        # correctness never depends on it -- a stale/missing entry
        # only means the work is done, not skipped. Guarded by
        # _lock; entries are timestamps, never locks, so no new
        # lock ordering is introduced.
        self._commit_inflight = {}
        # v13.28-fix-D (R8-L7): completed storage-proof results,
        # key -> [True|None, monotonic expiry, Event]; see
        # _storage_proof_cached.  In-memory only, never persisted.
        self._proof_cache = {}
        self._proof_cache_lock = threading.Lock()
        # striped locks: concurrent prepare of the same client_request_id
        # serializes (no spurious DRAFT from blob overwrite races),
        # distinct orders still prepare in parallel
        self._prepare_stripes = [threading.Lock() for _ in range(64)]
        # quarantine digest index: path -> [inode, indexed_size,
        # {sha256,...}] so dedupe never rescans the whole file
        self._quarantine_index = {}
        # v13.29-fix (C, round-9 R9-I10): explicit outbox-quarantine
        # drop accounting.  _quarantine_outbox_line used to drop a
        # malformed line SILENTLY once the quarantine file hit its
        # cap (measured: a 200-line fill kept size 8117->8117 and
        # the new evidence line vanished with no trace, while the
        # legit outbox record stayed fine).  A drop is now counted
        # and its digest + reason recorded (bounded last-16 list);
        # outbox_quarantine_status() exposes both.  A deduped line
        # (digest already kept) is NOT a drop -- the evidence is
        # already on disk.  In-memory only: the quarantine file
        # itself is evidence, not a metrics store.
        self._outbox_quarantine_dropped = 0
        self._outbox_quarantine_dropped_digests = []
        self._state_corrupt = False   # fail closed, never start empty
        self._state_hash = None       # sha256 of last validated state bytes
        self._state_generation = 0
        self._state_file_generation = 0   # generation of validated file
        self._outbox_seen = False     # outbox existed for this instance
        self._outbox_seen_path = None
        self._max_seen_ts = 0
        self._seen_initial_load = True  # race-fix-clock
        for private_path in (self.state_path, self.outbox_path):
            if private_path:
                _ensure_private_parent(private_path)
        self._load_state()
        self._seen_initial_load = False
        self.server = _Server(self._handle, bind_host=self.bind_host)
        # v13.29-fix-D (round-9 I, angle 13): a wildcard bind
        # advertises the derived concrete host (see
        # _advertised_host), never "::" / "0.0.0.0" -- a beacon
        # minted from an unspecified address is invalid.
        self._advertised_host = _advertised_host(self.bind_host)
        _register_live_phone(self)

    @property
    def addr(self):
        host, port = self.server.addr
        try:
            if ipaddress.ip_address(host).is_unspecified:
                return (self._advertised_host, port)
        except ValueError:
            pass
        return self.server.addr

    def _addr_ok(self, addr, min_port=1024):
        """This phone's address policy: in production a
        loopback/private address passes only for an explicitly
        paired host; simulation keeps the permissive policy."""
        return _valid_addr(addr, min_port=min_port,
                           addr_mode=self.addr_mode,
                           paired_hosts=self._paired_hosts)

    def stop(self):
        # v13.22-fixD (L9): one 5s bound shared with the handler
        # wait inside server.stop() (v13.21-fix4): once the
        # handlers are done, wait for any durable save still
        # running on a client-interface thread (prepare/confirm
        # call _save_state directly, outside the handler set). A
        # stop() issued FROM a saving thread never waits for
        # itself; the bound is strict, so stop() can never hang.
        deadline = time.monotonic() + 5.0
        self.server.stop()
        me = threading.current_thread()
        with self._saves_cv:
            while any(t is not me for t in self._save_threads):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._saves_cv.wait(timeout=remaining)
            # candidate10 (M20): freeze durable writes only
            # AFTER the drain above, still under _saves_cv so
            # the flag set and _save_state's check-and-register
            # are atomic against each other: a save that
            # registered before this point was waited for (or
            # hit the strict 5s bound, as before), and a save
            # starting after it refuses instead of advancing
            # the generation past the operator's final state.
            # In-flight handlers are unaffected: server.stop()
            # already drained them, and they check server.alive
            # before any durable write.
            self._stopped = True
        _unregister_live_phone(self)

    @property
    def legacy_migration(self):
        # v13.26-fix (D10c, documentation only -- no behaviour
        # change): legacy_migration is a SECURITY decision, not a
        # compatibility switch.  It defaults to False (CLOSED) at
        # construction, and opening it re-admits v3 blobs
        # (decrypt / store / commit) BY DESIGN -- a migration window
        # must be opened explicitly, for at most LEGACY_MAX_WINDOW
        # (7 days), while old data is drained, and then closed
        # again.  Never open it by default or leave it open: a v3
        # blob accepted inside the window is indistinguishable from
        # a v3 blob accepted before the window.
        # Deadline re-evaluated on EVERY access: a long-lived phone
        # process must stop accepting legacy forms when the window
        # closes, not only on reconstruction. v13.21-fix6: an
        # explicit until is the deadline; with no until the window
        # is open at most LEGACY_MAX_WINDOW from construction.
        if not self._legacy_migration:
            return False
        if self.legacy_migration_until is not None:
            return self.legacy_migration_until > now_s()
        opened = getattr(self, "_legacy_opened_at", None)
        return opened is not None \
            and opened + LEGACY_MAX_WINDOW > now_s()

    @legacy_migration.setter
    def legacy_migration(self, value):
        self._legacy_migration = bool(value)

    def _effective_max_seen(self):
        # fix-prep-18: decision-time cap on the high-water mark.
        # A transient +8d clock jump leaves _max_seen_ts 8d ahead;
        # uncapped, the ancient-commit guard (mark - 7d) then
        # refuses every fresh commit in the same process until
        # restart, and the accepted-prune cutoff deletes fresh
        # accepts.  Cap the mark USED FOR DECISIONS at
        # now + CLOCK_SKEW (same clamp _load_state applies to the
        # file mark); the raw mark stays persisted/tombstoned as
        # clock-jump evidence, and commit freshness/expiry gates
        # plus the executed index still bound replay.
        return min(self._max_seen_ts, now_s() + CLOCK_SKEW)

    @contextlib.contextmanager
    def _state_file_lock(self):
        """Serialize durable-state read-modify-write across threads and
        POSIX processes sharing one state_path.  Reentrant per
        thread+path via the file-lock registry, including nesting
        through a different Phone instance on the same path."""
        if not self.state_path:
            yield
            return
        with _file_lock(self.state_path + ".lock", os.O_RDWR):
            yield

    # ---- durable restaurant state (dedupe survives restart) ----
    def _load_state(self):
        """Authoritative, fail-closed durable-state load/recovery.

        The file replaces (never merely merges into) in-memory durable
        records, so a copy deleted/superseded by another instance is
        really gone for fetch/proof/commit.  Any malformed record,
        over-cap collection, symlink, oversized file, or disappearance
        of a previously seen file sets _state_corrupt.  Silently
        dropping one bad accepted/stored/revision record could lose
        dedupe or receipt evidence, so it is corruption, not filtering.
        Expired stored blobs and expired confirmed markers are the
        legitimate prunes: their commits can never be accepted again,
        so keeping them would block the same client_request_id forever.
        A later operator repair to a fully valid file clears the flag on the
        next refresh; corrupt bytes are never overwritten by save."""
        if not self.state_path:
            return
        if os.path.lexists(self.state_path + ".restore"):
            self._state_corrupt = True   # restore crashed mid-set
            return
        if self._state_seen_path != self.state_path:
            # path reassigned (tests/operator migration): seen-ness is
            # per-path, a new path starts unseen rather than corrupt
            self._state_seen = False
            self._state_seen_path = self.state_path
            self._state_corrupt = False
        tombstone = self._read_tombstone()
        if not os.path.lexists(self.state_path):
            if self._state_seen or (tombstone and (
                    tombstone[0] > 0 or tombstone[2])):
                self._state_corrupt = True   # deleted/rolled-back state
            # v13.26-fixC (round-6 D4): no state file, no anchor --
            # a sidecar left behind by a deleted state is orphaned
            # evidence, so the next save rewrites it whole from the
            # in-memory index instead of appending to bytes no
            # state file vouches for.
            self._executed_sidecar_rebuild = True
            # Seen evidence must not be silently ignored just
            # because the state file is (not yet / no longer) there:
            # a valid journal still bounds fetch/proof replay, and a
            # torn one still fails closed.
            self._load_seen_journal()
            return
        try:
            raw_state = _read_bounded(self.state_path, MAX_STATE_BYTES)
            state_hash = sha256_hex(raw_state)
            if state_hash == self._state_hash and not self._state_corrupt \
                    and (tombstone is None
                         and self._state_file_generation == 0
                         or tombstone is not None
                         and tombstone[1]
                         and (tombstone[0]
                              < self._state_file_generation
                              or tombstone[0]
                              == self._state_file_generation
                              and tombstone[1] == state_hash)):
                # Unchanged bytes already fully validated AND the
                # tombstone still agrees: restoring cached older
                # bytes under a newer tombstone must not slip past
                # on the hash cache.  Anything else falls through
                # to full validation, which decides fail-closed.
                self._state_seen = True
                self._state_seen_path = self.state_path
                if tombstone:
                    self._max_seen_ts = max(self._max_seen_ts,
                                            tombstone[3])
                self._load_seen_journal()
                return
            data = _strict_json(raw_state)
            mac_ok = False
            mac_verified = False
            if isinstance(data, dict) and "mac" in data:
                mac = data.pop("mac")
                body_bytes = canonical(
                    data, budget_nodes=STATE_CANONICAL_BUDGET)
                # Current: HKDF domain-separated subkey.  Legacy
                # (raw private key, v1 domain) is accepted ONLY
                # inside an explicitly opened migration window, and
                # even then it is isolated from current-MAC
                # privileges: it does not skip signature
                # re-verification and does not bypass the tombstone
                # hash check.  The next save rewrites with the
                # subkey either way.
                expect = hmac.new(
                    _subkey(self.key.priv, "state-mac-v2"),
                    b"3mac-state-v2|" + body_bytes,
                    hashlib.sha256).hexdigest()
                legacy = hmac.new(
                    self.key.priv.to_bytes(32, "big"),
                    b"3mac-state-v1|" + body_bytes,
                    hashlib.sha256).hexdigest()
                mac_current = _is_hex(mac, 64) and \
                    hmac.compare_digest(mac, expect)
                mac_legacy = _is_hex(mac, 64) and \
                    hmac.compare_digest(mac, legacy)
                if not mac_current and not (
                        mac_legacy and self.legacy_migration):
                    raise ValueError("corrupt state mac")
                mac_verified = True    # current, or legacy in-window
                mac_ok = mac_current   # current MAC: skip ONLY the
                                # expensive signature re-verification;
                                # every structural/binding check below
                                # runs regardless of the MAC
            # v13.26-fix (round-7 merge): the top-level max_seen_ts
            # shape bound is now the clock-jump repair horizon
            # (_CLOCK_JUMP_REPAIR_HORIZON, 365d -- v13.29-fix C,
            # R9-L7), not now + COMMIT_MAX_AGE (7d).  A transient
            # forward clock jump (D11b: +900s) may legitimately
            # leave the mark up to the full jump ahead of real
            # time, so the load must tolerate it (the value is
            # still clamped for use, see below); but a mark beyond
            # the repair horizon -- the round-6 poison test uses
            # now + 10**9 (~31 years) -- is not a clock
            # observation the protocol can produce, so it fails
            # closed.  Same horizon for beacon_seq below.
            # v13.27-fixC (round-8 R7-M3): the beacon_seq shape
            # bound below follows the SAME horizon rule.  make_beacon
            # sets seq = max(seq+1, now*1e6), so a phone that
            # announces during a transient forward clock jump
            # (manual set, timezone, NTP step) persists a seq up to
            # the jump ahead of real time; the old bound
            # (now+300s)*1e6 + 1e9 bricked every such phone on the
            # next real-time load once the jump passed ~1300s
            # (measured: +1200s clean, +1500s all corrupt).  The
            # seq is MAC-authenticated in the state file, so a seq
            # up to a full commit horizon (7 days) ahead proves a
            # local clock jump, not tampering -- and an absurd seq
            # (now + 10**9 s, ~1e15 us ahead) still fails closed
            # against the horizon bound.  The bound is WIDENED,
            # not clamped: seq is a monotonic identity and
            # meeting points keep the highest seq seen, so
            # clamping a jumped seq down at load would let a stale
            # pre-jump beacon out-rank every fresh announce
            # afterwards; keeping the jumped seq preserves
            # monotonicity and the next make_beacon just continues
            # from it (max(seq+1, now*1e6)).
            if not isinstance(data, dict) \
                    or not set(data) <= {"accepted", "orders",
                                         "orders_customer", "stored",
                                         "client_revisions", "confirmed",
                                         "beacon_seq", "seen_fetch",
                                         "seen_proof", "generation",
                                         "max_seen_ts", "state_version",
                                         "consumed_quotes",
                                         "pinned_revisions",
                                         "device_id", "executed",
                                         # v13.27-fix (D, R7-L4):
                                         # persisted quarantined
                                         # seen sets.
                                         "seen_fetch_quarantine",
                                         "seen_proof_quarantine",
                                         "role"} \
                    or ("role" in data
                        and data["role"] != self.role) \
                    or not isinstance(data.get("executed", {}), dict) \
                    or not isinstance(
                        data.get("consumed_quotes", {}), dict) \
                    or not isinstance(data.get("confirmed", {}), dict) \
                    or not isinstance(
                        data.get("pinned_revisions", {}), dict) \
                    or ("device_id" in data and not _is_hex(
                        data["device_id"], 32)) \
                    or ("state_version" in data
                        and not _proto_ok(data["state_version"])) \
                    or not isinstance(data.get("accepted", {}), dict) \
                    or not isinstance(data.get("stored", {}), dict) \
                    or not isinstance(data.get("client_revisions", {}),
                                      dict) \
                    or not isinstance(data.get("orders", []), list) \
                    or ("beacon_seq" in data and not _is_int(
                        data["beacon_seq"], 0, 2 ** 53)) \
                    or ("generation" in data and not _is_int(
                        data["generation"], 0, 2 ** 53)) \
                    or ("max_seen_ts" in data and not _is_int(
                        data["max_seen_ts"], 0,
                        now_s() + _CLOCK_JUMP_REPAIR_HORIZON)) \
                    or ("beacon_seq" in data and not _is_int(
                        data["beacon_seq"], 0,
                        (now_s() + _CLOCK_JUMP_REPAIR_HORIZON) * 1000000
                        + 1000000000)):
                raise ValueError("corrupt state shape")
            generation = data.get("generation", 0)
            # Authentication is mandatory, not opt-in: no current
            # writer emits a MAC-less or generation-0 state file
            # (_save_state increments first, always MACs), so such
            # bytes are either pre-MAC legacy (accepted ONLY inside
            # the explicit migration window, generation 0 only) or
            # an injection that the next save would launder into
            # MACed state.  A generation ahead of the tombstone is
            # the crash-after-replace window and needs the CURRENT
            # MAC specifically.
            if not self.legacy_migration and (
                    not mac_ok or generation < 1):
                raise ValueError("unauthenticated state")
            if self.legacy_migration and not mac_verified \
                    and generation != 0:
                raise ValueError("unauthenticated legacy state")
            if tombstone is not None and tombstone[1] \
                    and generation > tombstone[0] and not mac_ok:
                raise ValueError("state ahead of tombstone w/o MAC")
            if os.path.lexists(self.state_path + ".restore"):
                raise ValueError("restore in progress: fail closed")
            if tombstone is None:
                # No tombstone file at all: only a never-saved
                # generation-0 state may load.  A saved state whose
                # tombstone vanished is an incomplete backup /
                # rollback, never silently accepted.
                if generation > 0:
                    raise ValueError("state without tombstone")
            elif not tombstone[1]:
                # Empty or crash-torn tombstone: accept exactly the
                # hinted generation with a verified MAC (recovery
                # from a torn legacy write); a rolled-back older
                # state, or unverified bytes, fail closed.  The
                # next save rewrites a full MACed slot.
                if generation != tombstone[0] or (
                        generation > 0 and not mac_verified):
                    raise ValueError("state vs torn tombstone")
            elif generation < tombstone[0] or (
                    generation == tombstone[0]
                    and state_hash != tombstone[1] and not mac_ok):
                raise ValueError("state rollback/tamper vs tombstone")
            revisions_in = data.get("client_revisions", {})
            accepted_in = data.get("accepted", {})
            orders_in = data.get("orders", [])
            stored_in = data.get("stored", {})
            confirmed_in = data.get("confirmed", {})
            consumed_in = data.get("consumed_quotes", {})
            if len(consumed_in) > MAX_ACCEPTED or not all(
                    _is_hex(qid, 32) and _is_int(exp)
                    for qid, exp in consumed_in.items()):
                raise ValueError("corrupt consumed quotes")
            if len(revisions_in) > MAX_CLIENT_REVISIONS \
                    or len(accepted_in) > MAX_ACCEPTED \
                    or len(orders_in) > MAX_ACCEPTED \
                    or len(stored_in) > MAX_STORED \
                    or len(confirmed_in) > MAX_CONFIRMED_CACHE:
                raise ValueError("corrupt state: collection over cap")
            revisions = {}
            for crid, meta in revisions_in.items():
                if not (_is_str(crid, 1, 128) and isinstance(meta, dict)
                        and set(meta) == {"revision", "restaurant_id",
                                          "hash"}
                        and _is_int(meta.get("revision"), 1, 1000)
                        and _is_hex(meta.get("restaurant_id"), 32)
                        and _is_hex(meta.get("hash"), 64)):
                    raise ValueError("corrupt client revision")
                revisions[crid] = meta
            # v13.22-fix-E1 (L1): pinned latest revisions -- same
            # meta shape plus the pin time "ts". Pins older than the
            # peer-side stored lifetime are dead evidence and are
            # dropped on load, like expired stored blobs.
            pinned_in = data.get("pinned_revisions", {})
            if len(pinned_in) > MAX_PINNED_REVISIONS:
                raise ValueError("corrupt pinned revisions")
            pinned = {}
            for rk, meta in pinned_in.items():
                if not (_is_str(rk, 1, 128) and isinstance(meta, dict)
                        and set(meta) == {"revision", "restaurant_id",
                                          "hash", "ts"}
                        and _is_int(meta.get("revision"), 1, 1000)
                        and _is_hex(meta.get("restaurant_id"), 32)
                        and _is_hex(meta.get("hash"), 64)
                        and _is_int(meta.get("ts"))):
                    raise ValueError("corrupt pinned revision")
                if now_s() - meta["ts"] <= PINNED_REVISION_MAX_AGE:
                    pinned[rk] = meta
            confirmed_markers = {}
            for nonce, marker in confirmed_in.items():
                if not (_is_hex(nonce, 32) and isinstance(marker, dict)
                        and set(marker) == {"hash", "expiry"}
                        and _is_hex(marker.get("hash"), 64)
                        and _is_int(marker.get("expiry"))):
                    raise ValueError("corrupt confirmed marker")
                if marker["expiry"] < now_s():
                    continue  # legitimate expiry prune (like stored):
                    # an expired marker must not block re-prepare /
                    # re-confirm under the same client_request_id
                confirmed_markers[nonce] = marker
            accepted = {}
            for nonce, rec in accepted_in.items():
                if not (_is_hex(nonce, 32) and isinstance(rec, dict)
                        and set(rec) in ({"accept", "hash", "order_id"},
                                         {"accept", "hash", "order_id",
                                          "customer_pub"})
                        and ("customer_pub" not in rec
                             or _is_str(rec["customer_pub"], 1, 128))
                        and isinstance(rec.get("accept"), dict)
                        and _is_hex(rec.get("hash"), 64)
                        and rec.get("order_id") == "ord-" + nonce):
                    raise ValueError("corrupt accepted record")
                accept = rec["accept"]
                if set(accept) not in (
                        {"type", "order_id", "nonce", "hash",
                         "restaurant", "pub", "ts", "sig"},
                        {"type", "proto", "order_id", "nonce", "hash",
                         "restaurant", "pub", "ts", "sig"}) \
                        or accept.get("type") != "accept" \
                        or ("proto" in accept
                            and not _proto_ok(accept["proto"])) \
                        or accept.get("nonce") != nonce \
                        or accept.get("order_id") != rec["order_id"] \
                        or accept.get("hash") != rec["hash"] \
                        or accept.get("pub") != self.key.pub_b64 \
                        or accept.get("restaurant") != self.peer_id \
                        or not _is_int(accept.get("ts")) \
                        or not _is_sig(accept.get("sig")):
                    raise ValueError("corrupt accept")
                # v13.26-fix (D11b): NO future bound on accept["ts"]
                # any more -- a future accept ts used to raise
                # "corrupt accept" (the state file saved under a
                # transient forward clock jump carries accepts
                # minted at the jumped time, and loading them
                # bricked the restaurant: 2 poisoned commits -> new
                # commits refused "corrupt state: fail closed").
                # The accept is authenticated twice over (state MAC
                # + its own signature, verified just below), so a
                # future ts proves a local clock jump, not
                # tampering; and the ts is part of the accept's
                # identity (duplicate replies must return the same
                # ts), so it must load verbatim -- clamping it would
                # break duplicates.  The high-water mark it feeds
                # is clamped separately (max_seen_ts quarantine
                # below), so a future accept cannot push the
                # ancient-commit guard forward.
                if not mac_ok:
                    body = {k: v for k, v in accept.items() if k != "sig"}
                    if not verify_body(
                            accept["pub"], body, accept["sig"],
                            allow_legacy=self.legacy_migration):
                        raise ValueError("corrupt accept signature")
                accepted[nonce] = rec
            # v13.23-fixB: the permanent executed-identity index.
            # Pre-fix state files have no "executed" key, so every
            # accepted record still in the FILE contributes its
            # digest here (migration) -- including records the
            # load-time age prune below is about to drop from
            # `accepted` itself, which is exactly the D-H1 case:
            # the guard must survive the prune that kills the
            # record it was migrated from.  Records without a
            # customer_pub (oldest shape) cannot contribute; the
            # retained-order fallback scan at finalize still
            # covers those when they carry a client_request_id.
            # v13.26-fixC (round-6 D4): two on-disk shapes.
            # New ("v": 2): the state file carries only the
            # bounded summary (tail + count + sidecar anchor);
            # the full set is sidecar records + tail, verified
            # against the anchor (truncation/substitution fail
            # closed) and cross-checked against the MACed count.
            # Legacy (flat {digest: ts}, v13.25 and older): the
            # whole set is in the file itself, still guarded by
            # the old 1M cap a v13.25 writer could never exceed;
            # the next save rebuilds the sidecar from it.
            executed_in = data.get("executed", {})
            _exec_is_new = isinstance(executed_in, dict) \
                and executed_in.get("v") == 2
            _exec_summary = None
            _exec_expected_count = None

            def _merge_accepted(_executed):
                for _nonce, _rec in accepted.items():
                    _pub = _rec.get("customer_pub")
                    _ats = _rec.get("accept", {}).get("ts") \
                        if isinstance(_rec.get("accept"), dict) else None
                    if _is_str(_pub, 1, 128) and _is_int(_ats):
                        _d = self._executed_digest(_pub, _nonce)
                        if _d not in _executed or _executed[_d] < _ats:
                            _executed[_d] = _ats
                return _executed

            def _load_executed_union():
                # New-format only: load the sidecar and union it
                # with the state's tail, setting the sidecar
                # bookkeeping attrs.  Raises ValueError exactly
                # like _load_executed_sidecar.
                _sidecar, _torn, _hasher, _complete = \
                    _load_executed_sidecar(self.state_path,
                                           _exec_summary)
                _executed = dict(_sidecar)
                _executed.update(executed_in["tail"])
                # v13.28-fix-D (R8-I3): a past-anchor sidecar
                # record's ts is NOT covered by the anchor hash
                # (the anchor covers exactly the first
                # `sidecar_records` records), so tampering with
                # just the ts of the newest record loaded cleanly
                # (measured 4/4 in round 8) -- and the forged ts
                # survives on disk past the state file's tail
                # (newest 1024 digests) and past the accepted
                # records (pruned after 7 days), so once the
                # digest ages out of both, the forged ts reaches
                # memory.  ts enters no money decision (dedup is
                # by digest only; the only other use is the
                # max-merge in _merge_accepted, and _max_seen_ts
                # never reads these values), so the repair is a
                # clamp, not a refusal.  The plausible window is
                # the anchor's own range: a record appended after
                # the anchored prefix cannot honestly carry a ts
                # older than the newest anchored ts (minus
                # CLOCK_SKEW for a backward step), nor a ts later
                # than now + CLOCK_SKEW.  Values outside it are
                # clamped to the nearest bound.  Digests are never
                # touched, so dedup (and exactly-once) is
                # unchanged, and the anchor check above already
                # ran on the raw bytes, so an anchored-record
                # tamper still fails closed as before.  A backward
                # clock step larger than CLOCK_SKEW also gets
                # clamped -- harmless, since the value feeds no
                # decision.
                _now_ts = now_s()
                _anchored_ts = [
                    _t for _d, _t in list(_executed.items())
                    [:executed_in["sidecar_records"]]
                    if isinstance(_t, int)]
                _floor = max(_anchored_ts) if _anchored_ts else 0
                _repaired = 0
                for _d, _t in list(_executed.items()):
                    if _t > _now_ts + CLOCK_SKEW:
                        _executed[_d] = _now_ts
                        _repaired += 1
                    elif _t < _floor - CLOCK_SKEW:
                        _executed[_d] = _floor
                        _repaired += 1
                self._executed_ts_repaired = _repaired
                self._executed_sidecar_sha = \
                    _hasher.copy().hexdigest()
                self._executed_sidecar_records = \
                    _complete // EXECUTED_SIDECAR_RECORD
                self._executed_sidecar_hasher = _hasher
                self._executed_sidecar_complete_len = _complete
                # Tail digests the sidecar does not have yet (the
                # crash window between the state replace and the
                # sidecar append) are re-appended on the next save.
                self._executed_pending = [
                    (d, t) for d, t in executed_in["tail"].items()
                    if d not in _sidecar]
                self._executed_sidecar_rebuild = False
                return _executed
            if _exec_is_new:
                if set(executed_in) != {"v", "count", "tail",
                                        "sidecar_sha",
                                        "sidecar_records"} \
                        or executed_in["v"] != 2 \
                        or not _is_int(executed_in.get("count"),
                                       0, 2 ** 53) \
                        or not isinstance(executed_in.get("tail"),
                                          dict) \
                        or not all(_is_hex(d, 64) and _is_int(t)
                                   for d, t in executed_in.get(
                                       "tail", {}).items()) \
                        or len(executed_in.get("tail", {})) \
                        > EXECUTED_TAIL_KEEP \
                        or (executed_in.get("sidecar_sha") is not None
                            and not _is_hex(
                                executed_in.get("sidecar_sha"), 64)) \
                        or not _is_int(executed_in.get(
                            "sidecar_records"), 0, 2 ** 53):
                    raise ValueError("corrupt executed index")
                _exec_summary = executed_in
                _exec_expected_count = executed_in["count"]
                _exec_sidecar_file = _executed_sidecar_path(
                    self.state_path)

                def _rebuild_from_tail():
                    # The tail is the complete set (count fits in
                    # it): rebuild the index from the MACed tail
                    # and rewrite the sidecar whole on the next
                    # save.  Bookkeeping mirrors the missing-
                    # sidecar rebuild exactly.
                    self._executed_sidecar_sha = None
                    self._executed_sidecar_records = 0
                    self._executed_sidecar_hasher = hashlib.sha256()
                    self._executed_pending = []
                    self._executed_sidecar_complete_len = 0
                    self._executed_sidecar_rebuild = True
                    return dict(executed_in["tail"])

                _tail_complete = \
                    _exec_expected_count <= EXECUTED_TAIL_KEEP
                _sidecar_unusable = False
                if _exec_sidecar_file is not None:
                    if not os.path.lexists(_exec_sidecar_file):
                        _sidecar_unusable = True
                    else:
                        try:
                            _sidecar_unusable = not _stat_isreg(
                                os.lstat(_exec_sidecar_file).st_mode)
                        except OSError:
                            _sidecar_unusable = True
                if _sidecar_unusable and _tail_complete:
                    # v13.26-fix (round-7 merge): the sidecar was
                    # not copied with the state file (same-device
                    # path migration copies state + .lock + .seen
                    # only).  When the index fits in the tail the
                    # tail IS the complete set -- no dedupe evidence
                    # is lost -- so rebuild from it and rewrite the
                    # sidecar whole on the next save.  A larger
                    # index still fails closed in
                    # _load_executed_sidecar below: the tail is
                    # partial there and the missing digests cannot
                    # be reconstructed.  (The MACed count check
                    # after this branch still guards a forged
                    # summary: a tail shorter than the claimed
                    # count fails as a count mismatch.)
                    # candidate10 (attack-candidate9 round-3 M6):
                    # a sidecar replaced live by a directory (or
                    # any non-regular file: FIFO, symlink, device)
                    # is the same loss shape as a missing sidecar
                    # -- unreadable, not evidence -- so it takes
                    # the same tail rebuild instead of corrupting
                    # the whole phone and dropping the anchored
                    # tail from memory.  The next save still
                    # refuses explicitly while the non-regular
                    # path sits there (_save_state_inner), so no
                    # write is acked until an operator removes it
                    # and the rebuild can land.
                    executed = _rebuild_from_tail()
                else:
                    try:
                        executed = _load_executed_union()
                    except ValueError:
                        # v13.27-fix (D, R7-I3): maybe only
                        # unanchored records are wrong -- try the
                        # trim once and reload; anything the trim
                        # refuses still fails closed below.  A
                        # readable sidecar whose anchored bytes
                        # were tampered with (hash mismatch) is
                        # exactly that refusal, even when the tail
                        # is complete: the pinned boundary is that
                        # anchor tampering bricks the phone
                        # (test_i3_sidecar_anchor_tamper_still_
                        # fails_closed), and candidate10 M6 does
                        # not move it.
                        if not _try_trim_unanchored_sidecar(
                                self.state_path, _exec_summary):
                            raise
                        executed = _load_executed_union()
                        self._executed_sidecar_trimmed = True
                    except OSError:
                        # candidate10 (M6): an unreadable sidecar
                        # (permission/device error, or a race that
                        # swapped it for a non-regular file after
                        # the lstat above) raises OSError, not
                        # ValueError, and used to skip every
                        # recovery and corrupt the phone even
                        # when the MACed tail held the whole
                        # index.  Unreadable is the missing-sidecar
                        # loss shape, not tampered evidence: when
                        # the tail is complete it is authoritative
                        # on its own, so rebuild from it exactly
                        # like the missing case.  Past the tail
                        # the missing digests cannot be
                        # reconstructed and the failure still
                        # fails closed.
                        if not _tail_complete:
                            raise
                        executed = _rebuild_from_tail()
            else:
                if len(executed_in) > MAX_EXECUTED_INDEX or not all(
                        _is_hex(d, 64) and _is_int(ts)
                        for d, ts in executed_in.items()):
                    raise ValueError("corrupt executed index")
                executed = dict(executed_in)
                self._executed_sidecar_sha = None
                self._executed_sidecar_records = 0
                self._executed_sidecar_hasher = hashlib.sha256()
                self._executed_pending = []
                self._executed_sidecar_complete_len = 0
                # A legacy file (or a pre-fix file with no index
                # at all) has no sidecar to append to: the next
                # save rewrites the sidecar whole from the index.
                # A sidecar beside a legacy state is ignored, not
                # unioned: the legacy dict is complete by
                # construction (v13.25 persisted the whole index
                # in every save), so any sidecar bytes there are
                # foreign -- unioning them would let a
                # non-key-holder plant digests (refusals) with no
                # anchor to check them against.
                self._executed_sidecar_rebuild = True
            executed = _merge_accepted(executed)
            if _exec_expected_count is not None \
                    and len(executed) != _exec_expected_count:
                # v13.27-fix (D, R7-I3): the sidecar loaded but the
                # count is off -- a forged append past the anchor
                # loads cleanly and only trips here.  Try the trim
                # once and re-derive the union (with the accepted
                # merge) before failing closed.
                if not _exec_is_new or not _try_trim_unanchored_sidecar(
                        self.state_path, _exec_summary):
                    raise ValueError(
                        "corrupt executed index: count mismatch")
                executed = _merge_accepted(_load_executed_union())
                self._executed_sidecar_trimmed = True
                if len(executed) != _exec_expected_count:
                    raise ValueError(
                        "corrupt executed index: count mismatch")
            orders = []
            for order in orders_in:
                if not _valid_order(
                        order, restaurant_pub=self.key.pub_b64,
                        require_quote=self.require_quote,
                        allow_legacy=self.legacy_migration) \
                        or order.get("restaurant") != self.peer_id:
                    raise ValueError("corrupt received order")
                orders.append(order)
            stored, now = {}, now_s()
            for oid, rec in stored_in.items():
                if not (_is_str(oid, 1, 64) and isinstance(rec, dict)
                        and set(rec) in (
                            {"blob", "hash", "nonce", "revision", "expiry",
                             "customer_pub", "restaurant_pub",
                             "ciphertext_hash", "customer_key_id",
                             "restaurant_key_id"},
                            # v13.23-fix-E (R4-A3): optional
                            # ciphertext history (old state files
                            # without it still load).
                            {"blob", "hash", "nonce", "revision", "expiry",
                             "customer_pub", "restaurant_pub",
                             "ciphertext_hash", "customer_key_id",
                             "restaurant_key_id", "ct_history"})
                        and _is_ct_history(rec.get("ct_history", {}))
                        and _valid_blob(rec.get("blob"))
                        and _is_hex(rec.get("hash"), 64)
                        and _is_hex(rec.get("nonce"), 32)
                        and oid == "ord-" + rec["nonce"]
                        and _is_int(rec.get("revision"), 1, 1000)
                        and _is_int(rec.get("expiry"))):
                    raise ValueError("corrupt stored record")
                # v13.27-fixC (round-8 R7-M3): same horizon rule
                # as beacon_seq above -- a stored record's expiry is
                # FORCED to store_ts + STORE_TTL at store time, so
                # an expiry up to a full commit horizon past the max
                # TTL proves the STORER's clock jumped forward while
                # storing (D11b residual (2) in the round-7 fix
                # report: the old bound bricked every storing peer
                # once the jump passed ~83100s, measured live in
                # round 7 as +80000s clean / +90000s corrupt), not
                # tampering: the record is MACed in the state file
                # and hash-bound, and a pruned record would lose
                # pending-commit evidence.  An expiry beyond the
                # horizon (e.g. now + 10**9 s) still fails closed.
                # v13.29-fix (C, R9-L7): the horizon is now the
                # clock-jump repair horizon (365d), not the 7d
                # commit horizon -- an 8-day jump stores expiries
                # ~8d ahead, past the old bound.
                if rec["expiry"] > now + MAX_TTL \
                        + _CLOCK_JUMP_REPAIR_HORIZON + CLOCK_SKEW:
                    raise ValueError("corrupt stored binding")
                # Structural/binding checks run even under a valid
                # MAC and even for expired records (prune after):
                # the MAC proves origin, not that a buggy writer
                # produced a well-formed, correctly bound record.
                if rec["ciphertext_hash"] != sha256_hex(
                        canonical(rec["blob"])) \
                        or rec["customer_key_id"] != key_id_of(
                            rec["customer_pub"]) \
                        or rec["restaurant_key_id"] != key_id_of(
                            rec["restaurant_pub"]):
                    raise ValueError("corrupt stored binding")
                pub_from_b64(rec["customer_pub"])
                pub_from_b64(rec["restaurant_pub"])
                pub_from_b64(rec["blob"]["eph"])
                ct = _b64d(rec["blob"]["ct"], max_len=MAX_ORDER * 2)
                if not (1 <= len(ct) <= MAX_ORDER) \
                        or len(_b64d(rec["blob"]["tag"],
                                     max_len=128)) != 32:
                    raise ValueError("corrupt stored blob")
                if rec["expiry"] < now:
                    continue          # legitimate expiry prune only
                if rec["blob"].get("v") == 4 \
                        and not self.legacy_migration:
                    # v4 stored blob (current two passes ago): it
                    # could never accept outside the migration
                    # window (unbound blob), so prune it like an
                    # expired record instead of bricking the whole
                    # state on upgrade.  v3 remains corruption
                    # outside the window (legacy isolation).
                    continue
                if rec["blob"].get("v") not in (4, 5) \
                        and not self.legacy_migration:
                    raise ValueError("corrupt stored blob version")
                stored[oid] = rec
            def parse_seen(name, cap):
                raw_seen = data.get(name, {})
                # v13.28-fix (C, R8-L4): no length raise here -- an
                # over-cap live + quarantine total is trimmed from
                # the QUARANTINE (never from the live window) by
                # _trim_quarantine_to_cap after the merge below; a
                # live window alone over the cap still raises
                # there.  (cap is kept as a parameter: the caller
                # still passes the hard cap for the trim.)
                if not isinstance(raw_seen, dict):
                    raise ValueError("corrupt seen window")
                out = {}
                quarantined = {}
                for k, ts in raw_seen.items():
                    parts = k.split("|") if isinstance(k, str) else []
                    if len(parts) != 3 or not _is_int(ts):
                        raise ValueError("corrupt seen entry")
                    pub_from_b64(parts[0])
                    if not (_is_hex(parts[1], 16) or _is_hex(parts[1], 32)) \
                            or not _is_str(parts[2], 1, 64):
                        raise ValueError("corrupt seen entry")
                    # v13.26-fix (D11b): QUARANTINE a future-dated
                    # entry instead of corrupting the whole phone
                    # (see _load_seen_journal for the full note):
                    # a transient forward clock jump makes peers
                    # record .seen entries at the jumped time, and
                    # loading them used to fail the whole state
                    # closed.  The entry is authenticated (state
                    # MAC), so a future ts proves a local clock
                    # jump, not tampering -- malformed keys, bad
                    # pubs and non-int ts still raise above.
                    # v13.27-fix (D, round-8 R7-L4): the entry is
                    # kept in the QUARANTINED set, not dropped
                    # from the loaded windows only -- it stays in
                    # the file (see the seen_*_quarantine fields
                    # in _save_state_inner) until the clock catches
                    # up, so a save inside the poison window can
                    # no longer fold it out for good and reopen
                    # the fetch/proof replay it was recorded to
                    # close.  The D11b quarantine against total
                    # store-DoS is unchanged: a future entry is
                    # still excluded from the live windows, so it
                    # can never poison a store/commit decision --
                    # it is visible ONLY to the replay check.
                    # fix-prep 12/19: seen ts is the PEER's own
                    # clock at record time, so ts > now proves
                    # the clock moved back since recording --
                    # quarantine bucket, never live (the old
                    # now+CLOCK_SKEW threshold let due future
                    # entries re-enter live and refill the cap).
                    if ts > now_s():
                        quarantined[(parts[0], parts[1], parts[2])] = ts
                        continue
                    if ts >= now_s() - 2 * CLOCK_SKEW:
                        out[(parts[0], parts[1], parts[2])] = ts
                # v13.28-fix (C, R8-L4): no per-key raise here --
                # the merged live + quarantine per-key counts are
                # trimmed from the quarantine by
                # _trim_quarantine_to_cap after the merge below.
                return out, quarantined

            def parse_quarantine(name, cap):
                # The persisted quarantined set (v13.27-fix D,
                # R7-L4): same key/ts validation as parse_seen,
                # but no time filtering here -- _fold_quarantined
                # below decides, per entry, whether it is still
                # future (stays quarantined), due (rejoins its
                # live window) or expired (dropped).  Absent on
                # pre-fix files: {}.
                raw_q = data.get(name, {})
                # v13.28-fix (C, R8-L4): same as parse_seen -- no
                # length or per-key raise here; the merged sets
                # are trimmed from the quarantine after the merge.
                if not isinstance(raw_q, dict):
                    raise ValueError("corrupt seen quarantine")
                out = {}
                for k, ts in raw_q.items():
                    parts = k.split("|") if isinstance(k, str) else []
                    if len(parts) != 3 or not _is_int(ts):
                        raise ValueError("corrupt seen quarantine")
                    pub_from_b64(parts[0])
                    if not (_is_hex(parts[1], 16) or _is_hex(parts[1], 32)) \
                            or not _is_str(parts[2], 1, 64):
                        raise ValueError("corrupt seen quarantine")
                    out[(parts[0], parts[1], parts[2])] = ts
                return out
            seen_fetch, _q_fetch = parse_seen(
                "seen_fetch", _MAX_SEEN_FETCH_HARD)
            seen_proof, _q_proof = parse_seen(
                "seen_proof", _MAX_SEEN_PROOF_HARD)
            _q_fetch.update(parse_quarantine(
                "seen_fetch_quarantine", _MAX_SEEN_FETCH_HARD))
            _q_proof.update(parse_quarantine(
                "seen_proof_quarantine", _MAX_SEEN_PROOF_HARD))
            _q_fetch = self._fold_quarantined(
                _q_fetch, seen_fetch, now_s())
            _q_proof = self._fold_quarantined(
                _q_proof, seen_proof, now_s())
            # v13.28-fix (C, R8-L4): an over-cap live + quarantine
            # total no longer corrupts the whole phone -- the
            # excess is dropped from the QUARANTINE (largest-ts
            # first; see _trim_quarantine_to_cap).  A live window
            # alone over the cap still raises there (genuine
            # corruption, fail closed as before).
            self._trim_quarantine_to_cap(
                seen_fetch, _q_fetch, _MAX_SEEN_FETCH_HARD,
                _MAX_SEEN_PER_KEY_HARD)
            self._trim_quarantine_to_cap(
                seen_proof, _q_proof, _MAX_SEEN_PROOF_HARD,
                _MAX_SEEN_PER_KEY_HARD)
            # fix-prep 12/19: a key in quarantine stays there
            # even once its ts is due -- never also live.
            for _k in _q_fetch:
                seen_fetch.pop(_k, None)
            for _k in _q_proof:
                seen_proof.pop(_k, None)
            # Assign only after the whole file validates: a corrupt
            # refresh cannot partially replace good in-memory evidence.
            # v13.22-fixD (L7): age-prune accepted records at load.
            # The finalize prune runs only when a NEW acceptance
            # lands, so a record loaded from disk past the
            # retention horizon otherwise lived on indefinitely,
            # answering duplicates for an order long past the
            # horizon. Same cutoff as the finalize prune
            # (COMMIT_MAX_AGE + CLOCK_SKEW behind the newest clock
            # seen); records newer than the horizon are untouched,
            # and timed (quote) orders are unaffected -- their
            # liveness is judged at prepare/commit time, not here.
            _file_max_seen = data.get("max_seen_ts", 0)
            if not _is_int(_file_max_seen):
                _file_max_seen = 0
            # v13.26-fix (D11b): clamp the file's high-water mark
            # to now + CLOCK_SKEW.  A state file saved under a
            # transient forward clock jump (+900s) carries
            # max_seen_ts in the future; the old shape bound
            # (max_seen_ts <= now + CLOCK_SKEW) then raised "corrupt
            # state shape" on the next full load and bricked the
            # phone (2 poisoned commits -> new commits refused
            # "corrupt state: fail closed").  The value is
            # authenticated (state MAC), so a future mark proves a
            # local clock jump, not tampering; clamping it keeps the
            # accepted-prune cutoff sane for a fresh process loading
            # a poisoned file (the cutoff sits ~7 days in the past
            # either way).  The in-memory mark is deliberately NOT
            # clamped (see the final assignment below) -- a running
            # process keeps its own mark, so the file heals only
            # once the clock catches up or the process restarts.
            # The shape check above now only bounds
            # the range (0..2**53).
            _file_max_seen = min(_file_max_seen, now_s() + CLOCK_SKEW)
            _accept_cutoff = max(now_s(), self._effective_max_seen(),
                                 _file_max_seen) \
                - COMMIT_MAX_AGE - CLOCK_SKEW
            accepted = {
                k: v for k, v in accepted.items()
                if not (isinstance(v.get("accept"), dict)
                        and _is_int(v["accept"].get("ts"))
                        and v["accept"]["ts"] < _accept_cutoff)}
            self.client_revisions = revisions
            self._pinned_revisions = pinned
            # v13.22-fix-E1 (L6): a state file without a device id
            # (pre-fix) gets a fresh one in memory; the next save
            # persists it, and export persists it before copying.
            if "device_id" in data:
                self._device_id = data["device_id"]
            elif self._device_id is None:
                self._device_id = secrets.token_hex(16)
            self._confirmed_markers = confirmed_markers
            self._seen_fetch = seen_fetch
            self._seen_proof = seen_proof
            # v13.27-fix (D, R7-L4): quarantined sets from the
            # file (parse_seen + parse_quarantine, folded above);
            # _load_seen_journal below merges the journal's own
            # future-dated lines into these same sets.
            self._seen_fetch_quarantined = _q_fetch
            self._seen_proof_quarantined = _q_proof
            self.accepted = accepted
            self._executed = executed
            self._consumed_quotes = dict(consumed_in)
            # retention cap also on load: an old state file with
            # more decrypted orders keeps only the most recent
            self.orders_received = orders[-MAX_ORDERS_RETAINED:]
            cust_in = data.get("orders_customer", [])
            if not isinstance(cust_in, list) or len(cust_in) > len(orders) \
                    or not all(_is_str(c, 0, 128) for c in cust_in):
                raise ValueError("corrupt orders_customer")
            cust_in = ([""] * (len(orders) - len(cust_in))
                       + cust_in)
            self._orders_customer = cust_in[-MAX_ORDERS_RETAINED:]
            self.stored = stored
            if _is_int(data.get("beacon_seq"), 0, 2 ** 53):
                self._beacon_seq = max(self._beacon_seq,
                                       data["beacon_seq"])
            self._state_seen = True
            self._state_seen_path = self.state_path
            self._state_corrupt = False
            self._state_hash = state_hash
            self._state_generation = max(self._state_generation,
                                         generation)
            self._state_file_generation = generation
            # v13.26-fix (D11b): the FILE's mark is clamped to
            # now + CLOCK_SKEW (see _file_max_seen above); the
            # in-memory mark is deliberately NOT clamped -- it is
            # an authenticated high-water mark and clamping it
            # broke the R5-L1 ancient-duplicate guard, which
            # relies on an in-memory mark far in the future
            # (test_l1_follower_refuses_ancient_duplicate sets
            # now + 8 days directly).  A future in-memory mark
            # only moves the 7-day ancient/prune horizons by the
            # jump size, and a fresh process loading a poisoned
            # file still gets the clamped file value, so the load
            # can never brick on it.
            self._max_seen_ts = max(
                self._max_seen_ts,
                min(data.get("max_seen_ts", 0), now_s() + CLOCK_SKEW),
                tombstone[3] if tombstone else 0)
            self._load_seen_journal()
        except _EXPECTED_ERRORS:
            self._state_corrupt = True   # fail closed (see docstring)

    def _read_tombstone(self):
        # The .lock file doubles as the anti-rollback tombstone
        # (dual-slot MACed record, see _parse_tombstone_raw):
        # generation + hash of the last durable save, plus anchors
        # proving the seen journal / outbox existed and the highest
        # clock reading seen.  Restoring an older state backup (or
        # deleting state/journal/outbox) while the tombstone
        # remains is detected and fails closed.  Deleting the whole
        # file set is local-device destruction, undetectable here.
        try:
            if not self.state_path:
                return None
            lock_path = self.state_path + ".lock"
            if not os.path.lexists(lock_path):
                return None
            return _parse_tombstone_raw(
                _read_bounded(lock_path, 4096), self.key,
                allow_legacy=self.legacy_migration)
        except _EXPECTED_ERRORS:
            return (2 ** 53, "", True, 0, True, 0, 0, "")

    def _write_tombstone(self, generation=None, state_hash=None,
                         seen=None, max_seen=None, outbox=None,
                         seen_anchor=None):
        """Merge-update the tombstone into the older slot, fsynced.

        Merging (max generation, OR of anchors, max clock) means a
        concurrent anchor update can never roll the tombstone back,
        and writing the inactive slot means a crash tears only the
        new record.  Callers hold the state-file lock on every
        normal path; the merge also bounds standalone races."""
        if not self.state_path:
            return
        current = self._read_tombstone()
        if current and current[1]:
            gen, digest = current[0], current[1]
            seen_flag, clock, outbox_flag = current[2], current[3], \
                current[4]
        else:
            gen, digest = 0, "0" * 64
            seen_flag, clock, outbox_flag = False, 0, False
        seen_epoch, seen_count, seen_tail = (
            current[5], current[6], current[7]) \
            if current and len(current) > 7 else (0, 0, "")
        if seen_anchor is not None and (
                (seen_anchor[0], seen_anchor[1])
                >= (seen_epoch, seen_count)):
            seen_epoch, seen_count, seen_tail = seen_anchor
        if generation is not None and generation >= gen:
            gen = generation
            if state_hash:
                digest = state_hash
        if seen:
            seen_flag = True
        if outbox:
            outbox_flag = True
        clock = max(clock, max_seen or 0, self._max_seen_ts)
        record = "%d %s %d %d %d %d %d %s %s" % (
            gen, digest, 1 if seen_flag else 0, clock,
            1 if outbox_flag else 0, seen_epoch, seen_count,
            seen_tail or "-",
            _tombstone_mac(self.key, gen, digest,
                           1 if seen_flag else 0, clock,
                           1 if outbox_flag else 0,
                           seen_epoch, seen_count, seen_tail))
        payload = record.encode().ljust(TOMBSTONE_SLOT_BYTES - 1) \
            + b"\n"
        lock_path = self.state_path + ".lock"
        # Pick the slot that does not hold the current best record.
        slot = 0
        try:
            raw = _read_bounded(lock_path, 4096) \
                if os.path.lexists(lock_path) else b""
        except _EXPECTED_ERRORS:
            raw = b""
        best = _parse_tombstone_raw(
            raw, self.key,
            allow_legacy=self.legacy_migration) if raw else None
        if best and best[1]:
            for idx in range(2):
                chunk = raw[idx * TOMBSTONE_SLOT_BYTES:
                            (idx + 1) * TOMBSTONE_SLOT_BYTES]
                fields = chunk.strip(
                    b"\x00 \t\r\n").decode(
                        "utf-8", "replace").split()
                if len(fields) in (6, 9) \
                        and fields[0] == str(best[0]) \
                        and fields[1] == best[1]:
                    slot = 1 - idx
                    break
        created = not os.path.lexists(lock_path)
        with os.fdopen(_open_private(lock_path, os.O_RDWR),
                       "r+b") as fh:
            fh.seek(slot * TOMBSTONE_SLOT_BYTES)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if created:
            _fsync_dir_strict(lock_path)

    def _seen_journal_mac(self, entry):
        return hmac.new(_subkey(self.key.priv, "seen-journal-v1"),
                        b"3mac-seen-journal-v1|" + canonical(entry),
                        hashlib.sha256).hexdigest()

    def _fold_quarantined(self, quarantined, window, now):
        """Reconcile a quarantined seen set against its live window
        (v13.27-fix D, round-8 R7-L4): an entry the clock has caught
        up with (ts <= now + skew) rejoins the live window if it is
        still inside it, an entry older than the window is dropped,
        and an entry still in the future stays quarantined.  Returns
        the quarantined set that remains.  `window` is mutated in
        place; `quarantined` is not."""
        # race-fix-clock: fold ONLY when the combined per-key
        # total fits the cap (L4 recovery: 1 live + 127 quar =
        # 128 folds clean). When combined exceeds the cap
        # (angle 12: 128 quar + honest live; angle 19: 100+100)
        # entries stay quarantined -- exact-key replay still
        # consulted, honest fetch not blocked by a full live cap.
        live_per = {}
        for k in window:
            live_per[k[0]] = live_per.get(k[0], 0) + 1
        quar_per = {}
        for k in quarantined:
            quar_per[k[0]] = quar_per.get(k[0], 0) + 1
        kept = {}
        for k, ts in quarantined.items():
            if ts < now - 2 * CLOCK_SKEW:
                continue
            _combined = live_per.get(k[0], 0) + quar_per.get(k[0], 0)
            if ts <= now + CLOCK_SKEW and (_combined
                    < MAX_SEEN_PROOF_PER_KEY or (_combined
                    == MAX_SEEN_PROOF_PER_KEY
                    and getattr(self, "_seen_initial_load", False))):
                window[k] = max(window.get(k, 0), ts)
            else:
                kept[k] = ts
        return kept

    @staticmethod
    def _seen_near_count(window, qwindow, pub, now):
        """Count seen entries that can plausibly block a fetch
        arriving NOW (v13.30-fix-C, round-11 M8): entries with
        ts <= now + 2*CLOCK_SKEW only.  An entry more than a full
        replay window in the future was recorded under a forward
        clock jump that has since ended; counting it toward the
        per-key / global fullness check let a 1h jump block an
        honest fetch for the same pub with "window full" until
        T0+1501s (Muse attack-10 M8), even though no replay was
        possible -- the exact-key replay check below still
        consults the FULL live + quarantined sets, so replay
        protection for those ids is unchanged.  The load-cap
        concern that made R8-L4 count the quarantine (accumulation
        past the 4096 load cap across jump cycles) is still
        handled at load time by _trim_quarantine_to_cap, which
        drops excess quarantined entries (largest-ts first) rather
        than bricking the phone.  Returns (own_near, total_near).
        """
        # race-fix-clock: count quarantined entries only when
        # DUE (ts <= now+CLOCK_SKEW) AND the combined per-key
        # total fits the cap. Far-future quar excluded (M8);
        # over-cap quar excluded so honest fetch passes beside a
        # full quarantine (angles 12/19); due in-cap quar counts
        # (near_count unit: 2 live + 1 quar = 3 at catch-up).
        horizon = now + 2 * CLOCK_SKEW
        live_per = {}
        for k in window:
            live_per[k[0]] = live_per.get(k[0], 0) + 1
        quar_per = {}
        for k in qwindow:
            quar_per[k[0]] = quar_per.get(k[0], 0) + 1
        def _q_counts(k, v):
            return v <= now + CLOCK_SKEW and live_per.get(k[0], 0) \
                + quar_per.get(k[0], 0) <= MAX_SEEN_PROOF_PER_KEY
        own = sum(1 for k, v in window.items()
                  if k[0] == pub and v <= horizon) \
            + sum(1 for k, v in qwindow.items()
                  if k[0] == pub and _q_counts(k, v))
        total = sum(1 for v in window.values() if v <= horizon) \
            + sum(1 for k, v in qwindow.items() if _q_counts(k, v))
        return own, total

    def _trim_quarantine_to_cap(self, window, qwindow, cap, per_key_cap):
        """Drop excess QUARANTINED entries so a live window +
        quarantine over the hard cap loads instead of going
        corrupt (v13.28-fix C, R8-L4).  Only quarantined entries
        are ever dropped, largest-ts first (furthest in the
        future: the protection they carry is the least imminent,
        and they would occupy the quarantine longest), ties broken
        by key for determinism; live entries are never dropped --
        dropping one would reopen the fetch/proof replay it was
        recorded to close.  A live window already over the cap,
        or a live per-key count already over the cap, is genuine
        corruption (the fixed live checks below can never produce
        it) and still raises.  Trade-off, stated plainly: a
        dropped quarantined entry reopens replay for exactly that
        (pub, req, order_id) inside its window, but only once the
        quarantine is already past the cap -- the alternative was
        bricking the whole phone (corrupt on every load) for an
        unbounded time, which is strictly worse.  Mutates
        `qwindow` in place; `window` is read-only here."""
        if len(window) > cap:
            raise ValueError("corrupt seen window over cap")
        _live_per_key = {}
        for pub, _req, _oid in window:
            _live_per_key[pub] = _live_per_key.get(pub, 0) + 1
        for _pub, _n in _live_per_key.items():
            if _n > per_key_cap:
                raise ValueError("corrupt seen window per-key")
        # race-fix-clock: COMBINED caps on INITIAL load only
        # (L4 invariant total per key = 128 after reload);
        # on refresh, separate caps so honest live arrivals do
        # not erode quarantine replay evidence (angles 12/19).
        _initial = getattr(self, "_seen_initial_load", False)
        while (len(window) + len(qwindow) > cap if _initial
               else len(qwindow) > cap) and qwindow:
            _k = max(qwindow,
                     key=lambda k: (qwindow[k], k))
            del qwindow[_k]
        _per_key = dict(_live_per_key) if _initial else {}
        for pub, _req, _oid in qwindow:
            _per_key[pub] = _per_key.get(pub, 0) + 1
        for _pub, _n in list(_per_key.items()):
            while _n > per_key_cap:
                _cands = [k for k in qwindow if k[0] == _pub]
                if not _cands:
                    raise ValueError("corrupt seen window per-key")
                _k = max(_cands,
                         key=lambda k: (qwindow[k], k))
                del qwindow[_k]
                _n -= 1

    @staticmethod
    def _demote_seen_live_to_cap(window, qwindow, cap, per_key_cap):
        """Move excess LIVE seen entries back to quarantine so a
        fold never bricks the phone (v13.29-fix C, round-9 R9-L10):
        the seen journal is append-only evidence, so at the moment
        the clock catches up with a batch of future-dated entries
        they ALL rejoin the live window at once -- 100 fetches at
        T0 + 100 at T0+601 fold to 201 live entries against the 128
        per-key cap, and _trim_quarantine_to_cap above raises on a
        live window over the cap, which _load_seen_journal turns
        into corrupt=True for up to 300s (measured: fetches at
        T0+301..T0+600 return "not stored", self-healing only at
        T0+601; a 4097-entry seeded journal corrupts the same way
        at its fold).  Demoted entries stay visible to the replay
        check (fetch/proof consult the quarantined sets too) and
        rejoin the live window on a later load once room frees up;
        only the trim step below can drop one outright, largest-ts
        first, exactly as R8-L4 already drops excess quarantined
        entries -- so the net dropped set is the oldest entries
        when the quarantine holds only demoted ones.  Smallest-ts
        first is deliberate: an entry dropped outright loses the
        least remaining replay protection (it expires soonest).
        Mutates `window` and `qwindow` in place.  The STATE-file
        path (_load_state) deliberately does NOT demote: a live
        window over the cap in the state file itself can only be
        hand-crafted (every save refuses it), so there it still
        fails closed as genuine corruption."""
        while len(window) > cap:
            _k = min(window, key=lambda k: (window[k], k))
            qwindow[_k] = max(qwindow.get(_k, 0), window.pop(_k))
        _per_key = {}
        for pub, _req, _oid in window:
            _per_key[pub] = _per_key.get(pub, 0) + 1
        for _pub, _n in list(_per_key.items()):
            while _n > per_key_cap:
                _cands = [k for k in window if k[0] == _pub]
                if not _cands:
                    break
                _k = min(_cands, key=lambda k: (window[k], k))
                qwindow[_k] = max(qwindow.get(_k, 0),
                                  window.pop(_k))
                _n -= 1

    def _load_seen_journal(self):
        """Append-only seen-window journal: fetch/proof persist one
        MACed line instead of rewriting the whole state file.

        Corruption FAILS CLOSED: a torn/malformed/tampered line is
        never silently skipped, because skipping a replay-window
        entry reopens fetch/proof replay.  Read under the journal
        flock so a concurrent append/compaction cannot tear the
        snapshot.  Legacy un-MACed lines are corruption too (the
        replay window is 10 minutes; an operator repairing one
        waits it out, then replaces it with an empty private file).
        A journal that existed (anchored in the tombstone) and then
        vanished is corruption too: deleting it would silently
        reopen fetch/proof replay."""
        if not self.state_path:
            return
        jpath = self.state_path + ".seen"
        if not os.path.lexists(jpath):
            tombstone = self._read_tombstone()
            if tombstone and tombstone[2]:
                self._state_corrupt = True
            # candidate10 (M15): no journal, no journaled marks
            # -- a repeat persist must attempt the append (and
            # surface the recreation/error), never skip on a
            # mark whose line is gone.
            self._seen_journaled = {}
            return
        try:
            with _file_lock(jpath, os.O_RDWR, create=False) as fh:
                size = os.fstat(fh.fileno()).st_size
                if size > MAX_SEEN_JOURNAL_BYTES:
                    raise ValueError("seen journal too large")
                fh.seek(0)
                raw = fh.read(MAX_SEEN_JOURNAL_BYTES + 1)
                if len(raw) > MAX_SEEN_JOURNAL_BYTES:
                    raise ValueError("seen journal too large")
            if raw and not raw.endswith(b"\n"):
                raise ValueError("seen journal torn tail")
            cutoff = now_s() - 2 * CLOCK_SKEW
            fetch = dict(self._seen_fetch)
            proof = dict(self._seen_proof)
            # v13.27-fix (D, round-8 R7-L4): start from the
            # quarantined sets the state file just loaded, so a
            # journal line for a future-dated entry is not the
            # only copy -- and a state file saved by this version
            # already carries the quarantine fields.
            qfetch = dict(self._seen_fetch_quarantined)
            qproof = dict(self._seen_proof_quarantined)
            _journal_macs = []
            _journaled = {}
            for line in raw.splitlines():
                entry = _strict_json(line)
                if not isinstance(entry, list) or len(entry) != 6:
                    raise ValueError("corrupt seen journal entry")
                kind, pub, req, oid, ts, mac = entry
                _journal_macs.append(mac)
                if kind not in ("fetch", "proof") or not _is_int(ts) \
                        or not (_is_hex(req, 16) or _is_hex(req, 32)) \
                        or not _is_str(oid, 1, 64) \
                        or not _is_hex(mac, 64) \
                        or not hmac.compare_digest(
                            mac, self._seen_journal_mac(entry[:5])):
                    raise ValueError("corrupt seen journal entry")
                # candidate10 (M15): this MAC-valid line is
                # durable evidence in the current journal, so a
                # repeat persist at an equal-or-older ts needs
                # no second line.  Collected locally and only
                # installed after the whole journal validates
                # (rollback anchor included) below.
                _jk = (kind, (pub, req, oid))
                if _journaled.get(_jk, -1) < ts:
                    _journaled[_jk] = ts
                if ts > now_s():
                    # fix-prep 12/19: as parse_seen -- any future
                    # ts is jump-recorded, quarantine bucket.
                    # v13.26-fix (D11b): QUARANTINE a future-dated
                    # entry instead of corrupting the whole phone.
                    # A transient forward clock jump (+900s) makes
                    # peers record .seen entries at the jumped time;
                    # when the clock returns, loading them used to
                    # set _state_corrupt and refuse ALL stores until
                    # the clock caught up (2 poisoned commits ->
                    # 4/5 peers corrupt, new prepares DRAFT).  The
                    # entry is MACed under the phone's own key, so
                    # a future ts proves a local clock jump, not
                    # tampering -- a bad MAC still raises above.
                    # v13.27-fix (D, round-8 R7-L4): the entry is
                    # kept in the QUARANTINED set (below), not
                    # dropped: it stays visible to the replay check
                    # even though it is excluded from the live
                    # windows, so a save inside the poison window
                    # can no longer fold it out of existence and
                    # reopen the fetch/proof replay it was recorded
                    # to close.  The line stays in the journal file
                    # and is re-admitted to the live window by a
                    # later load once now catches up (ts <= now +
                    # skew), so the quarantine is self-healing.
                    # Genuine corruption (bad MAC, malformed line,
                    # torn tail, over-cap, vanished journal) still
                    # fails closed exactly as before (same for the
                    # folded windows in _load_state's parse_seen).
                    pub_from_b64(pub)
                    _qwindow = qfetch if kind == "fetch" else qproof
                    _qwindow[(pub, req, oid)] = max(
                        _qwindow.get((pub, req, oid), 0), ts)
                    continue
                pub_from_b64(pub)
                if ts < cutoff:
                    continue
                window = fetch if kind == "fetch" else proof
                _qw = qfetch if kind == "fetch" else qproof
                key = (pub, req, oid)
                if key in _qw:
                    # fix-prep 12/19: quarantine origin is
                    # durable (state quarantine field); a due
                    # journal line for a quarantined key must
                    # not re-enter the live window.
                    _qw[key] = max(_qw[key], ts)
                    continue
                window[key] = max(window.get(key, 0), ts)
            # candidate7 (attack J20): prefix rollback of the
            # journal (valid lines truncated away) is detected
            # against the tombstone anchor.  One extra line is
            # the crash-lag shape (append landed, anchor write
            # did not) and is accepted; anything shorter, or a
            # different tail, fails closed.
            _tomb = self._read_tombstone()
            if _tomb and len(_tomb) > 7 \
                    and (_tomb[6] > 0 or _tomb[7]):
                _n = len(_journal_macs)
                _anchored = _tomb[6] or 1
                _exact = _n == _anchored and _journal_macs \
                    and _journal_macs[-1] == _tomb[7]
                _lag = _n == _anchored + 1 \
                    and len(_journal_macs) >= 2 \
                    and _journal_macs[-2] == _tomb[7]
                if not (_exact or _lag):
                    raise ValueError(
                        "seen journal rolled back: fail closed")
            # Entries quarantined at an earlier load whose clock
            # has now caught up rejoin their live window here.
            qfetch = self._fold_quarantined(qfetch, fetch, now_s())
            qproof = self._fold_quarantined(qproof, proof, now_s())
            for window, qwindow, cap in (
                    (fetch, qfetch, _MAX_SEEN_FETCH_HARD),
                    (proof, qproof, _MAX_SEEN_PROOF_HARD)):
                # v13.29-fix (C, R9-L10): demote excess live
                # entries to quarantine BEFORE the trim -- the
                # journal fold above can legitimately push the
                # live window past its cap at the catch-up
                # instant, and that must never read as corruption.
                self._demote_seen_live_to_cap(
                    window, qwindow, cap, _MAX_SEEN_PER_KEY_HARD)
                # v13.28-fix (C, R8-L4): same as _load_state --
                # drop the excess from the quarantine instead of
                # corrupting the whole phone (the demote above
                # guarantees the live window is within cap here,
                # so the trim's live-over-cap raise cannot fire
                # on this path).
                self._trim_quarantine_to_cap(
                    window, qwindow, cap, _MAX_SEEN_PER_KEY_HARD)
            self._seen_fetch, self._seen_proof = fetch, proof
            self._seen_fetch_quarantined = qfetch
            self._seen_proof_quarantined = qproof
            # candidate10 (M15): replace, never merge -- the
            # journal just read is the whole truth about which
            # lines exist now (a twin's compaction truncates it,
            # and stale marks must not skip appends whose lines
            # that truncation removed).
            self._seen_journaled = _journaled
        except _EXPECTED_ERRORS:
            # Unified with every other boundary: any expected
            # malformed-input failure is corruption (fail closed);
            # programming errors (RuntimeError lock inversion,
            # MemoryError) still surface instead of being hidden.
            self._state_corrupt = True
            # candidate10 (M15): a journal that failed validation
            # vouches for no lines; clear the marks so a repeat
            # persist attempts the write and surfaces the error
            # instead of silently skipping.
            self._seen_journaled = {}

    def _persist_seen(self, kind, key, ts):
        if not self.state_path:
            return
        # candidate10 (M20): a stopped phone writes nothing
        # durable; the caller treats this like any save failure
        # and refuses the fetch/proof instead of acking it.
        if getattr(self, "_stopped", False):
            raise OSError(
                "phone stopped: refusing durable seen write")
        if kind not in ("fetch", "proof") or not _is_int(ts):
            raise ValueError("bad seen entry")
        jpath = self.state_path + ".seen"
        # candidate10 (M15): dedupe at append time.  If the
        # current journal already holds this exact entry at an
        # equal-or-newer ts, that line is the durable evidence
        # (a newer ts only extends the replay window, so an
        # older-or-equal repeat adds nothing) and re-appending
        # it is pure disk/write growth -- measured 1,000 lines
        # / 208,000 bytes for 1,000 repeats of one entry.  A
        # strictly newer ts still appends (it extends the
        # window).  The skip is taken only while the journal
        # is still a regular file: a journal deleted or
        # replaced live (e.g. by a directory, attack M5) falls
        # through to the append path, which recreates it or
        # raises explicitly exactly as before; a journal
        # truncated behind our back is caught by the tombstone
        # anchor on the next load, fail-closed.
        _journaled = getattr(self, "_seen_journaled", None)
        if _journaled is None:
            _journaled = self._seen_journaled = {}
        _jk = (kind, (key[0], key[1], key[2]))
        if _journaled.get(_jk, -1) >= ts:
            try:
                if _stat_isreg(os.lstat(jpath).st_mode):
                    return
            except OSError:
                pass
        entry = [kind, key[0], key[1], key[2], ts]
        _entry_mac = self._seen_journal_mac(entry)
        line = canonical(entry + [_entry_mac]) + b"\n"
        _compacted = False
        _epoch = 0
        with _file_lock(jpath, os.O_RDWR | os.O_APPEND) as fh:
            size = os.fstat(fh.fileno()).st_size
            if size + len(line) > MAX_SEEN_JOURNAL_BYTES:
                # Compact instead of bricking forever: fold the
                # in-memory windows (refreshed under the state lock
                # by the caller) into state, restart the journal.
                # An already-oversized journal (crash-torn truncate
                # revert) heals the same way; the folded windows are
                # what fetch/proof just checked against.
                self._save_state()
                # candidate7 (J20): new journal epoch anchored
                # BEFORE the truncate, so a crash mid-compact
                # reads as a fresh journal, not a rollback.
                _tomb = self._read_tombstone()
                _epoch = (_tomb[5] + 1) if _tomb \
                    and len(_tomb) > 7 else 1
                self._write_tombstone(
                    seen=True, seen_anchor=(_epoch, 0, ""))
                fh.seek(0)
                fh.truncate(0)
                size = 0
                _compacted = True
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
            fh.seek(0)
            # candidate8 (attack K19): count the whole journal,
            # not a cap-sized prefix -- a lowered cap made the
            # anchor count 0 and the pre-compaction journal
            # swapped back in as current.
            _count = fh.read(
                os.fstat(fh.fileno()).st_size).count(b"\n")
            # candidate10 (M15): the line is durable now, so it
            # vouches for itself on repeats.  A compaction just
            # truncated every earlier line away (folded into
            # the state file by the _save_state above), so its
            # marks are cleared first -- a repeat of a folded
            # entry appends one fresh line rather than trusting
            # a mark whose line no longer exists.  Done only
            # after the write+fsync landed: a failed append
            # leaves the marks untouched and a retry re-appends.
            if _compacted:
                _journaled.clear()
            if _journaled.get(_jk, -1) < ts:
                _journaled[_jk] = ts
            if not size:
                # First creation: the directory entry itself must be
                # durable before the blob/proof is returned, else
                # power loss can lose the journal name and reopen
                # replay inside the window.
                _fsync_dir_strict(jpath)
        # Anchor the journal (existence + J20 count/tail) in
        # the tombstone after the append is durable; a crash
        # before this leaves the one-line-lag shape the loader
        # accepts, never a bricked phone.
        tombstone = self._read_tombstone()
        if not _compacted:
            _epoch = tombstone[5] if tombstone \
                and len(tombstone) > 7 else 0
        self._write_tombstone(
            seen=True,
            seen_anchor=(_epoch, _count, _entry_mac))

    def _live_confirmed_marker(self, nonce):
        """Return the confirmed marker for nonce iff it is unexpired,
        pruning an expired one from memory (the next state save drops
        it from the file too).  Callers hold _lock.  An expired marker
        is dead dedupe evidence -- its commit can never be accepted
        again -- so every read must treat it as absent, not only the
        full-cache prune in _persist_confirmed_marker: otherwise the
        same client_request_id stays blocked forever after its order
        expires.  A live marker is returned unchanged, so the twin /
        already-confirmed-elsewhere dedupe is unaffected."""
        marker = self._confirmed_markers.get(nonce)
        if marker is None:
            return None
        if _is_int(marker.get("expiry")) \
                and marker["expiry"] < now_s():
            self._confirmed_markers.pop(nonce, None)
            return None
        return marker

    @staticmethod
    def _record_deliverable(record):
        """True iff a prior CONFIRMED_LOCAL record could still be
        accepted if re-presented right now (v13.22-fixB, M4): the
        receipts must still be live by _confirm's own bar, the
        commit must still be inside the restaurant's COMMIT_MAX_SKEW
        freshness gate (a commit older than that is refused as
        "commit expired" on arrival, however live its receipts
        are), and its 7-day commit expiry must not have passed.
        Anything unparseable is treated as deliverable: a record we
        cannot judge must not be healed away -- fail closed by
        returning it, as before."""
        try:
            if not isinstance(record, dict):
                return True
            commit = record.get("commit")
            if not isinstance(commit, dict):
                return True
            if _is_int(commit.get("expiry")) \
                    and commit["expiry"] < now_s():
                return False
            if _is_int(commit.get("ts")) \
                    and now_s() - commit["ts"] > COMMIT_MAX_SKEW:
                return False
            # candidate6 (attack round2 G10): a commit minted
            # under a forward-skewed clock (ts far ahead of the
            # corrected clock) can never pass the restaurant's
            # future-skew gate; it is not deliverable, so the
            # confirm heal drops it and re-mints at real time
            # instead of returning it forever.
            if _is_int(commit.get("ts")) \
                    and commit["ts"] > now_s() + COMMIT_FUTURE_SKEW:
                return False
            receipts = record.get("receipts")
            if isinstance(receipts, list):
                for r in receipts:
                    if isinstance(r, dict) and _is_int(r.get("expiry")) \
                            and r["expiry"] < now_s() + MIN_TTL:
                        return False
            return True
        except _EXPECTED_ERRORS:
            return True

    def _drop_confirmed_record(self, nonce, record):
        """Remove ONE dead confirmed record -- this identity, this
        exact commit (nonce + basket hash + commit ts) -- from
        memory, the durable marker, and the outbox file, so the same
        client_request_id can be re-prepared (v13.22-fixB, M3/M4).
        Callers hold _lock and _state_file_lock.  Never raises:
        returns True iff nothing of this exact record remains.
        Scope is strict: a different record under the same nonce
        (different hash/ts) or a marker for a different basket
        refuses the drop -- the twin guard's evidence is never
        removed on another record's behalf.  Unparsable outbox
        lines are preserved byte-for-byte.  If the state save fails
        after the outbox rewrite, the removed lines are re-appended
        and the in-memory snapshots restored, so a half-drop can
        only fail closed (DRAFT), never mint a duplicate."""
        try:
            if not isinstance(record, dict) \
                    or not isinstance(record.get("commit"), dict):
                return False
            commit = record["commit"]
            basket_hash = commit.get("hash")
            commit_ts = commit.get("ts")
            if not _is_hex(nonce, 32) or not _is_hex(basket_hash, 64) \
                    or not _is_int(commit_ts):
                return False
            mem = self._confirmed.get(nonce)
            if mem is not None:
                if not isinstance(mem, dict) \
                        or not isinstance(mem.get("commit"), dict) \
                        or mem["commit"].get("hash") != basket_hash \
                        or mem["commit"].get("ts") != commit_ts:
                    return False
            marker = self._confirmed_markers.get(nonce)
            if marker is not None \
                    and marker.get("hash") != basket_hash:
                return False
            removed = []
            if self.outbox_path and os.path.lexists(self.outbox_path):
                tmp = self.outbox_path + ".drop-tmp." + str(os.getpid())
                try:
                    with _file_lock(self.outbox_path, os.O_RDWR,
                                    create=False) as fh:
                        fh.seek(0)
                        if os.fstat(fh.fileno()).st_size \
                                > MAX_OUTBOX_BYTES:
                            return False
                        data = fh.read()
                    kept = []
                    for line in data.splitlines(keepends=True):
                        drop = False
                        try:
                            parsed = _strict_json(line)
                            c = parsed.get("commit") \
                                if isinstance(parsed, dict) else None
                            drop = isinstance(c, dict) \
                                and c.get("nonce") == nonce \
                                and c.get("customer_pub") \
                                == self.key.pub_b64 \
                                and c.get("hash") == basket_hash \
                                and c.get("ts") == commit_ts
                        except _EXPECTED_ERRORS:
                            drop = False
                        if drop:
                            removed.append(line)
                        else:
                            kept.append(line)
                    if removed:
                        fd = _open_private(
                            tmp, os.O_WRONLY | os.O_TRUNC)
                        try:
                            with os.fdopen(fd, "wb") as out:
                                out.write(b"".join(kept))
                                out.flush()
                                os.fsync(out.fileno())
                        except BaseException:
                            os.close(fd)
                            raise
                        os.replace(tmp, self.outbox_path)
                        _fsync_dir(self.outbox_path)
                finally:
                    try:
                        if os.path.lexists(tmp):
                            os.unlink(tmp)
                    except OSError:
                        pass
            markers_snapshot = dict(self._confirmed_markers)
            self._confirmed.pop(nonce, None)
            self._confirmed_markers.pop(nonce, None)
            try:
                if self.state_path and marker is not None:
                    self._save_state()
            except _EXPECTED_ERRORS:
                self._confirmed_markers = markers_snapshot
                if mem is not None:
                    self._confirmed[nonce] = mem
                if removed:
                    try:
                        with _file_lock(
                                self.outbox_path,
                                os.O_RDWR | os.O_APPEND) as fh:
                            fh.write(b"".join(removed))
                            fh.flush()
                            os.fsync(fh.fileno())
                    except _EXPECTED_ERRORS:
                        pass
                return False
            return True
        except _EXPECTED_ERRORS:
            return False

    def _persist_confirmed_marker(self, nonce, basket_hash, expiry):
        """Record nonce->hash in shared durable state (locks held,
        state refreshed).  This is the cross-instance dedupe anchor:
        memory and a per-instance outbox cannot stop a twin instance
        with a different/no outbox confirming a different basket
        under the same nonce.  Returns True iff the marker is
        durable (or there is no state file to anchor it in)."""
        if not self.state_path:
            return True
        marker = self._live_confirmed_marker(nonce)
        if marker is not None:
            return marker.get("hash") == basket_hash
        if len(self._confirmed_markers) >= MAX_CONFIRMED_CACHE:
            now_ts = now_s()
            self._confirmed_markers = {
                k: v for k, v in self._confirmed_markers.items()
                if v.get("expiry", 0) >= now_ts}
            if len(self._confirmed_markers) >= MAX_CONFIRMED_CACHE:
                return False   # never evict live dedupe evidence
        self._confirmed_markers[nonce] = {"hash": basket_hash,
                                          "expiry": expiry}
        try:
            self._save_state()
        except _EXPECTED_ERRORS:
            # Roll back memory; if the replace landed, the cleared
            # hash cache makes the next refresh reload the marker.
            self._confirmed_markers.pop(nonce, None)
            return False
        return True

    def _refresh_state(self):
        """Reload durable state if present; return True iff usable.
        Callers hold _lock (and the state-file lock for writes).  This
        is the recovery path: repaired valid state clears corruption,
        still-corrupt/missing state keeps every operation closed."""
        if self.state_path:
            self._load_state()
        return not self._state_corrupt

    def _cap_pinned_revisions(self, now_ts):
        """v13.22-fix-E1 (L1): prune pinned revisions by AGE, then
        by count only as a last resort. A pin is live evidence
        only while a peer can still hold the stored blob it
        protects against downgrading (STORE_TTL, plus CLOCK_SKEW
        on either side); older pins are dropped even if the
        general table still has room, and a pin inside the window
        is never dropped for a newer crid -- that was the L1 hole
        (the 4096 cap evicted the oldest pin first). The count cap
        (65536) evicts oldest-ts first only when the age prune
        still leaves the table over cap, i.e. after >65536 distinct
        live crids in one hour -- documented residual, see the
        fix report."""
        cutoff = now_ts - PINNED_REVISION_MAX_AGE
        self._pinned_revisions = {
            k: v for k, v in self._pinned_revisions.items()
            if isinstance(v, dict) and _is_int(v.get("ts"))
            and v["ts"] >= cutoff}
        while len(self._pinned_revisions) > MAX_PINNED_REVISIONS:
            oldest = min(self._pinned_revisions,
                         key=lambda k: self._pinned_revisions[k].get(
                             "ts", 0))
            self._pinned_revisions.pop(oldest)

    def _merge_latest_durable_before_save(self):
        """candidate4 (attack E16): if the durable file moved since
        this instance last validated it (a twin instance on the same
        state_path saved first), reload the landed state and UNION
        this instance's unsaved durable records into it before
        saving.  Loaded (newer-generation) records win conflicts;
        monotonic evidence (executed/consumed/seen) merges by max.
        A rolled-back/corrupt landed file fails closed via
        _load_state, exactly as a refresh would."""
        if not self.state_path or self._state_corrupt:
            return
        if not os.path.lexists(self.state_path):
            return
        try:
            landed_hash = sha256_hex(_read_bounded(
                self.state_path, MAX_STATE_BYTES))
        except _EXPECTED_ERRORS:
            return   # inner save/load paths fail closed on it
        if landed_hash == self._state_hash:
            return
        local = {
            "stored": copy.deepcopy(self.stored),
            "accepted": copy.deepcopy(self.accepted),
            "executed": dict(self._executed),
            "executed_pending": list(self._executed_pending),
            "consumed": dict(self._consumed_quotes),
            "orders": copy.deepcopy(self.orders_received),
            "orders_customer": list(self._orders_customer),
            "revisions": copy.deepcopy(self.client_revisions),
            "pinned": copy.deepcopy(self._pinned_revisions),
            "confirmed": copy.deepcopy(self._confirmed_markers),
            "seen_fetch": dict(self._seen_fetch),
            "seen_proof": dict(self._seen_proof),
            "seen_fetch_q": dict(self._seen_fetch_quarantined),
            "seen_proof_q": dict(self._seen_proof_quarantined),
            "beacon_seq": self._beacon_seq,
            "max_seen": self._max_seen_ts,
            "device_id": self._device_id,
            "quar_persisted": self._quar_persisted,
        }
        self._load_state()
        if self._state_corrupt:
            raise OSError("corrupt state: refusing to overwrite")

        def union_loaded_wins(loaded, mine, cap=None):
            merged = dict(mine)
            merged.update(loaded)
            if cap is not None and len(merged) > cap:
                kept = dict(loaded)
                for k, v in mine.items():
                    if len(kept) >= cap:
                        break
                    kept.setdefault(k, v)
                return kept
            return merged

        def union_max(loaded, mine, cap=None):
            merged = dict(mine)
            for k, v in loaded.items():
                if k not in merged or merged[k] < v:
                    merged[k] = v
            if cap is not None and len(merged) > cap:
                merged = dict(sorted(
                    merged.items(), key=lambda kv: kv[1],
                    reverse=True)[:cap])
            return merged

        self.stored = union_loaded_wins(
            self.stored, local["stored"], MAX_STORED)
        self.accepted = union_loaded_wins(
            self.accepted, local["accepted"], MAX_ACCEPTED)
        self.client_revisions = union_loaded_wins(
            self.client_revisions, local["revisions"])
        self._pinned_revisions = union_loaded_wins(
            self._pinned_revisions, local["pinned"])
        self._confirmed_markers = union_loaded_wins(
            self._confirmed_markers, local["confirmed"],
            MAX_CONFIRMED_CACHE)
        self._consumed_quotes = union_max(
            self._consumed_quotes, local["consumed"])
        self._seen_fetch = union_max(
            self._seen_fetch, local["seen_fetch"],
            _MAX_SEEN_FETCH_HARD)
        self._seen_proof = union_max(
            self._seen_proof, local["seen_proof"],
            _MAX_SEEN_PROOF_HARD)
        self._seen_fetch_quarantined = union_max(
            self._seen_fetch_quarantined, local["seen_fetch_q"],
            _MAX_SEEN_FETCH_HARD)
        self._seen_proof_quarantined = union_max(
            self._seen_proof_quarantined, local["seen_proof_q"],
            _MAX_SEEN_PROOF_HARD)
        loaded_executed = dict(self._executed)
        self._executed = union_max(loaded_executed,
                                   local["executed"])
        pending = list(self._executed_pending)
        pending_digests = {d for d, _t in pending}
        for digest, ts in local["executed_pending"]:
            if digest not in pending_digests and (
                    digest not in loaded_executed
                    or loaded_executed[digest] != ts):
                pending.append((digest, ts))
                pending_digests.add(digest)
        for digest, ts in local["executed"].items():
            if digest not in loaded_executed \
                    and digest not in pending_digests:
                pending.append((digest, ts))
                pending_digests.add(digest)
        self._executed_pending = pending
        # Orders: append local orders the landed file does not hold
        # (multiset difference), keeping customer alignment.
        def order_key(order):
            try:
                return canonical(order)
            except _EXPECTED_ERRORS:
                return repr(order).encode()
        landed_counts = {}
        for order in self.orders_received:
            k = order_key(order)
            landed_counts[k] = landed_counts.get(k, 0) + 1
        extra_orders, extra_customers = [], []
        for i, order in enumerate(local["orders"]):
            k = order_key(order)
            if landed_counts.get(k, 0):
                landed_counts[k] -= 1
            else:
                extra_orders.append(order)
                extra_customers.append(
                    local["orders_customer"][i]
                    if i < len(local["orders_customer"]) else "")
        if extra_orders:
            room = MAX_ORDERS_RETAINED - len(self.orders_received)
            if room > 0:
                self.orders_received = (
                    self.orders_received + extra_orders[:room])
                self._orders_customer = (
                    self._orders_customer + extra_customers[:room])
        self._beacon_seq = max(self._beacon_seq,
                               local["beacon_seq"])
        self._max_seen_ts = max(self._max_seen_ts,
                                local["max_seen"])
        if self._device_id is None:
            self._device_id = local["device_id"]
        self._quar_persisted = bool(
            self._quar_persisted or local["quar_persisted"])

    def _save_state(self):
        # v13.22-fixD (L9): track in-flight durable writes so
        # stop() can wait for them (bounded, same 5s bound as the
        # handler wait). The counter lives on this wrapper so every
        # caller -- handler thread or client-interface thread --
        # is tracked the same way; the body is unchanged.
        if not self.state_path:
            return
        me = threading.current_thread()
        with self._saves_cv:
            # candidate10 (M20): check-and-register atomically
            # against stop()'s flag set (same condition lock):
            # a save starting after stop() drained refuses
            # explicitly and writes nothing, instead of
            # advancing the durable generation past the state
            # the operator froze.  Callers already treat an
            # OSError here as "state save failed" and refuse
            # the operation, so nothing is acked undurably.
            if getattr(self, "_stopped", False):
                raise OSError(
                    "phone stopped: refusing durable state write")
            self._save_threads.add(me)
        try:
            with _state_save_lock(self.state_path):
                self._save_state_inner()
        finally:
            with self._saves_cv:
                self._save_threads.discard(me)
                if not self._save_threads:
                    self._saves_cv.notify_all()

    def _flush_executed_sidecar(self):
        """Flush pending executed digests to the sidecar (v13.26-fixC,
        round-6 D4).  Called at the end of _save_state_inner, AFTER
        the state file replace + tombstone + readback, inside the
        same post-replace try -- so a flush failure clears the
        validated-hash cache and the next load reconciles memory
        with the durable file (which already holds the order and
        the digest in its tail), exactly like the existing
        post-replace failures.  The caller (finalize / rehydration)
        still rolls the digest back out of memory and answers
        "state save failed"; a retry then either re-executes
        cleanly (no restart in between) or collects the stored
        duplicate (after a reload) -- never a second execution.

        Returns True when the sidecar was REBUILT whole (legacy
        migration, a lost sidecar file, or an explicit rebuild
        flag), False when it only appended (or had nothing to
        append).  The caller needs this: a rebuild rewrites the
        sidecar bytes the state file anchored BEFORE the flush,
        so _save_state_inner must re-anchor the state file after
        a rebuild (v13.27-fixB, round-7 R7-M2).

        Two paths: a full rewrite (legacy migration, a lost sidecar
        file, or an explicit rebuild flag) writes the whole index
        packed, via temp + replace; otherwise the pending records
        are appended in one write after truncating any torn tail
        (a crashed append leaves <40 trailing bytes, which would
        misalign every record after it).  The running hash, the
        record count and the complete length advance only after
        the append + fsync succeed, so they always describe the
        durable bytes; a failure leaves the bookkeeping (and the
        pending list) untouched for the next attempt.  Duplicate
        records from a retried flush are benign: parsing takes
        the last ts per digest and the count check counts distinct
        digests."""
        path = _executed_sidecar_path(self.state_path)
        if path is None:
            return False
        pending = list(self._executed_pending)
        if self._executed_sidecar_rebuild \
                or not os.path.lexists(path):
            packed = _pack_executed(self._executed)
            if len(packed) > MAX_EXECUTED_SIDECAR_BYTES:
                raise OSError("executed sidecar too large")
            tmp = path + ".tmp." + str(os.getpid()) + "." \
                + secrets.token_hex(4)
            try:
                with os.fdopen(_open_private(
                        tmp, os.O_WRONLY | os.O_EXCL), "wb") as fh:
                    fh.write(packed)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            _fsync_dir_strict(path)
            self._executed_sidecar_hasher = hashlib.sha256(packed)
            self._executed_sidecar_sha = \
                self._executed_sidecar_hasher.copy().hexdigest()
            self._executed_sidecar_records = len(self._executed)
            self._executed_sidecar_complete_len = len(packed)
            self._executed_pending = []
            self._executed_sidecar_rebuild = False
            return True
        if not pending:
            return False
        blob = b"".join(_pack_executed_record(d, t)
                        for d, t in pending)
        fd = _open_existing_private(
            path, os.O_WRONLY | os.O_APPEND)
        try:
            st = os.fstat(fd)
            if st.st_size < self._executed_sidecar_complete_len:
                raise OSError("executed sidecar shrank during save")
            if st.st_size > self._executed_sidecar_complete_len:
                # Torn tail from a crashed/failed append: drop it
                # before appending, or every later record misaligns.
                os.ftruncate(fd, self._executed_sidecar_complete_len)
            written = os.write(fd, blob)
            if written != len(blob):
                raise OSError("executed sidecar short write")
            os.fsync(fd)
        finally:
            os.close(fd)
        self._executed_sidecar_hasher.update(blob)
        self._executed_sidecar_sha = \
            self._executed_sidecar_hasher.copy().hexdigest()
        self._executed_sidecar_records += len(pending)
        self._executed_sidecar_complete_len += len(blob)
        self._executed_pending = []
        return False

    def _state_file_data(self):
        """Serialize the current live state to canonical file
        bytes (v13.27-fixB: extracted verbatim from
        _save_state_inner so the post-flush re-anchor can write
        the same body again with the updated sidecar anchor).
        The executed summary is read from the CURRENT sidecar
        bookkeeping at call time -- before the flush that is the
        pre-flush anchor, after a rebuild flush the post-flush
        one.  The mutation check refuses to serialize a body
        that changed under us instead of persisting a MAC that
        no longer matches (which would brick the state on the
        next load)."""
        body = {"state_version": STATE_VERSION,
                # candidate6 (attack H2): the MACed body binds
                # the role, so same-key state cannot transplant
                # customer<->restaurant carrying the other
                # role's executed/confirmed evidence.
                "role": self.role,
                "accepted": self.accepted,
                # v13.26-fixC (round-6 D4): the state file
                # carries only the bounded summary of the
                # executed index (tail + count + sidecar
                # anchor); the full set lives in the sidecar
                # and is flushed after the replace below.
                # The old full dict here is what made every
                # accept re-serialize ~78 bytes per execution
                # and bricked the restaurant past ~860k.
                "executed": _executed_summary(
                    self._executed,
                    self._executed_sidecar_sha,
                    self._executed_sidecar_records),
                "consumed_quotes": self._consumed_quotes,
                "orders": self.orders_received,
                "orders_customer": self._orders_customer,
                "stored": self.stored,
                "client_revisions": self.client_revisions,
                "pinned_revisions": self._pinned_revisions,
                "device_id": self._device_id,
                "confirmed": self._confirmed_markers,
                "beacon_seq": self._beacon_seq,
                "generation": self._state_generation,
                "max_seen_ts": self._max_seen_ts,
                "seen_fetch": {"|".join(k): v for k, v in
                               self._seen_fetch.items()},
                "seen_proof": {"|".join(k): v for k, v in
                               self._seen_proof.items()},
                # v13.27-fix (D, round-8 R7-L4): the
                # quarantined seen sets are durable too --
                # without them a save inside a clock-jump
                # window would fold a future-dated entry out
                # of the file for good and reopen its replay.
                "seen_fetch_quarantine": {
                    "|".join(k): v for k, v in
                    self._seen_fetch_quarantined.items()},
                "seen_proof_quarantine": {
                    "|".join(k): v for k, v in
                    self._seen_proof_quarantined.items()}}
        # body aliases the live durable dicts (callers hold _lock,
        # but a caller-held reference -- orders_received, stored
        # -- could still be mutated by another thread mid-save).
        # Serialize the MAC input once, then re-serialize after
        # building the file bytes: any mutation in between is
        # detected and refused BEFORE writing, instead of
        # persisting a MAC that no longer matches the body
        # (which would brick the state as corrupt on next load).
        body_bytes = canonical(
            body, budget_nodes=STATE_CANONICAL_BUDGET)
        body["mac"] = hmac.new(
            _subkey(self.key.priv, "state-mac-v2"),
            b"3mac-state-v2|" + body_bytes,
            hashlib.sha256).hexdigest()
        data = canonical(body, budget_nodes=STATE_CANONICAL_BUDGET)
        del body["mac"]
        if canonical(body, budget_nodes=STATE_CANONICAL_BUDGET) \
                != body_bytes:
            raise OSError("state mutated during save: refused")
        if len(data) > MAX_STATE_BYTES:
            raise OSError("state too large")
        return data

    def _atomic_replace_state_file(self, data):
        """Atomically replace the state file with `data` (tmp +
        fsync + os.replace).  Extracted verbatim from
        _save_state_inner; also sweeps stale tmp leaks from
        crashed/failed saves (>60s old; lstat + regular-file
        only, so a planted symlink with a tmp-shaped name is
        never followed or unlinked through its target's mtime).
        Raises before the replace on any failure; a failure
        after os.replace cannot happen here (replace is last)."""
        try:
            parent = os.path.dirname(
                os.path.abspath(self.state_path))
            prefix = os.path.basename(self.state_path) + ".tmp."
            for name in os.listdir(parent):
                if name.startswith(prefix):
                    cand = os.path.join(parent, name)
                    st = os.lstat(cand)
                    if _stat_isreg(st.st_mode) \
                            and time.time() - st.st_mtime > 60:
                        os.unlink(cand)
        except OSError:
            pass
        tmp = (self.state_path + ".tmp." + str(os.getpid()) + "."
               + secrets.token_hex(4))
        try:
            with os.fdopen(_open_private(
                    tmp, os.O_WRONLY | os.O_EXCL), "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.state_path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _finalize_state_file(self, data):
        """Post-replace finalization for one state-file write:
        fsync the directory, record the validated hash, write
        the anti-rollback tombstone, then read back by byte hash
        (not parse+re-canonicalize: the durable bytes must be
        exactly what was serialized).  Extracted verbatim from
        _save_state_inner.  The tombstone merge accepts a newer
        generation with a new hash, so the post-flush re-anchor
        (bumped generation, new sidecar anchor) updates it
        correctly -- it must NOT reuse the first write's
        generation, or the two slots would hold the same
        generation with different hashes, which the tombstone
        parser treats as a conflict (fail closed on next load)."""
        _fsync_dir_strict(self.state_path)
        self._state_seen = True
        self._state_seen_path = self.state_path
        self._state_file_generation = self._state_generation
        self._state_hash = sha256_hex(data)
        # Anti-rollback tombstone first (dual-slot, merge-updated,
        # anchors for journal/outbox existence), then readback:
        # a crash after replace must leave the newest generation
        # anchored, not wait on a full-state re-read.
        self._write_tombstone(
            generation=self._state_generation,
            state_hash=self._state_hash,
            seen=os.path.lexists(self.state_path + ".seen"),
            max_seen=self._max_seen_ts,
            outbox=bool(self.outbox_path
                        and os.path.lexists(self.outbox_path)))
        # Readback by byte hash, not parse+re-canonicalize: the
        # durable bytes must be exactly what was serialized.
        persisted = _read_bounded(self.state_path,
                                  MAX_STATE_BYTES)
        if sha256_hex(persisted) != self._state_hash:
            raise OSError("state readback mismatch")

    def _save_state_inner(self):
        if not self.state_path:
            return
        if self._state_corrupt:
            # never overwrite corrupt state: it may hold the only
            # dedupe/stored evidence; an operator must repair it
            raise OSError("corrupt state: refusing to overwrite")
        self._merge_latest_durable_before_save()
        if self._device_id is None:
            # v13.22-fix-E1 (L6): first save mints the lineage id.
            self._device_id = secrets.token_hex(16)
        if not _is_int(self._beacon_seq, 0, 2 ** 53) \
                or not _is_int(self._state_generation, 0, 2 ** 53 - 1) \
                or not _is_int(self._max_seen_ts, 0, 2 ** 53) \
                or len(self.accepted) > MAX_ACCEPTED \
                or len(self.orders_received) > MAX_ACCEPTED \
                or len(self.stored) > MAX_STORED \
                or len(self._confirmed_markers) > MAX_CONFIRMED_CACHE \
                or len(self._seen_fetch) > _MAX_SEEN_FETCH_HARD \
                or len(self._seen_proof) > _MAX_SEEN_PROOF_HARD \
                or len(self._seen_fetch_quarantined) \
                > _MAX_SEEN_FETCH_HARD \
                or len(self._seen_proof_quarantined) \
                > _MAX_SEEN_PROOF_HARD:
            raise OSError("state would be unloadable: refusing to save")
        # v13.26-fixC (round-6 D4): the sidecar, not the state
        # file, bounds the index now -- refuse BEFORE writing
        # anything when the next flush would push the sidecar
        # past its load cap (6.4M executions), so a save never
        # creates an index the next load refuses; and when the
        # sidecar file shrank or vanished under us (lost dedupe
        # evidence), fail closed here too instead of writing a
        # state whose count no longer matches the file.  (A torn
        # trailing append -- file LONGER than complete_len -- is
        # not an error: the flush truncates it before appending.)
        _exec_sidecar = _executed_sidecar_path(self.state_path)
        if _exec_sidecar is not None:
            if os.path.lexists(_exec_sidecar):
                _sc_st = os.lstat(_exec_sidecar)
                if not _stat_isreg(_sc_st.st_mode):
                    raise OSError(
                        "executed sidecar is not a regular file")
                if _sc_st.st_size < self._executed_sidecar_complete_len:
                    raise OSError(
                        "executed sidecar shrank: refusing to save")
            elif self._executed_sidecar_complete_len:
                # v13.27-fixB (round-7 R7-M2, recovery): the
                # sidecar file is gone but this RUNNING phone's
                # in-memory index is authoritative -- it was
                # count-checked against the MACed state at load
                # (and a corrupt phone never reaches here:
                # _state_corrupt refuses every save above), so
                # the full set is still here, whatever its size.
                # Rebuild the sidecar whole from memory instead
                # of refusing the save: refusing bricked the
                # phone permanently once the index passed
                # EXECUTED_TAIL_KEEP, because a fresh process
                # can only rebuild <=1024 digests from the tail.
                # The LOAD-time guard is untouched: a fresh
                # process with a missing sidecar and a count
                # past the tail still fails closed in
                # _load_executed_sidecar (a forged summary
                # cannot conjure digests the tail never held).
                # Fresh location (no state file at this path yet)
                # is the same rebuild, as before.
                self._executed_sidecar_rebuild = True
            _exec_would_be = (
                len(self._executed) * EXECUTED_SIDECAR_RECORD
                if self._executed_sidecar_rebuild else
                self._executed_sidecar_complete_len
                + len(self._executed_pending) * EXECUTED_SIDECAR_RECORD)
            if _exec_would_be > MAX_EXECUTED_SIDECAR_BYTES:
                raise OSError("executed sidecar too large")
        # Snapshot what this save may prune/cap: a failed save must
        # not permanently destroy revision/stored evidence in memory
        # that the next unrelated save then persists as gone.
        old_revisions = dict(self.client_revisions)
        old_stored = dict(self.stored)
        old_pinned = dict(self._pinned_revisions)
        _cap_dict(self.client_revisions, MAX_CLIENT_REVISIONS)
        now_ts = now_s()
        self._cap_pinned_revisions(now_ts)
        self.stored = {oid: rec for oid, rec in self.stored.items()
                       if not (isinstance(rec, dict)
                               and _is_int(rec.get("expiry"))
                               and rec["expiry"] < now_ts)}
        old_generation = self._state_generation
        self._state_generation += 1
        replaced = False
        try:
            data = self._state_file_data()
            self._atomic_replace_state_file(data)
            replaced = True
        except BaseException:
            if not replaced:
                # A save that never reached disk must not consume a
                # generation: gaps would make the tombstone lag the
                # in-memory counter and weaken rollback arithmetic.
                self._state_generation = old_generation
                self.client_revisions = old_revisions
                self._pinned_revisions = old_pinned
                self.stored = old_stored
            raise
        try:
            self._finalize_state_file(data)
            # v13.26-fixC (round-6 D4): the state file is durable;
            # now flush the index's new digests to the sidecar.
            # A failure here is a post-replace failure (same
            # treatment as the tombstone/readback failures above):
            # the hash cache is cleared below, the caller rolls
            # memory back, and the next load reconciles from the
            # tail the state file already carries.
            _anchor_before = self._executed_sidecar_sha
            _rebuilt = self._flush_executed_sidecar()
            if _rebuilt and _anchor_before is not None:
                # v13.27-fixB (round-7 R7-M2): the flush just
                # REWROTE the sidecar whole, so the anchor the
                # state file above carries (the OLD sidecar's
                # hash/count) no longer describes the bytes on
                # disk -- re-anchor the state file to the
                # post-flush sidecar, as a NEW durable version:
                # the generation is bumped first, because the
                # tombstone keeps one hash per generation -- two
                # slots with the SAME generation and different
                # hashes parse as a conflict and fail the next
                # load closed ("state vs torn tombstone").  The
                # re-anchor fires ONLY when the pre-flush anchor
                # was real (non-None): a first save / legacy
                # migration / tail rebuild anchors None, which
                # the loader already skips, so there is nothing
                # stale to fix -- and a fresh phone's first save
                # must still cost exactly one generation.
                # A crash between the flush and this re-anchor
                # still loads: the rebuild packs in insertion
                # order (see _pack_executed), so the old
                # sidecar's bytes are a prefix of the rebuilt
                # sidecar and the old anchor still verifies,
                # with the count (len(_executed), written
                # above) matching the union.  A failure of the
                # re-anchor itself is a post-replace failure
                # like the flush's: the durable state stays the
                # first write (old anchor, still valid) and the
                # caller rolls memory back.
                self._state_generation += 1
                _data2 = self._state_file_data()
                self._atomic_replace_state_file(_data2)
                self._finalize_state_file(_data2)
        except BaseException:
            # The replace already landed: durable state is NEWER than
            # whatever the caller rolls back in memory on this error.
            # Clearing the validated-hash cache forces the next
            # refresh to fully reload and reconcile memory with the
            # durable file.  Without this, the unchanged-hash fast
            # path kept the rolled-back view forever -- a stored
            # copy invisible to fetch/proof, or a commit finalize
            # retry double-accepting the same nonce.
            self._state_hash = None
            self.client_revisions = old_revisions
            self.stored = old_stored
            raise

    # ---- server side ----
    def _handle(self, msg):
        if not self.server.alive:
            return {"error": "down"}     # dead phone: no state change
        if not isinstance(msg, dict):
            return {"error": "bad message"}
        cmd = msg.get("cmd")
        if cmd in ("challenge", "store", "fetch", "receipt_proof",
                   "commit") and not _proto_ok(msg.get("proto")):
            return {"error": "unsupported protocol version",
                    "proto": PROTOCOL_VERSION}
        if cmd == "challenge" \
                and set(msg) in ({"cmd", "proto", "challenge"},
                                 {"cmd", "proto", "challenge", "pub",
                                  "sig"}):
            if not _is_str(msg["challenge"], 8, 128):
                return {"error": "bad challenge"}
            # v13.22-fixC (round-3 M7): a challenge carrying a valid
            # signature over {"type": "challenge-request", ...} from
            # the requester draws on that REQUESTER's own probe
            # bucket (burst 10, refill 1/s, see _probe_rate_allow):
            # _probe_peer signs its challenges, so an unauthenticated
            # flood can no longer starve it (v13.21-fix5), and now a
            # SIGNED flood by one key cannot starve it either -- the
            # flood only drains the attacker's own bucket. A signed
            # flood is still bounded by the per-IP/global connection
            # buckets and costs the attacker a signature per request.
            probe = "pub" in msg
            if probe:
                try:
                    pub_from_b64(msg["pub"])
                except _EXPECTED_ERRORS:
                    return {"error": "bad challenge"}
                if not verify_body(msg["pub"], {
                        "type": "challenge-request",
                        "proto": PROTOCOL_VERSION,
                        "challenge": msg["challenge"],
                        "target": self.peer_id}, msg["sig"]):
                    return {"error": "bad challenge signature"}
            # Unauthenticated signing oracle bound: burst 30, refill
            # 2/s per phone (in addition to per-IP connection rate),
            # so challenge floods cannot burn unbounded signing CPU.
            # A limited attempt starts/renews the penalty cooldown
            # (CHALLENGE_COOLDOWN_S) and refill does not accrue
            # while cooling, so a load-slowed flood cannot collect
            # a refill token mid-flood and sign past the burst.
            with self._lock:
                if not self.server.alive:
                    return {"error": "down"}
                if probe:
                    if not self._probe_rate_allow(msg["pub"]):
                        return {"error": "challenge rate limited"}
                else:
                    now_m = time.monotonic()
                    _src = getattr(
                        getattr(self.server, "_tls", None),
                        "source_ip", None) or "?"
                    self._challenge_signed_at = [
                        t for t in self._challenge_signed_at
                        if now_m - t < CHALLENGE_BURST_WINDOW_S]
                    self._challenge_reserve_at = [
                        t for t in self._challenge_reserve_at
                        if now_m - t < CHALLENGE_BURST_WINDOW_S]
                    self._challenge_sources = {
                        k: t for k, t in
                        self._challenge_sources.items()
                        if now_m - t < CHALLENGE_BURST_WINDOW_S}
                    _pending = getattr(
                        self, "_challenge_pending", None)
                    if _pending is None:
                        _pending = self._challenge_pending = {}
                    for _k in [k for k, t in _pending.items()
                               if now_m - t
                               >= CHALLENGE_BURST_WINDOW_S]:
                        _pending.pop(_k, None)
                    _src_signed = _src in self._challenge_sources
                    _cooling = now_m < \
                        self._challenge_cooldown_until
                    bucket = self._challenge_rate
                    tokens = min(
                        CHALLENGE_RATE_BURST,
                        bucket[0] + (now_m - bucket[1])
                        * CHALLENGE_RATE_PER_SEC)
                    if not _cooling and tokens >= 1.0 and len(
                            self._challenge_signed_at) < \
                            int(CHALLENGE_RATE_BURST):
                        self._challenge_rate = [tokens - 1.0,
                                                now_m]
                        self._challenge_signed_at.append(now_m)
                        self._challenge_sources[_src] = now_m
                    elif not _src_signed and len(
                            self._challenge_reserve_at) < \
                            CHALLENGE_RESERVE_BURST - 8:
                        # Fresh source: one reserve
                        # signature even while the flood
                        # sources cool down (Q14).  Only
                        # all but 8 of the reserve is immediate:
                        # candidate16 (attack U15) a
                        # rotating-source flood drained the
                        # whole reserve one fresh source at
                        # a time, leaving none for the
                        # honest fresh source after it.
                        self._challenge_reserve_at.append(now_m)
                        self._challenge_sources[_src] = now_m
                        _pending.pop(_src, None)
                    elif not _src_signed \
                            and _src in _pending \
                            and now_m - _pending[_src] >= 0.1 \
                            and len(self._challenge_reserve_at) \
                            < CHALLENGE_RESERVE_BURST:
                        # Second tranche: a source that was
                        # refused and RETRIES after a beat
                        # (the honest client) draws the
                        # held-back half; single-shot
                        # rotating flood sources never do.
                        self._challenge_reserve_at.append(now_m)
                        self._challenge_sources[_src] = now_m
                        _pending.pop(_src, None)
                    elif _src_signed and now_m - \
                            self._challenge_sources[_src] \
                            >= 0.4 and len(
                                self._challenge_reserve_at) \
                            < CHALLENGE_RESERVE_BURST:
                        # candidate17 (attack W17): a
                        # source that already signed (a
                        # CGNAT-shared address whose burst
                        # an aborted flood burned) draws
                        # one reserve signature after a
                        # pause; a continuous flood never
                        # pauses, and the reserve cap
                        # bounds pause-and-retry signing.
                        self._challenge_reserve_at.append(now_m)
                        self._challenge_sources[_src] = now_m
                        _pending.pop(_src, None)
                    else:
                        if not _src_signed \
                                and _src not in _pending:
                            while len(_pending) >= 8192:
                                _pending.pop(
                                    next(iter(_pending)))
                            _pending[_src] = now_m
                        if _src_signed:
                            self._challenge_cooldown_until = \
                                now_m + CHALLENGE_COOLDOWN_S
                            self._challenge_rate = [0.0, now_m]
                        return {"error":
                                "challenge rate limited"}
            ts = now_s()
            body = {"type": "challenge", "proto": PROTOCOL_VERSION,
                    "peer_id": self.peer_id,
                    "challenge": msg["challenge"], "ts": ts,
                    "expiry": ts + 60}
            return {**body, "sig": sign_body(self.key, body)}
        if cmd == "store":
            return self._store(msg)
        if cmd == "fetch":
            return self._fetch(msg)
        if cmd == "receipt_proof":
            return self._receipt_proof(msg)
        if cmd == "commit":
            return self._receive_commit(msg)
        return {"error": "unknown cmd"}

    def _store(self, msg):
        """No receipt without durable storage.  Validation and the
        (expensive) signature verify run WITHOUT the state-file
        lock -- holding it there let one slow/forged store block
        every other state operation; only the refresh/quota/save/
        readback read-modify-write is serialized."""
        if not self.state_path:
            return {"error": "durable storage required"}
        return self._store_impl(msg)

    def _store_validate(self, msg):
        if not self.state_path:
            return {"error": "durable storage required"}
        # signed + fresh + absolute expiry: unsigned junk cannot fill a
        # peer, and replaying a captured store cannot extend its life
        if set(msg) not in ({"cmd", "proto", "order_id", "blob", "hash",
                             "nonce", "revision", "ts", "expiry",
                             "customer_pub", "restaurant_pub", "sig"},
                            {"cmd", "proto", "order_id", "blob", "hash",
                             "nonce", "revision", "ts", "expiry",
                             "customer_pub", "restaurant_pub", "sig",
                             "peer_id"}):
            return {"error": "bad store"}
        if msg.get("peer_id", self.peer_id) != self.peer_id \
                or ("peer_id" not in msg and not self.legacy_migration):
            return {"error": "store for another peer"}
        nonce, order_id = msg["nonce"], msg["order_id"]
        if not _is_hex(nonce, 32) or order_id != "ord-" + nonce:
            return {"error": "bad nonce"}
        if not _is_hex(msg["hash"], 64) or not _is_int(msg["revision"], 1, 1000):
            return {"error": "bad hash/revision"}
        now = now_s()
        if not _is_int(msg["ts"]) or not _is_int(msg["expiry"]) \
                or abs(msg["ts"] - now) > CLOCK_SKEW \
                or msg["expiry"] != msg["ts"] + STORE_TTL \
                or msg["expiry"] <= now or not _valid_blob(msg["blob"]) \
                or (msg["blob"].get("v") != 5
                    and not self.legacy_migration):
            return {"error": "bad ts/expiry/blob"}
        try:
            pub_from_b64(msg["customer_pub"])
            pub_from_b64(msg["restaurant_pub"])
            ct = _b64d(msg["blob"]["ct"], max_len=MAX_ORDER * 2)
            pub_from_b64(msg["blob"]["eph"])
            if msg["blob"].get("v") == 5 and (
                    msg["blob"]["eph"] == msg["restaurant_pub"]
                    or not hmac.compare_digest(
                        msg["blob"]["aad"],
                        _blob_aad(Phone._blob_context(
                            msg["customer_pub"], msg["restaurant_pub"],
                            nonce, msg["revision"])))):
                # signed receipt only for a blob bound to this exact
                # context; otherwise CONFIRMED_LOCAL could promise an
                # order the restaurant can never decrypt/accept
                return {"error": "blob context mismatch"}
            # v13.22-fix-E1 (L2): v3/v4 blobs carry no AAD and the
            # peer has no restaurant key, so no store-time check
            # can bind them to this context -- a captured v3 blob
            # re-stored under another customer gets a receipt
            # here. The binding is enforced where it can be: at
            # the restaurant, order_from passes the context into
            # decrypt_with (v3 plaintext customer check) and
            # refuses customer-less bare legacy plaintexts. A
            # transplanted v3 blob therefore earns receipts but
            # can never be accepted; it can only strand the
            # presenter in CONFIRMED_LOCAL (the M3 pattern).
            # v13.23-fix-E (R4-A3): one store-time check IS
            # possible for v3/v4 -- the revision replay.  The
            # peer remembers which ciphertext it stored under
            # which revision (_store_impl, ct_history), so the
            # SAME ciphertext under a DIFFERENT revision is
            # refused here even though the blob itself cannot
            # commit to a revision.  A different CUSTOMER
            # re-presenting the blob is still only caught at
            # the restaurant (customer check above).
            if not (1 <= len(ct) <= MAX_ORDER) \
                    or len(_b64d(msg["blob"]["tag"], max_len=128)) != 32:
                return {"error": "bad blob size"}
        except _EXPECTED_ERRORS:
            return {"error": "bad keys/blob"}
        body = {"type": "store", "proto": PROTOCOL_VERSION,
                "order_id": order_id,
                "hash": msg["hash"], "nonce": nonce,
                "revision": msg["revision"], "blob": msg["blob"],
                "ts": msg["ts"], "expiry": msg["expiry"],
                "customer_pub": msg["customer_pub"],
                "restaurant_pub": msg["restaurant_pub"]}
        if "peer_id" in msg:
            body["peer_id"] = msg["peer_id"]
        if not verify_body(msg["customer_pub"], body, msg["sig"]):
            return {"error": "bad store signature"}
        expiry = msg["expiry"]
        rec = {"blob": msg["blob"], "hash": msg["hash"], "nonce": nonce,
               "revision": msg["revision"], "expiry": expiry,
               "customer_pub": msg["customer_pub"],
               "restaurant_pub": msg["restaurant_pub"],
               "ciphertext_hash": sha256_hex(canonical(msg["blob"])),
               "customer_key_id": key_id_of(msg["customer_pub"]),
               "restaurant_key_id": key_id_of(msg["restaurant_pub"]),
               # v13.23-fix-E (R4-A3): superseded-ciphertext
               # history, filled in by _store_impl from the record
               # this one replaces (empty for a first store).
               "ct_history": {}}
        return (rec, expiry, order_id, now, nonce)

    def _store_impl(self, msg):
        checked = self._store_validate(msg)
        if isinstance(checked, dict):
            return checked
        rec, expiry, order_id, now, nonce = checked
        with self._state_file_lock():
            with self._lock:
                if not self.server.alive:
                    return {"error": "down"}
                # Another process/Phone object may have committed since this
                # instance loaded state. Merge the latest durable snapshot
                # while holding the state-file lock before applying this
                # write, so its save cannot clobber the other writer.
                if not self._refresh_state():
                    return {"error": "corrupt state: fail closed"}
                snapshot = {k: dict(v) for k, v in self.stored.items()}
                unchanged = False
                self.stored = {k: v for k, v in self.stored.items()
                               if v["expiry"] >= now}
                old = self.stored.get(order_id)
                if old is not None:
                    same_identity = all(old.get(k) == rec[k] for k in
                                        ("nonce", "customer_pub", "restaurant_pub"))
                    if not same_identity:
                        return {"error": "store refused"}
                    # v13.23-fix-E (R4-A3): one ciphertext, one
                    # revision.  A v3/v4 blob carries no AAD, so
                    # nothing in the blob itself binds it to a
                    # revision -- but the peer remembers which
                    # ciphertext it stored under which revision.
                    # Presenting a superseded ciphertext under a
                    # NEW revision revives a replaced basket (the
                    # round-4 proof: A rev 1, B rev 2, A rev 3 ->
                    # ACCEPTED as rev 3).  A legitimate re-prepare
                    # always re-encrypts (fresh ephemeral key ->
                    # fresh ciphertext), and a same-revision retry
                    # re-presents the same ciphertext under the
                    # SAME revision, so neither trips this rule.
                    # (v5 is already bound by its AAD in
                    # _store_validate; this check is uniform so
                    # the rule does not depend on the blob
                    # version.)
                    seen_ct = dict(old.get("ct_history", {}))
                    seen_ct[old["ciphertext_hash"]] = old["revision"]
                    prev_rev = seen_ct.get(rec["ciphertext_hash"])
                    if prev_rev is not None \
                            and prev_rev != rec["revision"]:
                        return {"error": "store refused"}
                    # byte quota applies to replacements too
                    if sum(len(v["blob"]["ct"])
                           for v in self.stored.values()) \
                            - len(old["blob"]["ct"]) \
                            + len(msg["blob"]["ct"]) \
                            > MAX_STORED_CT_CHARS:
                        return {"error": "store refused"}
                    old_revision = old.get("revision", 0)
                    if rec["revision"] < old_revision:
                        return {"error": "store refused"}
                    if rec["revision"] == old_revision:
                        if old.get("hash") != rec["hash"]:
                            return {"error": "store refused"}
                        # Same signed revision may be re-encrypted after a
                        # retry/restart, but cannot change the plaintext
                        # order; receipt binds the NEW ciphertext_hash.
                        if old.get("blob") == rec["blob"] and \
                                old["expiry"] >= expiry:
                            unchanged = True   # durable already
                        # v13.23-fix-E (R4-A3): the superseded
                        # ciphertext stays on record (under this same
                        # revision) so a later revision cannot revive
                        # it.  A NEW dict: the snapshot above shares
                        # the old one, and a failed save must roll
                        # the history back too.
                        old["ct_history"] = _trim_ct_history(seen_ct)
                        old["blob"] = rec["blob"]
                        old["ciphertext_hash"] = rec["ciphertext_hash"]
                        # v13.28-fix (C, R8-L2): never carry a stored
                        # expiry further into the future than the
                        # fresh store's own expiry.  Under a
                        # monotonic clock the fresh expiry is always
                        # later, so max() and this are identical;
                        # they differ only when the clock moved
                        # BACKWARD since the first store (a jump
                        # back after preparing under a jump): the
                        # old expiry is then a future artifact, and
                        # the fresh receipt minted now would bind
                        # it with a current store_ts -- its
                        # expiry-store_ts span (7200s measured for
                        # a +3600s jump) exceeds STORE_TTL +
                        # CLOCK_SKEW, so _receipt_valid refuses it
                        # and the crid stays poisoned until the
                        # clock catches up (~3700s).  Re-anchoring
                        # to the fresh expiry grants a full
                        # STORE_TTL from the latest store, and the
                        # save must run (unchanged=False) so the
                        # re-anchored expiry persists.  The jumped
                        # receipts themselves are untouched by this
                        # -- they still carry a future store_ts and
                        # are still refused at confirm/commit.
                        if expiry < old["expiry"]:
                            old["expiry"] = expiry
                            unchanged = False
                        else:
                            old["expiry"] = max(old["expiry"], expiry)
                        rec = old
                    else:
                        # A strictly newer customer-signed revision
                        # supersedes an uncommitted draft for the same
                        # deterministic nonce (cart edited before confirm).
                        # Prepare refuses to supersede a locally confirmed
                        # nonce, and the restaurant's accepted-index still
                        # guarantees exactly one accepted order per nonce.
                        # v13.23-fix-E (R4-A3): the new record inherits
                        # the superseded ciphertexts (see the check
                        # above) so they stay refused under any later
                        # revision.
                        rec["ct_history"] = _trim_ct_history(seen_ct)
                        self.stored[order_id] = rec
                else:
                    if len(self.stored) >= MAX_STORED:
                        return {"error": "store refused"}
                    if sum(len(v["blob"]["ct"]) for v in self.stored.values()) \
                            + len(msg["blob"]["ct"]) > MAX_STORED_CT_CHARS:
                        return {"error": "store refused"}
                    mine = sum(1 for v in self.stored.values()
                               if v["customer_pub"] == msg["customer_pub"])
                    if mine >= MAX_STORED_PER_CUSTOMER:
                        return {"error": "store refused"}
                    for_rest = sum(1 for v in self.stored.values()
                                   if v["restaurant_pub"]
                                   == msg["restaurant_pub"])
                    if for_rest >= MAX_STORED_PER_RESTAURANT:
                        return {"error": "store refused"}
                    self.stored[order_id] = rec
                if not unchanged:
                    try:
                        self._save_state()
                    except _EXPECTED_ERRORS:
                        self.stored = snapshot
                        return {"error": "state save failed"}
            if not self.server.alive:
                # Died during the durable save: the copy is stored (a
                # same-revision retry is idempotent) but a dead phone
                # must not issue a fresh signed receipt.
                return {"error": "down"}
            receipt = {"type": "receipt", "proto": PROTOCOL_VERSION,
                       "receipt_version": RECEIPT_VERSION,
                       "order_id": order_id, "order_hash": msg["hash"],
                       "ciphertext_hash": sha256_hex(canonical(msg["blob"])),
                       "restaurant_key_id": key_id_of(msg["restaurant_pub"]),
                       "customer_key_id": key_id_of(msg["customer_pub"]),
                       "revision": msg["revision"], "nonce": nonce,
                       "expiry": rec["expiry"], "peer_id": self.peer_id,
                       "store_ts": now, "storage_policy": STORAGE_POLICY,
                       "pub": self.key.pub_b64, "addr": list(self.addr)}
            return {"proto": PROTOCOL_VERSION,
                    "receipt": {**receipt, "sig": sign_body(self.key, receipt)}}

    def _fetch(self, msg):
        if set(msg) not in ({"cmd", "proto", "order_id", "ts", "req",
                             "pub", "sig"},
                            {"cmd", "proto", "order_id", "ts", "req",
                             "pub", "sig", "peer_id"}):
            return {"error": "bad fetch"}
        if msg.get("peer_id", self.peer_id) != self.peer_id \
                or ("peer_id" not in msg and not self.legacy_migration):
            return {"error": "fetch for another peer"}
        if not _is_str(msg["order_id"], 1, 64) or not _is_int(msg["ts"]) \
                or not (_is_hex(msg["req"], 16) or _is_hex(msg["req"], 32)) \
                or abs(msg["ts"] - now_s()) > CLOCK_SKEW:
            return {"error": "bad fetch"}
        body = {"type": "fetch", "proto": PROTOCOL_VERSION,
                "order_id": msg["order_id"],
                "ts": msg["ts"], "req": msg["req"]}
        if "peer_id" in msg:
            body["peer_id"] = msg["peer_id"]
        if not verify_body(msg["pub"], body, msg["sig"]):
            return {"error": "bad fetch signature"}
        # per-signer bucket BEFORE the whole-state refresh: a
        # self-signed nonexistent-order fetch must not tax the
        # state lock/journal parse at connection rate
        with self._lock:
            if (msg["pub"], msg["req"], msg["order_id"]) \
                    in self._seen_fetch \
                    or (msg["pub"], msg["req"], msg["order_id"]) \
                    in self._seen_fetch_quarantined:
                # v13.27-fix (D, R7-L4): a future-dated entry
                # quarantined by D11b is still a recorded fetch
                # for replay purposes -- it is excluded from the
                # live windows, never from this check.
                return {"error": "fetch replay"}
            if not self._proof_rate_allow(msg["pub"],
                                          bucket=self._fetch_rate):
                return {"error": "not stored"}
        with self._state_file_lock(), self._lock:
            if not self.server.alive:
                return {"error": "not stored"}
            if not self._refresh_state():
                return {"error": "not stored"}
            rec = self.stored.get(msg["order_id"])
            if not rec or rec["expiry"] < now_s():
                return {"error": "not stored"}
            if msg["pub"] not in (rec["customer_pub"],
                                  rec["restaurant_pub"]):
                return {"error": "not stored"}   # uniform: no existence oracle
            if (self._seen_fetch_quarantined
                    or self._seen_proof_quarantined) \
                    and not self._quar_persisted:
                # fix-prep 12/19: make quarantine origin durable
                # in the state quarantine fields once, so a
                # later restart at/after the due instant still
                # keeps these keys out of the live cap.
                try:
                    self._save_state()
                except _EXPECTED_ERRORS:
                    return {"error": "state save failed"}
                self._quar_persisted = True
            # one-time request id: a captured fetch cannot be replayed.
            # Never evict an unexpired entry to make room (that would
            # reopen replay); a full window fails closed instead.
            key = (msg["pub"], msg["req"], msg["order_id"])
            now = now_s()
            self._seen_fetch = {k: v for k, v in self._seen_fetch.items()
                                if v >= now - 2 * CLOCK_SKEW}
            # v13.27-fix (D, R7-L4): prune EXPIRED quarantined
            # entries on the same schedule -- a quarantined entry
            # lives exactly its window lifetime past its (future)
            # ts; a still-future one is never pruned here.
            self._seen_fetch_quarantined = {
                k: v for k, v in self._seen_fetch_quarantined.items()
                if v >= now - 2 * CLOCK_SKEW}
            if key in self._seen_fetch \
                    or key in self._seen_fetch_quarantined:
                return {"error": "fetch replay"}
            # v13.30-fix-C (round-11 M8): count only entries
            # within one replay window of now (see
            # _seen_near_count) -- far-future entries from an
            # ended forward jump no longer block an honest fetch
            # with "window full".  The exact-key replay check
            # above still consults the full sets.
            # race-fix-clock: admission counts LIVE only;
            # quarantine never blocks honest (12/19), exact-key
            # replay above still consults full quarantine.
            own, _total_near = self._seen_near_count(
                self._seen_fetch, {}, msg["pub"], now)
            if own >= MAX_SEEN_PROOF_PER_KEY \
                    or _total_near >= MAX_SEEN_FETCH:
                return {"error": "fetch replay window full"}
            self._seen_fetch[key] = now
            try:
                self._persist_seen("fetch", key, now)
            except _EXPECTED_ERRORS:
                self._seen_fetch.pop(key, None)
                return {"error": "state save failed"}
            return {"proto": PROTOCOL_VERSION,
                    "blob": rec["blob"], "hash": rec["hash"]}

    def _probe_rate_allow(self, pub):
        """Per-requester probe token bucket (v13.22-fixC, round-3
        M7).  A signed challenge draws on the REQUESTER's own bucket
        (burst PROBE_RATE_BURST, refill PROBE_RATE_PER_SEC), never on
        a bucket shared by all requesters: one key flooding signed
        challenges can no longer starve _probe_peer for everyone
        else.  The table is bounded (MAX_PROBE_RATE_KEYS); when full
        the stalest bucket of a requester that is NOT a known peer is
        evicted -- a known requester's bucket is pinned, i.e. it
        keeps a reserved slot and can never be crowded out of the
        table by fresh keys.  A fresh bucket starts full, so eviction
        only ever resets an unknown requester to a full burst, never
        starves one; each key is still bounded to its own burst.
        Called with self._lock held (same as _proof_rate_allow)."""
        now = time.monotonic()
        rates = self._probe_buckets
        entry = rates.pop(pub, None)   # LRU touch
        if entry is None:
            if len(rates) >= MAX_PROBE_RATE_KEYS:
                known_pubs = {b.get("pub") for b in self.known.values()
                              if isinstance(b, dict)}
                cands = [(k, v) for k, v in rates.items()
                         if k not in known_pubs]
                if not cands:      # every slot is a known peer's
                    cands = list(rates.items())
                victim = min(cands, key=lambda kv: kv[1][1])[0]
                rates.pop(victim, None)
            entry = [float(PROBE_RATE_BURST), now]
        rates[pub] = entry
        tokens = min(float(PROBE_RATE_BURST),
                     entry[0] + (now - entry[1]) * PROBE_RATE_PER_SEC)
        entry[1] = now
        if tokens < 1.0:
            entry[0] = tokens
            return False
        entry[0] = tokens - 1.0
        return True

    def _proof_rate_allow(self, pub, bucket=None):
        """Per-signer proof token bucket.  Checked only after the
        request signature and authorization verify, so a spoofed pub
        cannot burn a victim's bucket; bounds signing CPU per key in
        addition to the server's per-IP connection bucket."""
        now = time.monotonic()
        rates = self._proof_rate if bucket is None else bucket
        entry = rates.pop(pub, None)   # LRU touch
        if entry is None:
            if len(rates) >= MAX_PROOF_RATE_KEYS:
                # evict only a fully-refilled idle bucket, else closed
                idle = [k for k, v in rates.items()
                        if v[0] + (now - v[1]) * PROOF_RATE_PER_SEC
                        >= PROOF_RATE_BURST]
                if not idle:
                    return False
                rates.pop(idle[0])
            entry = [float(PROOF_RATE_BURST), now]
        rates[pub] = entry
        tokens = min(float(PROOF_RATE_BURST),
                     entry[0] + (now - entry[1]) * PROOF_RATE_PER_SEC)
        entry[1] = now
        if tokens < 1.0:
            entry[0] = tokens
            return False
        entry[0] = tokens - 1.0
        return True

    def _receipt_proof(self, msg):
        """Fresh possession proof for a receipt: the peer signs a
        customer/restaurant-chosen challenge ONLY if its durable
        stored record still matches the receipt binding (order, hash,
        ciphertext, revision, expiry).  Durable state is refreshed
        first, so deletion/supersede by another instance is seen.
        Replay uses its own bounded window (never evicting unexpired
        entries) plus a per-signer rate bucket."""
        if set(msg) not in ({"cmd", "proto", "order_id", "challenge",
                             "ts", "req", "pub", "sig"},
                            {"cmd", "proto", "order_id", "challenge",
                             "ts", "req", "pub", "sig", "peer_id"}):
            return {"error": "bad receipt proof"}
        if msg.get("peer_id", self.peer_id) != self.peer_id \
                or ("peer_id" not in msg and not self.legacy_migration):
            return {"error": "proof for another peer"}
        if not _is_str(msg["order_id"], 1, 64) \
                or not _is_hex(msg["challenge"], 32) \
                or not (_is_hex(msg["req"], 16) or _is_hex(msg["req"], 32)) \
                or not _is_int(msg["ts"]) \
                or abs(msg["ts"] - now_s()) > CLOCK_SKEW:
            return {"error": "bad receipt proof"}
        body = {"type": "receipt_proof_req", "proto": PROTOCOL_VERSION,
                "order_id": msg["order_id"],
                "challenge": msg["challenge"], "ts": msg["ts"],
                "req": msg["req"]}
        if "peer_id" in msg:
            body["peer_id"] = msg["peer_id"]
        if not verify_body(msg["pub"], body, msg["sig"]):
            return {"error": "bad receipt proof signature"}
        with self._lock:
            if (msg["pub"], msg["req"], msg["order_id"]) \
                    in self._seen_proof \
                    or (msg["pub"], msg["req"], msg["order_id"]) \
                    in self._seen_proof_quarantined:
                # v13.27-fix (D, R7-L4): as in _fetch -- a
                # quarantined proof id is still a recorded proof
                # for replay purposes.
                return {"error": "receipt proof replay"}
            if not self._proof_rate_allow(msg["pub"]):
                return {"error": "not stored"}
        with self._state_file_lock(), self._lock:
            if not self.server.alive:
                return {"error": "not stored"}
            if not self._refresh_state():
                return {"error": "not stored"}
            rec = self.stored.get(msg["order_id"])
            if not rec or rec["expiry"] < now_s():
                return {"error": "not stored"}
            if msg["pub"] not in (rec["customer_pub"],
                                  rec["restaurant_pub"]):
                return {"error": "not stored"}   # uniform: no existence oracle
            if (self._seen_fetch_quarantined
                    or self._seen_proof_quarantined) \
                    and not self._quar_persisted:
                # fix-prep 12/19: see _fetch -- durable
                # quarantine origin, once per process.
                try:
                    self._save_state()
                except _EXPECTED_ERRORS:
                    return {"error": "state save failed"}
                self._quar_persisted = True
            key = (msg["pub"], msg["req"], msg["order_id"])
            now = now_s()
            self._seen_proof = {k: v for k, v in self._seen_proof.items()
                                if v >= now - 2 * CLOCK_SKEW}
            self._seen_proof_quarantined = {
                k: v for k, v in self._seen_proof_quarantined.items()
                if v >= now - 2 * CLOCK_SKEW}
            if key in self._seen_proof \
                    or key in self._seen_proof_quarantined:
                return {"error": "receipt proof replay"}
            # v13.30-fix-C (round-11 M8): same near-count as the
            # fetch window above -- far-future proof entries from
            # an ended forward jump no longer block an honest
            # proof with "window full".
            own, _total_near = self._seen_near_count(
                self._seen_proof, {}, msg["pub"], now)
            if own >= MAX_SEEN_PROOF_PER_KEY \
                    or _total_near >= MAX_SEEN_PROOF:
                return {"error": "receipt proof replay window full"}
            self._seen_proof[key] = now
            try:
                self._persist_seen("proof", key, now)
            except _EXPECTED_ERRORS:
                self._seen_proof.pop(key, None)
                return {"error": "state save failed"}
            ts = now_s()
            proof = {"type": "receipt_proof", "proto": PROTOCOL_VERSION,
                     "peer_id": self.peer_id,
                     "order_id": msg["order_id"], "nonce": rec["nonce"],
                     "revision": rec["revision"],
                     "order_hash": rec["hash"],
                     "ciphertext_hash": rec["ciphertext_hash"],
                     "restaurant_key_id": rec["restaurant_key_id"],
                     "customer_key_id": rec["customer_key_id"],
                     "expiry": rec["expiry"],
                     "challenge": msg["challenge"], "ts": ts,
                     "proof_expiry": ts + 60}
            return {**proof, "sig": sign_body(self.key, proof)}
    def _prove_receipt(self, addr, receipt, timeout=2.0):
        """Customer side: fresh challenge; the signed proof must match
        the receipt binding exactly and be live."""
        challenge = secrets.token_hex(16)
        req = secrets.token_hex(16)
        ts = now_s()
        body = {"type": "receipt_proof_req", "proto": PROTOCOL_VERSION,
                "order_id": receipt["order_id"], "challenge": challenge,
                "ts": ts, "req": req, "peer_id": receipt["peer_id"]}
        reply = rpc(tuple(addr),
                    {"cmd": "receipt_proof", "proto": PROTOCOL_VERSION,
                     "order_id": receipt["order_id"],
                     "challenge": challenge, "ts": ts, "req": req,
                     "peer_id": receipt["peer_id"],
                     "pub": self.key.pub_b64,
                     "sig": sign_body(self.key, body)},
                    timeout=timeout, addr_mode=self.addr_mode, paired_hosts=self._paired_hosts)
        fields = {"type", "proto", "peer_id", "order_id", "nonce",
                  "revision",
                  "order_hash", "ciphertext_hash", "restaurant_key_id",
                  "customer_key_id", "expiry", "challenge", "ts",
                  "proof_expiry", "sig"}
        if not isinstance(reply, dict) or set(reply) != fields:
            return False
        if reply["type"] != "receipt_proof" \
                or reply["peer_id"] != receipt["peer_id"] \
                or reply["order_id"] != receipt["order_id"] \
                or reply["nonce"] != receipt["nonce"] \
                or reply["revision"] != receipt["revision"] \
                or reply["order_hash"] != receipt["order_hash"] \
                or reply["ciphertext_hash"] != receipt["ciphertext_hash"] \
                or reply["restaurant_key_id"] != receipt["restaurant_key_id"] \
                or reply["customer_key_id"] != receipt["customer_key_id"] \
                or reply["expiry"] != receipt["expiry"] \
                or reply["challenge"] != challenge \
                or not _is_int(reply["ts"]) \
                or not _is_int(reply["proof_expiry"]) \
                or reply["proof_expiry"] < now_s() \
                or reply["ts"] > now_s() + CLOCK_SKEW:
            return False
        body = {k: v for k, v in reply.items() if k != "sig"}
        return verify_body(receipt["pub"], body, reply["sig"])

    def _store_msg(self, order_id, blob, order_hash, nonce, revision,
                   restaurant_pub, peer_id=None):
        ts = now_s()
        msg = {"cmd": "store", "proto": PROTOCOL_VERSION,
               "order_id": order_id, "blob": blob,
               "hash": order_hash, "nonce": nonce, "revision": revision,
               "ts": ts, "expiry": ts + STORE_TTL,
               "customer_pub": self.key.pub_b64,
               "restaurant_pub": restaurant_pub}
        if peer_id is not None:
            msg["peer_id"] = peer_id
        body = {"type": "store", "proto": PROTOCOL_VERSION,
                "order_id": order_id, "hash": order_hash,
                "nonce": nonce, "revision": revision, "blob": blob,
                "ts": ts, "expiry": ts + STORE_TTL,
                "customer_pub": self.key.pub_b64,
                "restaurant_pub": restaurant_pub}
        if peer_id is not None:
            body["peer_id"] = peer_id
        msg["sig"] = sign_body(self.key, body)
        return msg

    def _signed_fetch(self, addr, order_id, timeout=2.0, peer_id=None):
        ts = now_s()
        req = secrets.token_hex(16)
        body = {"type": "fetch", "proto": PROTOCOL_VERSION,
                "order_id": order_id, "ts": ts, "req": req}
        if peer_id is not None:
            body["peer_id"] = peer_id
        msg = {"cmd": "fetch", "proto": PROTOCOL_VERSION,
               "order_id": order_id,
               "ts": ts, "req": req, "pub": self.key.pub_b64,
               "sig": sign_body(self.key, body)}
        if peer_id is not None:
            msg["peer_id"] = peer_id
        return rpc(tuple(addr), msg, timeout=timeout,
                   addr_mode=self.addr_mode,
                   paired_hosts=self._paired_hosts)
    def _probe_peer(self, receipt, timeout=1.0, addr=None,
                    addr_mode="simulation", paired_hosts=(), owner=None):
        """Strict-diversity only: the receipt's claimed address must
        actually answer a fresh challenge signed by the receipt key.
        A signed receipt alone lets one host *claim* diverse addresses
        on paper; this proves key-holder reachability at each claimed
        address (still not proof of distinct humans/devices).
        v13.21-fix5: the probe challenge is SIGNED by this phone, so
        it draws on the peer's separate probe bucket (see _handle)
        and an unauthenticated challenge flood cannot starve it.
        v13.25-fix (round-6 completion): successful probes are
        cached for PROBE_CACHE_TTL seconds (see the constant) --
        the same two receipt peers are otherwise probed 64 times
        by 16 concurrent distinct commits, which pushed the batch
        past the client's 2s rpc timeout (see the constant's note).
        Only successes are cached; a miss re-probes live.
        v13.26-fix-B (round-7 R6-L3): singleflight -- concurrent
        probes for the same (peer_id, addr) share ONE live probe:
        the first caller is the leader and the rest wait on its
        result (at most one retry round as leader if the leader
        fails or is too slow), so a cold-cache 16-commit burst
        runs 2 live probes, not 64. A follower never inherits a
        leader's programming error: it is re-raised to the leader
        only, and waiters fall through to their own retry round.
        v13.27-fix (D, round-8 R7-L3): a follower waits for the
        leader's actual completion (one overall
        _PROBE_FOLLOWER_WAIT budget), not two 1.0s slices -- a
        leader slowed past 2.0s used to make every follower
        return False although the probe then succeeded.
        v13.26-fix-B (round-7 D1): the cache is fair-share (see
        _probe_cache_store_locked): `owner` is the customer_pub
        of the commit whose processing ran this probe, or None
        for a direct probe. An unattributed flood can never evict
        an attributed entry, and one customer can never hold more
        than PROBE_CACHE_PER_CUSTOMER_MAX entries."""
        _addr = tuple(addr or receipt["addr"])
        _key = (receipt["peer_id"], _addr)
        # v13.27-fix (D, round-8 R7-L3): one follower deadline for
        # the whole call, shared across retry rounds (see below).
        _follower_deadline = None
        for _round in range(2):
            _leader = None
            _inflight = None
            with self._probe_cache_lock:
                _entry = self._probe_cache.get(_key)
                if _entry is not None:
                    if _entry[0] > time.monotonic():
                        return True
                    del self._probe_cache[_key]
                _inflight = self._probe_inflight.get(_key)
                if _inflight is None:
                    _leader = [threading.Event(), None]
                    self._probe_inflight[_key] = _leader
            if _leader is None:
                # Follower: share the leader's live probe.
                # v13.27-fix (D, round-8 R7-L3): the follower used
                # to wait one `timeout` (1.0s) per round and give
                # up after two rounds (2.0s) -- so a leader slowed
                # past 2.0s by load made every follower return
                # False although the probe then succeeded and the
                # cache filled (measured: 5 concurrent probes,
                # leader sleeps 2.5s -> outs=[True, False x4]).
                # A follower now waits for THIS leader's actual
                # completion, bounded by one overall budget
                # (_PROBE_FOLLOWER_WAIT, the commit rpc's outer
                # bound) shared across retry rounds, waking each
                # `timeout` to re-check the leader is still
                # registered; when the leader finishes, the cache
                # is re-checked too (the leader stores before it
                # sets the event, so the result is already there).
                # A leader that fails fast still hands the
                # follower its retry round as leader, as before.
                if _follower_deadline is None:
                    _follower_deadline = (time.monotonic()
                                          + _PROBE_FOLLOWER_WAIT)
                while True:
                    _remaining = _follower_deadline - time.monotonic()
                    if _remaining <= 0:
                        break
                    if _inflight[0].wait(
                            timeout=min(_remaining, timeout)):
                        break
                    with self._probe_cache_lock:
                        if self._probe_inflight.get(_key) \
                                is not _inflight:
                            break
                if _inflight[1] is True:
                    return True
                with self._probe_cache_lock:
                    _entry = self._probe_cache.get(_key)
                    if _entry is not None \
                            and _entry[0] > time.monotonic():
                        return True
                if time.monotonic() >= _follower_deadline:
                    return False
                # Leader failed or was too slow: one retry round
                # as leader; a second failure is the answer.
                continue
            # Leader: one live probe for every waiter on this key.
            _ok = False
            _raised = None
            try:
                _ok = self._probe_peer_live(
                    receipt, _addr, timeout, addr_mode, paired_hosts)
            except _EXPECTED_ERRORS:
                _ok = False
            except BaseException as exc:
                # Programming error: surface it to the leader's
                # caller (as the old code did), but still wake the
                # waiters so they retry as leader instead of
                # hanging until their own timeout.
                _raised = exc
                _ok = False
            if _ok:
                # v13.28-fix-D (R8-L5): the post-probe cleanup
                # runs under try/finally -- a cache-store failure
                # (an injected RuntimeError in the round-8 probe)
                # used to kill the leader before it deleted the
                # inflight entry or set the event, bricking the
                # key until restart: every later call waited the
                # full 5.0s and returned False.  The store is
                # best-effort (a missed cache entry only costs a
                # later live re-probe), so its failure is
                # swallowed; the live result is the answer.  A
                # BaseException still propagates AFTER the
                # finally releases the key.
                with self._probe_cache_lock:
                    try:
                        self._probe_cache_store_locked(_key, owner)
                    except Exception:
                        pass
                    finally:
                        if self._probe_inflight.get(_key) is _leader:
                            del self._probe_inflight[_key]
                        _leader[1] = True
                        _leader[0].set()
            else:
                # v13.28-fix-D (R8-L6): a leader that fails fast
                # holds its entry for _PROBE_FAIL_GRACE BEFORE
                # announcing the failure, so every concurrent
                # caller attaches as a follower instead of each
                # becoming a leader in turn (5 live probes for
                # one retry round, not 2).  The entry is held
                # with the event UNSET and no lock held, so
                # followers keep registering; then the entry is
                # deleted and the event set once, releasing them
                # all together -- exactly one registers as the
                # retry leader and the rest wait on it.  The
                # leader's own return waits out the same grace
                # (0.1s); a success never pays it.
                _leader[1] = False
                time.sleep(_PROBE_FAIL_GRACE)
                with self._probe_cache_lock:
                    if self._probe_inflight.get(_key) is _leader:
                        del self._probe_inflight[_key]
                    _leader[0].set()
            if _raised is not None:
                raise _raised
            return _ok
        return False

    def _probe_peer_live(self, receipt, addr, timeout, addr_mode,
                         paired_hosts):
        """One live challenge round-trip for _probe_peer: no cache
        read or store, no singleflight -- the caller owns those.
        Returns True only if the address answers a fresh challenge
        as the receipt's key holder (peer_id match + signature
        under receipt["pub"]); anything else, including any
        transport error, is False."""
        try:
            challenge = secrets.token_hex(16)
            reply = rpc(addr,
                        {"cmd": "challenge", "proto": PROTOCOL_VERSION,
                         "challenge": challenge,
                         "pub": self.key.pub_b64,
                         "sig": sign_body(self.key, {
                             "type": "challenge-request",
                             "proto": PROTOCOL_VERSION,
                             "challenge": challenge,
                             "target": receipt["peer_id"]})},
                        timeout=timeout, addr_mode=addr_mode,
                        paired_hosts=paired_hosts)
            if set(reply) != {"type", "proto", "peer_id", "challenge",
                              "ts", "expiry", "sig"}:
                return False
            if reply["type"] != "challenge" \
                    or reply["peer_id"] != receipt["peer_id"] \
                    or reply["challenge"] != challenge \
                    or not _is_int(reply["ts"]) \
                    or not _is_int(reply["expiry"]) \
                    or reply["expiry"] < now_s() \
                    or reply["ts"] > now_s() + CLOCK_SKEW:
                return False
            body = {k: v for k, v in reply.items() if k != "sig"}
            return verify_body(receipt["pub"], body, reply["sig"])
        except _EXPECTED_ERRORS:
            return False

    def _probe_cache_store_locked(self, key, owner):
        """Insert a successful probe result under the fair-share
        policy (round-7 D1). CALLER MUST HOLD _probe_cache_lock.
        Victim choice, in order: (1) an unattributed insert may
        hold at most PROBE_CACHE_UNATTRIBUTED_MAX entries -- over
        that, the FRESHEST unattributed entry is evicted, so a
        flood's fresh entries displace each other and entries
        admitted before the flood survive; (2) one customer may
        hold at most PROBE_CACHE_PER_CUSTOMER_MAX entries -- over
        that, that customer's own OLDEST entry is evicted; (3)
        when the 512 total is full, an unattributed entry goes
        first (freshest), else the oldest entry of the customer
        holding the most entries -- a lone honest customer with
        one or two entries is never the victim while any heavier
        customer exists. An unattributed insert is REFUSED (not
        stored) when the cache is full of attributed entries: a
        direct probe must never evict a commit-serving entry.
        Expired entries are NOT swept here: they are deleted
        lazily on access (as before), so a flood cannot use
        expiry as a second eviction channel against incumbents.
        Residual, stated plainly: an attacker minting many
        distinct customer keys gets one 64-entry quota per key,
        so the diffuse-flood branch (3) is the backstop, and a
        flood longer than PROBE_CACHE_TTL_SERVED still lets the
        served entry expire (correctly -- it is stale proof then)
        and the next burst re-probes live, bounded by
        singleflight."""
        _now = time.monotonic()
        _cur = self._probe_cache.get(key)
        if _cur is not None:
            _own = _cur[1] if _cur[1] is not None else owner
            self._probe_cache[key] = (_now + PROBE_CACHE_TTL, _own)
            return
        if owner is None:
            _unattr = [k for k, (_e, _o)
                       in self._probe_cache.items() if _o is None]
            if len(_unattr) >= PROBE_CACHE_UNATTRIBUTED_MAX:
                _victim = max(
                    _unattr,
                    key=lambda k: self._probe_cache[k][0])
                del self._probe_cache[_victim]
            elif len(self._probe_cache) >= PROBE_CACHE_MAX:
                # Cache full of attributed entries: refuse, never
                # evict a commit-serving entry for a direct probe.
                return
            self._probe_cache[key] = (_now + PROBE_CACHE_TTL, None)
            return
        _mine = [k for k, (_e, _o) in self._probe_cache.items()
                 if _o == owner]
        if len(_mine) >= PROBE_CACHE_PER_CUSTOMER_MAX:
            _victim = min(_mine,
                          key=lambda k: self._probe_cache[k][0])
            del self._probe_cache[_victim]
            self._probe_cache[key] = (_now + PROBE_CACHE_TTL, owner)
            return
        if len(self._probe_cache) >= PROBE_CACHE_MAX:
            _unattr = [k for k, (_e, _o)
                       in self._probe_cache.items() if _o is None]
            if _unattr:
                _victim = max(
                    _unattr,
                    key=lambda k: self._probe_cache[k][0])
            else:
                _counts = {}
                for (_e, _o) in self._probe_cache.values():
                    _counts[_o] = _counts.get(_o, 0) + 1
                _top = max(_counts, key=_counts.get)
                _top_keys = [k for k, (_e, _o)
                             in self._probe_cache.items()
                             if _o == _top]
                _victim = min(
                    _top_keys,
                    key=lambda k: self._probe_cache[k][0])
            del self._probe_cache[_victim]
        self._probe_cache[key] = (_now + PROBE_CACHE_TTL, owner)

    def _probe_cache_promote(self, receipts, owner):
        """A commit was ACCEPTED: the receipt peers' probe entries
        served a real acceptance, so extend them to
        PROBE_CACHE_TTL_SERVED and attribute them to this commit's
        customer. Only extends entries already present; it never
        inserts (an entry the commit never probed must not
        appear). Called once, at accept time, after the state
        save succeeds (a rolled-back accept promotes nothing)."""
        _now = time.monotonic()
        with self._probe_cache_lock:
            for _r in receipts:
                try:
                    _key = (_r["peer_id"], tuple(_r["addr"]))
                except _EXPECTED_ERRORS:
                    continue
                _cur = self._probe_cache.get(_key)
                if _cur is not None:
                    _own = _cur[1] if _cur[1] is not None else owner
                    self._probe_cache[_key] = (
                        max(_cur[0], _now + PROBE_CACHE_TTL_SERVED),
                        _own)

    def _storage_proof_ok(self, receipts, commit, beacons=None):
        """v13.23-fix-A (attack round 4, R0 + N-A1/N-A2): redesign of
        the v13.22 H1 gate. The v13.22 gate proved an ANSWER, not
        storage: it checked only that a fetched blob's CLAIMED hash
        matched the commit, never decrypting it -- two peers storing
        a stub (a valid v5 blob under the right context encrypting
        garbage, or another order) passed, and the real blob was
        stored nowhere (N-A1/N-A2). And it had no fallback: when
        BOTH receipt peers were unreachable the commit was refused
        even though the customer held a genuine direct blob (R0 --
        six honest flows broke).

        Three tiers, in order:
        1. STRONG: fetch the blob from a receipt address AND decrypt
           it (we hold the restaurant key) under the commit's
           context; accept only if sha256(plaintext) == commit hash.
           Re-encryption survives (same order, new nonce/ciphertext
           -- same revision, same context, same plaintext hash), so
           the H2 restart + re-prepare flow still proves strongly.
        2. STUB HARD-FAIL: a fetched blob that decrypts CLEANLY to a
           DIFFERENT plaintext hash is positive evidence the peer
           serves fake content for this order. The commit is refused
           outright -- no beacon fallback -- because attestation
           cannot rescue content proven fake (and the N-A1 attacker
           can mint beacons for its own keys).
        3. BEACON FALLBACK: when no peer serves a provable blob and
           no stub was seen (peers dead, copies expired/deleted,
           partition, restart, chaos), accept only if EVERY receipt
           peer is attested as a real advertiser: a live,
           signature-valid beacon for that peer_id/pub, either
           presented in the commit message (the customer discovered
           these peers through meeting points) or already in this
           restaurant's known cache. A beacon proves key control at
           an advertised address, not an independent human/device.
        Residual, stated plainly: an attacker who mints beacons for
        fresh Sybil keys (no servers, no storage) passes tier 3 --
        the same cost class as the H1 residual documented in the
        round-3 fix report ("an attacker willing to run real storage
        servers still passes"), minus the servers. What tier 3 still
        closes is the zero-storage attack AS EXECUTED (no beacons at
        all): without any attestation the commit is refused. A blob
        that fails decryption entirely is now a HARD FAIL too
        (v13.25-fix, round-5 L2): the old docstring called it
        "inconclusive" on the theory that a genuine re-encryption
        under a superseding revision fails the same way -- but that
        theory does not survive the code (_store_validate refuses a
        v5 store whose AAD mismatches that revision, _store_impl
        replaces on newer/same-revision, prepare refuses to
        supersede a confirmed nonce), so no genuine peer can serve
        a blob that fails decryption under the commit's context.
        What still falls through to tier 3 is only a peer that
        serves NOTHING (fetch raises / hash mismatches / no blob):
        dead peers, expired or deleted copies. Fallback coverage
        is bounded by beacon TTL (<= 1h): peers dead longer than
        that stay refused."""
        context = self._blob_context(
            commit["customer_pub"], self.key.pub_b64,
            commit["nonce"], commit["revision"])
        stub_seen = [False]
        undecryptable_seen = [False]

        def fetch(receipt):
            # v13.25-fix (round-5 L9): probe before trust.  A
            # receipt's address is peer-asserted, and a beacon can
            # steer a phone at any port >= 1024 on a paired host
            # -- fetching from it blindly is an SSRF primitive
            # (the fetch carries order context and its reply is
            # parsed as a blob).  So the address must first answer
            # a fresh signed challenge as a 3Mac peer; only then is
            # a fetch sent to it.  A failed probe is INCONCLUSIVE
            # (return False -- the peer proves nothing, and the
            # beacon tier below still decides, so R0 dead-peer
            # flows are preserved), never a hard fail.  Residual,
            # stated plainly: the probe itself still opens a TCP
            # connection and sends one fixed challenge line to the
            # address (connect-only exposure); the fetch -- the
            # request that carries order context and whose reply is
            # parsed -- never reaches a non-3Mac service.  The
            # probe costs one challenge RTT per receipt peer, in
            # parallel via _FETCH_POOL, inside the existing 3s
            # as_completed budget.
            if not self._probe_peer(
                    receipt, timeout=1.0, addr_mode=self.addr_mode,
                    paired_hosts=self._paired_hosts,
                    owner=commit["customer_pub"]):
                return False
            try:
                got = self._signed_fetch(
                    receipt["addr"], commit["order_id"], timeout=1.0,
                    peer_id=receipt["peer_id"])
                if not (isinstance(got, dict)
                        and got.get("hash") == commit["hash"]
                        and _valid_blob(got.get("blob"))):
                    return False
                try:
                    plain = decrypt_with(
                        self.key, got["blob"],
                        allow_legacy=self.legacy_migration,
                        context=context
                        if got["blob"].get("v") in (3, 5) else None)
                except _EXPECTED_ERRORS:
                    # v13.25-fix (round-5 L2): a fetched blob that
                    # claims the commit's hash and is a valid blob
                    # but FAILS decryption under the commit's
                    # context is positive evidence of a
                    # wrong-context blob (the round-5 hole: it used
                    # to escape the stub hard-fail and fall through
                    # to the beacon tier, which the attacker passes
                    # with minted beacons).  Set only here -- after
                    # the hash-match + valid-blob gates -- never
                    # when _signed_fetch raises or the hash
                    # mismatches (dead peer / R0: those still fall
                    # through to tier 3).
                    undecryptable_seen[0] = True
                    return False
                if sha256_hex(plain) != commit["hash"]:
                    stub_seen[0] = True
                    return False
                return True
            except _EXPECTED_ERRORS:
                return False
        futs = [f for f in (_pool_submit(_FETCH_POOL, fetch, r)
                            for r in receipts) if f is not None]
        try:
            for fut in as_completed(futs, timeout=3.0):
                try:
                    if fut.result():
                        return True
                except _EXPECTED_ERRORS:
                    continue
        except _EXPECTED_ERRORS:
            pass
        finally:
            for fut in futs:
                fut.cancel()
        if stub_seen[0] or undecryptable_seen[0]:
            return False
        return self._receipt_peers_attested(receipts, beacons)

    def _storage_proof_cached(self, receipts, commit, beacons=None):
        """v13.28-fix-D (R8-L7): cache COMPLETED storage-proof
        results for _PROOF_CACHE_TTL (5.0s) and share one in-flight
        proof between concurrent presentations of the same commit.
        A duplicate arriving after the 1.2s coalesce budget used to
        redo the full P-256 + fetch work (measured in round 8:
        proof_entries=2, fetches=4 at +0.5s, +4.9s and +5.1s with
        a 6.0s proof) while exactly-once still held.  Now the first
        presenter registers the proof; later presenters of the same
        commit wait for it (bounded by _PROOF_WAIT_BUDGET) and reuse
        a True result instead of proving again.  Only True is
        cached: a False result is transient (dead peer, expired
        copy) and every presenter re-proves it, as before -- a
        follower whose leader failed re-proves instead of
        inheriting the failure.  The key binds the commit and its
        receipt peers (and the presented beacons), so a re-prepare
        under different peers re-proves.  The cache is in-memory
        only and bounded (_PROOF_CACHE_MAX, oldest completed entry
        evicted; in-flight entries are never evicted, they still
        have waiters).  It never changes the accept decision:
        finalize still re-judges freshness and exactly-once under
        the commit lock, and the _commit_inflight quotas (D14c,
        32/customer) are untouched -- this cache is a separate
        structure."""
        _key = (commit["customer_pub"], commit["nonce"],
                commit["hash"],
                tuple(sorted(r["peer_id"] for r in receipts)),
                sha256_hex(canonical(beacons)) if beacons else "")
        _deadline = time.monotonic() + _PROOF_WAIT_BUDGET
        _my_event = None
        while True:
            with self._proof_cache_lock:
                _ent = self._proof_cache.get(_key)
                if _ent is not None and _ent[0] is True:
                    if _ent[1] > time.monotonic():
                        return True
                    del self._proof_cache[_key]
                    _ent = None
                if _ent is None:
                    _my_event = threading.Event()
                    self._proof_cache[_key] = [None, 0.0, _my_event]
                    break
                _ev = _ent[2]
            _remaining = _deadline - time.monotonic()
            if _remaining <= 0:
                break
            _ev.wait(timeout=_remaining)
        try:
            _ok = self._storage_proof_ok(receipts, commit, beacons)
        except BaseException:
            # A programming error in the proof must not strand the
            # waiters until their budget: release our in-flight
            # entry, then let the error propagate as before.
            with self._proof_cache_lock:
                _old = self._proof_cache.get(_key)
                if _old is not None and _my_event is not None \
                        and _old[2] is _my_event:
                    del self._proof_cache[_key]
                    _old[2].set()
            raise
        with self._proof_cache_lock:
            _old = self._proof_cache.get(_key)
            if _ok:
                if len(self._proof_cache) >= _PROOF_CACHE_MAX:
                    _done = [(k, v) for k, v in
                             self._proof_cache.items()
                             if v[0] is True]
                    if _done:
                        _victim = min(_done,
                                      key=lambda kv: kv[1][1])
                        self._proof_cache.pop(_victim[0], None)
                _ev = threading.Event()
                _ev.set()
                self._proof_cache[_key] = [
                    True, time.monotonic() + _PROOF_CACHE_TTL, _ev]
                if _old is not None and _old[0] is None:
                    # An in-flight entry (ours, or a still-proving
                    # leader's): wake its waiters -- the completed
                    # True is in the cache for them now.
                    _old[2].set()
            elif _old is not None and _my_event is not None \
                    and _old[2] is _my_event:
                # Our in-flight entry, proof failed: release the
                # waiters with no result; they re-prove themselves.
                # Another thread's in-flight entry is left alone.
                del self._proof_cache[_key]
                _old[2].set()
        return _ok

    def _receipt_peers_attested(self, receipts, beacons):
        """Tier-3 attestation for the beacon fallback: EVERY receipt
        peer must be attested as a real advertiser -- a live,
        signature-valid beacon for that peer_id/pub, either carried
        in the commit message or already in this restaurant's known
        cache (verified when discovered). Address is deliberately
        NOT matched: a restarted peer advertises a new address while
        its receipts still name the old one."""
        if not receipts:
            return False
        presented = {}
        if isinstance(beacons, list):
            for b in beacons:
                if isinstance(b, dict) and _is_hex(b.get("peer_id"), 32):
                    presented.setdefault(b["peer_id"], []).append(b)
        now = now_s()
        with self._lock:
            known = dict(self.known)
        for receipt in receipts:
            pid = receipt["peer_id"]
            pub = receipt["pub"]
            known_b = known.get(pid)
            if isinstance(known_b, dict) \
                    and known_b.get("pub") == pub \
                    and _is_int(known_b.get("expiry")) \
                    and known_b["expiry"] >= now:
                continue
            cands = presented.get(pid, [])
            if not any(isinstance(b, dict)
                       and b.get("pub") == pub
                       and beacon_ok(b, self.addr_mode,
                                     self._paired_hosts)
                       for b in cands):
                return False
        return True

    @staticmethod
    def _executed_digest(customer_pub, nonce):
        """Identity of one execution: (customer, commit nonce).
        The nonce is the commit's identity either way: a
        deterministic HMAC of (customer key, crid, restaurant)
        for crid orders, and a fresh random value per prepare for
        crid-less ones.  A fresh prepare therefore mints a new
        nonce (a repeat order is a distinct execution), while a
        RE-PRESENTATION reuses the same commit verbatim -- same
        nonce -- which is the hole the old guard missed: it keyed
        on the crid and skipped no-crid orders entirely, as if a
        re-presentation were a fresh prepare.  Hashes only: no
        order content ever enters this index."""
        return sha256_hex(canonical(
            {"v": 1, "customer_pub": customer_pub, "nonce": nonce}))

    def _executed_contains(self, customer_pub, nonce):
        return self._executed_digest(
            customer_pub, nonce) in self._executed

    def _executed_record(self, customer_pub, nonce, ts):
        """Record an execution.  Returns None (kept for the
        callers' rollback shape: no entry is ever evicted now, so
        there is nothing to restore on a failed save -- the
        rollback just pops the digest it added).
        v13.26-fixC (round-6 D4): the FIFO cap is GONE.  The old
        cap (MAX_EXECUTED_INDEX, 1,000,000 -- v13.25-fix, round-5
        L6; 65,536 before that) existed because the index lived
        inside the state file, and a 1M-entry dict cannot be
        saved at all (canonical budget; 64MB state cap; save past
        the 2s rpc timeout from ~400-500k -- proven live in round
        6, the restaurant bricked permanently past ~860k).  The
        index now lives in the packed append-only sidecar (see
        MAX_EXECUTED_INDEX), whose growth costs nothing per
        accept, so evicting any entry -- which re-opens exactly
        the re-execution the index exists to close -- is no longer
        the price of anything.  The D-H1 property (a crid
        re-prepare years later is still refused) now holds with
        no lifetime bound at all; the quantified residual of
        v13.25 ("re-execution past 1,000,000 lifetime
        executions") is closed, not merely pushed out.  The
        caller must still flush the new digest to the sidecar:
        _save_state_inner does that (pending append) after the
        state file lands, and a failed save rolls the digest back
        out of memory here via the caller's pop."""
        # candidate10 (M20): on a stateful phone this record is
        # pending durable evidence; after stop() it must refuse
        # like the save that would flush it, not mutate memory
        # a late writer could then try to persist.  In-memory
        # phones (no state_path) have no durable file to freeze
        # and keep the old behaviour.
        if self.state_path and getattr(self, "_stopped", False):
            raise OSError(
                "phone stopped: refusing executed record")
        digest = self._executed_digest(customer_pub, nonce)
        if digest in self._executed:
            self._executed[digest] = ts
            return None
        self._executed[digest] = ts
        self._executed_pending.append((digest, ts))
        return None

    def _executed_unrecord(self, digest):
        """Undo one _executed_record: drop the digest from the
        index AND from the pending sidecar flush.  Both halves
        matter: a digest left in pending would be appended to the
        sidecar by the next save although the rolled-back order
        is gone from memory -- and the next load's count
        cross-check would then see one record too many and fail
        the whole state closed.  Used by the two save-failure
        rollbacks (finalize, rehydration)."""
        self._executed.pop(digest, None)
        if self._executed_pending:
            self._executed_pending = [
                (d, t) for d, t in self._executed_pending
                if d != digest]

    def _trim_orders_received(self, only_customer=None):
        """Fair retention trim: evict the oldest order of the
        customer holding the most retained orders, so one Sybil
        customer's flood evicts its own orders first instead of
        every legit order (plain FIFO silent loss).
        v13.29-fix-B (round-10, attack-9 angle 4): when
        only_customer is set (rehydration -- see
        _rehydrate_on_duplicate), the victim comes ONLY from
        that customer's share: a re-presentation may shed the
        re-presenter's own orders, never another customer's.
        A re-presentation whose presenter holds nothing else
        sheds its own just-appended order -- the recovery fails
        for that presentation and the ghost persists -- rather
        than evicting a legit order.  When the presenter's
        share is empty the trim stops: the over-cap state
        predates this rehydration, and the next real order's
        plain trim clears it."""
        sizes = [len(canonical(o)) for o in self.orders_received]
        while len(self.orders_received) > 1 and (
                len(self.orders_received) > MAX_ORDERS_RETAINED
                or sum(sizes) > MAX_ORDERS_BYTES):
            while len(self._orders_customer) < \
                    len(self.orders_received):
                self._orders_customer.insert(0, "")
            counts = {}
            for k in self._orders_customer:
                counts[k] = counts.get(k, 0) + 1
            if only_customer is not None:
                if counts.get(only_customer, 0) == 0:
                    break
                victim = only_customer
            else:
                victim = max(counts, key=lambda k: counts[k])
            for i, k in enumerate(self._orders_customer):
                if k == victim:
                    del self.orders_received[i]
                    del self._orders_customer[i]
                    del sizes[i]
                    break

    def _signed_refusal(self, commit):
        """v13.23-fix-E (N-C1): a definitive refusal, signed by
        THIS restaurant about THIS commit.  The refusal binds
        order_id/nonce/hash/ciphertext_hash/revision AND the
        commit's ts: a re-prepared identical basket mints a new
        commit with a new ts, so a captured refusal cannot be
        replayed against it.  Freshness (ts ~ now) is checked by
        the customer; the signature proves the restaurant said
        it, the bindings prove it is about this record."""
        body = {"type": "refusal", "proto": PROTOCOL_VERSION,
                "order_id": commit["order_id"],
                "nonce": commit["nonce"], "hash": commit["hash"],
                "ciphertext_hash": commit["ciphertext_hash"],
                "revision": commit["revision"],
                "commit_ts": commit["ts"],
                "restaurant": self.peer_id,
                "pub": self.key.pub_b64, "ts": now_s()}
        return {**body, "sig": sign_body(self.key, body)}

    @staticmethod
    def _refusal_valid(refusal, record):
        """v13.23-fix-E (N-C1): is this refusal a genuine signed
        statement by the record's restaurant about the record's
        exact commit?  Anything else -- unsigned, forged,
        stale, replayed against a re-prepared commit, or for
        another basket -- is NOT proof the record is dead."""
        try:
            if not isinstance(refusal, dict) or not isinstance(record, dict):
                return False
            commit = record.get("commit")
            if not isinstance(commit, dict):
                return False
            if set(refusal) != {"type", "proto", "order_id", "nonce",
                                "hash", "ciphertext_hash", "revision",
                                "commit_ts", "restaurant", "pub", "ts",
                                "sig"}:
                return False
            if refusal.get("type") != "refusal" \
                    or not _proto_ok(refusal.get("proto")):
                return False
            if refusal.get("pub") != record.get("restaurant_pub"):
                return False
            if refusal.get("restaurant") != key_id_of(
                    record["restaurant_pub"]):
                return False
            for k in ("order_id", "nonce", "hash", "ciphertext_hash",
                      "revision"):
                if refusal.get(k) != commit.get(k):
                    return False
            if refusal.get("commit_ts") != commit.get("ts"):
                return False
            if not _is_int(refusal.get("ts")) \
                    or abs(refusal["ts"] - now_s()) > CLOCK_SKEW:
                return False
            body = {k: v for k, v in refusal.items() if k != "sig"}
            return verify_body(record["restaurant_pub"], body,
                               refusal.get("sig"))
        except _EXPECTED_ERRORS:
            return False

    def _rehydrated_order(self, blob, commit):
        """Decode a presented blob back to its order for
        REHYDRATION only (v13.28-fix C, R8-M8).  This mirrors the
        decode half of _receive_commit's order_from -- ciphertext
        hash, blob version, decrypt under the commit's exact
        context, plaintext hash, wrapper shape, customer and
        restaurant binding -- but it does NOT re-judge quote
        liveness: the accept decision was already made and
        recorded (prior_reply matched this commit to a recorded
        accept), so rehydration recovers display state, it mints
        nothing.  Re-judging liveness here would refuse recovery
        for a legitimately old acceptance whose quote has since
        expired.  Returns the order dict, or None if the blob
        cannot be the committed order.  The caller must still
        check the order is absent from orders_received and save
        after appending; a blob that fails here simply means no
        recovery (the duplicate reply is unaffected)."""
        try:
            if sha256_hex(canonical(blob)) != \
                    commit["ciphertext_hash"]:
                return None
            if blob.get("v") != 5 and not self.legacy_migration:
                return None
            try:
                plain = decrypt_with(
                    self.key, blob,
                    allow_legacy=self.legacy_migration,
                    context=self._blob_context(
                        commit["customer_pub"], self.key.pub_b64,
                        commit["nonce"], commit["revision"])
                    if blob.get("v") in (3, 5) else None)
            except _EXPECTED_ERRORS:
                return None
            if sha256_hex(plain) != commit["hash"]:
                return None
            try:
                parsed = _strict_json(plain)
            except _EXPECTED_ERRORS:
                return None
            if isinstance(parsed, dict) and (
                    set(parsed) in (
                        {"proto", "order", "customer_pub", "hash_salt"},
                        {"proto", "order", "customer_pub", "hash_salt",
                         "pad"})
                    and _proto_ok(parsed.get("proto"))
                    or self.legacy_migration and set(parsed) in (
                        {"order", "customer_pub", "hash_salt"},
                        {"order", "customer_pub", "hash_salt", "pad"})):
                if parsed["customer_pub"] != commit["customer_pub"] \
                        or not _is_hex(parsed["hash_salt"], 32):
                    return None
                if "pad" in parsed and (
                        not isinstance(parsed["pad"], str)
                        or len(parsed["pad"]) > MAX_ORDER
                        or set(parsed["pad"]) - {"0"}
                        or len(plain) not in PAD_BUCKETS):
                    return None
                order = parsed["order"]
            elif self.legacy_migration:
                order = parsed          # pre-v13.9 bare order
                if isinstance(order, dict):
                    if order.get("customer_pub") not in (
                            None, commit["customer_pub"]):
                        return None
                    if blob.get("v") in (3, 4) and order.get(
                            "customer_pub") is None:
                        return None
            else:
                return None
            if not isinstance(order, dict) \
                    or order.get("restaurant") != self.peer_id:
                return None
            if "customer_pub" in order \
                    and order["customer_pub"] != commit["customer_pub"]:
                return None
            return order
        except _EXPECTED_ERRORS:
            return None

    def _rehydrate_on_duplicate(self, msg, commit):
        """Re-append an accepted order evicted from retention
        (v13.28-fix C, R8-M8): every ACCEPTED must be matched by
        a visible order at the restaurant.  The old code returned
        the cached duplicate WITHOUT rehydrating (and without
        any _save_state call at all -- measured save_calls=0),
        so an order evicted from the 256 retention stayed
        ACCEPTED forever while absent from `orders`, across
        restarts: a ghost accept.  Best-effort recovery: it never
        changes the reply (the caller returns the duplicate
        either way) and never mints a fresh accept -- the
        executed index still refuses any second execution, and
        the re-appended order is byte-identical to the accepted
        one (same nonce/crid), so it is the SAME order visible
        again, not a second fulfilment.  A failed refresh or
        save rolls the append back and the ghost simply persists
        for that presentation (a later re-presentation retries).
        Returns True iff the order is present afterwards (was
        already there, or was appended and saved).  v13.29-fix-B
        (round-10, attack-9 angle 4): the trim after the append
        sheds ONLY the re-presenter's own share (see
        _trim_orders_received), so a re-presentation never
        evicts another customer's order; when the presenter
        holds nothing else the trim sheds the just-appended
        order itself and this returns False."""
        blob = msg.get("blob")
        if not _valid_blob(blob):
            return False
        try:
            order = self._rehydrated_order(blob, commit)
        except BaseException:
            return False
        if order is None:
            return False
        with self._lock:
            if order in self.orders_received:
                return True
        with self._commit_lock, self._state_file_lock(), self._lock:
            try:
                if not self._refresh_state():
                    return False
            except BaseException:
                return False
            if order in self.orders_received:
                return True
            snapshot = list(self.orders_received)
            cust_snap = list(self._orders_customer)
            _legacy_new = False
            try:
                self.orders_received.append(order)
                self._orders_customer.append(commit["customer_pub"])
                # v13.29-fix-B (round-10, attack-9 angle 4): the
                # rehydration trim sheds ONLY the re-presenter's
                # own share -- a re-presentation must never evict
                # another customer's order (a fragmented-retention
                # Sybil evicted legit-0..3 one per replay before
                # this).  When the presenter holds nothing else,
                # the trim sheds the just-appended order itself
                # and the recovery fails for this presentation.
                self._trim_orders_received(
                    only_customer=commit["customer_pub"])
                if not self._executed_contains(
                        commit["customer_pub"], commit["nonce"]):
                    # Legacy record whose digest never entered the
                    # index (pre-fix state): record it now, closing
                    # that hole for the next re-presentation.
                    self._executed_record(commit["customer_pub"],
                                          commit["nonce"], now_s())
                    _legacy_new = True
                self._save_state()
            except BaseException:
                # BaseException TOO, not just _EXPECTED_ERRORS:
                # a KeyboardInterrupt / SystemExit / GeneratorExit
                # in the save must not escape with the append live
                # in memory and nothing on disk (that is the D-6c
                # shape: O1 back in memory, absent after restart,
                # while the client already holds ACCEPTED -- and
                # the escaped exception drops the connection, so
                # the client does not even get the duplicate
                # reply).  Roll back and return False; the caller
                # still answers the duplicate, and the next
                # re-presentation retries the recovery.
                self.orders_received = snapshot
                self._orders_customer = cust_snap
                if _legacy_new:
                    self._executed_unrecord(self._executed_digest(
                        commit["customer_pub"], commit["nonce"]))
                return False
        # v13.29-fix-B: the rehydration trim above may shed the
        # just-appended order itself (presenter holds nothing
        # else), so report actual presence, not a blanket True
        # -- the docstring promises True iff the order is
        # present afterwards.
        return order in self.orders_received

    def _register_commit_inflight(self, key, mono_now):
        """Register (customer_pub, nonce) in _commit_inflight and
        return its previous sighting timestamp, or None if this
        is the first sighting.  v13.29-fix (L3/M1 regression
        from the A12-CPU pre-check in _receive_commit): the
        pre-check refuses provably-bad receipts BEFORE the
        normal registration below, so it must register through
        this same helper -- a plain insert here would bypass
        the sweep + per-customer quota and let a bad-receipt
        flood fill the registry past _COMMIT_INFLIGHT_MAX (the
        D14c shape).  The logic is moved verbatim from
        _receive_commit's registration block; both call sites
        share it so the registry semantics stay identical."""
        with self._lock:
            # v13.27-fix (D, round-8 R7-L2): sweep expired
            # registrations before judging this one -- a failed
            # presentation's entry is not evidence after
            # _COMMIT_INFLIGHT_TTL (see the constant): without
            # this, 8 failing presentations stayed in the registry
            # forever and 8 attacker keys x 32 filled it to 256
            # permanently, so concurrent duplicates could never
            # coalesce (measured on a full registry:
            # proof_entries=2, fetches=4 vs 1/2 empty).  The
            # sweep runs on every registration / follower sighting,
            # so a quiet restaurant keeps stale entries until its
            # next commit -- harmless, because no follower can
            # wait on an entry older than the 1.2s coalesce
            # budget, and the sweep below drops it before any
            # wait starts.
            _expired = [k for k, _t in self._commit_inflight.items()
                        if mono_now - _t > _COMMIT_INFLIGHT_TTL]
            for _k in _expired:
                self._commit_inflight.pop(_k, None)
            _first_seen = self._commit_inflight.get(key)
            if _first_seen is None:
                # v13.26-fix (D14c): per-customer quotas (see the
                # constants above).  The flat dict used to evict
                # FIFO across customers, so 256 commits from other
                # customers evicted the victim's entry (delay only:
                # she becomes leader again and redoes the work).
                # Now a customer evicts only her OWN oldest entry;
                # when the registry is full of other customers'
                # entries the presenter simply does not register --
                # the registry is a coalescing optimisation, never
                # a correctness gate, so skipping registration only
                # costs a duplicate slow path, and no customer can
                # evict another's entry any more.
                _own = [k for k in self._commit_inflight
                        if isinstance(k, tuple) and len(k) == 2
                        and k[0] == key[0]]
                if len(_own) >= _COMMIT_INFLIGHT_PER_CUSTOMER:
                    _oldest = min(_own,
                                  key=self._commit_inflight.get)
                    self._commit_inflight.pop(_oldest, None)
                    self._commit_inflight[key] = mono_now
                elif len(self._commit_inflight) < _COMMIT_INFLIGHT_MAX:
                    self._commit_inflight[key] = mono_now
                # else: registry full of other customers' entries --
                # proceed unregistered (see above).
            return _first_seen

    def _receive_commit(self, msg):
        # v13.30-fix-A (round-11 H1/H2/H3): uniform refusal timing
        # wrapper -- see _COMMIT_REFUSAL_FLOOR_SECONDS.  The body
        # lives in _receive_commit_inner so every return path below
        # (dozens of them) is padded in exactly one place; success
        # and duplicate-accept replies pass through unpadded.
        _t0 = time.monotonic()
        _reply = self._receive_commit_inner(msg)
        if isinstance(_reply, dict) and "error" in _reply:
            try:
                _target = _COMMIT_REFUSAL_FLOOR_SECONDS \
                    + random.uniform(0, _COMMIT_REFUSAL_JITTER_SECONDS)
                _dt = time.monotonic() - _t0
                if _dt < _target:
                    time.sleep(_target - _dt)
            except _EXPECTED_ERRORS:
                pass
        return _reply

    def _acquire_commit_slow(self, pub, nonce):
        # v13.30-fix-B + v13.33-fix (cap-C1): "main" if this pub
        # has a free slow-path slot (< _COMMIT_SLOW_PER_PUB in
        # flight), "retry" if this exact (pub, nonce) was refused
        # by the main cap within _COMMIT_CAP_REFUSED_TTL and the
        # per-pub retry pool has room, else None.  A retry-pool
        # admission consumes its record (one admission per cap
        # refusal); a retry that finds the retry pool full
        # re-stamps the record and is refused, so a later client
        # retry can try again.  The refused set is bounded at
        # _COMMIT_CAP_REFUSED_MAX (oldest evicted).
        with self._lock:
            _now = time.monotonic()
            _key = (pub, nonce)
            _t = self._commit_cap_refused.get(_key)
            if _t is not None:
                if _now - _t > _COMMIT_CAP_REFUSED_TTL:
                    self._commit_cap_refused.pop(_key, None)
                else:
                    _r = self._commit_slow_retry_by_pub.get(pub, 0)
                    if _r < _COMMIT_SLOW_RETRY_PER_PUB:
                        self._commit_slow_retry_by_pub[pub] = _r + 1
                        self._commit_cap_refused.pop(_key, None)
                        return "retry"
                    self._commit_cap_refused[_key] = _now
                    return None
            n = self._commit_slow_by_pub.get(pub, 0)
            if n >= _COMMIT_SLOW_PER_PUB:
                if len(self._commit_cap_refused) \
                        >= _COMMIT_CAP_REFUSED_MAX:
                    _oldest = min(
                        self._commit_cap_refused,
                        key=self._commit_cap_refused.get)
                    self._commit_cap_refused.pop(_oldest, None)
                self._commit_cap_refused[_key] = _now
                return None
            self._commit_slow_by_pub[pub] = n + 1
            return "main"

    def _release_commit_slow(self, pub, pool="main"):
        with self._lock:
            _d = self._commit_slow_retry_by_pub \
                if pool == "retry" else self._commit_slow_by_pub
            n = _d.get(pub, 0)
            if n <= 1:
                _d.pop(pub, None)
            else:
                _d[pub] = n - 1

    def _receive_commit_inner(self, msg):
        # v13.26-fix (D11, design note -- NO cancellation is
        # implemented, deliberately): this protocol has no concept
        # of "cancel an order".  Once a commit is accepted, the
        # quote is consumed, the money is committed, and there is
        # no signed path for the customer to withdraw it, for the
        # restaurant to refuse it after acceptance, or for anyone
        # to refund it.  Adding one is a NEW concept, not a bug
        # fix, and it needs Mahmoud's decision first: it would
        # require a signed cancel/refund message, a rule for WHO
        # may cancel WHEN (before/after preparation? before/after
        # pickup?), what happens to the consumed quote and to the
        # executed-index entry (a cancelled order must stay
        # un-replayable), and how the restaurant/customer agree on
        # the refund -- plus new durable state and new tests.  Cost
        # estimate: a small protocol extension (one message type +
        # one durable record + guards in prior_reply/finalize),
        # but the policy questions above are the real work and are
        # NOT decided here.  Left open for Mahmoud.
        # Validate + authenticate BEFORE any durable-state reload:
        # garbage commits must not trigger full state re-verification.
        if set(msg) not in ({"cmd", "proto", "commit", "peer_addrs",
                             "receipts"},
                            {"cmd", "proto", "commit", "peer_addrs",
                             "receipts", "blob"},
                            {"cmd", "proto", "commit", "peer_addrs",
                             "receipts", "beacons"},
                            {"cmd", "proto", "commit", "peer_addrs",
                             "receipts", "blob", "beacons"}):
            return {"error": "bad commit msg"}
        commit = msg["commit"]
        if not isinstance(commit, dict) or set(commit) not in (
                {"type", "order_id", "hash", "nonce", "revision",
                 "ciphertext_hash", "restaurant_key_id", "receipt_peers",
                 "customer_pub", "ts", "expiry", "sig"},
                {"type", "proto", "order_id", "hash", "nonce", "revision",
                 "ciphertext_hash", "restaurant_key_id", "receipt_peers",
                 "customer_pub", "ts", "expiry", "sig"}):
            return {"error": "bad commit"}
        if commit["type"] != "commit" \
                or ("proto" in commit
                    and not _proto_ok(commit["proto"])) \
                or not _is_hex(commit["nonce"], 32) \
                or commit["order_id"] != "ord-" + commit["nonce"] \
                or not _is_hex(commit["hash"], 64) \
                or not _is_int(commit["revision"], 1, 1000) \
                or not _is_hex(commit["ciphertext_hash"], 64) \
                or commit["restaurant_key_id"] != self.peer_id:
            return {"error": "bad commit fields"}
        peers = commit["receipt_peers"]
        if not isinstance(peers, list) or not (2 <= len(peers) <= MAX_PEERS_RACE) \
                or len(set(peers)) != len(peers) \
                or not all(_is_hex(p, 32) for p in peers):
            return {"error": "bad receipt peers"}
        now = now_s()
        if not _is_int(commit["ts"]) or not _is_int(commit["expiry"]) \
                or commit["ts"] > now + COMMIT_FUTURE_SKEW \
                or commit["expiry"] < now \
                or not (0 < commit["expiry"] - commit["ts"]
                        <= COMMIT_MAX_AGE):
            return {"error": "commit expired"}
        addrs = msg["peer_addrs"]
        if not isinstance(addrs, list) or not (1 <= len(addrs) <= MAX_PEERS_RACE) \
                or not all(_valid_addr(a, min_port=1024,
                                       addr_mode=self.addr_mode,
                                       paired_hosts=self._paired_hosts)
                           for a in addrs) \
                or len({tuple(a) for a in addrs}) != len(addrs):
            return {"error": "bad peer addrs"}
        # v13.29-fix-A (round-10 R9-A12-CPU): cheap receipt/commit
        # binding BEFORE any signature verify (see
        # _receipt_binds_cheap -- a necessary condition only, so
        # a commit that passes still runs every verify below).
        # A receipt already provably mismatched is refused here
        # with the uniform "commit refused" (v13.29-fix, leak
        # closure, D14c point 6): the old claim-dependent mapping
        # ("bad receipt", or "commit refused" when another
        # customer's presentation of this nonce is already in
        # flight) let a stranger learn one bit per nonce, so the
        # distinction is removed at both refusal sites.  A recorded
        # accept for this nonce that is not this presenter's still
        # returns "commit refused" (the R5-M1 prior_reply verdict,
        # which outranks the receipt refusal, as in v13.28).
        # A commit whose receipts are merely malformed (wrong count
        # / non-dict) skips the pre-check and keeps its old path
        # and error below.
        _pre_receipts = msg["receipts"]
        if isinstance(_pre_receipts, list) \
                and len(_pre_receipts) == len(peers) \
                and all(isinstance(r, dict) for r in _pre_receipts):
            try:
                _pre_customer = key_id_of(commit["customer_pub"])
            except _EXPECTED_ERRORS:
                _pre_customer = None
            if _pre_customer is not None and not all(
                    self._receipt_binds_cheap(
                        r, commit, _pre_customer, self.peer_id,
                        addr_mode=self.addr_mode,
                        paired_hosts=self._paired_hosts)
                    for r in _pre_receipts):
                with self._lock:
                    _pre_prior = self.accepted.get(commit["nonce"])
                # v13.29-fix (L3/M1 regression from this pre-check
                # -- round-10): returning here skipped TWO v13.28
                # behaviours at once.  (a) The rejected
                # presentation never registered in
                # _commit_inflight, so the L3 test found the
                # registry empty.  (b) A re-presentation of an
                # already-accepted nonce by a different customer
                # got "bad receipt" here instead of the
                # "commit refused" the fast path (prior_reply)
                # returns in v13.28 -- the R6-L1 oracle mapping
                # ("commit refused" iff this nonce is already
                # claimed by another customer, in flight OR
                # accepted) was split in two.  Restore both
                # WITHOUT paying a signature verify (the A12
                # point of this pre-check): a recorded accept
                # that does not match this presenter on
                # hash/order/customer is "commit refused"
                # exactly as prior_reply would answer, and a
                # fresh FOREIGN-receipt presentation registers --
                # via the same sweep + per-customer quota helper
                # the normal path uses, so a bad-receipt flood
                # still cannot fill the registry past
                # _COMMIT_INFLIGHT_MAX -- before returning the
                # pre-check error.  A fresh OWN-receipt
                # presentation (same customer, wrong nonce) is
                # refused without registering, as fix-A intended.
                # Two
                # cases must NOT short-circuit here and fall
                # through to the normal path, which re-judges
                # them exactly as v13.28 did: a recorded accept
                # that matches this presenter (the owner
                # re-presenting gets the duplicate accept from
                # the fast path), and a same-(customer, nonce)
                # presentation already in flight (the follower
                # wait below).
                if _pre_prior is not None and (
                        _pre_prior.get("hash") != commit["hash"]
                        or _pre_prior.get("order_id")
                        != commit["order_id"]
                        or _pre_prior.get("customer_pub")
                        != commit["customer_pub"]):
                    return {"error": "commit refused"}
                if _pre_prior is None:
                    # PROPOSAL (D14c, round-10): register EVERY
                    # cheap-binding failure -- foreign AND own --
                    # before returning the pre-check error, with
                    # zero signature verifies (A12-CPU).  This
                    # restores the v13.28 registration order
                    # (register, then fail receipt validation):
                    # the modified L2 expectation (inflight == 0
                    # for _failing_commit) cannot hold together
                    # with the pristine D14c control test (33
                    # same-shape presentations must leave 32
                    # entries) -- the two presentations are the
                    # same shape (same receipts, same fields,
                    # only the nonce differs), so no code can
                    # register one and refuse the other.  The
                    # L2 test is therefore reverted to its
                    # v13.28 original (8 registered, TTL sweep
                    # to 1, quota 32 via _failing_commit).
                    # Squat note, stated plainly: registration
                    # here is unauthenticated (no verify yet),
                    # so a presenter who knows a victim's nonce
                    # can plant a (victim, nonce) entry and delay
                    # her by at most the 1.2s follower budget
                    # (entry TTL 5s, no refresh on repeat) --
                    # the same bound the foreign-shape
                    # registration already carries for L3, and
                    # the victim still completes (she does the
                    # work herself after the budget).  Delay
                    # only, never denial; for Muse to rule on.
                    _pre_first = self._register_commit_inflight(
                        (commit["customer_pub"], commit["nonce"]),
                        time.monotonic())
                    if _pre_first is None:
                        # v13.29-fix (leak closure, point 6): the refusal is
                        # uniform -- "commit refused" whether or not another
                        # customer's claim on this nonce exists. The old
                        # "bad receipt" here let a stranger learn one bit per
                        # nonce (claim exists or not).
                        return {"error": "commit refused"}
                    # v13.30-fix-A (round-11 H1/H3): same
                    # (customer, nonce) already in flight -- do NOT
                    # fall through to the follower wait any more.
                    # The old fall-through made the SECOND
                    # presentation of a provably-bad commit wait
                    # the full 1.2s coalesce budget (measured
                    # 1200.25ms vs 0.08ms fresh) while the first
                    # returned immediately -- the timing oracle
                    # itself.  A commit whose receipts provably
                    # fail the cheap binding can never be accepted
                    # by any leader, so waiting for one is
                    # pointless: refuse uniformly and immediately,
                    # exactly like a fresh bad presentation.
                    # (The owner-re-presenting-a-recorded-accept
                    # case still falls through below -- it has a
                    # recorded accept and is judged by prior_reply,
                    # not by this branch.)
                    return {"error": "commit refused"}
                # else: fall through to the normal path (see above).
        body = {k: v for k, v in commit.items() if k != "sig"}
        if not verify_body(commit["customer_pub"], body, commit["sig"],
                           allow_legacy=self.legacy_migration):
            return {"error": "bad commit signature"}

        def prior_reply():
            # v13.25-fix (R5-L7): a corrupt state fails closed on
            # EVERY path, including the fast duplicate path and the
            # follower loop -- both call prior_reply, so the check
            # lives here (in-memory flag only; no _refresh_state()
            # call, which would reintroduce the flock/full
            # validation the fast path avoids).  Caveat, stated
            # plainly: corrupting the file on disk sets nothing
            # until some path refreshes state; the flag is set by
            # _load_state/_load_seen_journal on the next load.
            if self._state_corrupt:
                return {"error": "corrupt state: fail closed"}
            # v13.25-fix (R5-M1): the cached accept belongs to ONE
            # customer.  Before this fix prior_reply matched hash +
            # order_id only, so any presenter who knew the victim's
            # nonce + hash (both visible in order traffic) could
            # re-sign the commit under his own key and be handed the
            # victim's signed accept as a "duplicate" -- the fast
            # path checked _executed (owner-only) but the follower
            # and slow paths returned the cached accept unchecked.
            # A record without customer_pub is the oldest shape
            # (pre-v13.23 state files, age-pruned within 7 days):
            # it can never match a presenter's key, so it is
            # refused here -- the order itself was already accepted
            # and no money moves on a re-presentation refusal.
            if not self.server.alive:
                return {"error": "down"}
            with self._lock:
                prior = self.accepted.get(commit["nonce"])
            if not prior:
                return None
            if prior.get("hash") != commit["hash"] \
                    or prior.get("order_id") != commit["order_id"] \
                    or prior.get("customer_pub") != commit["customer_pub"]:
                return {"error": "commit refused"}
            return {"proto": PROTOCOL_VERSION,
                    "accept": prior["accept"], "duplicate": True}

        # v13.24-fix (attack round 5 gate): FAST duplicate reply.
        # Under a 24-way duplicate burst every re-presentation ran
        # the full gauntlet -- 2 receipt signature verifies, a
        # state refresh under the file flock, storage-proof peer
        # fetches + decrypt, a fresh accept signature, and the
        # commit-lock queue -- p50 ~3.6s against the 2.0s rpc
        # timeout. Clients timed out, retried, and the retries
        # filled the host-group connection cap and were refused
        # with NO reply (EOF -> JSONDecodeError on the client).
        # The accept itself was always exactly-once; only the
        # REPLY regressed (round-4 fixes A+B made the duplicate
        # path decrypt + save per re-presentation). Once the commit
        # signature is verified (the presenter is authenticated --
        # a replayed commit reveals only the already-made accept),
        # an already-accepted nonce whose digest is in the
        # permanent executed index is answered from the cache
        # immediately: no receipt re-validation (validated at first
        # accept), no state refresh, no storage proof (proven at
        # first accept), no decrypt/rehydration. What still falls
        # through to the slow path below, unchanged: a legacy
        # accepted record whose digest never entered the index
        # (it still needs the round-4 fix-B rehydration branch),
        # and an ancient re-presentation (it still meets the
        # max-seen-ts refusal in the slow path -- but note
        # round-5 L5, stated plainly: that guard is subsumed in
        # normal operation. The commit-expiry gate above already
        # forces ts >= now - 7d, while _max_seen_ts <= now + 60s
        # normally, so the ancient threshold (<= now - 7d - 240s)
        # sits below every ts that reaches here; the guard only
        # bites after a clock jump (e.g. a state file loaded with
        # a far-future clock). The REAL protection against ancient
        # re-presentation is the duplicate reply never re-enqueuing
        # (guarded by _executed) + the receipt window + the 60s
        # acceptance window -- not this guard. It is kept as
        # defence in depth, not claimed as the protection.)
        _fast = prior_reply()
        # v13.25-fix (R5-L7): a corrupt state fails closed
        # immediately -- do not fall through to the follower loop
        # (which would return the same error, only after
        # registering in _commit_inflight).
        if _fast is not None \
                and _fast.get("error") == "corrupt state: fail closed":
            # v13.25-fix (round-6 completion -- audit-test
            # regression): the corrupt flag is sticky in memory,
            # and returning it here WITHOUT refreshing made an
            # operator repair unrecoverable: test_audit's
            # test_tampered_state_accept_and_stored_dropped
            # (repair the file to the valid snapshot, re-present)
            # kept answering "corrupt state: fail closed" forever,
            # because no path ever re-read the repaired file.
            # _load_state already promises "a later operator
            # repair to a fully valid file clears the flag on the
            # next refresh", so refresh once here -- under the
            # same locks the slow path uses -- and re-judge: a
            # still-corrupt file keeps the refusal (a failed
            # refresh leaves in-memory records untouched:
            # assign-only-after-validation), a repaired file heals
            # and the commit continues down the normal path.  The
            # refresh runs ONLY when the flag is already set, so
            # the healthy fast path never pays it -- and the L7
            # scenario itself (file corrupted after a clean load)
            # still refuses, because the refresh re-reads the
            # corrupt bytes and keeps the flag.
            with self._state_file_lock(), self._lock:
                _healed = self._refresh_state()
            if not _healed:
                return _fast
            _fast = prior_reply()
        # v13.25-fix (round-5 M1, completion): ANY prior_reply
        # refusal is final for THIS presenter, not only in the
        # follower loop below.  A refusal means an accept is
        # already recorded for this nonce and it is not his
        # (different hash / order / customer), or the server is
        # down -- and finalize refuses a second hash/customer for
        # the same nonce, so the slow path below can never accept
        # him either; it could only refuse him later, after the
        # receipt validation and storage-proof work, and under a
        # different error string ("bad receipt" -- the receipts
        # bind the victim's key).  Returning the refusal here
        # makes the answer deterministic for leader and follower
        # alike and skips work on a decision already made.  A
        # duplicate is NOT returned here: the fast path below
        # still applies its _executed/ancient guards first, and
        # the slow path's own prior_reply re-judges it (including
        # the legacy-record rehydration branch).
        if _fast is not None and _fast.get("error"):
            return _fast
        if _fast is not None and _fast.get("duplicate"):
            with self._lock:
                _exec_hit = self._executed_contains(
                    commit["customer_pub"], commit["nonce"])
                _max_ts = self._max_seen_ts  # raw: duplicate, see below
            if _exec_hit and not (
                    commit["ts"] < _max_ts - COMMIT_MAX_AGE
                    - CLOCK_SKEW):
                # v13.28-fix (C, R8-M8): recover an accepted order
                # evicted from retention before answering -- the
                # duplicate reply alone left it a ghost (ACCEPTED
                # held by the customer, absent from `orders`).
                # Best-effort: the reply is the same either way.
                self._rehydrate_on_duplicate(msg, commit)
                return _fast
        # v13.24-fix: coalesce concurrent FIRST presentations of
        # the same commit (double-tap / retry burst). Before any
        # accept lands, all 24 threads would each run the storage
        # proof (48 peer fetches + 48 decrypts) and then queue on
        # the commit lock. Instead the first thread registers the
        # nonce; the rest poll the cached accept until the budget
        # runs out and return it as soon as it lands; only if the
        # leader is slow or failed do they proceed with the full
        # work themselves (and refresh the sighting so later
        # arrivals coalesce on them). No lock is held while
        # waiting, followers reuse ONLY a duplicate accept (never
        # an error -- a transient leader refusal must not be
        # inherited), and the registry is timestamps only, so a
        # stale entry is harmless.
        # v13.25-fix (R5-L3/L10): the registry is keyed by
        # (customer_pub, nonce), not the nonce alone. Before this
        # fix ANY key could register ANY nonce (unauthenticated,
        # right after the commit-signature check -- a signature
        # anyone can mint for his own commit), so an attacker
        # could squat a victim's nonce and make her a follower
        # waiting a full 1.2s budget on an accept that never
        # lands, and a rejected presentation (valid signature,
        # bad receipts) registered as leader and delayed the
        # honest presentation of the same nonce by the same
        # budget. A leader-failure entry now lingers only for
        # its own customer (same-customer only, <= 1.2s), and
        # the entry is popped when the accept lands (see
        # finalize below).
        _mono_now = time.monotonic()
        _inflight_key = (commit["customer_pub"], commit["nonce"])
        _first_seen = self._register_commit_inflight(
            _inflight_key, _mono_now)
        _follower_probe_futs = None
        if _first_seen is not None:
            # v13.32-fix (H2b, round-11 residual): a re-presentation
            # whose receipts are provably unusable can never be
            # accepted by any leader, so waiting the coalesce
            # budget for one is pointless -- refuse uniformly and
            # immediately, exactly like the pre-check above does
            # for the well-formed failing shape.  The gap: the
            # A12-CPU pre-check SKIPS receipts that are malformed
            # (wrong count / non-dict), so such a repeat -- same
            # nonce, valid commit signature (the sig covers the
            # commit body only), no accept recorded -- fell
            # through to this wait and paid the full remaining
            # budget (measured 1171-1175ms vs the 25-29ms uniform
            # refusal; attack-11 H2b: 1192.9ms).  The guard mirrors
            # the slow path's own verdicts, so it cannot refuse
            # anything the slow path would accept: the structural
            # receipt-count / addrs-count checks below, plus the
            # same cheap binding the pre-check runs.  A repeat
            # whose receipts bind still waits for the leader's
            # duplicate accept, unchanged; a fresh presentation
            # (no entry) never reaches this branch, so its path
            # and error strings are untouched; and no signature
            # verify is skipped or added here (the sig was already
            # verified above), so registration still requires a
            # valid signature exactly as before.
            _h2b_receipts = msg["receipts"]
            _h2b_bad = (
                not isinstance(_h2b_receipts, list)
                or len(_h2b_receipts) != len(peers)
                or not all(isinstance(_x, dict)
                           for _x in _h2b_receipts)
                or len(addrs) > len(_h2b_receipts))
            if not _h2b_bad:
                try:
                    _h2b_customer = key_id_of(commit["customer_pub"])
                except _EXPECTED_ERRORS:
                    _h2b_customer = None
                if _h2b_customer is not None:
                    _h2b_bad = not all(
                        self._receipt_binds_cheap(
                            _x, commit, _h2b_customer, self.peer_id,
                            addr_mode=self.addr_mode,
                            paired_hosts=self._paired_hosts)
                        for _x in _h2b_receipts)
            if _h2b_bad:
                return {"error": "commit refused"}
            # race-fix-misc: start strict-diversity probes BEFORE the
            # coalesce wait so probe latency overlaps it instead of
            # stacking after it (1.2s wait + 1.1s probe exceeded the
            # 2.0s client rpc timeout on a re-presentation).
            if self.require_peer_diversity:
                if len({_host_group(_x["addr"])
                        for _x in _h2b_receipts}) < 2:
                    return {"error": "receipt peers not host-diverse"}
                _follower_probe_futs = [
                    _pool_submit(_FETCH_POOL, self._probe_peer, _x,
                                 addr_mode=self.addr_mode,
                                 paired_hosts=self._paired_hosts,
                                 owner=commit["customer_pub"])
                    for _x in _h2b_receipts]
                if any(_f is None for _f in _follower_probe_futs):
                    return {"error": "receipt peers not host-diverse"}
            _coal_deadline = _first_seen + _COMMIT_COALESCE_BUDGET
            while True:
                _remaining = _coal_deadline - time.monotonic()
                if _remaining <= 0:
                    break
                time.sleep(min(_COMMIT_COALESCE_POLL, _remaining))
                _waited = prior_reply()
                if _waited is not None and _waited.get("duplicate"):
                    # v13.25-fix (R5-L1): the follower must apply
                    # the SAME guards as the fast path before
                    # handing out the cached accept -- the digest
                    # in the permanent executed index, and the
                    # re-presentation not ancient.  Before this
                    # fix the follower returned ANY cached
                    # duplicate, so an ancient commit (or a legacy
                    # record whose digest never entered the index)
                    # collected a signed accept here that the fast
                    # path would have refused.  On a guard failure
                    # the follower does NOT return: it breaks out
                    # and the slow path below re-judges the commit
                    # (its own ancient refusal, or the legacy
                    # rehydration branch for a record that is
                    # genuinely recoverable).
                    with self._lock:
                        _exec_hit = self._executed_contains(
                            commit["customer_pub"], commit["nonce"])
                        # race-fix-clock: DUPLICATE ancient guard
                        # uses the RAW mark (L1); the capped mark
                        # is only for fresh commits (angle 18).
                        _max_ts = self._max_seen_ts
                    if _exec_hit and not (
                            commit["ts"] < _max_ts - COMMIT_MAX_AGE
                            - CLOCK_SKEW):
                        # v13.28-fix (C, R8-M8): same recovery as
                        # the fast path above -- a follower handing
                        # out the cached accept must not leave a
                        # ghost either.
                        self._rehydrate_on_duplicate(msg, commit)
                        return _waited
                    break
                if _waited is not None and _waited.get("error"):
                    # v13.25-fix (R5-M1): a prior_reply refusal is
                    # final for THIS presenter -- it means an accept
                    # is already recorded for this nonce and it is
                    # not his (different hash / order / customer).
                    # The recorded accept cannot change into one for
                    # him (finalize refuses a second hash/customer
                    # for the same nonce), so polling the whole
                    # budget for an answer that is already known
                    # only delays the refusal.  This is not the
                    # leader's own work failure: a transient leader
                    # refusal is never inherited (prior_reply
                    # returns None while no accept is recorded, and
                    # the follower below then does the full work
                    # itself).
                    return _waited
            # v13.30-fix-A (round-11 M1): NO re-stamp of the entry
            # after the follower budget expires.  The old code reset
            # _commit_inflight[key] to now here, so a presenter who
            # re-presented the same (customer, nonce) every ~1.8s
            # renewed the squat entry forever (Muse attack-10 M1:
            # renewable planting delay ~1.8s with no end, honest
            # still accepted 11/11 but always delayed).  The entry
            # now lives at most _COMMIT_INFLIGHT_TTL (5s) from its
            # FIRST sighting, whatever the presenter does; after
            # the budget the follower does the work herself, and a
            # later arrival sees the original (possibly already
            # past-budget) timestamp and proceeds to the slow path
            # instead of waiting again.  Correctness is unchanged
            # (finalize stays the exactly-once guard); only the
            # coalescing of very stale entries is reduced.
            pass
        # I2: no prepare bypass. The commit must carry the actual signed
        # receipts: >=2 distinct peers, exactly the commit's receipt
        # peers, neither the restaurant nor the customer itself, each
        # bound to this order/hash/nonce/revision. Receipt expiry may
        # have passed by delivery time, but for a NEW acceptance the
        # receipts must still be live at arrival (checked below, after
        # the duplicate path); the structural check here only rejects
        # receipts that were already dead at the claimed commit time.
        # v13.32-fix (X24, attack-11): acquire the per-pub slow-path
        # slot HERE -- right after the follower-wait coalesce and
        # BEFORE receipt validation, the diversity probes,
        # order_from decrypt and the storage proof.  The commit
        # signature is already verified above, so the slot key is
        # still the AUTHENTICATED pub; and duplicate followers
        # wait in the coalesce loop above WITHOUT a slot, so a
        # 24-way duplicate burst still coalesces instead of
        # refusing 22/24.  What changes: a flooding pub's excess
        # presentations used to run 2 receipt-signature verifies
        # (~20-60ms pure-Python P-256 each) + 2 _FETCH_POOL probes
        # + a decrypt each BEFORE hitting the cap -- 24 threads x
        # 3 verifies starved the GIL, so a DIFFERENT honest pub's
        # own commit waited 670-935ms before its proof even
        # started (measured: honest 685-1169ms under a 24-flood,
        # target <1000ms; quiet baseline 185-360ms).  Now the
        # excess refuses after ONE commit verify, the pool stays
        # idle for the honest commit, and the honest latency is
        # its own proof cost again.  The cap itself, its value
        # (2) and its release-in-finally are unchanged.
        # v13.33-fix (cap-C1): the acquire takes the nonce too --
        # a re-presentation of a cap-refused (pub, nonce) is
        # admitted from the retry pool (see _acquire_commit_slow).
        _slow_pool = self._acquire_commit_slow(
            commit["customer_pub"], commit["nonce"])
        if _slow_pool is None:
            return {"error": "commit refused"}
        try:
            receipts = msg["receipts"]
            if not isinstance(receipts, list) \
                    or len(receipts) != len(peers) \
                    or not (1 <= len(addrs) <= len(receipts)):
                # v13.30-fix-B (round-11 H2): was "bad receipts" --
                # a distinct reply string (24B vs 26B) that let one
                # probe tell a mutilated-receipts presentation from
                # any other refusal 12/12 (Muse attack-10 H2).  The
                # commit path's refusal string is uniform now.
                return {"error": "commit refused"}
            try:
                customer_id = key_id_of(commit["customer_pub"])
            except _EXPECTED_ERRORS:
                return {"error": "bad customer pub"}
            for receipt in receipts:
                if not self._receipt_valid(
                        receipt, commit["order_id"], commit["hash"],
                        commit["nonce"], commit["revision"],
                        check_expiry=False, blob=None,
                        restaurant_pub=self.key.pub_b64,
                        customer_pub=commit["customer_pub"],
                        addr_mode=self.addr_mode,
                        paired_hosts=self._paired_hosts,
                        allow_legacy=self.legacy_migration) \
                        or receipt["ciphertext_hash"] != commit["ciphertext_hash"] \
                        or receipt["expiry"] < commit["ts"] \
                        or receipt["expiry"] > commit["ts"] + MAX_TTL + CLOCK_SKEW \
                        or receipt["expiry"] - commit["ts"] \
                        > STORE_TTL + CLOCK_SKEW \
                        or receipt["peer_id"] in (self.peer_id, customer_id):
                    # v13.29-fix (leak closure, D14c point 6): the
                    # refusal here is now UNIFORM "commit refused" for
                    # every failing presenter -- the old claim-dependent
                    # mapping ("commit refused" iff another customer's
                    # entry for this nonce is in flight, else
                    # "bad receipt") let a stranger learn one bit per
                    # nonce, so the scan is removed and the string no
                    # longer depends on the claim state.  The history
                    # below explains the oracle the old mapping closed.
                    # v13.26-fix (R6-L1): the accept oracle.  Receipt
                    # validation binds the receipts to the PRESENTER's
                    # key, so an attacker replaying the victim's commit
                    # fails here with "bad receipt" while the victim's
                    # commit is still in flight -- but after the accept
                    # lands the same presenter gets "commit refused"
                    # from prior_reply, so the error string + timing
                    # reveal whether the accept has landed.  When
                    # another customer's commit for this nonce is
                    # registered, refuse with the same string as after
                    # the accept ("commit refused") instead.  This is
                    # mapped AT the receipt-failure point, not at
                    # registration: a stale squat entry (an attacker
                    # whose own presentation already failed and whose
                    # entry lingers, R5-L3) must NOT refuse the victim
                    # -- her receipts VALIDATE, so she never reaches
                    # this point and is accepted normally.  A stale
                    # entry can only make a failing presenter (whose
                    # receipts were already refused) see the same
                    # string as after an accept, which closes the
                    # oracle rather than leaking anything.  Non-tuple
                    # keys are stale pre-fix shapes (see the L1 tests)
                    # and are ignored here.
                    # v13.29-fix (leak closure, point 6): uniform refusal --
                    # see the pre-check site above. The claim-dependent scan
                    # is removed with it.
                    return {"error": "commit refused"}
            if {r["peer_id"] for r in receipts} != set(peers) \
                    or len({r["pub"] for r in receipts}) != len(receipts):
                return {"error": "receipt peers mismatch"}
            # v13.20-fix1 + v13.21-fix1 + v13.22-fix-A (M2): when was
            # this order actually assembled? The commit's "ts" is
            # customer-signed and backdatable, but each receipt carries
            # the peer's own signed store_ts (required since v13.22;
            # see _receipt_valid). The assembly time is the LATEST
            # peer-attested store time, not the earliest: the order is
            # not assembled until the LAST receipt is minted, so min()
            # let ONE malicious peer drag the anchor back up to
            # STORE_TTL + CLOCK_SKEW and revive an expired quote.
            # With max(), a single backdated receipt cannot revive
            # anything -- only the latest honest receipt sets the
            # anchor. Quote liveness is anchored to it in order_from(),
            # never to commit["ts"]: a quote that had already expired
            # when the receipts were minted cannot be revived by
            # backdating the commit. Receipts here have already passed
            # _receipt_valid, so their store_ts are ints. Honest
            # clocks: a peer whose clock lags within CLOCK_SKEW can
            # only pull the anchor back by its own lag, and only if
            # EVERY receipt peer lags that far (max takes the latest);
            # the quote-issued check tolerates CLOCK_SKEW (see
            # QUOTE_FUTURE_SKEW), so a lagging peer alone breaks
            # neither the honest flow nor the revival bound.
            receipt_issued = max(r["store_ts"] for r in receipts)
            # peer_addrs are unsigned: they may only name addresses a
            # signed receipt already claims.  Probing arbitrary
            # unsigned addresses to "prove" ownership was a reflection
            # primitive (8 addrs x 8 receipts of challenges per commit).
            # unsigned addrs are only ever probed (bounded below)
            # when no direct blob and no prior accept: a restarted
            # receipt peer at a new address must still be reachable
            with self._state_file_lock(), self._lock:
                if not self._refresh_state():
                    return {"error": "corrupt state: fail closed"}
                # v13.25-fix (round-5 L5, claim correction only -- no
                # behaviour change): this staleness guard is subsumed
                # in normal operation (see the fast-path comment
                # above); it bites only after a clock jump. The real
                # ancient-replay protection is the duplicate reply
                # never re-enqueuing (_executed) + the receipt window
                # + the 60s acceptance window.
                _ancient_mark = (self._max_seen_ts
                                 if commit["nonce"] in self.accepted
                                 else self._effective_max_seen())
                if commit["ts"] < _ancient_mark \
                        - COMMIT_MAX_AGE \
                        - CLOCK_SKEW:
                    return {"error": "commit refused"}
            def order_from(blob):
                if sha256_hex(canonical(blob)) != commit["ciphertext_hash"]:
                    return None, "ciphertext hash mismatch"
                if blob.get("v") != 5 and not self.legacy_migration:
                    return None, "unbound blob refused"
                try:
                    plain = decrypt_with(
                        self.key, blob,
                        allow_legacy=self.legacy_migration,
                        context=self._blob_context(
                            commit["customer_pub"], self.key.pub_b64,
                            commit["nonce"], commit["revision"])
                        if blob.get("v") in (3, 5) else None)
                except _EXPECTED_ERRORS:
                    return None, "decrypt failed"
                if sha256_hex(plain) != commit["hash"]:
                    return None, "hash mismatch"
                try:
                    parsed = _strict_json(plain)
                except _EXPECTED_ERRORS:
                    return None, "bad order"
                if isinstance(parsed, dict) and (
                        set(parsed) in (
                            {"proto", "order", "customer_pub", "hash_salt"},
                            {"proto", "order", "customer_pub", "hash_salt",
                             "pad"})
                        and _proto_ok(parsed.get("proto"))
                        or self.legacy_migration and set(parsed) in (
                            {"order", "customer_pub", "hash_salt"},
                            {"order", "customer_pub", "hash_salt", "pad"})):
                    if parsed["customer_pub"] != commit["customer_pub"] \
                            or not _is_hex(parsed["hash_salt"], 32):
                        return None, "customer mismatch"
                    if "pad" in parsed and (
                            not isinstance(parsed["pad"], str)
                            or len(parsed["pad"]) > MAX_ORDER
                            or set(parsed["pad"]) - {"0"}
                            or len(plain) not in PAD_BUCKETS):
                        return None, "bad pad"
                    order = parsed["order"]
                elif self.legacy_migration:
                    order = parsed          # pre-v13.9 bare order
                    if isinstance(order, dict):
                        if order.get("customer_pub") not in (
                                None, commit["customer_pub"]):
                            return None, "customer mismatch"
                        if blob.get("v") in (3, 4) and order.get(
                                "customer_pub") is None:
                            # v13.22-fix-E1 (L2): an unbound legacy
                            # plaintext that names no customer decrypts
                            # for ANY presenter, so a captured v3/v4
                            # blob could be accepted under another
                            # customer's commit. A legacy bare order
                            # must name its customer; wrapper-form
                            # plaintexts already do (checked above).
                            return None, "customer mismatch"
                else:
                    return None, "bad order wrapper"
                if not _valid_order(
                        order, restaurant_pub=self.key.pub_b64,
                        customer_pub=commit["customer_pub"],
                        require_quote=self.require_quote,
                        quote_live_at=receipt_issued) \
                        or order["restaurant"] != self.peer_id:
                    return None, "order not for this restaurant"
                if "customer_pub" in order \
                        and order["customer_pub"] != commit["customer_pub"]:
                    return None, "customer mismatch"
                return order, None

            reply = prior_reply()
            if reply:
                # Rehydrate: an accepted order evicted from retention
                # must be recoverable when the customer re-presents
                # the blob, not a permanent accept-then-gone state.
                # v13.28-fix (C, R8-M8): this branch used to append
                # ONLY a legacy record whose digest never entered the
                # executed index, and explicitly skipped
                # already-executed orders (v13.23-fixB N-B3: "a second
                # fulfilment of one payment").  That rule IS the
                # R8-M8 ghost: an executed order evicted from the 256
                # retention stayed ACCEPTED forever while absent from
                # `orders`, across restarts.  The N-B3 framing is
                # reversed here by decision: the executed index --
                # never age-pruned, never retention-trimmed -- remains
                # the exactly-once guard (no fresh accept is ever
                # minted for this nonce), and the re-appended order is
                # byte-identical to the accepted one (same nonce /
                # crid), so it is the SAME order visible again, not a
                # second execution.  Visibility of every ACCEPTED is
                # the invariant; the two round-4 tests that pinned
                # "the evicted order must NOT come back"
                # (test_n_b3_rehydrate_does_not_requeue_evicted_order
                # and test_d_m1_replay_no_restart_no_requeue_no_fresh_
                # accept) pin the ghost behaviour and need their
                # assertions updated at merge -- see the round-9
                # worker-C report.  The decode here no longer
                # re-judges quote liveness (see _rehydrated_order):
                # the accept decision is already recorded.
                if reply.get("duplicate"):
                    self._rehydrate_on_duplicate(msg, commit)
                return reply
            # v13.20-fix1: freshness gate for a NEW acceptance only (a
            # duplicate above replays a decision already made, so it is
            # not re-judged). Everything here is judged at arrival time
            # ("now", captured at entry), never at the customer-asserted
            # commit["ts"]:
            #  - the commit must arrive within COMMIT_MAX_SKEW of its
            #    claimed ts: a backdated ts cannot revive an expired
            #    quote, and a commit delayed past 60s must be placed
            #    again (see the COMMIT_MAX_SKEW note: no long-outage
            #    exception, by design);
            #  - every receipt must still be live now (an expired
            #    receipt cannot be revived by backdating the commit
            #    to before its expiry).
            if now - commit["ts"] > COMMIT_MAX_SKEW:
                return {"error": "commit expired"}
            # v13.25-fix (R5-M3): the receipt anchor itself must be
            # fresh against the restaurant's own clock.  receipt_issued
            # is max(store_ts) -- purely peer-claimed -- so without
            # this bound two colluding peers could backdate both
            # receipts into an expired quote's window and revive it
            # (round-5 P3a: quote expired 1800s ago, ACCEPTED).  The
            # honest envelope is COMMIT_MAX_SKEW + CLOCK_SKEW (see the
            # constant): a peer clock may lag 300s and the commit may
            # arrive 60s after its ts.  New acceptances only: duplicate
            # re-presentations returned above and never reach this gate.
            if now - receipt_issued > MAX_STORE_TO_COMMIT_GAP:
                return {"error": "commit expired"}
            if any(r["expiry"] < now
                   or r["expiry"] > now + MAX_TTL + CLOCK_SKEW
                   for r in receipts):
                # v13.30-fix-B (round-11 H2): was "bad receipt" --
                # same distinct-string oracle as "bad receipts"
                # above; unified to "commit refused".
                return {"error": "commit refused"}
            if self.require_peer_diversity:
                if len({_host_group(r["addr"]) for r in receipts}) < 2:
                    return {"error": "receipt peers not host-diverse"}
                # claimed diversity must be reachable diversity: probe all
                # receipt addresses in parallel (bounded, strict mode only)
                futs = _follower_probe_futs or [
                    _pool_submit(_FETCH_POOL, self._probe_peer, r,
                                 addr_mode=self.addr_mode,
                                 paired_hosts=self._paired_hosts,
                                 owner=commit["customer_pub"])
                    for r in receipts]
                if any(f is None for f in futs):
                    return {"error": "receipt peers not host-diverse"}
                try:
                    probed = [f.result(timeout=2.0) for f in futs]
                except _EXPECTED_ERRORS:
                    probed = [False]
                if not all(probed):
                    return {"error": "receipt peers not host-diverse"}

            # Network + crypto OUTSIDE the commit lock: one slow/blackhole
            # peer address in a commit must not head-of-line block every
            # other order. Direct ciphertext first (encrypted to us and
            # hash-checked, so it weakens nothing); peers are the fallback
            # and are fetched in parallel with a short timeout.
            order, err = None, "ciphertext unavailable from peers"
            if _valid_blob(msg.get("blob")):
                order, err = order_from(msg["blob"])
                if order is None and err in _DEFINITIVE_ORDER_ERRORS:
                    # The presented blob IS the committed blob (its hash
                    # verified) yet cannot be the committed order: no
                    # peer fetch can change that verdict, so refuse now
                    # without spending a fetch slot on a dead record.
                    # v13.23-fix-E (N-C1): the refusal is signed --
                    # see _signed_refusal.
                    return {"error": DEFINITIVE_REFUSAL,
                            "refusal": self._signed_refusal(commit)}
            # v13.30-fix-B (round-11 H4/M2/M6): per-pub slow-path
            # cap, acquired ABOVE (v13.32-fix X24 moved the acquire
            # before receipt validation -- see the X24 comment at the
            # acquire site) and held through finalize.  Excess
            # presentations from a flooding pub refuse immediately
            # with the uniform reply instead of queueing behind the
            # flood for seconds and then failing (Muse attack-10 H4:
            # honest needed 3 tries / 17-19s, then failed
            # "commit expired"; M2: honest refused 2/2 after
            # 3.5s/4.7s).  A distinct honest pub is untouched, and
            # the slot is released in a finally on every path.
            if order is not None \
                    and not self._storage_proof_cached(receipts, commit,
                                                       msg.get("beacons")):
                # v13.23-fix-A (R0 + N-A1/N-A2): a direct blob is not
                # storage proof by itself. The gate now decrypts the
                # fetched blob (killing stubs) and falls back to beacon
                # attestation when no peer serves a provable blob (see
                # _storage_proof_ok); the fetch path below already
                # proves storage when no blob was presented.
                return {"error": "commit refused"}
            fetch_slot = False
            if order is None:
                fetch_slot = self._commit_fetch_slots.acquire(
                    blocking=False)
                if not fetch_slot:
                    return {"error": "commit refused"}
            try:
                return self._commit_fetch_and_finalize(
                    msg, commit, receipts, addrs, order, err,
                    prior_reply, order_from)
            finally:
                if fetch_slot:
                    self._commit_fetch_slots.release()
        finally:
            self._release_commit_slow(commit["customer_pub"],
                                      _slow_pool)

    def _commit_fetch_and_finalize(self, msg, commit, receipts,
                                   addrs, order, err, prior_reply,
                                   order_from):
        if order is None:
            probe_budget = [len(receipts)]
            probe_lock = threading.Lock()
            # A fetched blob that IS the committed blob (hash
            # verified) yet fails order_from definitively proves
            # the record dead -- but a later fetch of a different
            # blob must not overwrite that verdict with a mere
            # "ciphertext hash mismatch", so remember it separately.
            fetched_definitive = [False]

            def fetch(addr):
                # peer_addrs are unsigned: only fetch from an address
                # that is a receipt address, or that proves (fresh
                # signed challenge) it is a receipt peer -- no SSRF
                # reflection to arbitrary internal addresses.
                owner = None
                for r in receipts:
                    if list(r["addr"]) == list(addr):
                        owner = r
                        break
                if owner is None:
                    # restarted peer: prove receipt-key ownership
                    # at the new address, total probes per commit
                    # bounded by the receipt count
                    for r in receipts:
                        with probe_lock:
                            if probe_budget[0] <= 0:
                                break
                            probe_budget[0] -= 1
                        if self._probe_peer(r, timeout=1.0, addr=addr,
                                            addr_mode=self.addr_mode, paired_hosts=self._paired_hosts,
                                            owner=commit["customer_pub"]):
                            owner = r
                            break
                if owner is None:
                    raise ValueError("peer addr not bound to receipt")
                got = self._signed_fetch(addr, commit["order_id"],
                                         timeout=1.0,
                                         peer_id=owner["peer_id"])
                if got.get("hash") == commit["hash"] \
                        and _valid_blob(got.get("blob")):
                    return got["blob"]
                raise ValueError("bad fetch reply")
            futs = [f for f in (_pool_submit(_FETCH_POOL, fetch, a)
                                for a in addrs) if f is not None]
            try:
                for fut in as_completed(futs, timeout=3.0):
                    try:
                        blob = fut.result()
                    except _EXPECTED_ERRORS:
                        continue
                    order, err = order_from(blob)
                    if order is None \
                            and err in _DEFINITIVE_ORDER_ERRORS \
                            and sha256_hex(canonical(blob)) == \
                            commit["ciphertext_hash"]:
                        fetched_definitive[0] = True
                    if order is not None:
                        break
            except _EXPECTED_ERRORS:
                pass        # overall deadline: honest failure below
            finally:
                for fut in futs:
                    fut.cancel()
        if order is None:
            # v13.22-fixB (attack round 3, M3): a blob that WAS
            # obtained and matches the commitment (ciphertext hash
            # verified inside order_from) yet cannot be the committed
            # order is definitively dead -- see DEFINITIVE_REFUSAL.
            # Every other failure here is transient: no blob could
            # be obtained at all ("ciphertext unavailable from
            # peers"), or the presented blob did not match the
            # commitment ("ciphertext hash mismatch", i.e. this
            # presentation was tampered with, the record may be
            # intact) -- peers may come back, a clean re-presentation
            # may succeed, so the uniform "commit refused" stays.
            if err in _DEFINITIVE_ORDER_ERRORS \
                    or fetched_definitive[0]:
                # v13.23-fix-E (N-C1): the refusal is signed --
                # see _signed_refusal.
                return {"error": DEFINITIVE_REFUSAL,
                        "refusal": self._signed_refusal(commit)}
            return {"error": "commit refused"}
        with _identity_lock(self.peer_id), self._commit_lock, \
                self._state_file_lock():
            # finalize atomically: exactly once, also across processes
            # sharing the state file (reload dedupe before deciding)
            with self._lock:
                if not self._refresh_state():
                    return {"error": "commit refused"}
                _own_claim = commit["nonce"] in self.accepted \
                    or self._executed_contains(
                        commit["customer_pub"], commit["nonce"])
                _identity_max_ts = self._max_seen_ts
            # candidate7 (H16): no local evidence but a sibling
            # instance of this identity already executed it --
            # duplicate/refused, never a second execution, and
            # no rehydrate (that would append the order here).
            if not _own_claim:
                _shared = _identity_prior(self.peer_id, commit)
                if _shared is not None:
                    if _shared.get("duplicate") and commit["ts"] \
                            < _identity_max_ts - COMMIT_MAX_AGE \
                            - CLOCK_SKEW:
                        return {"error": "commit refused"}
                    return _shared
            # v13.21 (defensive #4): the arrival freshness gate ran
            # BEFORE the fetch phase (up to ~5s of peer fetches); a
            # receipt that expired during the fetch, or a commit
            # that aged past COMMIT_MAX_SKEW while fetching, must
            # not be accepted here. Re-checked under the commit
            # lock, at finalize time.
            # v13.35-fix (A16, attack round 12, angle 16): expiry
            # is judged against an EFFECTIVE time that never goes
            # backward -- max(now_s(), _max_seen_ts) -- not the raw
            # wall clock.  A backward clock jump (NTP correction,
            # manual change) after the restaurant had already seen
            # a later time let an expired quote be revived: with
            # now_s() rolled back before the quote's expiry, the
            # freshness re-check and the quote-expiry gate above
            # both passed and the dead offer paid 8000 piasters
            # (measured: quote expired 340s ago, clock back to
            # expiry-30s, ACCEPTED).  _max_seen_ts is the
            # authenticated high-water mark of the highest clock
            # reading seen (advanced on every accept, persisted in
            # the state file and the tombstone, merged unclamped
            # from the tombstone at load), so the effective time
            # keeps the quote dead across the rollback and across
            # a restart under the rolled-back clock.  The same
            # anchoring already guards the prune cutoffs (load and
            # finalize); this gate was the one place still judging
            # liveness by the raw clock.  Honest flow is untouched:
            # when the clock has not gone backward,
            # max(now_s(), _max_seen_ts) == now_s() (the mark never
            # runs ahead of the clock except by COMMIT_FUTURE_SKEW
            # at most, and a commit whose ts is that fresh still
            # passes the 60s freshness re-check).
            # Leader decision (16x18): cap the FRESHNESS time at
            # now+COMMIT_MAX_SKEW so a transient +8d jump (angle
            # 18) cannot make a fresh commit look 300s old.
            # Receipt expiry shares the capped freshness time;
            # signed-quote expiry keeps the raw high-water mark,
            # so a quote expired before a rollback stays
            # dead (angle 16; capping expiry too revived it:
            # measured paid=8000, 2/3 FAIL).
            _now = now_s()
            # race-fix-clock: cap at _now itself, not _now+60 --
            # capping at +COMMIT_MAX_SKEW made every fresh commit
            # (ts=_now-1 by finalize) 61s stale and refused jump
            # recovery (900/3600/8d). Wall-clock freshness/receipt
            # expiry; quote expiry below keeps the raw mark (16).
            _fresh_now = _now
            _expiry_now = max(_now, self._max_seen_ts)
            if _fresh_now - commit["ts"] > COMMIT_MAX_SKEW \
                    or any(r["expiry"] < _fresh_now for r in receipts):
                return {"error": "commit refused"}
            reply = prior_reply()
            if reply:
                if reply.get("duplicate") and commit["ts"] < \
                        self._max_seen_ts - COMMIT_MAX_AGE - CLOCK_SKEW:
                    return {"error": "commit refused"}
                return reply
            # v13.28-fix (C, R8-M7): a NEW acceptance must arrive
            # within QUOTE_EXPIRY_ARRIVAL_GRACE of the signed
            # quote's expiry.  The 360s store gap alone lets two
            # colluding peers revive a quote expired up to 360s
            # ago by backdating store_ts; the quote expiry is
            # restaurant-signed, so arrival-vs-expiry is an anchor
            # the peers do not control, and the honest delay past
            # expiry is bounded by confirm-liveness + the 60s
            # commit-arrival skew (see the constant).  Duplicates
            # returned above; only a genuinely new acceptance is
            # judged here.  Orders without a signed quote skip
            # this gate (no expiry to judge against).
            _quote = order.get("quote") if isinstance(
                order, dict) else None
            if isinstance(_quote, dict) \
                    and _is_int(_quote.get("expiry")) \
                    and _expiry_now - _quote["expiry"] \
                    > QUOTE_EXPIRY_ARRIVAL_GRACE:
                return {"error": "commit expired"}
            # v13.24-fix: mint the accept ONLY for the thread that
            # actually accepts. Before, every thread reaching
            # finalize signed a fresh accept (pure-Python ECDSA)
            # before discovering it was a duplicate -- 23 wasted
            # signs per burst, all queued behind the commit lock.
            # The ts is captured here, at decision time.
            accept = {"type": "accept", "proto": PROTOCOL_VERSION,
                      "order_id": commit["order_id"],
                      "nonce": commit["nonce"], "hash": commit["hash"],
                      "restaurant": self.peer_id,
                      "pub": self.key.pub_b64, "ts": now_s()}
            accept = {**accept, "sig": sign_body(self.key, accept)}
            with self._lock:
                if not self.server.alive:
                    return {"error": "down"}
                # dedupe only needs to outlive the commit itself;
                # prune expired entries so a full index recovers
                cutoff = max(now_s(), self._effective_max_seen()) \
                    - COMMIT_MAX_AGE - CLOCK_SKEW
                self.accepted = {
                    k: v for k, v in self.accepted.items()
                    if not (isinstance(v.get("accept"), dict)
                            and _is_int(v["accept"].get("ts"))
                            and v["accept"]["ts"] < cutoff)}
                if len(self.accepted) >= MAX_ACCEPTED:
                    # v13.29-fix-D (round-9 I, angle 5): a cap
                    # refusal is definitive FOR THIS COMMIT -- no
                    # re-presentation of it can ever succeed: the
                    # commit must arrive within COMMIT_MAX_SKEW
                    # (60s) of its ts (freshness gate above), while
                    # the cap only drains as 7-day-old accepts
                    # prune.  Say so with a SIGNED refusal, so the
                    # customer drops the record (DRAFT, same crid
                    # re-preparable) instead of retrying it
                    # pointlessly until the 7-day trim.  The
                    # refusal binds this commit's ts/nonce, so a
                    # fresh re-prepare is never blocked by it.
                    return {"error": DEFINITIVE_REFUSAL,
                            "refusal": self._signed_refusal(commit)}
                mine = sum(1 for v in self.accepted.values()
                           if v.get("customer_pub")
                           == commit["customer_pub"])
                if mine >= 256:
                    # v13.29-fix-D (round-9 I, angle 5): per-
                    # customer cap -- definitive for this commit,
                    # same reasoning as the global cap above.
                    return {"error": DEFINITIVE_REFUSAL,
                            "refusal": self._signed_refusal(commit)}
                quote = order.get("quote") if isinstance(
                    order, dict) else None
                quote_id = quote.get("quote_id") if isinstance(
                    quote, dict) else None
                # prune consumed quotes past expiry+commit window
                self._consumed_quotes = {
                    q: e for q, e in self._consumed_quotes.items()
                    if e + COMMIT_MAX_AGE + CLOCK_SKEW >= now_s()}
                if quote_id is not None and (
                        quote_id in self._consumed_quotes
                        or len(self._consumed_quotes) >= MAX_ACCEPTED):
                    # a quote (discount/fee offer) is single-use:
                    # replaying it for a second order is refused
                    return {"error": "commit refused"}
                # v13.23-fixB (round-4 D-H1/N-B1, N-B3, D-M1):
                # the permanent executed-identity guard.  The old
                # L7 comment claimed orders without a
                # client_request_id "cannot collide (nonce random
                # per prepare)" -- that is true of a FRESH prepare
                # (crid-less prepares mint a fresh random nonce),
                # but a re-presentation is not a fresh prepare: it
                # reuses the same commit verbatim, same nonce, and
                # the old guard skipped no-crid orders entirely.
                # The digest is keyed on (customer_pub, nonce),
                # the commit's identity with or without a crid,
                # and the index is never age-pruned and never
                # retention-trimmed, so it survives both the 7-day
                # accepted prune and eviction from orders_received
                # (256).  A fresh prepare of the same basket mints
                # a new nonce and is a distinct execution, as
                # before -- only the same commit twice is refused.
                if self._executed_contains(commit["customer_pub"],
                                          commit["nonce"]):
                    return {"error": "commit refused"}
                # Fallback for pre-fix retained orders whose digest
                # never entered the index (no accepted record left
                # to migrate from at load): the retained order
                # itself is the evidence.  With a crid, match
                # (crid, customer) as L7 did.  (No equivalent
                # fallback exists for crid-less orders: a fresh
                # prepare of the same basket mints a fresh random
                # nonce, so order-content equality cannot tell a
                # replay from a legitimate repeat purchase -- and
                # refusing repeats would break honest ordering.
                # That narrow pre-fix migration residual -- a
                # crid-less execution older than the horizon whose
                # accepted record is already gone from the state
                # file -- is documented in the fix report.)
                _crid = order.get("client_request_id") \
                    if isinstance(order, dict) else None
                if isinstance(_crid, str) and _crid:
                    for _i, _old in enumerate(self.orders_received):
                        _old_cust = self._orders_customer[_i] \
                            if _i < len(self._orders_customer) else ""
                        if isinstance(_old, dict) \
                                and _old.get("client_request_id") == _crid \
                                and _old_cust == commit["customer_pub"]:
                            return {"error": "commit refused"}
                self._max_seen_ts = max(self._max_seen_ts, now_s(),
                                        commit["ts"], accept["ts"])
                self.accepted[commit["nonce"]] = {
                    "accept": accept, "hash": commit["hash"],
                    "order_id": commit["order_id"],
                    "customer_pub": commit["customer_pub"]}
                # v13.23-fixB: record the execution in the
                # permanent index in the same atomic step (the
                # guard above read it, so it must be written here
                # or the next re-presentation slips through).
                _exec_evicted = self._executed_record(
                    commit["customer_pub"], commit["nonce"],
                    accept["ts"])
                if quote_id is not None:
                    self._consumed_quotes[quote_id] = quote["expiry"]
                orders_snapshot = list(self.orders_received)
                cust_snapshot = list(self._orders_customer)
                self.orders_received.append(order)
                self._orders_customer.append(commit["customer_pub"])
                self._trim_orders_received()
                try:
                    self._save_state()
                except BaseException as _save_exc:
                    # v13.26-fix (B-I1): ANY save failure rolls the
                    # in-memory accept back -- not only the
                    # _EXPECTED_ERRORS kinds.  Before, an unexpected
                    # error type (e.g. an injected RuntimeError; the
                    # real save path raises OSError/ValueError/...,
                    # all covered) escaped this except, killed the
                    # handler thread, and left the accept live in
                    # memory only: 23/24 duplicate bursts collected
                    # ACCEPTED replies for an order the durable state
                    # never saw (0 orders after restart).  The
                    # invariant here is "no accept without a durable
                    # save", so the fail-closed outcome for every
                    # failure kind is the same rollback + "state save
                    # failed" (exactly the OSError behaviour).  The
                    # GLOBAL _EXPECTED_ERRORS set is deliberately NOT
                    # widened: its other sites must keep surfacing
                    # programming errors instead of hiding them (see
                    # _load_seen_journal) -- only this save point,
                    # where the rollback is the correct answer for
                    # any failure, catches broadly.
                    # v13.27-fix (D, round-8 R7-I2): the catch is
                    # now `except BaseException`, because a
                    # BaseException during the save (an injected
                    # KeyboardInterrupt, a real SIGINT, SystemExit)
                    # escaped the B-I1 fix with the same phantom
                    # accept shape (measured: 23/24 ACCEPTED,
                    # orders in memory 1, orders after restart 0).
                    # The rollback runs for BaseException too --
                    # then the exception is RE-RAISED, never
                    # swallowed: a real KeyboardInterrupt must
                    # still stop the process, and the handler
                    # thread dies WITHOUT having sent any reply, so
                    # no client can hold an ACCEPTED for an order
                    # that is neither in memory nor on disk.  A
                    # re-presentation after the rollback accepts
                    # exactly once.  Only plain Exception returns
                    # {"error": "state save failed"} as before.
                    del self.accepted[commit["nonce"]]
                    _exec_digest = self._executed_digest(
                        commit["customer_pub"], commit["nonce"])
                    self._executed_unrecord(_exec_digest)
                    if _exec_evicted is not None:
                        # the evicted entry was the oldest: restore
                        # it first to keep FIFO order exact
                        self._executed = {
                            _exec_evicted[0]: _exec_evicted[1],
                            **self._executed}
                    if quote_id is not None:
                        self._consumed_quotes.pop(quote_id, None)
                    self.orders_received = orders_snapshot
                    self._orders_customer = cust_snapshot
                    if isinstance(_save_exc, Exception):
                        return {"error": "state save failed"}
                    raise
                # v13.25-fix (R5-L3/L10): the accept is recorded
                # and saved -- drop this customer's inflight
                # registration, so a later presentation does not
                # wait on a leader that already finished. (A
                # failed save above rolls the accept back and
                # returns before this line, so the entry stays
                # for the retry -- a stale entry is harmless.)
                _identity_record(self.peer_id, commit, accept)
                self._commit_inflight.pop(
                    (commit["customer_pub"], commit["nonce"]), None)
                # v13.26-fix-B (round-7 D1): this commit's receipt
                # peers served a real acceptance -- promote their
                # probe entries (longer expiry + attribution to
                # this customer), so a later flood cannot evict
                # them as if they were unattributed flood entries.
                self._probe_cache_promote(
                    receipts, commit["customer_pub"])
        return {"proto": PROTOCOL_VERSION, "accept": accept}

    # ---- discovery ----
    @staticmethod
    def _dedupe_points(points, paired_hosts=()):
        """Distinct meeting points by address: the same point listed
        many times (buggy/hostile config) must not multiply RPCs,
        inflate the announce count, or fake discovery redundancy."""
        seen, out = [], []
        for pt in points:
            addr = _point_addr(pt, paired_hosts)
            key = tuple(addr) if addr is not None else ("id", id(pt))
            if key not in seen:
                seen.append(key)
                out.append(pt)
        return out

    def announce(self, points, region):
        if not self.server.alive:
            raise Down("phone stopped")
        if not isinstance(points, (list, tuple)) or len(points) > 16:
            raise ValueError("bad points")
        beacon = make_beacon(self, region)
        points = self._dedupe_points(list(points), self._paired_hosts)
        if not points:
            return 0
        # Parallel, short timeout (like discover): sequential RPCs
        # to 16 blackholed points previously stalled announce for
        # up to 16 x the full rpc timeout.
        def tell(pt):
            addr = _point_addr(pt, self._paired_hosts)
            if addr is None:
                return False
            reply = rpc(addr, {"cmd": "announce",
                               "proto": PROTOCOL_VERSION,
                               "beacon": beacon},
                        timeout=1.5, addr_mode=self.addr_mode, paired_hosts=self._paired_hosts)
            return reply.get("ok") is True \
                and _proto_ok(reply.get("proto"))
        ok = 0
        with ThreadPoolExecutor(max_workers=len(points)) as pool:
            for fut in [pool.submit(tell, pt) for pt in points]:
                try:
                    if fut.result():
                        ok += 1
                except _EXPECTED_ERRORS:
                    pass
        return ok

    def _cap_known(self, protected=()):
        """Bound the known-beacon cache without letting a Sybil crowd of
        peer-role beacons evict restaurants/customers/drivers or the
        beacons found in the current round."""
        protected = set(protected)
        while len(self.known) > MAX_KNOWN:
            victim = None
            for pid, b in self.known.items():       # oldest peer first
                if pid not in protected and b.get("role") == "peer":
                    victim = pid
                    break
            if victim is None:
                for pid in self.known:              # then oldest other
                    if pid not in protected:
                        victim = pid
                        break
            if victim is None:
                break
            self.known.pop(victim)

    def _discover_beacon_ok(self, b):
        """v13.26-fix (R6-C1): discovery-only negative cache for
        beacon verification.  A shape-valid forgery (right peer_id,
        bad signature) costs a full P-256 verify (~30ms) on EVERY
        round it is served in, so a flood of distinct forged
        peer_ids burned ~4s of CPU per discovery round (~24s to
        reach the genuine peer, round 6).  A failed verification is
        cached by (peer_id, seq, sig) for DISCOVER_BAD_CACHE_TTL:
        the same bytes always fail again, so re-verifying them is
        pure waste.  Only SIGNATURE failures are cached: a beacon
        failing the (time-dependent) shape checks is not cached at
        all, so a beacon that fails on freshness now and passes
        later is never suppressed, and a genuine beacon -- which
        verifies -- can never enter the cache.  Other beacon_ok
        call sites are single-shot and stay uncached.  Residual,
        documented: a flood of FRESH forgeries every round still
        burns one verify each (first-contact cost); the cache
        removes the repeat cost, and the per-round verify budget
        still caps the total."""
        if not isinstance(b, dict):
            return False
        # candidate11-r1 (attack N15): internal bulk scan --
        # shape junk is refused by the cheap check directly,
        # without beacon_ok's timing floor (the sender knows
        # its own shape; the floor guards the external
        # verify/beacon oracle, and the discover verify
        # budget must not burn 18ms per junk beacon).
        if not _beacon_shape_ok(b, self.addr_mode,
                                self._paired_hosts):
            return False
        key = (b.get("peer_id"), b.get("seq"), b.get("sig"))
        now = time.monotonic()
        with self._discover_bad_lock:
            exp = self._discover_bad.get(key)
            if exp is not None:
                if exp > now:
                    return False
                del self._discover_bad[key]
        ok = beacon_ok(b, self.addr_mode, self._paired_hosts)
        if not ok and _beacon_shape_ok(b, self.addr_mode,
                                       self._paired_hosts):
            with self._discover_bad_lock:
                if len(self._discover_bad) >= DISCOVER_BAD_CACHE_MAX:
                    self._discover_bad.pop(
                        next(iter(self._discover_bad)), None)
                self._discover_bad[key] = now + DISCOVER_BAD_CACHE_TTL
        return ok

    def discover(self, points, region):
        if not self.server.alive:
            raise Down("phone stopped")
        if not _region_ok(region) \
                or not isinstance(points, (list, tuple)) \
                or len(points) > 16:
            raise ValueError("bad discover params")
        points = self._dedupe_points(list(points), self._paired_hosts)

        def ask(pt):
            addr = _point_addr(pt, self._paired_hosts)
            if addr is None:
                raise OSError("bad meeting point")
            reply = rpc(addr, {"cmd": "lookup",
                               "proto": PROTOCOL_VERSION,
                               "region": region},
                        timeout=1.5, addr_mode=self.addr_mode, paired_hosts=self._paired_hosts)
            if not _proto_ok(reply.get("proto")):
                raise OSError("bad lookup reply version")
            beacons = reply.get("beacons")
            if not isinstance(beacons, list):
                raise OSError("bad lookup reply")
            return beacons[:MAX_BEACONS]

        found, errors = [], 0
        if points:
            with ThreadPoolExecutor(max_workers=len(points)) as pool:
                for fut in [pool.submit(ask, pt) for pt in points]:
                    try:
                        found.extend(fut.result())
                    except _EXPECTED_ERRORS:
                        errors += 1
            if errors == len(points):
                raise Down("all meeting points down")
        # dedupe by peer_id (highest seq) BEFORE signature checks, and
        # bound total verifications: a Sybil crowd cannot make discovery
        # burn unbounded CPU verifying thousands of beacons
        # Verify BEFORE dedupe-by-seq: a fake high-seq beacon with a
        # bad signature must not eclipse the genuine beacon for the
        # same peer_id.  Known peers and non-peer roles get verify
        # budget first so a Sybil crowd cannot starve them out.
        by_peer = {}
        for b in found:
            if not isinstance(b, dict) \
                    or _region_key(b.get("region")) \
                    != _region_key(region) \
                    or not _is_hex(b.get("peer_id"), 32) \
                    or not _is_int(b.get("seq"), 1, 2 ** 53) \
                    or not _is_int(b.get("issued")) \
                    or b["seq"] > (b["issued"] + 366 * 86400) \
                    * 1000000 \
                    or b["peer_id"] == self.peer_id:
                continue
            by_peer.setdefault(b["peer_id"], []).append(b)
        with self._lock:
            known_ids = set(self.known)
        def priority(item):
            # v13.22-fixC (M8): known peers first, then non-peer
            # roles, then -- within one tier -- newest max seq first
            # (a freshly announced genuine beacon out-ranks a stale
            # forgery, and a known peer always out-ranks both).
            # Task-C exception, crowd rounds only: the round is
            # wall-clock budgeted, so the order is named-role
            # first, then unknown peers, then known peers last.
            # Known peers are returned from the cache even when
            # not re-attempted, so deferring their re-verification
            # loses nothing -- while verified-once Sybils
            # accumulating in `known` would otherwise spend the
            # whole budget ahead of a genuine endpoint that has
            # never been verified (measured: with known first,
            # test_m9 fails -- the genuine restaurant is starved
            # by known fake restaurants in every round it enters
            # the window).  Below the crowd threshold the original
            # order is kept: the budget does not bind there.
            pid, lst = item
            tier = (0 if pid in known_ids else
                    1 if any(b.get("role") != "peer" for b in lst)
                    else 2)
            if _crowd:
                _rank = (0 if tier == 1 else 1 if tier == 2 else 2)
                return (_rank, -max(b["seq"] for b in lst))
            return (tier, -max(b["seq"] for b in lst))
        round_found, verify_budget = {}, MAX_DISCOVER_VERIFY
        # v13.22-fixC (M8+M10) + v13.23-fixC (round-4 M8(a)): two
        # passes. Pass 1 spends ONE verification per peer_id (its
        # highest-seq beacon) in priority order, for at most
        # MAX_DISCOVER_PEERS_PER_ROUND peer_ids: a crowd of forged
        # peer_ids can no longer burn the whole 384 budget on up to
        # 4 tries each before a genuine peer gets its first attempt
        # (round-3 M8: 100 forged peer_ids x 4 beacons burned 384
        # before the genuine beacon arriving late). Pass 2 spends
        # the leftover budget on the extra tries for peer_ids whose
        # top beacon did not verify: a RANDOM sample of the middle
        # beacons (at most MAX_DISCOVER_VERIFY_PER_PEER - 1 of them)
        # plus the lowest-seq beacon as a fallback. The random middle
        # sample (round-3 M10) replaces the old fixed top-3: an
        # attacker bracketing the genuine seq from both sides (3
        # higher-seq forgeries + 1 lower-seq forgery) no longer
        # covers every try, so the genuine middle-seq beacon is
        # reached within a few rounds. At an honest point the genuine
        # beacon is the highest seq and is still found on the first
        # try, as before; the per-peer total stays at most
        # MAX_DISCOVER_VERIFY_PER_PEER + 1 tries.
        # v13.23-fixC (M8(a)) + v13.25-fix (round-5 L8): the
        # rotation walks PEER IDs, not positions.  The window is
        # the next MAX_DISCOVER_PEERS_PER_ROUND peer_ids in
        # lexicographic peer_id order after the cursor (the last
        # peer_id attempted in the previous round), wrapping to
        # the start; priority (known first, then non-peer roles,
        # then newest seq) orders only WITHIN the window.  An
        # attacker varying the forged count per round cannot move
        # the cursor: ids added ahead of it sit behind it until
        # the wrap, and removals cannot shift it backwards -- so
        # with a stable set every peer_id is attempted within
        # ceil(n / cap) rounds, and under count churn the genuine
        # peer is still reached within ceil(max_n / cap) + 1
        # rounds.  Known peers are returned from the known cache
        # even when they are not re-attempted in a round, so
        # skipping a re-verification loses nothing -- and the
        # rotation MUST cover known peers too: taking known peers
        # first every round would starve the unknown window
        # forever, because forged peers verified once become
        # "known" and then consume all 128 slots re-verifying
        # themselves.  When the peer set fits in the cap the
        # rotation is a no-op (every peer is attempted every
        # round, as before). Residual risk, documented: an
        # attacker churning FRESH forged peer_ids every round can
        # keep pushing the genuine peer back (the set never
        # stabilises), and a round still costs up to 128
        # verifications (~2.3s at the 18ms floor).
        by_id = sorted(by_peer)
        # Task-C: defined here (before the window sort) because
        # priority() ranks tiers differently in crowd rounds.
        _crowd = len(by_id) > DISCOVER_CROWD_PEERS
        take = []
        if by_id:
            n_ids = len(by_id)
            if self._discover_cursor_id is None:
                start = 0
            else:
                start = bisect.bisect_right(
                    by_id, self._discover_cursor_id) % n_ids
            window = (by_id[start:] + by_id[:start])[
                :min(MAX_DISCOVER_PEERS_PER_ROUND, n_ids)]
            take = sorted(((pid, by_peer[pid]) for pid in window),
                          key=priority)
            # Task-C: tier 1 ends-in order.  The crowd budget can
            # end the round before every named beacon is verified,
            # so within tier 1 verify the two ends of the seq
            # range first -- oldest, newest, 2nd-oldest,
            # 2nd-newest, ... (seq is a microsecond epoch, so the
            # ends are the senior-most and the freshest named
            # endpoints).  Either end alone starves the other
            # case: the probe restaurant is the oldest named
            # beacon, the m9b restaurant the newest.
            _named_pos = [i for i, (pid, lst) in enumerate(take)
                          if pid not in known_ids and any(
                              (b.get("role") or "peer") != "peer"
                              for b in lst)]
            if len(_named_pos) > 1:
                _named = sorted((take[i] for i in _named_pos),
                                key=lambda it: max(
                                    b["seq"] for b in it[1]))
                _ends_in = []
                _lo, _hi = 0, len(_named) - 1
                while _lo <= _hi:
                    _ends_in.append(_named[_lo])
                    if _lo != _hi:
                        _ends_in.append(_named[_hi])
                    _lo += 1
                    _hi -= 1
                for _pos, _i in enumerate(_named_pos):
                    take[_i] = _ends_in[_pos]
            self._discover_cursor_id = window[-1]
        # M345-fix-M5: that 2.3s round is exactly the M5 cost --
        # a fresh customer verifies up to 128 peer beacons at
        # >=18ms each, sequentially, before discover returns, so
        # the restaurant (verified early: non-peer roles sort
        # first) is only SURFACED after the whole window.  Under
        # a crowd (more than DISCOVER_CROWD_PEERS ids) the
        # peer-tier verify work in one round is time-budgeted
        # (DISCOVER_PEER_VERIFY_BUDGET_S): known and named-role
        # beacons are always verified, peer beacons only until
        # the budget is spent, and the cursor rotation covers the
        # deferred peers in later rounds (known peers are still
        # returned from the cache when not re-attempted).  Below
        # the crowd threshold behaviour is unchanged, so small
        # discovery (e.g. 24 peers) still verifies everything in
        # one round.  The budget is wall-clock, so under CPU load
        # fewer peers are verified per round instead of the round
        # stretching past a second.
        # Task-C (M4+M5 combined regression): the M5 budget as
        # written exempted tiers 0 and 1, and M4's storage fix
        # leaves 7-8 named-role beacons in every lookup window,
        # all verified unbudgeted every round.  Measured on
        # v13.32: idle named verifies 7 x ~20ms = 0.14s, but
        # under cpu8 each verify costs ~80-180ms wall, so the
        # unbudgeted named verifies alone cost ~0.6-1.4s and the
        # round was 1.11-1.38s (probe BEFORE1-3) vs 0.60-0.79s
        # for M5 alone.  The budget below therefore covers ALL
        # tiers' verify work (_verify_spent), not just peers,
        # and the cursor rotation covers deferred named/peer ids
        # in later rounds.  Tier 1 is reordered ends-in (above)
        # so the endpoints that must surface in round 1 -- the
        # senior-most named endpoint (probe restaurant, oldest
        # seq) and the freshest genuine one (m9b restaurant,
        # newest seq, announced after a flood) -- are verified
        # first; a plain oldest-first or newest-first order
        # starves one of the two (measured: oldest-first alone
        # fails test_m9b_flood_first_then_genuine_announces).
        # In crowd rounds tier 1 is also verified ahead of
        # known peers (see priority()): known peers are cached,
        # unverified named endpoints are not.
        _verify_spent = [0.0]

        attempted = []
        for pid, lst in take:
            if verify_budget <= 0:
                break
            if _crowd and _verify_spent[0] > \
                    DISCOVER_PEER_VERIFY_BUDGET_S:
                break
            by_seq = sorted(lst, key=lambda x: -x["seq"])
            verify_budget -= 1
            _t0 = time.monotonic()
            _ok = self._discover_beacon_ok(by_seq[0])
            _verify_spent[0] += time.monotonic() - _t0
            if _ok:
                round_found[pid] = _snapshot(by_seq[0])
            else:
                attempted.append((pid, by_seq))
        for pid, ordered in attempted:
            if verify_budget <= 0:
                break
            if _crowd and _verify_spent[0] > \
                    DISCOVER_PEER_VERIFY_BUDGET_S:
                break
            middle = ordered[1:-1]
            n_mid = min(len(middle), MAX_DISCOVER_VERIFY_PER_PEER - 1)
            tries = random.sample(middle, n_mid) if n_mid else []
            if ordered and ordered[-1] is not ordered[0] \
                    and ordered[-1] not in tries:
                tries.append(ordered[-1])
            for b in tries:
                if verify_budget <= 0:
                    break
                if _crowd and _verify_spent[0] > \
                        DISCOVER_PEER_VERIFY_BUDGET_S:
                    break
                verify_budget -= 1
                _t0 = time.monotonic()
                _ok = self._discover_beacon_ok(b)
                _verify_spent[0] += time.monotonic() - _t0
                if _ok:
                    round_found[pid] = _snapshot(b)
                    break
        with self._lock:
            for pid, b in round_found.items():
                old = self.known.get(pid)
                if old is None or b["seq"] > old["seq"]:
                    self.known.pop(pid, None)
                    self.known[pid] = b
            now = now_s()
            self.known = {k: v for k, v in self.known.items()
                          if isinstance(v, dict) and _is_int(v.get("expiry"))
                          and v["expiry"] >= now}
            self._cap_known(protected=round_found)
            merged = {b["peer_id"]: b for b in self.known.values()
                      if _region_key(b["region"])
                      == _region_key(region)}
        # this round's beacons are returned even if the cache cap
        # evicted older entries: discovery result is never silently
        # smaller than what valid points just returned
        for pid, b in round_found.items():
            if pid not in merged or b["seq"] >= merged[pid]["seq"]:
                merged[pid] = b      # never downgrade to a stale beacon
        # deep copies: caller mutation must not poison the known cache
        return [_snapshot(b) for b in merged.values()]

    # ---- order flow (customer side) ----
    @staticmethod
    def _select_peers(peers, need):
        """Sybil cost-raising (I6): if at least `need` distinct host
        groups (/24 v4, /64 v6) are available, race at most one peer
        per group, so the winning receipts cannot all come from one
        host/network. Same-host fallback keeps localhost/LAN working
        and is reported honestly via prepared["peer_hosts"]."""
        groups = {}
        for b in peers:
            groups.setdefault(_host_group(b["addr"]), []).append(b)
        if len(groups) >= need:
            return [v[0] for v in groups.values()][:MAX_PEERS_RACE]
        return peers[:MAX_PEERS_RACE]

    def _prepared_cache_valid(self, cached, order_hash,
                              restaurant_beacon, need):
        """Full validity for a cached PREPARED record.  The cache is
        mutable local state, so every binding confirm relies on is
        rechecked: exact receipt/beacon/address alignment, distinct
        peer keys, blob/restaurant binding, live receipts, need, and
        host count.  Malformed entries are evicted by the caller and
        re-prepared, never trusted or crashed on."""
        try:
            if not isinstance(cached, dict) \
                    or cached.get("state") != "PREPARED" \
                    or cached.get("hash") != order_hash \
                    or cached.get("restaurant_id") != \
                        restaurant_beacon["peer_id"] \
                    or cached.get("restaurant_pub") != \
                        restaurant_beacon["pub"] \
                    or list(cached.get("restaurant_addr", [])) != \
                        list(restaurant_beacon["addr"]) \
                    or not isinstance(cached.get("restaurant_beacon"),
                                      dict) \
                    or cached["restaurant_beacon"].get("peer_id") != \
                        restaurant_beacon["peer_id"] \
                    or cached["restaurant_beacon"].get("pub") != \
                        restaurant_beacon["pub"] \
                    or list(cached["restaurant_beacon"].get(
                        "addr", [])) != list(restaurant_beacon["addr"]) \
                    or not beacon_ok(cached["restaurant_beacon"],
                                     self.addr_mode,
                                     self._paired_hosts) \
                    or not _is_hex(cached.get("nonce"), 32) \
                    or cached.get("order_id") != \
                        "ord-" + cached["nonce"] \
                    or not _is_int(cached.get("revision"), 1, 1000) \
                    or not _is_int(cached.get("need"), 2, 5) \
                    or cached["need"] < need \
                    or not _valid_blob(cached.get("blob")):
                return False
            receipts = cached.get("receipts")
            beacons = cached.get("peer_beacons")
            addrs = cached.get("peer_addrs")
            if not isinstance(receipts, list) \
                    or not isinstance(beacons, list) \
                    or not isinstance(addrs, list) \
                    or not (need <= len(receipts) <= MAX_PEERS_RACE) \
                    or len(beacons) != len(receipts) \
                    or len(addrs) != len(receipts) \
                    or len({r.get("peer_id") for r in receipts
                            if isinstance(r, dict)}) != len(receipts) \
                    or len({r.get("pub") for r in receipts
                            if isinstance(r, dict)}) != len(receipts) \
                    or cached.get("peer_hosts") != len(
                        {_host_group(a) for a in addrs}):
                return False
            if any(r.get("peer_id") in (self.peer_id,
                                        restaurant_beacon["peer_id"])
                   for r in receipts if isinstance(r, dict)):
                return False
            return all(
                beacon_ok(beacon, self.addr_mode, self._paired_hosts)
                and list(beacon["addr"]) == list(addr)
                and self._receipt_valid(
                    receipt, cached["order_id"], order_hash,
                    cached["nonce"], cached["revision"], beacon,
                    blob=cached["blob"],
                    restaurant_pub=cached["restaurant_pub"],
                    customer_pub=self.key.pub_b64,
                    addr_mode=self.addr_mode,
                    paired_hosts=self._paired_hosts)
                for receipt, beacon, addr in zip(receipts, beacons,
                                                 addrs))
        except _EXPECTED_ERRORS:
            return False

    def _order_salt(self, crid, restaurant_id):
        """Secret deterministic hash salt: peers/commit see only
        sha256(wrapper) and cannot dictionary-confirm a guessed
        basket/address, because the salt needs the customer key."""
        if crid is None:
            return secrets.token_hex(16)
        return hmac.new(
            _subkey(self.key.priv, "order-hash-salt-v1"),
            canonical({"type": "order-hash-salt-v1", "crid": crid,
                       "restaurant": restaurant_id}),
            hashlib.sha256).hexdigest()[:32]

    def _order_wrapper(self, order, salt):
        """Encrypted-plaintext wrapper, padded to a size bucket.

        The pad is deterministic (zero fill to the next PAD_BUCKETS
        size) so prepare and confirm recompute the identical wrapper
        and hash, while peers/observers see only the bucket size of
        the ciphertext, never the exact order/address length.  A
        wrapper too large for the largest bucket is returned
        unpadded; prepare's MAX_ORDER check then decides."""
        base = {"proto": PROTOCOL_VERSION, "order": order,
                "customer_pub": self.key.pub_b64, "hash_salt": salt}
        plain_len = len(canonical(base))
        overhead = len(',"pad":""')   # canonical separators are tight
        for bucket in PAD_BUCKETS:
            if plain_len + overhead <= bucket:
                return {**base,
                        "pad": "0" * (bucket - plain_len - overhead)}
        return base

    @staticmethod
    def _blob_context(customer_pub, restaurant_pub, nonce, revision):
        return {"customer_pub": customer_pub,
                "restaurant_pub": restaurant_pub,
                "order_id": "ord-" + nonce, "nonce": nonce,
                "revision": revision}

    def _order_nonce(self, crid, restaurant_id, legacy=False):
        if legacy:                   # pre-v13.7 raw-key derivation
            return hmac.new(
                self.key.priv.to_bytes(32, "big"),
                canonical({"crid": crid, "restaurant": restaurant_id}),
                hashlib.sha256).hexdigest()[:32]
        return hmac.new(
            _subkey(self.key.priv, "order-nonce-v2"),
            canonical({"type": "order-nonce-v2", "crid": crid,
                       "restaurant": restaurant_id}),
            hashlib.sha256).hexdigest()[:32]

    def make_quote(self, items, customer_pub, delivery_fee_piasters=0,
                   service_fee_piasters=0, discount_piasters=0,
                   ttl=900, address=None):
        """Restaurant-signed quote: the ONLY authority for item
        prices, fees and discount. Binds exact items, customer,
        restaurant key, arithmetic and a short expiry, AND the
        delivery address (mandatory since v13.22-fix-A, M6: the fee
        is quoted FOR an address, and an address-less quote could
        be transplanted to a far address); any tamper, transplant
        to another customer/restaurant/basket/address, or expiry
        fails closed in _valid_order. Raises on bad inputs."""
        if not self.server.alive:
            raise Down("phone stopped")
        if self.role != "restaurant":
            raise ValueError("only a restaurant issues quotes")
        pub_from_b64(customer_pub)
        # candidate11-r1 (attack N11): issuance refuses a
        # self-quote, as validation does.
        if customer_pub == self.key.pub_b64:
            raise ValueError("self-quote refused")
        subtotal = _items_subtotal(items)
        if subtotal is None:
            raise ValueError("bad quote items")
        for fee in (delivery_fee_piasters, service_fee_piasters,
                    discount_piasters):
            if not _is_int(fee, 0, MAX_MONEY_PIASTERS):
                raise ValueError("bad quote fee/discount")
        # candidate11-r1 (attack N12): issuance enforces the
        # same relative fee cap validation does, so a quote
        # is never signed dead on arrival.
        _fee_cap = max(10 * subtotal, 100000)
        # candidate12-r2 (attack P15): the cap is combined,
        # not per fee -- delivery + service together may
        # not exceed it (100000 + 100000 on a free basket,
        # offset by a 200000 discount, grossed 400000 of
        # signed flow on a 0 basket under the per-fee cap).
        if delivery_fee_piasters > _fee_cap \
                or service_fee_piasters > _fee_cap \
                or delivery_fee_piasters \
                + service_fee_piasters > _fee_cap:
            raise ValueError("quote fee over relative cap")
        if not _is_int(ttl, 1, QUOTE_MAX_TTL):
            raise ValueError("bad quote ttl")
        if address is None:
            # v13.22-fix-A (M6): an address-less quote has no
            # delivery-fee binding at all -- _valid_quote only
            # enforced the match when the field was present, so a
            # customer could reuse their own quote at a far address
            # with the near fee. Address binding is mandatory now;
            # callers that issued quotes without one must pass the
            # delivery address (see the v13.22-fix-A report: seven
            # old tests did exactly that and need address=...).
            raise ValueError("quote address required")
        # candidate10 (attacks M14/M13): issuance checks the
        # same canonical form validation enforces -- a quote
        # signed for a double/edge/NBSP-space or non-NFC /
        # non-ASCII-digit address was dead on arrival.
        if not _address_ok(address):
            raise ValueError("bad quote address")
        total = subtotal + delivery_fee_piasters \
            + service_fee_piasters - discount_piasters
        if not (0 <= total <= MAX_MONEY_PIASTERS) \
                or discount_piasters > subtotal \
                + delivery_fee_piasters + service_fee_piasters:
            raise ValueError("quote total out of range")
        now = now_s()
        body = {"type": "quote", "proto": PROTOCOL_VERSION,
                "quote_id": secrets.token_hex(16),
                "restaurant": self.peer_id,
                "restaurant_pub": self.key.pub_b64,
                "customer_pub": customer_pub,
                "items": _strict_json(canonical(items)),
                "subtotal_piasters": subtotal,
                "delivery_fee_piasters": delivery_fee_piasters,
                "service_fee_piasters": service_fee_piasters,
                "discount_piasters": discount_piasters,
                "total_piasters": total,
                "issued": now, "expiry": now + ttl,
                "address": address}
        return {**body, "sig": sign_body(self.key, body)}

    def prepare(self, order, restaurant_beacon, peer_beacons, need=2,
                expected_restaurant_pub=None):
        if not self.server.alive:
            raise Down("phone stopped")
        # snapshot caller-owned inputs: mutation during/after the
        # call cannot change what was prepared or poison caches
        try:
            if isinstance(order, dict):
                order = _snapshot(order)
            if isinstance(restaurant_beacon, dict):
                restaurant_beacon = _snapshot(restaurant_beacon)
            if isinstance(peer_beacons, (list, tuple)):
                if len(peer_beacons) > 1024:
                    raise ValueError("too many peer beacons")
                peer_beacons = [_snapshot(b) if isinstance(b, dict) else b
                                for b in peer_beacons]
        except _EXPECTED_ERRORS:
            raise ValueError("bad prepare inputs")
        crid = order.get("client_request_id") if isinstance(order, dict) else None
        if _is_str(crid, 1, 64):
            stripe = self._prepare_stripes[
                int(sha256_hex(crid.encode())[:8], 16) % 64]
            with stripe:
                return self._prepare(order, restaurant_beacon, peer_beacons,
                                     need, expected_restaurant_pub)
        return self._prepare(order, restaurant_beacon, peer_beacons,
                             need, expected_restaurant_pub)

    def _prepare(self, order, restaurant_beacon, peer_beacons, need=2,
                 expected_restaurant_pub=None):
        if not _is_int(need, 2, 5):
            raise ValueError("need must be 2..5")
        if not beacon_ok(restaurant_beacon, self.addr_mode, self._paired_hosts):
            raise ValueError("bad restaurant beacon")
        if expected_restaurant_pub is not None \
                and restaurant_beacon["pub"] != expected_restaurant_pub:
            raise ValueError("restaurant key not the pinned one")
        if self.addr_mode == "production" \
                and expected_restaurant_pub is None:
            # A beacon proves key control only, never restaurant
            # identity: production orders require the registry/menu
            # pinned key, fail closed without it.
            raise ValueError("restaurant key pin required in production")
        if isinstance(order, dict) and "customer_pub" in order \
                and order["customer_pub"] != self.key.pub_b64:
            raise ValueError("order customer_pub is not this customer")
        if self.require_quote and not (
                isinstance(order, dict) and "quote" in order):
            raise ValueError(
                "signed quote required: customer-asserted prices "
                "never accept in production/require_quote mode")
        if not _valid_order(
                order, restaurant_pub=restaurant_beacon["pub"],
                customer_pub=self.key.pub_b64,
                require_quote=self.require_quote, live_quote=True) \
                or order["restaurant"] != restaurant_beacon["peer_id"]:
            raise ValueError("order not addressed to this restaurant")
        with self._state_file_lock(), self._lock:
            if not self._refresh_state():
                return {"state": "DRAFT",
                        "reason": "corrupt state: fail closed",
                        "receipts": []}
        if len(canonical(order)) > MAX_ORDER:
            raise ValueError("order too large")
        if not isinstance(peer_beacons, (list, tuple)):
            raise ValueError("bad peer beacons")
        peers, seen_pub = [], set()
        # Shuffle BEFORE truncating: whoever controls list order
        # (meeting-point insertion order) must not crowd genuine
        # peers out of the candidate window entirely.
        candidates = list(peer_beacons)[:2048]
        secrets.SystemRandom().shuffle(candidates)
        # candidate18 (attack round3 X04): forged
        # variants of ONE peer identity (same pub, seq
        # inflated, addr swapped, sig invalid) filled
        # the shuffled list 1021/1024 and spent the
        # whole 128-verify budget before an honest peer
        # was reached.  Verify round-robin by pub: every
        # identity gets its first attempt before any
        # identity gets a second, so one poisoned
        # identity cannot starve the others.  Distinct
        # sybil identities still spend one attempt each
        # (they are indistinguishable from honest peers
        # before verification); the budget is unchanged.
        _groups = {}
        for _idx, _b in enumerate(candidates):
            _k = _b.get("pub") if isinstance(_b, dict) \
                and isinstance(_b.get("pub"), str) \
                else ("__idx__", _idx)
            _groups.setdefault(_k, []).append(_b)
        _queues = list(_groups.values())
        _pos = [0] * len(_queues)
        candidates = []
        while True:
            _moved = False
            for _qi, _q in enumerate(_queues):
                if _pos[_qi] < len(_q):
                    candidates.append(_q[_pos[_qi]])
                    _pos[_qi] += 1
                    _moved = True
            if not _moved:
                break
        # Cheap structural checks scan every candidate; only
        # structurally plausible beacons spend the 128-signature
        # verify budget, so cheap junk cannot crowd genuine peers
        # out even when it fills most of the shuffled window.
        verify_budget = 128
        deferred = []
        for b in candidates:
            if len(peers) >= 32 or verify_budget <= 0:
                break
            if not _beacon_shape_ok(b, self.addr_mode,
                                     self._paired_hosts) \
                    or b["peer_id"] == self.peer_id \
                    or b["peer_id"] == restaurant_beacon["peer_id"]:
                continue
            if b["pub"] in seen_pub:
                # candidate10-r2 (attack candidate9 round2 M05): a
                # duplicate beacon for an already-verified peer is
                # not junk to drop -- after a restart the list can
                # hold the peer's stale beacon (dead address) AND
                # its fresh one, and dropping whichever shuffled
                # second made prepare fail on the dead address
                # despite enough live distinct peers.  Defer it
                # unverified (a forged-duplicate flood must not
                # spend the primary verify budget above) and
                # verify it below under its own small budget.
                deferred.append(b)
                continue
            verify_budget -= 1
            if beacon_ok(b, self.addr_mode, self._paired_hosts):
                peers.append(b)
                seen_pub.add(b["pub"])
        # Verify deferred duplicates as fallback addresses for their
        # peer: at most 3 distinct extra addresses per peer, 32
        # verifies total, highest seq first.  The highest-seq
        # verified beacon becomes the peer's primary (never
        # downgrade to a stale address, as in discover/refresh);
        # the rest stay as alternates the store race falls back to
        # when the primary address fails -- which also covers a
        # restart that lost state and reset seq, where the fresh
        # beacon is NOT the highest-seq one.  Alternates never
        # count as extra peers: receipts still dedupe by
        # peer_id/pub, so one peer cannot fake two receipts.
        peer_alternates = []
        if deferred and peers:
            primary_at = {b["peer_id"]: i for i, b in enumerate(peers)}
            alt_budget = 32
            alt_counts = {}
            kept_addrs = {b["peer_id"]: {tuple(b["addr"])}
                          for b in peers}
            for b in sorted(deferred, key=lambda x: x["seq"],
                            reverse=True):
                if alt_budget <= 0:
                    break
                pid = b["peer_id"]
                if pid not in primary_at \
                        or tuple(b["addr"]) in kept_addrs[pid] \
                        or alt_counts.get(pid, 0) >= 3:
                    continue
                alt_budget -= 1
                if beacon_ok(b, self.addr_mode, self._paired_hosts):
                    peer_alternates.append(b)
                    kept_addrs[pid].add(tuple(b["addr"]))
                    alt_counts[pid] = alt_counts.get(pid, 0) + 1
            for j, b in enumerate(peer_alternates):
                i = primary_at[b["peer_id"]]
                if b["seq"] > peers[i]["seq"]:
                    peers[i], peer_alternates[j] = b, peers[i]
        crid = order.get("client_request_id")
        hash_salt = self._order_salt(crid, restaurant_beacon["peer_id"])
        plain = canonical(self._order_wrapper(order, hash_salt))
        if len(plain) > MAX_ORDER:
            raise ValueError("order too large")
        order_hash = sha256_hex(plain)
        if crid is not None:
            with self._lock:
                cached = self._prepared_cache.get(crid)
            if cached is not None:
                if self._prepared_cache_valid(
                        cached, order_hash, restaurant_beacon, need):
                    # Validity includes possession NOW, not just old
                    # signatures: every cached peer must pass a fresh
                    # proof challenge, else fall through and re-prepare.
                    futs = [_pool_submit(
                        _PREPARE_POOL, self._prove_receipt, addr, receipt)
                        for addr, receipt in zip(cached["peer_addrs"],
                                                 cached["receipts"])]
                    proved = False
                    if all(f is not None for f in futs):
                        try:
                            proved = all(
                                f.result(timeout=3.0) for f in futs)
                        except _EXPECTED_ERRORS:
                            proved = False
                    if proved:
                        return _strict_json(canonical(cached))
                with self._lock:
                    if self._prepared_cache.get(crid) is cached:
                        self._prepared_cache.pop(crid, None)
            # Secret deterministic nonce under an HKDF subkey: only
            # the customer key holder can predict it, so nobody can
            # squat the nonce/order_id before the real order, and
            # re-prepare after crash dedupes at peers/restaurant.
            nonce = self._order_nonce(
                crid, restaurant_beacon["peer_id"])
            # Legacy nonce is consulted only inside the migration
            # window; with it closed a pre-upgrade confirmed order
            # is the operator's drained responsibility, and the
            # raw-key derivation is never exercised.
            legacy_nonce = self._order_nonce(
                crid, restaurant_beacon["peer_id"], legacy=True) \
                if self.legacy_migration else None
        else:
            nonce = secrets.token_hex(16)      # 128-bit nonce
            legacy_nonce = None
        if crid is not None:
            # A newer revision may supersede an uncommitted draft at
            # peers, never a confirmed order: refuse before storing
            # anything if this nonce was already confirmed (memory or
            # durable outbox) for a different basket.  The pre-subkey
            # legacy nonce is checked too: an order confirmed before
            # the upgrade must dedupe/conflict, never duplicate under
            # the new nonce.
            with self._state_file_lock(), self._lock:
                if not self._refresh_state():
                    return {"state": "DRAFT",
                            "reason": "corrupt state: fail closed",
                            "order_id": "ord-" + nonce,
                            "hash": order_hash, "nonce": nonce,
                            "receipts": []}
                for cand in {c for c in (nonce, legacy_nonce)
                             if c is not None}:
                    marker = self._live_confirmed_marker(cand)
                    if marker is not None \
                            and marker.get("hash") != order_hash:
                        return {"state": "DRAFT",
                                "reason": "nonce conflict: already "
                                          "confirmed different basket",
                                "order_id": "ord-" + nonce,
                                "hash": order_hash, "nonce": nonce,
                                "receipts": []}
            with self._lock:
                try:
                    priors = {}
                    for cand in {c for c in (nonce, legacy_nonce)
                                 if c is not None}:
                        prior = self._confirmed.get(cand)
                        if prior and isinstance(prior, dict) \
                                and isinstance(prior.get("commit"), dict) \
                                and _is_int(prior["commit"].get("expiry")) \
                                and prior["commit"]["expiry"] < now_s():
                            # expired in-memory record: the outbox load
                            # below prunes it too; it must not block
                            # re-prepare of the same nonce
                            prior = None
                        if prior:
                            priors[cand] = prior["commit"]["hash"]
                        else:
                            saved = self._load_outbox_unlocked(
                                only_nonce=cand)
                            if saved:
                                priors[cand] = \
                                    saved[0]["commit"]["hash"]
                except (OSError, ValueError, TypeError, KeyError):
                    return {"state": "DRAFT",
                            "reason": "outbox unreadable/too large: "
                                      "fail closed",
                            "order_id": "ord-" + nonce,
                            "hash": order_hash, "nonce": nonce,
                            "receipts": []}
            if legacy_nonce in priors and nonce not in priors:
                nonce = legacy_nonce   # dedupe the pre-upgrade order
            prior_hash = priors.get(nonce)
            if prior_hash is not None and prior_hash != order_hash:
                return {"state": "DRAFT",
                        "reason": "nonce conflict: already confirmed "
                                  "different basket",
                        "order_id": "ord-" + nonce, "hash": order_hash,
                        "nonce": nonce, "receipts": []}
        revision = 1
        if crid is not None:
            with self._state_file_lock(), self._lock:
                if not self.server.alive:
                    return {"state": "DRAFT", "reason": "phone stopped",
                            "receipts": []}
                if not self._refresh_state():
                    return {"state": "DRAFT",
                            "reason": "corrupt state: fail closed",
                            "receipts": []}
                # Shared confirmed marker (another instance of this
                # identity may have confirmed): a different basket
                # under this nonce is refused BEFORE burning a
                # revision or storing anything at peers.
                for cand in {c for c in (nonce, legacy_nonce)
                             if c is not None}:
                    marker = self._live_confirmed_marker(cand)
                    if marker is not None \
                            and marker.get("hash") != order_hash:
                        return {"state": "DRAFT",
                                "reason": "nonce conflict: already "
                                          "confirmed different basket",
                                "order_id": "ord-" + nonce,
                                "hash": order_hash, "nonce": nonce,
                                "receipts": []}
                    if marker is not None and cand == legacy_nonce \
                            and self._live_confirmed_marker(nonce) is None:
                        nonce = legacy_nonce
                previous = self._prepared_cache.get(crid)
                rev_key = crid + "|" + restaurant_beacon["peer_id"]
                persisted = self.client_revisions.get(rev_key) \
                    or self.client_revisions.get(crid) \
                    or self._pinned_revisions.get(rev_key) \
                    or self._pinned_revisions.get(crid)
                old_revision = 0
                if previous and previous.get("restaurant_id") == restaurant_beacon["peer_id"]:
                    old_revision = max(old_revision, int(previous.get("revision", 0)))
                if isinstance(persisted, dict) and persisted.get("restaurant_id") == restaurant_beacon["peer_id"]:
                    old_revision = max(old_revision, int(persisted.get("revision", 0)))
                # Reuse the revision when the basket is unchanged:
                # same-revision/same-hash store is idempotent at
                # peers, so dead peers / proof failure / cache
                # eviction must not burn revisions toward the
                # permanent 1000 cap.  Only a changed basket
                # increments.
                same_basket = isinstance(persisted, dict) and \
                    persisted.get("restaurant_id") == \
                    restaurant_beacon["peer_id"] and \
                    persisted.get("hash") == order_hash and \
                    old_revision >= 1
                revision = old_revision if same_basket else \
                    (old_revision + 1 if old_revision else 1)
                if revision > MAX_REVISION:
                    return {"state": "DRAFT",
                            "reason": "revision exhausted; use a new "
                                      "client_request_id",
                            "receipts": []}
                old_meta = self.client_revisions.get(rev_key)
                if same_basket and isinstance(old_meta, dict) and \
                        old_meta.get("revision") == revision and \
                        old_meta.get("hash") == order_hash:
                    pass        # meta unchanged: no rewrite of the
                    # general table (the pin below is still refreshed:
                    # the peer re-store extends the stored copy's
                    # life, so the pin's ts must track it, and the
                    # save below persists that refresh)
                else:
                    self.client_revisions.pop(rev_key, None)
                    self.client_revisions[rev_key] = {
                        "revision": revision,
                        "restaurant_id": restaurant_beacon["peer_id"],
                        "hash": order_hash}
                    _cap_dict(self.client_revisions,
                              MAX_CLIENT_REVISIONS)
                # v13.22-fix-E1 (L1): pin the latest revision for
                # this crid, keyed the same way, with the current
                # time -- the pin survives the general table's cap
                # (its own retention is age-based, see
                # _cap_pinned_revisions), so a later re-prepare of
                # an older basket still counts up from the newest
                # revision instead of restarting at 1 and being
                # refused as a downgrade by peers.
                old_pinned = self._pinned_revisions.get(rev_key)
                self._pinned_revisions.pop(rev_key, None)
                self._pinned_revisions[rev_key] = {
                    "revision": revision,
                    "restaurant_id": restaurant_beacon["peer_id"],
                    "hash": order_hash, "ts": now_s()}
                if self.state_path:
                    try:
                        self._save_state()
                    except _EXPECTED_ERRORS:
                        if old_meta is None:
                            self.client_revisions.pop(rev_key, None)
                        else:
                            self.client_revisions[rev_key] = old_meta
                        if old_pinned is None:
                            self._pinned_revisions.pop(rev_key, None)
                        else:
                            self._pinned_revisions[rev_key] = old_pinned
                        return {"state": "DRAFT", "reason": "revision state persistence failed; retry or use a new client_request_id"}
        blob = encrypt_to(
            restaurant_beacon["pub"], plain,
            context=self._blob_context(self.key.pub_b64,
                                       restaurant_beacon["pub"],
                                       nonce, revision))
        order_id = "ord-" + nonce

        store_errors = []
        # Abandoned race work must not keep storing after prepare
        # returns (extra blob copies on peers outside the receipt
        # set, storing after stop, or landing after a newer
        # revision): losers check this event before each network
        # step, and queued futures are cancelled outright.  A store
        # already in flight when the race ends can still land --
        # that copy is same-revision/same-hash and expires by TTL.
        race_done = threading.Event()
        def store_on(b):
            if race_done.is_set() or not self.server.alive:
                raise ValueError("store race already decided")
            reply = rpc(tuple(b["addr"]), self._store_msg(
                order_id, blob, order_hash, nonce, revision,
                restaurant_beacon["pub"], peer_id=b["peer_id"]),
                addr_mode=self.addr_mode,
                paired_hosts=self._paired_hosts)
            if not isinstance(reply, dict) or "receipt" not in reply \
                    or not _proto_ok(reply.get("proto")):
                raise ValueError((reply or {}).get("error", "store rejected")
                                 if isinstance(reply, dict) else "bad store reply")
            receipt = reply["receipt"]
            if race_done.is_set():
                raise ValueError("store race already decided")
            if not self._receipt_valid(receipt, order_id, order_hash, nonce,
                                       revision, b, blob=blob,
                                       restaurant_pub=restaurant_beacon["pub"],
                                       customer_pub=self.key.pub_b64,
                                       addr_mode=self.addr_mode, paired_hosts=self._paired_hosts):
                raise ValueError("invalid receipt")
            # fetch-back: prove the peer actually holds this exact blob now
            got = self._signed_fetch(b["addr"], order_id,
                                     peer_id=b["peer_id"])
            if not _proto_ok(got.get("proto")) \
                    or got.get("hash") != order_hash \
                    or got.get("blob") != blob:
                raise ValueError("peer does not hold the blob")
            # fresh proof challenge: receipt counts only if the peer
            # still holds the exact bound record right now
            if not self._prove_receipt(b["addr"], receipt):
                raise ValueError("receipt proof failed")
            return b, receipt

        receipts, used = [], []
        # Race in bounded batches: a first batch of dead/fake-address
        # beacons (validly signed, unreachable) must not sink prepare
        # when later candidates are genuine. Each batch is host-diverse
        # selected; a tried ADDRESS is never retried in this prepare,
        # but the same peer's alternate verified address (M05 above)
        # is a later candidate, and a peer that already receipted is
        # never raced again through any of its addresses.
        tried = set()
        # Overall deadline: batches of slow peers must not stretch
        # prepare unboundedly (each store_on is up to 3 timed RPCs,
        # and pool queue wait is part of the budget).
        race_deadline = time.monotonic() + 12.0
        try:
            while len(receipts) < need:
                have = {r["peer_id"] for r in receipts}
                candidates = [b for b in peers + peer_alternates
                              if b["peer_id"] not in have
                              and (b["peer_id"], tuple(b["addr"]))
                              not in tried]
                if not candidates:
                    break
                remaining = race_deadline - time.monotonic()
                if remaining <= 0:
                    store_errors.append("prepare deadline exceeded")
                    break
                batch = self._select_peers(candidates, need)
                # One address per peer per batch (primaries precede
                # alternates in candidates): racing two addresses
                # of one peer at once would waste a race slot on a
                # receipt that dedupes to one anyway; the other
                # address remains for the next batch if this fails.
                in_batch = set()
                batch = [b for b in batch
                         if b["peer_id"] not in in_batch
                         and not in_batch.add(b["peer_id"])]
                tried.update((b["peer_id"], tuple(b["addr"]))
                             for b in batch)
                futs = [f for f in (_pool_submit(_PREPARE_POOL,
                                                  store_on, b)
                                    for b in batch) if f is not None]
                if not futs:
                    store_errors.append("prepare pool saturated")
                    break
                try:
                    for fut in as_completed(futs, timeout=remaining):
                        try:
                            beacon, receipt = fut.result()
                        except _EXPECTED_ERRORS as exc:
                            store_errors.append(str(exc)[:160])
                            continue
                        if receipt["peer_id"] not in \
                                [r["peer_id"] for r in receipts] \
                                and receipt["pub"] not in \
                                [r["pub"] for r in receipts]:
                            receipts.append(receipt)
                            used.append(beacon)
                        if len(receipts) >= need:
                            break  # never wait on a slow/dead peer
                except _EXPECTED_ERRORS:
                    store_errors.append("prepare deadline exceeded")
                finally:
                    for fut in futs:
                        fut.cancel()
        finally:
            race_done.set()
        base = {"order_id": order_id, "hash": order_hash, "nonce": nonce,
                "hash_salt": hash_salt,
                "revision": revision, "need": need,
                "receipts": receipts, "blob": blob,
                "peer_addrs": [b["addr"] for b in used],
                "peer_beacons": used,
                "restaurant_addr": restaurant_beacon["addr"],
                # candidate5 (attack F9): the signed restaurant
                # beacon travels with prepared, so confirm can bind
                # restaurant_addr to restaurant_pub/id instead of
                # trusting a caller-edited address.
                "restaurant_beacon": restaurant_beacon,
                "restaurant_pub": restaurant_beacon["pub"],
                "restaurant_id": restaurant_beacon["peer_id"],
                "peer_hosts": len({_host_group(b["addr"]) for b in used})}
        if len(receipts) < need:
            detail = "; ".join(store_errors[:3])
            return _snapshot({**base, "state": "DRAFT",
                    "reason": "not enough receipts" + (": " + detail if detail else "")})
        prepared = {**base, "state": "PREPARED"}
        if crid is not None:
            with self._lock:
                # pop first: re-preparing the oldest entry must
                # refresh its LRU position, not leave it next for
                # eviction (which would burn another revision)
                self._prepared_cache.pop(crid, None)
                self._prepared_cache[crid] = _strict_json(
                    canonical(prepared))
                _cap_dict(self._prepared_cache, MAX_PREPARED_CACHE)
        return _snapshot(prepared)

    @staticmethod
    def _receipt_binds_cheap(receipt, commit, customer_id,
                             restaurant_peer_id, addr_mode="simulation",
                             paired_hosts=()):
        """Cheap (signature-free) receipt/commit binding check.
        v13.29-fix-A (round-10 R9-A12-CPU): _receive_commit used
        to verify the commit signature AND both receipt
        signatures (3 pure-Python EC verifies, ~0.7s of GIL time
        per commit under a 16-way flood) before noticing a
        receipt whose ciphertext_hash does not even match the
        commit -- a valid-shape, late-failing flood (279 bad
        receipts in 12.63s) starved honest challenge p50 from
        0.006s to 0.62s.  This helper is EVERY field comparison
        _receipt_valid makes before its final verify_body, plus
        the extra binding checks _receive_commit's receipt loop
        makes after it (ciphertext_hash == commit's, expiry vs
        commit ts, peer is neither restaurant nor customer) --
        all string/int/hash/address comparisons, no crypto.
        It is a NECESSARY condition only: False means the full
        _receipt_valid + loop below would refuse the receipt too
        (same error strings, see the call site), so rejecting
        here before ANY verify cannot admit anything the full
        check would refuse -- it only skips signature verifies
        for receipts already provably bad.  True here still runs
        every verify below unchanged.  Never raises: any
        malformed field (or an unparseable pub) is False."""
        try:
            fields = {"type", "proto", "receipt_version", "order_id",
                      "order_hash", "ciphertext_hash",
                      "restaurant_key_id", "customer_key_id",
                      "revision", "nonce", "expiry", "peer_id",
                      "storage_policy", "pub", "addr", "sig"}
            if not isinstance(receipt, dict) or set(receipt) not in (
                    fields | {"store_ts"},
                    (fields | {"store_ts"}) - {"proto"}):
                return False
            if receipt["type"] != "receipt" \
                    or ("proto" in receipt
                        and not _proto_ok(receipt["proto"])) \
                    or not _is_int(receipt["receipt_version"]) \
                    or receipt["receipt_version"] != RECEIPT_VERSION \
                    or receipt["order_id"] != commit["order_id"] \
                    or receipt["order_hash"] != commit["hash"] \
                    or receipt["nonce"] != commit["nonce"] \
                    or not _is_int(receipt["revision"], 1, 1000) \
                    or receipt["revision"] != commit["revision"] \
                    or receipt["storage_policy"] != STORAGE_POLICY \
                    or not _is_hex(receipt["ciphertext_hash"], 64) \
                    or receipt["ciphertext_hash"] \
                    != commit["ciphertext_hash"] \
                    or not _is_int(receipt["expiry"]):
                return False
            if not _is_int(receipt["store_ts"]) \
                    or receipt["store_ts"] > now_s() + CLOCK_SKEW \
                    or receipt["store_ts"] > receipt["expiry"] \
                    or receipt["expiry"] - receipt["store_ts"] \
                    > STORE_TTL + CLOCK_SKEW:
                return False
            if receipt["peer_id"] != key_id_of(receipt["pub"]):
                return False
            if not _valid_addr(receipt["addr"], min_port=1024,
                               addr_mode=addr_mode,
                               paired_hosts=paired_hosts):
                return False
            if receipt["restaurant_key_id"] != restaurant_peer_id:
                return False
            if receipt["customer_key_id"] != customer_id:
                return False
            if receipt["peer_id"] in (restaurant_peer_id, customer_id):
                return False
            if receipt["expiry"] < commit["ts"] \
                    or receipt["expiry"] > commit["ts"] + MAX_TTL \
                    + CLOCK_SKEW \
                    or receipt["expiry"] - commit["ts"] \
                    > STORE_TTL + CLOCK_SKEW:
                return False
            return True
        except _EXPECTED_ERRORS:
            return False

    @staticmethod
    def _receipt_valid(receipt, order_id, order_hash, nonce, revision,
                       beacon=None, check_expiry=True, blob=None,
                       restaurant_pub=None, customer_pub=None,
                       addr_mode="simulation", allow_legacy=False,
                       paired_hosts=()):
        try:
            fields = {"type", "proto", "receipt_version", "order_id",
                      "order_hash", "ciphertext_hash",
                      "restaurant_key_id", "customer_key_id",
                      "revision", "nonce", "expiry", "peer_id",
                      "storage_policy", "pub", "addr", "sig"}
            # v13.22-fix-A (M1): "store_ts" is REQUIRED, never
            # optional. The v13.21 fallback (expiry - STORE_TTL)
            # assumed every peer enforces expiry == ts + STORE_TTL,
            # which is true only in a single-version network: a
            # v13.20 peer accepts any TTL in 60..86400, so a receipt
            # without store_ts let a caller pick the expiry and
            # backdate the inferred issuance by up to ~59 minutes,
            # reviving an expired quote. Receipts minted by v13.21
            # peers always carry store_ts; anything without it is
            # refused here, at the commit, and at record validation.
            if not isinstance(receipt, dict) or set(receipt) not in (
                    fields | {"store_ts"},
                    (fields | {"store_ts"}) - {"proto"}):
                return False
            if receipt["type"] != "receipt" \
                    or ("proto" in receipt
                        and not _proto_ok(receipt["proto"])) \
                    or not _is_int(receipt["receipt_version"]) \
                    or receipt["receipt_version"] != RECEIPT_VERSION \
                    or receipt["order_id"] != order_id \
                    or receipt["order_hash"] != order_hash \
                    or receipt["nonce"] != nonce \
                    or not _is_int(receipt["revision"], 1, 1000) \
                    or receipt["revision"] != revision \
                    or receipt["storage_policy"] != STORAGE_POLICY \
                    or not _is_hex(receipt["ciphertext_hash"], 64) \
                    or not _is_int(receipt["expiry"]) \
                    or (check_expiry and (receipt["expiry"] < now_s() + MIN_TTL \
                        or receipt["expiry"] > now_s() + MAX_TTL + CLOCK_SKEW)):
                return False
            if not _is_int(receipt["store_ts"]) \
                    or receipt["store_ts"] > now_s() + CLOCK_SKEW \
                    or receipt["store_ts"] > receipt["expiry"] \
                    or receipt["expiry"] - receipt["store_ts"] \
                    > STORE_TTL + CLOCK_SKEW:
                return False
            if receipt["peer_id"] != key_id_of(receipt["pub"]):
                return False
            if not _valid_addr(receipt["addr"], min_port=1024,
                               addr_mode=addr_mode,
                               paired_hosts=paired_hosts):
                return False
            if blob is not None and receipt["ciphertext_hash"] != sha256_hex(canonical(blob)):
                return False
            if restaurant_pub is not None and receipt["restaurant_key_id"] != key_id_of(restaurant_pub):
                return False
            if customer_pub is not None and receipt["customer_key_id"] != key_id_of(customer_pub):
                return False
            if beacon is not None and (receipt["peer_id"] != beacon["peer_id"]
                                       or receipt["pub"] != beacon["pub"]
                                       or list(receipt["addr"]) != list(beacon["addr"])):
                return False
            body = {k: v for k, v in receipt.items() if k != "sig"}
            return verify_body(receipt["pub"], body, receipt["sig"],
                               allow_legacy=allow_legacy)
        except _EXPECTED_ERRORS:
            return False

    def _repoint_confirmed_record(self, nonce, record, prepared):
        """candidate11-r2 (attack candidate10 round2 N15): an
        idempotent re-confirm whose fresh prepared carries a valid
        signed restaurant beacon for the SAME restaurant_pub at a
        different address re-points the prior confirmed record at
        that address instead of returning the stale one forever
        (restaurant restarted/moved between discovery and confirm;
        fresh re-prepare alone never healed it, only an explicit
        refresh_record did).  Only restaurant_addr changes: commit,
        blob, receipts, basket hash and amount are untouched, so no
        duplicate order can be minted.  The beacon is re-validated
        here (signature, peer_id, pub, addr binding -- the F9 bar
        _confirm already applied to prepared): an address not bound
        to a signed beacon for this restaurant never re-points the
        record.  The record stores no restaurant-beacon seq, so a
        valid unexpired signed beacon for the same pub at a
        different address is the authority, exactly as in
        refresh_record.  Callers hold _lock and _state_file_lock and
        call only while alive.  Returns the record to return
        (healed and persisted in memory + durable outbox line, or
        unchanged when no heal applies), or None when persisting
        the heal failed -- the caller then fails closed."""
        try:
            if not isinstance(record, dict) \
                    or not isinstance(record.get("commit"), dict) \
                    or record["commit"].get("nonce") != nonce \
                    or record["commit"].get("hash") != prepared.get("hash") \
                    or record["commit"].get("customer_pub") \
                    != self.key.pub_b64 \
                    or record.get("restaurant_pub") \
                    != prepared.get("restaurant_pub") \
                    or record["commit"].get("restaurant_key_id") \
                    != prepared.get("restaurant_id"):
                return record
            beacon = prepared.get("restaurant_beacon")
            if not isinstance(beacon, dict) \
                    or not beacon_ok(beacon, self.addr_mode,
                                     self._paired_hosts) \
                    or beacon.get("peer_id") \
                    != prepared.get("restaurant_id") \
                    or beacon.get("pub") \
                    != prepared.get("restaurant_pub") \
                    or list(beacon.get("addr", [])) != \
                    list(prepared.get("restaurant_addr", [])):
                return record
            if list(record.get("restaurant_addr", [])) == \
                    list(prepared["restaurant_addr"]):
                return record
            healed = _snapshot(record)
            healed["restaurant_addr"] = \
                list(prepared["restaurant_addr"])
            if not _valid_record(
                    healed, addr_mode=self.addr_mode,
                    paired_hosts=self._paired_hosts,
                    allow_legacy=self.legacy_migration):
                return record
            if self.outbox_path and os.path.lexists(self.outbox_path):
                # Rewrite this record's durable line in place (the
                # loader is first-line-wins per nonce, so appending
                # a healed copy would be quarantined as a conflict).
                # Other lines -- parsable or not -- are preserved
                # byte-for-byte, as in _drop_confirmed_record.
                durable = {k: v for k, v in healed.items()
                           if k != "peer_beacons"}
                payload = canonical(durable) + b"\n"
                if len(payload) > MAX_MSG:
                    return None
                commit = record["commit"]
                tmp = self.outbox_path + ".repoint-tmp." \
                    + str(os.getpid())
                try:
                    with _file_lock(self.outbox_path, os.O_RDWR,
                                    create=False) as fh:
                        fh.seek(0)
                        if os.fstat(fh.fileno()).st_size \
                                > MAX_OUTBOX_BYTES:
                            return None
                        data = fh.read()
                    kept, replaced = [], 0
                    for line in data.splitlines(keepends=True):
                        swap = False
                        try:
                            parsed = _strict_json(line)
                            c = parsed.get("commit") \
                                if isinstance(parsed, dict) else None
                            swap = isinstance(c, dict) \
                                and c.get("nonce") == nonce \
                                and c.get("customer_pub") \
                                == self.key.pub_b64 \
                                and c.get("hash") == commit.get("hash") \
                                and c.get("ts") == commit.get("ts") \
                                and parsed.get("restaurant_pub") \
                                == prepared["restaurant_pub"]
                        except _EXPECTED_ERRORS:
                            swap = False
                        if swap:
                            kept.append(payload)
                            replaced += 1
                        else:
                            kept.append(line)
                    if replaced:
                        new_bytes = b"".join(kept)
                        if len(new_bytes) > MAX_OUTBOX_BYTES:
                            return None
                        fd = _open_private(
                            tmp, os.O_WRONLY | os.O_TRUNC)
                        try:
                            with os.fdopen(fd, "wb") as out:
                                out.write(new_bytes)
                                out.flush()
                                os.fsync(out.fileno())
                        except BaseException:
                            os.close(fd)
                            raise
                        os.replace(tmp, self.outbox_path)
                        _fsync_dir(self.outbox_path)
                finally:
                    try:
                        if os.path.lexists(tmp):
                            os.unlink(tmp)
                    except OSError:
                        pass
            self._confirmed[nonce] = healed
            return healed
        except _EXPECTED_ERRORS:
            return None

    def confirm(self, prepared, order):
        """Instant local confirm, no network. Idempotent per nonce.
        I1: a prior record for the nonce is returned ONLY if it is the
        exact same basket hash; a different basket with the same
        client_request_id is an explicit conflict, never silently the
        old order. Malformed prepared input returns DRAFT, never raises."""
        try:
            if isinstance(prepared, dict):
                prepared = _snapshot(prepared)
            if isinstance(order, dict):
                order = _snapshot(order)
            # Same per-crid stripe as prepare: a confirm racing a
            # cart-edit re-prepare of the same client_request_id is
            # serialized with it, so the superseded-basket check in
            # _confirm decides on a stable revision state.
            crid = order.get("client_request_id") \
                if isinstance(order, dict) else None
            if _is_str(crid, 1, 64):
                stripe = self._prepare_stripes[
                    int(sha256_hex(crid.encode())[:8], 16) % 64]
                with stripe:
                    return self._confirm(prepared, order)
            return self._confirm(prepared, order)
        except _EXPECTED_ERRORS:
            return {"state": "DRAFT", "reason": "malformed prepared"}

    def _confirm(self, prepared, order):
        if not isinstance(prepared, dict) or prepared.get("state") != "PREPARED":
            # Never echo a caller-supplied state: a flipped
            # CONFIRMED_LOCAL/ACCEPTED prepared dict is not a record.
            return {"state": "DRAFT", "reason": "not prepared"}
        if not _valid_order(
                order,
                restaurant_pub=prepared.get("restaurant_pub")
                if isinstance(prepared, dict) else None,
                customer_pub=self.key.pub_b64,
                require_quote=self.require_quote, live_quote=True) \
                or ("customer_pub" in order
                    and order["customer_pub"] != self.key.pub_b64):
            return {"state": "DRAFT", "reason": "basket changed, re-prepare"}
        salt = prepared.get("hash_salt")
        if _is_hex(salt, 32):
            basket_hash = sha256_hex(canonical(
                self._order_wrapper(order, salt)))
        elif self.legacy_migration:
            basket_hash = sha256_hex(canonical(order))
        else:
            return {"state": "DRAFT", "reason": "malformed prepared"}
        if basket_hash != prepared.get("hash"):
            return {"state": "DRAFT", "reason": "basket changed, re-prepare"}
        nonce = prepared.get("nonce")
        if not _is_hex(nonce, 32) \
                or prepared.get("order_id") != "ord-" + nonce \
                or not _is_hex(prepared.get("hash"), 64) \
                or not _is_int(prepared.get("revision"), 1, 1000) \
                or not _valid_blob(prepared.get("blob")) \
                or order["restaurant"] != prepared.get("restaurant_id"):
            return {"state": "DRAFT", "reason": "malformed prepared"}
        try:
            if key_id_of(prepared["restaurant_pub"]) \
                    != prepared["restaurant_id"]:
                return {"state": "DRAFT", "reason": "restaurant key mismatch"}
        except _EXPECTED_ERRORS:
            return {"state": "DRAFT", "reason": "malformed prepared"}
        if prepared["blob"].get("v") != 5 \
                and not self.legacy_migration:
            return {"state": "DRAFT",
                    "reason": "legacy blob: migration window closed"}
        if prepared["blob"].get("v") == 5 and (
                prepared["blob"].get("eph") == prepared.get("restaurant_pub")
                or not hmac.compare_digest(
                    prepared["blob"].get("aad", ""),
                    _blob_aad(self._blob_context(
                        self.key.pub_b64, prepared["restaurant_pub"],
                        nonce, prepared["revision"])))):
            return {"state": "DRAFT", "reason": "blob context mismatch"}
        if not _valid_addr(prepared.get("restaurant_addr"), min_port=1024,
                           addr_mode=self.addr_mode, paired_hosts=self._paired_hosts):
            return {"state": "DRAFT", "reason": "bad restaurant address"}
        # candidate5 (attack F9): restaurant_addr must be the addr
        # of a valid signed beacon for THIS restaurant key/id --
        # a tampered/stale address is DRAFT, never a confirmed
        # record pointing at another restaurant (which then also
        # poisoned the idempotent re-confirm return).
        _rbeacon = prepared.get("restaurant_beacon")
        if not isinstance(_rbeacon, dict) \
                or not beacon_ok(_rbeacon, self.addr_mode,
                                 self._paired_hosts) \
                or _rbeacon.get("peer_id") != prepared.get("restaurant_id") \
                or _rbeacon.get("pub") != prepared.get("restaurant_pub") \
                or list(_rbeacon.get("addr", [])) != \
                    list(prepared["restaurant_addr"]):
            return {"state": "DRAFT",
                    "reason": "restaurant address not beacon-bound, "
                              "re-prepare"}
        receipts = prepared.get("receipts")
        beacons = prepared.get("peer_beacons")
        peer_addrs = prepared.get("peer_addrs")
        if not isinstance(receipts, list) or not isinstance(beacons, list) \
                or not isinstance(peer_addrs, list) \
                or len(receipts) < 2 \
                or len(receipts) < prepared.get("need", 2) \
                or not _is_int(prepared.get("need", 2), 2, 5) \
                or len(receipts) != len(beacons) \
                or len(peer_addrs) != len(receipts) \
                or not all(_valid_addr(a, min_port=1024,
                                       addr_mode=self.addr_mode,
                                       paired_hosts=self._paired_hosts)
                           for a in peer_addrs):
            return {"state": "DRAFT", "reason": "receipts missing"}
        for receipt, beacon, addr in zip(receipts, beacons, peer_addrs):
            if not beacon_ok(beacon, self.addr_mode, self._paired_hosts) \
                    or list(beacon["addr"]) != list(addr) \
                    or not self._receipt_valid(
                        receipt, prepared["order_id"], prepared["hash"],
                        nonce, prepared["revision"], beacon, blob=prepared["blob"],
                        restaurant_pub=prepared["restaurant_pub"],
                        customer_pub=self.key.pub_b64,
                        addr_mode=self.addr_mode, paired_hosts=self._paired_hosts):
                return {"state": "DRAFT",
                        "reason": "receipt invalid/expired, re-prepare"}
        if len({r["pub"] for r in receipts}) != len(receipts) \
                or len({r["peer_id"] for r in receipts}) != len(receipts):
            return {"state": "DRAFT", "reason": "receipts not distinct"}
        if any(r["peer_id"] in (self.peer_id, prepared["restaurant_id"])
               for r in receipts):
            return {"state": "DRAFT",
                    "reason": "receipt peer is customer/restaurant"}
        with self._state_file_lock(), self._lock:
            if not self._refresh_state():
                return {"state": "DRAFT",
                        "reason": "corrupt state: fail closed"}
            # v13.21-fix8: reclaim expired records BEFORE opening
            # the append fd -- after the replace below, the fd
            # would point at the old (unlinked) inode.
            self._compact_outbox()
            # v13.22-fixB (H2/M4): heal a stale record of OUR OWN
            # BEFORE opening the append fd -- the drop rewrites the
            # outbox, which must never happen under the append
            # flock.  A live record is left alone, and a marker
            # WITHOUT our own record (a twin instance) is left
            # alone too, so the twin guard below still fires.
            # Gated on alive: a stopped phone mutates nothing.
            if self.server.alive:
                prior = self._confirmed.get(nonce)
                if prior is not None and isinstance(prior, dict) \
                        and isinstance(prior.get("commit"), dict) \
                        and not self._record_deliverable(prior):
                    if not self._drop_confirmed_record(nonce, prior):
                        return {"state": "DRAFT",
                                "reason": "confirmed record removal "
                                          "failed: fail closed"}
                try:
                    saved = self._load_outbox_unlocked(only_nonce=nonce)
                except _EXPECTED_ERRORS:
                    return {"state": "DRAFT",
                            "reason": "outbox unreadable/too large: "
                                      "fail closed"}
                for rec in saved:
                    if rec["commit"]["hash"] != prepared["hash"]:
                        return {"state": "DRAFT",
                                "reason": "nonce conflict: different "
                                          "basket"}
                    if not self._record_deliverable(rec):
                        if not self._drop_confirmed_record(nonce, rec):
                            return {"state": "DRAFT",
                                    "reason": "confirmed record removal "
                                              "failed: fail closed"}
            # One no-follow private fd is both the cross-process lock
            # and the append target (registry-reentrant, so the
            # outbox load below reuses it): no reopen race, and
            # size/torn-tail checks read the locked file itself.
            with contextlib.ExitStack() as stack:
                lock_fh = stack.enter_context(_file_lock(
                    self.outbox_path, os.O_RDWR | os.O_APPEND)) \
                    if self.outbox_path else None
                marker = self._live_confirmed_marker(nonce)
                if marker is not None \
                        and marker.get("hash") != prepared["hash"]:
                    return {"state": "DRAFT",
                            "reason": "nonce conflict: different basket"}
                prior = self._confirmed.get(nonce)
                if prior and isinstance(prior, dict) \
                        and isinstance(prior.get("commit"), dict) \
                        and _is_int(prior["commit"].get("expiry")) \
                        and prior["commit"]["expiry"] < now_s():
                    # expired in-memory record: the outbox load below
                    # prunes it too; fall through and mint a fresh
                    # commit instead of returning a dead one
                    prior = None
                if prior:
                    if prior["commit"]["hash"] != prepared["hash"]:
                        return {"state": "DRAFT",
                                "reason": "nonce conflict: different basket"}
                    if self.server.alive and not \
                            self._persist_confirmed_marker(
                                nonce, prepared["hash"],
                                prior["commit"]["expiry"]):
                        return {"state": "DRAFT",
                                "reason": "confirmed marker persistence "
                                          "failed: fail closed"}
                    if self.server.alive:
                        # N15 heal: a fresh beacon-bound address
                        # for the same restaurant replaces the
                        # stale one in the returned+persisted
                        # record; a stopped phone stays read-only.
                        prior = self._repoint_confirmed_record(
                            nonce, prior, prepared)
                        if prior is None:
                            return {"state": "DRAFT",
                                    "reason": "confirmed record "
                                              "address update failed: "
                                              "fail closed"}
                    return _strict_json(canonical(prior))
                if not self.server.alive:
                    # A stopped phone creates no new confirmation
                    # (and appends nothing durable); returning an
                    # existing prior record above is read-only.
                    return {"state": "DRAFT", "reason": "phone stopped"}
                # v13.22-fixB (H2): the outbox is checked BEFORE the
                # marker rejection -- a record of our own in our
                # outbox (e.g. after a restart, when _confirmed is
                # empty) is OURS, not a twin's, and is returned.
                # Only a marker with no record anywhere of ours is
                # "confirmed elsewhere".
                for saved in self._load_outbox_unlocked(only_nonce=nonce):
                    if saved["commit"]["hash"] != prepared["hash"]:
                        return {"state": "DRAFT",
                                "reason": "nonce conflict: different basket"}
                    if not self._persist_confirmed_marker(
                            nonce, prepared["hash"],
                            saved["commit"]["expiry"]):
                        return {"state": "DRAFT",
                                "reason": "confirmed marker persistence "
                                          "failed: fail closed"}
                    # N15 heal on the durable-record path too
                    # (customer restarted, memory empty): same
                    # beacon-bound re-point, persisted in place.
                    saved = self._repoint_confirmed_record(
                        nonce, saved, prepared)
                    if saved is None:
                        return {"state": "DRAFT",
                                "reason": "confirmed record "
                                          "address update failed: "
                                          "fail closed"}
                    self._confirmed[nonce] = saved
                    return _strict_json(canonical(saved))
                if marker is not None:
                    # Confirmed by another instance whose record is
                    # not in this outbox/memory: never mint a second
                    # local confirmation for the same nonce.
                    return {"state": "DRAFT",
                            "reason": "already confirmed elsewhere: "
                                      "original record unavailable"}
                # A newer signed revision of this crid with a
                # DIFFERENT basket superseded this draft (cart edit):
                # confirming the stale basket would accept the order
                # the customer already replaced.  Same-hash newer
                # revisions (heal re-prepare) may still confirm.
                crid = order.get("client_request_id") \
                    if isinstance(order, dict) else None
                if _is_str(crid, 1, 64):
                    meta = self.client_revisions.get(
                        crid + "|" + prepared["restaurant_id"]) \
                        or self.client_revisions.get(crid)
                    if isinstance(meta, dict) \
                            and meta.get("restaurant_id") == \
                            prepared["restaurant_id"] \
                            and _is_int(meta.get("revision"), 1, 1000) \
                            and meta["revision"] > prepared["revision"] \
                            and meta.get("hash") != prepared["hash"]:
                        return {"state": "DRAFT",
                                "reason": "superseded by newer revision, "
                                          "re-prepare"}
                now = now_s()
                commit = {"type": "commit", "proto": PROTOCOL_VERSION,
                          "order_id": prepared["order_id"],
                          "hash": prepared["hash"], "nonce": nonce,
                          "revision": prepared["revision"],
                          "ciphertext_hash": sha256_hex(canonical(prepared["blob"])),
                          "restaurant_key_id": key_id_of(prepared["restaurant_pub"]),
                          "receipt_peers": [r["peer_id"] for r in receipts],
                          "customer_pub": self.key.pub_b64, "ts": now,
                          "expiry": now + COMMIT_MAX_AGE}
                commit = {**commit, "sig": sign_body(self.key, commit)}
                record = {"state": "CONFIRMED_LOCAL", "commit": commit,
                          "blob": prepared["blob"], "receipts": receipts,
                          "peer_addrs": peer_addrs,
                          # v13.23-fix-A (R0): the receipt peers'
                          # beacons travel with the record, so the
                          # restaurant can attest them in the beacon
                          # fallback when the peers themselves are
                          # unreachable at commit time (dead, expired,
                          # deleted, partitioned, restarted). Each
                          # beacon was signature-verified at confirm
                          # time above; the restaurant re-verifies.
                          "peer_beacons": beacons,
                          "restaurant_addr": prepared["restaurant_addr"],
                          "restaurant_pub": prepared["restaurant_pub"]}
                if self.outbox_path:
                    # v13.23-fix-A (R0): beacons travel with the
                    # in-memory record only -- writing them into the
                    # durable outbox line would bloat every record
                    # (~1.3KB for two beacons) past the compaction
                    # bound (test_8a / L5). A record reloaded from
                    # the outbox regains its beacons in
                    # refresh_record, from fresh discovery (which is
                    # mandatory after a restart anyway: addresses
                    # change). self._confirmed keeps the full record.
                    durable = {k: v for k, v in record.items()
                               if k != "peer_beacons"}
                    payload = canonical(durable) + b"\n"
                    if len(payload) > MAX_MSG:
                        return {"state": "DRAFT",
                                "reason": "outbox record too large: fail closed"}
                    size = os.fstat(lock_fh.fileno()).st_size
                    torn_tail = False
                    if size:
                        lock_fh.seek(-1, os.SEEK_END)
                        torn_tail = lock_fh.read(1) != b"\n"
                    # Exact bound including this append: the file may
                    # never grow past the cap by one record.
                    if size + len(payload) + (1 if torn_tail else 0) \
                            > MAX_OUTBOX_BYTES:
                        return {"state": "DRAFT",
                                "reason": "outbox too large: fail closed"}
                    if torn_tail:
                        lock_fh.write(b"\n")
                    lock_fh.write(payload)
                    lock_fh.flush()
                    os.fsync(lock_fh.fileno())
                    if not size:
                        _fsync_dir_strict(self.outbox_path)
                    self._outbox_seen = True
                    self._outbox_seen_path = self.outbox_path
                    if self.state_path:
                        tombstone = self._read_tombstone()
                        if not (tombstone and tombstone[4]):
                            self._write_tombstone(outbox=True)
                if not self.outbox_path:
                    # No durable outbox: _confirmed IS the dedupe
                    # evidence.  Silently evicting an unexpired entry
                    # would reopen same-nonce/different-basket
                    # confirm, so prune only expired commits and
                    # fail closed when the cache is full of live
                    # evidence instead of evicting it.
                    now_ts = now_s()
                    self._confirmed = {
                        k: v for k, v in self._confirmed.items()
                        if not (isinstance(v, dict)
                                and isinstance(v.get("commit"), dict)
                                and _is_int(v["commit"].get("expiry"))
                                and v["commit"]["expiry"] < now_ts)}
                    if len(self._confirmed) >= MAX_CONFIRMED_CACHE:
                        return {"state": "DRAFT",
                                "reason": "confirmed cache full without "
                                          "durable outbox: fail closed"}
                if not self._persist_confirmed_marker(
                        nonce, prepared["hash"], commit["expiry"]):
                    # Outbox record (if any) is durable and a retry
                    # recovers it via the prior path, which retries
                    # the marker; do not report CONFIRMED_LOCAL
                    # without the shared dedupe anchor.
                    if self.outbox_path:
                        self._confirmed[nonce] = record
                    return {"state": "DRAFT",
                            "reason": "confirmed marker persistence "
                                      "failed: fail closed"}
                self._confirmed[nonce] = record
                if self.outbox_path:
                    _cap_dict(self._confirmed, MAX_CONFIRMED_CACHE)
                return _strict_json(canonical(record))
    def propagate(self, record, retries=1, backoff=0.2):
        if not self.server.alive:
            raise Down("phone stopped")
        if isinstance(record, dict):
            try:
                record = _snapshot(record)
            except _EXPECTED_ERRORS:
                return {"state": "CONFIRMED_LOCAL", "reason": "bad record",
                        "attempts": 0}
        if not _is_int(retries, 1, 100) or isinstance(backoff, bool) \
                or not isinstance(backoff, (int, float)) \
                or not (0 <= backoff <= 60):
            raise ValueError("bad retries/backoff")
        if isinstance(record, dict) and isinstance(record.get("commit"), dict) \
                and _is_int(record["commit"].get("expiry")) \
                and record["commit"]["expiry"] < now_s():
            return {"state": "CONFIRMED_LOCAL", "reason": "commit expired",
                    "attempts": 0}
        if not _valid_record(record, allow_blob_mismatch=True,
                             addr_mode=self.addr_mode,
                             paired_hosts=self._paired_hosts,
                             allow_legacy=self.legacy_migration):
            return {"state": "CONFIRMED_LOCAL", "reason": "bad record",
                    "attempts": 0}
        commit = record["commit"]
        blob_ok = _valid_blob(record["blob"]) and sha256_hex(
            canonical(record["blob"])) == commit["ciphertext_hash"]
        if commit["expiry"] < now_s():
            return {"state": "CONFIRMED_LOCAL", "reason": "commit expired",
                    "attempts": 0}
        # candidate6 (attack round2 G10): a commit minted under
        # a forward-skewed clock is refused by the restaurant's
        # future-skew gate forever after the clock is corrected.
        # The customer re-mints the SAME commit (nonce/hash/
        # revision/receipts unchanged -- restaurant dedupe is
        # by nonce) at real time; only our own record re-mints.
        if commit["ts"] > now_s() + COMMIT_FUTURE_SKEW \
                and commit.get("customer_pub") == self.key.pub_b64:
            _now = now_s()
            _body = {k: v for k, v in commit.items()
                     if k != "sig"}
            _body["ts"] = _now
            _body["expiry"] = _now + COMMIT_MAX_AGE
            commit = {**_body, "sig": sign_body(self.key, _body)}
            record = {**record, "commit": commit}
        last = None
        for attempt in range(retries):
            # v13.27-fix (D, R7-L1): a reply-less attempt (transport
            # error) or an explicit {"error": "busy"} means the
            # server may still be executing this commit, or is
            # saturated -- retrying after the caller's tiny backoff
            # piles a second connection onto work already in
            # flight.  Those two cases wait _COMMIT_BUSY_BACKOFF
            # before the next attempt instead; a decided error
            # reply keeps the caller's backoff.
            _slow_retry = False
            try:
                msg = {"cmd": "commit", "proto": PROTOCOL_VERSION,
                       "commit": commit,
                       "peer_addrs": record["peer_addrs"],
                       "receipts": record["receipts"]}
                if blob_ok:
                    msg["blob"] = record["blob"]
                # v13.23-fix-A (R0): carry the receipt peers'
                # beacons so the restaurant's beacon fallback can
                # attest them when the peers are unreachable. Only
                # sent when the record carries them (old records
                # without beacons behave exactly as before).
                beacons = record.get("peer_beacons")
                if isinstance(beacons, list) and beacons:
                    msg["beacons"] = beacons
                # v13.26-fix-B (round-7 R6-L3), lengthened by
                # v13.27-fix (D, round-8 R7-L1) and v13.28-fix-A
                # (R8-L3): the commit rpc gets a _COMMIT_RPC_TIMEOUT
                # (7.5s) timeout, not the 2s default. Measured: a
                # costs ~1.4-1.7s of server work on a quiet box
                # (probes + storage proof + refresh + save, mostly
                # pure-Python P-256 work) and ~2.2-2.6s at load
                # ~2, and 3-4.7s at load ~8 -- so even the 5.0s
                # timeout left almost no margin under load: first
                # attempts timed out, retries piled new connections
                # onto handlers still working (past the host-group
                # connection caps, which refuse with a "busy"
                # reply now -- see _Server._loop -- so clients
                # back off instead of piling on, and a reply-less
                # attempt waits _COMMIT_BUSY_BACKOFF before
                # retrying) while the server still executed all
                # 16 orders late (exactly-once held -- see
                # l3rec2). 7.5s covers the loaded latency with
                # margin and lets first attempts land, so retries
                # (which converge through the fast duplicate /
                # follower path) almost never trigger. Only the
                # commit rpc is lengthened: challenge/fetch/store
                # rpcs keep their short timeouts, and a genuinely
                # dead restaurant still fails fast with
                # ConnectionRefusedError, not a timeout.
                reply = rpc(tuple(record["restaurant_addr"]), msg,
                            timeout=_COMMIT_RPC_TIMEOUT,
                            addr_mode=self.addr_mode,
                            paired_hosts=self._paired_hosts)
                accept = reply.get("accept")
                if accept and _proto_ok(reply.get("proto")) \
                        and self._accept_valid(
                            accept, record,
                            allow_legacy=self.legacy_migration):
                    return {"state": "ACCEPTED", "accept": accept,
                            "attempts": attempt + 1}
                last = reply.get("error", "unverified accept")
                if last == "busy":
                    # v13.27-fix (D, R7-L1): the server refused
                    # this connection over its caps (see
                    # _Server._loop) -- it is saturated, not
                    # decided: wait out the busy backoff so the
                    # retry lands after the in-flight work drains
                    # and hits the fast duplicate path.
                    _slow_retry = True
                if last == DEFINITIVE_REFUSAL:
                    # v13.23-fix-E (N-C1): the refusal string alone
                    # proves nothing -- it is unsigned, so any
                    # meddler could inject it and force the drop
                    # of a healthy record (round 4).  Drop only on
                    # a refusal SIGNED by this record's restaurant
                    # about this record's exact commit (see
                    # _refusal_valid).  Anything else is a
                    # transient failure: keep the record, heal and
                    # retry like any other refusal.
                    if not self._refusal_valid(reply.get("refusal"),
                                               record):
                        last = "unverified refusal"
                    else:
                        # v13.22-fixB (M3): this record can never be
                        # delivered -- no re-presentation of it can
                        # succeed -- so drop it (outbox + _confirmed +
                        # marker) and report DRAFT, so the same
                        # client_request_id can be re-prepared.  No
                        # retry, no peer healing: the blob itself is
                        # poisoned, re-storing it would only spread it.
                        # If the drop itself fails, keep the record and
                        # stay CONFIRMED_LOCAL (fail closed, retryable).
                        dropped = False
                        try:
                            with self._state_file_lock(), self._lock:
                                if self._refresh_state():
                                    dropped = self._drop_confirmed_record(
                                        commit["nonce"], record)
                        except _EXPECTED_ERRORS:
                            dropped = False
                        if dropped:
                            return {"state": "DRAFT", "reason": last,
                                    "attempts": attempt + 1}
                        return {"state": "CONFIRMED_LOCAL", "reason": last,
                                "attempts": attempt + 1}
            except _EXPECTED_ERRORS as exc:
                last = type(exc).__name__
                # v13.27-fix (D, R7-L1): no reply arrived at all --
                # timeout, EOF, refused connection.  The server may
                # still be executing the commit (its reply was
                # simply lost past the deadline), so the retry
                # waits the busy backoff: re-presenting immediately
                # is what piled 16 retries onto 16 still-running
                # handlers and past the connection caps.
                _slow_retry = True
            # heal peer copies (deleted/expired) in parallel, short
            # timeout: slow peers must not delay the commit path
            if blob_ok and self.key.pub_b64 == commit["customer_pub"] \
                    and record["peer_addrs"]:
                heal_done = threading.Event()
                def heal(addr):
                    if heal_done.is_set():
                        return
                    # never overwrite a peer copy that already claims
                    # this hash: a tampered local blob must not poison
                    # genuine peer copies during a failed propagate
                    owner = next((r for r in record["receipts"]
                                  if list(r["addr"]) == list(addr)), None)
                    if owner is None:
                        return      # unbound addr: never fetch/store
                    pid = owner["peer_id"]
                    try:
                        got = self._signed_fetch(addr, commit["order_id"],
                                                 timeout=0.5, peer_id=pid)
                        if _proto_ok(got.get("proto")) \
                                and got.get("hash") == commit["hash"]:
                            return
                    except _EXPECTED_ERRORS:
                        pass
                    if heal_done.is_set():
                        return
                    rpc(tuple(addr), self._store_msg(
                        commit["order_id"], record["blob"],
                        commit["hash"], commit["nonce"],
                        commit["revision"],
                        record["restaurant_pub"], peer_id=pid),
                        timeout=0.5, addr_mode=self.addr_mode, paired_hosts=self._paired_hosts)
                futs = [f for f in (_pool_submit(_HEAL_POOL, heal, a)
                                    for a in record["peer_addrs"])
                        if f is not None]
                try:
                    for fut in futs:
                        try:
                            fut.result(timeout=1.5)
                        except _EXPECTED_ERRORS:
                            pass
                finally:
                    # abandoned heals must not run into the next
                    # retry as duplicate concurrent stores
                    heal_done.set()
                    for fut in futs:
                        fut.cancel()
            if attempt + 1 < retries:
                time.sleep(max(backoff, _COMMIT_BUSY_BACKOFF)
                           if _slow_retry else backoff)
        return {"state": "CONFIRMED_LOCAL", "reason": last,
                "attempts": retries}

    @staticmethod
    def _accept_valid(accept, record, allow_legacy=False):
        try:
            commit = record["commit"]
            if not isinstance(accept, dict) or set(accept) not in (
                    {"type", "order_id", "nonce", "hash", "restaurant",
                     "pub", "ts", "sig"},
                    {"type", "proto", "order_id", "nonce", "hash",
                     "restaurant", "pub", "ts", "sig"}):
                return False
            if accept["type"] != "accept" \
                    or ("proto" in accept
                        and not _proto_ok(accept["proto"])) \
                    or accept["order_id"] != commit["order_id"] \
                    or accept["nonce"] != commit["nonce"] \
                    or accept["hash"] != commit["hash"] \
                    or accept["pub"] != record["restaurant_pub"] \
                    or accept["restaurant"] != key_id_of(accept["pub"]) \
                    or not _is_int(accept["ts"]) \
                    or accept["ts"] > now_s() + CLOCK_SKEW:
                return False
            body = {k: v for k, v in accept.items() if k != "sig"}
            return verify_body(accept["pub"], body, accept["sig"],
                               allow_legacy=allow_legacy)
        except _EXPECTED_ERRORS:
            return False

    def _quarantine_index_refresh(self, fh, qpath, size):
        """Digest index over the quarantine file, refreshed by
        parsing only the appended tail since the last index (full
        reparse only on replace/shrink).  Dedupe is by exact parsed
        sha256 field -- a digest appearing inside another line's
        content is not a false dedupe hit, and repeated malformed
        lines no longer cost an O(file) scan each (O(n^2) total)."""
        st = os.fstat(fh.fileno())
        cached = self._quarantine_index.get(qpath)
        if cached is None or cached[0] != st.st_ino \
                or cached[1] > size \
                or (cached[1] == size and cached[3] != st.st_mtime_ns):
            cached = [st.st_ino, 0, set(), st.st_mtime_ns]
            self._quarantine_index[qpath] = cached
        if cached[1] < size:
            fh.seek(cached[1])
            tail = fh.read(size - cached[1])
            # index complete lines only; a torn tail stays unindexed
            # and is re-examined once completed/repaired
            complete = tail.rfind(b"\n") + 1
            for raw_line in tail[:complete].splitlines():
                try:
                    entry = _strict_json(raw_line)
                except (ValueError, UnicodeError):
                    continue
                if isinstance(entry, dict) \
                        and _is_hex(entry.get("sha256"), 64):
                    cached[2].add(entry["sha256"])
            cached[1] += complete
        cached[3] = st.st_mtime_ns
        return cached

    def _note_outbox_quarantine_drop(self, digest, reason):
        """Record one explicit outbox-quarantine drop (v13.29-fix
        C, R9-I10): count + bounded last-16 (digest, reason) list.
        Callers hold no lock requirement beyond the outbox call
        sites; the counter is diagnostic only and never gates a
        decision."""
        self._outbox_quarantine_dropped = getattr(
            self, "_outbox_quarantine_dropped", 0) + 1
        dropped = getattr(
            self, "_outbox_quarantine_dropped_digests", None)
        if dropped is None:
            dropped = self._outbox_quarantine_dropped_digests = []
        dropped.append((digest, reason))
        del dropped[:-16]

    def outbox_quarantine_status(self):
        """Explicit outbox-quarantine drop state (v13.29-fix C,
        R9-I10): {"dropped": <count>, "last_drops": [(digest,
        reason), ...]}.  dropped == 0 means no evidence was ever
        turned away on this phone."""
        return {
            "dropped": getattr(
                self, "_outbox_quarantine_dropped", 0),
            "last_drops": list(getattr(
                self, "_outbox_quarantine_dropped_digests", []))}

    def _quarantine_outbox_line(self, line):
        """Preserve a malformed outbox line aside (deduped by digest
        index, fsynced); never crash loading, never silently drop
        evidence.  Append is exact-bounded so quarantine can never
        grow past its cap.  v13.29-fix (C, R9-I10): when the cap
        DOES turn a line away, the drop is counted + recorded
        (see _note_outbox_quarantine_drop) instead of vanishing
        silently -- only a deduped line (evidence already kept)
        returns uncounted."""
        _kept = False
        try:
            raw = line.rstrip("\n")[:MAX_MSG]
            digest = sha256_hex(raw.encode())
            qpath = self.outbox_path + ".quarantine"
            entry = canonical({"sha256": digest, "line": raw}) + b"\n"
            if len(entry) > MAX_QUARANTINE_BYTES:
                self._note_outbox_quarantine_drop(
                    digest, "entry-too-large")
                return
            with _file_lock(qpath, os.O_RDWR | os.O_APPEND) as fh:
                size = os.fstat(fh.fileno()).st_size
                if size > MAX_QUARANTINE_BYTES:
                    self._note_outbox_quarantine_drop(
                        digest, "quarantine-full")
                    return
                index = self._quarantine_index_refresh(fh, qpath, size)
                if digest in index[2]:
                    return
                torn = size > index[1]     # partial last line
                if size + len(entry) + (1 if torn else 0) \
                        > MAX_QUARANTINE_BYTES:
                    self._note_outbox_quarantine_drop(
                        digest, "quarantine-full")
                    return
                if torn:
                    fh.write(b"\n")        # don't merge into torn line
                fh.write(entry)
                fh.flush()
                os.fsync(fh.fileno())
                _kept = True
                index[2].add(digest)
                st = os.fstat(fh.fileno())
                index[1] = st.st_size
                index[3] = st.st_mtime_ns
            _fsync_dir(qpath)
        except (OSError, ValueError, TypeError, UnicodeError):
            # v13.29-fix (C, R9-I10): a failed quarantine write is
            # a dropped evidence line too -- count it (digest
            # unknown here: the failure may precede it).  Not
            # counted when the entry itself was fsynced and only
            # the directory fsync failed.
            if not _kept:
                self._note_outbox_quarantine_drop(
                    None, "quarantine-error")

    def _compact_outbox(self):
        """Best-effort outbox compaction (v13.21-fix8): drop the
        expired/invalid lines the loader already skips or
        quarantines, and rewrite the file atomically. Without it
        the outbox only grows: expired records are skipped on load
        but never deleted, so at 64MB every later confirm fails
        forever until manual intervention (round-2 defensive #5).
        Runs when the file passes _OUTBOX_COMPACT_AT (32MB); never
        raises -- a failed compaction leaves the file untouched
        and the caller proceeds (the size cap still fails closed).
        Only rewrites when it reclaims at least 1KB, so a file of
        live records is never churned."""
        if not self.outbox_path or not os.path.lexists(self.outbox_path):
            return False
        try:
            if os.path.getsize(self.outbox_path) < _OUTBOX_COMPACT_AT:
                return False
            records = self._load_outbox_unlocked()
            new_bytes = b"".join(canonical(r) + b"\n" for r in records)
            if len(new_bytes) + 1024 >= os.path.getsize(
                    self.outbox_path):
                return False
            tmp = self.outbox_path + ".compact-tmp"
            try:
                with _file_lock(self.outbox_path, os.O_RDWR,
                                create=False):
                    # Re-check under the lock: another instance may
                    # have compacted or appended since the size check.
                    records = self._load_outbox_unlocked()
                    new_bytes = b"".join(canonical(r) + b"\n"
                                         for r in records)
                    if len(new_bytes) + 1024 >= os.path.getsize(
                            self.outbox_path):
                        return False
                    # v13.22-fixD (L5): the compact tmp must be
                    # created privately -- _open_private refuses a
                    # planted symlink (O_NOFOLLOW) and creates
                    # 0600. A stale regular tmp left by a crashed
                    # compaction may be removed (lstat-verified,
                    # never followed); anything else refuses the
                    # compaction outright instead of writing
                    # through the link and replacing the outbox
                    # with it.
                    try:
                        fd = _open_private(
                            tmp, os.O_WRONLY | os.O_EXCL)
                    except OSError:
                        st = os.lstat(tmp)
                        if not _stat_isreg(st.st_mode):
                            return False
                        os.unlink(tmp)
                        fd = _open_private(
                            tmp, os.O_WRONLY | os.O_EXCL)
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(new_bytes)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.replace(tmp, self.outbox_path)
                    _fsync_dir(self.outbox_path)
                return True
            finally:
                try:
                    if os.path.lexists(tmp):
                        os.unlink(tmp)
                except OSError:
                    pass
        except _EXPECTED_ERRORS:
            return False

    def compact_outbox(self):
        """Operator trigger for outbox compaction (see
        _compact_outbox). Returns True iff the file was rewritten."""
        return self._compact_outbox()

    def _load_outbox_unlocked(self, only_nonce=None):
        """Bounded outbox read under the outbox flock (a concurrent
        confirm append can never tear this snapshot; registry
        reentrancy lets confirm's own load reuse its append fd):
        fstat size and per-line/total bytes are hard-capped; an
        oversized or symlinked outbox raises (callers fail closed)
        instead of being loaded or partially trusted.  An outbox
        that existed for this instance, or is anchored in the
        tombstone, and then vanished also raises: confirmed orders
        must never silently become "no orders"."""
        if not self.outbox_path:
            return []
        if self._outbox_seen_path != self.outbox_path:
            self._outbox_seen = False
            self._outbox_seen_path = self.outbox_path
        if not os.path.lexists(self.outbox_path):
            tombstone = self._read_tombstone() if self.state_path \
                else None
            if self._outbox_seen or (tombstone and tombstone[4]):
                raise ValueError("outbox missing: fail closed")
            return []
        self._outbox_seen = True
        records, seen = [], set()
        total = 0
        with _file_lock(self.outbox_path, os.O_RDWR,
                        create=False) as fh:
            fh.seek(0)
            if os.fstat(fh.fileno()).st_size > MAX_OUTBOX_BYTES:
                raise ValueError("outbox too large")
            while True:
                raw_line = fh.readline(MAX_MSG + 2)
                if not raw_line:
                    break
                total += len(raw_line)
                if total > MAX_OUTBOX_BYTES:
                    raise ValueError("outbox too large")
                if len(raw_line) > MAX_MSG + 1 \
                        and not raw_line.endswith(b"\n"):
                    self._quarantine_outbox_line(
                        raw_line[:MAX_MSG].decode("utf-8", "replace"))
                    while True:
                        chunk = fh.readline(MAX_MSG + 2)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_OUTBOX_BYTES:
                            raise ValueError("outbox too large")
                        if chunk.endswith(b"\n"):
                            break
                    continue
                line = raw_line.decode("utf-8", "replace")
                # candidate16 (attack T12): an editor /
                # file transfer that adds a BOM or CRLF
                # endings must not make every pending
                # record unreadable -- framing is
                # normalized, the record itself is still
                # fully validated below.
                if total == len(raw_line) \
                        and line.startswith("\ufeff"):
                    line = line[1:]
                if line.endswith("\r\n"):
                    line = line[:-2] + "\n"
                elif line.endswith("\r"):
                    line = line[:-1]
                if not line.strip():
                    continue
                if len(line) > MAX_MSG:
                    self._quarantine_outbox_line(line)
                    continue
                try:
                    record = _strict_json(line.encode())
                except _EXPECTED_ERRORS:
                    self._quarantine_outbox_line(line)
                    continue
                # cheap nonce pre-filter before signature validation
                if only_nonce is not None and not (
                        isinstance(record, dict)
                        and isinstance(record.get("commit"), dict)
                        and record["commit"].get("nonce") == only_nonce):
                    continue
                if not _valid_record(record, addr_mode=self.addr_mode,
                                     paired_hosts=self._paired_hosts,
                                     allow_legacy=self.legacy_migration):
                    self._quarantine_outbox_line(line)
                    continue
                if record["commit"].get("customer_pub") != self.key.pub_b64:
                    continue
                if record["commit"]["expiry"] < now_s():
                    # retention: an expired commit can never be
                    # accepted again; prune it on load instead of
                    # keeping its blob/receipts forever and blocking
                    # re-prepare of the same client_request_id.
                    # v13.21 (defensive #9): the threshold is now
                    # expiry < now, exactly like _live_confirmed_
                    # marker -- the old 300s grace let a record
                    # expiring within 5 minutes re-confirm from the
                    # outbox and then be refused by propagate.
                    continue
                nonce = record["commit"]["nonce"]
                if nonce in seen:
                    # first confirmed record wins; a later same-nonce
                    # record is a conflict, quarantined, never a
                    # silent replacement of the first basket
                    self._quarantine_outbox_line(line)
                    continue
                seen.add(nonce)
                records.append(record)
        # candidate7 (attack J19): a live confirmed marker in
        # state with no outbox record is a truncated/rolled-back
        # outbox, not "no orders" -- fail closed like a missing
        # outbox.  Expired markers and records still held in
        # memory are not evidence of loss.
        # candidate8 (attack K2): a marker whose record was
        # substituted away (duplicate-of-last, same line count)
        # is loss even while the record is still in memory --
        # the in-memory copy must not mask the durable hole.
        if self.state_path and only_nonce is None:
            _tomb = self._read_tombstone()
            if _tomb and _tomb[4]:
                _now = now_s()
                _missing = [
                    n for n, m in self._confirmed_markers.items()
                    if isinstance(m, dict)
                    and _is_int(m.get("expiry"))
                    and m["expiry"] >= _now
                    and n not in seen]
                if _missing:
                    raise ValueError(
                        "outbox rolled back: fail closed")
        return records
    def refresh_record(self, record, beacons):
        """Re-point a saved record at current addresses after phones
        restarted (same keys, new addresses), matched by key identity."""
        if not isinstance(beacons, (list, tuple)) or len(beacons) > 1024:
            raise ValueError("bad beacons")
        if not _valid_record(record, addr_mode=self.addr_mode,
                             paired_hosts=self._paired_hosts,
                             allow_legacy=self.legacy_migration):
            return _snapshot(record) if isinstance(record, dict) else record
        # candidate15 (attack T04): only the restaurant
        # and receipt-peer identities can re-point this
        # record, so only their beacons are verified --
        # verifying every discovery beacon (each paying
        # the signature floor) let 128 garbage beacons
        # stall refresh ~2.7s per call, aging the
        # commitment past its acceptance window.  A
        # bounded negative cache additionally remembers
        # beacons already proven bad (by canonical
        # digest), so re-feeding the same targeted
        # garbage is free; expiry is inside the digest,
        # so a re-issued beacon is verified fresh.
        rest_id = key_id_of(record["restaurant_pub"])
        _needed = {rest_id} | {
            r.get("peer_id")
            for r in record.get("receipts", [])
            if isinstance(r, dict)}
        _bad = getattr(self, "_refresh_bad_beacons", None)
        if _bad is None:
            _bad = self._refresh_bad_beacons = {}
        # candidate16 (attacks U01/U02): targeted garbage
        # carrying a needed identity paid a full floored
        # verify each (128 x ~23ms = ~3s), and expired
        # garbage -- a cheap shape reject that also paid
        # the floor -- flooded the negative cache and
        # evicted the expensive entries it exists for.
        # Now: shape-invalid beacons are refused cheaply
        # and never cached; shape-valid candidates are
        # ordered per identity by (seq, position)
        # descending and verified locally without the
        # network timing floor (refresh is a local
        # computation, not a signing oracle), under a
        # total budget of 4 verifies per call, round-
        # robin across identities (candidate17,
        # attack W01: raised to 24 -- 20 seq-inflated
        # forgeries ahead of the honest beacon starved
        # one refresh at budget 4; 24 local verifies
        # stay well under the U01 first-call bound).
        # The first valid
        # beacon per identity is its highest-seq valid
        # candidate in the verified prefix, so the rest
        # of that identity is skipped.
        _groups = {}
        _seen_digest = set()
        for _idx, b in enumerate(beacons):
            if not isinstance(b, dict) \
                    or b.get("peer_id") not in _needed:
                continue
            try:
                _digest = sha256_hex(canonical(b))
            except _EXPECTED_ERRORS:
                continue
            if _digest in _bad or _digest in _seen_digest:
                continue
            _seen_digest.add(_digest)
            if not _beacon_shape_ok(b, self.addr_mode,
                                    self._paired_hosts):
                continue
            _groups.setdefault(b["peer_id"], []).append(
                (b["seq"], _idx, b, _digest))
        for _cands in _groups.values():
            _cands.sort(key=lambda _c: (_c[0], _c[1]),
                        reverse=True)
        by_id = {}
        _verified = 0
        _round = 0
        while _verified < 24:
            _progress = False
            for _pid, _cands in _groups.items():
                if _verified >= 24:
                    break
                if _pid in by_id or _round >= len(_cands):
                    continue
                _progress = True
                _seq, _idx, b, _digest = _cands[_round]
                _verified += 1
                _body = {k: v for k, v in b.items()
                         if k != "sig"}
                try:
                    _ok = _is_sig(b.get("sig")) and \
                        _verify_uncached(
                            b["pub"], _signed_bytes(_body),
                            b["sig"])
                except _EXPECTED_ERRORS:
                    _ok = False
                if _ok:
                    by_id[_pid] = _snapshot(b)
                else:
                    if len(_bad) >= 4096:
                        _bad.pop(next(iter(_bad)))
                    _bad[_digest] = True
            if not _progress:
                break
            _round += 1
        out = _snapshot(record)
        if rest_id in by_id:
            out["restaurant_addr"] = by_id[rest_id]["addr"]
        addrs = []
        for receipt in record.get("receipts", []):
            b = by_id.get(receipt.get("peer_id"))
            if b:
                addrs.append(b["addr"])
        if addrs:
            out["peer_addrs"] = [list(a) for a in addrs]
        # v13.23-fix-A (R0): (re-)attach the receipt peers' beacons
        # alongside the addresses -- a restarted peer advertises a
        # fresh beacon (new address, new seq) while its receipts
        # still name the old address. Beacons are NOT stored in the
        # durable outbox record (they would bloat it past the
        # compaction bound -- see _confirm), so a record reloaded
        # from the outbox gains its beacons here, from the fresh
        # discovery round. A peer not re-found keeps its old beacon
        # if the record had one, which stays valid until its TTL.
        old_beacons = record.get("peer_beacons")
        refreshed = []
        for receipt in record.get("receipts", []):
            b = by_id.get(receipt.get("peer_id"))
            if b is not None:
                refreshed.append(b)
            elif isinstance(old_beacons, list):
                old = next((x for x in old_beacons
                            if isinstance(x, dict)
                            and x.get("peer_id")
                            == receipt.get("peer_id")), None)
                if old is not None:
                    refreshed.append(old)
        if refreshed:
            out["peer_beacons"] = refreshed
        return out

    def load_outbox(self):
        with self._lock:
            return self._load_outbox_unlocked()

    def export_backup(self, dest_dir):
        """Copy the whole durable file set to a private backup dir.

        The bundle is state + tombstone (.lock) + seen journal +
        outbox + quarantine, with a MACed manifest written last.
        Every planned file gets an explicit entry -- present with
        sha256/size, or {"absent": True} -- so restore can require
        the exact set and never mix bundle files with stale target
        files.  The manifest MAC (domain-separated subkey) binds
        peer_id/role/generation/file-set: a tamperer without the
        phone key cannot recompute hashes and bless a forged or
        cross-time-mixed bundle.  Export refuses a corrupt or
        generation-inconsistent set instead of blessing it.  The
        private key is NOT included: it belongs in the device
        Keystore, and restore_backup refuses a bundle whose
        peer_id does not match the key it is given.
        v13.22-fix-E1: the manifest also binds the device lineage
        id (L6) and a fingerprint of the consumed-quotes map (L8),
        so restore can refuse a twin device's bundle and verify
        the bundle's consumption record before merging it."""
        if not self.state_path and not self.outbox_path:
            raise ValueError("no durable files to back up")
        if not _is_str(dest_dir, 1, 4096):
            raise ValueError("bad backup dir")
        _ensure_private_parent(os.path.join(dest_dir, "manifest.json"))
        try:
            os.mkdir(dest_dir, PRIVATE_DIR_MODE)
        except FileExistsError:
            if os.listdir(dest_dir):
                raise ValueError("backup dir not empty")
        _ensure_private_parent(os.path.join(dest_dir, "manifest.json"))
        plan = []
        if self.state_path:
            plan += [("state", self.state_path, MAX_STATE_BYTES),
                     ("state.lock", self.state_path + ".lock", 4096),
                     ("state.seen", self.state_path + ".seen",
                      MAX_SEEN_JOURNAL_BYTES),
                     # v13.26-fixC (round-6 D4): the executed-index
                     # sidecar is durable evidence exactly like the
                     # state file -- a bundle without it would
                     # restore a phone that re-executes every order
                     # older than the state's 1024-digest tail.
                     ("state.executed",
                      _executed_sidecar_path(self.state_path),
                      MAX_EXECUTED_SIDECAR_BYTES)]
        if self.outbox_path:
            plan += [("outbox", self.outbox_path, MAX_OUTBOX_BYTES),
                     ("outbox.quarantine",
                      self.outbox_path + ".quarantine",
                      MAX_QUARANTINE_BYTES)]
        files = {}
        with contextlib.ExitStack() as stack:
            stack.enter_context(self._state_file_lock())
            stack.enter_context(self._lock)
            if self.state_path:
                self._load_state()
                if self._state_corrupt:
                    raise ValueError("corrupt state: refusing export")
                # v13.22-fix-E1 (L6): the bundle's state file must
                # carry the same device id the manifest binds --
                # a pre-fix state has none in the file yet, so
                # persist it first (only when a state file already
                # exists; a never-saved phone exports no state and
                # its manifest simply omits the id).
                if os.path.lexists(self.state_path):
                    try:
                        filed = _strict_json(_read_bounded(
                            self.state_path, MAX_STATE_BYTES))
                    except _EXPECTED_ERRORS:
                        filed = None
                    if not isinstance(filed, dict) \
                            or filed.get("device_id") != self._device_id:
                        # v13.27-fix (D, round-8 R7-I5): this save
                        # IS serialized -- the ExitStack above
                        # already holds _state_file_lock() and
                        # _lock for the whole export (load, save,
                        # and file copies), so no concurrent
                        # finalize save on this phone -- or on a
                        # twin instance sharing the path, via the
                        # file lock -- can interleave with it and
                        # diverge the sidecar from its hash.  The
                        # round-7 note ("export save has no state
                        # lock") misread this call site: the locks
                        # are entered at the top of the ExitStack,
                        # not at the save.  Pinned by
                        # test_v1327_fix_D.test_i5_export_save_is_serialized.
                        self._save_state()
            if self.outbox_path and os.path.lexists(self.outbox_path):
                stack.enter_context(_file_lock(
                    self.outbox_path, os.O_RDWR, create=False))
            # candidate9 (attacks L5/L6): refuse an inconsistent
            # set instead of blessing it -- executed sidecar or
            # outbox deleted live while state anchors them.
            if self.state_path and os.path.lexists(self.state_path):
                _estate = _strict_json(_read_bounded(
                    self.state_path, MAX_STATE_BYTES))
                if isinstance(_estate, dict):
                    _exec = _estate.get("executed")
                    if isinstance(_exec, dict) \
                            and _exec.get("v") == 2:
                        _side = _executed_sidecar_path(
                            self.state_path)
                        _need_side = (
                            _is_int(_exec.get("count"))
                            and _exec["count"] > len(
                                _exec.get("tail") or {})) \
                            or (_is_int(_exec.get("sidecar_records"))
                                and _exec["sidecar_records"] > 0)
                        if _need_side and not os.path.lexists(_side):
                            raise ValueError(
                                "incomplete set: executed sidecar "
                                "anchored but missing: refusing "
                                "export")
                        if os.path.lexists(_side) and _is_int(
                                _exec.get("sidecar_records")) \
                                and _exec["sidecar_records"] > 0 \
                                and isinstance(
                                    _exec.get("sidecar_sha"), str):
                            _sraw = _read_bounded(
                                _side, MAX_EXECUTED_SIDECAR_BYTES)
                            _anch = _exec["sidecar_records"] \
                                * EXECUTED_SIDECAR_RECORD
                            if len(_sraw) < _anch or sha256_hex(
                                    _sraw[:_anch]) != \
                                    _exec["sidecar_sha"]:
                                raise ValueError(
                                    "inconsistent set: executed "
                                    "sidecar does not match state "
                                    "anchor: refusing export")
                    if self.outbox_path and not os.path.lexists(
                            self.outbox_path):
                        _conf = _estate.get("confirmed")
                        if isinstance(_conf, dict) and _conf:
                            raise ValueError(
                                "incomplete set: outbox anchored "
                                "by confirmed markers but missing: "
                                "refusing export")
                        _lock_p = self.state_path + ".lock"
                        if os.path.lexists(_lock_p):
                            _tomb = _parse_tombstone_raw(
                                _read_bounded(_lock_p, 4096),
                                self.key)
                            if _tomb and len(_tomb) > 4 and _tomb[4]:
                                raise ValueError(
                                    "incomplete set: outbox "
                                    "anchored but missing: "
                                    "refusing export")
            generation = 0
            for name, path, cap in plan:
                if not os.path.lexists(path):
                    files[name] = {"absent": True}
                    continue
                raw = _read_bounded(path, cap)
                if name == "state":
                    parsed = _strict_json(raw)
                    if not isinstance(parsed, dict) \
                            or not _is_int(parsed.get("generation"),
                                           1, 2 ** 53):
                        raise ValueError(
                            "state generation inconsistent: "
                            "refusing export")
                    generation = parsed["generation"]
                dest = os.path.join(dest_dir, name)
                with os.fdopen(_open_private(
                        dest, os.O_WRONLY | os.O_EXCL), "wb") as fh:
                    fh.write(raw)
                    fh.flush()
                    os.fsync(fh.fileno())
                files[name] = {"sha256": sha256_hex(raw),
                               "size": len(raw)}
            manifest = {"version": 1, "peer_id": self.peer_id,
                        "role": self.role, "created": now_s(),
                        "generation": generation, "files": files}
            # v13.22-fix-E1 (L6/L8): device lineage binding + the
            # consumed-quotes fingerprint at export time. A bundle
            # with no state file (never saved) omits the device
            # id; restore skips the device check then, as there is
            # no state identity to conflict with.
            if self._device_id is not None:
                manifest["device_id"] = self._device_id
            manifest["consumed_quotes_fp"] = sha256_hex(
                canonical(self._consumed_quotes,
                          budget_nodes=STATE_CANONICAL_BUDGET))
            manifest["mac"] = hmac.new(
                _subkey(self.key.priv, "backup-manifest-v1"),
                b"3mac-backup-manifest-v1|" + canonical(manifest),
                hashlib.sha256).hexdigest()
            raw = canonical(manifest) + b"\n"
            dest = os.path.join(dest_dir, "manifest.json")
            with os.fdopen(_open_private(
                    dest, os.O_WRONLY | os.O_EXCL), "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            _fsync_dir(dest)
            return _strict_json(raw)


def _rebuild_state_with_merged(raw, key, consumed=None, orders=None,
                               orders_customer=None):
    """Re-MAC a validated state payload with merged durable records
    (v13.22-fix-E1, L8: consumed_quotes; v13.23-fix-D: orders /
    orders_customer). The generation and every other field are
    untouched; only the MAC is recomputed (same domain as
    _save_state)."""
    parsed = _strict_json(raw)
    if consumed is not None:
        parsed["consumed_quotes"] = dict(consumed)
    if orders is not None:
        parsed["orders"] = [dict(o) for o in orders]
        parsed["orders_customer"] = list(
            orders_customer if orders_customer is not None else [])
    parsed.pop("mac", None)
    body_bytes = canonical(
        parsed, budget_nodes=STATE_CANONICAL_BUDGET)
    parsed["mac"] = hmac.new(
        _subkey(key.priv, "state-mac-v2"),
        b"3mac-state-v2|" + body_bytes,
        hashlib.sha256).hexdigest()
    return canonical(parsed, budget_nodes=STATE_CANONICAL_BUDGET)


def _executed_sidecar_path(state_path):
    """Sidecar path for a state file, or None for in-memory phones."""
    return state_path + ".executed" if state_path else None


def _pack_executed_record(digest, ts):
    """One 40-byte sidecar record: raw digest + big-endian ts."""
    return bytes.fromhex(digest) + int(ts).to_bytes(8, "big")


def _pack_executed(executed):
    """Whole index as sidecar bytes, in INSERTION order (v13.27-fixB,
    round-7 R7-M2).  Insertion order is the sidecar's native order:
    the append path writes pending records in insertion order, so a
    rebuild must reproduce those bytes exactly -- the state file
    written BEFORE the flush anchors the old sidecar hash/count,
    and a rebuild that re-sorted by (ts, digest) made the new
    sidecar's first `sidecar_records` records hash differently
    whenever sort order differed from insertion order (same-second
    accept ts ties, or a clock step backwards), bricking the phone
    on the next load with "sidecar hash mismatch".  Packing in
    insertion order keeps the old sidecar bytes a byte-for-byte
    prefix of the rebuilt sidecar (same set, same order, pending
    records appended at the end), so the pre-flush anchor stays a
    valid prefix across the flush, and the post-flush re-anchor in
    _save_state_inner then makes the completed save exact.  Two
    rebuilds of the same in-memory set are still identical (dict
    order is deterministic for a given history); the old
    sorted-order determinism across DIFFERENT histories is gone,
    but nothing depended on it -- restore paths hash the packed
    bytes they write in the same call."""
    return b"".join(_pack_executed_record(d, t)
                    for d, t in executed.items())


def _executed_tail(executed, keep=None):
    """Newest `keep` digests of the index, as {digest: ts}, in
    insertion order.  This is what the state file carries: a
    bounded bridge over the crash window between the state
    replace and the sidecar append (see MAX_EXECUTED_INDEX).
    Insertion order is exactly the right order here: the gap
    records are the most recently RECORDED digests, i.e. the
    last-inserted ones, whatever their timestamps say (a clock
    step can make a newer record carry an older ts).  It is also
    O(keep), not O(N log N): the tail is taken by walking the
    dict backwards, never sorting the whole index -- a sort here
    would put the per-accept save cost back on the D4 curve
    (measured: sorting 200k digests cost ~0.27s per save).  In
    production a save never has more than a handful of pending
    digests (one per accept), so the 1024 bridge is complete;
    bulk paths (legacy migration, restore) rewrite the sidecar
    whole and have no gap to bridge.  `keep` defaults to
    EXECUTED_TAIL_KEEP read at call time, so tests may
    monkeypatch the constant down."""
    if keep is None:
        keep = EXECUTED_TAIL_KEEP
    if len(executed) <= keep:
        return dict(executed)
    last = list(itertools.islice(reversed(executed), keep))
    last.reverse()
    return {d: executed[d] for d in last}


def _parse_executed_sidecar(raw):
    """Parse sidecar bytes -> (records dict, torn trailing bytes).
    Fixed 40-byte records; a later record wins a duplicate digest
    (a re-record updates the ts).  A trailing partial record is a
    torn append from a crashed save: it carries no complete digest
    and is reported, not trusted."""
    records = {}
    complete = len(raw) - len(raw) % EXECUTED_SIDECAR_RECORD
    for off in range(0, complete, EXECUTED_SIDECAR_RECORD):
        rec = raw[off:off + EXECUTED_SIDECAR_RECORD]
        records[rec[:32].hex()] = int.from_bytes(rec[32:], "big")
    return records, len(raw) - complete


def _executed_summary(executed, sidecar_sha, sidecar_records):
    """The state file's bounded view of the index (v13.26-fixC):
    {"v": 2, "count", "tail", "sidecar_sha", "sidecar_records"}.
    The tail + count + sidecar anchor are all the state file ever
    holds of the index now; the full set lives in the sidecar."""
    return {"v": 2, "count": len(executed),
            "tail": _executed_tail(executed),
            "sidecar_sha": sidecar_sha,
            "sidecar_records": sidecar_records}


def _try_trim_unanchored_sidecar(state_path, summary):
    """Try to heal a sidecar whose damage is confined past the
    state's anchor (v13.27-fix D, round-8 R7-I3).  Returns True
    iff the file was truncated to its anchored prefix.

    The state's MAC vouches for exactly three things about the
    index: the hash of the first `sidecar_records` records, the
    `tail` (newest digests), and the total `count`.  When the
    anchored prefix still hashes correctly AND (anchored prefix
    | tail) already accounts for all `count` digests, every record
    past the anchor is unvouched by definition -- a forged append,
    a duplicate append, or a torn tail -- so truncating the file
    to the anchor drops no dedupe evidence: the tail digests the
    truncation removes re-append on the next save through the
    existing pending bridge.  Anything else refuses (returns
    False) and the caller fails closed as before: an anchor that
    no longer hashes (a record INSIDE the anchor was replaced),
    a prefix the tail cannot complete (anchored records deleted),
    or a sidecar that is not a regular file.  Planting a forged
    record therefore degrades to a self-healing trim, while
    tampering inside the anchor still bricks the phone -- the
    distinction is exactly what the state MAC can prove.
    Never raises: any unexpected failure is a refusal to trim."""
    try:
        path = _executed_sidecar_path(state_path)
        if path is None or not os.path.lexists(path):
            return False
        if not _stat_isreg(os.lstat(path).st_mode):
            return False
        raw = _read_bounded(path, MAX_EXECUTED_SIDECAR_BYTES)
        anchored = summary.get("sidecar_records", 0)
        anchored_sha = summary.get("sidecar_sha")
        if anchored_sha is None \
                or not _is_int(anchored, 0,
                               len(raw) // EXECUTED_SIDECAR_RECORD):
            return False
        if hashlib.sha256(
                raw[:anchored * EXECUTED_SIDECAR_RECORD]).hexdigest() \
                != anchored_sha:
            return False
        prefix, _torn = _parse_executed_sidecar(
            raw[:anchored * EXECUTED_SIDECAR_RECORD])
        recovered = dict(prefix)
        recovered.update(summary.get("tail", {}))
        if len(recovered) != summary.get("count"):
            return False
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
        try:
            os.ftruncate(fd, anchored * EXECUTED_SIDECAR_RECORD)
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir_strict(path)
        return True
    except _EXPECTED_ERRORS:
        return False


def _load_executed_sidecar(state_path, summary):
    """Read + verify the sidecar for a state file.

    `summary` is the state's parsed "executed" dict (new format)
    or None (legacy/absent state).  Returns (records, torn_len,
    hasher, complete_len): the records dict, the trailing torn
    bytes (a crashed append, truncated on the next flush), a
    sha256 object fed with the complete records (the running
    hash from here on), and the complete byte length.

    Verification, new format only: the stored sidecar hash must
    equal the hash of exactly the first `sidecar_records`
    records -- a truncated or substituted sidecar fails closed
    (the count cross-check in _load_state catches forged
    appends: the MACed count cannot grow with them).  A state
    file whose sidecar hash is None (the first save of a fresh
    phone, before any flush) skips the hash check -- there is no
    anchor yet; the next save anchors it.  A missing sidecar
    with a nonzero count is corruption (the dedupe evidence is
    gone) -- except when the count fits in the state's tail,
    which _load_state rebuilds from instead (the tail is the
    complete set then); a missing sidecar with count 0, or any
    legacy state, loads with an empty sidecar and rebuilds it on
    the next save.
    """
    path = _executed_sidecar_path(state_path)
    if path is None or not os.path.lexists(path):
        if summary is not None and summary.get("count"):
            raise ValueError(
                "corrupt executed index: sidecar missing")
        return {}, 0, hashlib.sha256(), 0
    raw = _read_bounded(path, MAX_EXECUTED_SIDECAR_BYTES)
    records, torn = _parse_executed_sidecar(raw)
    complete = len(raw) - torn
    if summary is not None:
        anchored = summary.get("sidecar_records", 0)
        if not _is_int(anchored, 0,
                       complete // EXECUTED_SIDECAR_RECORD):
            raise ValueError(
                "corrupt executed index: sidecar count")
        anchored_sha = summary.get("sidecar_sha")
        if anchored_sha is not None:
            got = hashlib.sha256(
                raw[:anchored * EXECUTED_SIDECAR_RECORD]).hexdigest()
            if got != anchored_sha:
                raise ValueError(
                    "corrupt executed index: sidecar hash mismatch")
    hasher = hashlib.sha256(raw[:complete])
    return records, torn, hasher, complete


def _executed_set_from_state_and_sidecar(state_dict, sidecar_raw):
    """Full executed set for one (state dict, sidecar bytes) pair
    (restore merge): the sidecar records, plus the state's tail
    (new format) or its whole flat dict (legacy format).  A
    malformed "executed" field fails closed -- the merge must
    never silently drop executions."""
    executed_in = state_dict.get("executed", {})
    if not isinstance(executed_in, dict):
        raise ValueError("backup executed index malformed")
    out = {}
    if sidecar_raw is not None:
        recs, _torn = _parse_executed_sidecar(sidecar_raw)
        out.update(recs)
    if isinstance(executed_in, dict) and executed_in.get("v") == 2:
        tail = executed_in.get("tail", {})
        if not isinstance(tail, dict) or not all(
                _is_hex(d, 64) and _is_int(t)
                for d, t in tail.items()):
            raise ValueError("backup executed tail malformed")
        out.update(tail)
    else:
        if not all(_is_hex(d, 64) and _is_int(t)
                   for d, t in executed_in.items()):
            raise ValueError("backup executed index malformed")
        out.update(executed_in)
    return out


def _rebuild_state_with_executed(raw, executed, key):
    """Re-MAC a validated state payload with a merged executed
    index (v13.23-fixB, same L8 pattern as consumed_quotes):
    a restore must never drop an execution that happened on the
    target after the bundle was exported, or the restored phone
    would execute it a second time.  The generation and every
    other field are untouched; only the MAC is recomputed.
    v13.26-fixC (round-6 D4): the state file no longer carries
    the full index -- it carries the bounded summary (tail +
    count + sidecar anchor) for the merged set, and the merged
    sidecar bytes themselves are the restore payload
    "state.executed" (packed by the caller with _pack_executed,
    the same deterministic order used here for the anchor)."""
    parsed = _strict_json(raw)
    packed = _pack_executed(executed)
    parsed["executed"] = _executed_summary(
        executed, hashlib.sha256(packed).hexdigest(),
        len(executed))
    parsed.pop("mac", None)
    body_bytes = canonical(
        parsed, budget_nodes=STATE_CANONICAL_BUDGET)
    parsed["mac"] = hmac.new(
        _subkey(key.priv, "state-mac-v2"),
        b"3mac-state-v2|" + body_bytes,
        hashlib.sha256).hexdigest()
    return canonical(parsed, budget_nodes=STATE_CANONICAL_BUDGET)


def _rebuild_state_with_consumed(raw, consumed, key):
    """Back-compat wrapper: merged consumed_quotes only."""
    return _rebuild_state_with_merged(raw, key, consumed=consumed)


def _read_target_state_for_restore(state_path, key, allow_legacy=False):
    """Read + validate the restore TARGET's surviving state file.

    Returns None when no state file survives (fresh paths /
    reinstall: nothing to anchor against -- documented residual),
    else the parsed dict. Raises ValueError -- LOUD, never a
    silent skip -- when the file exists but cannot be trusted:
    unreadable bytes, bad JSON, bad state MAC, missing/non-int
    generation, or a malformed consumed_quotes / orders /
    orders_customer record. The checks mirror _load_state's
    verdict on the same fields (same MAC domains, same shape
    rules, same order validation with require_quote=False, the
    default the loading phone uses): a state file this helper
    refuses is one _load_state would mark corrupt, so restoring
    over it would silently bless evidence the phone itself
    rejects. (v13.23-fix-D, D-M2.)"""
    if not os.path.lexists(state_path):
        return None
    try:
        raw = _read_bounded(state_path, MAX_STATE_BYTES)
        data = _strict_json(raw)
    except _EXPECTED_ERRORS as exc:
        raise ValueError(
            "backup restore refused: target state unreadable "
            "(%s: %s)" % (type(exc).__name__, exc))
    if not isinstance(data, dict):
        raise ValueError(
            "backup restore refused: target state is not an object")
    mac = data.get("mac")
    body = {k: v for k, v in data.items() if k != "mac"}
    try:
        body_bytes = canonical(
            body, budget_nodes=STATE_CANONICAL_BUDGET)
    except _EXPECTED_ERRORS as exc:
        raise ValueError(
            "backup restore refused: target state unserializable "
            "(%s: %s)" % (type(exc).__name__, exc))
    expect = hmac.new(
        _subkey(key.priv, "state-mac-v2"),
        b"3mac-state-v2|" + body_bytes,
        hashlib.sha256).hexdigest()
    legacy = hmac.new(
        key.priv.to_bytes(32, "big"),
        b"3mac-state-v1|" + body_bytes,
        hashlib.sha256).hexdigest()
    if not _is_hex(mac, 64) or not (
            hmac.compare_digest(mac, expect)
            or (allow_legacy and hmac.compare_digest(mac, legacy))):
        raise ValueError(
            "backup restore refused: target state mac mismatch "
            "(corrupt state or wrong key)")
    if not _is_int(data.get("generation"), 1, 2 ** 53):
        raise ValueError(
            "backup restore refused: target state has no valid "
            "generation")
    consumed = data.get("consumed_quotes", {})
    if not isinstance(consumed, dict) or len(consumed) > MAX_ACCEPTED \
            or not all(_is_hex(q, 32) and _is_int(e)
                       for q, e in consumed.items()):
        raise ValueError(
            "backup restore refused: target state has malformed "
            "consumed_quotes")
    orders = data.get("orders", [])
    if not isinstance(orders, list) or len(orders) > MAX_ACCEPTED:
        raise ValueError(
            "backup restore refused: target state has malformed "
            "orders")
    for order in orders:
        if not isinstance(order, dict) \
                or not _valid_order(order, restaurant_pub=key.pub_b64,
                                    allow_legacy=allow_legacy) \
                or order.get("restaurant") != key.key_id:
            raise ValueError(
                "backup restore refused: target state has a "
                "malformed received order")
    cust = data.get("orders_customer", [])
    if not isinstance(cust, list) or len(cust) > len(orders) \
            or not all(_is_str(c, 0, 128) for c in cust):
        raise ValueError(
            "backup restore refused: target state has malformed "
            "orders_customer")
    return data


def _restore_order_key(order, customer):
    """Dedupe key for merging executed orders (v13.23-fix-D):
    (client_request_id, customer) for crid orders -- the same pair
    the commit-time crid guard compares -- else (canonical order
    body, customer) for crid-less orders."""
    crid = order.get("client_request_id")
    if isinstance(crid, str) and crid:
        return ("crid", crid, customer)
    return ("body", sha256_hex(canonical(order)), customer)


def _trim_merged_orders(orders, customers):
    """Fair retention trim on plain merged lists, same rule as
    Phone._trim_orders_received: evict the oldest order of the
    customer holding the most retained orders (plain FIFO silent
    loss would let one customer's flood evict every legit order).
    Returns (orders, customers), trimmed."""
    orders = list(orders)
    customers = list(customers)
    sizes = [len(canonical(o)) for o in orders]
    while len(orders) > 1 and (
            len(orders) > MAX_ORDERS_RETAINED
            or sum(sizes) > MAX_ORDERS_BYTES):
        while len(customers) < len(orders):
            customers.insert(0, "")
        counts = {}
        for k in customers:
            counts[k] = counts.get(k, 0) + 1
        victim = max(counts, key=lambda k: counts[k])
        for i, k in enumerate(customers):
            if k == victim:
                del orders[i]
                del customers[i]
                del sizes[i]
                break
    return orders, customers


def _retarget_tombstone_hash(raw, key, new_hash):
    """Rewrite the best tombstone slot's state digest to new_hash
    (v13.22-fix-E1, L8 merge): after the restored state is
    rewritten with merged consumed quotes, the tombstone must
    anchor the bytes actually on disk, or the next load's
    rollback arithmetic compares against a stale digest. The
    other slot is left alone, preserving dual-slot crash safety;
    a tombstone with no valid slot is returned unchanged."""
    if raw is None:
        return None
    parsed = _parse_tombstone_raw(raw, key)
    if not parsed or not parsed[1]:
        return raw
    gen, _old, seen, max_seen, outbox = parsed[:5]
    seen_epoch, seen_count, seen_tail = parsed[5:8] \
        if len(parsed) > 7 else (0, 0, "")
    record = "%d %s %d %d %d %d %d %s %s" % (
        gen, new_hash, 1 if seen else 0, max_seen,
        1 if outbox else 0, seen_epoch, seen_count,
        seen_tail or "-",
        _tombstone_mac(key, gen, new_hash, 1 if seen else 0,
                       max_seen, 1 if outbox else 0,
                       seen_epoch, seen_count, seen_tail))
    payload = record.encode().ljust(TOMBSTONE_SLOT_BYTES - 1) + b"\n"
    out = bytearray(raw)
    for idx in range(2):
        start = idx * TOMBSTONE_SLOT_BYTES
        chunk = bytes(out[start:start + TOMBSTONE_SLOT_BYTES])
        if len(chunk) < TOMBSTONE_SLOT_BYTES:
            break
        fields = chunk.strip(
            b"\x00 \t\r\n").decode("utf-8", "replace").split()
        if len(fields) in (6, 9) and fields[0] == str(gen) \
                and fields[1] == parsed[1]:
            out[start:start + TOMBSTONE_SLOT_BYTES] = payload
            return bytes(out)
    return raw


def restore_backup(src_dir, state_path, outbox_path, key,
                   expected_role=None, allow_legacy=False):
    """Restore an export_backup bundle, refusing rollback/wrong key.

    The manifest MAC is verified first (unsigned bundles only
    inside an explicit allow_legacy window); the file set must be
    EXACTLY the set implied by state_path/outbox_path, with
    explicit absent entries deleting stale targets; every payload
    hash, the state internal generation, the state MAC, and the
    tombstone generation/hash/anchors are validated BEFORE any
    target is touched.  Payloads are staged as tmp files in their
    target directories, existing targets snapshotted in memory,
    and a restore journal (state_path + ".restore") makes a
    crash mid-replace fail closed on next load instead of
    trusting a mixed set; any error rolls the snapshot back.
    Replaying a whole old genuine bundle onto a fresh device
    remains undetectable without an external monotonic anchor;
    the current-tombstone check refuses rollback when the target
    lock survives, using the tombstone generation alone (a torn
    tombstone's hint still anchors the newest generation it saw).
    v13.22-fix-E1 (L6): a bundle whose manifest device id differs
    from the target state's device id is refused -- a twin device
    with the same key cannot silently replace another device's
    state. The check needs a surviving target state file: a
    wiped target (fresh paths) is indistinguishable from a
    reinstall and is still allowed, documented residual. (L8):
    the target's consumed quotes are merged into the restored
    state (never dropped by a restore), so a quote consumed on
    the target after the bundle was exported cannot be re-spent
    by restoring the older bundle; the manifest fingerprint
    verifies the bundle's own consumption record first.
    v13.23-fix-D (D-M2): the rollback guard and the merge both
    fail CLOSED now. A surviving target state with no tombstone
    (.lock) beside it, a target state that cannot be read and
    validated (bad bytes / bad MAC / malformed consumed_quotes
    or orders), or a target generation newer than the bundle's
    all refuse the restore LOUDLY, before any target is touched
    -- the old code let a deleted .lock silently drop the guard
    and an unreadable target state silently drop the merge
    (double spend, round 4 H7/H8). Repairing a corrupt target
    state is now an explicit operator act: delete the corrupt
    file first, which also discards its consumption history --
    that loss is then explicit, not silent. The target's
    executed orders are merged too (union, target wins ties),
    so a restore can no longer drop an execution and let its
    client_request_id re-execute. What remains undetectable is
    the fresh-path replay (D-L2): a bundle restored where no
    target state or tombstone survives has no anchor to compare
    against, and no anchor inside this model can detect it.
    v13.23-fix-D (D-M3): a manifest that OMITS the device id
    while the target state carries one is refused (unless
    allow_legacy). But device_id stays an ACCIDENT guard, not a
    security boundary: the manifest MAC key IS the phone key, so
    a deliberate key holder can rewrite the id and re-MAC, and
    restore cannot tell that from a legit bundle. Closing that
    would need a device-identity anchor the key holder does not
    control, which does not exist in this model.
    The phone must be stopped, and restore ENFORCES it: a live
    phone in this process is refused via the live-phone registry,
    a state lock held by another process/thread is refused by a
    non-blocking probe, and the state-file lock is held for the
    whole restore so a concurrent save/restore cannot interleave.
    A phone running in another process cannot be seen from here
    except while it holds the state lock, so stopping it first
    remains the operator's duty; the journal at least stops a
    half-restored phone trusting the result."""
    if not isinstance(key, KeyPair) or not _is_str(src_dir, 1, 4096):
        raise ValueError("bad restore arguments")
    if expected_role is not None and expected_role not in ROLES:
        raise ValueError("bad expected role")
    manifest = _strict_json(_read_bounded(
        os.path.join(src_dir, "manifest.json"),
        MAX_BACKUP_MANIFEST_BYTES))
    _manifest_base = {"version", "peer_id", "role", "created",
                      "generation", "files"}
    _manifest_extra = {"mac", "device_id", "consumed_quotes_fp"}
    if not isinstance(manifest, dict) \
            or not _manifest_base <= set(manifest) <= \
                _manifest_base | _manifest_extra \
            or not _proto_ok(manifest["version"]) \
            or manifest["peer_id"] != key.key_id \
            or manifest["role"] not in ROLES \
            or (expected_role is not None
                and manifest["role"] != expected_role) \
            or not _is_int(manifest["created"], 0,
                           now_s() + CLOCK_SKEW) \
            or not _is_int(manifest["generation"], 0, 2 ** 53) \
            or not isinstance(manifest["files"], dict) \
            or not manifest["files"] \
            or (manifest.get("device_id") is not None
                and not _is_hex(manifest["device_id"], 32)) \
            or (manifest.get("consumed_quotes_fp") is not None
                and not _is_hex(manifest["consumed_quotes_fp"], 64)):
        raise ValueError("bad backup manifest")
    if "mac" in manifest:
        body = {k: v for k, v in manifest.items() if k != "mac"}
        expect = hmac.new(
            _subkey(key.priv, "backup-manifest-v1"),
            b"3mac-backup-manifest-v1|" + canonical(body),
            hashlib.sha256).hexdigest()
        if not _is_hex(manifest["mac"], 64) \
                or not hmac.compare_digest(manifest["mac"], expect):
            raise ValueError("backup manifest mac mismatch")
    elif not allow_legacy:
        raise ValueError("unsigned backup manifest refused")
    targets = {}
    if state_path:
        targets.update({
            "state": (state_path, MAX_STATE_BYTES),
            "state.lock": (state_path + ".lock", 4096),
            "state.seen": (state_path + ".seen",
                           MAX_SEEN_JOURNAL_BYTES),
            # v13.26-fixC (round-6 D4): the executed-index sidecar
            # is a restore target exactly like the state file (see
            # export_backup); without it a restore would drop every
            # execution older than the state's tail.
            "state.executed": (
                _executed_sidecar_path(state_path),
                MAX_EXECUTED_SIDECAR_BYTES)})
    if outbox_path:
        targets.update({
            "outbox": (outbox_path, MAX_OUTBOX_BYTES),
            "outbox.quarantine": (outbox_path + ".quarantine",
                                  MAX_QUARANTINE_BYTES)})
    # v13.26-fixC: bundles exported before the sidecar existed
    # (v13.25 and older) have no "state.executed" entry; they are
    # still restorable -- their whole executed index is in the
    # bundle's state file itself (flat dict), and the merge below
    # rebuilds a sidecar from it.  Any other file-set mismatch is
    # still refused.
    if not targets or (set(manifest["files"]) != set(targets)
                      and set(manifest["files"])
                      != set(targets) - {"state.executed"}):
        raise ValueError("backup file set does not match targets")
    # target aliasing: state/outbox/derived paths must be distinct
    reals = [os.path.realpath(t[0]) for t in targets.values()]
    if len(set(reals)) != len(reals):
        raise ValueError("restore targets alias each other")
    payloads = {}
    for name, meta in manifest["files"].items():
        if meta == {"absent": True}:
            payloads[name] = None
            continue
        if not isinstance(meta, dict) or set(meta) != {"sha256", "size"} \
                or not _is_hex(meta["sha256"], 64) \
                or not _is_int(meta["size"], 0, targets[name][1]):
            raise ValueError("bad backup manifest entry")
        raw = _read_bounded(os.path.join(src_dir, name),
                            targets[name][1])
        if len(raw) != meta["size"] \
                or sha256_hex(raw) != meta["sha256"]:
            raise ValueError("backup file hash mismatch: " + name)
        payloads[name] = raw
    # v13.26-fixC (round-6 D4): a pre-sidecar bundle has no
    # "state.executed" entry at all; the merge/apply code below
    # addresses it by name, so give it an explicit None (absent)
    # now instead of a KeyError at staging time.  (A no-state
    # bundle keeps None here: restoring it over a fresh target
    # has no sidecar to write, and over a live target it is
    # refused earlier by the generation guard.)
    if "state.executed" in targets:
        payloads.setdefault("state.executed", None)
    if payloads.get("state") is not None:
        parsed = _strict_json(payloads["state"])
        if not isinstance(parsed, dict) \
                or parsed.get("generation") != manifest["generation"] \
                or manifest["generation"] < 1:
            raise ValueError("backup state generation mismatch")
        mac = parsed.pop("mac", None)
        expect = hmac.new(
            _subkey(key.priv, "state-mac-v2"),
            b"3mac-state-v2|" + canonical(
                parsed, budget_nodes=STATE_CANONICAL_BUDGET),
            hashlib.sha256).hexdigest()
        if not _is_hex(mac, 64) \
                or not hmac.compare_digest(mac, expect):
            raise ValueError("backup state mac mismatch")
        # v13.22-fix-E1 (L8): the manifest fingerprint must match
        # the bundle state's own consumption record -- a bundle
        # whose state was edited after export (or whose manifest
        # was re-MACed over a different state) is refused here,
        # before the merge below can bless it.
        if manifest.get("consumed_quotes_fp") is not None:
            consumed = parsed.get("consumed_quotes", {})
            if not isinstance(consumed, dict) or sha256_hex(
                    canonical(consumed)) != \
                    manifest["consumed_quotes_fp"]:
                raise ValueError("backup consumed quotes fingerprint "
                                 "mismatch")
        if payloads.get("state.lock") is None:
            raise ValueError("incomplete backup: state w/o tombstone")
        # candidate9 (attacks L5/L6): a bundle whose state
        # anchors an executed sidecar / confirmed outbox it
        # does not carry restores a corrupt phone -- refuse
        # before any target is touched.  Legacy flat-dict
        # executed (pre-sidecar bundles) is exempt.
        _bexec = parsed.get("executed")
        if isinstance(_bexec, dict) and _bexec.get("v") == 2 \
                and payloads.get("state.executed") is None \
                and ((_is_int(_bexec.get("count"))
                      and _bexec["count"] > len(
                          _bexec.get("tail") or {}))
                     or (_is_int(_bexec.get("sidecar_records"))
                         and _bexec["sidecar_records"] > 0)):
            raise ValueError(
                "incomplete backup: executed sidecar anchored "
                "but missing")
        _bconf = parsed.get("confirmed")
        if isinstance(_bconf, dict) and _bconf \
                and "outbox" in targets \
                and payloads.get("outbox") is None:
            raise ValueError(
                "incomplete backup: outbox anchored by "
                "confirmed markers but missing")
    elif manifest["generation"] != 0:
        raise ValueError("backup generation without state")
    if payloads.get("state.lock") is not None:
        tombstone = _parse_tombstone_raw(
            payloads["state.lock"], key, allow_legacy=allow_legacy)
        if tombstone and tombstone[1]:
            if tombstone[0] > manifest["generation"]:
                raise ValueError("backup tombstone newer than state")
            if tombstone[0] == manifest["generation"] \
                    and payloads.get("state") is not None \
                    and tombstone[1] != sha256_hex(payloads["state"]):
                raise ValueError("backup state/tombstone hash mismatch")
            if tombstone[2] and payloads.get("state.seen") is None:
                raise ValueError("incomplete backup: journal anchored "
                                 "but missing")
            if tombstone[4] and payloads.get("outbox") is None \
                    and "outbox" in targets:
                raise ValueError("incomplete backup: outbox anchored "
                                 "but missing")
    # v13.23-fix-D (D-M2): fail-closed rollback anchor, BEFORE any
    # target is touched and BEFORE the device check below (which
    # reads the same validated parse instead of a silent
    # try/except). A surviving target state file must have its
    # tombstone (.lock) beside it -- deleting the .lock used to
    # silently drop the guard (H7) -- and must read + validate
    # (MAC, generation, consumed_quotes, orders): an unreadable
    # target state used to silently drop the merge (H8, double
    # spend). The target generation itself is a second anchor: a
    # target newer than the bundle is a rollback even when the
    # tombstone is empty or torn. No state file at all (fresh
    # paths / reinstall) has no anchor and is still allowed --
    # documented residual (D-L2).
    target_state = None
    if state_path and os.path.lexists(state_path):
        if not os.path.lexists(state_path + ".lock"):
            raise ValueError(
                "backup restore refused: target tombstone missing "
                "(rollback guard unavailable -- refusing to restore "
                "over a state file with no .lock beside it)")
        target_state = _read_target_state_for_restore(
            state_path, key, allow_legacy=allow_legacy)
        if target_state["generation"] > manifest["generation"]:
            raise ValueError(
                "backup rollback refused: target generation is newer")
    # v13.22-fix-E1 (L6): sideways restore refusal. The bundle's
    # device id must match the id in the target's surviving state
    # file: the same key on a twin device has a different id, so
    # restoring twin B's bundle over twin A's paths is refused
    # before any target is touched. A bundle or target without an
    # id (pre-fix), or a target with no state file at all (fresh
    # paths / reinstall), cannot be distinguished this way and is
    # allowed -- documented residual, not a silent pass.
    # v13.23-fix-D (D-M3, attack 2): a manifest that OMITS the
    # device id while the target state carries one is refused
    # too (unless allow_legacy, the explicit migration window):
    # omitting the field used to skip this check entirely.
    # Attack 1 (rewriting the id + re-MACing with the same key)
    # still passes by design -- see the docstring: device_id is
    # an accident guard, not a boundary against a key holder.
    bundle_device = manifest.get("device_id")
    if bundle_device is not None and payloads.get("state") is not None \
            and target_state is not None:
        target_device = target_state.get("device_id")
        if isinstance(target_device, str) \
                and target_device != bundle_device:
            raise ValueError("backup device mismatch: bundle belongs "
                             "to another device/path lineage")
    elif bundle_device is None and payloads.get("state") is not None \
            and target_state is not None \
            and isinstance(target_state.get("device_id"), str) \
            and not allow_legacy:
        raise ValueError(
            "backup device id missing: bundle manifest omits the "
            "device id the target state carries")
    # Live-phone / concurrent-holder refusal BEFORE any target is
    # touched: a running phone's next refresh would replace its
    # memory with the restored bytes (accept evidence lost, same
    # nonce accepted twice), and replacing .lock swaps its inode,
    # so a running instance's flock cannot be honoured -- refuse
    # instead of restoring over it.
    _refuse_if_live_phone(state_path, outbox_path)
    if state_path:
        _refuse_if_state_locked(state_path)
    # --- transactional apply: stage, snapshot, journal, replace ---
    order = [n for n in ("state.lock", "state.seen", "state",
                         "state.executed", "outbox",
                         "outbox.quarantine")
             if n in targets]
    snapshot = {}
    for name in order:
        target = targets[name][0]
        snapshot[name] = _read_bounded(target, targets[name][1]) \
            if os.path.lexists(target) else None
    staged = {}
    journal = state_path + ".restore" if state_path else None
    lock_path = state_path + ".lock" if state_path else None
    lock_preexisted = bool(lock_path and os.path.lexists(lock_path))
    lock_ctx = _file_lock(lock_path, os.O_RDWR) if lock_path \
        else contextlib.nullcontext()
    with lock_ctx:
        try:
            # Re-check under the lock: a phone may have started, or
            # a save may have advanced the generation, since the
            # pre-lock checks above.
            _refuse_if_live_phone(state_path, outbox_path)
            if lock_path and os.path.lexists(lock_path):
                current = _parse_tombstone_raw(
                    _read_bounded(lock_path, 4096), key,
                    allow_legacy=allow_legacy)
                # Generation hint alone refuses: a torn tombstone
                # (current[1] empty) still anchors the newest
                # generation it saw; ignoring it let a rollback
                # slip past.
                # v13.26-fix (B-I3): name the real cause when the
                # refusal comes from the CLOSED sentinel (2**53)
                # of an unreadable/conflicting tombstone, not from
                # a genuinely newer generation: with equal
                # generations (bundle exported after the accept) a
                # garbage .lock used to refuse with "target
                # generation is newer", which is false -- no
                # generation is newer; the rollback guard itself is
                # unreadable and therefore closed.  A readable hint
                # above the bundle generation still reports
                # "target generation is newer" below.
                if current and current[0] == 2 ** 53 \
                        and current[1] == "" and current[2] is True:
                    raise ValueError("backup rollback refused: target "
                                     "tombstone unreadable (rollback "
                                     "guard closed -- refusing to "
                                     "restore over an unreadable "
                                     ".lock)")
                if current and current[0] > manifest["generation"]:
                    raise ValueError("backup rollback refused: target "
                                     "generation is newer")
            # v13.23-fix-D (D-M2): re-validate the target state
            # under the lock -- it may have changed since the
            # pre-lock check -- and refuse LOUDLY on any problem.
            # A target that existed at the pre-lock check but is
            # gone now is a refusal too, not a silent no-merge:
            # the merge never silently skips again.
            target_now = None
            if state_path and os.path.lexists(state_path):
                target_now = _read_target_state_for_restore(
                    state_path, key, allow_legacy=allow_legacy)
                if target_now["generation"] > manifest["generation"]:
                    raise ValueError(
                        "backup rollback refused: target generation "
                        "is newer")
            elif target_state is not None:
                raise ValueError(
                    "backup restore refused: target state vanished "
                    "during restore")
            # v13.22-fix-E1 (L8) + v13.23-fix-D (D-M2 margin): merge
            # the target's consumed quotes AND its executed orders
            # into the bundle state BEFORE staging, under the lock,
            # so a restore can never drop a consumption or an
            # execution that happened on the target after the bundle
            # was exported. The consumed merge is a union (target
            # wins ties by later expiry); entries past their
            # retention window are dropped and the union is capped,
            # so the merged state still loads. The orders merge is
            # a union keyed by (client_request_id, customer) -- or
            # (order body, customer) for crid-less orders -- with
            # target winning ties, fair-trimmed like
            # _trim_orders_received; without it the crid guard
            # (which scans orders_received) would re-execute an old
            # crid order after the restore. The executed-index
            # merge (v13.23-fixB) is a union the same way, later
            # ts wins ties, newest-first cap. The tombstone slot is
            # retargeted to the rewritten state's hash.
            merged_consumed = None
            merged_executed = None
            merged_orders = None
            merged_customers = None
            if payloads.get("state") is not None \
                    and target_now is not None:
                target_consumed = target_now.get("consumed_quotes", {})
                bundle_parsed = _strict_json(payloads["state"])
                bundle_consumed = bundle_parsed.get(
                    "consumed_quotes", {})
                if not isinstance(bundle_consumed, dict):
                    raise ValueError(
                        "backup restore refused: bundle state has "
                        "malformed consumed_quotes")
                merged = dict(bundle_consumed)
                for q, e in target_consumed.items():
                    merged[q] = max(merged.get(q, 0), e)
                merged = {
                    q: e for q, e in merged.items()
                    if e + COMMIT_MAX_AGE + CLOCK_SKEW
                    >= now_s()}
                if len(merged) > MAX_ACCEPTED:
                    merged = dict(sorted(
                        merged.items(),
                        key=lambda kv: kv[1],
                        reverse=True)[:MAX_ACCEPTED])
                if merged != bundle_consumed:
                    merged_consumed = merged
                # v13.23-fixB: merge the target's executed index
                # the same way (union, later ts wins ties); the
                # target read above is already validated, so this
                # merge can no longer silently skip on an unreadable
                # target.
                # v13.26-fixC (round-6 D4): the index no longer
                # lives in the state file, so the merge reads BOTH
                # the state (tail / legacy flat dict) AND the
                # sidecar, for the bundle and for the target, and
                # the merged set is written back as BOTH the
                # state's bounded summary (via
                # _rebuild_state_with_executed) AND the
                # "state.executed" sidecar payload -- never as a
                # full dict in the state file again (that was the
                # D4 brick, re-entered through restore).  There is
                # no cap on the merged set any more: the old
                # newest-first 1M cap would silently drop the
                # oldest executions and re-open exactly the
                # re-execution the merge exists to close.
                # A bundle sidecar that is absent (a pre-sidecar
                # bundle) contributes only its state's index; a
                # bundle sidecar that is present but torn parses
                # leniently (complete records only -- the manifest
                # hash still covers the raw bytes as exported).
                bundle_executed = _executed_set_from_state_and_sidecar(
                    bundle_parsed, payloads.get("state.executed"))
                # The target side is NOT manifest-bound (unlike the
                # bundle's sidecar, whose bytes the manifest MAC
                # covers), so it is read through the same verified
                # loader the phone itself uses: a truncated or
                # substituted target sidecar refuses the restore
                # LOUDLY instead of being laundered into the
                # merged set.  A legacy target state contributes
                # only its (complete, MACed) flat dict -- a
                # sidecar beside it is foreign and ignored, same
                # as at load.
                target_executed = {}
                if target_now is not None:
                    _tex = target_now.get("executed", {})
                    if not isinstance(_tex, dict):
                        raise ValueError(
                            "backup restore refused: target state "
                            "has malformed executed index")
                    if _tex.get("v") == 2:
                        _trecs, _tt, _th, _tc = \
                            _load_executed_sidecar(state_path, _tex)
                        _ttail = _tex.get("tail", {})
                        if not isinstance(_ttail, dict) or not all(
                                _is_hex(d, 64) and _is_int(t)
                                for d, t in _ttail.items()):
                            raise ValueError(
                                "backup restore refused: target "
                                "state has malformed executed tail")
                        target_executed = dict(_trecs)
                        target_executed.update(_ttail)
                    else:
                        if not all(_is_hex(d, 64) and _is_int(t)
                                   for d, t in _tex.items()):
                            raise ValueError(
                                "backup restore refused: target "
                                "state has malformed executed index")
                        target_executed = dict(_tex)
                merged = dict(bundle_executed)
                for d, t in target_executed.items():
                    merged[d] = max(merged.get(d, 0), t)
                if merged != bundle_executed:
                    merged_executed = merged
                # Orders merge. The bundle's orders are validated
                # like the target's: a MAC-valid bundle state whose
                # orders would not load must not be persisted by a
                # restore (it would brick the restored state).
                bundle_orders = bundle_parsed.get("orders", [])
                if not isinstance(bundle_orders, list) \
                        or len(bundle_orders) > MAX_ACCEPTED:
                    raise ValueError(
                        "backup restore refused: bundle state has "
                        "malformed orders")
                for bord in bundle_orders:
                    if not isinstance(bord, dict) \
                            or not _valid_order(
                                bord, restaurant_pub=key.pub_b64,
                                allow_legacy=allow_legacy) \
                            or bord.get("restaurant") != key.key_id:
                        raise ValueError(
                            "backup restore refused: bundle state has "
                            "a malformed received order")
                bundle_cust = bundle_parsed.get("orders_customer", [])
                if not isinstance(bundle_cust, list) \
                        or len(bundle_cust) > len(bundle_orders) \
                        or not all(_is_str(c, 0, 128)
                                   for c in bundle_cust):
                    raise ValueError(
                        "backup restore refused: bundle state has "
                        "malformed orders_customer")
                target_orders = target_now.get("orders", [])
                target_cust = target_now.get("orders_customer", [])
                bundle_cust = ([""] * (len(bundle_orders)
                                       - len(bundle_cust))
                               + list(bundle_cust))
                target_cust = ([""] * (len(target_orders)
                                       - len(target_cust))
                               + list(target_cust))
                union_orders = list(bundle_orders)
                union_cust = list(bundle_cust)
                index = {}
                for i, (bord, bcust) in enumerate(
                        zip(union_orders, union_cust)):
                    index[_restore_order_key(bord, bcust)] = i
                for tord, tcust in zip(target_orders, target_cust):
                    k = _restore_order_key(tord, tcust)
                    if k in index:
                        union_orders[index[k]] = tord
                        union_cust[index[k]] = tcust
                    else:
                        index[k] = len(union_orders)
                        union_orders.append(tord)
                        union_cust.append(tcust)
                union_orders, union_cust = _trim_merged_orders(
                    union_orders, union_cust)
                if union_orders != bundle_orders \
                        or union_cust != bundle_cust:
                    merged_orders = union_orders
                    merged_customers = union_cust
            # v13.26-fixC (round-6 D4): the restored phone must end
            # up with a sidecar for exactly the restored executed
            # set, in every path that restores a state file: the
            # merged set when a target merge ran; the bundle's own
            # sidecar bytes when the bundle already carried one
            # and nothing merged; a sidecar rebuilt from the
            # bundle state's own index for a pre-sidecar bundle
            # on a fresh target (no merge ran).  Without this the
            # apply loop below would delete the target's sidecar
            # (payload None) or KeyError on the missing entry --
            # either way the restored phone would keep only a
            # tail-only index and re-execute old orders.
            if payloads.get("state") is not None \
                    and "state.executed" in targets:
                if merged_executed is not None:
                    payloads["state.executed"] = _pack_executed(
                        merged_executed)
                elif payloads.get("state.executed") is None:
                    # No sidecar payload: either a pre-sidecar
                    # bundle (no entry at all, setdefault None
                    # above) or a new bundle whose sidecar was
                    # absent (no executions yet).  Either way
                    # rebuild it from the bundle state's own
                    # index -- an empty set packs to empty bytes.
                    _bp = _strict_json(payloads["state"])
                    payloads["state.executed"] = _pack_executed(
                        _executed_set_from_state_and_sidecar(_bp, None))
            if merged_consumed is not None or merged_executed is not None \
                    or merged_orders is not None:
                if merged_consumed is not None:
                    payloads["state"] = _rebuild_state_with_consumed(
                        payloads["state"], merged_consumed, key)
                if merged_executed is not None:
                    payloads["state"] = _rebuild_state_with_executed(
                        payloads["state"], merged_executed, key)
                if merged_orders is not None:
                    payloads["state"] = _rebuild_state_with_merged(
                        payloads["state"], key,
                        orders=merged_orders,
                        orders_customer=merged_customers)
                if payloads.get("state.lock") is not None:
                    payloads["state.lock"] = _retarget_tombstone_hash(
                        payloads["state.lock"], key,
                        sha256_hex(payloads["state"]))
            try:
                for name in order:
                    raw = payloads[name]
                    if raw is None:
                        continue
                    target = targets[name][0]
                    _ensure_private_parent(target)
                    tmp = target + ".tmp." + str(os.getpid()) + "." \
                        + secrets.token_hex(4)
                    with os.fdopen(_open_private(
                            tmp, os.O_WRONLY | os.O_EXCL), "wb") as fh:
                        fh.write(raw)
                        fh.flush()
                        os.fsync(fh.fileno())
                    staged[name] = tmp
                if journal:
                    _ensure_private_parent(journal)
                    with os.fdopen(_open_private(
                            journal, os.O_WRONLY | os.O_CREAT
                            | os.O_TRUNC), "wb") as fh:
                        fh.write(canonical(
                            {"generation": manifest["generation"],
                             "files": {n: (sha256_hex(payloads[n])
                                           if payloads[n] is not None
                                           else None) for n in order}})
                            + b"\n")
                        fh.flush()
                        os.fsync(fh.fileno())
                    _fsync_dir_strict(journal)
                for name in order:
                    target = targets[name][0]
                    if payloads[name] is None:
                        if os.path.lexists(target):
                            os.unlink(target)
                    else:
                        os.replace(staged.pop(name), target)
                    _fsync_dir_strict(target)
                if journal and os.path.lexists(journal):
                    os.unlink(journal)
                    _fsync_dir_strict(journal)
            except BaseException:
                # roll the snapshot back; journal stays if rollback itself
                # fails, so next load fails closed on the mixed set
                rolled = True
                for name in order:
                    target = targets[name][0]
                    try:
                        if snapshot[name] is None:
                            if os.path.lexists(target):
                                os.unlink(target)
                        else:
                            tmp = target + ".tmp." + str(os.getpid()) + "." \
                                + secrets.token_hex(4)
                            with os.fdopen(_open_private(
                                    tmp, os.O_WRONLY | os.O_EXCL), "wb") as fh:
                                fh.write(snapshot[name])
                                fh.flush()
                                os.fsync(fh.fileno())
                            os.replace(tmp, target)
                        _fsync_dir_strict(target)
                    except BaseException:
                        rolled = False
                if rolled and journal and os.path.lexists(journal):
                    try:
                        os.unlink(journal)
                        _fsync_dir_strict(journal)
                    except BaseException:
                        pass
                raise
            finally:
                for tmp in staged.values():
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
        except BaseException:
            if lock_path and not lock_preexisted:
                # _file_lock created an empty tombstone file as a
                # side effect; a failed restore must not leave it
                # behind to confuse the next load.
                try:
                    if os.path.lexists(lock_path) \
                            and os.path.getsize(lock_path) == 0:
                        os.unlink(lock_path)
                except OSError:
                    pass
            raise
    if merged_consumed is not None \
            or merged_executed is not None \
            or merged_orders is not None \
            or (payloads.get("state.executed") is not None
                and "state.executed" not in manifest["files"]):
        # The returned manifest describes what was actually
        # restored, not just the bundle bytes: the merged state's
        # hash/size (and the retargeted tombstone's) differ from
        # the bundle's own manifest entries.
        manifest["files"]["state"] = {
            "sha256": sha256_hex(payloads["state"]),
            "size": len(payloads["state"])}
        if payloads.get("state.lock") is not None:
            manifest["files"]["state.lock"] = {
                "sha256": sha256_hex(payloads["state.lock"]),
                "size": len(payloads["state.lock"])}
        if payloads.get("state.executed") is not None:
            manifest["files"]["state.executed"] = {
                "sha256": sha256_hex(payloads["state.executed"]),
                "size": len(payloads["state.executed"])}
        if merged_consumed is not None:
            manifest["consumed_quotes_fp"] = sha256_hex(
                canonical(merged_consumed))
    return manifest

# candidate6 (attack G1): cross-script confusables folded in the
# item-name comparison key only (the displayed name is kept):
# Persian/Urdu keyboard spellings of Arabic letters, and the
# Cyrillic/Greek lookalikes of Latin letters.  One visible name,
# one price, whichever script produced it.
_NAME_CONFUSABLES = {
    "\u06a9": "\u0643", "\u06cc": "\u064a", "\u06be": "\u0647",
    "\u06c3": "\u0629", "\u06c1": "\u0647", "\u0679": "\u0637",
    "\u0688": "\u062f", "\u0691": "\u0631", "\u06ba": "\u0646",
    "\u06d2": "\u064a", "\u06d3": "\u064a", "\u067e": "\u0628",
    "\u0686": "\u062c", "\u0698": "\u0632", "\u06af": "\u0643",
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0410": "A",
    "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0425": "X",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03bd": "v", "\u03ba": "k", "\u03b9": "i", "\u03c7": "x",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
    "\u0396": "Z",
    # candidate8 (attack K03): lunate sigma, latin alpha,
    # Coptic/Armenian lookalikes, dotless i, script g.
    "\u03f2": "c", "\u03c2": "c", "\u03c3": "o", "\u0251": "a", "\u2c9f": "o",
    "\u0585": "o", "\u0131": "i", "\u0261": "g",
    "\u2c81": "a", "\u2c83": "b", "\u2c85": "e",
    "\u2c8b": "k", "\u2c8d": "m", "\u2c8f": "n",
    "\u2ca3": "p", "\u2ca5": "c", "\u2ca7": "t",
    # candidate10 (attack M05): Cherokee homoglyphs of Latin
    # capitals (\u13df\u13aa\u13e6\u13ac renders CAKE,
    # \u13a0\u13e2\u13e2\u13de\u13ac renders APPLE).
    "\u13a0": "A", "\u13aa": "A", "\u13ac": "E",
    "\u13bb": "H", "\u13be": "O", "\u13c0": "G",
    "\u13c3": "Z", "\u13da": "S", "\u13de": "L",
    "\u13df": "C", "\u13e2": "P", "\u13e6": "K",
    "\u13d4": "T", "\u13d9": "V", "\u13b7": "M",
    "\u13a1": "R", "\u13ef": "W", "\u13b3": "W",
    # candidate11-r1 (attacks N04/N05): Latin ligature/
    # stroke letters with no NFKD decomposition (\u0153/\u00e6/
    # \u0142/\u00f8 read oe/ae/l/o) and Arabic-script letter
    # variants (\u06a4/\u06a2/\u06a7 read \u0641/\u0641/\u0642, as
    # \u067e/\u0686 already folded to \u0628/\u062c).
    "\u0153": "oe", "\u0152": "Oe", "\u00e6": "ae",
    "\u00c6": "Ae", "\u0142": "l", "\u0141": "L",
    "\u00f8": "o", "\u00d8": "O", "\u0111": "d",
    "\u0110": "D", "\u00f0": "d", "\u00d0": "D",
    "\u00fe": "th", "\u00de": "Th",
    "\u06a2": "\u0641", "\u06a3": "\u0641",
    "\u06a4": "\u0641", "\u06a5": "\u0641",
    "\u06a6": "\u0642", "\u06a7": "\u0642",
    "\u2ca9": "y", "\u2cab": "x", "\u0561": "a",
    "\u0565": "e", "\u0578": "n", "\u057d": "u",
    "\u057f": "t", "\u0581": "g", "\u04d5": "a",
    "\u0454": "e", "\u0457": "i", "\u0501": "d",
    # candidate12-r1 (attack P09): Kurdish Arabic-script
    # letters read as their Arabic counterparts
    # (\u06d5/\u06c6/\u0695/\u06b5 = \u0647/\u0648/\u0631/\u0644),
    # and Latin small capitals read as the capitals they
    # render (\u1d04\u1d00\u1d0b\u1d07 = CAKE).
    "\u06d5": "\u0647", "\u06c6": "\u0648",
    "\u0695": "\u0631", "\u06b5": "\u0644",
    "\u06ce": "\u064a", "\u06c7": "\u0648",
    "\u06c8": "\u0648", "\u06cb": "\u0648",
    "\u06d0": "\u064a", "\u06d1": "\u064a",
    "\u1d00": "A", "\u0299": "B", "\u1d03": "B",
    "\u1d04": "C", "\u1d05": "D", "\u1d07": "E",
    "\ua730": "F", "\u0262": "G", "\u029c": "H",
    "\u026a": "I", "\u1d0a": "J", "\u1d0b": "K",
    "\u029f": "L", "\u1d0d": "M", "\u0274": "N",
    "\u1d0f": "O", "\u1d18": "P", "\ua7af": "Q",
    "\u0280": "R", "\ua731": "S", "\u1d1b": "T",
    "\u1d1c": "U", "\u1d20": "V", "\u1d21": "W",
    "\u028f": "Y", "\u1d22": "Z",
}


_ITEM_NUM_WORDS = {
    "\u0635\u0641\u0631": Fraction(0),
    "\u0648\u0627\u062d\u062f": Fraction(1),
    "\u0648\u0627\u062d\u062f\u0647": Fraction(1),
    "\u0627\u062b\u0646\u064a\u0646": Fraction(2),
    "\u0627\u062b\u0646\u0627\u0646": Fraction(2),
    "\u0627\u062a\u0646\u064a\u0646": Fraction(2),
    "\u062b\u0644\u0627\u062b\u0647": Fraction(3),
    "\u062b\u0644\u0627\u062b": Fraction(3),
    "\u0627\u0631\u0628\u0639\u0647": Fraction(4),
    "\u0627\u0631\u0628\u0639": Fraction(4),
    "\u062e\u0645\u0633\u0647": Fraction(5),
    "\u062e\u0645\u0633": Fraction(5),
    "\u0633\u062a\u0647": Fraction(6),
    "\u0633\u062a": Fraction(6),
    "\u0633\u0628\u0639\u0647": Fraction(7),
    "\u0633\u0628\u0639": Fraction(7),
    "\u062b\u0645\u0627\u0646\u064a\u0647": Fraction(8),
    "\u062b\u0645\u0627\u0646\u064a": Fraction(8),
    "\u062a\u0633\u0639\u0647": Fraction(9),
    "\u062a\u0633\u0639": Fraction(9),
    "\u0639\u0634\u0631\u0647": Fraction(10),
    "\u0639\u0634\u0631": Fraction(10),
    "\u0646\u0635\u0641": Fraction(1, 2),
    "\u0646\u0635": Fraction(1, 2),
    "\u0631\u0628\u0639": Fraction(1, 4),
    "\u062b\u0644\u062b": Fraction(1, 3),
    "\u0633\u062f\u0633": Fraction(1, 6),
    "\u062b\u0645\u0646": Fraction(1, 8),
    # candidate12-r1 (attacks P02/P03): Arabic tens,
    # hundreds and thousands and English number words are
    # quantities like the 0-10 words above -- \u0639\u0634\u0631\u064a\u0646/
    # \u0645\u0627\u0626\u0647/\u0627\u0644\u0641 = 20/100/1000, one/two/half =
    # 1/2/0.5.  Keys are post-fold forms (\u0645\u0627\u0626\u0647 folds
    # to \u0645\u0627\u0621\u0647, \u0623\u0644\u0641 to \u0627\u0644\u0641).  Egyptian teen
    # spellings included; \u062d\u062f\u0627\u0634\u0631 = 11.
    "\u0639\u0634\u0631\u064a\u0646": Fraction(20),
    "\u0639\u0634\u0631\u0648\u0646": Fraction(20),
    "\u062b\u0644\u0627\u062b\u064a\u0646": Fraction(30),
    "\u062b\u0644\u0627\u062b\u0648\u0646": Fraction(30),
    "\u0627\u0631\u0628\u0639\u064a\u0646": Fraction(40),
    "\u0627\u0631\u0628\u0639\u0648\u0646": Fraction(40),
    "\u062e\u0645\u0633\u064a\u0646": Fraction(50),
    "\u062e\u0645\u0633\u0648\u0646": Fraction(50),
    "\u0633\u062a\u064a\u0646": Fraction(60),
    "\u0633\u062a\u0648\u0646": Fraction(60),
    "\u0633\u0628\u0639\u064a\u0646": Fraction(70),
    "\u0633\u0628\u0639\u0648\u0646": Fraction(70),
    "\u062b\u0645\u0627\u0646\u064a\u0646": Fraction(80),
    "\u062b\u0645\u0627\u0646\u0648\u0646": Fraction(80),
    "\u062a\u0633\u0639\u064a\u0646": Fraction(90),
    "\u062a\u0633\u0639\u0648\u0646": Fraction(90),
    "\u062d\u062f\u0627\u0634\u0631": Fraction(11),
    "\u0627\u062a\u0646\u0627\u0634\u0631": Fraction(12),
    "\u062a\u0644\u062a\u0627\u0634\u0631": Fraction(13),
    "\u0627\u0631\u0628\u0639\u062a\u0627\u0634\u0631": Fraction(14),
    "\u062e\u0645\u0633\u062a\u0627\u0634\u0631": Fraction(15),
    "\u0633\u062a\u0627\u0634\u0631": Fraction(16),
    "\u0633\u0628\u0639\u062a\u0627\u0634\u0631": Fraction(17),
    "\u062a\u0645\u0646\u062a\u0627\u0634\u0631": Fraction(18),
    "\u062a\u0633\u0639\u062a\u0627\u0634\u0631": Fraction(19),
    "\u0645\u0627\u0621\u0647": Fraction(100),
    "\u0645\u0621\u062a\u064a\u0646": Fraction(200),
    "\u0645\u0627\u0621\u062a\u064a\u0646": Fraction(200),
    "\u0645\u064a\u062a\u064a\u0646": Fraction(200),
    "\u062b\u0644\u0627\u062b\u0645\u0627\u0621\u0647": Fraction(300),
    "\u0627\u0631\u0628\u0639\u0645\u0627\u0621\u0647": Fraction(400),
    "\u062e\u0645\u0633\u0645\u0627\u0621\u0647": Fraction(500),
    "\u0633\u062a\u0645\u0627\u0621\u0647": Fraction(600),
    "\u0633\u0628\u0639\u0645\u0627\u0621\u0647": Fraction(700),
    "\u062b\u0645\u0627\u0646\u0645\u0627\u0621\u0647": Fraction(800),
    "\u062a\u0633\u0639\u0645\u0627\u0621\u0647": Fraction(900),
    "\u0627\u0644\u0641": Fraction(1000),
    "\u0627\u0644\u0641\u064a\u0646": Fraction(2000),
    "\u0627\u0644\u0627\u0641": Fraction(1000),
    "\u0645\u0644\u064a\u0648\u0646": Fraction(1000000),
    "\u0645\u0644\u064a\u0648\u0646\u064a\u0646": Fraction(2000000),
    "\u0645\u0644\u064a\u0627\u0631": Fraction(1000000000),
    "zero": Fraction(0), "one": Fraction(1),
    "two": Fraction(2), "three": Fraction(3),
    "four": Fraction(4), "five": Fraction(5),
    "six": Fraction(6), "seven": Fraction(7),
    "eight": Fraction(8), "nine": Fraction(9),
    "ten": Fraction(10), "eleven": Fraction(11),
    "twelve": Fraction(12), "thirteen": Fraction(13),
    "fourteen": Fraction(14), "fifteen": Fraction(15),
    "sixteen": Fraction(16), "seventeen": Fraction(17),
    "eighteen": Fraction(18), "nineteen": Fraction(19),
    "twenty": Fraction(20), "thirty": Fraction(30),
    "forty": Fraction(40), "fifty": Fraction(50),
    "sixty": Fraction(60), "seventy": Fraction(70),
    "eighty": Fraction(80), "ninety": Fraction(90),
    "hundred": Fraction(100), "thousand": Fraction(1000),
    "million": Fraction(1000000),
    "billion": Fraction(1000000000),
    "half": Fraction(1, 2), "quarter": Fraction(1, 4),
    # candidate13 (attacks Q01/Q02): ordinal words are
    # quantities (الأول/الثاني/الثالث = 1/2/3, first/second/
    # third likewise) and Egyptian fraction spellings
    # تلت/تمن read ثلث/ثمن (1/3, 1/8).
    "الأول": Fraction(1), "الثاني": Fraction(2),
    "الثالث": Fraction(3), "الرابع": Fraction(4),
    "الخامس": Fraction(5), "السادس": Fraction(6),
    "السابع": Fraction(7), "الثامن": Fraction(8),
    "التاسع": Fraction(9), "العاشر": Fraction(10),
    "اول": Fraction(1), "ثاني": Fraction(2),
    "ثالث": Fraction(3), "رابع": Fraction(4),
    "خامس": Fraction(5), "سادس": Fraction(6),
    "سابع": Fraction(7), "ثامن": Fraction(8),
    "تاسع": Fraction(9), "عاشر": Fraction(10),
    "first": Fraction(1), "second": Fraction(2),
    "third": Fraction(3), "fourth": Fraction(4),
    "fifth": Fraction(5), "sixth": Fraction(6),
    "seventh": Fraction(7), "eighth": Fraction(8),
    "ninth": Fraction(9), "tenth": Fraction(10),
    "تلت": Fraction(1, 3), "تمن": Fraction(1, 8),
    # candidate17 (attack V08): dual fractions
    # (تلتين = 2/3, ربعين = 1/2); خمسين stays 50
    # here -- its dual-fraction reading is contextual
    # in _item_name_key (كيك خمسين = 2/5, خمسين قطعه
    # = 50).
    "تلتين": Fraction(2, 3), "ثلثين": Fraction(2, 3),
    "ربعين": Fraction(1, 2),
}
_ITEM_UNITS = {}
for _aliases, _factor, _base in (
        (("\u0645\u0644", "ml", "\u0645\u0644\u064a\u0644\u062a\u0631"),
         Fraction(1), "\u0645\u0644"),
        (("\u0644\u062a\u0631", "\u0644", "l", "liter", "litre",
          "liters", "litres"), Fraction(1000), "\u0645\u0644"),
        (("\u062c\u0645", "g", "gm", "gram", "grams",
          "\u062c\u0631\u0627\u0645", "\u063a\u0631\u0627\u0645"),
         Fraction(1), "\u062c\u0645"),
        (("\u0643\u062c\u0645", "kg", "\u0643\u064a\u0644\u0648",
          "\u0643\u064a\u0644\u0648\u062c\u0631\u0627\u0645",
          "\u0643\u064a\u0644\u0648\u063a\u0631\u0627\u0645"),
         Fraction(1000), "\u062c\u0645"),
        (("\u0637\u0646", "ton", "tonne"),
         Fraction(1000000), "\u062c\u0645"),
        (("\u0645\u062c\u0645", "mg"),
         Fraction(1, 1000), "\u062c\u0645"),
        (("\u062c\u0646\u064a\u0647", "\u062c", "egp", "le"),
         Fraction(1), "\u062c\u0646\u064a\u0647"),
        (("\u0642\u0631\u0634", "\u0642\u0631\u0648\u0634"),
         Fraction(1, 100), "\u062c\u0646\u064a\u0647"),
        (("\u0633\u0645", "cm"), Fraction(1), "\u0633\u0645"),
        (("\u0645\u062a\u0631", "m"),
         Fraction(100), "\u0633\u0645"),
        (("\u0645\u0645", "mm"),
         Fraction(1, 10), "\u0633\u0645"),
        (("\u0643\u0645", "km"),
         Fraction(100000), "\u0633\u0645"),
        (("\u0642\u0637\u0639\u0647", "\u062d\u0628\u0647"),
         Fraction(1), "\u0642\u0637\u0639\u0647")):
    for _alias in _aliases:
        _ITEM_UNITS[_alias] = (_factor, _base)

# candidate12-r1 (attacks P01/P02/P04/P05/P06): count words
# (\u062f\u0633\u062a\u0647 = 12 \u0642\u0637\u0639\u0647, \u0632\u0648\u062c = 2), English unit
# spellings (kilo), imperial/traditional units with exact
# conversions (16 \u0627\u0648\u0646\u0635\u0647 = 1 \u0631\u0637\u0644, 12 \u0628\u0648\u0635\u0647 =
# 1 \u0642\u062f\u0645 = 30.48 \u0633\u0645, 1 \u0628\u0648\u0635\u0647 = 2.54 \u0633\u0645) and
# broken plurals fold into the same base units.  The
# regular plural (\u0644\u062a\u0631\u0627\u062a/\u0643\u064a\u0644\u0648\u0627\u062a/\u062c\u0631\u0627\u0645\u0627\u062a)
# and dual (\u0644\u062a\u0631\u064a\u0646/\u0643\u064a\u0644\u0648\u064a\u0646/\u0642\u0637\u0639\u062a\u064a\u0646 = 2 of
# the unit) forms are generated from the Arabic aliases;
# short abbreviations and aliases whose \u0627\u062a form is a
# different everyday word (\u0632\u0648\u062c\u0627\u062a, \u0642\u062f\u0645\u0627\u062a) are
# excluded from plural generation.
for _aliases, _factor, _base in (
        (("\u062f\u0633\u062a\u0647", "dozen"),
         Fraction(12), "\u0642\u0637\u0639\u0647"),
        (("\u0632\u0648\u062c", "\u062c\u0648\u0632", "pair"),
         Fraction(2), "\u0642\u0637\u0639\u0647"),
        (("kilo", "kilos", "kilogram", "kilograms",
          "kilogramme", "kilogrammes"),
         Fraction(1000), "\u062c\u0645"),
        (("gramme", "grammes"), Fraction(1), "\u062c\u0645"),
        (("milliliter", "milliliters", "millilitre",
          "millilitres"), Fraction(1), "\u0645\u0644"),
        (("centiliter", "centiliters", "centilitre",
          "centilitres"), Fraction(10), "\u0645\u0644"),
        (("meter", "meters", "metre", "metres",
          "\u0627\u0645\u062a\u0627\u0631"), Fraction(100), "\u0633\u0645"),
        (("centimeter", "centimeters", "centimetre",
          "centimetres", "\u0633\u0646\u062a\u064a\u0645\u062a\u0631"),
         Fraction(1), "\u0633\u0645"),
        (("millimeter", "millimeters", "millimetre",
          "millimetres"), Fraction(1, 10), "\u0633\u0645"),
        (("kilometer", "kilometers", "kilometre",
          "kilometres"), Fraction(100000), "\u0633\u0645"),
        (("\u0627\u0637\u0646\u0627\u0646", "tons", "tonnes"),
         Fraction(1000000), "\u062c\u0645"),
        (("\u062c\u0646\u064a\u0647\u0627\u062a",),
         Fraction(1), "\u062c\u0646\u064a\u0647"),
        (("\u062c\u0646\u064a\u0647\u064a\u0646", "\u062c\u0646\u064a\u0647\u0627\u0646"),
         Fraction(2), "\u062c\u0646\u064a\u0647"),
        (("\u0642\u0637\u0639",), Fraction(1), "\u0642\u0637\u0639\u0647"),
        (("\u0627\u0648\u0646\u0635\u0647", "ounce", "ounces", "oz"),
         Fraction(28349523125, 1000000000), "\u062c\u0645"),
        (("\u0631\u0637\u0644", "\u0627\u0631\u0637\u0627\u0644", "pound",
          "pounds", "lb", "lbs"),
         Fraction(45359237, 100000), "\u062c\u0645"),
        (("\u0628\u0648\u0635\u0647", "inch", "inches"),
         Fraction(254, 100), "\u0633\u0645"),
        (("\u0642\u062f\u0645", "\u0627\u0642\u062f\u0627\u0645", "foot",
          "feet", "ft"), Fraction(3048, 100), "\u0633\u0645"),
        (("\u064a\u0627\u0631\u062f\u0647", "yard", "yards", "yd"),
         Fraction(9144, 100), "\u0633\u0645"),
        (("\u0645\u064a\u0644", "\u0627\u0645\u064a\u0627\u0644", "mile",
          "miles"), Fraction(1609344, 10), "\u0633\u0645")):
    for _alias in _aliases:
        _ITEM_UNITS[_alias] = (_factor, _base)
# candidate15 (attack R01): duration units convert like
# every other unit (60 دقيقه = 1 ساعه, 90 دقيقه = 1.5
# ساعه, 3600 ثانيه = 1 ساعه) -- one reading, one price.
for _aliases, _factor, _base in (
        (("دقيقه", "دقائق", "minute", "minutes", "min"),
         Fraction(1), "دقيقه"),
        (("ساعه", "ساعات", "hour", "hours", "hr", "hrs"),
         Fraction(60), "دقيقه"),
        (("ثانيه", "ثواني", "second", "seconds", "sec"),
         Fraction(1, 60), "دقيقه"),
        (("يوم", "ايام", "day", "days"),
         Fraction(1440), "دقيقه"),
        # candidate16 (attack S05): Fahrenheit is the
        # temperature base; Celsius converts affinely
        # in _item_name_key (100 مئويه = 212 فهرنهايت).
        (("فهرنهايت", "fahrenheit"),
         Fraction(1), "فهرنهايت"),
        # candidate17 (attacks V05/V06): calendar,
        # currency and power units convert like the
        # rest (7 ايام = 1 اسبوع, 12 شهر = 1 سنه,
        # 100 سنه = 1 قرن; 100 سنت = 1 دولار;
        # 1000 واط = 1 كيلوواط).
        (("اسبوع", "اسابيع", "week", "weeks"),
         Fraction(10080), "دقيقه"),
        (("شهر", "شهور", "اشهر", "month", "months"),
         Fraction(43200), "دقيقه"),
        (("سنه", "سنوات", "سنين", "year", "years"),
         Fraction(518400), "دقيقه"),
        (("قرن", "قرون", "century", "centuries"),
         Fraction(51840000), "دقيقه"),
        (("دولار", "dollar", "dollars", "usd"),
         Fraction(1), "دولار"),
        (("سنت", "سنتات", "cent", "cents"),
         Fraction(1, 100), "دولار"),
        (("واط", "watt", "watts", "w"),
         Fraction(1), "واط"),
        (("كيلوواط", "kilowatt", "kilowatts", "kw"),
         Fraction(1000), "واط"),
        # candidate18 (attacks X03/X04/X05/X06):
        # Egyptian traditional measures (1 فدان =
        # 24 قيراط, 1 اردب = 12 كيله = 96 قدح), data
        # units on the binary ladder (8 بت = 1 بايت,
        # 1024 بايت = 1 كيلوبايت), Gulf currency
        # subunits (100 هلله = 1 ريال, 100 فلس =
        # 1 درهم, 1000 بيسه = 1 ريال) and the spelled
        # currencies the $/€/£/¥/₹ symbols fold to.
        (("فدان", "فدادين"), Fraction(24), "قيراط"),
        (("قيراط", "قراريط"), Fraction(1), "قيراط"),
        (("اردب", "ارادب"), Fraction(96), "قدح"),
        (("كيله",), Fraction(8), "قدح"),
        (("قدح", "اقداح"), Fraction(1), "قدح"),
        (("بت", "بتات", "bit", "bits"),
         Fraction(1), "بت"),
        (("بايت", "byte", "bytes"), Fraction(8), "بت"),
        (("كيلوبايت", "kilobyte", "kilobytes", "kb"),
         Fraction(8192), "بت"),
        (("ميجابايت", "megabyte", "megabytes", "mb"),
         Fraction(8388608), "بت"),
        (("جيجابايت", "gigabyte", "gigabytes", "gb"),
         Fraction(8589934592), "بت"),
        (("تيرابايت", "terabyte", "terabytes", "tb"),
         Fraction(8796093022208), "بت"),
        (("كيلوبت", "kilobit", "kilobits"),
         Fraction(1024), "بت"),
        (("ميجابت", "megabit", "megabits"),
         Fraction(1048576), "بت"),
        (("هلله",), Fraction(1, 100), "ريال"),
        (("بيسه",), Fraction(1, 1000), "ريال"),
        (("ريال",), Fraction(1), "ريال"),
        (("فلس",), Fraction(1, 100), "درهم"),
        (("درهم", "دراهم"), Fraction(1), "درهم"),
        (("يورو", "euro", "euros", "eur"),
         Fraction(1), "يورو"),
        (("ين", "yen", "jpy"), Fraction(1), "ين"),
        (("روبيه", "rupee", "rupees", "inr"),
         Fraction(1), "روبيه")):
    for _alias in _aliases:
        _ITEM_UNITS[_alias] = (_factor, _base)
_ITEM_PLURAL_SKIP = {"\u0632\u0648\u062c", "\u062c\u0648\u0632",
                     "\u0642\u062f\u0645", "\u0645\u064a\u0644",
                     "\u0643\u062c\u0645", "\u062c\u0646\u064a\u0647"}
_ITEM_DUAL_SKIP = {"\u0643\u062c\u0645", "\u062c\u0646\u064a\u0647"}
for _alias, (_factor, _base) in list(_ITEM_UNITS.items()):
    if len(_alias) < 3 or not all(
            "\u0600" <= _ch <= "\u06ff" for _ch in _alias):
        continue
    if _alias not in _ITEM_PLURAL_SKIP:
        _plural = (_alias[:-1] + "\u0627\u062a"
                   if _alias.endswith("\u0647")
                   else _alias + "\u0627\u062a")
        _ITEM_UNITS.setdefault(_plural, (_factor, _base))
    if _alias not in _ITEM_DUAL_SKIP:
        _duals = ((_alias[:-1] + "\u062a\u064a\u0646",
                   _alias[:-1] + "\u062a\u0627\u0646")
                  if _alias.endswith("\u0647")
                  else (_alias + "\u064a\u0646",
                        _alias + "\u0627\u0646"))
        for _dual in _duals:
            _ITEM_UNITS.setdefault(
                _dual, (_factor * 2, _base))

# candidate12-r1 (attacks P03/P07): multiplier words after a
# number (\u062b\u0644\u0627\u062b\u0647 \u0645\u0627\u0621\u0647, \u0645\u0627\u0621\u0647 \u0627\u0644\u0641, two
# thousand) and fraction-plural words after a number
# (\u062b\u0644\u0627\u062b\u0647 \u0627\u0631\u0628\u0627\u0639 = 3/4, three quarters).
_ITEM_MULTIPLIERS = {
    "\u0645\u0627\u0621\u0647": 100,
    "\u0627\u0644\u0641": 1000, "\u0627\u0644\u0627\u0641": 1000,
    "\u0645\u0644\u064a\u0648\u0646": 1000000,
    "\u0645\u0644\u064a\u0627\u0631": 1000000000,
    "hundred": 100, "thousand": 1000,
    "million": 1000000, "billion": 1000000000,
}
_ITEM_FRACTION_PLURALS = {
    "\u0627\u0646\u0635\u0627\u0641": 2, "\u0627\u062b\u0644\u0627\u062b": 3,
    "\u0627\u0631\u0628\u0627\u0639": 4, "\u0627\u062e\u0645\u0627\u0633": 5,
    "\u0627\u0633\u062f\u0627\u0633": 6, "\u0627\u0633\u0628\u0627\u0639": 7,
    "\u0627\u062b\u0645\u0627\u0646": 8, "\u0627\u062a\u0633\u0627\u0639": 9,
    "\u0627\u0639\u0634\u0627\u0631": 10,
    "halves": 2, "thirds": 3, "quarters": 4,
    "eighths": 8,
}


# candidate16 (attack S10): compound-vs-spaced after
# token sorting -- عصيربرتقال must key like عصير برتقال
# even though sorting the spaced form moves it.  A
# compound token that segments fully into known menu
# words splits before sorting.
_ITEM_COMPOUND_WORDS = {
    "كيك", "شوكولاته", "عصير", "برتقال", "تفاح",
    "مانجو", "فراوله", "موز", "ليمون", "نعناع", "شاي",
    "قهوه", "اخضر", "احمر", "ابيض", "اسود", "جبنه",
    "pizza", "burger", "sushi", "cola", "pepsi",
    "shawarma", "koshari", "falafel", "كوكا", "كولا",
    "بيبسي", "سفن", "فانتا", "سبرايت", "دجاج", "فراخ",
    "لحم", "لحمه", "سمك", "جمبري", "رز", "ارز",
    "مكرونه", "بطاطس", "سلطه", "شوربه", "خبز", "عيش",
    "فول", "طعميه", "فلافل", "كشري", "شاورما", "كباب",
    "كفته", "مشوي", "مشويه", "مقلي", "مقليه", "محمر",
    "محمره", "حار", "سبايسي", "لايت", "دايت", "كبير",
    "كبيره", "صغير", "صغيره", "وسط", "متوسط", "سكر",
    "ملح", "حليب", "لبن", "زبادي", "عسل", "تمر",
    "مكسرات", "بندق", "لوز", "فستق", "كراميل",
    "فانيليا", "كريمه", "صوص", "ثوم", "بصل", "طماطم",
    "خيار", "خس", "جزر", "ذره", "فلفل", "زيتون",
    "مشروم", "بيض", "زبده", "سمنه", "دقيق", "كاكاو",
    "نسكافيه", "كابتشينو", "لاتيه", "موكا", "ايس",
    "large", "small", "medium", "xlarge", "باربكيو",
    "علبه", "كانز", "ازازه", "زجاجه", "خاليمن",
}


def _segment_compound(token):
    if len(token) < 6 or token[:1].isdigit():
        return [token]
    # DP segmentation into >=2 known words, each >=3
    # chars; longest-first parts preferred.
    _n = len(token)
    _best = [None] * (_n + 1)
    _best[0] = []
    for _i in range(_n):
        if _best[_i] is None:
            continue
        for _j in range(_n, _i + 2, -1):
            _part = token[_i:_j]
            if _part in _ITEM_COMPOUND_WORDS \
                    and _best[_j] is None:
                _best[_j] = _best[_i] + [_part]
    if _best[_n] and len(_best[_n]) >= 2:
        return _best[_n]
    return [token]


def _item_name_key(name):
    """Comparison key for duplicate-item money ambiguity:
    NFKD, confusables folded (G1), combining marks / skin-tone
    modifiers / variation selectors dropped (G2: a stacked-
    combining or skin-tone suffix cannot mint a second price
    for one visible name), and every internal whitespace run
    collapsed to one space (G3)."""
    # candidate9 (attack L08): roman numerals fold to their
    # value (NFKD turns Ⅷ into VIII, not 8) and ß to ss.
    _roman = {"\u2160": "1", "\u2161": "2", "\u2162": "3",
              "\u2163": "4", "\u2164": "5", "\u2165": "6",
              "\u2166": "7", "\u2167": "8", "\u2168": "9",
              "\u2169": "10", "\u216a": "11", "\u216b": "12",
              "\u2170": "1", "\u2171": "2", "\u2172": "3",
              "\u2173": "4", "\u2174": "5", "\u2175": "6",
              "\u2176": "7", "\u2177": "8", "\u2178": "9",
              "\u2179": "10", "\u217a": "11", "\u217b": "12",
              "\u2180": "1000", "\u2181": "5000",
              "\u2182": "10000", "\u2183": "100",
              "\u2184": "100", "\u2185": "6", "\u2186": "50",
              "\u2187": "50", "\u2188": "100000"}
    # candidate17 (attack V07): squared/cubed unit
    # symbols are the spelled units (㎡ = متر مربع,
    # ㎥ = متر مكعب, ㏄ = مل); NFKD alone left m2/m3/cc
    # unbound to the Arabic unit.
    name = name.replace("㎡", " متر مربع ") \
        .replace("㎥", " متر مكعب ") \
        .replace("㏄", " مل ")
    # candidate18 (attacks X01/X02/X06/X11/X13/X14):
    # tanwin-fath alef is not a letter (كيكًا = كيك;
    # the mark alone drops later, its alef stayed);
    # currency symbols are the spelled currency
    # ($1 = 1 دولار, €1 = 1 يورو, £1 = 1 جنيه
    # استرليني); a fraction of a fraction multiplies
    # (نصف النصف = ربع, ربع الربع = 1/16); per-mille
    # and basis points are fractions (500‰ = نصف,
    # 5000 bps = نصف); ضعف/أضعاف multiply (ضعف 3 =
    # 6, 3 اضعاف 2 = 6); a quotient speed converts
    # (60 كم/ساعه = 1 كم/دقيقه = 100000 سم/دقيقه,
    # carried as a protected fraction + سرعه token).
    name = name.replace("\u064b\u0627", "") \
        .replace("\u0627\u064b", "")
    for _sym, _cur in (("$", "دولار"), ("€", "يورو"),
                       ("£", "جنيه استرليني"),
                       ("¥", "ين"), ("₹", "روبيه")):
        name = re.sub(re.escape(_sym)
                      + r"\s*(\d+(?:\.\d+)?)",
                      r"\1 " + _cur, name)
        name = re.sub(r"(\d+(?:\.\d+)?)\s*"
                      + re.escape(_sym),
                      r"\1 " + _cur, name)
        name = name.replace(_sym, " " + _cur + " ")
    _frac_words = {"نصف": Fraction(1, 2),
                   "نص": Fraction(1, 2),
                   "ربع": Fraction(1, 4),
                   "ثلث": Fraction(1, 3),
                   "تلت": Fraction(1, 3),
                   "سدس": Fraction(1, 6),
                   "ثمن": Fraction(1, 8),
                   "تمن": Fraction(1, 8),
                   "تلتين": Fraction(2, 3),
                   "ثلثين": Fraction(2, 3),
                   "ربعين": Fraction(1, 2)}
    _frac_alt = "|".join(sorted(_frac_words,
                                key=len, reverse=True))

    def _nested_frac(m):
        _f = _frac_words[m.group(1)] \
            * _frac_words[m.group(2)]
        return " %d\x00%d " % (_f.numerator,
                                _f.denominator)
    for _ in range(4):
        _folded = re.sub(
            r"(?<!\S)(" + _frac_alt + r")\s+ال("
            + _frac_alt + r")(?![\u0600-\u06ff])",
            _nested_frac, name)
        if _folded == name:
            break
        name = _folded

    def _scale_fold(divisor):
        def _fold(m):
            _f = Fraction(m.group(1)) / divisor
            return " %d\x00%d " % (_f.numerator,
                                    _f.denominator)
        return _fold
    name = re.sub(
        r"(\d+(?:\.\d+)?)\s*(?:‰|بالالف|بالألف"
        r"|في الالف|في الألف|per mille|permille)"
        r"(?![\w])", _scale_fold(1000), name)
    name = re.sub(
        r"(\d+(?:\.\d+)?)\s*(?:bps|basis points"
        r"|نقطه اساس|نقاط اساس|نقطة اساس|نقاط الأساس)"
        r"(?![a-zA-Z])", _scale_fold(10000), name)
    name = re.sub(
        r"(\d{1,9})\s+(?:اضعاف|أضعاف)\s+(\d{1,9})",
        lambda m: str(int(m.group(1))
                      * int(m.group(2))), name)
    name = re.sub(
        r"(?<!\S)(?:ضعفين|ضعف)\s+(\d{1,9})",
        lambda m: str(2 * int(m.group(1))), name)
    _len_units = {"كم": Fraction(100000),
                  "كيلومتر": Fraction(100000),
                  "متر": Fraction(100),
                  "سم": Fraction(1),
                  "مم": Fraction(1, 10),
                  "ميل": Fraction(1609344, 10),
                  "يارده": Fraction(9144, 100),
                  "ياردة": Fraction(9144, 100),
                  "قدم": Fraction(3048, 100),
                  "بوصه": Fraction(254, 100),
                  "بوصة": Fraction(254, 100),
                  "km": Fraction(100000),
                  "m": Fraction(100), "cm": Fraction(1),
                  "mm": Fraction(1, 10),
                  "mile": Fraction(1609344, 10),
                  "miles": Fraction(1609344, 10),
                  "yard": Fraction(9144, 100),
                  "yards": Fraction(9144, 100),
                  "foot": Fraction(3048, 100),
                  "feet": Fraction(3048, 100),
                  "inch": Fraction(254, 100),
                  "inches": Fraction(254, 100)}
    _time_units = {"ساعه": Fraction(60),
                   "ساعة": Fraction(60),
                   "ساعات": Fraction(60),
                   "دقيقه": Fraction(1),
                   "دقيقة": Fraction(1),
                   "دقائق": Fraction(1),
                   "ثانيه": Fraction(1, 60),
                   "ثانية": Fraction(1, 60),
                   "ثواني": Fraction(1, 60),
                   "يوم": Fraction(1440),
                   "ايام": Fraction(1440),
                   "hour": Fraction(60),
                   "hours": Fraction(60),
                   "hr": Fraction(60), "hrs": Fraction(60),
                   "h": Fraction(60),
                   "minute": Fraction(1),
                   "minutes": Fraction(1),
                   "min": Fraction(1),
                   "second": Fraction(1, 60),
                   "seconds": Fraction(1, 60),
                   "sec": Fraction(1, 60),
                   "s": Fraction(1, 60),
                   "day": Fraction(1440),
                   "days": Fraction(1440)}

    def _speed_fold(m):
        _v = Fraction(m.group(1)) \
            * _len_units[m.group(2).lower()] \
            / _time_units[m.group(3).lower()]
        return " %d\x00%d سرعه " % (_v.numerator,
                                     _v.denominator)
    name = re.sub(
        r"(\d+(?:\.\d+)?)\s*("
        + "|".join(sorted(_len_units, key=len,
                          reverse=True))
        + r")\s*/\s*("
        + "|".join(sorted(_time_units, key=len,
                          reverse=True))
        + r")(?![\w\u0600-\u06ff])",
        _speed_fold, name, flags=re.I)
    # candidate17 (attacks V02/V03/V06): spoken
    # arithmetic and Kelvin are quantities too
    # (2 في 3 = 6, 6 على 2 = 3, 2 زائد 3 = 5;
    # 3 تربيع = 9, جذر 9 = 3, 2 اس 3 = 8;
    # 373 كلفن = 100 مئويه by the rounded offset).
    # Bounded operands; في/على only between digits,
    # so كيك في علبه keeps its reading.
    def _div_fold(m):
        _f = Fraction(int(m.group(1)), int(m.group(2)))
        return " %d\x00%d " % (_f.numerator,
                                _f.denominator)
    name = re.sub(r"(\d{1,9})\s+(?:في|ضرب)\s+(\d{1,9})",
                  lambda m: str(int(m.group(1))
                                * int(m.group(2))), name)
    name = re.sub(r"(\d{1,9})\s+على\s+(\d{1,9})",
                  _div_fold, name)
    name = re.sub(r"(\d{1,9})\s+(?:زائد|زايد)\s+(\d{1,9})",
                  lambda m: str(int(m.group(1))
                                + int(m.group(2))), name)
    name = re.sub(r"(\d{1,6})\s+تربيع",
                  lambda m: str(int(m.group(1)) ** 2), name)
    name = re.sub(r"(\d{1,6})\s+تكعيب",
                  lambda m: str(int(m.group(1)) ** 3), name)
    def _root_fold(m):
        _n = int(m.group(1))
        _r = int(_n ** 0.5)
        return str(_r) if _r * _r == _n else m.group(0)
    name = re.sub(r"جذر\s+(\d{1,12})", _root_fold, name)
    def _pow_word_fold(m):
        _b, _e = int(m.group(1)), int(m.group(2))
        if _b > 1000 or _e > 12:
            return m.group(0)
        return str(_b ** _e)
    name = re.sub(r"(\d{1,6})\s+(?:اس|أس|قوه)\s+(\d{1,3})",
                  _pow_word_fold, name)
    name = re.sub(
        r"(-?\d+(?:\.\d+)?)\s*(?:درجه\s*)?"
        r"(?:كلفن|kelvin)",
        lambda m: " %s مئويه " % (
            Fraction(m.group(1)) - 273), name)
    name = "".join(_roman.get(ch, ch) for ch in name)
    name = name.replace("\u00df", "ss").replace("\u1e9e", "SS")
    # candidate15 (attacks R02/R03/R04): exponent,
    # additive-offer and range spellings are quantities
    # (10² = 100, 2³ = 8; 1+1 = 2, 10+5 = 15 قطعه;
    # 2-3 = 2 الى 3 قطع) -- NFKD alone read 10² as 102
    # and + / - stayed distinguishing punctuation.
    # Bounded exponent so a hostile token cannot mint
    # a giant integer; a bare + with no digit pair
    # (بيبسي+, c++) stays distinguishing.
    _sup = {"⁰": "0", "¹": "1", "²": "2", "³": "3",
            "⁴": "4", "⁵": "5", "⁶": "6", "⁷": "7",
            "⁸": "8", "⁹": "9"}

    def _pow_fold(m):
        _base, _exp = int(m.group(1)), int(
            "".join(_sup[c] for c in m.group(2)))
        if _base > 1000 or _exp > 12:
            return m.group(0)
        return str(_base ** _exp)
    name = re.sub(r"(\d{1,6})([⁰¹²³⁴⁵⁶⁷⁸⁹]{1,3})",
                  _pow_fold, name)
    for _ in range(8):
        _folded = re.sub(
            r"(\d{1,9})\s*\+\s*(\d{1,9})",
            lambda m: str(int(m.group(1))
                          + int(m.group(2))), name)
        if _folded == name:
            break
        name = _folded
    # candidate18 (attack X10): a unary plus before a
    # quantity is not a second size (+2 قطعه = 2 قطعه);
    # binary addition already folded above, and a plus
    # glued to a word (بيبسي+, c++) stays distinguishing.
    name = re.sub(r"(?<![\d\w+])\+\s*(?=\d)", "", name)
    # candidate16 (attacks S01/S03/S04/S05/S07): the
    # remaining arithmetic/unit spellings are quantities
    # too.  Clock H:MM is minutes (1:30 ساعه = 90
    # دقيقه); percent is a fraction (50% = نصف);
    # Celsius converts affinely to Fahrenheit (100
    # مئويه / 100c = 212 فهرنهايت / 212f); a descending
    # minus expression and ناقص subtract (5-2 / 5 ناقص
    # 2 = 3 -- an ascending pair stays the R04 range);
    # * and • multiply (2*3 / 2•3 = 6).
    def _clock_fold(m):
        return " %d دقيقه " % (
            int(m.group(1)) * 60 + int(m.group(2)))
    name = re.sub(
        r"(\d{1,3}):([0-5]\d)"
        r"(?:\s*(?:ساعه|ساعات|hour|hours|hr|hrs))?",
        _clock_fold, name)

    def _pct_fold(m):
        _f = Fraction(m.group(1)) / 100
        return " %d\x00%d " % (_f.numerator,
                                _f.denominator)
    name = re.sub(
        r"(\d+(?:\.\d+)?)\s*(?:%|٪|بالمائه|بالمايه"
        r"|بالماءه|بالمائة|percent|pct)",
        _pct_fold, name)

    def _temp_c_fold(m):
        _f = Fraction(m.group(1)) * Fraction(9, 5) + 32
        if _f.denominator == 1:
            return " %d فهرنهايت " % _f.numerator
        return " %d\x00%d فهرنهايت " % (
            _f.numerator, _f.denominator)
    name = re.sub(
        r"(-?\d+(?:\.\d+)?)\s*(?:درجه\s*)?"
        r"(?:مئويه|مئوية|سيلزيوس|celsius|°[cC]|℃)",
        _temp_c_fold, name)
    name = re.sub(r"(-?\d+(?:\.\d+)?)c(?![a-zA-Z])",
                  _temp_c_fold, name)
    name = re.sub(
        r"(-?\d+(?:\.\d+)?)\s*"
        r"(?:فهرنهايت|fahrenheit|°[fF]|℉)",
        r" \1 فهرنهايت ", name)
    name = re.sub(r"(-?\d+(?:\.\d+)?)f(?![a-zA-Z])",
                  r" \1 فهرنهايت ", name)
    name = re.sub(
        r"(\d{1,9})\s+(?:ناقص|minus)\s+(\d{1,9})",
        lambda m: str(int(m.group(1))
                      - int(m.group(2))), name)
    name = re.sub(
        r"(\d{1,9})\s*[-−–—]\s*(\d{1,9})",
        lambda m: str(int(m.group(1))
                      - int(m.group(2)))
        if int(m.group(1)) > int(m.group(2))
        else m.group(0), name)
    for _ in range(8):
        _folded = re.sub(
            r"(\d{1,9})\s*[*•·]\s*(\d{1,9})",
            lambda m: str(int(m.group(1))
                          * int(m.group(2))), name)
        if _folded == name:
            break
        name = _folded
    name = re.sub(r"(\d)\s*[-–—]\s*(\d)",
                  r"\1 الى \2", name)
    # candidate10 (attacks M04/M07/M08): vulgar fractions to
    # a protected fraction token (NFKD would split 1/2 into
    # two words), alef-wasla to alef, hamza carriers unified
    # (\u0645\u0633\u0624\u0648\u0644/\u0645\u0633\u0626\u0648\u0644,
    # \u0634\u064a\u0621/\u0634\u0626 -- NFKD drops the hamza
    # mark and leaves the carrier letter distinguishing),
    # multiplication sign to x, & to the conjunction word.
    for _vf, _frac in (("\u00bd", "1\x002"), ("\u00bc", "1\x004"),
                       ("\u00be", "3\x004"), ("\u2153", "1\x003"),
                       ("\u2154", "2\x003"), ("\u215b", "1\x008"),
                       ("\u215c", "3\x008"), ("\u215d", "5\x008"),
                       ("\u215e", "7\x008"), ("\u2155", "1\x005"),
                       ("\u2156", "2\x005"), ("\u2157", "3\x005"),
                       ("\u2158", "4\x005"), ("\u2159", "1\x006"),
                       ("\u215a", "5\x006")):
        name = name.replace(_vf, " " + _frac + " ")
    name = name.replace("\u0671", "\u0627") \
        .replace("\u064a\u0621", "\u0621") \
        .replace("\u0624", "\u0621").replace("\u0626", "\u0621") \
        .replace("\u00d7", "x").replace("&", " \u0648 ")
    key = unicodedata.normalize("NFKD", name)
    # candidate9 (attack L01): thousand separators between
    # digit groups are not a second size/price (1,000مل /
    # 1.000مل / ١٬٠٠٠مل == 1000مل).
    key = re.sub(r"(\d)[,.\u066c](\d{3})(?!\d)", r"\1\2", key)
    key = re.sub(r"(\d)[,.\u066c](\d{3})(?!\d)", r"\1\2", key)
    # candidate12-r1 (attack P08): apostrophe thousand
    # grouping (1'000 == 1000); space grouping is folded
    # in the quantity loop below.
    key = re.sub(r"(\d)['\u2019](\d{3})(?!\d)", r"\1\2", key)
    key = re.sub(r"(\d)['\u2019](\d{3})(?!\d)", r"\1\2", key)
    # candidate12-r1 (attack P09): Greek final sigma is
    # the same letter as medial sigma inside a Greek word
    # (\u03c4\u03ad\u03bb\u03bf\u03c2 == \u03c4\u03ad\u03bb\u03bf\u03c3); a standalone
    # \u03c2 keeps its Latin-lookalike fold to c below.
    key = re.sub(
        r"(?<=[\u0370-\u03ff])\u03c2|\u03c2(?=[\u0370-\u03ff])",
        "\u03c3", key)
    # candidate10 (attack M04): protect decimal point /
    # Arabic decimal separator and fraction slash between
    # digits from the punctuation-separator fold below, so
    # 0.5 / \u0661\u066b\u0665 / 1/2 survive as one quantity
    # token (placeholders restored / parsed after the fold).
    # candidate11-r1 (attack N02): a comma between digits
    # is a decimal comma (0,5 == 0.5), protected like the
    # decimal point; three-digit groups were already
    # folded as thousand separators above (1,000 == 1000).
    key = re.sub(r"(\d)[,.\u066b\u060c](\d)",
                 lambda m: m.group(1) + "\x01" + m.group(2), key)
    key = re.sub(r"(\d)\s*[/\u2044\u00f7]\s*(\d)",
                 lambda m: m.group(1) + "\x00" + m.group(2), key)
    key = "".join(_NAME_CONFUSABLES.get(ch, ch) for ch in key)
    # candidate7 (attacks A01/A03/A04): blank fillers dropped,
    # Arabic orthographic variants folded (ة/ه, ى/ي, tatweel,
    # curly apostrophe), and Nd digits of any script folded
    # to their ASCII value -- one reading, one price.
    _fold = {"\u0629": "\u0647", "\u0649": "\u064a",
             "\u2019": "'", "\u2018": "'"}
    out = []
    for ch in key:
        if ch in _BLANK_FILLERS or ch == "\u0640" \
                or ch in "\u034f\ufe0e\ufe0f" \
                or unicodedata.category(ch) in ("Cf", "Mn", "Me", "Sk"):
            continue
        ch = _fold.get(ch, ch)
        if unicodedata.category(ch) == "Nd":
            ch = str(unicodedata.digit(ch))
        # candidate8 (attack K05): punctuation/symbols are
        # separators in the key -- "كيك."/"«كيك»" and
        # chicken-burger/chicken_burger/chicken burger are
        # one reading at one price.
        # candidate9 (attack L07): + and # stay distinguishing
        # (بيبسي+/بيبسي#, c++/c# are distinct items).
        if ch in "+#":
            pass
        elif unicodedata.category(ch)[0] in "PS":
            ch = " "
        out.append(ch)
    words = "".join(out).split()
    # candidate8 (attack K06): definite article ال and
    # digit-unit spacing do not mint a second price
    # (الكيك/كيك, 500 g/500g, 500 مل/500مل).
    # candidate9 (attack L02): a standalone ال word (ال كيك /
    # ال-كيك) folds like the attached article.
    words = [w for w in words if w != "\u0627\u0644"] or words
    # candidate9 (attack L07): ال that is part of the word
    # itself (الماس/الوان) is not the article -- keep those
    # distinct from ماس/وان.
    _al_keep = {"\u0627\u0644\u0645\u0627\u0633",
                "\u0627\u0644\u0648\u0627\u0646",
                # candidate12-r1: quantity/unit words whose
                # first two letters are not the article
                # (\u0627\u0644\u0641\u064a\u0646 = 2000, \u0627\u0631\u0628\u0627\u0639 quarters,
                # \u0627\u0642\u062f\u0627\u0645 feet) must survive the strip
                # below to reach the quantity loop.
                "\u0627\u0644\u0641\u064a\u0646", "\u0627\u0646\u0635\u0627\u0641",
                "\u0627\u062b\u0644\u0627\u062b", "\u0627\u0631\u0628\u0627\u0639",
                "\u0627\u062e\u0645\u0627\u0633", "\u0627\u0633\u062f\u0627\u0633",
                "\u0627\u0633\u0628\u0627\u0639", "\u0627\u062b\u0645\u0627\u0646",
                "\u0627\u062a\u0633\u0627\u0639", "\u0627\u0639\u0634\u0627\u0631",
                "\u0627\u0642\u062f\u0627\u0645", "\u0627\u0645\u062a\u0627\u0631",
                "\u0627\u0631\u0637\u0627\u0644", "\u0627\u0637\u0646\u0627\u0646",
                "\u0627\u0632\u0648\u0627\u062c", "\u0627\u0645\u064a\u0627\u0644",
                # candidate13 (attack Q01): ordinal words
                # keep their article to reach the quantity
                # loop (الأول is 1, not ول).
                "الأول", "الثاني", "الثالث", "الرابع",
                "الخامس", "السادس", "السابع", "الثامن",
                "التاسع", "العاشر"}
    words = [w[2:] if len(w) >= 5
             and w.startswith("\u0627\u0644")
             and w not in _al_keep else w for w in words]
    # candidate10 (attack M08): standalone conjunction word
    # (incl. & folded above) attaches to the next word, like
    # the attached spelling (\u0643\u064a\u0643 & \u0634\u0648\u0643\u0648\u0644\u0627\u062a\u0629
    # == \u0643\u064a\u0643 \u0648\u0634\u0648\u0643\u0648\u0644\u0627\u062a\u0629).
    _merged = []
    _i = 0
    while _i < len(words):
        if words[_i] == "\u0648" and _i + 1 < len(words):
            _merged.append("\u0648" + words[_i + 1])
            _i += 2
        else:
            _merged.append(words[_i])
            _i += 1
    words = _merged
    # candidate13 (attacks Q03-Q11): one menu reading in
    # its many spellings folds before quantities parse.
    # Letter elongation (كيييك/عصييير/برررجر) collapses a
    # 3+ letter run to one letter (digits untouched).
    # Transliteration (بيتزا/pizza), Egyptian synonyms
    # (فراخ/دجاج, عيش/خبز, مقلية/محمرة), size words
    # (كبير/large, حجم dropped before a size), modifier
    # synonyms (بدون/خالي من, دايت/لايت, حار/سبايسي),
    # containers (علبة/كانز, ازازة/زجاجة) and recipe
    # measures (معلقة كبيرة = 15 مل, معلقة صغيرة = 5 مل)
    # map to one token.  بالمائة/percent is the % marker
    # (already a separator) and drops; ج م is ج.م, the
    # جنيه abbreviation; a pack word عبوة before a
    # quantity drops, and qty عبوات qty unit multiplies
    # out (3 عبوات 500 مل = 1500 مل).
    # candidate17 (attack V09): elongation collapse
    # must not eat a Roman numeral (III is 3, not I).
    words = [w if re.fullmatch(r"[IVXLCDM]{2,15}", w)
             else re.sub(r"([^\d\W])\1{2,}", r"\1", w)
             for w in words]
    _syn = {
        "بيتزا": "pizza", "برجر": "burger",
        "سوشي": "sushi", "كولا": "cola",
        "بيبسي": "pepsi", "شاورما": "shawarma",
        "كشري": "koshari", "فلافل": "falafel",
        "طعميه": "falafel", "فراخ": "دجاج",
        "عيش": "خبز", "مقليه": "مقلي",
        "محمره": "مقلي", "محمر": "مقلي",
        # candidate18 (attack X12): gender-agreement
        # adjectives are one reading (مشوي/مشويه,
        # مقلي/مقليه, حار/حاره).
        "مشويه": "مشوي", "حاره": "حار",
        "بارده": "بارد", "سخنه": "سخن",
        "ساخنه": "ساخن", "طازجه": "طازج",
        "حلوه": "حلو", "مالحه": "مالح",
        "لذيذه": "لذيذ",
        # candidate18 (attack X08): Franco/Arabizi
        # menu spellings (3asir/keek/farah) fold to
        # the Arabic reading; a lexicon, not a general
        # transliterator.
        "3asir": "عصير", "burtu2al": "برتقال",
        "borto2al": "برتقال", "burtuqal": "برتقال",
        "keek": "كيك", "cake": "كيك",
        "farah": "دجاج", "farakh": "دجاج",
        "mashweya": "مشوي", "mashweyya": "مشوي",
        "mashwiya": "مشوي", "mashwi": "مشوي",
        "mashwy": "مشوي",
        "كبير": "large", "كبيره": "large",
        "صغير": "small", "صغيره": "small",
        "وسط": "medium", "متوسط": "medium",
        "دايت": "لايت", "diet": "لايت",
        "light": "لايت", "سبايسي": "حار",
        "spicy": "حار", "بدون": "خاليمن",
        "كانز": "علبه", "زجاجه": "ازازه",
        "قزازه": "ازازه", "bottle": "ازازه",
        "can": "علبه",
        # candidate15 (attack R07): acronym expansion
        # (XL = اكس لارج, XXL = 2 اكس لارج, BBQ =
        # باربكيو) is one menu reading.
        "xl": "xlarge", "xxl": "2xlarge",
        "bbq": "باربكيو", "لارج": "large",
        # candidate17 (attack V10): broken plural /
        # collective shelf spellings (عصائر/عصير,
        # بيض/بيضه) are one reading.
        "عصاءر": "عصير", "بيض": "بيضه"}
    _pre = []
    _i = 0
    while _i < len(words):
        _w = words[_i]
        _nxt = words[_i + 1] if _i + 1 < len(words) else None
        # candidate15 (attacks R07/R19): اكس لارج is the
        # XL size token; درجه/° is a unit marker like
        # بالمائة above (فرن 180 درجه = فرن 180°, the
        # symbol already folds to a separator).
        if _w == "اكس" and _nxt == "لارج":
            _pre.append("xlarge"); _i += 2; continue
        if _w in ("درجه", "درجات", "degree", "degrees"):
            _i += 1; continue
        # candidate18 (attack X09): unit before the
        # number is the same quantity (مل 500 =
        # 500 مل, قطعه 2 = 2 قطعه, كيلو 2 = 2 كيلو).
        if _w.lower() in _ITEM_UNITS and len(_w) >= 2 \
                and _nxt is not None and (
                    re.fullmatch(
                        r"\d+(?:\x01\d+)?(?:\x00\d+)?",
                        _nxt)
                    or _nxt.lower() in _ITEM_NUM_WORDS):
            _pre.extend((_nxt, _w))
            _i += 2
            continue
        if _w in ("معلقه", "ملعقه") and _nxt in (
                "كبيره", "كبير", "صغيره", "صغير"):
            _pre.extend(("15" if _nxt.startswith("كبير")
                         else "5", "مل"))
            _i += 2
            continue
        if _w in ("tablespoon", "tbsp"):
            _pre.extend(("15", "مل")); _i += 1; continue
        if _w in ("teaspoon", "tsp"):
            _pre.extend(("5", "مل")); _i += 1; continue
        if _w == "خالي" and _nxt == "من":
            _pre.append("خاليمن"); _i += 2; continue
        if _w == "في" and _nxt in ("الميه", "ميه",
                                   "الماءه", "المايه"):
            _i += 2; continue
        if _w in ("بالماءه", "بالمايه", "بالمائه",
                  "percent", "pct"):
            _i += 1; continue
        if _w == "ج" and _nxt == "م":
            _pre.append("جنيه"); _i += 2; continue
        if _w in ("حجم", "size") and _nxt is not None \
                and _syn.get(_nxt.lower(), _nxt) in (
                    "large", "small", "medium"):
            _i += 1; continue
        if _w in ("عبوه", "عبوات") and _nxt is not None \
                and (re.fullmatch(
                        r"\d+(?:\x01\d+)?(?:[xX]\d+"
                        r"(?:\x01\d+)?)?", _nxt)
                     or _nxt.lower() in _ITEM_NUM_WORDS):
            _i += 1; continue
        if re.fullmatch(r"\d+", _w) and _nxt in (
                "عبوه", "عبوات") and _i + 3 < len(words) \
                and re.fullmatch(r"\d+(?:\x01\d+)?",
                                 words[_i + 2]) \
                and words[_i + 3].lower() in _ITEM_UNITS:
            _prod = Fraction(int(_w)) * Fraction(
                words[_i + 2].replace("\x01", "."))
            _pre.append(str(_prod.numerator)
                        if _prod.denominator == 1
                        else str(float(_prod)))
            _i += 3
            continue
        # candidate17 (attack V04): mixed-unit
        # addition (1 لتر و500 مل = 1500 مل, 1 كجم
        # و500 جم, 1 ساعه و30 دقيقه = 90 دقيقه) sums
        # in the base unit when both units share it.
        if re.fullmatch(r"\d+(?:\x01\d+)?", _w) \
                and _nxt is not None \
                and _nxt.lower() in _ITEM_UNITS \
                and _i + 3 < len(words):
            _w2 = words[_i + 2]
            _m2 = re.fullmatch(r"و(\d+(?:\x01\d+)?)", _w2)
            _u2 = words[_i + 3].lower()
            if _m2 and _u2 in _ITEM_UNITS:
                _f1, _b1 = _ITEM_UNITS[_nxt.lower()]
                _f2, _b2 = _ITEM_UNITS[_u2]
                if _b1 == _b2:
                    _sum = Fraction(
                        _w.replace("\x01", ".")) * _f1 \
                        + Fraction(_m2.group(1).replace(
                            "\x01", ".")) * _f2
                    _pre.append("%d\x00%d" % (
                        _sum.numerator, _sum.denominator))
                    _pre.append(_b1)
                    _i += 4
                    continue
        # candidate17 (attack V08): خمسين after the
        # item noun with no unit following is the dual
        # fraction 2/5 (كيك خمسين); before a unit or
        # first it stays 50 (خمسين قطعه).
        if _w == "خمسين" and _pre and (
                _nxt is None
                or _nxt.lower() not in _ITEM_UNITS):
            _pre.append("2\x005"); _i += 1; continue
        # candidate17 (attack V01): item-noun dual
        # (كيكتين = 2 كيك, بيضتين = 2 بيض, عصيرين =
        # 2 عصير).  The تين suffix is the dual marker;
        # ين only on a known menu stem, and number
        # words (تلاتين/عشرين) never split.
        if _w not in _ITEM_NUM_WORDS:
            _dual = None
            if _w.endswith("تين") and len(_w) >= 5:
                _dual = _w[:-3]
            elif _w.endswith("ين") and _w[:-2] in (
                    _ITEM_COMPOUND_WORDS):
                _dual = _w[:-2]
            if _dual:
                _pre.extend(("2", _syn.get(_dual, _dual)))
                _i += 1
                continue
            # candidate17 (attack V10): regular plural
            # of a known menu noun (كيكات = كيك).
            if _w.endswith("ات") and _w[:-2] in (
                    _ITEM_COMPOUND_WORDS):
                _pre.append(_syn.get(_w[:-2], _w[:-2]))
                _i += 1
                continue
        # candidate17 (attack V09): ASCII Roman numeral
        # in an item name (V/III/X قطعه = 5/3/10) --
        # multi-letter Roman always, single letter
        # only before a unit (L/M sizes stay).
        _roman_ascii = {"I": 1, "V": 5, "X": 10,
                        "L": 50, "C": 100, "D": 500,
                        "M": 1000}
        if re.fullmatch(r"[IVXLCDM]{2,15}", _w) or (
                _w in _roman_ascii and _nxt is not None
                and _nxt.lower() in _ITEM_UNITS):
            _rv, _prev, _valid = 0, 0, True
            for _ch in reversed(_w):
                _cv = _roman_ascii[_ch]
                if _cv < _prev:
                    _rv -= _cv
                else:
                    _rv += _cv
                    _prev = _cv
            if 0 < _rv <= 100000:
                _pre.append(str(_rv)); _i += 1; continue
        _tok = _syn.get(_w.lower(), _w)
        # candidate13 (attack Q07): a synonym root inside
        # a compound (فراخمشويه, كوكاكولا) folds like the
        # spaced token.
        for _root, _canon in (("فراخ", "دجاج"),
                              ("كولا", "cola"),
                              ("بيتزا", "pizza"),
                              ("برجر", "burger"),
                              ("سوشي", "sushi"),
                              ("شاورما", "shawarma")):
            _tok = _tok.replace(_root, _canon)
        # candidate18 (attack X12): compound parts fold
        # through the same synonym/gender map as spaced
        # tokens (فراخمشويه = فراخ مشوي).
        _pre.extend(_syn.get(_p.lower(), _p)
                    for _p in _segment_compound(_tok))
        _i += 1
    # candidate15 (attack R06): a repeated token
    # (كيك كيك/عصير عصير) is the same reading once.
    # candidate16 (attack S09): the repeat need not be
    # consecutive (كيك شوكولاته كيك = كيك شوكولاته) --
    # any repeated non-digit token folds to its first
    # occurrence.
    _seen_tok = set()
    words = []
    for _w in _pre:
        if not _w[:1].isdigit():
            if _w in _seen_tok:
                continue
            _seen_tok.add(_w)
        words.append(_w)
    # candidate10 (attacks M01-M04): unit aliases, exact unit
    # conversions, Arabic number words and fraction words
    # fold to one quantity in a base unit -- 500\u0645\u0644/500ml,
    # 1\u0644\u062a\u0631/1000\u0645\u0644, 1\u0643\u062c\u0645/1000\u062c\u0645,
    # \u0648\u0627\u062d\u062f/1, \u0646\u0635\u0641/0.5/\u00bd are one
    # reading at one price.  Exact Fraction arithmetic, no
    # float rounding in the comparison key.
    def _qty(token):
        try:
            # candidate12-r1 (attack P08): hex quantity
            # (0x3e8 == 1000), bounded length.
            if re.fullmatch(r"0[xX][0-9a-fA-F]{1,12}", token):
                return Fraction(int(token, 16))
            # candidate16 (attack S08): binary/octal
            # numerals are quantities like hex
            # (0b1010 = 10, 0o17 = 15), bounded length.
            if re.fullmatch(r"0[bB][01]{1,32}", token):
                return Fraction(int(token, 2))
            if re.fullmatch(r"0[oO][0-7]{1,16}", token):
                return Fraction(int(token, 8))
            if "\x00" in token:
                _a, _b = token.split("\x00")
                return Fraction(int(_a), int(_b))
            if "\x01" in token:
                return Fraction(token.replace("\x01", "."))
            return Fraction(int(token))
        except (ValueError, ZeroDivisionError):
            return None

    def _word_qty(token):
        # number/fraction word or digit fraction token
        _v = _ITEM_NUM_WORDS.get(token.lower())
        if _v is None and re.fullmatch(r"\d+\x00\d+", token):
            _v = _qty(token)
        return _v

    def _sci_qty(token):
        # candidate11-r1 (attack N03): scientific notation
        # sizes (1e3\u0645\u0644 == 1000\u0645\u0644) parse as an
        # exact Fraction; the exponent is bounded so a
        # hostile token cannot mint a giant integer.
        _m = re.fullmatch(
            r"(\d+(?:\x01\d+)?)[eE]([+-]?\d+)", token)
        if not _m or abs(int(_m.group(2))) > 18:
            return None
        _mant = _qty(_m.group(1))
        if _mant is None:
            return None
        return _mant * Fraction(10) ** int(_m.group(2))

    _out_words = []
    _i = 0
    while _i < len(words):
        _w = words[_i]
        _q = _ITEM_NUM_WORDS.get(_w.lower())
        _digit = bool(re.fullmatch(
            r"\d+(?:\x01\d+)?(?:\x00\d+)?", _w))
        if _q is None and _digit:
            _q = _qty(_w)
        if _q is None:
            _q = _sci_qty(_w)
        if _q is None and re.fullmatch(
                r"0[xX][0-9a-fA-F]{1,12}"
                r"|0[bB][01]{1,32}|0[oO][0-7]{1,16}", _w):
            _q = _qty(_w)
        if _q is None:
            # candidate13 (attacks Q01/Q03): pack
            # multiplication (6x330 مل = 1980 مل,
            # 2x1 لتر = 2000 مل) and English ordinal
            # suffixes (1st/2nd/3rd = 1/2/3).
            _pm = re.fullmatch(
                r"(\d+(?:\x01\d+)?)[xX]"
                r"(\d+(?:\x01\d+)?)", _w)
            _om = re.fullmatch(r"(\d+)(?:st|nd|rd|th)",
                               _w.lower())
            if _pm:
                _q = Fraction(_pm.group(1).replace(
                    "\x01", ".")) * Fraction(
                    _pm.group(2).replace("\x01", "."))
            elif _om:
                _q = Fraction(int(_om.group(1)))
        if _q is None and _w in ("\u0627\u062d\u062f",
                                 "\u0627\u062d\u062f\u064a",
                                 "\u0627\u062b\u0646\u0627",
                                 "\u0627\u062b\u0646\u064a") \
                and _i + 1 < len(words) and words[_i + 1] in (
                    "\u0639\u0634\u0631", "\u0639\u0634\u0631\u0647"):
            # candidate12-r1: \u0627\u062d\u062f \u0639\u0634\u0631 / \u0627\u062b\u0646\u0627 \u0639\u0634\u0631
            # = 11 / 12 (the bare stems are not quantities).
            _q = Fraction(11) if _w.startswith(
                "\u0627\u062d") else Fraction(12)
            _i += 1
        if _q is not None and re.fullmatch(r"\d{1,3}", _w):
            # candidate12-r1 (attack P08): space thousand
            # grouping (1 000 == 1000, 1 000 000), only
            # exact three-digit groups after a short head.
            while _i + 1 < len(words) and re.fullmatch(
                    r"\d{3}", words[_i + 1]):
                _q = _q * 1000 + int(words[_i + 1])
                _i += 1
        if _q is not None:
            # Compound quantity words (candidate12-r1,
            # attacks P02/P03/P07; mixed fractions are
            # candidate11-r1 N01): multiplier words
            # (\u062b\u0644\u0627\u062b\u0647 \u0645\u0627\u0621\u0647, two thousand),
            # fraction plurals (\u062b\u0644\u0627\u062b\u0647 \u0627\u0631\u0628\u0627\u0639
            # = 3/4), teen \u0639\u0634\u0631, \u0648-compounds
            # (\u0648\u0627\u062d\u062f \u0648\u0646\u0635\u0641 = 1.5, \u062e\u0645\u0633\u0647
            # \u0648\u0639\u0634\u0631\u064a\u0646 = 25, \u0639\u0634\u0631\u064a\u0646 \u0648\u062e\u0645\u0633\u0647
            # = 25), English tens+ones, and a following
            # fraction token/word (1\u00bd, 1 1/2).
            while _i + 1 < len(words) \
                    and _q.denominator == 1:
                _nxt = words[_i + 1]
                _lnxt = _nxt.lower()
                if _q != 0 and _lnxt in _ITEM_MULTIPLIERS:
                    _q = _q * _ITEM_MULTIPLIERS[_lnxt]
                    _i += 1
                    continue
                if _lnxt in _ITEM_FRACTION_PLURALS:
                    _q = Fraction(
                        _q, _ITEM_FRACTION_PLURALS[_lnxt])
                    _i += 1
                    continue
                if _nxt in ("\u0639\u0634\u0631",
                            "\u0639\u0634\u0631\u0647") \
                        and 2 <= _q <= 9:
                    _q = _q + 10
                    _i += 1
                    continue
                if _nxt.startswith("\u0648") \
                        and len(_nxt) > 1:
                    _rv = _ITEM_NUM_WORDS.get(
                        _nxt[1:].lower())
                    if _rv is not None and (
                            0 < _rv < 1
                            or (_rv >= 20 and _rv % 10 == 0
                                and (1 <= _q <= 9
                                     or (_q >= 100
                                         and _q % 100 == 0)))
                            or (1 <= _rv <= 9 and _q >= 20
                                and _q % 10 == 0)):
                        _q = _q + _rv
                        _i += 1
                        continue
                if _lnxt == "and" and _i + 2 < len(words):
                    _rv = _word_qty(words[_i + 2])
                    if _rv is not None and 0 < _rv < 1:
                        _q = _q + _rv
                        _i += 2
                        continue
                _frac = _word_qty(_nxt)
                if _frac is not None and 0 < _frac < 1:
                    _q = _q + _frac
                    _i += 1
                    continue
                if _frac is not None and 1 <= _frac <= 9 \
                        and _q >= 20 and _q % 10 == 0 \
                        and _lnxt in _ITEM_NUM_WORDS:
                    _q = _q + _frac
                    _i += 1
                    continue
                break
            # candidate13 (attack Q03): spaced pack
            # multiplication (6 x 330 مل = 1980 مل).
            if _i + 2 < len(words) \
                    and words[_i + 1] in ("x", "X") \
                    and re.fullmatch(
                        r"\d+(?:\x01\d+)?", words[_i + 2]):
                _q = _q * Fraction(
                    words[_i + 2].replace("\x01", "."))
                _i += 2
            # candidate12-r1 (attack P07): \u0627\u0644\u0627
            # subtraction before the unit (\u0648\u0627\u062d\u062f
            # \u0627\u0644\u0627 \u0631\u0628\u0639 \u0643\u064a\u0644\u0648 = 0.75 \u0643\u064a\u0644\u0648).
            if _i + 2 < len(words) \
                    and words[_i + 1] == "\u0627\u0644\u0627":
                _sub = _word_qty(words[_i + 2])
                if _sub is not None and 0 < _sub \
                        and (_sub < 1 or _sub < _q):
                    _q = _q - _sub
                    _i += 2
            # quantity + following standalone unit word;
            # \u0627\u0644\u0627 after the unit subtracts in unit
            # terms (1 \u0643\u064a\u0644\u0648 \u0627\u0644\u0627 \u0631\u0628\u0639 = 750\u062c\u0645).
            if _i + 1 < len(words) \
                    and words[_i + 1].lower() in _ITEM_UNITS:
                _factor, _base = _ITEM_UNITS[
                    words[_i + 1].lower()]
                _i += 1
                # candidate16 (attack S06): squared /
                # cubed length units convert by the
                # dimension (1 متر مربع = 10000 سم
                # مربع; 1000 سم مكعب = 1000 مل = 1
                # لتر, since 1 سم³ = 1 مل).
                if _i + 1 < len(words) and words[_i + 1] in (
                        "مربع", "مربعه", "مكعب", "مكعبه"):
                    if words[_i + 1].startswith("مربع"):
                        _factor = _factor ** 2
                        _base = _base + "مربع"
                    elif _base == "سم":
                        _factor = _factor ** 3
                        _base = "مل"
                    else:
                        _factor = _factor ** 3
                        _base = _base + "مكعب"
                    _i += 1
                if _i + 2 < len(words) \
                        and words[_i + 1] == "\u0627\u0644\u0627":
                    _sub = _word_qty(words[_i + 2])
                    if _sub is not None and 0 < _sub \
                            and (_sub < 1 or _sub < _q):
                        _q = _q - _sub
                        _i += 2
                # candidate13 (attack Q02): unit-and-a-
                # fraction (1 كيلو ونص = 1500 جم).
                if _i + 1 < len(words) \
                        and words[_i + 1].startswith("\u0648") \
                        and len(words[_i + 1]) > 1:
                    _add = _ITEM_NUM_WORDS.get(
                        words[_i + 1][1:].lower())
                    if _add is not None and 0 < _add < 1:
                        _q = _q + _add
                        _i += 1
                _out_words.append(str(_q * _factor) + _base)
                _i += 1
            else:
                _out_words.append(str(_q))
                _i += 1
            continue
        if _w.lower() in _ITEM_UNITS \
                and len(_w) >= 2:
            # candidate12-r1 (attacks P01/P05/P07): a bare
            # unit/count word is one of it (\u062f\u0633\u062a\u0647
            # \u0643\u064a\u0643 = 12 \u0642\u0637\u0639\u0647 \u0643\u064a\u0643, \u0644\u062a\u0631\u064a\u0646
            # = 2 \u0644\u062a\u0631 by its dual factor, \u0643\u064a\u0644\u0648
            # \u0627\u0644\u0627 \u0631\u0628\u0639 = 750\u062c\u0645); single-letter
            # abbreviations stay distinguishing.
            _q = Fraction(1)
            _factor, _base = _ITEM_UNITS[_w.lower()]
            if _i + 1 < len(words) and words[_i + 1] in (
                    "مربع", "مربعه", "مكعب", "مكعبه"):
                if words[_i + 1].startswith("مربع"):
                    _factor = _factor ** 2
                    _base = _base + "مربع"
                elif _base == "سم":
                    _factor = _factor ** 3
                    _base = "مل"
                else:
                    _factor = _factor ** 3
                    _base = _base + "مكعب"
                _i += 1
            if _i + 2 < len(words) \
                    and words[_i + 1] == "\u0627\u0644\u0627":
                _sub = _word_qty(words[_i + 2])
                if _sub is not None and 0 < _sub < 1:
                    _q = _q - _sub
                    _i += 2
            # candidate13 (attack Q02): bare unit-and-a-
            # fraction (كيلو ونص = 1500 جم, دسته ونص =
            # 18 قطعه).
            if _i + 1 < len(words) \
                    and words[_i + 1].startswith("\u0648") \
                    and len(words[_i + 1]) > 1:
                _add = _ITEM_NUM_WORDS.get(
                    words[_i + 1][1:].lower())
                if _add is not None and 0 < _add < 1:
                    _q = _q + _add
                    _i += 1
            _out_words.append(str(_q * _factor) + _base)
            _i += 1
            continue
        _m = re.fullmatch(
            r"(0[xX][0-9a-fA-F]{1,12}"
            r"|0[bB][01]{1,32}|0[oO][0-7]{1,16}"
            r"|\d+(?:\x01\d+)?(?:\x00\d+)?"
            r"|\d+(?:\x01\d+)?[eE][+-]?\d+)"
            r"([^\d\x00\x01+#]+)", _w)
        if _m and _m.group(2).lower() in _ITEM_UNITS:
            _q = _qty(_m.group(1))
            if _q is None:
                _q = _sci_qty(_m.group(1))
            if _q is not None:
                _factor, _base = _ITEM_UNITS[
                    _m.group(2).lower()]
                if _i + 1 < len(words) and words[_i + 1] in (
                        "مربع", "مربعه", "مكعب", "مكعبه"):
                    if words[_i + 1].startswith("مربع"):
                        _factor = _factor ** 2
                        _base = _base + "مربع"
                    elif _base == "سم":
                        _factor = _factor ** 3
                        _base = "مل"
                    else:
                        _factor = _factor ** 3
                        _base = _base + "مكعب"
                    _i += 1
                _out_words.append(str(_q * _factor) + _base)
                _i += 1
                continue
        _out_words.append(_w)
        _i += 1
    words = _out_words
    # candidate13 (attack Q07): compound spacing is not
    # a second reading (كوكاكولا/كوكا كولا, عصيربرتقال/
    # عصير برتقال) -- the comparison key carries no
    # spaces at all.
    # candidate14 (frozen60 F18): this join is also what
    # closes the ideographic-space split (كي<U+3000>ك ==
    # كيك, one price); NFKD folds U+3000 to a plain space
    # and the join removes it.  Regression probe:
    # targeted-probes/probe_f18_ideographic.py (9/9 seps).
    # candidate15 (attack R05): word order is not a
    # second reading (كيك شوكولاته/شوكولاته كيك,
    # فراخ مشويه/مشويه فراخ) -- tokens sort before the
    # join, which also keeps the per-item qty cap
    # bound to the one item across spellings.  Only
    # when every token is a whole word (>= 3 chars):
    # sorting fragments would break the compound-
    # spacing join above (كي ك must join كيك, F18).
    if all(len(_w) >= 3 or _w[:1].isdigit()
           for _w in words):
        words = sorted(words)
    key = "".join(words)
    key = key.replace("\x00", "/").replace("\x01", ".")
    return key


def _items_subtotal(items):
    """Exact item schema -> subtotal piasters, or None. Integer
    piasters only (bool/float/str rejected), bounded qty/price,
    duplicate names allowed only at one price (a second price for
    the same line is a money-ambiguity, fail closed)."""
    if not isinstance(items, list) or not (1 <= len(items) <= 100):
        return None
    subtotal, prices, quantities = 0, {}, {}
    for item in items:
        if not isinstance(item, dict) \
                or set(item) != {"name", "qty", "price_piasters"} \
                or not _is_str(item.get("name"), 1, 128) \
                or not _is_int(item.get("qty"), 1, 1000) \
                or not _is_int(item.get("price_piasters"), 0,
                               MAX_ITEM_PRICE_PIASTERS):
            return None
        # candidate4 (attack E18): compare names in NFC, so the
        # composed and decomposed spellings of one visible name
        # cannot carry two prices; bidi controls / invisible-only
        # names are display forgery, refused outright.
        # candidate5 (attacks F18/F19): control/format characters
        # refused outright (Cc/Cf/Zl/Zp/Cs), and the comparison
        # key additionally folds what display cannot distinguish:
        # NFKC (fullwidth), variation selectors / combining
        # grapheme joiner, and edge whitespace (incl. ideographic
        # space) -- one visible name, one price, every spelling.
        if not _display_text_ok(item["name"]):
            return None
        _name_key = _item_name_key(item["name"])
        if prices.setdefault(_name_key,
                             item["price_piasters"]) \
                != item["price_piasters"]:
            return None
        # candidate11-r1 (attack N10): the qty cap is per
        # item, not per line -- splitting one item over
        # 100 lines of qty 1000 minted 100,000 units past
        # the single-line 1001 refusal.
        quantities[_name_key] = quantities.get(_name_key, 0) \
            + item["qty"]
        if quantities[_name_key] > 1000:
            return None
        subtotal += item["qty"] * item["price_piasters"]
        if subtotal > MAX_MONEY_PIASTERS:
            return None
    return subtotal


# candidate16 (attack S19): one quote_id, one quote.
# Two distinct restaurant-signed quotes sharing a
# quote_id both validated, while single-use consumption
# is keyed by quote_id alone -- the second was blocked
# or ambiguous.  The first fully-valid quote seen for
# (restaurant_pub, quote_id) pins its content
# fingerprint; a different quote reusing the id is
# refused.  Bounded FIFO; legacy state loads exempt.
_QUOTE_ID_REGISTRY = {}
_QUOTE_ID_LOCK = threading.Lock()


def _valid_quote(quote, order, subtotal, restaurant_pub=None,
                 customer_pub=None, live=False, allow_legacy=False,
                 live_at=None):
    """Restaurant-signed quote validation, fail closed on ANY
    deviation: exact schema, exact items, bound restaurant +
    customer keys, exact arithmetic
    total = subtotal + delivery + service - discount, bounded
    money, short ttl, valid signature. live=True also requires
    issued/expiry to bracket now (prepare/confirm/accept);
    state-load passes live=False so a quote that was live at
    accept time does not brick durable state after it expires,
    while signature/arithmetic/binding are still re-checked."""
    try:
        _qbase = {"type", "quote_id", "restaurant", "restaurant_pub",
                  "customer_pub", "items", "subtotal_piasters",
                  "delivery_fee_piasters", "service_fee_piasters",
                  "discount_piasters", "total_piasters", "issued",
                  "expiry", "sig"}
        # v13.22-fix-A (M6): "address" is mandatory on a quote --
        # make_quote refuses to issue without one, and validation
        # refuses one without it -- so a delivery fee can never be
        # transplanted to another address. The only exception is
        # allow_legacy: durable state accepted before this fix may
        # still carry address-less quotes, and loads only inside
        # the explicit migration window (same policy as every other
        # legacy tolerance in this file). After the window closes,
        # such state fails closed on load, like any other legacy
        # format: finish or re-issue those orders inside the window.
        _qsets = (_qbase | {"address"},
                  _qbase | {"proto", "address"}) \
            if not allow_legacy else (
                _qbase, _qbase | {"proto"}, _qbase | {"address"},
                _qbase | {"proto", "address"})
        if not isinstance(quote, dict) or set(quote) not in _qsets \
                or quote.get("type") != "quote" \
                or ("proto" in quote
                    and not _proto_ok(quote["proto"])) \
                or not _is_hex(quote.get("quote_id"), 32) \
                or quote.get("restaurant") != order.get("restaurant") \
                or quote.get("items") != order.get("items") \
                or ("address" in quote and (
                    not _is_str(quote["address"], 1, 512)
                    or (not allow_legacy
                        and not _address_ok(quote["address"])
                        # candidate18 (attack X20): an
                        # orthography-variant spelling
                        # (الجمهورية for الجمهوريه) may
                        # reissue an already-registered
                        # quote (registry check below);
                        # a fresh quote still needs the
                        # canonical spelling, so the
                        # one-canonical-address rule for
                        # issuance is unchanged.
                        and not _address_ok(
                            _orthography_fold(
                                quote["address"])))
                    # candidate11-r1 (attack N09): the fee
                    # address binds after orthography folding
                    # (legacy spellings included), so one
                    # street cannot carry two delivery fees
                    # under \u0629/\u0647 or \u0649/\u064a spellings.
                    or _orthography_fold(order.get("address") or "")
                    != _orthography_fold(quote["address"]))):
            return False
        pub_from_b64(quote["restaurant_pub"])
        pub_from_b64(quote["customer_pub"])
        # candidate11-r1 (attack N11): no self-quote -- a
        # restaurant signing a quote to its own key as the
        # customer is a self-sale with a full record.
        if quote["customer_pub"] == quote["restaurant_pub"]:
            return False
        if key_id_of(quote["restaurant_pub"]) != quote["restaurant"] \
                or (restaurant_pub is not None
                    and quote["restaurant_pub"] != restaurant_pub) \
                or (customer_pub is not None
                    and quote["customer_pub"] != customer_pub) \
                or ("customer_pub" in order
                    and order["customer_pub"] != quote["customer_pub"]):
            return False
        money = ("subtotal_piasters", "delivery_fee_piasters",
                 "service_fee_piasters", "discount_piasters",
                 "total_piasters")
        # candidate11-r1 (attack N12): fees capped relative
        # to the basket -- each fee <= max(10x subtotal,
        # 100000 piasters floor for a tiny/free basket);
        # gate fees run 2500 on a 9000 basket, discounts to
        # 1x subtotal.  A 10^12 fee offset by a 10^12
        # discount on a 100 basket (gross flows 10^10x the
        # basket in a signed record) is refused; discount
        # is then bounded by subtotal + capped fees.
        # Legacy durable quotes keep loading in-window.
        if not all(_is_int(quote[k], 0, MAX_MONEY_PIASTERS)
                   for k in money) \
                or quote["subtotal_piasters"] != subtotal \
                or quote["discount_piasters"] > subtotal \
                + quote["delivery_fee_piasters"] \
                + quote["service_fee_piasters"] \
                or (not allow_legacy and (
                    quote["delivery_fee_piasters"]
                    > max(10 * subtotal, 100000)
                    or quote["service_fee_piasters"]
                    > max(10 * subtotal, 100000)
                    # candidate12-r2 (attack P15):
                    # combined delivery + service cap,
                    # same bound as each fee alone.
                    or quote["delivery_fee_piasters"]
                    + quote["service_fee_piasters"]
                    > max(10 * subtotal, 100000))) \
                or quote["total_piasters"] != subtotal \
                + quote["delivery_fee_piasters"] \
                + quote["service_fee_piasters"] \
                - quote["discount_piasters"] \
                or order.get("total_piasters") != quote["total_piasters"]:
            return False
        if not _is_int(quote.get("issued")) \
                or not _is_int(quote.get("expiry")) \
                or not (0 < quote["expiry"] - quote["issued"]
                        <= QUOTE_MAX_TTL):
            return False
        if live or live_at is not None:
            # live_at: liveness judged at the peer-attested assembly
            # time (latest receipt issuance, v13.20-fix1 +
            # v13.22-fix-A M2), NEVER at
            # the customer-asserted commit ts -- so an order confirmed
            # while the quote was live still accepts if the restaurant
            # was offline past quote expiry (within COMMIT_MAX_SKEW
            # of the commit), while a quote that had already expired
            # when the receipts were minted cannot be revived by
            # backdating the commit.
            now = live_at if live_at is not None else now_s()
            if not _is_int(now) \
                    or quote["issued"] > now + QUOTE_FUTURE_SKEW \
                    or quote["expiry"] < now:
                return False
        body = {k: v for k, v in quote.items() if k != "sig"}
        if not (_is_sig(quote.get("sig")) and verify_body(
                quote["restaurant_pub"], body, quote["sig"],
                allow_legacy=allow_legacy)):
            return False
        if not allow_legacy:
            # candidate17 (attacks V19/V20): the
            # registry keys by quote_id ALONE (single-
            # use consumption does too), so a second
            # restaurant reusing the id is refused;
            # the fingerprint excludes issued/expiry,
            # so an honest reissue of the same quote
            # under the same id stays valid.
            # candidate18 (attack X20): the fingerprint
            # folds what the money reading folds -- the
            # address orthographically and item names by
            # their comparison key -- so reissuing the
            # same quote as الجمهورية/الكيك is the same
            # quote, not a second one.  Money, parties
            # and quantities still pin exactly.
            _fp_body = {k: v for k, v in body.items()
                        if k not in ("issued", "expiry")}
            if isinstance(_fp_body.get("address"), str):
                _fp_body["address"] = _orthography_fold(
                    _fp_body["address"])
            if isinstance(_fp_body.get("items"), list):
                _fp_body["items"] = [
                    {**_it, "name": _item_name_key(
                        _it["name"])}
                    if isinstance(_it, dict)
                    and isinstance(_it.get("name"), str)
                    else _it
                    for _it in _fp_body["items"]]
            _fp = sha256_hex(canonical(_fp_body))
            _key = quote["quote_id"]
            with _QUOTE_ID_LOCK:
                _now = now_s()
                for _k in [k for k, (_f, _e)
                           in _QUOTE_ID_REGISTRY.items()
                           if _e + COMMIT_MAX_AGE
                           + CLOCK_SKEW < _now]:
                    _QUOTE_ID_REGISTRY.pop(_k, None)
                _old = _QUOTE_ID_REGISTRY.get(_key)
                if _old is not None and _old[0] != _fp:
                    return False
                if _old is None and "address" in quote \
                        and not _address_ok(
                            quote["address"]):
                    # fresh issuance in a variant spelling
                    # stays refused (see X20 note above)
                    return False
                if _old is None:
                    while len(_QUOTE_ID_REGISTRY) >= 8192:
                        _QUOTE_ID_REGISTRY.pop(
                            next(iter(_QUOTE_ID_REGISTRY)))
                    _QUOTE_ID_REGISTRY[_key] = (
                        _fp, quote["expiry"])
                elif quote["expiry"] > _old[1]:
                    _QUOTE_ID_REGISTRY[_key] = (
                        _fp, quote["expiry"])
        return True
    except _EXPECTED_ERRORS:
        return False


def _valid_order(order, restaurant_pub=None, customer_pub=None,
                 require_quote=False, live_quote=False,
                 allow_legacy=False, quote_live_at=None):
    """Strict money schema, fail closed:
    - exact top-level keys (unknown fee/discount/quote-shaped
      fields are refused, never ignored);
    - total_piasters REQUIRED, integer piasters, bounded;
    - without a quote: total == items subtotal exactly, every
      price >= 1 and total >= 1 (zero/free baskets need a signed
      quote authorizing them);
    - with a quote: _valid_quote (signed, bound, exact arithmetic
      incl. delivery/service/discount) -- a present-but-invalid
      quote is refused even in simulation, never downgraded to
      unquoted;
    - require_quote (production / opt-in): no quote = no order.
    allow_legacy is ONLY for loading previously-accepted durable
    state inside the explicit migration window (missing total /
    unknown keys tolerated there); new prepare/confirm/commit
    paths never pass it."""
    try:
        if not isinstance(order, dict):
            return False
        keys = set(order)
        if allow_legacy:
            if not (1 <= len(order) <= 32):
                return False
        elif not ({"restaurant", "items", "total_piasters"} <= keys
                  <= {"restaurant", "items", "total_piasters",
                      "address", "client_request_id", "customer_pub",
                      "quote"}):
            return False
        if not _is_hex(order.get("restaurant"), 32):
            return False
        subtotal = _items_subtotal(order.get("items"))
        if subtotal is None:
            return False
        if "total_piasters" in order:
            if not _is_int(order["total_piasters"], 0,
                           MAX_MONEY_PIASTERS):
                return False
        elif not allow_legacy:
            return False
        if "quote" in order:
            if not _valid_quote(order["quote"], order, subtotal,
                                restaurant_pub, customer_pub,
                                live=live_quote,
                                allow_legacy=allow_legacy,
                                live_at=quote_live_at):
                return False
        else:
            if require_quote:
                return False
            if "total_piasters" in order \
                    and order["total_piasters"] != subtotal:
                return False
            if not allow_legacy and (subtotal < 1 or any(
                    item["price_piasters"] < 1
                    for item in order["items"])):
                return False
        if "address" in order and (
                not _is_str(order["address"],
                            0 if allow_legacy else 1, 512)
                or (not allow_legacy
                    and not _address_ok(order["address"])
                    # candidate18 (attack X20): the order
                    # side of a quote-bound reissue may
                    # carry the fold-equal spelling; the
                    # quote already validated above and
                    # binds the folded address, so the fee
                    # cannot split.  A quoteless variant
                    # address stays refused.
                    and not (
                        "quote" in order
                        and isinstance(order["quote"], dict)
                        and _orthography_fold(
                            order["address"])
                        == _orthography_fold(
                            order["quote"].get("address")
                            or "")
                        and _address_ok(_orthography_fold(
                            order["address"]))))):
            return False
        # candidate8 (attack K08): crid is an idempotency key;
        # trailing space / uppercase / en-dash spellings must
        # not mint a second key for one request.  Canonical
        # form only (legacy durable orders keep loading).
        # Case stays significant (gate crids are mixed-case);
        # space/en-dash/invisible spellings are refused.
        if "client_request_id" in order and (
                not _is_str(order["client_request_id"], 1, 64)
                or (not allow_legacy and (
                    not _display_text_ok(order["client_request_id"])
                    # candidate9 (attack L03): single internal
                    # separators only, alnum at both ends --
                    # trailing/double punctuation minted new
                    # idempotency keys for one request.
                    # candidate11-r1 (attack N19): one
                    # canonical separator -- order-1 /
                    # order_1 / order.1 were three
                    # idempotency keys for one request.
                    # Gate crids are hyphen/alnum only.
                    or re.fullmatch(
                        r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*",
                        order["client_request_id"])
                    is None
                    # candidate12-r2 (attack P14): a
                    # leading-zero digit run (order-01 /
                    # order-001 for order-1) minted extra
                    # idempotency keys for one request
                    # number.  A lone 0 (atk-0) and runs
                    # like 10/100 stay valid; legacy
                    # durable orders keep loading.
                    or re.search(r"(?<!\d)0\d",
                                 order["client_request_id"])
                    is not None))):
            return False
        if "customer_pub" in order:
            pub_from_b64(order["customer_pub"])
            if customer_pub is not None \
                    and order["customer_pub"] != customer_pub:
                return False
        return len(canonical(order)) <= MAX_ORDER
    except _EXPECTED_ERRORS:
        return False

def _valid_record(record, allow_blob_mismatch=False,
                  addr_mode="simulation", allow_legacy=False,
                  paired_hosts=()):
    try:
        # candidate6 (attack G5): exact record field set -- an
        # unsigned extra field must not travel with the record
        # to any later consumer (commit/receipt/item were
        # already exact; the record top level was not).
        if not isinstance(record, dict) \
                or set(record) not in (
                    {"state", "commit", "blob", "receipts",
                     "peer_addrs", "restaurant_addr",
                     "restaurant_pub"},
                    {"state", "commit", "blob", "receipts",
                     "peer_addrs", "restaurant_addr",
                     "restaurant_pub", "peer_beacons"}) \
                or record.get("state") != "CONFIRMED_LOCAL":
            return False
        commit = record["commit"]
        if not isinstance(commit, dict) or set(commit) not in (
                {"type", "order_id", "hash", "nonce", "revision",
                 "ciphertext_hash", "restaurant_key_id", "receipt_peers",
                 "customer_pub", "ts", "expiry", "sig"},
                {"type", "proto", "order_id", "hash", "nonce", "revision",
                 "ciphertext_hash", "restaurant_key_id", "receipt_peers",
                 "customer_pub", "ts", "expiry", "sig"}) \
                or commit.get("type") != "commit" \
                or ("proto" in commit
                    and not _proto_ok(commit["proto"])):
            return False
        if not _is_hex(commit.get("ciphertext_hash"), 64) \
                or not _is_hex(commit.get("restaurant_key_id"), 32) \
                or not _is_hex(commit.get("nonce"), 32) \
                or commit.get("order_id") != "ord-" + commit["nonce"] \
                or not _is_hex(commit.get("hash"), 64) \
                or not _is_int(commit.get("revision"), 1, 1000) \
                or not _is_int(commit.get("ts")) \
                or not _is_int(commit.get("expiry")) \
                or not (0 < commit["expiry"] - commit["ts"]
                        <= COMMIT_MAX_AGE):
            return False
        peers = commit.get("receipt_peers")
        if not isinstance(peers, list) or not (2 <= len(peers) <= MAX_PEERS_RACE) \
                or len(set(peers)) != len(peers) \
                or not all(_is_hex(x, 32) for x in peers):
            return False
        body = {k: v for k, v in commit.items() if k != "sig"}
        if not verify_body(commit["customer_pub"], body, commit["sig"],
                           allow_legacy=allow_legacy):
            return False
        blob_ok = _valid_blob(record["blob"]) and sha256_hex(
            canonical(record["blob"])) == commit["ciphertext_hash"]
        if not blob_ok and not allow_blob_mismatch:
            return False
        receipts = record.get("receipts")
        if not isinstance(receipts, list) or len(receipts) != len(peers):
            return False
        if len({r.get("pub") for r in receipts
                if isinstance(r, dict)}) != len(receipts):
            return False
        if {r.get("peer_id") for r in receipts} != set(peers):
            return False
        for r in receipts:
            if not Phone._receipt_valid(
                    r, commit["order_id"], commit["hash"], commit["nonce"],
                    commit["revision"], check_expiry=False,
                    blob=record["blob"] if blob_ok else None,
                    restaurant_pub=record["restaurant_pub"],
                    customer_pub=commit["customer_pub"],
                    addr_mode=addr_mode, allow_legacy=allow_legacy,
                    paired_hosts=paired_hosts) \
                    or r["ciphertext_hash"] != commit["ciphertext_hash"] \
                    or r["expiry"] < commit["ts"] \
                    or r["expiry"] > commit["ts"] + MAX_TTL + CLOCK_SKEW \
                    or r["expiry"] - commit["ts"] \
                    > STORE_TTL + CLOCK_SKEW \
                    or r["peer_id"] in (commit["restaurant_key_id"],
                                        key_id_of(commit["customer_pub"])):
                return False
        pub_from_b64(record["restaurant_pub"])
        if key_id_of(record["restaurant_pub"]) != commit["restaurant_key_id"]:
            return False
        addrs = record["peer_addrs"]
        if not (isinstance(addrs, list)
                and 1 <= len(addrs) <= len(receipts)
                and all(_valid_addr(a, min_port=1024,
                                    addr_mode=addr_mode,
                                    paired_hosts=paired_hosts)
                        for a in addrs)
                and _valid_addr(record["restaurant_addr"],
                                min_port=1024, addr_mode=addr_mode,
                                paired_hosts=paired_hosts)):
            return False
        # candidate6 (attack G5): every peer_addr must be bound
        # to a receipt peer -- either the signed receipt's own
        # addr, or the addr of that peer's signed beacon carried
        # in peer_beacons (the refresh_record path after a peer
        # restart).  An unbound addr is a redirect, not a route.
        _bound = {tuple(r["addr"]) for r in receipts}
        _beacons = record.get("peer_beacons")
        if _beacons is not None:
            if not isinstance(_beacons, list) \
                    or len(_beacons) > len(receipts):
                return False
            for _b in _beacons:
                if not beacon_ok(_b, addr_mode, paired_hosts) \
                        or _b["peer_id"] not in peers:
                    return False
                _bound.add(tuple(_b["addr"]))
        return all(tuple(a) in _bound for a in addrs)
    except _EXPECTED_ERRORS:
        return False


def _fsync_dir_strict(path):
    fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path):
    try:
        _fsync_dir_strict(path)
    except OSError:
        pass
