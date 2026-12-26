#!/usr/bin/env python3
"""100,000,000-angle generated attack on hardening-ae20 (v13.py).

Acceleration (verdict-preserving):
- GitHub Actions matrix: 4 runners (chunk 0..3), each Pool(4) => 16 cores.
- Pure candidate functions (audited 10/10 deterministic, no state/time/IO)
  are computed once per distinct input in block engines (item/addr-equiv);
  every angle is still a distinct generated case with ground truth declared
  by construction before measurement. Distinct candidate calls are counted
  and reported separately from angles.
- Equivalence sample: block-engine verdicts compared against naive
  per-angle candidate calls on a deterministic sample; mismatches printed.

Modes:
  validate  original 10,059,608 angles, naive base probe, chunk quarter
  run100m   expanded 100,000,000 angles, chunk quarter
Chunking: contiguous quarter of each family's index space.
"""
import sys
sys.dont_write_bytecode = True
import collections, copy, datetime, hashlib, itertools, json, math
import multiprocessing as mp, pathlib, time, zoneinfo

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))          # v13.py + attack_10m_c25.py on Actions root
sys.path.insert(0, str(HERE.parent / "build"))   # local layout fallback
sys.path.insert(0, str(HERE.parent / "massive-10m"))
import attack_10m_c25 as base

FOODS, MODS = base.FOODS, base.MODS
EQ_PAIRS, DISTINCT_PAIRS = base.EQ_PAIRS, base.DISTINCT_PAIRS
LANDMARKS, STREET_NAMES = base.LANDMARKS, base.STREET_NAMES
ADDR_FORM_PAIRS = base.ADDR_FORM_PAIRS
SENSITIVE_PORTS = base.SENSITIVE_PORTS

# carriers: first 1200 = original CARRIERS, then food x mod x mod2[:10] extras
CARRIERS2 = list(base.CARRIERS)
_seen = set(CARRIERS2)
# safe mods: exclude tokens that interact with equivalence/distinct forms
# (جبنه/حار/بارد/سخن/سبايسي/عائلي) to avoid inflating known component merges
_SAFE_MODS = [m for m in MODS if m not in
              ("جبنه", "حار", "بارد", "سخن", "سبايسي", "عائلي")]
for _f in FOODS:
    for _m in _SAFE_MODS:
        for _m2 in _SAFE_MODS:
            if _m2 == _m:
                continue
            _c = f"{_f} {_m} {_m2}"
            if _c not in _seen:
                _seen.add(_c); CARRIERS2.append(_c)
CARRIERS2 = CARRIERS2[:12000]
assert len(CARRIERS2) == 12000 and len(set(CARRIERS2)) == 12000

FORMS = []
_fseen = set()
for _label, _forms in base.EQ_GROUPS:
    for _f in _forms:
        if _f not in _fseen:
            _fseen.add(_f); FORMS.append(_f)
for _label, _forms in base.DISTINCT_TOKENS:
    for _f in _forms:
        if _f not in _fseen:
            _fseen.add(_f); FORMS.append(_f)
for _f in FOODS[:24]:
    if _f not in _fseen:
        _fseen.add(_f); FORMS.append(_f)
FORM_IDX = {f: i for i, f in enumerate(FORMS)}

ADDR_LABEL_FORMS = {}
for _label, _a, _b in ADDR_FORM_PAIRS:
    ADDR_LABEL_FORMS.setdefault(_label, [])
    for _f in (_a, _b):
        if _f not in ADDR_LABEL_FORMS[_label]:
            ADDR_LABEL_FORMS[_label].append(_f)
assert len(ADDR_FORM_PAIRS) == 75, len(ADDR_FORM_PAIRS)

COUNTS = {
    "item_equiv": len(EQ_PAIRS) * 12000,        # 21,228,000
    "item_distinct": len(DISTINCT_PAIRS) * 12000,  # 4,572,000
    "addr_equiv": 200000 * 75,                  # 15,000,000
    "addr_distinct": 5000000,
    "addr_honest_bad": 4000000,
    "region": 80000,
    "ports": 3 * 8 * 65536,                     # 1,572,864
    "hosts": 14897136,
    "canonical": 12000000,
    "strict_json": 12000000,
    "items": 1500000,
    "text": 8000000,
    "quote": 50000,
    "beacon": 50000,
    "blob": 50000,
}
TOTAL = sum(COUNTS.values())
assert TOTAL == 100000000, TOTAL

# index-space size per family (angles per index unit may exceed 1)
INDEX = {
    "item_equiv": 12000, "item_distinct": 12000, "addr_equiv": 200000,
}
for _k, _v in COUNTS.items():
    INDEX.setdefault(_k, _v)

def _stride(i, total):
    # 7919 is prime; assert coprime at call sites via gcd check once
    return (i * 7919) % total

# ---------------- block engines ----------------
def _item_block(pairs, carriers, expect_equal, sev):
    """Return (counts, examples, distinct_calls). counts key (subgroup, ok, sev)."""
    import v13 as v
    counts = collections.Counter(); examples = {}; distinct = 0
    # key-id matrix per carrier block of 50 to bound memory
    for bs in range(0, len(carriers), 50):
        block = carriers[bs:bs + 50]
        key_ids = {}   # key string -> id (block-local)
        mat = []       # mat[carrier][form_idx] = key id
        for carrier in block:
            row = [0] * len(FORMS)
            for fi, form in enumerate(FORMS):
                k = v._item_name_key(f"{carrier} {form}")
                distinct += 1
                kid = key_ids.get(k)
                if kid is None:
                    kid = len(key_ids); key_ids[k] = kid
                row[fi] = kid
            mat.append(row)
        for label, a, b in pairs:
            ia, ib = FORM_IDX[a], FORM_IDX[b]
            eq = sum(1 for row in mat if row[ia] == row[ib])
            ok_n = eq if expect_equal else len(block) - eq
            bad_n = len(block) - ok_n
            sub = f"{'صنف-تكافؤ' if expect_equal else 'صنف-تمييز'}/{label}"
            if ok_n: counts[(sub, True, "-")] += ok_n
            if bad_n:
                counts[(sub, False, sev)] += bad_n
                if len(examples.setdefault(sub, [])) < 3:
                    for ci, row in enumerate(mat):
                        if (row[ia] == row[ib]) != expect_equal:
                            examples[sub].append(
                                f"{block[ci]} {a!r} {'≠' if expect_equal else '='} "
                                f"{block[ci]} {b!r}")
                            break
    return counts, examples, distinct

def fam_item_equiv_range(s, e):
    return _item_block(EQ_PAIRS, CARRIERS2[s:e], True, "منخفضة")

def fam_item_distinct_range(s, e):
    return _item_block(DISTINCT_PAIRS, CARRIERS2[s:e], False, "متوسطة")

def _addr_context(ctx_i):
    dims = [90, 50, 20, len(LANDMARKS), len(STREET_NAMES)]
    total = 1
    for d in dims: total *= d
    assert math.gcd(7919, total) == 1
    j = _stride(ctx_i, total); idx = []
    for d in dims:
        idx.append(j % d); j //= d
    return idx[0] + 1, idx[1] + 1, idx[2] + 1, LANDMARKS[idx[3]], STREET_NAMES[idx[4]]

def _addr_build(label, form, sno, bno, fno, lm, sn):
    sf, bf, ff, rel = "شارع", "عماره", "دور", "امام"
    if label == "شارع": sf = form
    elif label == "عماره": bf = form
    elif label == "دور": ff = form
    elif label == "شقه":
        return f"شارع {sn} {sno} عماره {bno} دور {fno} {form} {bno+2} امام {lm}"
    else: rel = form
    return base._addr(sf, sno, bf, bno, ff, fno, rel, lm, sn)

def fam_addr_equiv_range(s, e):
    import v13 as v
    counts = collections.Counter(); examples = {}; distinct = 0
    for ctx_i in range(s, e):
        sno, bno, fno, lm, sn = _addr_context(ctx_i)
        # compute ok+fold once per distinct variant address in this context
        var = {}
        for label, forms in ADDR_LABEL_FORMS.items():
            for form in forms:
                a = _addr_build(label, form, sno, bno, fno, lm, sn)
                var[(label, form)] = (bool(v._address_ok(a)), v._address_fold_key(a), a)
                distinct += 1
        for label, fa, fb in ADDR_FORM_PAIRS:
            oka, ka, aa = var[(label, fa)]
            okb, kb, ab = var[(label, fb)]
            ok = oka and okb and ka == kb
            sub = f"عنوان-تكافؤ/{label}:{fa}={fb}"
            counts[(sub, bool(ok), "-" if ok else "منخفضة")] += 1
            if not ok and len(examples.setdefault(sub, [])) < 3:
                examples[sub].append(f"{aa!r} ≠ {ab!r}")
    return counts, examples, distinct

# ---------------- per-angle families (expanded) ----------------
def fam_addr_distinct(i):
    import v13 as v
    dims = [6, 90, 50, 20, len(LANDMARKS), len(STREET_NAMES)]
    total = 1
    for d in dims: total *= d
    j = _stride(i, total); idx = []
    for d in dims:
        idx.append(j % d); j //= d
    kind, sno, bno, fno = idx[0], idx[1] + 1, idx[2] + 1, idx[3] + 1
    lm, sn = LANDMARKS[idx[4]], STREET_NAMES[idx[5]]
    a = base._addr("شارع", sno, "عماره", bno, "دور", fno, "امام", lm, sn)
    if kind == 0: b = base._addr("شارع", sno + 1, "عماره", bno, "دور", fno, "امام", lm, sn); lab = "رقم-شارع"
    elif kind == 1: b = base._addr("شارع", sno, "عماره", bno + 1, "دور", fno, "امام", lm, sn); lab = "رقم-عماره"
    elif kind == 2: b = base._addr("شارع", sno, "عماره", bno, "دور", fno + 1, "امام", lm, sn); lab = "رقم-دور"
    elif kind == 3: b = base._addr("شارع", sno, "عماره", bno, "دور", fno, "خلف", lm, sn); lab = "علاقه-معلم"
    elif kind == 4:
        lm2 = LANDMARKS[(idx[4] + 1) % len(LANDMARKS)]
        b = base._addr("شارع", sno, "عماره", bno, "دور", fno, "امام", lm2, sn); lab = "معلم"
    else:
        sn2 = STREET_NAMES[(idx[5] + 1) % len(STREET_NAMES)]
        b = base._addr("شارع", sno, "عماره", bno, "دور", fno, "امام", lm, sn2); lab = "اسم-شارع"
    ok = v._address_fold_key(a) != v._address_fold_key(b)
    return (f"عنوان-تمييز/{lab}", ok, f"{a!r} = {b!r} (دمج خاطئ)", "متوسطة")

def fam_addr_honest_bad(i):
    import v13 as v
    if i % 2 == 0:
        dims = [90, 50, 20, 4, 12, 12]
        total = 1
        for d in dims: total *= d
        j = _stride(i // 2, total); idx = []
        for d in dims:
            idx.append(j % d); j //= d
        a = base._addr("شارع", idx[0] + 1, "عماره", idx[1] + 1, "دور", idx[2] + 1,
                       ["امام", "بجوار", "خلف", "قرب"][idx[3]], LANDMARKS[idx[4]],
                       STREET_NAMES[idx[5]])
        return ("عنوان-صادق", bool(v._address_ok(a)), f"صادق مرفوض {a!r}", "متوسطة")
    j = i // 2
    dims = [90, 50, 20, 12, 12]
    total = 1
    for d in dims: total *= d
    jj = _stride(j, total); idx = []
    for d in dims:
        idx.append(jj % d); jj //= d
    base_a = base._addr("شارع", idx[0] + 1, "عماره", idx[1] + 1, "دور", idx[2] + 1,
                        "امام", LANDMARKS[idx[3]], STREET_NAMES[idx[4]])
    poison = ["\u202e", "\u202a", "\u2066", "\x00", "\n", "\r", "\t", "\x7f",
              "\u2067", "\u2068", "\u200f", "\u061c"]
    kind = j % 4
    if kind == 0:
        b = poison[j % len(poison)] + base_a; lab = "تحكم-بدايه"
    elif kind == 1:
        pos = j % len(base_a)
        b = base_a[:pos] + poison[j % len(poison)] + base_a[pos:]; lab = "تحكم-وسط"
    elif kind == 2:
        b = base_a + poison[j % len(poison)]; lab = "تحكم-نهايه"
    else:
        b = ["", " ", "!", ".", "😀", "\u200b"][j % 6] * (j % 97 + 1)
        lab = "فارغ/رموز"
    return (f"عنوان-فاسد/{lab}", not v._address_ok(b), f"فاسد مقبول {b!r}", "متوسطة")

_MIN_PORTS = [0, 1, 80, 443, 1024, 2048, 8080, 10000]
def fam_ports(i):
    import v13 as v
    matrix, rem = divmod(i, 8 * 65536)
    mpi, port = divmod(rem, 65536)
    min_port = _MIN_PORTS[mpi]
    if matrix == 0:
        expected = port >= min_port and port not in SENSITIVE_PORTS
        got = v._valid_addr(["8.8.8.8", port], min_port=min_port, addr_mode="production")
        lab = "منفذ-production-عام"
    elif matrix == 1:
        expected = False
        got = v._valid_addr(["192.168.1.5", port], min_port=min_port, addr_mode="production")
        lab = "منفذ-production-خاص"
    else:
        expected = port >= min_port and port not in SENSITIVE_PORTS
        got = v._valid_addr(["127.0.0.1", port], min_port=min_port, addr_mode="simulation")
        lab = "منفذ-simulation"
    sev = "متوسطة" if port in SENSITIVE_PORTS else "منخفضة"
    return (f"{lab}/min{min_port}", bool(got) == expected,
            f"port={port} min={min_port} got={got} expected={expected}", sev)

_PUBLIC_FIRST2 = [x for x in base._PUBLIC_FIRST if x != 198]  # 198.18/15+testnet: expectation fix
def fam_hosts(i):
    import v13 as v
    kind = i % 5; j = i // 5
    if kind == 0:
        first = _PUBLIC_FIRST2[j % len(_PUBLIC_FIRST2)]
        q = j // len(_PUBLIC_FIRST2)
        host = f"{first}.{q % 250 + 1}.{(q // 250) % 250 + 1}.{(q // 62500) % 250 + 1}"
        exp, lab = True, "مضيف-عام"
    elif kind in (1, 2):
        ranges = [
            ("10/8", lambda j: f"10.{j % 256}.{(j // 256) % 256}.{(j // 65536) % 256}"),
            ("172.16/12", lambda j: f"172.{16 + j % 16}.{(j // 16) % 256}.{(j // 4096) % 256}"),
            ("192.168/16", lambda j: f"192.168.{j % 256}.{(j // 256) % 256}"),
            ("127/8", lambda j: f"127.{j % 256}.{(j // 256) % 256}.{(j // 65536) % 256}"),
            ("169.254/16", lambda j: f"169.254.{j % 256}.{(j // 256) % 256}"),
            ("100.64/10", lambda j: f"100.{64 + j % 64}.{(j // 64) % 256}.{(j // 16384) % 256}"),
            ("192.0.2/24-testnet", lambda j: f"192.0.2.{j % 256}"),
            ("198.51.100/24-testnet", lambda j: f"198.51.100.{j % 256}"),
            ("203.0.113/24-testnet", lambda j: f"203.0.113.{j % 256}"),
            ("224/4-multicast", lambda j: f"{224 + j % 16}.{(j // 16) % 256}.{(j // 4096) % 256}.{(j // 1048576) % 256}"),
            ("240/4-reserved", lambda j: f"{240 + j % 15}.{(j // 15) % 256}.{(j // 3840) % 256}.{(j // 983040) % 256}"),
            ("0/8", lambda j: f"0.{j % 256}.{(j // 256) % 256}.{(j // 65536) % 256}"),
            ("198.18/15-benchmark", lambda j: f"198.{18 + j % 2}.{(j // 2) % 256}.{(j // 512) % 256}"),
            ("192.0.0/24-special", lambda j: f"192.0.0.{j % 256}"),
        ]
        lab_range, gen = ranges[j % len(ranges)]
        host = gen(j // len(ranges))
        exp, lab = False, f"مضيف-خاص/محجوز/{lab_range}"
    elif kind == 3:
        n = j % 8; x = j % 250 + 1; y = (j // 250) % 250 + 1
        host = [f"{2130706432 + x}", f"0x7f{y:02x}00{x:02x}", f"127.{y}.{x}",
                f"0177.{y}.0.{x}", f"127.{y}.0.{x}.", f" 127.{y}.0.{x}",
                f"127.{y}.0.{x} ", f"٠١٢٧.{y}.0.{x}"][n]
        exp, lab = False, "مضيف-مشفّر"
    else:
        n = j % 10; x = j % 65535 + 1; y = (j // 65535) % 250 + 1
        host = ["::1", f"fe80::{x:x}", f"fd{y:02x}::{x:x}", f"fc{y:02x}::{x:x}",
                f"::ffff:127.0.{y}.{x % 250 + 1}", f"::ffff:192.168.{y}.{x % 250 + 1}",
                "[::1]", "::1%lo", f"ff{y:02x}::{x:x}", f"2001:db8::{x:x}"][n]
        exp, lab = False, "مضيف-ipv6"
    got = v._valid_addr([host, 8080], min_port=1024, addr_mode="production")
    return (lab, bool(got) == exp, f"host={host!r} got={got} expected={exp}",
            "عالية" if not exp else "متوسطة")

def fam_items(i):
    import v13 as v
    kind = i % 3; j = i // 3
    if kind == 0:
        items = [{"name": FOODS[(j + k) % len(FOODS)], "qty": (j + k) % 9 + 1,
                  "price_piasters": (j * (k + 3)) % 100000 + 1} for k in range(3)]
        expected = sum(x["qty"] * x["price_piasters"] for x in items)
        got = v._items_subtotal(items)
        return ("اصناف-حساب", got == expected, f"مجموع {got} ≠ {expected} j={j}", "عالية")
    if kind == 1:
        bad_qty = [0, -1, -j - 2, 1.5, True, "2", None, 10 ** 9]
        bad_price = [-1, -j - 2, 1.5, True, "100", None, 10 ** 12]
        bad_name = ["", " ", None, 5, "\u202eكيك", "x" * (100 + j % 900)]
        item = {"name": "كيك", "qty": 1, "price_piasters": 100}
        which = j % 3
        if which == 0: item["qty"] = bad_qty[j % len(bad_qty)]; lab = "كميه"
        elif which == 1: item["price_piasters"] = bad_price[j % len(bad_price)]; lab = "سعر"
        else: item["name"] = bad_name[j % len(bad_name)]; lab = "اسم"
        got = v._items_subtotal([item])
        return (f"اصناف-فاسد/{lab}", got is None, f"فاسد مقبول {item!r} -> {got}", "عالية")
    label, a, b = EQ_PAIRS[_stride(j, len(EQ_PAIRS))]
    carrier = CARRIERS2[j % len(CARRIERS2)]
    got = v._items_subtotal([
        {"name": f"{carrier} {a}", "qty": 1, "price_piasters": 100 + j % 500},
        {"name": f"{carrier} {b}", "qty": 1, "price_piasters": 999 + j % 500}])
    return (f"اصناف-مكرر-بسعرين/{label}", got is None,
            f"{carrier} {a!r}/{b!r} -> {got}", "منخفضة")

def fam_quote(i):
    import v13 as v
    KEY, CUST = base._proto_keys()
    now = v.now_s()
    items = [{"name": "كيك", "qty": 1, "price_piasters": 100}]
    body = {"type": "quote", "proto": 1, "quote_id": f"{i:032x}",
            "restaurant": KEY.key_id, "restaurant_pub": KEY.pub_b64,
            "customer_pub": CUST.pub_b64, "items": copy.deepcopy(items),
            "subtotal_piasters": 100, "delivery_fee_piasters": 50,
            "service_fee_piasters": 0, "discount_piasters": 0,
            "total_piasters": 150, "issued": now, "expiry": now + 900,
            "address": "شارع 10 عماره 5 دور 3"}
    mut = i % 10; k = i // 10
    if mut == 0: body["total_piasters"] = 150 - (k % 149 + 1)
    elif mut == 1: body["delivery_fee_piasters"] = -(k % 500 + 1)
    elif mut == 2: body["expiry"] = now - (k % 86400 + 1)
    elif mut == 3: body["subtotal_piasters"] = 100 + k % 10000 + 1
    elif mut == 4: body["items"][0]["price_piasters"] = 100 + k % 10000 + 1
    elif mut == 5: body["discount_piasters"] = 151 + k % 10000
    elif mut == 6: body["address"] = f"شارع {k % 500 + 11} عماره {k % 200 + 6} دور {k % 50 + 4}"
    elif mut == 7: body["customer_pub"] = KEY.pub_b64
    elif mut == 8: body["proto"] = 2 + k % 100
    else: body["service_fee_piasters"] = k % 10000 + 1
    try:
        sig = v.sign_body(KEY, body)
    except Exception:
        return ("quote-عبث", True, "", "عالية")
    order = {"restaurant": KEY.key_id, "items": items, "total_piasters": 150,
             "customer_pub": CUST.pub_b64, "address": "شارع 10 عماره 5 دور 3",
             "quote": {**body, "sig": sig}}
    got = v._valid_order(order, restaurant_pub=KEY.pub_b64, customer_pub=CUST.pub_b64)
    return (f"quote-عبث/{mut}", not got, f"quote معبوث مقبول mut={mut} i={i}", "عالية")

def fam_beacon(i):
    import v13 as v
    KEY, CUST = base._proto_keys()
    now = v.now_s()
    body = {"type": "beacon", "proto": 1, "peer_id": KEY.key_id,
            "label": "phone", "role": "peer", "region": "beni-suef",
            "addr": ["8.8.8.8", 8080], "pub": KEY.pub_b64,
            "issued": now, "expiry": now + 3600, "seq": 7 + i}
    mut = i % 10; k = i // 10
    if mut == 0: body["expiry"] = now - (k % 86400 + 1)
    elif mut == 1: body["addr"] = [f"127.{k % 250 + 1}.0.{k % 250 + 1}", 8080]
    elif mut == 2: body["addr"] = ["8.8.8.8", sorted(SENSITIVE_PORTS)[k % len(SENSITIVE_PORTS)]]
    elif mut == 3: body["role"] = ["superadmin", "admin", "owner", "root"][k % 4]
    elif mut == 4: body["proto"] = 2 + k % 100
    elif mut == 5: body["seq"] = -(k + 1)
    elif mut == 6: body["region"] = ["", " ", "!!!", "\u202eالشرق"][k % 4]
    elif mut == 7: body["peer_id"] = CUST.key_id
    elif mut == 8: body["issued"] = now + 3600 + k % 86400
    else: body["label"] = ["\u202ephone", "\x00phone", "phone\n"][k % 3]
    try:
        sig = v.sign_body(KEY, body)
    except Exception:
        return ("beacon-عبث", True, "", "عالية")
    got = v.beacon_ok({**body, "sig": sig}, addr_mode="production")
    return (f"beacon-عبث/{mut}", not got, f"beacon معبوث مقبول mut={mut} i={i}", "عالية")

def fam_blob(i):
    import v13 as v
    KEY, CUST = base._proto_keys()
    blob = copy.deepcopy(base._PROTO["blob"])
    mut = i % 6; k = i // 6
    ctx = {"x": 1}; key = KEY
    def flip(s, pos):
        pos %= len(s)
        ch = "A" if s[pos] != "A" else "B"
        return s[:pos] + ch + s[pos + 1:]
    if mut == 0: blob["ct"] = flip(blob["ct"], k)
    elif mut == 1: blob["tag"] = flip(blob["tag"], k)
    elif mut == 2: blob["eph"] = flip(blob["eph"], k)
    elif mut == 3: ctx = {"x": 2 + k}
    elif mut == 4: key = CUST; blob["ct"] = flip(blob["ct"], k)
    else: blob["aad"] = {"x": 2 + k}
    try:
        out = v.decrypt_with(key, blob, context=ctx)
        ok = out != b"order-secret-123"
    except Exception:
        ok = True
    return (f"blob-عبث/{mut}", ok, f"blob معبوث فُك mut={mut} i={i}", "عالية")


def fam_strict_json2(i):
    import v13 as v
    kind = i % 3; j = i // 3
    if kind == 0:
        raw = json.dumps(base._gen_obj(j), ensure_ascii=(j % 2 == 0)).encode()
        try:
            v._strict_json(raw); ok = True
        except Exception:
            ok = False
        return ("json-صادق", ok, f"صادق مرفوض {raw[:60]!r}", "متوسطة")
    templates = [
        b'{"a":%d,"a":%d}', b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}',
        b'[1,2,%d,]', b"{'a':%d}", b'{"a":0%d}', b'{"a":+%d}', b'{"a":.%d}',
        b'{"a":%d} garbage', b'[1 %d]', b'{"a" %d}', b'{"a":%d,}',
        b'{"\\u0061":%d,"a":%d}', b'"\\ud800"', b'"\\udc00"', b'{"a":1e999}',
        b'\xef\xbb\xbf{"a":%d}', b'{"a":%d', b'[1,2', b'{"a":}', b'{a:%d}',
        b'{"a":%d}}', b'[[%d]]]', b'"abc', b'{"a":"x\ty"}', b'{"a":%d,} ',
    ]
    t = templates[j % len(templates)]
    raw = t % ((j + 1,) * t.count(b"%d")) if b"%d" in t else t
    raw = raw + b" " * (j % 97)  # distinct bytes; trailing space keeps it invalid
    try:
        v._strict_json(raw); ok = False
    except Exception:
        ok = True
    return ("json-فاسد", ok, f"فاسد مقبول {raw[:60]!r}", "متوسطة")

PER_ANGLE = {
    "addr_distinct": fam_addr_distinct,
    "addr_honest_bad": fam_addr_honest_bad,
    "region": base.fam_region,
    "ports": fam_ports,
    "hosts": fam_hosts,
    "canonical": base.fam_canonical,
    "strict_json": fam_strict_json2,
    "items": fam_items,
    "text": base.fam_text,
    "quote": fam_quote,
    "beacon": fam_beacon,
    "blob": fam_blob,
}
RANGE_FAMS = {
    "item_equiv": fam_item_equiv_range,
    "item_distinct": fam_item_distinct_range,
    "addr_equiv": fam_addr_equiv_range,
}

def run_task(task):
    fam, s, e = task
    t0 = time.time()
    if fam in RANGE_FAMS:
        counts, examples, distinct = RANGE_FAMS[fam](s, e)
        angles = (e - s) * (COUNTS[fam] // INDEX[fam])
        return fam, angles, counts, examples, distinct, time.time() - t0
    fn = PER_ANGLE[fam]
    counts = collections.Counter(); examples = {}
    for i in range(s, e):
        try:
            subgroup, ok, example, sev = fn(i)
        except Exception as ex:
            subgroup, ok, example, sev = (f"{fam}-استثناء", False,
                                          f"{type(ex).__name__}: {ex} i={i}", "متوسطة")
        counts[(subgroup, bool(ok), sev if not ok else "-")] += 1
        if not ok and len(examples.setdefault(subgroup, [])) < 3:
            examples[subgroup].append(example)
    return fam, e - s, counts, examples, e - s, time.time() - t0

def equivalence_sample():
    """Block engine vs naive candidate calls on deterministic sample."""
    import v13 as v
    mism = 0; checked = 0
    carriers = CARRIERS2[:20]
    counts, _, _ = _item_block(EQ_PAIRS, carriers, True, "منخفضة")
    block_bad = sum(c for (_, ok, _), c in counts.items() if not ok)
    naive_bad = 0
    for carrier in carriers:
        for label, a, b in EQ_PAIRS:
            checked += 1
            if v._item_name_key(f"{carrier} {a}") != v._item_name_key(f"{carrier} {b}"):
                naive_bad += 1
    if block_bad != naive_bad: mism += abs(block_bad - naive_bad)
    counts2, _, _ = fam_addr_equiv_range(0, 200)
    block_bad2 = sum(c for (_, ok, _), c in counts2.items() if not ok)
    naive_bad2 = 0
    for ctx_i in range(200):
        sno, bno, fno, lm, sn = _addr_context(ctx_i)
        for label, fa, fb in ADDR_FORM_PAIRS:
            checked += 1
            aa = _addr_build(label, fa, sno, bno, fno, lm, sn)
            ab = _addr_build(label, fb, sno, bno, fno, lm, sn)
            if not (v._address_ok(aa) and v._address_ok(ab)
                    and v._address_fold_key(aa) == v._address_fold_key(ab)):
                naive_bad2 += 1
    if block_bad2 != naive_bad2: mism += abs(block_bad2 - naive_bad2)
    return checked, mism

def chunk_range(total, chunk, nchunks):
    s = total * chunk // nchunks
    e = total * (chunk + 1) // nchunks
    return s, e

def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "run100m"
    chunk = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    nchunks = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    cairo = zoneinfo.ZoneInfo("Africa/Cairo")
    t0 = time.time()
    v13_path = HERE / "v13.py"
    if not v13_path.exists():
        v13_path = HERE.parent / "build" / "v13.py"
    md5_before = hashlib.md5(v13_path.read_bytes()).hexdigest()
    print(f"START mode={mode} chunk={chunk}/{nchunks} "
          f"{datetime.datetime.now(cairo).strftime('%Y-%m-%d %H:%M:%S %Z')} "
          f"md5={md5_before}", flush=True)
    if mode == "validate":
        # original 10M naive, quarter per matrix chunk, Pool(4)
        tasks = []
        for fam, (_, total) in base.FAMILIES.items():
            s, e = chunk_range(total, chunk, nchunks)
            step = 200 if fam in ("quote", "beacon", "blob") else 5000
            for a in range(s, e, step):
                tasks.append((fam, a, min(a + step, e)))
        agg = collections.Counter(); examples = {}; executed = 0
        with mp.Pool(4) as pool:
            for fam, n, counts, ex in pool.imap_unordered(base.run_chunk, tasks):
                executed += n; agg.update(counts)
                for k, vals in ex.items():
                    cur = examples.setdefault(k, [])
                    for val in vals:
                        if len(cur) < 3: cur.append(val)
        rej = sum(c for (_, ok, _), c in agg.items() if not ok)
        by_sev = collections.Counter()
        for (_, ok, sev), c in agg.items():
            if not ok: by_sev[sev] += c
        summary = {"mode": "validate", "chunk": chunk, "executed": executed,
                   "accept": executed - rej, "reject": rej,
                   "reject_by_severity": dict(by_sev),
                   "elapsed_s": round(time.time() - t0, 1),
                   "md5": md5_before, "examples": examples}
        print("SUMMARY_JSON " + json.dumps(summary, ensure_ascii=False), flush=True)
        return
    # run100m
    checked, mism = equivalence_sample()
    print(f"EQUIVALENCE checked={checked} mismatches={mism}", flush=True)
    tasks = []
    for fam in COUNTS:
        s, e = chunk_range(INDEX[fam], chunk, nchunks)
        # subdivide for Pool(4) load balance; item/addr keep contiguous blocks
        nsub = 16 if fam in RANGE_FAMS else 64
        for a in range(s, e, max(1, (e - s) // nsub)):
            tasks.append((fam, a, min(a + max(1, (e - s) // nsub), e)))
    agg = collections.Counter(); examples = {}; executed = 0
    fam_angles = collections.Counter(); fam_distinct = collections.Counter()
    fam_time = collections.Counter()
    with mp.Pool(4) as pool:
        for fam, n, counts, ex, distinct, dt in pool.imap_unordered(run_task, tasks):
            executed += n; agg.update(counts)
            fam_angles[fam] += n; fam_distinct[fam] += distinct; fam_time[fam] += dt
            for k, vals in ex.items():
                cur = examples.setdefault(k, [])
                for val in vals:
                    if len(cur) < 3: cur.append(val)
            print(f"PROGRESS chunk={chunk} executed={executed} "
                  f"elapsed={time.time()-t0:.0f}s", flush=True)
    md5_after = hashlib.md5(v13_path.read_bytes()).hexdigest()
    rej = sum(c for (_, ok, _), c in agg.items() if not ok)
    by_sev = collections.Counter()
    for (_, ok, sev), c in agg.items():
        if not ok: by_sev[sev] += c
    rej_rows = []
    for s_ in sorted({k[0] for k in agg}):
        r = sum(c for (sub, ok, _), c in agg.items() if sub == s_ and not ok)
        a_ = sum(c for (sub, ok, _), c in agg.items() if sub == s_ and ok)
        if r:
            sev = next(sev for (sub, ok, sev) in agg if sub == s_ and not ok)
            rej_rows.append({"subgroup": s_, "severity": sev, "reject": r,
                             "accept": a_, "example": (examples.get(s_) or [""])[0]})
    rej_rows.sort(key=lambda x: -x["reject"])
    summary = {
        "mode": "run100m", "chunk": chunk, "label": "v2",
        "candidate": "hardening-ae20", "md5_before": md5_before,
        "md5_after": md5_after, "executed": executed,
        "accept": executed - rej, "reject": rej,
        "reject_by_severity": {"عالية": by_sev.get("عالية", 0),
                               "متوسطة": by_sev.get("متوسطة", 0),
                               "منخفضة": by_sev.get("منخفضة", 0)},
        "families_angles": dict(fam_angles),
        "families_distinct_candidate_calls": dict(fam_distinct),
        "families_worker_seconds": {k: round(v, 1) for k, v in fam_time.items()},
        "equivalence_checked": checked, "equivalence_mismatches": mism,
        "elapsed_s": round(time.time() - t0, 1),
        "finished_cairo": datetime.datetime.now(cairo).strftime("%Y-%m-%d %H:%M:%S %Z"),
        "reject_rows": rej_rows, "examples": examples,
    }
    print("SUMMARY_JSON " + json.dumps(summary, ensure_ascii=False), flush=True)

if __name__ == "__main__":
    main()
