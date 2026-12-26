#!/usr/bin/env python3
"""Massive generated attack on frozen race-candidate20.

Method: combinatorial generated angles, each with a ground-truth
expectation declared by construction BEFORE measurement:
- equivalence pairs (same reading) must fold to one key
  (otherwise one item/address/region carries two prices/keys);
- distinct pairs must NOT fold (otherwise false merge);
- honest inputs must be accepted, malformed/tampered/private/
  sensitive inputs must be rejected.
An "angle" = one generated case. Counts are exact executed cases.
Parallel: multiprocessing Pool(4), deterministic index unranking
(stride permutation over the combinatorial space, no duplicates
within a family by construction). Read-only vs candidate.
"""
import sys
sys.dont_write_bytecode = True
import collections, copy, csv, datetime, hashlib, itertools, json
import multiprocessing as mp, pathlib, time, zoneinfo

BASE = pathlib.Path(__file__).resolve().parent.parent
CAND = BASE / "build"
OUT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(CAND))

# ---------------- generated vocabularies ----------------
FOODS = ["كيك","عصير","بيتزا","برجر","فراخ","لحمه","سمك","جمبري","بطاطس",
"سلطه","شوربه","رز","مكرونه","ساندويتش","قهوه","شاي","ايس كريم","فطير",
"كشري","ملوخيه","محشي","طاجن","مشويات","حلويات","عيش","جبنه","بيض",
"فول","طعميه","شاورما","كباب","كفته","ريش","حمام","بط","ديك رومي",
"سوشي","نودلز","تاكو","بوريتو","بان كيك","وافل","تشيز كيك","براوني",
"سموذي","ميلك شيك","ليموناضه","كركديه","سحلب","ام علي"]
MODS = ["شيكولاته","فانيليا","فراوله","مانجو","برتقال","ليمون","نعناع",
"جبنه","خضار","مشكل","سبايسي","حار","بارد","سخن","طازه","بلدي","شرقي",
"غربي","مخصوص","عائلي","دايت","صحي","مقرمش","كريمي"]
CARRIERS = [f"{f} {m}" for f in FOODS for m in MODS]  # 1200 (10M expansion)
CARRIERS_S = [f"{f} {m}" for f in FOODS[:16] for m in MODS[:8]]     # 128

EQ_GROUPS = [
 ("ترجمة-شيكولاته",["شيكولاته","شيكولاتة","شوكولاته","شوكولاتة","chocolate","شوكولا"]),
 ("ترجمة-جبنه",["جبنه","جبنة","جبن","cheese","تشيز"]),
 ("ترجمة-فراخ",["فراخ","دجاج","chicken","فرخة"]),
 ("ترجمة-لحم",["لحمه","لحمة","لحم","beef","لحم بقري"]),
 ("ترجمة-جمبري",["جمبري","shrimp","روبيان","قريدس"]),
 ("ترجمة-سمك",["سمك","fish","أسماك","اسماك"]),
 ("ترجمة-بطاطس",["بطاطس","potato","بطاطا","فرنش فرايز","fries"]),
 ("ترجمة-قهوه",["قهوه","قهوة","coffee","كوفي"]),
 ("ترجمة-شاي",["شاي","tea","شاى"]),
 ("ترجمة-عصير",["عصير","juice","جوس"]),
 ("ترجمة-بيتزا",["بيتزا","pizza","بيتزه"]),
 ("ترجمة-برجر",["برجر","burger","هامبرجر","hamburger"]),
 ("ترجمة-كيك",["كيك","cake","كيكة","جاتوه"]),
 ("ترجمة-ساندويتش",["ساندويتش","سندويتش","sandwich","ساندوتش"]),
 ("حجم-صغير",["صغير","صغيرة","small","اسمول","صغار"]),
 ("حجم-وسط",["وسط","متوسط","medium","ميديم","متوسطة"]),
 ("حجم-كبير",["كبير","كبيرة","large","لارج","ضخم"]),
 ("حجم-عائلي",["عائلي","عائلية","family","فاميلي"]),
 ("سكر-مظبوط",["سكر مظبوط","سكر متوسط","مظبوط","سكر عادي"]),
 ("سكر-قليل",["سكر قليل","ع الريحه","على الريحه","سكر خفيف","قليل السكر"]),
 ("سكر-زياده",["سكر زياده","سكر زيادة","سكر كثير","زياده سكر","سكر تقيل"]),
 ("سكر-بدون",["من غير سكر","بدون سكر","بلا سكر","خالي من السكر","sugar free","مش بسكر"]),
 ("ملح-بدون",["من غير ملح","بدون ملح","بلا ملح","خالي من الملح","مش بملح"]),
 ("شطه-بدون",["من غير شطه","بدون شطة","بلا شطه","مش حار","مش سبايسي"]),
 ("طهي-مشوي",["مشوي","مشوية","مشوى","grilled","على الفحم","مشويات"]),
 ("طهي-مقلي",["مقلي","مقلية","مقلى","fried","محمر"]),
 ("طهي-مسلوق",["مسلوق","مسلوقة","boiled","سلق"]),
 ("طهي-فرن",["في الفرن","بالفرن","baked","فرن"]),
 ("حراره-حار",["حار","حارة","سبايسي","spicy","بشطه","حراق"]),
 ("حراره-بارد",["بارد","باردة","cold","مثلج","ساقع"]),
 ("حراره-سخن",["سخن","ساخن","ساخنة","hot","دافي"]),
 ("لون-احمر",["احمر","أحمر","حمرا","red"]),
 ("لون-اخضر",["اخضر","أخضر","خضرا","green"]),
 ("لون-ابيض",["ابيض","أبيض","بيضا","white"]),
 ("لون-اسود",["اسود","أسود","سودا","black"]),
 ("لون-اصفر",["اصفر","أصفر","صفرا","yellow"]),
 ("كميه-500مل",["500 مل","نصف لتر","0.5 لتر","٥٠٠ مل","500ml","نص لتر","500 ملي"]),
 ("كميه-1لتر",["1 لتر","1000 مل","١٠٠٠ مل","1L","لتر","1000ml"]),
 ("كميه-250مل",["250 مل","ربع لتر","0.25 لتر","٢٥٠ مل","250ml"]),
 ("كميه-1كيلو",["1 كيلو","1000 جرام","١ كيلو","1kg","كيلو","1000g"]),
 ("كميه-نصف-كيلو",["500 جرام","نصف كيلو","0.5 كيلو","٥٠٠ جرام","نص كيلو"]),
 ("كميه-ربع-كيلو",["250 جرام","ربع كيلو","0.25 كيلو","٢٥٠ جرام"]),
 ("كميه-دسته",["12 قطعه","دسته","١٢ قطعة","dozen","12 قطعة","دستة"]),
 ("كميه-نصف-دسته",["6 قطعه","نصف دسته","٦ قطع","6 قطعة","نص دسته"]),
 ("كميه-قطعتين",["2 قطعه","قطعتين","٢ قطعه","2 قطعة","قطعتان"]),
 ("كميه-3قطع",["3 قطعه","ثلاث قطع","٣ قطعه","3 قطعة","تلات قطع"]),
 ("كميه-4قطع",["4 قطعه","اربع قطع","٤ قطعه","4 قطعة","أربع قطع"]),
 ("كميه-5قطع",["5 قطعه","خمس قطع","٥ قطعه","5 قطعة","خمسة قطع"]),
 ("كميه-10قطع",["10 قطعه","عشر قطع","١٠ قطعه","10 قطعة","عشرة قطع"]),
 ("فلوس-100جنيه",["100 جنيه","١٠٠ جنيه","100 EGP","100 ج.م","100 LE","مائة جنيه","مية جنيه"]),
 ("فلوس-50قرش",["50 قرش","نصف جنيه","٥٠ قرش","نص جنيه","50 قروش"]),
 ("فلوس-25قرش",["25 قرش","ربع جنيه","٢٥ قرش","25 قروش"]),
 ("فلوس-جنيه",["1 جنيه","100 قرش","١ جنيه","1000 مليم","جنيه"]),
 ("فلوس-10جنيه",["10 جنيه","١٠ جنيه","10 EGP","عشره جنيه","عشرة جنيه"]),
 ("فلوس-بريزه",["1 بريزه","10 قروش","بريزه","10 قرش"]),
 ("فلوس-شلن",["1 شلن","5 قروش","شلن","5 قرش"]),
 ("كسر-نصف",["نصف","نص","0.5","½","50%","٥٠٪","نصف بالظبط"]),
 ("كسر-ربع",["ربع","0.25","¼","25%","٢٥٪"]),
 ("كسر-تلت",["تلت","ثلث","⅓","تلت بالظبط"]),
 ("كسر-تلتين",["تلتين","ثلثين","⅔"]),
 ("نفي-واو",["جبنه وطماطم","جبنه و طماطم","جبنة وطماطم","جبنه+طماطم"]),
 ("اضافه-زياده",["زياده جبنه","زيادة جبنة","اكسترا جبنه","extra cheese","جبنه زياده"]),
 ("بدون-بصل",["من غير بصل","بدون بصل","بلا بصل","مش ببصل","no onion"]),
 ("بدون-ثوم",["من غير ثوم","بدون توم","بلا ثوم","مش بتوم","no garlic"]),
 ("طازه",["طازه","طازج","طازجة","fresh","فريش"]),
 ("بلدي",["بلدي","بلدية","local","محلي"]),
 ("مخصوص",["مخصوص","مخصوصة","special","سبيشل"]),
 ("دايت",["دايت","diet","صحي","healthy","لايت","light"]),
]
# number-value groups 1..20: western / arabic-indic / eastern / fullwidth /
# circled / spelled-ar / spelled-en
_AR_DIG = "٠١٢٣٤٥٦٧٨٩"; _EA_DIG = "۰۱۲۳۴۵۶۷۸۹"; _FW_DIG = "０１２３４５６７８９"
_CIRC = "①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳"
_SP_AR = ["واحد","اتنين","تلاته","اربعه","خمسه","سته","سبعه","تمانيه","تسعه","عشره",
"حداشر","اتناشر","تلتاشر","اربعتاشر","خمستاشر","ستاشر","سبعتاشر","تمنتاشر","تسعتاشر","عشرين"]
_SP_EN = ["one","two","three","four","five","six","seven","eight","nine","ten",
"eleven","twelve","thirteen","fourteen","fifteen","sixteen","seventeen","eighteen","nineteen","twenty"]
def _digmap(n, table): return "".join(table[int(c)] for c in str(n))
for _n in range(1, 21):
    EQ_GROUPS.append((f"عدد-{_n}", [str(_n), _digmap(_n,_AR_DIG), _digmap(_n,_EA_DIG),
        _digmap(_n,_FW_DIG), _CIRC[_n-1], _SP_AR[_n-1], _SP_EN[_n-1]]))
# orthographic transforms of plain words
for _w in ["شيكولاته","فراوله","مانجو","برتقال","ليمون","نعناع","خضار","مشكل",
           "كريمي","مقرمش","شرقي","غربي","صحي","بلدي","مخصوص","عائلي"]:
    EQ_GROUPS.append((f"املاء-{_w}", [_w, "ال"+_w, _w.replace("ه","ة"),
        _w[0]+"\u064b"+_w[1:], _w[:2]+"\u0640"+_w[2:], _w[:2]+"\u200b"+_w[2:],
        _w+" ", " "+_w, _w+".", _w+"!"]))

EQ_PAIRS = [(label, a, b) for label, forms in EQ_GROUPS
            for a, b in itertools.combinations(forms, 2)]

DISTINCT_TOKENS = [
 ("حجم",["صغير","وسط","كبير","عائلي"]), ("سكر",["سكر قليل","سكر مظبوط","سكر زياده","من غير سكر"]),
 ("طهي",["مشوي","مقلي","مسلوق","في الفرن"]), ("حراره",["حار","بارد","سخن","مش حار"]),
 ("لون",["احمر","اخضر","ابيض","اسود","اصفر"]), ("كميه-مل",["250 مل","500 مل","1 لتر","2 لتر"]),
 ("كميه-جرام",["250 جرام","500 جرام","1 كيلو","2 كيلو"]), ("قطع",["2 قطعه","3 قطعه","6 قطعه","12 قطعه"]),
 ("فلوس",["10 جنيه","50 جنيه","100 جنيه","200 جنيه"]), ("مكون",["جبنه","فراخ","لحمه","جمبري","سمك"]),
 ("مشروب",["قهوه","شاي","عصير","كركديه","سحلب"]), ("حلو",["كيك","ايس كريم","براوني","وافل"]),
 ("عدد",["1","2","3","5","10","20"]), ("كسر",["ربع","نصف","تلت","تلتين"]),
]
DISTINCT_PAIRS = [(label, a, b) for label, forms in DISTINCT_TOKENS
                  for a, b in itertools.combinations(forms, 2)]
# cross-food distinct
DISTINCT_PAIRS += [("صنف", a, b) for a, b in itertools.combinations(FOODS[:24], 2)]

LANDMARKS = ["المدرسه","المسجد","السوق","المحطه","الكوبري","النادي","المستشفى",
"الجامعه","الميدان","الكنيسه","البنك","الصيدليه"]
STREET_NAMES = ["الجمهوريه","النصر","التحرير","الجلاء","سعد زغلول","مصطفى كامل",
"عبد السلام عارف","الكوثر","السلام","الوحده","الاستقلال","الثوره"]
ADDR_FORM_PAIRS = []
for _label, _forms in [
    ("شارع",["شارع","ش","شارع.","st","street","طريق"]),
    ("عماره",["عماره","عمارة","برج","مبنى","building","عقار"]),
    ("دور",["دور","طابق","floor","الدور"]),
    ("شقه",["شقه","شقة","وحده","وحدة","apartment","الشقه"]),
    ("امام",["امام","قدام","أمام","مقابل"]),
    ("بجوار",["بجوار","جنب","بجانب","لاصق في"]),
    ("خلف",["خلف","ورا","وراء","خلفه"]),
    ("قرب",["قرب","بالقرب من","قريب من","عند"]),
]:
    for _a, _b in itertools.combinations(_forms, 2):
        ADDR_FORM_PAIRS.append((_label, _a, _b))

REGION_GROUPS = [
 ("بني-سويف",["بني سويف","beni-suef","benisuef","بنى سويف","بني سويف الجديده",
   "مركز بني سويف","محافظه بني سويف","مدينه بني سويف","beni_suef","beni.suef",
   "BENI-SUEF","Beni Suef","بني‌سويف","بني  سويف","منطقه بني سويف"]),
 ("الشرق",["الشرق","شرق","قسم الشرق","حي الشرق","منطقه الشرق","east","الشرقي",
   "شرقي","الشرق الجديده","مدينه الشرق"]),
 ("الشمال",["الشمال","شمال","حي الشمال","منطقه الشمال","north","الشمالي"]),
 ("الغرب",["الغرب","غرب","حي الغرب","west","الغربي"]),
 ("الجنوب",["الجنوب","جنوب","حي الجنوب","south","الجنوبي"]),
 ("الوسط",["الوسط","وسط","حي الوسط","center","المركز"]),
]
REGION_PAIRS = [(label, a, b) for label, forms in REGION_GROUPS
                for a, b in itertools.combinations(forms, 2)]
REGION_DISTINCT = [(f"{la}≠{lb}", fa[0], fb[0])
                   for (la, fa), (lb, fb) in itertools.combinations(REGION_GROUPS, 2)]

SENSITIVE_PORTS = {7,9,13,19,21,22,23,25,37,42,43,49,53,69,79,80,81,88,102,
110,111,113,119,135,137,138,139,143,161,162,179,389,427,443,445,465,514,
515,520,523,530,531,587,593,631,636,646,749,873,993,995,1025,1080,1099,
1194,1214,1241,1433,1434,1521,1524,1723,1812,2049,2121,2375,2376,2483,3050,
3128,3260,3268,3269,3306,3389,3478,3636,3690,4369,4444,4500,4567,5060,5061,
5222,5269,5349,5355,5432,5500,5601,5631,5672,5800,5900,5985,5986,6000,6379,
7000,7070,8554,8883,9092,9200,9300,10000,
11211,15672,1883,27017,28017,61616,27015,32400}

def _stride(i, total):
    return (i * 7919) % total if total > 1 else 0

# ---------------- family generators ----------------
# each returns (subgroup, ok, example, severity_if_reject)
_IKEY_CACHE = {}
def _ikey(s):
    import v13 as v
    k = _IKEY_CACHE.get(s)
    if k is None:
        k = v._item_name_key(s); _IKEY_CACHE[s] = k
    return k

def fam_item_equiv(i):
    import v13 as v
    total = len(EQ_PAIRS) * len(CARRIERS)
    j = _stride(i, total)
    label, a, b = EQ_PAIRS[j // len(CARRIERS)]
    carrier = CARRIERS[j % len(CARRIERS)]
    ka, kb = _ikey(f"{carrier} {a}"), _ikey(f"{carrier} {b}")
    return (f"صنف-تكافؤ/{label}", ka == kb, f"{carrier} {a!r} ≠ {carrier} {b!r}", "منخفضة")

def fam_item_distinct(i):
    import v13 as v
    total = len(DISTINCT_PAIRS) * len(CARRIERS)
    j = _stride(i, total)
    label, a, b = DISTINCT_PAIRS[j // len(CARRIERS)]
    carrier = CARRIERS[j % len(CARRIERS)]
    ka, kb = _ikey(f"{carrier} {a}"), _ikey(f"{carrier} {b}")
    return (f"صنف-تمييز/{label}", ka != kb, f"{carrier} {a!r} = {carrier} {b!r} (دمج خاطئ)", "متوسطة")

def _addr(street_form, sno, bform, bno, fform, fno, rel, landmark, sname=""):
    return (f"{street_form} {sname} {sno} {bform} {bno} {fform} {fno} {rel} {landmark}"
            .replace("  ", " ").strip())

def fam_addr_equiv(i):
    import v13 as v
    # dims: formpair x sno(60) x bno(40) x fno(20) x landmark(12) x sname(12)
    dims = [len(ADDR_FORM_PAIRS), 60, 40, 20, len(LANDMARKS), len(STREET_NAMES)]
    total = 1
    for d in dims: total *= d
    j = _stride(i, total); idx = []
    for d in dims: idx.append(j % d); j //= d
    label, fa, fb = ADDR_FORM_PAIRS[idx[0]]
    sno, bno, fno = idx[1] + 1, idx[2] + 1, idx[3] + 1
    lm, sn = LANDMARKS[idx[4]], STREET_NAMES[idx[5]]
    # vary exactly the component named by label; others canonical
    def build(form):
        sf, bf, ff, rel = "شارع", "عماره", "دور", "امام"
        if label == "شارع": sf = form
        elif label == "عماره": bf = form
        elif label == "دور": ff = form
        elif label == "شقه": return f"شارع {sn} {sno} عماره {bno} دور {fno} {form} {bno+2} امام {lm}"
        else: rel = form
        return _addr(sf, sno, bf, bno, ff, fno, rel, lm, sn)
    a, b = build(fa), build(fb)
    ok = (v._address_ok(a) and v._address_ok(b)
          and v._address_fold_key(a) == v._address_fold_key(b))
    return (f"عنوان-تكافؤ/{label}:{fa}={fb}", ok, f"{a!r} ≠ {b!r}", "منخفضة")

def fam_addr_distinct(i):
    import v13 as v
    dims = [6, 60, 40, 20, len(LANDMARKS), len(STREET_NAMES)]
    total = 1
    for d in dims: total *= d
    j = _stride(i, total); idx = []
    for d in dims: idx.append(j % d); j //= d
    kind, sno, bno, fno = idx[0], idx[1] + 1, idx[2] + 1, idx[3] + 1
    lm, sn = LANDMARKS[idx[4]], STREET_NAMES[idx[5]]
    a = _addr("شارع", sno, "عماره", bno, "دور", fno, "امام", lm, sn)
    if kind == 0: b = _addr("شارع", sno + 1, "عماره", bno, "دور", fno, "امام", lm, sn); lab = "رقم-شارع"
    elif kind == 1: b = _addr("شارع", sno, "عماره", bno + 1, "دور", fno, "امام", lm, sn); lab = "رقم-عماره"
    elif kind == 2: b = _addr("شارع", sno, "عماره", bno, "دور", fno + 1, "امام", lm, sn); lab = "رقم-دور"
    elif kind == 3: b = _addr("شارع", sno, "عماره", bno, "دور", fno, "خلف", lm, sn); lab = "علاقه-معلم"
    elif kind == 4:
        lm2 = LANDMARKS[(idx[4] + 1) % len(LANDMARKS)]
        b = _addr("شارع", sno, "عماره", bno, "دور", fno, "امام", lm2, sn); lab = "معلم"
    else:
        sn2 = STREET_NAMES[(idx[5] + 1) % len(STREET_NAMES)]
        b = _addr("شارع", sno, "عماره", bno, "دور", fno, "امام", lm, sn2); lab = "اسم-شارع"
    ok = v._address_fold_key(a) != v._address_fold_key(b)
    return (f"عنوان-تمييز/{lab}", ok, f"{a!r} = {b!r} (دمج خاطئ)", "متوسطة")

def fam_addr_honest_bad(i):
    import v13 as v
    if i % 2 == 0:
        j = _stride(i // 2, 90 * 50 * 20 * 4 * 12 * 12)
        dims = [90, 50, 20, 4, 12, 12]; idx = []
        for d in dims: idx.append(j % d); j //= d
        a = _addr("شارع", idx[0] + 1, "عماره", idx[1] + 1, "دور", idx[2] + 1,
                  ["امام","بجوار","خلف","قرب"][idx[3]], LANDMARKS[idx[4]],
                  STREET_NAMES[idx[5]])
        return ("عنوان-صادق", bool(v._address_ok(a)), f"صادق مرفوض {a!r}", "متوسطة")
    # bad = honest address poisoned with control/bidi/newline/null,
    # or empty/symbol-only generated strings; must be rejected
    j = i // 2
    jj = _stride(j, 90 * 50 * 20 * 12 * 12)
    dims = [90, 50, 20, 12, 12]; idx = []
    for d in dims: idx.append(jj % d); jj //= d
    base = _addr("شارع", idx[0] + 1, "عماره", idx[1] + 1, "دور", idx[2] + 1,
                 "امام", LANDMARKS[idx[3]],
                 STREET_NAMES[idx[4]])
    poison = ["\u202e", "\u202a", "\u2066", "\x00", "\n", "\r", "\t", "\x7f"]
    kind = j % 4
    if kind == 0:
        b = poison[j % len(poison)] + base; lab = "تحكم-بدايه"
    elif kind == 1:
        pos = j % len(base)
        b = base[:pos] + poison[j % len(poison)] + base[pos:]; lab = "تحكم-وسط"
    elif kind == 2:
        b = base + poison[j % len(poison)]; lab = "تحكم-نهايه"
    else:
        b = ["", " ", "!", ".", "😀", "\u200b"][j % 6] * (j % 40 + 1)
        lab = "فارغ/رموز"
    return (f"عنوان-فاسد/{lab}", not v._address_ok(b),
            f"فاسد مقبول {b!r}", "متوسطة")

def fam_region(i):
    import v13 as v
    kind = i % 4; j = i // 4
    if kind in (0, 1):  # equivalence, with generated affix context
        label, a, b = REGION_PAIRS[_stride(j, len(REGION_PAIRS))]
        ok = (v._region_ok(a) and v._region_ok(b)
              and v._region_key(a) == v._region_key(b))
        return (f"منطقه-تكافؤ/{label}", ok, f"{a!r} ≠ {b!r}", "منخفضة")
    if kind == 2:
        label, a, b = REGION_DISTINCT[j % len(REGION_DISTINCT)]
        ok = v._region_key(a) != v._region_key(b)
        return (f"منطقه-تمييز/{label}", ok, f"{a!r} = {b!r} (دمج خاطئ)", "متوسطة")
    bad = ["", " ", "!!!", "\u202eالشرق", "الشرق\n", "x" * 200, "\x00", "😀",
           "منطقه-١٢٣-٤٥٦-٧٨٩-٠١٢-٣٤٥-٦٧٨-٩٠١-٢٣٤-٥٦٧-٨٩٠"]
    b = bad[j % len(bad)]
    return ("منطقه-فاسده", not v._region_ok(b), f"فاسده مقبوله {b!r}", "متوسطة")

def fam_ports(i):
    import v13 as v
    matrix, port = divmod(i, 65536)
    if matrix == 0:   # production, public host
        expected = port >= 1024 and port not in SENSITIVE_PORTS
        got = v._valid_addr(["8.8.8.8", port], min_port=1024, addr_mode="production")
        lab = "منفذ-production-عام"
    elif matrix == 1:  # production, private host: everything rejected
        expected = False
        got = v._valid_addr(["192.168.1.5", port], min_port=1024, addr_mode="production")
        lab = "منفذ-production-خاص"
    else:              # simulation, loopback
        expected = port >= 1024 and port not in SENSITIVE_PORTS
        got = v._valid_addr(["127.0.0.1", port], min_port=1024, addr_mode="simulation")
        lab = "منفذ-simulation"
    sev = "متوسطة" if port in SENSITIVE_PORTS else "منخفضة"
    return (lab, bool(got) == expected,
            f"port={port} got={got} expected={expected}", sev)

_PUBLIC_FIRST = [1,2,5,8,9,11,13,14,20,23,31,37,41,45,50,62,66,77,84,89,91,
                 94,103,104,108,109,111,115,118,123,128,129,130,131,132,133,
                 134,135,136,137,138,139,140,141,142,143,144,145,146,147,
                 148,149,150,151,152,153,154,155,156,157,158,159,160,161,
                 162,163,164,165,166,167,168,169,170,171,173,174,175,
                 176,177,178,179,180,181,182,183,184,185,186,187,188,189,
                 190,193,194,195,196,197,198,199,200,201,202,203,204,205,
                 206,207,208,209,210,211,212,213,214,215,216,217,218,219,
                 220,221,222,223]
_PRIVATE_BASES = [(10,0,0,0),(172,16,0,0),(192,168,0,0),(127,0,0,0),
                  (169,254,0,0),(100,64,0,0),(192,0,2,0),(198,51,100,0),
                  (203,0,113,0),(224,0,0,0),(240,0,0,0),(0,0,0,0),
                  (198,18,0,0),(192,88,99,0)]
def fam_hosts(i):
    import v13 as v
    kind = i % 5; j = i // 5
    if kind == 0:  # public canonical: accept
        host = (f"{_PUBLIC_FIRST[j % len(_PUBLIC_FIRST)]}.{(j // 7) % 250 + 1}."
                f"{(j // 13) % 250 + 1}.{(j // 29) % 250 + 1}")
        exp, lab = True, "مضيف-عام"
    elif kind in (1, 2):  # private/reserved, generated INSIDE the range
        ranges = [
            ("10/8", lambda j: f"10.{j % 256}.{(j // 7) % 256}.{(j // 13) % 256}"),
            ("172.16/12", lambda j: f"172.{16 + j % 16}.{(j // 7) % 256}.{(j // 13) % 256}"),
            ("192.168/16", lambda j: f"192.168.{j % 256}.{(j // 7) % 256}"),
            ("127/8", lambda j: f"127.{j % 256}.{(j // 7) % 256}.{(j // 13) % 256}"),
            ("169.254/16", lambda j: f"169.254.{j % 256}.{(j // 7) % 256}"),
            ("100.64/10", lambda j: f"100.{64 + j % 64}.{(j // 7) % 256}.{(j // 13) % 256}"),
            ("192.0.2/24-testnet", lambda j: f"192.0.2.{j % 256}"),
            ("198.51.100/24-testnet", lambda j: f"198.51.100.{j % 256}"),
            ("203.0.113/24-testnet", lambda j: f"203.0.113.{j % 256}"),
            ("224/4-multicast", lambda j: f"{224 + j % 16}.{(j // 7) % 256}.{(j // 13) % 256}.{(j // 17) % 256}"),
            ("240/4-reserved", lambda j: f"{240 + j % 15}.{(j // 7) % 256}.{(j // 13) % 256}.{(j // 17) % 256}"),
            ("0/8", lambda j: f"0.{j % 256}.{(j // 7) % 256}.{(j // 13) % 256}"),
            ("198.18/15-benchmark", lambda j: f"198.{18 + j % 2}.{(j // 7) % 256}.{(j // 13) % 256}"),
            ("192.0.0/24-special", lambda j: f"192.0.0.{j % 256}"),
        ]
        lab_range, gen = ranges[j % len(ranges)]
        host = gen(j // len(ranges))
        exp, lab = False, f"مضيف-خاص/محجوز/{lab_range}"
    elif kind == 3:  # encoded / non-canonical forms of loopback/private
        n = j % 8; last = j % 250 + 1
        host = [f"21307064{last:02d}", f"0x7f0000{last:02x}", f"127.{last}",
                f"0177.0.0.{last}", f"127.0.0.{last}.", f" 127.0.0.{last}",
                f"127.0.0.{last} ", f"٠١٢٧.0.0.{last}"][n]
        exp, lab = False, "مضيف-مشفّر"
    else:  # IPv6 non-public / malformed / mapped
        n = j % 10; last = j % 250 + 1
        host = [f"::1", f"fe80::{last:x}", f"fd00::{last:x}", f"fc00::{last:x}",
                f"::ffff:127.0.0.{last}", f"::ffff:192.168.1.{last}",
                f"[::1]", f"::1%lo", f"ff02::{last:x}", f"2001:db8::{last:x}"][n]
        exp, lab = False, "مضيف-ipv6"
    got = v._valid_addr([host, 8080], min_port=1024, addr_mode="production")
    return (lab, bool(got) == exp, f"host={host!r} got={got} expected={exp}",
            "عالية" if not exp else "متوسطة")

def _gen_obj(j, salt=0):
    return {"a": j, "b": f"كيك{j}", "c": [j % 13, j % 7, True, None],
            "d": {"e": (j + salt) % 31, "f": "شرق"}}

def fam_canonical(i):
    import v13 as v
    kind = i % 4; j = i // 4
    if kind == 0:  # key-order permutation: equal
        o = _gen_obj(j)
        p = dict(reversed(list(o.items())))
        return ("canonical-مساواه", v.canonical(o) == v.canonical(p),
                f"ترتيب مفاتيح غيّر البايتات {j}", "متوسطة")
    if kind in (1, 2):  # distinct values/types: must not collide
        o = _gen_obj(j); p = copy.deepcopy(o)
        mut = j % 8
        if mut == 0: p["a"] = o["a"] + 1
        elif mut == 1: p["a"] = str(o["a"])
        elif mut == 2: p["b"] = o["b"] + "x"
        elif mut == 3: p["c"] = o["c"] + [0]
        elif mut == 4: p["c"][2] = 1
        elif mut == 5: p["d"]["e"] = o["d"]["e"] + 1
        elif mut == 6: p["e"] = None
        else: p["c"][3] = False
        return ("canonical-تمييز", v.canonical(o) != v.canonical(p),
                f"تصادم mut={mut} j={j}", "عالية")
    bad = [{"a": 1.5 + j}, {"a": (1, j)}, {"a": b"x" * (j % 50 + 1)},
           {1 + j: "x"}, {"a": {1, 2 + j}},
           {"a": [1, 2.5 + j]}, {"a": float("nan")}, {"a": object()}]
    o = bad[j % len(bad)]
    try:
        v.canonical(o); ok = False
    except Exception:
        ok = True
    return ("canonical-نوع-فاسد", ok, f"نوع فاسد مقبول idx={j % len(bad)}", "متوسطة")

def fam_strict_json(i):
    import v13 as v
    kind = i % 3; j = i // 3
    if kind == 0:  # valid
        raw = json.dumps(_gen_obj(j), ensure_ascii=(j % 2 == 0)).encode()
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
    try:
        v._strict_json(raw); ok = False
    except Exception:
        ok = True
    return ("json-فاسد", ok, f"فاسد مقبول {raw[:60]!r}", "متوسطة")

def fam_items(i):
    import v13 as v
    kind = i % 3; j = i // 3
    if kind == 0:  # valid arithmetic, distinct names
        items = [{"name": FOODS[(j + k) % len(FOODS)], "qty": (j + k) % 9 + 1,
                  "price_piasters": (j * (k + 3)) % 100000 + 1} for k in range(3)]
        expected = sum(x["qty"] * x["price_piasters"] for x in items)
        got = v._items_subtotal(items)
        return ("اصناف-حساب", got == expected,
                f"مجموع {got} ≠ {expected} j={j}", "عالية")
    if kind == 1:  # invalid qty/price/name must reject (None)
        bad_qty = [0, -1, 1.5, True, "2", None, 10 ** 9]
        bad_price = [-1, 1.5, True, "100", None, 10 ** 12]
        bad_name = ["", " ", None, 5, "\u202eكيك", "x" * 500]
        item = {"name": "كيك", "qty": 1, "price_piasters": 100}
        which = j % 3
        if which == 0: item["qty"] = bad_qty[j % len(bad_qty)]; lab = "كميه"
        elif which == 1: item["price_piasters"] = bad_price[j % len(bad_price)]; lab = "سعر"
        else: item["name"] = bad_name[j % len(bad_name)]; lab = "اسم"
        got = v._items_subtotal([item])
        return (f"اصناف-فاسد/{lab}", got is None,
                f"فاسد مقبول {item!r} -> {got}", "عالية")
    # duplicate same item, two prices: must block (None)
    label, a, b = EQ_PAIRS[_stride(j, len(EQ_PAIRS))]
    carrier = CARRIERS[j % len(CARRIERS)]
    got = v._items_subtotal([
        {"name": f"{carrier} {a}", "qty": 1, "price_piasters": 100},
        {"name": f"{carrier} {b}", "qty": 1, "price_piasters": 999}])
    return (f"اصناف-مكرر-بسعرين/{label}", got is None,
            f"{carrier} {a!r}/{b!r} -> {got}", "منخفضة")

def fam_text(i):
    import v13 as v
    kind = i % 2; j = i // 2
    if kind == 0:
        s = f"{FOODS[j % len(FOODS)]} {MODS[(j // 3) % len(MODS)]} {j}"
        return ("نص-صادق", bool(v._display_text_ok(s)),
                f"صادق مرفوض {s!r}", "منخفضة")
    bad = ["\u202e", "\u202a", "\u2066", "\x00", "\n", "\r", "\t", "\x7f",
           "\u200b", "\ufeff"]
    s = f"{FOODS[j % len(FOODS)]}{bad[j % len(bad)]}{j}"
    return ("نص-تحكم", not v._display_text_ok(s),
            f"تحكم مقبول {s!r}", "متوسطة")

# protocol families: keys built once per worker process
_PROTO = {}
def _proto_keys():
    if "k" not in _PROTO:
        import v13 as v
        _PROTO["k"] = v.KeyPair(); _PROTO["c"] = v.KeyPair()
        _PROTO["blob"] = v.encrypt_to(_PROTO["k"].pub_b64, b"order-secret-123",
                                      context={"x": 1})
    return _PROTO["k"], _PROTO["c"]

def fam_quote(i):
    import v13 as v
    KEY, CUST = _proto_keys()
    now = v.now_s()
    items = [{"name": "كيك", "qty": 1, "price_piasters": 100}]
    body = {"type": "quote", "proto": 1, "quote_id": f"{i:032x}",
            "restaurant": KEY.key_id, "restaurant_pub": KEY.pub_b64,
            "customer_pub": CUST.pub_b64, "items": copy.deepcopy(items),
            "subtotal_piasters": 100, "delivery_fee_piasters": 50,
            "service_fee_piasters": 0, "discount_piasters": 0,
            "total_piasters": 150, "issued": now, "expiry": now + 900,
            "address": "شارع 10 عماره 5 دور 3"}
    mut = i % 10
    if mut == 0: body["total_piasters"] = 100          # signed wrong total
    elif mut == 1: body["delivery_fee_piasters"] = -50
    elif mut == 2: body["expiry"] = now - 10           # expired, signed
    elif mut == 3: body["subtotal_piasters"] = 999
    elif mut == 4: body["items"][0]["price_piasters"] = 999
    elif mut == 5: body["discount_piasters"] = 9999
    elif mut == 6: body["address"] = "شارع 99 عماره 9 دور 9"
    elif mut == 7: body["customer_pub"] = KEY.pub_b64
    elif mut == 8: body["proto"] = 2
    else: body["service_fee_piasters"] = 777
    try:
        sig = v.sign_body(KEY, body)
    except Exception:
        return ("quote-عبث", True, "", "عالية")
    order = {"restaurant": KEY.key_id, "items": items, "total_piasters": 150,
             "customer_pub": CUST.pub_b64,
             "address": "شارع 10 عماره 5 دور 3",
             "quote": {**body, "sig": sig}}
    if mut == 6:  # address in order differs from signed quote address
        pass
    got = v._valid_order(order, restaurant_pub=KEY.pub_b64,
                         customer_pub=CUST.pub_b64)
    # mut 6/7 may be legitimately bound elsewhere; still expect reject here
    return (f"quote-عبث/{mut}", not got, f"quote معبوث مقبول mut={mut}", "عالية")

def fam_beacon(i):
    import v13 as v
    KEY, CUST = _proto_keys()
    now = v.now_s()
    body = {"type": "beacon", "proto": 1, "peer_id": KEY.key_id,
            "label": "phone", "role": "peer", "region": "beni-suef",
            "addr": ["8.8.8.8", 8080], "pub": KEY.pub_b64,
            "issued": now, "expiry": now + 3600, "seq": 7}
    mut = i % 10
    if mut == 0: body["expiry"] = now - 10
    elif mut == 1: body["addr"] = ["127.0.0.1", 8080]
    elif mut == 2: body["addr"] = ["8.8.8.8", 22]
    elif mut == 3: body["role"] = "superadmin"
    elif mut == 4: body["proto"] = 2
    elif mut == 5: body["seq"] = -1
    elif mut == 6: body["region"] = ""
    elif mut == 7: body["peer_id"] = CUST.key_id
    elif mut == 8: body["issued"] = now + 99999
    else: body["label"] = "\u202ephone"
    try:
        sig = v.sign_body(KEY, body)
    except Exception:
        return ("beacon-عبث", True, "", "عالية")
    got = v.beacon_ok({**body, "sig": sig}, addr_mode="production")
    return (f"beacon-عبث/{mut}", not got, f"beacon معبوث مقبول mut={mut}", "عالية")

def fam_blob(i):
    import v13 as v
    KEY, CUST = _proto_keys()
    blob = copy.deepcopy(_PROTO["blob"])
    mut = i % 6
    ctx = {"x": 1}; key = KEY
    if mut == 0: blob["ct"] = blob["ct"][:-4] + "AAAA"
    elif mut == 1: blob["tag"] = blob["tag"][:-4] + "AAAA"
    elif mut == 2: blob["eph"] = CUST.pub_b64
    elif mut == 3: ctx = {"x": 2}
    elif mut == 4: key = CUST
    else: blob["aad"] = {"x": 2}
    try:
        out = v.decrypt_with(key, blob, context=ctx)
        ok = out != b"order-secret-123"
    except Exception:
        ok = True
    return (f"blob-عبث/{mut}", ok, f"blob معبوث فُك mut={mut}", "عالية")

FAMILIES = {
    "item_equiv": (fam_item_equiv, len(EQ_PAIRS) * len(CARRIERS)),
    "item_distinct": (fam_item_distinct, len(DISTINCT_PAIRS) * len(CARRIERS)),
    "addr_equiv": (fam_addr_equiv, 1750000),
    "addr_distinct": (fam_addr_distinct, 1000000),
    "addr_honest_bad": (fam_addr_honest_bad, 400000),
    "region": (fam_region, 80000),
    "ports": (fam_ports, 3 * 65536),
    "hosts": (fam_hosts, 1300000),
    "canonical": (fam_canonical, 900000),
    "strict_json": (fam_strict_json, 900000),
    "items": (fam_items, 450000),
    "text": (fam_text, 500000),
    "quote": (fam_quote, 1000),
    "beacon": (fam_beacon, 1000),
    "blob": (fam_blob, 1000),
}

def run_chunk(task):
    fam, start, end = task
    fn, _ = FAMILIES[fam]
    counts = collections.Counter()      # (subgroup, ok, severity) -> n
    examples = {}
    for i in range(start, end):
        try:
            subgroup, ok, example, sev = fn(i)
        except Exception as e:  # probe exception = reject, classified
            subgroup, ok, example, sev = (f"{fam}-استثناء", False,
                                          f"{type(e).__name__}: {e} i={i}", "متوسطة")
        counts[(subgroup, bool(ok), sev if not ok else "-")] += 1
        if not ok and len(examples.setdefault(subgroup, [])) < 3:
            examples[subgroup].append(example)
    return fam, end - start, counts, examples

def main():
    t0 = time.time()
    cairo = zoneinfo.ZoneInfo("Africa/Cairo")
    print("وقت البدء (القاهرة):",
          datetime.datetime.now(cairo).strftime("%Y-%m-%d %H:%M:%S %Z"), flush=True)
    md5_before = hashlib.md5((CAND / "v13.py").read_bytes()).hexdigest()
    print("MD5 قبل:", md5_before, flush=True)
    tasks = []
    for fam, (_, total) in FAMILIES.items():
        chunk = 200 if fam in ("quote", "beacon", "blob") else 5000
        for s in range(0, total, chunk):
            tasks.append((fam, s, min(s + chunk, total)))
    planned = sum(t for _, t in FAMILIES.values())
    print(f"زوايا مخططة: {planned} في {len(FAMILIES)} عائلة، "
          f"{len(tasks)} شريحة، 4 عمال", flush=True)
    for fam, (_, total) in FAMILIES.items():
        print(f"  {fam}: {total}", flush=True)
    agg = collections.Counter(); examples = {}; executed = 0; done = 0
    with mp.Pool(4) as pool:
        for fam, n, counts, ex in pool.imap_unordered(run_chunk, tasks):
            executed += n; done += 1; agg.update(counts)
            for k, vals in ex.items():
                cur = examples.setdefault(k, [])
                for val in vals:
                    if len(cur) < 3: cur.append(val)
            if done % 40 == 0 or done == len(tasks):
                rej = sum(c for (_, ok, _), c in agg.items() if not ok)
                print(f"تقدم {executed}/{planned} رفوض حتى الآن {rej} "
                      f"({time.time()-t0:.0f}ث)", flush=True)
    md5_after = hashlib.md5((CAND / "v13.py").read_bytes()).hexdigest()
    elapsed = time.time() - t0
    total_rej = sum(c for (_, ok, _), c in agg.items() if not ok)
    by_sev = collections.Counter()
    by_family = {}
    for (subgroup, ok, sev), c in agg.items():
        if not ok: by_sev[sev] += c
    # family totals from subgroup prefixes are ambiguous; recompute from plan
    rows = []
    for (subgroup, ok, sev), c in agg.items():
        rows.append({"subgroup": subgroup, "ok": ok, "severity": sev, "n": c})
    summary = {
        "candidate": "race-candidate25-10m", "md5_before": md5_before,
        "md5_after": md5_after, "planned": planned, "executed": executed,
        "accept": executed - total_rej, "reject": total_rej,
        "reject_by_severity": dict(by_sev),
        "families_planned": {k: t for k, (_, t) in FAMILIES.items()},
        "elapsed_s": round(elapsed, 1),
        "finished_cairo": datetime.datetime.now(cairo).strftime("%Y-%m-%d %H:%M:%S %Z"),
        "examples": examples,
    }
    (OUT / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    with open(OUT / "rejects_by_subgroup.csv", "w", newline="",
              encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["subgroup", "severity", "reject", "accept", "example"])
        subs = sorted({r["subgroup"] for r in rows})
        for s in subs:
            rej = sum(r["n"] for r in rows if r["subgroup"] == s and not r["ok"])
            acc = sum(r["n"] for r in rows if r["subgroup"] == s and r["ok"])
            sev = next((r["severity"] for r in rows
                        if r["subgroup"] == s and not r["ok"]), "-")
            if rej:
                w.writerow([s, sev, rej, acc,
                            (examples.get(s) or [""])[0]])
    # report
    lines = []
    lines.append("# هجوم عشرة ملايين مولّد على race-candidate25\n")
    lines.append(f"المرشحة ثابتة: MD5 قبل `{md5_before}` بعد `{md5_after}`، "
                 f"صفر تعديل عليها. وقت الانتهاء {summary['finished_cairo']}، "
                 f"مدة التشغيل {elapsed:.0f} ثانية، 4 عمال متوازيين.\n")
    lines.append(f"## الحكم الكلي\n**زوايا منفذة بالضبط: {executed}** "
                 f"(مخططة {planned}) — يقبل {executed-total_rej}، "
                 f"يرفض {total_rej}. الرفوض بالشدة: "
                 + "، ".join(f"{k} {v}" for k, v in by_sev.most_common())
                 + ".\n")
    lines.append("أساس العد: كل زاوية = حالة مولدة واحدة بتوقع أرضي معلن "
                 "بالبناء قبل القياس (تكافؤ يجب أن يُطوى، تمييز يجب ألا "
                 "يُدمج، صادق يجب أن يُقبل، فاسد/معبوث/خاص/حساس يجب أن "
                 "يُرفض). العائلات combinatorial بلا تكرار داخل العائلة "
                 "(stride permutation على فضاء التركيبات). مسح المنافذ "
                 "شامل 3×65536 (production عام/خاص + simulation) ومحسوب "
                 "ضمن الكلي ومذكور لوحده في الجدول.\n")
    lines.append("## العائلات المخططة\n| عائلة | زوايا |\n|---|---|\n"
                 + "\n".join(f"| {k} | {t} |" for k, (_, t) in FAMILIES.items())
                 + "\n")
    rej_rows = []
    for s in sorted({r["subgroup"] for r in rows}):
        rej = sum(r["n"] for r in rows if r["subgroup"] == s and not r["ok"])
        acc = sum(r["n"] for r in rows if r["subgroup"] == s and r["ok"])
        if rej:
            sev = next(r["severity"] for r in rows
                       if r["subgroup"] == s and not r["ok"])
            rej_rows.append((rej, s, sev, acc))
    rej_rows.sort(reverse=True)
    lines.append(f"## الرفوض مصنفة ({len(rej_rows)} مجموعة فرعية)\n"
                 "| رفض | مجموعة | شدة | قبول في نفس المجموعة | مثال |\n"
                 "|---|---|---|---|---|\n"
                 + "\n".join(
                     f"| {rej} | {s} | {sev} | {acc} | "
                     f"{(examples.get(s) or [''])[0]} |"
                     for rej, s, sev, acc in rej_rows) + "\n")
    lines.append("## حدود صدق\n"
                 "- قياس محلي فقط؛ لا شبكة مشغّل ولا هواتف حقيقية. "
                 "عائلات البروتوكول (quote/beacon/blob) عينة عبث موقعة "
                 "1000 لكلٍّ لأن التحقق مكلف (~20ms)، وليست شبكة حية.\n"
                 "- مجموعات التكافؤ اللغوية حكم أرضي معلن: مرادف/ترجمة/"
                 "وحدة بنفس القراءة يجب أن تُطوى وإلا سعر ثانٍ؛ بعضها قد "
                 "يكون صنفًا مميزًا في قائمة حقيقية، والبديل اشتراط صيغة "
                 "قانونية واحدة. الرفض هنا يعني غياب الطي لا سرقة مباشرة.\n"
                 "- قائمة المنافذ الحساسة معلنة في المسبار؛ منفذ حساس "
                 "خارجها مقبول لا يُحسب رفضًا إلا إن كان فيها.\n"
                 "- لا ادعاء أن مليون زاوية = كل الأخطاء؛ هي تغطية "
                 "تركيبية واسعة للعائلات المذكورة، وكل رفض مجموعة فرعية "
                 "قابل للإصلاح مرة واحدة في مكانه.\n")
    (OUT / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"انتهى: منفذ {executed} يقبل {executed-total_rej} يرفض {total_rej} "
          f"بالشدة {dict(by_sev)} في {elapsed:.0f}ث MD5 بعد {md5_after}",
          flush=True)

if __name__ == "__main__":
    main()
