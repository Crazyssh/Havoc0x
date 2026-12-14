# -*- coding: utf-8 -*-
"""Build mix20: CHAINING SEBAB-AKIBAT jadi bintang utama (dataset v2 ribuan) +
pertahankan resep juara qc17 (skill tunggal find/graphql) + external penjaga + 8-pilar.

Target porsi: chaining ~24%, skill-tunggal agentic ~22%, external ~28%, 8-pilar ~26%.
Prinsip: chaining-vulnerable (BOLA sukses) di-upsample moderat; not_confirmed chaining TETAP
diikutkan (ngajarin model nggak asal klaim). Semua sudah lewat verifikasi by-evidence (converter).
"""
import json, random, hashlib, os
random.seed(20)

# --- chaining v2 (BARU) ---
VAMPI_V2  = os.path.expanduser("~/agentic_vampi_v2.jsonl")    # 1715 (831 vuln)
CRAPI_V2  = os.path.expanduser("~/agentic_crapi_v2.jsonl")    # 833 (65 vuln)
# --- skill tunggal qc17 (pertahankan) ---
FIND      = os.path.expanduser("~/agentic_find19.jsonl")
GRAPHQL   = os.path.expanduser("~/agentic_graphql16.jsonl")
VAMPI_OLD = os.path.expanduser("~/agentic_vampi19.jsonl")
CRAPI_OLD = os.path.expanduser("~/agentic_chain_crapi19.jsonl")
MUT       = os.path.expanduser("~/agentic_mutate5.jsonl")
# --- penjaga ---
EIGHT     = os.path.expanduser("~/fine_tune_data_v3.jsonl")
EXT       = os.path.expanduser("~/datasets/external11.jsonl")
OUT_TR    = os.path.expanduser("~/mix20_train.jsonl")
OUT_VA    = os.path.expanduser("~/mix20_val.jsonl")

def load(p):
    out = []
    if os.path.exists(p):
        for l in open(p, encoding="utf-8"):
            if l.strip():
                try: out.append(json.loads(l))
                except Exception: pass
    return out

def sig(d):
    return hashlib.md5(json.dumps(d.get("messages", d), sort_keys=True, ensure_ascii=False).encode()).hexdigest()

def is_vuln(d):
    for m in reversed(d.get("messages", [])):
        if m.get("role") == "assistant" and '"verdict": "vulnerable"' in m.get("content", ""):
            return True
    return False

def is_chain(d):
    # contoh chaining = ada broken_object_auth di evidence/analysis conclude
    for m in reversed(d.get("messages", [])):
        if m.get("role") == "assistant" and "broken_object_auth" in m.get("content", ""):
            return True
    return False

vampi_v2 = load(VAMPI_V2); crapi_v2 = load(CRAPI_V2)
find = load(FIND); graphql = load(GRAPHQL); vampi_old = load(VAMPI_OLD); crapi_old = load(CRAPI_OLD); mut = load(MUT)
eight = load(EIGHT); ext = load(EXT)

seen = set()
def dedup(lst):
    out = []
    for d in lst:
        s = sig(d)
        if s in seen: continue
        seen.add(s); out.append(d)
    return out

# ---- CHAINING v2 (bintang utama, TAPI seimbang: jangan timpang kayak qc14) ----
chain_all = dedup(vampi_v2 + crapi_v2)
chain_vuln = [d for d in chain_all if is_vuln(d)]
chain_notv = [d for d in chain_all if not is_vuln(d)]
# chaining-vulnerable: SEMUA dipakai (896, pola rangkai-token inti).
# chaining not_confirmed: subsample (jangan banjirin) -> ~setengah jumlah vuln.
random.shuffle(chain_notv)
chain_notv_sub = chain_notv[:len(chain_vuln)//2]
chain_final = chain_vuln + chain_notv_sub   # ~896 + 448 = ~1344

# ---- SKILL TUNGGAL qc17 (pertahankan, porsi sebanding) ----
skill_all = dedup(find + graphql + vampi_old + crapi_old + mut)
skill_vuln = [d for d in skill_all if is_vuln(d)]
skill_notv = [d for d in skill_all if not is_vuln(d)]
# upsample skill 2x biar tembakan-tunggal seimbang lawan chaining (porsi ~ setengah chaining)
skill_final = (skill_vuln + skill_notv) * 2

agentic = chain_final + skill_final
random.shuffle(agentic)
A = len(agentic)
# agentic target ~46% total -> total ~ A / 0.46
TOTAL_TARGET = int(A / 0.46)

# ---- EXTERNAL penjaga: subsample seimbang per sumber (~28%) ----
def ext_src(d):
    u = d["messages"][1]["content"]
    if u.startswith("Analyze this C/C++"): return "draper"
    if u.startswith("Here is a CVE"): return "cve"
    if u.startswith("Triage this security"): return "triage"
    if u.startswith("Explain the root cause"): return "remediation"
    if u.startswith("Is this HTTP request"): return "csic"
    if u.startswith("Give 3-5 example"): return "seclists"
    return "other"
from collections import defaultdict
buckets = defaultdict(list)
for d in ext: buckets[ext_src(d)].append(d)
ext_target = int(TOTAL_TARGET * 0.28)
per_src = max(1, ext_target // max(1, len(buckets)))
ext_sample = []
for k, v in buckets.items():
    random.shuffle(v); ext_sample += v[:per_src]
random.shuffle(ext_sample)
E = len(ext_sample)

# ---- 8-PILAR ~26% ----
eight_target = int(TOTAL_TARGET * 0.26)
random.shuffle(eight)
eight_sample = eight[:eight_target]
G = len(eight_sample)

allrows = agentic + ext_sample + eight_sample
random.shuffle(allrows)
n_val = max(48, int(len(allrows) * 0.08))
val = allrows[:n_val]; train = allrows[n_val:]

for path, rows in [(OUT_TR, train), (OUT_VA, val)]:
    with open(path, "w", encoding="utf-8") as f:
        for d in rows:
            f.write(json.dumps({"messages": d["messages"]}, ensure_ascii=False) + "\n")

T = len(allrows)
print(json.dumps({
    "chain_v2_total": len(chain_all), "chain_vuln": len(chain_vuln), "chain_notv": len(chain_notv),
    "chain_final(upsampled)": len(chain_final), "chain_pct": round(100*len(chain_final)/T, 1),
    "skill_final": len(skill_final), "skill_pct": round(100*len(skill_final)/T, 1),
    "agentic_total": A, "agentic_pct": round(100*A/T, 1),
    "external": E, "external_pct": round(100*E/T, 1),
    "eight_pillar": G, "eight_pct": round(100*G/T, 1),
    "total": T, "train": len(train), "val": len(val),
}, indent=2))
