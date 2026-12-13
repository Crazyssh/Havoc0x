# -*- coding: utf-8 -*-
"""Build mix11: find11 + chain_crapi11 (upsample chain BOLA) + mutate (jaga) + 8-pilar analis
+ DATA EKSTERNAL (Draper/CVE/Kicaulah/CSIC/SecLists, subsample SEIMBANG anti-dominasi).
Target proporsi: agentic ~45%, eksternal ~35%, 8-pilar ~20% (anti catastrophic-forgetting).
"""
import json, random, hashlib, os
random.seed(11)

FIND11 = os.path.expanduser("~/agentic_find11.jsonl")
CHAIN11 = os.path.expanduser("~/agentic_chain_crapi11.jsonl")
MUT5 = os.path.expanduser("~/agentic_mutate5.jsonl")
EIGHT = os.path.expanduser("~/fine_tune_data_v3.jsonl")
EXT = os.path.expanduser("~/datasets/external11.jsonl")
OUT_TR = os.path.expanduser("~/mix11_train.jsonl")
OUT_VA = os.path.expanduser("~/mix11_val.jsonl")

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

def is_bola(d):
    return any("broken_object_auth_confirmed" in m.get("content", "") and "true" in m.get("content", "")
               for m in d.get("messages", []))

find11 = load(FIND11); chain11 = load(CHAIN11); mut5 = load(MUT5); eight = load(EIGHT); ext = load(EXT)

# ---- AGENTIC: dedup find11 + mut5, chain11 terpisah ----
seen = set(); base = []
for d in find11 + mut5:
    s = sig(d)
    if s in seen: continue
    seen.add(s); base.append(d)
chain_clean = []
for d in chain11:
    s = sig(d)
    if s in seen: continue
    seen.add(s); chain_clean.append(d)

vuln = [d for d in base if is_vuln(d)]
notv = [d for d in base if not is_vuln(d)]
chain_vuln = [d for d in chain_clean if is_vuln(d)]
chain_notv = [d for d in chain_clean if not is_vuln(d)]

# upsample: vulnerable 1.4x, chain crAPI (BOLA langka) 3x
vuln_up = vuln + random.sample(vuln, int(len(vuln) * 0.4)) if len(vuln) >= 3 else vuln
chain_up = chain_vuln * 3 + chain_notv
agentic_core = vuln_up + notv + chain_up
# PAKAI SEMUA data eksternal (user minta) -> agentic di-upsample kuat biar nggak ke-drown
# (anti catastrophic-forgetting: agentic & 8-pilar ulang sampai porsi sehat vs eksternal besar).
AGENTIC_REPEAT = 4
agentic_final = agentic_core * AGENTIC_REPEAT
random.shuffle(agentic_final)
A = len(agentic_final)

# ---- EKSTERNAL: PAKAI SEMUA (user: "kenapa ga bikin semua") ----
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
for d in ext:
    buckets[ext_src(d)].append(d)
ext_sample = list(ext)          # SEMUA
random.shuffle(ext_sample)
E = len(ext_sample)

# ---- 8-PILAR: porsi cukup buat jaga kemampuan analis (ulang biar seimbang vs eksternal) ----
EIGHT_REPEAT = 2
random.shuffle(eight)
eight_core = eight[:len(agentic_core) * 3] if eight else []
eight_sample = eight_core * EIGHT_REPEAT
G = len(eight_sample)

allrows = agentic_final + ext_sample + eight_sample
random.shuffle(allrows)
n_val = max(32, int(len(allrows) * 0.08))
val = allrows[:n_val]; train = allrows[n_val:]

for path, rows in [(OUT_TR, train), (OUT_VA, val)]:
    with open(path, "w", encoding="utf-8") as f:
        for d in rows:
            f.write(json.dumps({"messages": d["messages"]}, ensure_ascii=False) + "\n")

T = len(allrows)
print(json.dumps({
    "find11": len(find11), "chain11": len(chain11), "chain_vuln": len(chain_vuln),
    "vulnerable": len(vuln), "not_confirmed": len(notv),
    "agentic_final": A, "agentic_pct": round(100*A/T, 1),
    "external_sample": E, "external_pct": round(100*E/T, 1),
    "ext_src_counts": {k: len(v) for k, v in buckets.items()},
    "eight_pillar": G, "eight_pct": round(100*G/T, 1),
    "total": T, "train": len(train), "val": len(val),
}, indent=2))
