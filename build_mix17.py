# -*- coding: utf-8 -*-
"""Build mix17: AGENTIC PORSI BESAR (user minta) + eksternal PENJAGA (subsample seimbang,
jaga pengetahuan putaran 11 jangan hilang) + 8-pilar.
Target: agentic ~45%, eksternal ~30% (penjaga), 8-pilar ~25%.
"""
import json, random, hashlib, os
random.seed(12)

FIND13 = os.path.expanduser("~/agentic_find17.jsonl")
CHAIN13 = os.path.expanduser("~/agentic_chain_crapi17.jsonl")
VAMPI17 = os.path.expanduser("~/agentic_vampi17.jsonl")
GRAPHQL16 = os.path.expanduser("~/agentic_graphql16.jsonl")
MUT5 = os.path.expanduser("~/agentic_mutate5.jsonl")
EIGHT = os.path.expanduser("~/fine_tune_data_v3.jsonl")
EXT = os.path.expanduser("~/datasets/external11.jsonl")
OUT_TR = os.path.expanduser("~/mix17_train.jsonl")
OUT_VA = os.path.expanduser("~/mix17_val.jsonl")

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

find16 = load(FIND13); chain16 = load(CHAIN13) + load(VAMPI17); graphql16 = load(GRAPHQL16); mut5 = load(MUT5); eight = load(EIGHT); ext = load(EXT)

# ---- AGENTIC ----
seen = set(); base = []
for d in find16 + graphql16 + mut5:
    s = sig(d)
    if s in seen: continue
    seen.add(s); base.append(d)
chain_clean = []
for d in chain16:
    s = sig(d)
    if s in seen: continue
    seen.add(s); chain_clean.append(d)

vuln = [d for d in base if is_vuln(d)]
notv = [d for d in base if not is_vuln(d)]
chain_vuln = [d for d in chain_clean if is_vuln(d)]
chain_notv = [d for d in chain_clean if not is_vuln(d)]

# upsample: vulnerable 1.5x, chain crAPI (BOLA) 3x
vuln_up = vuln + random.sample(vuln, int(len(vuln) * 0.5)) if len(vuln) >= 3 else vuln
chain_up = chain_vuln + random.sample(chain_vuln, len(chain_vuln)//2) + chain_notv  # ~1.5x (porsi chain ~30% agentic, hindari over-upsample)
agentic_core = vuln_up + notv + chain_up
# AGENTIC BESAR: repeat 5x (porsi dominan ~45%)
AGENTIC_REPEAT = 5
agentic_final = agentic_core * AGENTIC_REPEAT
random.shuffle(agentic_final)
A = len(agentic_final)

# ---- EKSTERNAL PENJAGA: subsample SEIMBANG per sumber (~30% total), jaga pengetahuan putaran 11 ----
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
# target eksternal ~ 30/45 * A, bagi rata per sumber
ext_target = int(A * 30.0 / 45.0)
per_src = max(1, ext_target // max(1, len(buckets)))
ext_sample = []
for k, v in buckets.items():
    random.shuffle(v)
    ext_sample += v[:per_src]
random.shuffle(ext_sample)
E = len(ext_sample)

# ---- 8-PILAR ~25% ----
eight_target = int(A * 25.0 / 45.0)
random.shuffle(eight)
eight_sample = eight[:eight_target]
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
    "find16": len(find16), "chain16": len(chain16), "chain_vuln": len(chain_vuln),
    "vulnerable": len(vuln), "not_confirmed": len(notv),
    "agentic_core": len(agentic_core), "agentic_final": A, "agentic_pct": round(100*A/T, 1),
    "external_sample": E, "external_per_src": per_src, "external_pct": round(100*E/T, 1),
    "eight_pillar": G, "eight_pct": round(100*G/T, 1),
    "total": T, "train": len(train), "val": len(val),
}, indent=2))
