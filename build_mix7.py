# -*- coding: utf-8 -*-
"""Build mix7: find7 + chain7 (upsample, contoh serangan bertahap berharga) + mutate5
(jaga kemampuan mutasi) + 8-pilar analis. Target agentic ~50%, chain & vuln di-upsample.
"""
import json, random, hashlib, os
random.seed(7)

FIND7 = os.path.expanduser("~/agentic_find7.jsonl")
CHAIN7 = os.path.expanduser("~/agentic_chain7.jsonl")
MUT5 = os.path.expanduser("~/agentic_mutate5.jsonl")   # jaga kemampuan mutasi
EIGHT = os.path.expanduser("~/fine_tune_data_v3.jsonl")
OUT_TR = os.path.expanduser("~/mix7_train.jsonl")
OUT_VA = os.path.expanduser("~/mix7_val.jsonl")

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

find7 = load(FIND7); chain7 = load(CHAIN7); mut5 = load(MUT5); eight = load(EIGHT)

# dedup gabungan agentic
seen = set(); base = []
for d in find7 + mut5:
    s = sig(d)
    if s in seen: continue
    seen.add(s); base.append(d)

chain_clean = []
for d in chain7:
    s = sig(d)
    if s in seen: continue
    seen.add(s); chain_clean.append(d)

vuln = [d for d in base if is_vuln(d)]
notv = [d for d in base if not is_vuln(d)]
chain_vuln = [d for d in chain_clean if is_vuln(d)]
chain_notv = [d for d in chain_clean if not is_vuln(d)]

# upsample: vulnerable 1.4x, chain 3x (langka tapi penting ajar pola serangan bertahap)
vuln_up = vuln + random.sample(vuln, int(len(vuln) * 0.4)) if len(vuln) >= 3 else vuln
chain_up = chain_vuln * 3 + chain_notv
agentic_final = vuln_up + notv + chain_up
random.shuffle(agentic_final)

# 8-pilar porsi biar agentic ~50%
target_eight = int(len(agentic_final) * 0.50 / 0.50)
random.shuffle(eight)
eight_sample = eight[:target_eight]

allrows = agentic_final + eight_sample
random.shuffle(allrows)
n_val = max(24, int(len(allrows) * 0.08))
val = allrows[:n_val]; train = allrows[n_val:]

for path, rows in [(OUT_TR, train), (OUT_VA, val)]:
    with open(path, "w", encoding="utf-8") as f:
        for d in rows:
            f.write(json.dumps({"messages": d["messages"]}, ensure_ascii=False) + "\n")

print(json.dumps({
    "find7": len(find7), "chain7": len(chain7), "chain_vuln": len(chain_vuln),
    "mutate5": len(mut5), "vulnerable": len(vuln), "not_confirmed": len(notv),
    "vuln_upsampled": len(vuln_up), "chain_upsampled": len(chain_up),
    "agentic_final": len(agentic_final), "eight_pillar_sample": len(eight_sample),
    "total": len(allrows), "train": len(train), "val": len(val),
    "agentic_pct": round(100 * len(agentic_final) / len(allrows), 1),
}, indent=2))
