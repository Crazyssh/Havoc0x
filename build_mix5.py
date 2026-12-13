# -*- coding: utf-8 -*-
"""Build mix5: gabung agentic find5 + mutate5 (upsample vulnerable) + 8-pilar analis.
Target: agentic ~48%, porsi vulnerable dalam agentic tinggi (ajar NEMU agresif),
tetap jaga 8-pilar (~52%) biar nggak catastrophic-forgetting. Split train/val 92/8.
"""
import json, random, hashlib, os
random.seed(5)

FIND5 = os.path.expanduser("~/agentic_find5.jsonl")
MUT5 = os.path.expanduser("~/agentic_mutate5.jsonl")
EIGHT = os.path.expanduser("~/fine_tune_data_v3.jsonl")  # 8-pilar analis
OUT_TR = os.path.expanduser("~/mix5_train.jsonl")
OUT_VA = os.path.expanduser("~/mix5_val.jsonl")

def load(p):
    out = []
    if not os.path.exists(p):
        return out
    for l in open(p, encoding="utf-8"):
        if l.strip():
            try: out.append(json.loads(l))
            except Exception: pass
    return out

def sig(d):
    return hashlib.md5(json.dumps(d.get("messages", d), sort_keys=True, ensure_ascii=False).encode()).hexdigest()

def is_vuln(d):
    # final assistant verdict vulnerable?
    for m in reversed(d.get("messages", [])):
        if m.get("role") == "assistant" and '"verdict": "vulnerable"' in m.get("content", ""):
            return True
    return False

find5 = load(FIND5)
mut5 = load(MUT5)
eight = load(EIGHT)

# dedup agentic
seen = set(); agentic = []
for d in find5 + mut5:
    s = sig(d)
    if s in seen: continue
    seen.add(s); agentic.append(d)

vuln = [d for d in agentic if is_vuln(d)]
notv = [d for d in agentic if not is_vuln(d)]
# upsample vulnerable 1.5x (ajar agresif nemu), tapi jangan berlebihan
vuln_up = vuln + random.sample(vuln, len(vuln) // 2) if len(vuln) >= 2 else vuln
agentic_final = vuln_up + notv
random.shuffle(agentic_final)

# 8-pilar: ambil porsi biar agentic ~48% dari total
# total = agentic_final + eight_sample ; agentic/(agentic+eight)=0.48 -> eight = agentic*0.52/0.48
target_eight = int(len(agentic_final) * 0.52 / 0.48)
random.shuffle(eight)
eight_sample = eight[:target_eight]

allrows = agentic_final + eight_sample
random.shuffle(allrows)

# split 92/8
n_val = max(20, int(len(allrows) * 0.08))
val = allrows[:n_val]; train = allrows[n_val:]

with open(OUT_TR, "w", encoding="utf-8") as f:
    for d in train:
        f.write(json.dumps({"messages": d["messages"]}, ensure_ascii=False) + "\n")
with open(OUT_VA, "w", encoding="utf-8") as f:
    for d in val:
        f.write(json.dumps({"messages": d["messages"]}, ensure_ascii=False) + "\n")

print(json.dumps({
    "find5": len(find5), "mutate5": len(mut5),
    "agentic_dedup": len(agentic), "vulnerable": len(vuln), "not_confirmed": len(notv),
    "vuln_upsampled": len(vuln_up), "agentic_final": len(agentic_final),
    "eight_pillar_sample": len(eight_sample),
    "total": len(allrows), "train": len(train), "val": len(val),
    "agentic_pct": round(100 * len(agentic_final) / len(allrows), 1),
}, indent=2))
