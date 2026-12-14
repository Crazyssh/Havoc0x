# -*- coding: utf-8 -*-
"""Build mix14: INTERNALISASI [CONFIRMED] — model belajar 'flag true -> langsung conclude
vulnerable SENDIRI' tanpa nudge harness. Caranya:
  1. Upsample KUAT episode vuln (flag-true->conclude bersih, nudge CONFIRMED tdk ada di contoh).
  2. Generate contoh PENDEK 2-turn per kelas flag: [flag true tool result] -> [conclude vulnerable]
     (diambil dari potongan transcript NYATA, bukan dikarang) biar pola merata semua kelas.
Porsi: agentic 50% (vuln-upsample dominan) + eksternal 25% penjaga + 8-pilar 25%.
"""
import json, random, hashlib, os
random.seed(14)

FIND13 = os.path.expanduser("~/agentic_find13.jsonl")
CHAIN13 = os.path.expanduser("~/agentic_chain_crapi13.jsonl")
MUT5 = os.path.expanduser("~/agentic_mutate5.jsonl")
EIGHT = os.path.expanduser("~/fine_tune_data_v3.jsonl")
EXT = os.path.expanduser("~/datasets/external11.jsonl")
OUT_TR = os.path.expanduser("~/mix14_train.jsonl")
OUT_VA = os.path.expanduser("~/mix14_val.jsonl")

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

FLAGS = ["xss_unescaped_confirmed","sql_error_signature","sql_time_blind_confirmed","sqli_dump_confirmed",
         "auth_bypass_confirmed","cmd_injection_confirmed","mass_assignment_confirmed","broken_object_auth_confirmed",
         "idor_confirmed","info_leak_confirmed","open_redirect_confirmed","anomaly_confirmed","custom_exploit_confirmed","jwt_weak_confirmed"]

def flag_in(txt):
    for f in FLAGS:
        if ('"%s": true' % f) in txt or ('"%s":true' % f) in txt:
            return f
    return None

find13 = load(FIND13); chain13 = load(CHAIN13); mut5 = load(MUT5); eight = load(EIGHT); ext = load(EXT)

seen = set(); base = []
for d in find13 + mut5:
    s = sig(d)
    if s in seen: continue
    seen.add(s); base.append(d)
chain_clean = []
for d in chain13:
    s = sig(d)
    if s in seen: continue
    seen.add(s); chain_clean.append(d)

vuln = [d for d in base if is_vuln(d)]
notv = [d for d in base if not is_vuln(d)]
chain_vuln = [d for d in chain_clean if is_vuln(d)]
chain_notv = [d for d in chain_clean if not is_vuln(d)]

# --- CONTOH EMAS PENDEK: potong transcript jadi 2-turn (flag-true tool result -> conclude vulnerable) ---
# Diambil dari episode vuln NYATA (bukan karangan): sistem + flag-turn + conclude.
gold = []
for d in vuln + chain_vuln:
    msgs = d["messages"]
    sys_m = msgs[0]
    # cari indeks user-turn yg ADA flag true, dan assistant conclude vulnerable sesudahnya
    for i in range(len(msgs) - 1):
        if msgs[i]["role"] == "user" and flag_in(msgs[i]["content"]):
            # cari conclude vulnerable di assistant sesudah i
            for j in range(i + 1, len(msgs)):
                if msgs[j]["role"] == "assistant" and '"verdict": "vulnerable"' in msgs[j]["content"]:
                    fk = flag_in(msgs[i]["content"])
                    # contoh pendek: system + (user: "here is a tool result with flag") + assistant conclude
                    short_user = ("A security tool just returned this result for an authorized lab target. "
                                  "Based ONLY on it, respond with your final JSON verdict.\n\nTOOL RESULT:\n" +
                                  msgs[i]["content"].replace("TOOL RESULT:\n", "").split("\n\n[")[0][:900])
                    gold.append({"messages": [sys_m,
                                              {"role": "user", "content": short_user},
                                              {"role": "assistant", "content": msgs[j]["content"]}]})
                    break
            break
# dedup gold
gseen = set(); gold2 = []
for d in gold:
    s = sig(d)
    if s in gseen: continue
    gseen.add(s); gold2.append(d)

# upsample: vuln 2x, chain 3x, GOLD 3x (internalisasi kuat)
vuln_up = vuln * 2
chain_up = chain_vuln * 3 + chain_notv
gold_up = gold2 * 3
agentic_core = vuln_up + notv + chain_up + gold_up
AGENTIC_REPEAT = 2
agentic_final = agentic_core * AGENTIC_REPEAT
random.shuffle(agentic_final)
A = len(agentic_final)

# eksternal penjaga ~25%
from collections import defaultdict
def ext_src(d):
    u = d["messages"][1]["content"]
    if u.startswith("Analyze this C/C++"): return "draper"
    if u.startswith("Here is a CVE"): return "cve"
    if u.startswith("Triage"): return "triage"
    if u.startswith("Explain the root"): return "remediation"
    if u.startswith("Is this HTTP"): return "csic"
    return "seclists"
buckets = defaultdict(list)
for d in ext: buckets[ext_src(d)].append(d)
ext_target = int(A * 25.0 / 50.0)
per_src = max(1, ext_target // max(1, len(buckets)))
ext_sample = []
for k, v in buckets.items():
    random.shuffle(v); ext_sample += v[:per_src]
random.shuffle(ext_sample); E = len(ext_sample)

# 8-pilar ~25%
eight_target = int(A * 25.0 / 50.0)
random.shuffle(eight); eight_sample = eight[:eight_target]; G = len(eight_sample)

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
    "vuln": len(vuln), "chain_vuln": len(chain_vuln), "GOLD_short": len(gold2),
    "agentic_final": A, "agentic_pct": round(100*A/T,1),
    "external": E, "external_pct": round(100*E/T,1),
    "eight": G, "eight_pct": round(100*G/T,1),
    "total": T, "train": len(train), "val": len(val),
}, indent=2))
