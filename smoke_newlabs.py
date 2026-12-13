# -*- coding: utf-8 -*-
# Smoke test khusus lab BARU (XVWA + DVGA) lewat run_episode penuh (model + tool nyata).
# Verifikasi: XVWA init jalan, flag kena, verdict sah, FP 0.
import sys, json, time
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A

# wait vLLM
for _ in range(30):
    try:
        A.SESSION.get("http://127.0.0.1:8000/v1/models", timeout=5).raise_for_status(); break
    except Exception:
        time.sleep(3)

NEW = [
    A.XVWA + "/xvwa/vulnerabilities/sqli/?item=1",
    A.XVWA + "/xvwa/vulnerabilities/reflected_xss/?item=x",
    A.XVWA + "/xvwa/vulnerabilities/ssti/",
    A.XVWA + "/xvwa/vulnerabilities/ssrf_xspa/",
    A.XVWA + "/xvwa/vulnerabilities/cmdi/",
    A.XVWA + "/xvwa/vulnerabilities/idor/",
    A.DVGA + "/graphql",
]
# 2 episode per target baru
eps = []
i = 0
for rep in range(2):
    for t in NEW:
        i += 1
        eps.append((i, t))

out = open("/home/ubuntu/transcripts_newlabs_smoke.jsonl", "w", encoding="utf-8")
from concurrent.futures import ThreadPoolExecutor, as_completed
summ = {"vuln": 0, "nc": 0, "flags": {}, "fp": 0}
def work(ep, t):
    try:
        rec = A.run_episode(t, ep)
    except Exception as e:
        rec = {"episode": ep, "target": t, "error": str(e)}
    return rec
with ThreadPoolExecutor(max_workers=7) as ex:
    futs = [ex.submit(work, ep, t) for ep, t in eps]
    for f in as_completed(futs):
        rec = f.result()
        out.write(json.dumps(rec, ensure_ascii=False) + "\n")
        tr = rec.get("transcript", [])
        fin = next((h["model"] for h in tr if h.get("final")), None)
        # kumpulkan flag true nyata
        has_flag = False
        for h in tr:
            for fl in A._flags_in(str(h.get("result", ""))):
                summ["flags"][fl] = summ["flags"].get(fl, 0) + 1
                has_flag = True
        if fin and fin.get("verdict") == "vulnerable":
            summ["vuln"] += 1
            if not has_flag:
                summ["fp"] += 1
        elif fin:
            summ["nc"] += 1
out.close()
print("=== SMOKE LAB BARU (XVWA+DVGA) ===")
print("vulnerable:", summ["vuln"], "| not_confirmed:", summ["nc"], "| FALSE POS:", summ["fp"])
print("flag-true per kelas:", json.dumps(summ["flags"], ensure_ascii=False))
