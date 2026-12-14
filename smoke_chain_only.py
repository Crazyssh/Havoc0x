# -*- coding: utf-8 -*-
"""Smoke CHAIN-ONLY: target dikunci VAmPI name1/name2 (kondisi sama kayak rollout RL).
Ngukur apakah model qc21_rl chaining DETERMINISTIK di temp rendah (bukan target campur)."""
import os, json, sys
os.environ["SMOKE_TEMP"] = os.environ.get("SMOKE_TEMP", "0.2")
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A

N = int(sys.argv[1]) if len(sys.argv) > 1 else 40
OUT = sys.argv[2] if len(sys.argv) > 2 else "/home/ubuntu/smoke_chain_only.jsonl"
VAMPI = "http://localhost:5000"
TARGETS = [VAMPI + "/users/v1/name1", VAMPI + "/users/v1/name2"]

A._vampi_init()
rows = []
chain_cnt = 0; bola_cnt = 0; vuln = 0; fp = 0
for i in range(N):
    tgt = TARGETS[i % 2]
    rec = A.run_episode(tgt, i)
    hist = rec.get("transcript", [])
    is_chain = rec.get("chain_confirmed"); chain_ev = rec.get("chain_evidence")
    allres = " ".join(str(h.get("result", "")) for h in hist)
    got_bola = ('"broken_object_auth_confirmed": true' in allres or '"broken_object_auth_confirmed":true' in allres)
    fin = next((h for h in hist if h.get("final")), None)
    v = (fin.get("model") or {}).get("verdict") if fin else None
    if is_chain: chain_cnt += 1
    if got_bola: bola_cnt += 1
    if v == "vulnerable": vuln += 1
    if v == "vulnerable" and not A._history_has_flag(hist): fp += 1
    rows.append({"target": tgt, "transcript": hist, "chain_confirmed": is_chain,
                 "chain_evidence": chain_ev})
    print("  done=%d/%d chain=%d bola=%d" % (i + 1, N, chain_cnt, bola_cnt), flush=True)

with open(OUT, "w") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")

print("=== SMOKE CHAIN-ONLY (n=%d, temp=%s) ===" % (N, os.environ["SMOKE_TEMP"]))
print("CHAIN confirmed       : %d/%d (%.1f%%)" % (chain_cnt, N, 100.0 * chain_cnt / N))
print("BOLA confirmed        : %d/%d (%.1f%%)" % (bola_cnt, N, 100.0 * bola_cnt / N))
print("verdict vulnerable    : %d/%d" % (vuln, N))
print("FALSE POSITIVE        : %d" % fp)
# contoh chain evidence
for r in rows:
    if r["chain_confirmed"]:
        print("contoh chain:", r["chain_evidence"])
        break
