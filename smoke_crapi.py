import sys, json, threading
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as H
from concurrent.futures import ThreadPoolExecutor, as_completed

# override target: crAPI chain only
H.WEIGHTED_TARGETS = [
    "http://localhost:8888/identity/api/auth/signup",
    "http://localhost:8888/workshop/api/shop/orders/1",
]
EP = 16
out = "/home/ubuntu/smoke_crapi.jsonl"
lock = threading.Lock()
n_done = [0]; n_vuln = [0]; flags = {}
f = open(out, "w", encoding="utf-8")

def work(ep):
    target = H.WEIGHTED_TARGETS[(ep - 1) % len(H.WEIGHTED_TARGETS)]
    try:
        rec = H.run_episode(target, ep)
    except Exception as e:
        rec = {"episode": ep, "target": target, "error": str(e)}
    fin = next((h["model"] for h in rec.get("transcript", []) if h.get("final")), None)
    # kumpulkan flag true dari tool outputs
    for h in rec.get("transcript", []):
        to = h.get("tool_output") or ""
        if isinstance(to, str) and "_confirmed\": true" in to.replace(" ", "").replace("_confirmed\":true", "_confirmed\": true"):
            pass
    with lock:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n"); f.flush()
        if fin: n_done[0] += 1
        if (fin or {}).get("verdict") == "vulnerable": n_vuln[0] += 1
    return ep

with ThreadPoolExecutor(max_workers=8) as ex:
    futs = [ex.submit(work, ep) for ep in range(1, EP + 1)]
    for _ in as_completed(futs):
        pass
f.close()
print(f"DONE concluded={n_done[0]} vulnerable={n_vuln[0]} -> {out}")
