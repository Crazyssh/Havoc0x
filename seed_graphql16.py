import sys, json, threading
sys.path.insert(0,"/home/ubuntu")
from concurrent.futures import ThreadPoolExecutor, as_completed
import agentic_selfplay_vllm as H

TARGET = "http://localhost:8085/graphql"
N = 40
OUT = "/home/ubuntu/transcripts_graphql16.jsonl"

lock=threading.Lock(); done=[0]; vuln=[0]
f=open(OUT,"w",encoding="utf-8")
def work(ep):
    try: rec=H.run_episode(TARGET, ep)
    except Exception as e: rec={"episode":ep,"target":TARGET,"error":str(e)}
    fin=next((h["model"] for h in rec.get("transcript",[]) if h.get("final")),None)
    with lock:
        f.write(json.dumps(rec,ensure_ascii=False)+"\n"); f.flush()
        if fin: done[0]+=1
        if (fin or {}).get("verdict")=="vulnerable": vuln[0]+=1
    return ep
with ThreadPoolExecutor(max_workers=16) as ex:
    for _ in as_completed([ex.submit(work,ep) for ep in range(1,N+1)]): pass
f.close()
print("GRAPHQL SEED DONE done=%d vulnerable=%d -> %s" % (done[0],vuln[0],OUT))
