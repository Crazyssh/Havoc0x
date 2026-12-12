#!/usr/bin/env python3
"""
Merge B200-regenerated answers back into the clean training set.

Matches by CONTENT (system+user+orig_assistant hash), not by line index, so it is
safe even if file ordering changed. Only rows the regen marked regenerated=True AND
that pass a final validity check are replaced; everything else keeps its original
answer. Produces a new training file; does not touch the source.

Inputs:
  --base      datasets/fine_tune_final3.jsonl         (clean training set)
  --weak      datasets/weak_items_clean.jsonl         (the items sent for regen: idx/system/user/orig_assistant)
  --regen     regen_items.jsonl                       (from B200: {assistant, regenerated, and we re-key by content})
  --out       datasets/fine_tune_final4.jsonl

Because regen_items.jsonl is keyed by weak-item idx, we join regen->weak by idx to
recover (user, orig_assistant), then replace the matching base row by content.

Usage:
  python -I merge_regen.py --base datasets/fine_tune_final3.jsonl \
     --weak datasets/weak_items_clean.jsonl --regen regen_items.jsonl \
     --out datasets/fine_tune_final4.jsonl
"""
import argparse, hashlib, json, sys

def norm(s): return " ".join((s or "").split())
def key(u,a): return hashlib.sha1((norm(u)+"||"+norm(a)).encode("utf-8","ignore")).hexdigest()

def valid(user, new, orig):
    t=(new or "").strip()
    if len(t) < 120: return False
    if t[:80].lower() in (user or "").lower(): return False
    w=t.split()
    if len(w)>30 and len(set(w))/len(w) < 0.25: return False
    low=t.lower()
    return any(k in low for k in ("step","because","root cause","verdict","attacker","fix","sink","input"))

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--base",required=True)
    ap.add_argument("--weak",required=True)
    ap.add_argument("--regen",required=True)
    ap.add_argument("--out",required=True)
    args=ap.parse_args()

    weak={}
    with open(args.weak,encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r=json.loads(line); weak[r["idx"]]=r

    # build replacement map: content-key(user,orig_assistant) -> new assistant
    repl={}; n_regen=0; n_skip=0
    with open(args.regen,encoding="utf-8") as f:
        for line in f:
            if not line.strip(): continue
            r=json.loads(line); idx=r.get("idx")
            w=weak.get(idx)
            if not w: continue
            if r.get("regenerated") and valid(w["user"], r.get("assistant",""), w["orig_assistant"]):
                repl[key(w["user"], w["orig_assistant"])]=r["assistant"]
                n_regen+=1
            else:
                n_skip+=1

    replaced=0; total=0
    out=open(args.out,"w",encoding="utf-8")
    with open(args.base,encoding="utf-8") as f:
        for line in f:
            if not line.strip(): continue
            o=json.loads(line); total+=1
            m=o["messages"]
            u=next((x["content"] for x in m if x["role"]=="user"),"")
            a=next((x["content"] for x in m if x["role"]=="assistant"),"")
            k=key(u,a)
            if k in repl:
                for x in m:
                    if x["role"]=="assistant": x["content"]=repl[k]
                replaced+=1
            out.write(json.dumps(o,ensure_ascii=False)+"\n")
    out.close()
    print(json.dumps({"base_rows":total,"regen_accepted":n_regen,"regen_skipped":n_skip,
                      "rows_replaced":replaced,"out":args.out},indent=2))

if __name__=="__main__":
    main()
