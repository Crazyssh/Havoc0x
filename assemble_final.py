#!/usr/bin/env python3
"""
Assemble the final training dataset from all pillars, BALANCED, then split off an
eval set that is never trained on.

- Amplify small behavior pillars (tool/chain/fp/honesty) with light paraphrase of
  the USER turn + varied system prompts, so each behavior is learned, without
  creating exact-duplicate chats (every variant is hashed & deduped).
- Cap large pillars so one doesn't drown the others.
- Merge with v3, global dedup.
- Hold out ~N eval examples (stratified across pillars) into a separate file.

Usage:
  python -I assemble_final.py --out datasets/fine_tune_final2.jsonl \
      --eval-out datasets/eval_set.jsonl --eval-n 500
"""
import argparse, hashlib, json, os, random, sys
random.seed(42)

def norm(s): return " ".join((s or "").split())
def chat_hash(u,a): return hashlib.sha1((norm(u)+"||"+norm(a)).encode("utf-8","ignore")).hexdigest()

# pillar file, cap (0=all), target-min after amplification, amplify?
PILLARS = [
    ("datasets/reasoning_chat.jsonl", "reasoning", 16000, 0, False),
    ("datasets/fine_tune_data_v3_clean.jsonl", "explain_v3", 10000, 0, False),
    ("datasets/verify_chat.jsonl", "verify", 1812, 0, False),
    ("datasets/tool_chat.jsonl", "tool", 0, 300, True),
    ("datasets/chain_chat.jsonl", "chain", 0, 300, True),
    ("datasets/fp_chat.jsonl", "false_positive", 0, 300, True),
    ("datasets/honesty_chat.jsonl", "honesty", 0, 250, True),
    ("datasets/langtools_chat.jsonl", "lang_tools", 0, 400, True),
]

USER_PREFIX = [
    "", "Quick question: ", "In our authorized test, ", "As my security mentor, ",
    "Help me think this through -- ", "For the engagement: ", "I need your judgment: ",
    "Walk me through this -- ", "On the current target, ", "Be honest: ",
]
SYS_POOL = [
    "You are an elite, disciplined bug-hunter who verifies before reporting.",
    "You are a senior application security engineer and mentor.",
    "You run an authorized scanner; evidence over guesses, always.",
    "You are a skeptical pentester who never hallucinates findings.",
    "You chain findings like an attacker but prove every step safely.",
]

def read(path):
    rows=[]
    if not os.path.exists(path): return rows
    with open(path,encoding="utf-8") as f:
        for line in f:
            line=line.strip()
            if not line: continue
            try: rows.append(json.loads(line))
            except Exception: pass
    return rows

def amplify(rows, target_min):
    """Paraphrase user turn + vary system prompt to reach target_min unique chats."""
    out=list(rows)
    seen={chat_hash(r['messages'][1]['content'], r['messages'][2]['content']) for r in rows}
    i=0
    while len(out) < target_min and rows:
        base=rows[i % len(rows)]
        pre=random.choice(USER_PREFIX)
        sysl=random.choice(SYS_POOL)
        u=base['messages'][1]['content']
        newu=(pre+u[0].lower()+u[1:]) if pre else u
        a=base['messages'][2]['content']
        h=chat_hash(newu,a)
        if h not in seen:
            seen.add(h)
            out.append({"messages":[
                {"role":"system","content":sysl},
                {"role":"user","content":newu},
                {"role":"assistant","content":a}]})
        i+=1
        if i > target_min*20: break  # safety
    return out

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--out",required=True)
    ap.add_argument("--eval-out",required=True)
    ap.add_argument("--eval-n",type=int,default=500)
    args=ap.parse_args()

    seen=set(); buckets={}
    for path,name,cap,tmin,amp in PILLARS:
        rows=read(path)
        if amp and tmin:
            rows=amplify(rows,tmin)
        random.shuffle(rows)
        if cap: rows=rows[:cap]
        buckets[name]=rows

    # stratified eval holdout: take a slice from each pillar first
    eval_rows=[]; train_rows=[]
    per_eval={n:max(1,int(args.eval_n*len(r)/sum(len(x) for x in buckets.values()))) for n,r in buckets.items()}
    for name,rows in buckets.items():
        k=min(per_eval[name],len(rows))
        eval_rows+=rows[:k]; train_rows+=rows[k:]

    # write eval (dedup, and record their hashes so train never repeats them)
    ev=open(args.eval_out,"w",encoding="utf-8"); ne=0
    for r in eval_rows:
        u=r['messages'][1]['content']; a=r['messages'][2]['content']
        h=chat_hash(u,a)
        if h in seen: continue
        seen.add(h); ev.write(json.dumps(r,ensure_ascii=False)+"\n"); ne+=1
    ev.close()

    # write train (dedup vs eval + itself), tally per pillar
    random.shuffle(train_rows)
    out=open(args.out,"w",encoding="utf-8"); nt=0; tally={}
    # need pillar label per row: rebuild mapping
    label={id(r):name for name,rows in buckets.items() for r in rows}
    for r in train_rows:
        u=r['messages'][1]['content']; a=r['messages'][2]['content']
        h=chat_hash(u,a)
        if h in seen: continue
        seen.add(h); out.write(json.dumps(r,ensure_ascii=False)+"\n"); nt+=1
        nm=label.get(id(r),"?"); tally[nm]=tally.get(nm,0)+1
    out.close()
    print(json.dumps({"train":nt,"eval":ne,"train_per_pillar":tally},indent=2))

if __name__=="__main__":
    main()
