#!/usr/bin/env python3
"""
Regenerate the WEAK answers in our reasoning dataset using the fine-tuned
model on the B200, so they become case-specific reasoning instead of template.

Targets ONLY:
  - "code reasoning" items (Find the vulnerability in this C code ...)
  - reasoning-chain items (Walk me through ...)
Leaves transfer + checklist untouched (already good).

Each regenerated answer is VALIDATED:
  - non-empty, not a copy of the prompt, reasonable length
  - contains structure (step / verdict / because-style reasoning)
If validation fails, the ORIGINAL answer is kept (safe fallback).

Usage (on B200, inside the venv):
  python regen_reasoning.py \
    --model ~/llama_ft/merged \
    --in   weak_items.jsonl \
    --out  regen_items.jsonl \
    --batch 16 --max-new 320

weak_items.jsonl is produced locally by split_weak_items.py and scp'd up.
Input line schema: {"idx":N,"system":..,"user":..,"orig_assistant":..}
Output line schema: {"idx":N,"assistant":<final>,"regenerated":bool}
"""
import argparse, json, re, sys

def looks_valid(user, text, orig):
    if not text: return False
    t = text.strip()
    if len(t) < 120: return False
    # reject degenerate runs: same char repeated 50+ times (e.g. "0000...", "aaaa...")
    if re.search(r"(.)\1{49,}", t): return False
    # reject degenerate repetition: one trigram dominating the text (>30% of chars)
    if len(t) > 150:
        tris = [t[i:i+3] for i in range(0, len(t) - 2, 3)]
        if tris:
            from collections import Counter
            top, cnt = Counter(tris).most_common(1)[0]
            if cnt * 3 / len(t) > 0.30: return False
    # mostly digits = garbage (e.g. numeric dump)
    digits = sum(c.isdigit() for c in t)
    if digits / len(t) > 0.6: return False
    # must not just echo the question
    if t[:80].lower() in user.lower(): return False
    # degenerate repetition guard (word level)
    words = t.split()
    if len(words) > 30:
        uniq = len(set(words)) / len(words)
        if uniq < 0.20: return False
    # should look like a real security answer: reasoning keyword OR markdown structure
    low = t.lower()
    has_kw = any(k in low for k in (
        "step", "because", "root cause", "verdict", "attacker", "fix", "sink", "input",
        "cwe", "cvss", "severity", "exploit", "payload", "vuln", "advisory", "mitigat",
        "injection", "bypass", "remediat"))
    has_md = ("##" in t) or ("**" in t)
    return (len(t) >= 200 and has_md) or has_kw

def build_prompt(tok, system, user):
    msgs = [{"role": "system", "content": system},
            {"role": "user", "content": user}]
    return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--max-new", type=int, default=320)
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    print(f"[load] {args.model}", file=sys.stderr)
    tok = AutoTokenizer.from_pretrained(args.model)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.padding_side = "left"
    model = AutoModelForCausalLM.from_pretrained(
        args.model, torch_dtype=torch.bfloat16, device_map="cuda")
    model.eval()

    items = []
    with open(args.inp, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            items.append(json.loads(line))
            if args.limit and len(items) >= args.limit: break
    print(f"[data] {len(items)} weak items", file=sys.stderr)

    out = open(args.out, "w", encoding="utf-8")
    regen_ok = 0; fallback = 0
    for i in range(0, len(items), args.batch):
        batch = items[i:i + args.batch]
        prompts = [build_prompt(tok, it["system"], it["user"]) for it in batch]
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                  max_length=2048).to("cuda")
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=args.max_new,
                                 do_sample=True, temperature=0.7, top_p=0.9,
                                 pad_token_id=tok.pad_token_id)
        for j, it in enumerate(batch):
            full = tok.decode(gen[j][enc["input_ids"].shape[1]:], skip_special_tokens=True)
            ans = full.strip()
            # strip control chars that can confuse line-based JSONL parsers
            # (keep normal \n and \t; json.dumps escapes those correctly)
            NL = chr(10)
            ans = ans.replace(chr(13), "").replace(chr(8232), NL).replace(chr(8233), NL)
            ans = "".join(ch for ch in ans if ch >= " " or ch in (chr(10)+chr(9)))
            if looks_valid(it["user"], ans, it["orig_assistant"]):
                out.write(json.dumps({"idx": it["idx"], "assistant": ans,
                                      "regenerated": True}, ensure_ascii=False) + "\n")
                regen_ok += 1
            else:
                out.write(json.dumps({"idx": it["idx"], "assistant": it["orig_assistant"],
                                      "regenerated": False}, ensure_ascii=False) + "\n")
                fallback += 1
        if (i // args.batch) % 20 == 0:
            print(f"  {i+len(batch)}/{len(items)}  regen={regen_ok} fallback={fallback}",
                  file=sys.stderr)
        out.flush()
    out.close()
    print(json.dumps({"total": len(items), "regenerated": regen_ok,
                      "fallback_original": fallback}, indent=2))

if __name__ == "__main__":
    main()
