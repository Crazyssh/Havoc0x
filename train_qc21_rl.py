# -*- coding: utf-8 -*-
"""
RL (GRPO manual, multi-turn) buat chaining — qc21_rl. VERSI PENUH (policy gradient beneran).

Inti GRPO multi-turn:
  1. tiap iter, pilih target chaining; model generate G episode PENUH (rollout no_grad, tool nyata).
  2. reward tiap episode by-evidence bertingkat (full-chain +1, chain-detected +0.5, token +0.3, format +0.1, FP -0.2).
  3. advantage = (reward - mean_grup) / std_grup  (GRPO: baseline relatif grup, no critic).
  4. loss = -(advantage * sum_logprob_token_model) dirata; RE-FORWARD dgn grad (rollout no_grad).
     Hanya token yang DIGENERATE MODEL yang dihitung (mask prompt + tool-result token).
  5. backprop -> update LoRA adapter. Ref/KL implisit via LoRA kecil + lr kecil + clip.

Rollout menyimpan, per step, teks prompt + token completion model, biar bisa di-reforward tepat.
"""
import os, json, re, argparse, random
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
import torch
import sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import LoraConfig, get_peft_model

MODEL = "Qwen/Qwen2.5-Coder-7B-Instruct"
VAMPI = "http://localhost:5000"
DEVICE = "cuda"
TARGETS = [VAMPI + "/users/v1/name1", VAMPI + "/users/v1/name2"]
MAXCTX = 3600

def episode_reward(history):
    """Reward TAJAM (binary-ish): full-chain BOLA +1.0 vs setengah-jalan +0.1 -> jurang lebar,
    advantage kuat (tuning setelah tes 10iter flat: base chain-capable 62%, reward lama kurang nuntut)."""
    allres = " ".join(str(h.get("result", "")) for h in history)
    got_bola = ('"broken_object_auth_confirmed": true' in allres or '"broken_object_auth_confirmed":true' in allres)
    try:
        chain_ok, _ = A._detect_chain(history)
    except Exception:
        chain_ok = False
    got_token = bool(re.search(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}", allres))
    fin = next((h for h in history if h.get("final")), None)
    fp = fin and (fin.get("model") or {}).get("verdict") == "vulnerable" and not A._history_has_flag(history)

    if got_bola or chain_ok:
        r = 1.0            # TUJUAN: full chain sukses -> reward besar (satu-satunya yg gede)
    elif got_token:
        r = 0.1            # setengah jalan (punya token tp blm serang) -> kecil, biar ada jurang
    else:
        r = 0.0
    if fp:
        r = -0.3           # anti-FP dipertajam
    return r

def rollout_group(model, tok, target, group, max_steps=8, temperature=1.0):
    """BATCHED rollout: jalankan G episode PARALEL (generate semua step bareng -> GPU maksimal).
    Episode yang udah selesai (done/parse-fail/no-tool) berhenti; sisanya lanjut. Left-padding."""
    A._vampi_init()
    tok.padding_side = "left"
    hint = A._start_hint(target)
    convs = []
    for _ in range(group):
        A._TOK.last = None  # NOTE: _TOK global, reset per-step-batch nanti via per-episode token di tool
        convs.append({"messages": [{"role": "system", "content": A.SYSTEM},
                                   {"role": "user", "content": "Authorized lab target URL: %s\nBegin. One JSON object.%s" % (target, hint)}],
                      "history": [], "steps_io": [], "done": False, "tokctx": {}})
    for step in range(1, max_steps + 1):
        active = [c for c in convs if not c["done"]]
        if not active:
            break
        prompts = [tok.apply_chat_template(c["messages"], tokenize=False, add_generation_prompt=True) for c in active]
        enc = tok(prompts, return_tensors="pt", truncation=True, max_length=MAXCTX, padding=True).to(DEVICE)
        with torch.no_grad():
            out = model.generate(**enc, max_new_tokens=420, do_sample=True, temperature=temperature,
                                 top_p=0.95, pad_token_id=tok.pad_token_id)
        gen = out[:, enc.input_ids.shape[1]:]
        for bi, c in enumerate(active):
            gen_ids = gen[bi]
            comp_ids = [int(x) for x in gen_ids if int(x) != tok.pad_token_id]
            c["steps_io"].append((prompts[bi], comp_ids))
            raw = tok.decode(gen_ids, skip_special_tokens=True).strip()
            obj = A.extract_json(raw)
            if not obj:
                c["done"] = True; continue
            c["messages"].append({"role": "assistant", "content": json.dumps(obj)})
            if obj.get("done"):
                c["history"].append({"step": step, "model": obj, "final": True}); c["done"] = True; continue
            tname = obj.get("tool"); targs = obj.get("args", {})
            if not isinstance(targs, dict):
                targs = {}  # model kadang generate args sbg string -> guard biar tool nggak crash
            # token chaining: set _TOK.last per episode sebelum eksekusi tool (isolasi antar episode)
            A._TOK.last = c["tokctx"].get("last")
            try:
                result = A.TOOLS[tname](targs) if tname in A.TOOLS else "ERROR: unknown tool"
            except Exception as _e:
                result = "ERROR: tool failed (%s)" % str(_e)[:80]
            c["tokctx"]["last"] = A._TOK.last
            c["history"].append({"step": step, "model": obj, "tool": tname, "args": targs, "result": result[:1200]})
            c["messages"].append({"role": "user", "content": "TOOL RESULT:\n" + result[:1500] + "\n\nNext JSON object."})
    tok.padding_side = "right"
    return [(c["history"], c["steps_io"]) for c in convs]

def batched_logprob(model, tok, items, micro=8):
    """BATCHED re-forward: items = list of (ep_idx, prompt_text, comp_ids).
    Proses micro-batch (left-pad), hitung sum logprob completion per item.
    Return dict ep_idx -> tensor(sum logprob) (grad aktif). GPU penuh di fase loss."""
    from collections import defaultdict
    out = defaultdict(lambda: None)
    tok.padding_side = "left"
    for s in range(0, len(items), micro):
        chunk = items[s:s + micro]
        texts = []
        comp_lens = []
        for _, ptext, cids in chunk:
            full_text = ptext + tok.decode(cids, skip_special_tokens=False)
            texts.append(full_text)
            comp_lens.append(len(cids))
        enc = tok(texts, return_tensors="pt", truncation=True, max_length=4096, padding=True).to(DEVICE)
        logits = model(**enc).logits  # (B, seq, vocab)
        logp = torch.log_softmax(logits, dim=-1)
        ids = enc.input_ids
        B, seq = ids.shape
        for bi in range(B):
            ep_idx = chunk[bi][0]
            clen = min(comp_lens[bi], seq - 1)
            if clen <= 0:
                continue
            # completion = clen token TERAKHIR (left-pad -> completion di ujung kanan)
            # logprob token di posisi t diprediksi dari logits posisi t-1
            ssum = None
            for k in range(clen):
                pos = seq - clen + k            # posisi token completion ke-k
                tgt = ids[bi, pos]
                lp = logp[bi, pos - 1, tgt]
                ssum = lp if ssum is None else ssum + lp
            if ssum is not None:
                out[ep_idx] = ssum if out[ep_idx] is None else out[ep_idx] + ssum
    tok.padding_side = "right"
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--iters", type=int, default=300)
    ap.add_argument("--group", type=int, default=6)
    ap.add_argument("--lr", type=float, default=1e-5)
    ap.add_argument("--kl", type=float, default=0.0)
    ap.add_argument("--save-every", type=int, default=50)
    ap.add_argument("--out", default="/home/ubuntu/llama_ft/qc21_rl")
    args = ap.parse_args()

    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None: tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(MODEL, torch_dtype=torch.bfloat16, device_map=DEVICE)
    lora = LoraConfig(r=32, lora_alpha=64, lora_dropout=0.0, bias="none", task_type="CAUSAL_LM",
                      target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"])
    model = get_peft_model(model, lora)
    model.print_trainable_parameters()
    model.gradient_checkpointing_enable()
    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=args.lr)

    iters = 3 if args.smoke else args.iters
    group = 4 if args.smoke else args.group
    targets = TARGETS[:2] if args.smoke else TARGETS

    running_bola = []
    for it in range(1, iters + 1):
        target = random.choice(targets)
        model.config.use_cache = True; model.eval()
        eps = []
        rollouts = rollout_group(model, tok, target, group, temperature=1.0)
        for hist, steps_io in rollouts:
            eps.append({"hist": hist, "steps_io": steps_io, "reward": episode_reward(hist)})
        rewards = [e["reward"] for e in eps]
        mean_r = sum(rewards) / len(rewards)
        std_r = (sum((x - mean_r) ** 2 for x in rewards) / len(rewards)) ** 0.5 + 1e-6
        bola = sum(1 for e in eps if e["reward"] >= 1.0)
        running_bola.append(bola / group)
        print("[iter %d] tgt=%s rewards=%s mean=%.2f bola=%d/%d" % (
            it, target.split("/")[-1], [round(r, 2) for r in rewards], mean_r, bola, group), flush=True)

        if std_r < 1e-4:
            print("  (skip update: reward seragam, no sinyal)", flush=True); continue

        # --- policy gradient update (re-forward dgn grad) ---
        model.config.use_cache = False; model.train()
        opt.zero_grad()
        loss_acc = 0.0; nseq = 0
        # kumpulin semua step dari episode dgn advantage signifikan -> batch re-forward (GPU penuh)
        advs = {}
        ntoks = {}
        items = []
        for ei, e in enumerate(eps):
            adv = (e["reward"] - mean_r) / std_r
            if abs(adv) < 1e-4:
                continue
            advs[ei] = adv
            ntoks[ei] = sum(len(c) for _, c in e["steps_io"]) or 1
            for ptext, cids in e["steps_io"]:
                if cids:
                    items.append((ei, ptext, cids))
        if items:
            # backward INCREMENTAL per episode (lepas graph tiap episode -> hemat VRAM, anti-OOM).
            # grad terakumulasi di .grad; opt.step() sekali di akhir.
            # proses per-episode: kumpulin step tiap episode, re-forward micro kecil, backward, free.
            from collections import defaultdict as _dd
            by_ep = _dd(list)
            for ei, ptext, cids in items:
                by_ep[ei].append((ei, ptext, cids))
            n_eff = len([e for e in by_ep if abs(advs[e]) > 1e-4])
            for ei, ep_items in by_ep.items():
                if abs(advs[ei]) < 1e-4:
                    continue
                lp_by = batched_logprob(model, tok, ep_items, micro=2)
                lp_sum = lp_by.get(ei)
                if lp_sum is None:
                    continue
                loss = -(advs[ei] * lp_sum) / ntoks[ei] / max(1, n_eff)
                loss.backward()   # lepas graph episode ini
                loss_acc += float(loss.detach()); nseq += 1
                del lp_sum, loss
            torch.cuda.empty_cache()
        if nseq > 0:
            torch.nn.utils.clip_grad_norm_([p for p in model.parameters() if p.requires_grad], 1.0)
            opt.step()
        avg_bola = sum(running_bola[-20:]) / len(running_bola[-20:])
        print("  loss=%.4f nseq=%d | bola_rate(last20)=%.2f" % (loss_acc, nseq, avg_bola), flush=True)

        if not args.smoke and it % args.save_every == 0:
            model.save_pretrained(args.out)
            print("  [ckpt] saved -> %s @ iter %d" % (args.out, it), flush=True)

    if not args.smoke:
        model.save_pretrained(args.out); tok.save_pretrained(args.out)
        print("[rl] DONE -> %s" % args.out, flush=True)
    else:
        print("[rl] smoke penuh selesai (update bobot jalan)", flush=True)

if __name__ == "__main__":
    main()
