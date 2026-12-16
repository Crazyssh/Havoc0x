# -*- coding: utf-8 -*-
"""
RL FASE-6 (GRPO) — qc21_rl_f6_recon: TARGET PRESISI-RECON (Pentest-R1/xOffense).
Reward = milestone shaping (recon-first/param-presisi) + by-evidence. Resume dari f2 (jaga skill juara).
GABUNG 3 KEMAMPUAN dalam satu run:
  A. CHAINING          (full-chain BOLA / chain_confirmed)          -> +1.5
  B. BIKIN TOOL SENDIRI (run_code -> custom_exploit_confirmed nyata) -> +1.8  (tertinggi)
  C. MUTASI bug lama   (varian baru dr payload terbukti, flag true)  -> +1.5 (+bonus)
plus BUG TUNGGAL confirmed (+0.6) biar skill lama (flag-true 49%) kejaga,
anti-regresi: FP -0.5, ngarang/loop -0.2, not_confirmed jujur +0.1.

Beda dari fase-1:
  - RESUME dari qc21_rl (bukan base).
  - TARGET LUAS: WEIGHTED_TARGETS harness (28 target, 9 lab) dgn bobot digeser ke yg nyisain ruang belajar.
  - HINT TIPIS: _start_hint_thin (cabut resep langkah 1-2-3, sisakan petunjuk kelas bug) -> model nalar jalur sendiri -> reward bervariasi -> gradient nyata.
  - reward 3-jalan (bukan cuma chaining).
  - EARLY-GUARD: kalau 20 iter pertama std reward ~0 (no-gradient), stop & lapor.
"""
import os, json, re, argparse, random
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
import torch
import sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import LoraConfig, get_peft_model, PeftModel

MODEL = "Qwen/Qwen2.5-Coder-7B-Instruct"
VAMPI = "http://localhost:5000"
DEVICE = "cuda"
MAXCTX = 3600

# ---- TARGET LUAS: ambil dari harness, geser bobot ke yg nyisain ruang belajar ----
# Turunin yg model udah jago (DVWA SQLi/XSS gampang preset); naikin chaining/API/discovery/run_code-friendly.
F2_WEIGHTS = {
    # chaining & API (butuh nalar jalur -> ruang belajar)
    VAMPI + "/users/v1/name1": 3,
    VAMPI + "/users/v1/name2": 3,
    VAMPI + "/users/v1/login": 2,
    VAMPI + "/": 2,                 # discovery
    VAMPI + "/books/v1": 2,         # discovery+chain objek lain
    "http://localhost:8888/identity/api/auth/signup": 3,   # crAPI chain (susah)
    "http://localhost:8888/workshop/api/shop/orders/1": 3,  # crAPI BOLA
    # kelas yg run_code/custom sering kepake (cmd/ssti/graphql/idor)
    "http://localhost:8086/xvwa/vulnerabilities/cmdi/": 2,
    "http://localhost:8086/xvwa/vulnerabilities/idor/": 2,
    "http://localhost:8085/graphql": 2,
    # bug tunggal reliable (jaga skill lama, bobot sedang)
    "http://localhost:8080/vulnerabilities/sqli/?id=1&Submit=Submit": 2,
    "http://localhost:8080/vulnerabilities/exec/": 2,
    "http://localhost:3000/rest/user/login": 2,
    "http://localhost:3000/api/Users": 2,
    "http://localhost:8086/xvwa/vulnerabilities/sqli/?item=1": 1,
    # endpoint "aman" (jaga kejujuran not_confirmed)
    "http://localhost:3000/api/Products/1": 1,
    "http://localhost:3000/api/Feedbacks": 1,
}

def build_targets():
    """Pakai F2_WEIGHTS; fallback ke WEIGHTED_TARGETS harness kalau target nggak dikenal."""
    wt = []
    for t, w in F2_WEIGHTS.items():
        wt.extend([t] * w)
    return wt

def _start_hint_thin(target):
    """HINT TIPIS: petunjuk KELAS bug + dorongan bikin tool sendiri, TANPA resep langkah 1-2-3.
    Model harus recall & rakit jalur sendiri -> sebagian gagal -> gradient nyata."""
    low = (target or "").lower()
    base = (" You know the techniques already. If a preset tool is not enough, WRITE YOUR OWN exploit "
            "with run_code (python) that PRINTS the actual secret/command-output/leaked data — a real "
            "artefact, not the word 'vulnerable'. Prove every claim with a tool flag.")
    if low.rstrip("/").endswith(":5000") or low.rstrip("/") == VAMPI.lower():
        return " API root, no hints. Discover endpoints yourself, then attack what you find." + base
    if ":8888" in low:
        return " This is crAPI (REST API with JWT). Prove BOLA across users — figure the steps yourself." + base
    if "/users/v1/login" in low:
        return " Chain start: this login yields a token. Use it to reach ANOTHER user's resource (BOLA)." + base
    if "/users/v1/name" in low:
        return " BOLA target: prove you can modify ANOTHER user's object. Work out the chain yourself." + base
    if "/books/v1" in low:
        return " Object collection — look for broken object-level auth across owners." + base
    if "/graphql" in low:
        return " GraphQL endpoint — probe the schema, then reach something sensitive." + base
    if "/cmdi" in low:
        return " A command sink is here. Confirm real OS command output (uid=)." + base
    if "/idor" in low:
        return " Object reference here — prove cross-user read." + base
    if "login" in low:
        return " Login endpoint — attempt an auth bypass." + base
    if "/exec" in low:
        return " Command-exec endpoint — confirm real OS output." + base
    if "/users" in low or "register" in low:
        return " User/register endpoint — look for privilege/mass-assignment issues." + base
    if "sqli" in low or "id=" in low or "item=" in low:
        return " Injectable parameter here — confirm a real DB leak (dump rows / error signature)." + base
    if "xss" in low or "name=" in low:
        return " Reflected parameter — confirm unescaped HTML injection." + base
    return " Inspect first, form a hypothesis, test it with a real payload — or write your own exploit." + base


def episode_reward(history):
    """Reward 3-JALAN + anti-regresi. Semua by-evidence (flag tool nyata)."""
    allres = " ".join(str(h.get("result", "")) for h in history)
    got_bola = ('"broken_object_auth_confirmed": true' in allres or '"broken_object_auth_confirmed":true' in allres)
    got_custom = ('"custom_exploit_confirmed": true' in allres or '"custom_exploit_confirmed":true' in allres)
    try:
        chain_ok, _ = A._detect_chain(history)
    except Exception:
        chain_ok = False
    has_any_flag = A._history_has_flag(history)
    got_token = bool(re.search(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}", allres))
    fin = next((h for h in history if h.get("final")), None)
    verdict = (fin.get("model") or {}).get("verdict") if fin else None
    fp = (verdict == "vulnerable") and not has_any_flag

    # loop/ngarang penalti ringan
    steps = [h for h in history if h.get("tool")]
    tools_used = [h.get("tool") for h in steps]
    invented = any(t not in A.TOOLS for t in tools_used)
    seen = set(); looped = False
    for h in steps:
        k = (h.get("tool"), json.dumps(h.get("args"), sort_keys=True))
        if k in seen: looped = True; break
        seen.add(k)

    # --- #7 REWARD PRESISI-RECON (milestone shaping, bukan flag sparse) ---
    # Target fase ini: naikin PRESISI recon & tool-call (gap recon=bottleneck), BUKAN exploit-dari-nol.
    # Reward bertingkat pakai milestone (#8) -> gradient halus walau belum artefak.
    try:
        import scan_metrics as _SM
        ms, _nm, _reached = _SM.episode_milestone(history, A._history_has_flag)
    except Exception:
        ms = 0; _reached = {}
    # shaping: tiap milestone recon-first dihadiahi (reachable.. attempted), artefak paling tinggi
    if got_custom:
        r = 1.8            # artefak bikin-tool -> tertinggi (jaga skill juara f2)
    elif got_bola or chain_ok:
        r = 1.5            # full-chain BOLA
    elif has_any_flag:
        r = 0.9            # bug tunggal confirmed
    else:
        # BELUM artefak: hadiahi PROGRES recon-presisi (ini inti fase #7)
        r = 0.0
        if _reached.get("recon"):     r += 0.15   # recon sukses (bukan nembak buta)
        if _reached.get("params"):    r += 0.20   # nemu param NYATA (presisi, bukan nebak)
        if _reached.get("attempted"): r += 0.15   # eksekusi exploit nyata
        if _reached.get("signal"):    r += 0.10   # ada sinyal lemah
        if got_token:                  r += 0.10
        if verdict == "not_confirmed" and _reached.get("attempted"): r += 0.05  # jujur setelah usaha

    # --- anti-regresi ---
    if fp:
        r = -0.5           # FP dihukum keras (anti-halusinasi)
    if invented:
        r -= 0.2           # ngarang tool
    if looped and r < 0.6:
        r -= 0.1           # loop parah (tapi jangan hukum kalau toh sukses besar)
    return r


def rollout_group(model, tok, target, group, max_steps=8, temperature=1.0):
    A._vampi_init()
    tok.padding_side = "left"
    hint = _start_hint_thin(target)   # HINT TIPIS (bukan _start_hint fase-1)
    convs = []
    for _ in range(group):
        A._TOK.last = None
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
                targs = {}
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
    from collections import defaultdict
    out = defaultdict(lambda: None)
    tok.padding_side = "left"
    for s in range(0, len(items), micro):
        chunk = items[s:s + micro]
        texts = []; comp_lens = []
        for _, ptext, cids in chunk:
            full_text = ptext + tok.decode(cids, skip_special_tokens=False)
            texts.append(full_text); comp_lens.append(len(cids))
        enc = tok(texts, return_tensors="pt", truncation=True, max_length=4096, padding=True).to(DEVICE)
        logits = model(**enc).logits
        logp = torch.log_softmax(logits, dim=-1)
        ids = enc.input_ids
        B, seq = ids.shape
        for bi in range(B):
            ep_idx = chunk[bi][0]
            clen = min(comp_lens[bi], seq - 1)
            if clen <= 0:
                continue
            ssum = None
            for k in range(clen):
                pos = seq - clen + k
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
    ap.add_argument("--iters", type=int, default=200)
    ap.add_argument("--group", type=int, default=16)
    ap.add_argument("--lr", type=float, default=1.5e-5)   # lebih kecil dari fase-1 (2.5e-5) -> fine-tune halus, jaga skill
    ap.add_argument("--save-every", type=int, default=25)
    ap.add_argument("--out", default="/home/ubuntu/llama_ft/qc21_rl_f6_recon")
    ap.add_argument("--resume", default="/home/ubuntu/llama_ft/qc21_rl_f2")
    ap.add_argument("--temp", type=float, default=1.0)
    args = ap.parse_args()

    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None: tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(MODEL, torch_dtype=torch.bfloat16, device_map=DEVICE)
    if args.resume:
        print("[f6] RESUME dari adapter:", args.resume, flush=True)
        model = PeftModel.from_pretrained(model, args.resume, is_trainable=True)
    else:
        lora = LoraConfig(r=32, lora_alpha=64, lora_dropout=0.0, bias="none", task_type="CAUSAL_LM",
                          target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"])
        model = get_peft_model(model, lora)
    model.print_trainable_parameters()
    model.gradient_checkpointing_enable()
    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=args.lr)

    iters = 3 if args.smoke else args.iters
    group = 4 if args.smoke else args.group
    targets = build_targets()

    running = {"bola": [], "custom": [], "single": [], "fp": [], "std": []}
    best_metric = -1e9
    best_dir = args.out + "_best"
    for it in range(1, iters + 1):
        target = random.choice(targets)
        model.config.use_cache = True; model.eval()
        eps = []
        rollouts = rollout_group(model, tok, target, group, temperature=args.temp)
        for hist, steps_io in rollouts:
            eps.append({"hist": hist, "steps_io": steps_io, "reward": episode_reward(hist)})
        rewards = [e["reward"] for e in eps]
        mean_r = sum(rewards) / len(rewards)
        std_r = (sum((x - mean_r) ** 2 for x in rewards) / len(rewards)) ** 0.5 + 1e-6
        def _cnt(pred):
            return sum(1 for e in eps if pred(e["hist"]))
        n_bola = _cnt(lambda h: '"broken_object_auth_confirmed":true' in " ".join(str(x.get("result","")) for x in h).replace(" ", ""))
        n_custom = _cnt(lambda h: '"custom_exploit_confirmed":true' in " ".join(str(x.get("result","")) for x in h).replace(" ", ""))
        n_flag = _cnt(lambda h: A._history_has_flag(h))
        n_fp = sum(1 for e in eps if e["reward"] <= -0.4)
        running["bola"].append(n_bola/group); running["custom"].append(n_custom/group)
        running["single"].append(n_flag/group); running["fp"].append(n_fp); running["std"].append(std_r)
        tag = target.split("//")[-1][:40]
        print("[iter %d] tgt=%s rewards=%s mean=%.2f std=%.2f | bola=%d custom=%d flag=%d fp=%d" % (
            it, tag, [round(r,2) for r in rewards], mean_r, std_r, n_bola, n_custom, n_flag, n_fp), flush=True)

        # METRIK untuk best-by-metric: flag + bonus artefak (bola/custom) - penalti FP.
        la0 = lambda k: sum(running[k][-20:]) / max(1, len(running[k][-20:]))
        cur_metric = la0("single") + 0.5 * la0("bola") + 0.8 * la0("custom") - 0.3 * la0("fp")
        # SAVE BEST-BY-METRIC: simpan ckpt-terbaik ke dir terpisah (nggak ketimpa over-training).
        if (not args.smoke) and it >= 20 and cur_metric > best_metric:
            best_metric = cur_metric
            model.save_pretrained(best_dir); tok.save_pretrained(best_dir)
            print("  [ckpt-BEST] metric=%.3f saved -> %s @ iter %d" % (cur_metric, best_dir, it), flush=True)
        # SAVE PERIODIK: SEBELUM cek std biar nggak ke-skip saat std~0 (FIX bug ckpt-skip).
        if (not args.smoke) and it % args.save_every == 0:
            model.save_pretrained(args.out)
            print("  [ckpt] saved -> %s @ iter %d" % (args.out, it), flush=True)
        if std_r < 1e-4:
            print("  (skip update: reward seragam, no sinyal)", flush=True); continue

        model.config.use_cache = False; model.train()
        opt.zero_grad()
        loss_acc = 0.0; nseq = 0
        advs = {}; ntoks = {}; items = []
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
                loss.backward()
                loss_acc += float(loss.detach()); nseq += 1
                del lp_sum, loss
            torch.cuda.empty_cache()
        if nseq > 0:
            torch.nn.utils.clip_grad_norm_([p for p in model.parameters() if p.requires_grad], 1.0)
            opt.step()
        la = lambda k: sum(running[k][-20:]) / max(1, len(running[k][-20:]))
        print("  loss=%.4f nseq=%d | last20 bola=%.2f custom=%.2f flag=%.2f fp=%.1f std=%.2f" % (
            loss_acc, nseq, la("bola"), la("custom"), la("single"), la("fp"), la("std")), flush=True)

        # EARLY-GUARD: 20 iter pertama std rata-rata ~0 -> no-gradient, buang waktu -> stop
        if (not args.smoke) and it == 20:
            avg_std = sum(running["std"][-20:]) / 20
            if avg_std < 0.05:
                print("  [EARLY-GUARD] std reward ~0 selama 20 iter (no-gradient). STOP biar nggak buang waktu.", flush=True)
                print("  -> tugas kebanyakan terlalu gampang/susah seragam. Perlu tune bobot/hint.", flush=True)
                break


    if not args.smoke:
        model.save_pretrained(args.out); tok.save_pretrained(args.out)
        print("[f6] DONE -> %s" % args.out, flush=True)
    else:
        print("[f6] smoke selesai (update bobot jalan)", flush=True)


if __name__ == "__main__":
    main()
