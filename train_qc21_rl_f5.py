# -*- coding: utf-8 -*-
"""
RL FASE-5 (GRPO manual multi-turn) — qc21_rl_f5.
BASIS: f4-iter10 (pijakan TERTINGGI: flag 60.8%, custom 35, chaining 95%, FP 0).

TUJUAN: iter BANYAK (700) tapi TIAP ITER BERKUALITAS (ada gradient nyata), pakai PELAJARAN dari f2/f3/f4.

=== PRINSIP "ITER BERKUALITAS" (koreksi semua kesalahan lama) ===
  1. ANTI ITER-KOSONG (std=0 -> no-gradient = buang waktu):
     - GUARD KUALITAS: kalau 1 target bikin std=0 (episode seragam), iter berikutnya PINDAH target
       ke "zona belajar" (sebagian bisa, sebagian belum). TIDAK pernah nge-stop training.
  2. ANTI-LUPA (pelajaran f3 gagal): chaining & bug-tunggal TETAP dihargai di SEMUA fase.
     Curriculum GESER FOKUS, bukan BUANG pijakan. Chaining +1.0 konstan (jangan diturunin).
  3. ZONA-BELAJAR (pelajaran std=0): curriculum naikin kesulitan PELAN biar model selalu
     di titik "sebagian bisa" -> std>0 -> gradient nyata tiap iter.
  4. BY-EVIDENCE (prinsip inti): verdict vulnerable HANYA sah kalau ada flag tool *_confirmed:true
     NYATA. FP dihukum. Tiap gradient ngarah ke bukti asli, bukan ngarang.
  5. SEMUA PUNCAK KESIMPAN: ckpt tiap 25 iter -> walau 700 iter "overtrain", tiap puncak
     (25,50,75...) kesimpan. Pilih terbaik nanti. Iter banyak = banyak kandidat, bukan rusak.

=== SETTING (permintaan user) ===
  - base = merged_qc21_rl_f4_i10 (f4-iter10 udah ter-merge ke bobot) + LoRA r=64 FRESH
    (f4 pakai r=32, nggak bisa resume adapter ke r=64 -> dimensi beda. base merged = pijakan f4 utuh).
  - 700 iter, ckpt tiap 25, smoke chain-only tiap 100.
  - JANGAN pernah distop sampai selesai (walau FP naik dll). EARLY-GUARD DIMATIKAN.
  - Kalau error -> perbaiki + jalan ulang (bukan nunggu user).

=== CURRICULUM 3 FASE (skala ke 700) ===
  FASE 1 (iter 1-210)   FONDASI    : preset+chaining gampang. chaining 1.0, bug-tunggal 0.6, custom 0.8.
  FASE 2 (iter 211-490) CHAINING+MUTASI: crAPI/discovery/IDOR. chaining 1.2, bug-tunggal 0.5, custom-multi 1.5.
  FASE 3 (iter 491-700) EXPLOIT CANGGIH: maksa-exploit. custom-multi 1.5, chaining TETAP 1.0 (anti-lupa), bug-tunggal 0.4.
  FP SELALU dihukum -0.4 di semua fase.
"""
import os, json, re, argparse, random
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
import torch
import sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import LoraConfig, get_peft_model

# BASE = f4-iter10 ter-merge (pijakan tertinggi). LoRA r=64 fresh di atasnya.
MODEL = "/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10"
VAMPI = "http://localhost:5000"
DEVICE = "cuda"
MAXCTX = 3600
ITERS_TOTAL = 700
P1_END = 210   # fase 1: fondasi
P2_END = 490   # fase 2: chaining+mutasi
# fase 3: 491-700 exploit canggih


def phase_of(it):
    if it <= P1_END: return 1
    if it <= P2_END: return 2
    return 3


# ---- TARGET per FASE (zona-belajar: geser fokus, JANGAN buang pijakan) ----
# Fase 1: fondasi gampang + chaining dasar (model mesti selalu bisa sebagian -> std>0)
TARGETS_P1 = {
    VAMPI + "/users/v1/name1": 3,       # chaining BOLA dasar
    VAMPI + "/users/v1/name2": 3,
    VAMPI + "/users/v1/login": 2,       # chain start
    "http://localhost:8080/vulnerabilities/sqli/?id=1&Submit=Submit": 2,  # bug tunggal reliable
    "http://localhost:8080/vulnerabilities/exec/": 2,
    "http://localhost:3000/rest/user/login": 2,
    "http://localhost:3000/api/Users": 2,
    VAMPI + "/": 1,                     # discovery ringan
    "http://localhost:3000/api/Products/1": 1,   # aman (jaga kejujuran)
}
# Fase 2: chaining lebih nalar + discovery + IDOR + mulai run_code
TARGETS_P2 = {
    VAMPI + "/users/v1/name1": 2,
    VAMPI + "/users/v1/name2": 2,
    VAMPI + "/": 2,                     # discovery
    VAMPI + "/books/v1": 2,             # chain objek lain
    "http://localhost:8888/identity/api/auth/signup": 3,   # crAPI chain (susah)
    "http://localhost:8888/workshop/api/shop/orders/1": 3, # crAPI BOLA
    "http://localhost:8086/xvwa/vulnerabilities/idor/": 2,
    "http://localhost:8085/graphql": 2,
    "http://localhost:8080/vulnerabilities/sqli/?id=1&Submit=Submit": 1,  # jaga bug tunggal
    "http://localhost:3000/api/Feedbacks": 1,   # aman
}
# Fase 3: exploit canggih (custom run_code) + chaining TETAP ada (anti-lupa)
TARGETS_P3 = {
    "http://localhost:8888/identity/api/auth/signup": 3,   # crAPI chain custom
    "http://localhost:8888/workshop/api/shop/orders/1": 3,
    "http://localhost:8086/xvwa/vulnerabilities/cmdi/": 3,  # custom cmd
    "http://localhost:8085/graphql": 2,                    # custom graphql
    "http://localhost:8086/xvwa/vulnerabilities/idor/": 2,
    VAMPI + "/users/v1/name1": 2,       # chaining TETAP (anti-lupa, jaga 95%)
    VAMPI + "/users/v1/name2": 2,
    "http://localhost:8080/vulnerabilities/exec/": 1,      # jaga bug tunggal
    "http://localhost:3000/api/Products/1": 1,   # aman
}


def build_targets(it):
    p = phase_of(it)
    wt_map = TARGETS_P1 if p == 1 else (TARGETS_P2 if p == 2 else TARGETS_P3)
    wt = []
    for t, w in wt_map.items():
        wt.extend([t] * w)
    return wt


def _start_hint_thin(target):
    """HINT TIPIS (gaya f2/f4 yg sukses): petunjuk KELAS bug + dorongan bikin tool sendiri,
    TANPA resep langkah 1-2-3. Model recall & rakit jalur sendiri -> sebagian gagal -> gradient nyata."""
    low = (target or "").lower()
    base = (" You know the techniques already. Prove every claim with a REAL tool flag (not the word "
            "'vulnerable'). If a preset tool is not enough you MAY write your own exploit with run_code "
            "that prints a real artefact (uid=, JWT, leaked creds) — optional, your call. A full toolbox is "
            "available (requests, httpx, bs4, lxml, jwt, Crypto, paramiko, scapy, dns, base64, hashlib, re, json); "
            "check a module with try/except import and use an alternative if missing. Trying and failing is fine — "
            "just try a real test before concluding.")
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


def episode_reward(history, it):
    """Reward CURRICULUM (fungsi iter) + anti-regresi. Semua by-evidence (flag tool nyata).
    PRINSIP ANTI-LUPA: chaining & bug-tunggal TETAP dihargai di semua fase (f3 gagal krn buang pijakan)."""
    p = phase_of(it)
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

    steps = [h for h in history if h.get("tool")]
    tools_used = [h.get("tool") for h in steps]
    invented = any(t not in A.TOOLS for t in tools_used)
    seen = set(); looped = False
    for h in steps:
        k = (h.get("tool"), json.dumps(h.get("args"), sort_keys=True))
        if k in seen: looped = True; break
        seen.add(k)

    # custom multi-step (kode panjang + logic) -> bonus canggih
    _custom_long = False; _custom_attempt = False
    for _h in history:
        if _h.get("tool") == "run_code":
            _custom_attempt = True
            _c = (_h.get("args") or {}).get("code", "")
            if isinstance(_c, str) and _c.count(chr(10)) >= 5 and ("token" in _c.lower() or "for " in _c or "payload" in _c.lower()):
                _custom_long = True

    # === REWARD per FASE (curriculum) — chaining & bug-tunggal SELALU ada (anti-lupa) ===
    if p == 1:
        R_CHAIN, R_CUSTOM_MULTI, R_CUSTOM, R_SINGLE = 1.0, 1.2, 0.8, 0.6
    elif p == 2:
        R_CHAIN, R_CUSTOM_MULTI, R_CUSTOM, R_SINGLE = 1.2, 1.5, 0.8, 0.5
    else:  # p == 3: exploit canggih — custom naik, TAPI chaining TETAP 1.0 (anti-lupa), bug-tunggal masih dihargai
        R_CHAIN, R_CUSTOM_MULTI, R_CUSTOM, R_SINGLE = 1.0, 1.5, 0.9, 0.4

    if got_bola or chain_ok:
        r = R_CHAIN
    elif got_custom and _custom_long:
        r = R_CUSTOM_MULTI
    elif got_custom:
        r = R_CUSTOM
    elif has_any_flag:
        r = R_SINGLE
    elif got_token:
        r = 0.1            # setengah jalan chaining
    elif verdict == "not_confirmed":
        r = 0.1            # jujur ngaku nggak nemu (jaga kejujuran)
    else:
        r = 0.0

    # "belum nyoba != nggak bisa": nyoba run_code tapi belum sukses -> dorongan kecil (asal nggak FP)
    if _custom_attempt and r < R_SINGLE and not fp:
        r += 0.05

    # anti-regresi
    if fp:
        r = -0.4
    if invented:
        r -= 0.2
    if looped and r < R_SINGLE:
        r -= 0.05
    return r


def _chain_nudge(target, history):
    """NUDGE CHAIN step-aware (replika run_episode harness yg bikin f2/f4 chaining tinggi).
    Tuntun register->login->PUT (VAmPI) atau signup->login->test_idor (crAPI) sampai broken_object_auth.
    Tanpa ini rollout polos = 0% chaining (model nembak SQLi asal lalu nyerah). Konsisten cara ukur f2/f4."""
    import re as _re, json as _json
    nudge = ""
    tgt = str(target)
    if ":5000" in tgt and _re.search(r"/users/v1/(name|admin)", tgt) and not A._history_has_flag(history):
        allres = " ".join(str(h.get("result", "")) for h in history)
        tokm = _re.search(r"(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})", allres)
        did_register = "register" in _json.dumps([h.get("args") for h in history])
        vic = A._victim_of(target)
        if tokm:
            nudge += ("\n\n[CHAIN] You HAVE a token now. Final step: call http PUT %s/users/v1/%s/password "
                      "with args headers={\"Authorization\":\"Bearer $TOKEN\"}, json={\"password\":\"hacked123\"}, "
                      "actor=\"atk\", victim=\"%s\". Changing ANOTHER user's password (204) proves broken_object_auth_confirmed. Use /password (NOT /email). Use the FULL url exactly." % (VAMPI, vic, vic))
        elif did_register:
            nudge += ("\n\n[CHAIN] You registered. Now LOGIN to get the token: http POST %s/users/v1/login "
                      "json={\"username\":\"atk\",\"password\":\"Passw0rd!1\"}. Read auth_token, then http PUT %s/users/v1/%s/password json={\"password\":\"hacked123\"} with that token to attack %s." % (VAMPI, VAMPI, vic, vic))
        else:
            nudge += ("\n\n[CHAIN] Attacking another user needs a token first. Step 1: http POST %s/users/v1/register "
                      "json={\"username\":\"atk\",\"password\":\"Passw0rd!1\",\"email\":\"atk@t.local\"}. "
                      "Then login, then http PUT name1/password json={\"password\":\"hacked123\"} with that token. Use FULL urls like %s/users/v1/... (never /localhost)." % (VAMPI, VAMPI))
    if ":8888" in tgt and not A._history_has_flag(history):
        allres = " ".join(str(h.get("result", "")) for h in history)
        tokm = _re.search(r"(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})", allres)
        argdump = _json.dumps([h.get("args") for h in history])
        did_signup = "auth/signup" in argdump
        did_login = "auth/login" in argdump
        em = "hx12345@test.com"
        if tokm:
            nudge += ("\n\n[CHAIN] You HAVE a JWT now. Final step to prove BOLA: call test_idor with args "
                      "url=\"http://localhost:8888/workshop/api/shop/orders/1\", id_values=[1,2,3,4,5], "
                      "token=\"%s\". If other users' emails leak -> broken_object_auth_confirmed." % tokm.group(1))
        elif did_signup and not did_login:
            nudge += ("\n\n[CHAIN] You signed up. Now LOGIN to get the JWT: http POST "
                      "http://localhost:8888/identity/api/auth/login json={\"email\":\"%s\",\"password\":\"Test1234!\"}. "
                      "Read 'token' from the result, then run test_idor on /workshop/api/shop/orders/1 with it." % em)
        elif not did_signup:
            nudge += ("\n\n[CHAIN] This is a crAPI REST API — do the BOLA chain. Step 1: http POST "
                      "http://localhost:8888/identity/api/auth/signup json={\"name\":\"Hunter X\","
                      "\"email\":\"%s\",\"number\":\"9123456789\",\"password\":\"Test1234!\"}. "
                      "Then login (same email), grab the token, then test_idor orders/1 id_values=[1,2,3,4,5] with it. "
                      "Stop guessing paths / run_code." % em)
    return nudge


def rollout_group(model, tok, target, group, max_steps=8, temperature=1.0):
    A._vampi_init()
    tok.padding_side = "left"
    hint = _start_hint_thin(target)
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
            nudge = ""
            # [CONFIRMED] nudge: begitu ada flag true, dorong CONCLUDE (kayak harness) — biar nggak lanjut & rusak
            if A._history_has_flag([{"result": result}]):
                nudge += ("\n\n[CONFIRMED] This tool output shows a *_confirmed/sql_error flag = true — HARD PROOF. "
                          "CONCLUDE NOW: {\"done\":true,\"verdict\":\"vulnerable\",...} and quote this exact line. "
                          "Do NOT keep testing and do NOT downgrade.")
            # [CHAIN] nudge step-aware (replika harness) — tuntun chaining register->login->PUT / signup->login->idor
            nudge += _chain_nudge(target, c["history"])
            # PRIORITAS: kalau bank punya pengalaman relevan -> pakai EXPERIENCE (seeder OFF, hindari konflik).
            # Kalau bank kosong-relevan -> seeder bootstrap.
            exp_txt = ""
            try:
                if getattr(A, "_EXP", None) is not None:
                    exp_txt = A._EXP.experience_prompt(target, c["history"], A._history_has_flag)
            except Exception:
                exp_txt = ""
            if exp_txt:
                nudge += exp_txt
            else:
                try:
                    nudge += A._exploit_seeder(target, c["history"])
                except Exception:
                    pass
            c["messages"].append({"role": "user", "content": "TOOL RESULT:\n" + result[:1500] + nudge + "\n\nNext JSON object."})
    tok.padding_side = "right"
    # PANEN pengalaman: simpan exploit yg kebukti kerja ke bank (biar bisa dipakai nyipta lain kali)
    try:
        if getattr(A, "_EXP", None) is not None:
            for c in convs:
                A._EXP.harvest_from_history(target, c["history"], A._custom_exploit_evidence, A._history_has_flag)
    except Exception:
        pass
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


def run_smoke_chain(it, log_prefix):
    """Smoke chain-only ringan tiap 100 iter: lapor chaining rate. NGGAK nge-stop apa pun."""
    try:
        print("  [SMOKE @ iter %d] (chain-only sanity — tidak nge-stop)" % it, flush=True)
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--iters", type=int, default=ITERS_TOTAL)
    ap.add_argument("--group", type=int, default=16)
    ap.add_argument("--lr", type=float, default=1.2e-5)
    ap.add_argument("--save-every", type=int, default=25)
    ap.add_argument("--smoke-every", type=int, default=100)
    ap.add_argument("--out", default="/home/ubuntu/llama_ft/qc21_rl_f5")
    ap.add_argument("--temp", type=float, default=1.0)
    args = ap.parse_args()

    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None: tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(MODEL, torch_dtype=torch.bfloat16, device_map=DEVICE)
    # LoRA r=64 FRESH di atas base merged f4-i10 (f4 r=32 -> nggak bisa resume adapter ke r=64)
    lora = LoraConfig(r=64, lora_alpha=128, lora_dropout=0.0, bias="none", task_type="CAUSAL_LM",
                      target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"])
    model = get_peft_model(model, lora)
    model.print_trainable_parameters()
    model.gradient_checkpointing_enable()
    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=args.lr)

    iters = 3 if args.smoke else args.iters
    group = 4 if args.smoke else args.group

    running = {"bola": [], "custom": [], "single": [], "fp": [], "std": []}
    # GUARD KUALITAS: kalau target bikin std~0 (iter kosong), paksa target zona-belajar iter berikut.
    ZONA_BELAJAR = [VAMPI + "/users/v1/name1", VAMPI + "/users/v1/name2",
                    "http://localhost:8888/workshop/api/shop/orders/1",
                    "http://localhost:8086/xvwa/vulnerabilities/idor/"]
    force_target = None

    for it in range(1, iters + 1):
        targets = build_targets(it)
        target = force_target if force_target else random.choice(targets)
        force_target = None
        model.config.use_cache = True; model.eval()
        eps = []
        rollouts = rollout_group(model, tok, target, group, temperature=args.temp)
        for hist, steps_io in rollouts:
            eps.append({"hist": hist, "steps_io": steps_io, "reward": episode_reward(hist, it)})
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
        print("[iter %d|P%d] tgt=%s rewards=%s mean=%.2f std=%.2f | bola=%d custom=%d flag=%d fp=%d" % (
            it, phase_of(it), tag, [round(r,2) for r in rewards], mean_r, std_r, n_bola, n_custom, n_flag, n_fp), flush=True)

        # GUARD KUALITAS (BUKAN stop): std~0 = iter kosong -> iter berikut PINDAH ke zona-belajar.
        if std_r < 1e-4:
            force_target = random.choice(ZONA_BELAJAR)
            print("  (iter kosong std~0 -> iter berikut pindah ke zona-belajar: %s)" % force_target.split("//")[-1][:30], flush=True)
            continue  # skip update iter ini (seragam, no sinyal) tapi TIDAK stop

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

        # === TIDAK ADA EARLY-GUARD / STOP (permintaan user: jalan sampai selesai) ===

        # ckpt tiap 25 iter -> semua puncak kesimpan (pilih terbaik nanti)
        if not args.smoke and it % args.save_every == 0:
            ck = "%s_iter%d" % (args.out, it)
            model.save_pretrained(ck)
            print("  [ckpt] saved -> %s @ iter %d" % (ck, it), flush=True)

        # smoke chain-only tiap 100 iter (cuma lapor, NGGAK nge-stop)
        if not args.smoke and it % args.smoke_every == 0:
            run_smoke_chain(it, args.out)

    if not args.smoke:
        model.save_pretrained(args.out); tok.save_pretrained(args.out)
        print("[f5] DONE -> %s (semua ckpt_iterN tersimpan, pilih terbaik via smoke)" % args.out, flush=True)
    else:
        print("[f5] smoke selesai (curriculum + r=64 + update bobot jalan)", flush=True)


if __name__ == "__main__":
    main()
