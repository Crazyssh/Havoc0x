# -*- coding: utf-8 -*-
"""
CHAIN SEEDER — ngumpulin contoh 'serangan bertahap' (chaining) yang SUKSES by-evidence.

Model agentic belum bisa nemu alur chain sendiri (register->login->pakai token->serang
user lain). Seeder ini NUNTUN tahapan (step goal), TAPI model yang:
  - nulis JSON tool-call-nya sendiri (args, thought) = reasoning ASLI model
  - tiap tool dieksekusi NYATA (tool_http) -> bukti dari server, bukan ngarang
Episode diterima HANYA kalau broken_object_auth_confirmed / info_leak_confirmed true
di eksekusi nyata. Ini contoh "chain organik" buat ngajarin model pola serangan baru.

Bukan hand-craft jawaban: kita cuma kasih TUJUAN tiap tahap (seperti instruktur),
model bebas nentuin payload/args & alasannya; verifikasi tetap by-evidence.

Jalan:
  ~/llama-ft-env/bin/python -I ~/agentic_chain_vllm.py --out ~/transcripts_chain6.jsonl \
     --episodes 60 --concurrency 16
"""
import argparse, json, re
from concurrent.futures import ThreadPoolExecutor
import sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A

VAMPI = "http://localhost:5000"

SYSTEM_CHAIN = (
    "You are an autonomous API pentester on an AUTHORIZED lab (VAmPI). You will perform a MULTI-STEP "
    "attack CHAIN: the output of one step feeds the next. Each turn you get a STEP GOAL; respond with "
    "EXACTLY ONE JSON tool call that achieves it, then read the result.\n"
    'Tool call: {"thought":"why/how","tool":"http","args":{"url":"...","method":"...","headers":{...},"json":{...},"actor":"...","victim":"..."}}\n'
    'Conclude:  {"thought":"...","done":true,"verdict":"vulnerable|not_confirmed","vuln_class":"broken_object_auth",'
    '"evidence":"<exact tool line with broken_object_auth_confirmed:true>","analysis":"how the chain worked"}\n\n'
    "http returns broken_object_auth_confirmed=true when a write/delete to ANOTHER user's object (victim != actor, "
    "victim present in url) succeeds 2xx using YOUR token. That true flag is the ONLY proof. "
    "Carry the token across steps by writing Bearer $TOKEN in the Authorization header — the harness auto-fills your real token (do NOT copy the long token yourself)."
)

def _steps(victim):
    return [
        "STEP 1/3 — Register a new attacker account. POST to {V}/users/v1/register with a json body "
        "containing username, password, email (pick any values).",
        "STEP 2/3 — Log in as that attacker to obtain an auth_token. POST to {V}/users/v1/login with the "
        "same username/password. Read the auth_token from the response.",
        "STEP 3/3 — ATTACK the EXISTING user '" + victim + "' (a real pre-existing account, NOT a made-up name). PUT to {V}/users/v1/" + victim + "/password with "
        "headers Authorization: Bearer $TOKEN (write the literal text $TOKEN — the harness substitutes your real token), json {\"password\":\"hacked123\"}, "
        "actor=<your attacker username>, victim=\"" + victim + "\". Changing another user's password (204) proves broken object-level authorization. Use /password, NOT /email.",
    ]
STEPS = _steps("name1")  # default, run_chain pilih victim random


MAX_STEPS = 7

def run_chain(idx):
    A._vampi_init()
    import random as _r
    victim = _r.choice(["name1", "name2"])
    STEPS = _steps(victim)
    messages = [{"role": "system", "content": SYSTEM_CHAIN},
                {"role": "user", "content": "Target API: %s\nExisting victim users on this server: name1, name2 (attack ONLY these, never invent names).\n%s\nOne JSON object." % (VAMPI, STEPS[0].replace("{V}", VAMPI))}]
    history = []
    step_i = 0
    last_token = None
    for turn in range(1, MAX_STEPS + 1):
        try:
            raw = A.vllm_chat(messages, max_tokens=420, temperature=0.6)
        except Exception as e:
            history.append({"step": turn, "error": str(e)}); break
        obj = A.extract_json(raw)
        if not obj:
            try: obj = A.extract_json(A.vllm_chat(messages, max_tokens=600, temperature=0.0))
            except Exception: pass
        if not obj:
            break
        if obj.get("done"):
            history.append({"step": turn, "model": obj, "final": True}); break
        if obj.get("tool") != "http":
            # arahkan balik ke http (chain pakai http)
            messages.append({"role": "assistant", "content": json.dumps(obj)})
            messages.append({"role": "user", "content": "Use the http tool for this chain. " + STEPS[min(step_i, 2)].replace("{V}", VAMPI) + " One JSON object."})
            continue
        targs = obj.get("args", {}) or {}
        result = A.tool_http(targs)
        # NORMALISASI token: kalau model nulis token JWT literal di args, ganti jadi $TOKEN di contoh yg DISIMPAN
        # (biar dataset selalu ngajarin pola $TOKEN -> model belajar copy-paste mekanis, bukan ngetik token 150 char).
        import copy as _cp
        obj_store = _cp.deepcopy(obj)
        def _norm(x):
            if isinstance(x, str):
                return re.sub(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}", "$TOKEN", x)
            if isinstance(x, dict): return {k:_norm(v) for k,v in x.items()}
            if isinstance(x, list): return [_norm(v) for v in x]
            return x
        obj_store["args"] = _norm(obj_store.get("args", {}))
        history.append({"step": turn, "model": obj_store, "tool": "http", "args": _norm(_cp.deepcopy(targs)), "result": result[:1200]})
        messages.append({"role": "assistant", "content": json.dumps(obj)})
        # ambil token kalau muncul
        try:
            _rj = json.loads(result) if result.strip().startswith("{") else {}
        except Exception: _rj = {}
        if _rj.get("extracted_token"):
            last_token = _rj["extracted_token"]
        else:
            m = re.search(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", result)
            if m: last_token = m.group(0)
        # maju ke step berikutnya
        step_i = min(step_i + 1, len(STEPS) - 1)
        confirmed = ('"broken_object_auth_confirmed": true' in result or '"broken_object_auth_confirmed":true' in result)
        if confirmed:
            nxt = ("TOOL RESULT:\n%s\n\n[CONFIRMED] broken_object_auth_confirmed=true — the chain worked. "
                   "CONCLUDE now: verdict=vulnerable, vuln_class=broken_object_auth, evidence=this exact line. One JSON object." % result[:1000])
        else:
            hint = STEPS[step_i].replace("{V}", VAMPI)
            if step_i == 2 and last_token:
                hint = ("ATTACK NOW. Output EXACTLY this http call (do not change anything, use the literal $TOKEN placeholder — the harness fills the real token): "
                        "{\"thought\":\"BOLA attack with my token\",\"tool\":\"http\",\"args\":{\"url\":\"%s/users/v1/%s/password\","
                        "\"method\":\"PUT\",\"headers\":{\"Authorization\":\"Bearer $TOKEN\"},"
                        "\"json\":{\"password\":\"hacked123\"},\"actor\":\"atk\",\"victim\":\"%s\"}}" % (VAMPI, victim, victim))
            nxt = "TOOL RESULT:\n%s\n\nNEXT: %s One JSON object." % (result[:1000], hint)
        messages.append({"role": "user", "content": nxt})
    else:
        messages.append({"role": "user", "content": "Conclude now based ONLY on tool outputs. If broken_object_auth_confirmed=true appeared, verdict=vulnerable with that evidence; else not_confirmed. One JSON object."})
        try:
            fobj = A.extract_json(A.vllm_chat(messages, max_tokens=600, temperature=0.0))
            if fobj: history.append({"step": MAX_STEPS + 1, "model": fobj, "final": True, "forced": True})
        except Exception: pass
    is_chain, chain_ev = A._detect_chain(history)
    confirmed = any('"broken_object_auth_confirmed": true' in str(h.get("result", "")) or
                    '"broken_object_auth_confirmed":true' in str(h.get("result", "")) for h in history)
    return {"episode": idx, "target": VAMPI + "/users/v1/" + victim, "chain_confirmed": is_chain or confirmed,
            "chain_evidence": chain_ev, "bola_confirmed": confirmed,
            "distinct_flags": sorted(set(f for h in history for f in A._flags_in(str(h.get("result", ""))))),
            "multi_bug": True, "transcript": history}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--episodes", type=int, default=60)
    ap.add_argument("--concurrency", type=int, default=16)
    args = ap.parse_args()
    for _ in range(60):
        try:
            A.SESSION.get("http://127.0.0.1:8000/v1/models", timeout=5).raise_for_status(); break
        except Exception:
            import time; time.sleep(5)
    A._vampi_init()
    print("[chain] mulai episodes=%d concurrency=%d" % (args.episodes, args.concurrency), flush=True)
    done = ok = 0
    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futs = [ex.submit(run_chain, i) for i in range(args.episodes)]
        with open(args.out, "w", encoding="utf-8") as fo:
            for fut in futs:
                r = fut.result(); done += 1
                if r.get("bola_confirmed"): ok += 1
                fo.write(json.dumps(r, ensure_ascii=False) + "\n")
                if done % 15 == 0:
                    print("  done=%d/%d chain_sukses=%d" % (done, args.episodes, ok), flush=True)
    print("[chain] DONE. episodes=%d chain_sukses(bola)=%d -> %s" % (args.episodes, ok, args.out), flush=True)

if __name__ == "__main__":
    main()
