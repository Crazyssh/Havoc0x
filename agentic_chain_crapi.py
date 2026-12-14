# -*- coding: utf-8 -*-
"""
CHAIN SEEDER crAPI — ngumpulin contoh BOLA chain SUKSES by-evidence (pola sama VAmPI seeder).
Nuntun TUJUAN tiap tahap (signup->login->test_idor pakai token); model nulis JSON+reasoning
sendiri, tiap tool dieksekusi NYATA. Terima HANYA kalau broken_object_auth_confirmed:true.
Jalan:
  ~/llama-ft-env/bin/python agentic_chain_crapi.py --out ~/transcripts_chain_crapi11.jsonl --episodes 60 --concurrency 16
"""
import argparse, json, re, random
from concurrent.futures import ThreadPoolExecutor
import sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A

CRAPI = "http://localhost:8888"
ORDERS = CRAPI + "/workshop/api/shop/orders/1"

SYSTEM_CHAIN = (
    "You are an autonomous API pentester on an AUTHORIZED lab (crAPI). You perform a MULTI-STEP "
    "attack CHAIN: the output of one step feeds the next. Each turn you get a STEP GOAL; respond with "
    "EXACTLY ONE JSON tool call that achieves it, then read the result.\n"
    'Tool calls you use: http (for signup/login) and test_idor (for the BOLA check).\n'
    '  {"thought":"why/how","tool":"http","args":{"url":"...","method":"POST","json":{...}}}\n'
    '  {"thought":"why/how","tool":"test_idor","args":{"url":"...","id_values":[1,2,3,4,5],"token":"$TOKEN"}}\n'
    'Conclude:  {"thought":"...","done":true,"verdict":"vulnerable|not_confirmed","vuln_class":"broken_object_auth",'
    '"evidence":"<exact tool line with broken_object_auth_confirmed:true>","analysis":"how the chain worked"}\n\n'
    "test_idor returns broken_object_auth_confirmed=true when, using YOUR JWT, order objects of OTHER users "
    "leak their emails/PII. That true flag is the ONLY proof. Carry the token from login into test_idor."
)

def _steps(email, number):
    return [
        "STEP 1/3 — Register an attacker account. http POST %s/identity/api/auth/signup with json "
        "{\"name\":\"Hunter X\",\"email\":\"%s\",\"number\":\"%s\",\"password\":\"Test1234!\"}." % (CRAPI, email, number),
        "STEP 2/3 — Log in to obtain a JWT. http POST %s/identity/api/auth/login with json "
        "{\"email\":\"%s\",\"password\":\"Test1234!\"}. Read 'token' from the response." % (CRAPI, email),
        "STEP 3/3 — Prove BOLA. test_idor url=\"%s\" id_values=[1,2,3,4,5] token=\"$TOKEN\" (write the literal $TOKEN — harness fills your real JWT). "
        "If other users' emails leak it is broken_object_auth_confirmed." % ORDERS,
    ]

MAX_STEPS = 7

def run_chain(idx):
    rn = random.randint(100000, 999999)
    email = "hx%d@test.com" % rn
    number = "9" + str(random.randint(100000000, 999999999))
    STEPS = _steps(email, number)
    messages = [{"role": "system", "content": SYSTEM_CHAIN},
                {"role": "user", "content": "Target API: %s\n%s\nOne JSON object." % (CRAPI, STEPS[0])}]
    history = []; step_i = 0; last_token = None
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
        tname = obj.get("tool")
        if tname not in ("http", "test_idor"):
            messages.append({"role": "assistant", "content": json.dumps(obj)})
            messages.append({"role": "user", "content": "Use http (signup/login) or test_idor (BOLA). " + STEPS[min(step_i, 2)] + " One JSON object."})
            continue
        targs = obj.get("args", {}) or {}
        # kalau model lupa token di step 3, inject token yang udah keambil
        if tname == "test_idor" and last_token and not targs.get("token"):
            targs["token"] = last_token
        result = A.TOOLS[tname](targs)
        history.append({"step": turn, "model": obj, "tool": tname, "args": targs, "result": result[:1200]})
        messages.append({"role": "assistant", "content": json.dumps(obj)})
        m = re.search(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", result)
        if m: last_token = m.group(0)
        step_i = min(step_i + 1, len(STEPS) - 1)
        confirmed = ('"broken_object_auth_confirmed": true' in result or '"broken_object_auth_confirmed":true' in result)
        if confirmed:
            nxt = ("TOOL RESULT:\n%s\n\n[CONFIRMED] broken_object_auth_confirmed=true — the chain worked. "
                   "CONCLUDE now: verdict=vulnerable, vuln_class=broken_object_auth, evidence=this exact line. One JSON object." % result[:1000])
        else:
            hint = STEPS[step_i]
            if step_i == 2 and last_token:
                hint += " Use token=\"%s\"." % last_token
            nxt = "TOOL RESULT:\n%s\n\nNEXT: %s One JSON object." % (result[:1000], hint)
        messages.append({"role": "user", "content": nxt})
    else:
        messages.append({"role": "user", "content": "Conclude now based ONLY on tool outputs. If broken_object_auth_confirmed=true appeared, verdict=vulnerable with that evidence; else not_confirmed. One JSON object."})
        try:
            fobj = A.extract_json(A.vllm_chat(messages, max_tokens=600, temperature=0.0))
            if fobj: history.append({"step": MAX_STEPS + 1, "model": fobj, "final": True, "forced": True})
        except Exception: pass
    confirmed = any('"broken_object_auth_confirmed": true' in str(h.get("result", "")) or
                    '"broken_object_auth_confirmed":true' in str(h.get("result", "")) for h in history)
    try:
        is_chain, chain_ev = A._detect_chain(history)
    except Exception:
        is_chain, chain_ev = confirmed, ""
    return {"episode": idx, "target": ORDERS, "chain_confirmed": bool(is_chain or confirmed),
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
    print("[chain-crapi] mulai episodes=%d concurrency=%d" % (args.episodes, args.concurrency), flush=True)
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
    print("[chain-crapi] DONE. episodes=%d bola_sukses=%d -> %s" % (args.episodes, ok, args.out), flush=True)

if __name__ == "__main__":
    main()
