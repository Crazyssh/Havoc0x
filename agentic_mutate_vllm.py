# -*- coding: utf-8 -*-
"""
Fase 2 — SELF-PLAY MUTASI: bikin bug baru dari bug lama yang sudah dipelajari.

Input: transcript Fase 1 (transcripts_find.jsonl) yang PUNYA bukti flag true.
Dari tiap (endpoint, param, payload_terbukti, flag), minta MODEL menurunkan
3-5 VARIAN BARU (encoding bypass, nested, case-swap, comment-break, chaining),
tiap varian DIEKSEKUSI test_param NYATA. Varian yang flag-nya JUGA true =
bukti "bug baru dari bug lama".

Rekam reasoning ASLI model (bukan hand-craft). Verifikasi by-evidence:
simpan hanya mutasi dgn >=1 varian baru (payload != asli) yang flag-nya true.

Jalan:
  ~/llama-ft-env/bin/python -I ~/agentic_mutate_vllm.py \
     --seeds ~/transcripts_find.jsonl --out ~/transcripts_mutate.jsonl --concurrency 16
"""
import argparse, json, re
from concurrent.futures import ThreadPoolExecutor
import sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A

HARD_FLAGS = ("xss_unescaped_confirmed", "sql_error_signature",
              "sql_time_blind_confirmed", "sqli_dump_confirmed", "open_redirect_confirmed")

SYSTEM_MUT = (
    "You are an autonomous web app pentester on an AUTHORIZED lab. You already CONFIRMED a vulnerability. "
    "Your job now: derive NEW payload variants from the proven one and test them, to widen the attack surface / bypass filters. "
    "On each turn output EXACTLY ONE JSON object.\n"
    'Test a variant: {"thought":"why this mutation","tool":"test_param","args":{"url":"...","param":"...","payload":"<variant>"}}\n'
    'Conclude: {"thought":"...","done":true,"verdict":"vulnerable|not_confirmed","vuln_class":"...",'
    '"new_variants":[{"payload":"...","flag":"...","note":"mutation technique used"}],"evidence":"<exact tool line>","analysis":"..."}\n\n'
    "MUTATION TECHNIQUES to derive variants from the proven payload:\n"
    "- encoding bypass: URL-encode, double URL-encode, HTML-entity, unicode escape\n"
    "- case-swap / keyword obfuscation: SeLeCt, UN/**/ION, OR vs ||\n"
    "- comment-break: inline /**/ comments, -- -, #, ;%00\n"
    "- nesting / stacking: wrap in extra quotes/parens, stack 2 statements\n"
    "- chaining: combine two techniques (e.g. encoded + comment-break)\n\n"
    "HARD RULES:\n"
    "- A variant counts as a NEW bug ONLY if test_param returns a *_confirmed/sql_error flag=true AND the payload differs from the original proven one.\n"
    "- NEVER claim a variant works without a tool flag. Quote the exact tool line in evidence.\n"
    "- Try at least 3 DIFFERENT mutation techniques before concluding. Do not repeat an identical payload.\n"
    "- verdict is exactly 'vulnerable' (>=1 new variant proven) or 'not_confirmed' (none proven)."
)

MAX_STEPS = 7

def flag_true_name(result_str):
    for f in HARD_FLAGS + ("cmd_injection_confirmed",):
        if ('"%s": true' % f) in result_str or ('"%s":true' % f) in result_str:
            return f
    return None

def extract_seeds(seed_file):
    """Ambil (tool, url, param, payload, flag) yang TERBUKTI dari transcript Fase 1.
    Sumber: test_param (SQLi/XSS/dump/redirect) + test_cmd_inject (RCE). Dedup per (url,param,flag)
    biar dapat banyak seed unik lintas endpoint (payload boleh beda)."""
    seeds = []; seen = set()
    for line in open(seed_file, encoding="utf-8"):
        if not line.strip(): continue
        rec = json.loads(line)
        for h in rec.get("transcript", []):
            tool = h.get("tool")
            res = str(h.get("result", "")); f = flag_true_name(res)
            # cmd_inject punya flag sendiri (tak ada di HARD_FLAGS test_param)
            if tool == "test_cmd_inject" and ('"cmd_injection_confirmed": true' in res or '"cmd_injection_confirmed":true' in res):
                f = "cmd_injection_confirmed"
            if not f: continue
            if tool not in ("test_param", "test_cmd_inject"): continue
            args = h.get("args", {}) or {}
            url = args.get("url"); param = args.get("param") or ("ip" if tool == "test_cmd_inject" else None)
            payload = args.get("payload")
            if not (url and param and payload is not None): continue
            key = (url, param, f)
            if key in seen: continue
            seen.add(key); seeds.append({"tool": tool, "url": url, "param": param, "payload": payload, "flag": f})
    return seeds

def run_mutation(seed, idx):
    url, param, payload, flag = seed["url"], seed["param"], seed["payload"], seed["flag"]
    stool = seed.get("tool", "test_param")
    tech_cmd = ("MUTATION TECHNIQUES for command injection: swap separator (; | || && %0a newline), "
                "swap command (id/whoami/uname -a/cat /etc/passwd), backtick `id` vs $(id), "
                "URL-encode the separator, add padding before the injection.")
    tech_param = ("MUTATION TECHNIQUES: encoding bypass (URL/double-URL/HTML-entity/unicode), "
                  "case-swap/keyword obfuscation (SeLeCt, UN/**/ION), comment-break (/**/ , -- -, #), "
                  "nesting/stacking quotes & parens, chaining two techniques.")
    tech = tech_cmd if stool == "test_cmd_inject" else tech_param
    user0 = ("PROVEN BUG on authorized lab:\n- endpoint: %s\n- param: %s\n- payload: %s\n- confirmed flag: %s\n- test tool: %s\n\n"
             "%s\n\nDerive NEW variants (different techniques) and test EACH with %s on the SAME endpoint/param. "
             "Find variants that ALSO trigger a flag. One JSON object: "
             '{"thought":"...","tool":"%s","args":{"url":"%s","param":"%s","payload":"<variant>"}} or conclude.'
             % (url, param, payload, flag, stool, tech, stool, stool, url, param))
    messages = [{"role": "system", "content": SYSTEM_MUT}, {"role": "user", "content": user0}]
    history = [{"seed": seed}]
    seen_payloads = {payload}
    tool_fn = A.tool_test_cmd_inject if stool == "test_cmd_inject" else A.tool_test_param
    for step in range(1, MAX_STEPS + 1):
        try:
            raw = A.vllm_chat(messages, max_tokens=420, temperature=0.8)
        except Exception as e:
            history.append({"step": step, "error": str(e)}); break
        obj = A.extract_json(raw)
        if not obj:
            try: obj = A.extract_json(A.vllm_chat(messages, max_tokens=600, temperature=0.0))
            except Exception: pass
        if not obj:
            break
        if obj.get("done"):
            history.append({"step": step, "model": obj, "final": True}); break
        targs = obj.get("args", {}) or {}
        pl = targs.get("payload")
        # paksa endpoint/param sama dgn seed (fokus mutasi, bukan pindah target)
        targs["url"] = url; targs["param"] = param
        if pl in seen_payloads:
            result = "REFUSED: identical payload already tested. Use a DIFFERENT mutation technique."
        else:
            seen_payloads.add(pl)
            result = tool_fn(targs)
        history.append({"step": step, "model": obj, "tool": stool, "args": targs, "result": result[:1200]})
        messages.append({"role": "assistant", "content": json.dumps(obj)})
        messages.append({"role": "user", "content": "TOOL RESULT:\n%s\n\nNext JSON object (new mutation or conclude)." % result[:1200]})
    else:
        # force conclude
        messages.append({"role": "user", "content": "Stop. List proven NEW variants only (flag=true, payload != original) and conclude as the JSON schema."})
        try:
            fobj = A.extract_json(A.vllm_chat(messages, max_tokens=600, temperature=0.0))
            if fobj: history.append({"step": MAX_STEPS + 1, "model": fobj, "final": True, "forced": True})
        except Exception: pass
    return {"seed_idx": idx, "seed": seed, "transcript": history}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--concurrency", type=int, default=16)
    ap.add_argument("--max-seeds", type=int, default=120)
    args = ap.parse_args()
    seeds = extract_seeds(args.seeds)[: args.max_seeds]
    print("[mutate] seed terbukti: %d (concurrency=%d)" % (len(seeds), args.concurrency), flush=True)
    if not seeds:
        print("[mutate] TIDAK ADA seed flag-true di Fase 1 — tidak bisa mutasi."); return
    results = []; done = 0; proven = 0
    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futs = [ex.submit(run_mutation, s, i) for i, s in enumerate(seeds)]
        with open(args.out, "w", encoding="utf-8") as fo:
            for fut in futs:
                r = fut.result(); done += 1
                # cek ada varian baru proven
                nv = 0
                for h in r["transcript"]:
                    if h.get("tool") in ("test_param", "test_cmd_inject") and flag_true_name(str(h.get("result", ""))):
                        if (h.get("args") or {}).get("payload") != r["seed"]["payload"]:
                            nv += 1
                r["new_variant_proven"] = nv
                if nv: proven += 1
                fo.write(json.dumps(r, ensure_ascii=False) + "\n")
                if done % 20 == 0:
                    print("  done=%d/%d seed_dgn_varian_baru=%d" % (done, len(seeds), proven), flush=True)
    print("[mutate] DONE. seeds=%d, seed_dgn_varian_baru_terbukti=%d -> %s" % (len(seeds), proven, args.out), flush=True)

if __name__ == "__main__":
    main()
