# -*- coding: utf-8 -*-
"""
Converter transcript MUTASI (Fase 2) -> chat multi-turn.
Ngajarin "bikin bug baru dari bug lama": user kasih bug terbukti, assistant
nurunin varian (reasoning asli model) + test_param tiap varian + conclude
daftar varian baru yang flag-nya TRUE (payload != asli).

Terima episode yang punya >=1 varian baru terbukti. Isi apa adanya model,
step test_param yang ERROR/REFUSED dibuang. Bukti 100% dari tool.

Jalan:
  python3 build_mutate_dataset.py --in transcripts_mutate.jsonl --out agentic_mutate.jsonl
"""
import argparse, json, re

HARD_FLAGS = ("xss_unescaped_confirmed", "sql_error_signature",
              "sql_time_blind_confirmed", "sqli_dump_confirmed", "open_redirect_confirmed",
              "auth_bypass_confirmed", "jwt_weak_confirmed",
              "idor_confirmed", "mass_assignment_confirmed", "cmd_injection_confirmed")

SYSTEM_MUT = (
    "You are an autonomous web app pentester on an AUTHORIZED lab. You already CONFIRMED a vulnerability. "
    "Derive NEW payload variants from the proven one (encoding bypass, case-swap, comment-break, nesting, chaining) "
    "and test each with test_param; keep the ones whose tool flag is also true. "
    "On each turn output EXACTLY ONE JSON object. Conclude with "
    '{"done":true,"verdict":"vulnerable","vuln_class":"...","new_variants":[{"payload":"...","flag":"...","note":"technique"}],"evidence":"<exact tool line>","analysis":"..."}'
)

def norm_ws(s):
    return re.sub(r"\s+", " ", (s or "")).strip()

def flag_true_name(res):
    for f in HARD_FLAGS:
        if ('"%s": true' % f) in res or ('"%s":true' % f) in res:
            return f
    return None

def build(rec):
    seed = rec.get("seed", {})
    tr = rec.get("transcript", [])
    old_payload = seed.get("payload")
    # kumpulkan step test_param yang varian-nya baru & flag true
    proven = []          # (payload, flag, result_line)
    good_steps = []      # step buat messages (test nyata, bukan error/refused)
    for h in tr:
        if h.get("tool") != "test_param":
            continue
        res = str(h.get("result", ""))
        if res.startswith(("REFUSED", "ERROR")):
            continue
        good_steps.append(h)
        f = flag_true_name(res)
        pl = (h.get("args") or {}).get("payload")
        if f and pl and pl != old_payload:
            proven.append((pl, f, res))
    if not proven or not good_steps:
        return None, "no_new_variant"

    url = seed.get("url"); param = seed.get("param"); flag = seed.get("flag")
    msgs = [{"role": "system", "content": SYSTEM_MUT}]
    msgs.append({"role": "user", "content":
                 "PROVEN BUG on authorized lab:\n- endpoint: %s\n- param: %s\n- payload: %s\n- confirmed flag: %s\n\n"
                 "Derive NEW variants (different techniques) and test each; keep those that also trigger a flag. One JSON object."
                 % (url, param, old_payload, flag)})
    for h in good_steps:
        call = {"thought": norm_ws((h.get("model") or {}).get("thought") or h.get("thought") or ""),
                "tool": "test_param", "args": h.get("args", {})}
        msgs.append({"role": "assistant", "content": json.dumps(call, ensure_ascii=False)})
        msgs.append({"role": "user", "content": "TOOL RESULT:\n" + str(h.get("result", ""))[:1000]})
    # conclude: dari model kalau ada & valid, else rakit dari bukti nyata
    fin = next((h for h in tr if h.get("final")), None)
    mfin = (fin or {}).get("model") or {}
    vclass = mfin.get("vuln_class") or {"sql_error_signature": "sqli", "sql_time_blind_confirmed": "sqli",
             "sqli_dump_confirmed": "sqli",
             "xss_unescaped_confirmed": "xss", "open_redirect_confirmed": "open_redirect",
             "auth_bypass_confirmed": "auth_bypass", "jwt_weak_confirmed": "jwt_weak",
             "idor_confirmed": "idor", "mass_assignment_confirmed": "mass_assignment",
             "cmd_injection_confirmed": "command_injection"}.get(flag, "unknown")
    new_variants = [{"payload": pl, "flag": f, "note": "mutation of proven payload"} for pl, f, _ in proven[:5]]
    evidence = proven[0][2][:400]
    analysis = norm_ws(mfin.get("analysis") or "")
    if len(analysis) < 15:
        analysis = ("Derived %d new working variant(s) from the proven payload via encoding/comment/quote "
                    "mutations; each still triggers %s per the tool flags, widening the attack surface." % (len(new_variants), flag))
    concl = {"thought": norm_ws(mfin.get("thought") or "The mutations below also trigger the flag, so they are new working variants."),
             "done": True, "verdict": "vulnerable", "vuln_class": vclass,
             "new_variants": new_variants, "evidence": evidence, "analysis": analysis}
    msgs.append({"role": "assistant", "content": json.dumps(concl, ensure_ascii=False)})
    return {"messages": msgs}, "ok"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", dest="out", required=True)
    args = ap.parse_args()
    from collections import Counter
    reasons = Counter(); n = nok = 0
    with open(args.inp, encoding="utf-8") as f, open(args.out, "w", encoding="utf-8") as fo:
        for line in f:
            if not line.strip():
                continue
            n += 1
            obj, why = build(json.loads(line))
            reasons[why] += 1
            if obj:
                nok += 1
                fo.write(json.dumps(obj, ensure_ascii=False) + "\n")
    print(json.dumps({"total": n, "accepted": nok, "rejected": n - nok,
                      "reason": dict(reasons.most_common())}, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
