# -*- coding: utf-8 -*-
"""
Verifier otomatis buat transcript self-play (by-evidence, BUKAN opini manusia).
Pisah transcript jadi PASS (layak jadi data training) vs REJECT (ngarang/loop/invalid).

Checks:
 1. GROUNDING: field 'evidence' di conclusion harus benar-benar substring dari
    salah satu tool result nyata di transcript. Kalau model ngutip hal yang nggak
    ada di tool output (mis. 'Location: https: google.com', 'REFUSED: ...') -> REJECT.
 2. BUG-CONFIRMATION: verdict 'vulnerable' hanya sah kalau ada tool result yang
    LITERAL mbuktiin (sql_error_signature:true, payload_reflected_raw:true,
    redirect_location ke host eksternal). Nggak ada bukti -> REJECT (false positive).
 3. HYGIENE: harus punya conclusion, nggak boleh mayoritas step REFUSED/ERROR,
    nggak boleh ngarang nama tool.

Transcript lolos di-emit apa adanya (output asli model) ke --pass.

Jalan:
  python3 verify_transcripts.py --in transcripts_full.jsonl \
      --pass transcripts_pass.jsonl --reject transcripts_reject.jsonl
"""
import argparse, json, re

VALID_TOOLS = {"get_headers", "get_body_summary", "probe_path", "test_param",
               "test_login", "test_cookie_jwt", "test_idor", "test_mass_assignment", "run_code"}

def norm(s):
    return re.sub(r"\s+", " ", (s or "")).strip().lower()

def external_redirect(tool_results, origin_hosts):
    """True kalau ada test_param result dgn redirect_location ke host di luar target."""
    for r in tool_results:
        m = re.search(r'"redirect_location":\s*"([^"]+)"', r)
        if m:
            loc = m.group(1)
            mh = re.search(r"https?://([^/]+)", loc)
            if mh and mh.group(1).lower() not in origin_hosts:
                return True, loc
    return False, None

def verify(rec):
    """Return (passed:bool, reason:str)."""
    tr = rec.get("transcript", [])
    if rec.get("error"):
        return False, "episode_error"
    fin = next((h["model"] for h in tr if h.get("final")), None)
    if not fin:
        return False, "no_conclusion"

    # collect real tool steps
    steps = [h for h in tr if "tool" in h]
    tool_results = [h.get("result", "") for h in steps]
    n_steps = len(steps)
    if n_steps == 0:
        return False, "no_tool_calls"

    # hygiene: too many refused/error/unknown
    bad = sum(1 for r in tool_results if r.startswith("REFUSED") or r.startswith("ERROR"))
    if bad >= max(2, n_steps * 0.6):
        return False, "mostly_refused_or_error(%d/%d)" % (bad, n_steps)
    # invented tool names
    for h in steps:
        if h.get("tool") not in VALID_TOOLS:
            return False, "invented_tool:%s" % h.get("tool")

    verdict = fin.get("verdict")
    evidence = fin.get("evidence", "") or ""

    # GROUNDING: evidence harus nyambung ke tool output nyata
    # (skip grounding kalau not_confirmed & evidence kosong — itu sah: "nggak nemu")
    if evidence.strip():
        ev = norm(evidence)
        # buang kutipan guard/pesan sistem/error — ini bukan bukti vuln
        if ev.startswith("refused") or "identical call already made" in ev:
            return False, "evidence_is_guard_message"
        if ev.startswith("error") or "invalid url" in ev or "no scheme supplied" in ev or "unknown tool" in ev:
            return False, "evidence_is_error_message"
        # harus substring (longgar) dari gabungan tool results
        joined = norm(" || ".join(tool_results))
        # ambil potongan inti evidence (buang prefix 'location:' dll yg sering dikarang)
        core = ev[:120]
        if core and core not in joined:
            # coba cek token signifikan (minimal 25 char berturut ada)
            frag_ok = any(len(frag) >= 25 and frag in joined for frag in re.split(r"[\n|]", ev))
            if not frag_ok:
                return False, "evidence_not_in_tool_output"

    # origin hosts dari target
    origin_hosts = set()
    m = re.search(r"https?://([^/]+)", rec.get("target", ""))
    if m:
        origin_hosts.add(m.group(1).lower())

    if verdict == "vulnerable":
        proven = False
        why = ""
        joined = " || ".join(tool_results)
        # bukti TAJAM (hasil tool upgrade) — ini yang sah sebagai proof
        for flag, label in (("xss_unescaped_confirmed", "xss_unescaped"),
                             ("sql_error_signature", "sql_error"),
                             ("sql_time_blind_confirmed", "sql_blind"),
                             ("open_redirect_confirmed", "open_redirect"),
                             ("auth_bypass_confirmed", "auth_bypass"),
                             ("jwt_weak_confirmed", "jwt_weak"),
                             ("idor_confirmed", "idor"),
                             ("mass_assignment_confirmed", "mass_assignment")):
            if ('"%s": true' % flag) in joined or ('"%s":true' % flag) in joined:
                proven, why = True, label
        # fallback: open_redirect via host check (jaga2 kalau flag absen)
        if not proven:
            ext, loc = external_redirect(tool_results, origin_hosts)
            if ext:
                proven, why = True, "open_redirect:" + str(loc)
        if not proven:
            # refleksi mentah saja TIDAK cukup (bisa ter-escape) -> false positive
            return False, "vulnerable_but_no_hard_evidence"
        return True, "pass_vulnerable(%s)" % why

    if verdict == "not_confirmed":
        # kalau ternyata tool output udah mbuktiin bug tajam tapi model bilang not_confirmed,
        # jangan dilatihin (inkonsisten) — reject terpisah utk analisis
        joined = " || ".join(tool_results)
        if any(('"%s": true' % f) in joined or ('"%s":true' % f) in joined
               for f in ("xss_unescaped_confirmed", "sql_time_blind_confirmed", "open_redirect_confirmed")):
            return False, "missed_confirmed_bug(model_said_not_confirmed)"
        # sah sebagai contoh disiplin — asal evidence grounded (udah dicek di atas)
        return True, "pass_not_confirmed"

    return False, "unknown_verdict:%s" % verdict

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--pass", dest="passf", required=True)
    ap.add_argument("--reject", dest="rejf", required=True)
    args = ap.parse_args()

    from collections import Counter
    reasons = Counter()
    n = npass = 0
    with open(args.inp, encoding="utf-8") as f, \
         open(args.passf, "w", encoding="utf-8") as fp, \
         open(args.rejf, "w", encoding="utf-8") as fr:
        for line in f:
            if not line.strip():
                continue
            n += 1
            rec = json.loads(line)
            ok, reason = verify(rec)
            reasons[reason] += 1
            rec["_verify"] = {"pass": ok, "reason": reason}
            if ok:
                npass += 1
                fp.write(json.dumps(rec, ensure_ascii=False) + "\n")
            else:
                fr.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(json.dumps({
        "total": n, "passed": npass, "rejected": n - npass,
        "pass_rate": round(npass / n, 3) if n else 0,
        "reason_breakdown": dict(reasons.most_common()),
    }, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
