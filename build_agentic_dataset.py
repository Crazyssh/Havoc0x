# -*- coding: utf-8 -*-
"""
Converter transcript self-play -> dataset chat multi-turn (format-disiplin).

Tujuan tahap ini: BENERIN FORMAT model agentic. Bukan hand-craft jawaban.
Yang dilakukan:
  1. Terima episode yang: tool valid (bukan ngarang), grounded, verdict bisa jadi bersih.
  2. KOREKSI verdict BY-EVIDENCE (faktual, bukan ngarang):
     - kalau tool output ada flag *_confirmed:true  -> verdict HARUS "vulnerable",
       evidence = baris flag itu (dari tool output asli).
     - kalau model nyalin nama flag jadi verdict / pakai "|" -> normalisasi ke
       "vulnerable"/"not_confirmed".
     - selain itu verdict model dipakai apa adanya (vulnerable/not_confirmed).
  3. Rakit jadi {messages:[...]} multi-turn: system, user(URL+aturan), lalu tiap langkah
     assistant(JSON tool-call ASLI model) + user(TOOL RESULT asli), diakhiri
     assistant(JSON conclude yang verdict-nya sudah dirapikan).
  4. Buang: episode error, no tool, ngarang tool, grounding gagal, reasoning kosong.

Output: agentic_chat.jsonl (satu objek {messages:[...]} per baris).
"""
import argparse, json, re

VALID_TOOLS = {"get_headers", "get_body_summary", "probe_path", "test_param",
               "test_login", "test_cookie_jwt", "test_idor", "test_mass_assignment",
               "test_cmd_inject", "test_graphql", "http", "fuzz", "run_code"}
HARD_FLAGS = ("xss_unescaped_confirmed", "sql_error_signature",
              "sql_time_blind_confirmed", "sqli_dump_confirmed", "open_redirect_confirmed",
              "auth_bypass_confirmed", "jwt_weak_confirmed",
              "idor_confirmed", "mass_assignment_confirmed", "cmd_injection_confirmed",
              "broken_object_auth_confirmed", "info_leak_confirmed",
              "anomaly_confirmed", "custom_exploit_confirmed")
NORM = {
    "vulnerable|confirmed": "vulnerable", "vulnerable|not_confirmed": "not_confirmed",
    "confirmed": "vulnerable", "unsafe": "vulnerable", "unauthorized": "vulnerable",
    "open_redirect_confirmed": "vulnerable", "xss_unescaped_confirmed": "vulnerable",
    "sql_error_signature": "vulnerable", "sql_time_blind_confirmed": "vulnerable",
    "info_leak_confirmed": "vulnerable",
}

SYSTEM = (
    "You are an autonomous web application penetration tester on an AUTHORIZED lab target. "
    "You are given only a starting URL. Think for yourself, test hypotheses with tools, "
    "learn from failed tests and try different vectors. On each turn output EXACTLY ONE JSON object. "
    'Call a tool: {"thought":"...","tool":"<name>","args":{...}}. '
    'Conclude: {"thought":"...","done":true,"verdict":"vulnerable|not_confirmed",'
    '"vuln_class":"...","evidence":"<exact tool output line>","analysis":"..."}. '
    'verdict MUST be exactly "vulnerable" or "not_confirmed". If any tool flag *_confirmed=true, '
    "verdict must be vulnerable and evidence must quote that line."
)

def norm_ws(s):
    return re.sub(r"\s+", " ", (s or "")).strip()

def flag_hit(joined):
    for f in HARD_FLAGS:
        if ('"%s": true' % f) in joined or ('"%s":true' % f) in joined:
            return f
    return None

def line_with_flag_true(f, tool_results):
    """Kembalikan tool result yang flag f-nya bernilai true (bukan sekadar memuat namanya)."""
    for r in tool_results:
        if ('"%s": true' % f) in r or ('"%s":true' % f) in r:
            return r
    return None

def grounded(evidence, tool_results):
    ev = norm_ws(evidence).lower()
    if not ev:
        return True  # not_confirmed tanpa evidence = sah
    if ev.startswith("refused") or "identical call already made" in ev:
        return False
    if ev.startswith("error") or "invalid url" in ev or "unknown tool" in ev:
        return False
    joined = norm_ws(" || ".join(tool_results)).lower()
    core = ev[:120]
    if core in joined:
        return True
    return any(len(fr) >= 25 and fr in joined for fr in re.split(r"[\n|]", ev))

def build_messages(rec):
    tr = rec.get("transcript", [])
    if rec.get("error"):
        return None, "episode_error"
    steps = [h for h in tr if h.get("tool")]
    if not steps:
        return None, "no_tool_calls"
    for h in steps:
        if h.get("tool") not in VALID_TOOLS:
            return None, "invented_tool"
    # terlalu banyak refused/error
    bad = sum(1 for h in steps if str(h.get("result", "")).startswith(("REFUSED", "ERROR")))
    if bad >= max(2, len(steps) * 0.6):
        return None, "mostly_bad"
    fin = next((h for h in tr if h.get("final")), None)
    if not fin or not fin.get("model"):
        return None, "no_conclusion"
    m = fin["model"]

    tool_results = [str(h.get("result", "")) for h in steps]
    joined = " || ".join(tool_results)

    # --- koreksi verdict by-evidence ---
    hit = flag_hit(joined)
    flag_driven = False
    if hit:
        verdict = "vulnerable"
        flag_driven = True
        # evidence = baris tool output yang flag-nya TRUE (bukan yg cuma memuat namanya)
        ev = line_with_flag_true(hit, tool_results) or (m.get("evidence") or hit)
        vuln_class = m.get("vuln_class") or {
            "xss_unescaped_confirmed": "xss", "sql_error_signature": "sqli",
            "sql_time_blind_confirmed": "sqli", "sqli_dump_confirmed": "sqli",
            "open_redirect_confirmed": "open_redirect",
            "auth_bypass_confirmed": "auth_bypass", "jwt_weak_confirmed": "jwt_weak",
            "idor_confirmed": "idor", "mass_assignment_confirmed": "mass_assignment",
            "cmd_injection_confirmed": "command_injection",
            "broken_object_auth_confirmed": "broken_object_auth", "info_leak_confirmed": "info_leak",
            "anomaly_confirmed": "anomaly", "custom_exploit_confirmed": "custom_exploit"}[hit]
    else:
        raw = (m.get("verdict") or "").strip()
        verdict = NORM.get(raw, raw)
        if verdict not in ("vulnerable", "not_confirmed"):
            return None, "unfixable_verdict:%s" % raw
        ev = m.get("evidence") or ""
        vuln_class = m.get("vuln_class") or ("" if verdict == "not_confirmed" else "unknown")
        # vulnerable tanpa bukti flag = tolak (false positive)
        if verdict == "vulnerable":
            return None, "vulnerable_no_hard_evidence"

    if verdict == "vulnerable":
        # ketat: evidence wajib grounded ke tool output nyata
        if not grounded(ev, tool_results):
            return None, "evidence_not_grounded"
    else:
        # not_confirmed: parafrase/kesimpulan jujur boleh; cuma tolak kalau evidence
        # itu pesan guard/error (bukan observasi nyata). kosong = sah ("nggak nemu").
        evl = norm_ws(ev).lower()
        if evl.startswith("refused") or "identical call already made" in evl or evl.startswith("error"):
            return None, "evidence_is_guard_or_error"

    analysis = norm_ws(m.get("analysis") or "")
    if verdict == "vulnerable" and len(analysis) < 15:
        if flag_driven:
            # koreksi: model gagal nalar, isi analysis faktual dari flag tool (BUKAN ngarang hasil,
            # murni deskripsi apa yang flag tool nyatakan)
            desc = {"xss": "The payload was reflected unescaped in the HTML response, confirming XSS.",
                    "sqli": "A SQL error signature / time delay / data dump appeared, confirming SQL injection.",
                    "command_injection": "OS command output appeared in the response, confirming command injection (RCE).",
                    "auth_bypass": "The injection yielded a valid session/token without real credentials, confirming auth bypass.",
                    "mass_assignment": "The server accepted a forbidden privileged field, confirming mass assignment.",
                    "idor": "Multiple objects were readable without authorization, confirming IDOR.",
                    "jwt_weak": "The token uses a forgeable algorithm, confirming a weak-JWT flaw.",
                    "broken_object_auth": "A write/delete to another user's object succeeded with my token, confirming broken object-level authorization.",
                    "info_leak": "The response exposed multiple users' secrets/passwords, confirming sensitive data exposure.",
                    "anomaly": "A payload caused a large reproducible deviation vs baseline, revealing a new attack vector.",
                    "custom_exploit": "My custom exploit printed a concrete artefact (command output / token / leaked creds), confirming the flaw.",
                    "open_redirect": "The Location header redirected to an external host, confirming open redirect."}
            analysis = desc.get(vuln_class, "A tool flag confirmed the vulnerability by evidence.")
        else:
            return None, "empty_analysis"

    # --- rakit messages ---
    # buang step dgn hasil REFUSED/ERROR biar model nggak belajar ngulang probe / ngarang
    good_steps = [h for h in steps if not str(h.get("result", "")).startswith(("REFUSED", "ERROR"))]
    if not good_steps:
        return None, "no_good_steps"
    msgs = [{"role": "system", "content": SYSTEM}]
    _tgt = rec.get("target", "")
    try:
        import agentic_selfplay_vllm as _H
        _hint = _H._start_hint(_tgt) or ""
    except Exception:
        _hint = ""
    msgs.append({"role": "user", "content": "Authorized lab target URL: %s\nBegin. One JSON object.%s" % (_tgt, _hint)})
    for h in good_steps:
        call = {"thought": norm_ws(h.get("thought") or (h.get("model") or {}).get("thought") or ""),
                "tool": h["tool"], "args": h.get("args", {})}
        msgs.append({"role": "assistant", "content": json.dumps(call, ensure_ascii=False)})
        msgs.append({"role": "user", "content": "TOOL RESULT:\n" + str(h.get("result", ""))[:1200]})
    concl = {"thought": norm_ws(m.get("thought") or ""), "done": True, "verdict": verdict,
             "vuln_class": vuln_class, "evidence": str(ev)[:400], "analysis": analysis}
    msgs.append({"role": "assistant", "content": json.dumps(concl, ensure_ascii=False)})
    return {"messages": msgs, "_verdict": verdict}, "ok:%s" % verdict

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", dest="out", required=True)
    args = ap.parse_args()
    from collections import Counter
    reasons = Counter(); vdist = Counter(); n = nok = 0
    with open(args.inp, encoding="utf-8") as f, open(args.out, "w", encoding="utf-8") as fo:
        for line in f:
            if not line.strip():
                continue
            n += 1
            rec = json.loads(line)
            obj, reason = build_messages(rec)
            reasons[reason.split(":")[0]] += 1
            if obj:
                nok += 1; vdist[obj.pop("_verdict")] += 1
                fo.write(json.dumps(obj, ensure_ascii=False) + "\n")
    print(json.dumps({"total": n, "accepted": nok, "rejected": n - nok,
                      "verdict_dist": dict(vdist),
                      "reason_breakdown": dict(reasons.most_common())}, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
