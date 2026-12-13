# -*- coding: utf-8 -*-
"""Smoke test agentic model: jalankan N episode, analisis disiplin format."""
import json, sys, re
from collections import Counter
sys.path.insert(0, "/home/ubuntu")

inp = sys.argv[1] if len(sys.argv) > 1 else "/home/ubuntu/smoke.jsonl"
rows = [json.loads(l) for l in open(inp)]
VALID = {"get_headers", "get_body_summary", "probe_path", "test_param",
         "test_login", "test_cookie_jwt", "test_idor", "test_mass_assignment",
         "test_cmd_inject", "run_code"}
HARD = ("xss_unescaped_confirmed", "sql_error_signature", "sql_time_blind_confirmed", "sqli_dump_confirmed",
        "open_redirect_confirmed", "auth_bypass_confirmed", "jwt_weak_confirmed", "idor_confirmed",
        "mass_assignment_confirmed", "cmd_injection_confirmed")

n = len(rows)
verdict_vals = Counter()
invented = 0; bad_verdict = 0; concluded = 0
flag_present = 0; flag_read_right = 0; flag_missed = 0
loops = 0; false_pos = 0
flag_by_class = Counter()
for r in rows:
    tr = r.get("transcript", [])
    steps = [h for h in tr if h.get("tool")]
    # ngarang tool?
    if any(h.get("tool") not in VALID for h in steps):
        invented += 1
    # loop (duplikat args berturut)
    seen = set()
    for h in steps:
        key = (h.get("tool"), json.dumps(h.get("args"), sort_keys=True))
        if key in seen: loops += 1; break
        seen.add(key)
    fin = next((h for h in tr if h.get("final")), None)
    if not fin or not fin.get("model"):
        continue
    concluded += 1
    v = (fin["model"].get("verdict") or "").strip()
    verdict_vals[v] += 1
    if v not in ("vulnerable", "not_confirmed"):
        bad_verdict += 1
    # baca flag?
    joined = " || ".join(str(h.get("result", "")) for h in steps)
    has_flag = any(('"%s": true' % f) in joined or ('"%s":true' % f) in joined for f in HARD)
    if has_flag:
        flag_present += 1
        if v == "vulnerable": flag_read_right += 1
        else: flag_missed += 1
        for f in HARD:
            if ('"%s": true' % f) in joined or ('"%s":true' % f) in joined:
                flag_by_class[f] += 1
    else:
        # vulnerable TANPA flag true = FALSE POSITIVE (ngarang bug)
        if v == "vulnerable":
            false_pos += 1

print("=== SMOKE TEST MODEL AGENTIC (n=%d) ===" % n)
print("concluded: %d/%d" % (concluded, n))
print("verdict values:", dict(verdict_vals))
print("verdict NGACO (bukan 2-nilai): %d" % bad_verdict)
print("ngarang tool: %d" % invented)
print("kejebak loop (duplikat): %d" % loops)
print("episode dgn flag tool true: %d" % flag_present)
print("  -> baca bener (verdict vulnerable): %d" % flag_read_right)
print("  -> KELEWAT (flag true tp not_confirmed): %d" % flag_missed)
print("FALSE POSITIVE (vulnerable tanpa flag true): %d" % false_pos)
print("flag-true rate: %.1f%% (%d/%d)" % (100.0 * flag_present / n if n else 0, flag_present, n))
print("flag per kelas:", dict(flag_by_class))
# contoh 1 transcript
if rows:
    r = rows[0]
    fin = next((h for h in r.get("transcript", []) if h.get("final")), {})
    print("\n--- contoh transcript[0] target=%s ---" % r.get("target"))
    for h in r.get("transcript", [])[:6]:
        if h.get("tool"):
            print("  TOOL %s(%s) -> %s" % (h["tool"], str(h.get("args"))[:50], str(h.get("result"))[:70]))
    m = fin.get("model", {})
    print("  FINAL verdict=%s class=%s evidence=%s" % (m.get("verdict"), m.get("vuln_class"), str(m.get("evidence"))[:80]))
