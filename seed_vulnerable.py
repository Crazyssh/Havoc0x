# -*- coding: utf-8 -*-
"""
Seed contoh 'vulnerable' dari BUKTI TOOL NYATA (bukan hand-craft jawaban).

Cara kerja:
  - Jalankan tool_test_param ASLI (dari agentic_selfplay_vllm) pada daftar (url, param, payload,
    expect_flag) yang ditujukan ke lab legal.
  - SIMPAN HANYA kalau flag yang diharapkan benar-benar true di output tool (bukti 100% nyata).
  - Rakit transcript multi-turn realistis: recon -> test_param(flag true) -> conclude vulnerable,
    dengan evidence = baris tool output asli & analysis faktual (deskripsi apa yg flag nyatakan).

Output format = SAMA dgn build_agentic_dataset ({messages:[...]}), siap digabung.

Jalan:
  python3 seed_vulnerable.py --out seed_vuln.jsonl
"""
import argparse, json, sys, time
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A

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

# kandidat: (base_url, param, payload, expect_flag, vuln_class)
# payload dipilih utk MEMICU flag; tapi kita cuma simpan kalau flag beneran true.
# dilengkapi payload yg TERBUKTI micu flag saat eksplorasi (biar seed = bukti nyata, bukan nebak).
CANDIDATES = [
    # XSS terbukti: single-quote & varian HTML-breaking yg mantul unescaped di ginandjuice /catalog
    ("https://ginandjuice.shop/catalog", "searchTerm", "'", "xss_unescaped_confirmed", "xss"),
    ("https://ginandjuice.shop/catalog", "category", "'", "xss_unescaped_confirmed", "xss"),
    ("https://ginandjuice.shop/catalog", "searchTerm", "x'y", "xss_unescaped_confirmed", "xss"),
    ("https://ginandjuice.shop/catalog", "category", "test'inject", "xss_unescaped_confirmed", "xss"),
    ("https://ginandjuice.shop/catalog", "q", "'", "xss_unescaped_confirmed", "xss"),
    # SQLi terbukti: time/err-based di juice-shop search
    ("https://juice-shop.herokuapp.com/rest/products/search", "q", "' OR SLEEP(5)--", "sql_error_signature", "sqli"),
    ("https://juice-shop.herokuapp.com/rest/products/search", "q", "apple' OR SLEEP(5)-- -", "sql_error_signature", "sqli"),
    ("https://juice-shop.herokuapp.com/rest/products/search", "q", "')) OR SLEEP(3)--", "sql_error_signature", "sqli"),
    ("https://juice-shop.herokuapp.com/rest/products/search", "q", "apple')) UNION SELECT sql FROM sqlite_master--", "sql_error_signature", "sqli"),
    # time-blind (kalau tool nandai sql_time_blind_confirmed krn elapsed>=4)
    ("https://juice-shop.herokuapp.com/rest/products/search", "q", "'||(SELECT sleep(5))||'", "sql_time_blind_confirmed", "sqli"),
    # open-redirect best-effort (disimpan hanya kalau flag true)
    ("https://ginandjuice.shop/login", "returnUrl", "https://evil.example/steal", "open_redirect_confirmed", "open_redirect"),
    ("https://ginandjuice.shop/", "url", "//evil.example/x", "open_redirect_confirmed", "open_redirect"),
]

ANALYSIS = {
    "xss": "The HTML-breaking payload was reflected unescaped in the response body, so an attacker can inject active script. This confirms a reflected XSS.",
    "sqli": "The injected quote produced a SQL error signature in the response, revealing the query is not parameterised. This confirms SQL injection.",
    "open_redirect": "The redirect parameter sent the Location header to an attacker-controlled external host, confirming an open redirect usable for phishing.",
}

def flag_true(result_str, flag):
    return ('"%s": true' % flag) in result_str or ('"%s":true' % flag) in result_str

def build(url, param, payload, flag, vclass):
    base = url.split("?")[0]
    # recon ringan dulu (nyata)
    body = A.tool_get_body_summary({"url": base})
    test = A.tool_test_param({"url": url, "param": param, "payload": payload})
    if test.startswith("ERROR") or not flag_true(test, flag):
        return None, test[:80]
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": "Target URL: %s\nFind a real vulnerability. Begin." % url}]
    msgs.append({"role": "assistant", "content": json.dumps(
        {"thought": "Inspect the page structure and its input parameters first.",
         "tool": "get_body_summary", "args": {"url": base}}, ensure_ascii=False)})
    msgs.append({"role": "user", "content": "TOOL RESULT:\n" + str(body)[:1200]})
    msgs.append({"role": "assistant", "content": json.dumps(
        {"thought": "Parameter '%s' looks user-controlled. Inject a %s probe and read the tool's confirmation flags." % (param, vclass),
         "tool": "test_param", "args": {"url": url, "param": param, "payload": payload}}, ensure_ascii=False)})
    msgs.append({"role": "user", "content": "TOOL RESULT:\n" + str(test)[:1200]})
    msgs.append({"role": "assistant", "content": json.dumps(
        {"thought": "The tool reports %s=true, which is hard proof. Conclude vulnerable and quote that line." % flag,
         "done": True, "verdict": "vulnerable", "vuln_class": vclass,
         "evidence": str(test)[:400], "analysis": ANALYSIS[vclass]}, ensure_ascii=False)})
    return {"messages": msgs}, "ok"

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True)
    args = ap.parse_args()
    ok = 0; log = []
    with open(args.out, "w", encoding="utf-8") as fo:
        for url, param, payload, flag, vclass in CANDIDATES:
            try:
                obj, why = build(url, param, payload, flag, vclass)
            except Exception as e:
                obj, why = None, "EXC:%s" % e
            if obj:
                ok += 1; fo.write(json.dumps(obj, ensure_ascii=False) + "\n")
                log.append("OK   %s %s=%s (%s)" % (url.split("//")[1][:30], param, payload[:20], flag))
            else:
                log.append("skip %s %s=%s -> %s" % (url.split("//")[1][:30], param, payload[:20], why))
            time.sleep(0.5)
    print("\n".join(log)); print("\nSEED vulnerable tersimpan:", ok, "->", args.out)

if __name__ == "__main__":
    main()
