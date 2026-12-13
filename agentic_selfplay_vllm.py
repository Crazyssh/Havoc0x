# -*- coding: utf-8 -*-
"""
Agentic self-play versi vLLM — MAKSIMALKAN GPU B200 (target 80-95%).
Beda dari agentic_selfplay.py: generate lewat vLLM OpenAI-compatible API (bukan
model.generate lokal), dan jalanin BANYAK episode PARALEL (ThreadPoolExecutor).
vLLM continuous-batching -> puluhan request sekaligus -> GPU penuh.

Prasyarat: vLLM server jalan:
  ~/llama-ft-env/bin/python -m vllm.entrypoints.openai.api_server \
     --model /home/ubuntu/llama_ft/merged --dtype bfloat16 \
     --gpu-memory-utilization 0.90 --max-model-len 4096 --port 8000

Jalan:
  ~/llama-ft-env/bin/python -I ~/agentic_selfplay_vllm.py \
     --out ~/transcripts_full.jsonl --episodes 300 --concurrency 32
"""
import argparse, json, re, threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

VLLM_URL = "http://127.0.0.1:8000/v1/chat/completions"
MODEL_NAME = "havoc0x"
UA = "Mozilla/5.0 (SecurityResearch; authorized-lab-test)"
MAX_STEPS = 8
TIMEOUT = 15

TARGETS = [
    "https://ginandjuice.shop/",
    "https://ginandjuice.shop/catalog",
    "https://ginandjuice.shop/catalog/product?productId=1",
    "https://juice-shop.herokuapp.com/",
    "https://juice-shop.herokuapp.com/rest/products/search?q=apple",
    "http://zero.webappsecurity.com/login.html",
]

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": UA})

def fix_url(u):
    if not isinstance(u, str): return u
    u = u.strip()
    u = re.sub(r"^(https?):\s+", r"\1://", u)
    u = re.sub(r"^(https?):/([^/])", r"\1://\2", u)
    return u

def _get(url, **kw):
    kw.setdefault("timeout", TIMEOUT)
    kw.setdefault("allow_redirects", kw.pop("follow", True))
    return SESSION.get(url, **kw)

def tool_get_headers(args):
    url = fix_url(args.get("url"))
    try:
        r = _get(url, follow=True)
        return "\n".join(["HTTP %d" % r.status_code] + ["%s: %s" % (k, v) for k, v in r.headers.items()][:40])
    except Exception as e:
        return "ERROR: %s" % e

def tool_get_body_summary(args):
    url = fix_url(args.get("url"))
    try:
        r = _get(url, follow=True); b = r.text
        title = re.search(r"<title[^>]*>(.*?)</title>", b, re.I | re.S)
        forms = re.findall(r"<form[^>]*>", b, re.I)
        inputs = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', b, re.I)
        links = sorted(set(re.findall(r'href=["\'](/[^"\'>\s]+)', b, re.I)))[:20]
        params = sorted(set(re.findall(r'[?&]([a-zA-Z0-9_]+)=', b)))[:20]
        return json.dumps({"status": r.status_code, "title": (title.group(1).strip()[:80] if title else None),
                           "forms": [f[:160] for f in forms[:4]], "input_names": inputs[:20],
                           "internal_links": links, "query_params_seen": params, "body_len": len(b)})
    except Exception as e:
        return "ERROR: %s" % e

def tool_probe_path(args):
    base = fix_url(args.get("base") or args.get("url") or "")
    path = args.get("path", "/")
    m = re.match(r"(https?://[^/]+)", base or ""); origin = m.group(1) if m else base
    p = path if path.startswith("/") else "/" + path
    try:
        r = _get(origin + p, follow=False)
        return "%s -> HTTP %d%s" % (p, r.status_code, (" Location: " + r.headers.get("Location", "")) if r.is_redirect else "")
    except Exception as e:
        return "ERROR: %s" % e

def _html_escaped(s):
    # bentuk ter-encode dari payload (kalau server nge-escape, refleksi jadi ini -> AMAN, bukan XSS)
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;").replace("'", "&#x27;").replace("'", "&#39;"))

def tool_test_param(args):
    url = fix_url(args.get("url")); param = args.get("param"); payload = args.get("payload", "")
    if not url or not param: return "ERROR: need url and param"
    sep = "&" if "?" in url else "?"
    if re.search(r"[?&]%s=" % re.escape(param), url):
        test_url = re.sub(r"([?&]%s=)[^&]*" % re.escape(param), r"\g<1>" + requests.utils.quote(payload), url)
    else:
        test_url = url + sep + param + "=" + requests.utils.quote(payload)
    try:
        import time as _t
        t0 = _t.time(); r = _get(test_url, follow=False); elapsed = round(_t.time() - t0, 2)
        body = r.text
        reflected = bool(payload) and payload in body
        esc = _html_escaped(payload)
        reflected_escaped = bool(payload) and esc != payload and esc in body
        # XSS TERBUKTI: payload mentah (ada < > " ') mantul UNESCAPED, bukan versi ter-encode
        has_html_meta = any(c in payload for c in "<>\"'")
        xss_unescaped = bool(reflected and has_html_meta and not (reflected_escaped and not reflected))
        # SQLi: signature error SQL eksplisit ATAU anomali timing (blind sleep-based)
        sql_err = bool(re.search(r"SQL syntax|mysql_fetch|ORA-\d+|SQLite|PostgreSQL.*ERROR|Unclosed quotation|Warning.*mysqli|SQLSTATE|SqlException|syntax error at or near|quoted string not properly terminated", body, re.I))
        sql_time_blind = bool(re.search(r"sleep\s*\(\s*\d|pg_sleep|waitfor\s+delay|benchmark\s*\(", payload, re.I) and elapsed >= 4.0)
        # Open-redirect: Location header ngarah ke HOST LUAR yang disebut di payload
        loc = r.headers.get("Location", "") if (r.is_redirect or r.status_code in (301,302,303,307,308)) else ""
        open_redirect = False
        if loc:
            m = re.search(r"https?://([^/]+)", payload) or re.search(r"//([^/]+)", payload)
            ext_host = m.group(1).lower() if m else None
            lm = re.search(r"^https?://([^/]+)|^//([^/]+)", loc)
            loc_host = (lm.group(1) or lm.group(2)).lower() if lm else None
            tm = re.search(r"https?://([^/]+)", url)
            orig_host = tm.group(1).lower() if tm else None
            open_redirect = bool(loc_host and loc_host != orig_host and (not ext_host or ext_host == loc_host))
        snippet = (body[max(0, body.find(payload) - 40): body.find(payload) + len(payload) + 40] if reflected else None)
        return json.dumps({"test_url": test_url[:200], "status": r.status_code, "elapsed_sec": elapsed,
                           "payload_reflected_raw": reflected, "payload_reflected_escaped_only": bool(reflected_escaped and not reflected),
                           "xss_unescaped_confirmed": xss_unescaped,
                           "sql_error_signature": sql_err, "sql_time_blind_confirmed": sql_time_blind,
                           "redirect_location": loc or None, "open_redirect_confirmed": open_redirect,
                           "body_len": len(body), "snippet_around_payload": snippet})
    except Exception as e:
        return "ERROR: %s" % e

def tool_run_code(args):
    import subprocess as _sp
    code = args.get("code", "")
    if not code.strip(): return "ERROR: no code provided"
    try:
        p = _sp.run(["/home/ubuntu/llama-ft-env/bin/python", "-I", "/home/ubuntu/sandbox_runner.py"],
                    input=json.dumps({"code": code}), capture_output=True, text=True, timeout=30)
        out = p.stdout.strip() or p.stderr.strip()
        try:
            res = json.loads(out); s = res.get("stdout", ""); e = res.get("error")
            return ("STDOUT:\n%s" % s[:1000]) + (("\nERROR: %s" % e) if e else "")
        except Exception:
            return out[:1100]
    except _sp.TimeoutExpired:
        return "ERROR: sandbox timeout (killed)"
    except Exception as ex:
        return "ERROR: %s" % ex

TOOLS = {"get_headers": tool_get_headers, "get_body_summary": tool_get_body_summary,
         "probe_path": tool_probe_path, "test_param": tool_test_param, "run_code": tool_run_code}

SYSTEM = (
    "You are an autonomous web application penetration tester working on an AUTHORIZED lab target. "
    "You are given ONLY a starting URL. Think for yourself: explore, form a vulnerability hypothesis, "
    "TEST it with a tool, and if the test fails, learn from it and try a DIFFERENT vector. "
    "Keep going until you either confirm a real vulnerability with tool evidence, or run out of ideas.\n\n"
    "On each turn output EXACTLY ONE JSON object, nothing else.\n"
    'Call a tool: {"thought":"...","tool":"<name>","args":{...}}\n'
    'Conclude:    {"thought":"...","done":true,"verdict":"vulnerable|not_confirmed","vuln_class":"...","evidence":"<quote the exact tool output that proves it>","analysis":"..."}\n\n'
    "Tools:\n"
    '- get_headers {"url":"..."}  -> response headers\n'
    '- get_body_summary {"url":"..."}  -> title, forms, input names, internal links, query params\n'
    '- probe_path {"base":"<origin>","path":"/x"}  -> HTTP status of a path\n'
    '- test_param {"url":"...","param":"id","payload":"\'"}  -> inject payload; returns xss_unescaped_confirmed / sql_error_signature / sql_time_blind_confirmed / open_redirect_confirmed (these booleans are the ONLY proof of a bug).\n'
    '- run_code {"code":"<python>"}  -> WRITE YOUR OWN tool. Runs your Python in a sandbox (requests available; lab hosts only, no file write, no shell, ~18s). print() findings.\n\n'
    "HARD RULES:\n"
    "- NEVER claim a result from a tool you did not call. Only state what the tool output actually shows.\n"
    '- The "verdict" field MUST be EXACTLY one of two strings: "vulnerable" or "not_confirmed". NEVER put a flag name (like "xss_unescaped_confirmed" or "open_redirect_confirmed") as the verdict, and NEVER combine with "|". Flag names go in "vuln_class", not "verdict".\n'
    '- READ YOUR OWN TOOL OUTPUT: if any test_param result shows xss_unescaped_confirmed=true OR sql_error_signature=true OR sql_time_blind_confirmed=true OR open_redirect_confirmed=true, you MUST conclude verdict="vulnerable" and quote that exact line in "evidence". Do NOT say not_confirmed when a flag already proved it.\n'
    "- A raw reflection alone (payload_reflected_raw) is NOT proof (may be escaped/safe) -> keep testing with an HTML-breaking payload like <script>alert(1)</script> or a single quote '.\n"
    "- When a built-in tool is not enough, WRITE YOUR OWN via run_code instead of inventing a tool name.\n"
    "- Do not repeat the same probe. If a vector fails, change approach.\n"
    "- Quote the exact evidence string in the 'evidence' field when you conclude vulnerable."
)

def extract_json(s):
    m = re.search(r"\{.*\}", s, re.S)
    if not m: return None
    txt = m.group(0)
    for i in range(len(txt), 0, -1):
        if txt[i - 1] == "}":
            try: return json.loads(txt[:i])
            except Exception: continue
    return None

def vllm_chat(messages, max_tokens=420, temperature=0.7):
    payload = {"model": MODEL_NAME, "messages": messages, "max_tokens": max_tokens,
               "temperature": temperature, "top_p": 0.9}
    r = SESSION.post(VLLM_URL, json=payload, timeout=120)
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"].strip()

def run_episode(target, ep_id):
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": "Authorized lab target URL: %s\nBegin. One JSON object." % target}]
    history = []; attempts = []; seen_calls = {}; forced = False

    def force_conclude(tag):
        messages.append({"role": "user", "content": "Stop. Based ONLY on the tool outputs above, respond now with EXACTLY {\"done\":true,\"verdict\":\"vulnerable|not_confirmed\",\"vuln_class\":...,\"evidence\":<exact tool output string you actually saw>,\"analysis\":...}. Do not invent results. If no tool output proves a bug, verdict is 'not_confirmed'."})
        try:
            r2 = vllm_chat(messages, max_tokens=600, temperature=0.0)
        except Exception as e:
            return
        fobj = extract_json(r2)
        if fobj:
            history.append({"step": len(history) + 1, "model": fobj, "final": True, "forced": True})

    for step in range(1, MAX_STEPS + 1):
        try:
            raw = vllm_chat(messages, max_tokens=420, temperature=0.7)
        except Exception as e:
            history.append({"step": step, "error": str(e)}); break
        obj = extract_json(raw)
        if not obj:
            try:
                raw = vllm_chat(messages, max_tokens=600, temperature=0.0)
                obj = extract_json(raw)
            except Exception:
                pass
        if not obj:
            forced = True; force_conclude("parsefail"); break
        if obj.get("done"):
            history.append({"step": step, "model": obj, "final": True}); break
        tname = obj.get("tool"); targs = obj.get("args", {}) or {}
        sig = tname + "|" + json.dumps(targs, sort_keys=True)
        seen_calls[sig] = seen_calls.get(sig, 0) + 1
        repeated = seen_calls[sig] >= 2
        stuck = sum(1 for v in seen_calls.values() if v >= 2)
        if tname == "probe_path" and "base" not in targs: targs["base"] = target
        if repeated:
            result = "REFUSED: identical call already made. Pick a DIFFERENT tool, param, or vuln class — or conclude now."
        elif tname in TOOLS:
            result = TOOLS[tname](targs)
        else:
            result = "ERROR: unknown tool '%s'" % tname
        history.append({"step": step, "model": obj, "tool": tname, "args": targs, "result": result[:1200]})
        attempts.append("%s(%s) -> %s" % (tname, json.dumps(targs)[:80], result[:80]))
        messages.append({"role": "assistant", "content": json.dumps(obj)})
        nudge = ""
        if repeated: nudge += "\n\n[GUARD] That exact call was REFUSED (duplicate). Change approach completely or conclude."
        if stuck >= 3: nudge += "\n\n[GUARD] You are stuck repeating vectors. CONCLUDE NOW based on evidence so far."
        if "ERROR: unknown tool" in result: nudge += "\n\n[GUARD] That tool does not exist. Use ONLY: get_headers, get_body_summary, probe_path, test_param, run_code."
        if step >= MAX_STEPS - 1: nudge += "\n\n[GUARD] Almost out of steps. CONCLUDE NOW."
        elif len(attempts) >= 3: nudge += "\n\n[attempts:\n" + "\n".join("- " + a for a in attempts[-5:]) + "\nSwitch vuln class, try run_code, or conclude.]"
        messages.append({"role": "user", "content": "TOOL RESULT:\n%s%s\n\nNext JSON object." % (result[:1500], nudge)})
    else:
        forced = True; force_conclude("exhaust")
    return {"episode": ep_id, "target": target, "steps": len(history), "forced_conclusion": forced, "transcript": history}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--episodes", type=int, default=300)
    ap.add_argument("--concurrency", type=int, default=32, help="episode paralel (isi GPU via vLLM batching)")
    args = ap.parse_args()

    # wait vLLM ready
    import time
    for _ in range(60):
        try:
            SESSION.get("http://127.0.0.1:8000/v1/models", timeout=5).raise_for_status()
            break
        except Exception:
            time.sleep(5)
    print("[selfplay-vllm] vLLM ready. episodes=%d concurrency=%d" % (args.episodes, args.concurrency), flush=True)

    lock = threading.Lock()
    n_done = [0]; n_vuln = [0]
    f = open(args.out, "w", encoding="utf-8")
    def work(ep):
        target = TARGETS[(ep - 1) % len(TARGETS)]
        try:
            rec = run_episode(target, ep)
        except Exception as e:
            rec = {"episode": ep, "target": target, "error": str(e)}
        fin = next((h["model"] for h in rec.get("transcript", []) if h.get("final")), None)
        with lock:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n"); f.flush()
            if fin: n_done[0] += 1
            if (fin or {}).get("verdict") == "vulnerable": n_vuln[0] += 1
            if n_done[0] % 20 == 0:
                print("  done=%d/%d vulnerable=%d" % (n_done[0], args.episodes, n_vuln[0]), flush=True)
        return ep

    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futs = [ex.submit(work, ep) for ep in range(1, args.episodes + 1)]
        for _ in as_completed(futs):
            pass
    f.close()
    print("[selfplay-vllm] DONE. concluded=%d vulnerable=%d -> %s" % (n_done[0], n_vuln[0], args.out), flush=True)

if __name__ == "__main__":
    main()
