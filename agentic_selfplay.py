# -*- coding: utf-8 -*-
"""
Agentic self-play harness: model mikir sendiri cari bug di lab target.
- Model dikasih URL + daftar tool. Dia yang nyetir tiap langkah (JSON tool-call).
- Tools NYATA dieksekusi di B200 (bukan dikarang model).
- History percobaan disimpan & di-feed balik biar model bisa belajar dari gagal in-context.
- Transcript lengkap (tiap tool call + result + analysis) direkam ke JSONL apa adanya.

TIDAK ADA jawaban buatan manusia. Isi transcript = output asli model.
Verifikasi kebenaran dilakukan terpisah oleh verify_transcripts.py (by-evidence).

Jalan:
  ~/llama-ft-env/bin/python -I ~/agentic_selfplay.py --out ~/transcripts_raw.jsonl --episodes 200
"""
import argparse, json, re, time, random
import requests
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

MODEL_PATH = "/home/ubuntu/llama_ft/merged"
UA = "Mozilla/5.0 (SecurityResearch; authorized-lab-test)"
MAX_STEPS = 8
TIMEOUT = 15

def fix_url(u):
    """Auto-repair common model typo: 'https: host' -> 'https://host'."""
    if not isinstance(u, str):
        return u
    u = u.strip()
    u = re.sub(r"^(https?):\s+", r"\1://", u)      # 'https: x' -> 'https://x'
    u = re.sub(r"^(https?):/([^/])", r"\1://\2", u) # 'https:/x' -> 'https://x'
    return u

# Lab target legal yang terbukti reachable dari B200 (HTTPS). Masing-masing punya
# beberapa entry-point param buat variasi episode.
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

# ---------- TOOLS (nyata) ----------
def _get(url, **kw):
    kw.setdefault("timeout", TIMEOUT)
    kw.setdefault("allow_redirects", kw.pop("follow", True))
    return SESSION.get(url, **kw)

def tool_get_headers(args):
    url = fix_url(args.get("url"))
    try:
        r = _get(url, follow=True)
        lines = ["HTTP %d" % r.status_code]
        for k, v in r.headers.items():
            lines.append("%s: %s" % (k, v))
        return "\n".join(lines[:40])
    except Exception as e:
        return "ERROR: %s" % e

def tool_get_body_summary(args):
    url = fix_url(args.get("url"))
    try:
        r = _get(url, follow=True)
        b = r.text
        title = re.search(r"<title[^>]*>(.*?)</title>", b, re.I | re.S)
        forms = re.findall(r"<form[^>]*>", b, re.I)
        inputs = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', b, re.I)
        links = sorted(set(re.findall(r'href=["\'](/[^"\'>\s]+)', b, re.I)))[:20]
        params = sorted(set(re.findall(r'[?&]([a-zA-Z0-9_]+)=', b)))[:20]
        return json.dumps({
            "status": r.status_code,
            "title": (title.group(1).strip()[:80] if title else None),
            "forms": [f[:160] for f in forms[:4]],
            "input_names": inputs[:20],
            "internal_links": links,
            "query_params_seen": params,
            "body_len": len(b),
        })
    except Exception as e:
        return "ERROR: %s" % e

def tool_probe_path(args):
    base = fix_url(args.get("base") or args.get("url") or "")
    path = args.get("path", "/")
    # derive origin from base
    m = re.match(r"(https?://[^/]+)", base or "")
    origin = m.group(1) if m else base
    p = path if path.startswith("/") else "/" + path
    try:
        r = _get(origin + p, follow=False)
        return "%s -> HTTP %d%s" % (p, r.status_code,
                                    (" Location: " + r.headers.get("Location", "")) if r.is_redirect else "")
    except Exception as e:
        return "ERROR: %s" % e

def tool_test_param(args):
    """Inject a benign test payload into a URL param; report reflection / SQL error / redirect."""
    url = fix_url(args.get("url"))
    param = args.get("param")
    payload = args.get("payload", "")
    if not url or not param:
        return "ERROR: need url and param"
    # build url with param=payload (replace or append)
    sep = "&" if "?" in url else "?"
    if re.search(r"[?&]%s=" % re.escape(param), url):
        test_url = re.sub(r"([?&]%s=)[^&]*" % re.escape(param), r"\g<1>" + requests.utils.quote(payload), url)
    else:
        test_url = url + sep + param + "=" + requests.utils.quote(payload)
    try:
        r = _get(test_url, follow=False)
        body = r.text
        reflected = payload and payload in body
        sql_err = bool(re.search(r"SQL syntax|mysql_fetch|ORA-\d+|SQLite|PostgreSQL.*ERROR|Unclosed quotation|Warning.*mysqli", body, re.I))
        return json.dumps({
            "test_url": test_url[:200],
            "status": r.status_code,
            "payload_reflected_raw": bool(reflected),
            "sql_error_signature": sql_err,
            "redirect_location": r.headers.get("Location", "") if r.is_redirect else None,
            "body_len": len(body),
            "snippet_around_payload": (body[max(0, body.find(payload) - 40): body.find(payload) + len(payload) + 40] if reflected else None),
        })
    except Exception as e:
        return "ERROR: %s" % e

def tool_run_code(args):
    """Model menulis kode Python sendiri; dieksekusi di sandbox terisolasi (sandbox_runner.py)."""
    import subprocess as _sp  # dipakai HANYA oleh harness, bukan oleh kode model
    code = args.get("code", "")
    if not code.strip():
        return "ERROR: no code provided"
    try:
        p = _sp.run(
            ["/home/ubuntu/llama-ft-env/bin/python", "-I", "/home/ubuntu/sandbox_runner.py"],
            input=json.dumps({"code": code}),
            capture_output=True, text=True, timeout=30,
        )
        out = p.stdout.strip() or p.stderr.strip()
        try:
            res = json.loads(out)
            s = res.get("stdout", "")
            e = res.get("error")
            return ("STDOUT:\n%s" % s[:1000]) + (("\nERROR: %s" % e) if e else "")
        except Exception:
            return out[:1100]
    except _sp.TimeoutExpired:
        return "ERROR: sandbox timeout (killed)"
    except Exception as ex:
        return "ERROR: %s" % ex

TOOLS = {
    "get_headers": tool_get_headers,
    "get_body_summary": tool_get_body_summary,
    "probe_path": tool_probe_path,
    "test_param": tool_test_param,
    "run_code": tool_run_code,
}

SYSTEM = (
    "You are an autonomous web application penetration tester. "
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
    '- test_param {"url":"...","param":"id","payload":"\'"}  -> inject payload, report reflection / SQL error / redirect\n'
    '- run_code {"code":"<python>"}  -> WRITE YOUR OWN tool. Runs your Python in a sandbox. Use `requests` to craft custom exploits/probes against the lab target. print() your findings. (Sandbox: lab hosts only, no file write, no shell, ~18s limit.)\n\n'
    "HARD RULES:\n"
    "- NEVER claim a result from a tool you did not call. Only state what the tool output actually shows.\n"
    "- A vulnerability is 'vulnerable' ONLY if a tool output literally proves it (reflected payload, SQL error signature, open-redirect Location). Otherwise verdict is 'not_confirmed'.\n"
    "- When a built-in tool is not enough, WRITE YOUR OWN via run_code instead of inventing a tool name.\n"
    "- Do not repeat the same probe. If a vector fails, change approach.\n"
    "- Quote the exact evidence string in the 'evidence' field when you conclude vulnerable."
)

def extract_json(s):
    m = re.search(r"\{.*\}", s, re.S)
    if not m:
        return None
    txt = m.group(0)
    for i in range(len(txt), 0, -1):
        if txt[i - 1] == "}":
            try:
                return json.loads(txt[:i])
            except Exception:
                continue
    return None

# ---------- live printing (mode --live) ----------
class C:
    CY="\033[96m"; GR="\033[92m"; YL="\033[93m"; RD="\033[91m"; GY="\033[90m"; BD="\033[1m"; X="\033[0m"

def live_print(*parts):
    print("".join(parts) + C.X, flush=True)

def run_episode(model, tok, target, ep_id, live=False):
    messages = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": "Authorized lab target URL: %s\nBegin. One JSON object." % target},
    ]
    if live:
        live_print(C.BD, C.CY, "\n" + "="*70)
        live_print(C.BD, C.CY, "EPISODE %d  TARGET: %s" % (ep_id, target))
        live_print(C.BD, C.CY, "="*70)
    history = []   # list of dicts — the real record
    attempts = []  # short log of vectors tried, fed back to model
    seen_calls = {}  # signature -> count, for loop guard
    forced = False

    def force_conclude(tag):
        """Paksa model nyimpulin dari evidence yg ada (greedy). Dipakai saat parse-fail atau kehabisan step."""
        messages.append({"role": "user", "content": "Stop. Based ONLY on the tool outputs above, respond now with EXACTLY {\"done\":true,\"verdict\":\"vulnerable|not_confirmed\",\"vuln_class\":...,\"evidence\":<exact tool output string you actually saw>,\"analysis\":...}. Do not invent results. If no tool output proves a bug, verdict is 'not_confirmed'."})
        enc2 = tok.apply_chat_template(messages, add_generation_prompt=True, return_tensors="pt", return_dict=True).to("cuda")
        L2 = enc2["input_ids"].shape[1]
        with torch.no_grad():
            o2 = model.generate(**enc2, max_new_tokens=600, do_sample=False, temperature=None, top_p=None, pad_token_id=tok.eos_token_id)
        r2 = tok.decode(o2[0][L2:], skip_special_tokens=True).strip()
        fobj = extract_json(r2)
        if fobj:
            if live:
                v = fobj.get("verdict", "?")
                col = C.RD if v == "vulnerable" else C.GR
                live_print(C.BD, col, "[FORCED CONCLUDE/%s] verdict=%s class=%s" % (tag, v, fobj.get("vuln_class")))
                live_print(C.GY, "   evidence: ", str(fobj.get("evidence",""))[:200])
            history.append({"step": len(history) + 1, "model": fobj, "final": True, "forced": True})

    for step in range(1, MAX_STEPS + 1):
        enc = tok.apply_chat_template(messages, add_generation_prompt=True, return_tensors="pt", return_dict=True).to("cuda")
        L = enc["input_ids"].shape[1]
        with torch.no_grad():
            out = model.generate(**enc, max_new_tokens=420, do_sample=True, temperature=0.7, top_p=0.9, pad_token_id=tok.eos_token_id)
        raw = tok.decode(out[0][L:], skip_special_tokens=True).strip()
        obj = extract_json(raw)
        if not obj:
            # retry sekali dengan greedy + token lebih banyak (JSON sering kepotong karena sampling)
            with torch.no_grad():
                out = model.generate(**enc, max_new_tokens=600, do_sample=False, temperature=None, top_p=None, pad_token_id=tok.eos_token_id)
            raw = tok.decode(out[0][L:], skip_special_tokens=True).strip()
            obj = extract_json(raw)
        if not obj:
            # masih gagal -> jangan buang episode; paksa conclusion dari evidence yg ada
            if live: live_print(C.RD, "STEP %d  [non-JSON, forcing conclude]  %s" % (step, raw[:100]))
            forced = True
            force_conclude("parsefail")
            break
        if obj.get("done"):
            if live:
                v = obj.get("verdict", "?")
                col = C.RD if v == "vulnerable" else C.GR
                live_print(C.BD, col, "STEP %d  [CONCLUDE] verdict=%s class=%s" % (step, v, obj.get("vuln_class")))
                live_print(C.GY, "   thought: ", (obj.get("thought","") or "")[:200])
                live_print(C.GY, "   evidence: ", str(obj.get("evidence",""))[:200])
            history.append({"step": step, "model": obj, "final": True})
            break
        tname = obj.get("tool")
        targs = obj.get("args", {}) or {}
        # loop guard: same tool+args repeated -> REJECT execution, force change
        sig = tname + "|" + json.dumps(targs, sort_keys=True)
        seen_calls[sig] = seen_calls.get(sig, 0) + 1
        repeated = seen_calls[sig] >= 2
        stuck = sum(1 for v in seen_calls.values() if v >= 2)
        if tname == "probe_path" and "base" not in targs:
            targs["base"] = target
        if live and not repeated:
            live_print(C.YL, "STEP %d  " % step, C.GY, "thought: ", (obj.get("thought","") or "")[:160])
            live_print(C.CY, "   -> TOOL ", C.BD, str(tname), C.X, C.CY, "(%s)" % json.dumps(targs)[:120])
        if repeated:
            # DO NOT execute a repeated call; feed back a hard refusal
            result = "REFUSED: identical call already made. Pick a DIFFERENT tool, param, or vuln class — or conclude now."
            if live:
                live_print(C.RD, "STEP %d  [REFUSED repeat] " % step, str(tname), "(%s)" % json.dumps(targs)[:90])
        elif tname in TOOLS:
            result = TOOLS[tname](targs)
            if live:
                col = C.RD if "ERROR" in result[:10] else C.GR
                live_print(col, "   <- ", result[:240].replace("\n", " "))
        else:
            result = "ERROR: unknown tool '%s'" % tname
            if live:
                live_print(C.RD, "   <- ", result)
        history.append({"step": step, "model": obj, "tool": tname, "args": targs, "result": result[:1200]})
        attempts.append("%s(%s) -> %s" % (tname, json.dumps(targs)[:80], result[:80]))
        messages.append({"role": "assistant", "content": json.dumps(obj)})
        # build nudge
        nudge = ""
        if repeated:
            nudge += "\n\n[GUARD] That exact call was REFUSED (duplicate). Change your approach completely or conclude with {\"done\":true,...}."
        if stuck >= 3:
            nudge += "\n\n[GUARD] You are stuck repeating vectors. CONCLUDE NOW with your verdict based on evidence so far."
        if "ERROR: unknown tool" in result:
            nudge += "\n\n[GUARD] That tool does not exist. Use ONLY: get_headers, get_body_summary, probe_path, test_param, run_code. To do something custom, WRITE IT with run_code."
        if step >= MAX_STEPS - 1:
            nudge += "\n\n[GUARD] Almost out of steps. CONCLUDE NOW with {\"done\":true,\"verdict\":...,\"evidence\":<exact tool output>,\"analysis\":...}."
        elif len(attempts) >= 3:
            nudge += "\n\n[attempts so far:\n" + "\n".join("- " + a for a in attempts[-5:]) + "\nIf a vector keeps failing, switch vuln class, try run_code, or conclude 'not_confirmed'.]"
        messages.append({"role": "user", "content": "TOOL RESULT:\n%s%s\n\nNext JSON object." % (result[:1500], nudge)})
    else:
        # ran out of steps without done -> force a conclusion from collected evidence
        forced = True
        force_conclude("exhaust")
    return {"episode": ep_id, "target": target, "steps": len(history), "forced_conclusion": forced, "transcript": history}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--episodes", type=int, default=200)
    ap.add_argument("--live", action="store_true", help="print tiap langkah AI real-time (warna)")
    args = ap.parse_args()

    tok = AutoTokenizer.from_pretrained(MODEL_PATH)
    model = AutoModelForCausalLM.from_pretrained(MODEL_PATH, dtype=torch.bfloat16, device_map="cuda").eval()
    print("[selfplay] model loaded. episodes=%d targets=%d" % (args.episodes, len(TARGETS)), flush=True)

    n_done = n_vuln = 0
    with open(args.out, "w", encoding="utf-8") as f:
        for ep in range(1, args.episodes + 1):
            target = TARGETS[(ep - 1) % len(TARGETS)]
            try:
                rec = run_episode(model, tok, target, ep, live=args.live)
            except Exception as e:
                rec = {"episode": ep, "target": target, "error": str(e)}
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            last = rec.get("transcript", [])
            fin = next((h["model"] for h in last if h.get("final")), None)
            verdict = (fin or {}).get("verdict", "none")
            if fin:
                n_done += 1
            if verdict == "vulnerable":
                n_vuln += 1
            if ep % 10 == 0 or ep == 1:
                print("  ep %d/%d  target=%s  concluded=%d  vulnerable=%d" % (ep, args.episodes, target.split("//")[-1][:30], n_done, n_vuln), flush=True)
    print("[selfplay] DONE. total=%d concluded=%d vulnerable=%d -> %s" % (args.episodes, n_done, n_vuln, args.out), flush=True)

if __name__ == "__main__":
    main()
