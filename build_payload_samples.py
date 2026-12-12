#!/usr/bin/env python3
# build_payload_samples.py
# Ubah data PAYLOAD internal yang udah ada di folder datasets/ jadi sampel
# fine-tune format chat ({"messages":[system,user,assistant]}).
# Cuma pakai stdlib: json, glob, os, re, collections, random.
# Buat riset keamanan / edukasi yang sah. Kita cuma nyusun ulang data yang
# UDAH ADA jadi format edukatif, bukan ngarang CVE/target baru.

import json
import glob
import os
import re
import collections
import random
import importlib.util

# Folder tempat semua file payload JSON-nya nangkring.
DATASETS_DIR = "datasets"
OUTPUT_PATH = os.path.join(DATASETS_DIR, "payload_samples.jsonl")

# -----------------------------------------------------------------------------
# Load modul phrasings_big dari folder datasets_aug/ secara aman.
# Pakai importlib + path absolut relatif ke file ini, jadi ga gantung ke cwd
# dan ga ketabrak modul 'phrasings_big' lain yang kebetulan ada di sys.path.
# -----------------------------------------------------------------------------
def _load_phrasings_big():
    here = os.path.dirname(os.path.abspath(__file__))
    mod_path = os.path.join(here, "datasets_aug", "phrasings_big.py")
    spec = importlib.util.spec_from_file_location("phrasings_big", mod_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


phrasings_big = _load_phrasings_big()

# Daftar file payload yang mau dibaca (basename tanpa .json).
# Yang pakai glob dihandle terpisah di collect_source_files().
EXPLICIT_FILES = [
    "all_bugs",
    "evolved_bugs",
    "github_collected_patterns",
    "manual_bug_patterns",
    "new_bugg_patterns",
    "vuln_patterns_collected",
    "auth_bypass_patterns",
    "business_logic",
    "ssti_patterns",
    "awesome_payloads",
    "new_bugs_from_otpmurah",
    "new_bugs_from_scan",
]

# Pola glob buat file yang namanya berseri.
GLOB_PATTERNS = [
    "loop_*_bugs.json",
    "new_bugs_from_*.json",
]

# -----------------------------------------------------------------------------
# Label kanonik project + mapping dari string mentah.
# -----------------------------------------------------------------------------

# Label kanonik yang kita akui. Kalau ga kena salah satu -> skip record.
CANONICAL_LABELS = {
    "xss",
    "sqli",
    "ssti",
    "command_injection",
    "ssrf",
    "idor",
    "xxe",
    "path_traversal",
    "auth_bypass",
    "open_redirect",
    "csrf_missing",
    "cors_misconfig",
    "insecure_deserialization",
    "misconfig",
    "info_leak",
    "clickjacking",
    "session_fixation",
    "rate_limit_missing",
    "file_upload",
    "sensitive_data_exposure",
    "business_logic",
    "crlf_injection",
    "parameter_pollution",
    "denial_of_service",
    "rce",
}

# Mapping persis dari string mentah (udah di-lowercase) -> label kanonik.
# Yang susah kita tangani lewat keyword matching di normalize_vuln().
EXACT_MAP = {
    "xss": "xss",
    "cross-site scripting": "xss",
    "cross site scripting": "xss",
    "reflected xss": "xss",
    "stored xss": "xss",
    "dom xss": "xss",
    "polyglot_xss": "xss",
    "polymorphic_xss": "xss",
    "xss_waf_bypass": "xss",
    "sqli": "sqli",
    "sql injection": "sqli",
    "sql_injection": "sqli",
    "blind_sqli_time": "sqli",
    "blind_sqli_mssql": "sqli",
    "blind_sqli_heavy": "sqli",
    "sqli_waf_bypass": "sqli",
    "genetic_sqli": "sqli",
    "polymorphic_sqli": "sqli",
    "ssti": "ssti",
    "server-side template injection": "ssti",
    "server side template injection": "ssti",
    "template injection": "ssti",
    "cmd": "command_injection",
    "command injection": "command_injection",
    "command_injection": "command_injection",
    "os command injection": "command_injection",
    "rce": "command_injection",
    "remote code execution": "command_injection",
    "reverse_shell": "command_injection",
    "code injection": "command_injection",
    "ssrf": "ssrf",
    "server-side request forgery": "ssrf",
    "server side request forgery": "ssrf",
    "idor": "idor",
    "insecure direct object reference": "idor",
    "xxe": "xxe",
    "xml external entity": "xxe",
    "path_traversal": "path_traversal",
    "path traversal": "path_traversal",
    "directory traversal": "path_traversal",
    "lfi": "path_traversal",
    "local file inclusion": "path_traversal",
    "path bypass": "path_traversal",
    "auth_bypass": "auth_bypass",
    "authentication bypass": "auth_bypass",
    "auth bypass": "auth_bypass",
    "jwt bypass": "auth_bypass",
    "auth header bypass": "auth_bypass",
    "ip bypass headers": "auth_bypass",
    "2fa bypass": "auth_bypass",
    "password reset bypass": "auth_bypass",
    "oauth bypass": "auth_bypass",
    "captcha bypass": "auth_bypass",
    "default credentials": "auth_bypass",
    "method bypass": "auth_bypass",
    "rate limit bypass": "rate_limit_missing",
    "rate_limit_missing": "rate_limit_missing",
    "open_redirect": "open_redirect",
    "open redirect": "open_redirect",
    "csrf": "csrf_missing",
    "csrf_missing": "csrf_missing",
    "cross-site request forgery": "csrf_missing",
    "cors": "cors_misconfig",
    "cors_misconfig": "cors_misconfig",
    "cors misconfiguration": "cors_misconfig",
    "deserialization": "insecure_deserialization",
    "insecure deserialization": "insecure_deserialization",
    "insecure_deserialization": "insecure_deserialization",
    "misconfig": "misconfig",
    "misconfiguration": "misconfig",
    "security misconfiguration": "misconfig",
    "info_leak": "info_leak",
    "information disclosure": "info_leak",
    "information leak": "info_leak",
    "clickjacking": "clickjacking",
    "session_fixation": "session_fixation",
    "session fixation": "session_fixation",
    "cookie manipulation": "session_fixation",
    "file_upload": "file_upload",
    "file upload": "file_upload",
    "unrestricted file upload": "file_upload",
    "sensitive_data_exposure": "sensitive_data_exposure",
    "sensitive data exposure": "sensitive_data_exposure",
    "crlf_injection": "crlf_injection",
    "crlf injection": "crlf_injection",
    "parameter pollution": "parameter_pollution",
    "http parameter pollution": "parameter_pollution",
    "dos": "denial_of_service",
    "denial of service": "denial_of_service",
}

# Keyword matching (substring) buat label yang berbunga-bunga teksnya,
# mis. "Price Manipulation - Negative Quantity" -> business_logic.
# Dicek terurut, yang pertama kena menang.
KEYWORD_RULES = [
    ("cross-site scripting", "xss"),
    ("xss", "xss"),
    ("sql injection", "sqli"),
    ("sqli", "sqli"),
    ("template injection", "ssti"),
    ("ssti", "ssti"),
    ("command inject", "command_injection"),
    ("remote code", "command_injection"),
    ("reverse shell", "command_injection"),
    ("rce", "command_injection"),
    ("request forgery", "ssrf"),
    ("ssrf", "ssrf"),
    ("idor", "idor"),
    ("object reference", "idor"),
    ("xml external", "xxe"),
    ("xxe", "xxe"),
    ("path traversal", "path_traversal"),
    ("directory traversal", "path_traversal"),
    ("file inclusion", "path_traversal"),
    ("deserial", "insecure_deserialization"),
    ("clickjack", "clickjacking"),
    ("session fixation", "session_fixation"),
    ("cors", "cors_misconfig"),
    ("open redirect", "open_redirect"),
    ("crlf", "crlf_injection"),
    ("parameter pollution", "parameter_pollution"),
    ("file upload", "file_upload"),
    ("rate limit", "rate_limit_missing"),
    ("csrf", "csrf_missing"),
    ("sensitive data", "sensitive_data_exposure"),
    ("information disclosure", "info_leak"),
    ("info leak", "info_leak"),
    ("denial of service", "denial_of_service"),
    # Kategori business logic: harga, race condition, step bypass, dsb.
    ("price manipulation", "business_logic"),
    ("race condition", "business_logic"),
    ("step bypass", "business_logic"),
    ("business logic", "business_logic"),
    ("double spend", "business_logic"),
    ("coupon", "business_logic"),
    ("discount", "business_logic"),
    # Auth-related umum.
    ("auth", "auth_bypass"),
    ("jwt", "auth_bypass"),
    ("oauth", "auth_bypass"),
    ("credential", "auth_bypass"),
    ("bypass", "auth_bypass"),
    ("misconfig", "misconfig"),
]

# Nilai mentah yang jelas BUKAN kelas vuln -> buang.
NON_VULN_VALUES = {"", "payload", "anomaly", "other", "chain", "unknown", "none"}


def normalize_vuln(raw):
    """Ubah string kelas vuln mentah jadi label kanonik, atau None kalau ga kenal."""
    if not raw:
        return None
    key = str(raw).lower().strip()
    if key in NON_VULN_VALUES:
        return None
    # Combo (mis. sqli_xss_combo) -> ambil bagian pertama yang kita kenal.
    if "_combo" in key or "_chain" in key:
        for part in re.split(r"[_\s]+", key):
            if part in EXACT_MAP:
                return EXACT_MAP[part]
    if key in EXACT_MAP:
        return EXACT_MAP[key]
    for needle, label in KEYWORD_RULES:
        if needle in key:
            return label
    return None


# Nama kelas yang enak dibaca di teks (buat ngisi {vuln} di pertanyaan/jawaban).
PRETTY_NAMES = {
    "xss": "Cross-Site Scripting (XSS)",
    "sqli": "SQL Injection",
    "ssti": "Server-Side Template Injection (SSTI)",
    "command_injection": "Command Injection / RCE",
    "ssrf": "Server-Side Request Forgery (SSRF)",
    "idor": "Insecure Direct Object Reference (IDOR)",
    "xxe": "XML External Entity (XXE)",
    "path_traversal": "Path Traversal",
    "auth_bypass": "Authentication Bypass",
    "open_redirect": "Open Redirect",
    "csrf_missing": "Cross-Site Request Forgery (CSRF)",
    "cors_misconfig": "CORS Misconfiguration",
    "insecure_deserialization": "Insecure Deserialization",
    "misconfig": "Security Misconfiguration",
    "info_leak": "Information Disclosure",
    "clickjacking": "Clickjacking",
    "session_fixation": "Session Fixation",
    "rate_limit_missing": "Missing Rate Limiting",
    "file_upload": "Unrestricted File Upload",
    "sensitive_data_exposure": "Sensitive Data Exposure",
    "business_logic": "Business Logic Flaw",
    "crlf_injection": "CRLF Injection",
    "parameter_pollution": "HTTP Parameter Pollution",
    "denial_of_service": "Denial of Service",
    "rce": "Remote Code Execution",
}


def pretty(label):
    return PRETTY_NAMES.get(label, label.replace("_", " ").title())


# Tebakan severity per kelas (buat ngisi {severity} di template user yang butuh).
# Ga harus presisi; yang penting selalu ada nilai valid biar render ga error.
SEVERITY_MAP = {
    "xss": "HIGH",
    "sqli": "CRITICAL",
    "ssti": "CRITICAL",
    "command_injection": "CRITICAL",
    "rce": "CRITICAL",
    "ssrf": "HIGH",
    "idor": "HIGH",
    "xxe": "HIGH",
    "path_traversal": "HIGH",
    "auth_bypass": "CRITICAL",
    "open_redirect": "MEDIUM",
    "csrf_missing": "HIGH",
    "cors_misconfig": "HIGH",
    "insecure_deserialization": "CRITICAL",
    "misconfig": "MEDIUM",
    "info_leak": "MEDIUM",
    "clickjacking": "MEDIUM",
    "session_fixation": "MEDIUM",
    "rate_limit_missing": "MEDIUM",
    "file_upload": "HIGH",
    "sensitive_data_exposure": "HIGH",
    "business_logic": "HIGH",
    "crlf_injection": "MEDIUM",
    "parameter_pollution": "MEDIUM",
    "denial_of_service": "MEDIUM",
}


def severity_for(label):
    return SEVERITY_MAP.get(label, "HIGH")


# Variasi nilai severity per sampel (biar template yang pakai {severity} ga selalu
# sama). Tetap masuk akal: ambil severity dasar kelas + beberapa fraseologi.
SEVERITY_PHRASINGS = {
    "CRITICAL": ["CRITICAL", "Critical", "critical / P1", "Critical (CVSS 9+)", "a critical"],
    "HIGH": ["HIGH", "High", "high / P2", "High (CVSS 7-8)", "a high-severity"],
    "MEDIUM": ["MEDIUM", "Medium", "medium / P3", "Medium (CVSS 4-6)", "a medium-severity"],
    "LOW": ["LOW", "Low", "low / P4", "Low (CVSS <4)", "a low-severity"],
}

# Potongan konteks engagement yang natural buat disisipin ke prompt user.
# Ini nambah ragam KALIMAT user tanpa ngubah maksud pertanyaannya. Entri ""
# berarti ga nyisipin apa-apa (biar sebagian prompt tetap polos).
USER_CONTEXTS = [
    "",
    "",
    "",
    "During an authorized web app pentest, ",
    "On a recent bug bounty engagement, ",
    "While reviewing an e-commerce checkout flow, ",
    "In our staging environment, ",
    "For a client assessment I'm running, ",
    "While hardening a legacy PHP app, ",
    "On a single-page React frontend, ",
    "Looking at a REST API we own, ",
    "For a security training module I'm building, ",
    "During a code review this week, ",
    "On an internal admin dashboard, ",
    "While threat-modeling a payments service, ",
    "In a CTF-style lab I set up, ",
    "For an upcoming audit, ",
    "While triaging a scanner report, ",
]


# -----------------------------------------------------------------------------
# Variasi persona system + template pertanyaan user.
# -----------------------------------------------------------------------------
# CATATAN: SYSTEM_PROMPTS & USER_TEMPLATES internal yang dulu cuma sedikit (6 + 8)
# udah DIGANTI pakai datasets_aug/phrasings_big.py (22 persona x 81 template).
# Lihat build_sample(): system = phrasings_big.pick_system(rng),
# user = phrasings_big.render_user(pick_user_template(rng), name, severity).
# Jadi dua list gede itu ga ditaruh lagi di sini.

# Kalimat penutup catatan uji yang sah (biar ga monoton).
SAFE_NOTES = [
    "Only run this against systems you are explicitly authorized to test.",
    "Use this strictly within a lab or an in-scope bug bounty / pentest engagement.",
    "Make sure you have written permission before testing this on any live target.",
    "Keep this inside a consented testing environment - unauthorized use is illegal.",
    "Test responsibly: authorized scope only, and document your findings for the owner.",
]

# Kalimat pembuka penjelasan (variasi).
EXPLAIN_LEADS = [
    "Here's a {vuln} payload you can use:",
    "A common {vuln} payload is:",
    "For {vuln}, try this payload:",
    "This is a representative {vuln} payload:",
    "One working {vuln} payload looks like this:",
]


def clamp(text, limit=400):
    """Potong teks yang kepanjangan biar sampel ga bengkak, ambil kalimat utuh."""
    text = text.strip()
    if len(text) <= limit:
        return text
    cut = text[:limit]
    # Coba potong di akhir kalimat terakhir.
    for sep in (". ", "; ", ", "):
        idx = cut.rfind(sep)
        if idx > 60:
            return cut[: idx + 1].strip()
    return cut.strip()


# -----------------------------------------------------------------------------
# Baca & normalisasi record.
# -----------------------------------------------------------------------------


def collect_source_files():
    """Kumpulin path semua file payload yang beneran ada (skip yang ga ada)."""
    found = []
    seen = set()
    for name in EXPLICIT_FILES:
        path = os.path.join(DATASETS_DIR, name + ".json")
        if os.path.isfile(path) and path not in seen:
            found.append(path)
            seen.add(path)
    for pat in GLOB_PATTERNS:
        for path in sorted(glob.glob(os.path.join(DATASETS_DIR, pat))):
            if path not in seen:
                found.append(path)
                seen.add(path)
    return found


def extract_record(rec):
    """Ambil (payload, vuln_mentah, description) dari satu record dict."""
    if not isinstance(rec, dict):
        return None
    payload = rec.get("payload") or rec.get("example_payload") or ""
    vuln_raw = rec.get("vuln") or rec.get("vulnerability") or rec.get("type") or ""
    desc = rec.get("description") or rec.get("source") or ""
    return str(payload), str(vuln_raw), str(desc)


# Payload yang jelas bukan payload beneran (kebawa dari parsing markdown/tabel).
def looks_like_payload(payload):
    p = payload.strip()
    if len(p) < 3:
        return False
    low = p.lower()
    # Buang baris tabel markdown / header dokumen / kalimat deskripsi panjang
    # tanpa karakter teknikal sama sekali.
    junk_markers = [
        "vulnerability name",
        "http/1.1 200 ok",
        "title:",
        "probably the most modern",
        "owasp juice shop",
    ]
    if any(m in low for m in junk_markers):
        return False
    return True


def read_all_records(files):
    """Baca semua file, keluarin list of (payload, label, desc). Hitung mentah."""
    raw_total = 0
    records = []
    for path in files:
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(data, list):
            continue
        for rec in data:
            raw_total += 1
            got = extract_record(rec)
            if got is None:
                continue
            payload, vuln_raw, desc = got
            if not looks_like_payload(payload):
                continue
            label = normalize_vuln(vuln_raw)
            if label is None:
                continue
            records.append((payload.strip(), label, desc.strip()))
    return raw_total, records


def dedup_payloads(records):
    """Buang payload duplikat persis; pertahankan record pertama per payload."""
    seen = set()
    unique = []
    for payload, label, desc in records:
        if payload in seen:
            continue
        seen.add(payload)
        unique.append((payload, label, desc))
    return unique


# -----------------------------------------------------------------------------
# Bikin sampel chat.
# -----------------------------------------------------------------------------


def build_assistant(rng, payload, label, desc):
    """Rakit jawaban assistant dengan beberapa gaya pembungkus yang dipilih acak.

    Semua gaya TETAP: payload asli dalam backtick + penjelasan cara kerjanya +
    disclaimer authorized-testing-only. Yang divariasikan cuma CARA menyajikan
    (struktur/urutan/kata pembuka), bukan payload-nya. Payload ga diubah/dikarang.
    """
    name = pretty(label)

    # Penjelasan inti per kelas (ringkas, generik, edukatif).
    how = {
        "xss": "It injects script into a context the browser executes, so attacker "
        "JavaScript runs in the victim's session and can steal cookies or act as them.",
        "sqli": "It breaks out of the intended SQL query so the database executes "
        "attacker-controlled logic, which can dump or modify data.",
        "ssti": "It is evaluated by the server-side template engine, so expressions "
        "run on the server and can lead to data leakage or remote code execution.",
        "command_injection": "It escapes the intended command context so the OS runs "
        "attacker-supplied commands on the host.",
        "ssrf": "It makes the server issue requests to an attacker-chosen destination, "
        "reaching internal services or cloud metadata the client cannot hit directly.",
        "idor": "It swaps an object identifier to access another user's resource when "
        "the app fails to check ownership.",
        "xxe": "It defines an external entity the XML parser resolves, letting an "
        "attacker read local files or reach internal hosts.",
        "path_traversal": "It uses directory traversal sequences to step outside the "
        "intended folder and read arbitrary files.",
        "auth_bypass": "It tampers with the auth check - a token, header, or role value "
        "- to gain access without valid credentials.",
        "open_redirect": "It abuses an unvalidated redirect parameter to send users to "
        "an attacker-controlled site, useful for phishing.",
        "csrf_missing": "It forges a state-changing request that the victim's browser "
        "sends automatically because no anti-CSRF token is enforced.",
        "cors_misconfig": "It abuses a permissive CORS policy so an attacker origin can "
        "read authenticated responses cross-site.",
        "insecure_deserialization": "It feeds a crafted serialized object the app "
        "deserializes, which can trigger code execution or object injection.",
        "misconfig": "It targets a configuration weakness (missing header, default "
        "setting) that widens the attack surface.",
        "info_leak": "It surfaces sensitive information the app exposes unintentionally, "
        "aiding further attacks.",
        "clickjacking": "It frames the target page so the victim's clicks are hijacked "
        "onto hidden controls.",
        "session_fixation": "It forces or reuses a known session identifier so the "
        "attacker can ride the victim's authenticated session.",
        "rate_limit_missing": "It repeats the request rapidly because no throttling is "
        "enforced, enabling brute force or abuse.",
        "file_upload": "It uploads a disallowed file type to get code execution or "
        "stored content the server mishandles.",
        "sensitive_data_exposure": "It accesses data that should be protected, revealing "
        "secrets or PII to an attacker.",
        "business_logic": "It abuses the application's workflow or trust in client data "
        "to gain value the logic never intended to grant.",
        "crlf_injection": "It injects carriage-return/line-feed sequences to split "
        "headers or responses, enabling header injection.",
        "parameter_pollution": "It supplies duplicate parameters so the app parses them "
        "inconsistently, bypassing validation.",
        "denial_of_service": "It sends input that exhausts server resources, degrading "
        "or stopping the service.",
        "rce": "It achieves execution of attacker-controlled code on the target host.",
    }
    explanation = how.get(label, "This payload exercises the " + name + " bug class.")

    # Mitigasi ringkas per kelas (dipakai di gaya "explain + fix"). Generik aja.
    mitigation = {
        "xss": "contextual output encoding plus a strict Content-Security-Policy",
        "sqli": "parameterized queries / prepared statements, never string concatenation",
        "ssti": "never pass user input into a template string; use logic-less templates",
        "command_injection": "avoid shelling out; use safe APIs and strict allow-lists",
        "ssrf": "allow-list outbound hosts and block internal/metadata ranges",
        "idor": "enforce per-object authorization checks on every access",
        "xxe": "disable external entities and DTD processing in the XML parser",
        "path_traversal": "canonicalize paths and confine access to a safe base directory",
        "auth_bypass": "validate auth server-side and never trust client-controlled roles",
        "open_redirect": "only redirect to an allow-list of known-safe destinations",
        "csrf_missing": "require anti-CSRF tokens and SameSite cookies on state changes",
        "cors_misconfig": "reflect only trusted origins; never pair wildcard with credentials",
        "insecure_deserialization": "avoid native deserialization of untrusted data",
        "misconfig": "harden defaults and add the missing security headers",
        "info_leak": "strip sensitive data from responses and error messages",
        "clickjacking": "send X-Frame-Options / frame-ancestors to block framing",
        "session_fixation": "rotate the session ID on login and bind it to the user",
        "rate_limit_missing": "add throttling and lockouts on sensitive endpoints",
        "file_upload": "validate type/content server-side and store outside the webroot",
        "sensitive_data_exposure": "encrypt at rest/in transit and gate access tightly",
        "business_logic": "revalidate critical values server-side, never trust the client",
        "crlf_injection": "strip CR/LF from any value placed into headers",
        "parameter_pollution": "normalize duplicate parameters consistently before use",
        "denial_of_service": "cap input size, add timeouts, and rate-limit expensive ops",
        "rce": "eliminate the injection sink and run with least privilege",
    }
    fix = mitigation.get(label, "apply input validation and least-privilege defaults")

    safe = rng.choice(SAFE_NOTES)

    # Konteks tambahan dari description kalau ada & informatif.
    ctx = None
    if desc and len(desc) > 15 and not desc.lower().endswith(".json"):
        ctx = "Context: " + clamp(desc, 300)

    # Pilih 1 dari beberapa gaya pembungkus secara acak.
    style = rng.randint(0, 3)

    if style == 0:
        # Gaya langsung: "Here's a payload: ... It works by ..."
        lead = rng.choice(EXPLAIN_LEADS).format(vuln=name)
        parts = [lead, "", "```", payload, "```", "", "It works like this: " + explanation]
        if ctx:
            parts.append(ctx)
        parts.append(safe)
    elif style == 1:
        # Gaya langkah / step-by-step.
        parts = [
            "Let's walk through a {} example.".format(name),
            "",
            "1. Use this payload:",
            "```",
            payload,
            "```",
            "2. What it does: " + explanation,
        ]
        if ctx:
            parts.append("3. " + ctx)
        parts.append(safe)
    elif style == 2:
        # Gaya penjelasan + mitigasi.
        parts = [
            "This is a representative {} payload:".format(name),
            "",
            "```",
            payload,
            "```",
            "",
            "Why it works: " + explanation,
            "How to fix it: " + fix + ".",
        ]
        if ctx:
            parts.append(ctx)
        parts.append(safe)
    else:
        # Gaya ringkas berlabel: Payload / Mechanism / Note.
        parts = ["Payload:", "```", payload, "```", "", "Mechanism: " + explanation]
        if ctx:
            parts.append(ctx)
        parts.append("Note: " + safe)

    return "\n".join(parts).strip()


def build_sample(rng, payload, label, desc):
    name = pretty(label)
    # Severity per sampel: ambil base kelas, variasikan fraseologinya.
    base_sev = severity_for(label)
    severity = rng.choice(SEVERITY_PHRASINGS.get(base_sev, [base_sev]))

    system = phrasings_big.pick_system(rng)
    user = phrasings_big.render_user(
        phrasings_big.pick_user_template(rng), name, severity
    )

    # Sisipin konteks engagement (kadang kosong). Kalau ada, huruf pertama
    # template di-lowercase biar nyambung jadi satu kalimat yang enak dibaca.
    ctx = rng.choice(USER_CONTEXTS)
    if ctx:
        user = ctx + user[0].lower() + user[1:]

    assistant = build_assistant(rng, payload, label, desc)
    return {
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
            {"role": "assistant", "content": assistant},
        ]
    }


# -----------------------------------------------------------------------------
# Main.
# -----------------------------------------------------------------------------


def main():
    rng = random.Random(42)

    files = collect_source_files()
    print("Source files read: {}".format(len(files)))

    raw_total, records = read_all_records(files)
    unique = dedup_payloads(records)

    # Distribusi per kelas (dari payload unik).
    dist = collections.Counter(label for _, label, _ in unique)

    samples = [build_sample(rng, p, l, d) for p, l, d in unique]

    with open(OUTPUT_PATH, "w", encoding="utf-8") as fh:
        for s in samples:
            fh.write(json.dumps(s, ensure_ascii=False) + "\n")

    print("Raw records read      : {}".format(raw_total))
    print("Unique payloads kept  : {}".format(len(unique)))
    print("Samples written       : {}".format(len(samples)))
    print("Output file           : {}".format(OUTPUT_PATH))
    print("\nClass distribution:")
    for label, n in dist.most_common():
        print("  {:<26} {}".format(label, n))

    # -------------------------------------------------------------------------
    # Audit ragam: hitung % user prompt unik, % assistant unik, % duplikat
    # triplet exact. Target: user unik NAIK signifikan (>40%), dup triplet ~0%.
    # -------------------------------------------------------------------------
    users = [s["messages"][1]["content"] for s in samples]
    assts = [s["messages"][2]["content"] for s in samples]
    triplets = [
        (s["messages"][0]["content"], s["messages"][1]["content"], s["messages"][2]["content"])
        for s in samples
    ]
    total = len(samples)
    if total:
        user_uniq = 100.0 * len(set(users)) / total
        asst_uniq = 100.0 * len(set(assts)) / total
        trip_uniq = len(set(triplets))
        dup_pct = 100.0 * (total - trip_uniq) / total
        print("\nDiversity audit:")
        print("  Total samples         : {}".format(total))
        print("  Unique user prompts   : {:.2f}%".format(user_uniq))
        print("  Unique assistant msgs : {:.2f}%".format(asst_uniq))
        print("  Exact-triplet dupes   : {:.2f}%".format(dup_pct))


if __name__ == "__main__":
    main()
