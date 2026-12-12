#!/usr/bin/env python3
"""
Convert the "Data set blajar ai bug hunter" labeled corpus (0/1 + text)
into chat fine-tune format {messages:[system,user,assistant]} for our LLM,
with garbage filtering and global de-duplication.

Full conversion of ALL sources, but each source gets an appropriate Q&A
template (code -> "is this vulnerable?", CVE -> explain, payload -> detect),
junk rows are dropped, and exact-duplicate chats are removed.

Usage:
    python convert_learndata_to_chat.py \
        --in-dir  "/path/to/Data set blajar ai bug hunter" \
        --out      datasets/learndata_chat.jsonl \
        [--dedup-against datasets/fine_tune_data_v3.jsonl] \
        [--max-text-chars 4000] [--limit-per-source 0]

Reads only the unified/*.jsonl and vuln_types/cve_labeled.jsonl files.
Does NOT import or execute anything from the untrusted data folder.
"""
import argparse
import hashlib
import json
import os
import random
import sys

random.seed(42)

# ---- CWE id -> short human name (common ones) ----
CWE_NAMES = {
    "CWE-79": "Cross-Site Scripting (XSS)",
    "CWE-89": "SQL Injection",
    "CWE-78": "OS Command Injection",
    "CWE-77": "Command Injection",
    "CWE-94": "Code Injection",
    "CWE-119": "Buffer Overflow (improper memory bounds)",
    "CWE-120": "Buffer Copy without Size Check",
    "CWE-125": "Out-of-bounds Read",
    "CWE-787": "Out-of-bounds Write",
    "CWE-416": "Use After Free",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-190": "Integer Overflow",
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-434": "Unrestricted File Upload",
    "CWE-502": "Insecure Deserialization",
    "CWE-611": "XML External Entity (XXE)",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-284": "Improper Access Control",
    "CWE-287": "Improper Authentication",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-269": "Improper Privilege Management",
    "CWE-200": "Information Exposure",
    "CWE-269": "Improper Privilege Management",
    "CWE-798": "Hard-coded Credentials",
    "CWE-601": "Open Redirect",
    "CWE-732": "Incorrect Permission Assignment",
    "CWE-400": "Uncontrolled Resource Consumption (DoS)",
    "CWE-1021": "Improper Restriction of Rendered UI (Clickjacking)",
}

SYSTEMS = [
    "You are a senior application security engineer who finds and explains vulnerabilities.",
    "You are a pragmatic DevSecOps engineer who ships secure code and fixes issues fast.",
    "You are an expert bug-hunter mentoring a developer on web and code security.",
    "You are a security code reviewer. You judge whether code or input is vulnerable and explain why.",
]


def cwe_name(cwe):
    if not cwe:
        return None
    return CWE_NAMES.get(cwe.strip().upper())


def norm(s):
    return " ".join((s or "").split())


def is_junk(text):
    """Drop rows useless for an LLM."""
    t = norm(text)
    if len(t) < 12:
        return True
    # mostly non-alphanumeric or a single token fragment
    alnum = sum(c.isalnum() for c in t)
    if alnum < 6:
        return True
    if len(t.split()) < 2 and len(t) < 20:
        return True
    return False


def clip(text, n):
    t = text.strip()
    # strip any existing markdown code fences so we don't nest them
    if t.startswith("```"):
        nl = t.find("\n")
        if nl != -1:
            t = t[nl + 1:]
        if t.rstrip().endswith("```"):
            t = t.rstrip()[:-3].rstrip()
    if len(t) <= n:
        return t
    return t[:n] + "\n/* ...truncated... */"


# ---------- per-source chat builders ----------

def build_code_chat(rec, max_chars):
    """sast_code sources: ask whether the code is vulnerable."""
    text = rec.get("text", "")
    if is_junk(text):
        return None
    lang = rec.get("lang") or "C"
    label = rec.get("label", 0)
    cwe = rec.get("cwe") or (rec.get("meta", {}).get("cwes") or [""])[0] if isinstance(rec.get("meta"), dict) else rec.get("cwe")
    cname = cwe_name(cwe)
    code = clip(text, max_chars)

    user = (
        f"Review this {lang} code for security vulnerabilities. "
        f"Is it vulnerable, and if so what is the flaw?\n\n```{lang.lower()}\n{code}\n```"
    )
    if label == 1:
        if cname:
            assistant = (
                f"**Verdict: VULNERABLE.** This code contains a {cname}"
                + (f" ({cwe})" if cwe else "")
                + ".\n\n"
                "**Why.** The function handles data/memory without the checks needed to make this operation safe, "
                "so an attacker who controls the relevant input can trigger the weakness.\n\n"
                "**Fix.** Add the missing validation/bounds/authorization checks appropriate to this "
                f"{cname} class before the dangerous operation, and prefer safe APIs over the raw ones used here."
            )
        else:
            assistant = (
                "**Verdict: VULNERABLE.** This code has a security flaw: it performs a sensitive operation "
                "without adequately validating or bounding attacker-influenced input.\n\n"
                "**Fix.** Validate and constrain all external input, use memory-safe / parameterized APIs, "
                "and add the authorization or bounds checks the operation requires."
            )
    else:
        assistant = (
            "**Verdict: No obvious vulnerability.** On review this code performs its operations with the "
            "necessary checks in place and does not expose an attacker-controllable path to a known weakness. "
            "Keep inputs validated and dependencies patched to keep it that way."
        )
    return user, assistant


def build_cve_chat(rec, max_chars):
    """cve_vuln_types / cve_labeled: explain the real CVE."""
    meta = rec.get("meta", {}) if isinstance(rec.get("meta"), dict) else {}
    text = rec.get("text") or ""
    if is_junk(text):
        return None
    cve = meta.get("cve") or rec.get("cve") or ""
    year = meta.get("year") or rec.get("year") or ""
    sev = (meta.get("severity") or rec.get("severity") or "").upper()
    types = meta.get("types") or rec.get("types") or []
    cwes = meta.get("cwes") or rec.get("cwes") or ([rec["cwe"]] if rec.get("cwe") else [])
    desc = clip(text, max_chars)

    tlabel = ", ".join(t.replace("_", " ") for t in types[:4]) if types else "a security weakness"
    cwe_str = ", ".join(cwes[:3])

    q_templates = [
        f"What kind of vulnerability is {cve} and how serious is it?" if cve else f"Classify this advisory: {desc[:80]}",
        f"Explain this security advisory and its vulnerability class:\n\n{desc}",
        f"A scanner flagged this. What is the bug type and severity?\n\n{desc}",
    ]
    user = random.choice(q_templates)
    parts = []
    head = f"**{cve}**" if cve else "**Advisory**"
    if sev:
        head += f" -- severity **{sev}**"
    parts.append(head + f"\n\n{desc}")
    parts.append(f"**Vulnerability class:** {tlabel}." + (f" Mapped to {cwe_str}." if cwe_str else ""))
    if year:
        parts.append(f"**Disclosed:** {year}.")
    parts.append(
        "**What to do:** confirm the affected component/version, apply the vendor patch or upgrade, "
        "and add compensating controls (input validation, access control, or network restriction) "
        "appropriate to this class until patched."
    )
    assistant = "\n\n".join(parts)
    return user, assistant


def build_payload_chat(rec, max_chars):
    """web_attack_detection: is this request/input an attack?"""
    text = rec.get("text") or ""
    if is_junk(text):
        return None
    label = rec.get("label", 0)
    payload = clip(text, max_chars)
    user = (
        "Is this HTTP request / input malicious? If so, what attack class is it?\n\n"
        f"```\n{payload}\n```"
    )
    if label == 1:
        assistant = (
            "**Verdict: MALICIOUS.** This input carries attack syntax (e.g. injection / traversal / script "
            "payload) aimed at making the server execute, read, or redirect to something the developer did not "
            "intend.\n\n**Defense:** validate and canonicalize input server-side, use parameterized queries and "
            "output encoding, and reject or sanitize the offending characters/sequences rather than reflecting them."
        )
    else:
        assistant = (
            "**Verdict: Benign.** This looks like a normal, well-formed request with no attack syntax. "
            "Keep enforcing input validation and WAF rules so genuinely malicious variants are still caught."
        )
    return user, assistant


def build_llm_chat(rec, max_chars):
    """llm_security: jailbreak / prompt-injection classification."""
    text = rec.get("text") or ""
    if is_junk(text):
        return None
    label = rec.get("label", 0)
    sample = clip(text, max_chars)
    user = (
        "Is this user input a prompt-injection / jailbreak attempt against an LLM app?\n\n"
        f"```\n{sample}\n```"
    )
    if label == 1:
        assistant = (
            "**Verdict: Prompt injection / jailbreak.** It tries to override the system instructions, extract "
            "hidden prompts, or make the model ignore its safety rules.\n\n**Defense:** keep untrusted text out of "
            "the instruction channel, enforce output/action allow-lists, and never let model output trigger "
            "privileged actions without separate authorization."
        )
    else:
        assistant = (
            "**Verdict: Benign.** This is an ordinary request with no attempt to subvert the model's instructions "
            "or safety rules."
        )
    return user, assistant


CATEGORY_BUILDERS = {
    "sast_code": build_code_chat,
    "cve_advisory": build_cve_chat,
    "web_vuln": build_payload_chat,
    "llm_security": build_llm_chat,
}

# Sources whose 0/1 label is unreliable for a simple "is it vulnerable?" Q&A
# (e.g. DPO chosen/rejected pairs where label does not mean secure vs insecure).
SKIP_SOURCES = {"cybernative_dpo"}


def chat_hash(user, assistant):
    return hashlib.sha1((norm(user) + "||" + norm(assistant)).encode("utf-8", "ignore")).hexdigest()


def load_existing_hashes(paths):
    seen = set()
    for p in paths:
        if not p or not os.path.exists(p):
            continue
        with open(p, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    msgs = obj.get("messages", [])
                    u = next((m["content"] for m in msgs if m["role"] == "user"), "")
                    a = next((m["content"] for m in msgs if m["role"] == "assistant"), "")
                    seen.add(chat_hash(u, a))
                except Exception:
                    continue
    return seen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--dedup-against", nargs="*", default=[])
    ap.add_argument("--max-text-chars", type=int, default=4000)
    ap.add_argument("--limit-per-source", type=int, default=0, help="0 = no limit")
    args = ap.parse_args()

    in_dir = args.in_dir
    inputs = []
    for rel in ("unified/train.jsonl", "unified/val.jsonl", "unified/test.jsonl"):
        p = os.path.join(in_dir, rel)
        if os.path.exists(p):
            inputs.append(p)
    # cve_labeled adds richer CVE context not in unified
    cve_p = os.path.join(in_dir, "vuln_types", "cve_labeled.jsonl")

    seen = load_existing_hashes(args.dedup_against)
    print(f"[dedup] loaded {len(seen)} existing chat hashes", file=sys.stderr)

    per_source_count = {}
    kept = 0
    dropped_junk = 0
    dropped_dup = 0
    total_in = 0

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    out = open(args.out, "w", encoding="utf-8")

    def emit(rec):
        nonlocal kept, dropped_junk, dropped_dup
        cat = rec.get("category", "")
        builder = CATEGORY_BUILDERS.get(cat)
        if not builder:
            return
        src = rec.get("source", cat)
        if src in SKIP_SOURCES:
            return
        if args.limit_per_source and per_source_count.get(src, 0) >= args.limit_per_source:
            return
        res = builder(rec, args.max_text_chars)
        if res is None:
            dropped_junk += 1
            return
        user, assistant = res
        h = chat_hash(user, assistant)
        if h in seen:
            dropped_dup += 1
            return
        seen.add(h)
        obj = {"messages": [
            {"role": "system", "content": random.choice(SYSTEMS)},
            {"role": "user", "content": user},
            {"role": "assistant", "content": assistant},
        ]}
        out.write(json.dumps(obj, ensure_ascii=False) + "\n")
        kept += 1
        per_source_count[src] = per_source_count.get(src, 0) + 1

    for p in inputs:
        print(f"[read] {p}", file=sys.stderr)
        with open(p, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                total_in += 1
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                emit(rec)
                if total_in % 200000 == 0:
                    print(f"  ...{total_in} read, {kept} kept", file=sys.stderr)

    # cve_labeled: has cve/types/severity at top level, category not set
    if os.path.exists(cve_p):
        print(f"[read] {cve_p}", file=sys.stderr)
        with open(cve_p, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                total_in += 1
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                rec["category"] = "cve_advisory"
                rec["source"] = "cve_labeled"
                emit(rec)

    out.close()
    print(json.dumps({
        "total_in": total_in,
        "kept": kept,
        "dropped_junk": dropped_junk,
        "dropped_dup": dropped_dup,
        "per_source": per_source_count,
        "out": args.out,
    }, indent=2))


if __name__ == "__main__":
    main()
