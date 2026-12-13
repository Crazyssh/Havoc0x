#!/usr/bin/env python3
"""
Regenerate the WEAK answers in our reasoning dataset using the fine-tuned
model on the B200, so they become case-specific reasoning instead of template.

Targets ONLY:
  - "code reasoning" items (Find the vulnerability in this C code ...)
  - reasoning-chain items (Walk me through ...)
Leaves transfer + checklist untouched (already good).

Each regenerated answer is VALIDATED:
  - non-empty, not a copy of the prompt, reasonable length
  - contains structure (step / verdict / because-style reasoning)
If validation fails, the ORIGINAL answer is kept (safe fallback).

Usage (on B200, inside the venv):
  python regen_reasoning.py \
    --model ~/llama_ft/merged \
    --in   weak_items.jsonl \
    --out  regen_items.jsonl \
    --batch 16 --max-new 320

weak_items.jsonl is produced locally by split_weak_items.py and scp'd up.
Input line schema: {"idx":N,"system":..,"user":..,"orig_assistant":..}
Output line schema: {"idx":N,"assistant":<final>,"regenerated":bool}
"""
import argparse, json, re, sys

# --- Anti-hallucination post-filter (#3) --------------------------------------
# The fine-tuned model reliably emits an "advisory card" header with CVE / GHSA /
# CVSS values, and fabricates them when the input gives none. We strip any such
# identifier that does NOT appear in the input (user prompt or original answer),
# then drop header lines left empty. CWE-xxxx is left untouched (it is a correct,
# useful class label). Package/version are left alone (too fragile via regex).
RE_CVE  = re.compile(r"CVE-\d{4}-(?:\d{3,}|X+)", re.I)
RE_GHSA = re.compile(r"GHSA-\w{4}-\w{4}-\w{4}", re.I)
RE_CVSS = re.compile(r"CVSS:3\.\d/[A-Z:/.]+|CVSS:?\s*\d\.\d", re.I)
# a bare CVSS score line like "**CVSS:** 7.5" once its vector is gone
RE_CVSS_SCORE = re.compile(r"\b\d\.\d\b")
# header lines that become meaningless once their identifiers are gone, e.g.
# "**Advisory:**", "- **CVSS:** 7.5", "**CVE:** /", "GHSA:" etc.
RE_EMPTY_HDR = re.compile(
    r"^\s*(?:[-*]\s*)?\*{0,2}\s*(?:Advisory|CVSS|CVE|GHSA)\s*\*{0,2}\s*:?\s*\*{0,2}"
    r"\s*[/\s.\-`()\d.]*$",
    re.I)

def collect_allowed_ids(*texts):
    allowed = set()
    for t in texts:
        if not t: continue
        for pat in (RE_CVE, RE_GHSA):
            for m in pat.findall(t):
                allowed.add(m.upper())
    return allowed

def scrub_identifiers(ans, allowed):
    """Remove CVE/GHSA/CVSS tokens not present in `allowed`; drop emptied header
    lines. CVSS is always considered fabricated unless its literal string is in
    the input (we don't reconstruct it), so we only keep CVSS strings found in
    the input verbatim."""
    def repl_id(m):
        return m.group(0) if m.group(0).upper() in allowed else ""
    out_lines = []
    for line in ans.split("\n"):
        new = RE_CVE.sub(repl_id, line)
        new = RE_GHSA.sub(repl_id, new)
        # CVSS: keep only if the exact string appears in an allowed/input context
        new = RE_CVSS.sub(lambda m: m.group(0) if m.group(0) in _INPUT_BLOB else "", new)
        # tidy leftover separators like "  / " or "( `` )"
        new = re.sub(r"\(\s*`?\s*`?\s*\)", "", new)
        new = re.sub(r"\s*/\s*/\s*", " / ", new)
        new = re.sub(r"(^|[^\w])/\s*(?=$|[^\w])", r"\1", new)
        new = re.sub(r"[ \t]{2,}", " ", new).rstrip()
        # if the line was purely an advisory/cvss header now emptied, drop it
        if RE_EMPTY_HDR.match(new):
            continue
        out_lines.append(new)
    # collapse 3+ blank lines
    cleaned = "\n".join(out_lines)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned

_INPUT_BLOB = ""  # set per-item before scrubbing (holds user+orig for CVSS check)

# Heading that opens an "affected packages/products/platforms" block (loose match).
RE_AFFECTED_HDR = re.compile(r"^\s*#{1,6}\s*affected\b.*$", re.I)
# Any markdown heading (used to detect where the affected block ends).
RE_ANY_HDR = re.compile(r"^\s*#{1,6}\s+\S")
# Backtick-quoted package token inside the block, e.g. `intel-ssd-firmware`.
RE_PKG_TOKEN = re.compile(r"`([^`]+)`")
PKG_PLACEHOLDER = "(specific affected package/version not provided in the advisory)"

# Remediation-line version scrub: only on lines that talk about upgrading/fixing,
# replace a fabricated version number with a generic phrase. Guarded so it never
# touches CWE-xxx / CVE-xxxx / CVSS numbers (those are not preceded by a dot-version
# shape and are excluded by the keyword gate + negative lookbehind).
RE_REMEDIATION_LINE = re.compile(r"remediat|upgrad|fixed release|fixed version|patched (?:in|version|release)", re.I)
RE_VERSION = re.compile(r"(?<![\w.-])\d+\.\d+(?:\.\d+){0,3}(?:\([^)]*\))?")
VERSION_PHRASE = "the latest patched version"

def scrub_remediation_versions(ans):
    """On remediation/upgrade lines, replace specific version numbers NOT present in
    the input with a generic phrase. Lines without remediation keywords are left as
    is, so CWE/CVE/CVSS and version ranges inside kept 'Affected' blocks are safe."""
    out = []
    for line in ans.split("\n"):
        if RE_REMEDIATION_LINE.search(line):
            def repl(m):
                return m.group(0) if m.group(0) in _INPUT_BLOB else VERSION_PHRASE
            line = RE_VERSION.sub(repl, line)
            # collapse "the latest patched version. the latest patched version" dups
            line = re.sub(r"(" + re.escape(VERSION_PHRASE) + r")(\W+\1)+", r"\1", line)
        out.append(line)
    return "\n".join(out)

def scrub_packages(ans):
    """Option (c): if an 'Affected packages' block names any package NOT present in
    the input, replace the whole block body with a generic honest placeholder.
    Packages that DO appear in the input verbatim are kept. Blocks absent -> noop.
    CWE/reasoning/other headings are untouched."""
    lines = ans.split("\n")
    out = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        if RE_AFFECTED_HDR.match(line):
            # collect block body until next heading or blank-then-heading
            out.append(line)  # keep the heading
            j = i + 1
            body = []
            while j < n and not RE_ANY_HDR.match(lines[j]):
                body.append(lines[j]); j += 1
            body_text = "\n".join(body)
            pkgs = RE_PKG_TOKEN.findall(body_text)
            fabricated = [p for p in pkgs if p.lower() not in _INPUT_BLOB.lower()]
            if pkgs and fabricated:
                # strip leading blank lines, insert placeholder, keep trailing blank
                out.append(PKG_PLACEHOLDER)
                out.append("")
            else:
                out.extend(body)  # all packages legit (or none) -> keep as-is
            i = j
            continue
        out.append(line)
        i += 1
    cleaned = re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()
    return cleaned

def looks_valid(user, text, orig):
    if not text: return False
    t = text.strip()
    if len(t) < 120: return False
    # reject degenerate runs: same char repeated 50+ times (e.g. "0000...", "aaaa...")
    if re.search(r"(.)\1{49,}", t): return False
    # reject degenerate repetition: one trigram dominating the text (>30% of chars)
    if len(t) > 150:
        tris = [t[i:i+3] for i in range(0, len(t) - 2, 3)]
        if tris:
            from collections import Counter
            top, cnt = Counter(tris).most_common(1)[0]
            if cnt * 3 / len(t) > 0.30: return False
    # mostly digits = garbage (e.g. numeric dump)
    digits = sum(c.isdigit() for c in t)
    if digits / len(t) > 0.6: return False
    # must not just echo the question
    if t[:80].lower() in user.lower(): return False
    # degenerate repetition guard (word level)
    words = t.split()
    if len(words) > 30:
        uniq = len(set(words)) / len(words)
        if uniq < 0.20: return False
    # should look like a real security answer: reasoning keyword OR markdown structure
    low = t.lower()
    has_kw = any(k in low for k in (
        "step", "because", "root cause", "verdict", "attacker", "fix", "sink", "input",
        "cwe", "cvss", "severity", "exploit", "payload", "vuln", "advisory", "mitigat",
        "injection", "bypass", "remediat"))
    has_md = ("##" in t) or ("**" in t)
    return (len(t) >= 200 and has_md) or has_kw

# Anti-hallucination guard prepended to every system prompt: reasoning over
# invented identifiers. Do NOT fabricate CVE/GHSA/CVSS/package names/versions.
ANTI_HALLUCINATION = (
    "Explain the vulnerability CLASS, its mechanism, the relevant CWE, and how to "
    "verify and fix it, based ONLY on the description given. Do NOT invent CVE numbers, "
    "GHSA IDs, CVSS scores, or package/version names that are not present in the input. "
    "If you do not know a specific identifier, do not mention it at all. "
    "Focus on the reasoning pattern, not on numbers."
)

def build_prompt(tok, system, user):
    sys_content = (system.strip() + "\n\n" + ANTI_HALLUCINATION) if system else ANTI_HALLUCINATION
    msgs = [{"role": "system", "content": sys_content},
            {"role": "user", "content": user}]
    return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--max-new", type=int, default=320)
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    print(f"[load] {args.model}", file=sys.stderr)
    tok = AutoTokenizer.from_pretrained(args.model)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.padding_side = "left"
    model = AutoModelForCausalLM.from_pretrained(
        args.model, torch_dtype=torch.bfloat16, device_map="cuda")
    model.eval()

    items = []
    with open(args.inp, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            items.append(json.loads(line))
            if args.limit and len(items) >= args.limit: break
    print(f"[data] {len(items)} weak items", file=sys.stderr)

    out = open(args.out, "w", encoding="utf-8")
    regen_ok = 0; fallback = 0
    for i in range(0, len(items), args.batch):
        batch = items[i:i + args.batch]
        prompts = [build_prompt(tok, it["system"], it["user"]) for it in batch]
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True,
                  max_length=2048).to("cuda")
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=args.max_new,
                                 do_sample=True, temperature=0.3, top_p=0.85,
                                 pad_token_id=tok.pad_token_id)
        for j, it in enumerate(batch):
            full = tok.decode(gen[j][enc["input_ids"].shape[1]:], skip_special_tokens=True)
            ans = full.strip()
            # strip control chars that can confuse line-based JSONL parsers
            # (keep normal \n and \t; json.dumps escapes those correctly)
            NL = chr(10)
            ans = ans.replace(chr(13), "").replace(chr(8232), NL).replace(chr(8233), NL)
            ans = "".join(ch for ch in ans if ch >= " " or ch in (chr(10)+chr(9)))
            # --- anti-hallucination post-filter (#3) ---
            global _INPUT_BLOB
            _INPUT_BLOB = (it.get("user", "") or "") + "\n" + (it.get("orig_assistant", "") or "")
            allowed = collect_allowed_ids(it.get("user", ""), it.get("orig_assistant", ""))
            ans = scrub_identifiers(ans, allowed)
            ans = scrub_packages(ans)
            ans = scrub_remediation_versions(ans)
            if looks_valid(it["user"], ans, it["orig_assistant"]):
                out.write(json.dumps({"idx": it["idx"], "assistant": ans,
                                      "regenerated": True}, ensure_ascii=False) + "\n")
                regen_ok += 1
            else:
                out.write(json.dumps({"idx": it["idx"], "assistant": it["orig_assistant"],
                                      "regenerated": False}, ensure_ascii=False) + "\n")
                fallback += 1
        if (i // args.batch) % 20 == 0:
            print(f"  {i+len(batch)}/{len(items)}  regen={regen_ok} fallback={fallback}",
                  file=sys.stderr)
        out.flush()
    out.close()
    print(json.dumps({"total": len(items), "regenerated": regen_ok,
                      "fallback_original": fallback}, indent=2))

if __name__ == "__main__":
    main()
