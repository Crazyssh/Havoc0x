# -*- coding: utf-8 -*-
"""code_scan.py — SCAN KODE STATIS (source code) dgn bukti EKSEKUSI NYATA.

Beda dari scan_agentic.py (scan web hidup) & dari LLMBugScanner/GPTLens (LLM nilai LLM):
  - LLMBugScanner: Auditor-LLM cari bug, Critic-LLM nilai -> bisa HALUSINASI (LLM nilai LLM).
  - code_scan (INI): LLM nunjuk fungsi rentan + payload, lalu HARNESS JALANIN PoC beneran di
    container terisolasi (poc_sandbox) -> artefak NYATA (uid=, /etc/passwd). Verdict 'vulnerable'
    HANYA sah kalau PoC ngehasilin artefak. Teks "ini rentan" dari LLM = DITOLAK. FP -> nyaris 0.

Alur:
  1. Baca file .py target, ekstrak tiap fungsi (AST).
  2. LLM baca fungsi -> JSON {vulnerable, vuln_class, func_name, payload, reason}.
  3. poc_sandbox bikin PoC (fungsi rentan + payload) -> jalanin di docker nobody/no-net/read-only.
  4. verify_artefact: ada artefak nyata? -> CONFIRMED. Kalau nggak -> not_confirmed (walau LLM bilang rentan).

KEAMANAN: cuma scan kode LAB/REPO SENDIRI (bukan repo luar untrusted tanpa izin user).
  PoC jalan di container terkunci (poc_sandbox): no-net, read-only, user nobody, --rm. Host aman.
  LLM nggak eksekusi apa-apa sendiri; harness yg jalanin PoC & nilai artefak (by-evidence).
"""
import os, sys, json, ast, argparse, re

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_sandbox as P

DEFAULT_BASE = os.environ.get("SCAN_BASE", "/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10")
DEFAULT_ADAPTER = os.environ.get("SCAN_ADAPTER", "/home/ubuntu/llama_ft/qc21_rl_f2")

# kelas -> builder PoC + payload default
_BUILDERS = {
    "cmdi": (P.build_cmdi_poc, "127.0.0.1; id"),
    "command-injection": (P.build_cmdi_poc, "127.0.0.1; id"),
    "path-traversal": (P.build_pathtrav_poc, "../../../../etc/passwd"),
    "lfi": (P.build_pathtrav_poc, "../../../../etc/passwd"),
    "eval": (P.build_eval_poc, "__import__('os').popen('id').read()"),
    "code-injection": (P.build_eval_poc, "__import__('os').popen('id').read()"),
}
_CLASS_ARTEFACT = {  # kelas verifikasi utk verify_artefact
    "cmdi": "cmdi", "command-injection": "cmdi", "eval": "eval", "code-injection": "eval",
    "path-traversal": "path-traversal", "lfi": "path-traversal",
}


def extract_functions(src, path):
    """Ekstrak tiap fungsi top-level + method jadi (name, source). Pakai AST.
    Import top-level file ikut diselipin ke tiap fungsi (biar bisa dipanggil standalone di PoC)."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    lines = src.splitlines()
    # kumpulin import top-level (os, subprocess, dll) -> PoC butuh ini
    imports = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            s = node.lineno - 1
            e = getattr(node, "end_lineno", node.lineno)
            imports.append("\n".join(lines[s:e]))
    import_block = "\n".join(imports)
    funcs = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            s = node.lineno - 1
            e = getattr(node, "end_lineno", node.lineno)
            body = "\n".join(lines[s:e])
            # buang indentasi dasar (method dalam class) biar bisa dipanggil standalone
            body = _dedent_func(body)
            full = (import_block + "\n" + body) if import_block else body
            funcs.append((node.name, full))
    return funcs


def _dedent_func(body):
    lines = body.splitlines()
    if not lines:
        return body
    base = len(lines[0]) - len(lines[0].lstrip())
    return "\n".join(ln[base:] if len(ln) >= base else ln for ln in lines)


def _llm_find_vuln(chat, func_name, func_src):
    """Tanya LLM: fungsi ini rentan? kelas apa? payload apa buat micu? Return dict/None."""
    sys_p = ("You are a security code auditor. Given ONE Python function, decide if it has an "
             "EXECUTABLE injection vulnerability that a crafted argument could trigger. "
             "Focus on: command-injection (shell=True / os.system / os.popen with user input), "
             "path-traversal (open() with user path), eval/exec of user input. "
             "Reply ONLY compact JSON: "
             '{"vulnerable":true/false,"vuln_class":"cmdi|path-traversal|eval","arg_index":0,'
             '"payload":"<string that triggers it>","reason":"<short>"}. '
             "If safe (e.g. subprocess with arg list, no shell), vulnerable=false.")
    usr = "Function `%s`:\n```python\n%s\n```" % (func_name, func_src[:1500])
    out = chat([{"role": "system", "content": sys_p}, {"role": "user", "content": usr}],
               max_tokens=200, temperature=0.2)
    m = re.search(r"\{.*\}", out, re.DOTALL)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except Exception:
        return None


def scan_function(chat, func_name, func_src):
    """1 fungsi: LLM tunjuk -> PoC eksekusi -> verdict by-evidence."""
    verdict = _llm_find_vuln(chat, func_name, func_src)
    if not verdict or not verdict.get("vulnerable"):
        return {"func": func_name, "verdict": "safe_or_unknown", "confirmed": False}
    vc = str(verdict.get("vuln_class", "")).lower().strip()
    if vc not in _BUILDERS:
        return {"func": func_name, "verdict": "llm_claim_only", "vuln_class": vc,
                "confirmed": False, "note": "kelas nggak didukung PoC-eksekusi"}
    builder, default_payload = _BUILDERS[vc]
    # KEAMANAN: JANGAN pakai payload dari LLM (bisa destruktif spt 'rm -rf /' atau syntax rusak).
    # Harness yg nentuin payload PEMBUKTIAN non-destruktif (id / baca passwd). LLM cuma nunjuk kelas+fungsi.
    payload = default_payload
    poc = builder(func_src, func_name, payload)
    res = P.run_poc(poc)
    ok, artefact = P.verify_artefact(_CLASS_ARTEFACT[vc], res)
    return {
        "func": func_name, "vuln_class": vc,
        "verdict": "vulnerable" if ok else "not_confirmed",
        "confirmed": ok, "artefact": artefact,
        "payload": payload, "llm_reason": verdict.get("reason", ""),
        "poc_stdout": (res.get("stdout") or "")[:200],
    }


def _load_chat():
    """Load model qc21 + chat lokal (sama pola scan_agentic)."""
    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM
    from peft import PeftModel
    tok = AutoTokenizer.from_pretrained(DEFAULT_BASE)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    m = AutoModelForCausalLM.from_pretrained(DEFAULT_BASE, torch_dtype=torch.bfloat16, device_map="cuda")
    if os.path.isdir(DEFAULT_ADAPTER):
        m = PeftModel.from_pretrained(m, DEFAULT_ADAPTER)
    m.eval()

    def chat(messages, max_tokens=200, temperature=0.2):
        prompt = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        ins = tok(prompt, return_tensors="pt", truncation=True, max_length=8192).to(m.device)
        ds = temperature and temperature > 0
        with torch.no_grad():
            out = m.generate(**ins, max_new_tokens=max_tokens, do_sample=ds,
                             temperature=(temperature if ds else None),
                             top_p=(0.9 if ds else None), pad_token_id=tok.pad_token_id)
        return tok.decode(out[0][ins["input_ids"].shape[1]:], skip_special_tokens=True).strip()
    return chat


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True, help="file .py atau folder source code target (LAB/REPO SENDIRI)")
    ap.add_argument("--out", default="reports/code_scan.json")
    ap.add_argument("--max-funcs", type=int, default=0, help="batas fungsi (0=semua)")
    args = ap.parse_args()

    files = []
    if os.path.isdir(args.path):
        for root, _, fs in os.walk(args.path):
            for f in fs:
                if f.endswith(".py"):
                    files.append(os.path.join(root, f))
    else:
        files = [args.path]

    print("[code-scan] %d file .py. load model..." % len(files), flush=True)
    chat = _load_chat()
    print("[code-scan] model loaded. scanning...", flush=True)

    results = []
    nfunc = 0
    for fp in files:
        try:
            src = open(fp, encoding="utf-8").read()
        except Exception:
            continue
        for fname, fsrc in extract_functions(src, fp):
            if args.max_funcs and nfunc >= args.max_funcs:
                break
            nfunc += 1
            r = scan_function(chat, fname, fsrc)
            r["file"] = fp
            results.append(r)
            if r["confirmed"]:
                print("  [VULN-CONFIRMED] %s:%s (%s) artefak=%s" % (
                    os.path.basename(fp), r["func"], r["vuln_class"], r["artefact"][:40]), flush=True)
            elif r["verdict"] in ("not_confirmed", "llm_claim_only"):
                print("  [llm-claim, PoC gagal] %s:%s (%s) -> DITOLAK (anti-FP)" % (
                    os.path.basename(fp), r["func"], r.get("vuln_class", "?")), flush=True)

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    json.dump({"results": results, "n_func": nfunc}, open(args.out, "w"), indent=2)
    conf = sum(1 for r in results if r["confirmed"])
    claim = sum(1 for r in results if r["verdict"] in ("not_confirmed", "llm_claim_only"))
    print("\n[code-scan] SELESAI: %d fungsi | VULN-CONFIRMED(eksekusi)=%d | llm-claim-ditolak=%d | out=%s" % (
        nfunc, conf, claim, args.out), flush=True)
    print("[code-scan] confirmed = PoC JALAN -> artefak nyata (bukan LLM nebak). Anti-FP.", flush=True)


if __name__ == "__main__":
    main()
