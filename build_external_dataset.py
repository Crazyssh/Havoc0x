# -*- coding: utf-8 -*-
"""
Converter DATA EKSTERNAL -> chat SFT seragam (messages[{role,content}]).
Sumber:
  - Draper VDISC (claudios/Draper)         : deteksi kerentanan di source code C/C++
  - CVE desc + CVSS (Q-b1t/...)            : jelaskan kerentanan + severity
  - Kicaulah severity_triage + remediation : triage CVSS + remediation (ada bhs Indonesia)
  - CSIC 2010 (bridge4/...)                : request HTTP normal vs serangan
  - SecLists (local)                       : pengetahuan payload per vuln-class (Q&A)
Prinsip: label/jawaban diambil dari dataset asli (ground truth), bukan dikarang.
Out: ~/datasets/external11.jsonl
"""
import json, os, random, re
from datasets import load_dataset

random.seed(11)
OUT = "/home/ubuntu/datasets/external11.jsonl"
os.makedirs("/home/ubuntu/datasets", exist_ok=True)
rows = []

def add(system, user, assistant):
    if not assistant or not user:
        return
    rows.append({"messages": [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
        {"role": "assistant", "content": assistant},
    ]})

SYS_DET = "You are a security analyst. Answer precisely and ground every claim in the given artefact."

# ---------- 1) Draper VDISC: deteksi vuln di source code ----------
def do_draper(limit_vuln=1500, limit_safe=1500):
    try:
        ds = load_dataset("claudios/Draper", split="train", streaming=True)
    except Exception as e:
        print("Draper skip:", e); return
    # kolom: functionSource + beberapa label CWE boolean -> vulnerable kalau ada yg true
    nv = ns = 0
    for r in ds:
        code = r.get("functionSource") or r.get("code") or ""
        if not code or len(code) < 30:
            continue
        labelkeys = [k for k, v in r.items() if isinstance(v, bool)]
        vulns = [k for k in labelkeys if r.get(k)]
        is_vuln = len(vulns) > 0
        if is_vuln and nv >= limit_vuln: continue
        if (not is_vuln) and ns >= limit_safe: continue
        u = ("Analyze this C/C++ function for security vulnerabilities. "
             "Answer VULNERABLE or SAFE, and if vulnerable name the bug class.\n\n```c\n%s\n```" % code[:1800])
        if is_vuln:
            cls = ", ".join(v.replace("CWE-", "CWE ").replace("_", " ") for v in vulns[:3])
            a = "VULNERABLE. Likely issue(s): %s. The function uses untrusted/unchecked data in a sensitive operation (e.g. buffer/pointer/format handling) without proper bounds or validation." % cls
            nv += 1
        else:
            a = "SAFE. No clear memory-safety or injection flaw is evident in this function based on its inputs and operations."
            ns += 1
        add(SYS_DET, u, a)
        if nv >= limit_vuln and ns >= limit_safe: break
    print("Draper: vuln=%d safe=%d" % (nv, ns))

# ---------- 2) CVE desc + CVSS ----------
def do_cve(limit=1500):
    try:
        ds = load_dataset("Q-b1t/CVE_NORMALIZED_DESCRIPTION_CVSS_MAPPING", split="train", streaming=True)
    except Exception as e:
        print("CVE skip:", e); return
    n = 0
    for r in ds:
        desc = (r.get("DESCRIPTION") or "").strip()
        cvss = r.get("CVSS")
        if not desc or cvss is None or len(desc) < 25:
            continue
        try: cv = float(cvss)
        except Exception: continue
        sev = ("Critical" if cv >= 9 else "High" if cv >= 7 else "Medium" if cv >= 4 else "Low")
        u = "Here is a CVE description. Explain the vulnerability briefly and give its CVSS severity rating.\n\n%s" % desc[:600]
        a = "This describes a %s-severity vulnerability (CVSS ~%.1f). %s" % (
            sev, cv, desc[:300].rstrip().capitalize() + ".")
        add(SYS_DET, u, a); n += 1
        if n >= limit: break
    print("CVE: %d" % n)

# ---------- 3) Kicaulah severity_triage + remediation ----------
def do_kicaulah(limit_each=900):
    for cfg in ("severity_triage", "remediation"):
        try:
            ds = load_dataset("Kicaulah/bugbounty-reports-synthetic", cfg, split="train", streaming=True)
        except Exception as e:
            print("Kicaulah %s skip: %s" % (cfg, e)); continue
        n = 0
        for r in ds:
            if cfg == "severity_triage":
                rep = (r.get("report_text") or "").strip()
                rationale = (r.get("triage_rationale") or "").strip()
                sev = r.get("severity"); score = r.get("cvss_score"); cwe = r.get("cwe_id")
                if not rep or not rationale: continue
                u = "Triage this security report: what is the severity and why?\n\n%s" % rep[:700]
                a = "Severity: %s (CVSS %s, %s). %s" % (sev, score, cwe, rationale[:500])
            else:
                desc = (r.get("vulnerability_description") or "").strip()
                root = (r.get("root_cause") or "").strip()
                rem = (r.get("remediation_guidance") or "").strip()
                code = (r.get("code_snippet_defense") or "").strip()
                if not desc or not rem: continue
                u = "Explain the root cause and remediation for this vulnerability.\n\n%s" % desc[:400]
                a = "Root cause: %s\n\nRemediation: %s" % (root[:300], rem[:400])
                if code: a += "\n\nSecure pattern:\n```\n%s\n```" % code[:400]
            add(SYS_DET, u, a); n += 1
            if n >= limit_each: break
        print("Kicaulah %s: %d" % (cfg, n))

# ---------- 4) CSIC 2010: normal vs attack ----------
def do_csic(limit=2000):
    try:
        ds = load_dataset("bridge4/CSIC2010_dataset_classification", split="train", streaming=True)
    except Exception as e:
        print("CSIC skip:", e); return
    n = 0; na = 0; nn = 0
    for r in ds:
        req = (r.get("requests") or "").strip()
        lab = r.get("label")
        if not req: continue
        attack = (str(lab) in ("1", "True", "true"))
        # seimbangkan
        if attack and na >= limit // 2: continue
        if (not attack) and nn >= limit // 2: continue
        u = "Is this HTTP request benign or an attack? If an attack, name the likely class.\n\n%s" % req[:900]
        if attack:
            a = "ATTACK. The request shows injection/anomalous patterns in its path or parameters (e.g. SQLi/XSS/traversal payload or malformed fields) that a normal client would not send."
            na += 1
        else:
            a = "BENIGN. The request is a normal, well-formed access with ordinary parameters and no injection or traversal markers."
            nn += 1
        add(SYS_DET, u, a); n += 1
        if na >= limit // 2 and nn >= limit // 2: break
    print("CSIC: attack=%d benign=%d" % (na, nn))

# ---------- 5) SecLists: pengetahuan payload (Q&A) ----------
def do_seclists(per_class=40):
    base = "/home/ubuntu/SecLists"
    classes = {
        "XSS": ["Fuzzing/XSS/human-friendly/XSS-payloadbox.txt",
                "Fuzzing/XSS/human-friendly/XSS-BruteLogic.txt"],
        "SQL injection": ["Fuzzing/Databases/SQLi/Generic-SQLi.txt",
                          "Fuzzing/Databases/SQLi/sqlmap-risk-classified/High-Risk-Payloads/error_based.txt"],
        "LFI / path traversal": ["Fuzzing/LFI/LFI-Jhaddix.txt"],
    }
    n = 0
    for cls, files in classes.items():
        payloads = []
        for f in files:
            p = os.path.join(base, f)
            if os.path.exists(p):
                payloads += [ln.strip() for ln in open(p, encoding="utf-8", errors="ignore") if ln.strip() and not ln.startswith("#")]
        payloads = [p for p in payloads if 3 <= len(p) <= 120]
        random.shuffle(payloads)
        chosen = payloads[:per_class]
        # beberapa Q&A: "beri contoh payload X" + "kenapa payload ini kerja"
        for i in range(0, min(len(chosen), per_class), 5):
            batch = chosen[i:i+5]
            if len(batch) < 3: break
            u = "Give 3-5 example %s payloads a tester could try, and one line on why they work." % cls
            a = "Example %s payloads:\n%s\n\nThey work because the target reflects/executes the input without proper validation or encoding for that sink." % (
                cls, "\n".join("- `%s`" % b for b in batch))
            add(SYS_DET, u, a); n += 1
    print("SecLists Q&A: %d" % n)

if __name__ == "__main__":
    do_draper(); do_cve(); do_kicaulah(); do_csic(); do_seclists()
    random.shuffle(rows)
    with open(OUT, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("TOTAL external rows:", len(rows), "->", OUT)
