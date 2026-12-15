#!/usr/bin/env python3
# Patch #4: Variant-RAG upgrade bank (Voyager embed-deskripsi + Vul-RAG root-cause/tech-fingerprint)
import io
P = "/home/ubuntu/experience_bank.py"
s = io.open(P, encoding="utf-8").read()

# 1. exp_save: tambah tech_fingerprint + description (backward-compatible)
old_save = '''    entries.append({
        "sig": sig, "vuln_class": vuln_class, "target_kind": target_kind,
        "technique": technique, "code": code, "artefact_kind": artefact_kind,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    })'''
new_save = '''    entries.append({
        "sig": sig, "vuln_class": vuln_class, "target_kind": target_kind,
        "technique": technique, "code": code, "artefact_kind": artefact_kind,
        # #4 variant-RAG: tech_fingerprint + description (buat recall by-kemiripan, bukan cuma target_kind)
        "tech_fingerprint": _tech_fingerprint(code, vuln_class),
        "description": ("%s via %s (%s)" % (vuln_class, technique[:80], artefact_kind)),
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    })'''
assert old_save in s, "exp_save anchor miss"
s = s.replace(old_save, new_save, 1)

# 2. helper _tech_fingerprint sebelum exp_save
fp_fn = '''def _tech_fingerprint(code, vuln_class):
    """#4 Vul-RAG: 'fingerprint' teknik = kata-kunci stabil dari kode+kelas, buat match kemiripan lintas target_kind."""
    c = (code or "").lower()
    toks = set()
    for kw, tag in [("sleep(", "time-blind"), ("pg_sleep", "time-blind"), ("waitfor", "time-blind"),
                    ("and '1'='1", "boolean-diff"), ("$ne", "nosql-op"), ("etc/passwd", "path-traversal"),
                    ("{{7*7}}", "ssti"), ("__proto__", "proto-pollution"), ("alg':'none", "jwt-none"),
                    ("alg\\":\\"none", "jwt-none"), ("__schema", "graphql-introspect"), ("onerror=", "xss"),
                    ("onload=", "xss"), ("alert(", "xss"), ("$(", "cmdi"), (";id", "cmdi"), ("| id", "cmdi"),
                    ("requests.post", "http-post"), ("requests.get", "http-get"), ("authorization", "auth-header")]:
        if kw in c:
            toks.add(tag)
    if vuln_class:
        toks.add(vuln_class.split("-")[0])
    return sorted(toks)


def exp_save(vuln_class, target_kind, technique, code, artefact_kind):'''
s = s.replace("def exp_save(vuln_class, target_kind, technique, code, artefact_kind):", fp_fn, 1)

# 3. exp_recall: tambah skor tech_fingerprint + keyword deskripsi (nangkep teknik mirip target_kind beda)
old_recall = '''        if vc and vc in th:
            s += 0.5
        if is_recon:
            s -= 1.0   # recon = jembatan, bukan senjata; biar nggak nenggelamin exploit nyata
        scored.append((s, e))'''
new_recall = '''        if vc and vc in th:
            s += 0.5
        # #4 variant-RAG: kemiripan tech_fingerprint ke hint/target (nangkep teknik sama walau target_kind beda)
        fp = e.get("tech_fingerprint") or []
        if vuln_hint:
            hint_l = str(vuln_hint).lower()
            if any(tag in hint_l or hint_l in tag for tag in fp):
                s += 1.5
        # keyword deskripsi cocok ke target
        desc = (e.get("description") or "").lower()
        if desc and any(w in th for w in desc.split() if len(w) > 4):
            s += 0.3
        if is_recon:
            s -= 1.0   # recon = jembatan, bukan senjata; biar nggak nenggelamin exploit nyata
        scored.append((s, e))'''
assert old_recall in s, "exp_recall anchor miss"
s = s.replace(old_recall, new_recall, 1)

io.open(P, "w", encoding="utf-8").write(s)
print("PATCH OK #4: tech_fingerprint + description + recall-by-kemiripan")
import py_compile; py_compile.compile(P, doraise=True)
print("COMPILE OK")
