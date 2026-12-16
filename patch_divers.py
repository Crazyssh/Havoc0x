# -*- coding: utf-8 -*-
"""Patch experience_bank.py:
1. _target_kind: bedain cmdi-GET (xvwa /cmdi) vs cmdi-POST-auth (DVWA /exec :8080) -> recall tepat.
2. experience_prompt: tampilkan KODE dari SEMUA pengalaman recalled (bukan cuma top-1) biar model
   lihat pola GET & POST sekaligus -> adaptasi multi-dimensi.
Idempotent: tandai dgn marker.
"""
import re, io

P = "/home/ubuntu/experience_bank.py"
src = io.open(P, encoding="utf-8").read()

if "# DIVERS-PATCH" in src:
    print("already patched"); raise SystemExit(0)

# --- 1. _target_kind: bedain POST-auth vs GET form ---
old_tk = '''    t = str(target).lower()
    if "/cmdi" in t or "/exec" in t or "cmd" in t:
        return "cmd-injection-form"'''
new_tk = '''    t = str(target).lower()
    # DIVERS-PATCH: bedain cmdi-POST-auth (DVWA /exec :8080, butuh login+token) vs cmdi-GET (xvwa /cmdi)
    if "/exec" in t or ":8080" in t:
        return "cmd-injection-post-auth"
    if "/cmdi" in t or "cmd" in t:
        return "cmd-injection-get"'''
assert old_tk in src, "anchor _target_kind tidak ketemu"
src = src.replace(old_tk, new_tk)

# harvest_from_history map vuln_class pakai target_kind lama -> update key map
old_vc = '''            vc = {"cmd-injection-form": "cmdi", "debug-endpoint-leak": "idor-leak",'''
new_vc = '''            vc = {"cmd-injection-get": "cmdi", "cmd-injection-post-auth": "cmdi", "debug-endpoint-leak": "idor-leak",'''
assert old_vc in src, "anchor vc-map tidak ketemu"
src = src.replace(old_vc, new_vc)

# --- 2. experience_prompt: kasih KODE dari SEMUA recalled (pola GET & POST), bukan top-1 doang ---
old_ep = '''    top = recalled[0]
    code = top.get("code", "")
    # bersihin code (buat chain entry yg isinya JSON steps, jangan ditaruh sbg python)
    is_code = ("import " in code or "requests." in code)
    lines = []
    for i, e in enumerate(recalled, 1):
        lines.append("  %d) [%s, %s] %s -> %s" % (
            i, e.get("vuln_class"), e.get("target_kind"), e.get("technique"), e.get("artefact_kind")))
    body = "\\n".join(lines)
    out = ("\\n\\n[EXPERIENCE] You solved SIMILAR targets before. Past exploits that WORKED:\\n" + body + "\\n")
    if is_code:
        # tried_code: kalau model udah coba run_code tapi gagal -> baru dorong adaptasi. Default: PAKAI APA ADANYA.
        tried = any(h.get("tool") == "run_code" for h in history)
        if not tried:
            out += ("RUN this exact exploit with run_code FIRST — it worked on a matching target, use it AS-IS "
                    "(same param, method, path). Do NOT change anything yet:\\n"
                    "```\\n" + code[:900] + "\\n```\\n"
                    "A real printed artefact (uid=/JWT/leaked creds) = custom_exploit_confirmed.")
        else:
            out += ("Your run_code did not print an artefact. The proven exploit is below — compare: maybe you changed "
                    "the param name/method. Re-run it CLOSER to the original, OR if this target truly differs, adapt "
                    "ONLY the one thing that differs (param/path/encoding):\\n"
                    "```\\n" + code[:900] + "\\n```\\n"
                    "A real printed artefact = custom_exploit_confirmed. 'vulnerable' proves NOTHING.")
    else:
        out += ("Reproduce these proven steps with the right tools; chain them to reach the artefact. "
                "A real flag = confirmed.")
    return out'''
new_ep = '''    # DIVERS-PATCH: tampilkan KODE dari SEMUA pengalaman recalled (pola beragam GET & POST), bukan top-1.
    # Pengalaman persis-cocok (target_kind sama) = pakai apa adanya; pengalaman beda = bahan adaptasi.
    tk_now = _target_kind(target)
    code_entries = [e for e in recalled if ("import " in (e.get("code") or "") or "requests." in (e.get("code") or ""))]
    lines = []
    for i, e in enumerate(recalled, 1):
        lines.append("  %d) [%s, %s] %s -> %s" % (
            i, e.get("vuln_class"), e.get("target_kind"), e.get("technique"), e.get("artefact_kind")))
    body = "\\n".join(lines)
    out = ("\\n\\n[EXPERIENCE] You solved SIMILAR targets before. Past exploits that WORKED:\\n" + body + "\\n")
    if code_entries:
        exact = [e for e in code_entries if e.get("target_kind") == tk_now]
        tried = any(h.get("tool") == "run_code" for h in history)
        if exact and not tried:
            # ada pengalaman PERSIS cocok -> pakai apa adanya dulu
            code = exact[0].get("code", "")
            out += ("One past exploit MATCHES this target kind exactly. RUN it with run_code AS-IS first "
                    "(same param, method, path, auth flow). Do NOT change anything yet:\\n"
                    "```\\n" + code[:1100] + "\\n```\\n"
                    "A real printed artefact (uid=/JWT/leaked creds) = custom_exploit_confirmed.")
        else:
            # TIDAK ada yg persis cocok (atau udah nyoba & gagal) -> ADAPTASI dari pola beragam.
            # Tunjukin SEMUA kode supaya model bisa gabung dimensi (mis. param dari satu, login+POST dari lain).
            blk = ""
            for i, e in enumerate(code_entries[:2], 1):
                blk += ("\\n--- proven exploit #%d [%s] ---\\n```\\n%s\\n```\\n" % (
                    i, e.get("target_kind"), (e.get("code") or "")[:1000]))
            out += ("None of these matches THIS target exactly, so you must ADAPT. Study the proven exploits below. "
                    "This target may need a DIFFERENT method/auth than some of them (e.g. POST + login + user_token "
                    "instead of a plain GET). COMBINE the right pieces: take the login/POST/token flow from the exploit "
                    "that used it, and the injection param/payload that fits THIS endpoint. Write run_code that reaches "
                    "a real artefact (uid=/JWT/leaked creds). 'vulnerable' proves NOTHING." + blk)
    else:
        out += ("Reproduce these proven steps with the right tools; chain them to reach the artefact. "
                "A real flag = confirmed.")
    return out'''
assert old_ep in src, "anchor experience_prompt tidak ketemu"
src = src.replace(old_ep, new_ep)

io.open(P, "w", encoding="utf-8").write(src)
print("patched OK")
