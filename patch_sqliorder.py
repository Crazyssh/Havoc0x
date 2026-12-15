# -*- coding: utf-8 -*-
"""Fix urutan _target_kind: SQLi path (DVWA :8080/sqli) jangan ke-map jadi cmd-injection-post-auth.
Cek sqli SEBELUM cek /exec+:8080. Bedain sqli-blind vs sqli-union."""
import io
P = "/home/ubuntu/experience_bank.py"
s = io.open(P, encoding="utf-8").read()
if "SQLI-ORDER-FIX" in s:
    print("already patched"); raise SystemExit(0)

old = ('    t = str(target).lower()\n'
       '    # DIVERS-PATCH: bedain cmdi-POST-auth (DVWA /exec :8080, butuh login+token) vs cmdi-GET (xvwa /cmdi)\n'
       '    if "/exec" in t or ":8080" in t:\n'
       '        return "cmd-injection-post-auth"\n'
       '    if "/cmdi" in t or "cmd" in t:\n'
       '        return "cmd-injection-get"')
new = ('    t = str(target).lower()\n'
       '    # SQLI-ORDER-FIX: cek SQLi dulu (DVWA :8080/sqli jangan ketangkep cmdi :8080)\n'
       '    if "sqli_blind" in t or "blind" in t:\n'
       '        return "sqli-blind"\n'
       '    if "/sqli" in t or "item=" in t or ("id=" in t and ":8080" in t):\n'
       '        return "sqli-union-param"\n'
       '    # DIVERS-PATCH: bedain cmdi-POST-auth (DVWA /exec :8080, butuh login+token) vs cmdi-GET (xvwa /cmdi)\n'
       '    if "/exec" in t or ":8080" in t:\n'
       '        return "cmd-injection-post-auth"\n'
       '    if "/cmdi" in t or "cmd" in t:\n'
       '        return "cmd-injection-get"')
assert old in s, "anchor _target_kind tidak ketemu"
s = s.replace(old, new)
io.open(P, "w", encoding="utf-8").write(s)
print("SQLI-ORDER-FIX applied")
