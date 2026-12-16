# -*- coding: utf-8 -*-
"""Tambah target_kind kelas baru: xss-reflected, graphql-introspect, mass-assign-register, lfi.
Cek SEBELUM aturan generik (:8080 -> cmdi, /users/v1 -> rest-api) biar nggak ketuker."""
import io
P = "/home/ubuntu/experience_bank.py"
s = io.open(P, encoding="utf-8").read()
if "NEWCLASS-KIND" in s:
    print("already patched"); raise SystemExit(0)

old = ('    # SQLI-ORDER-FIX: cek SQLi dulu (DVWA :8080/sqli jangan ketangkep cmdi :8080)\n'
       '    if "sqli_blind" in t or "blind" in t:\n'
       '        return "sqli-blind"')
new = ('    # NEWCLASS-KIND: kelas baru dicek DULU sebelum aturan generik (:8080/cmdi, /users/v1/rest-api)\n'
       '    if "reflected_xss" in t or "xss" in t:\n'
       '        return "xss-reflected"\n'
       '    if "/graphql" in t:\n'
       '        return "graphql-introspect"\n'
       '    if "/register" in t:\n'
       '        return "mass-assign-register"\n'
       '    if "/fi/" in t or "/fi?" in t or "page=" in t or "include" in t:\n'
       '        return "lfi-param"\n'
       '    # SQLI-ORDER-FIX: cek SQLi dulu (DVWA :8080/sqli jangan ketangkep cmdi :8080)\n'
       '    if "sqli_blind" in t or "blind" in t:\n'
       '        return "sqli-blind"')
assert old in s, "anchor SQLI-ORDER-FIX tidak ketemu"
s = s.replace(old, new)
io.open(P, "w", encoding="utf-8").write(s)
print("NEWCLASS-KIND added")
