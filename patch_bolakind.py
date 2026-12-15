# -*- coding: utf-8 -*-
"""Tambah target_kind buat BOLA (broken object auth): endpoint /password atau PUT user-lain
jangan ke-map jadi 'rest-api' generik (biar recall BOLA nggak ketuker IDOR-leak).
Urutan: _debug (IDOR-leak) sudah dicek duluan; tambah bola sebelum rest-api generik."""
import io
P = "/home/ubuntu/experience_bank.py"
s = io.open(P, encoding="utf-8").read()
if "BOLA-KIND" in s:
    print("already patched"); raise SystemExit(0)

old = ('    if ":8888" in t or "crapi" in t:\n'
       '        return "rest-api-jwt-bola"\n'
       '    if "/users/v1" in t or "/graphql" in t or "/api/" in t:\n'
       '        return "rest-api"')
new = ('    if ":8888" in t or "crapi" in t:\n'
       '        return "rest-api-jwt-bola"\n'
       '    # BOLA-KIND: endpoint ganti-password / resource user-lain = broken object auth (chaining)\n'
       '    if "/password" in t or "/email" in t:\n'
       '        return "rest-api-bola"\n'
       '    if "/users/v1" in t or "/graphql" in t or "/api/" in t:\n'
       '        return "rest-api"')
assert old in s, "anchor rest-api tidak ketemu"
s = s.replace(old, new)
io.open(P, "w", encoding="utf-8").write(s)
print("BOLA-KIND added")
