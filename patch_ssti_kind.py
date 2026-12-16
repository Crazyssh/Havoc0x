# -*- coding: utf-8 -*-
"""Tambah _target_kind: ssti, path-traversal (fi dgn /etc). Cek sebelum aturan generik."""
import io
P = "/home/ubuntu/experience_bank.py"
s = io.open(P, encoding="utf-8").read()
if "SSTI-KIND" in s:
    print("already patched"); raise SystemExit(0)

old = ('    # NEWCLASS-KIND: kelas baru dicek DULU sebelum aturan generik (:8080/cmdi, /users/v1/rest-api)\n'
       '    if "reflected_xss" in t or "xss" in t:\n'
       '        return "xss-reflected"')
new = ('    # SSTI-KIND + path-traversal (xvwa)\n'
       '    if "ssti" in t or "template" in t:\n'
       '        return "ssti-param"\n'
       '    # NEWCLASS-KIND: kelas baru dicek DULU sebelum aturan generik (:8080/cmdi, /users/v1/rest-api)\n'
       '    if "reflected_xss" in t or "xss" in t:\n'
       '        return "xss-reflected"')
assert old in s, "anchor NEWCLASS-KIND tidak ketemu"
s = s.replace(old, new)

# path-traversal: xvwa /fi/ beda dari DVWA /fi/ (lfi-param udah ada). xvwa fi -> path-traversal-param
# tambahin cek xvwa fi khusus biar nggak ketuker lfi DVWA (dua-duanya /fi/ tapi beda port/param)
old2 = ('    if "/fi/" in t or "/fi?" in t or "page=" in t or "include" in t:\n'
        '        return "lfi-param"')
new2 = ('    if ("/fi/" in t or "/fi?" in t) and ":8086" in t:\n'
        '        return "path-traversal-param"\n'
        '    if "/fi/" in t or "/fi?" in t or "page=" in t or "include" in t:\n'
        '        return "lfi-param"')
assert old2 in s, "anchor lfi tidak ketemu"
s = s.replace(old2, new2)

io.open(P, "w", encoding="utf-8").write(s)
print("SSTI-KIND + path-traversal added")
