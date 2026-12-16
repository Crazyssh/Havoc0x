# -*- coding: utf-8 -*-
"""Tambah artefak kelas batch-injeksi: ssti, path_traversal.
(SSRF xvwa di-skip: nggak bocorin konten -> artefak lemah -> rawan FP, langgar by-evidence.
 redirect/stored-xss/csrf xvwa: param belum ketemu -> nyusul.)
Anti-FP ketat:
  - ssti: penanda SSTI_CONFIRMED + bukti eval matematis (Hello 49 / {{7*7}}->49, bukan literal).
  - path_traversal: /etc/passwd bocor (root:...:0:0:) -> sama kuat spt passwd_file.
path_traversal pakai pola passwd_file yg udah ada; cukup tambah ssti.
"""
import io
P = "/home/ubuntu/agentic_selfplay_vllm.py"
s = io.open(P, encoding="utf-8").read()
if '"ssti"' in s:
    print("already added ssti"); raise SystemExit(0)

anchor = ('        "graphql_schema_leak": bool(\n'
          '            re.search(r"GRAPHQL_INTROSPECTION_OPEN", s)\n'
          '            and len(re.findall(r"[A-Z][A-Za-z0-9_]{2,}(?:Object|Type|Query|Mutation|User|Paste|Owner)", s)) >= 3\n'
          '        ),')
add = anchor + ('\n'
    '        "ssti": bool(\n'
    '            re.search(r"SSTI_CONFIRMED", s)\n'
    '            and re.search(r"\\b49\\b", s)   # {{7*7}} eval server-side\n'
    '        ),')
assert anchor in s, "anchor graphql tidak ketemu"
s = s.replace(anchor, add)
io.open(P, "w", encoding="utf-8").write(s)
print("ssti artefact added")
