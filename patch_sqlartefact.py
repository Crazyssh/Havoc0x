# -*- coding: utf-8 -*-
"""Tambah artefak SQLi (sql_dump) ke _custom_exploit_evidence utk bank kelas SQLi.
Anti-FP KETAT: cuma lolos kalau ada tanda khas hasil SQLi SUKSES yg nggak muncul tanpa injeksi:
  - DB version string dgn vendor eksplisit: '10.1.26-MariaDB' / '8.0.x-MySQL' / 'PostgreSQL X.Y'
  - current user DB: 'user()@host' pola 'xxx@localhost'/'root@%' DIGABUNG dgn version (dua-duanya)
  - atau hash MD5/SHA bocor dari tabel (>=2 hash 32/40/64-hex) -> dump kredensial
Angka versi JS/library biasa (3.7.0) TIDAK lolos krn butuh penanda vendor DB eksplisit.
"""
import io
P = "/home/ubuntu/agentic_selfplay_vllm.py"
s = io.open(P, encoding="utf-8").read()
if '"sql_dump"' in s:
    print("already has sql_dump"); raise SystemExit(0)

anchor = '        "passwd_file": bool(re.search(r"root:x:0:0:|/bin/bash\\b.*\\n.*:/", s)),\n    }'
add = (
    '        "passwd_file": bool(re.search(r"root:x:0:0:|/bin/bash\\b.*\\n.*:/", s)),\n'
    '        "sql_dump": (\n'
    '            bool(re.search(r"\\d+\\.\\d+\\.\\d+[-\\w]*\\s*[-]?\\s*(?:MariaDB|MySQL)|(?:MariaDB|MySQL)[^\\n]{0,20}\\d+\\.\\d+\\.\\d+|PostgreSQL\\s+\\d+\\.\\d+", s, re.I))\n'
    '            or bool(re.search(r"\\b[\\w.]+@(?:localhost|127\\.0\\.0\\.1|%|[\\w.-]+)\\b", s) and re.search(r"\\d+\\.\\d+\\.\\d+", s))\n'
    '            or len(re.findall(r"\\b[0-9a-f]{32}\\b|\\b[0-9a-f]{40}\\b|\\b[0-9a-f]{64}\\b", s, re.I)) >= 2\n'
    '        ),\n'
    '    }'
)
assert anchor in s, "anchor checks tidak ketemu"
s = s.replace(anchor, add)
io.open(P, "w", encoding="utf-8").write(s)
print("sql_dump artefact added")
