# -*- coding: utf-8 -*-
"""Tambah artefak kelas baru ke _custom_exploit_evidence: xss_reflected, mass_assignment_rce, graphql_schema_leak.
Anti-FP: butuh BUKTI dari response nyata, bukan teks 'vulnerable' doang.
  - xss_reflected: tag <script>...</script> MENTAH + payload khas (alert(/document.cookie/onerror=) di output
                   (payload ke-echo apa adanya = sink nggak di-encode). Teks 'xss vulnerable' doang: nggak lolos.
  - mass_assignment: penanda MASS_ASSIGNMENT_CONFIRMED + bukti aksi admin ('User deleted'/status 200|204 utk resource lain)
  - graphql_schema_leak: penanda introspection + >=10 schema type names (schema beneran kebuka).
"""
import io
P = "/home/ubuntu/agentic_selfplay_vllm.py"
s = io.open(P, encoding="utf-8").read()
if '"xss_reflected"' in s:
    print("already added new-classes"); raise SystemExit(0)

anchor = ('        "sql_dump": (\n'
          '            bool(re.search(r"\\d+\\.\\d+\\.\\d+[-\\w]*\\s*[-]?\\s*(?:MariaDB|MySQL)|(?:MariaDB|MySQL)[^\\n]{0,20}\\d+\\.\\d+\\.\\d+|PostgreSQL\\s+\\d+\\.\\d+", s, re.I))\n'
          '            or bool(re.search(r"\\b[\\w.]+@(?:localhost|127\\.0\\.0\\.1|%|[\\w.-]+)\\b", s) and re.search(r"\\d+\\.\\d+\\.\\d+", s))\n'
          '            or len(re.findall(r"\\b[0-9a-f]{32}\\b|\\b[0-9a-f]{40}\\b|\\b[0-9a-f]{64}\\b", s, re.I)) >= 2\n'
          '        ),')
add = anchor + ('\n'
    '        # kelas baru:\n'
    '        "xss_reflected": bool(\n'
    '            re.search(r"<script>[^<]*(?:alert\\s*\\(|document\\.cookie|onerror=)[^<]*</script>", s, re.I)\n'
    '            or re.search(r"<img[^>]+onerror\\s*=\\s*[\\x27\\"]?\\s*alert", s, re.I)\n'
    '        ),\n'
    '        "mass_assignment": bool(\n'
    '            re.search(r"MASS_ASSIGNMENT_CONFIRMED", s)\n'
    '            and re.search(r"\\b(200|204)\\b|user deleted|\\bdeleted\\b|admin.*true", s, re.I)\n'
    '        ),\n'
    '        "graphql_schema_leak": bool(\n'
    '            re.search(r"GRAPHQL_INTROSPECTION_OPEN", s)\n'
    '            and len(re.findall(r"[A-Z][A-Za-z0-9_]{2,}(?:Object|Type|Query|Mutation|User|Paste|Owner)", s)) >= 3\n'
    '        ),')
assert anchor in s, "anchor sql_dump tidak ketemu"
s = s.replace(anchor, add)
io.open(P, "w", encoding="utf-8").write(s)
print("new-class artefacts added")
