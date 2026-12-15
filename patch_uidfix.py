# -*- coding: utf-8 -*-
"""Fix bug verifikasi: uid=NN(nama) TANPA gid= yg ngikut harus DITERIMA sbg bukti RCE.
Lama: butuh 'uid=..\\s+gid=..' berurutan -> output 'uid=33(www-data)' saja ke-reject (false-negative).
Baru: uid=NN(...) ATAU gid=NN(...) ATAU /etc/passwd = bukti. Tetap anti-FP (teks 'vulnerable' nggak lolos)."""
import io
P = "/home/ubuntu/agentic_selfplay_vllm.py"
s = io.open(P, encoding="utf-8").read()
old = '        "os_cmd_output": bool(re.search(r"uid=\\d+\\([^)]*\\)\\s+gid=\\d+|root:.*:0:0:", s)),'
new = '        "os_cmd_output": bool(re.search(r"uid=\\d+\\([^)]+\\)|gid=\\d+\\([^)]+\\)|root:.*:0:0:", s)),'
if "uid=\\d+\\([^)]+\\)|gid=" in s:
    print("already fixed"); raise SystemExit(0)
assert old in s, "anchor nggak ketemu"
s = s.replace(old, new)
io.open(P, "w", encoding="utf-8").write(s)
print("UIDFIX applied")
