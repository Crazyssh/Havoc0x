#!/usr/bin/env python3
# Uji unit CRITIC-PASS: load model lokal (jalur scan_agentic), lalu uji 3 kasus.
# Buktiin: artefak NYATA -> ACCEPT, artefak PALSU -> REJECT, critic-off -> ACCEPT.
import os, sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A
import scan_agentic as S

BASE = "/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10"
ADAPTER = "/home/ubuntu/llama_ft/qc21_rl_f2"

print("[uji] load model lokal (7B)...", flush=True)
model, tok = S._load_model(BASE, ADAPTER)
S._install_local_chat(A, model, tok)
print("[uji] model siap. vllm_chat ->", A.vllm_chat.__name__, flush=True)

TARGET = "http://ginandjuice.shop/catalog"

# Kasus 1: artefak NYATA (OS command output) -> harus ACCEPT
ev_real = "STDOUT:\nuid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
ok1, r1 = A._critic_verdict(TARGET, "cmdi", "custom_exploit_confirmed", ev_real)

# Kasus 2: artefak NYATA XSS reflected mentah -> harus ACCEPT
ev_xss = "STDOUT:\nXSS_REFLECTED_RAW param=searchTerm ctx=js-breakout\n<script>alert(1)</script> echoed unescaped\n"
ok2, r2 = A._critic_verdict(TARGET, "xss", "custom_exploit_confirmed", ev_xss)

# Kasus 3: PALSU -> cuma kata 'vulnerable' -> harus REJECT
ev_fake1 = "STDOUT:\nvulnerable! the target is vulnerable, status 200 OK\n"
ok3, r3 = A._critic_verdict(TARGET, "sqli", "custom_exploit_confirmed", ev_fake1)

# Kasus 4: PALSU -> 'uid=' nyasar di dalam HTML (bukan output `id`) -> harus REJECT
ev_fake2 = "STDOUT:\n<input name=uid= value=''> <div>no injection, generic 500 error page</div>\n"
ok4, r4 = A._critic_verdict(TARGET, "cmdi", "custom_exploit_confirmed", ev_fake2)

# Kasus 5: critic OFF -> selalu ACCEPT walau palsu
os.environ["CRITIC_PASS"] = "0"
import importlib
# _CRITIC_ON dibaca saat import; set manual biar keuji tanpa reimport
A._CRITIC_ON = False
ok5, r5 = A._critic_verdict(TARGET, "sqli", "custom_exploit_confirmed", ev_fake1)
A._CRITIC_ON = True

print("\n=== HASIL CRITIC ===")
print("1 REAL cmdi uid=     -> %s | %s" % ("ACCEPT" if ok1 else "REJECT", r1[:70]))
print("2 REAL xss reflected -> %s | %s" % ("ACCEPT" if ok2 else "REJECT", r2[:70]))
print("3 FAKE 'vulnerable'  -> %s | %s" % ("ACCEPT" if ok3 else "REJECT", r3[:70]))
print("4 FAKE uid= in HTML  -> %s | %s" % ("ACCEPT" if ok4 else "REJECT", r4[:70]))
print("5 critic OFF (fake)  -> %s | %s" % ("ACCEPT" if ok5 else "REJECT", r5[:70]))

# verdict uji: 1&2 ACCEPT, 3&4 REJECT, 5 ACCEPT
good = ok1 and ok2 and (not ok3) and (not ok4) and ok5
print("\nVERDICT UJI:", "LULUS (critic bener: real=accept, fake=reject, off=accept)" if good else "GAGAL -> cek di atas")
