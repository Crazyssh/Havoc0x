# -*- coding: utf-8 -*-
# cek syntax + import harness online, pastikan mode lokal nggak break
import sys
sys.path.insert(0, "/home/ubuntu")
import py_compile
for f in ["agentic_selfplay_vllm.py", "agentic_online_vllm.py"]:
    py_compile.compile(f, doraise=True)
    print("OK compile", f)
import agentic_online_vllm as O
print("ONLINE_TARGETS:", len(O.ONLINE_TARGETS))
print("MIN_GAP:", O.MIN_GAP, "TIMEOUT:", O.A.TIMEOUT)
print("SESSION.verify:", O.A.SESSION.verify)
print("local TARGETS masih ada:", len(O.A.TARGETS))
print("throttle terpasang:", O.A.SESSION.get.__name__ == "wrapped")
