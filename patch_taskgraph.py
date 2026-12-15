#!/usr/bin/env python3
# Patch: tambah TASK-GRAPH gate (ide riset #3) ke agentic_selfplay_vllm.py
# Kompensasi plafon planning 7B: MAKSA urutan recon -> exploit (bukan cuma saran/nudge).
# 7B butuh STRUKTUR yg MAKSA (konsisten mode live-asing: hapus/refuse > arahan).
# Aman: cuma nambah REFUSE sebelum recon cukup; nggak ubah verdict-gate/critic/FP.
import io, re

P = "/home/ubuntu/agentic_selfplay_vllm.py"
src = io.open(P, encoding="utf-8").read()

# --- 1. Konstanta + helper fase, sisipkan sebelum CRITIC block (cari penanda critic) ---
TG = r'''
# ======================= TASK-GRAPH GATE (ide riset #3: PTG/PTT/attack-tree) =======================
# State machine recon->exploit yg MAKSA urutan (bukan nudge). Kompensasi plafon planning 7B:
# model kecil suka nembak exploit buta tanpa recon (gap ginandjuice: param salah krn nebak).
# Gate: sebelum RECON cukup (min 1 get_headers/get_body_summary), tool EXPLOIT di-REFUSE + diarahin recon.
# Setelah recon -> bebas. Opt-in env TASK_GRAPH (default on). Nggak nyentuh verdict-gate/critic/FP.
_TASK_GRAPH_ON = os.environ.get("TASK_GRAPH", "1") not in ("0", "", "no", "off")
_RECON_TOOLS = ("get_headers", "get_body_summary")
# tool yg butuh konteks recon dulu (nembak target spesifik). run_code DIKECUALIKAN (seeder live-asing
# sudah recon sendiri di dalam kodenya) spy mode live-asing nggak ketahan.
_EXPLOIT_NEEDS_RECON = ("test_param", "test_login", "test_cmd_inject", "test_idor",
                        "test_mass_assignment", "test_cookie_jwt", "test_graphql", "fuzz")

def _did_recon(history):
    for h in history:
        if h.get("tool") in _RECON_TOOLS and "ERROR" not in str(h.get("result", ""))[:12]:
            return True
    return False

def _task_graph_refuse(tname, history, step):
    """Return pesan REFUSE kalau fase dilanggar, else None. MAKSA recon sebelum exploit spesifik."""
    if not _TASK_GRAPH_ON:
        return None
    if tname in _EXPLOIT_NEEDS_RECON and not _did_recon(history) and step <= 3:
        return ("REFUSED [TASK-GRAPH]: recon FIRST. Before attacking a specific parameter you must "
                "understand the target. Call get_body_summary (to read real input_names + links) OR "
                "get_headers now, THEN pick your exploit based on what actually exists. "
                "Attacking a guessed parameter wastes a step.")
    return None
# ================================================================================================

'''

anchor = "# ======================= CRITIC-PASS"
assert anchor in src, "critic block anchor not found"
src = src.replace(anchor, TG + anchor, 1)

# --- 2. Pasang gate di titik dispatch tool, SEBELUM 'elif tname in TOOLS' ---
disp_old = '''        if repeated:
            result = "REFUSED: identical call already made. Pick a DIFFERENT tool, param, or vuln class — or conclude now."
        elif probe_spam:'''
disp_new = '''        _tg_refuse = _task_graph_refuse(tname, history, step)
        if repeated:
            result = "REFUSED: identical call already made. Pick a DIFFERENT tool, param, or vuln class — or conclude now."
        elif _tg_refuse:
            result = _tg_refuse
        elif probe_spam:'''
assert disp_old in src, "dispatch anchor not found"
src = src.replace(disp_old, disp_new, 1)

io.open(P, "w", encoding="utf-8").write(src)
print("PATCH OK: task-graph gate ditambahkan (2 titik).")
import py_compile
py_compile.compile(P, doraise=True)
print("COMPILE OK.")
