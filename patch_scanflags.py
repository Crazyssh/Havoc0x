#!/usr/bin/env python3
# Patch: tambah flag --no-critic / --no-task-graph ke scan_agentic.py
# Env di-set SEBELUM import agentic (dibaca module-level).
import io

P = "/home/ubuntu/scan_agentic.py"
src = io.open(P, encoding="utf-8").read()

# 1. tambah 2 argumen setelah --no-auto-live
a_old = '''    ap.add_argument("--no-auto-live", action="store_true",
                    help="Matiin AUTO live-mode (default: non-localhost auto nyala). Pakai kalau mau "
                         "tetap pakai preset walau target non-localhost.")
    args = ap.parse_args()'''
a_new = '''    ap.add_argument("--no-auto-live", action="store_true",
                    help="Matiin AUTO live-mode (default: non-localhost auto nyala). Pakai kalau mau "
                         "tetap pakai preset walau target non-localhost.")
    ap.add_argument("--no-critic", action="store_true",
                    help="Matiin CRITIC-PASS (#1). Default nyala: LLM pass-2 skeptis nolak artefak ambigu "
                         "(cuma bisa nurunin verdict, nggak nambah FP).")
    ap.add_argument("--no-task-graph", action="store_true",
                    help="Matiin TASK-GRAPH gate (#3). Default nyala: maksa recon dulu sebelum exploit "
                         "param-spesifik (kompensasi planning 7B).")
    args = ap.parse_args()
    if args.no_critic:
        os.environ["CRITIC_PASS"] = "0"
    if args.no_task_graph:
        os.environ["TASK_GRAPH"] = "0"'''
assert a_old in src, "argparse anchor not found"
src = src.replace(a_old, a_new, 1)

io.open(P, "w", encoding="utf-8").write(src)
print("PATCH OK: --no-critic / --no-task-graph ditambahkan.")
import py_compile
py_compile.compile(P, doraise=True)
print("COMPILE OK.")
