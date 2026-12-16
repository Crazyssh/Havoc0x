# -*- coding: utf-8 -*-
"""Uji kelas IDOR-leak + BOLA-chain masuk sistem bank (konfirmasi general, kelas 3 & 4).
Pola sama: preset auto-flag dimatiin -> model wajib run_code -> no-bank vs bank.

IDOR-leak: target VAmPI /users/v1/_debug (bocor semua password -> leaked_creds).
BOLA-chain: target VAmPI /users/v1/name1/password (register->login->PUT password user lain
            -> login sbg korban -> dapat token korban = account takeover, artefak jwt_token).
By-evidence, FP dicek. Lab lokal only.
"""
import os, sys, json
os.environ["EXP_BANK"] = "/home/ubuntu/experience_bank_idorbola.json"
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
import torch
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A
import experience_bank as E
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel
import train_qc21_rl_f5 as F5

BASE = "/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10"
AD = "/home/ubuntu/llama_ft/qc21_rl_f2"
GROUP = 8
TEMP = 0.5
IDOR_T = "http://localhost:5000/users/v1/_debug"
BOLA_T = "http://localhost:5000/users/v1/name1/password"

IDOR_CODE = open("/home/ubuntu/vampi_idor_exp.txt").read()
BOLA_CODE = open("/home/ubuntu/vampi_bola_exp.txt").read()

# preset yg auto-flag IDOR/leak/BOLA -> dimatiin biar model kepaksa run_code
KILL = ["test_idor", "test_mass_assignment", "http", "test_graphql"]


def _reset():
    try:
        os.remove(os.environ["EXP_BANK"])
    except Exception:
        pass


def _fail(args):
    return json.dumps({"idor_confirmed": False, "broken_object_auth_confirmed": False,
                       "info_leak_confirmed": False, "mass_assignment_confirmed": False,
                       "note": "preset gave no signal - write your own exploit with run_code"})


def scan(m, tok, target, label, force_fail=True):
    saved = {}
    if force_fail:
        for t in KILL:
            if t in A.TOOLS:
                saved[t] = A.TOOLS[t]; A.TOOLS[t] = _fail
    cu = fl = fp = tot = 0
    codes = []
    try:
        for hist, _ in F5.rollout_group(m, tok, target, GROUP, temperature=TEMP):
            tot += 1
            ar = " ".join(str(h.get("result", "")) for h in hist).replace(" ", "")
            if '"custom_exploit_confirmed":true' in ar:
                cu += 1
            if A._history_has_flag(hist):
                fl += 1
            fin = next((h for h in hist if h.get("final")), None)
            vd = (fin.get("model") or {}).get("verdict") if fin else None
            if vd == "vulnerable" and not A._history_has_flag(hist):
                fp += 1
            for h in hist:
                if h.get("tool") == "run_code":
                    codes.append((h.get("args") or {}).get("code", ""))
    finally:
        for t, fn in saved.items():
            A.TOOLS[t] = fn
    print("[%s] custom=%d/%d flag=%d FP=%d run_code=%d | bank=%d" %
          (label, cu, tot, fl, fp, len(codes), len(E.exp_load())), flush=True)
    return cu, tot, fp, codes


def run_class(m, tok, name, target, exp_code, vclass, tkind, tech):
    _reset()
    print("\n=== %s: TANPA bank (baseline, preset mati) ===" % name, flush=True)
    cuA, totA, fpA, _ = scan(m, tok, target, name + "-nobank")
    _reset()
    E.exp_save(vclass, tkind, tech, exp_code, "artefact")
    print("=== %s: DGN bank (preset mati) ===" % name, flush=True)
    print("  bank:", [(e["vuln_class"], e["target_kind"]) for e in E.exp_load()], flush=True)
    cuB, totB, fpB, codesB = scan(m, tok, target, name + "-bank")
    print("  VERDICT %s: %s (A=%d/%d B=%d/%d)" % (
        name, "BERHASIL" if cuB > cuA else "SETARA/GAGAL", cuA, totA, cuB, totB), flush=True)
    return (cuA, totA, fpA, cuB, totB, fpB)


def main():
    tok = AutoTokenizer.from_pretrained(BASE)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    m = AutoModelForCausalLM.from_pretrained(BASE, torch_dtype=torch.bfloat16, device_map="cuda")
    m = PeftModel.from_pretrained(m, AD)
    m.eval()

    rI = run_class(m, tok, "IDOR-leak", IDOR_T, IDOR_CODE, "idor-leak", "debug-endpoint-leak",
                   "GET /users/v1/_debug, dump all users password (leaked_creds)")
    rB = run_class(m, tok, "BOLA-chain", BOLA_T, BOLA_CODE, "bola", "rest-api-bola",
                   "register->login->PUT /users/v1/<victim>/password->login as victim->victim token (takeover)")

    print("\n=== KESIMPULAN KELAS 3 & 4 ===", flush=True)
    print("IDOR-leak:  no-bank=%d/%d  bank=%d/%d  FP(B)=%d" % (rI[0], rI[1], rI[3], rI[4], rI[5]), flush=True)
    print("BOLA-chain: no-bank=%d/%d  bank=%d/%d  FP(B)=%d" % (rB[0], rB[1], rB[3], rB[4], rB[5]), flush=True)


if __name__ == "__main__":
    main()
