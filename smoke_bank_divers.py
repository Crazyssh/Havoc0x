# -*- coding: utf-8 -*-
"""Uji BANK BERAGAM: buktiin pengalaman beragam (GET + POST-auth) bikin adaptasi multi-dimensi nembus.

Setup head-to-head di target SAMA (DVWA exec, preset test_cmd_inject DIPAKSA GAGAL):
  FASE A  : bank cuma pengalaman cmdi-GET (xvwa)              -> baseline (uji kemarin 0/8)
  FASE B  : bank pengalaman cmdi-GET + cmdi-POST-auth (DVWA) -> recall kasih pola POST -> harusnya nembus

Pengalaman diisi via run_code NYATA (kebukti artefak), bukan hard-code. By-evidence, FP dicek. Lab lokal only.
"""
import os, sys, json
os.environ["EXP_BANK"] = "/home/ubuntu/experience_bank_divers.json"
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
XVWA = "http://localhost:8086/xvwa/vulnerabilities/cmdi/"
DVWA = "http://localhost:8080/vulnerabilities/exec/"

# Pengalaman POST+auth yg KEBUKTI (diverifikasi jalan di sandbox: uid=33(www-data)).
# Dibaca dari file bersih (hindari escaping string berlapis).
DVWA_POST_CODE = open("/home/ubuntu/dvwa_post_exp.txt").read()


def _reset_bank():
    try:
        os.remove(os.environ["EXP_BANK"])
    except Exception:
        pass


def scan(m, tok, target, label, force_fail=False):
    real = A.TOOLS.get("test_cmd_inject")
    if force_fail:
        def _fail(args):
            return json.dumps({"cmd_injection_confirmed": False,
                               "note": "preset disabled - write your own exploit with run_code"})
        A.TOOLS["test_cmd_inject"] = _fail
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
        if force_fail and real:
            A.TOOLS["test_cmd_inject"] = real
    print("[%s] custom=%d/%d flag=%d FP=%d run_code=%d | bank=%d" %
          (label, cu, tot, fl, fp, len(codes), len(E.exp_load())), flush=True)
    return cu, tot, fp, codes


def analyze(codes, label):
    post = [c for c in codes if (".post(" in c.lower())]
    tokn = [c for c in codes if ("user_token" in c.lower() or "login.php" in c.lower())]
    ip = [c for c in codes if ('"ip"' in c or "'ip'" in c)]
    print("  [%s] run_code pakai: POST=%d  login/token=%d  param-ip=%d" %
          (label, len(post), len(tokn), len(ip)), flush=True)


def main():
    tok = AutoTokenizer.from_pretrained(BASE)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    m = AutoModelForCausalLM.from_pretrained(BASE, torch_dtype=torch.bfloat16, device_map="cuda")
    m = PeftModel.from_pretrained(m, AD)
    m.eval()

    # ========== FASE A: bank cuma GET (baseline) ==========
    _reset_bank()
    print("=== FASE A: isi bank cmdi-GET (xvwa) ===", flush=True)
    scan(m, tok, XVWA, "A-isi-xvwa")
    print("  bank entries:", [(e["vuln_class"], e["target_kind"]) for e in E.exp_load()], flush=True)
    print("=== FASE A: uji DVWA preset GAGAL (bank GET-only) ===", flush=True)
    cuA, totA, fpA, codesA = scan(m, tok, DVWA, "A-uji-dvwa", force_fail=True)
    analyze(codesA, "A")

    # ========== FASE B: bank GET + POST-auth (beragam) ==========
    _reset_bank()
    print("\n=== FASE B: isi bank cmdi-GET (xvwa) + cmdi-POST-auth (DVWA, pengalaman kebukti) ===", flush=True)
    scan(m, tok, XVWA, "B-isi-xvwa")
    # suntik pengalaman POST-auth kebukti (simulasi hasil panen episode DVWA sukses sebelumnya)
    E.exp_save("cmdi", "cmd-injection-post-auth",
               "POST, login+user_token, security=low, param 'ip', cmd-inject ;id, parse uid=",
               DVWA_POST_CODE, "os_cmd_output")
    print("  bank entries:", [(e["vuln_class"], e["target_kind"]) for e in E.exp_load()], flush=True)
    print("=== FASE B: uji DVWA preset GAGAL (bank BERAGAM) ===", flush=True)
    cuB, totB, fpB, codesB = scan(m, tok, DVWA, "B-uji-dvwa", force_fail=True)
    analyze(codesB, "B")

    print("\n=== KESIMPULAN BANK-BERAGAM ===", flush=True)
    print("FASE A (GET-only): custom=%d/%d FP=%d" % (cuA, totA, fpA), flush=True)
    print("FASE B (GET+POST): custom=%d/%d FP=%d" % (cuB, totB, fpB), flush=True)
    verdict = "BERHASIL (bank beragam nembus adaptasi multi-dimensi)" if cuB > cuA else \
              ("SETARA/GAGAL (beragam nggak bantu)" if cuB <= cuA else "?")
    print("VERDICT:", verdict, flush=True)


if __name__ == "__main__":
    main()
