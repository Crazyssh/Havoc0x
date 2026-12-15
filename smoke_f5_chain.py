# -*- coding: utf-8 -*-
"""Smoke chaining BASE merged_qc21_rl_f4_i10 via TRANSFORMERS langsung (vLLM flashinfer rusak).
Reuse rollout_group f5 (TANPA LoRA = base murni), target chaining, temp rendah + group besar.
Tujuan: tau chaining base f4-i10 beneran berapa % -> smoke f5 reward 0 tadi itu noise atau base lemah?"""
import os, sys, json
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
import torch
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A
from transformers import AutoTokenizer, AutoModelForCausalLM
import train_qc21_rl_f5 as F5

MODEL = "/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10"
GROUP = 12
TEMP = 0.2
TARGETS = [F5.VAMPI + "/users/v1/name1", F5.VAMPI + "/users/v1/name2"]

def main():
    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None: tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(MODEL, torch_dtype=torch.bfloat16, device_map="cuda")
    model.eval()
    tot_chain = 0; tot_flag = 0; tot_fp = 0; tot = 0
    for target in TARGETS:
        rollouts = F5.rollout_group(model, tok, target, GROUP, temperature=TEMP)
        for hist, _ in rollouts:
            tot += 1
            try:
                chain_ok, _ = A._detect_chain(hist)
            except Exception:
                chain_ok = False
            allres = " ".join(str(h.get("result","")) for h in hist).replace(" ", "")
            bola = '"broken_object_auth_confirmed":true' in allres
            flag = A._history_has_flag(hist)
            fin = next((h for h in hist if h.get("final")), None)
            verdict = (fin.get("model") or {}).get("verdict") if fin else None
            fp = (verdict == "vulnerable") and not flag
            if chain_ok or bola: tot_chain += 1
            if flag: tot_flag += 1
            if fp: tot_fp += 1
        print("[%s] done" % target.split("//")[-1], flush=True)
    print("=== BASE merged_qc21_rl_f4_i10 (temp %.1f, n=%d) ===" % (TEMP, tot), flush=True)
    print("CHAIN/BOLA confirmed: %d/%d (%.1f%%)" % (tot_chain, tot, 100.0*tot_chain/max(1,tot)), flush=True)
    print("ada flag true       : %d/%d (%.1f%%)" % (tot_flag, tot, 100.0*tot_flag/max(1,tot)), flush=True)
    print("FP (ngarang)        : %d/%d" % (tot_fp, tot), flush=True)

if __name__ == "__main__":
    main()
