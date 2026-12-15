# -*- coding: utf-8 -*-
"""Smoke SEEDER Tahap 2: JWT-forge + IDOR-leak. Baseline vs ON. Target crAPI + VAmPI chain. Juara f2."""
import os, sys
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF","expandable_segments:True")
import torch
sys.path.insert(0,"/home/ubuntu")
import agentic_selfplay_vllm as A
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel
import train_qc21_rl_f5 as F5
BASE="/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10"; AD="/home/ubuntu/llama_ft/qc21_rl_f2"
GROUP=8; TEMP=0.4
TARGETS=["http://localhost:8888/workshop/api/shop/orders/1", F5.VAMPI+"/users/v1/login"]
_real=A._exploit_seeder
def _noop(*a,**k): return ""
def run(label, tok, m, on):
    A._exploit_seeder = _real if on else _noop
    tot=cu=fl=fp=0
    for target in TARGETS:
        for hist,_ in F5.rollout_group(m,tok,target,GROUP,temperature=TEMP):
            tot+=1
            ar=" ".join(str(h.get("result","")) for h in hist).replace(" ","")
            cust=chr(34)+"custom_exploit_confirmed"+chr(34)+":true" in ar
            anyflag=A._history_has_flag(hist)
            fin=next((h for h in hist if h.get("final")),None)
            vd=(fin.get("model") or {}).get("verdict") if fin else None
            if cust: cu+=1
            if anyflag: fl+=1
            if vd=="vulnerable" and not anyflag: fp+=1
    print("[%s] n=%d | custom=%d(%.0f%%) anyflag=%d(%.0f%%) FP=%d" % (label,tot,cu,100.0*cu/tot,fl,100.0*fl/tot,fp), flush=True)
def main():
    tok=AutoTokenizer.from_pretrained(BASE)
    if tok.pad_token is None: tok.pad_token=tok.eos_token
    m=AutoModelForCausalLM.from_pretrained(BASE,torch_dtype=torch.bfloat16,device_map="cuda")
    m=PeftModel.from_pretrained(m,AD); m.eval()
    run("BASELINE seeder-OFF", tok, m, False)
    run("SEEDER-ON T2",        tok, m, True)
if __name__=="__main__": main()
