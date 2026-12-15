# -*- coding: utf-8 -*-
"""7B+seeder vs 32B+seeder: apakah 32B ADAPTASI seeder lebih pinter (bantu di EKSEKUSI)?
Pakai rollout_group f5 (ada nudge+seeder). Target nantang: cmdi + JWT + IDOR."""
import os, sys, argparse
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF","expandable_segments:True")
import torch
sys.path.insert(0,"/home/ubuntu")
import agentic_selfplay_vllm as A
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel
import train_qc21_rl_f5 as F5
GROUP=6; TEMP=0.4
TARGETS=["http://localhost:8086/xvwa/vulnerabilities/cmdi/",
         "http://localhost:5000/users/v1/login",
         "http://localhost:8888/workshop/api/shop/orders/1"]
def evalm(name, base, adapter=None):
    tok=AutoTokenizer.from_pretrained(base)
    if tok.pad_token is None: tok.pad_token=tok.eos_token
    m=AutoModelForCausalLM.from_pretrained(base,torch_dtype=torch.bfloat16,device_map="cuda")
    if adapter: m=PeftModel.from_pretrained(m,adapter)
    m.eval()
    tot=cu=fl=code=fp=0
    for target in TARGETS:
        for hist,_ in F5.rollout_group(m,tok,target,GROUP,temperature=TEMP):
            tot+=1
            ar=" ".join(str(h.get("result","")) for h in hist).replace(" ","")
            if chr(34)+"custom_exploit_confirmed"+chr(34)+":true" in ar: cu+=1
            if A._history_has_flag(hist): fl+=1
            if any(h.get("tool")=="run_code" for h in hist): code+=1
            fin=next((h for h in hist if h.get("final")),None)
            vd=(fin.get("model") or {}).get("verdict") if fin else None
            if vd=="vulnerable" and not A._history_has_flag(hist): fp+=1
    del m; torch.cuda.empty_cache()
    print("[%s] n=%d | custom=%d(%.0f%%) flag=%d(%.0f%%) run_code=%d FP=%d" % (
        name,tot,cu,100.0*cu/tot,fl,100.0*fl/tot,code,fp), flush=True)
if __name__=="__main__":
    ap=argparse.ArgumentParser(); ap.add_argument("--which",default="both"); a=ap.parse_args()
    # 7B pakai adapter juara f2 (biar fair: 7B terbaik) vs 32B base polos (+seeder)
    if a.which in ("7b","both"): evalm("7B+f2+seeder","/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10","/home/ubuntu/llama_ft/qc21_rl_f2")
    if a.which in ("32b","both"): evalm("32B-base+seeder","Qwen/Qwen2.5-Coder-32B-Instruct")
