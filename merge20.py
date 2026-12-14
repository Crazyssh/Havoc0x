import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel
MODEL = "Qwen/Qwen2.5-Coder-7B-Instruct"
ADAPTER = "/home/ubuntu/llama_ft/qwen_coder20"
MERGED = "/home/ubuntu/llama_ft/merged_qwen_coder20"
print("[merge] load base CPU...", flush=True)
base = AutoModelForCausalLM.from_pretrained(MODEL, torch_dtype=torch.bfloat16, device_map="cpu")
tok = AutoTokenizer.from_pretrained(MODEL)
print("[merge] apply adapter...", flush=True)
m = PeftModel.from_pretrained(base, ADAPTER)
m = m.merge_and_unload()
print("[merge] save...", flush=True)
m.save_pretrained(MERGED, safe_serialization=True, max_shard_size="5GB")
tok.save_pretrained(MERGED)
print("[done] merged ->", MERGED, flush=True)
