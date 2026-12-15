p = "/home/ubuntu/train_qc21_rl_32b.py"
s = open(p).read()
s = s.replace('MODEL = "/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10"',
              'MODEL = "Qwen/Qwen2.5-Coder-32B-Instruct"')
s = s.replace("ITERS_TOTAL = 700", "ITERS_TOTAL = 30")
s = s.replace("P1_END = 210", "P1_END = 30")
s = s.replace("P2_END = 490", "P2_END = 30")
s = s.replace("r=64, lora_alpha=128", "r=16, lora_alpha=32")
s = s.replace('ap.add_argument("--group", type=int, default=16)',
              'ap.add_argument("--group", type=int, default=8)')
s = s.replace('ap.add_argument("--save-every", type=int, default=25)',
              'ap.add_argument("--save-every", type=int, default=15)')
s = s.replace('ap.add_argument("--out", default="/home/ubuntu/llama_ft/qc21_rl_f5")',
              'ap.add_argument("--out", default="/home/ubuntu/llama_ft/qc21_rl_32b")')
open(p, "w").write(s)
print("PATCH 32B OK")
