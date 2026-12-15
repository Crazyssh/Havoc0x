import inspect, trl
from trl import GRPOTrainer, GRPOConfig
src = inspect.getsource(GRPOTrainer)

# docstring kelas (biasanya jelasin rollout_func & environment_factory)
doc = GRPOTrainer.__doc__ or ""
for kw in ["rollout_func", "environment_factory", "reward_func"]:
    i = doc.find(kw)
    if i >= 0:
        print("=== DOC %s ===" % kw)
        print(doc[i:i+500])
        print()

# cari pemakaian rollout_func di source
print("=== SOURCE rollout_func usage ===")
for m in range(len(src)):
    pass
i = src.find("rollout_func")
while i >= 0:
    seg = src[i:i+200].replace("\n", " ")
    print(seg[:200])
    print("--")
    i = src.find("rollout_func", i+1)
    if i > 40000: break
