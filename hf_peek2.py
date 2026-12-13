from datasets import load_dataset

print("===== 0xn0cta samples (cek garbage) =====")
ds = load_dataset("0xn0cta/bugbounty-hunter-v1", split="train", streaming=True)
for i, r in enumerate(ds):
    a = (r.get("assistant") or "")
    u = (r.get("user") or "")
    clean = not any(x in a for x in ["gtm.start", "getElementsByTagName", "<script", "function (w"])
    print("[%d] clean=%s U: %s" % (i, clean, u[:70]))
    if clean:
        print("    A:", a[:160])
    if i >= 8: break

print("\n===== Kicaulah severity_triage =====")
try:
    ds2 = load_dataset("Kicaulah/bugbounty-reports-synthetic", "severity_triage", split="train", streaming=True)
    r = next(iter(ds2))
    print("COLUMNS:", list(r.keys()))
    for k, v in r.items():
        print("  %s: %s" % (k, str(v)[:180]))
except Exception as e:
    print("ERR:", repr(e)[:200])

print("\n===== Kicaulah remediation =====")
try:
    ds3 = load_dataset("Kicaulah/bugbounty-reports-synthetic", "remediation", split="train", streaming=True)
    r = next(iter(ds3))
    print("COLUMNS:", list(r.keys()))
    for k, v in r.items():
        print("  %s: %s" % (k, str(v)[:180]))
except Exception as e:
    print("ERR:", repr(e)[:200])
