from datasets import load_dataset

def peek(name, split="train", n=1):
    print("\n========== %s ==========" % name)
    try:
        ds = load_dataset(name, split=split, streaming=True)
        it = iter(ds)
        row = next(it)
        print("COLUMNS:", list(row.keys()))
        for k, v in row.items():
            print("  %s: %s" % (k, str(v)[:160]))
    except Exception as e:
        print("ERR:", repr(e)[:300])

peek("bridge4/CSIC2010_dataset_classification")
peek("Q-b1t/CVE_NORMALIZED_DESCRIPTION_CVSS_MAPPING")
peek("0xn0cta/bugbounty-hunter-v1")
peek("Kicaulah/bugbounty-reports-synthetic")
