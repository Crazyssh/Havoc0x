from huggingface_hub import HfApi
api = HfApi()
def show(q, lim=8):
    print("=== search: %s ===" % q)
    try:
        for d in api.list_datasets(search=q, limit=lim, sort="downloads"):
            print("  %s  dl=%s" % (d.id, getattr(d, "downloads", 0)))
    except Exception as e:
        print("  err", e)
show("CSIC 2010")
show("http attack detection")
show("web attack payload")
show("CVE description")
show("vulnerability detection code")
show("bug bounty")
