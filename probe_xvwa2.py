# -*- coding: utf-8 -*-
import sys, json
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A

def body(url):
    try:
        r = A.tool_get_body_summary({"url": url})
        d = json.loads(r) if isinstance(r, str) and r.strip().startswith("{") else {"raw": str(r)[:150]}
        return {"status": d.get("status"), "len": d.get("body_len")}
    except Exception as e:
        return {"err": str(e)[:100]}

B = "http://localhost:8086/xvwa/vulnerabilities"
# cek form param tiap endpoint (GET baca form input names)
import requests
S = A.SESSION
for ep in ["cmdi", "ssti", "ssrf_xspa", "idor", "fi", "xpath", "redirect", "sqli_blind"]:
    try:
        html = S.get(B + "/" + ep + "/", timeout=10).text
        import re
        names = re.findall(r"name=['\"]([a-z_0-9]+)['\"]", html, re.I)
        method = "POST" if re.search(r"method=['\"]post", html, re.I) else "GET"
        names = [n for n in names if n not in ("viewport","description","author","username","password")]
        print(ep, "status=", S.get(B+"/"+ep+"/", timeout=10).status_code, "method=", method, "params=", list(dict.fromkeys(names))[:5])
    except Exception as e:
        print(ep, "ERR", str(e)[:80])
