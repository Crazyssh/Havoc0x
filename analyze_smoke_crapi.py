import json
recs = [json.loads(l) for l in open("/home/ubuntu/smoke_crapi.jsonl", encoding="utf-8")]
print(f"total={len(recs)}")
nv = 0
FLAGK = ["broken_object_auth_confirmed","idor_confirmed","info_leak_confirmed","sql_error_signature","xss_unescaped","cmd_injection_confirmed","mass_assignment_confirmed","custom_exploit_confirmed"]
for r in sorted(recs, key=lambda x: x.get("episode", 0)):
    ep = r.get("episode"); tgt = (r.get("target") or "")[-30:]
    tools = []; flags = set(); verdict = None
    for h in r.get("transcript", []):
        t = h.get("tool")
        if t: tools.append(t)
        res = h.get("result") or ""
        if isinstance(res, str):
            for k in FLAGK:
                if f'"{k}": true' in res:
                    flags.add(k)
        if h.get("final"):
            verdict = (h.get("model") or {}).get("verdict")
    if verdict == "vulnerable": nv += 1
    print(f"ep{ep} [{tgt}] v={verdict} flags={sorted(flags)} tools={tools}")
print(f"\nVULNERABLE={nv}/{len(recs)}")
