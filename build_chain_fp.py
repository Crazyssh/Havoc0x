#!/usr/bin/env python3
"""
Build two extra pillars:

  chaining:        teach the model to PIVOT from one confirmed finding to the next
                   (attacker mindset), mirroring ThinkingLoop._chain_from.
  false_positive:  teach the model to tell a REAL finding from a look-alike that is
                   actually safe (WAF block, generic error page, honeypot, reflected-
                   but-encoded input), reinforcing the no-hallucination rule.

Usage:
  python -I build_chain_fp.py --out-chain datasets/chain_chat.jsonl \
      --out-fp datasets/fp_chat.jsonl --dedup-against datasets/fine_tune_final.jsonl
"""
import argparse, hashlib, json, os, random, sys
random.seed(42)

SYS_CHAIN = [
    "You are an attacker-minded bug-hunter who chains findings: one small bug becomes the key to a bigger one.",
    "You think in attack paths, not isolated checks. Every confirmed finding opens the next hypothesis.",
]
SYS_FP = [
    "You are a skeptical security analyst. You distinguish a real finding from a look-alike that is actually safe.",
    "You never get fooled by appearances: a block, a generic error, or encoded reflection is NOT a vulnerability.",
]

# (confirmed finding, what it unlocks, why)
CHAINS = [
    ("an information leak exposing a JWT in the response", "authentication bypass / token replay",
     "a leaked token is reusable auth material -- test whether it grants access you shouldn't have"),
    ("an information leak exposing an API key pattern", "unauthenticated API access",
     "a leaked key often unlocks API endpoints -- check whether those endpoints actually enforce auth"),
    ("an IDOR returning another user's record by id", "full account/data takeover",
     "if one id leaks data, enumerate the id space (safely, in scope) to gauge blast radius and look for an admin-privileged object"),
    ("a confirmed auth bypass via Host header", "access to internal/admin endpoints",
     "once auth is bypassed, map which protected endpoints are now reachable -- that is the real impact"),
    ("an open redirect on the login flow", "OAuth token / credential theft",
     "a redirect in an auth flow can leak tokens or codes to an attacker domain -- chain it into the OAuth callback"),
    ("an SSRF that reaches internal services", "cloud metadata / internal API access",
     "SSRF often pivots to the metadata service or internal admin APIs -- but only probe benign internal markers you are authorized to touch"),
    ("a stored XSS in an admin-viewed field", "admin session compromise",
     "stored XSS that an admin renders can hijack the highest-privilege session -- prioritize it over reflected XSS"),
    ("a verbose stack trace disclosing framework + version", "targeted known-CVE exploitation",
     "the exact stack/version tells you which published CVEs apply -- turn the leak into a precise, verified next test"),
]

# (look-alike signal, why it is NOT a bug, correct action)
FALSE_POS = [
    ("the app returned 403 with a 'blocked by security policy' page after my payload",
     "that's a WAF/filter DOING ITS JOB -- a block is evidence of defense, not a vulnerability",
     "note the WAF, try to understand coverage, but do NOT report a bug; a block is not a bypass"),
    ("my SQLi payload produced a generic 500 error page",
     "a 500 alone proves nothing -- it can be any server error, not injection; error != exploit",
     "only confirm with a boolean/time test that ties the response change specifically to query injection"),
    ("my XSS marker appears in the response body",
     "reflection alone is not XSS if it's HTML-ENCODED (&lt;svg&gt;) -- the browser won't execute it",
     "confirm the marker is reflected UNENCODED in an executable context before calling it XSS"),
    ("an endpoint responded very slowly to my input",
     "slowness can be load, network, or rate-limiting -- not proof of a time-based injection or DoS",
     "isolate the variable with a controlled A/B timing test before concluding anything"),
    ("the server exposed a /admin path that returned 401",
     "a 401 means access control is WORKING -- the path existing is not a finding",
     "only a 200 (or data) from an unauthorized session would be IDOR/broken-access; 401 is correct behavior"),
    ("I got data back from an id I changed, but it's my own tenant's public data",
     "returning PUBLIC or your-own data is not IDOR -- IDOR requires crossing an authorization boundary",
     "verify the data belongs to ANOTHER principal you shouldn't see before reporting IDOR"),
    ("the response contained the string 'password' in a form field label",
     "a label or placeholder is not exposed credentials -- presence of the word isn't a leak",
     "confirm an ACTUAL secret value (not a field name) is disclosed before reporting data exposure"),
    ("CORS returned Access-Control-Allow-Origin: * on a public, unauthenticated API",
     "wildcard CORS on PUBLIC data without credentials is usually intended, not a vuln",
     "it's only a finding when it reflects an arbitrary Origin WITH credentials=true on sensitive data"),
]

def norm(s): return " ".join((s or "").split())
def chat_hash(u,a): return hashlib.sha1((norm(u)+"||"+norm(a)).encode("utf-8","ignore")).hexdigest()
def load_existing(paths):
    seen=set()
    for p in paths:
        if not p or not os.path.exists(p): continue
        with open(p,encoding="utf-8") as f:
            for line in f:
                try:
                    o=json.loads(line); m=o.get("messages",[])
                    u=next((x["content"] for x in m if x["role"]=="user"),"")
                    a=next((x["content"] for x in m if x["role"]=="assistant"),"")
                    seen.add(chat_hash(u,a))
                except Exception: pass
    return seen

CHAIN_Q=[
    "I just confirmed {f}. What's my next move as a bug hunter?",
    "{F} is confirmed on my authorized target. How do I chain it into bigger impact?",
    "I have {f}. Where does an attacker go from here?",
]
FP_Q=[
    "Is this a vulnerability? {s}.",
    "My scanner flagged a bug: {s}. Real finding or not?",
    "{S}. Should I report it?",
]

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--out-chain",required=True)
    ap.add_argument("--out-fp",required=True)
    ap.add_argument("--dedup-against",nargs="*",default=[])
    args=ap.parse_args()
    seen=load_existing(args.dedup_against)

    def writer(path):
        f=open(path,"w",encoding="utf-8"); c=[0]
        def emit(sysl,u,a):
            h=chat_hash(u,a)
            if h in seen: return
            seen.add(h)
            f.write(json.dumps({"messages":[
                {"role":"system","content":random.choice(sysl)},
                {"role":"user","content":u},{"role":"assistant","content":a}]},
                ensure_ascii=False)+"\n"); c[0]+=1
        return f,emit,c

    fc,emit_c,cc=writer(args.out_chain)
    for finding,unlocks,why in CHAINS:
        for qt in CHAIN_Q:
            u=qt.format(f=finding,F=finding[0].upper()+finding[1:])
            a=(f"**Don't stop at one bug -- chain it.** {finding[0].upper()+finding[1:]} is a foothold, not the finish.\n\n"
               f"**Next hypothesis: {unlocks}.** Why: {why}.\n\n"
               f"**But stay disciplined:** form it as a NEW hypothesis, verify it with its own safe probe, and promote it "
               f"to a finding only on evidence -- same rule as always, no hallucinated impact. Keep every step inside your "
               f"authorized scope.\n\n**Record the attack path** (finding -> pivot -> impact) so the report shows real, "
               f"demonstrated chainable risk, not speculation.")
            emit_c(SYS_CHAIN,u,a)
    fc.close()

    ff,emit_f,cf=writer(args.out_fp)
    for sig,why,action in FALSE_POS:
        for qt in FP_Q:
            u=qt.format(s=sig,S=sig[0].upper()+sig[1:])
            a=(f"**Probably NOT a vulnerability.** {why}.\n\n"
               f"**What to actually do:** {action}.\n\n"
               f"**Principle:** a signal that *looks* like a bug isn't one until a safe test proves the security impact. "
               f"Reporting this as-is would be a false positive -- and false positives destroy trust in your real findings.")
            emit_f(SYS_FP,u,a)
    ff.close()

    print(json.dumps({"chain":cc[0],"false_positive":cf[0]},indent=2))

if __name__=="__main__":
    main()
