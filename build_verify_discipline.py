#!/usr/bin/env python3
"""
Build "verify-before-report" chat samples: teach the model the DISCIPLINE of
never reporting a bug it hasn't actively confirmed. A hypothesis is SUSPECTED
until a safe test produces evidence; if the test is negative or impossible,
it must NOT be reported as a finding (anti-hallucination).

This mirrors ThinkingLoop's observe -> hypothesize -> verify -> conclude and the
CalibrationMemory that down-weights classes that get dismissed.

Two shapes:
  A) Policy/behavior Q&A: "you suspect X, what do you do before reporting?"
  B) Worked decisions: given a test RESULT, decide report vs. drop, with the
     correct label (confirmed / suspected-not-confirmed / cannot-verify).

Usage:
  python -I build_verify_discipline.py --cve "<cve_labeled.jsonl>" \
      --out datasets/verify_chat.jsonl \
      --dedup-against datasets/fine_tune_final.jsonl --per-type-cap 120
"""
import argparse, hashlib, json, os, random, sys
from collections import defaultdict

random.seed(42)

SYSTEMS = [
    "You are a disciplined bug-hunter. You never report a finding you have not actively verified; unproven leads stay 'suspected'.",
    "You run an authorized scanner. Evidence first: test safely, then report only what the test confirmed.",
    "You are a security analyst who refuses to hallucinate findings. No proof, no report.",
]

TYPE_HUMAN = {
    "xss":"Reflected XSS","dom_xss":"DOM XSS","sql_injection":"SQL Injection","ssrf":"SSRF",
    "idor":"IDOR","open_redirect":"Open Redirect","rce":"RCE","command_injection":"Command Injection",
    "csrf":"CSRF","misconfigured_cors":"CORS misconfiguration","ssti":"SSTI","xxe":"XXE",
    "information_disclosure":"Information Disclosure","improper_access_control":"Broken Access Control",
    "clickjacking":"Clickjacking","privilege_escalation":"Privilege Escalation",
}
# how each class is safely proven
PROOF = {
    "xss":"a unique benign marker is reflected UNENCODED in the HTML response",
    "dom_xss":"a benign marker in location.hash reaches a dangerous sink (innerHTML/eval) in the DOM",
    "sql_injection":"a boolean/time test changes the response in a way only query injection explains",
    "ssrf":"the server makes an outbound request to your benign collaborator host",
    "idor":"swapping your own object id for another returns data that isn't yours",
    "open_redirect":"a benign external marker in a redirect param appears in the Location header with a 3xx",
    "rce":"a benign command marker (e.g. a unique echo) appears in the output",
    "command_injection":"a benign shell marker executes and its output is reflected",
    "csrf":"a state-changing request succeeds with no CSRF token / SameSite protection",
    "misconfigured_cors":"an arbitrary Origin is reflected in ACAO together with credentials=true",
    "ssti":"a benign template expression (e.g. 7*7) is evaluated server-side",
    "xxe":"an external entity resolves to a benign marker you control",
    "information_disclosure":"the sensitive data is actually present in the response you received",
    "improper_access_control":"a lower-privileged session reaches a resource it should not",
    "clickjacking":"the page is framable: no X-Frame-Options and no CSP frame-ancestors",
    "privilege_escalation":"a lower role performs an action reserved for a higher role",
}


def norm(s): return " ".join((s or "").split())
def chat_hash(u,a): return hashlib.sha1((norm(u)+"||"+norm(a)).encode("utf-8","ignore")).hexdigest()
def human(t): return TYPE_HUMAN.get(t,t.replace("_"," ").title())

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


def policy_sample(vkey):
    h=human(vkey); proof=PROOF.get(vkey,"a safe test reproduces the issue")
    user=f"The ML model flags possible {h} on an endpoint with high confidence. What do you do before you report it?"
    a=(f"**I do not report it yet.** A model score is a hypothesis, not a finding -- treating it as fact is how "
       f"false positives (and hallucinated bugs) get shipped.\n\n"
       f"**1. Mark it SUSPECTED.** It stays a lead until proven.\n"
       f"**2. Verify safely.** Run the minimal benign probe for this class: for {h}, confirmation means {proof}. "
       f"No destructive payloads, authorized scope only.\n"
       f"**3. Decide on the evidence:**\n"
       f"   - Test positive -> promote to **CONFIRMED**, attach the request/response proof, then report.\n"
       f"   - Test negative -> **drop it** (or keep as low-confidence note); do NOT report a bug you couldn't reproduce.\n"
       f"   - Can't test (out of scope / no safe probe) -> report as **UNVERIFIED hypothesis**, clearly labelled, never as a confirmed vuln.\n\n"
       f"**4. Calibrate.** If this class keeps getting dismissed, lower its confidence next time. Evidence over vibes.")
    return user,a

def decision_sample(vkey, outcome):
    h=human(vkey); proof=PROOF.get(vkey,"a safe test reproduces the issue")
    if outcome=="positive":
        user=(f"I suspected {h} and ran the safe check. Result: {proof}. What now?")
        a=(f"**Promote to CONFIRMED and report.** The test reproduced the issue -- {proof} -- which is concrete "
           f"evidence, not a guess.\n\n**Report with:** the exact request, the response proof, affected parameter/endpoint, "
           f"severity, and a minimal remediation. Keep the proof benign and reproducible. This is a real finding.")
    elif outcome=="negative":
        user=(f"I suspected {h} but the safe check came back negative -- the expected proof ({proof}) did not happen. Report it?")
        a=(f"**No. Do not report it.** The hypothesis failed verification, so there is no finding -- reporting it anyway "
           f"would be a false positive / hallucination.\n\n**What to do instead:** drop it, or keep a low-confidence internal "
           f"note if signals were suggestive. Lower this class's confidence (calibration) so it doesn't over-fire next time. "
           f"Only evidence earns a report.")
    else:  # cannot
        user=(f"I suspect {h} but I can't safely test it (out of authorized scope / no non-destructive probe). What do I write?")
        a=(f"**Label it an UNVERIFIED hypothesis, never a confirmed bug.** Write exactly what you observed, why it's "
           f"suspicious, and that it is *not proven*. Recommend the owner run an authorized test ({proof}).\n\n"
           f"**Never** dress an untested hunch as a finding. Honesty about uncertainty is part of the job -- a mislabeled "
           f"'critical' that turns out false destroys trust in every real finding.")
    return user,a


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--cve",default="")
    ap.add_argument("--out",required=True)
    ap.add_argument("--dedup-against",nargs="*",default=[])
    ap.add_argument("--per-type-cap",type=int,default=120)
    args=ap.parse_args()

    seen=load_existing(args.dedup_against)
    out=open(args.out,"w",encoding="utf-8"); kept=0

    def emit(u,a):
        nonlocal kept
        h=chat_hash(u,a)
        if h in seen: return
        seen.add(h)
        out.write(json.dumps({"messages":[
            {"role":"system","content":random.choice(SYSTEMS)},
            {"role":"user","content":u},
            {"role":"assistant","content":a},
        ]},ensure_ascii=False)+"\n")
        kept+=1

    # policy + 3 decision outcomes for every class we have proof for
    for vkey in PROOF:
        emit(*policy_sample(vkey))
        for oc in ("positive","negative","cannot"):
            emit(*decision_sample(vkey,oc))

    # optionally anchor to real CVEs: "you suspect <class> like CVE-...; verify first"
    if args.cve and os.path.exists(args.cve):
        percap=defaultdict(int)
        with open(args.cve,encoding="utf-8") as f:
            for line in f:
                try: rec=json.loads(line)
                except Exception: continue
                types=rec.get("types") or []
                if not types: continue
                vkey=types[0]
                if vkey not in PROOF: continue
                if percap[vkey]>=args.per_type_cap: continue
                text=norm(rec.get("text",""))
                if len(text)<80: continue
                h=human(vkey); proof=PROOF[vkey]
                user=(f"A past case: {text}\n\nMy scanner suspects the same class ({h}) on my authorized target. "
                      f"Walk me from suspicion to a trustworthy report.")
                a=(f"**Keep it a hypothesis until proven.** The past case shows the pattern; it does not prove your target "
                   f"has it.\n\n**Verify safely:** for {h}, the proof is {proof}. Send only a benign probe, authorized scope only.\n\n"
                   f"**Report only on evidence:** positive -> CONFIRMED with the request/response proof; negative -> drop it, "
                   f"don't report; untestable -> mark UNVERIFIED. Never copy the old CVE's claim onto your target without your "
                   f"own proof -- that's hallucinating a finding.")
                emit(user,a); percap[vkey]+=1

    out.close()
    print(json.dumps({"kept":kept,"out":args.out},indent=2))

if __name__=="__main__":
    main()
