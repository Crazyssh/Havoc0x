#!/usr/bin/env python3
"""
Build a SMALL, SHARP reasoning dataset that teaches the model to:
  (1) THINK step-by-step like a bug hunter (observe -> hypothesize -> verify -> conclude),
  (2) TRANSFER patterns from old/known CVEs to NEW, unseen targets (generalize).

Source of truth: the real CVE corpus (vuln_types/cve_labeled.jsonl, 2020-2026) plus a
capped slice of confirmed-vulnerable code/payload samples. We deliberately do NOT dump
the 1.27M "safe C code" rows — quality of reasoning over quantity.

Output: chat format {messages:[system,user,assistant]}.

Usage:
  python build_reasoning_dataset.py \
      --cve   "/path/Data set.../vuln_types/cve_labeled.jsonl" \
      --vuln-code "/path/Data set.../unified/train.jsonl" \
      --out   datasets/reasoning_chat.jsonl \
      --dedup-against datasets/fine_tune_data_v3.jsonl \
      --per-type-cap 400 --max-vuln-code 12000

Reads only the files given as arguments. Imports nothing from the data folder.
Run with:  python -I build_reasoning_dataset.py ...
"""
import argparse, hashlib, json, os, random, sys, re
from collections import defaultdict

random.seed(42)

SYSTEMS = [
    "You are an elite bug-hunter. You reason step by step and generalize from known vulnerability patterns to find new ones.",
    "You are a senior application security researcher who thinks out loud: observe, hypothesize, verify, conclude.",
    "You are a penetration tester mentoring a junior. You teach the reasoning, not just the answer.",
    "You are a security analyst who turns one known bug into a hunting checklist for a whole class of bugs.",
]

TYPE_HUMAN = {
    "xss": "Cross-Site Scripting", "dom_xss": "DOM-based XSS", "sql_injection": "SQL Injection",
    "blind_sql_injection": "Blind SQL Injection", "rce": "Remote Code Execution",
    "command_injection": "Command Injection", "os_command_injection": "OS Command Injection",
    "ssrf": "Server-Side Request Forgery", "xxe": "XML External Entity", "idor": "Insecure Direct Object Reference",
    "idor2": "Insecure Direct Object Reference", "csrf": "Cross-Site Request Forgery",
    "open_redirect": "Open Redirect", "ssti": "Server-Side Template Injection",
    "file_inclusion": "File Inclusion", "insecure_deserialization": "Insecure Deserialization",
    "deserialization_rce": "Deserialization leading to RCE", "privilege_escalation": "Privilege Escalation",
    "improper_access_control": "Broken Access Control", "inadequate_authorization": "Broken Authorization",
    "information_disclosure": "Information Disclosure", "clickjacking": "Clickjacking",
    "misconfigured_cors": "CORS Misconfiguration", "session_fixation": "Session Fixation",
    "api_key_exposure": "API Key / Secret Exposure", "business_logic": "Business Logic Flaw",
}

# Where a given class usually lives / what to probe — the hunting intuition.
HUNT_HINTS = {
    "xss": ("any place user input is reflected into HTML/JS without encoding",
            "search parameters, error messages, profile fields, URL fragments rendered by JS"),
    "dom_xss": ("client-side sinks like innerHTML, document.write, eval, location fed by location.hash/search",
                "front-end routes, hash-based navigation, templating that trusts the URL"),
    "sql_injection": ("user input concatenated into a query",
                      "search, filters, sort params, login forms, id lookups, export endpoints"),
    "ssrf": ("server fetching a URL the user controls",
             "webhooks, URL preview, PDF/image render-from-URL, import-from-URL, cloud metadata (169.254.169.254)"),
    "idor": ("object references (ids) in the request not re-checked against the caller",
             "/api/users/{id}, /orders/{id}, file downloads by id, sequential or guessable identifiers"),
    "ssrf_default": ("server-side outbound requests", "any URL/host/port the client can influence"),
    "rce": ("user input reaching an interpreter, template, or OS call",
            "file upload + include, template rendering, deserialization, command builders"),
    "command_injection": ("user input passed to a shell",
                          "ping/host tools, file conversion, backup/export features, filename handling"),
    "idor2": ("object references not re-authorized", "same as IDOR"),
    "open_redirect": ("a redirect target taken from user input",
                      "?next=, ?url=, ?returnTo=, login/logout flows, OAuth callbacks"),
    "misconfigured_cors": ("Access-Control-Allow-Origin reflecting the Origin with credentials",
                           "APIs that echo Origin, wildcard + credentials, null origin trust"),
}


def norm(s): return " ".join((s or "").split())
def chat_hash(u, a): return hashlib.sha1((norm(u)+"||"+norm(a)).encode("utf-8","ignore")).hexdigest()

def human_type(t): return TYPE_HUMAN.get(t, t.replace("_", " ").title())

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


# ---------- builder 1: reason about a single real CVE ----------
def build_reason_cve(rec):
    text=norm(rec.get("text",""));
    if len(text)<80: return None
    cve=rec.get("cve",""); year=rec.get("year",""); sev=(rec.get("severity") or "").upper()
    types=rec.get("types") or []; cwes=rec.get("cwes") or []
    primary=types[0] if types else None
    hint=HUNT_HINTS.get(primary) or HUNT_HINTS.get(primary+"_default")
    user=(f"Walk me through how you'd reason about this advisory as a bug hunter — "
          f"what class is it, why, and how would you have found it?\n\n{text}")
    lines=[]
    lines.append("**Step 1 — Observe.** The description points to "
                 + (f"a {human_type(primary)}" if primary else "a security-relevant behavior")
                 + (f" ({', '.join('/'.join(c for c in cwes[:2]))})" if cwes else "")
                 + f"{(' , severity '+sev) if sev else ''}.")
    lines.append("**Step 2 — Hypothesize.** The root cause is that attacker-influenced input reaches a "
                 "sensitive sink without the check that would make it safe. "
                 + (f"Signals of {human_type(primary)}: {hint[0]}." if hint else
                    "I look for where untrusted data crosses a trust boundary."))
    if hint:
        lines.append(f"**Step 3 — Where to look.** {hint[1].capitalize()}.")
    lines.append("**Step 4 — Verify (safely).** I'd confirm with a benign probe that proves the data-flow "
                 "without causing harm, then escalate only within an authorized scope.")
    extra=[t for t in types[1:4]]
    if extra:
        lines.append("**Step 5 — Pivot.** The same report also touches "
                     + ", ".join(human_type(t) for t in extra)
                     + " — a reminder to test adjacent classes once one weakness is found.")
    lines.append("**Takeaway.** "+(f"{cve}: " if cve else "")
                 +"one concrete instance of a repeatable pattern — the lesson is the data-flow, not the single product.")
    return user, "\n\n".join(lines)


# ---------- builder 2: transfer old bug -> new hunt ----------
def build_transfer(rec):
    text=norm(rec.get("text","")); types=rec.get("types") or []
    if len(text)<80 or not types: return None
    primary=types[0]
    hint=HUNT_HINTS.get(primary) or HUNT_HINTS.get(primary+"_default")
    if not hint: return None
    cve=rec.get("cve","")
    user=(f"Here is a known past bug:\n\n{text}\n\n"
          f"I'm now testing a DIFFERENT application. How do I use this old bug to find a NEW one "
          f"of the same class?")
    a=[]
    a.append(f"**Generalize the pattern.** Strip the product name — what's left is a {human_type(primary)}: "
             f"{hint[0]}. That data-flow is portable; the vendor is not.")
    a.append(f"**Map it onto the new target.** Enumerate {hint[1]}. Each is a candidate for the same flaw.")
    a.append("**Form a hypothesis per candidate.** For each spot ask: *can I influence the input, and does it "
             "reach the dangerous sink without validation/authorization?* If yes, it's a lead.")
    a.append("**Verify minimally & ethically.** Use the smallest benign proof that shows the flow, stay inside "
             "your authorized scope, and never run destructive payloads to 'confirm'.")
    a.append("**Why this works.** New bugs are usually old patterns in new code. Learning the *class* — not "
             + (f"just {cve}" if cve else "a single case") + " — is what lets you find the next one.")
    return user, "\n\n".join(a)


# ---------- builder 3: hunting checklist for a whole class ----------
def build_checklist(primary, examples):
    hint=HUNT_HINTS.get(primary) or HUNT_HINTS.get(primary+"_default")
    if not hint or len(examples)<3: return None
    ex="; ".join(norm(e)[:90] for e in examples[:3])
    user=f"Give me a practical hunting checklist for finding {human_type(primary)} in a web app."
    a=[]
    a.append(f"**{human_type(primary)} — where it lives.** {hint[0].capitalize()}.")
    a.append(f"**Hotspots to enumerate first.** {hint[1].capitalize()}.")
    a.append("**Checklist.**\n"
             "1. Map every place user input enters and where it's ultimately used (the sink).\n"
             "2. Flag flows where input reaches a sink without validation/encoding/authorization.\n"
             "3. Probe each with a minimal benign test that proves the flow.\n"
             "4. Check adjacent parameters/endpoints — the same flaw often repeats.\n"
             "5. Confirm impact only within your authorized scope; document and report.")
    a.append(f"**Pattern memory (real cases).** {ex}. Notice they share the same data-flow, not the same vendor — "
             "that shared shape is what you're hunting.")
    return user, "\n\n".join(a)


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--cve",required=True)
    ap.add_argument("--vuln-code",default="")
    ap.add_argument("--out",required=True)
    ap.add_argument("--dedup-against",nargs="*",default=[])
    ap.add_argument("--per-type-cap",type=int,default=400)
    ap.add_argument("--max-vuln-code",type=int,default=2500)
    args=ap.parse_args()

    seen=load_existing(args.dedup_against)
    print(f"[dedup] {len(seen)} existing hashes",file=sys.stderr)

    out=open(args.out,"w",encoding="utf-8")
    kept=0; per_type=defaultdict(int); examples_by_type=defaultdict(list)
    transfer_count=defaultdict(int)

    def emit(user,assistant):
        nonlocal kept
        if not user or not assistant: return False
        # normalize unicode punctuation that corrupts on some pipelines
        for ch,rep in (("—","--"),("–","-"),("‘","'"),("’","'"),
                       ("“",'"'),("”",'"')):
            user=user.replace(ch,rep); assistant=assistant.replace(ch,rep)
        h=chat_hash(user,assistant)
        if h in seen: return False
        seen.add(h)
        out.write(json.dumps({"messages":[
            {"role":"system","content":random.choice(SYSTEMS)},
            {"role":"user","content":user},
            {"role":"assistant","content":assistant},
        ]},ensure_ascii=False)+"\n")
        kept+=1; return True

    # pass over CVE corpus: reasoning + transfer, capped per type for balance
    print("[read] CVE corpus",file=sys.stderr)
    with open(args.cve,encoding="utf-8") as f:
        for line in f:
            try: rec=json.loads(line)
            except Exception: continue
            types=rec.get("types") or []
            primary=types[0] if types else "other"
            if per_type[primary]>=args.per_type_cap:
                # still collect example text for checklists
                if len(examples_by_type[primary])<6 and len(norm(rec.get("text","")))>=80:
                    examples_by_type[primary].append(rec.get("text",""))
                continue
            r1=build_reason_cve(rec)
            if r1 and emit(*r1): per_type[primary]+=1
            # transfer example: the core "old bug -> new bug" skill. Generate whenever
            # the class has a hunting hint (capped per type to stay balanced).
            if transfer_count[primary] < args.per_type_cap:
                r2=build_transfer(rec)
                if r2 and emit(*r2): transfer_count[primary]+=1
            if len(examples_by_type[primary])<6:
                examples_by_type[primary].append(rec.get("text",""))

    # checklists per class
    for primary,exs in examples_by_type.items():
        r=build_checklist(primary,exs)
        if r: emit(*r)

    # a capped slice of confirmed-vulnerable code -> "find & explain the bug" (teaches code reasoning)
    if args.vuln_code and os.path.exists(args.vuln_code):
        print("[read] vuln code slice",file=sys.stderr)
        added=0
        with open(args.vuln_code,encoding="utf-8") as f:
            for line in f:
                if added>=args.max_vuln_code: break
                try: rec=json.loads(line)
                except Exception: continue
                if rec.get("category")!="sast_code" or rec.get("label")!=1: continue
                code=norm(rec.get("text",""));
                if len(code)<40 or len(rec.get("text",""))>3500: continue
                lang=rec.get("lang") or "C"
                cwe=rec.get("cwe") or ""
                raw=rec.get("text","").strip()
                cname=TYPE_HUMAN.get("",None)
                # map common CWE -> class-specific reasoning so answers vary
                CWE_FLAW={
                    "CWE-119":("a buffer overflow","a write/read runs past the allocated bounds",
                               "constrain the index/length and use bounded copy APIs"),
                    "CWE-120":("a buffer overflow via unchecked copy","data is copied without checking the destination size",
                               "check sizes and use safe copy functions"),
                    "CWE-125":("an out-of-bounds read","an index escapes the valid range on read",
                               "validate indices/offsets before dereferencing"),
                    "CWE-787":("an out-of-bounds write","an index escapes the valid range on write",
                               "validate indices and allocation sizes before writing"),
                    "CWE-416":("a use-after-free","memory is used after being freed",
                               "null out freed pointers and track ownership/lifetime"),
                    "CWE-476":("a NULL-pointer dereference","a pointer that can be NULL is dereferenced",
                               "check for NULL before use"),
                    "CWE-190":("an integer overflow","arithmetic wraps and defeats a later size check",
                               "use checked arithmetic and validate before allocation"),
                    "CWE-78":("an OS command injection","user input reaches a shell call",
                              "avoid shells; pass arguments as a vector, not a string"),
                    "CWE-89":("a SQL injection","user input is concatenated into a query",
                              "use parameterized queries / prepared statements"),
                    "CWE-22":("a path traversal","user input selects a filesystem path",
                              "canonicalize and confine paths to an allow-listed root"),
                    "CWE-134":("a format-string flaw","user input is used as a format string",
                               "use a constant format and pass data as arguments"),
                }
                flaw=CWE_FLAW.get(cwe)
                user=(f"Find the vulnerability in this {lang} code and reason about how an attacker reaches it.\n\n"
                      f"```{lang.lower()}\n{raw[:3000]}\n```")
                if flaw:
                    what,why,fix=flaw
                    a=(f"**Step 1 - Classify.** This is {what}"+(f" ({cwe})" if cwe else "")+".\n\n"
                       f"**Step 2 - Root cause.** {why.capitalize()} - the code reaches the operation "
                       "without the guard that would make it safe.\n\n"
                       "**Step 3 - Attacker path.** Whoever controls that input drives the operation past its "
                       "safe limits, turning the missing check into memory corruption or an injected action.\n\n"
                       f"**Step 4 - Fix.** {fix.capitalize()} before the sink, and prefer safe APIs over the raw ones here.")
                else:
                    a=("**Step 1 - Read the data-flow.** Trace where external input enters and the sink it reaches.\n\n"
                       "**Step 2 - Missing check.** The code reaches a sensitive operation without the "
                       "bounds/validation/authorization it needs"+(f" ({cwe})" if cwe else "")+" - that gap is the bug.\n\n"
                       "**Step 3 - Attacker path.** Controlling that input drives the operation past its safe limits, "
                       "yielding corruption/injection/unauthorized action depending on the sink.\n\n"
                       "**Step 4 - Fix.** Add the missing check (bounds, validation, safe/parameterized API) before the sink.")
                if emit(user,a): added+=1

    out.close()
    print(json.dumps({"kept":kept,"per_type_top":dict(sorted(per_type.items(),key=lambda x:-x[1])[:15]),
                      "out":args.out},indent=2))

if __name__=="__main__":
    main()
