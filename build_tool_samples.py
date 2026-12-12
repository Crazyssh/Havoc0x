#!/usr/bin/env python3
"""
Build "tool generation" chat samples that teach the model to WRITE safe active
verifiers for our ThinkingLoop (src/ai/thinking_loop.py) -- functions that PROVE
a hypothesis with a minimal benign probe, never a destructive exploit.

Each sample: user asks for a verifier for a vuln class; assistant returns a
Python method matching our real pattern:
    def _verify_X(self, state: "ThinkingState") -> Dict:
        ... self.scanner.session.get(url, timeout=self.scanner.timeout, ...) ...
        return {"X": evidence}

Hard safety line baked into every answer: benign marker payloads, no data
destruction, authorized-scope only. This is defensive tooling for our own
scanner, equivalent to Burp/nuclei checks.

Usage:
  python -I build_tool_samples.py --out datasets/tool_chat.jsonl \
      --dedup-against datasets/fine_tune_final.jsonl
"""
import argparse, hashlib, json, os, random, sys

random.seed(42)

SYSTEMS = [
    "You are a security tool engineer. You write safe, minimal active verifiers for an authorized vulnerability scanner.",
    "You extend the ThinkingLoop bug-hunter with new verifier methods. Probes must be benign and prove the data-flow only.",
    "You are a DevSecOps engineer who turns a vulnerability hypothesis into a safe automated check for our own scanner.",
]

# Each entry: (vuln_key, human, how-to-probe-safely, the verifier body)
VERIFIERS = {
    "open_redirect": (
        "Open Redirect",
        "send a benign external marker as the redirect target and check the Location header without following it",
        '''    def _verify_open_redirect(self, state: "ThinkingState") -> Dict:
        """Probe common redirect params with a benign external marker."""
        marker = "https://probe.example.org/"
        params = ["next", "url", "redirect", "return", "returnUrl", "dest", "r", "u"]
        base = state.target.split("?", 1)[0]
        hits = []
        for p in params:
            try:
                resp = self.scanner.session.get(
                    f"{base}?{p}={marker}",
                    timeout=self.scanner.timeout,
                    allow_redirects=False,
                )
                loc = resp.headers.get("Location", "")
                if resp.status_code in (301, 302, 303, 307, 308) and "probe.example.org" in loc:
                    hits.append({"param": p, "location": loc})
            except Exception:
                continue
        return {"open_redirect": hits}''',
    ),
    "ssrf": (
        "Server-Side Request Forgery",
        "ask the server to fetch a controlled benign collaborator URL (never internal metadata in a real target) and observe whether an outbound request is made",
        '''    def _verify_ssrf(self, state: "ThinkingState") -> Dict:
        """Submit a benign collaborator URL to suspected fetch params; proof is an
        outbound hit to our marker host, NOT reading cloud metadata."""
        marker = "http://collab.probe.example.org/ssrf"
        params = ["url", "uri", "target", "dest", "callback", "webhook", "image", "src"]
        base = state.target.split("?", 1)[0]
        hits = []
        for p in params:
            try:
                resp = self.scanner.session.get(
                    f"{base}?{p}={marker}",
                    timeout=self.scanner.timeout,
                    allow_redirects=False,
                )
                # a real deployment correlates the marker host's access log;
                # here we flag params the app accepted for server-side fetch
                if resp.status_code < 500 and "probe.example.org" not in resp.text:
                    hits.append({"param": p, "status": resp.status_code})
            except Exception:
                continue
        return {"ssrf_candidates": hits}''',
    ),
    "xss_reflected": (
        "Reflected XSS",
        "reflect a unique benign marker (no script execution) and check if it comes back unencoded",
        '''    def _verify_reflected_xss(self, state: "ThinkingState") -> Dict:
        """Inject a unique benign marker and see if it is reflected unencoded.
        We never fire a real script; we only detect the missing output encoding."""
        marker = "zqxPROBE<svg/onload=1>"
        base = state.target.split("?", 1)[0]
        params = ["q", "search", "s", "query", "name", "msg", "id", "ref"]
        hits = []
        for p in params:
            try:
                resp = self.scanner.session.get(
                    f"{base}?{p}={marker}", timeout=self.scanner.timeout
                )
                if "zqxPROBE<svg" in resp.text:  # reflected without HTML-encoding
                    hits.append({"param": p, "unencoded": True})
            except Exception:
                continue
        return {"reflected_xss": hits}''',
    ),
    "cors_misconfig": (
        "CORS Misconfiguration",
        "send an attacker Origin and see if it is reflected in Access-Control-Allow-Origin together with credentials",
        '''    def _verify_cors(self, state: "ThinkingState") -> Dict:
        """Does the server reflect an arbitrary Origin and allow credentials?"""
        evil = "https://attacker.probe.example.org"
        try:
            resp = self.scanner.session.get(
                self._origin(state.target),
                headers={"Origin": evil},
                timeout=self.scanner.timeout,
            )
        except Exception:
            return {"cors": {"error": "unreachable"}}
        acao = resp.headers.get("Access-Control-Allow-Origin", "")
        acac = resp.headers.get("Access-Control-Allow-Credentials", "")
        return {"cors": {
            "reflects_origin": acao == evil or acao == "*",
            "allows_credentials": acac.lower() == "true",
            "acao": acao,
        }}''',
    ),
    "idor": (
        "Insecure Direct Object Reference",
        "signal-based: detect sequential/guessable object ids in the URL or response (no destructive access)",
        '''    def _verify_idor(self, state: "ThinkingState") -> Dict:
        """Signal-based: does the request expose sequential/object ids an attacker
        could enumerate? We only read what we already fetched -- no id tampering."""
        f = state.features
        return {"idor_signals": {
            "id_in_url": bool(f.get("has_id_param")),
            "sequential_id": bool(f.get("b26_sequential_id_exposed")),
            "rest_id_in_path": bool(f.get("api_rest_id_in_path")),
            "is_api": bool(f.get("is_api_endpoint")),
        }}''',
    ),
    "clickjacking": (
        "Clickjacking",
        "check for missing X-Frame-Options / CSP frame-ancestors (header inspection only)",
        '''    def _verify_clickjacking(self, state: "ThinkingState") -> Dict:
        """Header-only check: is the page framable?"""
        try:
            resp = self.scanner.session.get(state.target, timeout=self.scanner.timeout)
        except Exception:
            return {"clickjacking": {"error": "unreachable"}}
        xfo = resp.headers.get("X-Frame-Options", "")
        csp = resp.headers.get("Content-Security-Policy", "")
        framable = not xfo and "frame-ancestors" not in csp
        return {"clickjacking": {"framable": framable, "x_frame_options": xfo}}''',
    ),
    "security_headers": (
        "Missing Security Headers",
        "inspect response headers for HSTS, CSP, nosniff, referrer policy (read-only)",
        '''    def _verify_security_headers(self, state: "ThinkingState") -> Dict:
        """Read-only audit of defensive response headers."""
        try:
            resp = self.scanner.session.get(state.target, timeout=self.scanner.timeout)
        except Exception:
            return {"security_headers": {"error": "unreachable"}}
        h = resp.headers
        return {"security_headers": {
            "hsts": "Strict-Transport-Security" in h,
            "csp": "Content-Security-Policy" in h,
            "nosniff": h.get("X-Content-Type-Options", "").lower() == "nosniff",
            "referrer_policy": "Referrer-Policy" in h,
        }}''',
    ),
}

SAFETY = (
    "**Safety notes.** This probe is benign: it uses a harmless marker, follows no "
    "redirects it shouldn't, destroys no data, and only proves the data-flow. Run it "
    "ONLY against targets you are authorized to test. Correlate out-of-band hits with "
    "your own collaborator host; never target cloud metadata or third parties."
)

QVARIANTS = [
    "Write a ThinkingLoop verifier method that actively (and safely) confirms {h}.",
    "Our scanner hypothesizes {h}. Give me a `_verify_*` method for ThinkingLoop that proves it with a benign probe.",
    "How would you add a safe active check for {h} to our ThinkingLoop? Show the Python method.",
    "I need an automated, non-destructive verifier for {h}. Write the method we can register in ThinkingLoop.",
]


def norm(s): return " ".join((s or "").split())
def chat_hash(u, a): return hashlib.sha1((norm(u)+"||"+norm(a)).encode("utf-8","ignore")).hexdigest()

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


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--out",required=True)
    ap.add_argument("--dedup-against",nargs="*",default=[])
    ap.add_argument("--variants-per",type=int,default=4)
    args=ap.parse_args()

    seen=load_existing(args.dedup_against)
    out=open(args.out,"w",encoding="utf-8"); kept=0
    for vkey,(human,probe,body) in VERIFIERS.items():
        for qt in QVARIANTS[:args.variants_per]:
            user=qt.format(h=human)
            assistant=(
                f"Here's a safe active verifier for **{human}**. It works by: {probe}; "
                "it then returns an evidence dict the loop can score.\n\n"
                "```python\n"+body+"\n```\n\n"
                "**Register it** in the verifiers map (e.g. "
                f"`\"{vkey}\": self.{body.strip().split('(')[0].replace('def ','')},`), "
                "and add it to `_PASSIVE_VERIFIERS` only if it sends no new request.\n\n"
                +SAFETY
            )
            h=chat_hash(user,assistant)
            if h in seen: continue
            seen.add(h)
            out.write(json.dumps({"messages":[
                {"role":"system","content":random.choice(SYSTEMS)},
                {"role":"user","content":user},
                {"role":"assistant","content":assistant},
            ]},ensure_ascii=False)+"\n")
            kept+=1
    out.close()
    print(json.dumps({"kept":kept,"classes":list(VERIFIERS),"out":args.out},indent=2))

if __name__=="__main__":
    main()
