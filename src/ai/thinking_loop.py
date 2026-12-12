"""ThinkingLoop — an agentic reasoning loop for the AI Bug Hunter.

This is NOT a pipeline. It is an OODA-style loop (Observe -> Orient ->
Hypothesize -> Decide -> Act -> Learn) that uses the trained ML classifier
as its *instinct* (what looks suspicious and why) and the scanner's active
tests as its *verification* (does the suspicion actually hold?).

What makes it "think" rather than pattern-match:
  * State persists across steps (hypotheses / confirmed / dismissed).
  * It decides which test to run next based on confidence x severity.
  * It verifies ML suspicions with real active tests, so a guess becomes a
    confirmed finding (or gets dismissed) instead of staying a guess.
  * It records a human-readable reasoning trace for every decision.

It needs NO external LLM and NO local model server. The "brain" is the
model you trained plus a deterministic decision policy over its scores.

Only run the active-verification step against targets you are authorized to
test. Pass active=False for passive (reasoning-only) operation.
"""

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin, urlparse

from src.scanner.inference import BugHunterAI
from src.scanner.web_scanner import WebScanner
from src.features.extractor import SEVERITY_MAP
from src.ai.calibration_memory import CalibrationMemory


# Human-readable severity names shared with the rest of the project.
_SEV_NAME = {0: "SECURE", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


@dataclass
class Hypothesis:
    """A single suspicion the AI is reasoning about."""

    vuln: str                      # e.g. "ssrf"
    confidence: float              # model probability, 0..1
    severity: int                  # from SEVERITY_MAP
    reason: str                    # why the model/rules suspect this
    url: str
    status: str = "suspected"      # suspected | confirmed | dismissed
    evidence: Optional[Dict] = None  # result of the active test
    note: str = ""                 # verdict explanation

    @property
    def priority(self) -> float:
        # What to investigate first: severe AND likely wins.
        return self.confidence * (self.severity + 1)


@dataclass
class ThinkingState:
    """Everything the loop carries between steps for one target."""

    target: str
    thoughts: List[str] = field(default_factory=list)
    hypotheses: List[Hypothesis] = field(default_factory=list)
    confirmed: List[Hypothesis] = field(default_factory=list)
    dismissed: List[Hypothesis] = field(default_factory=list)
    observations: Dict[str, Any] = field(default_factory=dict)
    features: Dict[str, Any] = field(default_factory=dict)  # full extractor features
    body: str = ""                                           # response body
    _seen: set = field(default_factory=set)                  # vulns already hypothesized

    def think(self, msg: str) -> None:
        """Append one line to the reasoning trace (and echo it)."""
        line = f"[{len(self.thoughts) + 1:02d}] {msg}"
        self.thoughts.append(line)
        print("  " + line)


@dataclass
class TargetReport:
    """Aggregated reasoning across every page of one target."""

    base_url: str
    states: List[ThinkingState] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    confirmed: List[Hypothesis] = field(default_factory=list)
    suspected: List[Hypothesis] = field(default_factory=list)

    def note(self, msg: str) -> None:
        self.notes.append(msg)
        print("  " + msg)

    def add(self, state: ThinkingState) -> None:
        self.states.append(state)

    def finalize(self) -> None:
        """Collect findings from all pages, deduped by (vuln, url)."""
        seen = set()
        for st in self.states:
            for h in st.confirmed:
                key = (h.vuln, h.url)
                if key not in seen:
                    seen.add(key)
                    self.confirmed.append(h)
            for h in st.hypotheses:
                if h.status == "suspected":
                    key = ("s", h.vuln, h.url)
                    if key not in seen:
                        seen.add(key)
                        self.suspected.append(h)
        self.confirmed.sort(key=lambda h: h.severity, reverse=True)
        self.suspected.sort(key=lambda h: h.priority, reverse=True)


class ThinkingLoop:
    """Agentic reasoning loop over a single URL / target."""

    def __init__(
        self,
        model_path: str = "checkpoints/bug_hunter_model.pth",
        model_type: str = "full",
        suspicion_threshold: float = 0.15,
        max_verifications: int = 6,
        memory: bool = True,
        memory_path: str = "datasets/calibration_memory.json",
    ):
        self.ai = BugHunterAI(model_path=model_path, model_type=model_type)
        self.scanner = self.ai.scanner  # reuse the loaded WebScanner session
        self.suspicion_threshold = suspicion_threshold
        self.max_verifications = max_verifications

        # Memori antar-scan: belajar dari hasil verifikasi lampau buat ngalibrasi
        # keyakinan model. Matiin dengan memory=False kalau nggak mau persist.
        self.memory = CalibrationMemory(memory_path) if memory else None

        # Which active test proves which hypothesis. Each entry maps a vuln
        # class to a (callable, kind) pair. "kind" tells the loop whether to
        # pass the full URL or the base origin, and how to read the result.
        self.verifiers: Dict[str, Callable[[ThinkingState], Dict]] = {
            "auth_bypass": self._verify_host_header,
            "host_header_spoof": self._verify_host_header,
            "ssrf": self._verify_ssrf,
            "cors_misconfig": self._verify_cors,
            "unauthenticated_access": self._verify_api_auth,
            "sensitive_data_exposure": self._verify_api_auth,
            "open_redirect": self._verify_open_redirect,
            "idor": self._verify_idor,
            "info_leak": self._verify_info_leak,
        }

    # ----- OBSERVE + SCORE -------------------------------------------------

    def observe(self, state: ThinkingState) -> Dict:
        """Scan the page and get the model's read on it."""
        state.think(f"Observing {state.target} — scanning and extracting features.")
        result = self.ai.analyze_url(state.target)
        state.observations = result
        # Grab the FULL feature dict (analyze_url only surfaces 9 of them) so the
        # signal-based verifiers below can reason over everything the extractor saw.
        try:
            raw = self.scanner.scan_url_with_features(state.target)
            state.features = raw.get("features_dict", {}) or {}
            state.body = raw.get("body", "") or ""
        except Exception as e:
            state.features = {}
            state.body = ""
            state.think(f"(could not re-read full features: {e})")
        status = result.get("status_code", 0)
        primary = result.get("predicted_class", "unknown")
        conf = result.get("confidence", 0.0)
        state.think(
            f"Model's first read: '{primary}' at {conf * 100:.0f}% "
            f"(HTTP {status}). Now looking at ALL class scores, not just the top one."
        )
        return result

    # ----- HYPOTHESIZE -----------------------------------------------------

    def hypothesize(self, state: ThinkingState, result: Dict) -> None:
        """Turn the model's per-class scores into reasoned suspicions."""
        probs: Dict[str, float] = result.get("all_probabilities", {})
        top_feats: Dict[str, float] = result.get("top_attention_features", {})
        feat_summary: Dict[str, Any] = result.get("features_summary", {})
        feat_hint = ", ".join(list(top_feats.keys())[:3]) or "no strong feature signal"

        for vuln, prob in sorted(probs.items(), key=lambda x: x[1], reverse=True):
            if vuln == "secure":
                continue
            if prob < self.suspicion_threshold:
                continue
            severity = SEVERITY_MAP.get(vuln, 0)
            reason = (
                f"model gives {vuln} {prob * 100:.0f}% confidence; "
                f"top features driving it: {feat_hint}"
            )

            # Kalibrasi pakai memori antar-scan — ini terjadi SETELAH lolos
            # ambang suspicion, jadi hipotesis yang tadinya lolos nggak bakal
            # hilang cuma gara-gara confidence-nya diturunin. Perubahannya cuma
            # dicatat di reason + jejak berpikir.
            confidence = float(prob)
            if self.memory is not None:
                adjusted, why = self.memory.adjust(vuln, float(prob))
                if abs(adjusted - float(prob)) > 1e-9:
                    reason = f"{reason}; kalibrasi: {why}"
                    state.think(
                        f"Kalibrasi '{vuln}': {prob * 100:.0f}% -> "
                        f"{adjusted * 100:.0f}% ({why})"
                    )
                    confidence = adjusted

            state.hypotheses.append(
                Hypothesis(
                    vuln=vuln,
                    confidence=confidence,
                    severity=severity,
                    reason=reason,
                    url=state.target,
                )
            )
            state._seen.add(vuln)

        if not state.hypotheses:
            state.think(
                "No class crossed the suspicion threshold. Page looks clean to the model."
            )
            return

        # Surface a concrete observation if the summary features corroborate.
        if feat_summary:
            flagged = {k: v for k, v in feat_summary.items() if v}
            if flagged:
                state.think(f"Concrete signals in the response: {flagged}")

        state.hypotheses.sort(key=lambda h: h.priority, reverse=True)
        listing = ", ".join(
            f"{h.vuln}({h.confidence * 100:.0f}%, {_SEV_NAME.get(h.severity, '?')})"
            for h in state.hypotheses
        )
        state.think(f"Formed {len(state.hypotheses)} hypotheses, by priority: {listing}")

    # ----- DECIDE + VERIFY (active) + LEARN --------------------------------

    def investigate(self, state: ThinkingState, active: bool) -> None:
        """Walk hypotheses by priority; verify the ones we have a test for.

        Chaining may append new hypotheses while we iterate, so we pull the
        highest-priority *unprocessed* hypothesis each round instead of a fixed
        for-loop over the list.
        """
        budget = self.max_verifications
        processed = set()

        def next_hyp():
            pending = [h for h in state.hypotheses if id(h) not in processed]
            if not pending:
                return None
            pending.sort(key=lambda h: h.priority, reverse=True)
            return pending[0]

        while True:
            hyp = next_hyp()
            if hyp is None:
                break
            processed.add(id(hyp))

            verifier = self.verifiers.get(hyp.vuln)
            if verifier is None:
                hyp.note = "No active test available; stays a model-only suspicion."
                state.think(
                    f"Can't actively prove '{hyp.vuln}' (no verifier). "
                    f"Keeping it as a SUSPICION for human review."
                )
                continue

            # Signal-based verifiers read what we already fetched (no new request),
            # so they run even in passive mode. Active verifiers send test traffic.
            passive_ok = hyp.vuln in self._PASSIVE_VERIFIERS
            if not active and not passive_ok:
                hyp.note = "Active testing disabled (passive mode); left unverified."
                state.think(
                    f"Would verify '{hyp.vuln}' with an active test, but passive mode is on."
                )
                continue

            # Active tests consume the verification budget; signal checks don't.
            if not passive_ok and budget <= 0:
                hyp.note = "Verification budget exhausted; left as suspicion."
                state.think(
                    f"Budget spent — can't actively verify '{hyp.vuln}'. Left as suspicion."
                )
                continue

            kind = "signal check" if passive_ok else "active test"
            state.think(
                f"Deciding to verify '{hyp.vuln}' (priority {hyp.priority:.2f}) via {kind} — "
                f"it's the most worthwhile suspicion left to prove."
            )
            if not passive_ok:
                budget -= 1
            try:
                evidence = verifier(state)
            except Exception as e:  # a broken test must not kill the whole loop
                hyp.note = f"Verification errored: {e}"
                state.think(f"Test for '{hyp.vuln}' errored: {e}. Leaving as suspicion.")
                continue

            hyp.evidence = evidence
            proven, why = self._judge(hyp.vuln, evidence)
            if proven:
                hyp.status = "confirmed"
                hyp.note = why
                hyp.confidence = max(hyp.confidence, 0.95)  # proof beats a guess
                state.confirmed.append(hyp)
                state.think(f"CONFIRMED '{hyp.vuln}': {why}")
                # Chaining: a confirmed finding can open new lines of inquiry.
                self._chain_from(state, hyp)
            else:
                hyp.status = "dismissed"
                hyp.note = why
                state.dismissed.append(hyp)
                state.think(f"Dismissed '{hyp.vuln}': {why} (likely a false positive).")

    # ----- verifiers -------------------------------------------------------
    # Signal-based (no new request) verifiers may run in passive mode.
    _PASSIVE_VERIFIERS = {"idor", "info_leak"}

    def _verify_host_header(self, state: "ThinkingState") -> Dict:
        return {"host_header": self.scanner.check_host_header_auth_bypass(state.target)}

    def _verify_ssrf(self, state: "ThinkingState") -> Dict:
        return {"ssrf": self.scanner.check_ssrf_protection(self._origin(state.target))}

    def _verify_cors(self, state: "ThinkingState") -> Dict:
        return {"cors": self.scanner.check_cors(state.target)}

    def _verify_api_auth(self, state: "ThinkingState") -> Dict:
        return {"api_auth": self.scanner.check_api_auth_enforcement(self._origin(state.target))}

    def _verify_open_redirect(self, state: "ThinkingState") -> Dict:
        """Actively probe common redirect params with an external destination."""
        evil = "https://evil.example.com/"
        params = ["next", "url", "redirect", "return", "returnUrl", "dest", "r", "u"]
        hits = []
        base = state.target.split("?", 1)[0]
        for p in params:
            test_url = f"{base}?{p}={evil}"
            try:
                resp = self.scanner.session.get(
                    test_url, timeout=self.scanner.timeout, allow_redirects=False
                )
                loc = resp.headers.get("Location", "")
                if resp.status_code in (301, 302, 303, 307, 308) and "evil.example.com" in loc:
                    hits.append({"param": p, "location": loc, "status": resp.status_code})
            except Exception:
                continue
        return {"open_redirect": hits}

    def _verify_idor(self, state: "ThinkingState") -> Dict:
        """Signal-based: does the URL/response expose sequential/object IDs?"""
        f = state.features
        return {"idor_signals": {
            "id_in_url": bool(f.get("has_id_param") or f.get("b26_idor_key_in_url")),
            "sequential_id": bool(f.get("b26_sequential_id_exposed")),
            "rest_id_in_path": bool(f.get("api_rest_id_in_path")),
            "is_api": bool(f.get("is_api_endpoint")),
        }}

    def _verify_info_leak(self, state: "ThinkingState") -> Dict:
        """Signal-based: concrete leaks already present in the response."""
        f = state.features
        return {"info_leak_signals": {
            "stack_trace": bool(f.get("stack_trace_in_body") or f.get("error_disclosure_in_response")),
            "server_version": bool(f.get("server_version_disclosed")),
            "emails": int(f.get("emails_found", 0) or 0),
            "api_key_pattern": bool(f.get("has_api_key_pattern")),
            "jwt_in_response": bool(f.get("has_jwt_in_response")),
            "session_id_in_url": bool(f.get("session_id_in_url")),
        }}

    # ----- chaining --------------------------------------------------------

    def _add_followup(self, state: "ThinkingState", vuln: str, reason: str) -> bool:
        """Queue a new hypothesis spawned by a finding, if not already seen."""
        if vuln in state._seen:
            return False
        state._seen.add(vuln)
        state.hypotheses.append(Hypothesis(
            vuln=vuln,
            confidence=0.5,
            severity=SEVERITY_MAP.get(vuln, 0),
            reason=f"[chained] {reason}",
            url=state.target,
        ))
        state.think(f"Chaining -> new hypothesis '{vuln}': {reason}")
        return True

    def _chain_from(self, state: "ThinkingState", hyp: Hypothesis) -> None:
        """A confirmed finding can imply further things worth checking."""
        ev = hyp.evidence or {}
        if hyp.vuln == "info_leak":
            sig = ev.get("info_leak_signals", {})
            if sig.get("jwt_in_response") or sig.get("session_id_in_url"):
                self._add_followup(
                    state, "auth_bypass",
                    "leaked token/session suggests auth material is exposed; check auth handling",
                )
            if sig.get("api_key_pattern"):
                self._add_followup(
                    state, "unauthenticated_access",
                    "API key pattern leaked; check whether API endpoints enforce auth",
                )
        elif hyp.vuln == "unauthenticated_access":
            self._add_followup(
                state, "sensitive_data_exposure",
                "open endpoints may return sensitive data; inspect their payloads",
            )
        elif hyp.vuln in ("auth_bypass", "host_header_spoof"):
            self._add_followup(
                state, "unauthenticated_access",
                "auth bypass confirmed; map which endpoints are now reachable",
            )

    # ----- judging evidence into a verdict ---------------------------------

    @staticmethod
    def _judge(vuln: str, evidence: Dict) -> (bool, str):
        """Decide whether the test actually proves the hypothesis."""
        if "host_header" in evidence:
            bypasses = [t for t in evidence["host_header"] if t.get("bypassed")]
            if bypasses:
                names = ", ".join(t["test"] for t in bypasses)
                return True, f"host-header test(s) bypassed auth: {names}"
            return False, "no host-header variant bypassed the baseline auth"

        if "open_redirect" in evidence:
            hits = evidence["open_redirect"]
            if hits:
                names = ", ".join(f"?{h['param']}=" for h in hits)
                return True, f"redirects to external host via param(s): {names}"
            return False, "no redirect param forwarded to an external destination"

        if "idor_signals" in evidence:
            s = evidence["idor_signals"]
            if s["is_api"] and (s["sequential_id"] or s["rest_id_in_path"]):
                return True, "API exposes sequential/path object IDs — strong IDOR indicator (verify ownership checks)"
            if s["id_in_url"] or s["rest_id_in_path"]:
                return False, "object IDs present but no sequential/API pattern — needs manual auth-check"
            return False, "no object-ID exposure pattern found"

        if "info_leak_signals" in evidence:
            s = evidence["info_leak_signals"]
            hard = []
            if s["stack_trace"]:
                hard.append("stack trace/error disclosure")
            if s["jwt_in_response"]:
                hard.append("JWT in response")
            if s["session_id_in_url"]:
                hard.append("session id in URL")
            if s["api_key_pattern"]:
                hard.append("API key pattern")
            if s["emails"]:
                hard.append(f"{s['emails']} email(s)")
            if hard:
                return True, "concrete leak(s): " + ", ".join(hard)
            if s["server_version"]:
                return False, "only server version disclosed (low impact)"
            return False, "no concrete leak found in the response"

        if "ssrf" in evidence:
            reachable = [t for t in evidence["ssrf"] if not t.get("blocked") and t.get("status") in (200, 301, 302)]
            if reachable:
                names = ", ".join(t["test"] for t in reachable)
                return True, f"server fetched internal target(s) unblocked: {names}"
            return False, "all SSRF probes were blocked or rejected"

        if "cors" in evidence:
            c = evidence["cors"]
            if c.get("vulnerable"):
                return True, "reflects attacker origin AND allows credentials/auth header"
            if c.get("is_wildcard") or c.get("reflects_origin"):
                return False, "permissive CORS but no credentials/auth exposure (low impact)"
            return False, "CORS policy looks restrictive"

        if "api_auth" in evidence:
            unprotected = evidence["api_auth"].get("unprotected_endpoints", [])
            if unprotected:
                paths = ", ".join(e["path"] for e in unprotected[:5])
                return True, f"{len(unprotected)} API endpoint(s) reachable without auth: {paths}"
            return False, "no unauthenticated API endpoints found"

        return False, "no interpretable evidence returned"

    # ----- helpers ---------------------------------------------------------

    @staticmethod
    def _origin(url: str) -> str:
        if "//" in url:
            scheme, rest = url.split("//", 1)
            host = rest.split("/", 1)[0]
            return f"{scheme}//{host}"
        return url.split("/", 1)[0]

    def _extract_links(self, body: str, base_url: str) -> List[str]:
        """Tarik link/endpoint same-origin yang unik dari body sebuah halaman.

        Niru pola regex di WebScanner.discover_endpoints: ambil href=, src=,
        action=, dan URL di dalam fetch("..."). Hanya link yang netloc-nya sama
        dengan base_url yang ikut; fragment (#...) dibuang. Tahan error: body
        kosong atau parsing gagal -> list kosong.
        """
        if not body:
            return []
        try:
            base_netloc = urlparse(base_url).netloc
        except Exception:
            return []

        found: List[str] = []
        seen: set = set()

        def _consider(raw: str) -> None:
            if not raw:
                return
            try:
                full = urljoin(base_url, raw)
            except Exception:
                return
            full = full.split("#")[0]
            if not full:
                return
            try:
                parsed = urlparse(full)
            except Exception:
                return
            # Buang skema non-web (mailto:, javascript:, data:, tel:, dll).
            if parsed.scheme and parsed.scheme not in ("http", "https"):
                return
            # Same-origin only.
            if parsed.netloc != base_netloc:
                return
            if full in seen:
                return
            seen.add(full)
            found.append(full)

        try:
            for attr in ("href", "src", "action"):
                for raw in re.findall(
                    rf'{attr}=["\']([^"\']+)["\']', body, re.I
                ):
                    _consider(raw)
            for raw in re.findall(r'fetch\s*\(\s*["\']([^"\']+)["\']', body, re.I):
                _consider(raw)
        except Exception:
            # Kalau regex/parsing meledak, kembalikan apa yang sudah kekumpul.
            return found
        return found

    # ----- public entry point ----------------------------------------------

    def run(self, target: str, active: bool = False) -> ThinkingState:
        """Run the full think loop over one target and return the state."""
        state = ThinkingState(target=target)
        start = time.time()
        state.think("Starting to think about this target like a researcher would.")

        result = self.observe(state)
        if result.get("status_code", 0) == 0:
            state.think("Target unreachable (status 0). Nothing to reason about.")
            return state

        self.hypothesize(state, result)
        self.investigate(state, active=active)

        n_c, n_d, n_s = (
            len(state.confirmed),
            len(state.dismissed),
            len([h for h in state.hypotheses if h.status == "suspected"]),
        )
        state.think(
            f"Done in {time.time() - start:.1f}s. "
            f"Confirmed={n_c}, dismissed={n_d}, still-suspected={n_s}."
        )

        # Belajar dari ronde ini: simpan hasil verifikasi ke memori antar-scan
        # supaya kalibrasi scan berikutnya makin akurat.
        if self.memory is not None:
            try:
                self.memory.record_state(state)
            except Exception as e:  # jangan sampai nulis memori bikin run gagal
                state.think(f"(gagal nyimpen memori kalibrasi: {e})")

        return state

    # ----- multi-URL: think across a whole target --------------------------

    def run_target(
        self,
        base_url: str,
        active: bool = False,
        max_pages: int = 15,
    ) -> "TargetReport":
        """Reason across an entire target, not just one page.

        Discovers endpoints, reasons about each with run(), and lets confirmed
        findings on one page push related, still-unvisited endpoints up the
        queue — cross-URL chaining, the way a researcher pivots from one clue
        to the next.
        """
        report = TargetReport(base_url=base_url)
        origin = self._origin(base_url)

        print(f"  Discovering endpoints under {origin} ...")
        try:
            discovered = self.scanner.discover_endpoints(base_url)
        except Exception as e:
            print(f"  (endpoint discovery failed: {e}) — falling back to base URL only")
            discovered = [base_url]

        # Queue: (priority, url). Higher priority = investigated sooner.
        # Base URL first, then API-looking endpoints, then the rest.
        queue: List[tuple] = []
        seen_urls = set()

        def enqueue(url: str, priority: float) -> None:
            u = url.split("#")[0]
            if u in seen_urls:
                return
            seen_urls.add(u)
            queue.append((priority, u))

        enqueue(base_url, 100.0)
        for u in discovered:
            if u == base_url:
                continue
            # API / parametrized endpoints are juicier — reason about them first.
            is_apiish = any(s in u.lower() for s in ("/api", "/v1", "/graphql", "?", "=", "/admin"))
            enqueue(u, 50.0 if is_apiish else 10.0)

        report.note(f"Queued {len(queue)} endpoints to reason about (cap {max_pages}).")

        visited = 0
        while queue and visited < max_pages:
            queue.sort(key=lambda x: x[0], reverse=True)
            _prio, url = queue.pop(0)
            visited += 1
            print(f"\n  [{visited}/{max_pages}] Thinking about: {url}")
            state = self.run(url, active=active)
            report.add(state)

            # Depth-chaining: ikuti jejak halaman. Tarik link/endpoint BARU dari
            # body halaman ini dan masukkan ke antrean, biar AI menggali lebih
            # dalam ketimbang cuma dari hasil discovery awal. Nggak ada request
            # baru — kita parse body yang udah diambil pas observe().
            try:
                new_links = self._extract_links(state.body, base_url)
            except Exception as e:
                new_links = []
                report.note(f"depth-chain: gagal parse link dari {url}: {e}")
            # Batasi maksimal 20 link baru per halaman biar nggak boros memori.
            # Dahuluin yang API/parametrized karena paling menjanjikan.
            def _is_apiish(u: str) -> bool:
                return any(
                    s in u.lower()
                    for s in ("/api", "/v1", "/graphql", "?", "=", "/admin")
                )
            new_links.sort(key=lambda u: 0 if _is_apiish(u) else 1)
            added = 0
            for link in new_links:
                if added >= 20:
                    break
                if link.split("#")[0] in seen_urls:
                    continue
                enqueue(link, 45.0 if _is_apiish(link) else 8.0)
                added += 1
            if added:
                report.note(
                    f"depth-chain: nemu {added} endpoint baru dari {url} -> masuk antrean."
                )

            # Cross-URL chaining: a confirmed finding here can make other,
            # not-yet-visited endpoints more interesting.
            for hyp in state.confirmed:
                if hyp.vuln in ("auth_bypass", "host_header_spoof", "unauthenticated_access"):
                    # Re-prioritize any queued API endpoints — auth is broken,
                    # so everything behind it is now worth a closer look.
                    bumped = 0
                    for i, (p, qurl) in enumerate(queue):
                        if any(s in qurl.lower() for s in ("/api", "/v1", "/admin", "/settings")):
                            queue[i] = (p + 40.0, qurl)
                            bumped += 1
                    if bumped:
                        report.note(
                            f"'{hyp.vuln}' confirmed on {url} -> bumped {bumped} "
                            f"API endpoint(s) up the queue (pivoting through broken auth)."
                        )

        report.finalize()
        return report

    # ----- public entry point ----------------------------------------------

    def format_report(self, state: ThinkingState) -> str:
        """Render a human-readable report that keeps confirmed vs suspected apart."""
        lines = []
        lines.append(f"# Thinking Report — {state.target}")
        lines.append(f"\n_Generated {time.strftime('%Y-%m-%d %H:%M:%S')}_\n")

        lines.append("## Confirmed (proven by active test)")
        if state.confirmed:
            for h in sorted(state.confirmed, key=lambda x: x.severity, reverse=True):
                lines.append(
                    f"- **{h.vuln}** [{_SEV_NAME.get(h.severity, '?')}] — {h.note}"
                )
        else:
            lines.append("- _none_")

        lines.append("\n## Suspected (model flagged, not proven)")
        suspected = [h for h in state.hypotheses if h.status == "suspected"]
        if suspected:
            for h in sorted(suspected, key=lambda x: x.priority, reverse=True):
                lines.append(
                    f"- {h.vuln} [{_SEV_NAME.get(h.severity, '?')}] "
                    f"({h.confidence * 100:.0f}%) — {h.reason}. {h.note}"
                )
        else:
            lines.append("- _none_")

        lines.append("\n## Dismissed (tested, found not to hold)")
        if state.dismissed:
            for h in state.dismissed:
                lines.append(f"- {h.vuln} — {h.note}")
        else:
            lines.append("- _none_")

        lines.append("\n## Reasoning trace")
        for t in state.thoughts:
            lines.append(f"- {t}")

        return "\n".join(lines)

    def format_target_report(self, report: "TargetReport") -> str:
        """Render a whole-target report aggregating every page investigated."""
        lines = []
        lines.append(f"# Thinking Report (target) — {report.base_url}")
        lines.append(f"\n_Generated {time.strftime('%Y-%m-%d %H:%M:%S')}_")
        lines.append(f"_Pages investigated: {len(report.states)}_\n")

        lines.append("## Confirmed across target")
        if report.confirmed:
            for h in report.confirmed:
                lines.append(
                    f"- **{h.vuln}** [{_SEV_NAME.get(h.severity, '?')}] "
                    f"on `{h.url}` — {h.note}"
                )
        else:
            lines.append("- _none_")

        lines.append("\n## Suspected across target")
        if report.suspected:
            for h in report.suspected[:25]:
                lines.append(
                    f"- {h.vuln} [{_SEV_NAME.get(h.severity, '?')}] "
                    f"({h.confidence * 100:.0f}%) on `{h.url}` — {h.reason}"
                )
        else:
            lines.append("- _none_")

        if report.notes:
            lines.append("\n## Cross-page reasoning (pivots)")
            for n in report.notes:
                lines.append(f"- {n}")

        lines.append("\n## Per-page traces")
        for st in report.states:
            lines.append(f"\n### `{st.target}`")
            for t in st.thoughts:
                lines.append(f"- {t}")

        return "\n".join(lines)

