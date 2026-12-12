import os, sys, json, time, re
from typing import Dict, List, Any
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from src.ai.anomaly_detector import AnomalyDetector
from src.ai.chain_builder import ChainBuilder
from src.ai.code_analyzer import CodeAnalyzer


class ReasoningEngine:
    """AI Reasoning Engine — combines anomaly detection, chain building,
    and code analysis to find bugs that have NEVER been seen before.
    
    This engine "thinks" like a security researcher:
    1. Analyze what it sees (anomaly detection)
    2. Understand code behavior (code analysis)
    3. Connect the dots (chain building)
    4. Generate novel hypotheses (reasoning)
    """

    def __init__(self):
        self.anomaly_detector = AnomalyDetector()
        self.chain_builder = ChainBuilder()
        self.code_analyzer = CodeAnalyzer()

    def deep_analyze(self, url: str, headers: Dict, body: str, status_code: int,
                     response_time: float = 0, scan_results: List[Dict] = None) -> Dict:
        """Full AI analysis of a page — finds things normal scanners miss."""

        start = time.time()

        # Phase 1: Anomaly Detection
        anomalies = self.anomaly_detector.analyze_response(url, headers, body, status_code)

        # Phase 2: Code Analysis
        code_findings = self.code_analyzer.analyze_page(url, body, headers)

        # Phase 3: Combine with ML scan results
        vuln_types = []
        if scan_results:
            for r in scan_results:
                vtype = r.get('predicted_class', r.get('type', ''))
                if vtype and vtype not in vuln_types:
                    vuln_types.append(vtype)

        # Phase 4: Chain Building
        chains = self.chain_builder.find_chains(vuln_types)
        suggestions = self.chain_builder.suggest_next_steps(vuln_types)

        # Phase 5: Generate Novel Hypotheses
        hypotheses = self._generate_hypotheses(url, headers, body, anomalies, code_findings, vuln_types)

        # Phase 6: Compute overall threat score
        threat_score = self._compute_threat_score(anomalies, code_findings, chains, hypotheses)

        elapsed = time.time() - start

        return {
            'url': url,
            'threat_score': threat_score,
            'threat_level': self._threat_level(threat_score),
            'anomalies': anomalies,
            'anomaly_score': self.anomaly_detector.compute_anomaly_score(anomalies),
            'code_findings': code_findings,
            'attack_chains': chains,
            'chain_suggestions': suggestions,
            'hypotheses': hypotheses,
            'novel_findings': self.anomaly_detector.get_novel_findings(anomalies),
            'analysis_time': round(elapsed, 2),
            'summary': self._generate_summary(anomalies, code_findings, chains, hypotheses, threat_score),
        }

    def _generate_hypotheses(self, url: str, headers: Dict, body: str,
                              anomalies: List, code_findings: List, vuln_types: List) -> List[Dict]:
        """Generate novel hypotheses about potential vulnerabilities.
        This is where the AI 'thinks' about what COULD be exploitable."""

        hypotheses = []

        # Hypothesis: URL parameter injection points
        parsed = urlparse(url)
        if parsed.query:
            params = re.findall(r'(\w+)=', parsed.query)
            for param in params:
                # Check if parameter value is reflected in body
                for val in re.findall(rf'{param}=([^&]+)', parsed.query):
                    if val and val in body and len(val) > 2:
                        hypotheses.append({
                            'hypothesis': f'Parameter "{param}" value reflected in response body',
                            'confidence': 0.8,
                            'potential_impact': 'Reflected XSS, SSTI, or HTML injection',
                            'test_suggestion': f'Try: {param}=<script>alert(1)</script>',
                            'severity': 'HIGH',
                        })

        # Hypothesis: API endpoint manipulation
        api_endpoints = re.findall(r'["\']/(api|v\d+)/([^"\']+)["\']', body, re.I)
        for prefix, path in api_endpoints[:5]:
            if re.search(r'\d+', path):
                hypotheses.append({
                    'hypothesis': f'API endpoint /{prefix}/{path} contains numeric IDs',
                    'confidence': 0.7,
                    'potential_impact': 'IDOR — try accessing other users\' data by changing ID',
                    'test_suggestion': f'Try: /{prefix}/{re.sub(r"\d+", "1", path)} through /{prefix}/{re.sub(r"\d+", "10000", path)}',
                    'severity': 'HIGH',
                })

        # Hypothesis: Hidden functionality
        hidden_patterns = [
            (r'(?:admin|manage|dashboard|panel|console)', 'Admin panel accessible'),
            (r'(?:debug|test|dev|staging)', 'Debug/test endpoint exposed'),
            (r'(?:swagger|api-docs|openapi)', 'API documentation exposed'),
            (r'(?:graphql|graphiql)', 'GraphQL endpoint exposed'),
        ]
        for pattern, desc in hidden_patterns:
            matches = re.findall(pattern, body, re.I)
            if matches:
                hypotheses.append({
                    'hypothesis': f'{desc} — found references: {list(set(matches))[:3]}',
                    'confidence': 0.6,
                    'potential_impact': 'Unauthorized access to internal functionality',
                    'test_suggestion': f'Navigate to matching URLs and test authentication',
                    'severity': 'MEDIUM',
                })

        # Hypothesis: Race conditions
        if any(f.get('type') == 'form_no_csrf' for f in code_findings):
            if re.search(r'(?:transfer|payment|withdraw|deposit|order|buy|purchase)', body, re.I):
                hypotheses.append({
                    'hypothesis': 'Financial transaction form without CSRF — potential race condition',
                    'confidence': 0.7,
                    'potential_impact': 'Double-spending or unauthorized transactions via race condition',
                    'test_suggestion': 'Send same transaction request 100x simultaneously',
                    'severity': 'CRITICAL',
                })

        # Hypothesis: Deserialization
        if re.search(r'(?:php|java|python|ruby|\.net)', str(headers).lower()):
            if re.search(r'(?:serialize|pickle|marshal|yaml)', body, re.I):
                hypotheses.append({
                    'hypothesis': 'Server uses serialization — potential insecure deserialization',
                    'confidence': 0.6,
                    'potential_impact': 'Remote Code Execution via crafted serialized object',
                    'test_suggestion': 'Inject modified serialized payloads and observe behavior',
                    'severity': 'CRITICAL',
                })

        # Hypothesis: JWT weaknesses
        jwt_tokens = re.findall(r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*', body)
        if jwt_tokens:
            hypotheses.append({
                'hypothesis': f'{len(jwt_tokens)} JWT tokens found in response',
                'confidence': 0.8,
                'potential_impact': 'JWT manipulation — try alg:none, RS256→HS256 key confusion',
                'test_suggestion': 'Decode JWT, try alg:none bypass, try weak secret brute-force',
                'severity': 'HIGH',
            })

        # Hypothesis: WebSocket injection
        if re.search(r'WebSocket|wss?://', body, re.I):
            hypotheses.append({
                'hypothesis': 'WebSocket connection detected',
                'confidence': 0.6,
                'potential_impact': 'WebSocket injection — send malicious messages',
                'test_suggestion': 'Connect to WebSocket and inject XSS payloads in messages',
                'severity': 'MEDIUM',
            })

        # Hypothesis: Subdomain takeover
        external_resources = re.findall(r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', body)
        domains = set(external_resources)
        for domain in domains:
            if any(s in domain for s in ['herokuapp', 'azurewebsites', 'cloudfront', 's3.amazonaws',
                                          'github.io', 'gitlab.io', 'netlify', 'vercel']):
                hypotheses.append({
                    'hypothesis': f'External resource on {domain} — potential subdomain takeover',
                    'confidence': 0.5,
                    'potential_impact': 'Subdomain takeover — hijack external resource',
                    'test_suggestion': f'Check if {domain} CNAME points to unclaimed resource',
                    'severity': 'HIGH',
                })

        # Hypothesis: Cookie-based authentication bypass
        if re.search(r'document\.cookie', body, re.I):
            cookie_auth = re.findall(r'(?:if|while)\s*\(.*?document\.cookie.*?(?:admin|role|user|auth|token)', body, re.I)
            if cookie_auth:
                hypotheses.append({
                    'hypothesis': 'Client-side cookie used for authentication/authorization decisions',
                    'confidence': 0.9,
                    'potential_impact': 'Cookie manipulation via DevTools or JavaScript — full auth bypass',
                    'test_suggestion': 'Open DevTools → Console → document.cookie = "role=admin; path=/" → reload page',
                    'severity': 'CRITICAL',
                })

        # Hypothesis: Client-side only validation
        if re.search(r'(?:if|check|validate).*?(?:cookie|localStorage|sessionStorage).*?(?:admin|role|auth)', body, re.I | re.DOTALL):
            if not re.search(r'(?:server|backend|api).*?(?:validate|verify|check)', body, re.I):
                hypotheses.append({
                    'hypothesis': 'Authentication/authorization validated only on client-side',
                    'confidence': 0.85,
                    'potential_impact': 'Any client-side check can be bypassed — no server-side protection',
                    'test_suggestion': 'Modify cookie/localStorage values directly, or skip JavaScript validation',
                    'severity': 'CRITICAL',
                })

        # Hypothesis: Price/amount manipulation
        price_patterns = re.findall(r'(?:price|amount|total|cost|balance|quantity)\s*[:=]\s*(\d+)', body, re.I)
        if price_patterns:
            hypotheses.append({
                'hypothesis': f'Financial values in client-side code: {price_patterns[:3]}',
                'confidence': 0.8,
                'potential_impact': 'Modify price/amount via DevTools or intercepted request — financial fraud',
                'test_suggestion': 'Intercept request with Burp, change amount to negative or 0, forward request',
                'severity': 'CRITICAL',
            })

        # Hypothesis: Multi-step process bypass
        step_patterns = re.findall(r'(?:step|stage|phase)\s*[:=]\s*(\d+)', body, re.I)
        if step_patterns:
            hypotheses.append({
                'hypothesis': f'Multi-step process with client-side step tracking: {step_patterns[:3]}',
                'confidence': 0.75,
                'potential_impact': 'Skip steps (e.g., go directly to confirmation without payment)',
                'test_suggestion': 'Modify step parameter directly to final step, skip intermediate validation',
                'severity': 'HIGH',
            })

        # Hypothesis: Role/permission in cookie (filter out ARIA roles)
        role_cookie = re.findall(r'(?:role|permission|access|admin|privilege)\s*[:=]\s*["\']?\w+', body, re.I)
        aria_roles = {'button', 'link', 'navigation', 'banner', 'main', 'contentinfo',
                      'complementary', 'search', 'form', 'region', 'alert', 'dialog',
                      'tablist', 'tab', 'tabpanel', 'menu', 'menuitem', 'listbox',
                      'option', 'grid', 'row', 'cell', 'heading', 'img', 'presentation',
                      'none', 'toolbar', 'status', 'timer', 'log', 'marquee', 'progressbar',
                      'slider', 'spinbutton', 'switch', 'tree', 'treeitem', 'application',
                      'document', 'feed', 'figure', 'group', 'list', 'listitem',
                      'math', 'note', 'radiogroup', 'rowgroup', 'separator', 'tooltip'}
        security_roles = []
        for r in role_cookie:
            val_match = re.search(r'["\']?(\w+)$', r)
            if val_match and val_match.group(1).lower() not in aria_roles:
                security_roles.append(r)
        if security_roles:
            hypotheses.append({
                'hypothesis': f'Role/permission value found in client-side: {security_roles[:3]}',
                'confidence': 0.85,
                'potential_impact': 'Modify role from "user" to "admin" — privilege escalation',
                'test_suggestion': 'Change role value in cookie/localStorage/hidden field to "admin"',
                'severity': 'CRITICAL',
            })

        # Hypothesis: Default credentials
        if re.search(r'(?:admin|root|test|demo|guest)\s*[:/]\s*(?:admin|root|test|demo|guest|password|123456)', body, re.I):
            hypotheses.append({
                'hypothesis': 'Default/hardcoded credentials detected in page',
                'confidence': 0.7,
                'potential_impact': 'Login with default credentials — unauthorized access',
                'test_suggestion': 'Try common credentials: admin/admin, root/root, test/test, demo/demo',
                'severity': 'CRITICAL',
            })

        # Hypothesis: Race condition in financial operations
        if re.search(r'(?:transfer|payment|withdraw|deposit|buy|purchase|order)', body, re.I):
            if re.search(r'(?:form|submit|post|ajax|fetch)', body, re.I):
                hypotheses.append({
                    'hypothesis': 'Financial operation endpoint — potential race condition',
                    'confidence': 0.6,
                    'potential_impact': 'Send same transaction multiple times simultaneously — double-spending',
                    'test_suggestion': 'Use Burp Intruder or curl to send 100 identical requests simultaneously',
                    'severity': 'CRITICAL',
                })

        # Hypothesis: Integer overflow in financial operations
        if re.search(r'(?:amount|quantity|price|balance)\s*[:=]', body, re.I):
            hypotheses.append({
                'hypothesis': 'Financial value in client-side — test for integer overflow',
                'confidence': 0.5,
                'potential_impact': 'Set amount to 99999999999 or negative — potential integer overflow',
                'test_suggestion': 'Try amount=99999999999, amount=-1, amount=0.001',
                'severity': 'HIGH',
            })

        # Hypothesis: Password in URL
        if re.search(r'(?:password|passwd|pwd|secret|token)\s*[:=]\s*[^&\s]+', url, re.I):
            hypotheses.append({
                'hypothesis': 'Password/secret in URL parameters',
                'confidence': 0.9,
                'potential_impact': 'Credentials exposed in URL — logged in server logs, browser history, referrer header',
                'test_suggestion': 'Check server logs, browser history, and Referrer header for leaked credentials',
                'severity': 'CRITICAL',
            })

        hypotheses.sort(key=lambda x: x['confidence'], reverse=True)
        return hypotheses

    def _compute_threat_score(self, anomalies: List, code_findings: List,
                               chains: List, hypotheses: List) -> float:
        score = 0.0

        # Anomalies contribute 30%
        anomaly_score = self.anomaly_detector.compute_anomaly_score(anomalies)
        score += anomaly_score * 0.3

        # Code findings contribute 25%
        critical_code = sum(1 for f in code_findings if f.get('severity') == 'CRITICAL')
        high_code = sum(1 for f in code_findings if f.get('severity') == 'HIGH')
        code_score = min((critical_code * 0.3 + high_code * 0.15), 1.0)
        score += code_score * 0.25

        # Attack chains contribute 25%
        if chains:
            max_cvss = max(c['cvss'] for c in chains)
            chain_score = max_cvss / 10.0
            score += chain_score * 0.25

        # Hypotheses contribute 20%
        high_conf_hypotheses = sum(1 for h in hypotheses if h['confidence'] > 0.7)
        hypo_score = min(high_conf_hypotheses * 0.2, 1.0)
        score += hypo_score * 0.2

        return min(score, 1.0)

    def _threat_level(self, score: float) -> str:
        if score >= 0.8: return 'CRITICAL'
        if score >= 0.6: return 'HIGH'
        if score >= 0.4: return 'MEDIUM'
        if score >= 0.2: return 'LOW'
        return 'SECURE'

    def _generate_summary(self, anomalies, code_findings, chains, hypotheses, threat_score) -> str:
        lines = []
        lines.append(f"Threat Score: {threat_score*100:.0f}% ({self._threat_level(threat_score)})")
        lines.append("")

        novel = [a for a in anomalies if a.get('novel')]
        if novel:
            lines.append(f"NOVEL FINDINGS ({len(novel)}):")
            for a in novel[:5]:
                lines.append(f"  [{a['severity']}] {a['detail']}")
            lines.append("")

        if chains:
            lines.append(f"ATTACK CHAINS ({len(chains)}):")
            for c in chains[:3]:
                lines.append(f"  [{c['severity']}] {c['name']} (CVSS {c['cvss']})")
            lines.append("")

        if hypotheses:
            lines.append(f"HYPOTHESES ({len(hypotheses)}):")
            for h in hypotheses[:5]:
                lines.append(f"  [{h['severity']}] {h['hypothesis']} ({h['confidence']*100:.0f}%)")
                lines.append(f"    → {h['test_suggestion']}")
            lines.append("")

        code_crit = sum(1 for f in code_findings if f.get('severity') == 'CRITICAL')
        code_high = sum(1 for f in code_findings if f.get('severity') == 'HIGH')
        if code_crit or code_high:
            lines.append(f"CODE ISSUES: {code_crit} critical, {code_high} high")

        return "\n".join(lines)

    def generate_report(self, result: Dict) -> str:
        url = result.get('url', 'Unknown')
        score = result.get('threat_score', 0)
        level = result.get('threat_level', 'UNKNOWN')

        report = f"""# AI Bug Hunter — Deep Analysis Report

**Target:** {url}
**Threat Score:** {score*100:.0f}% ({level})
**Analysis Time:** {result.get('analysis_time', 0)}s

---

## Executive Summary

{result.get('summary', 'No summary available.')}

---

## Novel Findings (Never Seen Before)

"""
        novel = result.get('novel_findings', [])
        if novel:
            for i, f in enumerate(novel, 1):
                report += f"### {i}. {f['type'].upper()} — {f['severity']}\n"
                report += f"- **Detail:** {f['detail']}\n"
                report += f"- **Confidence:** {f['confidence']*100:.0f}%\n"
                report += f"- **Category:** {f.get('category', 'unknown')}\n\n"
        else:
            report += "No novel findings.\n\n"

        report += "---\n\n## Attack Chains\n\n"
        chains = result.get('attack_chains', [])
        if chains:
            for chain in chains:
                report += f"### {chain['name']}\n"
                report += f"- **Severity:** {chain['severity']} (CVSS {chain['cvss']})\n"
                report += f"- **Impact:** {chain['impact']}\n"
                report += f"- **Required:** {', '.join(chain['matched_vulns'])}\n"
                report += "- **Steps:**\n"
                for step in chain['steps']:
                    report += f"  {step}\n"
                report += "\n"
        else:
            report += "No complete attack chains found.\n\n"

        report += "---\n\n## Hypotheses (Potential Unknown Bugs)\n\n"
        hypotheses = result.get('hypotheses', [])
        if hypotheses:
            for i, h in enumerate(hypotheses, 1):
                report += f"### {i}. {h['hypothesis']}\n"
                report += f"- **Confidence:** {h['confidence']*100:.0f}%\n"
                report += f"- **Potential Impact:** {h['potential_impact']}\n"
                report += f"- **Test:** {h['test_suggestion']}\n"
                report += f"- **Severity:** {h['severity']}\n\n"
        else:
            report += "No hypotheses generated.\n\n"

        report += "---\n\n## Code Analysis\n\n"
        code = result.get('code_findings', [])
        if code:
            report += f"Found {len(code)} code-level issues:\n\n"
            by_sev = {}
            for f in code:
                sev = f.get('severity', 'INFO')
                by_sev.setdefault(sev, []).append(f)
            for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
                if sev in by_sev:
                    report += f"### {sev} ({len(by_sev[sev])})\n"
                    for f in by_sev[sev]:
                        report += f"- {f['detail']}\n"
                    report += "\n"
        else:
            report += "No code-level issues found.\n\n"

        report += "---\n*Generated by AI Bug Hunter Reasoning Engine*\n"
        return report
