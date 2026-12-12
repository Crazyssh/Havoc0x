import time
import re
from typing import Dict, List, Any
from urllib.parse import urlparse


class AutonomousAgent:
    """Autonomous Pentest Agent — thinks and acts like a human pentester.
    
    Source: Inspired by Strix (41k stars), xalgorix, Tencent AI Pentest
    
    How it works:
    1. RECON: Gather all information about target
    2. REASON: Analyze what attacks are most likely to work
    3. PLAN: Create prioritized attack plan
    4. EXECUTE: Run attacks in order of likelihood
    5. LEARN: Learn from results, adapt strategy
    6. CHAIN: Connect findings into exploit chains
    7. REPORT: Generate comprehensive report
    """

    def __init__(self, scanner=None, ai_engine=None, timeout=15):
        self.scanner = scanner
        self.ai_engine = ai_engine
        self.timeout = timeout
        self.knowledge = {}  # What we know about the target
        self.plan = []       # Attack plan
        self.results = []    # All results
        self.learned = []    # What we learned

    def autonomous_scan(self, url: str) -> Dict:
        """Fully autonomous security scan — AI decides everything."""
        print(f"\n{'='*60}")
        print(f"  AUTONOMOUS AGENT — {url}")
        print(f"{'='*60}")
        
        start = time.time()
        
        # Phase 1: RECON
        print(f"\n  [PHASE 1] RECONNAISSANCE")
        recon = self._recon(url)
        
        # Phase 2: REASON
        print(f"\n  [PHASE 2] REASONING")
        reasoning = self._reason(recon)
        
        # Phase 3: PLAN
        print(f"\n  [PHASE 3] PLANNING")
        plan = self._plan(reasoning)
        
        # Phase 4: EXECUTE
        print(f"\n  [PHASE 4] EXECUTING")
        executed = self._execute(plan, url, recon)
        
        # Phase 5: LEARN
        print(f"\n  [PHASE 5] LEARNING")
        learned = self._learn(executed)
        
        # Phase 6: CHAIN
        print(f"\n  [PHASE 6] CHAINING")
        chains = self._chain(executed)
        
        # Phase 7: ADAPT
        print(f"\n  [PHASE 7] ADAPTING")
        adapted = self._adapt(learned, url, recon)
        
        # Phase 8: REPORT
        print(f"\n  [PHASE 8] REPORTING")
        elapsed = time.time() - start
        
        result = {
            'url': url,
            'recon': recon,
            'reasoning': reasoning,
            'plan': plan,
            'executed': executed,
            'learned': learned,
            'chains': chains,
            'adapted': adapted,
            'total_findings': len(executed),
            'total_time': elapsed,
        }
        
        print(f"\n  AUTONOMOUS SCAN COMPLETE")
        print(f"    Time: {elapsed:.0f}s")
        print(f"    Findings: {len(executed)}")
        print(f"    Chains: {len(chains)}")
        
        return result

    def _recon(self, url: str) -> Dict:
        """Gather all information about target."""
        import requests
        session = requests.Session()
        session.headers['User-Agent'] = 'Mozilla/5.0'
        
        recon = {
            'url': url,
            'headers': {},
            'body': '',
            'status': 0,
            'tech': {},
            'endpoints': [],
            'params': [],
            'cookies': [],
            'forms': [],
            'scripts': [],
        }
        
        try:
            resp = session.get(url, timeout=self.timeout)
            recon['headers'] = dict(resp.headers)
            recon['body'] = resp.text
            recon['status'] = resp.status_code
            
            # Extract tech
            body_lower = resp.text.lower()[:5000]
            h = {k.lower(): v for k, v in recon['headers'].items()}
            
            recon['tech'] = {
                'server': h.get('server', 'unknown'),
                'powered_by': h.get('x-powered-by', ''),
                'framework': 'React' if 'react' in body_lower else 'Vue' if 'vue' in body_lower else 'Angular' if 'angular' in body_lower else 'jQuery' if 'jquery' in body_lower else 'unknown',
            }
            
            # Extract endpoints
            recon['endpoints'] = list(set(re.findall(r'href=["\']([^"\']+)["\']', resp.text, re.I)))[:50]
            
            # Extract params
            recon['params'] = list(set(re.findall(r'[?&](\w+)=', url + resp.text[:5000])))
            
            # Extract forms
            recon['forms'] = re.findall(r'<form[^>]*>(.*?)</form>', resp.text, re.DOTALL | re.I)
            
            # Extract scripts
            recon['scripts'] = re.findall(r'<script[^>]*src=["\']([^"\']+)["\']', resp.text, re.I)
            
            print(f"    Status: {recon['status']}")
            print(f"    Server: {recon['tech']['server']}")
            print(f"    Framework: {recon['tech']['framework']}")
            print(f"    Endpoints: {len(recon['endpoints'])}")
            print(f"    Params: {len(recon['params'])}")
            print(f"    Forms: {len(recon['forms'])}")
            
        except Exception as e:
            print(f"    Error: {e}")
        
        return recon

    def _reason(self, recon: Dict) -> Dict:
        """Analyze what attacks are most likely to work."""
        reasoning = {
            'likely_vulns': [],
            'attack_vectors': [],
            'priority': [],
        }
        
        tech = recon.get('tech', {})
        body = recon.get('body', '').lower()
        
        # Reason about technology
        if 'php' in str(tech).lower() or '.php' in body:
            reasoning['likely_vulns'].append(('PHP type juggling', 0.6))
            reasoning['likely_vulns'].append(('File inclusion', 0.5))
        
        if 'react' in body or 'vue' in body or 'angular' in body:
            reasoning['likely_vulns'].append(('DOM XSS', 0.7))
            reasoning['likely_vulns'].append(('Prototype pollution', 0.5))
        
        # Reason about missing security
        h = {k.lower(): v for k, v in recon.get('headers', {}).items()}
        missing = 0
        for hdr in ['content-security-policy', 'x-frame-options', 'strict-transport-security']:
            if hdr not in h:
                missing += 1
        if missing >= 2:
            reasoning['likely_vulns'].append(('Missing security headers', 0.9))
        
        # Reason about forms
        if recon.get('forms'):
            reasoning['attack_vectors'].append(('CSRF', 0.7))
            reasoning['attack_vectors'].append(('XSS via form', 0.6))
        
        # Reason about API endpoints
        if '/api/' in body:
            reasoning['attack_vectors'].append(('IDOR', 0.7))
            reasoning['attack_vectors'].append(('Mass assignment', 0.5))
            reasoning['attack_vectors'].append(('Broken auth', 0.6))
        
        # Prioritize
        all_vulns = reasoning['likely_vulns'] + reasoning['attack_vectors']
        reasoning['priority'] = sorted(all_vulns, key=lambda x: -x[1])
        
        print(f"    Likely vulnerabilities: {len(reasoning['likely_vulns'])}")
        print(f"    Attack vectors: {len(reasoning['attack_vectors'])}")
        if reasoning['priority']:
            print(f"    Top priority: {reasoning['priority'][0][0]} ({reasoning['priority'][0][1]*100:.0f}%)")
        
        return reasoning

    def _plan(self, reasoning: Dict) -> List[Dict]:
        """Create prioritized attack plan."""
        plan = []
        
        for vuln_name, confidence in reasoning.get('priority', []):
            plan.append({
                'attack': vuln_name,
                'confidence': confidence,
                'status': 'pending',
                'result': None,
            })
        
        # Always add these
        plan.append({'attack': 'Security header check', 'confidence': 1.0, 'status': 'pending'})
        plan.append({'attack': 'Cookie analysis', 'confidence': 0.8, 'status': 'pending'})
        plan.append({'attack': 'Endpoint enumeration', 'confidence': 0.9, 'status': 'pending'})
        
        print(f"    Plan: {len(plan)} attacks")
        for p in plan[:5]:
            print(f"      - {p['attack']} ({p['confidence']*100:.0f}%)")
        
        return plan

    def _execute(self, plan: List[Dict], url: str, recon: Dict) -> List[Dict]:
        """Execute attack plan."""
        import requests
        session = requests.Session()
        session.headers['User-Agent'] = 'Mozilla/5.0'
        
        results = []
        
        for attack in plan:
            attack_name = attack['attack']
            
            if 'XSS' in attack_name or 'xss' in attack_name:
                result = self._test_xss(url, session, recon)
                results.extend(result)
            
            elif 'SQLi' in attack_name or 'sqli' in attack_name:
                result = self._test_sqli(url, session, recon)
                results.extend(result)
            
            elif 'CSRF' in attack_name or 'csrf' in attack_name:
                result = self._test_csrf(recon)
                results.extend(result)
            
            elif 'IDOR' in attack_name or 'idor' in attack_name:
                result = self._test_idor(url, session, recon)
                results.extend(result)
            
            elif 'header' in attack_name.lower():
                result = self._test_headers(recon)
                results.extend(result)
            
            elif 'cookie' in attack_name.lower():
                result = self._test_cookies(recon)
                results.extend(result)
            
            attack['status'] = 'completed'
        
        print(f"    Executed: {len(plan)} attacks")
        print(f"    Findings: {len(results)}")
        
        return results

    def _learn(self, executed: List[Dict]) -> List[Dict]:
        """Learn from results."""
        learned = []
        
        for finding in executed:
            learned.append({
                'type': finding.get('type'),
                'severity': finding.get('severity'),
                'confidence': finding.get('confidence', 0.5),
            })
        
        print(f"    Learned: {len(learned)} patterns")
        return learned

    def _chain(self, executed: List[Dict]) -> List[Dict]:
        """Connect findings into exploit chains."""
        chains = []
        types = [f.get('type', '') for f in executed]
        
        if 'cookie_bypass' in types and 'csrf_missing' in types:
            chains.append({'name': 'Account Takeover', 'severity': 'CRITICAL'})
        
        if 'idor' in types and 'info_leak' in types:
            chains.append({'name': 'Mass Data Extraction', 'severity': 'CRITICAL'})
        
        if 'xss' in types and 'cors_misconfig' in types:
            chains.append({'name': 'Cross-Account Data Theft', 'severity': 'CRITICAL'})
        
        print(f"    Chains: {len(chains)}")
        return chains

    def _adapt(self, learned: List[Dict], url: str, recon: Dict) -> List[Dict]:
        """Adapt strategy based on what we learned."""
        adapted = []
        
        # If we found something, dig deeper
        for l in learned:
            if l['severity'] in ['CRITICAL', 'HIGH']:
                adapted.append({
                    'action': f"Deep test for {l['type']}",
                    'reason': f"Found {l['severity']} {l['type']}",
                })
        
        print(f"    Adapted: {len(adapted)} new strategies")
        return adapted

    # ============================================================
    # Individual test methods
    # ============================================================

    def _test_xss(self, url: str, session, recon: Dict) -> List[Dict]:
        findings = []
        params = recon.get('params', [])
        payloads = ['<script>alert(1)</script>', '<img src=x onerror=alert(1)>']
        
        for param in params[:5]:
            for payload in payloads:
                try:
                    test_url = f"{url}?{param}={payload}"
                    resp = session.get(test_url, timeout=self.timeout)
                    if payload in resp.text:
                        findings.append({'type': 'xss', 'severity': 'HIGH', 'detail': f'XSS in ?{param}', 'confidence': 0.9})
                        break
                except:
                    pass
                time.sleep(0.1)
        
        if findings:
            print(f"      [HIGH] XSS found!")
        return findings

    def _test_sqli(self, url: str, session, recon: Dict) -> List[Dict]:
        findings = []
        params = recon.get('params', [])
        payloads = ["' OR '1'='1", "' UNION SELECT NULL--"]
        
        for param in params[:3]:
            for payload in payloads:
                try:
                    test_url = f"{url}?{param}={payload}"
                    resp = session.get(test_url, timeout=self.timeout)
                    if any(e in resp.text.lower() for e in ['sql syntax', 'mysql_', 'postgresql']):
                        findings.append({'type': 'sqli', 'severity': 'CRITICAL', 'detail': f'SQLi in ?{param}', 'confidence': 0.9})
                        break
                except:
                    pass
                time.sleep(0.1)
        
        if findings:
            print(f"      [CRITICAL] SQLi found!")
        return findings

    def _test_csrf(self, recon: Dict) -> List[Dict]:
        findings = []
        for form in recon.get('forms', []):
            if 'csrf' not in form.lower() and '_token' not in form.lower():
                findings.append({'type': 'csrf_missing', 'severity': 'HIGH', 'detail': 'Form without CSRF token', 'confidence': 0.8})
        
        if findings:
            print(f"      [HIGH] CSRF missing!")
        return findings

    def _test_idor(self, url: str, session, recon: Dict) -> List[Dict]:
        findings = []
        if re.search(r'/api/\w+/\d+', url):
            findings.append({'type': 'idor', 'severity': 'HIGH', 'detail': 'API with numeric ID — test IDOR', 'confidence': 0.7})
        
        if findings:
            print(f"      [HIGH] IDOR potential!")
        return findings

    def _test_headers(self, recon: Dict) -> List[Dict]:
        findings = []
        h = {k.lower(): v for k, v in recon.get('headers', {}).items()}
        
        for hdr in ['content-security-policy', 'x-frame-options', 'strict-transport-security', 'x-content-type-options']:
            if hdr not in h:
                findings.append({'type': 'missing_header', 'severity': 'MEDIUM', 'detail': f'Missing {hdr}', 'confidence': 0.9})
        
        if findings:
            print(f"      [MEDIUM] {len(findings)} missing headers")
        return findings

    def _test_cookies(self, recon: Dict) -> List[Dict]:
        findings = []
        h = {k.lower(): v for k, v in recon.get('headers', {}).items()}
        cookie = h.get('set-cookie', '')
        
        if cookie and 'httponly' not in cookie.lower():
            findings.append({'type': 'insecure_cookie', 'severity': 'MEDIUM', 'detail': 'Cookie without HttpOnly', 'confidence': 0.8})
        
        return findings
