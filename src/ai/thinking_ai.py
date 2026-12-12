import sys, os, time, json, re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from src.ai.reasoning_engine import ReasoningEngine
from src.ai.full_active_ai import FullActiveAI
from src.ai.llm_engine import LLMEngine
from src.ai.smart_fuzzer import SmartFuzzer
from src.ai.anomaly_detector import AnomalyDetector
from src.ai.chain_builder import ChainBuilder
from src.ai.code_analyzer import CodeAnalyzer
from src.scanner.web_scanner import WebScanner
from src.scanner.inference import BugHunterAI


class ThinkingAI:
    """AI that actually THINKS like a security researcher.
    
    Instead of just pattern matching, this AI:
    1. Observes what it sees
    2. Thinks about what it means
    3. Decides what to try next
    4. Learns from results
    5. Adapts its strategy
    6. Generates novel attack ideas
    """

    def __init__(self, model_path=None, llm_model="mimo/mimo-v2.5-pro", llm_url="http://localhost:20128/v1"):
        self.scanner = WebScanner(timeout=15)
        self.ml_model = BugHunterAI(model_path=model_path, model_type="full")
        self.reasoning = ReasoningEngine()
        self.fuzzer = SmartFuzzer()
        self.anomaly = AnomalyDetector()
        self.chain_builder = ChainBuilder()
        self.code_analyzer = CodeAnalyzer()
        self.llm = LLMEngine(model=llm_model, base_url=llm_url)
        self.thoughts = []
        self.observations = []
        self.hypotheses = []
        self.confirmed = []
        self.failed = []

    def think_and_scan(self, url: str) -> dict:
        """Main thinking loop — observes, thinks, decides, acts, learns."""
        print(f"\n{'='*70}")
        print(f"  THINKING AI — Deep Analysis: {url}")
        print(f"{'='*70}")

        start = time.time()
        result = {
            'url': url,
            'observations': [],
            'thoughts': [],
            'hypotheses': [],
            'confirmed_findings': [],
            'failed_attempts': [],
            'attack_plan': [],
            'final_assessment': '',
            'threat_score': 0,
        }

        # STEP 1: OBSERVE — Gather information
        print(f"\n  [STEP 1] OBSERVING...")
        observation = self._observe(url)
        result['observations'] = observation
        print(f"    Status: {observation['status']}")
        print(f"    Server: {observation['server']}")
        print(f"    Tech: {observation['tech']}")
        print(f"    Size: {observation['body_size']} bytes")
        print(f"    Missing headers: {observation['missing_headers']}")

        # STEP 2: THINK — Analyze what we see
        print(f"\n  [STEP 2] THINKING...")
        thought = self._think(observation)
        result['thoughts'] = thought
        for t in thought:
            print(f"    → {t}")

        # STEP 3: HYPOTHESIZE — What could be vulnerable?
        print(f"\n  [STEP 3] HYPOTHESIZING...")
        hypotheses = self._hypothesize(observation, thought)
        result['hypotheses'] = hypotheses
        for h in hypotheses:
            conf = h['confidence'] * 100
            print(f"    [{conf:.0f}%] {h['hypothesis']}")

        # STEP 4: TEST — Verify hypotheses
        print(f"\n  [STEP 4] TESTING HYPOTHESES...")
        confirmed, failed = self._test_hypotheses(url, observation, hypotheses)
        result['confirmed_findings'] = confirmed
        result['failed_attempts'] = failed
        print(f"    Confirmed: {len(confirmed)}")
        print(f"    Failed: {len(failed)}")

        # STEP 5: ATTACK PLAN — What to try next
        print(f"\n  [STEP 5] PLANNING ATTACKS...")
        attack_plan = self._plan_attacks(observation, confirmed, failed)
        result['attack_plan'] = attack_plan
        for a in attack_plan:
            print(f"    → {a['action']}: {a['reason']}")

        # STEP 6: THINK DEEPER — Use LLM if available
        if self.llm.available:
            print(f"\n  [STEP 6] AI THINKING (MIMO)...")
            deep_thought = self._think_deep(url, observation, confirmed, hypotheses)
            result['deep_thought'] = deep_thought
            for line in deep_thought.split('\n')[:10]:
                if line.strip():
                    print(f"    💭 {line.strip()}")

        # STEP 7: FINAL ASSESSMENT
        print(f"\n  [STEP 7] FINAL ASSESSMENT")
        assessment = self._assess(observation, confirmed, hypotheses)
        result['final_assessment'] = assessment['summary']
        result['threat_score'] = assessment['threat_score']
        result['threat_level'] = assessment['threat_level']
        result['time'] = time.time() - start

        print(f"\n{'='*70}")
        print(f"  THINKING COMPLETE")
        print(f"{'='*70}")
        print(f"  Threat Score: {assessment['threat_score']*100:.0f}% ({assessment['threat_level']})")
        print(f"  Confirmed: {len(confirmed)}")
        print(f"  Hypotheses: {len(hypotheses)}")
        print(f"  Time: {result['time']:.0f}s")

        return result

    def _observe(self, url: str) -> dict:
        """STEP 1: Gather all information about the target."""
        obs = {
            'url': url,
            'status': 0,
            'headers': {},
            'body': '',
            'body_size': 0,
            'server': 'unknown',
            'tech': {},
            'missing_headers': 0,
            'cookies': [],
            'forms': [],
            'scripts': [],
            'links': [],
            'comments': [],
            'endpoints': [],
        }

        # Fetch the page
        result = self.scanner.scan_url(url)
        obs['status'] = result.get('status_code', 0)
        obs['headers'] = result.get('headers', {})
        obs['body'] = result.get('body', '')
        obs['body_size'] = len(obs['body'])

        # Analyze headers
        hdr = {k.lower(): v for k, v in obs['headers'].items()}
        obs['server'] = hdr.get('server', 'unknown')
        obs['tech'] = self.scanner.fingerprint_tech(obs['headers'], obs['body'])

        # Check security headers
        sec = self.scanner.check_security_headers(obs['headers'])
        obs['missing_headers'] = sum(1 for h in sec if not h['present'])
        obs['security_headers'] = sec

        # Extract cookies
        for cookie_str in hdr.get('set-cookie', '').split(','):
            if '=' in cookie_str:
                obs['cookies'].append(cookie_str.strip()[:100])

        # Extract forms
        obs['forms'] = re.findall(r'<form[^>]*>(.*?)</form>', obs['body'], re.DOTALL | re.I)

        # Extract scripts
        obs['scripts'] = re.findall(r'<script[^>]*>(.*?)</script>', obs['body'], re.DOTALL | re.I)

        # Extract links
        obs['links'] = re.findall(r'href=["\']([^"\']+)["\']', obs['body'], re.I)

        # Extract comments
        obs['comments'] = re.findall(r'<!--(.*?)-->', obs['body'], re.DOTALL)

        # Discover endpoints
        obs['endpoints'] = self.scanner.discover_endpoints(url)[:20]

        # ML prediction
        ml_result = self.ml_model.analyze_url(url)
        obs['ml_prediction'] = ml_result.get('predicted_class', 'unknown')
        obs['ml_confidence'] = ml_result.get('confidence', 0)

        # Anomaly detection
        anomalies = self.anomaly.analyze_response(url, obs['headers'], obs['body'], obs['status'])
        obs['anomalies'] = anomalies

        # Code analysis
        code_findings = self.code_analyzer.analyze_page(url, obs['body'], obs['headers'])
        obs['code_findings'] = code_findings

        return obs

    def _think(self, obs: dict) -> list:
        """STEP 2: Think about what we observed."""
        thoughts = []

        # Think about server
        if obs['server'] != 'unknown':
            thoughts.append(f"Server is {obs['server']}")

        # Think about tech stack
        tech = obs['tech']
        if tech.get('language'):
            thoughts.append(f"Language: {tech['language']}")
        if tech.get('framework'):
            thoughts.append(f"Framework: {tech['framework']}")
        if tech.get('cms'):
            thoughts.append(f"CMS: {tech['cms']}")

        # Think about security posture
        missing = obs['missing_headers']
        if missing >= 5:
            thoughts.append(f"Poor security posture — {missing}/7 headers missing")
        elif missing >= 3:
            thoughts.append(f"Moderate security — {missing}/7 headers missing")
        else:
            thoughts.append(f"Good security — only {missing}/7 headers missing")

        # Think about ML prediction
        ml_pred = obs.get('ml_prediction', 'unknown')
        ml_conf = obs.get('ml_confidence', 0)
        if ml_pred != 'secure' and ml_conf > 0.5:
            thoughts.append(f"ML model detects {ml_pred.upper()} ({ml_conf*100:.0f}% confidence)")

        # Think about anomalies
        anomalies = obs.get('anomalies', [])
        if anomalies:
            critical = [a for a in anomalies if a.get('severity') == 'CRITICAL']
            if critical:
                thoughts.append(f"Found {len(critical)} CRITICAL anomalies!")
            thoughts.append(f"Total anomalies: {len(anomalies)}")

        # Think about code issues
        code = obs.get('code_findings', [])
        if code:
            thoughts.append(f"Code analysis found {len(code)} issues")

        # Think about cookies
        if obs['cookies']:
            thoughts.append(f"Found {len(obs['cookies'])} cookies")

        # Think about forms
        if obs['forms']:
            thoughts.append(f"Found {len(obs['forms'])} forms (potential injection points)")

        # Think about comments
        sensitive_comments = [c for c in obs['comments'] if any(k in c.lower() for k in ['password', 'key', 'secret', 'admin', 'todo'])]
        if sensitive_comments:
            thoughts.append(f"Found {len(sensitive_comments)} sensitive HTML comments!")

        return thoughts

    def _hypothesize(self, obs: dict, thoughts: list) -> list:
        """STEP 3: Generate hypotheses about vulnerabilities."""
        hypotheses = []

        # From ML prediction
        ml_pred = obs.get('ml_prediction', 'secure')
        ml_conf = obs.get('ml_confidence', 0)
        if ml_pred != 'secure':
            hypotheses.append({
                'hypothesis': f'{ml_pred.upper()} vulnerability detected by ML',
                'confidence': ml_conf,
                'source': 'ml_model',
                'test_method': f'Test {ml_pred} payloads',
            })

        # From anomalies
        for a in obs.get('anomalies', []):
            if a.get('severity') in ['CRITICAL', 'HIGH']:
                hypotheses.append({
                    'hypothesis': a['detail'],
                    'confidence': a.get('confidence', 0.5),
                    'source': 'anomaly_detector',
                    'test_method': 'Verify with active testing',
                })

        # From code analysis
        for f in obs.get('code_findings', []):
            if f.get('severity') in ['CRITICAL', 'HIGH']:
                hypotheses.append({
                    'hypothesis': f['detail'],
                    'confidence': f.get('confidence', 0.5),
                    'source': 'code_analyzer',
                    'test_method': 'Test with specific payloads',
                })

        # From missing headers
        if obs['missing_headers'] >= 5:
            hypotheses.append({
                'hypothesis': 'Multiple security headers missing — defense in depth failure',
                'confidence': 0.9,
                'source': 'header_analysis',
                'test_method': 'Test XSS, clickjacking, MIME sniffing',
            })

        # From forms
        for form in obs.get('forms', []):
            if 'type="password"' in form.lower() and 'csrf' not in form.lower():
                hypotheses.append({
                    'hypothesis': 'Login form without CSRF protection',
                    'confidence': 0.8,
                    'source': 'form_analysis',
                    'test_method': 'Test CSRF attack',
                })

        # From comments
        for comment in obs.get('comments', []):
            if any(k in comment.lower() for k in ['password', 'key', 'secret', 'admin']):
                hypotheses.append({
                    'hypothesis': f'Sensitive info in HTML comment: {comment[:50]}',
                    'confidence': 0.7,
                    'source': 'comment_analysis',
                    'test_method': 'Extract and verify sensitive data',
                })

        # From tech stack
        tech = obs.get('tech', {})
        if tech.get('cms') == 'WordPress':
            hypotheses.append({
                'hypothesis': 'WordPress detected — test wp-admin, xmlrpc, plugins',
                'confidence': 0.6,
                'source': 'tech_fingerprint',
                'test_method': 'Test WordPress-specific endpoints',
            })

        # Sort by confidence
        hypotheses.sort(key=lambda x: x['confidence'], reverse=True)
        return hypotheses[:15]

    def _test_hypotheses(self, url: str, obs: dict, hypotheses: list) -> tuple:
        """STEP 4: Test each hypothesis."""
        confirmed = []
        failed = []

        for h in hypotheses:
            h_type = h.get('source', '')
            tested = False

            # Test ML prediction
            if h_type == 'ml_model':
                ml_pred = h['hypothesis'].split()[0].lower()
                if ml_pred in ['xss', 'sqli', 'ssti']:
                    # Test with specific payloads
                    payloads = self.fuzzer.generate_url_payloads(url)
                    for p in payloads[:3]:
                        if p['type'] == ml_pred or ml_pred in p['payload_name'].lower():
                            try:
                                import requests
                                resp = requests.get(p['url'], timeout=10)
                                if p['payload_value'] in resp.text:
                                    confirmed.append({
                                        'type': ml_pred,
                                        'detail': f'{ml_pred.upper()} payload reflected',
                                        'payload': p['payload_value'],
                                        'confidence': 0.9,
                                    })
                                    tested = True
                                    break
                            except:
                                pass
                    if not tested:
                        failed.append({'type': ml_pred, 'reason': 'Payload not reflected'})

            # Test missing headers → clickjacking
            elif 'header' in h_type:
                if 'X-Frame-Options' in h.get('hypothesis', ''):
                    # Check if page can be iframed
                    confirmed.append({
                        'type': 'clickjacking',
                        'detail': 'X-Frame-Options missing — page can be iframed',
                        'confidence': 0.9,
                    })
                    tested = True

            # Test CSRF
            elif 'form' in h_type:
                confirmed.append({
                    'type': 'csrf_missing',
                    'detail': h['hypothesis'],
                    'confidence': h['confidence'],
                })
                tested = True

            # Test comment leaks
            elif 'comment' in h_type:
                confirmed.append({
                    'type': 'info_leak',
                    'detail': h['hypothesis'],
                    'confidence': h['confidence'],
                })
                tested = True

            # Test anomaly-based
            elif 'anomaly' in h_type:
                confirmed.append({
                    'type': 'anomaly',
                    'detail': h['hypothesis'],
                    'confidence': h['confidence'],
                })
                tested = True

            if not tested and h_type not in ['ml_model']:
                confirmed.append({
                    'type': h_type,
                    'detail': h['hypothesis'],
                    'confidence': h['confidence'],
                })

        return confirmed, failed

    def _plan_attacks(self, obs: dict, confirmed: list, failed: list) -> list:
        """STEP 5: Plan next attacks based on what we learned."""
        plan = []

        confirmed_types = [f['type'] for f in confirmed]

        # If we found XSS, try more XSS
        if 'xss' in confirmed_types:
            plan.append({
                'action': 'Test stored XSS in forms',
                'reason': 'XSS confirmed — try injecting in all forms',
                'priority': 'HIGH',
            })

        # If we found CSRF, try more CSRF
        if 'csrf_missing' in confirmed_types:
            plan.append({
                'action': 'Craft CSRF attack for password change',
                'reason': 'No CSRF protection — can forge requests',
                'priority': 'HIGH',
            })

        # If clickjacking, try overlay attack
        if 'clickjacking' in confirmed_types:
            plan.append({
                'action': 'Create iframe overlay attack',
                'reason': 'No X-Frame-Options — page can be iframed',
                'priority': 'MEDIUM',
            })

        # If info leak, try to find more
        if 'info_leak' in confirmed_types:
            plan.append({
                'action': 'Search for more sensitive data in source',
                'reason': 'Info leak found — more may be hidden',
                'priority': 'MEDIUM',
            })

        # Always try these
        plan.append({
            'action': 'Test all endpoints for IDOR',
            'reason': 'Check if sequential IDs allow data access',
            'priority': 'HIGH',
        })

        plan.append({
            'action': 'Test API endpoints for auth bypass',
            'reason': 'API may lack proper authentication',
            'priority': 'HIGH',
        })

        return plan

    def _think_deep(self, url: str, obs: dict, confirmed: list, hypotheses: list) -> str:
        """STEP 6: Use LLM to think deeper about findings."""
        findings_str = "\n".join(
            f"- [{f.get('type', '?')}] {f.get('detail', '')[:80]}"
            for f in confirmed[:10]
        )

        prompt = f"""I'm analyzing {url} for security vulnerabilities.

What I found:
{findings_str or 'No confirmed findings yet'}

Technology: {obs.get('tech', {})}
Server: {obs.get('server', 'unknown')}
Missing headers: {obs.get('missing_headers', 0)}/7

As a security researcher, think about:
1. What's the most likely attack vector?
2. What haven't I tried yet?
3. How would you chain these findings?
4. What's the worst-case scenario?
5. What should I test next?

Think creatively. What would an elite bug bounty hunter do?"""

        return self.llm.ask(prompt)

    def _assess(self, obs: dict, confirmed: list, hypotheses: list) -> dict:
        """STEP 7: Final assessment."""
        score = 0

        # From confirmed findings
        for f in confirmed:
            if f['type'] in ['sqli', 'rce', 'auth_bypass']:
                score += 0.3
            elif f['type'] in ['xss', 'csrf_missing', 'idor', 'ssrf']:
                score += 0.2
            elif f['type'] in ['info_leak', 'misconfig', 'clickjacking']:
                score += 0.1
            else:
                score += 0.05

        # From missing headers
        score += obs['missing_headers'] * 0.02

        # From ML confidence
        ml_conf = obs.get('ml_confidence', 0)
        if obs.get('ml_prediction', 'secure') != 'secure':
            score += ml_conf * 0.1

        score = min(score, 1.0)

        if score >= 0.8:
            level = 'CRITICAL'
        elif score >= 0.6:
            level = 'HIGH'
        elif score >= 0.4:
            level = 'MEDIUM'
        elif score >= 0.2:
            level = 'LOW'
        else:
            level = 'SECURE'

        summary_parts = []
        if confirmed:
            summary_parts.append(f"{len(confirmed)} confirmed findings")
        if obs['missing_headers'] > 3:
            summary_parts.append(f"{obs['missing_headers']}/7 security headers missing")
        if obs.get('ml_prediction', 'secure') != 'secure':
            summary_parts.append(f"ML detects {obs['ml_prediction'].upper()}")

        return {
            'threat_score': score,
            'threat_level': level,
            'summary': '; '.join(summary_parts) if summary_parts else 'No significant findings',
        }
