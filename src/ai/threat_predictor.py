import re
import json
import os
import time
from typing import Dict, List, Any
from collections import defaultdict


class ThreatPredictor:
    """Threat Prediction Engine — predicts attacks before testing.
    
    Like a weather forecast for hacking:
    - Analyzes target characteristics
    - Cross-references with known vulnerability patterns
    - Predicts which attacks are MOST LIKELY to work
    - Assigns probability scores
    - Prioritizes testing order
    """

    def __init__(self, data_dir="datasets"):
        self.data_dir = data_dir
        self.vuln_patterns = defaultdict(list)
        self.tech_vulns = defaultdict(list)
        self._load_patterns()

    def _load_patterns(self):
        """Load vulnerability patterns from datasets."""
        for fname in os.listdir(self.data_dir):
            if not fname.endswith('.json') or fname == 'seed_patterns.json':
                continue
            try:
                path = os.path.join(self.data_dir, fname)
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                if isinstance(data, list):
                    for r in data:
                        vuln = str(r.get('vulnerability', r.get('type', 'unknown')))
                        self.vuln_patterns[vuln].append(r)
            except:
                pass

    def predict(self, url: str, headers: Dict, body: str, tech: Dict = None) -> Dict:
        """Predict which attacks will work on this target."""
        predictions = []
        
        # Analyze characteristics
        characteristics = self._analyze_characteristics(url, headers, body, tech)
        
        # Generate predictions based on characteristics
        predictions.extend(self._predict_from_headers(headers, characteristics))
        predictions.extend(self._predict_from_body(body, characteristics))
        predictions.extend(self._predict_from_tech(tech or {}, characteristics))
        predictions.extend(self._predict_from_url(url, characteristics))
        
        # Sort by probability
        predictions.sort(key=lambda x: -x['probability'])
        
        # Generate attack plan
        attack_plan = self._generate_attack_plan(predictions)
        
        return {
            'url': url,
            'characteristics': characteristics,
            'predictions': predictions,
            'attack_plan': attack_plan,
            'total_predictions': len(predictions),
        }

    def _analyze_characteristics(self, url: str, headers: Dict, body: str, tech: Dict) -> Dict:
        """Analyze target characteristics."""
        h = {k.lower(): v for k, v in headers.items()}
        body_lower = body.lower()[:10000]
        
        return {
            'has_csp': 'content-security-policy' in h,
            'has_hsts': 'strict-transport-security' in h,
            'has_xframe': 'x-frame-options' in h,
            'has_cors': 'access-control-allow-origin' in h,
            'cors_wildcard': h.get('access-control-allow-origin') == '*',
            'has_server': 'server' in h,
            'server_version': bool(re.search(r'[\d.]+', h.get('server', ''))),
            'has_forms': '<form' in body_lower,
            'has_password': 'type="password"' in body_lower,
            'has_api': '/api/' in body_lower,
            'has_graphql': 'graphql' in body_lower,
            'has_websocket': 'websocket' in body_lower or 'ws://' in body_lower,
            'has_upload': 'type="file"' in body_lower,
            'has_admin': 'admin' in body_lower,
            'has_debug': 'debug' in body_lower,
            'tech_stack': tech or {},
        }

    def _predict_from_headers(self, headers: Dict, chars: Dict) -> List[Dict]:
        """Predict attacks based on headers."""
        predictions = []
        
        if not chars['has_csp']:
            predictions.append({
                'attack': 'XSS',
                'probability': 0.8,
                'reason': 'No CSP — XSS payloads will execute',
                'severity': 'HIGH',
            })
        
        if not chars['has_xframe']:
            predictions.append({
                'attack': 'Clickjacking',
                'probability': 0.7,
                'reason': 'No X-Frame-Options — page can be iframed',
                'severity': 'MEDIUM',
            })
        
        if chars['cors_wildcard']:
            predictions.append({
                'attack': 'CORS Data Theft',
                'probability': 0.8,
                'reason': 'CORS wildcard (*) — any origin can read data',
                'severity': 'HIGH',
            })
        
        if chars['server_version']:
            predictions.append({
                'attack': 'Version-Specific CVE',
                'probability': 0.6,
                'reason': 'Server version disclosed — check for known CVEs',
                'severity': 'MEDIUM',
            })
        
        return predictions

    def _predict_from_body(self, body: str, chars: Dict) -> List[Dict]:
        """Predict attacks based on body content."""
        predictions = []
        
        if chars['has_password']:
            predictions.append({
                'attack': 'Brute Force',
                'probability': 0.6,
                'reason': 'Login form found — test for weak credentials',
                'severity': 'HIGH',
            })
            predictions.append({
                'attack': 'CSRF',
                'probability': 0.7,
                'reason': 'Login form — check for CSRF protection',
                'severity': 'HIGH',
            })
        
        if chars['has_api']:
            predictions.append({
                'attack': 'IDOR',
                'probability': 0.7,
                'reason': 'API endpoints found — test for IDOR',
                'severity': 'HIGH',
            })
            predictions.append({
                'attack': 'Mass Assignment',
                'probability': 0.5,
                'reason': 'API found — test for mass assignment',
                'severity': 'HIGH',
            })
        
        if chars['has_graphql']:
            predictions.append({
                'attack': 'GraphQL Introspection',
                'probability': 0.8,
                'reason': 'GraphQL detected — test introspection',
                'severity': 'HIGH',
            })
        
        if chars['has_upload']:
            predictions.append({
                'attack': 'File Upload RCE',
                'probability': 0.6,
                'reason': 'File upload found — test for webshell upload',
                'severity': 'CRITICAL',
            })
        
        if chars['has_admin']:
            predictions.append({
                'attack': 'Admin Access',
                'probability': 0.5,
                'reason': 'Admin references found — test for unauthorized access',
                'severity': 'HIGH',
            })
        
        return predictions

    def _predict_from_tech(self, tech: Dict, chars: Dict) -> List[Dict]:
        """Predict attacks based on technology stack."""
        predictions = []
        
        framework = str(tech.get('framework', '')).lower()
        language = str(tech.get('language', '')).lower()
        server = str(tech.get('server', '')).lower()
        
        if 'php' in language or 'php' in server:
            predictions.append({
                'attack': 'PHP Type Juggling',
                'probability': 0.5,
                'reason': 'PHP detected — test for type juggling',
                'severity': 'HIGH',
            })
        
        if 'python' in language or 'flask' in framework or 'django' in framework:
            predictions.append({
                'attack': 'SSTI',
                'probability': 0.6,
                'reason': 'Python framework — test for template injection',
                'severity': 'CRITICAL',
            })
        
        if 'node' in language or 'express' in framework:
            predictions.append({
                'attack': 'Prototype Pollution',
                'probability': 0.5,
                'reason': 'Node.js — test for prototype pollution',
                'severity': 'HIGH',
            })
        
        return predictions

    def _predict_from_url(self, url: str, chars: Dict) -> List[Dict]:
        """Predict attacks based on URL structure."""
        predictions = []
        parsed = __import__('urllib.parse', fromlist=['urlparse']).urlparse(url)
        
        if parsed.query:
            predictions.append({
                'attack': 'Parameter Injection',
                'probability': 0.7,
                'reason': 'URL has parameters — test for injection',
                'severity': 'HIGH',
            })
        
        if re.search(r'/api/', parsed.path):
            predictions.append({
                'attack': 'API Abuse',
                'probability': 0.6,
                'reason': 'API path detected — test for abuse',
                'severity': 'HIGH',
            })
        
        return predictions

    def _generate_attack_plan(self, predictions: List[Dict]) -> List[Dict]:
        """Generate prioritized attack plan."""
        plan = []
        for pred in predictions[:10]:
            plan.append({
                'step': len(plan) + 1,
                'attack': pred['attack'],
                'probability': pred['probability'],
                'reason': pred['reason'],
                'priority': 'NOW' if pred['probability'] > 0.7 else 'NEXT' if pred['probability'] > 0.5 else 'LATER',
            })
        return plan

    def get_stats(self) -> Dict:
        return {
            'vuln_patterns': len(self.vuln_patterns),
            'total_patterns': sum(len(v) for v in self.vuln_patterns.values()),
        }
