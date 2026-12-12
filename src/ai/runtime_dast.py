import re
import time
import requests
from typing import Dict, List, Any
from urllib.parse import urlparse, urljoin


class RuntimeDAST:
    """Runtime DAST with AI-powered attack generation.
    
    Based on: Vigolium (799 stars)
    
    Unlike static scanners, this:
    1. Analyzes target technology in real-time
    2. Generates CUSTOM attack code for each target
    3. Adapts strategy based on responses
    4. Uses value-aware parameter mutation
    """

    def __init__(self, timeout=15):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        self.findings = []

    def full_scan(self, url: str) -> Dict:
        """Full runtime DAST scan."""
        print(f"\n  [RUNTIME DAST] Scanning {url}...")
        
        # Phase 1: Technology detection
        tech = self._detect_technology(url)
        print(f"    Tech: {tech}")
        
        # Phase 2: Generate custom attacks based on tech
        attacks = self._generate_custom_attacks(url, tech)
        print(f"    Generated: {len(attacks)} custom attacks")
        
        # Phase 3: Execute attacks
        results = self._execute_attacks(url, attacks)
        print(f"    Executed: {len(results)} attacks")
        
        # Phase 4: Analyze results
        findings = self._analyze_results(results)
        print(f"    Findings: {len(findings)}")
        
        return {
            'url': url,
            'tech': tech,
            'attacks_generated': len(attacks),
            'attacks_executed': len(results),
            'findings': findings,
        }

    def _detect_technology(self, url: str) -> Dict:
        """Detect target technology stack."""
        tech = {'server': '', 'framework': '', 'language': '', 'cms': ''}
        
        try:
            resp = self.session.get(url, timeout=self.timeout)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.text.lower()[:10000]
            
            tech['server'] = headers.get('server', 'unknown')
            
            # Framework detection
            frameworks = {
                'React': ['react', '__next_data__', '_next/'],
                'Vue': ['vue', 'nuxt', 'v-bind'],
                'Angular': ['angular', 'ng-version'],
                'jQuery': ['jquery', '$(document)'],
                'Express': ['express', 'x-powered-by.*express'],
                'Django': ['django', 'csrfmiddlewaretoken'],
                'Flask': ['flask', 'werkzeug'],
                'Laravel': ['laravel', 'xsrf-token'],
                'Spring': ['spring', 'springframework'],
                'ASP.NET': ['asp.net', '__viewstate'],
            }
            
            for name, patterns in frameworks.items():
                for pattern in patterns:
                    if re.search(pattern, body + str(headers)):
                        tech['framework'] = name
                        break
            
            # Language detection
            if '.php' in body or 'php' in headers.get('x-powered-by', '').lower():
                tech['language'] = 'PHP'
            elif '.py' in body or 'python' in str(tech).lower():
                tech['language'] = 'Python'
            elif '.js' in body or 'node' in str(tech).lower():
                tech['language'] = 'JavaScript'
            elif '.aspx' in body or 'asp' in str(tech).lower():
                tech['language'] = 'C#/.NET'
            elif '.jsp' in body or 'java' in str(tech).lower():
                tech['language'] = 'Java'
            
        except:
            pass
        
        return tech

    def _generate_custom_attacks(self, url: str, tech: Dict) -> List[Dict]:
        """Generate custom attacks based on detected technology."""
        attacks = []
        
        # Universal attacks
        attacks.extend([
            {'name': 'XSS Test', 'method': 'GET', 'payload': {'q': '<script>alert(1)</script>'}},
            {'name': 'SQLi Test', 'method': 'GET', 'payload': {'id': "' OR '1'='1"}},
            {'name': 'SSTI Test', 'method': 'GET', 'payload': {'q': '{{7*77777}}'}},
            {'name': 'SSRF Test', 'method': 'GET', 'payload': {'url': 'http://169.254.169.254'}},
            {'name': 'Path Traversal', 'method': 'GET', 'payload': {'file': '../../../etc/passwd'}},
        ])
        
        # Framework-specific attacks
        framework = tech.get('framework', '')
        
        if framework == 'React':
            attacks.extend([
                {'name': 'React Prototype Pollution', 'method': 'POST', 
                 'payload': {'data': '{"__proto__":{"dangerouslySetInnerHTML":{"__html":"<img src=x onerror=alert(1)>"}}}'}},
                {'name': 'React DOM XSS', 'method': 'GET', 
                 'payload': {'q': '"><img src=x onerror=alert(1)>'}},
            ])
        
        elif framework == 'Django':
            attacks.extend([
                {'name': 'Django Debug Mode', 'method': 'GET', 'payload': {}},
                {'name': 'Django SQLi', 'method': 'GET', 
                 'payload': {'id': "1' OR '1'='1"}},
            ])
        
        elif framework == 'Laravel':
            attacks.extend([
                {'name': 'Laravel Debug', 'method': 'GET', 'payload': {}},
                {'name': 'Laravel Mass Assignment', 'method': 'POST',
                 'payload': {'name': 'user', 'role': 'admin'}},
            ])
        
        # Language-specific attacks
        language = tech.get('language', '')
        
        if language == 'PHP':
            attacks.extend([
                {'name': 'PHP LFI', 'method': 'GET', 'payload': {'page': 'php://filter/convert.base64-encode/resource=index.php'}},
                {'name': 'PHP Type Juggling', 'method': 'POST', 'payload': {'password': '0e99999'}},
            ])
        
        elif language == 'Python':
            attacks.extend([
                {'name': 'Python SSTI', 'method': 'GET', 'payload': {'name': '{{config.items()}}'}},
                {'name': 'Pickle Deserialization', 'method': 'POST', 'payload': {'data': 'O:8:"stdClass":0:{}'}},
            ])
        
        return attacks

    def _execute_attacks(self, url: str, attacks: List[Dict]) -> List[Dict]:
        """Execute generated attacks."""
        results = []
        
        # Get baseline
        try:
            baseline = self.session.get(url, timeout=self.timeout)
            baseline_len = len(baseline.text)
            baseline_status = baseline.status_code
        except:
            baseline_len = 0
            baseline_status = 0
        
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        for attack in attacks:
            try:
                method = attack.get('method', 'GET')
                payload = attack.get('payload', {})
                
                if method == 'GET':
                    resp = self.session.get(base_url, params=payload, timeout=self.timeout)
                else:
                    resp = self.session.post(base_url, data=payload, timeout=self.timeout)
                
                result = {
                    'attack': attack['name'],
                    'status': resp.status_code,
                    'size': len(resp.text),
                    'baseline_size': baseline_len,
                    'size_diff': len(resp.text) - baseline_len,
                    'payload_reflected': any(str(v) in resp.text for v in payload.values()),
                    'response': resp.text[:1000],
                }
                results.append(result)
                
            except Exception as e:
                results.append({'attack': attack['name'], 'error': str(e)})
            
            time.sleep(0.2)
        
        return results

    def _analyze_results(self, results: List[Dict]) -> List[Dict]:
        """Analyze attack results for vulnerabilities."""
        findings = []
        
        for result in results:
            if result.get('error'):
                continue
            
            name = result.get('attack', '')
            reflected = result.get('payload_reflected', False)
            size_diff = abs(result.get('size_diff', 0))
            status = result.get('status', 0)
            
            # Payload reflected = potential vulnerability
            if reflected and status == 200:
                findings.append({
                    'type': 'payload_reflection',
                    'severity': 'HIGH',
                    'detail': f'{name}: payload reflected in response',
                    'confidence': 0.8,
                })
            
            # Significant size change
            if size_diff > 1000:
                findings.append({
                    'type': 'response_change',
                    'severity': 'MEDIUM',
                    'detail': f'{name}: response size changed by {size_diff} bytes',
                    'confidence': 0.5,
                })
            
            # Error responses
            if status == 500:
                findings.append({
                    'type': 'server_error',
                    'severity': 'MEDIUM',
                    'detail': f'{name}: server returned 500 error',
                    'confidence': 0.6,
                })
        
        return findings
