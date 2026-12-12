import re
from typing import Dict, List, Any


class JSAnalyzer:
    """JavaScript Runtime Analysis — analyzes JS code for security issues.
    
    Detects:
    - DOM manipulation patterns → DOM XSS vectors
    - API call patterns → hidden endpoints
    - Cookie handling → session fixation vectors
    - Event listener patterns → clickjacking vectors
    - Dangerous functions → code execution
    """

    def analyze(self, body: str) -> List[Dict]:
        """Analyze all JavaScript in the page."""
        findings = []
        
        # Extract scripts
        scripts = re.findall(r'<script[^>]*>(.*?)</script>', body, re.DOTALL | re.I)
        
        for i, script in enumerate(scripts):
            if len(script.strip()) < 10:
                continue
            
            findings.extend(self._analyze_sinks(script, i))
            findings.extend(self._analyze_sources(script, i))
            findings.extend(self._analyze_api_calls(script, i))
            findings.extend(self._analyze_cookies(script, i))
            findings.extend(self._analyze_events(script, i))
            findings.extend(self._analyze_secrets(script, i))
        
        return findings

    def _analyze_sinks(self, script: str, idx: int) -> List[Dict]:
        """Detect dangerous sinks (where user data is written)."""
        findings = []
        sinks = [
            (r'\.innerHTML\s*=', 'innerHTML sink', 'HIGH'),
            (r'\.outerHTML\s*=', 'outerHTML sink', 'HIGH'),
            (r'document\.write\s*\(', 'document.write sink', 'HIGH'),
            (r'eval\s*\(', 'eval() — code execution', 'CRITICAL'),
            (r'Function\s*\(', 'Function constructor — code execution', 'HIGH'),
            (r'\.html\s*\(', 'jQuery .html() sink', 'MEDIUM'),
            (r'insertAdjacentHTML', 'insertAdjacentHTML sink', 'HIGH'),
            (r'dangerouslySetInnerHTML', 'React dangerouslySetInnerHTML', 'HIGH'),
            (r'v-html', 'Vue v-html directive', 'HIGH'),
            (r'\.append\s*\(.*?["\']<', 'jQuery append with HTML', 'MEDIUM'),
        ]
        
        for pattern, desc, severity in sinks:
            matches = re.findall(pattern, script, re.I)
            if matches:
                findings.append({
                    'type': 'js_sink',
                    'severity': severity,
                    'detail': f'Script #{idx+1}: {desc} ({len(matches)} occurrences)',
                    'confidence': 0.8,
                })
        
        return findings

    def _analyze_sources(self, script: str, idx: int) -> List[Dict]:
        """Detect dangerous sources (where user data comes from)."""
        findings = []
        sources = [
            (r'document\.location', 'document.location'),
            (r'window\.location', 'window.location'),
            (r'document\.referrer', 'document.referrer'),
            (r'document\.URL', 'document.URL'),
            (r'location\.hash', 'location.hash'),
            (r'location\.search', 'location.search'),
            (r'postMessage', 'postMessage'),
            (r'localStorage\.getItem', 'localStorage'),
            (r'sessionStorage\.getItem', 'sessionStorage'),
            (r'URLSearchParams', 'URLSearchParams'),
            (r'document\.cookie', 'document.cookie'),
        ]
        
        for pattern, desc in sources:
            if re.search(pattern, script, re.I):
                findings.append({
                    'type': 'js_source',
                    'severity': 'INFO',
                    'detail': f'Script #{idx+1}: User-controlled source: {desc}',
                    'confidence': 0.6,
                })
        
        return findings

    def _analyze_api_calls(self, script: str, idx: int) -> List[Dict]:
        """Detect API calls and endpoints."""
        findings = []
        
        # fetch/axios/ajax calls
        api_patterns = [
            (r'fetch\s*\(\s*["\']([^"\']+)["\']', 'fetch API'),
            (r'axios\.\w+\s*\(\s*["\']([^"\']+)["\']', 'axios'),
            (r'\$\.ajax\s*\(\s*\{[^}]*url\s*:\s*["\']([^"\']+)["\']', 'jQuery AJAX'),
            (r'\$\.get\s*\(\s*["\']([^"\']+)["\']', 'jQuery GET'),
            (r'\$\.post\s*\(\s*["\']([^"\']+)["\']', 'jQuery POST'),
            (r'XMLHttpRequest', 'XHR'),
        ]
        
        for pattern, method in api_patterns:
            matches = re.findall(pattern, script, re.I)
            for match in matches:
                if isinstance(match, str) and len(match) > 3:
                    findings.append({
                        'type': 'api_endpoint',
                        'severity': 'INFO',
                        'detail': f'Script #{idx+1}: API call via {method}: {match[:80]}',
                        'confidence': 0.7,
                        'endpoint': match,
                    })
        
        return findings

    def _analyze_cookies(self, script: str, idx: int) -> List[Dict]:
        """Detect cookie manipulation patterns."""
        findings = []
        
        # Setting cookies
        cookie_set = re.findall(r'document\.cookie\s*=\s*["\']([^"\']+)', script, re.I)
        for cookie in cookie_set:
            issues = []
            if 'secure' not in cookie.lower():
                issues.append('missing Secure')
            if 'httponly' not in cookie.lower():
                issues.append('missing HttpOnly')
            if 'samesite' not in cookie.lower():
                issues.append('missing SameSite')
            if issues:
                findings.append({
                    'type': 'insecure_cookie',
                    'severity': 'MEDIUM',
                    'detail': f'Script #{idx+1}: Cookie set with: {", ".join(issues)}',
                    'confidence': 0.8,
                })
        
        # Reading cookies for auth
        if re.search(r'document\.cookie.*?(?:admin|role|auth|token|session)', script, re.I):
            findings.append({
                'type': 'cookie_auth',
                'severity': 'HIGH',
                'detail': f'Script #{idx+1}: Cookie used for authentication decisions',
                'confidence': 0.8,
            })
        
        return findings

    def _analyze_events(self, script: str, idx: int) -> List[Dict]:
        """Detect dangerous event patterns."""
        findings = []
        
        # postMessage without origin check
        if 'postMessage' in script and 'origin' not in script.lower():
            findings.append({
                'type': 'postmessage_no_origin',
                'severity': 'HIGH',
                'detail': f'Script #{idx+1}: postMessage without origin validation',
                'confidence': 0.7,
            })
        
        # Dynamic script loading
        if re.search(r'createElement\s*\(\s*["\']script["\']', script, re.I):
            findings.append({
                'type': 'dynamic_script',
                'severity': 'MEDIUM',
                'detail': f'Script #{idx+1}: Dynamic script element creation',
                'confidence': 0.6,
            })
        
        return findings

    def _analyze_secrets(self, script: str, idx: int) -> List[Dict]:
        """Detect hardcoded secrets."""
        findings = []
        
        secret_patterns = [
            (r'["\'](?:api[_-]?key|apikey)\s*[:=]\s*["\'][^"\']{10,}["\']', 'API key'),
            (r'["\'](?:secret|password|passwd)\s*[:=]\s*["\'][^"\']{5,}["\']', 'Password/secret'),
            (r'(?:AWS|aws)[_]?(?:ACCESS|access)[_]?(?:KEY|key)\s*[:=]\s*["\'][^"\']+["\']', 'AWS key'),
            (r'sk-[a-zA-Z0-9]{20,}', 'OpenAI API key'),
            (r'ghp_[a-zA-Z0-9]{36}', 'GitHub token'),
            (r'AIza[a-zA-Z0-9_-]{35}', 'Google API key'),
        ]
        
        for pattern, desc in secret_patterns:
            if re.search(pattern, script, re.I):
                findings.append({
                    'type': 'hardcoded_secret',
                    'severity': 'CRITICAL',
                    'detail': f'Script #{idx+1}: {desc} found in client-side code',
                    'confidence': 0.9,
                })
        
        return findings