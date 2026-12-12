import re
import requests
import time
import json
from typing import Dict, List, Any
from urllib.parse import urlparse, urljoin
from collections import defaultdict


class WebWeaknessScanner:
    """Web Weakness Scanner — finds ALL weaknesses that create attack surface.
    
    Not just vulnerabilities — also finds:
    - Information leaks
    - Misconfigurations
    - Missing protections
    - Technology fingerprinting
    - Hidden endpoints
    - Business logic weaknesses
    - API design flaws
    """

    def __init__(self, timeout=15):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

    def full_weakness_scan(self, url: str) -> Dict:
        """Find ALL weaknesses on a target."""
        print(f"\n  [WEAKNESS SCAN] {url}")
        
        findings = []
        
        # Get page
        try:
            resp = self.session.get(url, timeout=self.timeout)
            headers = dict(resp.headers)
            body = resp.text
        except Exception as e:
            return {'url': url, 'error': str(e), 'findings': []}
        
        # 1. Header weaknesses
        print(f"    Checking headers...")
        findings.extend(self._check_header_weaknesses(headers))
        
        # 2. Cookie weaknesses
        print(f"    Checking cookies...")
        findings.extend(self._check_cookie_weaknesses(headers))
        
        # 3. JavaScript weaknesses
        print(f"    Checking JavaScript...")
        findings.extend(self._check_js_weaknesses(body))
        
        # 4. Form weaknesses
        print(f"    Checking forms...")
        findings.extend(self._check_form_weaknesses(body))
        
        # 5. API weaknesses
        print(f"    Checking API...")
        findings.extend(self._check_api_weaknesses(url, body))
        
        # 6. Information leaks
        print(f"    Checking info leaks...")
        findings.extend(self._check_info_leaks(body, headers))
        
        # 7. Technology weaknesses
        print(f"    Checking technology...")
        findings.extend(self._check_tech_weaknesses(body, headers))
        
        # 8. Business logic weaknesses
        print(f"    Checking business logic...")
        findings.extend(self._check_logic_weaknesses(body))
        
        # 9. SEO/Information gathering weaknesses
        print(f"    Checking SEO...")
        findings.extend(self._check_seo_weaknesses(url))
        
        # 10. Missing security features
        print(f"    Checking missing features...")
        findings.extend(self._check_missing_features(headers, body))
        
        return {
            'url': url,
            'findings': findings,
            'total': len(findings),
            'critical': sum(1 for f in findings if f.get('severity') == 'CRITICAL'),
            'high': sum(1 for f in findings if f.get('severity') == 'HIGH'),
            'medium': sum(1 for f in findings if f.get('severity') == 'MEDIUM'),
        }

    def _check_header_weaknesses(self, headers: Dict) -> List[Dict]:
        """Check for header-related weaknesses."""
        findings = []
        h = {k.lower(): v for k, v in headers.items()}
        
        # Missing security headers
        security_headers = {
            'content-security-policy': ('CRITICAL', 'No CSP — XSS attacks unrestricted'),
            'x-frame-options': ('HIGH', 'No X-Frame-Options — clickjacking possible'),
            'strict-transport-security': ('HIGH', 'No HSTS — MITM/downgrade attacks possible'),
            'x-content-type-options': ('MEDIUM', 'No X-Content-Type-Options — MIME sniffing attacks'),
            'referrer-policy': ('MEDIUM', 'No Referrer-Policy — URL leakage via Referer header'),
            'permissions-policy': ('LOW', 'No Permissions-Policy — browser features unrestricted'),
        }
        
        for header, (severity, desc) in security_headers.items():
            if header not in h:
                findings.append({
                    'type': 'missing_header',
                    'severity': severity,
                    'detail': desc,
                    'header': header,
                })
        
        # Information disclosure headers
        if 'server' in h:
            findings.append({
                'type': 'info_disclosure',
                'severity': 'LOW',
                'detail': f'Server header disclosed: {h["server"]}',
            })
        
        if 'x-powered-by' in h:
            findings.append({
                'type': 'info_disclosure',
                'severity': 'LOW',
                'detail': f'Technology disclosed: {h["x-powered-by"]}',
            })
        
        return findings

    def _check_cookie_weaknesses(self, headers: Dict) -> List[Dict]:
        """Check for cookie-related weaknesses."""
        findings = []
        h = {k.lower(): v for k, v in headers.items()}
        cookie = h.get('set-cookie', '')
        
        if cookie:
            if 'httponly' not in cookie.lower():
                findings.append({
                    'type': 'cookie_weakness',
                    'severity': 'HIGH',
                    'detail': 'Cookie without HttpOnly — accessible to XSS',
                })
            if 'secure' not in cookie.lower():
                findings.append({
                    'type': 'cookie_weakness',
                    'severity': 'HIGH',
                    'detail': 'Cookie without Secure flag — sent over HTTP',
                })
            if 'samesite' not in cookie.lower():
                findings.append({
                    'type': 'cookie_weakness',
                    'severity': 'MEDIUM',
                    'detail': 'Cookie without SameSite — CSRF risk',
                })
        
        return findings

    def _check_js_weaknesses(self, body: str) -> List[Dict]:
        """Check for JavaScript-related weaknesses."""
        findings = []
        
        # Dangerous functions
        js_dangers = [
            (r'eval\s*\(', 'CRITICAL', 'eval() used — arbitrary code execution'),
            (r'innerHTML\s*=', 'HIGH', 'innerHTML used — XSS if user-controlled'),
            (r'document\.write\s*\(', 'HIGH', 'document.write used — XSS risk'),
            (r'Function\s*\(', 'HIGH', 'Function constructor — code execution'),
            (r'dangerouslySetInnerHTML', 'HIGH', 'React dangerouslySetInnerHTML — XSS risk'),
            (r'v-html', 'MEDIUM', 'Vue v-html directive — XSS risk'),
        ]
        
        for pattern, severity, desc in js_dangers:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'js_weakness',
                    'severity': severity,
                    'detail': desc,
                })
        
        # Hardcoded secrets
        secrets = [
            (r'["\']api[_-]?key["\'][:\s]*["\'][^"\']{10,}["\']', 'CRITICAL', 'API key in source code'),
            (r'["\']secret["\'][:\s]*["\'][^"\']{10,}["\']', 'CRITICAL', 'Secret in source code'),
            (r'["\']password["\'][:\s]*["\'][^"\']{5,}["\']', 'HIGH', 'Password in source code'),
        ]
        
        for pattern, severity, desc in secrets:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'secret_leak',
                    'severity': severity,
                    'detail': desc,
                })
        
        return findings

    def _check_form_weaknesses(self, body: str) -> List[Dict]:
        """Check for form-related weaknesses."""
        findings = []
        
        forms = re.findall(r'<form[^>]*>(.*?)</form>', body, re.DOTALL | re.I)
        for i, form in enumerate(forms):
            # Missing CSRF
            if not re.search(r'csrf|_token|authenticity', form, re.I):
                if 'method="post"' in form.lower() or "method='post'" in form.lower():
                    findings.append({
                        'type': 'form_weakness',
                        'severity': 'HIGH',
                        'detail': f'Form #{i+1}: POST form without CSRF token',
                    })
            
            # Password without autocomplete off
            if 'type="password"' in form.lower():
                if 'autocomplete="off"' not in form.lower():
                    findings.append({
                        'type': 'form_weakness',
                        'severity': 'LOW',
                        'detail': f'Form #{i+1}: Password field without autocomplete=off',
                    })
            
            # File upload without restrictions
            if 'type="file"' in form.lower():
                if 'accept=' not in form.lower():
                    findings.append({
                        'type': 'form_weakness',
                        'severity': 'MEDIUM',
                        'detail': f'Form #{i+1}: File upload without type restriction',
                    })
        
        return findings

    def _check_api_weaknesses(self, url: str, body: str) -> List[Dict]:
        """Check for API-related weaknesses."""
        findings = []
        
        # GraphQL
        if 'graphql' in body.lower() or '__schema' in body.lower():
            findings.append({
                'type': 'api_weakness',
                'severity': 'HIGH',
                'detail': 'GraphQL endpoint detected — test introspection, batching, nested queries',
            })
        
        # REST API with numeric IDs
        if re.search(r'/api/\w+/\d+', body):
            findings.append({
                'type': 'api_weakness',
                'severity': 'HIGH',
                'detail': 'API with numeric IDs — test for IDOR',
            })
        
        return findings

    def _check_info_leaks(self, body: str, headers: Dict) -> List[Dict]:
        """Check for information leaks."""
        findings = []
        
        # Stack traces
        if re.search(r'traceback|stack trace|exception|unhandled', body, re.I):
            findings.append({
                'type': 'info_leak',
                'severity': 'MEDIUM',
                'detail': 'Stack trace or error message in response',
            })
        
        # Email addresses
        emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', body)
        if emails:
            findings.append({
                'type': 'info_leak',
                'severity': 'LOW',
                'detail': f'{len(emails)} email addresses exposed',
            })
        
        # Internal IPs
        ips = re.findall(r'(?:192\.168|10\.|172\.(?:1[6-9]|2[0-9]|3[01]))\.\d+\.\d+', body)
        if ips:
            findings.append({
                'type': 'info_leak',
                'severity': 'MEDIUM',
                'detail': f'Internal IPs exposed: {list(set(ips))[:3]}',
            })
        
        return findings

    def _check_tech_weaknesses(self, body: str, headers: Dict) -> List[Dict]:
        """Check for technology-specific weaknesses."""
        findings = []
        body_lower = body.lower()[:5000]
        
        # WordPress
        if 'wp-content' in body_lower or 'wp-includes' in body_lower:
            findings.append({
                'type': 'tech_weakness',
                'severity': 'MEDIUM',
                'detail': 'WordPress detected — test xmlrpc.php, user enumeration, plugin vulns',
            })
        
        # Debug mode
        if 'debug' in body_lower and ('true' in body_lower or 'on' in body_lower):
            findings.append({
                'type': 'tech_weakness',
                'severity': 'HIGH',
                'detail': 'Debug mode appears enabled',
            })
        
        return findings

    def _check_logic_weaknesses(self, body: str) -> List[Dict]:
        """Check for business logic weaknesses."""
        findings = []
        
        # Price/amount in client-side
        if re.search(r'(?:price|amount|total|cost)\s*[:=]\s*\d+', body, re.I):
            findings.append({
                'type': 'logic_weakness',
                'severity': 'HIGH',
                'detail': 'Financial values in client-side code — test manipulation',
            })
        
        # Quantity without validation
        if re.search(r'(?:name|id)=["\']*(?:quantity|qty)["\']*', body, re.I):
            if not re.search(r'min\s*=\s*["\']*\d+', body, re.I):
                findings.append({
                    'type': 'logic_weakness',
                    'severity': 'MEDIUM',
                    'detail': 'Quantity field without minimum validation — test negative values',
                })
        
        return findings

    def _check_seo_weaknesses(self, url: str) -> List[Dict]:
        """Check for SEO-related information leaks."""
        findings = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        # robots.txt
        try:
            resp = self.session.get(urljoin(base, '/robots.txt'), timeout=self.timeout)
            if resp.status_code == 200:
                disallow = re.findall(r'Disallow:\s*(.*)', resp.text)
                if disallow:
                    findings.append({
                        'type': 'seo_leak',
                        'severity': 'LOW',
                        'detail': f'robots.txt reveals {len(disallow)} hidden paths',
                    })
        except:
            pass
        
        return findings

    def _check_missing_features(self, headers: Dict, body: str) -> List[Dict]:
        """Check for missing security features."""
        findings = []
        h = {k.lower(): v for k, v in headers.items()}
        
        # No CORS restriction
        acao = h.get('access-control-allow-origin', '')
        if acao == '*':
            findings.append({
                'type': 'missing_feature',
                'severity': 'HIGH',
                'detail': 'CORS wildcard (*) — any origin can read responses',
            })
        
        # No rate limiting indication
        if 'x-ratelimit' not in str(h).lower() and 'retry-after' not in str(h).lower():
            findings.append({
                'type': 'missing_feature',
                'severity': 'MEDIUM',
                'detail': 'No rate limiting headers detected',
            })
        
        return findings
