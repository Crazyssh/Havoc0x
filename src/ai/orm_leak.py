import re
import time
import requests
from typing import Dict, List, Any
from urllib.parse import urlparse


class ORMLEakDetector:
    """ORM Leaking — extract data through ORM query side channels.
    
    Source: Top 10 Web Hacking Techniques 2025 (#2 — Alex Brown, Ettam)
    
    How it works:
    1. Find search/filter endpoints
    2. Inject timing-based payloads that affect ORM queries
    3. Use boolean and timing side channels to extract data
    4. Essentially "SQL injection" but through the ORM layer
    
    This is the "new SQL injection" for modern apps that use ORMs.
    """

    def __init__(self, timeout=15):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

    def detect_orm_endpoints(self, url: str, body: str) -> List[Dict]:
        """Detect endpoints that likely use ORM queries."""
        findings = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        # Search/filter endpoints
        search_patterns = [
            r'/search\?.*=',
            r'/api/\w+\?.*=',
            r'/filter\?.*=',
            r'/users\?.*=',
            r'/products\?.*=',
            r'/orders\?.*=',
            r'\?q=',
            '\?search=',
            '\?filter=',
            '\?name=',
            '\?email=',
        ]
        
        for pattern in search_patterns:
            matches = re.findall(pattern, body, re.I)
            if matches:
                findings.append({
                    'type': 'orm_endpoint',
                    'severity': 'MEDIUM',
                    'detail': f'ORM query endpoint detected: {pattern}',
                    'confidence': 0.6,
                })
        
        # Framework indicators (ORM = Object-Relational Mapping)
        orm_indicators = {
            'Django ORM': ['django', 'csrfmiddlewaretoken'],
            'SQLAlchemy': ['sqlalchemy', 'flask-sqlalchemy'],
            'Sequelize': ['sequelize', 'node_modules/sequelize'],
            'Prisma': ['prisma', '@prisma/client'],
            'TypeORM': ['typeorm', '@Entity'],
            'ActiveRecord': ['activerecord', 'rails'],
            'Eloquent': ['eloquent', 'laravel'],
            'Hibernate': ['hibernate', '@Entity'],
        }
        
        body_lower = body.lower()[:10000]
        for orm_name, indicators in orm_indicators.items():
            if any(ind in body_lower for ind in indicators):
                findings.append({
                    'type': 'orm_detected',
                    'severity': 'MEDIUM',
                    'detail': f'{orm_name} detected — test for ORM leak vulnerabilities',
                    'confidence': 0.7,
                })
        
        return findings

    def test_orm_timing_leak(self, url: str, param: str) -> List[Dict]:
        """Test for timing-based ORM data leak."""
        findings = []
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        # Get baseline timing
        try:
            baseline_times = []
            for _ in range(3):
                start = time.time()
                self.session.get(url, timeout=self.timeout)
                baseline_times.append(time.time() - start)
            avg_baseline = sum(baseline_times) / len(baseline_times)
        except:
            return findings
        
        # Timing payloads that cause ORM to do more work
        timing_payloads = [
            ('a' * 1000, 'Long string'),
            ("' OR '1'='1", 'SQL-like injection'),
            ('*', 'Wildcard'),
            ('%', 'SQL wildcard'),
            ('.*', 'Regex wildcard'),
            ('a|b|c|d|e|f|g|h|i|j', 'Regex alternation'),
            ('.*.*.*.*.*', 'Nested regex'),
        ]
        
        for payload, desc in timing_payloads:
            try:
                test_url = f"{base_url}?{param}={payload}"
                start = time.time()
                resp = self.session.get(test_url, timeout=self.timeout)
                elapsed = time.time() - start
                
                # If significantly slower, might be vulnerable
                if elapsed > avg_baseline * 3 and elapsed > 2:
                    findings.append({
                        'type': 'orm_timing_leak',
                        'severity': 'HIGH',
                        'detail': f'Timing anomaly with {desc}: {elapsed:.2f}s (baseline: {avg_baseline:.2f}s)',
                        'confidence': 0.7,
                        'url': test_url,
                        'payload': payload,
                    })
            except:
                pass
            time.sleep(0.2)
        
        return findings

    def test_orm_error_leak(self, url: str, param: str) -> List[Dict]:
        """Test for error-based ORM data leak."""
        findings = []
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        # Get baseline
        try:
            baseline = self.session.get(url, timeout=self.timeout)
            baseline_body = baseline.text
        except:
            return findings
        
        # Error payloads
        error_payloads = [
            ("'", "Single quote"),
            ('"', "Double quote"),
            ('\\', "Backslash"),
            ('%', "Percent"),
            ('{{', "Template open"),
            ('}}', "Template close"),
            ('${', "EL open"),
            ('<%', "JSP open"),
            ('__', "Dunder"),
            ("admin'--", "SQL comment"),
        ]
        
        error_indicators = [
            'traceback', 'stack trace', 'exception', 'error in',
            'syntax error', 'unexpected', 'invalid', 'malformed',
            'internal server error', '500', 'unhandled',
            'orm', 'query', 'database', 'sql',
        ]
        
        for payload, desc in error_payloads:
            try:
                test_url = f"{base_url}?{param}={payload}"
                resp = self.session.get(test_url, timeout=self.timeout)
                
                # Check for new error messages
                for indicator in error_indicators:
                    if indicator in resp.text.lower() and indicator not in baseline_body.lower():
                        findings.append({
                            'type': 'orm_error_leak',
                            'severity': 'HIGH',
                            'detail': f'ORM error with {desc}: {indicator} appeared',
                            'confidence': 0.8,
                            'url': test_url,
                            'payload': payload,
                        })
                        break
            except:
                pass
            time.sleep(0.1)
        
        return findings

    def test_orm_boolean_leak(self, url: str, param: str) -> List[Dict]:
        """Test for boolean-based ORM data leak."""
        findings = []
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        # Get baseline
        try:
            baseline = self.session.get(url, timeout=self.timeout)
            baseline_len = len(baseline.text)
        except:
            return findings
        
        # Boolean payloads
        true_payloads = ['admin', 'user', 'test']
        false_payloads = ['nonexistent_xyz_12345', 'zzzzzzzzzz', 'xxxxxxxxxx']
        
        true_sizes = []
        false_sizes = []
        
        for payload in true_payloads:
            try:
                test_url = f"{base_url}?{param}={payload}"
                resp = self.session.get(test_url, timeout=self.timeout)
                true_sizes.append(len(resp.text))
            except:
                pass
            time.sleep(0.1)
        
        for payload in false_payloads:
            try:
                test_url = f"{base_url}?{param}={payload}"
                resp = self.session.get(test_url, timeout=self.timeout)
                false_sizes.append(len(resp.text))
            except:
                pass
            time.sleep(0.1)
        
        if true_sizes and false_sizes:
            avg_true = sum(true_sizes) / len(true_sizes)
            avg_false = sum(false_sizes) / len(false_sizes)
            
            if abs(avg_true - avg_false) > 100:
                findings.append({
                    'type': 'orm_boolean_leak',
                    'severity': 'HIGH',
                    'detail': f'Boolean-based ORM leak: true responses differ from false ({avg_true:.0f} vs {avg_false:.0f} bytes)',
                    'confidence': 0.7,
                })
        
        return findings

    def full_scan(self, url: str) -> Dict:
        """Run all ORM leak tests."""
        print(f"  [ORM LEAK] Testing {url}...")
        
        all_findings = []
        
        try:
            resp = self.session.get(url, timeout=self.timeout)
            body = resp.text
        except:
            return {'url': url, 'findings': []}
        
        # Detect ORM endpoints
        all_findings.extend(self.detect_orm_endpoints(url, body))
        
        # Extract parameters
        params = list(set(re.findall(r'[?&](\w+)=', url + body[:5000])))
        
        # Test each parameter
        for param in params[:5]:
            all_findings.extend(self.test_orm_timing_leak(url, param))
            all_findings.extend(self.test_orm_error_leak(url, param))
            all_findings.extend(self.test_orm_boolean_leak(url, param))
        
        return {
            'url': url,
            'findings': all_findings,
            'total': len(all_findings),
        }
