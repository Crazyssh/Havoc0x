import requests
import time
import random
import json
import re
import threading
from typing import Dict, List, Any
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed


class ChaosEngine:
    """Chaos Engineering Security Engine — intentionally breaks things to find bugs.
    
    Like Netflix Chaos Monkey but for security:
    1. Send malformed requests
    2. Inject garbage data
    3. Break protocol assumptions
    4. Overwhelm with concurrent requests
    5. Test edge cases nobody thinks about
    """

    def __init__(self, timeout=15, max_workers=20):
        self.timeout = timeout
        self.max_workers = max_workers
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0'
        self.findings = []

    def chaos_scan(self, url: str) -> Dict:
        """Full chaos scan — break everything possible."""
        print(f"\n  [CHAOS] Unleashing chaos on {url}...")
        
        start = time.time()
        self.findings = []
        
        # Chaos 1: Malformed requests
        print(f"  [1] Malformed requests...")
        self._malformed_requests(url)
        
        # Chaos 2: Garbage data injection
        print(f"  [2] Garbage data injection...")
        self._garbage_injection(url)
        
        # Chaos 3: Protocol breaking
        print(f"  [3] Protocol breaking...")
        self._protocol_breaking(url)
        
        # Chaos 4: Edge cases
        print(f"  [4] Edge case testing...")
        self._edge_cases(url)
        
        # Chaos 5: Concurrent chaos
        print(f"  [5] Concurrent chaos...")
        self._concurrent_chaos(url)
        
        # Chaos 6: Header chaos
        print(f"  [6] Header chaos...")
        self._header_chaos(url)
        
        elapsed = time.time() - start
        
        print(f"\n  CHAOS COMPLETE")
        print(f"    Findings: {len(self.findings)}")
        print(f"    Time: {elapsed:.0f}s")
        
        return {
            'url': url,
            'findings': self.findings,
            'total': len(self.findings),
            'time': elapsed,
        }

    def _malformed_requests(self, url: str):
        """Send malformed requests to trigger errors."""
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        malformed = [
            ('GET', '/%00', 'Null byte in path'),
            ('GET', '/%0d%0a', 'CRLF in path'),
            ('GET', '/././././././', 'Path normalization'),
            ('GET', '/admin;jsessionid=fake', 'Path parameter injection'),
            ('GET', '/?q=' + 'A' * 10000, 'Oversized parameter'),
            ('GET', '/?q=' + '%00' * 100, 'Null byte flood'),
            ('POST', '/api/data', '{"json": "incomplete'),
            ('GET', '/?a=1&a=2&a=3&a=4&a=5', 'Parameter pollution'),
        ]
        
        for method, path, desc in malformed:
            try:
                url_test = urljoin(base, path)
                if method == 'GET':
                    resp = self.session.get(url_test, timeout=self.timeout, allow_redirects=False)
                else:
                    resp = self.session.post(url_test, data='test', timeout=self.timeout, allow_redirects=False)
                
                if resp.status_code == 500:
                    self.findings.append({
                        'type': 'malformed_crash',
                        'severity': 'HIGH',
                        'detail': f'Server error with {desc}: {resp.status_code}',
                        'confidence': 0.7,
                    })
                    print(f"    [!] {desc}: {resp.status_code}")
            except:
                pass
            time.sleep(0.1)

    def _garbage_injection(self, url: str):
        """Inject garbage data to trigger unexpected behavior."""
        garbage = [
            ('<script>alert(String.fromCharCode(88,83,83))</script>', 'Encoded XSS'),
            ("'; EXEC xp_cmdshell('whoami');--", 'MS-SQL command'),
            ('${7*77777}', 'SSTI marker'),
            ('{{constructor.constructor("return this")()}}', 'Prototype chain'),
            ('%uff0e%uff0e%uff0f', 'Unicode path traversal'),
            ('\\u003cscript\\u003e', 'Unicode script tag'),
            ('data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==', 'Data URI XSS'),
        ]
        
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        for payload, desc in garbage:
            try:
                resp = self.session.get(f"{base_url}?q={payload}", timeout=self.timeout)
                if payload in resp.text:
                    self.findings.append({
                        'type': 'garbage_reflection',
                        'severity': 'HIGH',
                        'detail': f'{desc} reflected in response',
                        'confidence': 0.7,
                    })
                    print(f"    [!] {desc} reflected!")
            except:
                pass
            time.sleep(0.1)

    def _protocol_breaking(self, url: str):
        """Break HTTP protocol assumptions."""
        try:
            # Test with different methods
            for method in ['OPTIONS', 'TRACE', 'TRACK', 'DEBUG']:
                resp = self.session.request(method, url, timeout=self.timeout, allow_redirects=False)
                if resp.status_code == 200:
                    self.findings.append({
                        'type': 'protocol_break',
                        'severity': 'MEDIUM',
                        'detail': f'{method} method allowed',
                        'confidence': 0.6,
                    })
                    print(f"    [!] {method} allowed: {resp.status_code}")
        except:
            pass

    def _edge_cases(self, url: str):
        """Test edge cases nobody thinks about."""
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        edge_cases = [
            ('/../admin', 'Path traversal via double dot'),
            ('/admin/.', 'Trailing dot'),
            ('/ADMIN', 'Case sensitivity'),
            ('/admin?', 'Empty query'),
            ('/admin#', 'Fragment only'),
            ('/admin;param=value', 'Semicolon parameter'),
            ('/admin%20', 'Trailing space'),
            ('/admin%09', 'Tab character'),
        ]
        
        for path, desc in edge_cases:
            try:
                target = urljoin(base, path)
                resp = self.session.get(target, timeout=self.timeout, allow_redirects=False)
                if resp.status_code == 200 and 'login' not in resp.text.lower():
                    self.findings.append({
                        'type': 'edge_case',
                        'severity': 'MEDIUM',
                        'detail': f'{desc}: accessible at {path}',
                        'confidence': 0.5,
                    })
                    print(f"    [!] {desc}: {resp.status_code}")
            except:
                pass
            time.sleep(0.1)

    def _concurrent_chaos(self, url: str):
        """Send concurrent requests to find race conditions."""
        results = []
        
        def send_request(i):
            try:
                resp = self.session.get(url, timeout=self.timeout)
                return (i, resp.status_code, len(resp.text))
            except:
                return (i, 0, 0)
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(send_request, i) for i in range(50)]
            for future in as_completed(futures):
                results.append(future.result())
        
        # Analyze for inconsistencies
        statuses = set(r[1] for r in results)
        if len(statuses) > 1:
            self.findings.append({
                'type': 'race_condition',
                'severity': 'HIGH',
                'detail': f'Inconsistent responses under load: {statuses}',
                'confidence': 0.6,
            })
            print(f"    [!] Inconsistent responses: {statuses}")

    def _header_chaos(self, url: str):
        """Send chaotic headers."""
        chaotic_headers = [
            {'X-Forwarded-For': '0.0.0.0'},
            {'X-Forwarded-Host': 'localhost'},
            {'X-Original-URL': '/admin'},
            {'X-Rewrite-URL': '/admin'},
            {'X-Custom-IP-Authorization': '127.0.0.1'},
            {'X-Real-IP': '127.0.0.1'},
            {'CF-Connecting-IP': '127.0.0.1'},
            {'True-Client-IP': '127.0.0.1'},
        ]
        
        try:
            baseline = self.session.get(url, timeout=self.timeout)
            baseline_status = baseline.status_code
        except:
            return
        
        for headers in chaotic_headers:
            try:
                resp = self.session.get(url, headers=headers, timeout=self.timeout, allow_redirects=False)
                if resp.status_code != baseline_status:
                    self.findings.append({
                        'type': 'header_chaos',
                        'severity': 'HIGH',
                        'detail': f'Header {list(headers.keys())[0]} changes response: {baseline_status}->{resp.status_code}',
                        'confidence': 0.7,
                    })
                    print(f"    [!] {list(headers.keys())[0]}: {baseline_status}->{resp.status_code}")
            except:
                pass
            time.sleep(0.1)
