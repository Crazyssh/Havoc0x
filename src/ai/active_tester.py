import requests
import re
import time
from typing import Dict, List, Any
from urllib.parse import urlparse, urljoin


class ActiveTester:
    """Active vulnerability tester — sends real requests to find bugs.
    This is what separates our AI from simple pattern matchers."""

    def __init__(self, timeout=15):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        self.results = []

    def test_cookie_auth_bypass(self, url: str) -> List[Dict]:
        """Test if admin pages are accessible with forged cookies."""
        findings = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        admin_paths = [
            '/admin', '/admin/', '/admin/dashboard', '/admin/login',
            '/dashboard', '/panel', '/manage', '/control',
            '/wp-admin', '/wp-admin/', '/administrator',
            '/user/admin', '/api/admin', '/api/v1/admin',
            '/member', '/member/admin', '/staff',
            '/backend', '/backoffice', '/internal',
        ]

        cookie_payloads = [
            # Single cookie tests (like ditznesia.com bug)
            {'name': 'user_id_1', 'cookies': {'user_id': '1'}},
            {'name': 'uid_1', 'cookies': {'uid': '1'}},
            {'name': 'id_1', 'cookies': {'id': '1'}},
            {'name': 'admin_true', 'cookies': {'admin': 'true'}},
            {'name': 'role_admin', 'cookies': {'role': 'admin'}},
            {'name': 'is_admin', 'cookies': {'is_admin': '1'}},
            {'name': 'authenticated', 'cookies': {'authenticated': 'true'}},
            {'name': 'logged_in', 'cookies': {'logged_in': '1'}},
            {'name': 'auth_1', 'cookies': {'auth': '1'}},
            {'name': 'access_granted', 'cookies': {'access_granted': 'true'}},
            # Combined cookie tests
            {'name': 'user_role', 'cookies': {'user_id': '1', 'role': 'admin'}},
            {'name': 'session_admin', 'cookies': {'PHPSESSID': 'admin_session', 'session_id': '1'}},
            {'name': 'privilege', 'cookies': {'user_role': 'admin', 'access_level': '999'}},
            {'name': 'default_user', 'cookies': {'user_id': '1', 'uid': '1', 'account_id': '1'}},
            {'name': 'expires_future', 'cookies': {'user_id': '1', 'expires_at': '9999999999'}},
        ]

        print(f"  Testing {len(admin_paths)} admin paths with {len(cookie_payloads)} cookie payloads...")

        try:
            baseline = self.session.get(url, timeout=self.timeout, allow_redirects=False)
            baseline_len = len(baseline.text)
            baseline_status = baseline.status_code
        except Exception as e:
            print(f"  Error getting baseline: {e}")
            return findings

        for path in admin_paths:
            target_url = urljoin(base, path)

            try:
                no_cookie_resp = self.session.get(target_url, timeout=self.timeout, allow_redirects=False)
                no_cookie_status = no_cookie_resp.status_code

                if no_cookie_status == 200 and len(no_cookie_resp.text) > 500:
                    if not self._is_login_page(no_cookie_resp.text):
                        findings.append({
                            'type': 'admin_no_auth',
                            'severity': 'CRITICAL',
                            'detail': f'Admin endpoint accessible without authentication: {path}',
                            'confidence': 0.9,
                            'url': target_url,
                            'status': no_cookie_status,
                            'response_size': len(no_cookie_resp.text),
                        })
                        print(f"    [CRITICAL] {path} accessible without auth!")

                if no_cookie_status in [404, 403]:
                    continue

            except Exception:
                continue

            for payload in cookie_payloads:
                try:
                    resp = self.session.get(
                        target_url,
                        cookies=payload['cookies'],
                        timeout=self.timeout,
                        allow_redirects=False
                    )

                    if resp.status_code == 200 and no_cookie_status != 200:
                        if not self._is_login_page(resp.text):
                            findings.append({
                                'type': 'cookie_auth_bypass',
                                'severity': 'CRITICAL',
                                'detail': f'Cookie bypass on {path}: status {no_cookie_status} -> 200 with {payload["name"]} cookies',
                                'confidence': 0.85,
                                'url': target_url,
                                'cookies_used': payload['cookies'],
                                'original_status': no_cookie_status,
                                'bypassed_status': resp.status_code,
                            })
                            print(f"    [CRITICAL] Cookie bypass: {path} with {payload['name']}!")

                    if resp.status_code == 200 and no_cookie_status == 200:
                        len_diff = abs(len(resp.text) - len(no_cookie_resp.text))
                        if len_diff > 500:
                            if not self._is_login_page(resp.text):
                                findings.append({
                                    'type': 'cookie_content_change',
                                    'severity': 'HIGH',
                                    'detail': f'Cookie changes response on {path}: size diff {len_diff} bytes with {payload["name"]}',
                                    'confidence': 0.6,
                                    'url': target_url,
                                    'cookies_used': payload['cookies'],
                                    'size_diff': len_diff,
                                })
                                print(f"    [HIGH] Content change: {path} with {payload['name']} ({len_diff} bytes diff)")

                except Exception:
                    continue

                time.sleep(0.2)

        return findings

    def test_hidden_endpoints(self, url: str, body: str) -> List[Dict]:
        """Test hidden endpoints found in page source."""
        findings = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        endpoints = set()
        for pattern in [
            r'["\']/(api|admin|dashboard|panel|manage|internal|debug|config)[^"\']*["\']',
            r'href\s*=\s*["\']([^"\']+)["\']',
            r'action\s*=\s*["\']([^"\']+)["\']',
            r'(?:fetch|axios|ajax)\s*\(\s*["\']([^"\']+)["\']',
        ]:
            for match in re.findall(pattern, body, re.I):
                if isinstance(match, tuple):
                    match = match[-1]
                if match.startswith('/') or match.startswith(base):
                    endpoints.add(match if match.startswith('/') else urlparse(match).path)

        print(f"  Testing {len(endpoints)} hidden endpoints...")

        for endpoint in endpoints:
            target_url = urljoin(base, endpoint)
            try:
                resp = self.session.get(target_url, timeout=self.timeout, allow_redirects=False)

                if resp.status_code == 200:
                    content_lower = resp.text.lower()

                    if any(k in content_lower for k in ['swagger', 'openapi', 'api documentation']):
                        findings.append({
                            'type': 'api_docs_exposed',
                            'severity': 'HIGH',
                            'detail': f'API documentation exposed at {endpoint}',
                            'confidence': 0.9,
                            'url': target_url,
                        })
                        print(f"    [HIGH] API docs exposed: {endpoint}")

                    if any(k in content_lower for k in ['debug', 'config', 'database', 'password', 'secret', 'key']):
                        findings.append({
                            'type': 'config_exposed',
                            'severity': 'CRITICAL',
                            'detail': f'Configuration/debug page exposed at {endpoint}',
                            'confidence': 0.8,
                            'url': target_url,
                        })
                        print(f"    [CRITICAL] Config exposed: {endpoint}")

                    if any(k in content_lower for k in ['stack trace', 'exception', 'sql syntax', 'mysql_', 'error in']):
                        findings.append({
                            'type': 'error_page_exposed',
                            'severity': 'HIGH',
                            'detail': f'Error page with sensitive info at {endpoint}',
                            'confidence': 0.85,
                            'url': target_url,
                        })
                        print(f"    [HIGH] Error page: {endpoint}")

            except Exception:
                continue

            time.sleep(0.2)

        return findings

    def test_header_injection(self, url: str) -> List[Dict]:
        """Test for header injection vulnerabilities."""
        findings = []

        header_tests = [
            {'name': 'Host header injection', 'headers': {'Host': 'evil.com'}},
            {'name': 'X-Forwarded-Host', 'headers': {'X-Forwarded-Host': 'evil.com'}},
            {'name': 'X-Forwarded-For bypass', 'headers': {'X-Forwarded-For': '127.0.0.1'}},
            {'name': 'X-Original-URL', 'headers': {'X-Original-URL': '/admin'}},
            {'name': 'X-Rewrite-URL', 'headers': {'X-Rewrite-URL': '/admin'}},
        ]

        try:
            baseline = self.session.get(url, timeout=self.timeout)
            baseline_len = len(baseline.text)
        except:
            return findings

        for test in header_tests:
            try:
                resp = self.session.get(url, headers=test['headers'], timeout=self.timeout, allow_redirects=False)

                len_diff = abs(len(resp.text) - baseline_len)
                if resp.status_code != baseline.status_code or len_diff > 200:
                    findings.append({
                        'type': 'header_injection',
                        'severity': 'HIGH',
                        'detail': f'{test["name"]} changes response: status {baseline.status_code}->{resp.status_code}, size diff {len_diff}',
                        'confidence': 0.7,
                        'url': url,
                        'header': test['headers'],
                    })
                    print(f"    [HIGH] {test['name']} works!")

                if 'evil.com' in resp.text and 'evil.com' not in baseline.text:
                    findings.append({
                        'type': 'host_header_injection',
                        'severity': 'CRITICAL',
                        'detail': f'{test["name"]} reflected in response — potential cache poisoning',
                        'confidence': 0.9,
                        'url': url,
                    })
                    print(f"    [CRITICAL] {test['name']} reflected!")

            except:
                continue

            time.sleep(0.2)

        return findings

    def test_cors(self, url: str) -> List[Dict]:
        """Test CORS configuration."""
        findings = []

        origins = ['https://evil.com', 'https://attacker.com', 'null', 'https://ditznesia.com.evil.com']

        for origin in origins:
            try:
                resp = self.session.get(url, headers={'Origin': origin}, timeout=self.timeout)
                acao = resp.headers.get('Access-Control-Allow-Origin', '')
                acac = resp.headers.get('Access-Control-Allow-Credentials', '')

                if acao == '*':
                    findings.append({
                        'type': 'cors_wildcard',
                        'severity': 'HIGH',
                        'detail': f'CORS wildcard (*) — any origin can read responses',
                        'confidence': 0.9,
                        'url': url,
                    })
                    break

                if acao == origin:
                    severity = 'CRITICAL' if acac.lower() == 'true' else 'HIGH'
                    findings.append({
                        'type': 'cors_reflection',
                        'severity': severity,
                        'detail': f'CORS reflects origin {origin} (credentials: {acac})',
                        'confidence': 0.9,
                        'url': url,
                        'reflected_origin': origin,
                    })
                    print(f"    [{severity}] CORS reflects {origin}!")

            except:
                continue

        return findings

    def _is_login_page(self, body: str) -> bool:
        """Check if response is a login page."""
        indicators = ['login', 'sign in', 'password', 'username', 'email', 'masuk', 'daftar']
        body_lower = body.lower()
        return sum(1 for i in indicators if i in body_lower) >= 2

    def full_active_test(self, url: str, body: str = "") -> Dict:
        """Run all active tests."""
        print(f"\n  ACTIVE TESTING: {url}")
        print(f"  {'='*50}")

        all_findings = []

        print(f"\n  [1] Cookie Auth Bypass Test:")
        cookie_findings = self.test_cookie_auth_bypass(url)
        all_findings.extend(cookie_findings)

        print(f"\n  [2] Hidden Endpoints Test:")
        if body:
            endpoint_findings = self.test_hidden_endpoints(url, body)
            all_findings.extend(endpoint_findings)

        print(f"\n  [3] Header Injection Test:")
        header_findings = self.test_header_injection(url)
        all_findings.extend(header_findings)

        print(f"\n  [4] CORS Test:")
        cors_findings = self.test_cors(url)
        all_findings.extend(cors_findings)

        print(f"\n  [5] Cookie + Path Combo Test:")
        cookie_combo_findings = self.test_cookie_path_combo(url)
        all_findings.extend(cookie_combo_findings)

        critical = sum(1 for f in all_findings if f.get('severity') == 'CRITICAL')
        high = sum(1 for f in all_findings if f.get('severity') == 'HIGH')
        medium = sum(1 for f in all_findings if f.get('severity') == 'MEDIUM')

        print(f"\n  ACTIVE TEST SUMMARY:")
        print(f"    Total findings: {len(all_findings)}")
        print(f"    CRITICAL: {critical}")
        print(f"    HIGH: {high}")
        print(f"    MEDIUM: {medium}")

        return {
            'url': url,
            'findings': all_findings,
            'total': len(all_findings),
            'critical': critical,
            'high': high,
            'medium': medium,
        }

    def test_cookie_path_combo(self, url: str) -> List[Dict]:
        """Test cookie + path combinations (like ditznesia.com bug).
        
        This tests the EXACT attack vector:
        1. Set cookie via JavaScript: document.cookie = "user_id=1"
        2. Navigate to admin page
        3. Server trusts cookie = admin access
        """
        findings = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        # The exact cookie patterns from real bugs
        cookie_attacks = [
            {'name': 'ditznesia_style', 'cookies': {'user_id': '1'}, 'desc': 'user_id=1 (like ditznesia.com)'},
            {'name': 'admin_cookie', 'cookies': {'admin': 'true'}, 'desc': 'admin=true cookie'},
            {'name': 'role_cookie', 'cookies': {'role': 'admin'}, 'desc': 'role=admin cookie'},
            {'name': 'auth_cookie', 'cookies': {'authenticated': 'true'}, 'desc': 'authenticated=true'},
            {'name': 'session_cookie', 'cookies': {'session': 'admin'}, 'desc': 'session=admin'},
            {'name': 'expires_cookie', 'cookies': {'user_id': '1', 'expires_at': '9999999999'}, 'desc': 'user_id=1 + far future expiry'},
        ]
        
        # Admin paths to test
        admin_paths = [
            '/admin', '/admin/', '/admin/dashboard', '/admin/login',
            '/dashboard', '/panel', '/manage', '/control',
            '/wp-admin', '/administrator', '/user/admin',
            '/api/admin', '/api/v1/admin', '/member/admin',
            '/staff', '/backend', '/backoffice', '/internal',
            '/settings', '/config', '/console',
        ]
        
        print(f"  Testing {len(admin_paths)} paths × {len(cookie_attacks)} cookie patterns...")
        
        # Get baseline for each path
        baselines = {}
        for path in admin_paths:
            try:
                target = urljoin(base, path)
                resp = self.session.get(target, timeout=self.timeout, allow_redirects=False)
                baselines[path] = {
                    'status': resp.status_code,
                    'size': len(resp.text),
                    'is_login': self._is_login_page(resp.text),
                }
            except:
                baselines[path] = {'status': 0, 'size': 0, 'is_login': False}
            time.sleep(0.1)
        
        # Now test each cookie combo
        for attack in cookie_attacks:
            for path in admin_paths:
                try:
                    target = urljoin(base, path)
                    resp = self.session.get(target, cookies=attack['cookies'], 
                                          timeout=self.timeout, allow_redirects=False)
                    
                    baseline = baselines.get(path, {'status': 0, 'size': 0, 'is_login': False})
                    
                    # Check if cookie changed the response
                    if resp.status_code == 200 and baseline['status'] != 200:
                        if not self._is_login_page(resp.text):
                            findings.append({
                                'type': 'cookie_auth_bypass',
                                'severity': 'CRITICAL',
                                'detail': f'{attack["desc"]} bypasses {path}: {baseline["status"]}->200',
                                'confidence': 0.9,
                                'url': target,
                                'cookies': attack['cookies'],
                            })
                            print(f"    [CRITICAL] {attack['name']} bypasses {path}!")
                    
                    elif resp.status_code == 200 and baseline['status'] == 200:
                        # Both 200 — check if content changed significantly
                        size_diff = abs(len(resp.text) - baseline['size'])
                        if size_diff > 500 and not self._is_login_page(resp.text):
                            # Content changed — might be showing admin content
                            findings.append({
                                'type': 'cookie_content_change',
                                'severity': 'HIGH',
                                'detail': f'{attack["desc"]} changes content at {path} ({size_diff} bytes diff)',
                                'confidence': 0.7,
                                'url': target,
                                'cookies': attack['cookies'],
                            })
                            print(f"    [HIGH] {attack['name']} changes {path} content!")
                    
                except:
                    pass
                time.sleep(0.1)
        
        return findings
