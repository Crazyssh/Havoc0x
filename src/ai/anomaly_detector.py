import numpy as np
import re
import math
from collections import Counter
from typing import Dict, List, Any, Tuple


class AnomalyDetector:
    """Detects unusual patterns that don't match known vulnerability signatures.
    Uses statistical anomaly detection to find NEW/UNKNOWN bugs."""

    def __init__(self):
        self.baseline_stats = {}
        self.anomaly_threshold = 2.0  # Standard deviations

    def analyze_response(self, url: str, headers: Dict, body: str, status_code: int) -> List[Dict]:
        anomalies = []

        anomalies.extend(self._detect_header_anomalies(headers))
        anomalies.extend(self._detect_body_anomalies(body))
        anomalies.extend(self._detect_timing_anomalies(body, status_code))
        anomalies.extend(self._detect_encoding_anomalies(body))
        anomalies.extend(self._detect_structure_anomalies(body, headers))
        anomalies.extend(self._detect_behavioral_anomalies(url, headers, body, status_code))
        anomalies.extend(self._detect_cookie_auth_bypass(headers, body))
        anomalies.extend(self._detect_business_logic_flaws(url, headers, body))
        anomalies.extend(self._detect_auth_bypass_patterns(url, headers, body))

        return anomalies

    def _detect_header_anomalies(self, headers: Dict) -> List[Dict]:
        anomalies = []
        h = {k.lower(): v for k, v in headers.items()}

        # Unusual headers that shouldn't exist
        unusual = ['x-debug', 'x-debug-token', 'x-php-version', 'x-aspnet-version',
                   'x-backend-server', 'x-server', 'x-powered-by', 'x-runtime',
                   'x-request-id', 'x-trace-id', 'x-transaction-id']
        for header in unusual:
            if header in h:
                anomalies.append({
                    'type': 'unusual_header',
                    'severity': 'MEDIUM',
                    'detail': f'Unusual header exposed: {header}: {h[header]}',
                    'confidence': 0.8,
                    'category': 'information_disclosure',
                    'novel': True,
                })

        # Header injection potential
        for key, val in h.items():
            if '\r' in val or '\n' in val:
                anomalies.append({
                    'type': 'header_injection',
                    'severity': 'HIGH',
                    'detail': f'Header {key} contains CRLF characters — potential header injection',
                    'confidence': 0.9,
                    'category': 'injection',
                    'novel': True,
                })

        # Duplicate headers (potential cache poisoning)
        # Check for unusual header combinations
        if 'cache-control' in h and 'set-cookie' in h:
            if 'public' in h.get('cache-control', '').lower():
                anomalies.append({
                    'type': 'cache_poisoning',
                    'severity': 'HIGH',
                    'detail': 'Cache-Control: public with Set-Cookie — potential cache poisoning',
                    'confidence': 0.7,
                    'category': 'cache_poisoning',
                    'novel': True,
                })

        # Missing security headers combinations
        missing_critical = []
        if 'strict-transport-security' not in h:
            missing_critical.append('HSTS')
        if 'content-security-policy' not in h:
            missing_critical.append('CSP')
        if 'x-frame-options' not in h:
            missing_critical.append('X-Frame-Options')

        if len(missing_critical) >= 3:
            anomalies.append({
                'type': 'defense_in_depth_failure',
                'severity': 'HIGH',
                'detail': f'All critical headers missing: {", ".join(missing_critical)} — defense in depth completely absent',
                'confidence': 0.95,
                'category': 'misconfiguration',
                'novel': False,
            })

        return anomalies

    def _detect_body_anomalies(self, body: str) -> List[Dict]:
        anomalies = []

        # Detect unusual encoding patterns
        base64_pattern = re.findall(r'[A-Za-z0-9+/]{40,}={0,2}', body)
        if len(base64_pattern) > 5:
            anomalies.append({
                'type': 'excessive_base64',
                'severity': 'MEDIUM',
                'detail': f'{len(base64_pattern)} base64 strings found — may contain hidden data',
                'confidence': 0.6,
                'category': 'data_exposure',
                'novel': True,
            })

        # Detect potential prototype pollution vectors in JS
        proto_patterns = re.findall(r'__proto__|prototype\s*\[|Object\.assign\s*\(', body)
        if proto_patterns:
            anomalies.append({
                'type': 'prototype_pollution',
                'severity': 'HIGH',
                'detail': f'Prototype pollution patterns detected: {len(proto_patterns)} occurrences',
                'confidence': 0.75,
                'category': 'prototype_pollution',
                'novel': True,
            })

        # Detect potential template injection
        template_patterns = re.findall(r'\{\{.*?\}\}|\$\{.*?\}|<%.*?%>', body)
        if template_patterns:
            user_controllable = [t for t in template_patterns if any(k in t.lower() for k in ['user', 'input', 'name', 'param', 'query'])]
            if user_controllable:
                anomalies.append({
                    'type': 'template_injection',
                    'severity': 'CRITICAL',
                    'detail': f'Template injection patterns with user input: {user_controllable[:3]}',
                    'confidence': 0.7,
                    'category': 'injection',
                    'novel': True,
                })

        # Detect GraphQL endpoints
        if 'query' in body.lower() and ('mutation' in body.lower() or 'graphql' in body.lower()):
            anomalies.append({
                'type': 'graphql_exposure',
                'severity': 'MEDIUM',
                'detail': 'GraphQL endpoint detected — may allow introspection or batching attacks',
                'confidence': 0.8,
                'category': 'api_abuse',
                'novel': True,
            })

        # Detect potential deserialization
        if re.search(r'O:[0-9]+:|a:[0-9]+:\{|s:[0-9]+:"', body):
            anomalies.append({
                'type': 'php_deserialization',
                'severity': 'CRITICAL',
                'detail': 'PHP serialized data detected in response — potential deserialization attack',
                'confidence': 0.85,
                'category': 'deserialization',
                'novel': True,
            })

        # Detect unusual JavaScript patterns
        js_danger = [
            (r'new\s+Function\s*\(', 'Dynamic code execution via Function constructor'),
            (r'setTimeout\s*\(\s*["\']', 'String eval via setTimeout'),
            (r'setInterval\s*\(\s*["\']', 'String eval via setInterval'),
            (r'document\.domain\s*=', 'document.domain manipulation'),
            (r'postMessage\s*\(', 'postMessage usage — check origin validation'),
            (r'WebSocket\s*\(', 'WebSocket usage — check for injection'),
            (r'navigator\.sendBeacon', 'Data exfiltration via sendBeacon'),
            (r'fetch\s*\([^)]*document\.', 'Dynamic fetch from DOM'),
        ]
        for pattern, desc in js_danger:
            if re.search(pattern, body, re.I):
                anomalies.append({
                    'type': 'dangerous_js',
                    'severity': 'MEDIUM',
                    'detail': desc,
                    'confidence': 0.65,
                    'category': 'client_side',
                    'novel': True,
                })

        return anomalies

    def _detect_timing_anomalies(self, body: str, status_code: int) -> List[Dict]:
        anomalies = []

        # Detect time-based indicators (potential blind injection)
        time_patterns = re.findall(r'(?:sleep|wait|delay|timeout)\s*[\(=]\s*(\d+)', body, re.I)
        if time_patterns:
            anomalies.append({
                'type': 'timing_indicator',
                'severity': 'MEDIUM',
                'detail': f'Timing-related patterns found: {time_patterns[:3]}',
                'confidence': 0.5,
                'category': 'injection',
                'novel': True,
            })

        # Detect inconsistent error handling
        if status_code == 200 and any(err in body.lower() for err in ['error', 'exception', 'traceback', 'stack trace']):
            anomalies.append({
                'type': 'error_in_success',
                'severity': 'MEDIUM',
                'detail': 'HTTP 200 but body contains error/exception — inconsistent error handling',
                'confidence': 0.7,
                'category': 'error_handling',
                'novel': True,
            })

        return anomalies

    def _detect_encoding_anomalies(self, body: str) -> List[Dict]:
        anomalies = []

        # Detect mixed encoding
        try:
            body.encode('ascii')
        except UnicodeEncodeError:
            non_ascii = [c for c in body if ord(c) > 127]
            if len(non_ascii) > 10:
                anomalies.append({
                    'type': 'mixed_encoding',
                    'severity': 'LOW',
                    'detail': f'{len(non_ascii)} non-ASCII characters — potential encoding issue',
                    'confidence': 0.4,
                    'category': 'encoding',
                    'novel': True,
                })

        # Detect Unicode tricks (homoglyph attacks)
        homoglyphs = re.findall(r'[\u0400-\u04FF\u00C0-\u00FF]', body)
        if homoglyphs:
            anomalies.append({
                'type': 'homoglyph',
                'severity': 'MEDIUM',
                'detail': f'Cyrillic/accented characters found: potential homoglyph attack vector',
                'confidence': 0.5,
                'category': 'spoofing',
                'novel': True,
            })

        # Detect null bytes
        if '\x00' in body:
            anomalies.append({
                'type': 'null_byte',
                'severity': 'HIGH',
                'detail': 'Null byte detected in response — potential null byte injection',
                'confidence': 0.8,
                'category': 'injection',
                'novel': True,
            })

        return anomalies

    def _detect_structure_anomalies(self, body: str, headers: Dict) -> List[Dict]:
        anomalies = []

        # Content-Type mismatch
        ct = headers.get('Content-Type', headers.get('content-type', ''))
        if 'json' in ct and not body.strip().startswith(('{', '[')):
            anomalies.append({
                'type': 'content_type_mismatch',
                'severity': 'MEDIUM',
                'detail': 'Content-Type says JSON but body is not JSON — potential XSS via MIME sniffing',
                'confidence': 0.7,
                'category': 'mime_confusion',
                'novel': True,
            })

        if 'text/html' in ct and body.strip().startswith(('{', '[')):
            anomalies.append({
                'type': 'content_type_mismatch',
                'severity': 'MEDIUM',
                'detail': 'Content-Type says HTML but body is JSON — potential JSONP/XSSI',
                'confidence': 0.6,
                'category': 'mime_confusion',
                'novel': True,
            })

        # Detect oversized responses (potential data dump)
        if len(body) > 500000:
            anomalies.append({
                'type': 'oversized_response',
                'severity': 'LOW',
                'detail': f'Response is {len(body)/1024:.0f}KB — unusually large, may contain excessive data',
                'confidence': 0.4,
                'category': 'data_exposure',
                'novel': True,
            })

        # Detect HTML in API responses
        if 'api' in str(headers) and '<html' in body.lower()[:200]:
            anomalies.append({
                'type': 'html_in_api',
                'severity': 'LOW',
                'detail': 'API endpoint returns HTML — potential reflected XSS or error page',
                'confidence': 0.5,
                'category': 'api_design',
                'novel': True,
            })

        return anomalies

    def _detect_behavioral_anomalies(self, url: str, headers: Dict, body: str, status_code: int) -> List[Dict]:
        anomalies = []

        # Detect JWT in response body
        jwt_pattern = re.findall(r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*', body)
        if jwt_pattern:
            anomalies.append({
                'type': 'jwt_exposure',
                'severity': 'HIGH',
                'detail': f'{len(jwt_pattern)} JWT tokens found in response body',
                'confidence': 0.85,
                'category': 'token_leak',
                'novel': True,
            })

        # Detect API keys in response
        api_key_patterns = [
            (r'["\']api[_-]?key["\'][:\s]*["\'][^"\']{10,}["\']', 'API key'),
            (r'["\']secret[_-]?key["\'][:\s]*["\'][^"\']{10,}["\']', 'Secret key'),
            (r'["\']access[_-]?token["\'][:\s]*["\'][^"\']{10,}["\']', 'Access token'),
            (r'["\']private[_-]?key["\'][:\s]*["\'][^"\']{10,}["\']', 'Private key'),
            (r'sk-[a-zA-Z0-9]{20,}', 'OpenAI-style API key'),
            (r'ghp_[a-zA-Z0-9]{36}', 'GitHub personal access token'),
            (r'AIza[a-zA-Z0-9_-]{35}', 'Google API key'),
        ]
        for pattern, name in api_key_patterns:
            if re.search(pattern, body):
                anomalies.append({
                    'type': 'api_key_leak',
                    'severity': 'CRITICAL',
                    'detail': f'{name} detected in response',
                    'confidence': 0.9,
                    'category': 'credential_leak',
                    'novel': True,
                })

        # Detect internal URLs/IPs
        internal_ips = re.findall(r'(?:192\.168|10\.|172\.(?:1[6-9]|2[0-9]|3[01]))\.\d+\.\d+', body)
        if internal_ips:
            anomalies.append({
                'type': 'internal_ip_leak',
                'severity': 'HIGH',
                'detail': f'Internal IPs exposed: {list(set(internal_ips))[:3]}',
                'confidence': 0.9,
                'category': 'network_exposure',
                'novel': True,
            })

        # Detect cloud metadata URLs
        cloud_patterns = re.findall(r'169\.254\.169\.254|metadata\.google\.internal|instance-data', body)
        if cloud_patterns:
            anomalies.append({
                'type': 'cloud_metadata',
                'severity': 'CRITICAL',
                'detail': 'Cloud metadata URL detected — potential SSRF to cloud instance',
                'confidence': 0.95,
                'category': 'cloud_abuse',
                'novel': True,
            })

        return anomalies

    def _detect_cookie_auth_bypass(self, headers: Dict, body: str) -> List[Dict]:
        anomalies = []
        h = {k.lower(): v for k, v in headers.items()}

        set_cookie = h.get('set-cookie', '')

        if set_cookie:
            cookie_lower = set_cookie.lower()

            has_signature = any(
                sig in cookie_lower for sig in ['hmac', 'jwt', 'signature', 'sig=', '.sig', 'mac=', 'token=eyJ']
            )
            auth_indicators = any(
                ind in cookie_lower for ind in ['session', 'auth', 'token', 'user_id', 'admin', 'role', 'sid=']
            )
            if auth_indicators and not has_signature:
                anomalies.append({
                    'type': 'cookie_auth_no_signature',
                    'severity': 'HIGH',
                    'detail': 'Cookie-based authentication without cryptographic signature (no HMAC/JWT/signature)',
                    'confidence': 0.75,
                    'category': 'cookie_auth_bypass',
                    'novel': True,
                })

            predictable = re.findall(
                r'(?:user_id|uid|admin|role|is_admin|authenticated|loggedin)\s*=\s*(?:1|0|true|false|admin|yes|no)',
                cookie_lower,
            )
            if predictable:
                anomalies.append({
                    'type': 'predictable_cookie_value',
                    'severity': 'HIGH',
                    'detail': f'Predictable cookie authentication value: {predictable[:3]}',
                    'confidence': 0.85,
                    'category': 'cookie_auth_bypass',
                    'novel': True,
                })

            if 'httponly' not in cookie_lower and auth_indicators:
                anomalies.append({
                    'type': 'cookie_no_httponly',
                    'severity': 'MEDIUM',
                    'detail': 'Auth cookie without HttpOnly flag — manipulable via JavaScript',
                    'confidence': 0.8,
                    'category': 'cookie_auth_bypass',
                    'novel': True,
                })

            if not any(p in cookie_lower for p in ['__host-', '__secure-']):
                if auth_indicators:
                    anomalies.append({
                        'type': 'cookie_no_secure_prefix',
                        'severity': 'MEDIUM',
                        'detail': 'Auth cookie without __Host- or __Secure- prefix',
                        'confidence': 0.6,
                        'category': 'cookie_auth_bypass',
                        'novel': True,
                    })

        if re.search(r'document\.cookie\s*[=!<>]', body, re.I):
            if re.search(r'(?:auth|login|session|token|role|admin|user)', body, re.I):
                anomalies.append({
                    'type': 'cookie_auth_in_js',
                    'severity': 'HIGH',
                    'detail': 'document.cookie used for auth decisions in JavaScript',
                    'confidence': 0.7,
                    'category': 'cookie_auth_bypass',
                    'novel': True,
                })

        cookie_from_url = re.findall(
            r'document\.cookie\s*=\s*[^;]*(?:location|window\.location|URLSearchParams|search|query|\?)[^;]*',
            body, re.I,
        )
        if cookie_from_url:
            anomalies.append({
                'type': 'cookie_set_from_url',
                'severity': 'CRITICAL',
                'detail': 'Cookie value set from URL parameters — session fixation / injection vector',
                'confidence': 0.85,
                'category': 'cookie_auth_bypass',
                'novel': True,
            })

        return anomalies

    def _detect_business_logic_flaws(self, url: str, headers: Dict, body: str) -> List[Dict]:
        anomalies = []

        price_patterns = re.findall(
            r'(?:price|amount|total|cost|balance|credit|discount|quantity|qty)\s*[:=]\s*-?\d+',
            body, re.I,
        )
        if price_patterns:
            anomalies.append({
                'type': 'client_side_price',
                'severity': 'HIGH',
                'detail': f'Price/amount in client-side code (modifiable): {price_patterns[:3]}',
                'confidence': 0.7,
                'category': 'business_logic',
                'novel': True,
            })

        role_in_cookie_or_hidden = re.findall(
            r'(?:role|permission|access_level|is_admin|admin|privilege)\s*[:=]\s*["\']?\w+',
            body, re.I,
        )
        # Filter out ARIA roles (accessibility HTML attributes)
        aria_roles = {'button', 'link', 'navigation', 'banner', 'main', 'contentinfo',
                      'complementary', 'search', 'form', 'region', 'alert', 'dialog',
                      'tablist', 'tab', 'tabpanel', 'menu', 'menuitem', 'listbox',
                      'option', 'grid', 'row', 'cell', 'heading', 'img', 'presentation',
                      'none', 'toolbar', 'status', 'timer', 'log', 'marquee', 'progressbar',
                      'slider', 'spinbutton', 'switch', 'tree', 'treeitem', 'application',
                      'document', 'feed', 'figure', 'group', 'list', 'listitem',
                      'math', 'note', 'radiogroup', 'rowgroup', 'separator', 'tooltip'}
        security_roles = []
        for r in role_in_cookie_or_hidden:
            # Extract the value part
            val_match = re.search(r'["\']?(\w+)$', r)
            if val_match:
                val = val_match.group(1).lower()
                if val not in aria_roles:
                    security_roles.append(r)
        
        if security_roles:
            anomalies.append({
                'type': 'role_in_client_data',
                'severity': 'HIGH',
                'detail': f'Role/permission in client-side code or hidden field: {security_roles[:3]}',
                'confidence': 0.75,
                'category': 'business_logic',
                'novel': True,
            })

        step_skip = re.findall(r'(?:step|stage|phase)\s*[:=]\s*(\d+)', body, re.I)
        if step_skip:
            steps = [int(s) for s in step_skip]
            if steps and max(steps) > 1 and 1 not in steps:
                anomalies.append({
                    'type': 'step_skipping',
                    'severity': 'HIGH',
                    'detail': f'Multi-step process skip detected: steps present {steps} but missing initial steps',
                    'confidence': 0.65,
                    'category': 'business_logic',
                    'novel': True,
                })

        negative_values = re.findall(
            r'(?:price|amount|total|cost|quantity|qty|balance)\s*[:=]\s*-\d+',
            body, re.I,
        )
        if negative_values:
            anomalies.append({
                'type': 'negative_value_accepted',
                'severity': 'HIGH',
                'detail': f'Negative value in financial operation: {negative_values[:3]}',
                'confidence': 0.8,
                'category': 'business_logic',
                'novel': True,
            })

        large_numbers = re.findall(
            r'(?:price|amount|total|cost|quantity|balance|credit)\s*[:=]\s*(\d{10,})',
            body, re.I,
        )
        if large_numbers:
            anomalies.append({
                'type': 'integer_overflow_potential',
                'severity': 'MEDIUM',
                'detail': f'Large number in financial field (integer overflow risk): {large_numbers[:3]}',
                'confidence': 0.6,
                'category': 'business_logic',
                'novel': True,
            })

        if re.search(r'(?:race|concurrent|parallel|async|retry|resubmit)', body, re.I):
            if re.search(r'(?:order|payment|transfer|purchase|withdraw|redeem)', body, re.I):
                anomalies.append({
                    'type': 'race_condition_indicator',
                    'severity': 'HIGH',
                    'detail': 'Concurrent request patterns on financial operation — potential race condition',
                    'confidence': 0.55,
                    'category': 'business_logic',
                    'novel': True,
                })

        if re.search(r'(?:check|verify|validate).*?(?:then|before|after).*?(?:execute|submit|process|apply)', body, re.I):
            anomalies.append({
                'type': 'toctou_pattern',
                'severity': 'MEDIUM',
                'detail': 'TOCTOU pattern detected — check and action separated, possible state change between them',
                'confidence': 0.5,
                'category': 'business_logic',
                'novel': True,
            })

        client_only_validation = re.findall(
            r'(?:if\s*\(\s*(?:price|amount|role|admin|balance|stock|quantity))',
            body, re.I,
        )
        if client_only_validation and not re.search(r'(?:server[_-]?side|backend|api.*validat)', body, re.I):
            anomalies.append({
                'type': 'client_side_only_validation',
                'severity': 'HIGH',
                'detail': 'Client-side only validation for critical operation — no server-side validation observed',
                'confidence': 0.6,
                'category': 'business_logic',
                'novel': True,
            })

        return anomalies

    def _detect_auth_bypass_patterns(self, url: str, headers: Dict, body: str) -> List[Dict]:
        anomalies = []
        h = {k.lower(): v for k, v in headers.items()}

        admin_paths = re.findall(r'/(?:admin|manage|dashboard|internal|backoffice|staff|superuser)', url, re.I)
        auth_header = h.get('authorization', '')
        if admin_paths and not auth_header:
            anomalies.append({
                'type': 'admin_no_auth',
                'severity': 'CRITICAL',
                'detail': f'Admin endpoint accessible without auth header: {admin_paths[0]}',
                'confidence': 0.8,
                'category': 'auth_bypass',
                'novel': True,
            })

        jwt_in_url = re.findall(r'(?:token|jwt|access_token|auth)=eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*', url)
        if jwt_in_url:
            anomalies.append({
                'type': 'jwt_in_url',
                'severity': 'HIGH',
                'detail': 'JWT token in URL (visible in logs, referer headers, history)',
                'confidence': 0.9,
                'category': 'auth_bypass',
                'novel': True,
            })

        api_key_in_get = re.findall(r'(?:api[_-]?key|apikey|key|secret|token)=[^&\s]{10,}', url, re.I)
        if api_key_in_get:
            anomalies.append({
                'type': 'api_key_in_url',
                'severity': 'HIGH',
                'detail': 'API key in GET parameter — exposed in server logs and browser history',
                'confidence': 0.85,
                'category': 'auth_bypass',
                'novel': True,
            })

        if auth_header and auth_header.lower().startswith('basic ') and not url.lower().startswith('https'):
            anomalies.append({
                'type': 'basic_auth_no_https',
                'severity': 'CRITICAL',
                'detail': 'Basic authentication over non-HTTPS — credentials sent in cleartext',
                'confidence': 0.95,
                'category': 'auth_bypass',
                'novel': True,
            })

        password_in_url = re.findall(r'https?://[^:]+:[^@]+@', url)
        if password_in_url:
            anomalies.append({
                'type': 'password_in_url',
                'severity': 'CRITICAL',
                'detail': 'Password embedded in URL (http://user:pass@host) — leaked in logs and referer',
                'confidence': 0.95,
                'category': 'auth_bypass',
                'novel': True,
            })

        default_creds = [
            (r'(?:admin|root|test|default|guest)\s*[:/]\s*(?:admin|root|test|default|guest|password|123456)', 'Default credential pattern'),
        ]
        for pattern, desc in default_creds:
            if re.search(pattern, body, re.I):
                anomalies.append({
                    'type': 'default_credentials',
                    'severity': 'CRITICAL',
                    'detail': f'{desc} detected in response',
                    'confidence': 0.7,
                    'category': 'auth_bypass',
                    'novel': True,
                })

        state_changing = re.search(r'method\s*[:=]\s*["\'](?:POST|PUT|DELETE|PATCH)', body, re.I)
        if not auth_header and state_changing:
            anomalies.append({
                'type': 'no_auth_state_change',
                'severity': 'HIGH',
                'detail': 'State-changing operation (POST/PUT/DELETE) observed without authorization header',
                'confidence': 0.7,
                'category': 'auth_bypass',
                'novel': True,
            })

        return anomalies

    def compute_anomaly_score(self, anomalies: List[Dict]) -> float:
        if not anomalies:
            return 0.0
        severity_weights = {'CRITICAL': 1.0, 'HIGH': 0.7, 'MEDIUM': 0.4, 'LOW': 0.2}
        total = sum(severity_weights.get(a['severity'], 0.3) * a['confidence'] for a in anomalies)
        return min(total / 3.0, 1.0)  # Normalize to 0-1

    def get_novel_findings(self, anomalies: List[Dict]) -> List[Dict]:
        """Return only novel/unknown findings (not standard pattern matches)."""
        return [a for a in anomalies if a.get('novel', False)]

    def summarize(self, anomalies: List[Dict]) -> str:
        if not anomalies:
            return "No anomalies detected."
        by_severity = {}
        for a in anomalies:
            sev = a['severity']
            by_severity.setdefault(sev, []).append(a)
        lines = [f"Found {len(anomalies)} anomalies:"]
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            if sev in by_severity:
                lines.append(f"\n  {sev} ({len(by_severity[sev])}):")
                for a in by_severity[sev]:
                    lines.append(f"    - {a['detail']}")
        return "\n".join(lines)
