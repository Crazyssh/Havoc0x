import re
from typing import Dict, List, Any


class CodeAnalyzer:
    """Deep analysis of JavaScript/HTML source code for dangerous patterns.
    Finds vulnerabilities that simple pattern matching misses."""

    def analyze_page(self, url: str, body: str, headers: Dict) -> List[Dict]:
        findings = []
        findings.extend(self._analyze_javascript(body))
        findings.extend(self._analyze_html(body))
        findings.extend(self._analyze_forms(body))
        findings.extend(self._analyze_storage_usage(body))
        findings.extend(self._analyze_api_calls(body))
        findings.extend(self._analyze_event_handlers(body))
        findings.extend(self._analyze_data_flow(body))
        findings.extend(self._analyze_auth_patterns(body))
        findings.extend(self._analyze_business_logic(body))
        findings.extend(self._analyze_session_management(body, headers))
        return findings

    def _analyze_javascript(self, body: str) -> List[Dict]:
        findings = []
        scripts = re.findall(r'<script[^>]*>(.*?)</script>', body, re.DOTALL | re.I)

        for i, script in enumerate(scripts):
            # Dangerous sinks — severity depends on context
            sinks = [
                (r'\.innerHTML\s*=', 'innerHTML sink', 'HIGH'),
                (r'\.outerHTML\s*=', 'outerHTML sink', 'HIGH'),
                (r'document\.write\s*\(', 'document.write', 'MEDIUM'),
                (r'eval\s*\(', 'eval()', 'HIGH'),
                (r'Function\s*\(', 'Function constructor', 'MEDIUM'),
                (r'\.html\s*\(', 'jQuery .html()', 'MEDIUM'),
                (r'setTimeout\s*\(\s*["\']', 'setTimeout string', 'LOW'),
                (r'setInterval\s*\(\s*["\']', 'setInterval string', 'LOW'),
                (r'location\s*=', 'Location assignment', 'MEDIUM'),
                (r'location\.href\s*=', 'Location.href', 'MEDIUM'),
                (r'window\.open\s*\(', 'window.open', 'MEDIUM'),
            ]
            # User-controlled sources
            source_patterns = [
                r'document\.location', r'window\.location', r'document\.referrer',
                r'document\.URL', r'location\.hash', r'location\.search',
                r'postMessage', r'localStorage', r'sessionStorage',
                r'URLSearchParams', r'document\.cookie', r'\.value\b',
                r'req\.', r'request\.', r'params\.', r'args\.',
                r'window\.name', r'location\.pathname',
            ]
            has_source = any(re.search(s, script, re.I) for s in source_patterns)
            
            for pattern, desc, severity in sinks:
                matches = re.findall(pattern, script, re.I)
                if matches:
                    # Only flag as HIGH/CRITICAL if user input could flow in
                    if has_source:
                        actual_severity = severity
                        confidence = 0.8
                        desc_full = f'{desc} with user-controlled input ({len(matches)} occurrences)'
                    else:
                        # Sink exists but no obvious user input — lower severity
                        actual_severity = 'LOW'
                        confidence = 0.4
                        desc_full = f'{desc} found (no user input detected, likely safe)'
                    
                    findings.append({
                        'type': 'dangerous_sink',
                        'severity': actual_severity,
                        'detail': f'Script #{i+1}: {desc_full}',
                        'confidence': confidence,
                        'source': 'javascript',
                    })

            # Dangerous sources
            sources = [
                (r'document\.location', 'document.location as source'),
                (r'window\.location', 'window.location as source'),
                (r'document\.referrer', 'document.referrer as source'),
                (r'document\.URL', 'document.URL as source'),
                (r'location\.hash', 'location.hash as source'),
                (r'location\.search', 'location.search as source'),
                (r'postMessage', 'postMessage as source'),
                (r'localStorage\.getItem', 'localStorage as source'),
                (r'sessionStorage\.getItem', 'sessionStorage as source'),
            ]
            for pattern, desc in sources:
                if re.search(pattern, script, re.I):
                    findings.append({
                        'type': 'user_source',
                        'severity': 'INFO',
                        'detail': f'Script #{i+1}: {desc}',
                        'confidence': 0.6,
                        'source': 'javascript',
                    })

            # Sinks + Sources together = likely vulnerability
            has_sink = any(re.search(p, script, re.I) for p, _, _ in sinks)
            has_source = any(re.search(p, script, re.I) for p, _ in sources)
            if has_sink and has_source:
                findings.append({
                    'type': 'source_to_sink',
                    'severity': 'HIGH',
                    'detail': f'Script #{i+1}: User-controlled source flows to dangerous sink — potential DOM XSS',
                    'confidence': 0.85,
                    'source': 'javascript',
                })

            # Hardcoded secrets
            secrets = [
                (r'["\'](?:password|passwd|pwd|secret|token|key|auth)\s*[:=]\s*["\'][^"\']{5,}["\']', 'Hardcoded credential'),
                (r'(?:api[_-]?key|apikey)\s*[:=]\s*["\'][^"\']{10,}["\']', 'Hardcoded API key'),
                (r'(?:aws[_-]?access[_-]?key|AKIA[0-9A-Z]{16})', 'AWS access key'),
                (r'(?:private[_-]?key|BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY)', 'Private key'),
            ]
            for pattern, desc in secrets:
                if re.search(pattern, script, re.I):
                    findings.append({
                        'type': 'hardcoded_secret',
                        'severity': 'CRITICAL',
                        'detail': f'Script #{i+1}: {desc} found in client-side code',
                        'confidence': 0.9,
                        'source': 'javascript',
                    })

            # Insecure crypto
            if re.search(r'MD5|SHA1[^0-9]|DES[^a-z]', script, re.I):
                findings.append({
                    'type': 'weak_crypto',
                    'severity': 'MEDIUM',
                    'detail': f'Script #{i+1}: Weak cryptographic algorithm detected',
                    'confidence': 0.7,
                    'source': 'javascript',
                })

        return findings

    def _analyze_html(self, body: str) -> List[Dict]:
        findings = []

        # HTML comments with sensitive info
        comments = re.findall(r'<!--(.*?)-->', body, re.DOTALL)
        sensitive_keywords = ['password', 'key', 'secret', 'token', 'admin', 'todo', 'fixme',
                              'hack', 'bug', 'vulnerability', 'internal', 'debug', 'test']
        for comment in comments:
            for kw in sensitive_keywords:
                if kw in comment.lower():
                    findings.append({
                        'type': 'sensitive_comment',
                        'severity': 'MEDIUM',
                        'detail': f'HTML comment contains "{kw}": {comment[:100].strip()}',
                        'confidence': 0.8,
                        'source': 'html',
                    })
                    break

        # Meta tags with info
        meta_refresh = re.findall(r'<meta[^>]*http-equiv=["\']refresh["\'][^>]*url=([^"\'>\s]+)', body, re.I)
        if meta_refresh:
            findings.append({
                'type': 'meta_redirect',
                'severity': 'LOW',
                'detail': f'Meta refresh redirect to: {meta_refresh[0]}',
                'confidence': 0.6,
                'source': 'html',
            })

        # Hidden inputs with interesting names
        hidden = re.findall(r'<input[^>]*type=["\']hidden["\'][^>]*>', body, re.I)
        for h in hidden:
            name = re.search(r'name=["\']([^"\']+)["\']', h, re.I)
            value = re.search(r'value=["\']([^"\']+)["\']', h, re.I)
            if name:
                n = name.group(1).lower()
                interesting = ['admin', 'role', 'privilege', 'level', 'debug', 'test', 'token']
                if any(k in n for k in interesting):
                    findings.append({
                        'type': 'hidden_input',
                        'severity': 'MEDIUM',
                        'detail': f'Interesting hidden input: name={name.group(1)} value={value.group(1) if value else "?"}',
                        'confidence': 0.7,
                        'source': 'html',
                    })

        return findings

    def _analyze_forms(self, body: str) -> List[Dict]:
        findings = []
        forms = re.findall(r'<form[^>]*>(.*?)</form>', body, re.DOTALL | re.I)

        for i, form in enumerate(forms):
            # Missing autocomplete off on password fields
            if 'type="password"' in form.lower() and 'autocomplete="off"' not in form.lower():
                findings.append({
                    'type': 'autocomplete_password',
                    'severity': 'LOW',
                    'detail': f'Form #{i+1}: Password field without autocomplete="off"',
                    'confidence': 0.6,
                    'source': 'form',
                })

            # Missing CSRF token
            has_token = bool(re.search(r'csrf|_token|authenticity|nonce', form, re.I))
            is_post = bool(re.search(r'method=["\']post', body[body.find(form)-200:body.find(form)], re.I))
            if is_post and not has_token:
                findings.append({
                    'type': 'form_no_csrf',
                    'severity': 'HIGH',
                    'detail': f'Form #{i+1}: POST form without CSRF token',
                    'confidence': 0.85,
                    'source': 'form',
                })

            # File upload without restrictions
            if 'type="file"' in form.lower():
                accept = re.search(r'accept=["\']([^"\']+)["\']', form, re.I)
                if not accept:
                    findings.append({
                        'type': 'unrestricted_upload',
                        'severity': 'MEDIUM',
                        'detail': f'Form #{i+1}: File upload without accept attribute — may allow malicious files',
                        'confidence': 0.6,
                        'source': 'form',
                    })

        return findings

    def _analyze_storage_usage(self, body: str) -> List[Dict]:
        findings = []

        # localStorage/sessionStorage storing sensitive data
        storage_patterns = [
            (r'localStorage\.setItem\s*\(\s*["\'][^"\']*(?:token|key|password|secret|auth)[^"\']*["\']',
             'Sensitive data in localStorage — accessible to XSS'),
            (r'sessionStorage\.setItem\s*\(\s*["\'][^"\']*(?:token|key|password|secret|auth)[^"\']*["\']',
             'Sensitive data in sessionStorage — accessible to XSS'),
        ]
        for pattern, desc in storage_patterns:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'insecure_storage',
                    'severity': 'HIGH',
                    'detail': desc,
                    'confidence': 0.8,
                    'source': 'storage',
                })

        # Cookies without secure flags
        cookie_set = re.findall(r'document\.cookie\s*=\s*["\']([^"\']+)', body, re.I)
        for cookie in cookie_set:
            flags = cookie.lower()
            issues = []
            if 'secure' not in flags:
                issues.append('missing Secure')
            if 'httponly' not in flags:
                issues.append('missing HttpOnly')
            if 'samesite' not in flags:
                issues.append('missing SameSite')
            if issues:
                findings.append({
                    'type': 'insecure_cookie',
                    'severity': 'MEDIUM',
                    'detail': f'Cookie set with: {", ".join(issues)}',
                    'confidence': 0.8,
                    'source': 'cookie',
                })

        return findings

    def _analyze_api_calls(self, body: str) -> List[Dict]:
        findings = []

        # API calls without authentication
        fetch_calls = re.findall(r'fetch\s*\(\s*["\']([^"\']+)["\']', body, re.I)
        for url in fetch_calls:
            if '/api/' in url.lower() and 'auth' not in url.lower():
                # Check if Authorization header is set nearby
                idx = body.find(url)
                context = body[max(0,idx-100):idx+200]
                if 'authorization' not in context.lower() and 'bearer' not in context.lower():
                    findings.append({
                        'type': 'api_no_auth',
                        'severity': 'MEDIUM',
                        'detail': f'API call to {url} without visible auth header',
                        'confidence': 0.5,
                        'source': 'api',
                    })

        # Hardcoded API endpoints
        api_endpoints = re.findall(r'["\']/(api|v\d+)/[^"\']+["\']', body, re.I)
        if len(api_endpoints) > 5:
            findings.append({
                'type': 'api_surface_exposed',
                'severity': 'MEDIUM',
                'detail': f'{len(api_endpoints)} API endpoints exposed in client-side code',
                'confidence': 0.7,
                'source': 'api',
            })

        return findings

    def _analyze_event_handlers(self, body: str) -> List[Dict]:
        findings = []

        # Inline event handlers (XSS risk)
        inline_events = re.findall(r'on(\w+)\s*=\s*["\'][^"\']*["\']', body, re.I)
        if len(inline_events) > 3:
            findings.append({
                'type': 'excessive_inline_handlers',
                'severity': 'LOW',
                'detail': f'{len(inline_events)} inline event handlers — increases XSS attack surface',
                'confidence': 0.5,
                'source': 'events',
            })

        # Dangerous event combinations
        if re.search(r'onerror\s*=.*?(?:src|href)\s*=', body, re.I | re.DOTALL):
            findings.append({
                'type': 'error_handler_redirect',
                'severity': 'MEDIUM',
                'detail': 'Error handler combined with src/href — potential error-based redirect',
                'confidence': 0.6,
                'source': 'events',
            })

        return findings

    def _analyze_data_flow(self, body: str) -> List[Dict]:
        findings = []

        # Detect potential second-order XSS
        if re.search(r'JSON\.parse\s*\(\s*(?:localStorage|sessionStorage|document\.cookie)', body, re.I):
            findings.append({
                'type': 'second_order_xss',
                'severity': 'HIGH',
                'detail': 'Data from storage parsed as JSON and rendered — potential second-order XSS',
                'confidence': 0.7,
                'source': 'data_flow',
            })

        # Detect DOM clobbering vectors
        if re.search(r'getElementById|getElementsByName', body, re.I):
            if re.search(r'\.\s*(?:src|href|action)\s*=', body, re.I):
                findings.append({
                    'type': 'dom_clobbering',
                    'severity': 'MEDIUM',
                    'detail': 'DOM element attributes used — potential DOM clobbering vector',
                    'confidence': 0.5,
                    'source': 'data_flow',
                })

        return findings

    def _analyze_auth_patterns(self, body: str) -> List[Dict]:
        findings = []

        auth_checks_on_cookie = [
            (r'document\.cookie\s*[^;]*(?:admin|role|privilege|auth|isAdmin|isAuthenticated)',
             'Cookie used for authentication/authorization decisions — trivially forgeable', 'CRITICAL'),
            (r'if\s*\([^)]*document\.cookie[^)]*(?:admin|role|privilege)',
             'Client-side role checking via cookie — can be modified by user', 'CRITICAL'),
            (r'document\.cookie\s*=.*(?:from|get|param|query|search)',
             'Cookie manipulation via URL parameters — potential auth injection', 'HIGH'),
            (r'window\.location\s*=.*document\.cookie',
             'Client-side redirect based on cookie value — potential open redirect', 'MEDIUM'),
        ]
        for pattern, desc, severity in auth_checks_on_cookie:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'client_side_auth',
                    'severity': severity,
                    'detail': desc,
                    'confidence': 0.85,
                    'source': 'auth',
                })

        cookie_no_httponly = re.findall(r'document\.cookie\s*=\s*["\']([^"\']+)', body, re.I)
        for cookie_val in cookie_no_httponly:
            if 'httponly' not in cookie_val.lower() and re.search(r'token|session|auth|sid|jwt', cookie_val, re.I):
                findings.append({
                    'type': 'cookie_no_httponly',
                    'severity': 'HIGH',
                    'detail': f'Auth cookie set without HttpOnly flag — accessible to JavaScript/XSS: {cookie_val[:80]}',
                    'confidence': 0.85,
                    'source': 'auth',
                })

        storage_auth_patterns = [
            (r'localStorage\.setItem\s*\(\s*["\'][^"\']*(?:token|auth|jwt|session|bearer)[^"\']*["\']',
             'Auth token stored in localStorage — accessible to XSS, not cleared on tab close'),
            (r'sessionStorage\.setItem\s*\(\s*["\'][^"\']*(?:token|auth|jwt|session|bearer)[^"\']*["\']',
             'Auth token stored in sessionStorage — accessible to XSS'),
        ]
        for pattern, desc in storage_auth_patterns:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'auth_in_storage',
                    'severity': 'HIGH',
                    'detail': desc,
                    'confidence': 0.8,
                    'source': 'auth',
                })

        if re.search(r'(?:password|passwd|pwd)\s*(?:===?|!==?|\.equals)\s*["\'][^"\']+["\']', body, re.I):
            findings.append({
                'type': 'client_side_password',
                'severity': 'CRITICAL',
                'detail': 'Password comparison in client-side JavaScript — hardcoded or predictable password',
                'confidence': 0.9,
                'source': 'auth',
            })

        admin_cred_patterns = [
            (r'["\']admin["\']\s*[:=]\s*["\'][^"\']{3,}["\']', 'Hardcoded admin username/password in JavaScript'),
            (r'(?:username|user)\s*[:=]\s*["\']admin["\']', 'Hardcoded admin credential assignment'),
        ]
        for pattern, desc in admin_cred_patterns:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'hardcoded_admin_creds',
                    'severity': 'CRITICAL',
                    'detail': desc,
                    'confidence': 0.85,
                    'source': 'auth',
                })

        if re.search(r'atob\s*\([^)]*(?:token|auth|jwt|session)', body, re.I):
            findings.append({
                'type': 'jwt_client_decode',
                'severity': 'MEDIUM',
                'detail': 'JWT/auth token decoded client-side via atob() — token contents exposed to user',
                'confidence': 0.75,
                'source': 'auth',
            })

        auth_bypass_url = [
            (r'(?:url|search|query|param).*?(?:admin|role|debug|test)\s*===?\s*["\'](?:true|1|yes)["\']',
             'Auth bypass via URL parameter — role/flag set from query string', 'CRITICAL'),
            (r'get\s*\(\s*["\'](?:admin|role|debug|superuser)["\']',
             'Admin/role flag retrieved from URL parameters', 'HIGH'),
        ]
        for pattern, desc, severity in auth_bypass_url:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'auth_bypass_url',
                    'severity': severity,
                    'detail': desc,
                    'confidence': 0.8,
                    'source': 'auth',
                })

        return findings

    def _analyze_business_logic(self, body: str) -> List[Dict]:
        findings = []

        price_patterns = [
            (r'(?:price|amount|total|cost|subtotal|fee)\s*[:=]\s*\d+',
             'Price/amount stored in JavaScript variable — can be modified via DevTools', 'CRITICAL'),
            (r'var\s+(?:price|amount|total|cost)\s*=\s*\d+',
             'Price variable assignment — client-side price manipulation possible', 'CRITICAL'),
        ]
        for pattern, desc, severity in price_patterns:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'client_side_price',
                    'severity': severity,
                    'detail': desc,
                    'confidence': 0.75,
                    'source': 'business_logic',
                })

        discount_patterns = [
            (r'(?:discount|coupon|promo|voucher)\s*[:=]\s*["\'][^"\']+["\']',
             'Discount/coupon code hardcoded in client-side code', 'HIGH'),
            (r'(?:coupon|promo|voucher)Code\s*[:=]\s*["\'][^"\']+["\']',
             'Promotional code found in client-side source', 'HIGH'),
        ]
        for pattern, desc, sev in discount_patterns:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'hardcoded_discount',
                    'severity': 'HIGH',
                    'detail': desc,
                    'confidence': 0.8,
                    'source': 'business_logic',
                })

        step_validation = [
            (r'(?:step|stage|page|wizard)\s*[:=]\s*(?:localStorage|sessionStorage|cookie)',
             'Multi-step wizard state in client-side storage — step validation can be bypassed', 'MEDIUM'),
            (r'(?:currentStep|stepNumber|wizardStep)\s*[:=]\s*\d',
             'Wizard step tracked client-side — potential step bypass', 'MEDIUM'),
        ]
        for pattern, desc, sev in step_validation:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'client_side_step_validation',
                    'severity': 'MEDIUM',
                    'detail': desc,
                    'confidence': 0.7,
                    'source': 'business_logic',
                })

        admin_debug_patterns = [
            (r'(?:debug|admin|test)\s*(?:Mode|Panel|View)\s*[:=]\s*true',
             'Hidden admin/debug functionality enabled in code', 'HIGH'),
            (r'(?:isDebug|debugMode|isAdmin)\s*[:=]\s*true',
             'Debug/admin flag set to true in production code', 'HIGH'),
            (r'["\']/(?:admin|debug|test|internal)["\']',
             'Hidden admin/debug route exposed in client-side code', 'MEDIUM'),
        ]
        for pattern, desc, severity in admin_debug_patterns:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'hidden_admin_debug',
                    'severity': severity,
                    'detail': desc,
                    'confidence': 0.7,
                    'source': 'business_logic',
                })

        rate_limit_client = [
            (r'(?:rateLimit|rate_limit|throttle|cooldown)\s*[:=]\s*(?:localStorage|sessionStorage|var|let|const)',
             'Client-side rate limiting — easily bypassed by clearing storage', 'MEDIUM'),
            (r'(?:lastRequest|requestCount|retryAfter)\s*[:=]\s*\d',
             'Rate limiting tracked client-side — no server enforcement', 'MEDIUM'),
        ]
        for pattern, desc, sev in rate_limit_client:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'client_side_rate_limit',
                    'severity': 'MEDIUM',
                    'detail': desc,
                    'confidence': 0.65,
                    'source': 'business_logic',
                })

        quantity_patterns = [
            (r'(?:quantity|qty|count)\s*[:=]\s*(?!.*(?:Math\.(?:max|floor|ceil|abs)|parseInt|parseFloat))\d',
             'Quantity field without apparent server-side validation', 'MEDIUM'),
            (r'<input[^>]*(?:quantity|qty)[^>]*>',
             'Quantity input field — verify negative values are rejected server-side', 'LOW'),
        ]
        for pattern, desc, severity in quantity_patterns:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'quantity_validation',
                    'severity': severity,
                    'detail': desc,
                    'confidence': 0.5,
                    'source': 'business_logic',
                })

        if re.search(r'<input[^>]*type\s*=\s*["\']number["\'][^>]*(?!min\s*=)', body, re.I):
            findings.append({
                'type': 'negative_number_form',
                'severity': 'MEDIUM',
                'detail': 'Number input without min attribute — negative values may be accepted',
                'confidence': 0.6,
                'source': 'business_logic',
            })

        if re.search(r'(?:parseInt|Number)\s*\([^)]*(?:quantity|amount|price|total|qty)', body, re.I):
            if not re.search(r'Math\.(?:max|floor|ceil|abs)', body, re.I):
                findings.append({
                    'type': 'integer_overflow',
                    'severity': 'MEDIUM',
                    'detail': 'Numeric conversion on financial field without bounds checking — integer overflow potential',
                    'confidence': 0.5,
                    'source': 'business_logic',
                })

        if re.search(r'(?:payment|transfer|purchase|checkout).*?(?:async|await|Promise|setTimeout)', body, re.I | re.DOTALL):
            findings.append({
                'type': 'race_condition_payment',
                'severity': 'HIGH',
                'detail': 'Async payment/transfer operation — potential race condition if not idempotent',
                'confidence': 0.6,
                'source': 'business_logic',
            })

        if re.search(r'(?:Date\.now|new Date|getTime)\s*\([^)]*(?:discount|promo|offer|sale|coupon)', body, re.I):
            findings.append({
                'type': 'time_based_bypass',
                'severity': 'MEDIUM',
                'detail': 'Time-based discount/promo logic using client-side time — clock manipulation possible',
                'confidence': 0.6,
                'source': 'business_logic',
            })

        return findings

    def _analyze_session_management(self, body: str, headers: Dict) -> List[Dict]:
        findings = []

        set_cookie_headers = ''
        for key, val in headers.items():
            if key.lower() == 'set-cookie':
                set_cookie_headers += val + ' '

        session_in_url = re.findall(r'["\']([^"\']*(?:session[_-]?id|sid|phpsessid|jsessionid|asp\.net[_-]?sessionid)[^"\']*)["\']', body, re.I)
        for match in session_in_url:
            if re.search(r'[?&](?:session[_-]?id|sid|phpsessid|jsessionid)\s*=', match, re.I):
                findings.append({
                    'type': 'session_in_url',
                    'severity': 'HIGH',
                    'detail': f'Session token found in URL: {match[:100]}',
                    'confidence': 0.85,
                    'source': 'session',
                })

        logout_patterns = [
            r'logout', r'signout', r'sign-out', r'log-out',
        ]
        for lp in logout_patterns:
            logout_matches = list(re.finditer(lp, body, re.I))
            for match in logout_matches:
                context = body[max(0, match.start()-100):match.end()+200]
                if not re.search(r'(?:invalidate|destroy|clear|remove|delete|expire|\.clear\s*\(\))', context, re.I):
                    if re.search(r'(?:redirect|location|href|window\.location)', context, re.I):
                        findings.append({
                            'type': 'missing_session_invalidation',
                            'severity': 'HIGH',
                            'detail': 'Logout handler appears to redirect without invalidating session — session may remain valid',
                            'confidence': 0.7,
                            'source': 'session',
                        })
                        break

        if re.search(r'(?:session|token|auth|sid).*(?:timeout|expir|ttl|maxAge|max-age)', body, re.I):
            pass
        else:
            if re.search(r'(?:session|token|auth).*(?:setItem|cookie|localStorage)', body, re.I):
                if not re.search(r'(?:expires|max-age|maxAge|expir|timeout|ttl)', set_cookie_headers, re.I):
                    if not re.search(r'(?:expires|max-age|maxAge|expir|timeout|ttl)', body, re.I):
                        findings.append({
                            'type': 'session_no_timeout',
                            'severity': 'MEDIUM',
                            'detail': 'Session token stored without visible timeout/expiry mechanism',
                            'confidence': 0.6,
                            'source': 'session',
                        })

        if re.search(r'(?:maxSessions|max_session|sessionLimit|concurrentSession)\s*[:=]\s*(?:0|null|false|-1)', body, re.I):
            findings.append({
                'type': 'concurrent_sessions_allowed',
                'severity': 'LOW',
                'detail': 'Concurrent session limit explicitly disabled — multiple logins allowed',
                'confidence': 0.6,
                'source': 'session',
            })

        if re.search(r'(?:session|token|sid)\s*[:=]\s*(?!.*(?:change|rotate|new|refresh))', body, re.I):
            if re.search(r'(?:login|auth|signin).*?(?:session|token|sid)', body, re.I | re.DOTALL):
                if not re.search(r'(?:new[_-]?session|rotate|regenerat|refresh[_-]?token)', body, re.I):
                    findings.append({
                        'type': 'session_fixation_risk',
                        'severity': 'MEDIUM',
                        'detail': 'Session token may not change after authentication — session fixation risk',
                        'confidence': 0.5,
                        'source': 'session',
                    })

        return findings

    def summarize(self, findings: List[Dict]) -> str:
        if not findings:
            return "No code-level issues found."

        by_severity = {}
        for f in findings:
            sev = f['severity']
            by_severity.setdefault(sev, []).append(f)

        lines = [f"Code analysis found {len(findings)} issues:"]
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
            if sev in by_severity:
                lines.append(f"\n  {sev} ({len(by_severity[sev])}):")
                for f in by_severity[sev]:
                    lines.append(f"    - {f['detail']}")
        return "\n".join(lines)
