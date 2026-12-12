import re
from typing import Dict, List, Any
from urllib.parse import urlparse


class LogicMapper:
    """Maps business logic flows to find logic flaws.
    
    Detects:
    - Multi-step processes that can be skipped
    - Price/quantity manipulation points
    - Authentication flow weaknesses
    - Authorization bypass opportunities
    """

    def analyze_flow(self, url: str, body: str, headers: Dict) -> List[Dict]:
        """Analyze page for business logic issues."""
        findings = []
        
        findings.extend(self._detect_step_bypass(body))
        findings.extend(self._detect_price_manipulation(body))
        findings.extend(self._detect_quantity_issues(body))
        findings.extend(self._detect_auth_flow(body))
        findings.extend(self._detect_state_management(body))
        findings.extend(self._detect_client_side_validation(body))
        
        return findings

    def _detect_step_bypass(self, body: str) -> List[Dict]:
        """Detect multi-step processes that can be bypassed."""
        findings = []
        
        # Step indicators
        step_patterns = [
            (r'step\s*[:=]\s*(\d+)', 'Step parameter'),
            (r'stage\s*[:=]\s*(\d+)', 'Stage parameter'),
            (r'phase\s*[:=]\s*(\d+)', 'Phase parameter'),
            (r'wizard[_-]?step\s*[:=]\s*(\d+)', 'Wizard step'),
            (r'checkout[_-]?step\s*[:=]\s*(\d+)', 'Checkout step'),
        ]
        
        for pattern, desc in step_patterns:
            matches = re.findall(pattern, body, re.I)
            if matches:
                steps = [int(m) for m in matches]
                findings.append({
                    'type': 'step_tracking',
                    'severity': 'HIGH',
                    'detail': f'{desc} found: {steps} — may be possible to skip steps',
                    'confidence': 0.7,
                    'test': f'Modify step value to skip directly to final step',
                })
        
        return findings

    def _detect_price_manipulation(self, body: str) -> List[Dict]:
        """Detect price/amount fields that can be manipulated."""
        findings = []
        
        price_patterns = [
            (r'(?:name|id)=["\']*(?:price|amount|total|cost|fee)["\']*', 'Price field'),
            (r'(?:name|id)=["\']*(?:discount|coupon|promo)["\']*', 'Discount field'),
            (r'(?:name|id)=["\']*(?:quantity|qty|count)["\']*', 'Quantity field'),
            (r'var\s+(?:price|amount|total|cost)\s*=\s*(\d+)', 'JavaScript price variable'),
        ]
        
        for pattern, desc in price_patterns:
            matches = re.findall(pattern, body, re.I)
            if matches:
                findings.append({
                    'type': 'price_manipulation',
                    'severity': 'CRITICAL',
                    'detail': f'{desc} found — may be modifiable via DevTools or intercept',
                    'confidence': 0.8,
                    'test': 'Change value via Burp Suite or browser DevTools',
                })
        
        return findings

    def _detect_quantity_issues(self, body: str) -> List[Dict]:
        """Detect quantity fields that accept invalid values."""
        findings = []
        
        if re.search(r'(?:name|id)=["\']*(?:quantity|qty)["\']*', body, re.I):
            # Check if min/max validation exists
            has_min = re.search(r'min\s*=\s*["\']*(\d+)', body, re.I)
            has_max = re.search(r'max\s*=\s*["\']*(\d+)', body, re.I)
            
            if not has_min:
                findings.append({
                    'type': 'negative_quantity',
                    'severity': 'HIGH',
                    'detail': 'Quantity field without minimum validation — may accept negative values',
                    'confidence': 0.7,
                    'test': 'Set quantity to -1 and check if credit is applied',
                })
            
            if not has_max:
                findings.append({
                    'type': 'unlimited_quantity',
                    'severity': 'MEDIUM',
                    'detail': 'Quantity field without maximum validation',
                    'confidence': 0.6,
                    'test': 'Set quantity to 999999 and check behavior',
                })
        
        return findings

    def _detect_auth_flow(self, body: str) -> List[Dict]:
        """Detect authentication flow issues."""
        findings = []
        
        # Password field without autocomplete off
        if 'type="password"' in body.lower():
            if 'autocomplete="off"' not in body.lower():
                findings.append({
                    'type': 'password_autocomplete',
                    'severity': 'LOW',
                    'detail': 'Password field without autocomplete="off"',
                    'confidence': 0.6,
                })
            
            # Check for "remember me" without secure implementation
            if 'remember' in body.lower():
                findings.append({
                    'type': 'remember_me',
                    'severity': 'MEDIUM',
                    'detail': 'Remember me functionality detected — check token security',
                    'confidence': 0.5,
                })
        
        # OAuth flow
        if 'oauth' in body.lower() or 'social login' in body.lower():
            findings.append({
                'type': 'oauth_flow',
                'severity': 'MEDIUM',
                'detail': 'OAuth/social login detected — check redirect_uri validation',
                'confidence': 0.5,
            })
        
        return findings

    def _detect_state_management(self, body: str) -> List[Dict]:
        """Detect client-side state management issues."""
        findings = []
        
        # localStorage for sensitive data
        sensitive_keys = ['token', 'auth', 'session', 'user', 'admin', 'role', 'password']
        storage_set = re.findall(r'localStorage\.setItem\s*\(\s*["\']([^"\']+)', body, re.I)
        for key in storage_set:
            if any(s in key.lower() for s in sensitive_keys):
                findings.append({
                    'type': 'sensitive_localstorage',
                    'severity': 'HIGH',
                    'detail': f'Sensitive data in localStorage: {key} — accessible to XSS',
                    'confidence': 0.8,
                })
        
        # sessionStorage for sensitive data
        session_set = re.findall(r'sessionStorage\.setItem\s*\(\s*["\']([^"\']+)', body, re.I)
        for key in session_set:
            if any(s in key.lower() for s in sensitive_keys):
                findings.append({
                    'type': 'sensitive_sessionstorage',
                    'severity': 'MEDIUM',
                    'detail': f'Sensitive data in sessionStorage: {key}',
                    'confidence': 0.7,
                })
        
        return findings

    def _detect_client_side_validation(self, body: str) -> List[Dict]:
        """Detect client-side only validation."""
        findings = []
        
        # Check for validation only in JavaScript
        js_validation = re.findall(r'(?:if|while)\s*\([^)]*(?:validate|check|verify)[^)]*\)', body, re.I)
        if js_validation:
            # Check if there's also server-side validation indicators
            server_validation = re.findall(r'(?:server|backend|api).*?(?:validate|verify|check)', body, re.I)
            if not server_validation:
                findings.append({
                    'type': 'client_only_validation',
                    'severity': 'HIGH',
                    'detail': f'Client-side validation only ({len(js_validation)} checks) — no server-side validation detected',
                    'confidence': 0.6,
                    'test': 'Bypass JavaScript validation and submit directly to API',
                })
        
        return findings
