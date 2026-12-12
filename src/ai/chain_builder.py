from typing import Dict, List, Any


class ChainBuilder:
    """Combines multiple low-severity findings into critical attack chains.
    This is how real attackers think — chain small bugs into big exploits."""

    CHAINS = [
        {
            'name': 'Account Takeover via CSRF + Missing Rate Limit',
            'requires': ['csrf_missing', 'rate_limit_missing'],
            'severity': 'CRITICAL',
            'impact': 'Attacker can brute-force password change without CSRF protection',
            'cvss': 9.5,
            'steps': [
                '1. Craft malicious page with hidden form targeting password change',
                '2. Send link to victim (phishing)',
                '3. Victim visits page → password changed via CSRF',
                '4. No rate limit = unlimited attempts until success',
            ],
        },
        {
            'name': 'Mass Data Harvesting via IDOR + Monitor Leak',
            'requires': ['idor', 'info_leak'],
            'severity': 'CRITICAL',
            'impact': 'Enumerate all user data by iterating sequential IDs',
            'cvss': 9.8,
            'steps': [
                '1. Find sequential ID endpoint (e.g., /api/user?id=1)',
                '2. Iterate IDs 1-10000 to dump all user data',
                '3. Info leak reveals internal data structure',
                '4. Complete database extraction possible',
            ],
        },
        {
            'name': 'XSS to Account Takeover via Missing CSP',
            'requires': ['xss', 'clickjacking'],
            'severity': 'CRITICAL',
            'impact': 'Inject persistent XSS through iframe overlay attack',
            'cvss': 9.0,
            'steps': [
                '1. No CSP = any injected script executes',
                '2. No X-Frame-Options = page can be iframed',
                '3. Create phishing iframe overlay on login page',
                '4. Steal credentials or session tokens',
            ],
        },
        {
            'name': 'API Key Theft via CORS + Info Leak',
            'requires': ['cors_misconfig', 'info_leak'],
            'severity': 'HIGH',
            'impact': 'Steal API keys from authenticated users via cross-origin request',
            'cvss': 8.5,
            'steps': [
                '1. CORS wildcard allows any origin to read responses',
                '2. Info leak exposes API key format/pattern',
                '3. Malicious page makes cross-origin API request',
                '4. Read response and extract API keys',
            ],
        },
        {
            'name': 'SSRF to Internal Network via Missing Auth',
            'requires': ['ssrf', 'auth_bypass'],
            'severity': 'CRITICAL',
            'impact': 'Access internal services through server-side request forgery',
            'cvss': 9.5,
            'steps': [
                '1. Auth bypass allows access to webhook/config endpoint',
                '2. Set webhook URL to internal service (e.g., 169.254.169.254)',
                '3. Server makes request to internal metadata service',
                '4. Extract cloud credentials, database passwords, etc.',
            ],
        },
        {
            'name': 'Session Hijacking via Cookie Flags + Open Redirect',
            'requires': ['session_fixation', 'open_redirect'],
            'severity': 'HIGH',
            'impact': 'Steal session cookies through redirect to attacker domain',
            'cvss': 8.0,
            'steps': [
                '1. Session cookie lacks Secure/HttpOnly flags',
                '2. Open redirect allows redirect to attacker.com',
                '3. Craft URL: site.com/redirect?url=attacker.com',
                '4. Cookie sent to attacker domain via redirect',
            ],
        },
        {
            'name': 'Full Database Dump via SQLi + Missing Rate Limit',
            'requires': ['sqli', 'rate_limit_missing'],
            'severity': 'CRITICAL',
            'impact': 'Extract entire database via SQL injection with no throttling',
            'cvss': 9.8,
            'steps': [
                '1. SQL injection found in search/parameter',
                '2. No rate limit = unlimited injection attempts',
                '3. Use UNION-based or blind SQLi to extract data',
                '4. Complete database compromise',
            ],
        },
        {
            'name': 'Phishing via Open Redirect + Clickjacking',
            'requires': ['open_redirect', 'clickjacking'],
            'severity': 'HIGH',
            'impact': 'Create convincing phishing attack using legitimate domain',
            'cvss': 7.5,
            'steps': [
                '1. Open redirect allows redirect to phishing page',
                '2. Clickjacking overlays legitimate login on phishing page',
                '3. Victim sees real domain URL + legitimate-looking page',
                '4. Credentials captured by attacker',
            ],
        },
        {
            'name': 'Privilege Escalation via IDOR + CSRF',
            'requires': ['idor', 'csrf_missing'],
            'severity': 'CRITICAL',
            'impact': 'Change other users\' roles or permissions',
            'cvss': 9.0,
            'steps': [
                '1. IDOR exposes user management endpoint with sequential IDs',
                '2. No CSRF protection on role change endpoint',
                '3. Craft malicious page: /api/role?user_id=2&role=admin',
                '4. Admin visits page → victim gets admin role',
            ],
        },
        {
            'name': 'Data Exfiltration via CORS + Sensitive Data',
            'requires': ['cors_misconfig', 'sensitive_data_exposure'],
            'severity': 'CRITICAL',
            'impact': 'Exfiltrate PII and sensitive data via cross-origin requests',
            'cvss': 9.0,
            'steps': [
                '1. CORS wildcard allows reading responses from any origin',
                '2. API returns sensitive data (emails, phones, PII)',
                '3. Malicious page reads all user data cross-origin',
                '4. Mass PII exfiltration',
            ],
        },
        {
            'name': 'Admin Access via Cookie Manipulation + Missing CSRF',
            'requires': ['session_fixation', 'csrf_missing'],
            'severity': 'CRITICAL',
            'impact': 'Set admin cookie via JavaScript, access admin panel without authentication',
            'cvss': 9.5,
            'steps': [
                '1. Victim visits malicious page that sets document.cookie = "user_id=1; role=admin"',
                '2. Cookie has no HttpOnly flag — JavaScript can modify it',
                '3. No CSRF protection — cookie manipulation request succeeds',
                '4. Victim redirected to /admin/dashboard with forged admin cookie',
                '5. Server trusts client-side cookie — admin access granted',
            ],
        },
        {
            'name': 'Account Takeover via Session Fixation + Open Redirect',
            'requires': ['session_fixation', 'open_redirect'],
            'severity': 'CRITICAL',
            'impact': 'Fixate session cookie, then redirect victim to attacker site with valid session',
            'cvss': 9.0,
            'steps': [
                '1. Attacker creates session and gets PHPSESSID cookie',
                '2. Attacker sends victim link: site.com/login?PHPSESSID=attacker_session',
                '3. Victim logs in — server doesn\'t regenerate session',
                '4. Attacker now has valid session for victim\'s account',
                '5. Open redirect used to hide malicious URL in phishing',
            ],
        },
        {
            'name': 'Financial Fraud via Business Logic + Missing Validation',
            'requires': ['idor', 'csrf_missing'],
            'severity': 'CRITICAL',
            'impact': 'Modify transaction amounts, negative quantity, or skip payment steps',
            'cvss': 9.5,
            'steps': [
                '1. Find transaction endpoint with predictable ID (IDOR)',
                '2. Modify amount parameter to negative value (no server validation)',
                '3. No CSRF protection — forged request succeeds',
                '4. Negative amount = money credited to attacker instead of debited',
                '5. Repeat for unlimited money generation',
            ],
        },
        {
            'name': 'Privilege Escalation via Cookie Role + XSS',
            'requires': ['session_fixation', 'xss'],
            'severity': 'CRITICAL',
            'impact': 'Inject XSS that modifies cookie to escalate privileges',
            'cvss': 9.0,
            'steps': [
                '1. Find XSS vulnerability in any page',
                '2. Inject: document.cookie = "role=admin; path=/"',
                '3. Cookie has no HttpOnly — XSS can modify it',
                '4. User visits page — cookie set to admin role',
                '5. All subsequent requests use admin cookie — full access',
            ],
        },
        {
            'name': 'Data Exfiltration via CORS + Cookie Leak',
            'requires': ['cors_misconfig', 'session_fixation'],
            'severity': 'CRITICAL',
            'impact': 'Steal session cookies via cross-origin request with CORS wildcard',
            'cvss': 9.0,
            'steps': [
                '1. CORS wildcard allows any origin to read responses',
                '2. Session cookie has no SameSite attribute',
                '3. Malicious page makes cross-origin request to API',
                '4. Browser sends session cookie with request (no SameSite)',
                '5. Malicious page reads response — full account access',
            ],
        },
        {
            'name': 'Admin Panel Takeover via Clickjacking + CSRF',
            'requires': ['clickjacking', 'csrf_missing'],
            'severity': 'CRITICAL',
            'impact': 'Trick admin into performing actions via invisible iframe overlay',
            'cvss': 9.0,
            'steps': [
                '1. Admin panel has no X-Frame-Options — can be iframed',
                '2. Create invisible iframe overlay on attacker site',
                '3. Position "Click here to win!" button over admin\'s "Delete User" button',
                '4. Admin clicks — CSRF request sent to delete user/change settings',
                '5. No CSRF token — request succeeds',
            ],
        },
        {
            'name': 'Full Account Takeover via Missing Auth + IDOR',
            'requires': ['idor', 'info_leak'],
            'severity': 'CRITICAL',
            'impact': 'Access any user\'s data and modify their account without authentication',
            'cvss': 9.8,
            'steps': [
                '1. API endpoint has no authentication check',
                '2. Sequential IDs allow enumeration (IDOR)',
                '3. GET /api/users/1 returns full user data including email',
                '4. POST /api/users/1 with new password — password changed',
                '5. Login with new password — full account takeover',
            ],
        },
    ]

    def find_chains(self, vuln_types: List[str]) -> List[Dict]:
        found = []
        vuln_set = set(vuln_types)

        for chain in self.CHAINS:
            required = set(chain['requires'])
            if required.issubset(vuln_set):
                matched = []
                missing = []
                for r in chain['requires']:
                    matched.append(r)
                found.append({
                    'name': chain['name'],
                    'severity': chain['severity'],
                    'impact': chain['impact'],
                    'cvss': chain['cvss'],
                    'steps': chain['steps'],
                    'matched_vulns': matched,
                    'missing_vulns': missing,
                })

        found.sort(key=lambda x: x['cvss'], reverse=True)
        return found

    def suggest_next_steps(self, vuln_types: List[str]) -> List[Dict]:
        suggestions = []
        vuln_set = set(vuln_types)

        for chain in self.CHAINS:
            required = set(chain['requires'])
            matched = required & vuln_set
            missing = required - vuln_set

            if matched and missing:
                suggestions.append({
                    'chain': chain['name'],
                    'have': list(matched),
                    'need': list(missing),
                    'would_create': chain['severity'],
                    'cvss': chain['cvss'],
                })

        suggestions.sort(key=lambda x: x['cvss'], reverse=True)
        return suggestions[:5]

    def format_report(self, chains: List[Dict], suggestions: List[Dict] = None) -> str:
        if not chains:
            report = "No attack chains found from current findings.\n"
            if suggestions:
                report += "\nPartial chains (need more findings):\n"
                for s in suggestions:
                    report += f"  - {s['chain']}: have {s['have']}, need {s['need']}\n"
            return report

        report = f"Found {len(chains)} attack chain(s):\n\n"
        for i, chain in enumerate(chains, 1):
            report += f"{'='*60}\n"
            report += f"CHAIN {i}: {chain['name']}\n"
            report += f"Severity: {chain['severity']} | CVSS: {chain['cvss']}\n"
            report += f"Impact: {chain['impact']}\n"
            report += f"Required vulns: {', '.join(chain['matched_vulns'])}\n"
            report += f"\nAttack steps:\n"
            for step in chain['steps']:
                report += f"  {step}\n"
            report += "\n"

        if suggestions:
            report += f"\n{'='*60}\n"
            report += "SUGGESTIONS — Find these to complete chains:\n"
            for s in suggestions:
                report += f"  - {s['chain']}: need {s['need']} (would create {s['would_create']})\n"

        return report
