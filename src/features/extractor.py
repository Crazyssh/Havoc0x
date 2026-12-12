import re
import json
import math
from collections import Counter
from urllib.parse import urlparse, parse_qs
from typing import Dict, List, Any, Optional


VULN_CATEGORIES = {
    0: "secure",
    1: "xss",
    2: "sqli",
    3: "csrf_missing",
    4: "idor",
    5: "info_leak",
    6: "misconfig",
    7: "auth_bypass",
    8: "ssrf",
    9: "open_redirect",
    10: "session_fixation",
    11: "clickjacking",
    12: "cors_misconfig",
    13: "rate_limit_missing",
    14: "sensitive_data_exposure",
    15: "host_header_spoof",
    16: "mass_assignment",
    17: "command_injection",
    18: "hardcoded_credentials",
    19: "unauthenticated_access",
}

SEVERITY_MAP = {
    "secure": 0,
    "xss": 3,
    "sqli": 4,
    "csrf_missing": 3,
    "idor": 3,
    "info_leak": 2,
    "misconfig": 2,
    "auth_bypass": 4,
    "ssrf": 3,
    "open_redirect": 2,
    "session_fixation": 2,
    "clickjacking": 2,
    "cors_misconfig": 3,
    "rate_limit_missing": 2,
    "sensitive_data_exposure": 3,
    "host_header_spoof": 4,
    "mass_assignment": 4,
    "command_injection": 4,
    "hardcoded_credentials": 4,
    "unauthenticated_access": 4,
}

XSS_PATTERNS = [
    r'<script[^>]*>.*?</script>',
    r'javascript\s*:',
    r'on\w+\s*=\s*["\']',
    r'eval\s*\(',
    r'document\.(cookie|write|location)',
    r'innerHTML\s*=',
    r'<img[^>]+onerror',
    r'<svg[^>]+onload',
    r'alert\s*\(',
    r'<iframe[^>]*>',
    r'data\s*:\s*text/html',
    r'<body[^>]+onload',
    r'<input[^>]+onfocus',
    r'<details[^>]+ontoggle',
    r'<marquee[^>]+onstart',
]

SQLI_PATTERNS = [
    r"('\s*(OR|AND)\s*')",
    r'(UNION\s+SELECT)',
    r'(SELECT\s+.*\s+FROM)',
    r'(INSERT\s+INTO)',
    r'(UPDATE\s+.*\s+SET)',
    r'(DELETE\s+FROM)',
    r'(DROP\s+TABLE)',
    r'(\bSLEEP\s*\()',
    r'(\bBENCHMARK\s*\()',
    r'(LOAD_FILE\s*\()',
    r'(INTO\s+OUTFILE)',
    r'(1\s*=\s*1)',
    r"(';\s*--)",
    r'(\bEXEC\s*\()',
    r'(0x[0-9a-fA-F]+)',
    r'(\bWAITFOR\s+DELAY)',
    r'(\bDBMS_PIPE\.RECEIVE_MESSAGE)',
    r'(\bPG_SLEEP\s*\()',
    r'(\bGENERATE_SERIES\s*\()',
    r'(\bEXTRACTVALUE\s*\()',
    r'(\bUPDATEXML\s*\()',
]

SENSITIVE_PATHS = [
    '/admin', '/wp-admin', '/phpmyadmin', '/.env', '/.git',
    '/config', '/backup', '/database', '/db', '/debug',
    '/api-docs', '/swagger', '/graphql', '/.htaccess',
    '/.htpasswd', '/wp-config.php', '/server-status',
    '/server-info', '/.DS_Store', '/robots.txt', '/sitemap.xml',
    '/crossdomain.xml', '/.well-known/', '/trace', '/elmah.axd',
    '/actuator', '/actuator/health', '/.aws/', '/.ssh/',
    '/api/settings', '/api/keys', '/api/providers', '/api/users',
    '/api/config', '/api/admin', '/api/auth', '/api/usage',
    '/api/shutdown', '/api/export', '/api/import', '/api/tunnel',
    '/api/cli-tools', '/api/mcp', '/api/oauth', '/api/version',
    '/.git/config', '/.git/HEAD', '/.svn/entries', '/WEB-INF/web.xml',
    '/phpinfo.php', '/info.php', '/test.php', '/debug.php',
    '/actuator/env', '/actuator/configprops', '/actuator/beans',
    '/metrics', '/prometheus', '/health', '/status', '/info',
    '/graphql/console', '/graphiql', '/altair',
]

SECURITY_HEADERS_EXPECTED = [
    'content-security-policy',
    'x-frame-options',
    'strict-transport-security',
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
    'x-xss-protection',
]

JS_DANGER_PATTERNS = [
    r'eval\s*\(',
    r'Function\s*\(',
    r'document\.write\s*\(',
    r'innerHTML\s*=',
    r'outerHTML\s*=',
    r'insertAdjacentHTML',
    r'\.html\s*\(',
    r'dangerouslySetInnerHTML',
    r'v-html',
    r'\\u00[0-9a-fA-F]{2}',
    r'String\.fromCharCode',
    r'atob\s*\(',
    r'base64',
    r'\bchild_process\b',
    r'\bspawn\s*\(',
    r'\bexec\s*\(',
    r'\bexecSync\s*\(',
    r'\brequire\s*\(\s*["\']child_process',
    r'\bos\.system\s*\(',
    r'\bsubprocess\.\w+\s*\(',
]

API_ENDPOINT_PATTERNS = [
    r'["\']/(api|v\d+)/[^"\']+["\']',
    r'fetch\s*\(\s*["\'][^"\']+["\']',
    r'\.ajax\s*\(\s*\{[^}]*url\s*:\s*["\'][^"\']+["\']',
    r'XMLHttpRequest',
    r'axios\.\w+\s*\(\s*["\'][^"\']+["\']',
    r'\$http\.\w+\s*\(\s*["\'][^"\']+["\']',
    r'endpoint\s*[:=]\s*["\'][^"\']+["\']',
]

HOST_HEADER_SPOOF_PATTERNS = [
    r'x-forwarded-host',
    r'x-real-ip',
    r'x-forwarded-for',
    r'x-original-url',
    r'x-rewrite-url',
    r'forwarded\s*:',
    r'x-client-ip',
    r'x-custom-ip',
    r'cf-connecting-ip',
    r'true-client-ip',
]

COMMAND_INJECTION_PATTERNS = [
    r'\bchild_process\b',
    r'\bspawn\s*\(',
    r'\bexec\s*\(',
    r'\bexecSync\s*\(',
    r'\bexecFile\s*\(',
    r'\bexecFileSync\s*\(',
    r'\bfork\s*\(',
    r'\bos\.system\s*\(',
    r'\bos\.popen\s*\(',
    r'\bsubprocess\.(call|run|Popen|check_output)\s*\(',
    r'\bcommands?\.(getoutput|getstatusoutput)\s*\(',
    r'\bshell_exec\s*\(',
    r'\bsystem\s*\(',
    r'\bpassthru\s*\(',
    r'\bproc_open\s*\(',
    r'\bpopen\s*\(',
    r'\bRuntime\.getRuntime\(\)\.exec\s*\(',
    r'\bProcessBuilder\s*\(',
    r'\bcmd\.exe\b',
    r'\b/bin/sh\b',
    r'\b/bin/bash\b',
    r'\bping\s+-c\b',
    r'\bwget\s+',
    r'\bcurl\s+',
    r'\bnc\s+-',
    r'\bnetcat\b',
]

HARDCODED_CREDENTIAL_PATTERNS = [
    r'password\s*[:=]\s*["\'][^"\']{3,}["\']',
    r'secret\s*[:=]\s*["\'][^"\']{8,}["\']',
    r'api[_-]?key\s*[:=]\s*["\'][^"\']{8,}["\']',
    r'access[_-]?token\s*[:=]\s*["\'][^"\']{8,}["\']',
    r'private[_-]?key\s*[:=]\s*["\']',
    r'client[_-]?secret\s*[:=]\s*["\'][^"\']{8,}["\']',
    r'auth[_-]?token\s*[:=]\s*["\'][^"\']{8,}["\']',
    r'AWS_ACCESS_KEY_ID',
    r'AWS_SECRET_ACCESS_KEY',
    r'AKIA[0-9A-Z]{16}',
    r'sk-[a-zA-Z0-9]{20,}',
    r'ghp_[a-zA-Z0-9]{36}',
    r'glpat-[a-zA-Z0-9\-]{20,}',
    r'xox[bprs]-[a-zA-Z0-9\-]+',
    r'eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.',
    r'default[_-]?password',
    r'change[_-]?me',
    r'123456',
    r'admin:admin',
    r'root:root',
]

MASS_ASSIGNMENT_INDICATORS = [
    r'role\s*[:=]\s*["\']?admin',
    r'is[_-]?admin\s*[:=]\s*true',
    r'permission\s*[:=]\s*["\']?all',
    r'require[_-]?login\s*[:=]\s*false',
    r'auth[_-]?mode\s*[:=]\s*["\']?none',
    r'cloud[_-]?enabled\s*[:=]\s*true',
    r'password\s*[:=]\s*null',
    r'superuser\s*[:=]\s*true',
    r'staff\s*[:=]\s*true',
    r'verified\s*[:=]\s*true',
    r'approved\s*[:=]\s*true',
    r'balance\s*[:=]\s*\d{4,}',
]

SSRF_BYPASS_PATTERNS = [
    r'0x7f000001',
    r'0177\.0\.0\.1',
    r'2130706433',
    r'127\.0\.0\.1',
    r'0\.0\.0\.0',
    r'169\.254\.169\.254',
    r'\[::1\]',
    r'\[::ffff:',
    r'\[0:0:0:0:0:ffff:',
    r'localhost',
    r'10\.\d+\.\d+\.\d+',
    r'172\.(1[6-9]|2\d|3[01])\.\d+\.\d+',
    r'192\.168\.\d+\.\d+',
    r'metadata\.google\.internal',
    r'169\.254\.169\.254/metadata',
    r'/latest/meta-data',
    r'/computeMetadata/v1',
]

CORS_WEAK_ORIGINS = ['*', 'null']


def compute_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def extract_url_features(url: str) -> Dict[str, Any]:
    parsed = urlparse(url)
    path = parsed.path or ""
    query = parsed.query or ""
    params = parse_qs(query)

    has_ssrf_bypass = 0
    for pattern in SSRF_BYPASS_PATTERNS:
        if re.search(pattern, url, re.IGNORECASE):
            has_ssrf_bypass = 1
            break

    has_cmd_injection_url = 0
    cmd_chars = ['|', ';', '`', '$(', '${', '&&', '||', '\n', '\r']
    if any(c in url for c in cmd_chars):
        has_cmd_injection_url = 1

    return {
        "url_length": len(url),
        "path_depth": len([p for p in path.split("/") if p]),
        "has_query": 1 if query else 0,
        "num_params": len(params),
        "has_id_param": 1 if any(k in params for k in ["id", "user_id", "uid", "account", "order_id"]) else 0,
        "has_file_extension": 1 if re.search(r'\.\w{1,5}$', path) else 0,
        "is_api_endpoint": 1 if re.search(r'/api/', path) else 0,
        "is_php": 1 if path.endswith(".php") else 0,
        "has_encoded_chars": 1 if "%" in url else 0,
        "special_char_ratio": len(re.findall(r'[^a-zA-Z0-9/._-]', url)) / max(len(url), 1),
        "url_entropy": compute_entropy(url),
        "sensitive_path_match": sum(1 for sp in SENSITIVE_PATHS if sp in path.lower()),
        "has_ssrf_bypass_pattern": has_ssrf_bypass,
        "has_cmd_injection_chars": has_cmd_injection_url,
        "has_internal_ip_in_url": 1 if re.search(r'(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)', url) else 0,
        "has_redirect_param": 1 if any(k in params for k in ["redirect", "return", "next", "url", "goto", "continue", "dest", "destination", "redir"]) else 0,
    }


def extract_header_features(headers: Dict[str, str]) -> Dict[str, Any]:
    headers_lower = {k.lower(): v for k, v in headers.items()}

    missing_headers = []
    for h in SECURITY_HEADERS_EXPECTED:
        if h not in headers_lower:
            missing_headers.append(h)

    server = headers_lower.get("server", "")
    powered_by = headers_lower.get("x-powered-by", "")

    cors_origin = headers_lower.get("access-control-allow-origin", "")
    cors_headers = headers_lower.get("access-control-allow-headers", "")
    cors_methods = headers_lower.get("access-control-allow-methods", "")

    has_host_spoof_headers = 0
    for pattern in HOST_HEADER_SPOOF_PATTERNS:
        if pattern.replace(r'\b', '') in headers_lower:
            has_host_spoof_headers = 1
            break

    xff = headers_lower.get("x-forwarded-for", "")
    xff_multiple = 1 if xff and ',' in xff else 0

    server_disclosure_detail = 0
    if server:
        if re.search(r'(nginx|apache|iis|tomcat|gunicorn|uvicorn|express|caddy)\s*/?\s*[\d.]*', server, re.I):
            server_disclosure_detail = 1

    framework_header = headers_lower.get("x-powered-by", "")
    has_framework_header = 1 if framework_header else 0

    has_debug_header = 1 if any(h in headers_lower for h in ['x-debug', 'x-trace', 'x-request-id', 'x-correlation-id']) else 0

    return {
        "num_headers": len(headers),
        "missing_security_headers": len(missing_headers),
        "missing_security_ratio": len(missing_headers) / len(SECURITY_HEADERS_EXPECTED),
        "has_server_header": 1 if "server" in headers_lower else 0,
        "server_version_disclosed": 1 if re.search(r'[\d.]+', server) else 0,
        "has_x_powered_by": 1 if powered_by else 0,
        "powered_by_discloses_tech": 1 if powered_by else 0,
        "has_cors": 1 if cors_origin else 0,
        "cors_wildcard": 1 if cors_origin == "*" else 0,
        "cors_null_allowed": 1 if cors_origin == "null" else 0,
        "cors_allows_auth_header": 1 if "authorization" in cors_headers.lower() else 0,
        "has_hsts": 1 if "strict-transport-security" in headers_lower else 0,
        "has_csp": 1 if "content-security-policy" in headers_lower else 0,
        "has_x_frame_options": 1 if "x-frame-options" in headers_lower else 0,
        "has_x_content_type": 1 if "x-content-type-options" in headers_lower else 0,
        "has_referrer_policy": 1 if "referrer-policy" in headers_lower else 0,
        "cookie_flags_score": _score_cookie_flags(headers_lower.get("set-cookie", "")),
        "missing_header_list": ",".join(missing_headers),
        "has_host_spoof_headers": has_host_spoof_headers,
        "xff_multiple_proxies": xff_multiple,
        "server_disclosure_detail": server_disclosure_detail,
        "has_framework_header": has_framework_header,
        "has_debug_headers": has_debug_header,
        "has_nextjs_header": 1 if "x-nextjs-cache" in headers_lower else 0,
        "has_cdn_header": 1 if any(h in headers_lower for h in ['cf-ray', 'x-cache', 'x-cdn', 'via', 'x-served-by']) else 0,
    }


def _score_cookie_flags(cookie_str: str) -> float:
    if not cookie_str:
        return 0.0
    score = 0.0
    flags = ["httponly", "secure", "samesite"]
    for flag in flags:
        if flag in cookie_str.lower():
            score += 1.0
    return score / len(flags)


def extract_body_features(body: str, content_type: str = "") -> Dict[str, Any]:
    if not body:
        return _empty_body_features()

    body_lower = body.lower()

    xss_matches = []
    for pattern in XSS_PATTERNS:
        found = re.findall(pattern, body, re.IGNORECASE)
        xss_matches.extend(found)

    sqli_matches = []
    for pattern in SQLI_PATTERNS:
        found = re.findall(pattern, body, re.IGNORECASE)
        sqli_matches.extend(found)

    js_danger = []
    for pattern in JS_DANGER_PATTERNS:
        found = re.findall(pattern, body, re.IGNORECASE)
        js_danger.extend(found)

    api_endpoints = []
    for pattern in API_ENDPOINT_PATTERNS:
        found = re.findall(pattern, body, re.IGNORECASE)
        api_endpoints.extend(found)

    cmd_injection_matches = []
    for pattern in COMMAND_INJECTION_PATTERNS:
        found = re.findall(pattern, body, re.IGNORECASE)
        cmd_injection_matches.extend(found)

    hardcoded_cred_matches = []
    for pattern in HARDCODED_CREDENTIAL_PATTERNS:
        found = re.findall(pattern, body, re.IGNORECASE)
        hardcoded_cred_matches.extend(found)

    mass_assign_matches = []
    for pattern in MASS_ASSIGNMENT_INDICATORS:
        found = re.findall(pattern, body, re.IGNORECASE)
        mass_assign_matches.extend(found)

    forms = re.findall(r'<form[^>]*>', body, re.IGNORECASE)
    inputs = re.findall(r'<input[^>]*>', body, re.IGNORECASE)
    scripts = re.findall(r'<script[^>]*>', body, re.IGNORECASE)
    iframes = re.findall(r'<iframe[^>]*>', body, re.IGNORECASE)

    has_csrf_token = bool(re.search(r'(csrf|_token|authenticity_token|__RequestVerificationToken)', body_lower))

    error_indicators = [
        'sql syntax', 'mysql_', 'postgresql', 'sqlite', 'oracle',
        'syntax error', 'unclosed quotation', 'unterminated',
        'stack trace', 'traceback', 'exception', 'debug',
        'warning:', 'notice:', 'fatal error', 'xdebug',
        'internal server error', '500 error',
        'access denied', 'permission denied', 'unauthorized',
        'enoent', 'eacces', 'eperm', 'spawn', 'child_process',
    ]
    error_leaks = sum(1 for e in error_indicators if e in body_lower)

    email_pattern = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', body)
    ip_pattern = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', body)
    phone_pattern = re.findall(r'\b(?:\+?62|0)[\s-]?\d{2,4}[\s-]?\d{3,4}[\s-]?\d{3,4}\b', body)

    comment_blocks = re.findall(r'<!--.*?-->', body, re.DOTALL)
    comment_has_info = any(re.search(r'(password|key|secret|token|admin|todo|fixme|hack)', c, re.I) for c in comment_blocks)

    has_version_info = 1 if re.search(r'(version|ver|v)\s*[:=]\s*["\']?[\d]+\.[\d]+', body_lower) else 0
    has_api_key_pattern = 1 if re.search(r'(api[_-]?key|apikey|api[_-]?secret)\s*[:=]', body_lower) else 0
    has_default_creds = 1 if re.search(r'(default|admin|root|test|guest)\s*[:/]\s*(admin|password|123|root|test|default|changeme)', body_lower) else 0
    has_tunnel_url = 1 if re.search(r'(trycloudflare\.com|ngrok\.io|localtunnel\.me|serveo\.net|pagekite\.me)', body_lower) else 0
    has_local_only_bypass = 1 if re.search(r'(localhost|127\.0\.0\.1|::1|0\.0\.0\.0)', body_lower) else 0
    has_unprotected_endpoint = 1 if re.search(r'(no[_-]?auth|unauthenticated|public[_-]?api|open[_-]?endpoint)', body_lower) else 0

    return {
        "body_length": len(body),
        "body_entropy": compute_entropy(body[:5000]),
        "num_xss_patterns": len(xss_matches),
        "num_sqli_patterns": len(sqli_matches),
        "num_js_danger_patterns": len(js_danger),
        "num_api_endpoints_found": len(api_endpoints),
        "num_forms": len(forms),
        "num_inputs": len(inputs),
        "num_scripts": len(scripts),
        "num_iframes": len(iframes),
        "has_csrf_token": 1 if has_csrf_token else 0,
        "error_info_leaks": error_leaks,
        "emails_found": len(email_pattern),
        "ips_found": len(ip_pattern),
        "phones_found": len(phone_pattern),
        "comments_with_info": 1 if comment_has_info else 0,
        "num_comments": len(comment_blocks),
        "has_password_field": 1 if 'type="password"' in body_lower else 0,
        "has_file_upload": 1 if 'type="file"' in body_lower else 0,
        "has_hidden_inputs": 1 if 'type="hidden"' in body_lower else 0,
        "inline_event_handlers": len(re.findall(r'on\w+\s*=', body_lower)),
        "external_resources": len(re.findall(r'https?://[^"\'>\s]+', body)),
        "base64_strings": len(re.findall(r'[A-Za-z0-9+/]{20,}={0,2}', body)),
        "num_cmd_injection_patterns": len(cmd_injection_matches),
        "num_hardcoded_cred_patterns": len(hardcoded_cred_matches),
        "num_mass_assignment_indicators": len(mass_assign_matches),
        "has_version_info": has_version_info,
        "has_api_key_pattern": has_api_key_pattern,
        "has_default_creds": has_default_creds,
        "has_tunnel_url": has_tunnel_url,
        "has_local_only_bypass": has_local_only_bypass,
        "has_unprotected_endpoint": has_unprotected_endpoint,
    }


def _empty_body_features() -> Dict[str, Any]:
    return {
        "body_length": 0, "body_entropy": 0.0,
        "num_xss_patterns": 0, "num_sqli_patterns": 0,
        "num_js_danger_patterns": 0, "num_api_endpoints_found": 0,
        "num_forms": 0, "num_inputs": 0, "num_scripts": 0,
        "num_iframes": 0, "has_csrf_token": 0, "error_info_leaks": 0,
        "emails_found": 0, "ips_found": 0, "phones_found": 0,
        "comments_with_info": 0, "num_comments": 0,
        "has_password_field": 0, "has_file_upload": 0,
        "has_hidden_inputs": 0, "inline_event_handlers": 0,
        "external_resources": 0, "base64_strings": 0,
        "num_cmd_injection_patterns": 0, "num_hardcoded_cred_patterns": 0,
        "num_mass_assignment_indicators": 0, "has_version_info": 0,
        "has_api_key_pattern": 0, "has_default_creds": 0,
        "has_tunnel_url": 0, "has_local_only_bypass": 0,
        "has_unprotected_endpoint": 0,
    }


def extract_response_features(status_code: int, response_time: float, body: str) -> Dict[str, Any]:
    auth_bypass_hint = 0
    if 200 <= status_code < 300 and body:
        body_lower = body.lower()
        if any(p in body_lower for p in ['model', 'choices', 'usage', 'provider', 'api_key', 'token']):
            if not any(p in body_lower for p in ['login', 'password', 'sign in', 'unauthorized']):
                auth_bypass_hint = 1

    error_disclosure = 0
    if body:
        body_lower = body.lower()
        if re.search(r'(stack\s*trace|traceback|file\s*:\s*[/\\]|line\s+\d+|at\s+\w+\.\w+\()', body_lower):
            error_disclosure = 1
        if re.search(r'(enoent|eacces|eperm|spawn\s+\w+|child_process|/usr/|/var/|/etc/|c:\\|d:\\)', body_lower):
            error_disclosure = 1

    return {
        "status_code": status_code,
        "is_success": 1 if 200 <= status_code < 300 else 0,
        "is_redirect": 1 if 300 <= status_code < 400 else 0,
        "is_client_error": 1 if 400 <= status_code < 500 else 0,
        "is_server_error": 1 if 500 <= status_code < 600 else 0,
        "response_time_ms": response_time * 1000,
        "is_json": 1 if body.strip().startswith(("{", "[")) else 0,
        "is_html": 1 if "<html" in body.lower()[:500] else 0,
        "body_size_kb": len(body) / 1024,
        "auth_bypass_hint": auth_bypass_hint,
        "error_disclosure_in_response": error_disclosure,
    }


def extract_dns_features(dns_data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "has_mx": 1 if dns_data.get("mx") else 0,
        "has_spf": 1 if dns_data.get("spf") else 0,
        "has_dmarc": 1 if dns_data.get("dmarc") else 0,
        "has_dkim": 1 if dns_data.get("dkim") else 0,
        "has_txt": 1 if dns_data.get("txt") else 0,
        "num_a_records": len(dns_data.get("a", [])),
        "num_cname_records": len(dns_data.get("cname", [])),
        "domain_age_days": dns_data.get("domain_age_days", 0),
        "has_wildcard_cert": 1 if dns_data.get("wildcard_cert") else 0,
    }


def _extract_cookie_features(headers: Dict[str, str]) -> Dict[str, Any]:
    headers_lower = {k.lower(): v for k, v in headers.items()}
    cookie_str = headers_lower.get("set-cookie", "")
    if not cookie_str:
        return {
            "cookie_samesite_none": 0, "cookie_httponly_missing": 0,
            "cookie_secure_missing": 0, "num_cookies": 0,
            "cookie_has_session_id": 0, "cookie_session_path_overbroad": 0,
            "cookie_no_samesite": 0,
        }
    cookie_lower = cookie_str.lower()
    cookies = re.split(r',\s*(?=\w+=)', cookie_str)
    num_cookies = len(cookies)
    session_names = ['phpsessid', 'jsessionid', 'asp.net_sessionid', 'auth_token', 'session', 'sid', 'connect.sid']
    has_session_id = 1 if any(n in cookie_lower for n in session_names) else 0
    samesite_none = 1 if 'samesite=none' in cookie_lower else 0
    httponly_missing = 1 if has_session_id and 'httponly' not in cookie_lower else 0
    secure_missing = 1 if has_session_id and 'secure' not in cookie_lower else 0
    path_overbroad = 1 if has_session_id and re.search(r'path\s*=\s*/\s*[;,]?', cookie_lower) else 0
    no_samesite = 1 if cookie_str and 'samesite' not in cookie_lower else 0
    return {
        "cookie_samesite_none": samesite_none,
        "cookie_httponly_missing": httponly_missing,
        "cookie_secure_missing": secure_missing,
        "num_cookies": num_cookies,
        "cookie_has_session_id": has_session_id,
        "cookie_session_path_overbroad": path_overbroad,
        "cookie_no_samesite": no_samesite,
    }


def _extract_js_features(body: str) -> Dict[str, Any]:
    if not body:
        return {
            "js_uses_postmessage": 0, "js_uses_localstorage": 0,
            "js_dynamic_script_load": 0, "js_prototype_pollution_sink": 0,
            "js_uses_document_domain": 0, "js_websocket_usage": 0,
            "js_uses_eval_variant": 0,
        }
    body_lower = body.lower()
    postmessage = 1 if 'postmessage' in body_lower else 0
    localstorage = 1 if 'localstorage' in body_lower or 'sessionstorage' in body_lower else 0
    dynamic_script = 1 if re.search(r'createelement\s*\(\s*["\']script', body_lower) else 0
    proto_pollution = 1 if re.search(r'(object\.assign|_\.merge|\$\.extend|__proto__|prototype\[)', body_lower) else 0
    doc_domain = 1 if re.search(r'document\.domain\s*=', body_lower) else 0
    websocket = 1 if re.search(r'(websocket|ws://|wss://)', body_lower) else 0
    eval_count = len(re.findall(r'\beval\s*\(', body_lower))
    eval_count += len(re.findall(r'\bFunction\s*\(', body))
    eval_count += len(re.findall(r'new\s+Function\s*\(', body))
    eval_count += len(re.findall(r'setTimeout\s*\(\s*["\']', body, re.IGNORECASE))
    eval_count += len(re.findall(r'setInterval\s*\(\s*["\']', body, re.IGNORECASE))
    return {
        "js_uses_postmessage": postmessage,
        "js_uses_localstorage": localstorage,
        "js_dynamic_script_load": dynamic_script,
        "js_prototype_pollution_sink": proto_pollution,
        "js_uses_document_domain": doc_domain,
        "js_websocket_usage": websocket,
        "js_uses_eval_variant": eval_count,
    }


def _extract_form_features(body: str) -> Dict[str, Any]:
    if not body:
        return {
            "form_action_external": 0, "form_method_get_sensitive": 0,
            "form_autocomplete_on_password": 0, "form_post_no_csrf": 0,
            "form_enctype_multipart_no_token": 0,
        }
    body_lower = body.lower()
    forms = re.findall(r'<form[^>]*>', body, re.IGNORECASE)
    has_password = 'type="password"' in body_lower or "type='password'" in body_lower
    has_csrf = bool(re.search(r'(csrf|_token|authenticity_token|__RequestVerificationToken)', body_lower))
    action_external = 0
    get_sensitive = 0
    autocomplete_pwd = 0
    post_no_csrf = 0
    multipart_no_token = 0
    for form in forms:
        fl = form.lower()
        action_match = re.search(r'action=["\']([^"\']*)["\']', fl)
        if action_match:
            action = action_match.group(1)
            if action.startswith('http') and 'localhost' not in action:
                action_external = 1
        if re.search(r'method\s*=\s*["\']?get', fl):
            if has_password:
                get_sensitive = 1
        if re.search(r'enctype\s*=\s*["\']?multipart/form-data', fl):
            if not has_csrf:
                multipart_no_token = 1
    if has_password:
        pwd_inputs = re.findall(r'<input[^>]*type=["\']password["\'][^>]*>', body, re.IGNORECASE)
        for inp in pwd_inputs:
            if 'autocomplete="off"' not in inp.lower() and "autocomplete='off'" not in inp.lower():
                autocomplete_pwd = 1
                break
    post_forms = [f for f in forms if re.search(r'method\s*=\s*["\']?post', f.lower())]
    if post_forms and not has_csrf:
        post_no_csrf = 1
    return {
        "form_action_external": action_external,
        "form_method_get_sensitive": get_sensitive,
        "form_autocomplete_on_password": autocomplete_pwd,
        "form_post_no_csrf": post_no_csrf,
        "form_enctype_multipart_no_token": multipart_no_token,
    }


def _extract_api_features(url: str, headers: Dict[str, str], body: str) -> Dict[str, Any]:
    headers_lower = {k.lower(): v for k, v in headers.items()}
    url_lower = url.lower()
    body_lower = body.lower() if body else ""
    graphql = 1 if 'graphql' in url_lower or 'graphql' in body_lower else 0
    introspection = 1 if '__schema' in body_lower or '__type' in body_lower else 0
    parsed = urlparse(url)
    path = parsed.path
    rest_id = 1 if re.search(r'/\d+(/|$)', path) or re.search(r'/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', path, re.I) else 0
    cors_creds = 1 if headers_lower.get('access-control-allow-credentials', '').lower() == 'true' else 0
    ws_endpoint = 1 if re.search(r'(ws://|wss://)', url_lower) or re.search(r'(ws://|wss://)', body_lower) else 0
    model_list_leak = 1 if re.search(r'"object"\s*:\s*"list".*"data"\s*:\s*\[', body_lower) else 0
    provider_leak = 1 if re.search(r'"owned_by"\s*:\s*"[^"]+"', body_lower) else 0
    return {
        "has_graphql_endpoint": graphql,
        "graphql_introspection_hint": introspection,
        "api_rest_id_in_path": rest_id,
        "api_cors_credentials": cors_creds,
        "has_websocket_endpoint": ws_endpoint,
        "model_list_leak": model_list_leak,
        "provider_name_leak": provider_leak,
    }


def _extract_csp_features(headers: Dict[str, str]) -> Dict[str, Any]:
    headers_lower = {k.lower(): v for k, v in headers.items()}
    csp = headers_lower.get('content-security-policy', '')
    hsts = headers_lower.get('strict-transport-security', '')
    xcto = headers_lower.get('x-content-type-options', '')
    csp_lower = csp.lower()
    hsts_lower = hsts.lower()
    unsafe_inline = 1 if "'unsafe-inline'" in csp_lower else 0
    unsafe_eval = 1 if "'unsafe-eval'" in csp_lower else 0
    wildcard = 1 if '*' in csp else 0
    num_directives = len([d for d in csp.split(';') if d.strip()]) if csp else 0
    max_age_match = re.search(r'max-age=(\d+)', hsts_lower)
    max_age = int(max_age_match.group(1)) if max_age_match else 0
    max_age_norm = min(max_age / 31536000.0, 1.0)
    includes_sub = 1 if 'includesubdomains' in hsts_lower else 0
    nosniff = 1 if xcto.strip() == 'nosniff' else 0
    return {
        "csp_has_unsafe_inline": unsafe_inline,
        "csp_has_unsafe_eval": unsafe_eval,
        "csp_has_wildcard_source": wildcard,
        "csp_num_directives": num_directives,
        "hsts_max_age_value": max_age_norm,
        "hsts_includes_subdomains": includes_sub,
        "x_content_type_is_nosniff": nosniff,
    }


def _extract_cache_features(headers: Dict[str, str]) -> Dict[str, Any]:
    headers_lower = {k.lower(): v for k, v in headers.items()}
    cc = headers_lower.get('cache-control', '')
    pragma = headers_lower.get('pragma', '')
    ct = headers_lower.get('content-type', '')
    vary = headers_lower.get('vary', '')
    return {
        "has_cache_control": 1 if cc else 0,
        "cache_no_store": 1 if 'no-store' in cc.lower() else 0,
        "has_pragma_no_cache": 1 if 'no-cache' in pragma.lower() else 0,
        "content_type_has_charset": 1 if 'charset=' in ct.lower() else 0,
        "has_vary_header": 1 if vary else 0,
    }


def _extract_tech_features(body: str, headers: Dict[str, str]) -> Dict[str, Any]:
    headers_lower = {k.lower(): v for k, v in headers.items()}
    body_lower = body.lower() if body else ""
    powered_by = headers_lower.get('x-powered-by', '').lower()
    framework = 0
    if '__next' in body_lower or '_next/static' in body_lower:
        framework = 5
    elif 'react' in body_lower or 'reactdom' in body_lower or 'react' in powered_by:
        framework = 1
    elif 'vue' in body_lower or 'vue.js' in body_lower or 'vuejs' in body_lower:
        framework = 2
    elif 'angular' in body_lower or 'ng-version' in body_lower:
        framework = 3
    elif 'jquery' in body_lower:
        framework = 4
    cms = 0
    if 'wp-content' in body_lower or 'wordpress' in body_lower or 'wp-includes' in body_lower:
        cms = 1
    elif 'drupal' in body_lower or 'sites/default' in body_lower:
        cms = 2
    elif 'joomla' in body_lower or 'com_content' in body_lower:
        cms = 3
    elif 'laravel' in body_lower or powered_by == 'laravel':
        cms = 4
    elif 'csrfmiddlewaretoken' in body_lower or 'django' in body_lower:
        cms = 5
    stack_trace = 1 if re.search(r'(stack\s*trace|traceback|at\s+\w+\.\w+\(.*:\d+:\d+\)|file\s*:\s*[/\\][^"\']+)', body_lower) else 0

    ai_framework = 0
    if 'openai' in body_lower or 'gpt-' in body_lower or 'chatgpt' in body_lower:
        ai_framework = 1
    elif 'anthropic' in body_lower or 'claude' in body_lower:
        ai_framework = 2
    elif 'gemini' in body_lower or 'generativelanguage' in body_lower:
        ai_framework = 3
    elif 'llama' in body_lower or 'ollama' in body_lower:
        ai_framework = 4
    elif 'huggingface' in body_lower or 'transformers' in body_lower:
        ai_framework = 5

    return {
        "detected_framework": framework,
        "detected_cms": cms,
        "stack_trace_in_body": stack_trace,
        "detected_ai_framework": ai_framework,
    }


def _extract_auth_features(url: str, body: str) -> Dict[str, Any]:
    url_lower = url.lower()
    body_lower = body.lower() if body else ""
    has_jwt = 1 if re.search(r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*', body or '') else 0
    price_fields = 1 if re.search(r'(name|id)=["\']*(price|amount|qty|quantity|total)', body_lower) else 0
    role_field = 1 if re.search(r'(name|id)=["\']*(role|permission|admin|is_admin|user_role)', body_lower) else 0
    oauth_params = ['client_id', 'client_secret', 'redirect_uri', 'response_type', 'grant_type', 'access_token', 'refresh_token']
    has_oauth = 1 if any(p in url_lower or p in body_lower for p in oauth_params) else 0
    session_tokens = ['sessionid', 'session_id', 'phpsessid', 'jsessionid', 'asp.net_sessionid', 'sid=']
    session_in_url = 1 if any(t in url_lower for t in session_tokens) else 0

    has_bearer_token = 1 if re.search(r'bearer\s+[a-zA-Z0-9._\-]{20,}', body_lower) else 0
    has_basic_auth = 1 if re.search(r'basic\s+[a-zA-Z0-9+/=]{10,}', body_lower) else 0
    has_api_key_in_url = 1 if re.search(r'[?&](api[_-]?key|apikey|token|auth|key)=[a-zA-Z0-9]{8,}', url_lower) else 0
    has_password_in_body = 1 if re.search(r'["\']?password["\']?\s*[:=]\s*["\'][^"\']{3,}["\']', body_lower) else 0
    has_login_endpoint = 1 if re.search(r'/api/auth/login|/login|/signin|/sign-in|/authenticate', url_lower) else 0
    has_no_auth_header = 1 if 'authorization' not in body_lower and 'api-key' not in body_lower and re.search(r'/api/', url_lower) else 0

    return {
        "has_jwt_in_response": has_jwt,
        "has_price_quantity_fields": price_fields,
        "has_role_field_in_form": role_field,
        "has_oauth_params": has_oauth,
        "session_id_in_url": session_in_url,
        "has_bearer_token_in_body": has_bearer_token,
        "has_basic_auth_in_body": has_basic_auth,
        "has_api_key_in_url": has_api_key_in_url,
        "has_password_in_body": has_password_in_body,
        "has_login_endpoint": has_login_endpoint,
        "api_endpoint_no_auth_hint": has_no_auth_header,
    }


def _extract_advanced_attack_features(url: str, headers: Dict[str, str], body: str) -> Dict[str, Any]:
    headers_lower = {k.lower(): v for k, v in headers.items()}
    body_lower = body.lower() if body else ""
    url_lower = url.lower()

    has_host_header_manipulation = 0
    host = headers_lower.get('host', '')
    if host and any(h in host.lower() for h in ['localhost', '127.0.0.1', '0.0.0.0', '::1', 'internal']):
        has_host_header_manipulation = 1

    has_path_traversal = 1 if re.search(r'(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|%2e%2e%5c)', url_lower) else 0
    has_crlf_injection = 1 if re.search(r'(%0d%0a|%0a|%0d|\\r\\n)', url_lower) else 0
    has_ssti_patterns = 1 if re.search(r'(\{\{.*\}\}|\{%.*%\}|\$\{.*\}|<%.*%>)', body_lower) else 0
    has_xxe_patterns = 1 if re.search(r'(<!entity|<!doctype\s+\[|system\s+["\']file:|xml\s+version)', body_lower) else 0
    has_deserialization = 1 if re.search(r'(aced0005|rO0AB|serialize|unserialize|pickle|yaml\.load)', body_lower) else 0

    has_prototype_pollution = 1 if re.search(r'(__proto__|constructor\s*\[|prototype\s*\[)', body_lower) else 0
    has_open_redirect = 1 if re.search(r'(redirect[_-]?url|return[_-]?url|next[_-]?url|goto|dest)=https?%3a%2f%2f', url_lower) else 0

    has_graphql_introspection = 1 if re.search(r'(__schema|__type|__typename|introspection)', body_lower) else 0
    has_graphql_dos = 1 if re.search(r'(\{\s*__schema\s*\{.*\{\s*__schema)', body_lower) else 0

    has_webhook_url = 1 if re.search(r'(webhook|callback|notify)[_-]?url?\s*[:=]\s*https?://', body_lower) else 0
    has_file_include = 1 if re.search(r'(include|require|import|load)\s*[=(]\s*["\']', body_lower) else 0

    return {
        "host_header_manipulation": has_host_header_manipulation,
        "has_path_traversal": has_path_traversal,
        "has_crlf_injection": has_crlf_injection,
        "has_ssti_patterns": has_ssti_patterns,
        "has_xxe_patterns": has_xxe_patterns,
        "has_deserialization": has_deserialization,
        "has_prototype_pollution": has_prototype_pollution,
        "has_open_redirect_in_body": has_open_redirect,
        "has_graphql_introspection": has_graphql_introspection,
        "has_graphql_dos_pattern": has_graphql_dos,
        "has_webhook_url": has_webhook_url,
        "has_file_include": has_file_include,
    }


def _extract_bug2026_features(url: str, headers: Dict[str, str], body: str, response_time: float) -> Dict[str, Any]:
    """Fitur berbasis tren bug nyata 2026 (dari NVD/GHSA).

    Top CWE 2026: CWE-400/770 (Resource Exhaustion/DoS), CWE-918 (SSRF),
    CWE-89 (SQLi), CWE-862/863/639 (Broken Authorization/IDOR),
    CWE-434 (Unrestricted File Upload), CWE-94/95 (Code Injection),
    CWE-552 (Files/Dirs Accessible to External Party).
    """
    body_lower = body.lower() if body else ""
    url_lower = url.lower()
    headers_lower = {k.lower(): v for k, v in headers.items()}

    # CWE-400 / CWE-770: Uncontrolled resource consumption / DoS (tren #1 2026)
    dos_sink_patterns = [
        r'while\s*\(\s*true\s*\)', r'for\s*\(\s*;;\s*\)',
        r'\.repeat\s*\(\s*\d{5,}', r'new\s+array\s*\(\s*\d{6,}',
        r'range\s*\(\s*\d{7,}', r'zip(bomb|slip)', r'quadratic',
        r'regex.*(\.\*)+\+', r'catastrophic.?backtrack', r'billion.?laugh',
    ]
    has_dos_sink = 1 if any(re.search(p, body_lower) for p in dos_sink_patterns) else 0
    # slow response hint (potensi resource-exhaustion / ReDoS live)
    slow_response = 1 if response_time and response_time > 5.0 else 0
    # allocation tanpa limit: upload/parse besar tanpa batasan
    unbounded_input = 1 if re.search(r'(content-length)', str(headers_lower.get('content-length', ''))) and \
        _to_int(headers_lower.get('content-length', '0')) > 10_000_000 else 0
    no_rate_limit_headers = 1 if not any(h in headers_lower for h in
        ['x-ratelimit-limit', 'x-rate-limit-limit', 'ratelimit-limit', 'retry-after', 'x-ratelimit-remaining']) \
        and re.search(r'/api/', url_lower) else 0

    # CWE-434: Unrestricted file upload (naik tajam 2026)
    file_upload_risk = 0
    if re.search(r'type=["\']?file', body_lower):
        # tidak ada pembatasan accept / server-side hint
        if not re.search(r'accept=["\'][^"\']*(image|pdf|\.png|\.jpg|\.jpeg|\.gif)', body_lower):
            file_upload_risk = 1
    dangerous_upload_ext = 1 if re.search(
        r'\.(php\d?|phtml|jsp|jspx|asp|aspx|aspx|exe|sh|py|rb|pl|cgi|war|jar|svg|html?)["\'\s>]',
        body_lower) and 'upload' in body_lower else 0

    # CWE-639/862/863: Broken authorization / IDOR via key manipulation
    idor_key_in_url = 1 if re.search(
        r'[?&/](user_?id|account_?id|order_?id|invoice|doc_?id|file_?id|object_?id|record_?id|uuid|guid)=?/?[\w-]+',
        url_lower) else 0
    sequential_id_exposed = 1 if re.search(r'"(id|user_id|account_id|order_id)"\s*:\s*\d{1,7}\b', body_lower) else 0
    # akses objek langsung tanpa scoping (mass data return)
    bulk_object_return = 1 if re.search(r'"(data|results|items|records|users|orders)"\s*:\s*\[\s*\{', body_lower) \
        and body_lower.count('"id"') >= 5 else 0

    # CWE-918: SSRF varian baru 2026 (gopher/dict/dns-rebind/cloud metadata v2)
    ssrf_advanced = 1 if re.search(
        r'(gopher://|dict://|ftp://|ldap://|sftp://|tftp://|metadata\.google|169\.254\.169\.254|'
        r'metadata\.azure|100\.100\.100\.200|metadata/identity|/computeMetadata|instance-identity)',
        body_lower + ' ' + url_lower) else 0
    url_param_is_fetchable = 1 if re.search(
        r'[?&](url|uri|target|dest|redirect|callback|webhook|fetch|proxy|image_?url|file_?url|link|src|source|feed|host|domain|site|out|to|view|load|resource)=https?', url_lower) else 0

    # CWE-94/95: Server-side code/template injection sinks (RCE 2026)
    code_injection_sink = 1 if re.search(
        r'(\$\{jndi:|jndi:ldap|jndi:rmi|\bruntime\.exec|processbuilder|__import__|'
        r'os\.system|eval\s*\(\s*(request|input|params)|pickle\.loads|yaml\.unsafe_load|'
        r'marshal\.loads|vm\.runin|child_process|spawnsync)', body_lower) else 0

    # CWE-552 / CWE-200: Files/dirs accessible + info disclosure (sensitive 2026)
    exposed_sensitive_file = 1 if re.search(
        r'(\.env|\.git/|\.svn/|id_rsa|\.pem|\.key|\.p12|\.pfx|dockerfile|docker-compose|'
        r'\.aws/credentials|\.npmrc|\.pypirc|web\.config|appsettings\.json|'
        r'backup\.(sql|zip|tar|gz)|\.bak|dump\.sql|database\.yml|secrets\.ya?ml)',
        body_lower + ' ' + url_lower) else 0

    # CWE-287/306: Missing/weak authentication signals (broken auth 2026)
    weak_auth_signal = 1 if re.search(
        r'("mfa"\s*:\s*false|"2fa"\s*:\s*false|"auth"\s*:\s*"none"|"require_auth"\s*:\s*false|'
        r'anonymous.?access|guest.?token|debug.?token|"verified"\s*:\s*false)', body_lower) else 0

    # Supply-chain / dependency confusion hint (tren 2026)
    supply_chain_hint = 1 if re.search(
        r'(registry\.npmjs|pypi\.org/simple|\.tgz["\']|integrity\s*=\s*["\']sha|'
        r'unpkg\.com|cdn\.jsdelivr|esm\.sh|skypack)', body_lower) and \
        re.search(r'(http://|integrity\s*=\s*["\']["\'])', body_lower) else 0

    return {
        "b26_has_dos_sink": has_dos_sink,
        "b26_slow_response": slow_response,
        "b26_unbounded_input": unbounded_input,
        "b26_no_rate_limit_headers": no_rate_limit_headers,
        "b26_file_upload_risk": file_upload_risk,
        "b26_dangerous_upload_ext": dangerous_upload_ext,
        "b26_idor_key_in_url": idor_key_in_url,
        "b26_sequential_id_exposed": sequential_id_exposed,
        "b26_bulk_object_return": bulk_object_return,
        "b26_ssrf_advanced": ssrf_advanced,
        "b26_url_param_is_fetchable": url_param_is_fetchable,
        "b26_code_injection_sink": code_injection_sink,
        "b26_exposed_sensitive_file": exposed_sensitive_file,
        "b26_weak_auth_signal": weak_auth_signal,
        "b26_supply_chain_hint": supply_chain_hint,
    }


def _to_int(v: Any) -> int:
    try:
        return int(str(v).strip())
    except (ValueError, TypeError):
        return 0


def build_feature_vector(
    url: str,
    headers: Dict[str, str],
    body: str,
    status_code: int,
    response_time: float,
    content_type: str = "",
    dns_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:

    features = {}
    features.update(extract_url_features(url))
    features.update(extract_header_features(headers))
    features.update(extract_body_features(body, content_type))
    features.update(extract_response_features(status_code, response_time, body))
    features.update(_extract_cookie_features(headers))
    features.update(_extract_js_features(body))
    features.update(_extract_form_features(body))
    features.update(_extract_api_features(url, headers, body))
    features.update(_extract_csp_features(headers))
    features.update(_extract_cache_features(headers))
    features.update(_extract_tech_features(body, headers))
    features.update(_extract_auth_features(url, body))
    features.update(_extract_advanced_attack_features(url, headers, body))
    features.update(_extract_bug2026_features(url, headers, body, response_time))
    if dns_data:

        features.update(extract_dns_features(dns_data))
    else:
        features.update({
            "has_mx": 0, "has_spf": 0, "has_dmarc": 0, "has_dkim": 0,
            "has_txt": 0, "num_a_records": 0, "num_cname_records": 0,
            "domain_age_days": 0, "has_wildcard_cert": 0,
        })
    return features


FEATURE_COLUMNS = [
    "url_length", "path_depth", "has_query", "num_params", "has_id_param",
    "has_file_extension", "is_api_endpoint", "is_php", "has_encoded_chars",
    "special_char_ratio", "url_entropy", "sensitive_path_match",
    "has_ssrf_bypass_pattern", "has_cmd_injection_chars", "has_internal_ip_in_url",
    "has_redirect_param",
    "num_headers", "missing_security_headers", "missing_security_ratio",
    "has_server_header", "server_version_disclosed", "has_x_powered_by",
    "powered_by_discloses_tech", "has_cors", "cors_wildcard", "cors_null_allowed",
    "cors_allows_auth_header", "has_hsts", "has_csp", "has_x_frame_options",
    "has_x_content_type", "has_referrer_policy", "cookie_flags_score",
    "has_host_spoof_headers", "xff_multiple_proxies", "server_disclosure_detail",
    "has_framework_header", "has_debug_headers", "has_nextjs_header", "has_cdn_header",
    "body_length", "body_entropy", "num_xss_patterns", "num_sqli_patterns",
    "num_js_danger_patterns", "num_api_endpoints_found", "num_forms", "num_inputs",
    "num_scripts", "num_iframes", "has_csrf_token", "error_info_leaks",
    "emails_found", "ips_found", "phones_found", "comments_with_info",
    "num_comments", "has_password_field", "has_file_upload", "has_hidden_inputs",
    "inline_event_handlers", "external_resources", "base64_strings",
    "num_cmd_injection_patterns", "num_hardcoded_cred_patterns",
    "num_mass_assignment_indicators", "has_version_info", "has_api_key_pattern",
    "has_default_creds", "has_tunnel_url", "has_local_only_bypass",
    "has_unprotected_endpoint",
    "status_code", "is_success", "is_redirect", "is_client_error", "is_server_error",
    "response_time_ms", "is_json", "is_html", "body_size_kb",
    "auth_bypass_hint", "error_disclosure_in_response",
    "has_mx", "has_spf", "has_dmarc", "has_dkim", "has_txt",
    "num_a_records", "num_cname_records", "domain_age_days", "has_wildcard_cert",
    "cookie_samesite_none", "cookie_httponly_missing", "cookie_secure_missing",
    "num_cookies", "cookie_has_session_id", "cookie_session_path_overbroad",
    "cookie_no_samesite",
    "js_uses_postmessage", "js_uses_localstorage", "js_dynamic_script_load",
    "js_prototype_pollution_sink", "js_uses_document_domain", "js_websocket_usage",
    "js_uses_eval_variant",
    "form_action_external", "form_method_get_sensitive", "form_autocomplete_on_password",
    "form_post_no_csrf", "form_enctype_multipart_no_token",
    "has_graphql_endpoint", "graphql_introspection_hint", "api_rest_id_in_path",
    "api_cors_credentials", "has_websocket_endpoint", "model_list_leak", "provider_name_leak",
    "csp_has_unsafe_inline", "csp_has_unsafe_eval", "csp_has_wildcard_source",
    "csp_num_directives", "hsts_max_age_value", "hsts_includes_subdomains",
    "x_content_type_is_nosniff",
    "has_cache_control", "cache_no_store", "has_pragma_no_cache",
    "content_type_has_charset", "has_vary_header",
    "detected_framework", "detected_cms", "stack_trace_in_body", "detected_ai_framework",
    "has_jwt_in_response", "has_price_quantity_fields", "has_role_field_in_form",
    "has_oauth_params", "session_id_in_url",
    "has_bearer_token_in_body", "has_basic_auth_in_body", "has_api_key_in_url",
    "has_password_in_body", "has_login_endpoint", "api_endpoint_no_auth_hint",
    "host_header_manipulation", "has_path_traversal", "has_crlf_injection",
    "has_ssti_patterns", "has_xxe_patterns", "has_deserialization",
    "has_prototype_pollution", "has_open_redirect_in_body",
    "has_graphql_introspection", "has_graphql_dos_pattern",
    "has_webhook_url", "has_file_include",
    "b26_has_dos_sink", "b26_slow_response", "b26_unbounded_input",
    "b26_no_rate_limit_headers", "b26_file_upload_risk", "b26_dangerous_upload_ext",
    "b26_idor_key_in_url", "b26_sequential_id_exposed", "b26_bulk_object_return",
    "b26_ssrf_advanced", "b26_url_param_is_fetchable", "b26_code_injection_sink",
    "b26_exposed_sensitive_file", "b26_weak_auth_signal", "b26_supply_chain_hint",
]

NUM_FEATURES = len(FEATURE_COLUMNS)

