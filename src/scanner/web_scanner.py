import requests
import time
import re
import json
import logging
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed

from src.features.extractor import build_feature_vector, FEATURE_COLUMNS, VULN_CATEGORIES

logger = logging.getLogger(__name__)

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/126.0.0.0 Safari/537.36"
)

SENSITIVE_PATHS = [
    "/admin", "/wp-admin", "/phpmyadmin", "/.env", "/.git",
    "/config", "/backup", "/database", "/db", "/debug",
    "/api-docs", "/swagger", "/graphql", "/.htaccess",
    "/.htpasswd", "/wp-config.php.bak", "/server-status",
    "/server-info", "/.DS_Store", "/robots.txt", "/sitemap.xml",
    "/crossdomain.xml", "/.well-known/security.txt", "/trace",
    "/actuator", "/actuator/health", "/.aws/credentials",
    "/login", "/register", "/dashboard", "/api", "/wp-login.php",
    "/xmlrpc.php", "/feed", "/rss", "/atom.xml",
]


class WebScanner:
    def __init__(self, timeout=10, max_workers=5, user_agent=None, cookies=None, headers_extra=None):
        self.timeout = timeout
        self.max_workers = max_workers
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent or DEFAULT_UA
        if cookies:
            self.session.cookies.update(cookies)
        if headers_extra:
            self.session.headers.update(headers_extra)

    def scan_url(self, url):
        try:
            start = time.time()
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            elapsed = time.time() - start
            return {
                "url": url,
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.text[:200000],
                "response_time": elapsed,
                "content_type": resp.headers.get("Content-Type", ""),
                "final_url": resp.url,
                "redirect_chain": [r.url for r in resp.history],
            }
        except requests.exceptions.Timeout:
            return {"url": url, "status_code": 0, "headers": {}, "body": "", "response_time": self.timeout, "error": "timeout"}
        except requests.exceptions.ConnectionError:
            return {"url": url, "status_code": 0, "headers": {}, "body": "", "response_time": 0, "error": "connection_error"}
        except Exception as e:
            return {"url": url, "status_code": 0, "headers": {}, "body": "", "response_time": 0, "error": str(e)}

    def scan_url_with_features(self, url):
        result = self.scan_url(url)
        feat = build_feature_vector(
            url=result.get("url", url),
            headers=result.get("headers", {}),
            body=result.get("body", ""),
            status_code=result.get("status_code", 0),
            response_time=result.get("response_time", 0),
            content_type=result.get("content_type", ""),
        )
        result["features_dict"] = feat
        result["feature_vector"] = [feat.get(col, 0) for col in FEATURE_COLUMNS]
        return result

    def discover_endpoints(self, base_url):
        parsed = urlparse(base_url)
        base_domain = parsed.netloc
        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        discovered = set()
        discovered.add(base_url)
        main = self.scan_url(base_url)
        body = main.get("body", "")
        for href in re.findall(r'href=["\']([^"\']+)["\']', body, re.I):
            full = urljoin(base_url, href)
            if urlparse(full).netloc == base_domain:
                discovered.add(full.split("#")[0].split("?")[0])
        for action in re.findall(r'action=["\']([^"\']+)["\']', body, re.I):
            full = urljoin(base_url, action)
            if urlparse(full).netloc == base_domain:
                discovered.add(full)
        for src in re.findall(r'src=["\']([^"\']+)["\']', body, re.I):
            full = urljoin(base_url, src)
            if urlparse(full).netloc == base_domain:
                discovered.add(full)
        for api in re.findall(r'["\']/(api|v\d+)/[^"\']+["\']', body, re.I):
            discovered.add(urljoin(base_origin, api.strip('"\'')))
        for fetch_url in re.findall(r'fetch\s*\(\s*["\']([^"\']+)["\']', body, re.I):
            full = urljoin(base_url, fetch_url)
            if urlparse(full).netloc == base_domain:
                discovered.add(full)
        try:
            robots = self.session.get(urljoin(base_origin, "/robots.txt"), timeout=self.timeout)
            if robots.status_code == 200:
                for line in robots.text.split("\n"):
                    if line.lower().startswith(("disallow:", "allow:")):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            discovered.add(urljoin(base_origin, path))
        except Exception:
            pass
        try:
            sitemap = self.session.get(urljoin(base_origin, "/sitemap.xml"), timeout=self.timeout)
            if sitemap.status_code == 200:
                for loc in re.findall(r'<loc>([^<]+)</loc>', sitemap.text):
                    if urlparse(loc).netloc == base_domain:
                        discovered.add(loc)
        except Exception:
            pass
        for path in SENSITIVE_PATHS:
            discovered.add(urljoin(base_origin, path))
        return list(discovered)

    def full_scan(self, base_url, include_subpages=True, max_pages=50):
        if include_subpages:
            endpoints = self.discover_endpoints(base_url)
            endpoints = endpoints[:max_pages]
        else:
            endpoints = [base_url]
        results = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_map = {executor.submit(self.scan_url_with_features, url): url for url in endpoints}
            for future in as_completed(future_map):
                url = future_map[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    logger.error(f"Error scanning {url}: {e}")
        return results

    def check_security_headers(self, headers):
        expected = [
            ("Content-Security-Policy", "content-security-policy"),
            ("X-Frame-Options", "x-frame-options"),
            ("Strict-Transport-Security", "strict-transport-security"),
            ("X-Content-Type-Options", "x-content-type-options"),
            ("Referrer-Policy", "referrer-policy"),
            ("Permissions-Policy", "permissions-policy"),
            ("X-XSS-Protection", "x-xss-protection"),
        ]
        headers_lower = {k.lower(): v for k, v in headers.items()}
        results = []
        for name, key in expected:
            present = key in headers_lower
            value = headers_lower.get(key, "MISSING")
            results.append({"header": name, "present": present, "value": value})
        return results

    def check_cors(self, url):
        try:
            resp = self.session.get(url, headers={"Origin": "https://evil.com"}, timeout=self.timeout)
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "")
            return {
                "url": url,
                "access_control_allow_origin": acao,
                "access_control_allow_credentials": acac,
                "is_wildcard": acao == "*",
                "reflects_origin": acao == "https://evil.com",
                "allows_credentials": acac.lower() == "true",
                "vulnerable": (acao == "*" or acao == "https://evil.com") and "authorization" in resp.headers.get("Access-Control-Allow-Headers", "").lower(),
            }
        except Exception as e:
            return {"url": url, "error": str(e)}

    def fingerprint_tech(self, headers, body):
        tech = {"server": "", "language": "", "framework": [], "cms": "", "cdn": "", "js_frameworks": [], "ai_frameworks": []}
        headers_lower = {k.lower(): v for k, v in headers.items()}
        tech["server"] = headers_lower.get("server", "unknown")
        powered = headers_lower.get("x-powered-by", "").lower()
        if "php" in powered:
            tech["language"] = "PHP"
        elif "asp.net" in powered:
            tech["language"] = "ASP.NET"
        elif "express" in powered:
            tech["language"] = "Node.js"
        body_lower = body.lower()[:50000]
        if "wp-content" in body_lower or "wp-includes" in body_lower:
            tech["cms"] = "WordPress"
        elif "joomla" in body_lower:
            tech["cms"] = "Joomla"
        elif "drupal" in body_lower:
            tech["cms"] = "Drupal"
        if "react" in body_lower or "reactdom" in body_lower or "_next" in body_lower:
            tech["js_frameworks"].append("React")
        if "vue" in body_lower or "nuxt" in body_lower or "v-bind" in body_lower:
            tech["js_frameworks"].append("Vue.js")
        if "angular" in body_lower or "ng-version" in body_lower:
            tech["js_frameworks"].append("Angular")
        if "jquery" in body_lower:
            tech["js_frameworks"].append("jQuery")
        if "cloudflare" in headers_lower.get("server", "").lower() or "cf-ray" in headers_lower:
            tech["cdn"] = "Cloudflare"
        elif "akamai" in body_lower:
            tech["cdn"] = "Akamai"
        elif "fastly" in headers_lower.get("via", "").lower():
            tech["cdn"] = "Fastly"
        if ".php" in body_lower:
            tech["language"] = tech["language"] or "PHP"
        if "django" in body_lower or "csrfmiddlewaretoken" in body_lower:
            tech["language"] = tech["language"] or "Python/Django"
        if "rails" in body_lower or "authenticity_token" in body_lower:
            tech["language"] = tech["language"] or "Ruby on Rails"
        if "laravel" in body_lower:
            tech["framework"].append("Laravel")
        if "symfony" in body_lower:
            tech["framework"].append("Symfony")
        if "codeigniter" in body_lower:
            tech["framework"].append("CodeIgniter")
        if "openai" in body_lower or "gpt-" in body_lower or "chatgpt" in body_lower:
            tech["ai_frameworks"].append("OpenAI")
        if "anthropic" in body_lower or "claude" in body_lower:
            tech["ai_frameworks"].append("Anthropic")
        if "gemini" in body_lower or "generativelanguage" in body_lower:
            tech["ai_frameworks"].append("Gemini")
        if "ollama" in body_lower or "llama" in body_lower:
            tech["ai_frameworks"].append("Ollama/LLaMA")
        if "huggingface" in body_lower or "transformers" in body_lower:
            tech["ai_frameworks"].append("HuggingFace")
        return tech

    def check_host_header_auth_bypass(self, url):
        results = []
        test_hosts = [
            ("localhost", "localhost"),
            ("127.0.0.1", "127.0.0.1"),
            ("X-Forwarded-Host", "localhost"),
        ]
        try:
            baseline = self.session.get(url, timeout=self.timeout)
            baseline_status = baseline.status_code
        except:
            return results

        for name, host_value in test_hosts:
            try:
                if name == "X-Forwarded-Host":
                    resp = self.session.get(url, headers={"X-Forwarded-Host": host_value}, timeout=self.timeout)
                else:
                    resp = self.session.get(url, headers={"Host": host_value}, timeout=self.timeout)
                bypassed = resp.status_code == 200 and baseline_status in (401, 403)
                results.append({
                    "test": name,
                    "host_value": host_value,
                    "baseline_status": baseline_status,
                    "test_status": resp.status_code,
                    "bypassed": bypassed,
                })
            except:
                pass
        return results

    def check_default_credentials(self, login_url):
        defaults = [
            ("admin", "admin"),
            ("admin", "123456"),
            ("admin", "password"),
            ("root", "root"),
            ("admin", "admin123"),
        ]
        for username, password in defaults:
            try:
                resp = self.session.post(login_url, json={"username": username, "password": password}, timeout=self.timeout)
                if resp.status_code == 200 and "token" in resp.text.lower():
                    return {"vulnerable": True, "username": username, "password": password}
                resp2 = self.session.post(login_url, json={"password": password}, timeout=self.timeout)
                if resp2.status_code == 200 and "success" in resp2.text.lower():
                    return {"vulnerable": True, "password": password}
            except:
                pass
        return {"vulnerable": False}

    def check_api_auth_enforcement(self, base_url):
        api_paths = [
            "/api/v1", "/v1", "/api/settings", "/api/keys",
            "/api/providers", "/api/users", "/api/config",
            "/api/admin", "/api/usage", "/api/export",
        ]
        unprotected = []
        for path in api_paths:
            try:
                resp = self.session.get(f"{base_url}{path}", timeout=self.timeout)
                if resp.status_code == 200:
                    body = resp.text.lower()
                    if any(k in body for k in ["model", "key", "token", "password", "secret", "provider", "setting"]):
                        unprotected.append({"path": path, "status": resp.status_code, "leaks_data": True})
                    elif path in ("/api/v1", "/v1"):
                        unprotected.append({"path": path, "status": resp.status_code, "leaks_data": True})
            except:
                pass
        return {"unprotected_endpoints": unprotected, "count": len(unprotected)}

    def check_ssrf_protection(self, base_url):
        test_payloads = [
            {"url": "http://127.0.0.1/", "name": "localhost"},
            {"url": "http://169.254.169.254/latest/meta-data/", "name": "cloud_metadata"},
            {"url": "http://10.0.0.1/", "name": "internal_ip"},
            {"url": "http://0x7f000001/", "name": "hex_ip"},
            {"url": "http://[::1]/", "name": "ipv6_localhost"},
        ]
        fetch_endpoints = ["/v1/web/fetch", "/api/v1/web/fetch", "/v1/search"]
        results = []
        for ep in fetch_endpoints:
            for payload in test_payloads:
                try:
                    resp = self.session.post(
                        f"{base_url}{ep}",
                        json={"url": payload["url"], "provider": "jina"},
                        timeout=self.timeout
                    )
                    blocked = "blocked" in resp.text.lower() or "private" in resp.text.lower()
                    results.append({
                        "endpoint": ep,
                        "test": payload["name"],
                        "status": resp.status_code,
                        "blocked": blocked,
                    })
                except:
                    pass
        return results
