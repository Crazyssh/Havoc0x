import os
import requests
import re
import time
from typing import Dict, List, Any, Set
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed


class TargetDiscovery:
    """Smart target discovery — finds hidden endpoints, APIs, and attack surfaces."""

    def __init__(self, timeout=10, max_workers=20):
        self.timeout = timeout
        self.max_workers = max_workers
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

    def load_wordlists(self, wordlist_dir="wordlists"):
        """Load directory wordlists for better discovery."""
        self.wordlist_paths = []
        
        files = [
            os.path.join(wordlist_dir, "dirbuster", "directory-list-2.3-small.txt"),
            os.path.join(wordlist_dir, "dirbuster", "dirbuster-dirs.txt"),
            os.path.join(wordlist_dir, "dirbuster", "dirbuster-top1000.txt"),
            os.path.join(wordlist_dir, "fuzzdb", "discovery", "predictable-filepaths", "sensitive-files-unix.txt"),
        ]
        
        for filepath in files:
            if os.path.exists(filepath):
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        for line in f:
                            line = line.strip()
                            if line and not line.startswith('#') and len(line) > 1:
                                self.wordlist_paths.append(line)
                except:
                    pass
        
        self.wordlist_paths = list(set(self.wordlist_paths))
        print(f"  Loaded {len(self.wordlist_paths)} wordlist paths")

    def discover(self, url: str) -> Dict:
        """Full target discovery."""
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        print(f"  Discovering targets on {base}...")
        
        result = {
            'base_url': base,
            'endpoints': [],
            'api_endpoints': [],
            'admin_endpoints': [],
            'sensitive_files': [],
            'parameters': [],
            'technologies': {},
            'subdomains': [],
            'interesting_headers': [],
        }
        
        # 1. Fetch main page
        try:
            resp = self.session.get(url, timeout=self.timeout)
            body = resp.text
            headers = dict(resp.headers)
        except:
            return result
        
        # 2. Extract links
        links = self._extract_links(body, base)
        result['endpoints'] = list(links)[:200]
        
        # 3. Extract API endpoints from JavaScript
        apis = self._extract_apis(body)
        result['api_endpoints'] = apis
        
        # 4. Probe sensitive paths
        sensitive = self._probe_sensitive(base)
        result['sensitive_files'] = sensitive
        
        # Probe wordlist paths if loaded
        if hasattr(self, 'wordlist_paths') and self.wordlist_paths:
            wordlist_found = self._probe_wordlist(base)
            result['sensitive_files'].extend(wordlist_found)
        
        # 5. Extract parameters
        params = self._extract_params(body)
        result['parameters'] = params
        
        # 6. Fingerprint technology
        tech = self._fingerprint(headers, body)
        result['technologies'] = tech
        
        # 7. Check for subdomain hints
        subs = self._find_subdomains(body, parsed.netloc)
        result['subdomains'] = subs
        
        # 8. Analyze headers
        interesting = self._analyze_headers(headers)
        result['interesting_headers'] = interesting
        
        # 9. Check robots.txt and sitemap
        robots = self._check_robots(base)
        sitemap = self._check_sitemap(base)
        result['endpoints'].extend(robots)
        result['endpoints'].extend(sitemap)
        
        # Deduplicate
        result['endpoints'] = list(set(result['endpoints']))
        
        total = (len(result['endpoints']) + len(result['api_endpoints']) + 
                len(result['sensitive_files']) + len(result['parameters']))
        print(f"  Found: {total} targets")
        
        return result

    def _extract_links(self, body: str, base: str) -> Set[str]:
        """Extract all links from page."""
        links = set()
        parsed_base = urlparse(base)
        
        for pattern in [
            r'href=["\']([^"\']+)["\']',
            r'src=["\']([^"\']+)["\']',
            r'action=["\']([^"\']+)["\']',
            r'url\(["\']?([^"\')\s]+)["\']?\)',
            r'data-url=["\']([^"\']+)["\']',
            r'data-href=["\']([^"\']+)["\']',
        ]:
            for match in re.findall(pattern, body, re.I):
                full = urljoin(base, match)
                if urlparse(full).netloc == parsed_base.netloc:
                    links.add(full.split('#')[0].split('?')[0])
        
        return links

    def _extract_apis(self, body: str) -> List[str]:
        """Extract API endpoints from JavaScript."""
        apis = set()
        
        for pattern in [
            r'["\']/(api|v\d+)/[^"\']+["\']',
            r'fetch\s*\(\s*["\']([^"\']+)["\']',
            r'axios\.\w+\s*\(\s*["\']([^"\']+)["\']',
            r'\$http\.\w+\s*\(\s*["\']([^"\']+)["\']',
            r'endpoint\s*[:=]\s*["\']([^"\']+)["\']',
            r'baseURL\s*[:=]\s*["\']([^"\']+)["\']',
        ]:
            for match in re.findall(pattern, body, re.I):
                apis.add(match if isinstance(match, str) else match[-1])
        
        return list(apis)[:50]

    def _probe_sensitive(self, base: str) -> List[Dict]:
        """Probe for sensitive files and directories."""
        sensitive_paths = [
            ('/.env', 'Environment file'),
            ('/.git/config', 'Git repository'),
            ('/.git/HEAD', 'Git HEAD'),
            ('/robots.txt', 'Robots.txt'),
            ('/sitemap.xml', 'Sitemap'),
            ('/crossdomain.xml', 'Cross-domain policy'),
            ('/.well-known/security.txt', 'Security contact'),
            ('/wp-admin/', 'WordPress admin'),
            ('/wp-login.php', 'WordPress login'),
            ('/administrator/', 'Joomla admin'),
            ('/phpmyadmin/', 'phpMyAdmin'),
            ('/admin/', 'Admin panel'),
            ('/dashboard/', 'Dashboard'),
            ('/api/', 'API root'),
            ('/api/v1/', 'API v1'),
            ('/api/v2/', 'API v2'),
            ('/graphql', 'GraphQL endpoint'),
            ('/graphiql', 'GraphQL IDE'),
            ('/swagger.json', 'Swagger spec'),
            ('/openapi.json', 'OpenAPI spec'),
            ('/api-docs', 'API documentation'),
            ('/debug/', 'Debug endpoint'),
            ('/trace', 'Trace endpoint'),
            ('/actuator', 'Spring Actuator'),
            ('/actuator/health', 'Health endpoint'),
            ('/actuator/env', 'Environment endpoint'),
            ('/server-status', 'Apache status'),
            ('/server-info', 'Apache info'),
            ('/.htaccess', 'Apache config'),
            ('/.htpasswd', 'Apache passwords'),
            ('/web.config', 'IIS config'),
            ('/elmah.axd', 'ELMAH error log'),
            ('/backup.sql', 'SQL backup'),
            ('/backup.zip', 'Backup archive'),
            ('/dump.sql', 'Database dump'),
            ('/test/', 'Test endpoint'),
            ('/dev/', 'Development endpoint'),
            ('/staging/', 'Staging environment'),
        ]
        
        found = []
        
        def probe(path, desc):
            try:
                url = urljoin(base, path)
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 10:
                    return {
                        'path': path,
                        'description': desc,
                        'status': resp.status_code,
                        'size': len(resp.text),
                        'url': url,
                    }
                elif resp.status_code in [301, 302]:
                    return {
                        'path': path,
                        'description': f'{desc} (redirect)',
                        'status': resp.status_code,
                        'url': url,
                    }
            except:
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(probe, path, desc): path for path, desc in sensitive_paths}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)
                    print(f"    [FOUND] {result['path']} ({result['status']})")
        
        return found

    def _probe_wordlist(self, base: str) -> list:
        """Probe paths from wordlists."""
        found = []
        
        def probe(path):
            try:
                url = urljoin(base, '/' + path.lstrip('/'))
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 10:
                    return {'path': path, 'status': resp.status_code, 'size': len(resp.text), 'url': url}
            except:
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(probe, path): path for path in self.wordlist_paths[:200]}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)
        
        return found[:50]

    def _extract_params(self, body: str) -> List[str]:
        """Extract parameters from forms and JavaScript."""
        params = set()
        
        # From forms
        for match in re.finditer(r'<input[^>]*name=["\']([^"\']+)["\']', body, re.I):
            params.add(match.group(1))
        
        # From JavaScript
        for pattern in [
            r'(?:params|query|data)\.\s*(\w+)',
            r'["\'](\w+)["\']\s*:\s*(?:req\.|request\.)',
            r'getParameter\s*\(\s*["\']([^"\']+)["\']',
            r'URLSearchParams.*?\.get\s*\(\s*["\']([^"\']+)["\']',
        ]:
            for match in re.findall(pattern, body, re.I):
                params.add(match)
        
        return list(params)[:100]

    def _fingerprint(self, headers: Dict, body: str) -> Dict:
        """Fingerprint technology stack."""
        tech = {}
        h = {k.lower(): v for k, v in headers.items()}
        body_lower = body.lower()[:10000]
        
        tech['server'] = h.get('server', 'unknown')
        tech['powered_by'] = h.get('x-powered-by', '')
        
        if 'wp-content' in body_lower or 'wp-includes' in body_lower:
            tech['cms'] = 'WordPress'
        elif 'joomla' in body_lower:
            tech['cms'] = 'Joomla'
        elif 'drupal' in body_lower:
            tech['cms'] = 'Drupal'
        
        if 'react' in body_lower or '__NEXT_DATA__' in body_lower:
            tech['framework'] = 'React/Next.js'
        elif 'vue' in body_lower or 'nuxt' in body_lower:
            tech['framework'] = 'Vue/Nuxt'
        elif 'angular' in body_lower:
            tech['framework'] = 'Angular'
        
        if 'jquery' in body_lower:
            tech['js_lib'] = 'jQuery'
        if 'bootstrap' in body_lower:
            tech['css'] = 'Bootstrap'
        if 'tailwind' in body_lower:
            tech['css'] = 'Tailwind'
        
        return tech

    def _find_subdomains(self, body: str, domain: str) -> List[str]:
        """Find subdomain references."""
        subs = set()
        base_domain = domain.split('.')[-2] + '.' + domain.split('.')[-1]
        
        for match in re.findall(r'https?://([a-zA-Z0-9.-]+\.' + re.escape(base_domain) + ')', body):
            subs.add(match)
        
        return list(subs)[:20]

    def _analyze_headers(self, headers: Dict) -> List[Dict]:
        """Find interesting headers."""
        interesting = []
        h = {k.lower(): v for k, v in headers.items()}
        
        if 'server' in h:
            interesting.append({'header': 'Server', 'value': h['server'], 'info': 'Server version disclosed'})
        if 'x-powered-by' in h:
            interesting.append({'header': 'X-Powered-By', 'value': h['x-powered-by'], 'info': 'Technology disclosed'})
        if 'x-aspnet-version' in h:
            interesting.append({'header': 'X-AspNet-Version', 'value': h['x-aspnet-version'], 'info': 'ASP.NET version disclosed'})
        if 'x-debug' in h or 'x-debug-token' in h:
            interesting.append({'header': 'X-Debug', 'value': 'present', 'info': 'Debug header exposed'})
        
        return interesting

    def _check_robots(self, base: str) -> List[str]:
        """Check robots.txt for interesting paths."""
        paths = []
        try:
            resp = self.session.get(urljoin(base, '/robots.txt'), timeout=self.timeout)
            if resp.status_code == 200:
                for line in resp.text.split('\n'):
                    if line.lower().startswith(('disallow:', 'allow:')):
                        path = line.split(':', 1)[1].strip()
                        if path and path != '/':
                            paths.append(path)
        except:
            pass
        return paths[:50]

    def _check_sitemap(self, base: str) -> List[str]:
        """Check sitemap.xml for URLs."""
        urls = []
        try:
            resp = self.session.get(urljoin(base, '/sitemap.xml'), timeout=self.timeout)
            if resp.status_code == 200:
                for match in re.findall(r'<loc>([^<]+)</loc>', resp.text):
                    urls.append(match)
        except:
            pass
        return urls[:100]
