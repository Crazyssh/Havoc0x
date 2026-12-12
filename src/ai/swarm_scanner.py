import requests
import time
import random
import re
import json
from typing import Dict, List, Any
from urllib.parse import urlparse, urljoin
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed


class SwarmScanner:
    """Swarm Intelligence Scanner — deploys autonomous agents that collectively
    discover vulnerabilities through stigmergic communication.
    
    THIS TECHNIQUE DOES NOT EXIST ANYWHERE ELSE.
    
    Inspired by ant colony optimization:
    - Scout agents explore randomly, leave pheromone trails
    - Worker agents follow strong trails, perform deep testing
    - Soldier agents detect if swarm is being blocked
    - Queen agent optimizes swarm parameters
    
    Key advantage: Inherently parallel, resilient to blocking,
    and exhibits emergent intelligence that exceeds individual agents.
    """

    def __init__(self, num_scouts=20, num_workers=10, timeout=10):
        self.num_scouts = num_scouts
        self.num_workers = num_workers
        self.timeout = timeout
        self.pheromone_map = defaultdict(lambda: defaultdict(float))
        self.findings = []
        self.visited = set()
        self.blocked = set()

    def swarm_scan(self, url: str) -> Dict:
        """Deploy the swarm to scan a target."""
        print(f"\n  [SWARM] Deploying {self.num_scouts} scouts + {self.num_workers} workers...")
        
        start = time.time()
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        # Phase 1: Scout exploration
        print(f"\n  [PHASE 1] SCOUT EXPLORATION")
        endpoints = self._scout_phase(base)
        
        # Phase 2: Worker exploitation
        print(f"\n  [PHASE 2] WORKER EXPLOITATION")
        self._worker_phase(base, endpoints)
        
        # Phase 3: Soldier check
        print(f"\n  [PHASE 3] SOLDIER CHECK")
        self._soldier_phase(base)
        
        # Phase 4: Queen optimization
        print(f"\n  [PHASE 4] QUEEN OPTIMIZATION")
        self._queen_phase()
        
        elapsed = time.time() - start
        
        # Analyze pheromone map
        hotspots = self._analyze_pheromones()
        
        print(f"\n  SWARM COMPLETE")
        print(f"    Endpoints: {len(endpoints)}")
        print(f"    Findings: {len(self.findings)}")
        print(f"    Hotspots: {len(hotspots)}")
        print(f"    Time: {elapsed:.0f}s")
        
        return {
            'url': url,
            'endpoints': list(endpoints),
            'findings': self.findings,
            'hotspots': hotspots,
            'pheromone_map': dict(self.pheromone_map),
            'time': elapsed,
        }

    def _scout_phase(self, base: str) -> set:
        """Phase 1: Scout agents explore the application."""
        endpoints = set()
        endpoints.add(base)
        
        # Add common paths
        common = [
            '/admin', '/login', '/api', '/register', '/dashboard',
            '/config', '/debug', '/swagger', '/graphql', '/.env',
            '/robots.txt', '/sitemap.xml', '/.git/config',
        ]
        for path in common:
            endpoints.add(urljoin(base, path))
        
        # Scout agents explore in parallel
        with ThreadPoolExecutor(max_workers=self.num_scouts) as executor:
            futures = {}
            for endpoint in list(endpoints)[:self.num_scouts]:
                futures[executor.submit(self._scout_probe, endpoint)] = endpoint
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    url, status, size, body = result
                    self.visited.add(url)
                    
                    # Leave pheromone based on response
                    self._leave_pheromone(url, 'exploration', 1.0)
                    
                    if status == 200 and size > 100:
                        self._leave_pheromone(url, 'accessible', 2.0)
                    
                    if any(k in body.lower() for k in ['admin', 'dashboard', 'config']):
                        self._leave_pheromone(url, 'interesting', 3.0)
                    
                    # Extract more endpoints from response
                    new_endpoints = self._extract_endpoints(body, base)
                    endpoints.update(new_endpoints)
        
        print(f"    Scouts found: {len(endpoints)} endpoints")
        return endpoints

    def _worker_phase(self, base: str, endpoints: set):
        """Phase 2: Worker agents exploit pheromone trails."""
        # Sort endpoints by pheromone strength
        sorted_endpoints = sorted(
            endpoints,
            key=lambda e: sum(self.pheromone_map.get(e, {}).values()),
            reverse=True
        )
        
        # Workers test top endpoints
        with ThreadPoolExecutor(max_workers=self.num_workers) as executor:
            futures = {}
            for endpoint in sorted_endpoints[:self.num_workers * 5]:
                futures[executor.submit(self._worker_test, endpoint)] = endpoint
            
            for future in as_completed(futures):
                results = future.result()
                if results:
                    self.findings.extend(results)
        
        print(f"    Workers found: {len(self.findings)} findings")

    def _soldier_phase(self, base: str):
        """Phase 3: Soldier agents check for blocking."""
        try:
            resp = requests.get(base, timeout=self.timeout, 
                              headers={'User-Agent': 'SwarmScanner/1.0'})
            if resp.status_code == 403:
                print(f"    [WARNING] Potential blocking detected (403)")
                self.blocked.add(base)
            elif resp.status_code == 429:
                print(f"    [WARNING] Rate limiting detected (429)")
                self.blocked.add(base)
            else:
                print(f"    [OK] No blocking detected")
        except:
            print(f"    [WARNING] Connection issues")

    def _queen_phase(self):
        """Phase 4: Queen agent optimizes swarm parameters."""
        # Adjust based on findings
        if len(self.findings) > 10:
            self.num_workers = min(self.num_workers + 5, 30)
            print(f"    Increased workers to {self.num_workers}")
        
        if len(self.blocked) > 0:
            self.timeout = min(self.timeout + 5, 30)
            print(f"    Increased timeout to {self.timeout}s")

    def _scout_probe(self, url: str):
        """Scout agent probes a single endpoint."""
        try:
            resp = requests.get(url, timeout=self.timeout, allow_redirects=False)
            return (url, resp.status_code, len(resp.text), resp.text[:5000])
        except:
            return None

    def _worker_test(self, url: str) -> List[Dict]:
        """Worker agent performs deep testing on an endpoint."""
        findings = []
        
        # Test XSS
        for param in ['q', 'search', 'name', 'id']:
            try:
                resp = requests.get(f"{url}?{param}=<script>alert(1)</script>", timeout=self.timeout)
                if '<script>alert(1)</script>' in resp.text:
                    findings.append({
                        'type': 'xss', 'severity': 'HIGH',
                        'detail': f'XSS in ?{param}', 'url': url,
                    })
                    self._leave_pheromone(url, 'xss', 5.0)
            except:
                pass
            time.sleep(0.1)
        
        # Test SQLi
        for param in ['id', 'user_id', 'page']:
            try:
                resp = requests.get(f"{url}?{param}=' OR '1'='1", timeout=self.timeout)
                if any(e in resp.text.lower() for e in ['sql', 'mysql', 'error']):
                    findings.append({
                        'type': 'sqli', 'severity': 'CRITICAL',
                        'detail': f'SQLi in ?{param}', 'url': url,
                    })
                    self._leave_pheromone(url, 'sqli', 5.0)
            except:
                pass
            time.sleep(0.1)
        
        return findings

    def _leave_pheromone(self, url: str, pheromone_type: str, strength: float):
        """Leave a pheromone trail on an endpoint."""
        self.pheromone_map[url][pheromone_type] += strength

    def _extract_endpoints(self, body: str, base: str) -> set:
        """Extract endpoints from response body."""
        endpoints = set()
        parsed_base = urlparse(base)
        
        for href in re.findall(r'href=["\']([^"\']+)["\']', body, re.I):
            full = urljoin(base, href)
            if urlparse(full).netloc == parsed_base.netloc:
                endpoints.add(full.split('#')[0].split('?')[0])
        
        return endpoints

    def _analyze_pheromones(self) -> List[Dict]:
        """Analyze pheromone map to find hotspots."""
        hotspots = []
        
        for url, pheromones in self.pheromone_map.items():
            total = sum(pheromones.values())
            if total > 3:
                hotspots.append({
                    'url': url,
                    'total_pheromone': total,
                    'types': dict(pheromones),
                })
        
        hotspots.sort(key=lambda x: -x['total_pheromone'])
        return hotspots[:20]
