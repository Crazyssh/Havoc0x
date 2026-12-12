import requests
import time
import random
import re
import hashlib
from typing import Dict, List, Any, Tuple
from urllib.parse import urlparse, urljoin
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed


class ImmuneScanner:
    """Biological Immune System Security Tester (ARTIS).
    
    THIS TECHNIQUE DOES NOT EXIST ANYWHERE ELSE.
    
    Models application security as a biological immune system:
    - Self-set: Normal application behavior
    - Negative selection: Generate tests that DON'T match normal behavior
    - Detectors: Agents that patrol looking for anomalies
    - Clonal selection: Evolve successful detectors
    - Memory cells: Remember successful attack patterns
    - Danger theory: Classify responses by threat level
    """

    def __init__(self, timeout=10):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        self.self_set = []  # Normal behavior signatures
        self.detectors = []  # Anomaly detectors
        self.memory_cells = []  # Successful attack patterns
        self.findings = []

    def immune_scan(self, url: str) -> Dict:
        """Full immune system scan of a target."""
        print(f"\n  [IMMUNE SYSTEM] Activating biological defense testing...")
        
        start = time.time()
        
        # Phase 1: Build self-set (learn what's normal)
        print(f"\n  [PHASE 1] BUILDING SELF-SET (learning normal behavior)")
        self._build_self_set(url)
        
        # Phase 2: Negative selection (generate detectors)
        print(f"\n  [PHASE 2] NEGATIVE SELECTION (generating detectors)")
        self._negative_selection()
        
        # Phase 3: Detector patrol
        print(f"\n  [PHASE 3] DETECTOR PATROL (testing target)")
        self._detector_patrol(url)
        
        # Phase 4: Clonal selection (evolve successful detectors)
        print(f"\n  [PHASE 4] CLONAL SELECTION (evolving detectors)")
        self._clonal_selection()
        
        # Phase 5: Memory formation
        print(f"\n  [PHASE 5] MEMORY FORMATION (storing successful attacks)")
        self._form_memory()
        
        elapsed = time.time() - start
        
        print(f"\n  IMMUNE SCAN COMPLETE")
        print(f"    Self-set: {len(self.self_set)} signatures")
        print(f"    Detectors: {len(self.detectors)}")
        print(f"    Memory cells: {len(self.memory_cells)}")
        print(f"    Findings: {len(self.findings)}")
        print(f"    Time: {elapsed:.0f}s")
        
        return {
            'url': url,
            'findings': self.findings,
            'self_set_size': len(self.self_set),
            'detectors': len(self.detectors),
            'memory_cells': len(self.memory_cells),
            'time': elapsed,
        }

    def _build_self_set(self, url: str):
        """Learn what normal behavior looks like."""
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        # Collect normal responses
        normal_paths = ['/', '/index.html', '/about', '/contact', '/robots.txt']
        
        for path in normal_paths:
            try:
                target = urljoin(base, path)
                resp = self.session.get(target, timeout=self.timeout)
                signature = self._create_signature(resp.text, resp.headers)
                self.self_set.append({
                    'path': path,
                    'signature': signature,
                    'status': resp.status_code,
                    'size': len(resp.text),
                })
                print(f"    Learned: {path} ({resp.status_code}, {len(resp.text)} bytes)")
            except:
                pass
            time.sleep(0.2)
        
        print(f"    Self-set: {len(self.self_set)} signatures")

    def _negative_selection(self):
        """Generate detectors that DON'T match self-set (adversarial by nature)."""
        # Attack payloads that should NOT match normal behavior
        attack_templates = [
            '<script>alert(1)</script>',
            "' OR '1'='1",
            '{{7*77777}}',
            '../../../etc/passwd',
            'http://169.254.169.254',
            '; whoami',
            '{"__proto__":{"admin":true}}',
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
        ]
        
        for template in attack_templates:
            # Generate variations
            for _ in range(5):
                variation = self._mutate_detector(template)
                self.detectors.append({
                    'payload': variation,
                    'template': template,
                    'affinity': 0.0,  # How well it detects
                    'age': 0,
                })
        
        print(f"    Detectors: {len(self.detectors)}")

    def _detector_patrol(self, url: str):
        """Deploy detectors against the target."""
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        # Test endpoints
        test_paths = ['/admin', '/api', '/login', '/search', '/register']
        
        for path in test_paths:
            target = urljoin(base, path)
            
            for detector in self.detectors[:50]:  # Test top 50 detectors
                try:
                    # Test detector payload
                    test_url = f"{target}?q={detector['payload']}"
                    resp = self.session.get(test_url, timeout=self.timeout)
                    
                    signature = self._create_signature(resp.text, resp.headers)
                    
                    # Check if this is "non-self" (different from normal)
                    is_anomaly = self._is_anomaly(signature)
                    
                    if is_anomaly:
                        # Detector found something!
                        detector['affinity'] += 1.0
                        
                        self.findings.append({
                            'type': 'immune_detection',
                            'severity': 'HIGH',
                            'detail': f'Anomaly detected at {path} with payload: {detector["payload"][:50]}',
                            'confidence': min(detector['affinity'] / 5.0, 1.0),
                            'url': target,
                            'detector': detector['template'],
                        })
                        print(f"    [DETECTED] {path}: {detector['template'][:30]}")
                    
                except:
                    pass
                time.sleep(0.05)

    def _clonal_selection(self):
        """Evolve successful detectors (affinity maturation)."""
        # Sort by affinity
        self.detectors.sort(key=lambda d: -d['affinity'])
        
        # Clone and mutate top detectors
        elite = self.detectors[:10]
        new_detectors = []
        
        for detector in elite:
            if detector['affinity'] > 0:
                # Clone with hypermutation
                for _ in range(3):
                    clone = detector.copy()
                    clone['payload'] = self._mutate_detector(detector['payload'])
                    clone['affinity'] = 0.0
                    clone['age'] = 0
                    new_detectors.append(clone)
        
        self.detectors.extend(new_detectors)
        print(f"    Evolved: {len(new_detectors)} new detectors")

    def _form_memory(self):
        """Store successful attack patterns as memory cells."""
        for detector in self.detectors:
            if detector['affinity'] > 2:
                self.memory_cells.append({
                    'payload': detector['payload'],
                    'template': detector['template'],
                    'affinity': detector['affinity'],
                    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                })
        
        print(f"    Memory cells: {len(self.memory_cells)}")

    def _create_signature(self, body: str, headers: Dict) -> str:
        """Create a behavioral signature from response."""
        features = [
            str(len(body)),
            str(body[:100].count('<')),
            str(body[:100].count('{')),
            str(len(headers)),
            str(body.lower().count('error')),
            str(body.lower().count('admin')),
        ]
        return '|'.join(features)

    def _is_anomaly(self, signature: str) -> bool:
        """Check if a signature is anomalous (non-self)."""
        for self_sig in self.self_set:
            if self._similarity(signature, self_sig['signature']) > 0.8:
                return False  # Matches self = normal
        return True  # Doesn't match self = anomaly

    def _similarity(self, sig1: str, sig2: str) -> float:
        """Compute similarity between two signatures."""
        if not sig1 or not sig2:
            return 0.0
        
        set1 = set(sig1.split('|'))
        set2 = set(sig2.split('|'))
        
        intersection = len(set1 & set2)
        union = len(set1 | set2)
        
        return intersection / union if union > 0 else 0.0

    def _mutate_detector(self, payload: str) -> str:
        """Mutate a detector payload."""
        mutations = [
            lambda p: p.upper(),
            lambda p: p.lower(),
            lambda p: p.replace('<', '%3C').replace('>', '%3E'),
            lambda p: p.replace("'", "\\'"),
            lambda p: p + '<!-- -->',
            lambda p: p[::-1],
            lambda p: ''.join(c + '\u200b' for c in p[:20]),
        ]
        
        mutation = random.choice(mutations)
        return mutation(payload)
