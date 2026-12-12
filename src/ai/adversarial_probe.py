import requests
import time
import random
import string
import re
from typing import Dict, List, Any
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed


class AdversarialProbeEngine:
    """Adversarial Probe Engine — generates probes to reveal application internals.
    
    Not attacks per se, but inputs that:
    1. Trigger error messages (reveal tech stack)
    2. Cause unusual responses (reveal logic)
    3. Test boundary conditions (reveal assumptions)
    4. Measure timing differences (reveal processing)
    """

    def __init__(self, timeout=15):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0'
        self.probe_results = []

    def probe_target(self, url: str) -> Dict:
        """Run all probes against a target."""
        print(f"\n  [PROBE] Probing {url}...")
        
        # Get baseline
        try:
            baseline = self.session.get(url, timeout=self.timeout)
            baseline_len = len(baseline.text)
            baseline_status = baseline.status_code
        except:
            return {'url': url, 'error': 'Connection failed'}
        
        probes = []
        
        # Probe 1: Error-triggering inputs
        print(f"    [1] Error probes...")
        probes.extend(self._error_probes(url, baseline_len))
        
        # Probe 2: Boundary condition probes
        print(f"    [2] Boundary probes...")
        probes.extend(self._boundary_probes(url, baseline_len))
        
        # Probe 3: Technology fingerprint probes
        print(f"    [3] Tech probes...")
        probes.extend(self._tech_probes(url))
        
        # Probe 4: Logic probes
        print(f"    [4] Logic probes...")
        probes.extend(self._logic_probes(url, baseline_len))
        
        # Probe 5: Timing probes
        print(f"    [5] Timing probes...")
        probes.extend(self._timing_probes(url))
        
        self.probe_results = probes
        
        findings = [p for p in probes if p.get('anomalous', False)]
        
        print(f"\n  PROBE COMPLETE: {len(probes)} probes, {len(findings)} anomalies")
        
        return {
            'url': url,
            'probes': len(probes),
            'anomalies': len(findings),
            'findings': findings,
        }

    def _error_probes(self, url: str, baseline_len: int) -> List[Dict]:
        """Probes designed to trigger error messages."""
        probes = []
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        error_inputs = [
            ("'", "Single quote"),
            ('"', "Double quote"),
            ("\\", "Backslash"),
            ("%", "Percent"),
            ("<", "Less than"),
            (">", "Greater than"),
            ("{{", "Template open"),
            ("}}", "Template close"),
            ("${", "EL open"),
            ("<%", "JSP open"),
            ("__proto__", "Prototype"),
            ("constructor", "Constructor"),
            ("__defineGetter__", "Define getter"),
            ("toString()", "To string"),
            ("valueOf()", "Value of"),
        ]
        
        for payload, desc in error_inputs:
            try:
                start = time.time()
                resp = self.session.get(f"{base_url}?q={payload}", timeout=self.timeout)
                elapsed = time.time() - start
                
                probe = {
                    'type': 'error_probe',
                    'input': desc,
                    'status': resp.status_code,
                    'size': len(resp.text),
                    'baseline_size': baseline_len,
                    'size_diff': len(resp.text) - baseline_len,
                    'time': elapsed,
                    'anomalous': False,
                }
                
                # Check for anomalies
                if resp.status_code == 500:
                    probe['anomalous'] = True
                    probe['finding'] = f'Server error with {desc}'
                elif abs(len(resp.text) - baseline_len) > 500:
                    probe['anomalous'] = True
                    probe['finding'] = f'Response changed with {desc}'
                
                probes.append(probe)
            except:
                pass
            time.sleep(0.1)
        
        return probes

    def _boundary_probes(self, url: str, baseline_len: int) -> List[Dict]:
        """Probes for boundary conditions."""
        probes = []
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        boundaries = [
            ("A" * 10000, "Very long input"),
            ("A" * 100000, "Extremely long input"),
            ("", "Empty input"),
            (" ", "Whitespace"),
            ("\x00", "Null byte"),
            ("\n\r\t", "Control characters"),
            ("0", "Zero"),
            ("-1", "Negative"),
            ("999999999999", "Very large number"),
            ("0.00001", "Very small float"),
            ("true", "Boolean true"),
            ("false", "Boolean false"),
            ("null", "Null"),
            ("undefined", "Undefined"),
            ("NaN", "Not a number"),
            ("Infinity", "Infinity"),
        ]
        
        for payload, desc in boundaries:
            try:
                resp = self.session.get(f"{base_url}?q={payload}", timeout=self.timeout)
                
                probe = {
                    'type': 'boundary_probe',
                    'input': desc,
                    'status': resp.status_code,
                    'size': len(resp.text),
                    'size_diff': len(resp.text) - baseline_len,
                    'anomalous': False,
                }
                
                if resp.status_code == 500 or abs(len(resp.text) - baseline_len) > 500:
                    probe['anomalous'] = True
                    probe['finding'] = f'Boundary issue with {desc}'
                
                probes.append(probe)
            except:
                pass
            time.sleep(0.05)
        
        return probes

    def _tech_probes(self, url: str) -> List[Dict]:
        """Probes to fingerprint technology."""
        probes = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        tech_paths = [
            ('/.env', 'Environment file'),
            ('/.git/config', 'Git config'),
            ('/robots.txt', 'Robots.txt'),
            ('/sitemap.xml', 'Sitemap'),
            ('/favicon.ico', 'Favicon'),
            ('/crossdomain.xml', 'Cross-domain policy'),
            ('/.well-known/security.txt', 'Security contact'),
        ]
        
        for path, desc in tech_paths:
            try:
                resp = self.session.get(urljoin(base, path), timeout=self.timeout, allow_redirects=False)
                
                probe = {
                    'type': 'tech_probe',
                    'input': desc,
                    'path': path,
                    'status': resp.status_code,
                    'size': len(resp.text),
                    'anomalous': resp.status_code == 200 and len(resp.text) > 10,
                }
                
                if probe['anomalous']:
                    probe['finding'] = f'{desc} accessible at {path}'
                
                probes.append(probe)
            except:
                pass
            time.sleep(0.1)
        
        return probes

    def _logic_probes(self, url: str, baseline_len: int) -> List[Dict]:
        """Probes to test application logic."""
        probes = []
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        logic_tests = [
            ('admin', 'Admin keyword'),
            ('debug', 'Debug keyword'),
            ('test', 'Test keyword'),
            ('internal', 'Internal keyword'),
            ('hidden', 'Hidden keyword'),
            ('secret', 'Secret keyword'),
            ('backup', 'Backup keyword'),
            ('config', 'Config keyword'),
        ]
        
        for payload, desc in logic_tests:
            try:
                resp = self.session.get(f"{base_url}?q={payload}", timeout=self.timeout)
                
                probe = {
                    'type': 'logic_probe',
                    'input': desc,
                    'status': resp.status_code,
                    'size': len(resp.text),
                    'size_diff': len(resp.text) - baseline_len,
                    'anomalous': False,
                }
                
                if abs(len(resp.text) - baseline_len) > 1000:
                    probe['anomalous'] = True
                    probe['finding'] = f'Logic change with {desc}'
                
                probes.append(probe)
            except:
                pass
            time.sleep(0.1)
        
        return probes

    def _timing_probes(self, url: str) -> List[Dict]:
        """Probes to measure response timing."""
        probes = []
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        timing_inputs = [
            ("normal", "Normal input"),
            ("A" * 1000, "Long input"),
            ("' OR '1'='1", "SQL-like input"),
            ("{{7*7}}", "Template input"),
        ]
        
        for payload, desc in timing_inputs:
            times = []
            for _ in range(3):
                try:
                    start = time.time()
                    self.session.get(f"{base_url}?q={payload}", timeout=self.timeout)
                    times.append(time.time() - start)
                except:
                    pass
            
            if times:
                avg_time = sum(times) / len(times)
                probes.append({
                    'type': 'timing_probe',
                    'input': desc,
                    'avg_time': avg_time,
                    'anomalous': avg_time > 3,
                    'finding': f'Slow response ({avg_time:.1f}s) with {desc}' if avg_time > 3 else '',
                })
        
        return probes
