import time
import re
import statistics
from typing import Dict, List, Any
from collections import defaultdict


class ResponseListener:
    """AI that 'listens' to HTTP responses — detects patterns invisible to normal scanners.
    
    Not just status codes — analyzes:
    - Response time patterns (blind injection detection)
    - Response size patterns (data leakage)
    - Error message evolution (tech fingerprinting)
    - Response 'personality' (framework detection)
    """

    def __init__(self):
        self.response_history = defaultdict(list)
        self.baselines = {}

    def listen(self, url: str, response: Dict) -> List[Dict]:
        """Listen to a response and detect anomalies."""
        findings = []
        
        # Store in history
        self.response_history[url].append({
            'timestamp': time.time(),
            'status': response.get('status', 0),
            'size': len(response.get('body', '')),
            'time': response.get('response_time', 0),
            'headers': response.get('headers', {}),
        })
        
        # Analyze timing patterns
        findings.extend(self._analyze_timing(url, response))
        
        # Analyze size patterns
        findings.extend(self._analyze_size(url, response))
        
        # Analyze error evolution
        findings.extend(self._analyze_errors(url, response))
        
        # Analyze response personality
        findings.extend(self._analyze_personality(url, response))
        
        return findings

    def _analyze_timing(self, url: str, response: Dict) -> List[Dict]:
        """Detect timing-based vulnerabilities."""
        findings = []
        resp_time = response.get('response_time', 0)
        history = self.response_history[url]
        
        if len(history) >= 3:
            times = [h['time'] for h in history[-10:]]
            avg_time = statistics.mean(times)
            std_time = statistics.stdev(times) if len(times) > 1 else 0
            
            # Detect time-based blind injection
            if resp_time > avg_time + 3 * std_time and resp_time > 1:
                findings.append({
                    'type': 'timing_anomaly',
                    'severity': 'HIGH',
                    'detail': f'Response time anomaly: {resp_time:.2f}s (avg: {avg_time:.2f}s, std: {std_time:.2f}s)',
                    'confidence': 0.7,
                    'category': 'blind_injection',
                })
            
            # Detect consistent delays (time-based payload working)
            recent_delays = sum(1 for t in times[-5:] if t > avg_time + 2 * std_time)
            if recent_delays >= 3:
                findings.append({
                    'type': 'timing_pattern',
                    'severity': 'HIGH',
                    'detail': f'Consistent timing delays detected ({recent_delays}/5 recent requests)',
                    'confidence': 0.8,
                    'category': 'blind_injection',
                })
        
        return findings

    def _analyze_size(self, url: str, response: Dict) -> List[Dict]:
        """Detect size-based data leakage."""
        findings = []
        body_size = len(response.get('body', ''))
        history = self.response_history[url]
        
        if len(history) >= 3:
            sizes = [h['size'] for h in history[-10:]]
            avg_size = statistics.mean(sizes)
            
            # Detect sudden size increase (data leak)
            if body_size > avg_size * 2 and body_size > 1000:
                findings.append({
                    'type': 'size_anomaly',
                    'severity': 'MEDIUM',
                    'detail': f'Response size doubled: {body_size} bytes (avg: {avg_size:.0f})',
                    'confidence': 0.6,
                    'category': 'data_leak',
                })
            
            # Detect size decrease (error page)
            if body_size < avg_size * 0.5 and body_size > 0:
                findings.append({
                    'type': 'size_decrease',
                    'severity': 'LOW',
                    'detail': f'Response size halved: {body_size} bytes (avg: {avg_size:.0f})',
                    'confidence': 0.4,
                    'category': 'error_page',
                })
        
        return findings

    def _analyze_errors(self, url: str, response: Dict) -> List[Dict]:
        """Detect error message patterns."""
        findings = []
        body = response.get('body', '').lower()
        
        # Stack trace patterns
        stack_patterns = [
            (r'traceback \(most recent call last\)', 'Python stack trace'),
            (r'at \w+\.\w+\([\w.]+:\d+\)', 'Java stack trace'),
            (r'server error in.*application', 'ASP.NET error'),
            (r'unhandled exception', 'Unhandled exception'),
            (r'stack trace:', 'Stack trace exposed'),
            (r'internal server error', 'Internal server error'),
        ]
        
        for pattern, desc in stack_patterns:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'error_leak',
                    'severity': 'MEDIUM',
                    'detail': f'{desc} detected in response',
                    'confidence': 0.8,
                    'category': 'info_leak',
                })
        
        # Database error patterns
        db_errors = [
            (r'mysql_fetch|mysqli|pdo', 'MySQL error'),
            (r'postgresql|pg_query', 'PostgreSQL error'),
            (r'ora-\d{5}', 'Oracle error'),
            (r'sqlite|sqlite3', 'SQLite error'),
            (r'mongodb|mongo', 'MongoDB error'),
        ]
        
        for pattern, desc in db_errors:
            if re.search(pattern, body, re.I):
                findings.append({
                    'type': 'db_error',
                    'severity': 'HIGH',
                    'detail': f'{desc} exposed in response',
                    'confidence': 0.9,
                    'category': 'info_leak',
                })
        
        return findings

    def _analyze_personality(self, url: str, response: Dict) -> List[Dict]:
        """Detect framework/server personality from response patterns."""
        findings = []
        headers = response.get('headers', {})
        body = response.get('body', '')[:5000]
        h = {k.lower(): v for k, v in headers.items()}
        
        # Detect framework from response patterns
        patterns = {
            'Laravel': (r'laravel|csrf.token|XSRF-TOKEN', 'PHP Laravel framework'),
            'Django': (r'csrfmiddlewaretoken|django', 'Python Django framework'),
            'Rails': (r'authenticity_token|rails', 'Ruby on Rails framework'),
            'Express': (r'express|x-powered-by.*express', 'Node.js Express framework'),
            'Spring': (r'spring|springframework', 'Java Spring framework'),
            'ASP.NET': (r'__viewstate|asp.net', 'ASP.NET framework'),
            'Flask': (r'flask|werkzeug', 'Python Flask framework'),
            'FastAPI': (r'fastapi|swagger', 'Python FastAPI framework'),
        }
        
        for name, (pattern, desc) in patterns.items():
            combined = f"{body} {' '.join(h.values())}"
            if re.search(pattern, combined, re.I):
                findings.append({
                    'type': 'framework_detected',
                    'severity': 'INFO',
                    'detail': f'{desc} detected',
                    'confidence': 0.8,
                    'category': 'fingerprint',
                    'framework': name,
                })
        
        return findings

    def get_history(self, url: str) -> List[Dict]:
        return self.response_history.get(url, [])

    def get_stats(self) -> Dict:
        return {
            'urls_tracked': len(self.response_history),
            'total_responses': sum(len(v) for v in self.response_history.values()),
        }
