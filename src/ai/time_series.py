import time
import json
import os
from typing import Dict, List, Any
from urllib.parse import urlparse
from collections import defaultdict


class TimeSeriesAnalyzer:
    """Scans target periodically → detects changes over time.
    
    - New pages appear → potential new feature = new attack surface
    - Headers change → potential misconfiguration
    - Response time changes → potential blind injection
    - Content changes → potential data leakage
    """

    def __init__(self, data_dir="datasets/time_series"):
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.snapshots = defaultdict(list)

    def take_snapshot(self, url: str, headers: Dict, body: str, status: int, response_time: float) -> Dict:
        """Take a snapshot of current state."""
        domain = urlparse(url).netloc
        
        snapshot = {
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'url': url,
            'status': status,
            'body_size': len(body),
            'response_time': response_time,
            'headers': {k: v[:100] for k, v in headers.items()},
            'body_hash': hash(body[:5000]),
            'title': self._extract_title(body),
            'links_count': len(self._extract_links(body)),
            'forms_count': len(self._extract_forms(body)),
            'scripts_count': len(self._extract_scripts(body)),
        }
        
        self.snapshots[domain].append(snapshot)
        
        # Save to disk
        self._save_snapshot(domain, snapshot)
        
        return snapshot

    def detect_changes(self, url: str, current_headers: Dict, current_body: str, 
                       current_status: int, current_time: float) -> List[Dict]:
        """Compare current state with previous snapshots."""
        findings = []
        domain = urlparse(url).netloc
        
        if domain not in self.snapshots or not self.snapshots[domain]:
            return findings
        
        last = self.snapshots[domain][-1]
        
        # Status code change
        if current_status != last['status']:
            findings.append({
                'type': 'status_change',
                'severity': 'MEDIUM',
                'detail': f'Status changed: {last["status"]} → {current_status}',
                'confidence': 0.8,
            })
        
        # Size change
        current_size = len(current_body)
        size_diff = abs(current_size - last['body_size'])
        if size_diff > last['body_size'] * 0.3:
            findings.append({
                'type': 'size_change',
                'severity': 'MEDIUM',
                'detail': f'Body size changed significantly: {last["body_size"]} → {current_size} ({size_diff} bytes diff)',
                'confidence': 0.7,
            })
        
        # New links
        current_links = set(self._extract_links(current_body))
        last_links_count = last['links_count']
        if len(current_links) > last_links_count * 1.5:
            findings.append({
                'type': 'new_links',
                'severity': 'LOW',
                'detail': f'New links detected: {last_links_count} → {len(current_links)}',
                'confidence': 0.5,
            })
        
        # Response time change
        if current_time > last['response_time'] * 3 and current_time > 2:
            findings.append({
                'type': 'timing_change',
                'severity': 'MEDIUM',
                'detail': f'Response time increased: {last["response_time"]:.2f}s → {current_time:.2f}s',
                'confidence': 0.6,
            })
        
        # Header changes
        last_headers = last.get('headers', {})
        for h in ['server', 'x-powered-by', 'x-frame-options', 'content-security-policy']:
            was = last_headers.get(h, '').lower()
            now = {k.lower(): v for k, v in current_headers.items()}.get(h, '').lower()
            if was != now:
                findings.append({
                    'type': 'header_change',
                    'severity': 'MEDIUM',
                    'detail': f'Header {h} changed: "{was}" → "{now}"',
                    'confidence': 0.8,
                })
        
        return findings

    def _extract_title(self, body: str) -> str:
        import re
        match = re.search(r'<title[^>]*>(.*?)</title>', body, re.I | re.DOTALL)
        return match.group(1).strip() if match else ''

    def _extract_links(self, body: str) -> List[str]:
        import re
        return re.findall(r'href=["\']([^"\']+)["\']', body, re.I)

    def _extract_forms(self, body: str) -> List[str]:
        import re
        return re.findall(r'<form[^>]*>', body, re.I)

    def _extract_scripts(self, body: str) -> List[str]:
        import re
        return re.findall(r'<script[^>]*>', body, re.I)

    def _save_snapshot(self, domain: str, snapshot: Dict):
        path = os.path.join(self.data_dir, f"{domain}.json")
        existing = []
        if os.path.exists(path):
            try:
                with open(path, 'r') as f:
                    existing = json.load(f)
            except:
                pass
        existing.append(snapshot)
        # Keep last 100 snapshots
        existing = existing[-100:]
        with open(path, 'w') as f:
            json.dump(existing, f, indent=2)

    def get_history(self, url: str) -> List[Dict]:
        domain = urlparse(url).netloc
        return self.snapshots.get(domain, [])

    def get_stats(self) -> Dict:
        return {
            'domains_tracked': len(self.snapshots),
            'total_snapshots': sum(len(v) for v in self.snapshots.values()),
        }
