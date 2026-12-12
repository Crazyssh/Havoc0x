import json
import os
import time
from typing import Dict, List, Any
from urllib.parse import urlparse
from collections import defaultdict


class TargetMemory:
    """AI Memory — remembers EVERYTHING about each target.
    
    First scan: discovers X
    Second scan: discovers Y (new)
    AI knows: "Target has X + Y → can chain"
    AI knows: "Target uses tech Z → try CVE ABC"
    AI knows: "Last scan 3 days ago → check for changes"
    """

    def __init__(self, memory_dir="datasets/target_memory"):
        self.memory_dir = memory_dir
        os.makedirs(memory_dir, exist_ok=True)
        self.targets = {}
        self._load_all()

    def _load_all(self):
        """Load all target memories from disk."""
        for fname in os.listdir(self.memory_dir):
            if fname.endswith('.json'):
                domain = fname.replace('.json', '')
                try:
                    with open(os.path.join(self.memory_dir, fname), 'r', encoding='utf-8') as f:
                        self.targets[domain] = json.load(f)
                except:
                    pass

    def _save(self, domain: str):
        """Save target memory to disk."""
        path = os.path.join(self.memory_dir, f"{domain}.json")
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(self.targets[domain], f, indent=2, ensure_ascii=False, default=str)

    def record_scan(self, url: str, findings: List[Dict], tech: Dict = None):
        """Record a scan result for a target."""
        domain = urlparse(url).netloc
        
        if domain not in self.targets:
            self.targets[domain] = {
                'domain': domain,
                'first_seen': time.strftime('%Y-%m-%d %H:%M:%S'),
                'scans': [],
                'all_findings': [],
                'tech_stack': {},
                'endpoints': set(),
                'vuln_types': defaultdict(int),
                'attack_surface': {},
            }
        
        target = self.targets[domain]
        
        # Record scan
        scan = {
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'url': url,
            'findings_count': len(findings),
            'findings': findings,
        }
        target['scans'].append(scan)
        
        # Update findings
        for f in findings:
            vuln_type = f.get('type', 'unknown')
            target['vuln_types'][vuln_type] = target['vuln_types'].get(vuln_type, 0) + 1
            target['all_findings'].append({
                'type': vuln_type,
                'severity': f.get('severity', 'MEDIUM'),
                'detail': f.get('detail', '')[:200],
                'url': url,
                'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            })
        
        # Update tech stack
        if tech:
            target['tech_stack'].update(tech)
        
        # Track endpoints
        parsed = urlparse(url)
        target['endpoints'].add(parsed.path)
        
        target['last_scan'] = time.strftime('%Y-%m-%d %H:%M:%S')
        target['total_scans'] = len(target['scans'])
        
        # Convert sets to lists for JSON
        target['endpoints'] = list(target['endpoints'])
        
        self._save(domain)

    def get_target(self, url: str) -> Dict:
        """Get all memory about a target."""
        domain = urlparse(url).netloc
        return self.targets.get(domain, {})

    def get_previous_findings(self, url: str) -> List[Dict]:
        """Get all previous findings for a target."""
        target = self.get_target(url)
        return target.get('all_findings', [])

    def get_tech_stack(self, url: str) -> Dict:
        """Get known tech stack for a target."""
        target = self.get_target(url)
        return target.get('tech_stack', {})

    def get_scan_count(self, url: str) -> int:
        """Get how many times we've scanned this target."""
        target = self.get_target(url)
        return target.get('total_scans', 0)

    def get_vuln_history(self, url: str) -> Dict:
        """Get vulnerability history for a target."""
        target = self.get_target(url)
        return target.get('vuln_types', {})

    def get_recommendations(self, url: str) -> List[str]:
        """Get AI recommendations based on memory."""
        target = self.get_target(url)
        recommendations = []
        
        if not target:
            return ['First scan — no previous data available.']
        
        # Check for new vs old findings
        vuln_types = target.get('vuln_types', {})
        if vuln_types:
            most_common = max(vuln_types, key=vuln_types.get)
            recommendations.append(f'Most common vulnerability: {most_common} ({vuln_types[most_common]} times)')
        
        # Check scan frequency
        total_scans = target.get('total_scans', 0)
        if total_scans > 1:
            recommendations.append(f'Scanned {total_scans} times — check for changes since last scan')
        
        # Check tech stack
        tech = target.get('tech_stack', {})
        if tech:
            recommendations.append(f'Known tech: {", ".join(str(v) for v in tech.values() if v)}')
        
        return recommendations

    def get_all_targets(self) -> List[Dict]:
        """Get summary of all known targets."""
        summaries = []
        for domain, target in self.targets.items():
            summaries.append({
                'domain': domain,
                'total_scans': target.get('total_scans', 0),
                'total_findings': len(target.get('all_findings', [])),
                'vuln_types': dict(target.get('vuln_types', {})),
                'last_scan': target.get('last_scan', 'Never'),
                'tech_stack': target.get('tech_stack', {}),
            })
        return summaries

    def get_stats(self) -> Dict:
        return {
            'total_targets': len(self.targets),
            'total_scans': sum(t.get('total_scans', 0) for t in self.targets.values()),
            'total_findings': sum(len(t.get('all_findings', [])) for t in self.targets.values()),
        }
