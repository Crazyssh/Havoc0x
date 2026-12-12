import json
import os
import time
import re
from typing import Dict, List, Any
from collections import defaultdict


class AutoLearner:
    """Auto-learning engine — learns from every scan and improves over time.
    
    Stores:
    - Successful attacks (what worked)
    - Failed attempts (what didn't work, and why)
    - Site fingerprints (what tech each site uses)
    - Adapted strategies (what to try next)
    """

    def __init__(self, data_dir="datasets"):
        self.data_dir = data_dir
        self.memory_file = os.path.join(data_dir, "auto_learn_memory.json")
        self.memory = {
            'successful_attacks': [],
            'failed_attempts': [],
            'site_fingerprints': {},
            'tech_vulnerabilities': defaultdict(list),
            'payload_effectiveness': defaultdict(lambda: {'attempts': 0, 'successes': 0}),
            'scan_count': 0,
            'total_findings': 0,
        }
        self._load_memory()

    def _load_memory(self):
        """Load learning memory from disk."""
        if os.path.exists(self.memory_file):
            try:
                with open(self.memory_file, 'r', encoding='utf-8') as f:
                    saved = json.load(f)
                self.memory.update(saved)
                print(f"  Auto-learner loaded: {self.memory['scan_count']} scans, {self.memory['total_findings']} findings")
            except:
                pass

    def _save_memory(self):
        """Save learning memory to disk."""
        os.makedirs(self.data_dir, exist_ok=True)
        with open(self.memory_file, 'w', encoding='utf-8') as f:
            json.dump(self.memory, f, indent=2, ensure_ascii=False, default=str)

    def record_scan(self, url: str, findings: List[Dict], tech: Dict = None):
        """Record scan results for learning."""
        self.memory['scan_count'] += 1
        self.memory['total_findings'] += len(findings)
        
        # Record site fingerprint
        domain = urlparse(url).netloc
        if tech:
            self.memory['site_fingerprints'][domain] = {
                'tech': tech,
                'last_scanned': time.strftime('%Y-%m-%d %H:%M:%S'),
                'findings_count': len(findings),
            }
        
        # Record findings
        for f in findings:
            vuln_type = f.get('type', 'unknown')
            severity = f.get('severity', 'MEDIUM')
            payload = f.get('payload', '')
            confidence = f.get('confidence', 0)
            
            if confidence > 0.7:
                self.memory['successful_attacks'].append({
                    'url': url,
                    'type': vuln_type,
                    'severity': severity,
                    'payload': payload[:200],
                    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                })
                
                # Track payload effectiveness
                if payload:
                    key = payload[:50]
                    self.memory['payload_effectiveness'][key]['successes'] += 1
                
                # Track tech vulnerabilities
                if tech:
                    for t in tech.values():
                        if t:
                            self.memory['tech_vulnerabilities'][str(t)].append(vuln_type)
            
            # Record attack patterns
            if tech:
                for t in tech.values():
                    if t and vuln_type != 'secure':
                        self.memory['tech_vulnerabilities'][str(t)].append(vuln_type)
        
        self._save_memory()

    def record_failed(self, url: str, payload: str, reason: str):
        """Record failed attempt for learning."""
        self.memory['failed_attempts'].append({
            'url': url,
            'payload': payload[:200],
            'reason': reason,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
        })
        
        # Track payload effectiveness
        key = payload[:50]
        self.memory['payload_effectiveness'][key]['attempts'] += 1
        
        # Keep only last 1000 failed attempts
        if len(self.memory['failed_attempts']) > 1000:
            self.memory['failed_attempts'] = self.memory['failed_attempts'][-1000:]
        
        self._save_memory()

    def get_recommendations(self, url: str, tech: Dict = None) -> List[Dict]:
        """Get AI recommendations based on learning."""
        recommendations = []
        domain = urlparse(url).netloc
        
        # Check if we've scanned this site before
        if domain in self.memory['site_fingerprints']:
            prev = self.memory['site_fingerprints'][domain]
            recommendations.append({
                'type': 'previous_scan',
                'detail': f"Previously scanned with {prev['findings_count']} findings",
                'priority': 'INFO',
            })
        
        # Check tech-specific vulnerabilities
        if tech:
            for t in tech.values():
                if t and str(t) in self.memory['tech_vulnerabilities']:
                    vulns = self.memory['tech_vulnerabilities'][str(t)]
                    common_vulns = self._most_common(vulns)
                    for vuln, count in common_vulns[:3]:
                        recommendations.append({
                            'type': 'tech_vulnerability',
                            'detail': f"{t} commonly has {vuln} (seen {count} times)",
                            'priority': 'HIGH',
                            'vuln_type': vuln,
                        })
        
        # Get most effective payloads
        effective = self._get_effective_payloads()
        if effective:
            recommendations.append({
                'type': 'effective_payloads',
                'detail': f"Top payloads: {', '.join(p['payload'][:30] for p in effective[:3])}",
                'priority': 'MEDIUM',
                'payloads': effective[:5],
            })
        
        return recommendations

    def get_stats(self) -> Dict:
        """Get learning statistics."""
        return {
            'scans': self.memory['scan_count'],
            'total_findings': self.memory['total_findings'],
            'successful_attacks': len(self.memory['successful_attacks']),
            'failed_attempts': len(self.memory['failed_attempts']),
            'sites_known': len(self.memory['site_fingerprints']),
            'tech_vulnerabilities': len(self.memory['tech_vulnerabilities']),
            'unique_payloads': len(self.memory['payload_effectiveness']),
        }

    def _most_common(self, items: List) -> List[tuple]:
        """Get most common items."""
        counts = defaultdict(int)
        for item in items:
            counts[item] += 1
        return sorted(counts.items(), key=lambda x: -x[1])

    def _get_effective_payloads(self) -> List[Dict]:
        """Get most effective payloads based on success rate."""
        effective = []
        for payload, stats in self.memory['payload_effectiveness'].items():
            if stats['attempts'] > 0:
                rate = stats['successes'] / stats['attempts']
                if rate > 0.3 and stats['successes'] > 1:
                    effective.append({
                        'payload': payload,
                        'success_rate': rate,
                        'attempts': stats['attempts'],
                        'successes': stats['successes'],
                    })
        effective.sort(key=lambda x: -x['success_rate'])
        return effective[:10]

    def generate_improved_payloads(self, vuln_type: str, failed_payloads: List[str]) -> List[str]:
        """Generate improved payloads based on what failed."""
        improved = []
        
        # Analyze why payloads failed
        for payload in failed_payloads:
            # If blocked by WAF, try encoding
            if '<script' in payload.lower():
                improved.append(payload.replace('<script', '<scr<scriptipt'))
                improved.append(payload.replace('<script', '%3Cscript'))
                improved.append(payload.replace('alert', 'alalertert'))
            
            # If blocked quotes, try alternative
            if "'" in payload:
                improved.append(payload.replace("'", '"'))
                improved.append(payload.replace("'", "\\'"))
                improved.append(payload.replace("'", "%27"))
        
        return improved[:10]


# Import at top level for convenience
from urllib.parse import urlparse
