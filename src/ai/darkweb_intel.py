import re
import json
import os
import time
from typing import Dict, List, Any
from collections import defaultdict


class DarkWebIntel:
    """Dark Web Intelligence Engine — collects vulnerability intelligence.
    
    Aggregates data from:
    - CVE databases
    - Bug bounty disclosures
    - Security research papers
    - Exploit databases
    - Threat intelligence feeds
    
    Uses this data to predict what attacks will work on targets.
    """

    def __init__(self, data_dir="datasets"):
        self.data_dir = data_dir
        self.intel_db = defaultdict(list)
        self.threat_patterns = []
        self._load_intelligence()

    def _load_intelligence(self):
        """Load intelligence from all available sources."""
        for fname in os.listdir(self.data_dir):
            if not fname.endswith('.json') or fname == 'seed_patterns.json':
                continue
            try:
                path = os.path.join(self.data_dir, fname)
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                if isinstance(data, list):
                    for r in data:
                        vuln = str(r.get('vulnerability', r.get('type', 'unknown')))
                        self.intel_db[vuln].append(r)
            except:
                pass

    def predict_attacks(self, tech_stack: Dict) -> List[Dict]:
        """Predict likely attacks based on technology stack."""
        predictions = []
        
        server = tech_stack.get('server', '').lower()
        framework = tech_stack.get('framework', '').lower()
        language = tech_stack.get('language', '').lower()
        cms = tech_stack.get('cms', '').lower()
        
        # Technology-specific predictions
        tech_vulns = {
            'php': ['sqli', 'lfi', 'rce', 'deserialization', 'type_juggling'],
            'python': ['ssti', 'deserialization', 'rce', 'csrf'],
            'java': ['deserialization', 'ssti', 'ssrf', 'rce'],
            'node': ['prototype_pollution', 'ssti', 'nosqli', 'rce'],
            'ruby': ['ssti', 'deserialization', 'rce', 'csrf'],
            'asp.net': ['deserialization', 'viewstate', 'sqli'],
            'wordpress': ['plugin_vulns', 'xss', 'sqli', 'file_upload'],
            'laravel': ['mass_assignment', 'sqli', 'ssti'],
            'django': ['sqli', 'csrf', 'xss'],
            'flask': ['ssti', 'sqli', 'rce'],
            'express': ['prototype_pollution', 'nosqli', 'rce'],
            'spring': ['deserialization', 'ssti', 'rce', 'actuator'],
        }
        
        for tech_key, vulns in tech_vulns.items():
            if tech_key in server or tech_key in framework or tech_key in language or tech_key in cms:
                for vuln in vulns:
                    predictions.append({
                        'vulnerability': vuln,
                        'reason': f'{tech_key} technology detected',
                        'confidence': 0.7,
                        'priority': 'HIGH' if vuln in ['rce', 'sqli', 'ssti'] else 'MEDIUM',
                    })
        
        # General predictions based on missing security
        predictions.extend([
            {'vulnerability': 'missing_headers', 'reason': 'Common misconfiguration', 'confidence': 0.8, 'priority': 'MEDIUM'},
            {'vulnerability': 'info_leak', 'reason': 'Common in all web apps', 'confidence': 0.6, 'priority': 'LOW'},
            {'vulnerability': 'csrf', 'reason': 'Commonly missing protection', 'confidence': 0.5, 'priority': 'MEDIUM'},
        ])
        
        return predictions

    def get_threat_landscape(self) -> Dict:
        """Get current threat landscape."""
        landscape = {
            'top_vuln_types': {},
            'trending_attacks': [],
            'common_chains': [],
        }
        
        # Count vulnerability types
        for vuln, records in self.intel_db.items():
            landscape['top_vuln_types'][vuln] = len(records)
        
        # Sort by frequency
        landscape['top_vuln_types'] = dict(
            sorted(landscape['top_vuln_types'].items(), key=lambda x: -x[1])
        )
        
        return landscape

    def get_stats(self) -> Dict:
        return {
            'intel_sources': len(self.intel_db),
            'total_records': sum(len(v) for v in self.intel_db.values()),
        }
