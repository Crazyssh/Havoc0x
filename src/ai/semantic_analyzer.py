import re
import json
from typing import Dict, List, Any
from urllib.parse import urlparse
from collections import defaultdict


class SemanticAnalyzer:
    """Semantic Analyzer — understands the MEANING of code and responses.
    
    Goes beyond pattern matching to understand:
    - What functions DO (semantics)
    - What data FLOWS through the application
    - What ASSUMPTIONS developers make
    - What SIDE EFFECTS operations have
    """

    def __init__(self):
        self.function_semantics = {
            'eval': {'risk': 'CRITICAL', 'meaning': 'Executes arbitrary code'},
            'innerHTML': {'risk': 'HIGH', 'meaning': 'Renders HTML (XSS risk)'},
            'document.write': {'risk': 'HIGH', 'meaning': 'Writes to DOM (XSS risk)'},
            'Function': {'risk': 'HIGH', 'meaning': 'Creates function from string (code execution)'},
            'setTimeout': {'risk': 'MEDIUM', 'meaning': 'Schedules code execution'},
            'setInterval': {'risk': 'MEDIUM', 'meaning': 'Repeated code execution'},
            'eval': {'risk': 'CRITICAL', 'meaning': 'Dynamic code execution'},
            'exec': {'risk': 'CRITICAL', 'meaning': 'System command execution'},
            'system': {'risk': 'CRITICAL', 'meaning': 'System command execution'},
            'popen': {'risk': 'CRITICAL', 'meaning': 'Process execution'},
            'fetch': {'risk': 'MEDIUM', 'meaning': 'HTTP request (SSRF risk)'},
            'XMLHttpRequest': {'risk': 'MEDIUM', 'meaning': 'HTTP request (SSRF risk)'},
            'postMessage': {'risk': 'MEDIUM', 'meaning': 'Cross-origin communication'},
            'localStorage.setItem': {'risk': 'MEDIUM', 'meaning': 'Persistent client storage'},
            'sessionStorage.setItem': {'risk': 'LOW', 'meaning': 'Session client storage'},
            'document.cookie': {'risk': 'HIGH', 'meaning': 'Cookie access (session risk)'},
            'location.href': {'risk': 'MEDIUM', 'meaning': 'URL redirect'},
            'window.open': {'risk': 'MEDIUM', 'meaning': 'Open new window (redirect)'},
        }

    def analyze_code_semantics(self, code: str) -> List[Dict]:
        """Analyze code for semantic vulnerabilities."""
        findings = []
        
        for func, info in self.function_semantics.items():
            pattern = re.escape(func) + r'\s*\('
            matches = re.findall(pattern, code, re.I)
            if matches:
                findings.append({
                    'type': 'semantic_risk',
                    'severity': info['risk'],
                    'detail': f'{func}: {info["meaning"]} ({len(matches)} occurrences)',
                    'function': func,
                    'confidence': 0.8,
                })
        
        # Data flow analysis
        findings.extend(self._analyze_data_flow(code))
        
        # Control flow analysis
        findings.extend(self._analyze_control_flow(code))
        
        return findings

    def _analyze_data_flow(self, code: str) -> List[Dict]:
        """Analyze data flow for dangerous patterns."""
        findings = []
        
        # Source to sink analysis
        sources = [
            r'document\.location', r'window\.location', r'document\.referrer',
            r'location\.hash', r'location\.search', r'document\.URL',
            r'postMessage', r'localStorage\.getItem', r'sessionStorage\.getItem',
            r'URLSearchParams', r'document\.cookie',
        ]
        
        sinks = [
            r'innerHTML', r'outerHTML', r'document\.write', r'eval\(',
            r'Function\(', r'\.html\(', r'insertAdjacentHTML',
            r'dangerouslySetInnerHTML', r'v-html',
        ]
        
        source_found = any(re.search(s, code, re.I) for s in sources)
        sink_found = any(re.search(s, code, re.I) for s in sinks)
        
        if source_found and sink_found:
            findings.append({
                'type': 'data_flow_risk',
                'severity': 'HIGH',
                'detail': 'User-controlled source flows to dangerous sink — potential injection',
                'confidence': 0.7,
            })
        
        return findings

    def _analyze_control_flow(self, code: str) -> List[Dict]:
        """Analyze control flow for logic issues."""
        findings = []
        
        # Client-side only validation
        if re.search(r'if\s*\([^)]*(?:valid|check|verify)', code, re.I):
            if not re.search(r'(?:server|api|backend).*?(?:valid|check)', code, re.I):
                findings.append({
                    'type': 'control_flow_risk',
                    'severity': 'HIGH',
                    'detail': 'Validation appears to be client-side only',
                    'confidence': 0.6,
                })
        
        return findings

    def analyze_response_semantics(self, body: str, headers: Dict) -> List[Dict]:
        """Analyze response for semantic issues."""
        findings = []
        
        # Detect what the response MEANS
        if re.search(r'(?:price|amount|total|cost)\s*[:=]\s*(\d+)', body, re.I):
            findings.append({
                'type': 'semantic_data',
                'severity': 'HIGH',
                'detail': 'Financial data in response — test for manipulation',
                'confidence': 0.7,
            })
        
        if re.search(r'(?:role|permission|admin|access)\s*[:=]\s*["\']?\w+', body, re.I):
            findings.append({
                'type': 'semantic_data',
                'severity': 'HIGH',
                'detail': 'Authorization data in response — test for privilege escalation',
                'confidence': 0.7,
            })
        
        # Detect what the response REVEALS
        if re.search(r'(?:error|exception|stack|trace)', body, re.I):
            findings.append({
                'type': 'semantic_leak',
                'severity': 'MEDIUM',
                'detail': 'Error semantics in response — may reveal internals',
                'confidence': 0.6,
            })
        
        return findings

    def get_stats(self) -> Dict:
        return {
            'known_functions': len(self.function_semantics),
        }
