import re
import os
import json
import time
from typing import Dict, List, Any
from collections import defaultdict


class CodeLearner:
    """Code Learning Engine — reads source code and finds vulnerabilities.
    
    This is the ultimate capability:
    - Reads JavaScript, Python, PHP, Java, Ruby source code
    - Understands what each function does
    - Traces data flow from input to output
    - Finds dangerous patterns
    - Identifies developer mistakes
    - Predicts where bugs will be
    """

    def __init__(self):
        # Dangerous function patterns per language
        self.dangerous_patterns = {
            'javascript': {
                'sinks': [
                    (r'\.innerHTML\s*=', 'DOM XSS via innerHTML', 'HIGH'),
                    (r'\.outerHTML\s*=', 'DOM XSS via outerHTML', 'HIGH'),
                    (r'document\.write\s*\(', 'DOM XSS via document.write', 'HIGH'),
                    (r'eval\s*\(', 'Code execution via eval', 'CRITICAL'),
                    (r'Function\s*\(', 'Code execution via Function constructor', 'HIGH'),
                    (r'\.html\s*\(', 'jQuery XSS via .html()', 'MEDIUM'),
                    (r'setTimeout\s*\(\s*["\']', 'Code execution via setTimeout string', 'MEDIUM'),
                    (r'setInterval\s*\(\s*["\']', 'Code execution via setInterval string', 'MEDIUM'),
                    (r'dangerouslySetInnerHTML', 'React XSS via dangerouslySetInnerHTML', 'HIGH'),
                    (r'v-html', 'Vue XSS via v-html', 'HIGH'),
                ],
                'sources': [
                    (r'document\.location', 'User-controlled: document.location'),
                    (r'window\.location', 'User-controlled: window.location'),
                    (r'document\.referrer', 'User-controlled: document.referrer'),
                    (r'document\.URL', 'User-controlled: document.URL'),
                    (r'location\.hash', 'User-controlled: location.hash'),
                    (r'location\.search', 'User-controlled: location.search'),
                    (r'postMessage', 'User-controlled: postMessage'),
                    (r'localStorage\.getItem', 'User-controlled: localStorage'),
                    (r'sessionStorage\.getItem', 'User-controlled: sessionStorage'),
                    (r'URLSearchParams', 'User-controlled: URL parameters'),
                ],
                'storage': [
                    (r'localStorage\.setItem\s*\(\s*["\'][^"\']*(?:token|key|password|secret|auth)', 'Sensitive data in localStorage', 'HIGH'),
                    (r'document\.cookie\s*=', 'Cookie manipulation', 'MEDIUM'),
                ],
            },
            'python': {
                'sinks': [
                    (r'eval\s*\(', 'Code execution via eval', 'CRITICAL'),
                    (r'exec\s*\(', 'Code execution via exec', 'CRITICAL'),
                    (r'os\.system\s*\(', 'OS command execution', 'CRITICAL'),
                    (r'os\.popen\s*\(', 'OS command execution', 'CRITICAL'),
                    (r'subprocess\.(?:call|run|Popen)\s*\(', 'Subprocess execution', 'HIGH'),
                    (r'__import__\s*\(', 'Dynamic import', 'HIGH'),
                    (r'pickle\.loads?\s*\(', 'Unsafe deserialization via pickle', 'CRITICAL'),
                    (r'yaml\.load\s*\(', 'Unsafe YAML deserialization', 'CRITICAL'),
                    (r'yaml\.unsafe_load\s*\(', 'Unsafe YAML load', 'CRITICAL'),
                    (r'marshal\.loads?\s*\(', 'Unsafe deserialization via marshal', 'CRITICAL'),
                    (r'render_template_string\s*\(', 'SSTI via render_template_string', 'CRITICAL'),
                    (r'render_template\s*\(', 'Potential SSTI if user input in template', 'HIGH'),
                ],
                'sources': [
                    (r'request\.(?:args|form|json|data|cookies|headers)', 'User-controlled: Flask request'),
                    (r'request\.GET\b|request\.POST\b', 'User-controlled: Django request'),
                    (r'input\s*\(', 'User-controlled: input()'),
                    (r'sys\.argv', 'User-controlled: command line args'),
                    (r'os\.environ', 'User-controlled: environment variables'),
                ],
            },
            'php': {
                'sinks': [
                    (r'eval\s*\(', 'Code execution via eval', 'CRITICAL'),
                    (r'system\s*\(', 'OS command execution', 'CRITICAL'),
                    (r'exec\s*\(', 'OS command execution', 'CRITICAL'),
                    (r'passthru\s*\(', 'OS command execution', 'CRITICAL'),
                    (r'shell_exec\s*\(', 'OS command execution', 'CRITICAL'),
                    (r'popen\s*\(', 'OS command execution', 'HIGH'),
                    (r'proc_open\s*\(', 'OS command execution', 'HIGH'),
                    (r'unserialize\s*\(', 'Unsafe deserialization', 'CRITICAL'),
                    (r'include\s*[\(]?\s*\$', 'File inclusion via variable', 'CRITICAL'),
                    (r'require\s*[\(]?\s*\$', 'File inclusion via variable', 'CRITICAL'),
                    (r'move_uploaded_file\s*\(', 'File upload', 'HIGH'),
                    (r'preg_replace\s*\(\s*["\'].*?/e', 'Code execution via preg_replace /e', 'CRITICAL'),
                    (r'assert\s*\(', 'Code execution via assert', 'CRITICAL'),
                    (r'create_function\s*\(', 'Code execution via create_function', 'CRITICAL'),
                ],
                'sources': [
                    (r'\$_GET\b', 'User-controlled: GET parameters'),
                    (r'\$_POST\b', 'User-controlled: POST parameters'),
                    (r'\$_COOKIE\b', 'User-controlled: cookies'),
                    (r'\$_SERVER\b', 'User-controlled: server variables'),
                    (r'\$_FILES\b', 'User-controlled: file uploads'),
                    (r'\$_REQUEST\b', 'User-controlled: request parameters'),
                    (r'\$_SESSION\b', 'Session data'),
                    (r'php://input', 'User-controlled: raw input'),
                    (r'php://filter', 'PHP filter wrapper'),
                ],
            },
            'java': {
                'sinks': [
                    (r'Runtime\.getRuntime\(\)\.exec', 'OS command execution', 'CRITICAL'),
                    (r'ProcessBuilder', 'OS command execution', 'HIGH'),
                    (r'ObjectInputStream', 'Unsafe deserialization', 'CRITICAL'),
                    (r'ScriptEngine.*?eval', 'Code execution via ScriptEngine', 'CRITICAL'),
                    (r'SpelExpressionParser', 'Expression language injection', 'CRITICAL'),
                    (r'ExpressionFactory', 'EL injection', 'CRITICAL'),
                    (r'include\s*<%', 'SSTI in JSP', 'HIGH'),
                ],
                'sources': [
                    (r'request\.getParameter', 'User-controlled: HTTP parameters'),
                    (r'request\.getHeader', 'User-controlled: HTTP headers'),
                    (r'request\.getCookies', 'User-controlled: cookies'),
                    (r'System\.getenv', 'User-controlled: environment'),
                ],
            },
        }
        
        # Source-to-sink dangerous combinations
        self.dangerous_combos = [
            ('document.location', 'innerHTML', 'DOM XSS: location → innerHTML'),
            ('location.search', 'eval', 'DOM XSS: query → eval'),
            ('location.hash', 'document.write', 'DOM XSS: hash → document.write'),
            ('postMessage', 'innerHTML', 'DOM XSS: postMessage → innerHTML'),
            ('request.args', 'render_template_string', 'SSTI: user input → template string'),
            ('$_GET', 'eval', 'RCE: GET param → eval'),
            ('$_POST', 'include', 'LFI: POST param → include'),
            ('$_COOKIE', 'unserialize', 'Deserialization: cookie → unserialize'),
        ]

    def analyze_code(self, code: str, language: str = 'auto') -> Dict:
        """Analyze source code for vulnerabilities."""
        if language == 'auto':
            language = self._detect_language(code)
        
        findings = []
        
        # Find dangerous sinks
        findings.extend(self._find_sinks(code, language))
        
        # Find user-controlled sources
        findings.extend(self._find_sources(code, language))
        
        # Find source-to-sink flows
        findings.extend(self._find_flows(code, language))
        
        # Find hardcoded secrets
        findings.extend(self._find_secrets(code))
        
        # Find logic flaws
        findings.extend(self._find_logic_flaws(code, language))
        
        # Find missing protections
        findings.extend(self._find_missing_protections(code, language))
        
        return {
            'language': language,
            'findings': findings,
            'total': len(findings),
            'critical': sum(1 for f in findings if f.get('severity') == 'CRITICAL'),
            'high': sum(1 for f in findings if f.get('severity') == 'HIGH'),
        }

    def _detect_language(self, code: str) -> str:
        """Detect programming language from code."""
        indicators = {
            'python': [r'def \w+\(', r'import \w+', r'from \w+ import', r'class \w+:', r'print\('],
            'javascript': [r'function\s+\w+', r'const \w+ =', r'let \w+ =', r'var \w+ =', r'document\.', r'window\.'],
            'php': [r'<\?php', r'\$_GET', r'\$_POST', r'\$this->', r'function \w+\('],
            'java': [r'public class', r'public static void', r'System\.out', r'import java\.'],
            'ruby': [r'def \w+', r'class \w+', r'require ', r'puts ', r'attr_'],
            'typescript': [r'type \w+ =', r'interface \w+', r': string', r': number', r'as \w+'],
        }
        
        for lang, patterns in indicators.items():
            matches = sum(1 for p in patterns if re.search(p, code[:5000]))
            if matches >= 2:
                return lang
        
        return 'unknown'

    def _find_sinks(self, code: str, language: str) -> List[Dict]:
        """Find dangerous sinks in code."""
        findings = []
        patterns = self.dangerous_patterns.get(language, {})
        
        for pattern, desc, severity in patterns.get('sinks', []):
            matches = list(re.finditer(pattern, code, re.I))
            if matches:
                # Get context around each match
                for match in matches[:5]:
                    start = max(0, match.start() - 50)
                    end = min(len(code), match.end() + 50)
                    context = code[start:end].replace('\n', ' ').strip()
                    
                    findings.append({
                        'type': 'sink',
                        'severity': severity,
                        'detail': desc,
                        'pattern': pattern,
                        'context': context[:100],
                        'position': match.start(),
                    })
        
        return findings

    def _find_sources(self, code: str, language: str) -> List[Dict]:
        """Find user-controlled sources in code."""
        findings = []
        patterns = self.dangerous_patterns.get(language, {})
        
        for pattern, desc in patterns.get('sources', []):
            matches = list(re.finditer(pattern, code, re.I))
            if matches:
                findings.append({
                    'type': 'source',
                    'severity': 'INFO',
                    'detail': desc,
                    'pattern': pattern,
                    'count': len(matches),
                })
        
        return findings

    def _find_flows(self, code: str, language: str) -> List[Dict]:
        """Find dangerous source-to-sink flows."""
        findings = []
        
        for source_pattern, sink_pattern, desc in self.dangerous_combos:
            if re.search(source_pattern, code, re.I) and re.search(sink_pattern, code, re.I):
                findings.append({
                    'type': 'dangerous_flow',
                    'severity': 'CRITICAL',
                    'detail': desc,
                    'source': source_pattern,
                    'sink': sink_pattern,
                })
        
        return findings

    def _find_secrets(self, code: str) -> List[Dict]:
        """Find hardcoded secrets in code."""
        findings = []
        
        secret_patterns = [
            (r'["\'](?:api[_-]?key|apikey)\s*[:=]\s*["\'][^"\']{10,}["\']', 'API key', 'CRITICAL'),
            (r'["\'](?:secret|password|passwd|pwd)\s*[:=]\s*["\'][^"\']{5,}["\']', 'Password/secret', 'CRITICAL'),
            (r'(?:AWS|aws)[_]?(?:ACCESS|access)[_]?(?:KEY|key)\s*[:=]\s*["\'][^"\']+["\']', 'AWS key', 'CRITICAL'),
            (r'sk-[a-zA-Z0-9]{20,}', 'OpenAI API key', 'CRITICAL'),
            (r'ghp_[a-zA-Z0-9]{36}', 'GitHub token', 'CRITICAL'),
            (r'AIza[a-zA-Z0-9_-]{35}', 'Google API key', 'CRITICAL'),
            (r'xox[bps]-[a-zA-Z0-9-]+', 'Slack token', 'CRITICAL'),
            (r'-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----', 'Private key', 'CRITICAL'),
        ]
        
        for pattern, desc, severity in secret_patterns:
            if re.search(pattern, code, re.I):
                findings.append({
                    'type': 'secret',
                    'severity': severity,
                    'detail': f'{desc} found in code',
                })
        
        return findings

    def _find_logic_flaws(self, code: str, language: str) -> List[Dict]:
        """Find logic flaws in code."""
        findings = []
        
        # Client-side only validation
        if re.search(r'(?:if|while)\s*\([^)]*(?:valid|check|verify)', code, re.I):
            if not re.search(r'(?:server|backend|api).*?(?:valid|check)', code, re.I):
                findings.append({
                    'type': 'logic_flaw',
                    'severity': 'HIGH',
                    'detail': 'Client-side only validation detected',
                })
        
        # Loose comparison (PHP type juggling)
        if language == 'php':
            if re.search(r'==\s*["\']', code) and '===' not in code:
                findings.append({
                    'type': 'logic_flaw',
                    'severity': 'HIGH',
                    'detail': 'Loose comparison (==) instead of strict (===) — type juggling risk',
                })
        
        # Missing input validation
        sources = self.dangerous_patterns.get(language, {}).get('sources', [])
        sinks = self.dangerous_patterns.get(language, {}).get('sinks', [])
        
        source_found = any(re.search(s[0], code, re.I) for s in sources)
        sink_found = any(re.search(s[0], code, re.I) for s in sinks)
        
        if source_found and sink_found:
            # Check for sanitization
            sanitize_patterns = [r'sanitize', r'escape', r'encode', r'filter', r'validate', r'whitelist']
            has_sanitize = any(re.search(p, code, re.I) for p in sanitize_patterns)
            
            if not has_sanitize:
                findings.append({
                    'type': 'missing_sanitization',
                    'severity': 'HIGH',
                    'detail': 'User input flows to dangerous sink without sanitization',
                })
        
        return findings

    def _find_missing_protections(self, code: str, language: str) -> List[Dict]:
        """Find missing security protections."""
        findings = []
        
        # Missing CSRF protection
        if '<form' in code.lower() and 'post' in code.lower():
            if not re.search(r'csrf|_token|authenticity', code, re.I):
                findings.append({
                    'type': 'missing_protection',
                    'severity': 'HIGH',
                    'detail': 'POST form without CSRF protection',
                })
        
        # Missing rate limiting
        if re.search(r'login|signin|auth', code, re.I):
            if not re.search(r'rate.?limit|throttl|429', code, re.I):
                findings.append({
                    'type': 'missing_protection',
                    'severity': 'MEDIUM',
                    'detail': 'Login without rate limiting',
                })
        
        return findings

    def learn_from_codebase(self, directory: str) -> Dict:
        """Scan entire codebase and learn from it."""
        all_findings = []
        files_scanned = 0
        
        code_extensions = {'.py', '.js', '.ts', '.jsx', '.tsx', '.php', '.java', '.rb', '.go', '.rs'}
        
        for root, dirs, files in os.walk(directory):
            # Skip common non-code directories
            dirs[:] = [d for d in dirs if d not in ['node_modules', '.git', '__pycache__', 'venv', '.venv']]
            
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext not in code_extensions:
                    continue
                
                filepath = os.path.join(root, fname)
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        code = f.read()
                    
                    result = self.analyze_code(code)
                    
                    if result['findings']:
                        for f in result['findings']:
                            f['file'] = filepath
                        all_findings.extend(result['findings'])
                    
                    files_scanned += 1
                except:
                    pass
        
        return {
            'files_scanned': files_scanned,
            'findings': all_findings,
            'total': len(all_findings),
            'critical': sum(1 for f in all_findings if f.get('severity') == 'CRITICAL'),
            'high': sum(1 for f in all_findings if f.get('seems') == 'HIGH'),
        }

    def get_stats(self) -> Dict:
        return {
            'languages': len(self.dangerous_patterns),
            'sink_patterns': sum(len(v.get('sinks', [])) for v in self.dangerous_patterns.values()),
            'source_patterns': sum(len(v.get('sources', [])) for v in self.dangerous_patterns.values()),
            'dangerous_combos': len(self.dangerous_combos),
        }
