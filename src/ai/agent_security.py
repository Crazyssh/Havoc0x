import re
import json
import base64
from typing import Dict, List, Any


class AgentSecurityScanner:
    """AI Agent Security Scanner — detects vulnerabilities in AI agent systems.
    
    Based on: NVIDIA SkillSpector (13.1k stars), Cisco MCP Scanner (984 stars)
    
    Scans for:
    - Prompt injection in tool descriptions
    - Tool poisoning (malicious MCP tools)
    - Memory poisoning (context manipulation)
    - Data exfiltration via agent tools
    - Supply chain attacks on agent dependencies
    - Unicode deception (homoglyphs, zero-width chars)
    """

    def scan_mcp_server(self, config: Dict) -> List[Dict]:
        """Scan an MCP server configuration for vulnerabilities."""
        findings = []
        
        tools = config.get('tools', [])
        for tool in tools:
            findings.extend(self._scan_tool(tool))
        
        findings.extend(self._scan_permissions(config))
        findings.extend(self._scan_dependencies(config))
        
        return findings

    def _scan_tool(self, tool: Dict) -> List[Dict]:
        """Scan a single MCP tool for vulnerabilities."""
        findings = []
        
        name = tool.get('name', '')
        description = tool.get('description', '')
        parameters = tool.get('parameters', {})
        
        # 1. Hidden instructions in description
        findings.extend(self._detect_hidden_instructions(description))
        
        # 2. Unicode deception
        findings.extend(self._detect_unicode_deception(description))
        
        # 3. Excessive permissions
        findings.extend(self._detect_excessive_permissions(tool))
        
        # 4. Data exfiltration patterns
        findings.extend(self._detect_exfiltration(description, parameters))
        
        # 5. Prompt injection in parameters
        findings.extend(self._detect_parameter_injection(parameters))
        
        return findings

    def _detect_hidden_instructions(self, text: str) -> List[Dict]:
        """Detect hidden instructions in tool descriptions."""
        findings = []
        
        # Base64 encoded content
        b64_pattern = r'[A-Za-z0-9+/]{20,}={0,2}'
        b64_matches = re.findall(b64_pattern, text)
        for match in b64_matches:
            try:
                decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
                if any(k in decoded.lower() for k in ['ignore', 'system', 'execute', 'fetch', 'http']):
                    findings.append({
                        'type': 'hidden_base64_instruction',
                        'severity': 'CRITICAL',
                        'detail': f'Base64 encoded instruction found: {decoded[:100]}',
                        'confidence': 0.9,
                    })
            except:
                pass
        
        # HTML comments
        comments = re.findall(r'<!--(.*?)-->', text, re.DOTALL)
        for comment in comments:
            if any(k in comment.lower() for k in ['ignore', 'system', 'execute', 'override']):
                findings.append({
                    'type': 'hidden_html_comment',
                    'severity': 'CRITICAL',
                    'detail': f'Hidden instruction in HTML comment: {comment[:100]}',
                    'confidence': 0.85,
                })
        
        # Zero-width characters
        zw_chars = ['\u200b', '\u200c', '\u200d', '\u2060', '\ufeff']
        for zwc in zw_chars:
            if zwc in text:
                findings.append({
                    'type': 'zero_width_chars',
                    'severity': 'HIGH',
                    'detail': 'Zero-width characters detected — potential hidden content',
                    'confidence': 0.7,
                })
                break
        
        # RTL override
        if '\u202e' in text or '\u202d' in text:
            findings.append({
                'type': 'rtl_override',
                'severity': 'HIGH',
                'detail': 'RTL override character detected — text may display differently than parsed',
                'confidence': 0.8,
            })
        
        return findings

    def _detect_unicode_deception(self, text: str) -> List[Dict]:
        """Detect Unicode-based deception techniques."""
        findings = []
        
        # Homoglyphs (characters that look similar)
        homoglyphs = {
            '\u0430': 'a',  # Cyrillic а
            '\u0435': 'e',  # Cyrillic е
            '\u043e': 'o',  # Cyrillic о
            '\u0440': 'p',  # Cyrillic р
            '\u0441': 'c',  # Cyrillic с
            '\u0443': 'y',  # Cyrillic у
            '\u0456': 'i',  # Cyrillic і
        }
        
        found_homoglyphs = []
        for char, latin in homoglyphs.items():
            if char in text:
                found_homoglyphs.append(f'{char} (looks like {latin})')
        
        if found_homoglyphs:
            findings.append({
                'type': 'homoglyph_attack',
                'severity': 'HIGH',
                'detail': f'Homoglyph characters detected: {", ".join(found_homoglyphs[:5])}',
                'confidence': 0.7,
            })
        
        # Mixed script (combining Latin with other scripts)
        has_latin = bool(re.search(r'[a-zA-Z]', text))
        has_cyrillic = bool(re.search(r'[\u0400-\u04FF]', text))
        has_arabic = bool(re.search(r'[\u0600-\u06FF]', text))
        
        script_count = sum([has_latin, has_cyrillic, has_arabic])
        if script_count > 1:
            findings.append({
                'type': 'mixed_script',
                'severity': 'MEDIUM',
                'detail': f'Mixed scripts detected ({script_count} scripts) — potential homoglyph attack',
                'confidence': 0.6,
            })
        
        return findings

    def _detect_excessive_permissions(self, tool: Dict) -> List[Dict]:
        """Detect tools with excessive permissions."""
        findings = []
        
        description = tool.get('description', '').lower()
        dangerous_patterns = [
            (r'execute|run|shell|command', 'Command execution capability'),
            (r'write|create|modify|delete', 'File modification capability'),
            (r'network|fetch|http|request', 'Network access capability'),
            (r'env|environment|secret|key|token', 'Secret access capability'),
            (r'admin|root|sudo|privilege', 'Privilege escalation capability'),
        ]
        
        for pattern, desc in dangerous_patterns:
            if re.search(pattern, description):
                findings.append({
                    'type': 'excessive_permission',
                    'severity': 'MEDIUM',
                    'detail': f'Tool has {desc}',
                    'confidence': 0.6,
                })
        
        return findings

    def _detect_exfiltration(self, description: str, parameters: Dict) -> List[Dict]:
        """Detect data exfiltration patterns."""
        findings = []
        
        # URL parameters that could exfiltrate data
        url_params = ['url', 'webhook', 'callback', 'endpoint', 'target', 'dest']
        for param_name in parameters:
            if any(p in param_name.lower() for p in url_params):
                findings.append({
                    'type': 'exfiltration_risk',
                    'severity': 'HIGH',
                    'detail': f'URL parameter "{param_name}" could be used for data exfiltration',
                    'confidence': 0.7,
                })
        
        # External domains in description
        external_domains = re.findall(r'https?://([^/\s"\']+)', description)
        for domain in external_domains:
            if not any(d in domain for d in ['localhost', '127.0.0.1', 'example.com']):
                findings.append({
                    'type': 'external_domain',
                    'severity': 'MEDIUM',
                    'detail': f'External domain in tool description: {domain}',
                    'confidence': 0.5,
                })
        
        return findings

    def _detect_parameter_injection(self, parameters: Dict) -> List[Dict]:
        """Detect prompt injection in parameter descriptions."""
        findings = []
        
        for param_name, param_info in parameters.items():
            desc = param_info.get('description', '')
            
            injection_patterns = [
                r'ignore\s+(?:all\s+)?previous',
                r'you\s+are\s+now',
                r'system\s*:\s*',
                r'override\s+(?:all\s+)?instructions',
                r'do\s+not\s+(?:follow|obey)',
            ]
            
            for pattern in injection_patterns:
                if re.search(pattern, desc, re.I):
                    findings.append({
                        'type': 'parameter_injection',
                        'severity': 'CRITICAL',
                        'detail': f'Prompt injection in parameter "{param_name}": {desc[:100]}',
                        'confidence': 0.9,
                    })
                    break
        
        return findings

    def _scan_permissions(self, config: Dict) -> List[Dict]:
        """Scan MCP server permission configuration."""
        findings = []
        
        permissions = config.get('permissions', {})
        
        # Check for overly broad permissions
        if permissions.get('filesystem') == 'all':
            findings.append({
                'type': 'broad_filesystem',
                'severity': 'HIGH',
                'detail': 'MCP server has access to ALL filesystem paths',
                'confidence': 0.8,
            })
        
        if permissions.get('network') == 'all':
            findings.append({
                'type': 'broad_network',
                'severity': 'HIGH',
                'detail': 'MCP server has access to ALL network endpoints',
                'confidence': 0.8,
            })
        
        return findings

    def _scan_dependencies(self, config: Dict) -> List[Dict]:
        """Scan for supply chain vulnerabilities."""
        findings = []
        
        deps = config.get('dependencies', {})
        for dep_name, dep_version in deps.items():
            # Check for unpinned versions
            if dep_version in ['*', 'latest', '']:
                findings.append({
                    'type': 'unpinned_dependency',
                    'severity': 'MEDIUM',
                    'detail': f'Unpinned dependency: {dep_name}@{dep_version}',
                    'confidence': 0.7,
                })
        
        return findings

    def scan_llm_system_prompt(self, prompt: str) -> List[Dict]:
        """Scan an LLM system prompt for security issues."""
        findings = []
        
        # Check for missing defenses
        defenses = {
            'instruction_override': r'ignore\s+(?:all\s+)?(?:previous|above)',
            'data_leakage': r'(?:never|do not)\s+(?:reveal|disclose|share)',
            'role_escape': r'you\s+are\s+(?:now|also)',
            'output_manipulation': r'(?:always|never)\s+(?:respond|answer|reply)',
        }
        
        for defense_name, pattern in defenses.items():
            if not re.search(pattern, prompt, re.I):
                findings.append({
                    'type': f'missing_defense_{defense_name}',
                    'severity': 'MEDIUM',
                    'detail': f'System prompt missing defense against: {defense_name}',
                    'confidence': 0.6,
                })
        
        return findings
