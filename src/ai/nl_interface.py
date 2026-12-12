import re
from typing import Dict, List, Any, Tuple
from urllib.parse import urlparse


class NLInterface:
    """Natural Language Command Interface — talk to the AI.
    
    User: "Check if admin panel of example.com is accessible"
    AI: "Testing 20 admin paths with 5 cookie payloads..."
    
    User: "Try bypass WAF for XSS"
    AI: "Detected Cloudflare. Generating 15 bypass payloads..."
    
    User: "Combine IDOR + info leak into critical exploit"
    AI: "Chain: IDOR + Info Leak = Mass Database Extraction (CVSS 9.8)"
    """

    COMMANDS = {
        'scan': {
            'patterns': [r'scan\s+(.+)', r'check\s+(.+)', r'test\s+(.+)', r'analyze\s+(.+)'],
            'description': 'Scan a target URL',
        },
        'deep': {
            'patterns': [r'deep\s+scan\s+(.+)', r'full\s+scan\s+(.+)', r'thorough\s+(.+)'],
            'description': 'Deep scan with all engines',
        },
        'xss': {
            'patterns': [r'test\s+xss\s+(.+)', r'find\s+xss\s+(.+)', r'xss\s+(.+)'],
            'description': 'Test for XSS vulnerabilities',
        },
        'sqli': {
            'patterns': [r'test\s+sql\s*injection\s+(.+)', r'find\s+sqli\s+(.+)', r'sqli\s+(.+)'],
            'description': 'Test for SQL injection',
        },
        'ssti': {
            'patterns': [r'test\s+ssti\s+(.+)', r'find\s+ssti\s+(.+)', r'ssti\s+(.+)'],
            'description': 'Test for SSTI',
        },
        'admin': {
            'patterns': [r'find\s+admin\s+(.+)', r'admin\s+panel\s+(.+)', r'admin\s+(.+)'],
            'description': 'Find admin panels',
        },
        'bypass': {
            'patterns': [r'bypass\s+waf\s+(.+)', r'waf\s+bypass\s+(.+)', r'evade\s+(.+)'],
            'description': 'Bypass WAF protections',
        },
        'chain': {
            'patterns': [r'chain\s+(.+)', r'combine\s+(.+)', r'exploit\s+chain\s+(.+)'],
            'description': 'Chain vulnerabilities together',
        },
        'explain': {
            'patterns': [r'explain\s+(.+)', r'what\s+is\s+(.+)', r'how\s+does\s+(.+)\s+work'],
            'description': 'Explain a vulnerability type',
        },
        'payload': {
            'patterns': [r'generate\s+payload\s+(.+)', r'create\s+payload\s+(.+)', r'payload\s+(.+)'],
            'description': 'Generate attack payloads',
        },
        'stealth': {
            'patterns': [r'stealth\s+scan\s+(.+)', r'scan\s+stealth\s+(.+)', r'hidden\s+scan\s+(.+)'],
            'description': 'Stealth mode scan',
        },
        'memory': {
            'patterns': [r'what\s+do\s+you\s+know\s+about\s+(.+)', r'history\s+(.+)', r'remember\s+(.+)'],
            'description': 'Check memory about target',
        },
        'status': {
            'patterns': [r'status', r'what\s+can\s+you\s+do', r'help', r'capabilities'],
            'description': 'Show AI capabilities',
        },
    }

    def parse_command(self, text: str) -> Tuple[str, str]:
        """Parse natural language command."""
        text = text.strip().lower()
        
        for cmd_name, cmd_info in self.COMMANDS.items():
            for pattern in cmd_info['patterns']:
                match = re.search(pattern, text, re.I)
                if match:
                    target = match.group(1).strip() if match.groups() else ''
                    # Clean up target
                    if target and not target.startswith('http'):
                        if '.' in target and ' ' not in target:
                            target = f'https://{target}'
                    return cmd_name, target
        
        # Default: treat as scan target
        if '.' in text and ' ' not in text:
            return 'scan', f'https://{text}'
        
        return 'unknown', text

    def get_help(self) -> str:
        """Get help text."""
        help_text = "Havoc0x AI — Natural Language Commands:\n\n"
        for cmd_name, cmd_info in self.COMMANDS.items():
            help_text += f"  {cmd_name:12s} — {cmd_info['description']}\n"
        help_text += "\nExamples:\n"
        help_text += "  scan example.com\n"
        help_text += "  deep scan https://target.com\n"
        help_text += "  test xss example.com\n"
        help_text += "  bypass waf target.com\n"
        help_text += "  chain example.com\n"
        help_text += "  explain SSTI\n"
        help_text += "  what do you know about target.com\n"
        return help_text

    def format_response(self, cmd: str, target: str, result: Any) -> str:
        """Format response for display."""
        if cmd == 'status':
            return self.get_help()
        
        if cmd == 'explain':
            return str(result)
        
        if isinstance(result, dict):
            lines = [f"Command: {cmd} | Target: {target}"]
            
            if 'threat_level' in result:
                lines.append(f"Threat: {result['threat_level']} ({result.get('threat_score', 0)*100:.0f}%)")
            
            if 'findings' in result:
                lines.append(f"Findings: {len(result['findings'])}")
                for f in result['findings'][:5]:
                    lines.append(f"  [{f.get('severity', '?')}] {f.get('type', '?')}: {f.get('detail', '')[:60]}")
            
            if 'payloads' in result:
                lines.append(f"Payloads: {len(result['payloads'])}")
            
            return '\n'.join(lines)
        
        return str(result)
