import requests
import json
import re
import time
import os
from typing import Dict, List, Any
from urllib.parse import urlparse, urljoin


class MimoUnlimited:
    """MIMO Unlimited — AI that thinks without limits to find bugs.
    Keeps generating attack ideas, analyzing responses, and discovering
    new vulnerabilities until all possibilities are exhausted."""

    def __init__(self, model="mimo/mimo-v2.5-pro", base_url="http://localhost:20128/v1"):
        self.model = model
        self.base_url = base_url
        self.api_url = f"{base_url}/chat/completions"
        self.available = False
        self.thoughts = []
        self.findings = []
        self.attack_ideas = []
        self.learned = []
        self.request_count = 0
        self._check()

    def _check(self):
        try:
            resp = requests.get(f"{self.base_url}/models", timeout=5)
            if resp.status_code == 200:
                self.available = True
                print(f"  MIMO connected: {self.model}")
        except:
            print(f"  MIMO not available at {self.base_url}")

    def ask(self, prompt: str, system: str = "") -> str:
        if not self.available:
            return "[MIMO offline]"
        try:
            messages = []
            if system:
                messages.append({"role": "system", "content": system})
            messages.append({"role": "user", "content": prompt})
            
            resp = requests.post(self.api_url, json={
                "model": self.model,
                "messages": messages,
                "temperature": 0.8,
                "max_tokens": 3000,
                "stream": False,
            }, headers={"Accept": "application/json"}, timeout=120)
            
            self.request_count += 1
            if resp.status_code == 200:
                data = resp.json()
                choices = data.get("choices", [])
                if choices:
                    return choices[0].get("message", {}).get("content", "")
        except Exception as e:
            print(f"  MIMO error: {e}")
        return ""

    def think_about_target(self, url: str, body: str, headers: Dict, status: int) -> Dict:
        """Phase 1: MIMO thinks deeply about the target."""
        print("\n  [MIMO] Thinking about target...")
        
        header_str = "\n".join(f"{k}: {v}" for k, v in headers.items())
        body_preview = body[:3000]
        
        response = self.ask(
            f"""Analyze this website for security vulnerabilities. Think like an elite hacker.

URL: {url}
Status: {status}
Headers:
{header_str}

Body (first 3000 chars):
{body_preview}

Think step by step:
1. What technology stack is this? (framework, language, CMS, server)
2. What are the COMMON vulnerabilities for this stack?
3. What UNCOMMON vulnerabilities might exist?
4. What BUSINESS LOGIC flaws could be exploited?
5. What CHAIN ATTACKS could combine multiple bugs?
6. What NOVEL attack vectors haven't been tried?

For each potential vulnerability:
- Explain WHY it might exist
- Provide EXACT payload to test
- Explain the IMPACT if confirmed
- Suggest WAF BYPASS techniques""",
            system="You are an elite security researcher with 20 years of experience. You think creatively and find bugs that automated scanners miss. Be specific and actionable."
        )
        
        self.thoughts.append({'phase': 'target_analysis', 'response': response})
        return {'analysis': response, 'timestamp': time.strftime('%Y-%m-%d %H:%M:%S')}

    def generate_attacks(self, url: str, context: str, previous_findings: List = None) -> List[Dict]:
        """Phase 2: MIMO generates unlimited attack ideas."""
        print("  [MIMO] Generating attack ideas...")
        
        prev = ""
        if previous_findings:
            prev = f"\nPrevious findings:\n" + "\n".join(f"- {f.get('detail', '')}" for f in previous_findings[:10])
        
        response = self.ask(
            f"""Generate 20 creative security attack payloads for this target.

Target: {url}
Context: {context[:1000]}
{prev}

For EACH attack, provide:
1. Attack name
2. Exact payload (copy-paste ready)
3. Where to inject (URL param, header, cookie, body)
4. What to look for in response
5. WAF bypass variant

Categories to cover:
- SSTI (template injection) — multiple engines
- SQLi (injection) — union, blind, time-based
- XSS — reflected, stored, DOM
- SSRF — internal services, cloud metadata
- Auth bypass — JWT, session, cookie
- Path traversal — Linux, Windows, encoded
- RCE — command injection, code execution
- Business logic — race condition, price manipulation
- API abuse — mass assignment, parameter pollution
- File upload — extension bypass, polyglot

Return ONLY payloads, one per line, with category prefix.
Example: [SSTI] {{%207*7%20}}
Example: [SQLi] ' OR 1=1--
Example: [SSRF] http://169.254.169.254/latest/meta-data/""",
            system="Generate creative, novel attack payloads. Include WAF bypass variants. Think about what automated scanners miss."
        )
        
        attacks = []
        for line in response.split('\n'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            match = re.match(r'\[(\w+)\]\s*(.*)', line)
            if match:
                category = match.group(1).upper()
                payload = match.group(2).strip()
                attacks.append({
                    'category': category,
                    'payload': payload,
                    'source': 'mimo',
                })
            elif len(line) > 5 and len(line) < 500:
                attacks.append({
                    'category': 'UNKNOWN',
                    'payload': line,
                    'source': 'mimo',
                })
        
        self.attack_ideas.extend(attacks)
        print(f"  [MIMO] Generated {len(attacks)} attack ideas")
        return attacks

    def analyze_response(self, url: str, payload: str, response: str, baseline: str) -> Dict:
        """Phase 3: MIMO analyzes if attack worked."""
        resp_preview = response[:1000]
        base_preview = baseline[:1000]
        
        result = self.ask(
            f"""Analyze if this security attack worked.

URL: {url}
Payload: {payload}

Baseline response (no attack):
{base_preview}

Attack response:
{resp_preview}

Baseline size: {len(baseline)} bytes
Attack size: {len(response)} bytes

Did the attack work? Analyze:
1. Is the response DIFFERENT from baseline?
2. Is the payload REFLECTED in response?
3. Are there ERROR MESSAGES that confirm vulnerability?
4. Is there DATA LEAKAGE?
5. Did the STATUS CODE change?

Answer: VULNERABLE or NOT_VULNERABLE
If VULNERABLE: explain what happened and the impact""",
            system="You are analyzing HTTP responses for security vulnerabilities. Be precise and avoid false positives."
        )
        
        is_vulnerable = 'VULNERABLE' in response.upper() and 'NOT_VULNERABLE' not in response.upper()
        
        return {
            'vulnerable': is_vulnerable,
            'analysis': response,
            'url': url,
            'payload': payload,
        }

    def think_about_chains(self, findings: List[Dict]) -> List[Dict]:
        """Phase 4: MIMO thinks about chaining findings."""
        if not findings:
            return []
        
        print("  [MIMO] Thinking about attack chains...")
        
        findings_str = "\n".join(
            f"- [{f.get('severity', '?')}] {f.get('type', '?')}: {f.get('detail', '?')[:100]}"
            for f in findings[:15]
        )
        
        response = self.ask(
            f"""I found these vulnerabilities:

{findings_str}

Think like an elite attacker. How can these bugs be CHAINED for maximum impact?

For each chain:
1. Which bugs to combine
2. Step-by-step attack plan
3. Final impact (what can be achieved)
4. CVSS score estimate
5. Real-world attack scenario

Think creatively. What chains would a bug bounty hunter use to get the biggest bounty?""",
            system="You are an elite bug bounty hunter. Chain vulnerabilities for maximum impact. Think about what other hunters would miss."
        )
        
        chains = []
        for line in response.split('\n'):
            if 'chain' in line.lower() or '->' in line or '→' in line:
                chains.append({'description': line.strip(), 'source': 'mimo'})
        
        self.thoughts.append({'phase': 'chain_analysis', 'response': response})
        return chains

    def learn_and_adapt(self, url: str, findings: List[Dict], failed_payloads: List[str]) -> List[Dict]:
        """Phase 5: MIMO learns from results and generates new attacks."""
        print("  [MIMO] Learning and adapting...")
        
        findings_str = "\n".join(f"- {f.get('detail', '')[:80]}" for f in findings[:10])
        failed_str = "\n".join(f"- {p[:80]}" for p in failed_payloads[:10])
        
        response = self.ask(
            f"""I'm testing {url} for vulnerabilities.

Successful findings:
{findings_str or 'None yet'}

Failed payloads (didn't work):
{failed_str or 'None yet'}

Based on what worked and what didn't:
1. Why did some payloads fail? (WAF? Encoding? Wrong context?)
2. What NEW payloads should I try?
3. What ATTACK VECTORS haven't been explored?
4. What TOOLS or TECHNIQUES would help?
5. What's the NEXT thing a real attacker would try?

Generate 10 NEW payloads that bypass the protections that blocked previous attempts.""",
            system="You are learning from failed attacks. Adapt your strategy. Generate novel bypass techniques."
        )
        
        new_attacks = []
        for line in response.split('\n'):
            line = line.strip()
            if len(line) > 5 and len(line) < 300 and not line.startswith('#'):
                new_attacks.append({
                    'payload': line,
                    'source': 'mimo_adapted',
                    'reason': 'learned from failed attempts',
                })
        
        self.learned.extend(new_attacks)
        print(f"  [MIMO] Generated {len(new_attacks)} adapted attacks")
        return new_attacks

    def explain_finding(self, finding: Dict) -> str:
        """MIMO explains a finding in detail."""
        return self.ask(
            f"""Explain this security vulnerability in detail.

Type: {finding.get('type', 'unknown')}
Severity: {finding.get('severity', 'unknown')}
Detail: {finding.get('detail', '')}
URL: {finding.get('url', '')}

Explain:
1. What is this vulnerability?
2. How does it work technically?
3. What's the real-world impact?
4. How to exploit it step by step?
5. How to fix it?
6. Similar CVEs or bug bounty reports?""",
            system="Explain security vulnerabilities clearly. Include technical details and exploitation steps."
        )

    def full_think(self, url: str, body: str, headers: Dict, status: int) -> Dict:
        """Complete MIMO thinking pipeline — no limits."""
        print(f"\n{'='*60}")
        print(f"  MIMO UNLIMITED — Full Analysis: {url}")
        print(f"{'='*60}")
        
        start = time.time()
        
        # Phase 1: Deep target analysis
        analysis = self.think_about_target(url, body, headers, status)
        
        # Phase 2: Generate attacks
        attacks = self.generate_attacks(url, body)
        
        # Phase 3: Think about chains (even without findings)
        chains = self.think_about_chains([])
        
        # Phase 4: Generate more attacks based on analysis
        more_attacks = self.generate_attacks(url, f"Based on analysis: {analysis['analysis'][:500]}")
        
        elapsed = time.time() - start
        
        print(f"\n  MIMO THINKING COMPLETE")
        print(f"    Thoughts: {len(self.thoughts)}")
        print(f"    Attack ideas: {len(self.attack_ideas)}")
        print(f"    Learned: {len(self.learned)}")
        print(f"    LLM requests: {self.request_count}")
        print(f"    Time: {elapsed:.0f}s")
        
        return {
            'url': url,
            'analysis': analysis['analysis'],
            'attacks': self.attack_ideas,
            'chains': chains,
            'learned': self.learned,
            'thoughts': self.thoughts,
            'total_attacks': len(self.attack_ideas),
            'total_learned': len(self.learned),
            'requests': self.request_count,
            'time': elapsed,
        }

    def generate_report(self, result: Dict) -> str:
        report = f"""# MIMO Unlimited — AI Thinking Report

**Target:** {result['url']}
**Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}
**LLM Requests:** {result['requests']}
**Time:** {result['time']:.0f}s

---

## AI Analysis

{result.get('analysis', 'No analysis available.')}

---

## Generated Attacks ({result['total_attacks']})

"""
        for i, attack in enumerate(result.get('attacks', [])[:30], 1):
            cat = attack.get('category', '?')
            payload = attack.get('payload', '?')
            report += f"{i}. [{cat}] {payload}\n"
        
        report += f"\n---\n\n## Learned Attacks ({result['total_learned']})\n\n"
        for i, attack in enumerate(result.get('learned', [])[:10], 1):
            report += f"{i}. {attack.get('payload', '?')}\n"
            report += f"   Reason: {attack.get('reason', '?')}\n"
        
        report += "\n---\n*Generated by MIMO Unlimited AI*\n"
        return report
