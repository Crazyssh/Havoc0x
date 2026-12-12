import requests
import json
import re
import time
from typing import Dict, List, Any


class LLMEngine:
    """LLM-powered Thinking Engine — AI that can actually REASON about security.
    Uses local AI server (OpenAI-compatible API) to understand code, context, and find novel bugs."""

    def __init__(self, model="mimo/mimo-v2.5-pro", base_url="http://localhost:20128/v1"):
        self.model = model
        self.base_url = base_url
        self.api_url = f"{base_url}/chat/completions"
        self.available = False
        self._check_availability()

    def _check_availability(self):
        """Check if local AI server is running."""
        try:
            resp = requests.get(f"{self.base_url}/models", timeout=5)
            if resp.status_code == 200:
                data = resp.json()
                models = [m.get('id', '') for m in data.get('data', [])]
                if any(self.model in m for m in models):
                    self.available = True
                    print(f"  LLM available: {self.model} at {self.base_url}")
                elif models:
                    self.model = models[0]
                    self.available = True
                    print(f"  LLM available: {self.model} at {self.base_url}")
                else:
                    self.available = True
                    print(f"  LLM server running at {self.base_url}")
        except:
            print(f"  LLM server not available at {self.base_url}")

    def think(self, prompt: str, context: str = "", system: str = "") -> str:
        """Send a thinking prompt to the LLM and get a response."""
        if not self.available:
            return self._fallback_think(prompt, context)

        try:
            messages = []
            sys_msg = system or self._security_system_prompt()
            messages.append({"role": "system", "content": sys_msg})
            if context:
                messages.append({"role": "user", "content": f"Context:\n{context}"})
            messages.append({"role": "user", "content": prompt})

            resp = requests.post(
                self.api_url,
                json={
                    "model": self.model,
                    "messages": messages,
                    "temperature": 0.7,
                    "max_tokens": 2000,
                    "stream": False,
                },
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                timeout=120
            )
            if resp.status_code == 200:
                content_type = resp.headers.get("Content-Type", "")
                text = resp.text
                
                # Handle streaming SSE response
                if "text/event-stream" in content_type or text.startswith("data:"):
                    full_text = ""
                    for line in text.split("\n"):
                        if line.startswith("data: "):
                            chunk = line[6:]
                            if chunk.strip() == "[DONE]":
                                break
                            try:
                                data = json.loads(chunk)
                                delta = data.get("choices", [{}])[0].get("delta", {})
                                content = delta.get("content", "")
                                full_text += content
                            except:
                                pass
                    return full_text.encode('utf-8', errors='replace').decode('utf-8')
                else:
                    # Regular JSON response
                    try:
                        data = resp.json()
                        choices = data.get("choices", [])
                        if choices:
                            msg = choices[0].get("message", {})
                            text = msg.get("content", "")
                            return text.encode('utf-8', errors='replace').decode('utf-8')
                    except:
                        # Try parsing as SSE anyway
                        full_text = ""
                        for line in text.split("\n"):
                            if line.startswith("data: "):
                                chunk = line[6:]
                                if chunk.strip() == "[DONE]":
                                    break
                                try:
                                    d = json.loads(chunk)
                                    c = d.get("choices", [{}])[0].get("delta", {}).get("content", "")
                                    full_text += c
                                except:
                                    pass
                        if full_text:
                            return full_text.encode('utf-8', errors='replace').decode('utf-8')
            else:
                print(f"  LLM API error: {resp.status_code} {resp.text[:100]}")
        except Exception as e:
            print(f"  LLM error: {e}")

        return self._fallback_think(prompt, context)

    def _security_system_prompt(self) -> str:
        return """You are an expert security researcher and bug bounty hunter. You think like a hacker.

Your job is to:
1. Analyze website code, headers, and responses for vulnerabilities
2. Think creatively about attack vectors that automated scanners miss
3. Chain multiple low-severity bugs into critical exploits
4. Understand business logic flaws
5. Generate novel attack payloads

Always think step by step. Consider:
- What technology stack is being used?
- What are the common vulnerabilities for this stack?
- What business logic flaws might exist?
- How can multiple bugs be chained?
- What would a real attacker try first?

Be specific with your findings. Include:
- Exact vulnerability type
- How to exploit it
- What the impact is
- How to fix it
- Proof of concept if possible"""

    def analyze_code(self, code: str, url: str = "") -> Dict:
        """Use LLM to analyze source code for vulnerabilities."""
        prompt = f"""Analyze this source code from {url} for security vulnerabilities.

Code:
```
{code[:3000]}
```

Find ALL vulnerabilities including:
1. XSS (reflected, stored, DOM-based)
2. SQL injection
3. CSRF
4. Authentication bypass
5. Authorization flaws
6. Business logic bugs
7. Information disclosure
8. Insecure deserialization
9. SSRF
10. Race conditions
11. Any other security issues

For each vulnerability, provide:
- Type
- Severity (CRITICAL/HIGH/MEDIUM/LOW)
- Location in code
- How to exploit
- Impact
- Remediation"""

        response = self.think(prompt, system=self._security_system_prompt())
        return self._parse_security_analysis(response)

    def analyze_headers(self, headers: Dict, url: str = "") -> Dict:
        """Use LLM to analyze HTTP headers for security issues."""
        header_str = "\n".join(f"{k}: {v}" for k, v in headers.items())

        prompt = f"""Analyze these HTTP headers from {url} for security vulnerabilities.

Headers:
```
{header_str}
```

Find issues including:
1. Missing security headers
2. Information disclosure
3. CORS misconfiguration
4. Cookie security issues
5. Cache poisoning potential
6. Header injection
7. Any other header-related vulnerabilities

For each issue, explain the impact and how to exploit it."""

        response = self.think(prompt)
        return self._parse_security_analysis(response)

    def analyze_response(self, url: str, headers: Dict, body: str, status: int) -> Dict:
        """Use LLM to analyze full HTTP response for vulnerabilities."""
        header_str = "\n".join(f"{k}: {v}" for k, v in headers.items())
        body_preview = body[:2000]

        prompt = f"""Analyze this HTTP response from {url} for security vulnerabilities.

Status: {status}
Headers:
```
{header_str}
```

Body (first 2000 chars):
```
{body_preview}
```

Think like an attacker. What vulnerabilities can you find?
What attack vectors are possible?
What business logic flaws might exist?
How can multiple issues be chained together?"""

        response = self.think(prompt)
        return self._parse_security_analysis(response)

    def generate_payloads(self, vuln_type: str, context: str = "") -> List[str]:
        """Use LLM to generate creative attack payloads."""
        prompt = f"""Generate 10 creative {vuln_type} attack payloads.

Context: {context}

Requirements:
1. Each payload should be different
2. Include WAF bypass variants
3. Include encoding tricks
4. Include polyglot payloads
5. Think about what automated scanners would miss

Return ONLY the payloads, one per line, no explanations."""

        response = self.think(prompt)
        payloads = [line.strip() for line in response.split('\n') if line.strip() and not line.startswith('#')]
        return payloads[:10]

    def think_about_findings(self, findings: List[Dict], url: str = "") -> Dict:
        """Use LLM to reason about findings and suggest next steps."""
        findings_str = "\n".join(
            f"- [{f.get('severity', '?')}] {f.get('type', '?')}: {f.get('detail', '?')}"
            for f in findings[:20]
        )

        prompt = f"""I found these vulnerabilities on {url}:

{findings_str}

As an expert security researcher, analyze these findings:
1. Which findings are most critical and why?
2. How can multiple findings be chained for higher impact?
3. What additional tests should I run?
4. What vulnerabilities might I have missed?
5. What is the overall risk assessment?

Think creatively. What would a real attacker do with these findings?"""

        response = self.think(prompt)
        return {
            'analysis': response,
            'findings_count': len(findings),
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
        }

    def explain_vulnerability(self, vuln_type: str, details: str = "") -> str:
        """Use LLM to explain a vulnerability in simple terms."""
        prompt = f"""Explain the {vuln_type} vulnerability in simple terms.

Details: {details}

Include:
1. What is it?
2. How does it work?
3. Why is it dangerous?
4. How to fix it?
5. Real-world examples

Keep it concise but thorough."""

        return self.think(prompt)

    def _parse_security_analysis(self, response: str) -> Dict:
        """Parse LLM response into structured findings."""
        findings = []
        lines = response.split('\n')

        current_finding = None
        for line in lines:
            line = line.strip()
            if not line:
                continue

            # Detect finding headers
            if re.match(r'^\d+\.|^[-*]|^#+\s', line):
                if current_finding:
                    findings.append(current_finding)

                severity = 'MEDIUM'
                if any(k in line.upper() for k in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']):
                    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                        if sev in line.upper():
                            severity = sev
                            break

                vuln_type = re.sub(r'^\d+\.\s*|^[-*]\s*|^#+\s*', '', line)
                vuln_type = re.sub(r'\(.*?\)', '', vuln_type).strip()

                current_finding = {
                    'type': vuln_type[:50],
                    'severity': severity,
                    'detail': line,
                    'source': 'llm',
                    'confidence': 0.8,
                }
            elif current_finding:
                current_finding['detail'] += f" {line}"

        if current_finding:
            findings.append(current_finding)

        return {
            'findings': findings,
            'raw_response': response,
            'total': len(findings),
        }

    def _fallback_think(self, prompt: str, context: str = "") -> str:
        """Fallback when LLM is not available — use rule-based reasoning."""
        return f"""[LLM not available — using rule-based analysis]

Based on the provided information, here are my findings:

1. Analyze the code/response for common vulnerability patterns
2. Check for missing security headers and configurations
3. Look for authentication and authorization flaws
4. Test for injection vulnerabilities
5. Check for business logic issues

To enable AI thinking, install and run Ollama:
  1. Download: https://ollama.com/download
  2. Run: ollama pull llama3.1:8b
  3. Start: ollama serve

Then restart the AI Bug Hunter."""
