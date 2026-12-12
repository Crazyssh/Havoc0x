import sys, os, json, re, time
sys.path.insert(0, r'C:\Users\azlan\Desktop\BUG HUNTER\ai-bug-hunter')
os.chdir(r'C:\Users\azlan\Desktop\BUG HUNTER\ai-bug-hunter')

from src.scanner.web_scanner import WebScanner
from src.scanner.inference import BugHunterAI
from src.ai.security_llm import SecurityLLM
from src.ai.thinking_ai import ThinkingAI
from src.ai.llm_engine import LLMEngine

print("=" * 70)
print("  AI BUG HUNTER — FULL THINKING AI")
print("=" * 70)

# Load all engines
print("\n[1] Loading engines...")
security_llm = SecurityLLM(data_dir="datasets")
ml_model = BugHunterAI(model_path="checkpoints/bug_hunter_589_best.pth", model_type="full")
llm = LLMEngine(model="mimo/mimo-v2.5-pro", base_url="http://localhost:20128/v1")
scanner = WebScanner(timeout=15)

print(f"  Security LLM: {security_llm.get_stats()['total_payloads']} payloads")
print(f"  ML Model: loaded")
print(f"  MIMO: {'connected' if llm.available else 'offline'}")

# Scan target
TARGET = "https://ditznesia.com/"
print(f"\n[2] Scanning {TARGET}...")

try:
    result = scanner.scan_url(TARGET)
    headers = result.get("headers", {})
    body = result.get("body", "")
    status = result.get("status_code", 0)
    print(f"  Status: {status}, Size: {len(body)} bytes")
except Exception as e:
    print(f"  Error: {e}")
    headers, body, status = {}, "", 0

# ML prediction
print(f"\n[3] ML Analysis...")
ml = ml_model.analyze_url(TARGET)
print(f"  Prediction: {ml['predicted_class'].upper()} ({ml['confidence']*100:.0f}%)")

# Security LLM thinking
print(f"\n[4] AI Thinking...")
vuln_type = ml['predicted_class']
thought = security_llm.think_about_vulnerability(vuln_type, f"Target: {TARGET}")
print(thought[:500])

# MIMO deep thinking
if llm.available:
    print(f"\n[5] MIMO Deep Thinking...")
    mimo_thought = llm.ask(
        f"I'm analyzing {TARGET}. ML model detects {vuln_type.upper()} with {ml['confidence']*100:.0f}% confidence. "
        f"Server: {headers.get('Server', 'unknown')}. "
        f"What should I test next? Think like an elite bug bounty hunter.",
        system="You are an elite security researcher. Be specific and actionable."
    )
    print(mimo_thought[:500].encode('ascii', 'replace').decode())

# Generate attack plan
print(f"\n[6] Attack Plan...")
findings = [{'type': vuln_type, 'detail': f'ML detected {vuln_type}', 'confidence': ml['confidence']}]
plan = security_llm.generate_attack_plan(findings)
for p in plan:
    print(f"  [{p['vulnerability']}]")
    print(f"    Impact: {p['impact']}")
    if p.get('next_steps'):
        print(f"    Steps: {p['next_steps'][:2]}")

print(f"\n{'='*70}")
print("  AI STATUS: FULLY THINKING")
print(f"{'='*70}")
print(f"  1. ML Model: DETECTS {vuln_type.upper()}")
print(f"  2. Security LLM: EXPLAINS how it works")
print(f"  3. MIMO: THINKS about next steps")
print(f"  4. Attack Plan: GENERATES exploitation steps")
print(f"  5. Payloads: {security_llm.get_stats()['total_payloads']} ready")
