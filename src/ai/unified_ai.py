import os
import sys
import re
import time
import json
import requests
from typing import Dict, List, Any
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from src.scanner.inference import BugHunterAI
from src.ai.reasoning_engine import ReasoningEngine
from src.ai.code_learner import CodeLearner
from src.ai.adaptive_learner import AdaptiveLearner
from src.ai.anomaly_detector import AnomalyDetector
from src.ai.code_analyzer import CodeAnalyzer
from src.ai.chain_optimizer import ChainOptimizer
from src.ai.threat_predictor import ThreatPredictor
from src.ai.cognitive_exploit import CognitiveExploitEngine
from src.ai.app_logic_analyzer import AppLogicAnalyzer
from src.ai.llm_engine import LLMEngine
from src.scanner.web_scanner import WebScanner
from src.ai.browser_engine import BrowserEngine


class UnifiedAI:
    """Unified AI Engine — combines ALL intelligence into one system.
    
    This AI can:
    1. RECOGNIZE patterns (ML model detects vulnerability types)
    2. REASON about findings (LLM analyzes and explains)
    3. READ code (Code Learner finds bugs in source)
    4. ADAPT from failures (Adaptive Learner adjusts strategy)
    5. THINK like a hacker (Cognitive + Logic analysis)
    6. PLAN attacks (Chain optimizer finds best path)
    7. PREDICT what will work (Threat predictor)
    8. LEARN continuously (gets smarter with every scan)
    9. BROWSE like a real user (Headless browser for cookie/JS testing)
    
    This is not a scanner. This is an AI security researcher.
    """

    def __init__(self, model_path=None, llm_model="mimo/mimo-v2.5-pro", 
                 llm_url="http://localhost:20128/v1"):
        print("  Initializing Unified AI...", flush=True)
        
        # Pattern Recognition (ML)
        self.ml_model = None
        if model_path:
            try:
                self.ml_model = BugHunterAI(model_path=model_path, model_type='full')
                print("    ML Model: loaded", flush=True)
            except:
                print("    ML Model: failed to load", flush=True)
        
        # Reasoning (LLM)
        self.llm = LLMEngine(model=llm_model, base_url=llm_url)
        print(f"    LLM: {'connected' if self.llm.available else 'offline'}", flush=True)
        
        # Code Reading
        self.code_learner = CodeLearner()
        print(f"    Code Learner: {self.code_learner.get_stats()['sink_patterns']} patterns", flush=True)
        
        # Adaptive Learning
        self.adaptive = AdaptiveLearner()
        print("    Adaptive Learner: ready", flush=True)
        
        # Browser Engine (headless browser for real testing)
        self.browser = BrowserEngine(headless=True)
        if self.browser.available:
            self.browser.start()
            print("    Browser Engine: headless Chrome ready", flush=True)
        else:
            print("    Browser Engine: not available (install playwright)", flush=True)
        
        # Analysis engines
        self.anomaly = AnomalyDetector()
        self.code_analyzer = CodeAnalyzer()
        self.chain_optimizer = ChainOptimizer()
        self.threat_predictor = ThreatPredictor()
        self.cognitive = CognitiveExploitEngine()
        self.logic_analyzer = AppLogicAnalyzer()
        self.scanner = WebScanner(timeout=15)
        
        # Memory
        self.scan_history = []
        self.learned_patterns = []
        self.knowledge = {}
        
        print("  Unified AI ready!", flush=True)

    def analyze(self, url: str) -> Dict:
        """Full unified analysis — all AI capabilities combined."""
        print(f"\n{'='*70}", flush=True)
        print(f"  UNIFIED AI — Full Analysis: {url}", flush=True)
        print(f"{'='*70}", flush=True)
        
        start = time.time()
        findings_list = []
        result = {
            'url': url,
            'pattern_recognition': {},
            'reasoning': {},
            'code_analysis': {},
            'adaptive': {},
            'thinking': {},
            'planning': {},
            'prediction': {},
            'findings': [],
            'threat_score': 0,
            'threat_level': 'UNKNOWN',
        }
        
        # ==================== STEP 1: OBSERVE ====================
        print(f"\n  [STEP 1] OBSERVING target...", flush=True)
        recon = self._observe(url)
        result['recon'] = recon
        print(f"    Status: {recon['status']}, Size: {recon['body_size']} bytes", flush=True)
        print(f"    Server: {recon['server']}", flush=True)
        
        # ==================== STEP 2: PATTERN RECOGNITION ====================
        print(f"\n  [STEP 2] PATTERN RECOGNITION (ML Model)", flush=True)
        ml_result = self._recognize_patterns(url, recon)
        result['pattern_recognition'] = ml_result
        print(f"    ML: {ml_result.get('prediction', 'N/A')} ({ml_result.get('confidence', 0)*100:.0f}%)", flush=True)
        
        # ==================== STEP 3: ANOMALY DETECTION ====================
        print(f"\n  [STEP 3] ANOMALY DETECTION", flush=True)
        anomalies = self.anomaly.analyze_response(url, recon['headers'], recon['body'], recon['status'])
        result['anomalies'] = anomalies
        print(f"    Found: {len(anomalies)} anomalies", flush=True)
        for a in anomalies[:5]:
            d = a['detail'].encode('ascii', 'replace').decode()
            print(f"      [{a['severity']}] {d}", flush=True)
        
        # ==================== STEP 4: CODE ANALYSIS ====================
        print(f"\n  [STEP 4] CODE ANALYSIS", flush=True)
        code_result = self.code_analyzer.analyze_page(url, recon['body'], recon['headers'])
        result['code_analysis'] = {'findings': code_result}
        print(f"    Found: {len(code_result)} code issues", flush=True)
        for f in code_result[:5]:
            d = f['detail'].encode('ascii', 'replace').decode()
            print(f"      [{f['severity']}] {d}", flush=True)
        
        # ==================== STEP 5: COGNITIVE ANALYSIS ====================
        print(f"\n  [STEP 5] COGNITIVE ANALYSIS (think like hacker)", flush=True)
        cognitive = self.cognitive.reason_about_exploits(url, recon['body'], recon['headers'])
        result['thinking'] = {'thoughts': cognitive}
        print(f"    Thoughts: {len(cognitive)}", flush=True)
        for r in cognitive[:5]:
            t = r['thought'].encode('ascii', 'replace').decode()
            print(f"      [THINK] {t}", flush=True)
        
        # ==================== STEP 6: THREAT PREDICTION ====================
        print(f"\n  [STEP 6] THREAT PREDICTION", flush=True)
        prediction = self.threat_predictor.predict(url, recon['headers'], recon['body'])
        result['prediction'] = prediction
        for p in prediction.get('predictions', [])[:5]:
            print(f"      [{p['probability']*100:.0f}%] {p['attack']}: {p['reason']}", flush=True)
        
        # ==================== STEP 7: LLM REASONING ====================
        if self.llm.available:
            print(f"\n  [STEP 7] LLM REASONING (MIMO)", flush=True)
            all_findings_text = []
            for a in anomalies:
                all_findings_text.append(f"- [{a['severity']}] {a['detail'][:80]}")
            for f in code_result:
                all_findings_text.append(f"- [{f['severity']}] {f['detail'][:80]}")
            
            llm_response = self.llm.think(
                f"Analyze {url} for security vulnerabilities.\n\n"
                f"ML prediction: {ml_result.get('prediction', 'N/A')} ({ml_result.get('confidence', 0)*100:.0f}%)\n"
                f"Server: {recon['server']}\n"
                f"Findings:\n" + "\n".join(all_findings_text[:15]) + "\n\n"
                "What are the critical vulnerabilities? How to exploit? What to test next?",
                system="You are an elite security researcher. Analyze findings and provide actionable intelligence."
            )
            result['reasoning'] = {'analysis': llm_response}
            lines = llm_response.encode('ascii', 'replace').decode().split('\n')
            for line in lines[:10]:
                if line.strip():
                    print(f"      {line.strip()}", flush=True)
        
        # ==================== STEP 8: BROWSER TESTING (Headless) ====================
        browser_findings = []
        if self.browser and self.browser.available:
            print(f"\n  [STEP 8] BROWSER TESTING (Cookie Auth Bypass)", flush=True)
            try:
                browser_findings = self.browser.test_cookie_auth_bypass(url)
                result['browser_findings'] = browser_findings
                for f in browser_findings:
                    d = f['detail'].encode('ascii', 'replace').decode()
                    print(f"    [{f['severity']}] {d}", flush=True)
                    findings_list.append(f)
                if not browser_findings:
                    print(f"    No cookie bypass found", flush=True)
            except Exception as e:
                print(f"    Browser test error: {e}", flush=True)
        
        # ==================== STEP 9: CHAIN OPTIMIZATION ====================
        print(f"\n  [STEP 9] CHAIN OPTIMIZATION", flush=True)
        all_types = [ml_result.get('prediction', '')] + [f.get('type', '') for f in anomalies + code_result + browser_findings]
        all_types = list(set(t for t in all_types if t))
        chains = self.chain_optimizer.find_all_chains(all_types)
        result['planning'] = {'chains': chains}
        print(f"    Vuln types: {all_types}", flush=True)
        print(f"    Chains: {len(chains)}", flush=True)
        
        # ==================== STEP 10: ADAPTIVE LEARNING ====================
        print(f"\n  [STEP 10] ADAPTIVE LEARNING", flush=True)
        self.scan_history.append({
            'url': url,
            'ml_prediction': ml_result.get('prediction'),
            'anomalies': len(anomalies),
            'code_issues': len(code_result),
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
        })
        print(f"    Total scans: {len(self.scan_history)}", flush=True)
        
        # ==================== FINAL SCORE ====================
        score = self._compute_score(ml_result, anomalies, code_result, cognitive)
        # Boost score if browser found critical bugs
        if browser_findings:
            critical_browser = sum(1 for f in browser_findings if f.get('severity') == 'CRITICAL')
            score = min(score + critical_browser * 0.2, 1.0)
        result['threat_score'] = score
        result['threat_level'] = self._threat_level(score)
        result['time'] = time.time() - start
        
        print(f"\n{'='*70}", flush=True)
        print(f"  UNIFIED AI ANALYSIS COMPLETE", flush=True)
        print(f"{'='*70}", flush=True)
        print(f"  Threat Score: {score*100:.0f}% ({result['threat_level']})", flush=True)
        print(f"  ML: {ml_result.get('prediction', 'N/A')} ({ml_result.get('confidence', 0)*100:.0f}%)", flush=True)
        print(f"  Anomalies: {len(anomalies)}", flush=True)
        print(f"  Code Issues: {len(code_result)}", flush=True)
        print(f"  Browser Findings: {len(browser_findings)}", flush=True)
        print(f"  Thoughts: {len(cognitive)}", flush=True)
        print(f"  Chains: {len(chains)}", flush=True)
        print(f"  Time: {result['time']:.0f}s", flush=True)
        
        return result

    def _observe(self, url: str) -> Dict:
        """Gather all information about target."""
        obs = {'url': url, 'status': 0, 'headers': {}, 'body': '', 'body_size': 0, 'server': 'unknown'}
        try:
            resp = self.scanner.scan_url(url)
            obs['status'] = resp.get('status_code', 0)
            obs['headers'] = resp.get('headers', {})
            obs['body'] = resp.get('body', '')
            obs['body_size'] = len(obs['body'])
            obs['server'] = {k.lower(): v for k, v in obs['headers'].items()}.get('server', 'unknown')
        except:
            pass
        return obs

    def _recognize_patterns(self, url: str, recon: Dict) -> Dict:
        """ML model pattern recognition."""
        if not self.ml_model:
            return {'prediction': 'unknown', 'confidence': 0}
        try:
            result = self.ml_model.analyze_url(url)
            return {
                'prediction': result.get('predicted_class', 'unknown'),
                'confidence': result.get('confidence', 0),
                'all_probabilities': result.get('all_probabilities', {}),
            }
        except:
            return {'prediction': 'error', 'confidence': 0}

    def _compute_score(self, ml, anomalies, code, cognitive) -> float:
        """Compute overall threat score."""
        score = 0
        
        # ML contribution (30%)
        ml_pred = ml.get('prediction', 'secure')
        ml_conf = ml.get('confidence', 0)
        if ml_pred != 'secure' and ml_conf > 0.5:
            score += ml_conf * 0.3
        
        # Anomaly contribution (25%)
        critical_a = sum(1 for a in anomalies if a.get('severity') == 'CRITICAL')
        high_a = sum(1 for a in anomalies if a.get('severity') == 'HIGH')
        score += min((critical_a * 0.15 + high_a * 0.08), 0.25)
        
        # Code contribution (25%)
        critical_c = sum(1 for f in code if f.get('severity') == 'CRITICAL')
        high_c = sum(1 for f in code if f.get('severity') == 'HIGH')
        score += min((critical_c * 0.15 + high_c * 0.08), 0.25)
        
        # Cognitive contribution (20%)
        if cognitive:
            score += min(len(cognitive) * 0.02, 0.2)
        
        return min(score, 1.0)

    def _threat_level(self, score: float) -> str:
        if score >= 0.8: return 'CRITICAL'
        if score >= 0.6: return 'HIGH'
        if score >= 0.4: return 'MEDIUM'
        if score >= 0.2: return 'LOW'
        return 'SECURE'
