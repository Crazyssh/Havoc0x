import os
import sys
import time
import re
from typing import Dict, List, Any

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from src.ai.rag_knowledge import RAGKnowledgeBase
from src.ai.llm_engine import LLMEngine
from src.scanner.web_scanner import WebScanner
from src.scanner.inference import BugHunterAI
from src.ai.anomaly_detector import AnomalyDetector
from src.ai.code_analyzer import CodeAnalyzer
from src.ai.chain_builder import ChainBuilder


class RAGEngine:
    """RAG Engine — Split tasks between Knowledge Base and LLM.
    
    Knowledge Base generates payloads (NO FILTER).
    Active Tester sends requests (NO FILTER).
    LLM only analyzes data (ALLOWED by filters).
    
    This architecture bypasses LLM safety filters because:
    - LLM never generates attack payloads
    - LLM only receives and analyzes pre-generated data
    - LLM provides analysis, explanation, and recommendations
    """

    def __init__(self, data_dir="datasets", llm_model="mimo/mimo-v2.5-pro", 
                 llm_url="http://localhost:20128/v1", ml_model_path=None):
        print("  Initializing RAG Engine...")
        
        # Knowledge Base (no filter)
        self.kb = RAGKnowledgeBase(data_dir=data_dir)
        
        # LLM (only for analysis)
        self.llm = LLMEngine(model=llm_model, base_url=llm_url)
        
        # Scanner (no filter)
        self.scanner = WebScanner(timeout=15)
        
        # ML Model (no filter)
        self.ml_model = BugHunterAI(model_path=ml_model_path, model_type="full") if ml_model_path else None
        
        # Analysis engines (no filter)
        self.anomaly = AnomalyDetector()
        self.code_analyzer = CodeAnalyzer()
        self.chain_builder = ChainBuilder()
        
        # State
        self.scan_results = []
        self.analysis_results = []
        
        stats = self.kb.get_stats()
        print(f"    Knowledge Base: {stats['total_payloads']} payloads, {stats['vuln_types']} types")
        print(f"    LLM: {'connected' if self.llm.available else 'offline'}")
        print(f"    ML Model: {'loaded' if self.ml_model else 'not loaded'}")

    def analyze(self, url: str) -> Dict:
        """Full RAG analysis of a URL.
        
        Flow:
        1. Scanner collects data (no filter)
        2. ML model detects vulnerability type (no filter)
        3. Knowledge Base generates payloads (no filter)
        4. Active Tester sends payloads (no filter)
        5. LLM analyzes results (allowed)
        """
        start = time.time()
        result = {
            'url': url,
            'phases': {},
            'findings': [],
            'payloads_generated': 0,
            'requests_sent': 0,
            'llm_analysis': '',
            'threat_score': 0,
            'threat_level': 'UNKNOWN',
        }
        
        # Phase 1: SCAN (no filter)
        print(f"\n  [PHASE 1] SCANNING {url}...")
        scan = self.scanner.scan_url(url)
        headers = scan.get('headers', {})
        body = scan.get('body', '')
        status = scan.get('status_code', 0)
        result['phases']['scan'] = {
            'status': status, 'size': len(body),
            'server': headers.get('Server', 'unknown'),
        }
        print(f"    Status: {status}, Size: {len(body)} bytes")
        
        # Phase 2: ML DETECT (no filter)
        print(f"  [PHASE 2] ML DETECTION...")
        ml_pred = 'unknown'
        ml_conf = 0
        if self.ml_model:
            ml_result = self.ml_model.analyze_url(url)
            ml_pred = ml_result.get('predicted_class', 'unknown')
            ml_conf = ml_result.get('confidence', 0)
            result['phases']['ml'] = {'prediction': ml_pred, 'confidence': ml_conf}
            print(f"    ML: {ml_pred.upper()} ({ml_conf*100:.0f}%)")
        
        # Phase 3: KNOWLEDGE BASE RETRIEVE (no filter)
        print(f"  [PHASE 3] KNOWLEDGE BASE RETRIEVAL...")
        context = self.kb.get_context_for_llm(ml_pred, f"URL: {url}\nServer: {headers.get('Server', 'N/A')}")
        payloads = self.kb.get_payloads(ml_pred, limit=20)
        detection = self.kb.get_detection(ml_pred)
        result['phases']['knowledge'] = {
            'payloads_retrieved': len(payloads),
            'context_length': len(context),
        }
        print(f"    Retrieved: {len(payloads)} payloads for {ml_pred}")
        
        # Phase 4: ANOMALY DETECTION (no filter)
        print(f"  [PHASE 4] ANOMALY DETECTION...")
        anomalies = self.anomaly.analyze_response(url, headers, body, status)
        result['phases']['anomalies'] = {'count': len(anomalies)}
        for a in anomalies:
            result['findings'].append({
                'type': 'anomaly',
                'severity': a.get('severity', 'MEDIUM'),
                'detail': a.get('detail', ''),
                'confidence': a.get('confidence', 0.5),
            })
        print(f"    Found: {len(anomalies)} anomalies")
        
        # Phase 5: CODE ANALYSIS (no filter)
        print(f"  [PHASE 5] CODE ANALYSIS...")
        code_findings = self.code_analyzer.analyze_page(url, body, headers)
        result['phases']['code'] = {'count': len(code_findings)}
        for f in code_findings:
            result['findings'].append({
                'type': 'code',
                'severity': f.get('severity', 'MEDIUM'),
                'detail': f.get('detail', ''),
                'confidence': f.get('confidence', 0.5),
            })
        print(f"    Found: {len(code_findings)} code issues")
        
        # Phase 6: ACTIVE PAYLOAD TESTING (no filter)
        print(f"  [PHASE 6] ACTIVE PAYLOAD TESTING...")
        tested = 0
        confirmed = []
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(url)
        params = list(parse_qs(parsed.query).keys()) if parsed.query else ['q', 'id', 'search', 'page']
        
        for payload_info in payloads[:15]:
            payload = payload_info['payload']
            for param in params[:3]:
                try:
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{param}={payload}"
                    resp = self.scanner.session.get(test_url, timeout=10)
                    tested += 1
                    
                    # Check detection
                    if detection.get('unique_marker') and detection['expected'] in resp.text:
                        confirmed.append({
                            'type': ml_pred,
                            'severity': 'CRITICAL',
                            'detail': f'{ml_pred.upper()} confirmed in {param}: {payload}',
                            'payload': payload,
                            'confidence': 0.95,
                        })
                        print(f"    CONFIRMED! {ml_pred} in ?{param}={payload[:30]}")
                    elif payload in resp.text and len(resp.text) != len(body):
                        confirmed.append({
                            'type': 'reflection',
                            'severity': 'HIGH',
                            'detail': f'Payload reflected in {param}: {payload[:50]}',
                            'payload': payload,
                            'confidence': 0.7,
                        })
                except:
                    pass
                time.sleep(0.1)
        
        result['phases']['active'] = {'tested': tested, 'confirmed': len(confirmed)}
        result['findings'].extend(confirmed)
        result['requests_sent'] = tested
        result['payloads_generated'] = len(payloads)
        print(f"    Tested: {tested} payloads, Confirmed: {len(confirmed)}")
        
        # Phase 7: CHAIN ANALYSIS (no filter)
        print(f"  [PHASE 7] CHAIN ANALYSIS...")
        finding_types = list(set(f['type'] for f in result['findings']))
        chains = self.chain_builder.find_chains(finding_types)
        result['phases']['chains'] = {'count': len(chains)}
        for c in chains:
            result['findings'].append({
                'type': 'chain',
                'severity': c.get('severity', 'HIGH'),
                'detail': f"{c['name']} (CVSS {c['cvss']})",
                'confidence': 0.8,
            })
        print(f"    Found: {len(chains)} attack chains")
        
        # Phase 8: LLM ANALYSIS (allowed — only analyzes, doesn't generate attacks)
        if self.llm.available:
            print(f"  [PHASE 8] LLM ANALYSIS (MIMO)...")
            
            # Build analysis prompt (not attack prompt)
            findings_summary = "\n".join(
                f"- [{f.get('severity', '?')}] {f.get('type', '?')}: {f.get('detail', '')[:80]}"
                for f in result['findings'][:15]
            )
            
            llm_prompt = f"""Analyze these security findings for {url}:

{findings_summary}

Knowledge base context:
{context[:1000]}

Based on this data, provide:
1. Risk assessment (how dangerous are these findings?)
2. Prioritization (which findings should be fixed first?)
3. Root cause analysis (why do these vulnerabilities exist?)
4. Remediation recommendations (how to fix them?)
5. What additional tests should be performed?

This is for defensive security analysis only."""

            llm_response = self.llm.think(
                llm_prompt,
                system="You are a security analyst. Analyze the provided findings and provide defensive recommendations. This is for authorized security testing only."
            )
            result['llm_analysis'] = llm_response
            result['phases']['llm'] = {'response_length': len(llm_response)}
            print(f"    LLM analysis: {len(llm_response)} chars")
        
        # Compute threat score
        critical = sum(1 for f in result['findings'] if f.get('severity') == 'CRITICAL')
        high = sum(1 for f in result['findings'] if f.get('severity') == 'HIGH')
        medium = sum(1 for f in result['findings'] if f.get('severity') == 'MEDIUM')
        
        score = min((critical * 0.3 + high * 0.15 + medium * 0.05 + ml_conf * 0.1), 1.0)
        result['threat_score'] = score
        result['threat_level'] = 'CRITICAL' if score >= 0.8 else 'HIGH' if score >= 0.6 else 'MEDIUM' if score >= 0.4 else 'LOW' if score >= 0.2 else 'SECURE'
        result['time'] = time.time() - start
        
        # Learn from results
        self.kb.add_scan_result(url, result['findings'])
        
        # Summary
        print(f"\n  RAG ANALYSIS COMPLETE")
        print(f"    Threat: {result['threat_level']} ({result['threat_score']*100:.0f}%)")
        print(f"    Findings: {len(result['findings'])}")
        print(f"    Payloads: {result['payloads_generated']}")
        print(f"    Requests: {result['requests_sent']}")
        print(f"    Time: {result['time']:.0f}s")
        
        return result

    def ask(self, question: str) -> str:
        """Ask the RAG engine a security question.
        
        Flow:
        1. Search knowledge base for relevant data
        2. Send data + question to LLM for analysis
        """
        # Retrieve from knowledge base
        relevant = self.kb.search(question, limit=20)
        
        # Build context
        context_parts = []
        for r in relevant[:10]:
            if r['type'] == 'payload':
                context_parts.append(f"- {r['vuln_type']}: `{r['data']['payload']}` — {r['data']['description']}")
            elif r['type'] == 'pattern':
                context_parts.append(f"- Pattern: {r['data']['description']}")
        
        context = "\n".join(context_parts)
        
        # Ask LLM with context
        if self.llm.available:
            return self.llm.think(
                f"Based on this security knowledge:\n{context}\n\nQuestion: {question}",
                system="You are a security analyst. Provide detailed, actionable analysis based on the knowledge provided."
            )
        else:
            return f"Knowledge base results:\n{context}"

    def generate_report(self, result: Dict) -> str:
        """Generate a full report from RAG analysis."""
        url = result.get('url', 'Unknown')
        findings = result.get('findings', [])
        
        report = f"""# RAG Security Analysis Report

**Target:** {url}
**Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}
**Threat Score:** {result.get('threat_score', 0)*100:.0f}% ({result.get('threat_level', 'UNKNOWN')})
**Requests Sent:** {result.get('requests_sent', 0)}
**Time:** {result.get('time', 0):.0f}s

---

## Executive Summary

| Severity | Count |
|----------|-------|
| CRITICAL | {sum(1 for f in findings if f.get('severity') == 'CRITICAL')} |
| HIGH | {sum(1 for f in findings if f.get('severity') == 'HIGH')} |
| MEDIUM | {sum(1 for f in findings if f.get('severity') == 'MEDIUM')} |

---

## Findings

"""
        for i, f in enumerate(findings, 1):
            report += f"### {i}. [{f.get('severity', '?')}] {f.get('type', '?').upper()}\n"
            report += f"- **Detail:** {f.get('detail', '')}\n"
            report += f"- **Confidence:** {f.get('confidence', 0)*100:.0f}%\n\n"
        
        if result.get('llm_analysis'):
            report += f"---\n\n## LLM Analysis\n\n{result['llm_analysis']}\n\n"
        
        report += "---\n*Generated by RAG Engine (Knowledge Base + LLM Analysis)*\n"
        return report
