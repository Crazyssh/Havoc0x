import torch
import numpy as np
import json
import os
import time
import logging

from src.core.classifier import create_model, BugHunterEnsemble, build_model_from_state_dict
from src.features.extractor import FEATURE_COLUMNS, VULN_CATEGORIES, SEVERITY_MAP

from src.scanner.web_scanner import WebScanner

logger = logging.getLogger(__name__)

REMEDIATION = {
    "secure": "No vulnerabilities detected. Continue following security best practices.",
    "xss": "Sanitize all user input. Use Content-Security-Policy header. Escape output in HTML context. Use textContent instead of innerHTML.",
    "sqli": "Use parameterized queries/prepared statements. Never concatenate user input into SQL. Implement input validation. Use ORM instead of raw SQL.",
    "csrf_missing": "Implement CSRF tokens on all state-changing endpoints. Add SameSite=Strict to session cookies. Validate Origin/Referer headers.",
    "idor": "Implement server-side authorization checks. Use UUID instead of sequential IDs. Verify resource ownership before returning data.",
    "info_leak": "Remove server version headers (server_tokens off). Disable debug mode in production. Remove stack traces from error pages. Clean HTML comments.",
    "misconfig": "Disable directory listing. Remove default files. Configure proper error handling. Use security-focused server configuration.",
    "auth_bypass": "Validate CAPTCHA server-side. Implement account lockout after failed attempts. Use strong session management. Enable MFA.",
    "ssrf": "Validate and whitelist URLs for server-side requests. Block internal IP ranges including IPv6 mapped addresses. Use a URL parsing library. Implement network segmentation. Block cloud metadata endpoints (169.254.169.254).",
    "open_redirect": "Validate redirect URLs against a whitelist. Use relative paths only. Never pass user-controlled URLs directly to redirects.",
    "session_fixation": "Regenerate session ID after login. Set HttpOnly, Secure, SameSite flags on session cookies. Implement session timeout.",
    "clickjacking": "Add X-Frame-Options: DENY header. Implement Content-Security-Policy frame-ancestors directive.",
    "cors_misconfig": "Whitelist specific allowed origins instead of wildcard. Never allow Origin: null. Remove Authorization from allowed headers when using wildcard.",
    "rate_limit_missing": "Implement per-IP rate limiting using TCP socket IP (not X-Forwarded-For). Add account lockout after failed attempts. Use CAPTCHA for repeated requests. Return 429 status codes.",
    "sensitive_data_exposure": "Encrypt sensitive data at rest and in transit. Remove PII from responses. Implement data masking. Follow data minimization principle.",
    "host_header_spoof": "Do NOT trust Host/Origin/X-Forwarded-Host headers for security decisions. Use TCP socket remote address for IP-based access control. Validate Host header against allowed domains. Implement allowlist for local-only routes based on socket address, not headers.",
    "mass_assignment": "Implement field whitelisting on PATCH/PUT endpoints. Never merge request body directly into settings/database objects. Strip sensitive fields (password, role, permissions) before internal processing. Use DTOs with explicit field selection.",
    "command_injection": "Never pass user input to child_process.spawn/exec, os.system, subprocess. Use parameterized commands with argument arrays. Validate and sanitize all input before system calls. Use allowlists for command arguments. Avoid shell: true.",
    "hardcoded_credentials": "Remove all hardcoded passwords, API keys, JWT secrets from source code. Use environment variables or secret management (Vault, AWS Secrets Manager). Rotate default credentials immediately. Never use predictable fallback secrets like 'change-me' or '123456'.",
    "unauthenticated_access": "Implement authentication on ALL API endpoints, not just selected routes. Use middleware that matches all routes by default (deny-by-default). Audit every route for missing auth. Protect /v1, /codex, /api/v1beta and all proxy endpoints with API key or token validation.",
}

SEVERITY_LABELS = {0: "SECURE", 1: "MEDIUM", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


class BugHunterAI:
    def __init__(self, model_path=None, model_type="full", device="auto"):
        if device == "auto":
            self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        else:
            self.device = torch.device(device)
        self.model_type = model_type
        self.model = create_model(model_type, str(self.device))
        self.model.eval()
        # Expected input dimension of the currently loaded model. Defaults to
        # the extractor's feature count; updated when a checkpoint is loaded so
        # feature vectors can be aligned to whatever the checkpoint expects.
        self.expected_features = len(FEATURE_COLUMNS)
        self.scanner = WebScanner()
        self._loaded = False
        if model_path and os.path.exists(model_path):
            self.load_model(model_path)

    def load_model(self, path):
        checkpoint = torch.load(path, map_location=self.device)
        # Auto-detect the checkpoint's architecture (older checkpoints were
        # trained with different input/class dimensions) and rebuild a matching
        # model so loading never fails on a size mismatch.
        self.model, in_features, num_classes, detected_type = build_model_from_state_dict(
            checkpoint, device=str(self.device)
        )
        self.model_type = detected_type
        self.expected_features = in_features
        self.model.eval()
        self._loaded = True
        if in_features != len(FEATURE_COLUMNS):
            logger.warning(
                f"Checkpoint expects {in_features} features but extractor "
                f"produces {len(FEATURE_COLUMNS)}; feature vectors will be "
                f"padded/truncated to match."
            )
        logger.info(
            f"Model loaded from {path} (type={detected_type}, "
            f"in_features={in_features}, num_classes={num_classes})"
        )

    def _align_features(self, feature_vec):
        """Pad or truncate a feature matrix to the model's expected input size.

        ``feature_vec`` is a 2D numpy array of shape (batch, n_features). This
        keeps inference working when the extractor's feature count differs from
        the loaded checkpoint's input dimension.
        """
        n = feature_vec.shape[1]
        target = self.expected_features
        if n == target:
            return feature_vec
        if n > target:
            return feature_vec[:, :target]
        pad = np.zeros((feature_vec.shape[0], target - n), dtype=feature_vec.dtype)
        return np.concatenate([feature_vec, pad], axis=1)


    def analyze_url(self, url):
        result = self.scanner.scan_url_with_features(url)
        feature_vec = np.array([result["feature_vector"]], dtype=np.float32)
        feature_vec = self._align_features(feature_vec)
        features_tensor = torch.FloatTensor(feature_vec).to(self.device)

        with torch.no_grad():
            if isinstance(self.model, BugHunterEnsemble):
                class_logits, multi_logits, att_weights = self.model(features_tensor)
                att_np = att_weights.cpu().numpy()[0]
            else:
                class_logits = self.model(features_tensor)
                multi_logits = None
                att_np = None
        probs = torch.softmax(class_logits, dim=1).cpu().numpy()[0]
        pred_idx = int(np.argmax(probs))
        pred_class = VULN_CATEGORIES.get(pred_idx, "unknown")
        confidence = float(probs[pred_idx])
        severity_num = SEVERITY_MAP.get(pred_class, 0)
        all_probs = {VULN_CATEGORIES.get(i, f"class_{i}"): round(float(p), 4) for i, p in enumerate(probs)}
        multi_preds = None
        if multi_logits is not None:
            multi_sig = torch.sigmoid(multi_logits).cpu().numpy()[0]
            multi_preds = {VULN_CATEGORIES.get(i, f"class_{i}"): round(float(v), 4) for i, v in enumerate(multi_sig) if v > 0.3}
        features_summary = {}
        feat_dict = result.get("features_dict", {})
        key_features = [
            "missing_security_headers", "has_csrf_token", "cors_wildcard",
            "num_xss_patterns", "num_sqli_patterns", "error_info_leaks",
            "server_version_disclosed", "has_csp", "has_hsts",
        ]
        for k in key_features:
            if k in feat_dict:
                features_summary[k] = feat_dict[k]
        top_features = {}
        if att_np is not None:
            top_idx = np.argsort(att_np)[-10:][::-1]
            for idx in top_idx:
                if idx < len(FEATURE_COLUMNS):
                    top_features[FEATURE_COLUMNS[idx]] = round(float(att_np[idx]), 4)
        return {
            "url": url,
            "predicted_class": pred_class,
            "class_index": pred_idx,
            "confidence": confidence,
            "severity": severity_num,
            "severity_label": SEVERITY_LABELS.get(severity_num, "UNKNOWN"),
            "all_probabilities": all_probs,
            "multi_label_predictions": multi_preds,
            "features_summary": features_summary,
            "top_attention_features": top_features,
            "remediation": REMEDIATION.get(pred_class, ""),
            "status_code": result.get("status_code", 0),
            "response_time": result.get("response_time", 0),
            "tech_stack": self.scanner.fingerprint_tech(result.get("headers", {}), result.get("body", "")),
        }

    def analyze_target(self, base_url, max_pages=20):
        logger.info(f"Starting full target analysis: {base_url}")
        scan_results = self.scanner.full_scan(base_url, max_pages=max_pages)
        findings = []
        for result in scan_results:
            url = result.get("url", "")
            if result.get("error"):
                continue
            feature_vec = np.array([result.get("feature_vector", [0]*len(FEATURE_COLUMNS))], dtype=np.float32)
            feature_vec = self._align_features(feature_vec)
            features_tensor = torch.FloatTensor(feature_vec).to(self.device)

            with torch.no_grad():
                if isinstance(self.model, BugHunterEnsemble):
                    class_logits, multi_logits, att = self.model(features_tensor)
                else:
                    class_logits = self.model(features_tensor)
                    multi_logits = None
            probs = torch.softmax(class_logits, dim=1).cpu().numpy()[0]
            pred_idx = int(np.argmax(probs))
            pred_class = VULN_CATEGORIES.get(pred_idx, "unknown")
            confidence = float(probs[pred_idx])
            severity_num = SEVERITY_MAP.get(pred_class, 0)
            all_probs = {VULN_CATEGORIES.get(i, f"cls{i}"): round(float(p), 4) for i, p in enumerate(probs)}
            multi_preds = {}
            if multi_logits is not None:
                multi_sig = torch.sigmoid(multi_logits).cpu().numpy()[0]
                for i, v in enumerate(multi_sig):
                    if v > 0.3:
                        multi_preds[VULN_CATEGORIES.get(i, f"cls{i}")] = round(float(v), 4)
            findings.append({
                "url": url,
                "predicted_class": pred_class,
                "confidence": confidence,
                "severity": severity_num,
                "severity_label": SEVERITY_LABELS.get(severity_num, "UNKNOWN"),
                "all_probabilities": all_probs,
                "multi_label_predictions": multi_preds,
                "remediation": REMEDIATION.get(pred_class, ""),
                "status_code": result.get("status_code", 0),
                "headers": result.get("headers", {}),
            })
        findings.sort(key=lambda x: x["severity"], reverse=True)
        return findings

    def quick_scan(self, url):
        result = self.analyze_url(url)
        all_probs = result["all_probabilities"]
        sorted_probs = sorted(all_probs.items(), key=lambda x: x[1], reverse=True)[:3]
        return {
            "url": url,
            "top_vulnerabilities": [
                {"type": vuln, "confidence": conf, "severity": SEVERITY_MAP.get(vuln, 0)}
                for vuln, conf in sorted_probs
            ],
            "primary_finding": result["predicted_class"],
            "confidence": result["confidence"],
            "severity_label": result["severity_label"],
        }

    def batch_analyze(self, urls):
        results = []
        for url in urls:
            try:
                result = self.analyze_url(url)
                results.append(result)
            except Exception as e:
                logger.error(f"Error analyzing {url}: {e}")
                results.append({"url": url, "error": str(e)})
        return results

    def generate_report(self, results, output_path=None):
        if isinstance(results, dict) and "url" in results:
            results = [results]
        # SEVERITY_LABELS maps both severity 1 and 2 to MEDIUM, so count them
        # together. The model never emits severity 1, but handle it anyway so
        # the summary never silently drops a finding.
        critical = sum(1 for r in results if r.get("severity", 0) >= 4)
        high = sum(1 for r in results if r.get("severity", 0) == 3)
        medium = sum(1 for r in results if r.get("severity", 0) in (1, 2))
        secure = sum(1 for r in results if r.get("severity", 0) == 0)
        total = len(results)
        target = results[0].get("url", "Unknown") if results else "Unknown"
        domain = target.split("//")[-1].split("/")[0] if "//" in target else target.split("/")[0]
        report = f"""# AI Bug Hunter — Automated Scan Report

**Target:** {domain}
**Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}
**Model:** {self.model_type}
**Pages Scanned:** {total}

---

## Executive Summary

| Severity | Count |
|----------|-------|
| CRITICAL | {critical} |
| HIGH | {high} |
| MEDIUM | {medium} |
| SECURE | {secure} |

**Total Findings:** {critical + high + medium} vulnerabilities across {total} pages.

---

## Detailed Findings

"""
        severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "SECURE": 0}
        for i, r in enumerate(results, 1):
            sev = r.get("severity_label", "UNKNOWN")
            pred = r.get("predicted_class", "unknown")
            url = r.get("url", "unknown")
            conf = r.get("confidence", 0)
            remediation = r.get("remediation", "")
            status = r.get("status_code", 0)
            report += f"""### Finding #{i}: {sev} — {pred.upper()}
- **URL:** `{url}`
- **Status Code:** {status}
- **Confidence:** {conf*100:.1f}%
- **Severity:** {sev}

"""
            multi = r.get("multi_label_predictions", {})
            if multi and len(multi) > 1:
                report += f"- **Also detected:** {', '.join(f'{k} ({v*100:.0f}%)' for k, v in multi.items() if k != pred)}\n\n"
            report += f"**Remediation:** {remediation}\n\n---\n\n"

        report += f"""## Scan Methodology

- ML model analyzes {len(FEATURE_COLUMNS)} features per page (URL structure, HTTP headers, response body, JavaScript patterns, cookie security, CSP/HSTS, cache controls, framework detection, auth patterns, DNS records)
- Multi-label classification detects overlapping vulnerabilities
- Feature attention highlights the most suspicious characteristics

---
*Generated by AI Bug Hunter ML Scanner*
"""

        if output_path:
            os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(report)
            logger.info(f"Report saved: {output_path}")
        return report

    def explain_finding(self, url, result):
        parts = [f"Analysis of {url}:", f"Primary finding: {result['predicted_class'].upper()} ({result['confidence']*100:.1f}% confidence)"]
        features = result.get("features_summary", {})
        if features:
            parts.append("\nKey indicators:")
            mapping = {
                "missing_security_headers": lambda v: f"- {int(v)}/7 security headers missing",
                "has_csrf_token": lambda v: "- No CSRF token found" if v == 0 else "- CSRF token present",
                "cors_wildcard": lambda v: "- CORS wildcard (*) detected!" if v == 1 else None,
                "num_xss_patterns": lambda v: f"- {int(v)} XSS patterns detected in response" if v > 0 else None,
                "num_sqli_patterns": lambda v: f"- {int(v)} SQL injection patterns found" if v > 0 else None,
                "error_info_leaks": lambda v: f"- {int(v)} error/info leak indicators" if v > 0 else None,
                "server_version_disclosed": lambda v: "- Server version disclosed!" if v == 1 else None,
            }
            for k, v in features.items():
                if k in mapping:
                    msg = mapping[k](v)
                    if msg:
                        parts.append(msg)
        parts.append(f"\nRemediation: {result.get('remediation', 'N/A')}")
        return "\n".join(parts)
