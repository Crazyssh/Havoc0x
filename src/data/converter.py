import json
import os
import re
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

VULN_KEYWORD_MAP = {
    "xss": ["xss", "cross-site scripting", "innerHTML", "document.write", "reflected", "stored xss", "dom xss"],
    "sqli": ["sql injection", "sqli", "union select", "mysql", "sql syntax", "blind sql"],
    "csrf_missing": ["csrf", "cross-site request forgery", "no csrf", "csrf token missing", "csrf protection"],
    "idor": ["idor", "insecure direct object", "sequential id", "predictable id", "id enumeration"],
    "info_leak": ["information disclosure", "info leak", "version disclosure", "server version", "stack trace", "error message", "debug info", "x-powered-by"],
    "misconfig": ["misconfiguration", "misconfig", "default config", "directory listing", "exposed panel", "admin panel", "debug mode"],
    "auth_bypass": ["auth bypass", "authentication bypass", "brute force", "no rate limit", "captcha bypass", "turnstile bypass", "login bypass"],
    "ssrf": ["ssrf", "server-side request forgery", "webhook ssrf", "internal request"],
    "open_redirect": ["open redirect", "redirect vulnerability", "url redirect"],
    "session_fixation": ["session fixation", "session cookie", "httponly", "secure flag", "samesite"],
    "clickjacking": ["clickjacking", "x-frame-options", "frame-ancestors", "iframe injection"],
    "cors_misconfig": ["cors", "access-control-allow-origin", "wildcard cors", "cors misconfiguration", "cors wildcard"],
    "rate_limit_missing": ["rate limit", "rate limiting", "no throttling", "429", "no lockout"],
    "sensitive_data_exposure": ["data exposure", "data leak", "pii", "personal data", "email leak", "phone leak", "user data", "sensitive data"],
}


def classify_finding(text):
    """Classify a bug finding text into vulnerability categories."""
    text_lower = text.lower()
    matched = []
    scores = {}
    
    for vuln_type, keywords in VULN_KEYWORD_MAP.items():
        score = 0
        for kw in keywords:
            if kw in text_lower:
                score += 1
        if score > 0:
            scores[vuln_type] = score
    
    if not scores:
        return "info_leak", ["info_leak"]
    
    primary = max(scores, key=scores.get)
    all_types = [k for k, v in scores.items() if v > 0]
    
    return primary, all_types


def parse_markdown_report(report_path):
    """Parse a BUG report markdown file into structured findings."""
    with open(report_path, "r", encoding="utf-8") as f:
        content = f.read()
    
    findings = []
    current_finding = None
    current_text = []
    
    for line in content.split("\n"):
        # Match finding headers like ### BUG-01: or ### Finding #1:
        bug_match = re.match(r'^###\s+(?:BUG-\d+|Finding\s*#\d+)', line, re.I)
        if bug_match or line.startswith("### "):
            if current_finding and current_text:
                current_finding["text"] = "\n".join(current_text)
                findings.append(current_finding)
            
            current_finding = {"header": line.strip(), "severity": "medium", "url": "", "text": ""}
            current_text = []
            
            # Extract severity from header
            header_lower = line.lower()
            if "critical" in header_lower:
                current_finding["severity"] = "critical"
            elif "high" in header_lower:
                current_finding["severity"] = "high"
            elif "medium" in header_lower:
                current_finding["severity"] = "medium"
            elif "low" in header_lower:
                current_finding["severity"] = "low"
        elif current_finding:
            current_text.append(line)
            
            # Extract URL/endpoint
            endpoint_match = re.search(r'(?:Endpoint|URL):\s*`?([^`\n]+)`?', line, re.I)
            if endpoint_match:
                current_finding["url"] = endpoint_match.group(1).strip()
    
    if current_finding and current_text:
        current_finding["text"] = "\n".join(current_text)
        findings.append(current_finding)
    
    return findings


def convert_report_to_training_data(report_path, base_url=None):
    """Convert a bug report markdown into training data records."""
    findings = parse_markdown_report(report_path)
    records = []
    
    for finding in findings:
        text = finding.get("text", "")
        header = finding.get("header", "")
        full_text = f"{header}\n{text}"
        
        primary, all_types = classify_finding(full_text)
        
        severity_map = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        severity = severity_map.get(finding.get("severity", "medium").lower(), 2)
        
        url = finding.get("url", "")
        if not url and base_url:
            url = base_url
        
        record = {
            "url": url,
            "label": primary,
            "vuln_types": all_types,
            "severity": severity,
            "source": "report",
            "source_file": os.path.basename(report_path),
            "finding_header": header,
            "finding_text": text[:2000],
            "collected_at": datetime.now().isoformat(),
        }
        records.append(record)
    
    return records


def convert_reports_directory(reports_dir, output_path=None):
    """Convert all .md reports in a directory to training data."""
    all_records = []
    
    for root, dirs, files in os.walk(reports_dir):
        for fname in files:
            if fname.endswith(".md") and ("REPORT" in fname.upper() or "FINDING" in fname.upper() or "BUG" in fname.upper()):
                path = os.path.join(root, fname)
                try:
                    records = convert_report_to_training_data(path)
                    all_records.extend(records)
                    logger.info(f"Converted {len(records)} findings from {fname}")
                except Exception as e:
                    logger.error(f"Error converting {fname}: {e}")
    
    if output_path:
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(all_records, f, indent=2, ensure_ascii=False, default=str)
        logger.info(f"Saved {len(all_records)} records to {output_path}")
    
    return all_records


def merge_training_data(data_dir, output_path):
    """Merge multiple JSON training data files into one."""
    all_records = []
    
    for fname in os.listdir(data_dir):
        if fname.endswith(".json"):
            path = os.path.join(data_dir, fname)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    all_records.extend(data)
                logger.info(f"Loaded {len(data)} records from {fname}")
            except Exception as e:
                logger.error(f"Error loading {fname}: {e}")
    
    # Deduplicate by URL + label
    seen = set()
    unique = []
    for r in all_records:
        key = f"{r.get('url', '')}|{r.get('label', '')}"
        if key not in seen:
            seen.add(key)
            unique.append(r)
    
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(unique, f, indent=2, ensure_ascii=False, default=str)
    
    logger.info(f"Merged {len(unique)} unique records from {len(all_records)} total")
    return unique


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Convert bug reports to training data")
    parser.add_argument("--reports-dir", type=str, default="..", help="Directory with bug reports")
    parser.add_argument("--output", type=str, default="datasets/converted_reports.json", help="Output path")
    parser.add_argument("--merge", type=str, default=None, help="Merge all JSON files in directory")
    args = parser.parse_args()
    
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    
    if args.merge:
        records = merge_training_data(args.merge, args.output)
    else:
        records = convert_reports_directory(args.reports_dir, args.output)
    
    # Print stats
    labels = {}
    for r in records:
        label = r.get("label", "unknown")
        labels[label] = labels.get(label, 0) + 1
    
    print(f"\nTotal records: {len(records)}")
    print(f"\nLabel distribution:")
    for label, count in sorted(labels.items(), key=lambda x: -x[1]):
        pct = count / len(records) * 100
        print(f"  {label:25s}: {count:4d} ({pct:.1f}%)")


if __name__ == "__main__":
    main()
