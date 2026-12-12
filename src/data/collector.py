import json
import os
import sys
import time
import logging
import re
from datetime import datetime
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from src.scanner.web_scanner import WebScanner
from src.features.extractor import (
    build_feature_vector, FEATURE_COLUMNS, VULN_CATEGORIES,
    extract_header_features, extract_body_features, extract_url_features
)

logger = logging.getLogger(__name__)


class DataCollector:
    def __init__(self, output_dir="datasets", timeout=10):
        self.output_dir = output_dir
        self.scanner = WebScanner(timeout=timeout)
        os.makedirs(output_dir, exist_ok=True)
        self.collected = []

    def auto_label(self, scan_result):
        """Automatically label a scan result based on detected patterns."""
        labels = []
        headers = scan_result.get("headers", {})
        body = scan_result.get("body", "")
        url = scan_result.get("url", "")
        feat = scan_result.get("features_dict", {})
        
        hdr_features = extract_header_features(headers)
        body_features = extract_body_features(body)
        url_features = extract_url_features(url)
        
        # Check for XSS patterns
        if body_features.get("num_xss_patterns", 0) > 0:
            labels.append("xss")
        
        # Check for SQLi patterns
        if body_features.get("num_sqli_patterns", 0) > 0:
            labels.append("sqli")
        
        # Check for CSRF missing
        if body_features.get("num_forms", 0) > 0 and body_features.get("has_csrf_token", 0) == 0:
            labels.append("csrf_missing")
        
        # Check for IDOR indicators
        if url_features.get("has_id_param", 0) == 1 and url_features.get("is_api_endpoint", 0) == 1:
            labels.append("idor")
        
        # Check for info leaks
        if (hdr_features.get("server_version_disclosed", 0) == 1 or 
            hdr_features.get("powered_by_discloses_tech", 0) == 1 or
            body_features.get("error_info_leaks", 0) > 0):
            labels.append("info_leak")
        
        # Check for misconfig
        if hdr_features.get("missing_security_ratio", 0) > 0.7:
            labels.append("misconfig")
        
        # Check for CORS misconfig
        if hdr_features.get("cors_wildcard", 0) == 1:
            labels.append("cors_misconfig")
        
        # Check for clickjacking
        if hdr_features.get("has_x_frame_options", 0) == 0:
            labels.append("clickjacking")
        
        # Check for sensitive data exposure
        if (body_features.get("emails_found", 0) > 0 or 
            body_features.get("ips_found", 0) > 0 or
            body_features.get("phones_found", 0) > 0):
            labels.append("sensitive_data_exposure")
        
        if not labels:
            labels.append("secure")
        
        # Primary label is the most severe
        severity_order = ["sqli", "auth_bypass", "xss", "idor", "csrf_missing", 
                         "ssrf", "cors_misconfig", "sensitive_data_exposure",
                         "info_leak", "misconfig", "clickjacking", "open_redirect",
                         "session_fixation", "rate_limit_missing", "secure"]
        for sev in severity_order:
            if sev in labels:
                primary = sev
                break
        else:
            primary = "secure"
        
        return primary, labels

    def collect_from_url(self, url):
        """Collect data from a single URL."""
        result = self.scanner.scan_url_with_features(url)
        if result.get("error"):
            logger.warning(f"Error scanning {url}: {result['error']}")
            return None
        
        primary_label, all_labels = self.auto_label(result)
        
        record = {
            "url": url,
            "headers": {k: v for k, v in result.get("headers", {}).items()},
            "body": result.get("body", "")[:50000],
            "status_code": result.get("status_code", 0),
            "response_time": result.get("response_time", 0),
            "content_type": result.get("content_type", ""),
            "label": primary_label,
            "vuln_types": all_labels,
            "collected_at": datetime.now().isoformat(),
            "features_dict": result.get("features_dict", {}),
        }
        self.collected.append(record)
        return record

    def collect_from_target(self, base_url, max_pages=30):
        """Collect data from an entire target website."""
        logger.info(f"Collecting data from {base_url}")
        endpoints = self.scanner.discover_endpoints(base_url)
        endpoints = endpoints[:max_pages]
        
        for url in endpoints:
            try:
                record = self.collect_from_url(url)
                if record:
                    logger.info(f"  [{record['label']}] {url}")
            except Exception as e:
                logger.error(f"  Error: {url} - {e}")
            time.sleep(0.5)  # Be polite
        
        return self.collected

    def collect_from_list(self, urls):
        """Collect data from a list of URLs."""
        for url in urls:
            try:
                record = self.collect_from_url(url)
                if record:
                    logger.info(f"  [{record['label']}] {url}")
            except Exception as e:
                logger.error(f"  Error: {url} - {e}")
            time.sleep(0.3)
        return self.collected

    def save_collected(self, name=None):
        """Save collected data to JSON file."""
        if not name:
            name = f"collected_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        path = os.path.join(self.output_dir, f"{name}.json")
        
        # Minimize body size for storage
        records = []
        for r in self.collected:
            record = dict(r)
            record["body"] = record["body"][:10000]
            records.append(record)
        
        with open(path, "w", encoding="utf-8") as f:
            json.dump(records, f, indent=2, ensure_ascii=False, default=str)
        
        logger.info(f"Saved {len(records)} records to {path}")
        return path

    def load_collected(self, path):
        """Load previously collected data."""
        with open(path, "r", encoding="utf-8") as f:
            self.collected = json.load(f)
        return self.collected

    def get_stats(self):
        """Get statistics of collected data."""
        labels = {}
        for r in self.collected:
            label = r.get("label", "unknown")
            labels[label] = labels.get(label, 0) + 1
        return {
            "total": len(self.collected),
            "by_label": labels,
            "label_percentages": {k: round(v / len(self.collected) * 100, 1) 
                                 for k, v in labels.items()} if self.collected else {}
        }


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Collect website data for training")
    parser.add_argument("--url", type=str, help="Single URL to collect from")
    parser.add_argument("--target", type=str, help="Base URL for full collection")
    parser.add_argument("--urls-file", type=str, help="File with URLs to collect from")
    parser.add_argument("--output", type=str, default=None, help="Output filename (without extension)")
    parser.add_argument("--max-pages", type=int, default=30, help="Max pages per target")
    parser.add_argument("--output-dir", type=str, default="datasets", help="Output directory")
    args = parser.parse_args()
    
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    
    collector = DataCollector(output_dir=args.output_dir)
    
    if args.url:
        collector.collect_from_url(args.url)
    elif args.target:
        collector.collect_from_target(args.target, max_pages=args.max_pages)
    elif args.urls_file:
        with open(args.urls_file, "r") as f:
            urls = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        collector.collect_from_list(urls)
    else:
        parser.print_help()
        return
    
    path = collector.save_collected(args.output)
    stats = collector.get_stats()
    
    print(f"\n{'='*50}")
    print(f"Collection Complete!")
    print(f"Total records: {stats['total']}")
    print(f"Saved to: {path}")
    print(f"\nLabel distribution:")
    for label, count in sorted(stats['by_label'].items(), key=lambda x: -x[1]):
        pct = stats['label_percentages'][label]
        print(f"  {label:25s}: {count:4d} ({pct}%)")


if __name__ == "__main__":
    main()
