import sys
import os
import argparse
import logging
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.scanner.inference import BugHunterAI

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(description="AI Bug Hunter — Website Scanner")
    parser.add_argument("--url", type=str, help="Single URL to scan")
    parser.add_argument("--target", type=str, help="Base URL for full target scan")
    parser.add_argument("--urls-file", type=str, help="File with list of URLs (one per line)")
    parser.add_argument("--model", type=str, default="checkpoints/bug_hunter_model.pth",
                        help="Path to model checkpoint")
    parser.add_argument("--model-type", choices=["full", "light"], default="full", help="Model type")
    parser.add_argument("--max-pages", type=int, default=20, help="Max pages to scan per target")
    parser.add_argument("--output", type=str, default="reports/scan_report.md", help="Output report path")
    parser.add_argument("--json", action="store_true", help="Also save JSON results")
    parser.add_argument("--verbose", action="store_true", help="Verbose output")
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if not args.url and not args.target and not args.urls_file:
        parser.print_help()
        print("\nERROR: Provide --url, --target, or --urls-file")
        sys.exit(1)

    print("=" * 60)
    print("  AI BUG HUNTER — Website Scanner")
    print("=" * 60)
    print(f"  Model: {args.model} ({args.model_type})")

    ai = BugHunterAI(model_path=args.model, model_type=args.model_type)
    if not ai._loaded:
        print("  WARNING: No model loaded. Using untrained model (random predictions).")
        print("  Train a model first: python train.py --mode synthetic")
    print("=" * 60)

    if args.url:
        print(f"\n[SCANNING] {args.url}")
        print("-" * 60)
        result = ai.analyze_url(args.url)
        print(f"  Prediction: {result['predicted_class'].upper()}")
        print(f"  Confidence: {result['confidence']*100:.1f}%")
        print(f"  Severity: {result['severity_label']}")
        print(f"  Status: {result['status_code']}")
        print(f"  Response Time: {result['response_time']*1000:.0f}ms")
        tech = result.get("tech_stack", {})
        if tech:
            print(f"  Server: {tech.get('server', 'N/A')}")
            print(f"  Language: {tech.get('language', 'N/A')}")
            print(f"  CMS: {tech.get('cms', 'N/A')}")
        multi = result.get("multi_label_predictions", {})
        if multi:
            print(f"  Also detected: {', '.join(f'{k} ({v*100:.0f}%)' for k, v in multi.items())}")
        print(f"\n  Remediation: {result.get('remediation', 'N/A')}")
        report = ai.generate_report(result, args.output)
        results_data = [result]

    elif args.target:
        print(f"\n[FULL TARGET SCAN] {args.target}")
        print(f"  Max pages: {args.max_pages}")
        print("-" * 60)
        findings = ai.analyze_target(args.target, max_pages=args.max_pages)
        for i, f in enumerate(findings, 1):
            sev = f.get("severity_label", "?")
            pred = f.get("predicted_class", "?")
            url = f.get("url", "?")
            conf = f.get("confidence", 0)
            status = f.get("status_code", 0)
            icon = {"CRITICAL": "!!!", "HIGH": "!!", "MEDIUM": "!", "LOW": ".", "SECURE": " "}.get(sev, "?")
            print(f"  [{icon}] {sev:8s} | {pred:20s} | {conf*100:5.1f}% | {status} | {url}")
        report = ai.generate_report(findings, args.output)
        print(f"\n  Total findings: {len(findings)}")
        print(f"  Report saved: {args.output}")
        results_data = findings

    elif args.urls_file:
        print(f"\n[BATCH SCAN] Loading URLs from {args.urls_file}")
        with open(args.urls_file, "r") as f:
            urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        print(f"  URLs to scan: {len(urls)}")
        print("-" * 60)
        results_data = ai.batch_analyze(urls)
        for r in results_data:
            if "error" in r:
                print(f"  [ERR] {r['url']}: {r['error']}")
            else:
                print(f"  [{r.get('severity_label', '?'):8s}] {r.get('predicted_class', '?'):20s} | {r.get('confidence', 0)*100:.1f}% | {r['url']}")
        report = ai.generate_report(results_data, args.output)
        print(f"\n  Report saved: {args.output}")

    if args.json:
        json_path = args.output.replace(".md", ".json")
        os.makedirs(os.path.dirname(json_path) or ".", exist_ok=True)
        cleaned = []
        for r in results_data:
            clean = {k: v for k, v in r.items() if k != "headers"}
            cleaned.append(clean)
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(cleaned, f, indent=2, default=str)
        print(f"  JSON saved: {json_path}")

    print("\n" + "=" * 60)
    print("  SCAN COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    main()
