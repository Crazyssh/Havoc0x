"""think.py — run the agentic ThinkingLoop over a target.

Examples:
    # passive reasoning only (no payloads sent)
    python think.py --url https://example.com

    # with active verification (ONLY on targets you are authorized to test)
    python think.py --url https://my-lab.local --active

    # save the report
    python think.py --url https://my-lab.local --active --output reports/think.md
"""

import sys
import os
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.ai.thinking_loop import ThinkingLoop


def main():
    parser = argparse.ArgumentParser(description="AI Bug Hunter — Thinking Loop")
    parser.add_argument("--url", help="Single URL to reason about")
    parser.add_argument("--target", help="Base URL — reason across the whole target (multi-page)")
    parser.add_argument("--max-pages", type=int, default=15,
                        help="Max pages to investigate in --target mode")
    parser.add_argument("--model", default="checkpoints/bug_hunter_model.pth",
                        help="Path to model checkpoint")
    parser.add_argument("--model-type", choices=["full", "light"], default="full")
    parser.add_argument("--active", action="store_true",
                        help="Allow active verification requests (AUTHORIZED TARGETS ONLY)")
    parser.add_argument("--threshold", type=float, default=0.15,
                        help="Suspicion threshold (min model prob to form a hypothesis)")
    parser.add_argument("--max-verify", type=int, default=6,
                        help="Max number of active verifications per target")
    parser.add_argument("--output", default=None, help="Write the report to this path")
    args = parser.parse_args()

    if not args.url and not args.target:
        parser.print_help()
        print("\nERROR: provide --url (single page) or --target (whole target)")
        sys.exit(1)

    target_label = args.target or args.url
    print("=" * 64)
    print("  AI BUG HUNTER — THINKING LOOP")
    print("=" * 64)
    print(f"  Target: {target_label}")
    print(f"  Scope:  {'WHOLE TARGET (multi-page)' if args.target else 'single URL'}")
    print(f"  Mode:   {'ACTIVE (sends test requests)' if args.active else 'PASSIVE (reasoning only)'}")
    print("-" * 64)

    if args.active:
        print("  NOTE: active mode sends test requests. Only use on targets you")
        print("        are explicitly authorized to test.")
        print("-" * 64)

    loop = ThinkingLoop(
        model_path=args.model,
        model_type=args.model_type,
        suspicion_threshold=args.threshold,
        max_verifications=args.max_verify,
    )
    if not loop.ai._loaded:
        print("  WARNING: no trained model loaded — scores will be random.")
        print("  Train one first: python train.py --mode synthetic")
        print("-" * 64)

    if args.target:
        report = loop.run_target(args.target, active=args.active, max_pages=args.max_pages)
        print("-" * 64)
        rendered = loop.format_target_report(report)
    else:
        state = loop.run(args.url, active=args.active)
        print("-" * 64)
        rendered = loop.format_report(state)

    print(rendered)

    if args.output:
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(rendered)
        print(f"\n  Report saved: {args.output}")

    print("\n" + "=" * 64)
    print("  THINKING COMPLETE")
    print("=" * 64)


if __name__ == "__main__":
    main()
