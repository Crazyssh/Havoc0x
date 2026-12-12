import sys
import os
import argparse
import logging
import numpy as np
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.data.dataset import DatasetBuilder
from src.core.classifier import create_model, BugHunterEnsemble, BugHunterLight
from src.core.trainer import BugHunterTrainer
from src.features.extractor import VULN_CATEGORIES, SEVERITY_MAP

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def load_test_data(path):
    builder = DatasetBuilder(dataset_dir=os.path.dirname(path) or "datasets")
    name = os.path.splitext(os.path.basename(path))[0]
    return builder.load_dataset(name)


def evaluate_model(model_path, test_features, test_labels, test_multi_labels, model_type="full"):
    device = "cuda" if __import__("torch").cuda.is_available() else "cpu"
    trainer = BugHunterTrainer(model_type=model_type, device=device)
    trainer.load_checkpoint(os.path.splitext(model_path)[0].split("/")[-1].split("\\")[-1])
    
    # Try loading as checkpoint first, then as state_dict
    try:
        import torch
        checkpoint = torch.load(model_path, map_location=device)
        if "model_state" in checkpoint:
            trainer.model.load_state_dict(checkpoint["model_state"])
        else:
            trainer.model.load_state_dict(checkpoint)
    except Exception as e:
        logger.warning(f"Direct load failed: {e}")
    
    metrics = trainer.evaluate(test_features, test_labels, test_multi_labels)
    return metrics


def print_confusion_matrix(cm, class_names):
    n = len(class_names)
    # Header
    header = "Actual \\ Pred"
    for i in range(n):
        short = class_names.get(i, str(i))[:6]
        header += f" {short:>6s}"
    print(header)
    print("-" * len(header))
    
    for i in range(n):
        row_name = class_names.get(i, str(i))[:10]
        row = f"{row_name:10s}"
        for j in range(n):
            val = cm[i][j] if i < len(cm) and j < len(cm[i]) else 0
            row += f" {val:6d}"
        print(row)


def main():
    parser = argparse.ArgumentParser(description="AI Bug Hunter — Model Evaluation")
    parser.add_argument("--model", type=str, required=True, help="Path to model checkpoint (.pth)")
    parser.add_argument("--test-data", type=str, default=None, help="Path to test dataset .npz")
    parser.add_argument("--model-type", choices=["full", "light"], default="full")
    parser.add_argument("--generate-test", type=int, default=0,
                        help="Generate N synthetic test samples if no test data provided")
    parser.add_argument("--output", type=str, default=None, help="Save metrics JSON to file")
    args = parser.parse_args()

    print("=" * 60)
    print("  AI BUG HUNTER — Model Evaluation")
    print("=" * 60)

    if args.test_data:
        print(f"\nLoading test data: {args.test_data}")
        test_feat, test_lbl, test_multi = load_test_data(args.test_data)
    elif args.generate_test > 0:
        print(f"\nGenerating {args.generate_test} synthetic test samples...")
        builder = DatasetBuilder()
        test_feat, test_lbl, test_multi = builder.build_synthetic_dataset(
            num_samples=args.generate_test, seed=99
        )
    else:
        print("Generating 5000 default synthetic test samples...")
        builder = DatasetBuilder()
        test_feat, test_lbl, test_multi = builder.build_synthetic_dataset(num_samples=5000, seed=99)

    print(f"Test samples: {len(test_lbl)}")
    unique, counts = np.unique(test_lbl, return_counts=True)
    for u, c in zip(unique, counts):
        name = VULN_CATEGORIES.get(int(u), f"class_{u}")
        print(f"  {name:25s}: {c:4d}")

    print(f"\nEvaluating model: {args.model}")
    metrics = evaluate_model(args.model, test_feat, test_lbl, test_multi, args.model_type)

    print(f"\n{'='*60}")
    print(f"  RESULTS")
    print(f"{'='*60}")
    print(f"  Overall Accuracy: {metrics['accuracy']*100:.2f}%")
    print(f"  Weighted F1:      {metrics['f1_weighted']:.4f}")

    print(f"\n  Per-Class Metrics:")
    print(f"  {'Class':25s} {'Precision':>10s} {'Recall':>10s} {'F1':>10s}")
    print(f"  {'-'*55}")
    for cls_name in VULN_CATEGORIES.values():
        p = metrics['per_class_precision'].get(cls_name, 0)
        r = metrics['per_class_recall'].get(cls_name, 0)
        f = metrics['per_class_f1'].get(cls_name, 0)
        bar = "#" * int(f * 20)
        print(f"  {cls_name:25s} {p:10.3f} {r:10.3f} {f:10.3f}  {bar}")

    print(f"\n  Confusion Matrix:")
    cm = np.array(metrics['confusion_matrix'])
    print_confusion_matrix(cm, VULN_CATEGORIES)

    if args.output:
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        with open(args.output, "w") as f:
            json.dump(metrics, f, indent=2, default=str)
        print(f"\n  Metrics saved to: {args.output}")

    print(f"\n{'='*60}")


if __name__ == "__main__":
    main()
