import sys
import os
import argparse
import logging
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.data.dataset import DatasetBuilder
from src.core.trainer import BugHunterTrainer
from src.features.extractor import VULN_CATEGORIES

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(description="AI Bug Hunter — Model Training")
    parser.add_argument("--mode", choices=["synthetic", "real"], default="synthetic",
                        help="Training data mode: synthetic (generated) or real (collected scans)")
    parser.add_argument("--samples", type=int, default=20000, help="Number of synthetic samples")
    parser.add_argument("--epochs", type=int, default=50, help="Training epochs")
    parser.add_argument("--batch-size", type=int, default=64, help="Batch size")
    parser.add_argument("--lr", type=float, default=0.001, help="Learning rate")
    parser.add_argument("--model", choices=["full", "light"], default="full", help="Model type")
    parser.add_argument("--data-path", type=str, default=None, help="Path to scan results JSON (for real mode)")
    parser.add_argument("--checkpoint-dir", type=str, default="checkpoints", help="Checkpoint directory")
    parser.add_argument("--resume", action="store_true", help="Resume from checkpoint")
    args = parser.parse_args()

    print("=" * 60)
    print("  AI BUG HUNTER — Model Training")
    print("=" * 60)
    print(f"  Mode: {args.mode}")
    print(f"  Model: {args.model}")
    print(f"  Epochs: {args.epochs}")
    print(f"  Batch Size: {args.batch_size}")
    print(f"  Learning Rate: {args.lr}")
    print("=" * 60)

    builder = DatasetBuilder(dataset_dir="datasets")

    if args.mode == "synthetic":
        print(f"\n[1/4] Generating {args.samples} synthetic training samples...")
        features, labels, multi_labels = builder.build_synthetic_dataset(num_samples=args.samples)
        print(f"  Features shape: {features.shape}")
        print(f"  Label distribution:")
        unique, counts = np.unique(labels, return_counts=True)
        for u, c in zip(unique, counts):
            name = VULN_CATEGORIES.get(int(u), f"class_{u}")
            print(f"    {name}: {c} ({c/len(labels)*100:.1f}%)")
        split = int(0.8 * len(features))
        train_feat, val_feat = features[:split], features[split:]
        train_lbl, val_lbl = labels[:split], labels[split:]
        train_multi, val_multi = multi_labels[:split], multi_labels[split:]
        builder.save_dataset(train_feat, train_lbl, train_multi, "train")
        builder.save_dataset(val_feat, val_lbl, val_multi, "val")
        print(f"  Train: {len(train_feat)}, Val: {len(val_feat)}")
    else:
        if not args.data_path:
            print("ERROR: --data-path required for real mode")
            sys.exit(1)
        print(f"\n[1/4] Loading real scan data from {args.data_path}...")
        features, labels, multi_labels = builder.build_from_scans(args.data_path)
        split = int(0.8 * len(features))
        train_feat, val_feat = features[:split], features[split:]
        train_lbl, val_lbl = labels[:split], labels[split:]
        train_multi, val_multi = multi_labels[:split], multi_labels[split:]
        print(f"  Train: {len(train_feat)}, Val: {len(val_feat)}")

    print(f"\n[2/4] Creating {args.model} model...")
    trainer = BugHunterTrainer(
        model_type=args.model, lr=args.lr, batch_size=args.batch_size,
        epochs=args.epochs, checkpoint_dir=args.checkpoint_dir
    )
    total_params = sum(p.numel() for p in trainer.model.parameters())
    trainable = sum(p.numel() for p in trainer.model.parameters() if p.requires_grad)
    print(f"  Total parameters: {total_params:,}")
    print(f"  Trainable: {trainable:,}")

    if args.resume:
        print("\n  Resuming from checkpoint...")
        trainer.load_checkpoint("best_model")

    print(f"\n[3/4] Training for {args.epochs} epochs...")
    print("-" * 60)
    history = trainer.train(
        train_feat, train_lbl, train_multi,
        val_feat, val_lbl, val_multi
    )

    print("\n[4/4] Final Evaluation")
    print("-" * 60)
    metrics = trainer.evaluate(val_feat, val_lbl, val_multi)
    print(f"  Accuracy: {metrics['accuracy']*100:.2f}%")
    print(f"  Weighted F1: {metrics['f1_weighted']:.4f}")
    print("\n  Per-class metrics:")
    for cls_name in VULN_CATEGORIES.values():
        p = metrics['per_class_precision'].get(cls_name, 0)
        r = metrics['per_class_recall'].get(cls_name, 0)
        f = metrics['per_class_f1'].get(cls_name, 0)
        print(f"    {cls_name:25s} P={p:.3f}  R={r:.3f}  F1={f:.3f}")

    trainer.export_model(os.path.join(args.checkpoint_dir, "bug_hunter_model.pth"))
    print(f"\n  Model saved to: {args.checkpoint_dir}/bug_hunter_model.pth")
    print("\n" + "=" * 60)
    print("  TRAINING COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    main()
