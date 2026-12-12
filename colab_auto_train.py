"""
AI Bug Hunter — Auto Colab Training Script
Jalankan di Colab notebook dengan H100 GPU selected.
Atau di VS Code setelah connect ke Colab runtime.
"""

import os
import sys
import time
import numpy as np

# Setup
if os.path.exists('ai-bug-hunter'):
    os.chdir('ai-bug-hunter')
elif not os.path.exists('src'):
    print("ERROR: Run from ai-bug-hunter directory!")
    sys.exit(1)

sys.path.insert(0, '.')
!pip install torch scikit-learn numpy pandas requests beautifulsoup4 lxml rich click onnxscript onnx --quiet 2>/dev/null

import torch
from src.data.dataset import DatasetBuilder
from src.models.trainer import BugHunterTrainer
from src.models.onnx_export import export_to_onnx
from src.features.extractor import VULN_CATEGORIES

# Detect device
device = 'cuda' if torch.cuda.is_available() else 'cpu'
if device == 'cuda':
    gpu_name = torch.cuda.get_device_name(0)
    props = torch.cuda.get_device_properties(0)
    vram = getattr(props, 'total_memory', getattr(props, 'total_mem', 0)) / 1024**3
    print(f"GPU: {gpu_name} ({vram:.0f} GB)")
else:
    print("CPU mode")

print(f"PyTorch: {torch.__version__}")
print("=" * 60)

# Generate data
builder = DatasetBuilder(dataset_dir='datasets')
print("\n[1/4] Generating 200K training data...")
all_f, all_l, all_m = [], [], []
for seed in [42, 123, 456, 789, 1024, 2048, 4096, 8192, 16384, 32768]:
    f, l, m = builder.build_synthetic_dataset(num_samples=20000, seed=seed)
    all_f.append(f); all_l.append(l); all_m.append(m)

feat = np.concatenate(all_f)
lbl = np.concatenate(all_l)
multi = np.concatenate(all_m)
idx = np.random.permutation(len(feat))
feat, lbl, multi = feat[idx], lbl[idx], multi[idx]

split = int(0.8 * len(feat))
builder.save_dataset(feat[:split], lbl[:split], multi[:split], 'train')
builder.save_dataset(feat[split:], lbl[split:], multi[split:], 'val')
print(f"  Train: {split} | Val: {len(feat)-split}")

# Auto-detect batch size based on GPU
if device == 'cuda' and vram >= 70:      # H100
    configs = [
        ("H100-full-fast", "full", 0.001, 8192, 300),
        ("H100-full-deep", "full", 0.0003, 4096, 500),
    ]
elif device == 'cuda' and vram >= 30:    # A100
    configs = [
        ("A100-full-fast", "full", 0.001, 4096, 300),
        ("A100-full-deep", "full", 0.0003, 2048, 500),
    ]
elif device == 'cuda':                   # T4
    configs = [
        ("T4-full", "full", 0.001, 1024, 200),
        ("T4-full-deep", "full", 0.0005, 512, 300),
    ]
else:                                    # CPU
    configs = [
        ("CPU-full", "full", 0.001, 256, 50),
    ]

print(f"\n[2/4] Training {len(configs)} configs...")
train_f, train_l, train_m = builder.load_dataset('train')
val_f, val_l, val_m = builder.load_dataset('val')

best_f1 = 0
best_name = ""
best_trainer = None

for name, model_type, lr, batch, epochs in configs:
    print(f"\n{'='*60}")
    print(f"  {name}: {model_type} lr={lr} bs={batch} ep={epochs}")
    print(f"{'='*60}")
    
    trainer = BugHunterTrainer(
        model_type=model_type, lr=lr, batch_size=batch,
        epochs=epochs, device=device, checkpoint_dir=f'checkpoints/{name}'
    )
    
    start = time.time()
    trainer.train(train_f, train_l, train_m, val_f, val_l, val_m)
    elapsed = time.time() - start
    
    metrics = trainer.evaluate(val_f, val_l, val_m)
    acc = metrics['accuracy'] * 100
    f1 = metrics['f1_weighted']
    
    print(f"\n  Accuracy: {acc:.2f}% | F1: {f1:.4f} | Time: {elapsed:.0f}s")
    
    if f1 > best_f1:
        best_f1 = f1
        best_name = name
        best_trainer = trainer

# Save best
print(f"\n[3/4] Best model: {best_name} (F1={best_f1:.4f})")
best_trainer.export_model('checkpoints/bug_hunter_best.pth')

# Export ONNX
print(f"\n[4/4] Exporting to ONNX...")
export_to_onnx(
    model_path='checkpoints/bug_hunter_best.pth',
    output_path='checkpoints/bug_hunter_best.onnx',
    model_type='full'
)

# Final summary
print(f"\n{'='*60}")
print(f"  TRAINING COMPLETE!")
print(f"{'='*60}")
print(f"  Best: {best_name}")
print(f"  F1: {best_f1:.4f}")
print(f"  Model: checkpoints/bug_hunter_best.pth")
print(f"  ONNX: checkpoints/bug_hunter_best.onnx")
print(f"{'='*60}")

# Download
try:
    from google.colab import files
    !zip -r checkpoints.zip checkpoints/
    files.download('checkpoints.zip')
    print("\nDownloaded checkpoints.zip!")
except:
    print("\nNot on Colab — manually download checkpoints/")
