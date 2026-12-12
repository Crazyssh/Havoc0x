import torch
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from src.core.classifier import BugHunterEnsemble

ckpt = torch.load('checkpoints/best_model.pth', map_location='cpu', weights_only=False)
print("=== best_model.pth ===")
for k, v in ckpt.items():
    if k == 'model_state':
        print(f"  model_state: {len(v)} keys")
    else:
        print(f"  {k}: {v}")

model = BugHunterEnsemble()
model.load_state_dict(ckpt['model_state'])
model.eval()

print("\n=== Inference test with best_model ===")
import numpy as np
dummy = torch.randn(1, 114)
with torch.no_grad():
    cls, multi, att = model(dummy)
print(f"  class logits shape: {cls.shape}")
print(f"  multi logits shape: {multi.shape}")
probs = torch.softmax(cls, dim=1).numpy()[0]
print(f"  top prediction: class {probs.argmax()} ({probs.max()*100:.1f}%)")
print("\nModel loads and runs OK!")
