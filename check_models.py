import torch
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

files = [
    'checkpoints/best_model.pth',
    'checkpoints/bug_hunter_model.pth',
    'checkpoints/bug_hunter_real_world.pth',
    'checkpoints/bug_hunter_mega_learn_best.pth',
    'checkpoints/bug_hunter_fast.pth',
    'checkpoints/bug_hunter_local_best.pth',
]

for f in files:
    try:
        ckpt = torch.load(f, map_location='cpu', weights_only=False)
        if isinstance(ckpt, dict):
            keys = list(ckpt.keys())
            print(f'{f}:')
            print(f'  keys: {keys[:8]}...' if len(keys) > 8 else f'  keys: {keys}')
            for meta_key in ['accuracy', 'epoch', 'best_val_acc', 'val_accuracy', 'train_loss']:
                if meta_key in ckpt:
                    print(f'  {meta_key}: {ckpt[meta_key]}')
        else:
            print(f'{f}: raw state_dict, {len(ckpt)} keys')
    except Exception as e:
        print(f'{f}: ERROR — {e}')
    print()
