import sys, os
sys.path.insert(0, r'C:\Users\azlan\Desktop\BUG HUNTER\ai-bug-hunter')
os.chdir(r'C:\Users\azlan\Desktop\BUG HUNTER\ai-bug-hunter')

print("=" * 60)
print("  TEST: Qwen2.5-7B Security AI")
print("=" * 60)

from transformers import AutoModelForCausalLM, AutoTokenizer, AutoConfig
import torch

model_path = "checkpoints/qwen-security-ai/qwen-security-ai"

print(f"\nLoading model from {model_path}...")
print("(This may take 2-3 minutes on CPU with 32GB RAM)")

# Remove quantization config for CPU loading
config = AutoConfig.from_pretrained(model_path)
config.quantization_config = None

tokenizer = AutoTokenizer.from_pretrained(model_path)
model = AutoModelForCausalLM.from_pretrained(
    model_path,
    config=config,
    dtype=torch.float32,
    device_map="cpu",
    low_cpu_mem_usage=True,
    ignore_mismatched_sizes=True,
)

print("Model loaded!")

# Test questions
questions = [
    "How do I test for SSTI in a Jinja2 application?",
    "What are the best XSS payloads for bypassing WAF?",
    "How to exploit SQL injection in a login form?",
    "Explain how CSRF attack works and how to prevent it.",
]

for i, question in enumerate(questions, 1):
    print(f"\n{'='*60}")
    print(f"  TEST {i}: {question}")
    print(f"{'='*60}")
    
    messages = [
        {"role": "system", "content": "You are an elite security researcher and bug bounty hunter."},
        {"role": "user", "content": question}
    ]
    
    text = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    inputs = tokenizer(text, return_tensors="pt")
    input_ids = inputs["input_ids"]
    
    with torch.no_grad():
        outputs = model.generate(
            input_ids,
            max_new_tokens=300,
            temperature=0.7,
            do_sample=True,
            top_p=0.9,
        )
    
    response = tokenizer.decode(outputs[0][input_ids.shape[-1]:], skip_special_tokens=True)
    print(response[:400])
    print("...")

print(f"\n{'='*60}")
print("  ALL TESTS COMPLETE")
print(f"{'='*60}")
