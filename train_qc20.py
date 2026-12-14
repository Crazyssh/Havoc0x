# -*- coding: utf-8 -*-
"""
Train qc20: Qwen2.5-Coder-7B-Instruct + LoRA, mix20 (chaining sebab-akibat ribuan).
API TRL 1.20: SFTConfig (max_length, dataset_text_field, packing) + processing_class + peft_config.
Config juara qc17: r=64 a=128 drop0.05 bf16, batch12 x gaccum3 (eff36), MAXLEN4096, 3 epoch,
grad_checkpointing, load_best by eval_loss. Target q/k/v/o/gate/up/down.
"""
import os, torch
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
from datasets import load_dataset
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import LoraConfig
from trl import SFTTrainer, SFTConfig

MODEL = "Qwen/Qwen2.5-Coder-7B-Instruct"
TRAIN = os.path.expanduser("~/mix20_train.jsonl")
VAL   = os.path.expanduser("~/mix20_val.jsonl")
OUT   = os.path.expanduser("~/llama_ft/qwen_coder20")
MAXLEN = 4096

tok = AutoTokenizer.from_pretrained(MODEL)
if tok.pad_token is None:
    tok.pad_token = tok.eos_token

def fmt(ex):
    return {"text": tok.apply_chat_template(ex["messages"], tokenize=False, add_generation_prompt=False)}

ds_tr = load_dataset("json", data_files=TRAIN, split="train").map(fmt, remove_columns=["messages"])
ds_va = load_dataset("json", data_files=VAL, split="train").map(fmt, remove_columns=["messages"])
print("train:", len(ds_tr), "val:", len(ds_va), flush=True)

model = AutoModelForCausalLM.from_pretrained(MODEL, torch_dtype=torch.bfloat16, device_map="auto")
model.config.use_cache = False

lora = LoraConfig(
    r=64, lora_alpha=128, lora_dropout=0.05, bias="none", task_type="CAUSAL_LM",
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
)

cfg = SFTConfig(
    output_dir=OUT,
    per_device_train_batch_size=12,
    per_device_eval_batch_size=12,
    gradient_accumulation_steps=3,
    num_train_epochs=3,
    learning_rate=1e-4,
    bf16=True,
    logging_steps=10,
    eval_strategy="epoch",
    save_strategy="epoch",
    save_total_limit=1,
    load_best_model_at_end=True,
    metric_for_best_model="eval_loss",
    greater_is_better=False,
    warmup_steps=15,
    lr_scheduler_type="cosine",
    gradient_checkpointing=True,
    gradient_checkpointing_kwargs={"use_reentrant": False},
    report_to="none",
    dataset_text_field="text",
    max_length=MAXLEN,
    packing=False,
)

trainer = SFTTrainer(
    model=model, args=cfg,
    train_dataset=ds_tr, eval_dataset=ds_va,
    processing_class=tok, peft_config=lora,
)
trainer.train()
trainer.save_model(OUT)
tok.save_pretrained(OUT)
print("DONE ->", OUT, flush=True)
