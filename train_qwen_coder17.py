#!/usr/bin/env python3
"""Fine-tune Llama-3.1-8B-Instruct dengan LoRA (bf16) di B200.
Data: ~/mix17_train.jsonl + val.jsonl (format {messages}).
Output: adapter LoRA -> ~/llama_ft/adapter/, merged -> ~/llama_ft/merged/.
"""
import os, torch
# Lawan fragmentasi VRAM (OOM sebelumnya cuma kurang <1GB) — set sebelum CUDA init.
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
from datasets import load_dataset
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import LoraConfig
from trl import SFTConfig, SFTTrainer

MODEL = "Qwen/Qwen2.5-Coder-7B-Instruct"
OUT = os.path.expanduser("~/llama_ft")
ADAPTER = f"{OUT}/adapter_qwen_coder17"
MERGED = f"{OUT}/merged_qwen_coder17"
TRAIN = os.path.expanduser("~/mix17_train.jsonl")
VAL = os.path.expanduser("~/mix17_val.jsonl")
MAXLEN = 4096

def main():
    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    ds_train = load_dataset("json", data_files=TRAIN, split="train")
    ds_val = load_dataset("json", data_files=VAL, split="train")
    print(f"[data] train={len(ds_train)} val={len(ds_val)}", flush=True)

    def to_text(ex):
        return {"text": tok.apply_chat_template(
            ex["messages"], tokenize=False, add_generation_prompt=False)}
    ds_train = ds_train.map(to_text, remove_columns=ds_train.column_names)
    ds_val = ds_val.map(to_text, remove_columns=ds_val.column_names)

    model = AutoModelForCausalLM.from_pretrained(
        MODEL, torch_dtype=torch.bfloat16, device_map="cuda",
        attn_implementation="sdpa")
    model.config.use_cache = False

    peft_cfg = LoraConfig(
        r=64, lora_alpha=128, lora_dropout=0.05, bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj","k_proj","v_proj","o_proj",
                        "gate_proj","up_proj","down_proj"])

    cfg = SFTConfig(
        output_dir=ADAPTER,
        num_train_epochs=3,
        per_device_train_batch_size=12,
        per_device_eval_batch_size=12,
        gradient_accumulation_steps=3,
        learning_rate=1e-4,
        warmup_steps=20,
        lr_scheduler_type="cosine",
        bf16=True,
        gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False},
        logging_steps=20,
        eval_strategy="epoch",
        save_strategy="epoch",
        save_total_limit=2,
        max_length=MAXLEN,
        packing=False,
        dataset_text_field="text",
        report_to="none",
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        greater_is_better=False,
    )

    trainer = SFTTrainer(
        model=model, args=cfg,
        train_dataset=ds_train, eval_dataset=ds_val,
        peft_config=peft_cfg, processing_class=tok)

    print("[train] mulai...", flush=True)
    trainer.train()

    trainer.save_model(ADAPTER)
    tok.save_pretrained(ADAPTER)
    print(f"[done] adapter -> {ADAPTER}", flush=True)

    # merge adapter ke base
    print("[merge] merging...", flush=True)
    from peft import PeftModel
    del model, trainer
    torch.cuda.empty_cache()
    base = AutoModelForCausalLM.from_pretrained(
        MODEL, torch_dtype=torch.bfloat16, device_map="cpu")
    merged = PeftModel.from_pretrained(base, ADAPTER)
    merged = merged.merge_and_unload()
    merged.save_pretrained(MERGED, safe_serialization=True)
    tok.save_pretrained(MERGED)
    print(f"[done] merged -> {MERGED}", flush=True)

if __name__ == "__main__":
    main()
