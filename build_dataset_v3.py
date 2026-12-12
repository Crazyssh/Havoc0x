"""build_dataset_v3.py — rakit dataset fine-tune final, beragam & seimbang.

Perbaikan dari v2 (yang 45% duplikat):
  - phrasings_big: 81 template user x 22 persona  (bukan 15 x 10)
  - answer_styles: 6 gaya jawaban berbeda untuk sampel KB-generated
  - payload_samples.jsonl: 4.614 sampel dari payload NYATA (tiap payload beda)
  - dedup duplikat persis SEBELUM balancing, dan balancing cap ketat

Sumber yang digabung:
  1) Dataset lama (datasets/fine_tune_data.jsonl) -> prompt di-variasikan ulang.
  2) Sampel baru kelas kritis dari extra_knowledge x answer_styles (beragam).
  3) payload_samples.jsonl (payload nyata internal).
  -> dedup -> balancing -> datasets/fine_tune_data_v3.jsonl + audit.

Jalankan: python -I build_dataset_v3.py
"""

import os
import sys
import json
import random
import hashlib
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
OLD = os.path.join(HERE, "datasets", "fine_tune_data.jsonl")
PAYLOAD = os.path.join(HERE, "datasets", "payload_samples.jsonl")
OUT = os.path.join(HERE, "datasets", "fine_tune_data_v3.jsonl")
SEED = 42


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read_jsonl(path):
    out = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                pass
    return out


def _role(rec, role):
    for m in rec.get("messages", []):
        if m.get("role") == role:
            return m.get("content", "")
    return ""


def _dedup(records):
    """Buang sampel yang system+user+assistant-nya identik."""
    seen = set()
    out = []
    for r in records:
        s = _role(r, "system"); u = _role(r, "user"); a = _role(r, "assistant")
        if not a:
            continue
        h = hashlib.md5((s + "|" + u + "|" + a).encode()).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        out.append(r)
    return out


def main():
    pb = _load("phrasings_big", os.path.join(HERE, "datasets_aug", "phrasings_big.py"))
    ek = _load("extra_knowledge", os.path.join(HERE, "datasets_aug", "extra_knowledge.py"))
    asy = _load("answer_styles", os.path.join(HERE, "datasets_aug", "answer_styles.py"))
    ba = _load("balance", os.path.join(HERE, "datasets_aug", "balance.py"))
    rng = random.Random(SEED)

    # --- 1) Dataset lama -> variasikan prompt (assistant tetap) ---
    old = _read_jsonl(OLD)
    print(f"[1/6] Dataset lama: {len(old)}")
    revaried = []
    for rec in old:
        user = _role(rec, "user"); asst = _role(rec, "assistant")
        if not asst:
            continue
        name = "the vulnerability"
        sev = "HIGH"
        if "Analyze this vulnerability:" in user and "(" in user:
            try:
                name = user.split("Analyze this vulnerability:")[1].split("(")[0].strip()
            except Exception:
                pass
        if "Severity:" in user:
            try:
                sev = user.split("Severity:")[1].split(")")[0].strip()
            except Exception:
                pass
        new_user = pb.render_user(pb.pick_user_template(rng), name, sev)
        revaried.append({"messages": [
            {"role": "system", "content": pb.pick_system(rng)},
            {"role": "user", "content": new_user},
            {"role": "assistant", "content": asst},
        ]})
    print(f"[2/6] Re-variasi prompt lama: {len(revaried)}")

    # --- 2) Sampel baru kelas kritis: KB x answer_styles x prompt ---
    NEW_PER_CLASS = 400
    generated = []
    for key, kb in ek.EXTRA_KNOWLEDGE.items():
        sev = ek.EXTRA_SEVERITY.get(key, "HIGH")
        seen_u = set()
        tries = 0
        made = 0
        while made < NEW_PER_CLASS and tries < NEW_PER_CLASS * 8:
            tries += 1
            u = pb.render_user(pb.pick_user_template(rng), kb["name"], sev)
            sysp = pb.pick_system(rng)
            asst = asy.render_answer(kb, sev, rng)  # gaya jawaban acak -> beda-beda
            h = (sysp, u, asst[:80])
            if h in seen_u:
                continue
            seen_u.add(h)
            generated.append({"messages": [
                {"role": "system", "content": sysp},
                {"role": "user", "content": u},
                {"role": "assistant", "content": asst},
            ]})
            made += 1
    print(f"[3/6] Sampel baru kelas kritis (KB x gaya): {len(generated)}")

    # --- 3) Payload nyata internal ---
    payload = _read_jsonl(PAYLOAD)
    print(f"[4/6] Sampel payload nyata: {len(payload)}")

    combined = revaried + generated + payload
    combined = _dedup(combined)
    print(f"[5/6] Gabungan setelah dedup: {len(combined)}")

    # --- 4) Balancing ---
    before = ba.analyze_distribution(combined)
    balanced = ba.balance_records(combined, target_per_class=600, max_per_class=1000, seed=SEED)
    balanced = _dedup(balanced)  # dedup lagi (oversample bisa bikin duplikat)
    after = ba.analyze_distribution(balanced)

    print("      Distribusi SESUDAH balancing:")
    for k, v in after.most_common():
        print(f"        {k:26s} {v}")

    with open(OUT, "w", encoding="utf-8") as f:
        for rec in balanced:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"[6/6] Tulis: {OUT} ({len(balanced)} sampel)")


if __name__ == "__main__":
    main()
