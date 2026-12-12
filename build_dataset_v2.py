"""build_dataset_v2.py — rakit dataset fine-tune yang lebih beragam & seimbang.

Menggabungkan tiga modul augmentasi di datasets_aug/:
  - phrasings.py      -> variasi system prompt + template pertanyaan user
  - extra_knowledge.py-> knowledge base untuk kelas vuln kritis yang tipis/kosong
  - balance.py        -> klasifikasi record + penyeimbang distribusi

Alur:
  1) Baca dataset lama (datasets/fine_tune_data.jsonl).
  2) Re-variasikan prompt tiap record lama (system + user) pakai phrasings,
     JAWABAN assistant dibiarkan (itu konten berharganya).
  3) Generate sampel BARU untuk kelas kritis dari extra_knowledge, tiap sampel
     pakai template/persona berbeda -> beragam, bukan duplikat (hindari overfit).
  4) Balancing distribusi (cap kelas dominan, angkat kelas tipis).
  5) Tulis datasets/fine_tune_data_v2.jsonl + cetak audit sebelum/sesudah.

Jalankan: python -I build_dataset_v2.py
"""

import os
import sys
import json
import random
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
SRC_IN = os.path.join(HERE, "datasets", "fine_tune_data.jsonl")
SRC_OUT = os.path.join(HERE, "datasets", "fine_tune_data_v2.jsonl")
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


def _msg_by_role(rec, role):
    for m in rec.get("messages", []):
        if m.get("role") == role:
            return m.get("content", "")
    return ""


def build_assistant_from_kb(kb, severity):
    """Bikin jawaban assistant dari satu entri knowledge base (format konsisten)."""
    exploit = "\n".join(f"  {i+1}. {s}" for i, s in enumerate(kb["exploitation"][:6]))
    payloads = "\n".join(f"  - `{p}`" for p in kb["payloads"][:6])
    return f"""## {kb['name']} — Severity: {severity}

### How It Works
{kb['impact']}

**Types:** {', '.join(kb['types'])}

### Exploitation Steps
{exploit}

### Example Payloads
{payloads}

### Remediation
{kb['remediation']}

### Responsible Testing
Always verify findings in a controlled, authorized environment and disclose responsibly through the program's process."""


def main():
    ph = _load("phrasings", os.path.join(HERE, "datasets_aug", "phrasings.py"))
    ek = _load("extra_knowledge", os.path.join(HERE, "datasets_aug", "extra_knowledge.py"))
    ba = _load("balance", os.path.join(HERE, "datasets_aug", "balance.py"))

    rng = random.Random(SEED)

    old = _read_jsonl(SRC_IN)
    print(f"[1/5] Baca dataset lama: {len(old)} sampel")
    if not old:
        print("  ERROR: dataset lama tidak ada / kosong di", SRC_IN)
        sys.exit(1)

    # --- 2) Re-variasikan prompt record lama (assistant dibiarkan) ---
    revaried = []
    for rec in old:
        user = _msg_by_role(rec, "user")
        asst = _msg_by_role(rec, "assistant")
        if not asst:
            continue
        label = ba.classify_record(rec)
        # Nama vuln untuk isi template: ambil dari user lama kalau berpola
        # "Analyze this vulnerability: NAME (Severity: ...)", else pakai label.
        name = label.replace("_", " ").title()
        if "Analyze this vulnerability:" in user and "(" in user:
            try:
                name = user.split("Analyze this vulnerability:")[1].split("(")[0].strip()
            except Exception:
                pass
        sev = "HIGH"
        if "Severity:" in user:
            try:
                sev = user.split("Severity:")[1].split(")")[0].strip()
            except Exception:
                pass
        new_user = ph.render_user(ph.pick_user_template(rng), name, sev)
        revaried.append({"messages": [
            {"role": "system", "content": ph.pick_system(rng)},
            {"role": "user", "content": new_user},
            {"role": "assistant", "content": asst},
        ]})
    print(f"[2/5] Re-variasi prompt lama: {len(revaried)} sampel")

    # --- 3) Generate sampel BARU untuk kelas kritis dari KB ---
    NEW_PER_CLASS = 250  # tiap kelas kritis dapat ~250 sampel beragam
    generated = []
    for key, kb in ek.EXTRA_KNOWLEDGE.items():
        sev = ek.EXTRA_SEVERITY.get(key, "HIGH")
        asst = build_assistant_from_kb(kb, sev)
        seen_u = set()
        tries = 0
        made = 0
        while made < NEW_PER_CLASS and tries < NEW_PER_CLASS * 6:
            tries += 1
            u = ph.render_user(ph.pick_user_template(rng), kb["name"], sev)
            sysp = ph.pick_system(rng)
            key_uniq = (sysp, u)
            if key_uniq in seen_u:
                continue
            seen_u.add(key_uniq)
            generated.append({"messages": [
                {"role": "system", "content": sysp},
                {"role": "user", "content": u},
                {"role": "assistant", "content": asst},
            ]})
            made += 1
    print(f"[3/5] Generate sampel kelas kritis dari KB: {len(generated)} sampel "
          f"({len(ek.EXTRA_KNOWLEDGE)} kelas)")

    combined = revaried + generated
    print(f"      Gabungan sebelum balancing: {len(combined)}")

    # --- 4) Balancing ---
    print("[4/5] Distribusi SEBELUM balancing:")
    before = ba.analyze_distribution(combined)
    for k, v in before.most_common():
        print(f"      {k:26s} {v}")

    balanced = ba.balance_records(combined, target_per_class=700, max_per_class=1200, seed=SEED)
    print(f"      Total setelah balancing: {len(balanced)}")
    print("      Distribusi SESUDAH balancing:")
    after = ba.analyze_distribution(balanced)
    for k, v in after.most_common():
        print(f"      {k:26s} {v}")

    # --- 5) Tulis output ---
    with open(SRC_OUT, "w", encoding="utf-8") as f:
        for rec in balanced:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"[5/5] Tulis: {SRC_OUT} ({len(balanced)} sampel)")


if __name__ == "__main__":
    main()
