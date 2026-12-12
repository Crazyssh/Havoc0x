"""Modul balancing buat nyeimbangin dataset fine-tune yang timpang.

Isinya fungsi-fungsi murni pakai stdlib doang (json, collections, random, re).
Jangan import modul lain di folder ini biar nggak nyangkut ke kerjaan subagent lain.
"""

import json
import random
import re
from collections import Counter

# Daftar kanonik label kelas vuln. Urutan penting: yang lebih spesifik
# ditaruh lebih awal biar kepilih duluan pas classify.
CANONICAL_LABELS = [
    'xss', 'sqli', 'csrf_missing', 'idor', 'info_leak', 'misconfig',
    'auth_bypass', 'ssrf', 'open_redirect', 'session_fixation',
    'clickjacking', 'cors_misconfig', 'rate_limit_missing',
    'sensitive_data_exposure', 'host_header_spoof', 'mass_assignment',
    'command_injection', 'ssti', 'xxe', 'insecure_deserialization',
    'path_traversal', 'hardcoded_credentials', 'unauthenticated_access',
    'other',
]

# Mapping keyword -> label. List of tuple biar urutannya kejaga.
# Taruh frasa yang paling spesifik duluan, karena kita pilih match paling awal.
# Tiap entri: (list keyword/frasa yang dicari, label).
KEYWORD_MAP = [
    (['insecure direct object', 'idor'], 'idor'),
    (['cross-site scripting', 'cross site scripting', ' xss', 'xss '], 'xss'),
    (['sql injection', 'sqli', 'sql inject'], 'sqli'),
    (['template injection', 'ssti', 'server-side template', 'server side template'], 'ssti'),
    (['os command', 'command inject', 'command injection', 'rce via command', 'shell injection'], 'command_injection'),
    (['xml external entity', 'xxe', 'xml external'], 'xxe'),
    (['deserial', 'insecure deserialization', 'unsafe deserial', 'pickle'], 'insecure_deserialization'),
    (['path traversal', 'directory traversal', 'lfi', 'local file inclusion'], 'path_traversal'),
    (['server-side request', 'server side request', 'ssrf'], 'ssrf'),
    (['open redirect', 'unvalidated redirect'], 'open_redirect'),
    (['clickjack', 'ui redress'], 'clickjacking'),
    (['cors misconfig', 'cors', 'cross-origin resource sharing'], 'cors_misconfig'),
    (['csrf', 'cross-site request forgery', 'cross site request forgery'], 'csrf_missing'),
    (['session fixation'], 'session_fixation'),
    (['rate limit', 'rate-limit', 'brute force', 'brute-force'], 'rate_limit_missing'),
    (['host header'], 'host_header_spoof'),
    (['mass assignment', 'mass-assignment', 'auto binding'], 'mass_assignment'),
    (['hardcoded credential', 'hardcoded password', 'hardcoded secret', 'hard-coded credential'], 'hardcoded_credentials'),
    (['unauthenticated access', 'missing authentication', 'no authentication', 'unauthenticated endpoint'], 'unauthenticated_access'),
    (['authentication bypass', 'auth bypass', 'authn bypass', 'bypass authentication', 'bypass login'], 'auth_bypass'),
    (['sensitive data exposure', 'sensitive data', 'pii exposure', 'data exposure'], 'sensitive_data_exposure'),
    (['information leak', 'info leak', 'information disclosure', 'info disclosure', 'stack trace leak', 'verbose error'], 'info_leak'),
    (['misconfiguration', 'misconfig', 'security misconfig', 'default credential'], 'misconfig'),
]


def _record_text(record):
    """Ambil gabungan teks dari user + assistant message (lowercase).

    Record formatnya {"messages":[{"role":...,"content":...}, ...]}.
    Kita cuma peduli role user & assistant. Defensive: kalau format aneh, balikin ''.
    """
    parts = []
    messages = record.get('messages') if isinstance(record, dict) else None
    if not isinstance(messages, list):
        return ''
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = msg.get('role')
        if role in ('user', 'assistant'):
            content = msg.get('content', '')
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, list):
                # Kadang content bisa berupa list of blocks; ambil teksnya aja.
                for block in content:
                    if isinstance(block, dict) and isinstance(block.get('text'), str):
                        parts.append(block['text'])
    return ' '.join(parts).lower()


def classify_record(record):
    """Tebak kelas vuln dari isi user+assistant message.

    Caranya: cari posisi kemunculan paling awal dari tiap keyword di teks.
    Label yang keywordnya muncul paling awal yang menang (paling "relevan"
    sama inti pertanyaan). Kalau nggak ada yang match, fallback 'other'.
    """
    text = _record_text(record)
    if not text:
        return 'other'

    best_label = None
    best_pos = None

    for keywords, label in KEYWORD_MAP:
        for kw in keywords:
            pos = text.find(kw)
            if pos == -1:
                continue
            # Cari match paling awal; kalau seri, yang lebih dulu di KEYWORD_MAP
            # (lebih spesifik) yang dipertahankan.
            if best_pos is None or pos < best_pos:
                best_pos = pos
                best_label = label

    return best_label if best_label is not None else 'other'


def analyze_distribution(records):
    """Balikin Counter {label: jumlah} dari list record."""
    return Counter(classify_record(r) for r in records)


def balance_records(records, target_per_class=800, max_per_class=1200, seed=42):
    """Balikin list record yang lebih seimbang antar kelas.

    Aturan main:
      - Kelas > max_per_class  -> downsample acak ke max_per_class.
      - Kelas < target_per_class -> oversample (duplikat acak) sampai target,
        tapi cuma kalau kelas itu punya minimal 1 record. Kalau 0 ya skip.
      - Kelas di antara target & max -> biarin apa adanya.
    Urutan akhir diacak. Nggak mutasi list input.
    """
    rng = random.Random(seed)

    # Kelompokkan record per kelas tanpa nyentuh list aslinya.
    buckets = {}
    for rec in records:
        label = classify_record(rec)
        buckets.setdefault(label, []).append(rec)

    result = []
    for label, items in buckets.items():
        count = len(items)
        if count == 0:
            continue  # nggak mungkin kejadian sih, tapi aman-aman aja.

        if count > max_per_class:
            # Downsample: ambil sampel acak sebanyak max_per_class.
            chosen = rng.sample(items, max_per_class)
            result.extend(chosen)
        elif count < target_per_class:
            # Oversample: mulai dari semua yang ada, lalu tambahin duplikat acak.
            chosen = list(items)
            while len(chosen) < target_per_class:
                chosen.append(rng.choice(items))
            result.extend(chosen)
        else:
            # Pas di tengah: biarin.
            result.extend(items)

    # Acak urutan final biar kelas nggak ngumpul-ngumpul.
    rng.shuffle(result)
    return result


def _load_jsonl(path):
    """Baca file jsonl jadi list record. Baris kosong/rusak dilewati."""
    records = []
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                # Lewati baris yang nggak valid JSON, jangan bikin crash.
                continue
    return records


def _print_distribution(title, dist):
    """Cetak distribusi rapi, urut dari yang terbanyak."""
    print(title)
    for label, count in sorted(dist.items(), key=lambda kv: (-kv[1], kv[0])):
        print("  {:<28} {}".format(label, count))
    print("  {:<28} {}".format('TOTAL', sum(dist.values())))


def main():
    """Baca dataset fine-tune, cetak distribusi sebelum & sesudah balancing.

    Cuma mencetak — nggak nulis/nyimpen file apa pun.
    """
    import os

    path = os.path.join('datasets', 'fine_tune_data.jsonl')
    if not os.path.exists(path):
        print("File '{}' nggak ketemu. Lewati aja, nggak ada yang di-balance.".format(path))
        return

    records = _load_jsonl(path)
    print("Kebaca {} record dari {}\n".format(len(records), path))

    before = analyze_distribution(records)
    _print_distribution("=== Distribusi SEBELUM ===", before)

    balanced = balance_records(records)

    after = analyze_distribution(balanced)
    print()
    _print_distribution("=== Distribusi SESUDAH ===", after)
    print("\nTotal record sesudah balancing: {}".format(len(balanced)))


if __name__ == '__main__':
    main()
