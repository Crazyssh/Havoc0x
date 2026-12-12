import os
import json
import re

WORDLISTS_DIR = "wordlists"
OUTPUT_DIR = "datasets"

def read_wordlist(path, max_lines=5000):
    """Read a wordlist file safely."""
    lines = []
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            for i, line in enumerate(f):
                if i >= max_lines:
                    break
                line = line.strip()
                if line and not line.startswith('#'):
                    lines.append(line)
    except:
        pass
    return lines

def categorize_payload(line):
    """Categorize a payload by type."""
    line_lower = line.lower()
    
    if any(k in line_lower for k in ['<script', 'onerror', 'onload', 'alert(', 'javascript:', 'onclick']):
        return 'xss'
    if any(k in line_lower for k in ["' or", "' and", "union select", "sleep(", "benchmark(", "drop table", "--"]):
        return 'sqli'
    if any(k in line_lower for k in ['{{', '${', '<%', '#{', '7*7']):
        return 'ssti'
    if any(k in line_lower for k in ['../', '..\\', 'etc/passwd', 'windows\\system']):
        return 'path_traversal'
    if any(k in line_lower for k in ['169.254', '127.0.0.1', 'localhost', 'file://']):
        return 'ssrf'
    if any(k in line_lower for k in ['admin', 'login', 'panel', 'dashboard']):
        return 'admin_paths'
    if any(k in line_lower for k in ['.env', '.git', 'config', 'backup', 'dump']):
        return 'sensitive_files'
    if any(k in line_lower for k in ['whoami', 'ls ', 'cat ', 'cmd', 'exec', 'system(']):
        return 'command_injection'
    if any(k in line_lower for k in ['<!entity', 'xxe', 'system(', 'file:///']):
        return 'xxe'
    if any(k in line_lower for k in ['__proto__', 'constructor', 'prototype']):
        return 'prototype_pollution'
    return 'other'

print("=" * 60)
print("  INTEGRATING WORDLISTS INTO AI")
print("=" * 60)

# Key wordlist files to process
key_files = {
    # XSS payloads
    'xss': [
        'fuzzdb/xss/decimals.txt',
        'fuzzdb/xss/inside-tag.txt',
        'fuzzdb/xss/null-chars.txt',
        'fuzzdb/xss/utf-8-encoding.txt',
        'fuzzdb/xss/double-encoding.txt',
    ],
    # SQL injection
    'sqli': [
        'sqlmap/xml/payloads.xml',
        'intruder/grep_injectx.txt',
    ],
    # Command injection
    'cmd': [
        'fuzzdb/attack/os-cmd-execution/command-execution-unix.txt',
        'fuzzdb/attack/os-cmd-execution/command-execution-windows.txt',
    ],
    # Path traversal
    'path': [
        'fuzzdb/attack/path-traversal/traversals-8-deep-exotic-encoding.txt',
        'fuzzdb/attack/path-traversal/traversals-8-deep.txt',
    ],
    # Directory discovery
    'dirs': [
        'dirbuster/directory-list-2.3-small.txt',
        'dirbuster/directory-list-lowercase-2.3-small.txt',
        'dirbuster/dirbuster-dirs.txt',
    ],
    # Admin paths
    'admin': [
        'dirbuster/apache-user-enum-1.0.txt',
        'intruder/auth_bypass.txt',
    ],
    # Fuzzing
    'fuzz': [
        'fuzzdb/attack/basic_fuzz.txt',
        'fuzzdb/attack/full_fuzz.txt',
        'wfuzz/Injections/SQL.txt',
        'wfuzz/Injections/XSS.txt',
        'wfuzz/Injections/Traversal.txt',
    ],
    # Sensitive files
    'sensitive': [
        'fuzzdb/discovery/predictable-filepaths/sensitive-files-osx.txt',
        'fuzzdb/discovery/predictable-filepaths/sensitive-files-unix.txt',
        'fuzzdb/discovery/predictable-filepaths/sensitive-files-windows.txt',
    ],
}

all_payloads = {
    'xss': [],
    'sqli': [],
    'ssti': [],
    'path_traversal': [],
    'ssrf': [],
    'admin_paths': [],
    'sensitive_files': [],
    'command_injection': [],
    'xxe': [],
    'prototype_pollution': [],
    'other': [],
}

total_processed = 0

for category, file_list in key_files.items():
    for rel_path in file_list:
        full_path = os.path.join(WORDLISTS_DIR, rel_path)
        if os.path.exists(full_path):
            lines = read_wordlist(full_path, max_lines=2000)
            for line in lines:
                cat = categorize_payload(line)
                if cat != 'other':
                    all_payloads[cat].append({
                        'payload': line,
                        'source': rel_path,
                        'category': category,
                    })
                    total_processed += 1
            print(f"  [{len(lines):5d}] {rel_path}")
        else:
            print(f"  [MISS] {rel_path}")

# Also process SecLists if available
seclists_dir = os.path.join(WORDLISTS_DIR, "SecLists")
if os.path.exists(seclists_dir):
    # Discovery
    discovery_dir = os.path.join(seclists_dir, "Discovery")
    if os.path.exists(discovery_dir):
        for root, dirs, files in os.walk(discovery_dir):
            for f in files:
                if f.endswith('.txt') and any(k in f.lower() for k in ['common', 'top', 'big']):
                    path = os.path.join(root, f)
                    lines = read_wordlist(path, max_lines=1000)
                    for line in lines:
                        if '/' in line or '.' in line:
                            all_payloads['admin_paths'].append({
                                'payload': line,
                                'source': os.path.relpath(path, WORDLISTS_DIR),
                                'category': 'discovery',
                            })
                            total_processed += 1
    
    # Fuzzing
    fuzzing_dir = os.path.join(seclists_dir, "Fuzzing")
    if os.path.exists(fuzzing_dir):
        for root, dirs, files in os.walk(fuzzing_dir):
            for f in files:
                if f.endswith('.txt') and any(k in f.lower() for k in ['xss', 'sqli', 'special']):
                    path = os.path.join(root, f)
                    lines = read_wordlist(path, max_lines=500)
                    for line in lines:
                        cat = categorize_payload(line)
                        if cat != 'other':
                            all_payloads[cat].append({
                                'payload': line,
                                'source': os.path.relpath(path, WORDLISTS_DIR),
                                'category': 'fuzzing',
                            })
                            total_processed += 1

# Deduplicate within each category
for cat in all_payloads:
    seen = set()
    unique = []
    for item in all_payloads[cat]:
        key = item['payload'][:50]
        if key not in seen:
            seen.add(key)
            unique.append(item)
    all_payloads[cat] = unique

# Save categorized payloads
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Save as JSON
output = {
    'total': sum(len(v) for v in all_payloads.values()),
    'by_category': {k: len(v) for k, v in all_payloads.items()},
    'payloads': all_payloads,
}

output_path = os.path.join(OUTPUT_DIR, 'wordlist_payloads.json')
with open(output_path, 'w', encoding='utf-8') as f:
    json.dump(output, f, indent=2, ensure_ascii=False)

print(f"\n{'='*60}")
print(f"  INTEGRATION COMPLETE")
print(f"{'='*60}")
print(f"  Total payloads: {sum(len(v) for v in all_payloads.values()):,}")
print(f"  Saved to: {output_path}")
print(f"\n  By category:")
for cat, items in sorted(all_payloads.items(), key=lambda x: -len(x[1])):
    if items:
        print(f"    {cat:25s}: {len(items):6d}")
