#!/usr/bin/env bash
# Tarik subset SecLists (XSS/SQLi/LFI payloads) buat amunisi playbook + mutasi.
# Ringan: sparse checkout cuma folder Fuzzing/Injection yang dipakai.
set -e
cd /home/ubuntu
if [ ! -d SecLists ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/danielmiessler/SecLists.git
fi
cd SecLists
git sparse-checkout set \
  Fuzzing/XSS \
  Fuzzing/SQLi \
  Fuzzing/LFI \
  Fuzzing/XSS-Fuzzing \
  2>/dev/null || true
echo "=== SecLists subset ==="
du -sh /home/ubuntu/SecLists 2>/dev/null
find /home/ubuntu/SecLists -type f -name "*.txt" | head -30
echo "total txt files:"
find /home/ubuntu/SecLists -type f -name "*.txt" | wc -l
