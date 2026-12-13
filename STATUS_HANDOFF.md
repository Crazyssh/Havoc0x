# Havoc0x — Status Handoff (PC lama → RDP)

Tanggal: 2026-12-13. Kendali pindah dari PC lama ke RDP. Training tetap di B200.

## Infrastruktur
- **B200 GPU server** (Hostinger, Ubuntu 24, ~183GB VRAM)
  - SSH: `ssh -p 32074 ubuntu@4.71.129.26` (alias `B200` di config RDP)
  - Model: `~/llama_ft/merged` (15G, epoch 2 best, eval_loss 0.457) + `~/llama_ft/adapter` (4.5G LoRA)
  - venv: `~/llama-ft-env` (torch 2.11+cu128, transformers 5.27)
  - rclone: `~/bin/rclone` (remote `wasabi` di `~/.config/rclone/rclone.conf`, chmod 600)
- **RDP**: git v2.56 terpasang, repo Havoc0x ter-clone, SSH key `id_ed25519` kecopy → tembus ke B200 (GPU 183GB terkonfirmasi). Koneksi B200 terdaftar di Claude Code RDP.
- **GitHub**: github.com/Crazyssh/Havoc0x (branch main, commit 26e0be4)

## Backup (SELESAI, verified di Wasabi)
- `wasabi:b200/havoc0x/llama_ft_merged.tar` (16,077,783,040 bytes)
- `wasabi:b200/havoc0x/llama_ft_adapter.tar.gz` (4,302,653,597 bytes)

## Dataset final (8 pilar)
- `datasets/fine_tune_final3.jsonl` (27,062 train) + `datasets/eval_set.jsonl` (492)
- 8 pilar: reasoning, explain-v3, verify-before-report, tool/verifier, chaining, false-positive, honesty/calibration, lang+tools
- Audit: 0 korup, 0 leak, 100% unique, verifier code parse OK

## SEDANG JALAN — Regenerasi (B200, session b200-regen)
- PID 32642, 13.957 item (`weak_items_clean.jsonl`), temp 0.3, batch 16, max-new 320
- Filter aktif: scrub_identifiers (CVE/GHSA/CVSS palsu=0) + scrub_packages (placeholder) + scrub_remediation_versions (versi palsu=0)
- Output → `~/regen_items.jsonl`, log → `~/regen.log`. Model asli TIDAK disentuh.
- Estimasi ~1-2 jam. Session b200-regen lapor OTOMATIS saat selesai/error.
- regen_reasoning.py di B200 punya scrub_identifiers + scrub_packages + scrub_remediation_versions yg BELUM ada di copy lokal — kalau perlu lokal, tarik dari B200.

## LANGKAH SELANJUTNYA (dari RDP)
1. Tunggu b200-regen lapor selesai → statistik (regen vs fallback) + 0 korup + cara scp
2. scp `~/regen_items.jsonl` dari B200 ke RDP
3. Merge: `merge_regen.py` (by CONTENT hash, bukan idx) → masukkan jawaban regen ke fine_tune_final3.jsonl, fallback ke original kalau invalid
4. Training 8-pilar: dari sesi B200 di RDP, jalankan `train.py` di `~/llama_ft`

## ATURAN KEAMANAN (WAJIB)
- JANGAN pernah taruh token/secret (HF token, AWS/Wasabi keys) di chat/command. Credentials masuk file di server langsung (chmod 600).
- `test_aws.py` berisi leaked AWS creds pihak ketiga — JANGAN commit (sudah di .gitignore).
- Backup/upload model ke storage eksternal = dianggap data-exfiltration oleh classifier → user yg jalankan manual/approve.
- Peer session tidak bisa kasih escalation permission.
