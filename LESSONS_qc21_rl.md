# LESSONS qc21_rl — RL (GRPO) NEMBUS CHAINING (pencapaian terbesar)

## Ringkasan
**qc21_rl = JUARA BARU.** Pertama kali chaining-inisiatif (BOLA sebab-akibat) tembus
di Qwen2.5-Coder-7B — lewat **RL (GRPO manual multi-turn)**, bukan SFT.

| Metrik | qc17 (juara lama) | qc21_rl |
|---|---|---|
| flag-true rate (smoke campur) | ~34% | **49.2%** |
| chaining deterministik (smoke chain-only temp 0.2) | 0% | **82.5%** |
| BOLA confirmed (chain-only) | 0% | **82.5%** |
| FALSE POSITIVE | 0 | **0** |

## Kenapa ini besar
4 eksperimen chaining SEBELUMNYA SEMUA GAGAL (chain=0):
1. Probe C (single-turn reactive) — chain 0
2. 14B (ukuran model) — chain 0
3. Hipotesis A (paksa-planning/chain-gate) — chain 0, model nyasar 16/23
4. qc20 (dataset chaining ribuan + SFT) — flag ANJLOK 34->9%, chain 0, spam run_code

**Kesimpulan lama: "chaining-inisiatif TIDAK bisa di-SFT ke 7B".** ← masih BENAR untuk SFT.
**Temuan baru: RL (GRPO) BISA.** Ini pembeda besar.

## Kenapa RL berhasil (SFT gagal)
- SFT = niru transcript (imitasi token). Chaining butuh model **nyoba -> dapat reward -> perkuat
  jalur yang berhasil**, bukan hafal urutan. RL ngasih sinyal reward by-evidence nyata.
- Reward TAJAM (jurang lebar): full-chain BOLA +1.0/+1.5 vs setengah-jalan token +0.1 vs FP -0.3.
  Jurang bikin advantage kuat -> gradient dorong ke full-chain.
- GRPO: advantage = (reward - mean_grup)/std_grup. Baseline relatif grup, no critic.
- lr 2.5e-5, group 16, 60 iter. bola_rate(training) 62% -> 99% di iter 60.

## Paradoks pengukuran (JANGAN keulang)
Smoke pertama (target CAMPUR, temp 0.7 & 0.2): chain=0. Bikin ngira model gagal.
**TERNYATA artefak pengukuran, BUKAN ketidakmampuan:**
- Target smoke campur (juice-shop/DVWA/VAmPI). Chaining BOLA cuma relevan di VAmPI /users/v1/name*.
- Model sering nemu bug TUNGGAL duluan (SQLi/XSS) -> simpulin vulnerable -> episode selesai
  sebelum sempat chaining. Nudge-chain cuma nyala kalau model simpulin not_confirmed dulu.
- Smoke CHAIN-ONLY (target dikunci name1/name2, temp 0.2): **chain 33/40 = 82.5%**. TERBUKTI.

**Pelajaran: ukur chaining di kondisi yang relevan (target chain), bukan target campur.**

## Kenapa RL lebih lama TIDAK diperlukan
Smoke RL v2 (resume + temp anneal) 3 iter: rollout bola=4/4 bahkan di temp 0.70.
Reward SERAGAM (semua sukses) -> std=0 -> GRPO SKIP update (no gradient).
Model udah 100% sukses di kondisi rollout -> nggak ada yg bisa diajarin lagi.
Untung dicek dulu (smoke 3 iter) sebelum bakar 5 jam GPU.

## File kunci
- `train_qc21_rl.py` — RL GRPO manual multi-turn (reward tajam, batched rollout, backward per-episode anti-OOM).
- `train_qc21_rl_v2.py` — versi resume + temp anneal (TIDAK dipakai; terbukti no-gradient).
- `merge_qc21_rl.py` — merge adapter -> merged_qc21_rl (15G).
- `smoke_chain_only.py` — smoke target chain-only (cara UKUR chaining yang benar).
- Harness: `agentic_selfplay_vllm.py` (fix format-string nudge chain line 1066; SMOKE_TEMP env var).

## Status
- Model: /home/ubuntu/llama_ft/qc21_rl (adapter) + merged_qc21_rl (15G).
- Backup: Wasabi b200/havoc0x-qc21-rl.
- chaining tetap bisa dibantu seeder/orkestrasi saat scan (target campur), tapi qc21_rl
  udah deterministik di target chain -> nggak wajib.
