# LESSONS qc21_rl_f2 — JUARA BARU (RL fase-2: chaining + bikin-tool-sendiri)

## Ringkasan
**qc21_rl_f2 = JUARA BARU.** RL fase-2 (gabung 3 kemampuan) BERHASIL — menang telak
vs qc21_rl di SEMUA metrik, nol regresi. Dan ini cuma dari **25 iter** (distop dini).

| Metrik | qc17 | qc21_rl | **qc21_rl_f2** |
|---|---|---|---|
| chaining (chain-only temp 0.2) | 0% | 82.5% | **97.5%** |
| flag-true (campur temp 0.7) | ~34% | 49.2% | **58.3%** |
| chain muncul sendiri (campur /120) | 0 | 0 | **13** |
| custom/run_code (bikin tool sendiri) | - | 19 | **32** |
| FALSE POSITIVE | 0 | 0 | **0** |
| KELEWAT / ngarang tool / verdict ngaco | 0 | 0 | **0** |

flag per kelas f2: sqli_dump 20, xss 15, cmd_inject 10, BOLA 9, info_leak 7, auth_bypass 6, idor 1, dll.

## Resep yang berhasil (train_qc21_rl_f2.py)
- RESUME dari qc21_rl (bukan base).
- TARGET LUAS (F2_WEIGHTS: 9 lab, bobot digeser ke chaining/API/run_code-friendly).
- HINT TIPIS (_start_hint_thin: cabut resep langkah 1-2-3, sisakan petunjuk kelas bug +
  dorongan "tulis exploit sendiri kalau tool preset kurang"). -> model nalar jalur sendiri ->
  reward bervariasi -> gradient nyata (std 0.2-0.5, bukan 0 seperti fase-1 name-only).
- REWARD 3-JALAN by-evidence:
    custom_exploit_confirmed (bikin tool sendiri)  +1.8  (tertinggi)
    full-chain BOLA / chain_confirmed              +1.5
    bug tunggal confirmed (jaga skill lama)        +0.6
    setengah jalan token / not_confirmed jujur     +0.1
    FALSE POSITIVE                                 -0.5  (anti-halusinasi)
    ngarang tool / loop                            -0.2
- group 16, lr 1.5e-5 (lebih kecil dr fase-1 2.5e-5 -> fine-tune halus, jaga skill lama).

## PELAJARAN TERBESAR: STOP DINI = LEBIH BAGUS
Direncanakan 200 iter, TAPI model PUNCAK di iter 25, lalu MUNDUR:
- iter 14: custom pertama muncul (reward 1.8, exploit sendiri terverifikasi).
- iter 19: bola/chaining mandiri pertama (reward 1.5, di lab beda=transfer bukan hafalan).
- iter 25: PUNCAK (flag last20=0.50, 2 kemampuan baru nyala, fp blm spike) -> ckpt disave.
- iter 27-29: fp spike 0.5 (sesaat, pulih).
- iter 29-41: REGRESI. flag turun 0.50->0.32, bola/custom MANDEK 1/1 (21 iter nggak nambah).
  BUKTI regresi: iter 39 (Juice login) yg iter 19 dulu dapet BOLA -> sekarang bola=0 std=0
  (chaining HILANG, model main aman). Model "mundur ke zona aman" krn over-penalti FP bikin ciut.

**Kesimpulan: reward 3-jalan + hint tipis belajar CEPAT di awal (puncak iter 25), lalu
over-penalti FP bikin model pasif. Kurang iter justru lebih bagus. STOP saat puncak.**
-> Lain kali: iter sedikit (25-50), pantau ketat, ambil ckpt puncak, jangan kejar 200.

## Proses
- Smoke chain-only (target VAmPI name1/name2, temp 0.2) = cara UKUR chaining yang benar
  (bukan target campur -> bisa 0 palsu). f2: 39/40 = 97.5%, chain step 2->3 (lebih efisien dr qc21_rl step 3->4).
- Pengawasan ketat (monitor + ambang stop fp>0.45 lalu revisi fp>=0.6/flag<0.30) KEBUKTI WORTH:
  tanpa itu bakal lanjut 200 iter -> model lebih lemah.

## File
- `train_qc21_rl_f2.py` — RL fase-2 (hint tipis + reward 3-jalan + early-guard).
- `merge_qc21_rl_f2.py` — merge ckpt 25 -> merged_qc21_rl_f2 (15G).
- `smoke_chain_only.py` — smoke chaining (cara ukur benar).
- `backup_qc21_rl_f2.sh` — backup Wasabi.
- Harness run_code + _custom_exploit_evidence (anti-halusinasi, verifikasi artefak nyata) +
  sandbox_runner.py (network whitelist, blok subprocess/exec) = infra "bikin tool sendiri" aman.

## Status
- Model: /home/ubuntu/llama_ft/qc21_rl_f2 (adapter ckpt 25) + merged_qc21_rl_f2 (15G).
- Backup: Wasabi b200/havoc0x-qc21-rl-f2.
- qc21_rl lama tetap aman di Wasabi b200/havoc0x-qc21-rl (fallback).
