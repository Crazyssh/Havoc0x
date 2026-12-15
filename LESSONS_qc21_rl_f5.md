# LESSONS qc21_rl_f5 — RL Fase-5 (700 iter, curriculum, r=64) = SETARA f2, custom TETAP 0

**Tanggal:** 15 Desember 2026
**Hasil singkat:** f5 **BUKAN juara baru**. 700 iter + curriculum 3 fase + LoRA r=64 cuma **menyamai** f2/f4 (chaining 100%, flag 100%, FP 0), **tanpa** kemampuan baru (custom/exploit-canggih TETAP 0). **f2 TETAP JUARA.**

---

## Setting f5 (yang dijalankan)
- **Base:** `merged_qc21_rl_f4_i10` (f4-iter10 ter-merge) + **LoRA r=64 FRESH** (naik dari r=32).
  - Alasan: f4 pakai r=32, nggak bisa resume adapter r=32 -> r=64 (dimensi beda). Base merged = pijakan f4 utuh.
- **700 iter**, ckpt tiap 25, smoke tiap 100, **TANPA early-stop** (permintaan user: jalan sampai selesai walau FP naik).
- **Curriculum 3 fase:** P1 (1-210) fondasi, P2 (211-490) chaining+mutasi, P3 (491-700) exploit canggih.
  - Reward fungsi iter: chaining 1.0-1.2 (anti-lupa, konstan), bug-tunggal 0.6->0.4, custom-multi 1.5, FP -0.4.
- **Guard kualitas:** std~0 (iter kosong) -> pindah target zona-belajar (bukan stop).

## Hasil smoke banding (final700 vs iter225 vs iter75, target campur, temp 0.3)
```
[final700] CHAIN 16/16 | flag 32/32 | custom 0 | FP 0
[iter225 ] CHAIN 16/16 | flag 32/32 | custom 0 | FP 0
[iter75  ] CHAIN 16/16 | flag 32/32 | custom 0 | FP 0
```
**IDENTIK.** Chaining + bug-tunggal udah mentok 100% sejak iter 75. **custom (exploit-canggih) = 0 di SEMUA ckpt.**

---

## PELAJARAN UTAMA

### 1. EXPLOIT-CANGGIH (custom) = PLAFON KERAS 7B — dikonfirmasi 3 METODE
- **SFT** (qc20 dataset chaining ribuan): gagal, chain 0.
- **RL fase-3** (maksa-exploit, reward custom +2.0): gagal, custom 0, malah rusak.
- **RL fase-5** (700 iter, curriculum, r=64, reward custom-multi 1.5): **gagal, custom TETAP 0.**
- **Kesimpulan:** exploit-canggih-dari-nol MEPET/LEWAT batas kemampuan bobot Qwen2.5-Coder-7B.
  STOP ngejar ini di 7B via training. Butuh model lebih gede, ATAU orkestrasi (seeder exploit saat scan, bukan bobot).

### 2. r=64 vs r=32 NGGAK bikin beda di kemampuan ini
- Naikin kapasitas LoRA (r=32 -> r=64) **nggak** nambah skill baru. Plafon-nya bukan kapasitas adapter, tapi bobot base 7B.

### 3. ITER BANYAK (700) ≠ LEBIH HEBAT kalau skill udah mentok
- Chaining+flag udah 100% sejak iter 75. 625 iter sisanya **nggak nambah apa-apa** (nggak bisa >100%, custom tetap 0).
- Konsisten pelajaran f2: **model 7B puncak dini, sisanya buang waktu** (atau mundur). Di f5 nggak mundur (karena anti-lupa + guard), tapi juga nggak maju.
- **Praktik:** kalau metrik target udah mentok (100%) beberapa iter berturut, lanjut cuma buang GPU-hour. Stop-dini tetap valid.

### 4. TEMUAN BESAR CARA UKUR: nudge harness = pembeda chaining, BUKAN model
- **Chaining f2/f4 "juara" itu diukur PAKAI nudge harness** (`run_episode` nyuntik petunjuk register->login->PUT tiap step).
- **Rollout RL polos (tanpa nudge) = 0% chaining** — model nembak SQLi asal lalu nyerah. (Dibuktikan: f2 adapter via rollout polos = 0/24; via rollout+nudge = 24/24 100%.)
- **Artinya:** kemampuan chaining MANDIRI (tanpa bisikan) model 7B sebetulnya RENDAH. Angka "97.5%" itu dibantu nudge.
- **Konsekuensi training:** RL rollout HARUS pakai nudge yang sama dengan cara ukur, biar ada episode sukses -> std>0 -> gradient. Tanpa nudge, semua reward 0 = no gradient = training mati.
- Ini BUKAN kecurangan: nudge = orkestrasi harness yang dipakai SAAT SCAN juga. Jadi konsisten train==deploy.

### 5. GUARD KUALITAS: std~0 bisa dari DUA arah
- Guard-ku cuma nangkep std~0 saat **semua GAGAL** (reward 0). Tapi std~0 juga muncul saat **semua MENANG** (reward 1.0, chaining 16/16).
- Target name1/name2 + nudge jadi **kegampangan** (selalu 16/16) -> iter kosong "versi menang" -> no gradient.
- **Perbaikan buat lain kali:** guard harus turunin bobot target yang udah 100% (menang seragam), bukan cuma pindah dari yang 0% (gagal seragam).

---

## BUG TEKNIS (non-fatal)
- **ckpt tiap 25 ke-SKIP** kalau iter kelipatan-25 kebetulan std~0 (cabang `continue` jalan sebelum baris save).
  - Akibat: dari 28 ckpt yang diharapkan, cuma kesimpan iter 50/75/225 + final 700.
  - Non-fatal (save final aman + hasil semua ckpt identik), tapi **fix lain kali:** taruh save SEBELUM cek std~0, atau cek `it % save_every` di awal loop.
- **vLLM rusak** (`ModuleNotFoundError: flashinfer`, versi 0.35 maksa flashinfer; flash_attn/xformers juga nggak ada).
  - **TIDAK ganggu RL** (rollout pakai transformers generate langsung, bukan vLLM).
  - Smoke/eval harus pakai transformers langsung, BUKAN smoke_chain_only.py (yang butuh vLLM).
- **Backup Wasabi gagal CreateBucket** (region LA nolak CreateBucket tanpa location constraint, kena file >256MB multi-thread).
  - **FIX:** `--s3-no-check-bucket --multi-thread-streams 0`. Verify SEBELUM hapus tar lokal.

---

## KEAMANAN (dipertahankan)
- Semua rollout/smoke HANYA ke lab lokal (localhost:5000/8080/8888/8086/8085/3000). Nggak ada target luar.
- Sandbox tetap terkunci (no-network-luar, no-subprocess). Library pre-install aman (hasil f3).

## STATUS AKHIR
- **JUARA: qc21_rl_f2** (TETAP). f5 setara, nggak gantikan.
- f5-iter75 di-backup ke `wasabi:b200/havoc0x-qc21-rl-f5/` (jaga-jaga, r=64 kalau butuh).
- Model B200: `qc21_rl_f5` (final700), `qc21_rl_f5_iter50/75/225`, `merged_qc21_rl_f4_i10`.
