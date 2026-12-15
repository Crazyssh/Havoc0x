# LESSONS qc21 Seeder Exploit — Nembus Exploit-Canggih via ORKESTRASI (bukan training)

**Tanggal:** 15 Desember 2026
**Hasil:** **BERHASIL** nembus `custom_exploit_confirmed` yang 3 eksperimen training GAGAL — **tanpa training sama sekali**, lewat seeder orkestrasi saat scan.

---

## Konteks (kenapa arah ini)
- Exploit-canggih (`custom`) = **plafon keras 7B** via training: SFT (qc20), RL-f3, RL-f5 semua custom=0.
- **Temuan kunci:** chaining "juara" f2/f4 jalan BUKAN karena bobot, tapi karena **nudge harness** (orkestrasi). Rollout polos tanpa nudge = 0%, dgn nudge = 100%. Artinya kemampuan model = **ADAPTASI + EKSEKUSI**, bukan NYIPTA dari nol.
- **Arah baru:** terapkan prinsip nudge ke exploit-canggih = **seeder** (skeleton exploit) yang model adaptasi + eksekusi via `run_code`. Main di kekuatan model, bukan lawan plafon.

## Yang dibikin
- Fungsi `_exploit_seeder(target, history)` di `agentic_selfplay_vllm.py` — suntik SKELETON exploit per kelas bug saat kelas kedeteksi & belum ada flag. Dipanggil di `run_episode` (jalur scan) + `rollout_group` f5 (jalur smoke transformers).
- Infra dipakai ulang (TIDAK bikin baru): `_custom_exploit_evidence` (verif artefak nyata), `tool_run_code` (sandbox `-I`), pola nudge chain.

## HASIL SMOKE (juara f2, baseline seeder-OFF vs ON)
```
TAHAP 1 — cmdi (xvwa :8086):
  BASELINE: custom 20% | FP 0
  SEEDER-ON: custom 90% | FP 0   <- NAIK 4.5x, artefak uid=33(www-data) NYATA

TAHAP 2 — IDOR-leak + JWT-forge (VAmPI :5000 / crAPI :8888):
  skeleton KOSONG (kerangka): custom 0%  <- GAGAL (model nebak endpoint salah -> [] kosong)
  skeleton LENGKAP (endpoint pasti): custom 50% | anyflag 100% | FP 0  <- NEMBUS
  artefak: password cleartext dari /users/v1/_debug (leaked_creds) NYATA
```

---

## PELAJARAN UTAMA

### 1. ORKESTRASI (seeder) NEMBUS yang TRAINING GAGAL
- custom: training 0% (3x) -> seeder cmdi 90%, IDOR/JWT 50%. **FP tetap 0** (by-evidence dipertahankan).
- Buktiin: bottleneck bukan "model nggak bisa exploit", tapi "model nggak bisa NYIPTA kerangka dari nol". Kasih kerangka -> model adaptasi + eksekusi jalan.
- **Konsekuensi strategi:** kemampuan canggih di 7B = via ORKESTRASI saat scan, BUKAN nanam ke bobot. Hemat (no GPU-hour), cepat, reversible.

### 2. SEEDER EFEKTIF = SKELETON KONKRET + TARGET PASTI
- cmdi BERHASIL langsung: skeleton lengkap (payload list + parse) + target jelas (param 'target' GET).
- JWT/IDOR skeleton KOSONG (kerangka, model isi endpoint/secret sendiri) = **0%** -> model nebak `/users/v1/user/{i}` salah -> artefak kosong.
- JWT/IDOR skeleton LENGKAP (endpoint `/users/v1/_debug` pasti + secret-list konkret) = **50%** nembus.
- **ATURAN:** makin "dari nol" (kerangka kosong) = makin mepet plafon 7B. Seeder HARUS konkret: endpoint pasti, payload/secret list nyata. Kosongin cuma bagian kecil yang model pasti bisa isi.

### 3. SEEDER JANGAN KE-SKIP SALAH
- Syarat picu `not _history_has_flag` bikin seeder ke-skip kalau preset udah dapat flag (mis. test_idor dapat BOLA -> custom nggak kepicu). Itu OK kalau tujuan cuma "ada bukti" — tapi kalau mau custom spesifik, picu seeder SEBELUM preset cukup, atau di target yang preset-nya emang nggak nyampe.

### 4. BY-EVIDENCE DIPERTAHANKAN (FP 0 di SEMUA smoke)
- Seeder = AMUNISI, bukan jawaban. `_custom_exploit_evidence` tetap nolak print "vulnerable" tanpa artefak. FP 0 konsisten = anti-halusinasi aman walau dikasih skeleton.

---

## KEAMANAN (dipertahankan penuh)
- Seeder = skeleton, eksekusi SEMUA lewat `run_code` -> `sandbox_runner` (ALLOWED_HOSTS localhost/lab legal, no-subprocess, no-network-luar).
- Lab lokal only (VAmPI :5000, xvwa :8086, crAPI :8888). Nggak nyentuh target luar.
- Model TIDAK install apa-apa (library pre-install dari f3). Sandbox tetap terkunci.
- Verdict by-evidence: artefak nyata (uid=/password/JWT), bukan klaim.

## STATUS AKHIR
- **Seeder jadi FITUR SCAN permanen** (cmdi + IDOR-leak + JWT-forge). custom nembus tanpa training.
- Juara model TETAP **qc21_rl_f2** (seeder = orkestrasi harness, bukan model baru).
- File: `agentic_selfplay_vllm.py` (+ `_exploit_seeder`), `smoke_seeder.py`, `smoke_seeder2.py`. Backup `.preseeder.bak` di B200.
- **Tahap lanjut (opsional):** tambah kelas seeder lain yang bisa konkret (SSTI dgn endpoint pasti, open-redirect-chain), integrasi ke `scan.py` produksi.
