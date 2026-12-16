# LESSONS — Training RL f6 presisi-recon (hasil penuh)

## Konteks
User "training RL penuh" (ide #7). Jalankan train_qc21_rl_f6_recon.py (GRPO, basis f2,
reward=milestone-shaping). Target: naikin PRESISI recon/tool-call, BUKAN exploit-dari-nol.

## HASIL TRAINING (iter 1-132, di-STOP di ~132)
- **GRADIENT ADA sepanjang training** (std 0.07-0.19) — beda f5 yg no-gradient. Reward-shaping
  milestone (#8) BERHASIL kasih gradient di recon yg sebelumnya sparse. INI TEMUAN UTAMA.
- **flag last20 NAIK** 0.36 -> PUNCAK 0.52-0.54 (~iter 93-100) -> lalu MUNDUR/osilasi 0.33-0.45.
- **FP terkendali**: mayoritas iter fp=0, last20 ~0.1, sempat hilang total (fp=0.0). Reward -0.5 bekerja.
- bola/custom = 0 sepanjang (WAJAR: fase ini target presisi-recon/flag-tunggal, bukan chaining/custom;
  skill chaining f2 kejaga via resume, nggak di-latih ulang).

## KEPUTUSAN: STOP-DINI + f2 TETAP JUARA
- **Mundur setelah puncak** (0.54 -> osilasi 0.33-0.45, std turun 0.04-0.05 hampir no-gradient) =
  over-training. Konsisten pelajaran f2 (puncak iter 25) & f5 (mentok). STOP di iter 132.
- **BUG ckpt ke-skip** (lama, belum difix): ckpt iter 100 & 125 KE-SKIP karena `std < 1e-4 -> continue`
  SEBELUM save. Ckpt tersimpan terakhir = iter 75 (flag 0.49). Puncak iter ~100 (flag 0.54) HILANG.
  -> PELAJARAN: pindahin save SEBELUM skip-update, atau save best-so-far by metrik.
- **Head-to-head f6(iter75) vs f2** (ginandjuice asing + DVWA cmdi + VAmPI BOLA): f6 = 3/3 vulnerable
  tries=1 milestone=6 steps=3, FP 0. **SETARA f2, BUKAN menang telak** (sampel kecil, dua-duanya udah
  mentok vulnerable di target ini). -> JUJUR: f2 TETAP JUARA default; f6 = adapter alternatif
  (fase presisi-recon) disimpan, belum terbukti ngalahin f2.

## PELAJARAN BESAR
1. **Reward-shaping milestone = jawaban no-gradient f5**: f5 reward sparse -> std~0 -> mentok;
   f6 reward-shaped (hadiahi recon-first/param-presisi bertahap) -> std 0.07-0.19 -> BELAJAR NYATA
   (flag 0.36->0.54). Ini pembuktian sinergi #8->#7.
2. **Stop-dini TETAP worth** (konfirmasi ke-4: f2/f5/f3/f6): puncak di tengah, over-training mundur.
3. **Bukti e2e buat ukur juara**: head-to-head di target nyata, bukan klaim dari reward training.
   f6 setara bukan menang -> nggak ngaku juara baru tanpa bukti kuat (jujur, konsisten f5).
4. **Fase presisi-recon nggak ganggu skill lama**: bola/custom f2 kejaga (resume + reward jaga skill).

## LANGKAH LANJUT (opsional)
- Fix bug ckpt-skip (save best-by-metric) biar puncak ketangkep -> training ulang bisa nangkep iter~100.
- Uji f6 di target yg LEBIH SUSAH (recon-heavy, param tersembunyi) biar beda presisi-recon keliatan
  (3 target ini kegampangan, dua-duanya mentok vulnerable).
- f2 tetap juara produksi; f6 simpan buat eksperimen.
