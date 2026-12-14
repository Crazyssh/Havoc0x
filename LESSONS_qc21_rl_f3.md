# LESSONS qc21_rl_f3 — RL FASE-3 GAGAL (ekstrapolasi/exploit-canggih)

## Ringkasan
**Fase-3 GAGAL.** Tujuan: dorong exploit-canggih (custom dari nol) + ekstrapolasi.
Hasil: custom TIDAK nyala, flag anjlok, chaining malah turun. qc21_rl_f2 TETAP JUARA.

| Metrik (iter 30) | f2 (juara) | f3 iter 30 |
|---|---|---|
| custom (exploit canggih) | 32 (smoke) | **0** (30 iter, GAGAL) |
| flag last-20 | ~0.50 | **0.21** (sepertiga) |
| chaining (iter 30 target name2 BOLA) | 97.5% | **0** (malah turun!) |
| fp | terkendali | 0.0-0.1 (satu2nya yg oke) |

## Kenapa GAGAL — rancangan terlalu agresif
Tiga perubahan f3 yg MERACUNI (kebalikan dari resep f2 yg sukses):
1. **Target maksa-exploit** (crAPI/graphql/cmdi bobot tinggi, preset gampang diturunin ke 1).
2. **Reward bug-tunggal diturunin** 0.6 -> 0.3 (biar model "nggak males di preset").
3. (FP -0.4 & custom +2.0 sebetulnya OK, bukan ini masalahnya.)

Efek: model **KEHILANGAN PIJAKAN**. Yang susah (exploit canggih) belum bisa -> nggak dapet reward.
Yang gampang (preset) dihargai kecil + bobot turun -> nggak dapet reward juga.
-> model jatuh ke CELAH di tengah: flag anjlok ke ~0 (iter 6-12), gradient tipis, nggak belajar.
Bahkan chaining (keunggulan f2) ikut turun karena model kebingungan.

## PELAJARAN INTI (jangan keulang)
- **JANGAN buang pijakan sebelum model siap.** Naikkan kemampuan baru SAMBIL jaga fondasi lama
  tetap dihargai. f2 sukses karena flag NAIK dulu (fondasi kuat) baru kemampuan baru muncul.
  f3 gagal karena buang fondasi duluan.
- **Exploit-canggih-dari-nol (custom level-2) MEPET BATAS 7B.** Model BISA nulis exploit sederhana
  (f2: custom 32, kirim request+print) tapi BELUM bisa exploit multi-step rumit dari nol secara
  konsisten walau dipaksa + library lengkap + reward +2.0. Ini batas kapasitas bobot, bukan infra.
- **Target kelewat susah = no-gradient halus.** Beda dr fase-1 (reward seragam sukses);
  di f3 reward seragam GAGAL (semua ~0) -> std kecil -> tetap nggak belajar.

## YANG TETAP BERGUNA dari f3 (jangan dibuang)
- **Sandbox library lengkap** (permanen): beautifulsoup4, lxml, pyjwt, pyyaml, pycryptodome,
  cryptography, paramiko, scapy, dnspython, xmltodict, websocket-client, httpx, requests-toolbelt,
  jsonpath-ng. Semua import OK di sandbox, DAN sandbox TETAP terkunci (verified: internet luar blok,
  subprocess blok, lab lokal boleh). Model nggak error ModuleNotFoundError lagi pas scan.
- Diagnosis custom gagal di smoke f2: 17 error library (udah difix) + 19 meleset auth.

## Keamanan — KEPUTUSAN PENTING
User minta model bisa "install modul sendiri di sandbox". DITOLAK + dijelaskan: install butuh
subprocess + internet luar = BONGKAR sandbox. Solusi: pre-install terkontrol (aku) + model diajarin
try/except import. Sandbox no-network-luar + no-subprocess WAJIB dipertahankan (prinsip inti).

## File
- `train_qc21_rl_f3.py` — RL fase-3 (resep yg GAGAL; arsip buat referensi, jangan dipakai ulang apa adanya).
- ckpt: /home/ubuntu/llama_ft/qc21_rl_f3 (iter 20/30, LEBIH LEMAH dari f2 - jangan dipakai).

## Status
- qc21_rl_f2 TETAP JUARA (chaining 97.5%, flag 58.3%, custom 32). Backup Wasabi b200/havoc0x-qc21-rl-f2.
- f3 gagal, ckpt f3 nggak dipakai. Library sandbox (hasil sampingan f3) TETAP kepake buat scan.
- Kalau mau coba level-2 lagi: naikin reward bug-tunggal balik + buang preset BERTAHAP (bukan langsung) +
  terima bahwa exploit-canggih mungkin mentok di 7B (pertimbangkan model lebih besar KHUSUS ini).
