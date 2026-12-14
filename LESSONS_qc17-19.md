# Pelajaran Putaran 17-19 — CHAINING INISIATIF: Batas Keras Model 7B

## Ringkasan
3 putaran (17, 18, 19) nyoba bikin model **inisiatif chaining** (serangan bertahap register→login→BOLA) di self-play BEBAS. **SEMUA gagal naikin chain_confirmed dari 0.** Kesimpulan: chaining-inisiatif = batas kapasitas model 7B di setup ini. **qc17 = JUARA FINAL.**

## Konteks: apa itu chaining
Chaining = gabung beberapa langkah jadi 1 serangan, pakai output langkah-N sebagai input langkah-(N+1). Contoh BOLA (Broken Object Level Authorization) di VAmPI:
1. register akun attacker → 2. login → dapat JWT token → 3. PUT /users/v1/name1/password pakai token itu → ganti password user LAIN (204 = broken_object_auth_confirmed).
Bug paling berharga di API nyata (akses data user lain). Single-shot (XSS/SQLi) = 1 tembakan; chaining = multi-step stateful.

## qc17 (JUARA FINAL) — smoke 120 ep
flag-true 34.2%, FP 0, loop 5% (terendah!), verdict ngaco 0, ngarang tool 0, single-shot kuat, pengetahuan eksternal utuh. eval_loss 0.209. **Model terbaik Havoc0x.** Backup `wasabi:b200/havoc0x-qwen-coder17/`.

## 3 pendekatan chaining yang GAGAL

### Putaran 17 — upsample chain + fix BOLA mechanism
- Fix akar: hint/nudge/seeder semua arahin ke PUT /email (gagal validasi) → ganti ke **PUT /password** (reliable 204). Token kepotong di resp_snippet → ekstrak **extracted_token** utuh. Seeder ambil token dari extracted_token.
- Self-play: VAmPI BOLA 0→37/120, crAPI 48/60. Amunisi chain banyak.
- Hasil qc17: chain_confirmed TETAP 0 di smoke bebas (model lompat run_code, ngabaikan start-hint). TAPI single-shot bagus (FP 0, loop 5%) → qc17 jadi kandidat juara.

### Putaran 18 — fix train/test mismatch + guard maksa
- Temuan: converter dataset pakai user-msg generic "Find a vulnerability", smoke pakai start-hint spesifik → MISMATCH. Fix: converter ikutkan start_hint (match smoke).
- Guard: chain-guard (REFUSE run_code di target chain sblm register) + chain-start-gate (wajib coba chain sblm conclude).
- Hasil qc18: NET NEGATIF. http dipakai naik (1→13, model lebih sering mulai chain) TAPI nggak sampai BOLA sukses + flag turun (22.5%) + loop naik (24) + concluded turun (83) + chain_confirmed TETAP 0. Guard maksa malah bikin model muter nggak conclude.

### Putaran 19 — $TOKEN placeholder (ide user: "bikin AI copy-paste token kayak kamu")
- Diagnosa: rintangan #1 chaining = model harus copy token JWT 150-karakter persis (sampling bikin typo → 401). BUKAN soal pintar/bodoh — model TAU alur (via seeder sukses 45-80%), cuma gagal eksekusi mekanis copy-token.
- Solusi: **$TOKEN placeholder** — model cukup tulis "Bearer $TOKEN" (6 char), harness auto-substitusi token asli dari step sebelumnya (via threading.local `_TOK.last`). Persis "copy-paste mekanis" yang dipakai AI besar. Seeder **normalisasi**: token literal di contoh training diganti $TOKEN → dataset ngajarin pola copy-paste. Support di http + test_idor + VAmPI + crAPI.
- Probe MANUAL: PUT pakai $TOKEN → 204 + BOLA true (mekanisme JALAN).
- Hasil qc19: GAGAL TOTAL. flag-true anjlok 6.7%, chain_confirmed TETAP 0, fuzz/run_code ngawur (38/102), ngarang tool muncul (2). Dilatih di atas base makin lemah + dataset kebanyakan chain yg model nggak bisa tiru → model kacau, kehilangan single-shot.

## PELAJARAN BESAR (jujur)
1. **Chaining-inisiatif = batas keras model 7B.** 3 teknik beda (guard, fix-mismatch, $TOKEN) semua gagal naikin chain_confirmed dari 0 di self-play bebas. 2 dari 3 malah ngerusak single-shot. Ini bukan soal teknik/alat lagi — ini kapasitas model buat multi-step stateful reasoning + inisiatif tanpa dituntun.
2. **Model TAU chaining tapi nggak INISIATIF.** Via seeder (dituntun): VAmPI 45-67%, crAPI 80%. Jadi otaknya paham, cuma nggak mulai sendiri. Inisiatif multi-step = yang paling susah (konsisten temuan putaran 7-8).
3. **$TOKEN ide bagus & mekanismenya kerja** (probe 204) — TAPI di level model nggak cukup kalau model-nya nggak inisiatif chain duluan. Alat copy-paste ngilangin rintangan copy-token, tapi nggak bikin model inisiatif.
4. **eval_loss MENIPU lagi:** qc18 eval 0.1491 (terendah sepanjang sejarah!) tapi behavioral jeblok. qc19 eval 0.1871 bagus tapi flag 6.7%. SELALU smoke test.
5. **Chaining buat scan nyata = pakai SEEDER (dituntun), bukan inisiatif model.** Mekanisme $TOKEN + /password + extracted_token DISIMPAN di harness (bikin seeder/scan lebih reliable), cuma nggak dipaksa lewat training.

## Error teknis P17-19 + fix
- **Disk penuh (99%)** saat merge qc18 → "No space left on device", merged cuma 12K. FIX: hapus merged lama yg udah di-backup Wasabi (qc10/11/12/14/15 = 75G), merge ulang via script standalone (`merge18.py`, device_map=cpu, max_shard_size=5GB). Pelajaran: tiap merged model 15G, disk 447G cuma muat ~20 model — rutin bersihin yg udah di-Wasabi.
- **BOLA PUT /email gagal validasi** (butuh email valid) → pakai /password (reliable 204).
- **Token kepotong di resp_snippet 260 char** → ekstrak extracted_token utuh.
- **Model ngarang nama korban** (bill/john bukan name1) → hint tegas "existing user name1/name2".

## Fix bagus yang DISIMPAN di harness (berguna buat seeder/scan)
- PUT /password buat VAmPI BOLA (reliable).
- extracted_token (ekstrak JWT utuh dari response).
- $TOKEN placeholder (auto-substitusi token, support http + test_idor + VAmPI + crAPI).
- converter build_agentic_dataset ikutkan start_hint (match train/test).
- converter VALID_TOOLS tambah test_graphql.

## URUTAN MODEL (per 14 Des 2026)
**qc17 JUARA FINAL (eval 0.209, flag 34.2%, FP 0, loop 5%, single-shot kuat) > qc16 (flag 34.2%, FP 1) > qc13 > qc12 > ... > qc18/qc19 (gagal chaining).**
Base utama = **merged_qwen_coder17**. Chaining dipakai via seeder saat scan.

## NEXT (user minta): eksperimen Qwen2.5-Coder-14B khusus chaining
Hipotesis: model lebih besar mungkin bisa inisiatif chain + copy token lebih akurat. RISIKO: A/B test dulu (putaran 9) bukti 32B JEBLOK di dataset kecil (flag 24.7% vs 7B 38.7%, overfit). 14B mungkin beda. Train pakai mix19 (chain+$TOKEN), smoke fokus chain_confirmed. Kalau 14B chain_confirmed > 0 di bebas → breakthrough; kalau nggak → qc17 tetap juara, chaining via seeder.
