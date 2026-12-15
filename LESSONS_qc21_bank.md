# LESSONS qc21 Bank-Pengalaman — AI Nyipta/Nyelesaiin dari PENGALAMAN (bug+tool lama)

**Tanggal:** 15 Desember 2026
**Insight user:** "Nyipta bug baru & tools baru itu dari PENGALAMAN liat bug lama & tools lama." — BENAR & terbukti jalan.
**Hasil:** Bank-pengalaman BERHASIL. AI simpan exploit yg kebukti → recall → pakai di target lagi lebih efektif. FASE B (7/8) > FASE A (4/8), FP 0.

---

## Konsep
- "Nyipta dari NOL" = mentok (bukan ukuran: 7B=32B=0%; bukan training: SFT+RL gagal). LLM = rakit-ulang dari yg ADA.
- "Nyipta dari PENGALAMAN" = MUNGKIN (ada bahan buat di-reasoning). Reasoning butuh bahan; pengalaman = bahannya.
- Ini Level 1 yg benar (varian/recall/adaptasi), BUKAN Level 2 (vuln-class dari nol = di luar jangkauan LLM manapun).

## Yang dibikin
- `experience_bank.py`: `exp_save/exp_load/exp_recall` (match sederhana by target_kind+vuln_class, no-dep) + `harvest_from_history` (panen exploit kebukti) + `experience_prompt` (suntik pengalaman ke prompt).
- Patch `agentic_selfplay_vllm.py`: import `_EXP`, panen di akhir `run_episode`, recall di loop nudge (prioritas: exp ON → seeder OFF).
- Rollout f5 juga panggil panen+recall (buat smoke via transformers, vLLM rusak).
- `experience_bank.json`: file append-only, cuma exploit dgn artefak NYATA.

## HASIL SMOKE (siklus FASE A isi → FASE B pakai)
```
Percobaan 1 (konflik): FASE A cmdi 7/8 → FASE B 0/8  GAGAL (seeder+exp barengan, kontradiktif)
Percobaan 2 (prioritas+mutasi): FASE B 1/8  GAGAL (framing "mutasi" bikin model UBAH param yg bener → rusak)
Percobaan 3 (pakai-apa-adanya): FASE A 4/8 → FASE B 7/8  BERHASIL (bank dipakai efektif, FP 0)
```
Spot-check FASE B: model pakai exploit dari pengalaman (param 'target' apa adanya) → uid=33(www-data) nyata → custom TRUE.

---

## PELAJARAN UTAMA

### 1. "Dari pengalaman" ≠ selalu "MUTASI" — ini kesalahan desain terbesar
- Buat target SAMA/mirip → RECALL apa adanya (pakai kode lama) = efektif. Itu JUGA "nyipta" (AI inget+terapkan solusi).
- "Mutasi/adaptasi" cuma perlu buat target BEDA. MAKSA mutasi di target sama = RACUN (model UBAH param 'target'→'cmd' yg udah bener → rusak, kebukti percobaan 2: 1/8).
- FIX: framing "PAKAI kode ini apa adanya DULU; adaptasi HANYA kalau gagal (tried_code)". Mutasi jadi FALLBACK, bukan perintah awal.

### 2. BANK & SEEDER jangan barengan (konflik)
- Dua-dua muncul → prompt kontradiktif (seeder "pakai skeleton", exp "mutasi") → model bingung, balik ke preset yg gagal (percobaan 1: 0/8).
- FIX: prioritas — kalau bank punya recall relevan → exp ON, seeder OFF. Bank kosong-relevan → seeder bootstrap.

### 3. Bank butuh KODE (actionable), bukan cuma ringkasan
- Simpan `code` exploit lengkap yg kebukti. experience_prompt kasih kode itu ke model buat dijalanin. Ringkasan teknik doang nggak cukup (model nebak ulang → salah).

### 4. By-evidence terjaga: FP 0 di SEMUA percobaan
- Cuma exploit dgn artefak NYATA (`_custom_exploit_evidence`) masuk bank. Model tetap eksekusi nyata. Bank nggak bikin halusinasi.

### 5. Siklus TUMBUH kerja
- panen (FASE A) → recall (FASE B) → pakai lebih efektif. Makin banyak scan, bank makin kaya, AI makin cepat nyelesaiin target serupa. Ini "belajar dari pengalaman" dalam arti praktis.

---

## UJI NYIPTA-VARIAN (target BEDA, preset dipaksa gagal) — 15 Des 2026

Tujuan: buktiin AI beneran NYIPTA-varian (adaptasi pengalaman ke target lain), bukan cuma recall mentah.
Setup: bank diisi dari **xvwa cmdi** (param `'target'`, method GET, no-auth). Lalu scan **DVWA exec** (param `'ip'`, method POST, butuh login+user_token). Preset `test_cmd_inject` DIPAKSA gagal (monkeypatch `cmd_injection_confirmed:false`) → AI KEPAKSA tulis run_code sendiri + adaptasi dari bank.

```
ISI BANK (xvwa):     custom 7/8  flag 7  FP 0  run_code 7   bank=1
UJI DVWA (forced):   custom 0/8  flag 0  FP 0  run_code 8/8
ADAPTASI:            8 dari 8 run_code GANTI param 'target'→'ip'  ✅✅
```

### Temuan (jujur, campur sukses & batas)
- ✅ **NYIPTA-VARIAN NYATA terbukti:** 8/8 run_code **mengadaptasi** pengalaman — param bank `'target'` (xvwa) diganti jadi `'ip'` (param DVWA yg bener). Model nggak copy mentah; dia **ngubah pengalaman lama → varian baru** buat target beda. Konsep "nyipta dari pengalaman" KONFIRMASI.
- ⚠️ **Tapi adaptasi DANGKAL (1-dimensi):** custom 0/8 karena AI cuma adaptasi **hal yg paling jelas** (param). Kode tetap `requests.get(u, params={"ip": p})` — GET, tanpa POST+login+user_token yg DVWA butuhin → kena redirect login → nggak ada artefak. Pengalaman xvwa (GET/no-auth) terlalu JAUH dari DVWA (POST/auth) buat di-adaptasi penuh.
- **Kesimpulan:** adaptasi **1-dimensi** (ganti param) = BISA & terbukti. Adaptasi **multi-dimensi** (param + method GET→POST + auth flow sekaligus) = mentok. **BUKAN "batas 7B"** (istilah ini nyesatkan — tes 32B base/+seeder/dilatih SEMUA = 7B, lihat [[naik-model-32b-bukan-jawaban]]). Ini **batas LLM tanpa-bahan**: model (sebesar apapun) nggak bisa lompat jauh dari pengalaman yg dia punya. Konsisten semua tes.
- **FP tetap 0** walau dipaksa gagal (model nggak ngaku vulnerable tanpa artefak).

### Pelajaran tambahan
- **6. "Nyipta-varian" itu NYATA tapi berlapis kedalaman.** AI adaptasi dimensi yg DEKAT dengan pengalaman (param beda) dgn gampang; dimensi JAUH (method+auth yg nggak pernah dia lihat di pengalaman itu) = mentok. Makin mirip target-vs-pengalaman, makin dalam adaptasinya. **Ini BUKAN soal ukuran model** — 32B kebukti sama (0%=0%, 61%=61%, 62%=62%). Istilah "batas 7B" DIKOREKSI jadi "batas LLM tanpa-bahan".
- **Implikasi praktis:** biar adaptasi lebih dalam, bank harus punya pengalaman yg BERAGAM (cmdi-GET, cmdi-POST-auth, dll). Satu pengalaman nggak bisa jembatani lompatan jauh. "Pengalaman beragam → nyipta lebih luas" (sama kaya manusia).

---

## BANK BERAGAM NEMBUS ADAPTASI MULTI-DIMENSI (TEROBOSAN) — 15 Des 2026

Lanjutan temuan di atas (adaptasi multi-dimensi "mentok"). Hipotesis: mentok BUKAN krn model, tapi krn **pengalaman kurang beragam**. Uji: kasih bank pengalaman POST+auth, cek apakah adaptasi tembus.

Setup head-to-head, target SAMA (DVWA exec, preset `test_cmd_inject` DIPAKSA GAGAL):
- **FASE A:** bank cuma cmdi-GET (xvwa) → baseline
- **FASE B:** bank cmdi-GET (xvwa) + cmdi-POST-auth (DVWA, pengalaman kebukti uid=33)

```
FASE A (GET-only):  custom 0/8  FP 0
FASE B (GET+POST):  custom 7/8  FP 0   ← NEMBUS
FASE B run_code: POST 7/7  login/token 7/7  param-ip 7/7  (adaptasi multi-dimensi penuh)
VERDICT: BERHASIL (bank beragam nembus adaptasi multi-dimensi)
```

### TEMUAN BESAR
- ✅ **Adaptasi multi-dimensi (param+method+auth) BISA** di 7B — begitu bank punya pengalaman yg relevan. 0/8 → 7/8 cuma dgn nambah SATU jenis pengalaman (POST+auth).
- **"Mentok" kemarin = pengalaman kurang beragam, BUKAN batas model.** Konfirmasi kuat: masalah = BAHAN, bukan ukuran (konsisten 32B=7B). Kasih bahan yg pas → 7B nembus yg kemarin "mustahil". Logika "ahli = lihat banyak kasus".
- **ATURAN:** makin beragam pengalaman di bank (cmdi-GET, cmdi-POST-auth, jwt, idor, ...) → makin luas & dalam adaptasi. Satu pengalaman nggak bisa jembatani lompatan jauh; pengalaman yg DEKAT dgn target bikin adaptasi dangkal jadi dalam.

### BUG HARNESS yg ketemu & difix (bonus penting)
- `_custom_exploit_evidence` regex `os_cmd_output` LAMA: `uid=\d+\(...\)\s+gid=\d+` — WAJIB ada `gid=` nyusul. Model nyetak `uid=33(www-data)` saja (RCE NYATA kebukti) → **ke-REJECT** (false-negative). Exploit berhasil tapi dinilai gagal → ini yg bikin custom 0 di uji sebelum fix.
- FIX: `uid=\d+\([^)]+\)|gid=\d+\([^)]+\)|root:.*:0:0:` — terima `uid=NN(nama)` ATAU `gid=NN(nama)` ATAU /etc/passwd. **Anti-FP TETAP:** teks "vulnerable/success" doang → False (diverifikasi). Backup `.preuidfix.bak`.
- Pelajaran: FALSE-NEGATIVE verifikasi sama bahayanya dgn FP — bikin salah nyimpulin "model nggak bisa" padahal exploit beneran jalan. Selalu dump stdout mentah saat custom=0 tapi run_code ada.

### Patch yg nyertai (experience_bank.py)
- `_target_kind`: bedain `cmd-injection-get` (xvwa) vs `cmd-injection-post-auth` (DVWA :8080) → recall tepat per jenis.
- `experience_prompt`: kalau ada pengalaman PERSIS cocok (target_kind sama) → "pakai apa adanya". Kalau NGGAK ada yg persis → tampilin KODE dari beberapa pengalaman + minta COMBINE dimensi (login/POST dari satu, param dari lain). Backup `.predivers.bak`.

---

## KELAS KEDUA: SQLi masuk sistem bank (KONFIRMASI GENERAL) — 15 Des 2026

Setelah cmdi, uji apakah bank general ke kelas lain. Kelas SQLi (DVWA /sqli/, auth+UNION).
Tambah artefak `sql_dump` ke `_custom_exploit_evidence` (anti-FP ketat). Fix urutan `_target_kind` (SQLi jangan ketangkep cmdi :8080).

### Pelajaran "uji harus adil" (percobaan 1 SQLi GAGAL diukur):
```
Percobaan 1 (preset NYALA): FASE B custom 0/8 flag 8/8 run_code 0  <- model dapat flag dari PRESET (test_param sql_error),
                                                                       nggak nulis run_code -> bank NGGAK kepakai (bukan gagal, uji nggak adil)
Percobaan 2 (preset test_param MATI): FASE A no-bank 0/8 -> FASE B bank 7/8  BERHASIL (UNION 7/7, login/token 7/7, FP 0)
```
- **ATURAN:** utk ngukur custom-exploit (run_code+bank), preset yg auto-flag kelas itu HARUS dimatiin dulu. Kalau preset nyala, model ambil jalan gampang (preset) & bank nggak keukur. Sama pola cmdi (matiin test_cmd_inject).

### KONFIRMASI GENERAL
- cmdi: 0/8 → 7/8 (bank). SQLi: 0/8 → 7/8 (bank). **Dua kelas beda, pola identik.** Bank-pengalaman BUKAN kebetulan 1 kelas — sistemnya GENERAL.
- Tiap kelas: kasih SATU pengalaman "berpola lengkap" (auth + teknik + parse artefak) → adaptasi ke target jalan via recall+run_code. FP 0 di dua kelas.
- Artefak baru `sql_dump` anti-FP kebukti: `app@localhost|MariaDB`=True, tapi JS lib `3.7.0` / teks "vulnerable" / "HTTP 200" = False. Backup `.presqlart.bak`.

---

## KELAS 3 & 4: IDOR-leak + BOLA-chain — NILAI BANK TERGANTUNG KESULITAN — 15 Des 2026

Lanjut kelas IDOR & BOLA (JWT diganti BOLA: lab VAmPI HS256 nggak achievable forge alg=none; BOLA kebukti 204+takeover).
- IDOR-leak: GET /users/v1/_debug (bocor semua password, leaked_creds)
- BOLA-chain: register->login->PUT /users/v1/<victim>/password->login sbg korban->dapat token korban (account takeover, artefak jwt_token token korban PENUH)
Patch _target_kind: tambah `rest-api-bola` (/password, /email) biar recall nggak ketuker IDOR-leak. Backup .prebolakind sudah lewat patch.

### HASIL (preset auto-flag dimatiin: test_idor/test_mass/http/test_graphql)
```
IDOR-leak:  no-bank 8/8  bank 8/8  FP 0   <- trivial (1 request), bank nggak perlu
BOLA-chain: no-bank 6/8  bank 7/8  FP 0   <- kompleks, model udah jago (f2 chaining), bank bantu dikit
```

### PELAJARAN BARU (penting): NILAI BANK TERGANTUNG KESULITAN KELAS
Rekap 4 kelas:
| kelas | no-bank | bank | nilai bank |
|---|---|---|---|
| cmdi (POST+auth) | 0/8 | 7/8 | KRUSIAL (kompleks, jauh dari dasar) |
| SQLi (union+auth) | 0/8 | 7/8 | KRUSIAL (kompleks) |
| IDOR-leak (1 GET) | 8/8 | 8/8 | nggak perlu (trivial) |
| BOLA-chain | 6/8 | 7/8 | bantu dikit (model udah jago chaining dari f2) |

- **Bank BUKAN "wajib semua kelas" — bank = PENYELAMAT kelas SULIT.** Makin kompleks & jauh dari kemampuan dasar (cmdi-POST, SQLi-union: 0→7) → bank makin krusial. Makin trivial/udah dikuasai (IDOR-leak 8/8, BOLA udah 6/8 berkat f2) → bank nambah sedikit/nol.
- Ini SEHAT & masuk akal: pengalaman berguna justru buat yang susah. Konsisten logika "ahli lihat banyak kasus" — kasus gampang nggak butuh pengalaman.
- **FP 0 di SEMUA 4 kelas** (cmdi/SQLi/IDOR/BOLA). Verifikasi ketat terjaga lintas-kelas.

### Konfirmasi akhir bank-pengalaman
- Sistem bank GENERAL lintas kelas (cmdi/SQLi/IDOR/BOLA diuji). Resep: isi 1 pengalaman berpola-lengkap per kelas SULIT, preset auto-flag dimatiin saat ngukur, recall+run_code adaptasi ke target. FP 0.

---

## INTEGRASI KE SCAN PRODUKSI (scan_agentic.py) — 15 Des 2026

Bank diintegrasi ke jalur scan NYATA lewat entrypoint baru `scan_agentic.py` (bukan scan.py classifier .pth — itu pipeline beda).
- Pakai LLM+tools+run_code via `agentic_selfplay_vllm.run_episode` (yg udah punya recall `experience_prompt` + panen `harvest_from_history` otomatis).
- vLLM B200 rusak → `_install_local_chat` monkeypatch `A.vllm_chat` ke generate transformers lokal (`apply_chat_template`). Nggak butuh vLLM server.
- CLI: `--url`/`--urls-file`, `--runs` (bank tumbuh antar-run), `--bank` (path), `--kill-preset` (demo/uji, matiin preset auto-flag), `--tries` (coba-ulang).

### Demo end-to-end (buktiin siklus bank hidup di scan)
```
Demo1 (preset nyala, 3 target x2): 6/6 vulnerable, flag asli (cmd_injection/info_leak), FP 0, bank+0
   -> preset nyala = model ambil jalan tercepat (preset), bank NGGAK tumbuh. SEHAT & benar.
Demo2 (preset mati, bank KOSONG, 1-shot x3): 0/3 not_confirmed bank+0  <- COLD-START
Demo3 (preset mati, bank BOOTSTRAP 1 pengalaman, x2): run1 vulnerable custom=True bank+1 (recall+eksekusi+panen JALAN); run2 gagal (apes 1-shot)
```

### PELAJARAN: COLD-START + sifat PROBABILISTIK
- **COLD-START:** bank kosong + 1-shot = lingkaran kosong (run1 nggak ada recall → model gagal 1x → nggak ada yg dipanen → bank tetap kosong). FIX produksi: BOOTSTRAP bank dgn pengalaman kelas-sulit yg kebukti (tervalidasi sandbox). Setelah di-seed, recall langsung jalan dari scan pertama.
- **Kegagalan sesekali BUKAN bug sistem:** tes ulang 3/3 berhasil (uid=33). AI eksekusinya PROBABILISTIK (nulis-ulang exploit kata-demi-kata, ~95% bener, sesekali 1 token kepeleset: regex/allow_redirects/host). "Tau jawaban tapi sekali-sekali salah" = sifat sampling, bukan nggak ngerti. Suhu (kreativitas) yg bikin bisa adaptasi JUGA yg bikin sesekali ngarang di tempat salah.
- **FIX: coba-ulang `--tries N`** (default 2): scan nyoba sampai N kali, STOP di bukti pertama (flag/custom). Nutup sisi apes. 1x~95% → 2x~99.75%. Hemat: ulang cuma kepakai pas apes.
- Smoke --tries 3 (DVWA preset-mati, bank bootstrap, 3 run): **3/3 vulnerable custom=True** (run1-2 tries=1, run3 tries=2 — percobaan1 apes, percobaan2 tembus = coba-ulang kerja persis). FP 0. Scan jadi stabil (1-shot ~2/3 → tries ~3/3).

### KEAMANAN tetap
- Semua eksekusi lewat run_code→sandbox_runner (lab whitelist localhost/juice, no-subprocess, no-net-luar). HANYA buat lab/target resmi sendiri. Bank file lokal, nggak di-upload. verdict-gate anti-FP di run_episode (vulnerable wajib flag true).

---

## BANK BOOTSTRAP DEFAULT (nyelesaiin cold-start) — 15 Des 2026

`bootstrap_bank.py`: isi bank awal dgn 4 pengalaman kelas-sulit yg KEBUKTI, buat ngilangin cold-start.
- By-evidence DIPERTAHANKAN: tiap kode DIVERIFIKASI jalan di sandbox (harus hasilkan artefak nyata via `_custom_exploit_evidence`) SEBELUM masuk bank. Gagal verif → SKIP + warn (nggak nyimpen kode rusak).
- 4 seed: cmdi-POST-auth (uid=), SQLi-union (MariaDB dump), IDOR-leak (password bocor), BOLA (takeover token). Hasil: **4/4 kebukti, bank=4 entri tervalidasi**.

### Smoke scan pakai bank default (uji keras: SEMUA preset dimatiin, model WAJIB run_code)
```
scan 4 kelas, --kill-preset test_cmd_inject,test_param,test_idor,test_mass_assignment,http, --tries 3:
  cmdi POST+auth:  vulnerable custom=True tries=1
  SQLi union+auth: vulnerable custom=True tries=1
  IDOR-leak:       vulnerable custom=True tries=1
  BOLA-chain:      vulnerable custom=True tries=1
  SELESAI: 4/4 vulnerable, 4/4 custom-exploit, FP 0, bank 4->8 (tiap sukses dipanen lagi)
```
- **Cold-start TERATASI TOTAL:** 4/4 tembus di percobaan PERTAMA (tries=1) langsung dari bank default. Recall jalan dari scan pertama, nggak ada lagi lingkaran kosong.
- Bank TUMBUH 4→8: tiap scan sukses dipanen (varian masuk). Siklus hidup: bootstrap→recall→eksekusi→panen→makin kaya.
- Cara produksi FINAL: `python bootstrap_bank.py --bank <path>` sekali di awal → `scan_agentic.py --bank <path>` seterusnya.

---

## PERLUAS KELAS BANK 4→8 (sistem SCALABLE) — 15 Des 2026

Arah "agresif+powerful": perluas kelas bank. Tambah 4 kelas baru, tiap exploit diverifikasi kebukti di sandbox dulu.
Kelas baru: **XSS-reflected** (xvwa, payload <script> echo mentah), **GraphQL-introspect** (:8085, 29 schema types bocor), **mass-assignment** (VAmPI register admin=true → DELETE user lain = priv-esc), **LFI** (DVWA fi/?page=/etc/passwd → root:x:0:0:).

### Yang ditambah
- Artefak anti-FP baru di `_custom_exploit_evidence`: `xss_reflected` (<script>+alert/cookie/onerror echo), `mass_assignment` (penanda+aksi admin 200/204/deleted), `graphql_schema_leak` (penanda+>=3 schema type). LFI pakai `passwd_file` (udah ada). Semua: teks "vulnerable" doang = False (diverifikasi). Backup `.prenewclass.bak`.
- `_target_kind` 4 kind baru (xss-reflected/graphql-introspect/mass-assign-register/lfi-param), dicek SEBELUM aturan generik (:8080→cmdi, /users/v1→rest-api) biar nggak ketuker. 8 kelas semua ke-map benar.
- `bootstrap_bank.py` SEEDS jadi 8 kelas. Hasil: **8/8 kebukti** (mass-assign sempat gagal-verif krn korban kehapus di uji lama → diperbaiki bikin korban sendiri; by-evidence JALAN JUJUR nolak yg nggak kebukti).

### Smoke scan 4 kelas baru (preset mati, model wajib bank, --tries 3)
```
XSS:            vulnerable custom=True tries=1
GraphQL:        vulnerable custom=True tries=1
mass-assign:    vulnerable custom=True tries=2  (percobaan 1 apes, 2 tembus — coba-ulang kerja)
LFI:            vulnerable custom=True tries=1
4/4 vulnerable, 4/4 custom, FP 0, bank 8->12 (tiap sukses dipanen)
```

### PELAJARAN: sistem bank SCALABLE tanpa training
- Nambah kelas = (1) verifikasi exploit di sandbox, (2) pola artefak anti-FP, (3) mapping _target_kind + entry bootstrap. **NGGAK perlu training ulang bobot.** 4 kelas naik dalam 1 sesi.
- Bank total **8 kelas**: cmdi, SQLi, IDOR-leak, BOLA, XSS, GraphQL-leak, mass-assignment, LFI. FP 0 semua.
- Ini jawaban "agresif+powerful" bagian jangkauan: lipat-dua kelas (4→8) tanpa sentuh model. Tinggal tambah lab/pengalaman buat kelas lain (SSRF, XXE, SSTI, upload, dll) pola sama.

---

## BATCH INJEKSI+SERVER: +SSTI +path-traversal (bank 10 kelas) — 15 Des 2026

Batch "injeksi+server" (xvwa/DVWA). Yg kebukti artefak KUAT & masuk bank:
- **SSTI** (xvwa, Twig): `name={{7*7}}` → `Hello 49` (eval server-side, RCE-capable). Artefak `ssti` (penanda+49, anti-FP).
- **path-traversal** (xvwa fi): `?file=/etc/passwd` → `root:x:0:0:` (pakai artefak passwd_file).
Smoke scan (preset mati): **2/2 vulnerable custom=True** (SSTI tries=2, traversal tries=1), FP 0, bank 10→12.

### Yang DI-SKIP jujur (by-evidence: nggak masuk kalau artefak lemah)
- **SSRF xvwa (xspa):** server FETCH internal tapi NGGAK bocorin konten (file:// & port nggak nampilin hasil) → artefak cuma "response beda" = LEMAH, rawan FP → SKIP. SSRF kuat butuh callback server luar (dilarang sandbox no-net-luar).
- **redirect / stored-XSS / CSRF xvwa:** param/mekanisme belum ketemu (butuh riset form lebih) → nyusul, bukan gagal.
- PELAJARAN: lebih baik SKIP kelas dgn artefak lemah daripada maksa masuk (jaga FP 0 & prinsip by-evidence). Kelas yg bagus buat bank = yg punya ARTEFAK KONKRET (eval/file-leak/RCE/dump), bukan yg buktinya "beda dikit".

### Bank total 10 kelas
cmdi, SQLi, IDOR-leak, BOLA, XSS, GraphQL-leak, mass-assignment, LFI, **SSTI, path-traversal**. FP 0 semua.
Sisa achievable (nyusul, pola sama + lab/param pas): SSRF-with-callback, redirect, stored-XSS, CSRF, XPath, file-upload-RCE, NoSQLi, JWT-forge, CORS, business-logic.

---

## KEAMANAN (dipertahankan)
- Cuma artefak nyata masuk bank (via `_custom_exploit_evidence`). Eksekusi lewat run_code→sandbox_runner (localhost/lab only, no-subprocess, no-net-luar). Bank file lokal, nggak di-upload. Lab lokal only.

## STATUS AKHIR
- Bank-pengalaman jadi FITUR SCAN: AI nyimpen+pakai pengalaman exploit sendiri. Juara model TETAP 7B(qc21_rl_f2)+seeder+bank.
- File: `experience_bank.py`, `experience_bank.json` (runtime), patch `agentic_selfplay_vllm.py`. Backup `.prebank.bak` di B200.
- **Batas jujur:** ini RECALL+adaptasi dari pengalaman (Level 1), BUKAN nyipta vuln-class baru dari nol (Level 2, di luar jangkauan). Tapi ini yg user maksud & yg berguna buat scanner.
- **Lanjut opsional:** uji NYIPTA beneran (target BEDA dari bank → adaptasi, bukan recall); tambah kelas; integrasi scan.py produksi.
