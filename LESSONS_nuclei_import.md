# LESSONS — Impor Nuclei Templates ke Bank-Pengalaman (converter by-evidence)

## Tujuan
Suapin bank-pengalaman AI dari amunisi publik (nuclei-templates, 14.782 YAML) TANPA
training — converter baca template sbg DATA (yaml.safe_load), tembak ke lab kita,
cuma yg BENERAN hit yg masuk bank (by-evidence tetap dijaga).

## Hasil run full (2026-12-15)
- Template diproses: **12.611** (no-http 2.171, parse-gagal 0)
- Matcher HIT di lab: **112** -> disimpan **48** (dedup)
- Komposisi: **29 recon** (deteksi tech) + **19 exploit**
- Setelah merge ke bank utama + buang FP: **bank = 43 entri** (27 recon + 16 exploit)
  - recon-fingerprint 20, recon-info-leak 7
  - exploit: 10 kelas kebukti lama UTUH + nuclei nambah xss, info-leak, misconfig

## PELAJARAN BESAR

### 1. Nuclei = mayoritas DETEKSI, bukan exploit
Dari 14rb template, yg hit di lab kebanyakan tech-detect/fingerprint
(Juice Shop detect, Werkzeug debugger, Wappalyzer). Ini BUKAN sampah —
atas koreksi user "deteksi itu penting": recon = JEMBATAN. AI deteksi tech target
dulu -> baru pilih exploit cocok. Disimpan label `kind=recon` (recon-fingerprint /
recon-info-leak), terpisah dari exploit, tapi SATU bank biar recall nyambung.

### 2. Serial -> PARALEL (user: "kirim ribuan sekaligus")
HTTP recon = I/O-bound, GPU B200 NGANGGUR di sini (bukan soal GPU/RAM).
FIX: 2 fase — (a) parse semua YAML jadi 56.466 job, (b) ThreadPoolExecutor 80
worker tembak serentak, (c) simpan hit serial di akhir (hindari race file bank).
Serial berjam-jam -> paralel ~menit. Worker 80 pas buat lab lokal (1 proses PHP);
1000+ malah bikin lab keselek -> timeout -> lebih lambat.

### 3. BUG: regex template nuclei bikin crash
Python 3.12 nolak inline flag di tengah pola (mis. `foo(?i)bar`):
`re.error: global flags not at the start`. Satu regex jelek matiin thread -> proses
mati di ~25k job. FIX: `re.search` dibungkus try/except (regex rusak = anggap
nggak-match, skip) + `_probe` tahan exception apapun.

### 4. FP TRAP: SSRF-OOB & interaction templates
Template OOB (oob-header/param-based-interaction) butuh server callback eksternal
(interact.sh) buat konfirmasi. Tanpa itu, matcher nyangkut ke apa aja -> 13 "SSRF"
PALSU. Langgar by-evidence (FP harus 0). FIX: buang entri yg technique mengandung
oob/interactsh/interaction, DAN exploit vuln_class=ssrf dari nuclei (matcher lemah,
konsisten dgn keputusan skip-ssrf-jujur sebelumnya).
PELAJARAN: amunisi publik HARUS disaring — nuclei nandain "vulnerable" dari matcher,
bukan dari artefak eksekusi. Converter cuma percaya matcher-HIT di lab + buang yg
butuh verifikasi di luar jangkauan (callback eksternal).

### 5. Filter FP jangan kelewat agresif
Percobaan pertama buang `{{BaseURL}}` -> kebuang 36 (recon valid ikut kena, krn
banyak template path-nya `{{BaseURL}}` polos tapi matcher sah). FIX: filter presisi
per-(vuln_class + pola-OOB), restore dari backup premerge dulu.

## File
- `nuclei_import.py` (converter paralel): `_matchers_hit` (word/regex/status/size,
  dsl->skip, regex try/except), `_vclass_from_template`, `_kind_of` (recon vs
  exploit), `_tech_from_template`. Jalankan `-I` (isolated, template=untrusted data).
  `--templates --targets --bank --limit 0 --workers 80`.
- `experience_bank_default10.json` -> jadi bank utama gabungan (43 entri).
- Backup: `.premerge.bak` (10 kelas sebelum merge).

## Keamanan
- Template dibaca sbg DATA (yaml.safe_load), TIDAK dieksekusi. Jalan `-I`.
- Cuma GET sederhana (POST butuh body raw -> skip). Target = lab lokal only.
- Download template MANUAL oleh user (bukan AI fetch internet).
- By-evidence: cuma matcher-HIT di lab + buang yg butuh callback eksternal.

## Aturan impor amunisi publik (umum)
1. Baca sbg data, jangan eksekusi (yaml.safe_load, `-I`).
2. Tembak ke lab SENDIRI, simpan cuma yg hit (bukan semua template).
3. SARING FP: buang yg butuh verifikasi di luar jangkauan (OOB/callback) atau
   matcher lemah (ssrf-generic). Nuclei bilang "vulnerable" != artefak nyata.
4. Pisah recon vs exploit (label kind), tapi satu bank (recall nyambung).
5. Paralel buat recon jaringan (I/O-bound, GPU nganggur).
