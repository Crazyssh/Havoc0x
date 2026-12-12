# Rekomendasi Dataset Publik HuggingFace untuk Augmentasi Fine-Tune LLM "Security Researcher"

**Target model:** Llama-3.1-8B
**Tujuan:** menambah keberagaman data fine-tune (format chat/instruction) soal keamanan web/aplikasi (XSS, SQLi, SSRF, SSTI, command injection, IDOR, CVE, bug bounty, pentest Q&A) dari sumber publik yang lisensinya jelas & boleh dipakai komersial/riset.
**Tanggal riset:** 2026-12-12

---

## Catatan soal metode & keterbatasan (baca dulu, penting!)

- **WebSearch: sebagian GAGAL.** Tool `WebSearch` memang jalan, tapi hasilnya balik **tanpa URL/judul yang bisa dibaca** (cuma blok link kosong), jadi praktis tidak berguna untuk query ini.
- **WebFetch: BERHASIL.** Semua data kandidat di bawah diambil langsung dari halaman `huggingface.co/datasets?search=...` dan halaman tiap dataset pakai `WebFetch`. Jadi nama dataset, jumlah row, dan tag lisensi di bawah **berasal dari halaman HF sungguhan**, bukan tebakan.
- **Keterbatasan akurasi lisensi:** tag lisualisasi di HF kadang beda sama isi file LICENSE sebenarnya. Untuk dataset yang lisensinya saya tandai "aman", tetap disarankan **buka halaman + file repo sekali lagi secara manual sebelum dipakai produksi**. Untuk yang "tidak terkonfirmasi", itu WAJIB dicek manual.
- Saya **tidak** men-download dataset apa pun, tidak install paket, tidak edit file repo. Hanya baca halaman + tulis laporan ini.

---

## Daftar Kandidat (8 dataset)

### 1. Trendyol/Trendyol-Cybersecurity-Instruction-Tuning-Dataset
- **Jumlah/ukuran:** 53.202 baris (split 90/5/5).
- **Format:** Chat triples — kolom `system`, `user`, `assistant` (Parquet). **Siap pakai** untuk chat fine-tune.
- **Topik:** cybersecurity defensif, 200+ domain (cloud security/DevSecOps, threat intel, incident response, AI/ML security, network/protocol, IAM, dll). Lebih berat ke **blue team / defensif**, bukan payload ofensif.
- **Lisensi:** **`apache-2.0`** -> **AMAN** (komersial & riset OK).
- **Bahasa:** Inggris saja.
- **Kecocokan:** **SEDANG-TINGGI.** Format pas, lisensi aman, volume besar. Caveat: fokus defensif, jadi kurang kuat di XSS/SQLi/SSRF payload spesifik yang kamu incar. Tetap bagus untuk keberagaman.

### 2. AlicanKiraz0/Cybersecurity-Dataset-Fenrir-v2.1
- **Jumlah/ukuran:** 99.870 baris (train).
- **Format:** Chat triples — `system`, `user`, `assistant` (JSON/JSONL, auto Parquet). **Siap pakai.**
- **Topik:** defensif tapi lebih mengena ke web/appsec dibanding Trendyol — **OWASP Top 10, secure coding, SSRF**, cloud, DevSecOps (SAST/DAST), IAM (OAuth2/OIDC/SAML), crypto hygiene, detection & response, prompt injection. Dipetakan ke MITRE ATT&CK / NIST CSF / CIS.
- **Lisensi:** **`apache-2.0`** -> **AMAN.**
- **Bahasa:** Inggris saja.
- **Kecocokan:** **TINGGI.** Volume besar, format pas, lisensi aman, dan menyentuh OWASP + SSRF + appsec yang relevan langsung dengan tujuanmu. Caveat: sebagian besar sudut pandang defensif/mitigasi, bukan "cara eksploitasi"; cek duplikasi konsep dengan Trendyol karena topik overlap.

### 3. CyberNative/Code_Vulnerability_Security_DPO
- **Jumlah/ukuran:** 4.656 baris (train).
- **Format:** **DPO / preference** — kolom `lang`, `vulnerability`, `system`, `question`, `chosen`, `rejected`. Bukan chat/instruction biasa; kalau mau dipakai sebagai SFT, perlu konversi (ambil `question` + `chosen`).
- **Topik:** kerentanan di level **kode** — buffer overflow, **SQL injection, XSS**, code injection (`eval()`), unsafe deserialization, command injection, input validation; 11 bahasa pemrograman.
- **Lisensi:** **`apache-2.0`** -> **AMAN.**
- **Bahasa:** Inggris (natural language) + 11 bahasa program.
- **Kecocokan:** **SEDANG.** Relevan langsung ke SQLi/XSS/command injection, lisensi aman. Tapi formatnya DPO (perlu transformasi untuk SFT instruction) dan volumenya kecil. Cocok kalau nanti kamu juga mau tahap DPO/preference, atau mau contoh "kode aman vs rentan".

### 4. shahrukh95/OWASP-and-NVD-question-answer-dataset
- **Jumlah/ukuran:** 22.958 baris (train).
- **Format:** **Q&A** — kolom `Question`, `Answer`, `split` (CSV, auto Parquet). Gampang dimap ke instruction/chat.
- **Topik:** application & API security — OWASP Top 10 API Security 2023 (BOLA/Broken Object Level Authorization, broken auth, resource consumption), risk rating, pencegahan; plus material NVD.
- **Lisensi:** **TIDAK ADA tag lisensi** ("No dataset card yet") -> **TIDAK TERKONFIRMASI — perlu dicek manual di halaman dataset.** Jangan dipakai komersial sampai jelas.
- **Bahasa:** Inggris.
- **Kecocokan:** **SEDANG** secara konten (OWASP/API security & IDOR-ish/BOLA sangat relevan), tapi **TERBLOKIR oleh lisensi tak jelas**. Kalau butuh, hubungi author dulu.

### 5. Isamu136/penetration_testing_scraped_dataset
- **Jumlah/ukuran:** 107.542 baris (~663 MB).
- **Format:** **plain text** — kolom `text`, `embedding`, `tokens`, `database` (mis. "hack_tricks"), `file`, `chunk`. **Bukan** chat/instruction; ini korpus mentah hasil scraping (al. HackTricks) + embedding.
- **Topik:** pentest/cybersecurity — phishing, recon/OSINT, typosquatting, config tool (Gophish, DKIM/DMARC/SPF).
- **Lisensi:** **TIDAK ADA tag lisensi** ("More Information needed") -> **TIDAK TERKONFIRMASI.** Lebih berisiko lagi karena isinya hasil scraping konten pihak ketiga (mis. HackTricks punya lisensinya sendiri) -> **potensi masalah hak cipta.**
- **Bahasa:** Inggris.
- **Kecocokan:** **RENDAH** untuk tujuanmu: bukan format instruction, butuh pipeline konversi berat, dan lisensi/hak cipta bermasalah. Skip.

### 6. CIRCL/vulnerability
- **Jumlah/ukuran:** 573.181 baris (train 516k / test 57.3k, ~143 MB).
- **Format:** teks terstruktur — kolom `id`, `title`, `description`, `cpes`. Bukan Q&A; data deskripsi CVE/GHSA mentah. Bisa diubah jadi instruction ("Jelaskan CVE-xxxx...") dengan templating.
- **Topik:** **CVE / vulnerability description** dari NIST + enrichment (CVE Program, FKIE, Vulnrichment). Mencakup XSS, SQLi, DoS, RCE, buffer overflow.
- **Lisensi:** **TIDAK ADA** ("License: [More Information Needed]") -> **TIDAK TERKONFIRMASI.** Catatan: data CVE sumber NIST umumnya domain publik/boleh dipakai, tapi karena tag di HF kosong, tetap **perlu verifikasi manual** (cek terms CIRCL/Vulnerability-Lookup).
- **Bahasa:** Inggris (de facto).
- **Kecocokan:** **SEDANG.** Bagus untuk komponen "CVE knowledge" kalau kamu mau model hafal/parafrase CVE, tapi butuh templating jadi instruction dan konfirmasi lisensi. Volume besar bisa men-dominasi dataset kalau tidak di-sampling.

### 7. LANA-CyberSecurity/cybersec-reasoning-merged
- **Jumlah/ukuran:** ~23.100 baris ("merged reasoning rows", ~27 MB).
- **Format:** reasoning data (Parquet, tag `hf_instruct` -> kemungkinan instruction-style). Kolom persis tidak terlihat karena **gated**.
- **Topik:** cybersecurity + reasoning.
- **Lisensi:** tag HF = **`upstream-terms`**, card menyebut upstream = **Apache-2.0**. **AKSES GATED** (harus setuju syarat dulu). -> perlakukan sebagai **PERLU DICEK MANUAL**: lisensi kemungkinan apache-2.0 tapi karena gated + label `upstream-terms`, **verifikasi dulu** sebelum dipakai.
- **Bahasa:** tidak dinyatakan (modality Text).
- **Kecocokan:** **SEDANG.** Reasoning cybersecurity menarik untuk kualitas jawaban, tapi gated access + lisensi tak sepenuhnya pasti bikin ribet. Pertimbangkan belakangan.

### 8. LANA-CyberSecurity/owasp-cheatsheets (bonus, dari pencarian OWASP)
- **Jumlah/ukuran:** 144 baris.
- **Format:** kecil; isi OWASP Cheat Sheet. (Detail kolom belum saya buka penuh.)
- **Topik:** OWASP cheat sheets (defensive guidance) — kecil tapi padat & relevan appsec.
- **Lisensi:** **TIDAK TERKONFIRMASI** (org yang sama pakai `upstream-terms`; OWASP Cheat Sheet aslinya CC BY-SA — artinya **share-alike**, perlu hati-hati). -> **cek manual.**
- **Kecocokan:** **RENDAH-SEDANG.** Terlalu kecil untuk berdiri sendiri, dan lisensi upstream (CC BY-SA) bisa menular. Opsional.

---

## Ringkasan Lisensi

| Dataset | Lisensi | Status |
|---|---|---|
| Trendyol/Trendyol-Cybersecurity-Instruction-Tuning-Dataset | apache-2.0 | ✅ AMAN |
| AlicanKiraz0/Cybersecurity-Dataset-Fenrir-v2.1 | apache-2.0 | ✅ AMAN |
| CyberNative/Code_Vulnerability_Security_DPO | apache-2.0 | ✅ AMAN |
| shahrukh95/OWASP-and-NVD-question-answer-dataset | (kosong) | ⚠️ tidak terkonfirmasi — cek manual |
| Isamu136/penetration_testing_scraped_dataset | (kosong) | ⚠️ tidak terkonfirmasi + risiko hak cipta scraping |
| CIRCL/vulnerability | (kosong) | ⚠️ tidak terkonfirmasi (CVE/NIST umumnya publik) |
| LANA-CyberSecurity/cybersec-reasoning-merged | upstream-terms (klaim Apache-2.0), gated | ⚠️ cek manual |
| LANA-CyberSecurity/owasp-cheatsheets | upstream-terms (OWASP = CC BY-SA?) | ⚠️ cek manual, risiko share-alike |

---

## REKOMENDASI AKHIR

Pilih **2-3 dataset yang lisensinya sudah pasti apache-2.0** untuk digabung dulu:

### 1. AlicanKiraz0/Cybersecurity-Dataset-Fenrir-v2.1 (PILIHAN UTAMA)
- **Alasan:** lisensi apache-2.0 (aman komersial/riset), format chat `system/user/assistant` siap pakai untuk Llama-3.1, volume besar (~100k), dan paling menyentuh web/appsec (OWASP Top 10, SSRF, secure coding, IAM). Paling nyambung dengan tujuanmu.

### 2. Trendyol/Trendyol-Cybersecurity-Instruction-Tuning-Dataset (PELENGKAP)
- **Alasan:** apache-2.0, format chat triple identik dengan Fenrir (gampang digabung), 53k baris, menambah keberagaman domain (threat intel, IR, cloud). Karena topik overlap dengan Fenrir, lakukan **dedup/semantic-dedup** setelah merge supaya tidak redundan.

### 3. CyberNative/Code_Vulnerability_Security_DPO (OPSIONAL, untuk ketajaman XSS/SQLi/cmd-injection di level kode)
- **Alasan:** apache-2.0, langsung menyasar SQLi/XSS/command injection di level kode. Volume kecil (4.6k) dan formatnya DPO — pakai kalau kamu mau (a) contoh "kode aman vs rentan" untuk SFT (ambil `question`+`chosen`), atau (b) tahap preference/DPO terpisah.

**Kesimpulan:** mulai dari **Fenrir + Trendyol** (dua-duanya apache-2.0, format chat, tinggal normalisasi ke template chat Llama-3.1 + dedup). Tambahkan **CyberNative DPO** kalau butuh dorongan di payload/kode. Tahan dulu shahrukh95 OWASP-NVD, CIRCL, Isamu136, dan LANA sampai lisensinya dikonfirmasi manual — khususnya Isamu136 (scraping) yang paling berisiko.

---

## Cara Load Nanti (JANGAN dijalankan sekarang — hanya referensi)

```python
from datasets import load_dataset

# Pilihan aman (apache-2.0):
fenrir   = load_dataset("AlicanKiraz0/Cybersecurity-Dataset-Fenrir-v2.1", split="train")
trendyol = load_dataset("Trendyol/Trendyol-Cybersecurity-Instruction-Tuning-Dataset", split="train")
dpo      = load_dataset("CyberNative/Code_Vulnerability_Security_DPO", split="train")

# Yang perlu verifikasi lisensi dulu sebelum dipakai:
# load_dataset("shahrukh95/OWASP-and-NVD-question-answer-dataset", split="train")
# load_dataset("CIRCL/vulnerability", split="train")
# load_dataset("LANA-CyberSecurity/cybersec-reasoning-merged", split="train")  # gated
```

**Langkah normalisasi yang disarankan (nanti):** map ke satu skema chat (`system/user/assistant`) -> gabung -> dedup (exact + near-dup, mis. MinHash/embedding) -> filter kualitas & bahasa (Fenrir/Trendyol EN-only) -> cek keseimbangan topik supaya CVE/CIRCL tidak mendominasi kalau jadi dipakai.
