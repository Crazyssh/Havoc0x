# LESSONS — Recon→Exploit Bridge (uji "deteksi tech -> pilih serangan")

## Tujuan (insight user)
"AI harus DETEKSI situs ini pakai tech apa dulu, baru mikir exploit mana yg cocok."
Uji apakah recon nuclei (deteksi tech) di bank beneran NGARAHIN pilihan exploit,
bukan cuma numpuk nganggur.

## Hasil (2026-12-15)
- Sebelum fix: scan DVWA (preset cmdi dimatiin) = **not_confirmed** 2 tries.
- Sesudah fix: scan DVWA = **vulnerable, custom=True, tries=1** (sekali tembus),
  artefak nyata (custom_exploit_confirmed, anti-FP harness), bank +1.

## GAP yang ketemu (penting)
Recon nuclei MENENGGELAMKAN exploit berkode di `exp_recall`.
- Bank DVWA (target_kind=cmd-injection-post-auth) punya: 1 exploit cmdi BERKODE
  (login+user_token+;id) + BANYAK recon nuclei (fingerprint, info-leak, misconfig)
  yg ke-map ke target_kind sama.
- Skor lama: cuma +2 target_kind match -> recon numpuk, exploit cmdi KEDORONG keluar
  top-k. Prompt cuma dapat `misconfig nuclei:dvwa-setup` (deteksi, BUKAN exploit).
- Recon-bridge muncul TAPI nggak ada senjata di belakangnya -> model gagal.

## FIX
### 1. exp_recall: exploit BERKODE prioritas, recon diturunin
- +3 kalau punya kode exploit nyata (`import`/`requests.`) -> exploit kebukti PALING berharga
- -1 kalau vuln_class `recon-*` -> recon = jembatan, bukan senjata; jgn nenggelamin exploit
- Hasil: exploit cmdi naik ke #1 recall (skor 5: +3 kode +2 tk), recon turun.

### 2. experience_prompt: recall luas lalu dibagi
- recall k=6 (bukan k=2) -> lalu ambil 2 EXPLOIT teratas + 2 RECON teratas
- Jamin exploit berkode KEBAWA ke prompt DAN recon tetap jadi bridge.

### 3. [RECON] block (dari sesi ini)
- Pisah recon dari exploit di prompt. Tampilkan "target detected running/exposing: X"
  + "Use that to CHOOSE the exploit that fits this tech/stack".
- Buat target DIKENAL (exploit persis-cocok ada) -> pakai exploit langsung (recon diam).
- Buat target BELUM dikenal -> recon-bridge ngarahin pilih exploit. Dua-duanya bener.

## PELAJARAN
- **Recon nggak boleh ngalahin exploit di recall.** Deteksi itu jembatan ke senjata,
  bukan gantiin senjata. Ranking recall HARUS: exploit-berkode > recon-deteksi.
- **Nuclei nyumbang BANYAK recon** (fingerprint/info-leak) yg ke-map target_kind sama ->
  gampang numpuk & nenggelamin. Perlu skor eksplisit misahin peran.
- **Uji jujur = preset auto-flag dimatiin** (test_cmd_inject/test_param/dll). Kalau nyala,
  model ambil jalan gampang, recall+recon nggak keukur. (Konsisten aturan [[qc21-bank-pengalaman]])
- Model kadang adaptasi ke exploit LAIN yg ke-recall (di sini pakai sqli_dump, bukan cmdi) —
  tetap sah krn artefak nyata + confirmed. Recall multi-exploit = bahan adaptasi.

## File
- `experience_bank.py`: `exp_recall` (skor kode+3/recon-1), `experience_prompt`
  (recall k=6, bagi 2 exploit + 2 recon, [RECON] block).
- Uji: reports/recon_bridge_test2.json (vulnerable, custom=True, tries=1).
