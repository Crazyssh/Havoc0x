# LESSONS — Scan Web-Live Internet (target asing legal: PortSwigger)

## Konteks (user: "supaya bisa test web live gimana?")
User mau scan web live di INTERNET (bukan DVWA lokal). Pilih target legal:
ginandjuice.shop (lab resmi PortSwigger, udah di-whitelist sandbox).

## KEAMANAN (batas keras, WAJIB)
Scan/serang internet LEGAL cuma kalau: (1) milik sendiri, (2) lab legal yg disediakan
buat ditembak (PortSwigger/HTB/dll), (3) izin tertulis (bug bounty scope/kontrak pentest).
Nyerang situs orang tanpa izin = ILEGAL (UU ITE/CFAA). Whitelist sandbox (ALLOWED_HOSTS)
justru pelindung: AI nggak bisa nembak host di luar daftar. Nambah host = cuma kalau legal.
Target preset = yg KITA kasih di file target (AI nggak milih target sendiri). run_code =
whitelist sandbox. Dua lapis aman.

## Hasil (2026-12-15)
Scan ginandjuice.shop (5 endpoint: /, /catalog, /catalog/product?productId=1, /login, /blog):
- v1 (sebelum fix): 5/5 not_confirmed, **steps=2** (AI nyerah cepat, buta)
- v3 (setelah recon-asing fix): 5/5 not_confirmed, **steps=4-6** (AI recon dulu + lebih gigih)
Infra web-live JALAN (request nyampe, aman, legal). Tapi BELUM nembus target asing canggih.

## GAP ketemu & fix
### Masalah: AI nempelin resep DVWA ke target asing
Bank cuma punya exploit lokal (DVWA login.php+user_token, VAmPI). target_kind ginandjuice
= sqli-param / auth-login -> recall ngasih exploit DVWA (target_kind BEDA: sqli-union-param,
cmd-injection-post-auth). AI dikasih resep DVWA, tempelin ke target JSON-API React/Angular
-> gagal -> nyerah 2 steps.

### FIX: recon-asing di experience_prompt (experience_bank.py)
- Deteksi `has_exact_exploit`: ada exploit recall yg target_kind PERSIS sama target skrg?
- Kalau NGGAK (semua resep dari target lain) -> blok [ASING]: "resep ini dari stack BEDA,
  JANGAN paste as-is. Recon THIS live target dulu (get_headers/get_body_summary) biar tau
  tech/endpoint/auth asli, baru ADAPTASI. Reason dari recon target INI, bukan dari memori."
- `did_live_recon`: kalau udah recon live, berhenti dorong recon, fokus adaptasi.
HASIL: steps 2 -> 4-6 (AI recon dulu + lebih terarah). Perbaikan nyata walau belum tembus.

### BUG: TypeError NoneType + str (crash)
Model kadang output JSON tanpa field "tool" (tname=None) -> `sig = tname + "|"` crash.
Muncul lebih sering dgn prompt [ASING] yg lebih kompleks. FIX: kalau tname kosong, minta
model format bener (JSON dgn tool valid), jgn crash. (Bug pre-existing, kebetulan kena.)

## PELAJARAN BESAR
- **Infra web-live != kemampuan nembus.** Request nyampe & aman itu gampang; nembus target
  ASING canggih (PortSwigger-grade) itu yg susah. Jangan keliru "bisa scan" = "bisa nembus".
- **Target asing = cold-start.** Bank kosong-relevan -> AI nggak punya bahan -> nyipta exploit
  canggih dari nol = batas LLM-tanpa-bahan (konsisten 32B=7B, semua temuan sebelumnya).
- **Recon-asing berguna** (steps naik, AI lebih gigih & terarah) TAPI recon doang nggak cukup
  buat nembus — recon ngasih ARAH, bukan SENJATA. Butuh bank/seeder target itu buat tembus.
- **DVWA (bank punya resep) tembus; ginandjuice (bank kosong) nggak.** Buktiin lagi: nilai
  bank = PENYELAMAT, bukan pelengkap. Target baru butuh amunisi baru.

## Arah kalau mau nembus target asing (belum dikerjain)
- Bootstrap bank khusus target (manual per-target), ATAU
- Seeder web-live GENERIK (SQLi-param/XSS-refleksi tech-agnostic, bukan khusus DVWA), ATAU
- Impor amunisi PortSwigger-style ke bank.

## File
- experience_bank.py: experience_prompt + blok [ASING] (has_exact_exploit, did_live_recon)
- agentic_selfplay_vllm.py: fix tname None (anti-crash)
- Uji: reports/live_portswigger3.json (steps 4-6, not_confirmed jujur)
