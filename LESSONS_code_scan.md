# LESSONS — Scan Kode Statis + PoC Eksekusi (beda & lebih kuat dari LLMBugScanner)

## Konteks (user minta baca LLMBugScanner/GPTLens-2.0)
LLMBugScanner: Auditor-LLM cari bug di source code, Critic-LLM NILAI temuan (rank
correctness+severity). KELEMAHAN: LLM nilai LLM -> bisa HALUSINASI, nggak ada bukti eksekusi.
User pilih arah "scan source code statis" TAPI dgn "PoC eksekusi (artefak nyata)".

## Hasil (2026-12-15)
Sample 5 fungsi (3 rentan, 2 aman):
- ping_host (cmdi)        -> CONFIRMED uid=65534(nobody)
- read_config (path-trav) -> CONFIRMED root:x:0:0:...
- run_formula (eval)      -> CONFIRMED uid=65534(nobody)
- add_numbers, safe_ping  -> TIDAK di-flag (FP 0)
= 3/3 rentan kebukti via EKSEKUSI, 2/2 aman no-FP. **0 false positive.**

## INTI: kenapa kita lebih kuat dari LLMBugScanner
Mereka: Critic-LLM NEBAK rentan/nggak -> halusinasi mungkin.
Kita: LLM cuma NUNJUK fungsi+kelas, lalu HARNESS JALANIN PoC beneran di container ->
  kode rentan kasih ARTEFAK OS nyata (uid=/passwd), kode aman nggak kasih apa-apa.
  Verdict 'vulnerable' HANYA sah kalau PoC ngehasilin artefak. Teks LLM = ditolak.
  Sama filosofi scan web kita (by-evidence), dibawa ke domain kode statis.

## Arsitektur
- `poc_sandbox.py`: sandbox KEDUA (beda dari sandbox_runner.py). Buat kode statis PoC yg
  BUTUH jalanin OS. Dikurung DOCKER sekali-pakai terisolasi KERAS:
  --network none, --read-only, --tmpfs /tmp, --user 65534(nobody), --memory/--cpus,
  --pids-limit, --rm. os.system JALAN beneran tapi cuma kena container nobody no-net.
  sandbox_runner.py (scan web) TETAP blok subprocess -> JANGAN diubah.
- `code_scan.py`: baca .py -> AST ekstrak fungsi -> LLM tunjuk {vulnerable,vuln_class} ->
  poc_sandbox bikin PoC (fungsi+payload pembuktian) -> jalanin -> verify_artefact -> verdict.

## BUG yang ketemu & fix
1. **NameError: os not defined** — extract_functions cuma ambil body fungsi, import top-level
   file (import os/subprocess) ketinggalan -> PoC fungsi standalone gagal.
   FIX: selipin import top-level ke tiap fungsi sebelum PoC.
2. **Permission denied /poc.py** — temp file mode 0600 (owner ubuntu), container user nobody
   (65534) nggak bisa baca. FIX: os.chmod 0644.
3. **Indentasi PoC rusak** — textwrap.dedent/indent bikin baris campur. FIX: susun template rata kiri.

## PELAJARAN KEAMANAN BESAR
**JANGAN percaya payload dari LLM.** Model sempat kasih payload DESTRUKTIF:
  ping_host -> '; rm -rf /'  |  run_formula -> "__import__('os').system('rm -rf /')"
Kalau dipakai mentah = bahaya (walau di container, tetap salah prinsip). Juga sering
syntax rusak (quote nggak seimbang) -> PoC gagal (false-negative).
FIX: HARNESS yg nentuin payload PEMBUKTIAN non-destruktif (';id' / baca /etc/passwd).
LLM cuma nunjuk kelas+fungsi; payload dari kita. Ini aman DAN konsisten (nggak gagal krn
payload rusak). ATURAN: LLM nunjuk, harness yg eksekusi & nentuin cara buktiin.

## KEAMANAN (dipertahankan)
- Cuma scan kode LAB/REPO SENDIRI (bukan repo luar untrusted tanpa izin user).
- PoC jalan di container terkunci (nobody/no-net/read-only/rm). Host + jaringan aman.
- Payload non-destruktif ditentukan harness (id / baca passwd), BUKAN LLM.
- Kelas yg didukung PoC-eksekusi skrg: cmdi, path-traversal, eval. Kelas lain (SQLi butuh DB,
  XSS butuh browser) nyusul dgn PoC-runner sesuai (mis. sqlite in-container utk SQLi).

## File
- poc_sandbox.py (PoC runner docker + builder + verify_artefact anti-FP)
- code_scan.py (AST ekstrak + LLM tunjuk + PoC verdict by-evidence)
- Uji: reports/code_scan_sample2.json (3 confirmed, 0 FP)
