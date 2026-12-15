# LESSONS — Mode Live-Asing: AI NEMBUS target asing (ginandjuice) PERTAMA KALI

## BREAKTHROUGH (2026-12-15)
AI scanner kita (7B) AKHIRNYA nembus target ASING beneran (ginandjuice.shop PortSwigger)
setelah berkali gagal (5/5 not_confirmed sebelumnya).

HASIL: `verdict=vulnerable custom=True tries=1 flags=custom_exploit_confirmed bank+1`
- vuln_class: xss_live_reflected (XSS di searchTerm via JS-breakout)
- TRACE: get_body_summary (recon, parse param searchTerm) -> run_code seeder ->
  `XSS_REFLECTED_RAW param=searchTerm ctx=js-breakout` -> custom_exploit_confirmed. FP 0.

## KUNCI: MODE LIVE-ASING (hapus preset -> paksa run_code)
Flag `--live-mode` di scan_agentic: HAPUS TOTAL preset injeksi dari A.TOOLS
(test_param/test_cmd_inject/test_idor/test_login/test_cookie_jwt/test_mass_assignment/test_graphql)
+ override A.SYSTEM ("preset dihapus, cuma recon + run_code"). AI nggak punya pilihan lain -> run_code seeder.
Lab lokal JANGAN pakai (preset lokal masih berguna) -> opt-in flag.

## PELAJARAN BESAR (konfirmasi telak)
- **Masalah = DISPOSISI, bukan kemampuan.** Metode (param-discovery + boolean-diff + JS-breakout)
  udah kebukti nembus manual. Yang bikin AI gagal = dia NYANGKUT preset test_param, nggak mau
  pindah ke run_code. Begitu preset DIHAPUS (bukan di-disable, bukan di-nudge) -> AI langsung nembus
  tries=1. => "galak di kandang" = AI milih jalur hafalan; paksa jalur bener -> menang.
- **Nudge/disable NGGAK cukup buat 7B; HAPUS tool baru cukup.** Sebelumnya: kill-preset (return
  false + note tegas) -> AI TETAP manggil preset. Hapus total dari TOOLS -> unknown-tool ->
  AI TERPAKSA run_code. Konsisten riset: model kecil butuh STRUKTUR yg MAKSA, bukan arahan.
- **Rantai riset->recon->terapan KEBUKTI**: param-discovery (nemu searchTerm) + metode baru
  (JS-breakout dari recon) + mode live-asing (maksa run_code) = NEMBUS. Tiap bagian perlu.

## Konsisten temuan lama
- Seeder dulu butuh "maksa" (kerangka konkret + target pasti). Mode live-asing = bentuk "maksa"
  paling kuat (hapus alternatif). Sama polanya: 7B butuh dipaksa, bukan diarahkan.
- "Orkestrasi > bobot": kemampuan nembus target asing muncul dari ORKESTRASI (hapus preset +
  seeder + param-discovery saat scan), bukan dari model lebih pinter. Konsisten seluruh qc21.

## File
- scan_agentic.py: flag --live-mode (hapus preset dari TOOLS + override SYSTEM)
- Bukti: reports/live_mode.json (vulnerable, xss_live_reflected, custom=True, tries=1, FP 0)

## Arah lanjut (opsi)
- Mode live-asing default buat semua target NON-localhost (auto-detect).
- Tambah kelas run_code seeder (SQLi boolean udah ada; tambah SSTI/LFI/cmdi-live).
- Panen: XSS searchTerm masuk bank (bank+1) -> target serupa makin cepat.
- Ide riset belum: critic-pass, task-graph formal, CoT-finetune.
