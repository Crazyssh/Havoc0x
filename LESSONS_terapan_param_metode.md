# LESSONS — Terapkan Riset ke AI: Param-Discovery + Metode Baru (SQLi-boolean/XSS-breakout)

## Konteks
Dari riset SOTA + recon ginandjuice, terapkan 2 ide konkret ke AI scanner: param-discovery
parse-form + metode deteksi baru (boolean-diff SQLi, JS-breakout XSS). Target: AI nembus
ginandjuice (SQLi category, XSS searchTerm) yg sebelumnya 5/5 not_confirmed.

## YANG KEBUKTI BERHASIL (manual)
1. **Param-discovery** (experience_bank.py `_params_from` + `_params_from_html`): baca
   `input_names` + `internal_links` dari JSON get_body_summary (bukan nebak). HASIL: nangkep
   `['searchTerm','productId']` di ginandjuice/catalog (bukan tebakan id/q/productId lama).
   PENTING: get_body_summary ngembaliin JSON (input_names key), BUKAN HTML mentah -> parse
   harus baca JSON, bukan cuma regex HTML.
2. **Metode baru** (seeder_live): boolean-diff SQLi (triplet AND1=1/AND1=2 + comment) buat SQLi
   "diam" (no error); XSS svg + JS-breakout backslash (`\';alert()//`).
3. **UJI MANUAL TEMBUS**: jalanin kode seeder (param searchTerm) ke ginandjuice ->
   `XSS_REFLECTED_RAW param=searchTerm ctx=js-breakout` -> `_custom_exploit_evidence` CONFIRMED=True
   (xss_live_reflected), FP 0. **Metode + param = BENER, beneran nembus.**

## SUMBATAN TERAKHIR (belum teratasi): AI 7B NYANGKUT PRESET
- Walau metode kebukti nembus (manual), AI scanner TETAP not_confirmed.
- Trace: recon (get_body_summary) -> `test_param` (preset) -> conclude. steps=3.
- AI **milih preset test_param, NGGAK jalanin run_code seeder** — walau:
  - preset udah di-kill (return false + note tegas "pakai run_code seeder")
  - kode seeder siap-pakai disodorin di nudge
- SEBAB: SYSTEM prompt sangat kuat ngarahin test_param (baris 760/790/884/886/913 semua nyuruh
  test_param + "go straight for test_param"). AI 7B ngikut prompt dominan, susah dibelokin.

## PELAJARAN BESAR (konsisten temuan lama)
- **"Galak di kandang" = disposisi, bukan metode.** Di lab lokal preset cocok -> AI pakai preset ->
  menang. Di target asing preset gagal -> AI TETAP pakai preset (nyangkut) -> kalah. Metode baru
  (run_code seeder) ada & kebukti nembus, tapi AI nggak milih jalur itu.
- **Metode BENER != AI mau pakai.** Kita buktiin metode nembus (manual confirmed), tapi disposisi
  7B milih jalur lama. Ini bukan batas kemampuan (metode jalan), tapi batas DISPOSISI/steering 7B.
- Konsisten riset: model kecil butuh STRUKTUR EKSTERNAL (task-graph) yg MAKSA urutan, bukan sekadar
  nudge/prompt. Nudge gampang diabaikan AI kecil (sama kayak seeder sebelumnya butuh "maksa").

## OPSI LANJUT (belum dikerjain, nunggu user)
1. **Hapus TOTAL preset dari TOOLS + system prompt** pas mode "target asing" -> test_param jadi
   "unknown tool" -> AI TERPAKSA run_code seeder. (risiko: rombak system prompt, bisa rusak lab lokal
   -> perlu mode terpisah "live-asing" vs "lab-lokal".)
2. **Task-graph orkestrasi** (ide riset #3): state machine recon->run_code-exploit yg maksa urutan,
   bukan biarin AI milih. Ini solusi "bener" jangka panjang.
3. **Critic-pass** (ide riset #1): nggak nutup sumbatan ini (ini soal AI nggak nyoba, bukan FP).

## File
- experience_bank.py: _params_from (baca JSON summary), _params_from_html, seeder_live (boolean-diff+js-breakout)
- agentic_selfplay_vllm.py: signature sqli_live/xss_live_reflected (format baru)
- scan_agentic.py: _preset_off note lebih tegas + trace
- Bukti manual: XSS_REFLECTED_RAW searchTerm confirmed (reports via sandbox manual)
