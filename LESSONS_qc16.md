# Pelajaran Putaran 16 (qwen_coder16) — JUARA BARU 🏆

## Ringkasan
qc16 **mengalahkan qc13** (juara lama) jadi model terbaik: resep pemenang qc13 + 1 tool baru (GraphQL) + buang semua racun putaran 14/15.

## Hasil smoke (120 episode, conc 32)
| Metrik | qc16 🏆 | qc13 | qc14 | qc15 |
|---|---|---|---|---|
| flag-true rate | **34,2%** (41/120) | 30,8% | 23,3% | 14,2% |
| False Positive | 1 (borderline) | 0 | 1 | 1 |
| loop/kejebak | 10,8% (13) | ~8% | — | 19,2% |
| verdict ngaco | 0 | 0 | 0 | 0 |
| ngarang tool | 0 | 0 | 0 | 0 |
| baca-flag bener | 98% (40/41) | 97% | 100% | 100% |
| GraphQL info_leak | ✅ 2× | ❌ | ❌ | 2× |
| multi-bug | ✅ 1 | — | — | 0 |
| pengetahuan eksternal | utuh | utuh | utuh | utuh |

eval_loss: 0.2446 → 0.2097 → **0.1956** (best). **Catatan: eval_loss qc16 (0.1956) LEBIH TINGGI dari qc13 (0.1544) tapi perilakunya LEBIH BAGUS.** Bukti ke-sekian: eval_loss ≠ perilaku. Yang nentuin juara = smoke test.

## Akar masalah qc14 vs qc15 (didiagnosis sebelum perbaikan)
Keduanya net-negatif vs qc13, TAPI SEBAB BEDA:

### qc14 gagal karena DATA (racun GOLD)
- mix14 nyisipin **564 contoh "GOLD baca-flag" (20,4%)**: system prompt pendek + user kasih TOOL RESULT jadi ("Based ONLY on it, respond with your final JSON verdict") + assistant langsung jawab verdict.
- Efek: model jadi **PEMBACA FLAG, bukan PENCARI BUG**. baca-flag 100% tapi flag-true anjlok + over-eager (FP).
- Bukti: mix13 punya 0 GOLD + 1906 contoh proses penuh; mix14 cuma 855 proses.
- **PELAJARAN: JANGAN pisahkan "baca flag" dari "proses cari bug". Baca-flag harus jadi bagian transcript proses penuh, bukan contoh 2-turn terpisah.**

### qc15 gagal karena HARNESS (loop-guard beracun)
- mix15 komposisinya HAMPIR IDENTIK mix13 (0 GOLD) → datanya bener. Biangnya harness.
- loop-guard baru `tool_spam` (tool sama dipanggil >=4x tanpa flag → REFUSE) **kepicu 31× (vs qc13 17×)**.
- Efek: ngusir model dari `test_param` (0,34×/ep vs qc13 0,85×/ep) ke `run_code` (1,2×/ep vs 0,65×). Model jadi "banyak mikir, sedikit nembak".
- **PELAJARAN: JANGAN pasang guard yang nge-REFUSE tool pemicu-bug (test_param). Kalau mau cegah spam, kecualikan tool pemicu-bug.**

## Yang dilakukan di putaran 16 (perbaikan)
1. **Buang loop-guard `tool_spam`** (revert ke v13: cuma sisakan `repeated` duplikat-identik 2x + `probe_spam`).
2. **Buang tool SSTI & SSRF** (target XVWA lemah, nggak evaluasi payload → nggak reliable).
3. **Pertahankan tool GraphQL** (satu-satunya tool putaran 15 yang verified kerja: DVGA introspection → info_leak_confirmed).
4. **mix16 = komposisi mix13 murni** (agentic 47% / ext 27% / 8-pilar 26%), **0 GOLD**, + seed GraphQL fokus.

## Error teknis putaran 16 + fix
- **converter `build_agentic_dataset.py` reject semua contoh GraphQL "invented_tool"**: VALID_TOOLS belum punya `test_graphql`. FIX: tambah `test_graphql` ke VALID_TOOLS. (Pola sama persis bug smoke_analyze VALID set dulu — tiap tambah tool, update SEMUA whitelist: harness GUARD, smoke_analyze, converter VALID_TOOLS.)
- **1 contoh GraphQL dari find16 nggak cukup** (model qc13 jarang pakai tool yg dia nggak kenal). FIX: `seed_graphql16.py` — self-play fokus 40 episode ke target DVGA graphql → 14 vuln → 16 contoh proses GraphQL masuk dataset.
- **Monitor grep eval_loss gagal nangkep** (TRL versi ini nggak print eval_loss ke stdout). FIX: baca eval_loss dari `checkpoint-N/trainer_state.json` (`log_history` → entri dgn `eval_loss`).

## FP qc16 (1, borderline)
Target Mutillidae: model bikin evidence open_redirect tapi transcript cuma 2 step (get_headers + get_body_summary 500) — **nggak ada test_param yang micu flag**. Over-eager dari pengetahuan. Cuma 1/120 (0,8%). Trade-off layak: +3,4% flag-true & kelas GraphQL baru vs 1 FP borderline.

## Urutan model (per 14 Des 2026)
**qc16 JUARA (0.1956, flag-true 34,2%, loop 10,8%, FP 1, +GraphQL)** > qc13 (0.1544, 30,8%, FP 0) > qc12 > qc11 > qc10 (37,3% tapi FP) > qc14 > qc15.
Backup: wasabi:b200/havoc0x-qwen-coder{10..16}/.
