# LESSONS — Riset Web: AI Bug Hunter State-of-Art (validasi + arah)

## Konteks
User minta riset web gimana orang bikin AI bug hunter, cari solusi 3 masalah kita
(halusinasi/FP, cold-start target asing, LLM 7B kecil). Subagent riset (Claude) via WebFetch
(WebSearch rusak di env). Semua klaim bersumber (URL/arxiv).

## VALIDASI BESAR: pendekatan kita SEJAJAR pemain top
1. **By-evidence = best practice juara dunia.**
   - XBOW (#1 HackerOne, 1060 bug): "validators" verifikasi eksekusi nyata (XSS dicek headless
     browser beneran). Mereka: "automation long struggled with FP" -> presisi > deteksi.
   - Big Sleep (Google P0, 0day SQLite via Gemini): anti-halusinasi = CRASH nyata di debugger
     (SIGABRT), bukan klaim teks. Tools: debugger_run + report_success.
   - => prinsip by-evidence kita (artefak uid=/PoC eksekusi) = persis diferensiasi mereka. KEUNGGULAN.
2. **"Naik 32B bukan jawaban" TERBUKTI.**
   - Kang (arXiv:2404.08144): GPT-4 tanpa desc CVE = 7%, DGN desc CVE = 87%. Model kecil mentah = 0%.
     => konteks/retrieval NGALAHIN ukuran model. Persis temuan [[naik-model-32b-bukan-jawaban]].
   - xOffense (arXiv:2509.13021): Qwen3-32B + fine-tune CoT + orkestrasi multi-agent = saingi
     sistem besar, lebih murah. RESEP MEREKA = RESEP KITA (7B fine-tune + tools + run_code + orkestrasi).
3. **"Nyipta dari nol mentok" = keputusan desain BENER.**
   - Big Sleep "variant analysis": SENGAJA nggak nyuruh AI dari nol, kasih bug lama sbg titik awal
     ("mengurangi ambiguitas"). => persis bank-pengalaman + seeder kita [[qc21-bank-pengalaman]].
4. **Target asing SUSAH buat SEMUA orang.** SOTA CVE-Bench ~13% (arXiv:2503.17332); zero-day
   PenForge 30%. => AI kita gagal di ginandjuice = NORMAL, bukan kegagalan khas kita.

## Tool/pendekatan penting (bersumber)
- XBOW https://xbow.com/blog/top-1-how-xbow-did-it (validators, headless-browser verif, SimHash dedup)
- Vulnhuntr https://github.com/protectai/vulnhuntr (call-chain analysis source code, nemu CVE 0day
  nyata Ragflow/Langflow; confidence score 8+; CATATAN: "open-source LLM susah structured output")
- Big Sleep https://projectzero.google/2024/10/from-naptime-to-big-sleep.html (variant analysis + debugger)
- PentestGPT https://github.com/GreyDGL/PentestGPT (Pentesting Task Tree anti-nyasar; 3 sesi LLM)
- CAI arXiv:2504.06017 (multi-agent 15+ spesialis, juara CTF)
- Kang arXiv:2404.08144 (one-day, retrieval=penentu), 2406.01637 (HPTSA team zero-day)
- xOffense arXiv:2509.13021 (Qwen3-32B fine-tune CoT + orkestrasi = SOTA-murah; PALING relevan kita)
- VulnBot arXiv:2501.13411 (Penetration Task Graph), attack-tree MITRE arXiv:2509.07939 (batasi reasoning)
- GPTLens arXiv:2310.01152 (auditor vs critic; randomness naikin benar TAPI naikin FP -> butuh critic)

## 5 IDE KONKRET (urut dampak)
1. [BARU] **Critic-pass terpisah sebelum verdict** (GPTLens + XBOW validators): LLM pass KEDUA
   berperan critic yg tugasnya cuma NOLAK ("artefak ini bukti nyata? ragu -> reject"). Murah,
   nurunin FP pada artefak ambigu. Kita punya by-evidence tapi BELUM critic-agent eksplisit.
2. [PERKUAT] **Bank-pengalaman sebagai RAG "variant analysis"**: isi dgn CVE-desc + nuclei (udah
   diimpor) + skeleton. Target asing -> retrieve varian terdekat sbg titik awal (cara Big Sleep +
   lonjakan 7->87% Kang). Fokus NAMBAH BAHAN, bukan ganti model. Bank/seeder UDAH ADA.
3. [BARU] **Struktur planning eksternal (Task Graph/Tree)**: PTG/PTT/attack-tree sbg state machine
   recon->scan->exploit yg batasi ruang keputusan per tahap. Kompensasi plafon planning 7B tanpa
   naik model (sejalan "chaining via orkestrasi bukan bobot").
4. [PERTIMBANGKAN] **Fine-tune CoT pentest (xOffense)** TAPI buat PRESISI tool-call & recon, BUKAN
   chaining-inisiatif (SFT chaining ke 7B GAGAL, qc20). Chaining = ranah RL/seeder (qc21).
5. [BARU murah] **Dedup target SimHash+imagehash (XBOW)** kalau scaling scan banyak target.

## GABUNG SAMA TEMUAN RECON (gap konkret ginandjuice -> solusi riset)
Lihat [[recon-exploit-bridge]] & LESSONS_recon_ginandjuice.md. Pemetaan:
- Gap: AI nembak param salah (nebak) -> SOLUSI: param-discovery parse-form (recon#4)
- Gap: metode sempit (SQL-error-only, XSS-svg-only) -> boolean-diff count + JS-breakout mutator (recon#1,2)
- Gap: FP/artefak ambigu -> critic-pass (riset#1)
- Gap: planning 7B lemah -> task-graph orkestrasi (riset#3)

## HAL KONTRA-INTUISI
- Target asing susah buat SEMUA (SOTA 13%) -> ekspektasi realistis.
- Pemain top BERGANTUNG verifikasi eksekusi, BUKAN model makin pinter -> by-evidence = keunggulan.
- Retrieval ngalahin ukuran (7->87% cuma gara2 desc CVE) -> investasi bank/RAG > naik model.
- Variant-analysis > dari-nol, DISENGAJA Project Zero -> desain kita bener.
- Project Zero jujur: "target-specific fuzzer kemungkinan sama efektif" -> AI = PELENGKAP, bukan pengganti.
