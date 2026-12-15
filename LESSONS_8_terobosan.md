# LESSONS — 8 Terobosan Diterapkan (hasil riset 10-subagent)

## Konteks
User "garap semua" (8 ide ranking dari [[riset-besar-terobosan]]). Dikerjakan SERIAL di B200
(user pilih, biar nggak tabrakan file). Semua by-evidence (FP=0), non-destruktif, sandbox terkunci.
Urut murah->berat. 8/8 SELESAI + teruji. Commit: a572f97, 6c3cbe1, d8ec6eb, 48c4905, 15b2a68, 283eb7e, 9428edc.

## RINGKAS PER IDE (file + uji)
**#1 Arjun param-discovery** (recon_arsenal.arjun_code): chunking 12-bucket + binary-search +
baseline multi-faktor (status+len+refleksi) -> nemu param TERSEMBUNYI, hemat request. Nutup gap
"nembak param salah". Teruji: param dikit->Arjun muncul di seeder_live.

**#2 Seeder 8-kelas baru** (recon_arsenal): SSTI(engine-fp {{7*'7'}}), time-blind SQLi(SLEEP/pg_sleep),
NoSQLi($ne), path-traversal(tangga-bypass->/etc/passwd), GraphQL(introspection), JWT(alg-none),
proto-pollution, XSS-attribute/template. Semua kode-lengkap run_code, marker artefak unik. 9 generator compile OK.
Integrasi: experience_bank.seeder_live._extended_arsenal_block (satu kelas per giliran).

**#6 Verifier+**: 7 marker arsenal dikenali harness (_custom_exploit_evidence) + masuk critic-skip
(_DETERMINISTIC_MARKERS). time-blind diperkuat DIFFERENTIAL: konfirmasi delay 2x + kontrol SLEEP(0)
harus cepat (anti-FP jitter). Teruji: 7 marker->confirmed, FAKE->rejected.

**#3 Task-graph PENUH** (agentic_selfplay_vllm._task_phase + _phase_prompt): state-machine
RECON->MAP->EXPLOIT->VERDICT. Lengkapi gate recon-first (larangan keras) dgn penuntun arah per-fase.
Teruji transisi: kosong->RECON, recon-only->MAP, recon+params->EXPLOIT, flag->VERDICT.

**#4 Variant-RAG** (experience_bank): exp_save tambah tech_fingerprint + description; exp_recall skor
+1.5 kalau fingerprint cocok hint (nangkep teknik MIRIP walau target_kind beda = variant-analysis).
Backward-compatible. Teruji: hint time-blind->SQLi fingerprint naik lintas target_kind.

**#5 Call-chain SAST** (code_scan.with_callees + confidence-threshold + deser): LLM dpt konteks
fungsi callee same-file (data-flow source->sink, Vulnhuntr); PoC cuma jalan kalau confidence>=7;
kelas baru deserialization (pickle __reduce__->os.system('id'), poc_sandbox.build_deser_poc).
Payload pembuktian HARNESS, bukan LLM. Teruji: callee tersertakan, deser PoC compile.

**#8 Milestone scoring** (scan_metrics.py): metrik bertahap deterministik (reachable->recon->params->
attempted->signal->artefact 0-6) ganti flag-biner. aggregate + fp_rate(ground-truth VAmPI) + CLI.
Teruji di selfplay nyata: 120 ep avg 5.61/6, 76 artefak. Hook di scan_agentic._summarize.

**#7 RL presisi-recon** (train_qc21_rl_f6_recon.py): GRPO basis f2, reward=MILESTONE SHAPING
(#8 dipakai sbg reward!): hadiahi recon-first/param-presisi -> gradient halus walau belum artefak.
Resume f2 (jaga juara). by-evidence tetap (FP -0.5). SMOKE LULUS: std reward 0.15-0.30 (ADA
GRADIENT, beda f5 no-gradient), FP=0, reward bertingkat. Training penuh BELUM (keputusan GPU-hour).

## PELAJARAN KUNCI
1. **SINERGI #8->#7**: milestone scoring (buat ukur jujur) ternyata jadi REWARD-SHAPING buat RL ->
   kasih gradient di recon yg sebelumnya sparse. Ini yg bikin f5 gagal (no-gradient); f6 smoke ada gradient.
2. **Semua by-evidence terjaga**: tiap kelas baru punya marker UNIK + differential/reproducible ->
   FP=0 di semua uji. Konsisten prinsip inti.
3. **Orkestrasi+amunisi, bukan model gede**: 7 dari 8 ide = amunisi/orkestrasi (deterministik, non-ML).
   Cuma #7 yg training, itupun target PRESISI-recon bukan exploit-dari-nol (konsisten "plafon 7B").
4. **HARNESS tetap pemutus payload** (#5): model cuma nunjuk kelas+fungsi, payload pembuktian dari harness
   (anti rm-rf/). Sandbox terkunci buat semua eksekusi.
5. **BELUM uji e2e penuh** (dgn model + semua kelas live): logika tiap komponen teruji terpisah; uji
   gabungan di target nyata (ginandjuice + lab) = langkah lanjut. Training RL penuh = butuh konfirmasi.

## LANGKAH LANJUT (belum, nunggu user)
- Uji e2e: scan ginandjuice + lab dgn semua fitur nyala (cek arsenal kepakai, milestone kerekam, FP 0).
- Training RL f6 penuh (200 iter) -> merge -> uji vs f2 (jaga juara, stop-dini kalau regresi).
- CyberGym dataset download (benchmark eksternal jujur).
- Verifikasi URL arxiv masa-depan dari subagent (kemungkinan halusinasi).
