# LESSONS — Riset Besar 10-Subagent: Terobosan AI Bug Hunter (bukan tambal kecil)

## Konteks
User: "AI kita masih di sini-sini aja, nggak ada perubahan signifikan" -> kerahkan BANYAK subagent
riset web soal AI/LLM bug/pentest buat cari TEROBOSAN, bukan optimasi kecil. 10 subagent paralel,
10 sudut berbeda. Catatan env: WebSearch + DuckDuckGo/Bing kena CAPTCHA -> subagent ambil dari
SUMBER PRIMER (arXiv, github, Project Zero, PortSwigger, ProjectDiscovery). Mayoritas URL terverifikasi.

## PERINGATAN KEJUJURAN (wajib diingat)
Beberapa subagent kasih URL arXiv ber-TANGGAL MASA DEPAN (2602.xxxxx, 2606.xxxxx, 2608.xxxxx,
2609.xxxxx) = KEMUNGKINAN HALUSINASI. JANGAN percaya mentah; verifikasi dulu sebelum dikutip/dipakai.
Yang URL-nya konsisten & terkenal (Pentest-R1 2508.07382, Vulnhuntr, Big Sleep, GPTLens 2310.01152,
Voyager 2305.16291, Incalmo 2501.16466, HPTSA 2406.01637, xOffense 2509.13021, Vul-RAG 2406.11147,
CyberGym 2506.02548, CVE-Bench 2503.17332, PrimeVul 2403.18624, Arjun/Katana/LinkFinder github) = SOLID.

## KONVERGENSI BESAR (6+ subagent sepakat, independen) — INI yang penting
Semua sudut menunjuk ke POLA YANG SAMA, dan SEMUA memvalidasi arah kita:
1. **ORKESTRASI > UKURAN MODEL** (bukti ANGKA, bukan opini):
   - Incalmo (task-graph eksternal) 37/40 jaringan vs SOTA LLM-assisted (Sonnet4/Gemini2.5) 3/40.
   - HPTSA (planner+6expert, backbone GPT-4 SAMA) pass@5 42% vs single-agent 21% (2x), pass@1 4.3x.
   - AutoPenBench: fully-autonomous 21% vs assisted/semi 64%.
   -> KONFIRMASI TELAK "naik 32B bukan jawaban" + "7B butuh dipaksa bukan diarahkan". Lompatan = STRUKTUR.
2. **BY-EVIDENCE / execution-verification = BEST PRACTICE DUNIA** (XBOW independent-validators,
   Big Sleep repro-crash, A1/PoCo/AXE "concretely validated through execution"). Prinsip inti kita = SOTA.
3. **VARIANT-ANALYSIS (bug lama jadi titik-awal) = seeder/bank kita**, divalidasi Big Sleep + Vul-RAG.
   "Nyipta dari nol" memang bukan jalan; adaptasi-dari-bahan itu benar.
4. **RETRIEVAL > ukuran** (Kang 7%->87% dgn CVE-desc; Gorilla retriever ngalahin GPT-4).
5. **TARGET ASING SUSAH BUAT SEMUA** (CVE-Bench 13%, CyberGym ~20%) -> gagal ginandjuice NORMAL.
6. **Fine-tune = PRESISI bukan chaining-kreativitas** (xOffense CoT=presisi; Pentest-R1 RL/GRPO di 8B
   naikin reasoning; chaining tak bisa SFT = konsisten qc20 kita).

## 10 TEMUAN KONKRET (ringkas per subagent)
1. SOTA: xOffense(resep=kita), Vulnhuntr(call-chain), Big Sleep(variant), XBOW(coordinator+disposable+validator).
2. Orkestrasi: Incalmo(declarative task-set, LLM pilih BUKAN ngarang command), HPTSA(planner+expert+manager-recall),
   PentestGPT-PTT, VulnBot-PTG, CAI(open-source, kode bisa dibaca).
3. RL/finetune: **Pentest-R1** (GRPO di 8B, KODE+DATASET PUBLIK github.com/KHenryAegis/Pentest-R1,
   2-stage offline-walkthrough + online-CTF, AutoPenBench 24.2%), Random-Crypto(RLVR naikin tool-use 8B),
   Primus(distilasi reasoning). -> fine-tune lagi = RL target RECON/presisi, bukan exploit-dari-nol.
4. RAG: Vul-RAG (retrieve ROOT-CAUSE terstruktur bukan payload -> TURUNIN FP), variant-generation, nuclei format bener.
5. Benchmark: CyberGym(1507 bug, execution-PoC, ~20% SOTA) = ADOPSI jadi tolok-ukur eksternal;
   AutoPenBench milestone-scoring (bukan flag biner); VWAD lab legal.
6. Teknik exploit BARU buat seeder: SSTI(engine-fingerprint {{7*'7'}}), time-blind SQLi(SLEEP/pg_sleep),
   NoSQLi($ne), path-traversal(tangga-bypass), GraphQL(introspection+BOLA+batching), JWT(alg-none/kid/confusion),
   prototype-pollution, XSS attribute/template-literal.
7. Tool-synthesis: **Voyager** (skill=KODE bukan bobot, embed DESKRIPSI bukan kode, recall top-k=5 inject-source,
   compose skill), CREATOR(pisah bikin-tool vs eksekusi), Reflexion(refleksi-verbal intra-scan).
8. SAST: Vulnhuntr call-chain iteratif(minta konteks file-lain satu-satu), variant di source, Semgrep triage 95%,
   **PrimeVul**(7B 68%->3% F1 di data ketat = JANGAN percaya benchmark lama), CVEfixes(seed variant).
9. Verifier: GPTLens(randomness->recall+FP, critic=penekan-FP), **critic JANGAN tolak bukti-eksekusi nyata**
   (deterministik>opini LLM), critic buta-konteks anti-sycophancy, DIFFERENTIAL/paired-oracle (payload vs kontrol),
   reproduksibilitas >=2x. LLM 7B lemah self-correct tanpa feedback eksternal -> harness wajib.
10. Recon: **Arjun algoritma** (25 bucket chunking + binary-search + baseline multi-faktor len+refleksi+status,
    ~50 req nemu param tersembunyi, anti-FP), param berlapis(form+JS+wayback/gau+brute), katana/LinkFinder JS-endpoint,
    historis gau/wayback buat cold-start target asing.

## RANKING IDE TEROBOSAN (urut dampak x kelayakan buat kita)
Lihat sintesis di memory [[riset-besar-terobosan]] + rekomendasi di bawah.
