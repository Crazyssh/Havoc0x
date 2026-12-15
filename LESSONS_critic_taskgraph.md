# LESSONS — Critic-pass (#1) + Task-graph (#3): 2 ide riset SOTA diterapkan

## Konteks
Lanjutan [[riset-ai-bughunter-sota]]: dari 5 ide riset, yang BELUM diterapkan 3. User pilih #1 & #3.
- #1 **Critic-pass** (GPTLens arXiv:2310.01152 auditor-vs-critic + XBOW validators): LLM pass-2 skeptis.
- #3 **Task-graph** (PTG/PTT VulnBot arXiv:2501.13411 + attack-tree arXiv:2509.07939): state-machine maksa urutan.
File: agentic_selfplay_vllm.py (+ scan_agentic.py flag). Backup .precritic.bak & .pretaskgraph.bak.

## #1 CRITIC-PASS — jaring pengaman anti-FP
**Apa:** LLM pass KEDUA berperan critic skeptis, tugasnya CUMA NOLAK artefak ambigu.
**Aman by-design:** critic CUMA bisa MENURUNKAN verdict (vulnerable->not_confirmed), NGGAK PERNAH menaikkan
-> MUSTAHIL nambah FP. Error/timeout -> ACCEPT (jangan bikin false-negative gara2 critic mati).
**Scope sempit:** cuma flag berbasis-TEKS stdout (`custom_exploit_confirmed`, `info_leak_confirmed`,
`anomaly_confirmed`) — yg paling mungkin ketipu teks nyasar. Flag preset deterministik di-SKIP (udah
diverifikasi harness ketat, nggak perlu critic).
**Titik pasang:** `_apply_critic(target, obj, history)` di 2 jalur verdict-final (done normal + force_conclude),
SETELAH verdict-gate `_history_has_flag`. REJECT -> obj verdict=not_confirmed + `_critic_rejected`/`_critic_reason`.
**Uji unit (test_critic.py, 5 kasus): LULUS.**
- REAL uid= OS output -> ACCEPT ("real OS command output") ✅
- REAL XSS reflected mentah -> ACCEPT ("echoed unescaped") ✅
- FAKE "vulnerable" doang -> REJECT ("just the word vulnerable + HTTP status") ✅
- FAKE uid= nyasar di HTML + 500 generik -> REJECT ("Generic 500 error page") ✅
- critic OFF -> ACCEPT (default aman) ✅

## #3 TASK-GRAPH — maksa recon sebelum exploit (kompensasi planning 7B)
**Apa:** state-machine RECON->EXPLOIT. Sebelum recon cukup (min 1 get_headers/get_body_summary sukses),
tool exploit param-spesifik (test_param/test_login/test_cmd_inject/test_idor/test_mass_assignment/
test_cookie_jwt/test_graphql/fuzz) di-REFUSE + diarahin recon dulu. Setelah recon -> bebas.
**Kenapa:** 7B suka nembak exploit BUTA tanpa recon (gap ginandjuice: nembak param salah krn nebak).
Nudge=saran (sering diabaikan); task-graph=GATE KERAS (REFUSE). Konsisten mode-live-asing:
7B butuh STRUKTUR yg MAKSA bukan arahan ([[mode-live-asing-breakthrough]]).
**run_code DIKECUALIKAN** dari gate (seeder live-asing recon sendiri di dalam kodenya) -> mode
live-asing nggak ketahan. Cuma nahan step<=3 (recon dini), nggak ganggu chain multi-step.
**Titik pasang:** `_task_graph_refuse(tname, history, step)` di dispatch tool (sebelum TOOLS[tname]).

## Opt-in / matiin
- Default: KEDUA nyala. Env `CRITIC_PASS=0` / `TASK_GRAPH=0`, atau flag `--no-critic` / `--no-task-graph`.
- scan_agentic set env SEBELUM import agentic (dibaca module-level).

## Uji end-to-end (ginandjuice, critic+task-graph nyala)
**KASUS REGRESI penting (ketemu & difix):** scan pertama -> verdict ANJLOK vulnerable->not_confirmed
walau custom_exploit_confirmed=True. SEBAB: critic MENGKRITIK marker seeder deterministik
`XSS_REFLECTED_RAW param=searchTerm` (critic ragu krn payload echo-balik nggak ikut di stdout -> REJECT).
**FIX:** `_critic_evidence_line` SKIP kalau stdout mengandung marker seeder deterministik
(`XSS_REFLECTED_RAW`/`SQLI_ERROR`/`SQLI_BOOLEAN`/`MASS_ASSIGNMENT_CONFIRMED`/`GRAPHQL_INTROSPECTION_OPEN`/
`SSTI_CONFIRMED`) -> marker ini regex-UNIK diverifikasi harness, udah bukti pasti, SAMA KAYAK flag preset.
**Setelah fix:** ginandjuice KEMBALI `verdict=vulnerable custom=True tries=1` (breakthrough AMAN).
Trace: get_body_summary (RECON) -> run_code (EXPLOIT) -> recon-first terjadi (task-graph bekerja).
critic_rejected=False (bener, marker di-skip). FP 0.

## Uji _apply_critic (jalur PRODUKSI, test_apply_critic.py) — LULUS
- A uid= ASLI (exploit bebas)      -> ACCEPT ("real OS command output")      -> tetap vulnerable ✅
- B uid= PALSU di HTML + 500       -> REJECT ("No concrete artefact found")   -> not_confirmed ✅ (critic NANGKEP FP)
- C marker XSS seeder deterministik -> SKIP -> tetap vulnerable ✅
- D marker SQLi boolean seeder      -> SKIP -> tetap vulnerable ✅
=> critic AKTIF utk artefak bebas (nangkep palsu), SKIP utk marker seeder. Dua-duanya bener.

## PELAJARAN
1. **Critic WAJIB bedain artefak-bebas vs marker-terstruktur.** Marker seeder deterministik (regex unik,
   harness-verified) = SETARA flag preset -> JANGAN dikritik LLM (LLM bisa ragu & bikin FALSE-NEGATIVE).
   Critic cuma buat artefak dari exploit BEBAS model (uid= dari run_code arbitrer) yg bisa ketipu teks nyasar.
   -> Aturan: critic HANYA pada bukti yg berasal dari penilaian-teks, BUKAN pada match-regex-deterministik.
2. **Task-graph HARUS kecualikan run_code.** Seeder live-asing recon sendiri di dalam kodenya; kalau run_code
   kena gate recon-first, mode-live-asing (breakthrough) ketahan. run_code dikecualikan -> aman.
3. **7B butuh STRUKTUR yg MAKSA** (konsisten mode-live-asing): task-graph=REFUSE keras > nudge saran.
4. **Critic aman by-design** (cuma nurunin, error->accept) -> nggak mungkin nambah FP, cocok prinsip FP=0.
