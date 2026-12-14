# Catatan Error & Pelajaran — qc14 (Internalisasi Flag) + Konteks Putaran 10-14

> Dokumen ini nyatat SEMUA error, kesalahan, dan pelajaran dari eksperimen qc14
> (putaran 14: internalisasi `[CONFIRMED]`) biar nggak keulang. Ditulis 13 Des 2026.
> Base kesimpulan: **qc14 NET NEGATIF, qc13 tetap model juara.**

---

## 1. RINGKASAN qc14 (apa yang dicoba & kenapa gagal)

**Tujuan qc14:** bikin model conclude `vulnerable` SENDIRI saat lihat flag `*_confirmed:true`,
tanpa butuh nudge `[CONFIRMED]` dari harness (biar flag-true model telanjang naik).

**Metode:** ekstrak 103 contoh "GOLD" dari transcript nyata — dipotong jadi 2-turn:
`[user: tool result dgn flag true]` → `[assistant: conclude vulnerable]`. Di-upsample 3x di mix14.

**Hasil smoke qc14 (120 episode) vs qc13:**

| Metrik            | qc13 (juara) | qc14        | Verdict |
|-------------------|--------------|-------------|---------|
| baca-flag         | 97% (36/37)  | **100%** (28/28) | ✅ naik (satu-satunya yg membaik) |
| flag-true rate    | **30.8%**    | 23.3%       | ❌ TURUN 7.5 poin |
| FALSE POSITIVE    | **0**        | 1           | ❌ muncul (pertama sejak putaran 3) |
| ngarang tool      | 0            | 0           | = |
| eval_loss         | 0.1544       | 0.1786      | (qc13 tetap terendah) |

**KESIMPULAN: qc14 lebih jelek keseluruhan. Base utama TETAP qc13.**

---

## 2. KESALAHAN UTAMA (akar masalah)

### 2a. GOLD examples 2-turn BIKIN MODEL PASIF
- Contoh GOLD cuma `[flag dikasih] → [conclude]`, MENGHILANGKAN proses "gimana NYAMPE ke flag"
  (probe → pilih payload → test → baca hasil).
- Akibat: model belajar "NUNGGU flag dikasih" bukan "AGRESIF cari bug sendiri".
- Bukti: flag-true turun 30.8% → 23.3% (model lebih jarang nyampe ke flag).
- **PELAJARAN: JANGAN pisahkan flag dari proses eksplorasinya. Pakai FULL-episode
  (kayak putaran 13), jangan potongan GOLD.**

### 2b. OVER-EAGER → FALSE POSITIVE
- 1 FP di ep90: model login VAmPI pakai **kredensial VALID biasa** → dapat JWT normal →
  salah klaim `auth_bypass_confirmed`.
- Salah paham: "login sukses + ada token" ≠ auth bypass. Bypass itu butuh SQLi /
  kredensial PALSU yang harusnya ditolak tapi diterima.
- GOLD examples bikin model terlalu cepat bilang "vulnerable" begitu lihat sesuatu yang
  "mirip bukti", tanpa cek apakah itu beneran anomali.
- **PELAJARAN: upsample "flag→conclude" terlalu kuat = model over-claim. Verdict-gate
  harness masih jaga FP di self-play, TAPI perilaku over-eager kebawa ke model.**

---

## 3. ERROR TEKNIS yang KEJADIAN (lintas putaran 10-14) + FIX-nya

### 3a. VRAM ZOMBIE — vLLM nggak mati, training OOM (KRITIS, berulang)
- **Gejala:** training CUDA OOM walau PyTorch cuma minta ~17GB; `nvidia-smi` lapor 163GB
  used tapi `compute-apps` KOSONG.
- **Akar:** `pkill -f "vllm serve"` GAGAL karena nama proses asli beda:
  `vllm.entrypoints.openai.api_server` + `VLLM::EngineCore` + `resource_tracker`.
- **FIX (dipakai konsisten P12-P14):**
  ```
  for p in $(ps aux | grep -E "vllm.entrypoints|VLLM::EngineCore|resource_tracker" | grep -v grep | awk "{print $2}"); do kill -9 $p; done
  sleep 10; nvidia-smi --query-gpu=memory.free --format=csv,noheader  # harus ~182GB
  nvidia-smi --query-compute-apps=pid --format=csv,noheader           # harus KOSONG
  ```
  SELALU verifikasi `memory.free` ~182GB + compute-apps kosong SEBELUM training.

### 3b. FALSE-POSITIVE XSS di tool (putaran 11, FIX permanen)
- **Gejala:** `tool_test_param` nge-flag `xss_unescaped_confirmed=true` buat quote-only (`'`)
  yang "reflected" di JSON API error (crAPI 405 "Method 'GET'..." ada `'` di pesan).
- **Akar:** FP di LEVEL TOOL (bukan model). verdict-gate benar, tapi tool kasih flag palsu.
- **FIX:** XSS sah HANYA kalau payload ada `<`/`>` (angle bracket) DAN content-type HTML
  (bukan JSON). Verified: crAPI→false, bWAPP/DVWA→tetap true.
- **PELAJARAN: FP bisa dari TOOL, bukan cuma model. Probe tiap tool by-evidence.**

### 3c. crAPI signup 403 "already registered"
- **Gejala:** signup gagal kalau email ATAU number sama kayak run sebelumnya.
- **FIX:** generate email + number RANDOM tiap episode (konsisten per-episode buat
  signup→login pakai email yg sama).

### 3d. smoke_analyze argumen posisional (bukan --in)
- **Gejala:** `smoke_analyze.py --in X` → FileNotFoundError '--in'.
- **FIX:** `smoke_analyze.py X` (argumen posisional, `sys.argv[1]`).

### 3e. tool_test_idor terima dict, bukan JSON string
- **Gejala:** `AttributeError: 'str' object has no attribute 'get'` saat probe.
- **FIX:** panggil `H.tool_test_idor({...})` (dict langsung), bukan `json.dumps({...})`.

### 3f. python -I isolated / venv
- `python3 -I` nggak lihat venv → `ModuleNotFoundError: requests`.
- **FIX:** pakai `/home/ubuntu/llama-ft-env/bin/python` (venv), jangan `-I` buat skrip yg
  butuh paket; buat import harness pakai `sys.path.insert(0, "/home/ubuntu")`.

---

## 4. TEMUAN BESAR (kontra-intuisi) dari putaran 12-14

1. **Naikin PORSI agentic di dataset TIDAK naikin flag-true** (P12: 12%→47% porsi,
   flag-true malah TURUN 31.7%→25.8%). Model makin disiplin = makin KONSERVATIF.

2. **flag-true didorong HARNESS, bukan dataset** (P13 bukti definitif): model qc12 SAMA,
   cuma harness diperbaiki (bobot target reliable + nudge agresif) → flag-true 25.8%→38.3%.

3. **Internalisasi flag via GOLD = net negatif** (P14, dokumen ini): naikin baca-flag tapi
   korbanin agresivitas + munculin FP.

4. **eval_loss RENDAH ≠ model BAGUS** (pelajaran lama, konsisten): qc14 eval_loss 0.1786
   tapi behavioral lebih jelek dari qc13. SELALU smoke test, jangan percaya eval_loss.

**KESIMPULAN STRATEGI:** buat flag-true tinggi → **qc13 + harness live-nudge jalan bareng**
(self-play live 38%+). BUKAN lewat upsample dataset atau internalisasi.

---

## 5. STATUS MODEL (urutan terbaik)

| Model | flag-true | FP | Catatan |
|-------|-----------|----|---------| 
| **qc13 🏆** | 30.8% / 38.3% live | 0 | JUARA: eval_loss terendah 0.1544, seimbang, base aktif |
| qc12  | 25.8% | 0 | disiplin sempurna, agentic 47% |
| qc11  | 31.7% | 0 | pengetahuan luas (data eksternal) |
| qc10  | 37.3% | 0 | agentic murni, flag-true tertinggi (pre-eksternal) |
| qc14  | 23.3% | 1 | ❌ eksperimen internalisasi, net negatif — JANGAN dipakai |

Semua di-backup: `wasabi:b200/havoc0x-qwen-coder{10..14}/`.
Base aktif vLLM: **merged_qwen_coder13**.

---

## 6. KALAU MAU COBA INTERNALISASI LAGI (cara yang BENAR)
- JANGAN pakai GOLD 2-turn potongan.
- Pakai FULL-episode vulnerable (probe→test→flag→conclude utuh), di-upsample moderat (2x).
- Jaga porsi not_confirmed cukup biar model nggak over-claim (anti-FP).
- Test FP ketat: pastikan "login sukses pakai kredensial valid" TIDAK diklaim bug.
