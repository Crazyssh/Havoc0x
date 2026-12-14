# LESSONS qc20 — Dataset Chaining Besar (Sebab-Akibat) GAGAL

## Konteks
Setelah qc17 jadi juara final, user minta nembak chaining-inisiatif sekali lagi via **dataset besar ribuan** + ngajarin model "tahu sebab-akibat". Ini eksperimen ke-4 ke chaining (sebelumnya: Probe C planning, 14B, Hipotesis A chain-gate — semua chain=0).

## Yang Dibangun (beda dari seeder lama yang gagal nular)
Seeder v2 "sebab-akibat" — `agentic_chain_v2.py` (VAmPI) + `agentic_chain_crapi_v2.py` (crAPI):
1. **Reason backward dari tujuan** — SYSTEM prompt ngajarin "mau ubah pw name1 → butuh token → token dari login → login butuh akun → daftar dulu". Thought nunjukin rantai alasan, bukan perintah mekanis.
2. **Jalur gagal→sadar (~40% episode)** — sengaja suruh serang tanpa token → kena 401 → harness tuntun model MENYADARI sebab ("ditolak karena anonim, butuh auth") → mundur ambil token → lanjut. Ngajarin sebab-akibat lewat konsekuensi nyata.
3. **Variasi tinggi** — victim (name1/name2), username acak, target beda. Biar nangkep KONSEP bukan hafal 1 jalur.
4. **$TOKEN dinormalisasi** di contoh yang disimpan.

## Angka
- Generate VAmPI 2000ep → **835 BOLA sukses** (118 via gagal→sadar, hit rate 44%)
- Generate crAPI 1000ep → 46 sukses (rewel, 7%)
- Konversi (`build_agentic_dataset.py`, verifikasi by-evidence ketat) → VAmPI 1715 + crAPI 833 = **2544 contoh, 896 chaining-vulnerable** (vs seeder lama 85 = ~10x lompatan)
- `build_mix20.py` seimbang: chaining 29% / skill-tunggal 19% / external 25% / 8-pilar 27% (total 4574)
- `train_qc20.py` (config juara qc17) → eval_loss 0.264→0.242→**0.2397**, merged 15G

## Hasil Smoke: GAGAL TOTAL
| Metrik | qc17 juara | qc20 |
|---|---|---|
| chain_confirmed | 0 | **0** |
| flag-true rate | 34.2% | **9.2% ANJLOK** |
| FP | 0 | 0 |
| run_code | wajar | **98 steps membludak** |

## Diagnosis
23 episode chaining → register 2, login 0, BOLA 0 (**nggak nyampe chain sama sekali**). Model malah:
- **Spam run_code** dgn kode sampah (`# WARNING: THIS WILL FAIL...`)
- **Halusinasi endpoint** (`api.github.com/repos/get-trimble-vulnerabilities/cwe-...`)

**Akar:** dataset chaining ribuan **meracuni** model — terlalu dominan & seragam → overfit pola permukaan tanpa paham → pas bingung kabur ke run_code. Skill tunggal ketimbun. Pola SAMA dengan kegagalan qc14 (dataset timpang → model rusak).

## Kesimpulan Final (4 eksperimen chain=0)
Probe C, 14B, Hipotesis A, qc20 — semua chain_confirmed=0. **Chaining-inisiatif TIDAK bisa diajarin ke model 7B lewat SFT.** Nambah data chaining malah NGERUSAK, bukan ngangkat. Gap terlalu dalam buat fine-tuning di ukuran ini.

**Praktik:** chaining saat scan nyata WAJIB pakai **seeder/orkestrasi harness** (harness nyusun langkah register→login→serang, model isi reasoning per-step — terbukti kerja: seeder v2 hit 44%). **qc17 TETAP JUARA FINAL.** qc20 TIDAK layak pakai.

## Catatan Teknis
- TRL 1.20 API: pakai `SFTConfig` (bukan TrainingArguments), `max_length` (bukan max_seq_length), `processing_class` (bukan tokenizer), `peft_config` langsung ke SFTTrainer, `warmup_steps` (bukan warmup_ratio).
- **VRAM zombie:** kill vLLM paksa bisa ninggalin `VLLM::EngineCore` yang masih pegang VRAM (162 GiB) walau `nvidia-smi` bilang "no running processes". `pkill -f vllm.entrypoints` NGGAK kena EngineCore — harus `pkill -9 -f "VLLM::EngineCore"` atau kill PID spesifik. Gejala: OOM "X MiB free" padahal GPU nganggur.
