# -*- coding: utf-8 -*-
"""scan_agentic.py — Entrypoint SCAN berbasis AI-agentic + BANK-PENGALAMAN.

Beda dari scan.py (classifier .pth, prediksi kelas): ini pakai LLM + tools + run_code.
Per target: AI jalanin tools, chaining, nulis exploit (run_code). BANK-PENGALAMAN hidup di sini:
  - RECALL: saat scan, exploit yg kebukti di target serupa disuntik sbg pengalaman (experience_prompt).
  - PANEN: exploit baru yg kebukti (artefak nyata) otomatis disimpan ke bank (harvest_from_history).
Makin banyak scan -> bank makin kaya -> target serupa makin cepat ketembus.

By-evidence: verdict 'vulnerable' HANYA sah kalau ada flag tool *_confirmed=true NYATA (verdict-gate di run_episode).
KEAMANAN: semua eksekusi lewat run_code -> sandbox_runner (lab whitelist, no-subprocess, no-net-luar).
          HANYA buat lab/target resmi milik sendiri. Bank file lokal, nggak di-upload.

vLLM di B200 rusak (flashinfer) -> entrypoint ini load model via transformers & monkeypatch vllm_chat
ke generate lokal, jadi nggak butuh vLLM server.

Contoh:
  python scan_agentic.py --url http://localhost:8080/vulnerabilities/exec/
  python scan_agentic.py --urls-file lab_targets.txt --out reports/agentic.json --runs 2
"""
import os, sys, json, argparse, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")

DEFAULT_BASE = os.environ.get("SCAN_BASE", "/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10")
DEFAULT_ADAPTER = os.environ.get("SCAN_ADAPTER", "/home/ubuntu/llama_ft/qc21_rl_f2")


def _load_model(base, adapter):
    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM
    from peft import PeftModel
    tok = AutoTokenizer.from_pretrained(base)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    m = AutoModelForCausalLM.from_pretrained(base, torch_dtype=torch.bfloat16, device_map="cuda")
    if adapter and os.path.isdir(adapter):
        m = PeftModel.from_pretrained(m, adapter)
    m.eval()
    return m, tok


def _install_local_chat(A, model, tok):
    """Ganti vllm_chat (HTTP ke vLLM) dgn generate lokal transformers. run_episode manggil ini."""
    import torch

    def local_chat(messages, max_tokens=420, temperature=0.7):
        prompt = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        ins = tok(prompt, return_tensors="pt", truncation=True, max_length=8192).to(model.device)
        do_sample = temperature and temperature > 0
        with torch.no_grad():
            out = model.generate(
                **ins, max_new_tokens=max_tokens,
                do_sample=do_sample, temperature=(temperature if do_sample else None),
                top_p=(0.9 if do_sample else None),
                pad_token_id=tok.pad_token_id,
            )
        gen = out[0][ins["input_ids"].shape[1]:]
        return tok.decode(gen, skip_special_tokens=True).strip()

    A.vllm_chat = local_chat


def _milestone(ep):
    """#8 skor milestone bertahap (0-6) dari transcript, sebelum diringkas."""
    try:
        import scan_metrics as _SM
        sc, nm, _d = _SM.episode_milestone(ep.get("transcript", []))
        return {"score": sc, "name": nm}
    except Exception:
        return {"score": -1, "name": "n/a"}


def _summarize(ep):
    """Ambil verdict + flag dari transcript run_episode."""
    final = next((h for h in ep["transcript"] if h.get("final")), None)
    model_obj = (final or {}).get("model", {}) if final else {}
    verdict = model_obj.get("verdict", "not_confirmed")
    vclass = model_obj.get("vuln_class", "")
    flags = ep.get("distinct_flags", [])
    custom = any(h.get("tool") == "run_code" and '"custom_exploit_confirmed": true' in str(h.get("result", ""))
                 for h in ep["transcript"])
    # jejak tool (buat paham apa yg AI lakuin di target asing) — ringkas, bukan dump penuh
    trace = []
    for h in ep["transcript"]:
        tn = h.get("tool")
        if not tn:
            continue
        snip = str(h.get("result", ""))[:80].replace("\n", " ")
        trace.append("%s -> %s" % (tn, snip))
    return {
        "target": ep["target"], "verdict": verdict, "vuln_class": vclass,
        "flags": flags, "chain_confirmed": ep.get("chain_confirmed", False),
        "custom_exploit": custom, "steps": ep["steps"],
        "milestone": _milestone(ep),
        "critic_rejected": bool(model_obj.get("_critic_rejected")),
        "critic_reason": str(model_obj.get("_critic_reason") or model_obj.get("_critic_accepted") or "")[:160],
        "trace": trace[:12],
    }


def main():
    ap = argparse.ArgumentParser(description="AI Bug Hunter — Agentic Scanner (+ experience bank)")
    ap.add_argument("--url", help="satu target URL")
    ap.add_argument("--urls-file", help="file daftar URL (satu per baris)")
    ap.add_argument("--out", default="reports/agentic_scan.json", help="output JSON")
    ap.add_argument("--runs", type=int, default=1, help="ulang per target (bank tumbuh antar-run)")
    ap.add_argument("--tries", type=int, default=2,
                    help="coba-ulang per target, STOP di bukti pertama (flag/custom). AI eksekusinya "
                         "probabilistik -> coba 2-3x nutup kegagalan apes sesekali. Default 2.")
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--adapter", default=DEFAULT_ADAPTER)
    ap.add_argument("--bank", default=os.environ.get("EXP_BANK", "/home/ubuntu/experience_bank.json"),
                    help="path bank-pengalaman (append, tumbuh tiap scan)")
    ap.add_argument("--kill-preset", default="",
                    help="(DEMO/uji) matiin preset tool yg auto-flag, koma-pisah (mis. test_cmd_inject,test_param). "
                         "Biar model KEPAKSA nulis exploit sendiri via run_code -> buktiin recall+panen bank jalan. "
                         "JANGAN dipakai di scan produksi biasa (preset = jalan tercepat yg kebukti).")
    ap.add_argument("--live-mode", action="store_true",
                    help="MODE TARGET ASING: hapus TOTAL preset injeksi -> AI wajib run_code seeder. "
                         "Buat target asing/internet yg preset-nya nggak cocok. JANGAN buat lab lokal. "
                         "(Otomatis nyala buat target non-localhost; flag ini maksa nyala.)")
    ap.add_argument("--no-auto-live", action="store_true",
                    help="Matiin AUTO live-mode (default: non-localhost auto nyala). Pakai kalau mau "
                         "tetap pakai preset walau target non-localhost.")
    ap.add_argument("--no-critic", action="store_true",
                    help="Matiin CRITIC-PASS (#1). Default nyala: LLM pass-2 skeptis nolak artefak ambigu "
                         "(cuma bisa nurunin verdict, nggak nambah FP).")
    ap.add_argument("--no-task-graph", action="store_true",
                    help="Matiin TASK-GRAPH gate (#3). Default nyala: maksa recon dulu sebelum exploit "
                         "param-spesifik (kompensasi planning 7B).")
    args = ap.parse_args()
    if args.no_critic:
        os.environ["CRITIC_PASS"] = "0"
    if args.no_task_graph:
        os.environ["TASK_GRAPH"] = "0"

    os.environ["EXP_BANK"] = args.bank  # dibaca experience_bank sebelum import

    targets = []
    if args.url:
        targets.append(args.url)
    if args.urls_file:
        with open(args.urls_file) as f:
            targets += [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    if not targets:
        ap.error("kasih --url atau --urls-file")

    import agentic_selfplay_vllm as A
    import experience_bank as E

    print("[scan-agentic] load model %s (+adapter %s)" % (args.base, args.adapter), flush=True)
    model, tok = _load_model(args.base, args.adapter)
    _install_local_chat(A, model, tok)

    # AUTO LIVE-MODE: target non-localhost (internet/asing) -> nyalain live-mode otomatis.
    # Preset didesain buat pola lab lokal; target asing lebih baik AI pakai run_code seeder.
    # localhost/127.0.0.1 -> preset tetap (lab lokal butuh). Override: --live-mode (paksa on) / --no-auto-live.
    def _is_local(u):
        return ("localhost" in u) or ("127.0.0.1" in u)
    auto_live = (not args.no_auto_live) and targets and all(not _is_local(t) for t in targets)
    live_on = args.live_mode or auto_live
    if auto_live and not args.live_mode:
        print("[scan-agentic] AUTO LIVE-MODE nyala (semua target non-localhost)", flush=True)

    # MODE LIVE-ASING: hapus TOTAL preset injeksi dari TOOLS (jadi unknown-tool) + override instruksi
    # -> AI nggak punya pilihan selain run_code seeder. Buat target asing yg preset-nya nggak cocok.
    # Lab lokal JANGAN pakai ini (preset lokal masih berguna). Opt-in via flag / auto non-localhost.
    if live_on:
        PRESET_KILL = ["test_param", "test_cmd_inject", "test_graphql", "test_idor",
                       "test_mass_assignment", "test_login", "test_cookie_jwt"]
        for name in PRESET_KILL:
            A.TOOLS.pop(name, None)
        # override: tambah instruksi di SYSTEM biar AI tau cuma recon + run_code
        A.SYSTEM = A.SYSTEM + (
            "\n\n[LIVE-ASING MODE] This is an UNKNOWN external target. Preset injection tools "
            "(test_param, test_cmd_inject, test_idor, test_login, test_cookie_jwt, "
            "test_mass_assignment, test_graphql) are REMOVED — calling them = unknown tool error. "
            "Your ONLY attack path is run_code. Workflow: (1) get_body_summary to map params, "
            "(2) run_code the ready-made [SEEDER-LIVE] exploit block AS-IS to probe those params, "
            "(3) read the printed artefact (SQLI_*/XSS_REFLECTED_RAW). Do NOT try preset tools.")
        print("[scan-agentic] MODE LIVE-ASING: preset injeksi DIHAPUS, AI wajib run_code", flush=True)

    if args.kill_preset:
        import json as _json
        def _preset_off(_args):
            return _json.dumps({"cmd_injection_confirmed": False, "sql_error_signature": False,
                                "sqli_dump_confirmed": False, "sql_time_blind_confirmed": False,
                                "idor_confirmed": False, "broken_object_auth_confirmed": False,
                                "info_leak_confirmed": False, "mass_assignment_confirmed": False,
                                "xss_unescaped_confirmed": False, "open_redirect_confirmed": False,
                                "note": "This preset is DISABLED and will ALWAYS return false — do NOT call it again. "
                                        "STOP using preset tools. Use run_code and RUN the ready-made exploit block "
                                        "from the [SEEDER-LIVE] section below (copy it AS-IS). That is the only way to get a real artefact."})
        for name in [x.strip() for x in args.kill_preset.split(",") if x.strip()]:
            if name in A.TOOLS:
                A.TOOLS[name] = _preset_off
                print("[scan-agentic] preset '%s' DIMATIIN (demo recall+panen)" % name, flush=True)
    print("[scan-agentic] bank=%s (%d entri awal)" % (args.bank, len(E.exp_load())), flush=True)

    results = []
    ep_id = 0
    for run in range(1, args.runs + 1):
        for t in targets:
            # COBA-ULANG: AI eksekusinya probabilistik (sesekali kepeleset walau tau jawaban).
            # Coba sampai `--tries` kali, STOP begitu ada bukti nyata (flag/custom). Nutup sisi apes.
            best = None
            tries_used = 0
            for attempt in range(1, max(1, args.tries) + 1):
                ep_id += 1
                tries_used = attempt
                bank_before = len(E.exp_load())
                ep = A.run_episode(t, ep_id)      # recall + panen bank jalan OTOMATIS
                bank_after = len(E.exp_load())
                s = _summarize(ep)
                s["bank_grew"] = bank_after - bank_before
                # bukti nyata = ada flag tool ATAU custom-exploit (verdict-gate udah jamin anti-FP)
                proven = bool(s["flags"]) or s["custom_exploit"]
                if best is None or proven:
                    best = s
                if proven:
                    break   # udah tembus, nggak perlu coba lagi
            best["run"] = run
            best["tries"] = tries_used
            results.append(best)
            print("[run %d] %-50s verdict=%-13s custom=%s chain=%s flags=%s tries=%d bank+%d" % (
                run, t[:50], best["verdict"], best["custom_exploit"], best["chain_confirmed"],
                ",".join(best["flags"]) or "-", tries_used, best["bank_grew"]), flush=True)

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"results": results, "bank_size_final": len(E.exp_load())}, f, indent=2)
    vuln = sum(1 for r in results if r["verdict"] == "vulnerable")
    custom = sum(1 for r in results if r["custom_exploit"])
    print("\n[scan-agentic] SELESAI: %d scan | vulnerable=%d | custom-exploit=%d | bank=%d entri | out=%s" % (
        len(results), vuln, custom, len(E.exp_load()), args.out), flush=True)


if __name__ == "__main__":
    main()
