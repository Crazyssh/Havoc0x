# -*- coding: utf-8 -*-
"""nuclei_import.py — Converter nuclei-templates YAML -> resep bank, DENGAN verifikasi by-evidence.

Alur:
  1. Parse tiap *.yaml di http/ (tipe http sederhana: method + path + matchers).
  2. Terhadap tiap TARGET lab yg dikasih, kirim request (ganti {{BaseURL}}), cek matcher (word/regex/status/dsl-sederhana).
  3. Kalau matcher KENA di lab kita -> itu bukti template relevan -> simpan resep ke bank (by-evidence).
     Yg nggak kena -> SKIP (mayoritas, krn template buat produk spesifik, bukan lab kita). Itu NORMAL.

KEAMANAN: semua request lewat requests ke TARGET LAB yg dikasih user (localhost). Nggak fetch internet.
          Template cuma dibaca sbg data (yaml.safe_load). Nggak eksekusi kode dari template.
          Jalanin dgn -I (isolated) krn baca file dari dir nuclei-templates (untrusted data).

Pakai (di B200, offline):
  python -I nuclei_import.py --templates /home/ubuntu/nuclei-templates/http \\
         --targets lab_targets.txt --bank /home/ubuntu/experience_bank.json --limit 2000
"""
import os, sys, re, json, argparse, glob

try:
    import yaml
except Exception:
    print("butuh PyYAML"); sys.exit(1)
import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

TIMEOUT = 6


def _matchers_hit(resp, matchers, cond):
    """Cek matchers nuclei vs response. Support word/regex/status/size. dsl kompleks -> skip (return None)."""
    results = []
    body = resp.text
    for m in matchers:
        mt = m.get("type")
        neg = m.get("negative", False)
        ok = False
        if mt == "word":
            words = m.get("words", [])
            part = m.get("part", "body")
            hay = body if part != "header" else "\n".join("%s: %s" % (k, v) for k, v in resp.headers.items())
            mc = m.get("condition", "or")
            hits = [w for w in words if w in hay]
            ok = (len(hits) == len(words)) if mc == "and" else (len(hits) > 0)
        elif mt == "regex":
            rx = m.get("regex", [])
            mc = m.get("condition", "or")
            def _rsearch(p):
                try:
                    return re.search(p, body) is not None
                except re.error:
                    return False  # regex template rusak (mis. inline flag di tengah) -> anggap gagal, jgn crash
            hits = [p for p in rx if _rsearch(p)]
            ok = (len(hits) == len(rx)) if mc == "and" else (len(hits) > 0)
        elif mt == "status":
            ok = resp.status_code in m.get("status", [])
        elif mt == "size":
            ok = len(resp.content) in m.get("size", [])
        else:
            return None  # dsl / tipe lain -> skip template ini
        if neg:
            ok = not ok
        results.append(ok)
    if not results:
        return False
    return all(results) if cond == "and" else any(results)


def _vclass_from_template(tpl, path):
    tags = str(tpl.get("info", {}).get("tags", "")).lower()
    name = (str(tpl.get("id", "")) + " " + str(tpl.get("info", {}).get("name", ""))).lower()
    txt = tags + " " + name + " " + path.lower()
    for key, vc in [("sqli", "sqli"), ("sql-injection", "sqli"), ("xss", "xss"), ("rce", "cmdi"),
                    ("cmd", "cmdi"), ("lfi", "lfi"), ("traversal", "path-traversal"), ("ssti", "ssti"),
                    ("ssrf", "ssrf"), ("redirect", "open-redirect"), ("exposure", "info-leak"),
                    ("disclosure", "info-leak"), ("default-login", "auth-bypass"), ("idor", "idor"),
                    ("graphql", "graphql-leak"), ("misconfig", "misconfig"), ("panel", "info-leak")]:
        if key in txt:
            return vc
    return "nuclei-generic"


# jenis template: recon (deteksi tech -> langkah pertama hunter) vs exploit (serangan + bukti)
_RECON_KEYS = ("tech", "detect", "fingerprint", "panel", "login", "version", "favicon",
               "wappalyzer", "waf-detect", "cname", "takeover-detect")
_EXPLOIT_VC = {"sqli", "cmdi", "xss", "lfi", "path-traversal", "ssti", "ssrf",
               "open-redirect", "auth-bypass", "idor", "graphql-leak"}


def _kind_of(tpl, path, vclass):
    """recon = deteksi teknologi/panel (dipakai AI buat RECON -> pilih exploit cocok).
    exploit = serangan dgn bukti. info-leak bisa dua-duanya -> lihat severity."""
    sev = str(tpl.get("info", {}).get("severity", "info")).lower()
    tags = str(tpl.get("info", {}).get("tags", "")).lower()
    name = (str(tpl.get("id", "")) + " " + str(tpl.get("info", {}).get("name", ""))).lower()
    txt = tags + " " + name + " " + path.lower()
    if vclass in _EXPLOIT_VC or sev in ("high", "critical"):
        return "exploit"
    if any(k in txt for k in _RECON_KEYS) or vclass in ("misconfig", "info-leak", "nuclei-generic"):
        return "recon"
    return "recon"


def _tech_from_template(tpl):
    """ekstrak nama tech/produk dari template (buat recon: 'target pakai X')."""
    name = str(tpl.get("info", {}).get("name", ""))
    return name[:80] if name else str(tpl.get("id", ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--templates", required=True, help="dir template (mis. nuclei-templates/http)")
    ap.add_argument("--targets", required=True, help="file daftar base URL lab (satu per baris)")
    ap.add_argument("--bank", default=os.environ.get("EXP_BANK", "/home/ubuntu/experience_bank.json"))
    ap.add_argument("--limit", type=int, default=0, help="max template diproses (0 = SEMUA)")
    ap.add_argument("--workers", type=int, default=50, help="thread paralel buat request HTTP (I/O-bound)")
    args = ap.parse_args()
    os.environ["EXP_BANK"] = args.bank
    import experience_bank as E

    with open(args.targets) as f:
        targets = [ln.strip().rstrip("/") for ln in f if ln.strip() and not ln.startswith("#")]

    files = glob.glob(os.path.join(args.templates, "**", "*.yaml"), recursive=True)
    if args.limit and args.limit > 0:
        files = files[:args.limit]
    print("[nuclei] %d template, %d target lab, %d workers paralel, bank=%s (%d entri awal)" % (
        len(files), len(targets), args.workers, args.bank, len(E.exp_load())), flush=True)

    # ---- FASE 1: parse YAML -> daftar job (tpl, url, matchers) ----
    jobs = []
    parsed = skipped_parse = no_http = 0
    for fp in files:
        try:
            tpl = yaml.safe_load(open(fp, encoding="utf-8"))
        except Exception:
            skipped_parse += 1; continue
        if not isinstance(tpl, dict):
            continue
        http = tpl.get("http") or tpl.get("requests")
        if not http:
            no_http += 1; continue
        parsed += 1
        req = http[0] if isinstance(http, list) else http
        method = (req.get("method") or "GET").upper()
        paths = req.get("path", [])
        if isinstance(paths, str):
            paths = [paths]
        matchers = req.get("matchers", [])
        cond = req.get("matchers-condition", "or")
        if not paths or not matchers or method != "GET":
            continue
        for tgt in targets:
            for rawp in paths[:2]:
                url = rawp.replace("{{BaseURL}}", tgt).replace("{{RootURL}}", tgt)
                if not url.startswith("http"):
                    url = tgt + url if url.startswith("/") else tgt + "/" + url
                jobs.append((tpl, rawp, url, matchers, cond))

    print("[nuclei] %d job request (paralel). ngirim..." % len(jobs), flush=True)

    # ---- FASE 2: kirim request PARALEL (ThreadPool - B200 nganggur di sini, ini I/O-bound) ----
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def _probe(job):
        tpl, rawp, url, matchers, cond = job
        try:
            r = requests.get(url, timeout=TIMEOUT, allow_redirects=False)
            res = _matchers_hit(r, matchers, cond)
        except Exception:
            return None
        if res:
            return job
        return None

    hits = []
    done = 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(_probe, j) for j in jobs]
        for fut in as_completed(futs):
            done += 1
            if done % 5000 == 0:
                print("[nuclei] progress %d/%d, hit sejauh ini=%d" % (done, len(jobs), len(hits)), flush=True)
            r = fut.result()
            if r:
                hits.append(r)

    # ---- FASE 3: simpan hit ke bank (serial, hindari race file) ----
    hit = len(hits)
    saved = saved_recon = saved_exploit = 0
    seen_url_tpl = set()
    for tpl, rawp, url, matchers, cond in hits:
        key = (str(tpl.get("id")), url)
        if key in seen_url_tpl:
            continue
        seen_url_tpl.add(key)
        vc = _vclass_from_template(tpl, rawp)
        kind = _kind_of(tpl, rawp, vc)
        tk = E._target_kind(url)
        tech = _tech_from_template(tpl)
        recipe = json.dumps({"source": "nuclei", "id": tpl.get("id"), "kind": kind,
                             "tech": tech, "method": "GET", "url": url,
                             "severity": tpl.get("info", {}).get("severity", "info"),
                             "matchers": "verified-hit"}, ensure_ascii=False)[:1200]
        if kind == "recon":
            technique = "RECON nuclei:%s -> target runs/exposes: %s (%s)" % (
                str(tpl.get("id"))[:40], tech, rawp[:40])
            vclass_store = "recon-" + vc if vc != "nuclei-generic" else "recon-fingerprint"
        else:
            technique = "EXPLOIT nuclei:%s GET %s matched (%s)" % (
                str(tpl.get("id"))[:40], rawp[:50], vc)
            vclass_store = vc
        if E.exp_save(vclass_store, tk, technique, recipe, "nuclei_" + kind):
            saved += 1
            saved_exploit += (kind == "exploit")
            saved_recon += (kind == "recon")
            print("  [%s] %-36s %s -> %s" % (kind.upper(), str(tpl.get("id"))[:36], vclass_store, url[:45]), flush=True)

    print("\n[nuclei] SELESAI: diproses=%d, no-http=%d, parse-gagal=%d | matcher-HIT=%d, disimpan=%d (recon=%d, exploit=%d) | bank=%d" % (
        parsed, no_http, skipped_parse, hit, saved, saved_recon, saved_exploit, len(E.exp_load())), flush=True)
    print("[nuclei] recon = deteksi tech target (AI pakai buat pilih exploit cocok). exploit = serangan kebukti.", flush=True)
    print("[nuclei] yg hit = relevan di lab kita -> by-evidence terjaga.", flush=True)


if __name__ == "__main__":
    main()
