# -*- coding: utf-8 -*-
"""
Self-play ONLINE — ngumpulin data training dari lab online LEGAL (authorized testing).
Import semua tool & logika dari agentic_selfplay_vllm, TAPI:
  - target = lab online yang terbukti HIDUP (bukan localhost)
  - RATE-LIMIT sopan: jeda antar HTTP request (hindari ban / abuse)
  - timeout longgar, verify SSL off (lab sertifikat sering bermasalah)
  - start-hint online disesuaikan

Prinsip tetap: verdict-gate ketat (FP 0%), bukti dari eksekusi nyata, nggak ngarang.
Target online yang butuh akun/CTF TIDAK dimasukkan (bikin data sampah + bukan authorized self-play).

Jalan:
  ~/llama-ft-env/bin/python -I ~/agentic_online_vllm.py --out ~/transcripts_find9_online.jsonl \
     --episodes 300 --concurrency 12
"""
import argparse, json, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A

# --- target online HIDUP (hasil scan check_online) ---
ONLINE_TARGETS = [
    # vulnweb / invicti / sparker (SQLi/XSS klasik)
    "http://testasp.vulnweb.com/Search.asp?tfSearch=x",
    "http://testaspnet.vulnweb.com/",
    "http://rest.vulnweb.com/",
    "http://php.testsparker.com/artist.php?id=1",
    "http://angular.testinvicti.com/",
    "http://graphql.testinvicti.com/",
    "http://vulnapi.testinvicti.com/",
    "http://www.webscantest.com/",
    "http://zero.webappsecurity.com/",
    "https://demo.testfire.net/",
    "http://vulnweb.rootbrain.com/",
    # firing-range (XSS / redirect / cors / dom)
    "https://public-firing-range.appspot.com/reflected/parameter/body?q=hello",
    "https://public-firing-range.appspot.com/reflected/parameter/attribute?q=hello",
    "https://public-firing-range.appspot.com/redirect/parameter/header?url=1",
    "https://public-firing-range.appspot.com/escape/serverside/escapeHtml?q=hello",
    "https://public-firing-range.appspot.com/leakedcookie/index.html",
    "https://public-firing-range.appspot.com/cors/api/get",
    "https://xss-game.appspot.com/",
    "https://google-gruyere.appspot.com/",
    # bug beragam
    "https://ginandjuice.shop/catalog",
    "https://juice-shop.herokuapp.com/rest/user/login",
    "https://bwapp.hakhub.net/",
    "https://dvwa.co.uk/",
    "https://openvaultbank.com/",
    "https://hackyourselffirst.troyhunt.com/",
    "https://pentest-ground.com/",
    # API publik (recon + not_confirmed jujur + kadang open-redirect)
    "https://httpbin.org/redirect-to?url=1",
    "https://httpbin.org/response-headers?x=1",
    "https://reqres.in/api/users?page=1",
    "https://jsonplaceholder.typicode.com/users/1",
    "https://dummyjson.com/products/1",
    "https://fakestoreapi.com/products/1",
    "https://postman-echo.com/get?q=1",
    "https://swapi.dev/api/people/1/",
    "https://pokeapi.co/api/v2/pokemon/1",
    # badssl (TLS/HSTS/mixed — info/misconfig; sebagian besar not_confirmed, latihan jujur)
    "https://expired.badssl.com/",
    "https://self-signed.badssl.com/",
    "https://http.badssl.com/",
    "https://hsts.badssl.com/",
    "https://mixed.badssl.com/",
]

# RATE-LIMIT sopan: minimal jeda antar HTTP request global (biar nggak ngebanjirin satu host)
_RL_LOCK = threading.Lock()
_LAST = [0.0]
MIN_GAP = 0.35  # detik antar request (global throttle)

_orig_get = A.SESSION.get
_orig_post = A.SESSION.post
_orig_put = A.SESSION.put
_orig_delete = A.SESSION.delete

def _throttle():
    with _RL_LOCK:
        now = time.time()
        wait = MIN_GAP - (now - _LAST[0])
        if wait > 0:
            time.sleep(wait)
        _LAST[0] = time.time()

def _mk(orig):
    def wrapped(*a, **kw):
        kw.setdefault("timeout", 20)   # online: timeout longgar
        _throttle()
        return orig(*a, **kw)
    return wrapped

# pasang throttle + timeout longgar ke SESSION global (dipakai semua tool)
A.SESSION.get = _mk(_orig_get)
A.SESSION.post = _mk(_orig_post)
A.SESSION.put = _mk(_orig_put)
A.SESSION.delete = _mk(_orig_delete)
A.TIMEOUT = 20

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--episodes", type=int, default=300)
    ap.add_argument("--concurrency", type=int, default=12)  # online: concurrency rendah (sopan)
    args = ap.parse_args()

    # wait vLLM
    for _ in range(60):
        try:
            A.SESSION.get("http://127.0.0.1:8000/v1/models", timeout=5).raise_for_status(); break
        except Exception:
            time.sleep(5)
    print("[online] vLLM ready. episodes=%d concurrency=%d targets=%d" % (args.episodes, args.concurrency, len(ONLINE_TARGETS)), flush=True)

    lock = threading.Lock(); n_done = [0]; n_vuln = [0]
    f = open(args.out, "w", encoding="utf-8")
    def work(ep):
        target = ONLINE_TARGETS[(ep - 1) % len(ONLINE_TARGETS)]
        try:
            rec = A.run_episode(target, ep)
        except Exception as e:
            rec = {"episode": ep, "target": target, "error": str(e)}
        fin = next((h["model"] for h in rec.get("transcript", []) if h.get("final")), None)
        with lock:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n"); f.flush()
            if fin: n_done[0] += 1
            if (fin or {}).get("verdict") == "vulnerable": n_vuln[0] += 1
            if n_done[0] % 20 == 0:
                print("  done=%d/%d vulnerable=%d" % (n_done[0], args.episodes, n_vuln[0]), flush=True)
        return ep
    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futs = [ex.submit(work, ep) for ep in range(1, args.episodes + 1)]
        for _ in as_completed(futs):
            pass
    f.close()
    print("[online] DONE. concluded=%d vulnerable=%d -> %s" % (n_done[0], n_vuln[0], args.out), flush=True)

if __name__ == "__main__":
    main()
