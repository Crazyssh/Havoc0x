# -*- coding: utf-8 -*-
"""
Sandbox runner buat tool `run_code`: eksekusi Python yang DITULIS MODEL, aman.
Dipanggil sebagai subprocess terpisah:  python -I sandbox_runner.py
- Baca kode dari stdin (JSON {"code": "..."}).
- Enforce: timeout wall-clock, resource limit (CPU/mem/filesize=0), network whitelist
  (cuma host lab), blok import/builtin bahaya.
- Output JSON {"stdout":..., "error":...} ke stdout.

Dirancang defense-in-depth: dijalankan sendiri oleh harness via subprocess dengan
timeout keras, jadi walau satu lapis bobol, timeout + rlimit + whitelist nahan.
"""
import sys, json, io, builtins, resource, signal

# Host lab yang di-whitelist (authorized). Selain ini -> koneksi diblok.
ALLOWED_HOSTS = {
    "ginandjuice.shop", "www.ginandjuice.shop",
    "juice-shop.herokuapp.com",
    "zero.webappsecurity.com",
    "localhost", "127.0.0.1",  # lab lokal Juice Shop (docker port 3000)
}

WALL_TIMEOUT = 18          # detik
MEM_BYTES = 512 * 1024 * 1024  # 512MB
CPU_SECONDS = 15

def _limits():
    # CPU time
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    # address space / memory
    try:
        resource.setrlimit(resource.RLIMIT_AS, (MEM_BYTES, MEM_BYTES))
    except Exception:
        pass
    # no file writes: max file size = 0 bytes
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    except Exception:
        pass

def _install_network_guard():
    """Monkeypatch socket so only whitelisted hosts resolve/connect."""
    import socket
    _orig_getaddrinfo = socket.getaddrinfo
    def guarded_getaddrinfo(host, *a, **kw):
        h = (host or "").lower()
        if h not in ALLOWED_HOSTS:
            raise OSError("BLOCKED by sandbox: host '%s' not in lab whitelist" % host)
        return _orig_getaddrinfo(host, *a, **kw)
    socket.getaddrinfo = guarded_getaddrinfo
    # also guard requests if available (it uses urllib3 -> socket, but double-guard on URL)
    try:
        import requests
        _orig_request = requests.sessions.Session.request
        def guarded_request(self, method, url, *a, **kw):
            import urllib.parse as up
            host = up.urlparse(url).hostname or ""
            if host.lower() not in ALLOWED_HOSTS:
                raise OSError("BLOCKED by sandbox: request host '%s' not in lab whitelist" % host)
            kw.setdefault("timeout", 12)
            return _orig_request(self, method, url, *a, **kw)
        requests.sessions.Session.request = guarded_request
    except Exception:
        pass

# builtins/berbahaya yang diblok
_BLOCKED_BUILTINS = {"exec", "eval", "compile", "__import__", "input", "open"}
_BLOCKED_MODULES = {"subprocess", "shutil", "ctypes", "multiprocessing", "pty",
                    "os.system", "pdb", "importlib"}

def _safe_import(name, *a, **kw):
    top = name.split(".")[0]
    if name in _BLOCKED_MODULES or top in {"subprocess", "shutil", "ctypes", "multiprocessing", "pty"}:
        raise ImportError("BLOCKED by sandbox: import '%s' not allowed" % name)
    return _ORIG_IMPORT(name, *a, **kw)

_ORIG_IMPORT = builtins.__import__

def run(code):
    _limits()
    _install_network_guard()
    # restricted builtins
    safe_builtins = {k: getattr(builtins, k) for k in dir(builtins)
                     if k not in _BLOCKED_BUILTINS and not k.startswith("__")}
    safe_builtins["__import__"] = _safe_import
    # allow a safe open that only reads (optional) -> we block writes via RLIMIT_FSIZE anyway
    g = {"__builtins__": safe_builtins, "__name__": "__sandbox__"}
    buf = io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout = buf
    sys.stderr = buf
    err = None
    try:
        compiled = compile(code, "<model_code>", "exec")
        exec(compiled, g, g)
    except Exception as e:
        err = "%s: %s" % (type(e).__name__, e)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return buf.getvalue()[:4000], err

def _timeout_handler(signum, frame):
    raise TimeoutError("sandbox wall timeout")

def main():
    signal.signal(signal.SIGALRM, _timeout_handler)
    signal.alarm(WALL_TIMEOUT)
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        code = payload.get("code", "")
        if not code.strip():
            print(json.dumps({"stdout": "", "error": "no code provided"})); return
        out, err = run(code)
        print(json.dumps({"stdout": out, "error": err}))
    except TimeoutError as e:
        print(json.dumps({"stdout": "", "error": "TIMEOUT: %s" % e}))
    except Exception as e:
        print(json.dumps({"stdout": "", "error": "sandbox-fatal: %s: %s" % (type(e).__name__, e)}))

if __name__ == "__main__":
    main()
