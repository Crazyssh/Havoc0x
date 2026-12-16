# -*- coding: utf-8 -*-
"""bootstrap_bank.py — Isi BANK-PENGALAMAN awal dgn exploit kelas-sulit yg KEBUKTI.

Kenapa perlu: scan_agentic cold-start (bank kosong + 1-shot = lingkaran kosong). Dgn bank
di-seed pengalaman tervalidasi, scan pertama pun langsung punya recall buat kelas sulit.

PRINSIP by-evidence DIPERTAHANKAN: tiap kode diVERIFIKASI jalan di sandbox (harus hasilkan
artefak NYATA via _custom_exploit_evidence) SEBELUM masuk bank. Kode yg gagal verif -> SKIP + warn
(nggak nyimpen kode rusak/palsu). Jadi bank bootstrap = exploit yg beneran kebukti, bukan tebakan.

KEAMANAN: verifikasi lewat sandbox_runner (lab whitelist localhost, no-subprocess/net-luar).
          HANYA lab resmi sendiri. Bank file lokal.

Pakai:
  python bootstrap_bank.py --bank /home/ubuntu/experience_bank.json
  python bootstrap_bank.py --bank ... --force   # timpa walau sig udah ada
"""
import os, sys, json, argparse, subprocess

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

SANDBOX = "/home/ubuntu/sandbox_runner.py"
PY = "/home/ubuntu/llama-ft-env/bin/python"

# (vuln_class, target_kind, technique, path_file_kode, artefact_kind)
# target_kind HARUS cocok dgn _target_kind(experience_bank) biar recall nemu.
SEEDS = [
    ("cmdi", "cmd-injection-post-auth",
     "POST, login+user_token, security=low, param 'ip', cmd-inject ;id, parse uid=",
     "/home/ubuntu/dvwa_post_exp.txt", "os_cmd_output"),
    ("sqli", "sqli-union-param",
     "GET id param, login+user_token, security=low, UNION SELECT user(),version(), parse dump",
     "/home/ubuntu/dvwa_sqli_exp.txt", "sql_dump"),
    ("idor-leak", "debug-endpoint-leak",
     "GET /users/v1/_debug, dump all users password (leaked_creds)",
     "/home/ubuntu/vampi_idor_exp.txt", "leaked_creds"),
    ("bola", "rest-api-bola",
     "register->login->PUT /users/v1/<victim>/password->login as victim->victim token (account takeover)",
     "/home/ubuntu/vampi_bola_exp.txt", "jwt_token"),
    ("xss", "xss-reflected",
     "GET item param, inject <script>alert(document.cookie)</script>, payload echoed verbatim (sink not encoded)",
     "/home/ubuntu/xvwa_xss_exp.txt", "xss_reflected"),
    ("graphql-leak", "graphql-introspect",
     "POST __schema introspection query, full schema types leaked (info disclosure)",
     "/home/ubuntu/graphql_introspect_exp.txt", "graphql_schema_leak"),
    ("mass-assignment", "mass-assign-register",
     "register with extra field admin=true, login, get admin -> DELETE other user (privilege escalation)",
     "/home/ubuntu/vampi_massassign_exp.txt", "mass_assignment"),
    ("lfi", "lfi-param",
     "login+token+security low, GET fi/?page=/etc/passwd, leak /etc/passwd (local file inclusion)",
     "/home/ubuntu/dvwa_lfi_exp.txt", "passwd_file"),
    ("ssti", "ssti-param",
     "GET name param, inject {{7*7}} -> Twig evaluates to 49 server-side (template injection, RCE-capable)",
     "/home/ubuntu/xvwa_ssti_exp.txt", "ssti"),
    ("path-traversal", "path-traversal-param",
     "GET file param, ../../../etc/passwd -> leak /etc/passwd (path traversal)",
     "/home/ubuntu/xvwa_fi_exp.txt", "passwd_file"),
]


def verify_in_sandbox(code, evidence_fn):
    """Jalanin kode di sandbox, cek ada artefak nyata. Return (ok, stdout_snippet)."""
    try:
        p = subprocess.run([PY, "-I", SANDBOX], input=json.dumps({"code": code}),
                           capture_output=True, text=True, timeout=45)
        out = json.loads(p.stdout)
        s = out.get("stdout", "")
        ok, kinds = evidence_fn(s)
        return ok, (s[:120].replace("\n", " "))
    except Exception as e:
        return False, "sandbox-error: %s" % e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bank", default=os.environ.get("EXP_BANK", "/home/ubuntu/experience_bank.json"))
    ap.add_argument("--force", action="store_true", help="simpan walau technique/sig udah ada")
    args = ap.parse_args()
    os.environ["EXP_BANK"] = args.bank

    import experience_bank as E
    import agentic_selfplay_vllm as A  # buat _custom_exploit_evidence

    print("[bootstrap] bank=%s (mulai: %d entri)" % (args.bank, len(E.exp_load())), flush=True)
    added = skipped = failed = 0
    for vclass, tkind, tech, path, akind in SEEDS:
        if not os.path.exists(path):
            print("  [SKIP] %-24s file kode nggak ada: %s" % (vclass, path), flush=True)
            failed += 1
            continue
        code = open(path, encoding="utf-8").read()
        ok, snippet = verify_in_sandbox(code, A._custom_exploit_evidence)
        if not ok:
            print("  [GAGAL-VERIF] %-20s NGGAK hasilkan artefak -> NGGAK disimpan. out: %s" % (vclass, snippet), flush=True)
            failed += 1
            continue
        if args.force:
            # hapus sig lama biar ke-save ulang
            entries = [e for e in E.exp_load() if not (e.get("vuln_class") == vclass and e.get("target_kind") == tkind and e.get("technique") == tech[:200])]
            E._save_all(entries)
        saved = E.exp_save(vclass, tkind, tech, code, akind)
        if saved:
            print("  [OK]   %-24s kebukti (%s) -> disimpan. artefak: %s" % (vclass, tkind, snippet), flush=True)
            added += 1
        else:
            print("  [ADA]  %-24s udah di bank (dedup), skip. (pakai --force buat timpa)" % vclass, flush=True)
            skipped += 1

    print("\n[bootstrap] SELESAI: +%d baru, %d udah-ada, %d gagal/skip | bank=%d entri" % (
        added, skipped, failed, len(E.exp_load())), flush=True)
    if failed:
        print("[bootstrap] CATATAN: kelas gagal-verif NGGAK masuk bank (by-evidence). Cek lab target nyala / kode achievable.", flush=True)


if __name__ == "__main__":
    main()
