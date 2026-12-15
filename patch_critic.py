#!/usr/bin/env python3
# Patch: tambah critic-pass (ide riset #1) ke agentic_selfplay_vllm.py
# Aman: critic cuma bisa NURUNIN verdict (REJECT), nggak bisa bikin FP. Error -> ACCEPT (jangan false-negative).
import io, re, sys

P = "/home/ubuntu/agentic_selfplay_vllm.py"
src = io.open(P, encoding="utf-8").read()

# --- 1. Fungsi critic + helper, disisipkan tepat sebelum 'def run_episode(' ---
CRITIC = r'''
# ======================= CRITIC-PASS (ide riset #1: GPTLens/XBOW validators) =======================
# LLM pass KEDUA berperan SKEPTIS: tugasnya CUMA menolak artefak yang bukan bukti nyata.
# Cuma bisa MENURUNKAN verdict (vulnerable->not_confirmed), NGGAK PERNAH menaikkan -> mustahil nambah FP.
# Dipakai HANYA utk flag berbasis-stdout (lebih mungkin ambigu); flag preset deterministik di-skip (udah
# diverifikasi harness ketat). Error/timeout -> ACCEPT (jangan bikin false-negative gara2 critic mati).
_CRITIC_ON = os.environ.get("CRITIC_PASS", "1") not in ("0", "", "no", "off")
# flag yang LAYAK dikritik = yang nilainya dari TEKS stdout run_code (bisa ketipu teks nyasar):
_CRITIC_FLAGS = ("custom_exploit_confirmed", "info_leak_confirmed", "anomaly_confirmed")

def _critic_evidence_line(history):
    """Ambil potongan stdout yang MEMBUAT salah satu _CRITIC_FLAGS true. None kalau nggak ada (skip critic)."""
    for h in reversed(history):
        res = str(h.get("result", ""))
        hit = [f for f in _CRITIC_FLAGS if ('"%s": true' % f) in res or ('"%s":true' % f) in res]
        if hit:
            # ambil blok STDOUT (bagian yg mengandung artefak), potong biar murah
            m = re.search(r"STDOUT:\n(.*?)(?:\nERROR:|\n\{\"custom_exploit_confirmed|$)", res, re.S)
            stdout = (m.group(1) if m else res)[:900]
            return hit[0], stdout
    return None, None

def _critic_verdict(target, vuln_class, flag, evidence):
    """True=ACCEPT (bukti nyata), False=REJECT (ambigu/palsu). Default ACCEPT saat ragu/error."""
    if not _CRITIC_ON:
        return True, "critic-off"
    sysmsg = ("You are a STRICT security evidence critic. Your ONLY job is to REJECT weak 'proof'. "
              "You are shown the raw stdout a scanner claims proves a real, exploited vulnerability. "
              "ACCEPT only if the stdout contains a CONCRETE artefact that could not appear by chance: "
              "real OS command output (uid=33(www-data)), a valid JWT, 2+ leaked credential values, "
              "/etc/passwd contents, cross-user data, or a reflected-unescaped payload echoed back. "
              "REJECT if it is just the word 'vulnerable'/'success', an HTTP status, a generic 500 error, "
              "a reflection that is actually HTML-escaped, or any text that merely RESEMBLES an artefact. "
              "When unsure, lean ACCEPT only if a concrete value is literally present; otherwise REJECT. "
              "Answer with EXACTLY one word: ACCEPT or REJECT, then a short reason.")
    usermsg = ("Target: %s\nClaimed vuln_class: %s\nClaimed flag: %s\n\nRaw stdout:\n%s\n\nVerdict (ACCEPT/REJECT + reason):" %
               (target, vuln_class or "?", flag, evidence or ""))
    try:
        ans = vllm_chat([{"role": "system", "content": sysmsg},
                         {"role": "user", "content": usermsg}], max_tokens=60, temperature=0.0)
    except Exception as e:
        return True, "critic-error:%s" % e      # critic mati -> jangan bikin false-negative
    a = (ans or "").strip().upper()
    if a.startswith("REJECT") or (" REJECT" in a[:40] and "ACCEPT" not in a[:40]):
        return False, (ans or "")[:200]
    return True, (ans or "")[:120]

def _apply_critic(target, obj, history):
    """Kalau verdict vulnerable + flag critic-relevant + critic REJECT -> turunin ke not_confirmed.
    Mengubah obj IN-PLACE. Return True kalau di-reject (buat logging/trace)."""
    if obj.get("verdict") != "vulnerable":
        return False
    flag, ev = _critic_evidence_line(history)
    if not flag:
        return False   # verdict pakai flag deterministik (preset) -> skip, harness udah verifikasi
    ok, reason = _critic_verdict(target, obj.get("vuln_class"), flag, ev)
    if not ok:
        obj["verdict"] = "not_confirmed"
        obj["_critic_rejected"] = True
        obj["_critic_reason"] = reason
        return True
    obj["_critic_accepted"] = reason[:80]
    return False
# ================================================================================================

'''

anchor = "def run_episode(target, ep_id):"
assert anchor in src, "run_episode not found"
src = src.replace(anchor, CRITIC + anchor, 1)

# --- 2. Panggil critic di force_conclude, setelah verdict-gate downgrade ---
fc_old = '''            if fobj.get("verdict") == "vulnerable" and not _history_has_flag(history):
                fobj["verdict"] = "not_confirmed"
                fobj["_downgraded_no_flag"] = True
            history.append({"step": len(history) + 1, "model": fobj, "final": True, "forced": True})'''
fc_new = '''            if fobj.get("verdict") == "vulnerable" and not _history_has_flag(history):
                fobj["verdict"] = "not_confirmed"
                fobj["_downgraded_no_flag"] = True
            _apply_critic(target, fobj, history)   # CRITIC-PASS (#1): nolak artefak ambigu
            history.append({"step": len(history) + 1, "model": fobj, "final": True, "forced": True})'''
assert fc_old in src, "force_conclude anchor not found"
src = src.replace(fc_old, fc_new, 1)

# --- 3. Panggil critic di jalur 'done' normal, tepat sebelum append final + break ---
done_old = '''            history.append({"step": step, "model": obj, "final": True}); break'''
done_new = '''            _apply_critic(target, obj, history)   # CRITIC-PASS (#1): nolak artefak ambigu sebelum verdict final
            history.append({"step": step, "model": obj, "final": True}); break'''
assert done_old in src, "done-append anchor not found"
assert src.count(done_old) == 1, "done-append anchor not unique (%d)" % src.count(done_old)
src = src.replace(done_old, done_new, 1)

io.open(P, "w", encoding="utf-8").write(src)
print("PATCH OK: critic-pass ditambahkan (3 titik).")
# sanity compile
import py_compile
py_compile.compile(P, doraise=True)
print("COMPILE OK.")
