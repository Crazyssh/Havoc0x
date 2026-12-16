# -*- coding: utf-8 -*-
"""AUTO-PANEN dari lab: harvest_presets() -> simpan RESEP tool-preset yg KEBUKTI (flag true) sbg pengalaman.
Beda dari harvest_from_history (cuma run_code/chain). Ini panen dari PRESET tool (test_cmd_inject,
test_param, test_idor, dll) saat flag *_confirmed=true -> AI keliling lab (preset nyala) = bank keisi SENDIRI.
Pengalaman resep di-replay sbg langkah-tool via experience_prompt (nanti bisa di-upgrade jadi run_code).
By-evidence: cuma yg ADA flag true di result yg masuk (sama ketat spt yg lain).
"""
import io
P = "/home/ubuntu/experience_bank.py"
s = io.open(P, encoding="utf-8").read()
if "def harvest_presets" in s:
    print("already has harvest_presets"); raise SystemExit(0)

# flag -> vuln_class mapping utk resep
addfn = '''

# flag true di result -> (vuln_class) utk panen resep preset
_FLAG_VCLASS = {
    "cmd_injection_confirmed": "cmdi", "sql_error_signature": "sqli", "sqli_dump_confirmed": "sqli",
    "sql_time_blind_confirmed": "sqli-blind", "xss_unescaped_confirmed": "xss",
    "idor_confirmed": "idor", "broken_object_auth_confirmed": "bola",
    "info_leak_confirmed": "info-leak", "jwt_weak_confirmed": "jwt",
    "mass_assignment_confirmed": "mass-assignment", "open_redirect_confirmed": "open-redirect",
    "auth_bypass_confirmed": "auth-bypass", "graphql_introspection_open": "graphql-leak",
}


def harvest_presets(target, history):
    """Panen RESEP dari preset tool yg kebukti (flag true). AI keliling lab -> bank keisi sendiri.
    Return list (vuln_class, tool) yg baru disimpan. Cuma yg ada flag true (by-evidence)."""
    saved = []
    tk = _target_kind(target)
    for h in history:
        tool = h.get("tool")
        if not tool or tool == "run_code":
            continue  # run_code udah dihandle harvest_from_history
        res = str(h.get("result", "")).lower()
        args = h.get("args") or {}
        # cari flag true di result
        hit = None
        for flag, vc in _FLAG_VCLASS.items():
            if ('"%s": true' % flag) in res or ('"%s":true' % flag) in res:
                hit = (flag, vc); break
        if not hit:
            continue
        flag, vc = hit
        # resep = tool + args (payload/param/url) yg sukses -> reusable sbg langkah
        import json as _j
        recipe = _j.dumps({"tool": tool, "args": args, "flag": flag}, ensure_ascii=False)[:1500]
        tech = "preset %s %s -> %s" % (tool, _j.dumps({k: args[k] for k in list(args)[:3]}, ensure_ascii=False)[:120], flag)
        if exp_save(vc, tk, tech, recipe, "preset_" + flag):
            saved.append((vc, tool))
    return saved
'''
s = s.rstrip() + addfn
io.open(P, "w", encoding="utf-8").write(s)
print("harvest_presets added")
