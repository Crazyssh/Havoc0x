#!/usr/bin/env python3
# Patch: integrasi recon_arsenal (#1 Arjun + #2 seeder 8-kelas) ke experience_bank.seeder_live
import io
P="/home/ubuntu/experience_bank.py"
s=io.open(P,encoding="utf-8").read()

# 1. import recon_arsenal (opsional, aman kalau nggak ada)
if "import recon_arsenal" not in s:
    s = s.replace(
        'BANK_PATH = os.environ.get("EXP_BANK", "/home/ubuntu/experience_bank.json")',
        'BANK_PATH = os.environ.get("EXP_BANK", "/home/ubuntu/experience_bank.json")\n'
        'try:\n'
        '    import recon_arsenal as _ARS\n'
        'except Exception:\n'
        '    _ARS = None\n', 1)

# 2. sisipkan fungsi arsenal sebelum def seeder_live
arsenal_fn = '''
def _arjun_block(target, history):
    """#1 ARJUN: kalau param dikit/ragu, sodorin kode discovery param tersembunyi dulu."""
    if _ARS is None:
        return ""
    params = _params_from(target, history)
    # kalau cuma tebakan default (nggak ada recon nyata) ATAU param <=2 -> discovery dulu
    default_guess = params == ["id", "q", "search", "productId", "name"]
    did_arjun = any("PARAM_FOUND=" in str(h.get("result", "")) for h in (history or []))
    if did_arjun or (not default_guess and len(params) > 2):
        return ""
    extra = [p for p in params if p not in ("id", "q", "search", "productId", "name")]
    code = _ARS.arjun_code(_u_base(target), extra)
    return ("\\n\\n[RECON-ARJUN] Few/guessed params. FIRST discover hidden params. "
            "COPY into run_code and RUN AS-IS; each PARAM_FOUND= is a real parameter to attack next:\\n"
            "```\\n" + code + "```\\n")

def _u_base(target):
    import urllib.parse as _up2
    t = str(target)
    return _up2.urljoin(t, _up2.urlparse(t).path) or t

def _extended_arsenal_block(target, history):
    """#2 SEEDER 8-KELAS BARU: sodorin arsenal lanjutan kalau SQLi/XSS dasar belum hit.
    Satu kelas per giliran biar fokus (urut by-value). Kode lengkap, AI tinggal RUN."""
    if _ARS is None:
        return ""
    params = _params_from(target, history)
    base = _u_base(target)
    allres = " ".join(str(h.get("result", "")) for h in (history or []))
    # kelas yg UDAH dicoba (marker muncul di history) -> skip, maju ke berikutnya
    order = [
        ("ssti", "SSTI_CONFIRMED", lambda: _ARS.ssti_code(base, params[:5])),
        ("time_sqli", "SQLI_TIME_BLIND", lambda: _ARS.time_blind_sqli_code(base, params[:4])),
        ("path", "PATH_TRAVERSAL", lambda: _ARS.path_traversal_code(base, params[:5])),
        ("nosqli", "NOSQLI_BOOLEAN", lambda: _ARS.nosqli_code(base, params[:4])),
        ("xss_attr", "XSS_REFLECTED_RAW", lambda: _ARS.xss_attribute_code(base, params[:5])),
        ("graphql", "GRAPHQL_INTROSPECTION_OPEN", lambda: _ARS.graphql_code(base)),
        ("proto", "PROTO_POLLUTION_REFLECTED", lambda: _ARS.proto_pollution_code(base, params[:4])),
        ("jwt", "JWT_ALG_NONE_ACCEPTED", lambda: _ARS.jwt_code(base)),
    ]
    tried_tags = [tag for _, tag, _ in order if ("_tried_" + tag) in allres or tag in allres]
    for name, tag, gen in order:
        marker_tried = ("[ARSENAL:%s]" % name) in allres
        if marker_tried or tag in allres:
            continue
        code = gen()
        return ("\\n\\n[ARSENAL:%s] Basic SQLi/XSS gave nothing. Try %s next. "
                "COPY into run_code and RUN AS-IS (don't rewrite). "
                "A printed %s = real artefact = confirmed:\\n```\\n%s```\\n"
                % (name, name.upper(), tag, code))
    return ""

'''
s = s.replace("def seeder_live(target, history, flag_fn):", arsenal_fn + "\ndef seeder_live(target, history, flag_fn):", 1)

# 3. seeder_live: sebelum return `s`, tambahin arjun + arsenal block
old_ret = '''    did_code = any(h.get("tool") == "run_code" for h in (history or []))
    if did_code:
        s += ("[SEEDER-LIVE+] Last run_code had no artefact. RUN the exact block above (don't modify it); "
              "if a param name was wrong, swap in a real one from recon and run again.\\n")
    return s'''
new_ret = '''    did_code = any(h.get("tool") == "run_code" for h in (history or []))
    if did_code:
        s += ("[SEEDER-LIVE+] Last run_code had no artefact. RUN the exact block above (don't modify it); "
              "if a param name was wrong, swap in a real one from recon and run again.\\n")
    # #1 Arjun param-discovery (kalau param dikit) + #2 arsenal 8-kelas lanjutan
    try:
        s = _arjun_block(target, history) + s
    except Exception:
        pass
    try:
        s += _extended_arsenal_block(target, history)
    except Exception:
        pass
    return s'''
assert old_ret in s, "seeder_live return anchor not found"
s = s.replace(old_ret, new_ret, 1)

io.open(P,"w",encoding="utf-8").write(s)
print("PATCH OK: arsenal + arjun diintegrasi ke seeder_live")
import py_compile; py_compile.compile(P, doraise=True)
print("COMPILE OK")
