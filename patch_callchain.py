#!/usr/bin/env python3
# Patch #5: Call-chain SAST (Vulnhuntr) -> code_scan.py
# (1) confidence threshold (jalanin PoC cuma kalau LLM confidence >= ambang)
# (2) call-chain context same-file (sertakan fungsi yg dipanggil = rantai source->sink)
# (3) kelas baru: deserialisasi (pickle.loads/yaml.load user input)
import io
P = "/home/ubuntu/code_scan.py"
s = io.open(P, encoding="utf-8").read()

# 1. tambah kelas deser ke _BUILDERS + _CLASS_ARTEFACT
s = s.replace(
    '    "eval": (P.build_eval_poc, "__import__(\'os\').popen(\'id\').read()"),\n'
    '    "code-injection": (P.build_eval_poc, "__import__(\'os\').popen(\'id\').read()"),\n'
    '}',
    '    "eval": (P.build_eval_poc, "__import__(\'os\').popen(\'id\').read()"),\n'
    '    "code-injection": (P.build_eval_poc, "__import__(\'os\').popen(\'id\').read()"),\n'
    '    "deserialization": (P.build_deser_poc, "__PICKLE_ID__"),\n'
    '    "insecure-deserialization": (P.build_deser_poc, "__PICKLE_ID__"),\n'
    '}', 1)
s = s.replace(
    '    "path-traversal": "path-traversal", "lfi": "path-traversal",\n}',
    '    "path-traversal": "path-traversal", "lfi": "path-traversal",\n'
    '    "deserialization": "cmdi", "insecure-deserialization": "cmdi",\n}', 1)

# 2. _llm_find_vuln: minta confidence 0-10 + kelas deser
old_sys = '''    sys_p = ("You are a security code auditor. Given ONE Python function, decide if it has an "
             "EXECUTABLE injection vulnerability that a crafted argument could trigger. "
             "Focus on: command-injection (shell=True / os.system / os.popen with user input), "
             "path-traversal (open() with user path), eval/exec of user input. "
             "Reply ONLY compact JSON: "
             '{"vulnerable":true/false,"vuln_class":"cmdi|path-traversal|eval","arg_index":0,'
             '"payload":"<string that triggers it>","reason":"<short>"}. '
             "If safe (e.g. subprocess with arg list, no shell), vulnerable=false.")'''
new_sys = '''    sys_p = ("You are a security code auditor. Given ONE Python function (plus any helper functions it "
             "calls, shown for context), decide if it has an EXECUTABLE injection vulnerability that a "
             "crafted argument could trigger, tracing the data-flow from the function's parameter (source) "
             "to a dangerous sink. "
             "Focus on: command-injection (shell=True / os.system / os.popen with user input), "
             "path-traversal (open() with user path), eval/exec of user input, "
             "insecure-deserialization (pickle.loads / yaml.load(Loader=unsafe) of user input). "
             "Reply ONLY compact JSON: "
             '{"vulnerable":true/false,"vuln_class":"cmdi|path-traversal|eval|deserialization","arg_index":0,'
             '"payload":"<string that triggers it>","confidence":0-10,"reason":"<short data-flow>"}. '
             "confidence: 0-6 unlikely, 7 investigate, 8-10 very likely. "
             "If safe (e.g. subprocess with arg list, no shell, sink not reachable from input), vulnerable=false.")'''
assert old_sys in s, "sys_p anchor miss"
s = s.replace(old_sys, new_sys, 1)

# 3. scan_function: pakai confidence threshold
old_scan = '''    verdict = _llm_find_vuln(chat, func_name, func_src)
    if not verdict or not verdict.get("vulnerable"):
        return {"func": func_name, "verdict": "safe_or_unknown", "confirmed": False}
    vc = str(verdict.get("vuln_class", "")).lower().strip()'''
new_scan = '''    verdict = _llm_find_vuln(chat, func_name, func_src)
    if not verdict or not verdict.get("vulnerable"):
        return {"func": func_name, "verdict": "safe_or_unknown", "confirmed": False}
    # #5 confidence threshold (Vulnhuntr): PoC mahal -> cuma jalanin kalau LLM cukup yakin
    conf = verdict.get("confidence", 10)
    try:
        conf = float(conf)
    except Exception:
        conf = 10
    if conf < _CONF_THRESHOLD:
        return {"func": func_name, "verdict": "below_confidence", "confidence": conf,
                "vuln_class": verdict.get("vuln_class"), "confirmed": False,
                "note": "LLM confidence %.0f < %d -> PoC di-skip" % (conf, _CONF_THRESHOLD)}
    vc = str(verdict.get("vuln_class", "")).lower().strip()'''
assert old_scan in s, "scan_function anchor miss"
s = s.replace(old_scan, new_scan, 1)

# 4. konstanta ambang + call-chain extractor, sebelum extract_functions
cc = '''_CONF_THRESHOLD = int(os.environ.get("CODESCAN_CONF", "7"))  # #5 Vulnhuntr: 7=investigate ke atas


def with_callees(name, func_src, all_funcs):
    """#5 CALL-CHAIN (Vulnhuntr, versi same-file): sertakan body fungsi lain yg DIPANGGIL func ini,
    biar LLM bisa telusuri rantai source->sink lintas-fungsi. Ringan: 1 level, same-file."""
    fmap = {n: src for n, src in all_funcs}
    called = set()
    try:
        import ast as _ast
        for node in _ast.walk(_ast.parse(func_src)):
            if isinstance(node, _ast.Call):
                f = node.func
                nm = getattr(f, "id", None) or getattr(f, "attr", None)
                if nm and nm in fmap and nm != name:
                    called.add(nm)
    except Exception:
        pass
    if not called:
        return func_src
    ctx = "\\n\\n# --- helper functions called (context for data-flow) ---\\n"
    ctx += "\\n\\n".join(fmap[c][:600] for c in sorted(called))
    return func_src + ctx


def extract_functions(src, path):'''
s = s.replace("def extract_functions(src, path):", cc, 1)

io.open(P, "w", encoding="utf-8").write(s)
print("PATCH OK #5: confidence-threshold + call-chain + deser kelas")
import py_compile; py_compile.compile(P, doraise=True)
print("COMPILE OK")
