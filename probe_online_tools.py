# -*- coding: utf-8 -*-
"""Verifikasi tool harness bisa micu flag di target ONLINE (reliable?)."""
import sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as A
import json

tests = [
    # testasp vulnweb: SQLi di search
    ("testasp-sqli", lambda: A.tool_test_param({"url": "http://testasp.vulnweb.com/Search.asp", "param": "tfSearch", "payload": "'"})),
    # firing-range reflected XSS
    ("firing-xss", lambda: A.tool_test_param({"url": "https://public-firing-range.appspot.com/reflected/parameter/body", "param": "q", "payload": "<script>alert(1)</script>"})),
    # firing-range redirect
    ("firing-redirect", lambda: A.tool_test_param({"url": "https://public-firing-range.appspot.com/redirect/parameter/header", "param": "url", "payload": "https://evil.example/"})),
    # testphp-like: rest.vulnweb
    ("rest-vulnweb", lambda: A.tool_get_body_summary({"url": "http://rest.vulnweb.com/"})),
    # php.testsparker SQLi
    ("testsparker", lambda: A.tool_test_param({"url": "http://php.testsparker.com/artist.php", "param": "id", "payload": "'"})),
    # testfire login
    ("testfire-login", lambda: A.tool_test_login({"url": "https://demo.testfire.net/doLogin", "email": "' OR 1=1--", "email_field": "uid", "password_field": "passw"})),
    # httpbin redirect (API)
    ("httpbin-redir", lambda: A.tool_test_param({"url": "https://httpbin.org/redirect-to", "param": "url", "payload": "https://evil.example/"})),
]

for name, fn in tests:
    try:
        r = fn()
        # tampilkan flag yg true
        flags = [f for f in A._HARD_FLAGS if ('"%s": true' % f) in str(r) or ('"%s":true' % f) in str(r)]
        print(name, "| FLAGS:", flags or "none", "|", str(r)[:130])
    except Exception as e:
        print(name, "ERROR", str(e)[:80])
