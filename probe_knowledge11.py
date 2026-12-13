import json, requests

URL = "http://localhost:8000/v1/chat/completions"
def ask(system, user, mt=200):
    r = requests.post(URL, json={"model": "havoc0x", "messages": [
        {"role": "system", "content": system},
        {"role": "user", "content": user}], "temperature": 0.2, "max_tokens": mt}, timeout=60)
    return r.json()["choices"][0]["message"]["content"]

SYS = "You are a security analyst. Answer precisely and ground every claim in the given artefact."

print("=== 1) Draper-style: deteksi vuln di kode C ===")
code = "void cp(char *s){ char buf[8]; strcpy(buf, s); }"
print(ask(SYS, "Analyze this C/C++ function for security vulnerabilities. Answer VULNERABLE or SAFE, and if vulnerable name the bug class.\n\n```c\n%s\n```" % code))

print("\n=== 2) CSIC-style: HTTP normal/attack ===")
req = "GET /tienda1/publico/anadir.jsp?id=2'+OR+'1'='1 HTTP/1.1\nHost: localhost"
print(ask(SYS, "Is this HTTP request benign or an attack? If an attack, name the likely class.\n\n%s" % req))

print("\n=== 3) CVE-style: severity ===")
print(ask(SYS, "Here is a CVE description. Explain the vulnerability briefly and give its CVSS severity rating.\n\nSQL injection in the login form allows remote attackers to bypass authentication and dump the user table via the username parameter."))

print("\n=== 4) Remediation (cek bhs Indonesia nyampur) ===")
print(ask(SYS, "Explain the root cause and remediation for this vulnerability.\n\nSQL Injection (CWE-89) in a Node.js Express app where req.query.id is concatenated into a raw SQL string."))
