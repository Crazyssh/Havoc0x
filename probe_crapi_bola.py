import sys, json, random, re
sys.path.insert(0, "/home/ubuntu")
import requests
import agentic_selfplay_vllm as H

CRAPI = "http://localhost:8888"
S = requests.Session(); S.verify = False
rnd = random.randint(100000, 999999)
email = f"hx{rnd}@test.com"
number = "9" + str(random.randint(100000000, 999999999))

r = S.post(f"{CRAPI}/identity/api/auth/signup",
           json={"name": "Hunter X", "email": email, "number": number, "password": "Test1234!"}, timeout=20)
print("SIGNUP:", r.status_code, r.text[:150])

r = S.post(f"{CRAPI}/identity/api/auth/login",
           json={"email": email, "password": "Test1234!"}, timeout=20)
print("LOGIN:", r.status_code)
tok = ""
try:
    tok = r.json().get("token") or ""
except Exception:
    m = re.search(r'"token"\s*:\s*"([^"]+)"', r.text)
    tok = m.group(1) if m else ""
print("TOKEN len:", len(tok))

# validasi tool_test_idor BOLA pakai token + id multiple di orders
out = H.tool_test_idor({
    "url": f"{CRAPI}/workshop/api/shop/orders/1",
    "id_values": [1, 2, 3, 4, 5],
    "token": tok,
})
print("IDOR/BOLA:", out)
