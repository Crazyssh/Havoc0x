import json, sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as H

# 1) crAPI signup (JSON 405) -> xss harus False sekarang (FP fix)
r1 = H.tool_test_param({"url": "http://localhost:8888/identity/api/auth/signup", "param": "username", "payload": "'"})
print("crAPI  xss=", json.loads(r1).get("xss_unescaped_confirmed"), "(harus False)")

# 2) bWAPP reflected xss (HTML) -> harus tetap True
r2 = H.tool_test_param({"url": "http://localhost:8083/xss_get.php?firstname=x&lastname=y&form=submit", "param": "firstname", "payload": "<script>alert(1)</script>"})
j2 = json.loads(r2); print("bWAPP  xss=", j2.get("xss_unescaped_confirmed"), "status=", j2.get("status"), "(harus True)")

# 3) DVWA reflected xss (HTML)
r3 = H.tool_test_param({"url": "http://localhost:8080/vulnerabilities/xss_r/?name=hello", "param": "name", "payload": "<script>alert(1)</script>"})
j3 = json.loads(r3); print("DVWA   xss=", j3.get("xss_unescaped_confirmed"), "status=", j3.get("status"), "(harus True)")

# 4) XVWA reflected xss
r4 = H.tool_test_param({"url": "http://localhost:8086/vulnerabilities/xss_r/", "param": "item", "payload": "<script>alert(1)</script>"})
j4 = json.loads(r4); print("XVWA   xss=", j4.get("xss_unescaped_confirmed"), "status=", j4.get("status"))
