import json, sys
sys.path.insert(0, "/home/ubuntu")
import agentic_selfplay_vllm as H

try:
    H._xvwa_init()
except Exception as e:
    print("xvwa init warn:", e)

print("=== test_graphql DVGA ===")
print(H.tool_test_graphql({"url": "http://localhost:8085/graphql"})[:300])

print("\n=== test_ssti XVWA ===")
print(H.tool_test_ssti({"url": "http://localhost:8086/xvwa/vulnerabilities/ssti/", "param": "name", "method": "POST"})[:300])

print("\n=== test_ssrf XVWA ===")
print(H.tool_test_ssrf({"url": "http://localhost:8086/xvwa/vulnerabilities/ssrf_xspa/", "param": "img_url", "method": "POST"})[:300])
