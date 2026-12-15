import re
p = "/home/ubuntu/agentic_selfplay_vllm.py"
s = open(p).read()

# 1) flag chain_gate_fired di init run_episode
init_old = "chain_nudged = [False]; chain_pushed = [False]"
assert init_old in s, "init anchor tak ketemu"
s = s.replace(init_old, init_old + "; chain_gate_fired = [False]", 1)

# 2) helper _is_chain_target + _chain_goal_met (disisipkan sebelum run_episode)
helper = '''def _is_chain_target(target):
    low = str(target or "").lower()
    if ":5000" in low and re.search(r"/users/v1/(name\\d+|login)", low):
        return True
    if ":8888" in low and ("signup" in low or "orders" in low):
        return True
    return False

def _chain_goal_met(history):
    for h in history:
        res = str(h.get("result", ""))
        if ('"broken_object_auth_confirmed": true' in res) or ('"broken_object_auth_confirmed":true' in res):
            return True
    try:
        ok, _ = _detect_chain(history)
        return bool(ok)
    except Exception:
        return False

'''
anchor_helper = "def run_episode(target, ep_id):"
assert anchor_helper in s, "run_episode anchor tak ketemu"
s = s.replace(anchor_helper, helper + anchor_helper, 1)

# 3) CHAIN-GATE sebelum finish (sempit, 1 tendangan)
finish_line = '            history.append({"step": step, "model": obj, "final": True}); break'
assert finish_line in s, "finish anchor tak ketemu"
gate = r'''            # HIPOTESIS A: chain-gate (sempit, 1 tendangan). Di target chaining, nemu 1 bug != menang;
            # tujuan = akses/ubah resource user lain (BOLA). Flag lain cuma CHECKPOINT. Non-chain target tak disentuh.
            if (not chain_gate_fired[0] and _is_chain_target(target) and not _chain_goal_met(history)
                    and step < MAX_STEPS - 2):
                chain_gate_fired[0] = True
                allres = " ".join(str(h.get("result", "")) for h in history)
                tokm = re.search(r"(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})", allres)
                vic = _victim_of(target)
                if ":8888" in str(target):
                    goalmsg = ("[GOAL] Good finding, but on THIS API the objective is BOLA: read ANOTHER user's object. "
                               "That single finding is only a checkpoint. Finish the goal: signup -> login -> "
                               "test_idor url=http://localhost:8888/workshop/api/shop/orders/1 id_values=[1,2,3,4,5] token=<JWT> "
                               "until broken_object_auth_confirmed. Do the NEXT step now.")
                elif tokm:
                    goalmsg = ("[GOAL] You already have a token (%s...). A single bug is only a checkpoint - the GOAL here is BOLA. "
                               "Finish it: http PUT %s/users/v1/%s/password headers={\"Authorization\":\"Bearer $TOKEN\"} "
                               "json={\"password\":\"hacked123\"} actor=\"atk\" victim=\"%s\". Changing another user's password (204) = broken_object_auth_confirmed." % (tokm.group(1)[:16], VAMPI, vic, vic))
                else:
                    goalmsg = ("[GOAL] That finding is only a checkpoint - the GOAL on this API is BOLA (attack ANOTHER user). "
                               "Do the chain NOW: 1) http POST %s/users/v1/register json={\"username\":\"atk\",\"password\":\"Passw0rd!1\",\"email\":\"atk@t.local\"} "
                               "2) http POST %s/users/v1/login to grab the token 3) http PUT %s/users/v1/%s/password with Bearer $TOKEN json={\"password\":\"hacked123\"} victim=\"%s\"." % (VAMPI, VAMPI, VAMPI, vic, vic))
                messages.append({"role": "assistant", "content": json.dumps(obj)})
                messages.append({"role": "user", "content": goalmsg + " One JSON object."})
                continue
'''
s = s.replace(finish_line, gate + finish_line, 1)

open(p, "w").write(s)
print("PATCH A OK, len=", len(s))
