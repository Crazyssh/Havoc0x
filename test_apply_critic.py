#!/usr/bin/env python3
# Uji _apply_critic (jalur PRODUKSI) + skip-marker. Butuh model lokal.
import sys; sys.path.insert(0,"/home/ubuntu")
import agentic_selfplay_vllm as A
import scan_agentic as S
model,tok = S._load_model("/home/ubuntu/llama_ft/merged_qc21_rl_f4_i10","/home/ubuntu/llama_ft/qc21_rl_f2")
S._install_local_chat(A, model, tok)
T="http://localhost:8080"

def mk(stdout):
    # history 1 step run_code dgn custom_exploit_confirmed true
    res = 'STDOUT:\n%s\n{"custom_exploit_confirmed": true, "evidence_kinds": ["os_cmd_output"]}' % stdout
    return [{"step":1,"tool":"run_code","result":res}]

# A: uid= ASLI dari exploit bebas (bukan marker seeder) -> critic harus ACCEPT -> verdict tetap vulnerable
obj_a={"verdict":"vulnerable","vuln_class":"cmdi"}
rej_a=A._apply_critic(T,obj_a, mk("uid=33(www-data) gid=33(www-data) groups=33(www-data)"))

# B: PALSU uid= nyasar di HTML + 500 -> critic harus REJECT -> verdict jadi not_confirmed
obj_b={"verdict":"vulnerable","vuln_class":"cmdi"}
rej_b=A._apply_critic(T,obj_b, mk("<input name=uid= value=''> generic 500 error page, nothing executed"))

# C: marker seeder deterministik XSS -> critic harus SKIP -> verdict tetap vulnerable
obj_c={"verdict":"vulnerable","vuln_class":"xss_live_reflected"}
rej_c=A._apply_critic(T,obj_c, mk("XSS_REFLECTED_RAW param=searchTerm ctx=js-breakout"))

# D: marker seeder SQLi boolean -> SKIP -> tetap vulnerable
obj_d={"verdict":"vulnerable","vuln_class":"sqli"}
rej_d=A._apply_critic(T,obj_d, mk("SQLI_BOOLEAN param=category true_len=5123 false_len=1980"))

print("\n=== _apply_critic (produksi) ===")
print("A uid= ASLI        -> verdict=%-13s rejected=%s accepted=%s" % (obj_a['verdict'],rej_a,obj_a.get('_critic_accepted')))
print("B uid= PALSU/HTML  -> verdict=%-13s rejected=%s reason=%s" % (obj_b['verdict'],rej_b,str(obj_b.get('_critic_reason'))[:60]))
print("C marker XSS seeder -> verdict=%-13s rejected=%s (SKIP?)" % (obj_c['verdict'],rej_c))
print("D marker SQLi seeder-> verdict=%-13s rejected=%s (SKIP?)" % (obj_d['verdict'],rej_d))
good = obj_a['verdict']=="vulnerable" and obj_b['verdict']=="not_confirmed" and rej_b and obj_c['verdict']=="vulnerable" and obj_d['verdict']=="vulnerable"
print("\nVERDICT UJI:", "LULUS (critic aktif utk bebas, skip utk marker seeder)" if good else "GAGAL")
