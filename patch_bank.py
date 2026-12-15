p = "/home/ubuntu/agentic_selfplay_vllm.py"
s = open(p).read()

# 1) import experience_bank di atas (setelah import json yg pasti ada)
if "import experience_bank" not in s:
    anchor_imp = "def _custom_exploit_evidence(stdout):"
    inject_imp = ("try:\n"
                  "    import experience_bank as _EXP\n"
                  "except Exception:\n"
                  "    _EXP = None\n\n\n")
    s = s.replace(anchor_imp, inject_imp + anchor_imp, 1)

# 2) recall pengalaman di loop nudge — setelah baris seeder dipanggil
anchor_seed = "        nudge += _exploit_seeder(target, history)   # SEEDER exploit canggih (cmdi dulu)"
assert anchor_seed in s, "anchor seeder tidak ketemu"
inject_recall = (anchor_seed + "\n"
    "        if _EXP is not None:\n"
    "            try:\n"
    "                nudge += _EXP.experience_prompt(target, history, _history_has_flag)\n"
    "            except Exception:\n"
    "                pass")
s = s.replace(anchor_seed, inject_recall, 1)

# 3) PANEN di akhir run_episode — sebelum 'return {' hasil episode
anchor_ret = "    is_chain, chain_ev = _detect_chain(history)"
assert anchor_ret in s, "anchor return run_episode tidak ketemu"
inject_harvest = ("    if _EXP is not None:\n"
    "        try:\n"
    "            _EXP.harvest_from_history(target, history, _custom_exploit_evidence, _history_has_flag)\n"
    "        except Exception:\n"
    "            pass\n"
    + anchor_ret)
s = s.replace(anchor_ret, inject_harvest, 1)

open(p, "w").write(s)
print("PATCH BANK OK: import + recall + panen")
