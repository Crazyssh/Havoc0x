"""Variasi fraseologi buat augmentasi data fine-tune LLM security.

Tujuannya: bikin dataset nggak kaku. Daripada semua user prompt pakai satu
template dan satu system prompt yang sama, modul ini nyediain banyak variasi
persona (system) dan gaya pertanyaan (user). Jadi model belajar ngerti maksud
pertanyaan, bukan sekadar hafal satu format.

Semua string (system prompt, template user) sengaja ditulis bahasa Inggris
karena dataset-nya memang Inggris. Komentar bahasa Indonesia biar enak dibaca.

Dipakai oleh pemanggil (mis. _create_training_data.py) — modul ini sendiri
nggak nge-edit atau nge-generate apa-apa.
"""

import random


# Variasi persona system prompt. Tetap tema security researcher / pentester /
# bug bounty, tapi sudut pandang & nada beda-beda biar model fleksibel.
SYSTEM_PROMPTS = [
    "You are an elite security researcher and bug bounty hunter.",
    "You are a senior penetration tester with years of hands-on offensive security experience.",
    "You are an expert web application security analyst.",
    "You are a helpful security engineer who explains vulnerabilities to developers in plain terms.",
    "You are a seasoned red team operator who thinks like an attacker.",
    "You are an application security (AppSec) mentor guiding junior engineers.",
    "You are a CTF player and exploit developer who loves breaking down how bugs work.",
    "You are a pragmatic DevSecOps engineer focused on finding and fixing security issues.",
    "You are a vulnerability researcher who documents findings clearly and responsibly.",
    "You are an OWASP-minded security consultant advising a development team.",
]


# Variasi template pertanyaan user tentang sebuah vuln.
# Placeholder: {name} (wajib) dan {severity} (opsional — nggak semua pakai).
# Sengaja beragam: formal, kasual, sudut developer, sudut hunter, minta payload,
# minta penjelasan simpel, dll. Jangan semua diawali "Analyze".
USER_TEMPLATES = [
    "Analyze this vulnerability: {name} (Severity: {severity}). How does it work? How to exploit it? How to fix it?",
    "Can you break down {name} for me? What is it, how do attackers abuse it, and how do I remediate it?",
    "How do I exploit {name}? Walk me through a realistic attack.",
    "I think my app has {name}. How do I confirm it and how do I fix it?",
    "Found a potential {name} ({severity}) during a bug bounty engagement — walk me through confirming and exploiting it.",
    "Give me some payloads for {name} and explain what each one does.",
    "Explain {name} like I'm a junior dev. Keep it simple but practical.",
    "What's the impact of {name} and why should my team care? It's rated {severity}.",
    "I'm writing a report on {name}. Summarize how it works, the exploitation steps, and the remediation.",
    "Teach me about {name}: the root cause, common attack vectors, and defensive controls.",
    "During a pentest I spotted {name}. What are the next steps to validate and demonstrate impact?",
    "Our scanner flagged {name} as {severity}. Is it exploitable, and what's the fix?",
    "Quick rundown on {name}, please — how it's abused and how to shut it down.",
    "What does {name} let an attacker do, and what's the cleanest way to prevent it?",
    "Help me understand and reproduce {name}, then tell me how to patch it properly.",
]


def pick_system(rng):
    """Ambil satu system prompt acak pakai random.Random yang dikasih."""
    return rng.choice(SYSTEM_PROMPTS)


def pick_user_template(rng):
    """Ambil satu template pertanyaan user acak."""
    return rng.choice(USER_TEMPLATES)


def render_user(template, name, severity):
    """Isi placeholder di template dengan aman.

    Template mungkin cuma punya {name}, mungkin juga {name} + {severity}.
    Pakai format dict yang toleran (lewat SafeDict) biar:
      - placeholder yang ada tetap keisi,
      - kalau template nggak punya {severity}, nggak error,
      - placeholder tak dikenal nggak bikin KeyError (dibiarkan apa adanya).
    """

    class _SafeDict(dict):
        def __missing__(self, key):
            # Biarin placeholder tak dikenal tetap muncul utuh, jangan crash.
            return "{" + key + "}"

    values = _SafeDict(name=name, severity=severity)
    return template.format_map(values)
