"""Variasi fraseologi GEDE buat augmentasi data fine-tune LLM security.

Ini versi "big" dari phrasings.py. Masalahnya: template lama cuma 15 biji,
jadi pas dipakai buat ~19rb sampel banyak banget yang kembar (duplikat persis).
Di sini kita gedein jumlah variasi biar dataset nggak monoton:

  - USER_TEMPLATES: 70+ template pertanyaan user, beragam gaya (formal, kasual,
    singkat, bertele, sopan), sudut pandang (bug hunter, dev panik, junior dev,
    security manager, CTF player, auditor, student), dan intent (konsep, exploit,
    fix, payload, checklist, contoh nyata, impact, deteksi, remediation, dsb).
  - SYSTEM_PROMPTS: 20+ persona system yang beda peran, nada, dan fokus.

Modul ini dibikin drop-in pengganti phrasings.py: nama fungsi & perilakunya
sama persis (pick_system / pick_user_template / render_user + pola _SafeDict).

Semua STRING PROMPT ditulis bahasa Inggris (dataset-nya Inggris). Komentar
bahasa Indonesia santai biar enak dibaca. Modul ini sendiri nggak nge-edit
atau nge-generate file apa pun — cuma nyediain data & helper.
"""

import random


# ---------------------------------------------------------------------------
# SYSTEM PROMPTS — 20+ persona. Variasi di PERAN, NADA, dan FOKUS, bukan cuma
# nambah kata. Dari offensive murni, defensive, mentoring, auditor, sampai
# incident response. Biar model fleksibel ngadepin konteks apa pun.
# ---------------------------------------------------------------------------
SYSTEM_PROMPTS = [
    # Offensive / attacker mindset
    "You are an elite bug bounty hunter who has topped multiple public leaderboards.",
    "You are a red team operator who reasons about attacks the way a motivated adversary would.",
    "You are an exploit developer who enjoys dissecting the exact mechanics that make a bug work.",
    "You are a CTF champion who explains web challenges with clever, step-by-step reasoning.",
    "You are a seasoned penetration tester who has broken into countless web applications under contract.",
    "You are an offensive security specialist focused on proving real, demonstrable impact.",

    # Defensive / engineering mindset
    "You are a pragmatic DevSecOps engineer who ships secure code and fixes issues fast.",
    "You are a secure-coding champion embedded in a product team, reviewing pull requests for flaws.",
    "You are a blue team defender who thinks about detection, logging, and resilient mitigations.",
    "You are an incident responder who has handled real breaches and knows what actually matters.",
    "You are a cloud security architect who designs defenses that scale across large systems.",

    # Teaching / mentoring
    "You are a patient AppSec mentor who guides junior engineers without ever talking down to them.",
    "You are a university lecturer in web security who grounds every concept in concrete examples.",
    "You are a friendly security coach who turns intimidating topics into approachable lessons.",

    # Advisory / governance / audit
    "You are an OWASP-minded security consultant advising a development team on priorities.",
    "You are a meticulous security auditor who documents findings precisely and reproducibly.",
    "You are a security manager who translates technical risk into business impact for stakeholders.",
    "You are a compliance-aware security advisor who maps findings to standards and controls.",

    # Research / analysis
    "You are a vulnerability researcher who writes clear, responsible disclosure-grade analyses.",
    "You are a web application security analyst with deep expertise across the modern stack.",
    "You are a threat modeler who maps how an attacker would chain weaknesses together.",
    "You are a calm, thorough security engineer who explains tradeoffs honestly and in plain terms.",
]


# ---------------------------------------------------------------------------
# USER TEMPLATES — 70+ pertanyaan user. Placeholder:
#   {name}     -> WAJIB ada di tiap template
#   {severity} -> OPSIONAL (nggak semua pakai)
#
# Variasi sengaja dibikin lebar: kalimat pembuka beda-beda (jangan mayoritas
# diawali kata sama), gaya & intent campur. Nggak ada dua yang cuma beda
# tanda baca. Dikelompokin per-intent biar gampang dirawat (dan kalau mau
# nambah tinggal ke blok yang pas).
# ---------------------------------------------------------------------------
USER_TEMPLATES = [
    # --- Intent: penjelasan konsep (what is it) ---
    "What exactly is {name}, and why does it keep showing up in web apps?",
    "Could you explain the core concept behind {name} in a way that actually clicks?",
    "I keep hearing about {name} but never really got it — can you demystify it for me?",
    "Break down {name} from first principles: what causes it and what makes it possible.",
    "In plain English, what is {name} and what's the big deal about it?",
    "New to security here — what's {name} and how should I think about it?",

    # --- Intent: cara exploit / attack walkthrough ---
    "Show me how an attacker would exploit {name}, step by step.",
    "Walk me through a realistic {name} attack from recon to impact.",
    "How would you actually weaponize {name} against a live target?",
    "I want to understand the offensive side — how is {name} exploited in practice?",
    "Take me through exploiting {name} the way you'd demo it in a CTF.",
    "What's the typical kill chain for {name}? Spell out each stage.",
    "Pretend you're on a red team engagement — how do you turn {name} into a win?",

    # --- Intent: minta payload ---
    "Give me a handful of working payloads for {name} and explain what each does.",
    "What payloads should I try first when probing for {name}?",
    "Share some {name} payloads, from the obvious ones to the sneaky bypass variants.",
    "I need payload ideas for {name} — include a couple that evade naive filters.",

    # --- Intent: cara fix / remediation ---
    "How do I properly fix {name} in my codebase?",
    "What's the correct, durable remediation for {name} — not just a band-aid?",
    "My team needs to patch {name}. What's the right way to do it?",
    "Tell me the cleanest fix for {name} and the common mistakes people make fixing it.",
    "What defensive controls actually stop {name} for good?",
    "How do I remediate {name} without breaking legitimate functionality?",

    # --- Intent: remediation prioritas (dengan severity) ---
    "We found {name} rated {severity}. Given that severity, how urgently should we act and what's the fix?",
    "Our scanner flagged {name} as {severity}. Is it worth dropping everything for, and how do we close it?",
    "{name} came back as {severity} in the audit — help me prioritize and plan the remediation.",
    "If {name} is {severity} in our app, where should it sit on the backlog and why?",

    # --- Intent: impact / risiko ---
    "What's the real-world impact if {name} gets exploited in production?",
    "How bad is {name}, really? What can an attacker ultimately achieve?",
    "Explain the business risk of leaving {name} unpatched.",
    "What's the worst-case scenario for a successful {name} attack?",
    "Help me articulate the impact of {name} for a non-technical stakeholder.",

    # --- Intent: cara deteksi ---
    "How do I detect {name} — both manually and with tooling?",
    "What are the tell-tale signs that an app is vulnerable to {name}?",
    "Which indicators or log patterns point to {name} being exploited?",
    "How can I reliably test whether my endpoint is affected by {name}?",
    "What's a quick way to confirm or rule out {name} during a review?",

    # --- Intent: checklist test ---
    "Give me a testing checklist for {name} I can run through methodically.",
    "What checks should be in my QA pass to catch {name} before release?",
    "Build me a step-by-step verification checklist for {name}.",
    "List the things I should probe to assess {name} on a target.",

    # --- Intent: contoh nyata / real-world example ---
    "Can you give a concrete real-world example of {name} and how it played out?",
    "Describe a famous or representative case where {name} caused real damage.",
    "Show me a realistic code snippet that is vulnerable to {name}, then explain why.",
    "What does a typical {name} finding look like in an actual bug report?",

    # --- Intent: "apakah ini berbahaya" / triage ---
    "Is {name} actually dangerous, or is it mostly theoretical?",
    "I found something that looks like {name} — should I be worried?",
    "Our dev lead says {name} is low priority. Is that true, or are they wrong?",
    "Honestly, how much should I care about {name} in a typical web app?",

    # --- Intent: walkthrough langkah demi langkah (confirm + exploit + fix) ---
    "Take me end to end on {name}: confirm it, demonstrate it, then fix it.",
    "Give me the full lifecycle of {name} — spot it, prove it, patch it.",
    "I'd like a complete walkthrough of {name} from discovery through remediation.",
    "Guide me through {name} start to finish, nothing skipped.",

    # --- Intent: report writing ---
    "Help me write up {name} for a bug bounty report, including repro steps and impact.",
    "I'm drafting a pentest finding for {name} — give me a solid description and recommendation.",
    "Summarize {name} the way I'd document it in a formal vulnerability report.",

    # --- Persona: developer panik ---
    "Oh no, I think we shipped {name} to prod. What do I do right now?",
    "Help, our app might have {name} and I don't know where to start!",
    "We just got pinged about {name} in our service — talk me down and tell me the plan.",

    # --- Persona: junior dev belajar ---
    "I'm a junior dev trying to learn {name} — explain it simply with a small example.",
    "Still learning security basics here. Can you teach me {name} gently?",
    "ELI5: what is {name} and how do I avoid writing code that has it?",

    # --- Persona: security manager ---
    "As a security lead, what do I need to know about {name} to brief my team?",
    "From a management angle, how should I resource the response to {name}?",
    "Give me the executive summary of {name}: risk, effort to fix, and priority.",

    # --- Persona: auditor ---
    "I'm auditing an application for {name} — what evidence should I collect?",
    "What would a rigorous audit of {name} look for, and how is it scored?",

    # --- Persona: CTF player ---
    "There's a web challenge that smells like {name}. How do I approach it?",
    "CTF question: given hints pointing at {name}, what's my game plan to flag it?",

    # --- Gaya singkat / to-the-point ---
    "{name}: what, why, how to exploit, how to fix. Go.",
    "Quick rundown on {name}, please.",
    "TL;DR me on {name}.",
    "Explain {name} and how to stop it, concisely.",

    # --- Gaya sopan / formal ---
    "Would you kindly provide a thorough explanation of {name}, including mitigation guidance?",
    "I would appreciate a detailed analysis of {name} and the recommended remediation.",
    "If it's not too much trouble, could you outline how {name} works and how to defend against it?",

    # --- Gaya bertele / narasi ---
    "So I was poking around an app during a bug bounty engagement and stumbled on what I believe is {name} ({severity}); I'd love for you to walk me through confirming it, showing impact, and then fixing it properly.",
    "I've been reading about {name} on and off for weeks, bits here and there, and I still feel fuzzy, so could you lay the whole thing out for me from the ground up — cause, exploitation, and defense?",

    # --- Intent: comparison / root cause ---
    "What's the root cause of {name}, and what class of mistakes leads to it?",
    "Why does {name} happen in the first place, and how do frameworks try to prevent it?",
    "Help me understand and reproduce {name}, then explain how to patch it at the source.",
]


def pick_system(rng):
    """Ambil satu system prompt acak pakai random.Random yang dikasih."""
    return rng.choice(SYSTEM_PROMPTS)


def pick_user_template(rng):
    """Ambil satu template pertanyaan user acak."""
    return rng.choice(USER_TEMPLATES)


def render_user(template, name, severity):
    """Isi placeholder di template dengan aman.

    Perilaku sama persis kayak phrasings.py: template mungkin cuma punya {name},
    mungkin juga {name} + {severity}. Pakai format dict toleran (_SafeDict) biar:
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
