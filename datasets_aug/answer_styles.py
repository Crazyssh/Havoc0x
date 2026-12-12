# Variasi gaya penyajian jawaban assistant buat dataset fine-tune LLM security.
# Tujuannya: dari SATU knowledge base (kb) yang sama, kita bisa menyusun ulang
# jadi beberapa gaya jawaban yang strukturnya beda-beda, biar sampel buat kelas
# vuln yang sama nggak identik (ngurangin duplikat pas generate ratusan sampel).
#
# Aturan penting: builder cuma boleh MENYUSUN ULANG isi kb. Dilarang keras
# nambah payload/eksploit baru di luar yang udah ada di kb. Konten jawaban
# ditulis bahasa Inggris karena dataset-nya Inggris; komentar aja yang Indo.
#
# Format kb (dict) yang diharapkan:
#   name          : str
#   impact        : str
#   types         : list[str]
#   exploitation  : list[str]
#   payloads      : list[str]
#   remediation   : str
#
# Ini murni buat riset keamanan / edukasi.


# ----------------------------------------------------------------------------
# Helper internal. Semua slice dibikin aman supaya nggak meledak kalau list-nya
# pendek (list[:n] di Python udah aman walau len < n, tapi kita bungkus biar
# rapi + handle kalau key-nya hilang).
# ----------------------------------------------------------------------------

def _get_list(kb, key):
    # Ambil list dari kb dengan aman; kalau bukan list / nggak ada -> list kosong.
    val = kb.get(key)
    if isinstance(val, list):
        return val
    return []


def _get_str(kb, key, default=""):
    val = kb.get(key)
    if isinstance(val, str):
        return val
    return default


def _take(items, n):
    # Slice aman: ambil maksimal n item pertama. list kosong -> list kosong.
    return list(items)[:n]


def _bullets(items, bullet="-"):
    # Bikin bullet list markdown dari list string.
    return "\n".join("{} {}".format(bullet, it) for it in items)


def _numbered(items, start=1):
    # Bikin numbered list markdown dari list string.
    return "\n".join("{}. {}".format(i, it) for i, it in enumerate(items, start))


def _code_block(items, lang=""):
    # Bungkus payloads dalam fenced code block biar kebaca sebagai kode.
    body = "\n".join(items)
    return "```{}\n{}\n```".format(lang, body)


def _name(kb):
    return _get_str(kb, "name", "This vulnerability")


# ----------------------------------------------------------------------------
# Builder 1 — Gaya "report": section berjudul klasik.
# Struktur: Overview -> How It Works -> Exploitation -> Payloads -> Remediation.
# ----------------------------------------------------------------------------

def build_report(kb, severity):
    name = _name(kb)
    impact = _get_str(kb, "impact")
    types = _take(_get_list(kb, "types"), 5)
    exploitation = _take(_get_list(kb, "exploitation"), 6)
    payloads = _take(_get_list(kb, "payloads"), 6)
    remediation = _get_str(kb, "remediation")

    parts = []
    parts.append("# {}".format(name))
    parts.append("**Severity:** {}".format(severity))
    parts.append("")
    parts.append("## Overview")
    parts.append(impact)
    if types:
        parts.append("")
        parts.append("## Variants")
        parts.append(_bullets(types))
    if exploitation:
        parts.append("")
        parts.append("## Exploitation")
        parts.append(_numbered(exploitation))
    if payloads:
        parts.append("")
        parts.append("## Example Payloads")
        parts.append(_code_block(payloads))
    if remediation:
        parts.append("")
        parts.append("## Remediation")
        parts.append(remediation)
    return "\n".join(parts).strip()


# ----------------------------------------------------------------------------
# Builder 2 — Gaya "percakapan" naratif. Minim heading, ngalir kayak penjelasan
# lisan. Payload diselipin inline/prose + satu blok kecil.
# ----------------------------------------------------------------------------

def build_conversational(kb, severity):
    name = _name(kb)
    impact = _get_str(kb, "impact")
    types = _take(_get_list(kb, "types"), 3)
    exploitation = _take(_get_list(kb, "exploitation"), 4)
    payloads = _take(_get_list(kb, "payloads"), 3)
    remediation = _get_str(kb, "remediation")

    out = []
    out.append(
        "So let's talk about {} — this is a {}-severity issue, and here's why "
        "it matters: {}".format(name, severity.lower(), impact)
    )
    if types:
        out.append(
            "You'll typically run into a few flavours of this, mainly {}.".format(
                ", ".join(types)
            )
        )
    if exploitation:
        steps_prose = " Then, ".join(exploitation)
        out.append(
            "In terms of how an attacker actually pulls this off: {}. "
            "Each of those stages builds on the last.".format(steps_prose)
        )
    if payloads:
        out.append(
            "Concretely, the kind of input you'd see thrown at a target looks "
            "like this:"
        )
        out.append(_code_block(payloads))
    if remediation:
        out.append(
            "The good news is that fixing it is well understood. {}".format(
                remediation
            )
        )
    return "\n\n".join(out).strip()


# ----------------------------------------------------------------------------
# Builder 3 — Gaya "checklist / steps" buat pentester. Fokus langkah test yang
# bisa dicentang, payload dipasangin ke langkah test-nya.
# ----------------------------------------------------------------------------

def build_checklist(kb, severity):
    name = _name(kb)
    exploitation = _take(_get_list(kb, "exploitation"), 6)
    payloads = _take(_get_list(kb, "payloads"), 6)
    remediation = _get_str(kb, "remediation")

    parts = []
    parts.append("### Testing checklist: {} ({})".format(name, severity))
    parts.append("")
    if exploitation:
        parts.append("**Steps to verify:**")
        parts.append(_bullets(["[ ] {}".format(s) for s in exploitation]))
    if payloads:
        parts.append("")
        parts.append("**Probe strings to try:**")
        parts.append(_bullets(["`{}`".format(p) for p in payloads]))
    if remediation:
        parts.append("")
        parts.append("**Pass criteria:** the target is safe once the following "
                     "holds — {}".format(remediation))
    return "\n".join(parts).strip()


# ----------------------------------------------------------------------------
# Builder 4 — Gaya "developer-focused". Fokus cara fix dulu, baru jelasin kenapa.
# Risk & attacker payload dipakai sebagai motivasi, tapi penekanannya di defense.
# ----------------------------------------------------------------------------

def build_developer(kb, severity):
    name = _name(kb)
    impact = _get_str(kb, "impact")
    remediation = _get_str(kb, "remediation")
    exploitation = _take(_get_list(kb, "exploitation"), 3)
    payloads = _take(_get_list(kb, "payloads"), 2)

    parts = []
    parts.append("## {} — a developer's guide to fixing it".format(name))
    parts.append("")
    parts.append("**What to do (priority {}):**".format(severity))
    parts.append(remediation)
    parts.append("")
    parts.append("**Why it matters:** {}".format(impact))
    if exploitation:
        parts.append("")
        parts.append("**What an attacker does if you don't:**")
        parts.append(_numbered(exploitation))
    if payloads:
        parts.append("")
        parts.append("**Inputs your validation must reject:**")
        parts.append(_code_block(payloads))
    parts.append("")
    parts.append("Bake these checks into code review and CI so regressions get "
                 "caught early.")
    return "\n".join(parts).strip()


# ----------------------------------------------------------------------------
# Builder 5 — Gaya "TL;DR ringkas" lalu detail. Ada ringkasan satu paragraf di
# atas, baru detail di bawah buat yang mau baca lanjut.
# ----------------------------------------------------------------------------

def build_tldr(kb, severity):
    name = _name(kb)
    impact = _get_str(kb, "impact")
    types = _take(_get_list(kb, "types"), 2)
    exploitation = _take(_get_list(kb, "exploitation"), 4)
    payloads = _take(_get_list(kb, "payloads"), 4)
    remediation = _get_str(kb, "remediation")

    # Potong impact ke kalimat pertama buat TL;DR biar bener-bener ringkas.
    short_impact = impact.split(". ")[0].strip()
    if short_impact and not short_impact.endswith("."):
        short_impact += "."

    parts = []
    parts.append("**TL;DR:** {} is a {}-severity flaw. {} Fix it by ensuring "
                 "the following holds: {}".format(
                     name, severity.lower(), short_impact,
                     remediation.split(". ")[0].strip() + "."))
    parts.append("")
    parts.append("---")
    parts.append("")
    parts.append("**Full impact.** {}".format(impact))
    if types:
        parts.append("")
        parts.append("**Common forms.** {}.".format(", ".join(types)))
    if exploitation:
        parts.append("")
        parts.append("**Attack flow.**")
        parts.append(_numbered(exploitation))
    if payloads:
        parts.append("")
        parts.append("**Payload examples.**")
        parts.append(_code_block(payloads))
    if remediation:
        parts.append("")
        parts.append("**Full remediation.** {}".format(remediation))
    return "\n".join(parts).strip()


# ----------------------------------------------------------------------------
# Builder 6 — Gaya "Q&A". Dibentuk tanya-jawab: What is it? / How is it
# exploited? / What does an attack look like? / How do I fix it?
# ----------------------------------------------------------------------------

def build_qa(kb, severity):
    name = _name(kb)
    impact = _get_str(kb, "impact")
    types = _take(_get_list(kb, "types"), 4)
    exploitation = _take(_get_list(kb, "exploitation"), 5)
    payloads = _take(_get_list(kb, "payloads"), 4)
    remediation = _get_str(kb, "remediation")

    parts = []
    parts.append("**Q: What is {}?**".format(name))
    answer = "A: It's a {}-severity vulnerability. {}".format(severity.lower(), impact)
    if types:
        answer += " It shows up as {}.".format(", ".join(types))
    parts.append(answer)

    if exploitation:
        parts.append("")
        parts.append("**Q: How is it exploited?**")
        parts.append("A: An attacker works through roughly these stages:")
        parts.append(_numbered(exploitation))

    if payloads:
        parts.append("")
        parts.append("**Q: What does a real attack payload look like?**")
        parts.append("A: Representative examples include:")
        parts.append(_code_block(payloads))

    if remediation:
        parts.append("")
        parts.append("**Q: How do I fix it?**")
        parts.append("A: {}".format(remediation))
    return "\n".join(parts).strip()


# ----------------------------------------------------------------------------
# Registry builder + helper pemilih acak.
# ----------------------------------------------------------------------------

ANSWER_BUILDERS = [
    build_report,
    build_conversational,
    build_checklist,
    build_developer,
    build_tldr,
    build_qa,
]


def pick_builder(rng):
    # Pilih satu builder acak pakai rng (instance random.Random).
    return rng.choice(ANSWER_BUILDERS)


def render_answer(kb, severity, rng):
    # Pilih builder acak, lalu render jawaban dari kb dengan gaya tsb.
    builder = pick_builder(rng)
    return builder(kb, severity)
