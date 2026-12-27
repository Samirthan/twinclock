"""Export a step-by-step migration plan (Markdown) and a findings table (CSV)."""
import csv
import io
from pathlib import Path

STEPS = [
    ("Step 1. This week: stop what can be abused today",
     lambda f: f.clock == "today" and f.severity in ("critical", "high") and f.category != "weak"),
    ("Step 2. Next 3 months: remove weak cryptography and clean up",
     lambda f: f.clock == "today"),
    ("Step 3. By 2027: post-quantum key exchange for data that must stay secret",
     lambda f: f.clock == "tomorrow" and f.usage == "confidentiality"),
    ("Step 4. Before 2030: signatures, certificates and keys",
     lambda f: f.clock == "tomorrow"),
]


def _md(text):
    """Text from a scanned project must not become live Markdown or HTML."""
    text = " ".join(str(text).split()).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for char in "\\`*_[]|#":
        text = text.replace(char, "\\" + char)
    return text


def _code(text):
    return "`" + " ".join(str(text).split()).replace("`", "'").replace("|", "\\|") + "`"


def to_plan(result) -> str:
    from .report import crypto_assets, project_name
    lines = [f"# Migration plan: {_md(project_name(result))}", "",
             f"Scanned {result.scanned_at}. Grade {result.grade}.", "", _md(result.summary), ""]
    remaining = [f for f in result.findings if f.live]
    for title, wanted in STEPS:
        chosen = [f for f in remaining if wanted(f)]
        remaining = [f for f in remaining if f not in chosen]
        lines += [f"## {title}", ""]
        if not chosen:
            lines += ["Nothing found for this step.", ""]
            continue
        lines += [f"- [ ] {f.id} {_code(f'{f.path}:{f.line}')} {_md(f.title)}. {_md(f.ai_fix or f.fix)}"
                  for f in chosen]
        lines.append("")
    lines += ["## Step 5. Before 2035: no classical public-key cryptography left", "",
              "NIST IR 8547 disallows RSA and elliptic-curve algorithms after 2035. "
              "Scan again after each release until the list below has no vulnerable entry.", "",
              "| Algorithm | Status | Replace with | Where |", "|---|---|---|---|"]
    for (name, _, category), asset in sorted(crypto_assets(result).items()):
        f = asset["finding"]
        if category == "ready":
            state, replacement = "Quantum-ready", "Keep"
        elif category == "weak":
            state, replacement = "Weak today", "SHA-256, AES-256-GCM or TLS 1.3"
        else:
            state = "Quantum-vulnerable"
            replacement = {"confidentiality": "ML-KEM-768 hybrid (FIPS 203)",
                           "signature": "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)"}.get(f.usage, "ML-KEM or ML-DSA, by use")
        places = " ".join(_code(f"{p}:{n}") for p, n in asset["places"][:5])
        lines.append(f"| {_md(name)} | {state} | {replacement} | {places} |")
    lines += ["", "This plan comes from pattern matching. Check each item before you act on it.", ""]
    return "\n".join(lines)


def _cell(value):
    """Stop spreadsheet programs from running a value as a formula ("CSV injection")."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def to_csv(result) -> str:
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["id", "ref", "severity", "clock", "title", "file", "line", "ai_verdict", "ignored", "what_to_do"])
    for f in result.findings:
        writer.writerow(map(_cell, [f.id, f.ref, f.severity, f.clock, f.title, f.path, f.line,
                                    f.verdict or "not reviewed", "yes" if f.ignored else "no", f.ai_fix or f.fix]))
    return output.getvalue()
