"""Run every detector over a folder and collect the results."""
import datetime
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .guard import scan_injection
from .history import scan_history
from .ignore import apply_ignores, set_refs
from .leaks import redact_text, scan_pii, scan_secrets
from .quantum import HAVE_CRYPTOGRAPHY, scan_code, scan_key_material
from .risk import (SENSITIVE, Assumptions, apply_risk, connect, default_actions, default_data_years,
                   grade, sort_findings)
from .walker import decode, walk


@dataclass
class Result:
    root: str
    findings: list
    texts: dict                     # path -> redacted text, the only file content the AI can see
    stats: dict
    assumptions: Assumptions
    data_years: int
    data_years_reason: str
    connections: list = field(default_factory=list)
    summary: str = ""
    actions: list = field(default_factory=list)
    agent_log: list = field(default_factory=list)
    ai_status: str = "AI review was not run. Results come from the rule engine only."
    notes: list = field(default_factory=list)
    comparison: dict = field(default_factory=dict)
    scanned_at: str = ""
    version: str = __version__

    @property
    def grade(self):
        return grade(self.findings)


def scan(root, assumptions=None, history=True, exclude=(), use_ignore=True) -> Result:
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError(f"Not a folder: {root}")
    assumptions = assumptions or Assumptions()
    started = time.time()
    findings, texts, records, stats = [], {}, [], {}
    sensitive = False

    for rel, ext, data in walk(root, exclude, stats):
        if b"-----BEGIN" in data or b"ssh-" in data or b"ecdsa-sha2" in data or ext in (".der", ".cer", ".crt"):
            found, keys = scan_key_material(rel, data, ext)
            findings += found
            records += keys
        text = decode(data)
        if text is None:
            continue
        texts[rel] = redact_text(text)
        sensitive = sensitive or bool(SENSITIVE.search(rel) or SENSITIVE.search(text[:20000]))
        findings += scan_secrets(rel, text, ext)
        findings += scan_pii(rel, text, ext)
        findings += scan_code(rel, text, ext)
        findings += scan_injection(rel, text)

    notes = []
    if history:
        known = {f.fingerprint for f in findings if f.category == "secret"}
        old, message = scan_history(root, known)
        findings += old
        notes.append(message)
    if not HAVE_CRYPTOGRAPHY:
        notes.append("Certificates and key files were not analysed. Run: pip install cryptography")
    if stats.get("truncated"):
        notes.append("The folder is very large, so only the first 6000 files were scanned.")

    # One finding per rule and line.
    unique = {}
    for f in findings:
        unique.setdefault((f.rule, f.path, f.line, f.commit), f)
    findings = list(unique.values())

    hidden = apply_ignores(root, findings) if use_ignore else set_refs(findings)
    if hidden:
        notes.append(f"{hidden} finding(s) are marked as ignored in this project's .twinclockignore file "
                     "and do not count towards the grade. Check that you trust that file.")

    years, reason = default_data_years(findings, sensitive, assumptions)
    apply_risk(findings, assumptions, years)
    sort_findings(findings)

    seen = {}
    for number, f in enumerate(findings, 1):
        f.id = f"F{number:03d}"
        base = f"{f.rule}|{f.path}|{f.evidence}"
        seen[base] = seen.get(base, 0) + 1
        f.key = f"{base}|{seen[base]}"

    stats["seconds"] = round(time.time() - started, 2)
    result = Result(str(root), findings, texts, stats, assumptions, years, reason, notes=notes,
                    connections=connect(findings, records),
                    scanned_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    result.actions = default_actions(findings)
    result.summary = plain_summary(result)
    return result


def plain_summary(result) -> str:
    live = [f for f in result.findings if f.live]
    today = sum(1 for f in live if f.clock == "today")
    tomorrow = sum(1 for f in live if f.clock == "tomorrow")
    if not live:
        return "No problems were found by the checks that were run. This does not prove the project is secure."
    return (f"{today} problems can be abused today and {tomorrow} uses of cryptography will need to change "
            f"before quantum computers can break them.")


def compare(result, previous: dict):
    """Compare with an earlier report.json."""
    before = {f["key"] for f in previous.get("findings", []) if f.get("category") != "ready"}
    after = {f.key for f in result.findings if f.category != "ready"}
    result.comparison = {"fixed": len(before - after), "new": len(after - before), "remaining": len(before & after),
                         "previous_grade": str(previous.get("grade", "?"))[:1]}
