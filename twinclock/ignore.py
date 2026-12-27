"""Let a project owner mark false alarms in a .twinclockignore file.

Each line is a finding reference, then an optional comment with the reason:

    3f2a9c01b7de  # made-up password used only by a test

The file lives in the scanned project, so it is not trusted blindly: ignored findings stay in
the report, the report says how many there are, and warnings about text that tries to steer
AI tools can never be ignored.
"""
import hashlib
import re
from pathlib import Path

IGNORE_FILE = ".twinclockignore"
LINE = re.compile(r"^\s*([0-9a-f]{12})\b\s*(?:#\s*(.*))?$")
MAX_SIZE = 100_000
NEVER_IGNORE = {"injection"}


def finding_ref(f) -> str:
    return hashlib.sha256(f"{f.rule}|{f.path}|{f.evidence}".encode("utf-8", "replace")).hexdigest()[:12]


def set_refs(findings) -> int:
    for f in findings:
        f.ref = finding_ref(f)
    return 0


def load_ignores(root) -> dict:
    """Return {reference: reason}."""
    path = Path(root) / IGNORE_FILE
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SIZE:
            return {}
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return {}
    matches = (LINE.match(line) for line in text.splitlines())
    return {m.group(1): (m.group(2) or "").strip()[:200] for m in matches if m}


def apply_ignores(root, findings) -> int:
    """Set references, mark ignored findings and return how many were marked."""
    set_refs(findings)
    ignores = load_ignores(root)
    count = 0
    for f in findings:
        if f.ref in ignores and f.category not in NEVER_IGNORE and f.category != "ready":
            f.ignored, f.ignore_reason = True, ignores[f.ref]
            count += 1
    return count
