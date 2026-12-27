"""Commit guard: stop a secret before it ever enters git history.

`install` adds a pre-commit hook to a repository. The hook looks only at the lines being
committed and blocks the commit if they add a secret or bulk personal data.
"""
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from .guard import scan_injection
from .history import git_environment
from .ignore import apply_ignores
from .leaks import scan_pii, scan_secrets
from .quantum import scan_code, scan_key_material
from .walker import MAX_BYTES, SKIP_EXTENSIONS, decode, extension

MARKER = "# TwinClock commit guard"
HOOK_SCRIPT = Path(__file__).resolve().parent.parent / "twinclock_hook.py"
HUNK = re.compile(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@")


def _git(repo, *args) -> bytes:
    command = ["git", "-C", str(repo), "--no-pager", "-c", "core.fsmonitor=false",
               "-c", "core.quotePath=false", *args]
    try:
        result = subprocess.run(command, capture_output=True, timeout=60,
                                env=dict(git_environment(), GIT_LITERAL_PATHSPECS="1"))
    except FileNotFoundError:
        raise ValueError("Git is not installed, or not on the PATH.") from None
    except subprocess.TimeoutExpired:
        raise ValueError("Git took too long to answer.") from None
    if result.returncode != 0:
        reason = result.stderr.decode("utf-8", "replace").strip().split("\n")[0][:200]
        raise ValueError(f"Git failed: {reason}")
    return result.stdout


def _hook_path(repo) -> Path:
    repo = Path(repo).resolve()
    if not repo.is_dir():
        raise ValueError(f"Not a folder: {repo}")
    try:
        answer = _git(repo, "rev-parse", "--git-path", "hooks/pre-commit").decode("utf-8", "replace").strip()
    except ValueError:
        raise ValueError(f"{repo} is not a git repository. Run 'git init' there first.") from None
    path = Path(answer)
    return path if path.is_absolute() else repo / path


def _is_ours(path: Path) -> bool:
    return MARKER in path.read_text(encoding="utf-8", errors="replace")


def install(repo) -> Path:
    path = _hook_path(repo)
    if path.exists() and not _is_ours(path):
        raise ValueError(f"Another pre-commit hook already exists at {path}, so nothing was changed.")
    python = shlex.quote(Path(sys.executable).as_posix())
    script = shlex.quote(HOOK_SCRIPT.as_posix())
    content = (f"#!/bin/sh\n{MARKER}. Remove with: python -m twinclock protect <folder> --remove\n"
               f"exec {python} -E {script}\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    os.chmod(path, 0o755)
    return path


def remove(repo) -> bool:
    path = _hook_path(repo)
    if not path.exists():
        return False
    if not _is_ours(path):
        raise ValueError("The pre-commit hook there was not made by TwinClock, so it was not removed.")
    path.unlink()
    return True


def _added_lines(repo, rel) -> set:
    diff = _git(repo, "diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff",
                "--no-textconv", "--no-renames", "--", rel).decode("utf-8", "replace")
    added = set()
    for line in diff.split("\n"):
        match = HUNK.match(line)
        if match:
            start, count = int(match.group(1)), int(match.group(2) or 1)
            added.update(range(start, start + count))
    return added


def check_staged(folder="."):
    """Return (blocking, warnings, skipped) for what is about to be committed."""
    root = Path(_git(folder, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip())
    names = _git(root, "diff", "--cached", "--name-only", "-z", "--no-renames", "--diff-filter=AMT")
    findings, skipped = [], []
    for raw in filter(None, names.split(b"\0")):
        rel = raw.decode("utf-8", "surrogateescape")
        ext = extension(Path(rel).name)
        if ext in SKIP_EXTENSIONS:
            continue
        data = _git(root, "cat-file", "blob", f":{rel}")
        if len(data) > MAX_BYTES:
            skipped.append(rel)
            continue
        found = []
        if b"-----BEGIN" in data or b"ssh-" in data or ext in (".der", ".cer", ".crt"):
            found += scan_key_material(rel, data, ext)[0]
        text = decode(data)
        if text is not None:
            added = _added_lines(root, rel)
            line_based = scan_secrets(rel, text, ext) + scan_code(rel, text, ext) + scan_injection(rel, text)
            found = [f for f in found + line_based if f.line in added]
            if added:
                found += scan_pii(rel, text, ext)
        findings += found

    unique = {}
    for f in findings:
        unique.setdefault((f.rule, f.path, f.line), f)
    findings = list(unique.values())
    apply_ignores(root, findings)
    live = [f for f in findings if f.live]
    blocking = [f for f in live if f.category in ("secret", "pii") and f.severity in ("critical", "high")]
    warnings = [f for f in live if f not in blocking]
    return blocking, warnings, skipped


def run_hook(folder=".", say=print) -> int:
    """Exit code for the pre-commit hook. Fails closed: an error also blocks the commit."""
    try:
        blocking, warnings, skipped = check_staged(folder)
    except Exception as error:   # an unchecked commit must never pass silently
        say(f"TwinClock could not check this commit: {error}")
        say("To commit without the check, use: git commit --no-verify")
        return 1
    for f in warnings[:10]:
        say(f"TwinClock warning: {f.path}:{f.line}  {f.title}")
    for rel in skipped:
        say(f"TwinClock warning: {rel} is too large and was not checked.")
    if not blocking:
        return 0
    say("\nTwinClock blocked this commit:")
    for f in blocking:
        say(f"  {f.path}:{f.line}  {f.title}   [ref {f.ref}]")
    say("\nRemove the value, run 'git add' again, then commit.")
    say("False alarm? Add the ref to .twinclockignore with a reason.")
    say("To skip the check once: git commit --no-verify")
    return 1
