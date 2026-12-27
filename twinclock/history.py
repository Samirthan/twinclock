"""Find secrets that were deleted from the code but are still inside git history."""
import os
import re
import subprocess
from pathlib import Path

from .leaks import scan_secrets
from .walker import extension

MAX_OUTPUT = 20_000_000
HUNK = re.compile(r"^@@ -\S+ \+(\d+)")


def git_environment():
    """Environment for running git on a project we do not trust."""
    # A crafted partial clone could make "git log" fetch missing files, and a fetch can run a
    # command. No protocol is allowed and lazy fetching is off, so git stays on this computer.
    return dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="none", GIT_NO_LAZY_FETCH="1")


def scan_history(root: Path, known: set, max_commits: int = 1000):
    """Return (findings, message). `known` holds fingerprints still present in the current files."""
    if not (root / ".git").exists():
        return [], "No git repository in this folder, so history was not checked."
    # The repository being scanned is untrusted: switch off every git feature that can run a program.
    command = ["git", "-C", str(root), "--no-pager",
               "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}",
               "-c", "log.showSignature=false", "-c", "core.quotePath=false",
               "log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv",
               "--no-renames", f"--max-count={max_commits}", "--format=commit %H"]
    try:
        result = subprocess.run(command, capture_output=True, timeout=120, env=git_environment())
    except (OSError, subprocess.TimeoutExpired) as error:
        return [], f"Git history was not checked: {type(error).__name__}."
    if result.returncode != 0:
        reason = result.stderr.decode("utf-8", "replace").strip().split("\n")[0][:200]
        return [], f"Git history was not checked. Git said: {reason}"
    output = result.stdout[:MAX_OUTPUT].decode("utf-8", "replace")

    findings, seen = [], set(known)
    commit, path, added, numbers, next_line = "", "", [], [], 0
    commits = 0

    def flush():
        if path and added:
            for finding in scan_secrets(path, "\n".join(added), extension(Path(path).name)):
                if finding.fingerprint in seen:
                    continue
                seen.add(finding.fingerprint)
                finding.line = numbers[min(finding.line - 1, len(numbers) - 1)]
                finding.commit = commit[:10]
                finding.title += " (deleted, but still in git history)"
                findings.append(finding)

    for line in output.split("\n"):
        line = line.rstrip("\r")
        if line.startswith("commit "):
            flush()
            commit, path, added, numbers = line[7:], "", [], []
            commits += 1
        elif line.startswith("+++ "):
            flush()
            path, added, numbers = (line[6:] if line.startswith("+++ b/") else ""), [], []
        elif line.startswith("@@"):
            match = HUNK.match(line)
            next_line = int(match.group(1)) if match else 0
        elif line.startswith("+") and path:
            added.append(line[1:])
            numbers.append(next_line)
            next_line += 1
    flush()
    return findings, f"Checked {commits} commits."
