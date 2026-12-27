"""Read project files safely: no symlinks, no huge files, no dependency folders."""
import fnmatch
import os
from pathlib import Path

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__", "dist",
             "build", "target", "vendor", ".idea", ".next", "coverage", "twinclock-report",
             "twinclock-data"}
SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".7z",
                   ".rar", ".jar", ".class", ".exe", ".dll", ".so", ".bin", ".mp4", ".mp3", ".woff",
                   ".woff2", ".ttf", ".lock", ".map", ".pyc"}
MAX_BYTES = 1_000_000
MAX_FILES = 6000


def extension(name: str) -> str:
    lower = name.lower()
    if lower == ".env" or lower.startswith(".env."):
        return ".env"
    return os.path.splitext(lower)[1]


def walk(root: Path, exclude=(), stats=None):
    """Yield (relative_posix_path, extension, bytes)."""
    stats = stats if stats is not None else {}
    stats.update(files=0, skipped=0, truncated=False)
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS
                         and not os.path.islink(os.path.join(folder, d)))
        for name in sorted(files):
            full = Path(folder) / name
            rel = full.relative_to(root).as_posix()
            ext = extension(name)
            if full.is_symlink() or ext in SKIP_EXTENSIONS or any(fnmatch.fnmatch(rel, p) for p in exclude):
                stats["skipped"] += 1
                continue
            try:
                if not full.is_file() or full.stat().st_size > MAX_BYTES:
                    stats["skipped"] += 1
                    continue
                data = full.read_bytes()
            except OSError:
                stats["skipped"] += 1
                continue
            if stats["files"] >= MAX_FILES:
                stats["truncated"] = True
                return
            stats["files"] += 1
            yield rel, ext, data


def decode(data: bytes):
    """Return text, or None for binary files. Handles the UTF-16 that Windows tools often write."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace").replace("\r\n", "\n")
    if b"\x00" in data[:8000]:
        return None
    return data.decode("utf-8-sig", "replace").replace("\r\n", "\n")
