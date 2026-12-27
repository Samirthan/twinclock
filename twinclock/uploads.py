"""Unpack an uploaded ZIP file safely.

A ZIP from someone else can try to write outside its folder ("zip slip"), fill the disk
("zip bomb"), or smuggle in links and a crafted .git folder. All of these are refused here.
"""
import stat
import zipfile
from pathlib import Path

from .walker import MAX_BYTES, SKIP_DIRS

MAX_ENTRIES = 20_000
MAX_TOTAL = 200_000_000
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{n}" for n in range(1, 10)), *(f"LPT{n}" for n in range(1, 10))}


def _parts(name):
    """Return the safe path parts of a ZIP entry name, or None if the name is dangerous."""
    name = name.replace("\\", "/")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or name.startswith("/"):
        return None
    for part in parts:
        if (part == ".." or ":" in part or any(ord(c) < 32 for c in part) or part.endswith((".", " "))
                or part.split(".")[0].strip().upper() in RESERVED):
            return None
    return parts


def safe_extract(archive, destination):
    """Extract `archive` into `destination`. Return (folder to scan, number of unsafe entries)."""
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    unsafe, total, written = 0, 0, 0
    try:
        with zipfile.ZipFile(archive) as zipped:
            entries = zipped.infolist()
            if len(entries) > MAX_ENTRIES:
                raise ValueError(f"The ZIP has more than {MAX_ENTRIES:,} files.")
            for info in entries:
                if info.is_dir():
                    continue
                parts = _parts(info.filename)
                if parts is None or stat.S_ISLNK(info.external_attr >> 16):
                    unsafe += 1
                    continue
                if any(p in SKIP_DIRS for p in parts[:-1]) or info.file_size > MAX_BYTES:
                    continue
                with zipped.open(info) as source:
                    data = source.read(MAX_BYTES + 1)     # never trust the declared size
                if len(data) > MAX_BYTES:
                    continue
                total += len(data)
                if total > MAX_TOTAL:
                    raise ValueError("The ZIP unpacks to more than 200 MB.")
                target = destination.joinpath(*parts)
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                    written += 1
                except OSError:
                    unsafe += 1
    except zipfile.BadZipFile:
        raise ValueError("This is not a valid ZIP file.") from None
    except (RuntimeError, NotImplementedError):
        raise ValueError("The ZIP is password protected or uses an unsupported compression.") from None
    if not written:
        raise ValueError("No readable files were found in the ZIP.")
    inside = list(destination.iterdir())
    root = inside[0] if len(inside) == 1 and inside[0].is_dir() else destination
    return root, unsafe
