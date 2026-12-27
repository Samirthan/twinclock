"""Started by the git pre-commit hook. Run by full path, so the repository cannot shadow imports."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from twinclock.cli import main  # noqa: E402

sys.exit(main(["staged"]))
