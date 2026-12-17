"""Pytest configuration ensuring the `backend` package root is importable."""

from pathlib import Path
import sys

BACKEND_ROOT: Path = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
