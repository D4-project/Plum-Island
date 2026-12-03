"""Expose standalone search utilities to the tests that share their fixtures."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
UTILS_PATH = str(ROOT / "webapp/app/utils")
if UTILS_PATH not in sys.path:
    sys.path.insert(0, UTILS_PATH)
