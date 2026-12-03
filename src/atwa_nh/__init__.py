"""ATWA-NH — CLI-only WiFi test suite for Kali NetHunter.

Version resolution mirrors ATWA-NG: installed metadata first, with a
source-checkout fallback so ``--version`` stays honest when running straight
from the tree (or from an older editable install).
"""

from __future__ import annotations

import re
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

try:
    __version__ = version("atwa-nh")
except PackageNotFoundError:  # running from a source checkout
    __version__ = "0.0.0-dev"


def _source_checkout_version() -> str | None:
    """Read the version from the adjacent pyproject.toml, if it is ours."""
    for parent in Path(__file__).resolve().parents:
        pyproject = parent / "pyproject.toml"
        if not pyproject.is_file():
            continue
        try:
            text = pyproject.read_text(encoding="utf-8")
        except OSError:
            continue
        if 'name = "atwa-nh"' not in text and "name = 'atwa-nh'" not in text:
            continue
        match = re.search(r'^version\s*=\s*["\']([^"\']+)["\']', text, re.MULTILINE)
        if match:
            return match.group(1)
    return None


_source_version = _source_checkout_version()
if _source_version:
    __version__ = _source_version
