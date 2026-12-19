"""Bundled YemScan Project Knowledge Base (PKB) data directory."""

from __future__ import annotations

from pathlib import Path


def get_default_pkb_root() -> Path:
    """Returns the filesystem path of the bundled local PKB directory (`knowledge/project/`)."""
    return Path(__file__).resolve().parent
