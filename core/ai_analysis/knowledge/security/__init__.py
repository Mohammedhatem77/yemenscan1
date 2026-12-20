"""Bundled YemScan Security Knowledge Base (SKB) data directory."""

from __future__ import annotations

from pathlib import Path


def get_default_skb_root() -> Path:
    """Returns the filesystem path of the bundled local SKB directory (`knowledge/security/`)."""
    return Path(__file__).resolve().parent
