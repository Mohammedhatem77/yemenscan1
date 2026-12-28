"""
Regression tests for clean ASCII English console logs (Axis 2)
while preserving Arabic user-facing UI messages in status.json.
"""

import ast
import glob
import json
import os
import re

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BAD_CONSOLE_RE = re.compile(r"[\u0600-\u06FF\u2600-\u27BF\U0001F300-\U0001FAFF]")


def _extract_strs(node):
    out = []
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            out.append(n.value)
    return out


def _is_console_call(call):
    fn = call.func
    if isinstance(fn, ast.Name) and fn.id == "print":
        return True
    if isinstance(fn, ast.Attribute) and fn.attr in (
        "info", "warning", "warn", "error", "debug", "exception", "critical",
    ):
        if isinstance(fn.value, ast.Name) and ("log" in fn.value.id.lower()):
            return True
    return False


def test_backend_console_logs_are_ascii_clean():
    files = sorted(
        glob.glob(os.path.join(BASE_DIR, "core", "**", "*.py"), recursive=True)
        + glob.glob(os.path.join(BASE_DIR, "routers", "**", "*.py"), recursive=True)
        + [
            os.path.join(BASE_DIR, "main.py"),
            os.path.join(BASE_DIR, "database.py"),
            os.path.join(BASE_DIR, "init_db.py"),
        ]
    )
    offenders = []
    for fp in files:
        if "__pycache__" in fp:
            continue
        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            tree = ast.parse(fh.read(), filename=fp)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _is_console_call(node):
                for s in _extract_strs(node):
                    if _BAD_CONSOLE_RE.search(s):
                        rel = os.path.relpath(fp, BASE_DIR)
                        offenders.append(f"{rel}:{node.lineno}: {s[:80]!r}")
    assert offenders == [], "Non-ASCII Arabic/emoji found in console logs:\n" + "\n".join(offenders)


def test_handoff_msg_separated_into_english_console_and_arabic_ui():
    path = os.path.join(BASE_DIR, "core", "nuclei_execution_engine.py")
    src = open(path, "r", encoding="utf-8").read()
    assert "_handoff_console_msg" in src
    assert "_handoff_ui_msg" in src
    assert "log_message=_handoff_ui_msg" in src


def test_status_session_preserves_arabic_ui_messages(tmp_path, monkeypatch):
    from core import session as sess_mod
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))
    scan_id = sess_mod.create_scan_session("example.com")
    st = sess_mod.get_status(scan_id)
    assert any(re.search(r"[\u0600-\u06FF]", line) for line in st.get("logs", []))
    sess_mod.update_status(scan_id, log_message="جاري التحقق من النتائج...")
    st2 = sess_mod.get_status(scan_id)
    assert any("جاري التحقق من النتائج..." in line for line in st2.get("logs", []))
