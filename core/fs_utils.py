"""
Cross-platform filesystem utilities for safe atomic file replacement on Windows and POSIX.

Addresses transient Windows `PermissionError: [WinError 5]` / `[WinError 32]` locking errors
when antivirus scanners, Windows Search indexer, or concurrent readers briefly hold a handle
to the destination file during `os.replace(tmp, dst)`.
"""

import errno
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Optional, Union


_RETRYABLE_WIN_ERRORS = {5, 32}  # ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
_RETRYABLE_ERRNOS = {errno.EACCES, errno.EBUSY}
if hasattr(errno, "EPERM"):
    _RETRYABLE_ERRNOS.add(errno.EPERM)


def _is_transient_replace_error(exc: OSError) -> bool:
    """Returns True only for transient lock/permission contention on replace."""
    winerr = getattr(exc, "winerror", None)
    if winerr in _RETRYABLE_WIN_ERRORS:
        return True
    if isinstance(exc, PermissionError) and winerr is None:
        return True
    if exc.errno in _RETRYABLE_ERRNOS:
        return True
    return False


def _unlink_silent(path: Union[str, Path]) -> None:
    try:
        if os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass


def atomic_replace(
    src: Union[str, Path],
    dst: Union[str, Path],
    max_attempts: int = 8,
    initial_delay: float = 0.015,
    max_delay: float = 0.15,
) -> None:
    """
    Atomically replaces `dst` with `src`, retrying briefly on transient Windows lock errors
    (WinError 5 / WinError 32) with exponential backoff. Cleans up `src` on unrecoverable failure.
    """
    src_str = str(src)
    dst_str = str(dst)
    attempts = max(1, int(max_attempts))

    for attempt in range(attempts):
        try:
            os.replace(src_str, dst_str)
            return
        except OSError as exc:
            is_last = attempt >= attempts - 1
            if not _is_transient_replace_error(exc) or is_last:
                _unlink_silent(src_str)
                raise
            delay = min(max_delay, initial_delay * (2 ** attempt))
            time.sleep(delay)


def atomic_write_bytes(
    dst: Union[str, Path],
    raw_bytes: bytes,
    prefix: str = ".",
    suffix: str = ".tmp",
    fsync: bool = False,
) -> None:
    """
    Writes `raw_bytes` to a sibling temp file, flushes/closes completely,
    and atomically replaces `dst` using `atomic_replace`.
    """
    dst_path = Path(dst)
    parent_dir = dst_path.parent
    if str(parent_dir):
        os.makedirs(parent_dir, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(
        prefix=prefix,
        suffix=suffix,
        dir=str(parent_dir) if str(parent_dir) else ".",
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw_bytes)
            fh.flush()
            if fsync:
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
        atomic_replace(tmp_path, dst_path)
    except BaseException:
        _unlink_silent(tmp_path)
        raise


def atomic_write_json(
    dst: Union[str, Path],
    data: Any,
    indent: Optional[int] = 2,
    ensure_ascii: bool = False,
    fsync: bool = False,
    prefix: str = ".",
    suffix: str = ".tmp",
) -> None:
    """Serializes `data` to UTF-8 JSON and writes it atomically to `dst`."""
    payload = json.dumps(data, ensure_ascii=ensure_ascii, indent=indent).encode("utf-8")
    atomic_write_bytes(
        dst=dst,
        raw_bytes=payload,
        prefix=prefix,
        suffix=suffix,
        fsync=fsync,
    )
