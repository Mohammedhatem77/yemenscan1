"""
Phase 01 Critical Security Hardening — Acceptance & Regression Test Suite (IAM.1.1 - IAM.1.8).

Runs completely isolated with zero mutations to live PostgreSQL (`yemenscan_db`) or Redis.
Compatible with `python -m unittest`.
"""

import hashlib
import logging
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.log_sanitizer import (
    OperationalLogSanitizerFilter,
    redact_target_ref,
    sanitize_log_text,
)
from core.security import (
    get_password_hash,
    is_supported_password_hash,
    verify_password,
)
from core.session import SCANS_DIR, get_session_dir, get_status, validate_scan_id


class TestIAMPhase01Hardening(unittest.TestCase):
    # ------------------------------------------------------------------
    # IAM.1.1 & IAM.1.2 — Docker, Flower, Redis, PostgreSQL, .dockerignore
    # ------------------------------------------------------------------
    def test_iam_1_1_flower_secured_in_compose(self) -> None:
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("FLOWER_UNAUTHENTICATED_API=true", compose)
        self.assertIn("FLOWER_UNAUTHENTICATED_API=false", compose)
        self.assertIn("FLOWER_BASIC_AUTH=${FLOWER_BASIC_AUTH:?", compose)
        self.assertIn('"127.0.0.1:5555:5555"', compose)

    def test_iam_1_2_redis_postgres_and_dockerignore_hardened(self) -> None:
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("yemenscan_secure_password123", compose)
        self.assertIn('"127.0.0.1:5432:5432"', compose)
        self.assertIn('"127.0.0.1:6379:6379"', compose)
        self.assertIn("--requirepass", compose)
        self.assertIn("REDIS_PASSWORD:?", compose)
        self.assertIn("JWT_SECRET_KEY=${JWT_SECRET_KEY:?", compose)

        dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        self.assertIn(".env", [line.strip() for line in dockerignore])
        self.assertIn(".env.*", [line.strip() for line in dockerignore])

        env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
        for req_var in (
            "POSTGRES_USER=",
            "POSTGRES_PASSWORD=",
            "POSTGRES_DB=",
            "REDIS_PASSWORD=",
            "FLOWER_BASIC_AUTH=",
            "SESSION_COOKIE_NAME=",
        ):
            self.assertIn(req_var, env_example)

    # ------------------------------------------------------------------
    # IAM.1.3 (Superseded by IAM.3.8) — No Default JWT Secret & JWT Retired
    # ------------------------------------------------------------------
    def test_iam_1_3_jwt_secret_rotated_and_fail_closed(self) -> None:
        sec_src = (ROOT / "core" / "security.py").read_text(encoding="utf-8")
        legacy_secret = "yemenscan_sec_jwt_auth_key_prod_2026_9e7a8b6c4d2f01a3b5c7d9e1f3a5b7c9"
        self.assertNotIn(legacy_secret, sec_src)
        self.assertNotIn("create_access_token", sec_src)
        self.assertNotIn("create_refresh_token", sec_src)
        self.assertNotIn("decode_token", sec_src)

    # ------------------------------------------------------------------
    # IAM.1.4 — No Plaintext Password Fallback
    # ------------------------------------------------------------------
    def test_iam_1_4_no_plaintext_password_fallback(self) -> None:
        hashed = get_password_hash("StrongPass!2026")
        self.assertTrue(is_supported_password_hash(hashed))
        self.assertTrue(verify_password("StrongPass!2026", hashed))
        self.assertFalse(verify_password("WrongPass!2026", hashed))

        # Plaintext / malformed stored values MUST strictly return False
        self.assertFalse(is_supported_password_hash("PlaintextPassword123!"))
        self.assertFalse(verify_password("PlaintextPassword123!", "PlaintextPassword123!"))
        self.assertFalse(verify_password("anything", "$invalid$hash$format"))

    # ------------------------------------------------------------------
    # IAM.1.5 — Scan Path Traversal Protection
    # ------------------------------------------------------------------
    def test_iam_1_5_scan_id_path_traversal_blocked(self) -> None:
        valid_ids = [
            "scan_20261221_120000_a1b2c3_example.com",
            "standalone_nuclei_20261221_120000_a1b2c3_example.com",
        ]
        base = Path(SCANS_DIR).resolve()
        for vid in valid_ids:
            self.assertEqual(validate_scan_id(vid), vid)
            resolved = Path(get_session_dir(vid)).resolve()
            self.assertEqual(resolved.parent, base)

        malicious_ids = [
            "",
            ".",
            "..",
            "../etc/passwd",
            "..\\windows\\system32",
            "scan/../../secret",
            "scan\\nested",
            "C:\\Users\\dell",
            "scan\x00evil",
            ".hidden_scan",
            "-leading-dash",
        ]
        for bad_id in malicious_ids:
            with self.assertRaises(ValueError, msg=f"Should reject scan_id={bad_id!r}"):
                validate_scan_id(bad_id)
            with self.assertRaises(ValueError, msg=f"get_session_dir should reject {bad_id!r}"):
                get_session_dir(bad_id)
            self.assertIsNone(get_status(bad_id))

    # ------------------------------------------------------------------
    # IAM.1.6 — No Default Hardcoded Admin Password in create_user.py
    # ------------------------------------------------------------------
    def test_iam_1_6_no_default_admin_password_in_cli(self) -> None:
        src = (ROOT / "create_user.py").read_text(encoding="utf-8")
        self.assertNotIn("Admin@123456", src)
        self.assertNotIn("yemenscan_secure_password123", src)
        self.assertIn("validate_password_strength", src)
        self.assertIn("[REDACTED]", src)

    # ------------------------------------------------------------------
    # IAM.1.7 — No Misleading Active AES-256-GCM Claims in Frontend UI
    # ------------------------------------------------------------------
    def test_iam_1_7_no_misleading_encryption_claims_in_ui(self) -> None:
        ui_files = [
            ROOT / "frontend" / "src" / "pages" / "AdminPages.tsx",
            ROOT / "frontend" / "src" / "pages" / "ScanDetailsPage.tsx",
            ROOT / "frontend" / "src" / "App.tsx",
            ROOT / "frontend" / "src" / "types" / "yemscan.ts",
        ]
        for fp in ui_files:
            content = fp.read_text(encoding="utf-8")
            self.assertNotIn("Original Raw (AES-256-GCM)", content, f"Stale claim in {fp.name}")
            self.assertNotIn("AES-256-GCM Protected", content, f"Stale claim in {fp.name}")
        admin_pages = (ROOT / "frontend" / "src" / "pages" / "AdminPages.tsx").read_text(encoding="utf-8")
        self.assertIn("Pending (ADR-007 Not Yet Active)", admin_pages)

    # ------------------------------------------------------------------
    # IAM.1.8 — Operational Log Sanitization
    # ------------------------------------------------------------------
    def test_iam_1_8_operational_log_sanitization(self) -> None:
        fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.signature1234567890"
        sample = (
            f"Connecting postgresql+psycopg2://dbuser:SuperSecretPass!@db:5432/yemenscan_db "
            f"and redis://:RedisPass999@redis:6379/0 with Authorization: Bearer {fake_jwt} "
            f"and https://app.example/dl?token=leak123&api_key=key456 password=MySecret1!"
        )
        cleaned = sanitize_log_text(sample)
        for leaked in ("SuperSecretPass!", "RedisPass999", fake_jwt, "leak123", "key456", "MySecret1!"):
            self.assertNotIn(leaked, cleaned)
        self.assertIn("postgresql+psycopg2://[REDACTED]@db:5432/yemenscan_db", cleaned)
        self.assertIn("redis://[REDACTED]@redis:6379/0", cleaned)

        ref = redact_target_ref("sensitive-client.example.ye")
        self.assertNotIn("sensitive-client.example.ye", ref)
        self.assertTrue(ref.startswith("target_ref="))

        # Verify logging.Filter scrubs formatted LogRecord in place
        test_logger = logging.getLogger("yemenscan.test_phase01_sanitizer")
        test_logger.handlers.clear()
        test_logger.filters.clear()
        test_logger.propagate = False
        captured = []

        class _ListHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                captured.append(record.getMessage())

        test_logger.addHandler(_ListHandler())
        test_logger.addFilter(OperationalLogSanitizerFilter())
        test_logger.error("Failed connecting to redis://:TopSecretRedis@redis:6379/0 token=%s", fake_jwt)
        self.assertEqual(len(captured), 1)
        self.assertNotIn("TopSecretRedis", captured[0])
        self.assertNotIn(fake_jwt, captured[0])


if __name__ == "__main__":
    unittest.main()
