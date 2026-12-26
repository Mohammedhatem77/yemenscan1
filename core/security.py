"""
Password Hashing & Credential Verification Module for YemenScan.

IAM Phase 03 (IAM.3.8):
- JWT Access Tokens, Refresh Tokens, and `JWT_SECRET_KEY` authentication have been
  permanently retired in favor of Redis-backed Server-Side Sessions with HttpOnly
  cookies (`core/session_store.py`).
- Retains OWASP-recommended Argon2id password hashing (with bcrypt legacy verification),
  strict fail-closed verification (zero plaintext fallback), and password complexity policy.
"""

import logging
from typing import Tuple

from passlib.context import CryptContext

logger = logging.getLogger("yemenscan.security")

# CryptContext configured with Argon2 (primary, PHC winner) and bcrypt fallback.
# Never stores or logs plaintext passwords under any circumstances.
pwd_context = CryptContext(
    schemes=["argon2", "bcrypt"],
    deprecated="auto",
    argon2__memory_cost=65536,
    argon2__time_cost=3,
    argon2__parallelism=4,
)


def is_supported_password_hash(hashed_password: str) -> bool:
    """Returns True only if the stored value uses a supported cryptographic hash scheme (Argon2 or bcrypt)."""
    if not isinstance(hashed_password, str) or not hashed_password:
        return False
    try:
        return pwd_context.identify(hashed_password) in ("argon2", "bcrypt")
    except Exception:
        return False


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verifies a plain password against the stored cryptographic hash (Argon2id/bcrypt only).
    Uses constant-time verification and strictly fails closed — plaintext comparison is prohibited.
    Any legacy non-hashed record is rejected safely without disclosing credential details.
    """
    if not plain_password or not hashed_password:
        return False
    if not is_supported_password_hash(hashed_password):
        logger.warning(
            "Rejected authentication against an unsupported or non-hashed password record; "
            "administrative password reset is required."
        )
        return False
    try:
        return bool(pwd_context.verify(plain_password, hashed_password))
    except Exception:
        return False


def get_password_hash(password: str) -> str:
    """
    Computes a cryptographic hash of the plaintext password using Argon2id.
    Generates a secure random salt automatically for every call.
    """
    return pwd_context.hash(password)


def validate_password_strength(password: str) -> Tuple[bool, str]:
    """
    Validates password complexity against security standards:
    - Minimum length 8 characters.
    - Requires combination of uppercase, lowercase, and numbers or symbols.
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter."
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter."
    if not any(c.isdigit() or not c.isalnum() for c in password):
        return False, "Password must contain at least one number or special character."
    return True, ""
