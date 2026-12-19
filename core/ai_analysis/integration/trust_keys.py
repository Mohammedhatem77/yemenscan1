"""
Cross-Process Operational HMAC Trust Key Provider (Phase 11 — Section 10).

Design Guarantees:
- Strictly separates operational HMAC signing keys by purpose:
    1. `validation_binding`: `ISAE_HMAC_KEY_VALIDATION_BINDING` (`ValidationBindingProof`)
    2. `privacy_attestation`: `ISAE_HMAC_KEY_PRIVACY_ATTESTATION` (`PrivacyAttestationService`)
    3. `human_review_auth`: `ISAE_HMAC_KEY_HUMAN_REVIEW_AUTH` (`HumanReviewAuthorizationAuthority`)
- Ensures FastAPI and Celery Workers verify each other's proofs reliably across OS processes
  without relying on per-process random keys when multi-process execution is enabled.
- NEVER stores HMAC keys in PostgreSQL, Redis, checkpoints, logs, or repository files.
- NEVER mixes operational HMAC keys with `GEMINI_API_KEY`, JWT secret, or future `DEK`/`KEK`
  (data encryption belongs exclusively to YemScan Centralized Data Protection & Key Management — ADR-007).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from typing import Literal, Optional, Protocol, runtime_checkable

from core.ai_analysis.exceptions import ISAEError
from core.ai_analysis.validation.contracts import configure_validation_trust_keys

MIN_HMAC_KEY_BYTES: int = 32

TrustKeyPurpose = Literal[
    "validation_binding",
    "privacy_attestation",
    "human_review_auth",
]

ENV_VAR_BY_PURPOSE = {
    "validation_binding": "ISAE_HMAC_KEY_VALIDATION_BINDING",
    "privacy_attestation": "ISAE_HMAC_KEY_PRIVACY_ATTESTATION",
    "human_review_auth": "ISAE_HMAC_KEY_HUMAN_REVIEW_AUTH",
}

FORBIDDEN_OVERLAP_ENV_VARS = (
    "GEMINI_API_KEY",
    "JWT_SECRET_KEY",
    "SECRET_KEY",
    "YEMENSCAN_KEK",
    "YEMENSCAN_DEK",
    "ENCRYPTION_MASTER_KEY",
)


class TrustKeyConfigurationError(ISAEError):
    """Raised when operational HMAC trust keys are missing, weak, colliding, or misused."""


@dataclass(frozen=True)
class OperationalTrustKeyBundle:
    """Immutable, purpose-separated operational HMAC key bundle (never logged or serialized)."""

    validation_binding_key: bytes
    privacy_attestation_key: bytes
    human_review_auth_key: bytes
    source: Literal["env_secret_provider", "isolated_test_bundle"]

    def __repr__(self) -> str:
        return f"OperationalTrustKeyBundle(source={self.source!r}, keys='<redacted>')"

    __str__ = __repr__

    def validate(self) -> None:
        keys = [
            ("validation_binding", self.validation_binding_key),
            ("privacy_attestation", self.privacy_attestation_key),
            ("human_review_auth", self.human_review_auth_key),
        ]
        for label, key in keys:
            if not isinstance(key, (bytes, bytearray)) or len(key) < MIN_HMAC_KEY_BYTES:
                raise TrustKeyConfigurationError(
                    f"Operational HMAC key for {label!r} must be at least {MIN_HMAC_KEY_BYTES} bytes."
                )
        if hmac.compare_digest(self.validation_binding_key, self.privacy_attestation_key):
            raise TrustKeyConfigurationError("HMAC key reuse forbidden between validation_binding and privacy_attestation.")
        if hmac.compare_digest(self.validation_binding_key, self.human_review_auth_key):
            raise TrustKeyConfigurationError("HMAC key reuse forbidden between validation_binding and human_review_auth.")
        if hmac.compare_digest(self.privacy_attestation_key, self.human_review_auth_key):
            raise TrustKeyConfigurationError("HMAC key reuse forbidden between privacy_attestation and human_review_auth.")

    def key_for(self, purpose: TrustKeyPurpose) -> bytes:
        if purpose == "validation_binding":
            return self.validation_binding_key
        if purpose == "privacy_attestation":
            return self.privacy_attestation_key
        if purpose == "human_review_auth":
            return self.human_review_auth_key
        raise TrustKeyConfigurationError(f"Unknown HMAC key purpose: {purpose!r}")

    def apply_to_validation_runtime(self) -> None:
        """Applies validation_binding & human_review_auth keys to the validation runtime."""
        self.validate()
        configure_validation_trust_keys(
            binding_hmac_key=self.validation_binding_key,
            review_auth_hmac_key=self.human_review_auth_key,
        )


@runtime_checkable
class OperationalTrustKeyProvider(Protocol):
    """Abstract trusted secret provider interface for operational HMAC keys."""

    def load_bundle(self) -> OperationalTrustKeyBundle:
        ...


def _decode_secret_material(raw: str, *, label: str) -> bytes:
    cleaned = raw.strip()
    if not cleaned:
        raise TrustKeyConfigurationError(f"Missing operational HMAC key material for {label!r}.")
    # Accept hex (64+ hex chars), base64url/base64, or raw UTF-8 secret (>=32 bytes)
    if len(cleaned) >= 64 and len(cleaned) % 2 == 0:
        try:
            decoded_hex = bytes.fromhex(cleaned)
            if len(decoded_hex) >= MIN_HMAC_KEY_BYTES:
                return decoded_hex
        except ValueError:
            pass
    try:
        decoded_b64 = base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))
        if len(decoded_b64) >= MIN_HMAC_KEY_BYTES and cleaned.isascii():
            return decoded_b64
    except Exception:
        pass
    raw_bytes = cleaned.encode("utf-8")
    if len(raw_bytes) < MIN_HMAC_KEY_BYTES:
        raise TrustKeyConfigurationError(
            f"Operational HMAC key for {label!r} is too short (< {MIN_HMAC_KEY_BYTES} bytes)."
        )
    return raw_bytes


class EnvOperationalTrustKeyProvider:
    """
    Loads purpose-separated operational HMAC keys from environment/secret-manager variables.
    Verifies keys do NOT collide with each other or with `GEMINI_API_KEY` / `JWT_SECRET_KEY` / `DEK`/`KEK`.
    """

    def load_bundle(self) -> OperationalTrustKeyBundle:
        forbidden_digests = set()
        for env_name in FORBIDDEN_OVERLAP_ENV_VARS:
            val = os.getenv(env_name, "").strip()
            if val:
                forbidden_digests.add(hashlib.sha256(val.encode("utf-8")).hexdigest())

        loaded = {}
        for purpose, env_var in ENV_VAR_BY_PURPOSE.items():
            raw = os.getenv(env_var, "").strip()
            if not raw:
                raise TrustKeyConfigurationError(
                    f"MISSING_OPERATIONAL_HMAC_KEY: Environment variable {env_var!r} is not configured."
                )
            if hashlib.sha256(raw.encode("utf-8")).hexdigest() in forbidden_digests:
                raise TrustKeyConfigurationError(
                    f"FORBIDDEN_KEY_REUSE: {env_var!r} must NOT reuse API keys, JWT secrets, or DEK/KEK material."
                )
            loaded[purpose] = _decode_secret_material(raw, label=env_var)

        bundle = OperationalTrustKeyBundle(
            validation_binding_key=loaded["validation_binding"],
            privacy_attestation_key=loaded["privacy_attestation"],
            human_review_auth_key=loaded["human_review_auth"],
            source="env_secret_provider",
        )
        bundle.validate()
        return bundle


def create_isolated_test_key_bundle(*, seed: Optional[str] = None) -> OperationalTrustKeyBundle:
    """
    Creates an isolated test-only purpose-separated HMAC key bundle (NEVER for production).
    When `seed` is provided, derives 3 distinct deterministic 32-byte test keys so two simulated
    processes (e.g., FastAPI and Celery Worker in tests) can share the same test bundle.
    """
    if seed is None:
        bundle = OperationalTrustKeyBundle(
            validation_binding_key=secrets.token_bytes(32),
            privacy_attestation_key=secrets.token_bytes(32),
            human_review_auth_key=secrets.token_bytes(32),
            source="isolated_test_bundle",
        )
    else:
        base = seed.encode("utf-8")
        bundle = OperationalTrustKeyBundle(
            validation_binding_key=hmac.new(base, b"test-purpose:validation_binding", hashlib.sha256).digest(),
            privacy_attestation_key=hmac.new(base, b"test-purpose:privacy_attestation", hashlib.sha256).digest(),
            human_review_auth_key=hmac.new(base, b"test-purpose:human_review_auth", hashlib.sha256).digest(),
            source="isolated_test_bundle",
        )
    bundle.validate()
    return bundle
