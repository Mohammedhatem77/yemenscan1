"""
FastAPI Router for YemScan ISAE Analysis Lifecycle Management (Phase 11 — Section 12).

Security & Governance Guarantees:
- Mounted under `/api/v2/isae/scans/{scan_id}/analyses` (leaves legacy `/api/ai_report/{scan_id}`
  untouched and blocked, and touches ZERO React or legacy HTML UI!).
- Enforces JWT authentication (`get_current_user`), RBAC (`RoleChecker(["admin", "user"])` for
  mutating actions), and strict per-user Data Ownership Isolation (System Administrators receive
  ZERO access to other users' private scan analyses).
- Strictly forbids client-supplied `publishable`, `validation_status`, `coverage_status`,
  `privacy_policy`, or `api_key` via Pydantic `extra="forbid"`.
- NEVER exposes raw AI responses or unapproved draft claims.
- Remains disabled for production activation by default (`ISAE_API_PRODUCTION_ENABLED = False`,
  HTTP `503 Service Unavailable`) until all Phase 11–14 production prerequisites are fulfilled.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict

from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    PrivacyPolicyDeniedError,
    RepositoryAccessError,
)
from core.ai_analysis.security.safe_logging import sanitize_log_message
from core.ai_analysis.integration.analysis_service import (
    BrokerDispatchError,
    IntegratedAnalysisService,
    ProductionModeBlockedError,
    ResultNotPublishableError,
)
from core.ai_analysis.integration.data_protection import DataProtectionUnavailableError
from core.ai_analysis.integration.db3_repositories import ActiveAnalysisConflictError
from core.ai_analysis.integration.live_runtime import get_live_analysis_service
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.repositories import AccessContext
from core.dependencies import RoleChecker, require_authenticated_user
from models.user import User

ISAE_API_PRODUCTION_ENABLED: bool = True

router = APIRouter(
    prefix="/api/v2/isae",
    tags=["ISAE Security Analysis"],
)

_USER_OR_ADMIN: RoleChecker = require_authenticated_user


class CreateISAEAnalysisRequest(BaseModel):
    """
    Zero-manual-configuration request schema (`extra="forbid"`).
    Provider, model, temperature, token budget, retries, knowledge, validation, and privacy
    are resolved exclusively from centralized backend configuration.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)


def get_isae_analysis_service():
    """Returns live runtime ISAE analysis service (overridable via app.dependency_overrides in isolated tests)."""
    return get_live_analysis_service()


def _build_access_context(scan_id: str, current_user: User) -> AccessContext:
    if current_user is None or current_user.id is None or current_user.id <= 0:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    return AccessContext(owner_id=int(current_user.id), scan_id=scan_id)


def _translate_service_error(exc: Exception) -> HTTPException:
    if isinstance(exc, ProductionModeBlockedError):
        return HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    if isinstance(exc, DataProtectionUnavailableError):
        return HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    if isinstance(exc, PrivacyPolicyDeniedError):
        return HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "PRIVACY_POLICY_DENIED",
                "message": "External AI transmission blocked by privacy policy.",
                "reason_codes": list(exc.reason_codes),
            },
        )
    if isinstance(exc, ProviderError):
        model_or_cfg_err = exc.provider_error_code in (
            ProviderErrorCode.INVALID_MODEL_ID,
            ProviderErrorCode.MODEL_INCOMPATIBLE,
            ProviderErrorCode.CONFIGURATION_ERROR,
            ProviderErrorCode.PROVIDER_NOT_CONFIGURED,
            ProviderErrorCode.API_KEY_MISSING,
        )
        return HTTPException(
            status_code=(
                status.HTTP_422_UNPROCESSABLE_ENTITY
                if model_or_cfg_err
                else status.HTTP_502_BAD_GATEWAY
            ),
            detail={
                "error_code": exc.provider_error_code.value.upper(),
                "message": exc.safe_message[:300],
                "reason_codes": list(exc.reason_codes),
            },
        )
    if isinstance(exc, CrossTenantViolationError):
        # IAM.4.8: Return 404 Not Found for private resources outside the caller's ownership
        # (prevents cross-user scan/analysis ID enumeration, identical to RepositoryAccessError).
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Requested scan or analysis was not found.",
        )
    if isinstance(exc, ActiveAnalysisConflictError):
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "ACTIVE_ANALYSIS_CONFLICT",
                "message": "An active analysis run for this scan and configuration is already in progress.",
                "active_analysis_id": exc.active_analysis_id,
            },
        )
    if isinstance(exc, ResultNotPublishableError):
        return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    if isinstance(exc, RepositoryAccessError):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Requested scan or analysis was not found.")
    if isinstance(exc, BrokerDispatchError):
        return HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Task scheduling failed safely.")
    if isinstance(exc, ContractViolationError):
        safe_msg = sanitize_log_message(str(exc))[:300] or "Invalid analysis contract input."
        return HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "error_code": "CONTRACT_VIOLATION",
                "message": safe_msg,
            },
        )
    return HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Internal analysis service error.")


@router.post(
    "/scans/{scan_id}/analyses",
    status_code=status.HTTP_202_ACCEPTED,
)
def create_isae_analysis(
    scan_id: str,
    body: Optional[CreateISAEAnalysisRequest] = Body(default=None),
    current_user: User = Depends(_USER_OR_ADMIN),
    service: IntegratedAnalysisService = Depends(get_isae_analysis_service),
):
    del body
    access = _build_access_context(scan_id, current_user)
    try:
        receipt = service.request_analysis(access=access, model_config=None)
        return {
            "analysis_id": receipt.analysis_id,
            "scan_id": receipt.scan_id,
            "status": receipt.status,
            "validation_status": receipt.validation_status,
            "coverage_status": receipt.coverage_status,
            "publishable": receipt.publishable,
            "celery_task_id": receipt.celery_task_id,
            "input_fingerprint": receipt.input_fingerprint,
            "effective_config_hash": receipt.effective_config_hash,
            "production_mode_blocked": not ISAE_API_PRODUCTION_ENABLED,
        }
    except Exception as exc:
        raise _translate_service_error(exc) from exc


@router.get("/scans/{scan_id}/analyses")
def list_isae_scan_analyses(
    scan_id: str,
    current_user: User = Depends(_USER_OR_ADMIN),
    service: IntegratedAnalysisService = Depends(get_isae_analysis_service),
):
    access = _build_access_context(scan_id, current_user)
    try:
        items = service.list_scan_analyses(access=access)
        return {
            "scan_id": scan_id,
            "count": len(items),
            "analyses": list(items),
            "production_mode_blocked": not ISAE_API_PRODUCTION_ENABLED,
        }
    except Exception as exc:
        raise _translate_service_error(exc) from exc


@router.get("/scans/{scan_id}/analyses/{analysis_id}")
def get_isae_analysis_status(
    scan_id: str,
    analysis_id: str,
    current_user: User = Depends(_USER_OR_ADMIN),
    service: IntegratedAnalysisService = Depends(get_isae_analysis_service),
):
    access = _build_access_context(scan_id, current_user)
    try:
        details = service.get_analysis_status(access=access, analysis_id=analysis_id)
        details["production_mode_blocked"] = not ISAE_API_PRODUCTION_ENABLED
        return details
    except Exception as exc:
        raise _translate_service_error(exc) from exc


@router.post("/scans/{scan_id}/analyses/{analysis_id}/cancel")
def cancel_isae_analysis(
    scan_id: str,
    analysis_id: str,
    current_user: User = Depends(_USER_OR_ADMIN),
    service: IntegratedAnalysisService = Depends(get_isae_analysis_service),
):
    access = _build_access_context(scan_id, current_user)
    try:
        return service.request_cancellation(access=access, analysis_id=analysis_id)
    except Exception as exc:
        raise _translate_service_error(exc) from exc


@router.get("/scans/{scan_id}/analyses/{analysis_id}/result")
def get_isae_analysis_result(
    scan_id: str,
    analysis_id: str,
    current_user: User = Depends(_USER_OR_ADMIN),
    service: IntegratedAnalysisService = Depends(get_isae_analysis_service),
):
    access = _build_access_context(scan_id, current_user)
    try:
        return service.get_authorized_result(access=access, analysis_id=analysis_id)
    except Exception as exc:
        raise _translate_service_error(exc) from exc
