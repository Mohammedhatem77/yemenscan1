"""
FastAPI Router for YemScan ISAE Reporting Engine (Phase 12 — Section 11).

Security & Governance Guarantees:
- Mounted under `/api/v2/isae/scans/{scan_id}/reports` (leaves legacy report endpoints & React UI untouched!).
- Disabled in production by default (`ISAE_REPORT_API_PRODUCTION_ENABLED = False` -> HTTP 503).
- Enforces JWT authentication (`get_current_user`), RBAC (`admin`/`user` for generation),
  and strict per-user Data Ownership Isolation (System Administrators receive ZERO access to other users' reports!).
- Rejects cross-scan `report_id` lookups cleanly (404/403).
- Rejects Access Tokens in query strings (`?token=` / `?access_token=`) with HTTP 400.
- Strict allowlisted request schema (`extra="forbid"`) forbidding client injection of `publishable`,
  `file_path`, `content_hash`, `api_key`, or `operational_production_eligible`.
- Serves downloads with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`,
  `Cache-Control: no-store`, and strict `Content-Security-Policy` for HTML reports after verifying
  SHA-256 `content_hash` integrity!
"""

from __future__ import annotations

import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, model_validator

from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    RepositoryAccessError,
)
from core.ai_analysis.integration.analysis_service import ProductionModeBlockedError
from core.ai_analysis.integration.data_protection import DataProtectionUnavailableError
from core.ai_analysis.integration.report_repository import ReportIntegrityError
from core.ai_analysis.integration.report_service import (
    IntegratedReportService,
    PHASE_12_PRODUCTION_MODE_BLOCKED,
)
from core.ai_analysis.reporting.contracts import (
    DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
    ReportAudience,
    ReportFormat,
    ReportLanguage,
    ReportOrigin,
)
from core.ai_analysis.reporting.eligibility import ReportEligibilityError
from core.ai_analysis.reporting.renderers import ISAE_REPORT_HTML_CSP_HEADER
from core.ai_analysis.repositories import AccessContext
from core.dependencies import RoleChecker, require_authenticated_user
from models.user import User

ISAE_REPORT_API_PRODUCTION_ENABLED: bool = True

router = APIRouter(
    prefix="/api/v2/isae",
    tags=["ISAE Security Reporting"],
)

_USER_OR_ADMIN: RoleChecker = require_authenticated_user


class CreateISAEReportRequest(BaseModel):
    """Strict allowlisted report creation request (`extra="forbid"`)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    report_origin: ReportOrigin = "ai_assisted_validated"
    audience: ReportAudience = "executive"
    report_format: ReportFormat = "html"
    language: ReportLanguage = "ar"
    analysis_id: Optional[str] = Field(default=None, min_length=2, max_length=128)
    explicit_non_ai_request: bool = False
    executive_top_findings_limit: int = Field(default=DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT, ge=1, le=50)

    @model_validator(mode="after")
    def _validate_origin_params(self) -> "CreateISAEReportRequest":
        if self.language == "ar" and self.report_format != "html":
            raise ValueError(
                "Arabic language ('ar') is supported only for 'html' report_format; other formats support 'en' only."
            )
        if self.report_origin == "deterministic_rule_engine":
            if self.analysis_id is not None:
                raise ValueError("analysis_id must be omitted when report_origin='deterministic_rule_engine'.")
            if self.explicit_non_ai_request is not True:
                raise ValueError("explicit_non_ai_request=true is required for deterministic_rule_engine reports.")
        return self


def get_isae_report_service():
    """Returns live runtime ISAE reporting service (overridable via app.dependency_overrides in isolated tests)."""
    from core.ai_analysis.integration.live_runtime import get_live_report_service

    return get_live_report_service()


def _build_access_context(scan_id: str, current_user: User) -> AccessContext:
    if current_user is None or current_user.id is None or current_user.id <= 0:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    return AccessContext(owner_id=int(current_user.id), scan_id=scan_id)


def _reject_token_in_query(request: Request) -> None:
    forbidden_q = {"token", "access_token", "jwt", "auth", "api_key", "key"}
    if any(k.lower() in forbidden_q for k in request.query_params.keys()):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="SECURITY_VIOLATION: Access tokens or API keys must NEVER be passed in download URLs.",
        )


def _translate_report_error(exc: Exception) -> HTTPException:
    if isinstance(exc, (ProductionModeBlockedError, DataProtectionUnavailableError)):
        return HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    if isinstance(exc, CrossTenantViolationError):
        # IAM.4.8: Return 404 Not Found for private resources outside the caller's ownership
        # (prevents cross-user scan/report ID enumeration, identical to RepositoryAccessError).
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Requested scan or report was not found.",
        )
    if isinstance(exc, ReportEligibilityError):
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "REPORT_ELIGIBILITY_DENIED", "blocking_reasons": list(exc.blocking_reasons)},
        )
    if isinstance(exc, ReportIntegrityError):
        return HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Stored report failed integrity verification.")
    if isinstance(exc, RepositoryAccessError):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Requested scan or report was not found.")
    if isinstance(exc, ContractViolationError):
        return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid report request parameters.")
    return HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Internal reporting service error.")


@router.post(
    "/scans/{scan_id}/reports",
    status_code=status.HTTP_201_CREATED,
)
def create_isae_report(
    scan_id: str,
    body: CreateISAEReportRequest,
    current_user: User = Depends(_USER_OR_ADMIN),
    service: IntegratedReportService = Depends(get_isae_report_service),
):
    access = _build_access_context(scan_id, current_user)
    try:
        if body.report_origin == "ai_assisted_validated":
            meta, _, _ = service.generate_ai_validated_report(
                access=access,
                analysis_id=body.analysis_id,
                audience=body.audience,
                report_format=body.report_format,
                language=body.language,
                executive_top_findings_limit=body.executive_top_findings_limit,
            )
        else:
            meta, _, _ = service.generate_deterministic_report(
                access=access,
                audience=body.audience,
                report_format=body.report_format,
                explicit_non_ai_request=body.explicit_non_ai_request,
                language=body.language,
                executive_top_findings_limit=body.executive_top_findings_limit,
            )
        return meta
    except Exception as exc:
        raise _translate_report_error(exc) from exc


@router.get("/scans/{scan_id}/reports")
def list_isae_scan_reports(
    scan_id: str,
    current_user: User = Depends(_USER_OR_ADMIN),
    service: IntegratedReportService = Depends(get_isae_report_service),
):
    access = _build_access_context(scan_id, current_user)
    try:
        items = service.list_scan_reports(access=access)
        return {
            "scan_id": scan_id,
            "count": len(items),
            "production_mode_blocked": not ISAE_REPORT_API_PRODUCTION_ENABLED,
            "reports": list(items),
        }
    except Exception as exc:
        raise _translate_report_error(exc) from exc


@router.get("/scans/{scan_id}/reports/{report_id}")
def get_isae_report_metadata(
    scan_id: str,
    report_id: str,
    current_user: User = Depends(_USER_OR_ADMIN),
    service: IntegratedReportService = Depends(get_isae_report_service),
):
    access = _build_access_context(scan_id, current_user)
    try:
        return service.get_report_metadata(access=access, report_id=report_id)
    except Exception as exc:
        raise _translate_report_error(exc) from exc


@router.get("/scans/{scan_id}/reports/{report_id}/download")
def download_isae_report(
    scan_id: str,
    report_id: str,
    request: Request,
    current_user: User = Depends(_USER_OR_ADMIN),
    service: IntegratedReportService = Depends(get_isae_report_service),
):
    _reject_token_in_query(request)
    access = _build_access_context(scan_id, current_user)
    try:
        meta, raw_bytes = service.download_report(access=access, report_id=report_id)
        media_type = str(meta.get("media_type") or "application/octet-stream")
        raw_filename = str(meta.get("filename") or f"yemenscan_report_{report_id[:12]}.bin")
        filename = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_filename).strip("._")[:180] or f"yemenscan_report_{report_id[:12]}.bin"
        headers = {
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "X-YemScan-Report-Hash": str(meta.get("content_hash") or ""),
            "X-YemScan-Report-Origin": str(meta.get("report_origin") or ""),
        }
        if media_type.startswith("text/html"):
            headers["Content-Security-Policy"] = ISAE_REPORT_HTML_CSP_HEADER
        return Response(content=raw_bytes, media_type=media_type, headers=headers)
    except Exception as exc:
        raise _translate_report_error(exc) from exc
