"""
Authenticated FastAPI Router for Independent Nuclei Template Catalog, Filtering,
Selection Management, Preview, Target Readiness Evaluation & Scan Lifecycle.

Strictly adheres to YemenScan's Shared TemplateSelectionService contract, enforces
JWT authentication, RBAC role permissions, per-user resource ownership isolation,
SSRF/command-injection guards, and staging scan execution prohibition.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from core.dependencies import require_authenticated_user
from core.standalone_nuclei_service import (
    StandaloneNucleiApiError,
    build_paginated_preview,
    build_template_filter,
    evaluate_target_and_readiness_detailed,
    get_owned_nuclei_scan_results,
    get_owned_nuclei_scan_status,
    get_owned_selection,
    list_all_repository_versions,
    list_user_nuclei_scans,
    manage_user_selection,
    parse_sort_field,
    resolve_selected_ids,
    resolve_version_info,
    sanitize_template_id,
    sanitize_template_ids,
    serialize_template_record,
    serialize_version_info,
    start_independent_nuclei_scan,
    stop_owned_nuclei_scan,
)
from core.template_selection_service import (
    MAX_PAGE_SIZE,
    MAX_SELECTION_SIZE,
    PaginationParams,
    ScanMode,
    TemplateSelectionService,
)
from database import get_db
from models.user import User

router = APIRouter(prefix="/api/tools/nuclei", tags=["3B. فحص Nuclei المستقل (كتالوج القوالب)"])

_user_or_admin = require_authenticated_user


def _raise_api_error(err: StandaloneNucleiApiError) -> None:
    if err.details:
        raise HTTPException(
            status_code=err.status_code,
            detail={"message": err.message, **err.details},
        )
    raise HTTPException(status_code=err.status_code, detail=err.message)


# ---------------------------------------------------------------------------
# Strict Request Schemas (extra="forbid" blocks arbitrary flags/commands/paths)
# ---------------------------------------------------------------------------

class _BaseStrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TemplateFilterPayload(_BaseStrictModel):
    version_id: Optional[str] = None
    template_ids: Optional[List[str]] = None
    name_search: Optional[List[str]] = None
    cve_ids: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    severities: Optional[List[str]] = None
    protocols: Optional[List[str]] = None
    exclude_requires_headless: bool = False
    exclude_requires_interactsh: bool = False
    exclude_requires_authentication: bool = False
    exclude_requires_variables: bool = False


class TemplateQueryPayload(TemplateFilterPayload):
    selection_id: Optional[str] = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=MAX_PAGE_SIZE)
    sort_by: Optional[str] = "severity"


class SelectionManagePayload(_BaseStrictModel):
    version_id: Optional[str] = None
    selection_id: Optional[str] = None
    current_selected_ids: Optional[List[str]] = None
    add_ids: Optional[List[str]] = None
    remove_ids: Optional[List[str]] = None
    select_all_matching: bool = False
    clear_all: bool = False
    filters: Optional[TemplateFilterPayload] = None


class SelectionValidatePayload(_BaseStrictModel):
    version_id: Optional[str] = None
    selection_id: Optional[str] = None
    template_ids: Optional[List[str]] = None


class PreviewPayload(_BaseStrictModel):
    version_id: Optional[str] = None
    selection_id: Optional[str] = None
    template_ids: Optional[List[str]] = None
    target: Optional[str] = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=MAX_PAGE_SIZE)


class EvaluateReadinessPayload(_BaseStrictModel):
    version_id: Optional[str] = None
    selection_id: Optional[str] = None
    template_ids: Optional[List[str]] = None
    target: str
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=MAX_PAGE_SIZE)


class IndependentNucleiScanStartPayload(_BaseStrictModel):
    version_id: str
    target: str
    selection_id: Optional[str] = None
    template_ids: Optional[List[str]] = None
    rate_limit: int = Field(default=150, ge=1, le=300)
    concurrency: int = Field(default=25, ge=1, le=50)
    allow_partial_ready: bool = False


# ---------------------------------------------------------------------------
# Internal Query Execution Helper (shared cleanly between GET and POST routes)
# ---------------------------------------------------------------------------

def _execute_template_query(
    db: Session,
    current_user: User,
    payload: TemplateQueryPayload,
) -> Dict[str, Any]:
    v_info = resolve_version_info(db, payload.version_id)
    flt = build_template_filter(
        template_ids=payload.template_ids,
        name_search=payload.name_search,
        cve_ids=payload.cve_ids,
        tags=payload.tags,
        severities=payload.severities,
        protocols=payload.protocols,
        exclude_requires_headless=payload.exclude_requires_headless,
        exclude_requires_interactsh=payload.exclude_requires_interactsh,
        exclude_requires_authentication=payload.exclude_requires_authentication,
        exclude_requires_variables=payload.exclude_requires_variables,
    )
    sort_field = parse_sort_field(payload.sort_by)
    pag = PaginationParams(page=payload.page, page_size=payload.page_size)

    selected_set = set()
    if payload.selection_id:
        sel_rec = get_owned_selection(
            payload.selection_id,
            current_user,
            expected_version_id=v_info.version_id,
        )
        selected_set = set(sel_rec.get("selected_ids") or [])

    svc = TemplateSelectionService(session=db)
    q_res = svc.query_templates(
        repository_version_id=v_info.version_id,
        scan_mode=ScanMode.INDEPENDENT,
        filters=flt,
        pagination=pag,
        sort_by=sort_field,
    )

    return {
        "version_id": q_res.repository_version_id,
        "upstream_version": v_info.upstream_version,
        "repository_status": v_info.status,
        "policy_version": v_info.policy_version,
        "is_staging": (v_info.status == "staging"),
        "is_usable_for_scan": v_info.is_usable_for_scan,
        "scan_mode": q_res.scan_mode,
        "total_count": q_res.total_count,
        "page": q_res.page,
        "page_size": q_res.page_size,
        "total_pages": q_res.total_pages,
        "selected_count": len(selected_set),
        "templates": [serialize_template_record(t, selected_set=selected_set) for t in q_res.templates],
        "filter_applied": q_res.filter_applied,
    }


# ---------------------------------------------------------------------------
# 1. Repository Version & Catalog Metadata Endpoints
# ---------------------------------------------------------------------------

@router.get("/versions")
def get_nuclei_versions_endpoint(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """استرجاع معلومات إصدارات مستودع القوالب ديناميكياً وحالتها (staging/active)."""
    try:
        return list_all_repository_versions(db)
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)


@router.get("/filters")
def get_nuclei_filters_endpoint(
    version_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """استرجاع قيم الفلاتر الستة المتاحة وإجمالي القوالب المؤهلة ديناميكياً."""
    try:
        v_info = resolve_version_info(db, version_id)
        svc = TemplateSelectionService(session=db)
        avail = svc.get_available_filters(v_info.version_id, ScanMode.INDEPENDENT)
        return {
            "version_id": avail.repository_version_id,
            "upstream_version": v_info.upstream_version,
            "repository_status": v_info.status,
            "policy_version": v_info.policy_version,
            "severities": avail.severities,
            "protocols": avail.protocols,
            "top_tags": avail.top_tags,
            "total_tags_count": avail.total_tags_count,
            "has_cve_templates": avail.has_cve_templates,
            "total_eligible_sequential": avail.total_eligible_sequential,
            "total_eligible_independent": avail.total_eligible_independent,
        }
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)


@router.get("/tags")
def search_nuclei_tags_endpoint(
    version_id: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=120),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=100, ge=1, le=MAX_PAGE_SIZE),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """البحث والترقيم الصفحي عبر جميع الوسوم المتاحة في الكتالوج (وليس أول 50 وسماً فقط)."""
    try:
        v_info = resolve_version_info(db, version_id)
        svc = TemplateSelectionService(session=db)
        res = svc.get_all_tags(
            repository_version_id=v_info.version_id,
            scan_mode=ScanMode.INDEPENDENT,
            search=search.strip() if search and search.strip() else None,
            page=page,
            page_size=page_size,
        )
        return {
            "version_id": res.repository_version_id,
            "scan_mode": res.scan_mode,
            "total_tags": res.total_tags,
            "page": res.page,
            "page_size": res.page_size,
            "total_pages": res.total_pages,
            "tags": res.tags,
        }
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)


# ---------------------------------------------------------------------------
# 2. Browse, Search, Filter & Statistics Endpoints
# ---------------------------------------------------------------------------

@router.post("/templates/query")
def query_nuclei_templates_endpoint(
    payload: TemplateQueryPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """بحث وفلترة القوالب المؤهلة عبر الفلاتر الستة (OR داخل الفلتر، AND بين الفلاتر) مع ترقيم صفحي."""
    try:
        return _execute_template_query(db, current_user, payload)
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.get("/templates")
def browse_nuclei_templates_get_endpoint(
    version_id: Optional[str] = Query(default=None),
    selection_id: Optional[str] = Query(default=None),
    template_ids: Optional[List[str]] = Query(default=None),
    name_search: Optional[List[str]] = Query(default=None),
    cve_ids: Optional[List[str]] = Query(default=None),
    tags: Optional[List[str]] = Query(default=None),
    severities: Optional[List[str]] = Query(default=None),
    protocols: Optional[List[str]] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=MAX_PAGE_SIZE),
    sort_by: Optional[str] = Query(default="severity"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """نقطة GET مكافئة لاستعراض وبحث القوالب المؤهلة بالترقيم الصفحي."""
    try:
        payload = TemplateQueryPayload(
            version_id=version_id,
            selection_id=selection_id,
            template_ids=template_ids,
            name_search=name_search,
            cve_ids=cve_ids,
            tags=tags,
            severities=severities,
            protocols=protocols,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
        )
        return _execute_template_query(db, current_user, payload)
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.get("/templates/{template_id}")
def get_single_nuclei_template_endpoint(
    template_id: str,
    version_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """استرجاع البيانات الوصفية الكاملة لقالب واحد داخل إصدار محدد."""
    try:
        clean_tid = sanitize_template_id(template_id)
        v_info = resolve_version_info(db, version_id)
        svc = TemplateSelectionService(session=db)
        rec = svc.get_template(v_info.version_id, clean_tid)
        if not rec:
            raise HTTPException(status_code=404, detail=f"القالب '{clean_tid}' غير موجود في هذا الإصدار.")
        if not rec.independent_eligible:
            raise HTTPException(
                status_code=403,
                detail=f"القالب '{clean_tid}' غير مؤهل للاستخدام في الفحص المستقل وفق سياسة الأمان المعتمدة.",
            )
        return {
            "version_id": v_info.version_id,
            "template": serialize_template_record(rec),
        }
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.post("/stats")
def get_nuclei_selection_stats_endpoint(
    payload: TemplateFilterPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """استرجاع إحصائيات القوالب المطابقة للفلاتر الحالية بدون جلب كل السجلات."""
    try:
        v_info = resolve_version_info(db, payload.version_id)
        flt = build_template_filter(
            template_ids=payload.template_ids,
            name_search=payload.name_search,
            cve_ids=payload.cve_ids,
            tags=payload.tags,
            severities=payload.severities,
            protocols=payload.protocols,
            exclude_requires_headless=payload.exclude_requires_headless,
            exclude_requires_interactsh=payload.exclude_requires_interactsh,
            exclude_requires_authentication=payload.exclude_requires_authentication,
            exclude_requires_variables=payload.exclude_requires_variables,
        )
        svc = TemplateSelectionService(session=db)
        stats = svc.get_selection_stats(v_info.version_id, ScanMode.INDEPENDENT, flt)
        return {
            "version_id": stats.repository_version_id,
            "scan_mode": stats.scan_mode,
            "total_matching": stats.total_matching,
            "by_severity": stats.by_severity,
            "by_protocol": stats.by_protocol,
            "requires_headless_count": stats.requires_headless_count,
            "requires_interactsh_count": stats.requires_interactsh_count,
            "requires_authentication_count": stats.requires_authentication_count,
            "requires_variables_count": stats.requires_variables_count,
        }
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.post("/templates/matching-ids")
def get_matching_template_ids_endpoint(
    payload: TemplateFilterPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """استرجاع كافة معرفات القوالب المطابقة للفلاتر عبر الكتالوج بالكامل (ليس الصفحة الحالية فقط)."""
    try:
        v_info = resolve_version_info(db, payload.version_id)
        flt = build_template_filter(
            template_ids=payload.template_ids,
            name_search=payload.name_search,
            cve_ids=payload.cve_ids,
            tags=payload.tags,
            severities=payload.severities,
            protocols=payload.protocols,
            exclude_requires_headless=payload.exclude_requires_headless,
            exclude_requires_interactsh=payload.exclude_requires_interactsh,
            exclude_requires_authentication=payload.exclude_requires_authentication,
            exclude_requires_variables=payload.exclude_requires_variables,
        )
        svc = TemplateSelectionService(session=db)
        ids = svc.select_all_matching_ids(v_info.version_id, ScanMode.INDEPENDENT, flt)
        return {
            "version_id": v_info.version_id,
            "scan_mode": ScanMode.INDEPENDENT.value,
            "total_matching": len(ids),
            "max_selection_size": MAX_SELECTION_SIZE,
            "exceeds_selection_limit": len(ids) > MAX_SELECTION_SIZE,
            "template_ids": ids,
        }
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


# ---------------------------------------------------------------------------
# 3. Server-Side Selection Management, Validation, Preview & Readiness
# ---------------------------------------------------------------------------

@router.post("/selections/manage")
def manage_nuclei_selection_endpoint(
    payload: SelectionManagePayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(_user_or_admin),
):
    """إدارة اختيارات المستخدم مع منع التكرار، منع غير المؤهلين، ومنع خلط إصدارات المستودع."""
    try:
        v_info = resolve_version_info(db, payload.version_id)
        flt = None
        if payload.filters is not None:
            if payload.filters.version_id and payload.filters.version_id != v_info.version_id:
                raise StandaloneNucleiApiError(409, "لا يمكن خلط إصدارات مختلفة بين الاختيار والفلاتر.")
            flt = build_template_filter(
                template_ids=payload.filters.template_ids,
                name_search=payload.filters.name_search,
                cve_ids=payload.filters.cve_ids,
                tags=payload.filters.tags,
                severities=payload.filters.severities,
                protocols=payload.filters.protocols,
                exclude_requires_headless=payload.filters.exclude_requires_headless,
                exclude_requires_interactsh=payload.filters.exclude_requires_interactsh,
                exclude_requires_authentication=payload.filters.exclude_requires_authentication,
                exclude_requires_variables=payload.filters.exclude_requires_variables,
            )

        return manage_user_selection(
            db=db,
            current_user=current_user,
            version_id=v_info.version_id,
            selection_id=payload.selection_id,
            current_selected_ids=payload.current_selected_ids,
            add_ids=payload.add_ids,
            remove_ids=payload.remove_ids,
            select_all_matching=payload.select_all_matching,
            clear_all=payload.clear_all,
            filters=flt,
        )
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.get("/selections/{selection_id}")
def get_nuclei_selection_endpoint(
    selection_id: str,
    version_id: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=MAX_PAGE_SIZE),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """استرجاع حالة الاختيار المحفوظة لمالكها فقط مع ترقيم صفحي للمعرفات."""
    try:
        rec = get_owned_selection(selection_id, current_user, expected_version_id=version_id)
        all_ids = list(rec.get("selected_ids") or [])
        total = len(all_ids)
        total_pages = max(1, (total + page_size - 1) // page_size)
        offset = (page - 1) * page_size
        return {
            "selection_id": rec["selection_id"],
            "repository_version_id": rec["repository_version_id"],
            "scan_mode": rec.get("scan_mode", ScanMode.INDEPENDENT.value),
            "total_selected": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "selected_ids": all_ids[offset : offset + page_size],
            "updated_at": rec.get("updated_at"),
        }
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)


@router.post("/validate")
def validate_nuclei_selection_endpoint(
    payload: SelectionValidatePayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """التحقق من صلاحية قائمة قوالب وإصدار المستودع وفق عقد ValidationResponse."""
    try:
        v_info = resolve_version_info(db, payload.version_id)
        tids = resolve_selected_ids(
            db, current_user, v_info.version_id, selection_id=payload.selection_id, template_ids=payload.template_ids
        )
        svc = TemplateSelectionService(session=db)
        val = svc.validate_selection(v_info.version_id, tids, ScanMode.INDEPENDENT)
        return {
            "valid": val.valid,
            "version_id": val.repository_version_id,
            "requested_count": val.requested_count,
            "valid_count": val.valid_count,
            "invalid_ids": val.invalid_ids,
            "ineligible_ids": val.ineligible_ids,
            "eligible_ids": val.eligible_ids,
            "errors": val.errors,
        }
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.post("/preview")
def preview_nuclei_scan_endpoint(
    payload: PreviewPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """معاينة شاملة للاختيارات قبل الفحص (التوزيعات، المتطلبات، التوافق، وحالة staging)."""
    try:
        v_info = resolve_version_info(db, payload.version_id)
        tids = resolve_selected_ids(
            db, current_user, v_info.version_id, selection_id=payload.selection_id, template_ids=payload.template_ids
        )
        return build_paginated_preview(
            db=db,
            current_user=current_user,
            version_id=v_info.version_id,
            template_ids=tids,
            target=payload.target,
            page=payload.page,
            page_size=payload.page_size,
        )
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.post("/evaluate")
def evaluate_nuclei_target_readiness_endpoint(
    payload: EvaluateReadinessPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """تقييم التوافق مع الهدف وجاهزية البيئة مع الفصل التام بين المفاهيم الخمسة."""
    try:
        v_info = resolve_version_info(db, payload.version_id)
        tids = resolve_selected_ids(
            db, current_user, v_info.version_id, selection_id=payload.selection_id, template_ids=payload.template_ids
        )
        if not tids:
            raise StandaloneNucleiApiError(400, "لا توجد قوالب لتقييمها. يرجى اختيار قالب واحد على الأقل.")
        return evaluate_target_and_readiness_detailed(
            db=db,
            version_id=v_info.version_id,
            target=payload.target,
            template_ids=tids,
            page=payload.page,
            page_size=payload.page_size,
        )
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


# ---------------------------------------------------------------------------
# 4. Scan Execution, Status Monitoring, Results & Cancellation
# ---------------------------------------------------------------------------

@router.post("/scans")
def start_independent_nuclei_scan_endpoint(
    payload: IndependentNucleiScanStartPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(_user_or_admin),
):
    """طلب بدء فحص Nuclei المستقل: يمنع staging، يتحقق من الهدف والأهلية والجاهزية، ويجمد القوالب."""
    try:
        v_info = resolve_version_info(db, payload.version_id)
        tids = resolve_selected_ids(
            db, current_user, v_info.version_id, selection_id=payload.selection_id, template_ids=payload.template_ids
        )
        if not tids:
            raise StandaloneNucleiApiError(400, "يجب اختيار قالب واحد مؤهل على الأقل قبل بدء الفحص.")
        return start_independent_nuclei_scan(
            db=db,
            current_user=current_user,
            target=payload.target,
            version_id=v_info.version_id,
            template_ids=tids,
            rate_limit=payload.rate_limit,
            concurrency=payload.concurrency,
            allow_partial_ready=payload.allow_partial_ready,
        )
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.get("/scans")
def list_nuclei_scans_endpoint(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """قائمة جلسات فحص Nuclei المستقل المملوكة للمستخدم الحالي فقط (عزل صارم لكل مستخدم)."""
    try:
        return list_user_nuclei_scans(db, current_user)
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)


@router.get("/scans/{scan_id}/status")
def get_nuclei_scan_status_endpoint(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """متابعة حالة فحص Nuclei المستقل مع التحقق من الملكية والحالات السبع للقوالب."""
    try:
        return get_owned_nuclei_scan_status(db, scan_id, current_user)
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)


@router.get("/scans/{scan_id}/results")
def get_nuclei_scan_results_endpoint(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """استرجاع نتائج فحص Nuclei المستقل بعد التحقق من الملكية وربط الإصدار والقوالب."""
    try:
        return get_owned_nuclei_scan_results(db, scan_id, current_user)
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)


@router.post("/scans/{scan_id}/stop")
def stop_nuclei_scan_endpoint(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(_user_or_admin),
):
    """إيقاف جلسة فحص Nuclei المستقل بعد التحقق من الملكية والصلاحيات."""
    try:
        return stop_owned_nuclei_scan(db, scan_id, current_user)
    except StandaloneNucleiApiError as err:
        _raise_api_error(err)
