"""
Isolated API Router for Standalone Wapiti (Dynamic Application Security Testing).
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from core.dependencies import require_authenticated_user
from core.standalone_tools.wapiti_standalone import validate_and_normalize_wapiti_modules
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, dispatch_standalone_tool
from database import get_db
from models.user import User
from routers.standalone.schemas import StandaloneWapitiReq, TAG_STANDALONE

router = APIRouter()

_VALID_PROFILES = {"safe", "dast_light", "deep"}


@router.post("/api/tools/wapiti", tags=[TAG_STANDALONE])
def run_standalone_wapiti_endpoint(
    req: StandaloneWapitiReq,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """تشغيل Wapiti المستقل للفحص الديناميكي للثغرات الحركية (DAST) عبر Celery."""
    if not req.target_url:
        raise HTTPException(
            status_code=400,
            detail="يرجى إدخال رابط ويب يبدأ بـ http:// أو https://",
        )
    try:
        clean_target = validate_standalone_target("wapiti", req.target_url)
    except TargetValidationError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    raw_prof = (req.profile or "safe").strip().lower()
    if raw_prof not in _VALID_PROFILES:
        raise HTTPException(
            status_code=400,
            detail=f"بروفايل فحص Wapiti غير صالح: '{req.profile}'. القيم المسموحة هي: safe, dast_light, deep.",
        )
    prof = raw_prof
    opts = {"profile": prof}
    try:
        if req.modules is not None and req.modules.strip():
            _, _, normalized_modules = validate_and_normalize_wapiti_modules(
                req.modules,
                profile=prof,
            )
            opts["modules"] = normalized_modules
        return dispatch_standalone_tool(
            "wapiti",
            clean_target,
            options=opts,
            owner_id=current_user.id,
            db=db,
        )
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
