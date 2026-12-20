"""
Isolated API Router for Standalone Wapiti (Dynamic Application Security Testing).
"""

from fastapi import APIRouter, Depends, HTTPException

from core.dependencies import get_current_user
from core.standalone_tools.wapiti_standalone import validate_and_normalize_wapiti_modules
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, dispatch_standalone_tool
from models.user import User
from routers.standalone.schemas import StandaloneWapitiReq, TAG_STANDALONE

router = APIRouter()

_VALID_PROFILES = {"safe", "dast_light", "deep"}


@router.post("/api/tools/wapiti", tags=[TAG_STANDALONE])
def run_standalone_wapiti_endpoint(
    req: StandaloneWapitiReq,
    current_user: User = Depends(get_current_user),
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

    prof = req.profile if req.profile in _VALID_PROFILES else "safe"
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
        )
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
