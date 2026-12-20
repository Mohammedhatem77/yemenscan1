"""
Isolated API Router for Standalone Kiterunner (API Route Discovery).
"""

from fastapi import APIRouter, Depends, HTTPException

from core.dependencies import get_current_user
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, dispatch_standalone_tool
from models.user import User
from routers.standalone.schemas import StandaloneKiterunnerReq, TAG_STANDALONE

router = APIRouter()


@router.post("/api/tools/kiterunner", tags=[TAG_STANDALONE])
def run_standalone_kiterunner_endpoint(
    req: StandaloneKiterunnerReq,
    current_user: User = Depends(get_current_user),
):
    """تشغيل Kiterunner المستقل لاكتشاف مسارات APIs و Endpoints الحساسة عبر Celery."""
    if not req.target_url:
        raise HTTPException(
            status_code=400,
            detail="يرجى إدخال رابط ويب يبدأ بـ http:// أو https://",
        )
    try:
        clean_target = validate_standalone_target("kiterunner", req.target_url)
    except TargetValidationError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    try:
        return dispatch_standalone_tool("kiterunner", clean_target, owner_id=current_user.id)
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
