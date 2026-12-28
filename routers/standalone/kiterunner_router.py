"""
Isolated API Router for Standalone Kiterunner (API Route Discovery).
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from core.dependencies import require_authenticated_user
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, dispatch_standalone_tool
from database import get_db
from models.user import User
from routers.standalone.schemas import StandaloneKiterunnerReq, TAG_STANDALONE

router = APIRouter()


@router.post("/api/tools/kiterunner", tags=[TAG_STANDALONE])
def run_standalone_kiterunner_endpoint(
    req: StandaloneKiterunnerReq,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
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
        return dispatch_standalone_tool("kiterunner", clean_target, owner_id=current_user.id, db=db)
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
