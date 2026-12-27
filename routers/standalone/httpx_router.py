"""
Isolated API Router for Standalone HTTPX (Web Service & Tech Stack Probing).
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from core.dependencies import require_authenticated_user
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, dispatch_standalone_tool
from database import get_db
from models.user import User
from routers.standalone.schemas import StandaloneHttpxReq, TAG_STANDALONE

router = APIRouter()


@router.post("/api/tools/httpx", tags=[TAG_STANDALONE])
def run_standalone_httpx_endpoint(
    req: StandaloneHttpxReq,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """تشغيل HTTPX المستقل للتحقق من خدمات الويب النشطة وبصمات التقنيات عبر Celery."""
    if not req.targets:
        raise HTTPException(
            status_code=400,
            detail="يرجى إرسال قائمة بالأهداف (نطاقات أو عناوين IP أو روابط).",
        )
    try:
        clean_targets = validate_standalone_target("httpx", req.targets)
    except TargetValidationError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    try:
        return dispatch_standalone_tool("httpx", clean_targets, owner_id=current_user.id, db=db)
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
