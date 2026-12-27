"""
Isolated API Router for Standalone Origin IP Reconnaissance & WAF Bypass.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from core.dependencies import require_authenticated_user
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, dispatch_standalone_tool
from database import get_db
from models.user import User
from routers.standalone.schemas import OriginReconReq, TAG_STANDALONE

router = APIRouter()


@router.post("/api/tools/origin-ip", tags=[TAG_STANDALONE])
def run_origin_recon_endpoint(
    req: OriginReconReq,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """كشف السيرفر الحقيقي (Origin IP) وتجاوز جدران الحماية (WAF Bypass) عبر Celery."""
    if not req.domain or len(req.domain.strip()) < 3:
        raise HTTPException(status_code=400, detail="يرجى إدخال نطاق صالح لاستكشاف الأصل.")
    try:
        clean_domain = validate_standalone_target("origin", req.domain)
    except TargetValidationError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    try:
        return dispatch_standalone_tool("origin", clean_domain, owner_id=current_user.id, db=db)
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
