"""
Isolated API Router for Standalone Subfinder (Passive Subdomain Enumeration).
"""

from fastapi import APIRouter, Depends, HTTPException

from core.dependencies import get_current_user
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, dispatch_standalone_tool
from models.user import User
from routers.standalone.schemas import StandaloneSubfinderReq, TAG_STANDALONE

router = APIRouter()


@router.post("/api/tools/subfinder", tags=[TAG_STANDALONE])
def run_standalone_subfinder_endpoint(
    req: StandaloneSubfinderReq,
    current_user: User = Depends(get_current_user),
):
    """تشغيل Subfinder المستقل لاكتشاف النطاقات الفرعية لنطاق محدد عبر Celery."""
    if not req.domain or len(req.domain.strip()) < 3:
        raise HTTPException(
            status_code=400,
            detail="يرجى إدخال نطاق صالح للبحث عن نطاقاته الفرعية.",
        )
    try:
        clean_domain = validate_standalone_target("subfinder", req.domain)
    except TargetValidationError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    try:
        return dispatch_standalone_tool("subfinder", clean_domain, owner_id=current_user.id)
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
