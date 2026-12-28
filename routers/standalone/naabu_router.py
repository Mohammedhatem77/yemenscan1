"""
Isolated API Router for Standalone Naabu (High-Speed TCP Port Scanner).
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from core.dependencies import require_authenticated_user
from core.standalone_tools.naabu_standalone import validate_and_normalize_ports
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, dispatch_standalone_tool
from database import get_db
from models.user import User
from routers.standalone.schemas import StandaloneNaabuReq, TAG_STANDALONE

router = APIRouter()


@router.post("/api/tools/naabu", tags=[TAG_STANDALONE])
def run_standalone_naabu_endpoint(
    req: StandaloneNaabuReq,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """تشغيل Naabu المستقل لفحص المنافذ المفتوحة لنطاق أو عنوان IP محدد عبر Celery."""
    if not req.target or len(req.target.strip()) < 3:
        raise HTTPException(status_code=400, detail="يرجى إدخال هدف صالح لفحص المنافذ.")
    try:
        clean_target = validate_standalone_target("naabu", req.target)
    except TargetValidationError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    try:
        opts = {}
        if req.ports is not None and req.ports.strip():
            _, _, normalized_ports = validate_and_normalize_ports(req.ports)
            opts["ports"] = normalized_ports
        return dispatch_standalone_tool(
            "naabu",
            clean_target,
            options=opts,
            owner_id=current_user.id,
            db=db,
        )
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
