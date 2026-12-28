"""
Shared Pydantic Request Schemas and OpenAPI Tag for Standalone Security Tools.
"""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel

TAG_STANDALONE = "3. فحص الأدوات المستقلة (Independent Security Tools)"


class StandaloneSubfinderReq(BaseModel):
    domain: str


class StandaloneNaabuReq(BaseModel):
    target: str
    ports: Optional[str] = None


class StandaloneHttpxReq(BaseModel):
    targets: List[str]


class StandaloneKiterunnerReq(BaseModel):
    target_url: str


class StandaloneNucleiReq(BaseModel):
    target_url: str
    severity: Optional[str] = "medium,high,critical"
    category: Optional[str] = None
    tags: Optional[str] = None


class StandaloneWapitiReq(BaseModel):
    target_url: str
    modules: Optional[str] = None
    profile: Optional[str] = "safe"  # 'safe' | 'dast_light' | 'deep'


class OriginReconReq(BaseModel):
    domain: str


class SaveStandaloneReq(BaseModel):
    scan_id: str
    tool: Optional[str] = None
    target: Optional[str] = None
    results: Optional[Dict[str, Any]] = None
