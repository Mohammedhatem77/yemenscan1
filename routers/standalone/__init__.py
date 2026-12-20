"""
Modular Standalone Independent Security Tools Router Package for YemenScan.

Aggregates per-tool routers cleanly while maintaining 100% identical `/api/tools/...`
URL contracts and zero dependency on sequential pipeline modules.
"""

from fastapi import APIRouter

from routers.standalone.httpx_router import router as httpx_router
from routers.standalone.hub_router import router as hub_router
from routers.standalone.kiterunner_router import router as kiterunner_router
from routers.standalone.naabu_router import router as naabu_router
from routers.standalone.origin_router import router as origin_router
from routers.standalone.schemas import (
    OriginReconReq,
    SaveStandaloneReq,
    StandaloneHttpxReq,
    StandaloneKiterunnerReq,
    StandaloneNaabuReq,
    StandaloneNucleiReq,
    StandaloneSubfinderReq,
    StandaloneWapitiReq,
    TAG_STANDALONE,
)
from routers.standalone.subfinder_router import router as subfinder_router
from routers.standalone.wapiti_router import router as wapiti_router

router = APIRouter()
router.include_router(subfinder_router)
router.include_router(naabu_router)
router.include_router(httpx_router)
router.include_router(kiterunner_router)
router.include_router(wapiti_router)
router.include_router(origin_router)
router.include_router(hub_router)

__all__ = [
    "router",
    "TAG_STANDALONE",
    "StandaloneSubfinderReq",
    "StandaloneNaabuReq",
    "StandaloneHttpxReq",
    "StandaloneKiterunnerReq",
    "StandaloneNucleiReq",
    "StandaloneWapitiReq",
    "OriginReconReq",
    "SaveStandaloneReq",
    "subfinder_router",
    "naabu_router",
    "httpx_router",
    "kiterunner_router",
    "wapiti_router",
    "origin_router",
    "hub_router",
]
