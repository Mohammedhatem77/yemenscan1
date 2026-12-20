"""
Compatibility Facade for Standalone Independent Security Tools Router.

All per-tool endpoints now live in dedicated isolated modules under
`routers/standalone/` (`subfinder_router.py`, `naabu_router.py`,
`httpx_router.py`, `kiterunner_router.py`, `wapiti_router.py`,
`origin_router.py`, `hub_router.py`, and `schemas.py`).

This facade re-exports the aggregated `router`, `TAG_STANDALONE`, and all
Pydantic request schemas so `main.py` and existing callers continue working
with 100% backwards compatibility.
"""

from core.standalone_tools.common import get_tools_readiness_status
from routers.standalone import (
    OriginReconReq,
    SaveStandaloneReq,
    StandaloneHttpxReq,
    StandaloneKiterunnerReq,
    StandaloneNaabuReq,
    StandaloneNucleiReq,
    StandaloneSubfinderReq,
    StandaloneWapitiReq,
    TAG_STANDALONE,
    router,
)

__all__ = [
    "router",
    "TAG_STANDALONE",
    "get_tools_readiness_status",
    "StandaloneSubfinderReq",
    "StandaloneNaabuReq",
    "StandaloneHttpxReq",
    "StandaloneKiterunnerReq",
    "StandaloneNucleiReq",
    "StandaloneWapitiReq",
    "OriginReconReq",
    "SaveStandaloneReq",
]
