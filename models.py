"""
Database Models Module for YemenScan (Compatibility Layer).

Re-exports models from the models package.
"""

from models.user import User, UserRole
from models.scan import (
    Targets,
    ScanSessions,
    Assets,
    VulnerabilityCatalog,
    FindingCVELink,
    VulnerabilityFindings,
    CWEDefinition,
    CISAKEVEntry,
    EnrichmentSyncMetadata,
    AIReports,
    SystemSettings,
    JSON_TYPE,
    utc_now,
)
from models.template_repository import TemplateRepositoryVersion
from models.template_catalog import NucleiTemplate

__all__ = [
    "User",
    "UserRole",
    "Targets",
    "ScanSessions",
    "Assets",
    "VulnerabilityCatalog",
    "FindingCVELink",
    "VulnerabilityFindings",
    "CWEDefinition",
    "CISAKEVEntry",
    "EnrichmentSyncMetadata",
    "AIReports",
    "SystemSettings",
    "TemplateRepositoryVersion",
    "NucleiTemplate",
    "JSON_TYPE",
    "utc_now",
]
