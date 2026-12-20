"""
Independent Non-AI Deterministic Summary Service (Phase 9 — Section 21).

Design guarantees:
- Strictly Non-AI, Deterministic, and Explicitly Requested (`explicit_non_ai_request=True` required).
- NEVER runs automatically as a silent fallback when an AI provider fails (e.g., HTTP 503).
- NEVER labeled as Gemini Analysis or AI Analysis (`is_ai_generated=False`, `is_fallback_for_ai=False`).
- Operates purely on verified `DeepImmutableSnapshot` + `AccessContext(owner_id, scan_id)`:
  * Separates raw observation count from unique finding count.
  * Separates vulnerabilities, technology detections, and informational observations.
  * Preserves exact verified/missing CVSS counts without fabricating CVSS 0.0.
  * Preserves 4-state Zero Findings scan coverage classification.
  * Never fabricates financial losses, organizational risk, or business criticality.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from core.ai_analysis.coverage import VULN_SCANNER_TOOLS, resolve_zero_findings_status
from core.ai_analysis.engine.contracts import DeterministicSummaryResult
from core.ai_analysis.enums import CoverageStatus
from core.ai_analysis.exceptions import ContractViolationError, CrossTenantViolationError
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.snapshot import DeepImmutableSnapshot


class DeterministicSummaryService:
    """Standalone, explicitly requested Non-AI operational summary generator."""

    def generate_summary(
        self,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        explicit_non_ai_request: bool = False,
        raw_observation_count_override: Optional[int] = None,
        now: Optional[datetime] = None,
    ) -> DeterministicSummaryResult:
        """
        Generates a deterministic Non-AI summary from authoritative observed/enriched facts.
        Requires `explicit_non_ai_request=True` to guarantee it is NEVER invoked silently as an AI fallback.
        """
        if explicit_non_ai_request is not True:
            raise ContractViolationError(
                "DeterministicSummaryService requires explicit_non_ai_request=True; "
                "silent fallback from AI analysis to Non-AI summary is strictly forbidden."
            )
        if not snapshot.verify_integrity():
            raise ContractViolationError("DeepImmutableSnapshot failed integrity check before deterministic summary.")

        inp = snapshot.analysis_input
        if inp.owner_id != access.owner_id or inp.scan_id != access.scan_id:
            raise CrossTenantViolationError("AccessContext does not match snapshot owner_id/scan_id.")

        vuln_tools = [t for t in inp.tool_executions if t.tool_name in VULN_SCANNER_TOOLS]
        vuln_ran = any(t.status not in ("not_run", "skipped") for t in vuln_tools)
        vuln_failed = any(t.status in ("failed", "timeout") for t in vuln_tools)

        if len(inp.findings) == 0:
            cov_class = (
                CoverageStatus.ZERO_FINDINGS_INCOMPLETE_SCAN
                if not inp.tool_executions
                else resolve_zero_findings_status(
                    inp.scan_status,
                    vuln_scanner_ran=vuln_ran,
                    vuln_scanner_failed=vuln_failed,
                )
            )
        else:
            cov_class = (
                CoverageStatus.COMPLETE
                if inp.scan_status.strip().lower() in {"completed", "finished", "success", "done"}
                and not vuln_failed
                else CoverageStatus.INCOMPLETE
            )

        asset_counts = Counter(a.asset_type for a in inp.assets)
        unique_findings = len(inp.findings)
        raw_count = (
            raw_observation_count_override
            if raw_observation_count_override is not None
            else inp.computed_statistics.total_observations
        )
        if isinstance(raw_count, bool) or not isinstance(raw_count, int) or raw_count < unique_findings:
            raise ContractViolationError(
                "raw_observation_count_override must be an integer >= unique_finding_count."
            )

        return DeterministicSummaryResult(
            analysis_id=inp.analysis_id,
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            input_fingerprint=inp.input_fingerprint,
            scan_mode=inp.scan_mode,
            scan_status=inp.scan_status,
            scan_coverage_classification=cov_class,
            total_assets_observed=len(inp.assets),
            asset_type_breakdown=tuple(sorted(asset_counts.items())),
            raw_observation_count=raw_count,
            unique_finding_count=unique_findings,
            computed_statistics=inp.computed_statistics,
            tool_executions=inp.tool_executions,
            data_limitations=inp.data_limitations,
            generated_at=now if now is not None else datetime.now(timezone.utc),
        )
