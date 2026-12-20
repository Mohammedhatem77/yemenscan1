"""
Deterministic Batch Planning & Coverage Engine (Phase 7 — Section 15).

Design guarantees:
- ZERO fixed top-10 / top-15 / top-20 finding cutoffs; ZERO silent omission of low/informational findings.
- Reuses Phase 3 `CoverageManifest.from_analysis_input(...)` and `resolve_zero_findings_status(...)`.
- Scales cleanly across 0, 1, 15, 16, 100, 500, 1000+ findings while keeping every finding linked to
  its asset, evidence, and enrichment references.
- Strictly separates `owned_unit_keys` (counted ONCE across batches — zero coverage inflation!) from
  `shared_context_asset_ids` (read-only context repeated across batches when needed).
- Handles Zero Findings, Incomplete Scans, Failed Scans, Large Evidence, and Missing Enrichment cleanly.
- Produces a `SynthesisPlanContract` (planning ONLY — NEVER executes synthesis or claims analysis completion).
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Set, Tuple

from core.ai_analysis.contracts.inputs import AnalysisInput, InternalFindingRecord
from core.ai_analysis.coverage import (
    SYNTHESIS_UNIT_ID,
    VULN_SCANNER_TOOLS,
    CoverageManifest,
    make_unit_key,
    resolve_zero_findings_status,
)
from core.ai_analysis.enums import AnalysisUnitType, CoverageStatus
from core.ai_analysis.exceptions import BatchPlanningError
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.context.contracts import (
    BatchPlan,
    PlannedBatch,
    SynthesisPlanContract,
    TokenBudgetConfig,
)
from core.ai_analysis.context.token_budget import TokenBudgetManager
from core.ai_analysis.serialization import CANONICAL_SERIALIZATION_VERSION, sha256_canonical


class BatchPlanner:
    """Deterministic coverage-preserving batch planner for small and large scans (0..1000+ findings)."""

    def __init__(
        self,
        *,
        budget_manager: Optional[TokenBudgetManager] = None,
        max_findings_per_batch: Optional[int] = None,
        max_assets_per_zero_findings_batch: int = 50,
        max_serialized_payload_bytes: int = 60_000,
        shared_knowledge_bytes_overhead: int = 38_000,
        fail_on_oversized_finding: bool = False,
    ) -> None:
        if max_findings_per_batch is not None and (
            isinstance(max_findings_per_batch, bool) or max_findings_per_batch < 1
        ):
            raise BatchPlanningError("max_findings_per_batch must be a positive integer or None.")
        if isinstance(max_serialized_payload_bytes, bool) or max_serialized_payload_bytes < 4_096:
            raise BatchPlanningError("max_serialized_payload_bytes must be >= 4096.")
        if max_serialized_payload_bytes > 65_536:
            raise BatchPlanningError(
                "max_serialized_payload_bytes cannot exceed SensitiveDataRedactor's 65,536-char inspection ceiling."
            )
        if isinstance(shared_knowledge_bytes_overhead, bool) or shared_knowledge_bytes_overhead < 0:
            raise BatchPlanningError("shared_knowledge_bytes_overhead must be a non-negative integer.")
        if shared_knowledge_bytes_overhead >= max_serialized_payload_bytes - 1_024:
            raise BatchPlanningError(
                "shared_knowledge_bytes_overhead leaves insufficient room inside max_serialized_payload_bytes."
            )
        self._budget = budget_manager if budget_manager is not None else TokenBudgetManager(TokenBudgetConfig())
        self._max_findings_per_batch = max_findings_per_batch
        self._max_assets_per_batch = max_assets_per_zero_findings_batch
        self._max_serialized_payload_bytes = max_serialized_payload_bytes
        self._shared_kb_bytes = shared_knowledge_bytes_overhead
        self._fail_on_oversized_finding = fail_on_oversized_finding

    def plan(
        self,
        analysis_input: AnalysisInput,
        *,
        task_type: AnalysisTaskType = AnalysisTaskType.FINDING_ANALYSIS,
        fixed_overhead_tokens: int = 16_000,
    ) -> BatchPlan:
        """
        Deterministically partitions all expected coverage units into token-bounded batches without
        silently dropping any finding, asset, or scan-coverage unit.
        """
        cov_manifest = CoverageManifest.from_analysis_input(
            analysis_input,
            expected_evidence_ids=(e.evidence_id for e in analysis_input.evidence_records),
            require_synthesis=True,
        )
        expected_keys = {make_unit_key(r.unit_type, r.unit_id) for r in cov_manifest.unit_records()}

        # Determine preview status strictly without claiming analysis executed
        vuln_tools = [t for t in analysis_input.tool_executions if t.tool_name in VULN_SCANNER_TOOLS]
        vuln_ran = any(t.status not in ("not_run", "skipped") for t in vuln_tools)
        vuln_failed = any(t.status in ("failed", "timeout") for t in vuln_tools)
        if len(analysis_input.findings) == 0:
            preview_status = resolve_zero_findings_status(
                analysis_input.scan_status,
                vuln_scanner_ran=vuln_ran,
                vuln_scanner_failed=vuln_failed,
            )
        else:
            preview_status = CoverageStatus.NOT_STARTED  # Never COMPLETE during planning!

        avail_per_batch = max(
            512,
            min(
                self._budget.available_prompt_budget() - fixed_overhead_tokens,
                self._budget.config.max_evidence_tokens_per_batch + 4_000,
            ),
        )
        avail_bytes_per_batch = max(2_048, self._max_serialized_payload_bytes - self._shared_kb_bytes - 2_048)

        ev_by_alias = {e.evidence_alias: e for e in analysis_input.evidence_records}
        eref_by_alias = {r.enrichment_ref_alias: r for r in analysis_input.enrichment_references}

        def _estimate_finding_tokens(f: InternalFindingRecord) -> int:
            base = self._budget.estimate_text_tokens(
                f"{f.finding_alias} {f.asset_alias} {f.title_sanitized} {f.description_sanitized or ''} {f.source_tool} {f.effective_severity}"
            )
            ev_t = sum(
                self._budget.estimate_text_tokens(ev_by_alias[ea].sanitized_pseudonymized_excerpt or "")
                for ea in f.evidence_aliases
                if ea in ev_by_alias
            )
            er_t = sum(
                self._budget.estimate_text_tokens(eref_by_alias[er].model_dump_json())
                for er in f.enrichment_ref_aliases
                if er in eref_by_alias
            )
            return base + ev_t + er_t + 60

        def _estimate_finding_bytes(f: InternalFindingRecord) -> int:
            base_b = len(f.model_dump_json().encode("utf-8"))
            ev_b = sum(
                len(ev_by_alias[ea].sanitized_pseudonymized_excerpt.encode("utf-8")) + 220
                for ea in f.evidence_aliases
                if ea in ev_by_alias
            )
            er_b = sum(
                len(eref_by_alias[er].model_dump_json().encode("utf-8"))
                for er in f.enrichment_ref_aliases
                if er in eref_by_alias
            )
            return base_b + ev_b + er_b + 128

        # Deterministic sort by (asset_id, finding_id) so findings sharing an asset pack together naturally
        sorted_findings = sorted(analysis_input.findings, key=lambda f: (f.asset_id, f.finding_id))
        sorted_assets = sorted(analysis_input.assets, key=lambda a: a.asset_id)
        stage_names = tuple(sorted({t.tool_name for t in analysis_input.tool_executions}))

        batches: List[PlannedBatch] = []
        owned_global: Set[str] = set()
        owned_assets_assigned: Set[str] = set()
        owned_ev_assigned: Set[str] = set()
        limitations: List[str] = []

        if not sorted_findings:
            # Zero Findings: still plan Asset Exposure + Scan Coverage batches (NEVER skip analysis or declare safe!)
            limitations.append(
                f"Zero findings observed (scan_status={analysis_input.scan_status!r}, preview={preview_status.value}); "
                "planned asset exposure and scan coverage analysis units without concluding target is safe."
            )
            asset_chunks: List[List[str]] = []
            for i in range(0, max(1, len(sorted_assets)), self._max_assets_per_batch):
                asset_chunks.append([a.asset_id for a in sorted_assets[i : i + self._max_assets_per_batch]])
            for idx, a_ids in enumerate(asset_chunks):
                unit_keys: List[str] = []
                for aid in a_ids:
                    k = make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, aid)
                    if k in expected_keys and k not in owned_global:
                        unit_keys.append(k)
                        owned_global.add(k)
                batch_stages: Tuple[str, ...] = ()
                if idx == 0:
                    batch_stages = stage_names
                    for st in stage_names:
                        k = make_unit_key(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, st)
                        if k in expected_keys and k not in owned_global:
                            unit_keys.append(k)
                            owned_global.add(k)
                if not unit_keys:
                    # Fallback if scan had 0 assets & 0 tools
                    synth_k = make_unit_key(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID)
                    unit_keys.append(synth_k)
                    owned_global.add(synth_k)
                est_tok = fixed_overhead_tokens + len(a_ids) * 65 + len(batch_stages) * 30
                batches.append(
                    PlannedBatch(
                        batch_id=f"batch_{idx + 1:04d}",
                        batch_index=idx,
                        task_type=AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT
                        if idx == 0 and task_type == AnalysisTaskType.FINDING_ANALYSIS
                        else task_type,
                        payload_scope="full_scan" if len(asset_chunks) == 1 else "batch",
                        finding_ids=(),
                        asset_ids=tuple(a_ids),
                        shared_context_asset_ids=(),
                        evidence_ids=(),
                        stage_names=batch_stages,
                        owned_unit_keys=tuple(sorted(unit_keys)),
                        estimated_tokens=est_tok,
                        planning_state="planned",
                    )
                )
        else:
            # Partition ALL findings into token-bounded batches without dropping a single finding!
            current_fids: List[str] = []
            current_tokens = 0

            def _flush_finding_batch(fids: List[str], est_content_tok: int) -> None:
                idx = len(batches)
                f_objs = [f for f in sorted_findings if f.finding_id in set(fids)]
                a_ids_in_batch = sorted({f.asset_id for f in f_objs})
                owned_a: List[str] = []
                shared_a: List[str] = []
                unit_keys: List[str] = []

                for f in f_objs:
                    fk = make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, f.finding_id)
                    if fk not in owned_global:
                        unit_keys.append(fk)
                        owned_global.add(fk)

                for aid in a_ids_in_batch:
                    ak = make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, aid)
                    if aid not in owned_assets_assigned and ak in expected_keys:
                        owned_assets_assigned.add(aid)
                        owned_a.append(aid)
                        unit_keys.append(ak)
                        owned_global.add(ak)
                    else:
                        shared_a.append(aid)

                ev_ids_in_batch: List[str] = []
                for f in f_objs:
                    for ea in f.evidence_aliases:
                        ev = ev_by_alias.get(ea)
                        if ev is None:
                            continue
                        if ev.evidence_id not in ev_ids_in_batch:
                            ev_ids_in_batch.append(ev.evidence_id)
                        ek = make_unit_key(AnalysisUnitType.EVIDENCE_INTERPRETATION, ev.evidence_id)
                        if ev.evidence_id not in owned_ev_assigned and ek in expected_keys:
                            owned_ev_assigned.add(ev.evidence_id)
                            unit_keys.append(ek)
                            owned_global.add(ek)

                ev_ids_in_batch.sort()
                batches.append(
                    PlannedBatch(
                        batch_id=f"batch_{idx + 1:04d}",
                        batch_index=idx,
                        task_type=task_type,
                        payload_scope="batch",
                        finding_ids=tuple(fids),
                        asset_ids=tuple(a_ids_in_batch),
                        shared_context_asset_ids=tuple(shared_a),
                        evidence_ids=tuple(ev_ids_in_batch),
                        stage_names=(),
                        owned_unit_keys=tuple(sorted(unit_keys)),
                        estimated_tokens=fixed_overhead_tokens + est_content_tok,
                        planning_state="planned",
                    )
                )

            current_fids: List[str] = []
            current_tokens = 0
            current_bytes = 0

            for f in sorted_findings:
                ftok = _estimate_finding_tokens(f)
                fbytes = _estimate_finding_bytes(f)
                if fbytes > avail_bytes_per_batch:
                    msg = (
                        f"Single finding {f.finding_id!r} ({fbytes} est. bytes) exceeds per-batch redaction "
                        f"inspection budget ({avail_bytes_per_batch} bytes); governed evidence truncation or "
                        "replanning required—never silently omitted."
                    )
                    if self._fail_on_oversized_finding:
                        raise BatchPlanningError(
                            msg,
                            reason_codes=("SINGLE_FINDING_EXCEEDS_PAYLOAD_INSPECTION_LIMIT",),
                        )
                    limitations.append(msg)
                hit_count_cap = (
                    self._max_findings_per_batch is not None
                    and len(current_fids) >= self._max_findings_per_batch
                )
                hit_token_cap = (current_tokens + ftok) > avail_per_batch
                hit_byte_cap = (current_bytes + fbytes) > avail_bytes_per_batch
                if current_fids and (hit_count_cap or hit_token_cap or hit_byte_cap):
                    _flush_finding_batch(current_fids, current_tokens)
                    current_fids = []
                    current_tokens = 0
                    current_bytes = 0
                current_fids.append(f.finding_id)
                current_tokens += ftok
                current_bytes += fbytes

            if current_fids:
                _flush_finding_batch(current_fids, current_tokens)

            # Plan any remaining assets without findings + scan coverage stages in dedicated non-finding batch
            remaining_assets = [a.asset_id for a in sorted_assets if a.asset_id not in owned_assets_assigned]
            remaining_stages = [
                st
                for st in stage_names
                if make_unit_key(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, st) in expected_keys
                and make_unit_key(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, st) not in owned_global
            ]
            if remaining_assets or remaining_stages:
                idx = len(batches)
                unit_keys_rem: List[str] = []
                for aid in remaining_assets:
                    ak = make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, aid)
                    if ak in expected_keys and ak not in owned_global:
                        unit_keys_rem.append(ak)
                        owned_global.add(ak)
                for st in remaining_stages:
                    sk = make_unit_key(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, st)
                    if sk in expected_keys and sk not in owned_global:
                        unit_keys_rem.append(sk)
                        owned_global.add(sk)
                if unit_keys_rem:
                    batches.append(
                        PlannedBatch(
                            batch_id=f"batch_{idx + 1:04d}",
                            batch_index=idx,
                            task_type=AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT,
                            payload_scope="full_scan" if len(batches) == 0 else "batch",
                            finding_ids=(),
                            asset_ids=tuple(remaining_assets),
                            shared_context_asset_ids=(),
                            evidence_ids=(),
                            stage_names=tuple(remaining_stages),
                            owned_unit_keys=tuple(sorted(unit_keys_rem)),
                            estimated_tokens=fixed_overhead_tokens + len(remaining_assets) * 65 + len(remaining_stages) * 30,
                            planning_state="planned",
                        )
                    )

        # Normalize single-batch finding scan to payload_scope='full_scan' only if ALL findings & assets are in batch 0
        if len(batches) == 1 and len(batches[0].finding_ids) == len(sorted_findings) and len(batches[0].asset_ids) == len(sorted_assets):
            batches[0] = batches[0].model_copy(update={"payload_scope": "full_scan"})

        # Build SynthesisPlanContract (NEVER executes synthesis in Phase 7)
        synth_key = make_unit_key(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID)
        synthesis_plan = SynthesisPlanContract(
            synthesis_unit_key=synth_key,
            required_prerequisite_batch_ids=tuple(b.batch_id for b in batches),
        )
        if synth_key in expected_keys:
            owned_global.add(synth_key)

        if vuln_failed or analysis_input.scan_status.strip().lower() not in ("completed", "finished", "success", "done"):
            limitations.append(
                f"Scan is incomplete or had tool failures (scan_status={analysis_input.scan_status!r}); "
                "planned batches reflect partial scan coverage only."
            )

        planned_keys = tuple(sorted(owned_global))
        unplanned_keys = tuple(sorted(set(expected_keys) - set(planned_keys)))

        plan_fp = sha256_canonical(
            {
                "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
                "input_fingerprint": analysis_input.input_fingerprint,
                "task_type": task_type.value,
                "expected_unit_keys": list(expected_keys),
                "batches": [
                    (b.batch_id, b.task_type.value, b.payload_scope, list(b.finding_ids), list(b.asset_ids), list(b.owned_unit_keys))
                    for b in batches
                ],
                "synthesis_prereqs": list(synthesis_plan.required_prerequisite_batch_ids),
            }
        )

        return BatchPlan(
            scan_id=analysis_input.scan_id,
            input_fingerprint=analysis_input.input_fingerprint,
            task_type=task_type,
            coverage_status_preview=preview_status,
            expected_unit_keys=expected_keys,
            planned_unit_keys=planned_keys,
            unplanned_unit_keys=unplanned_keys,
            batches=tuple(batches),
            synthesis_plan=synthesis_plan,
            full_scan_statistics=analysis_input.computed_statistics,
            planning_limitations=tuple(limitations),
            plan_fingerprint=plan_fp,
        )

    @staticmethod
    def split_planned_batch(
        batch: PlannedBatch,
        analysis_input: AnalysisInput,
        *,
        split_generation: int = 1,
        next_batch_index: Optional[int] = None,
    ) -> Optional[Tuple[PlannedBatch, PlannedBatch]]:
        """
        Deterministically splits a single `PlannedBatch` into two strictly disjoint, coverage-preserving
        sub-batches when `MAX_TOKENS` persists after output budget escalation.

        Invariants:
        - Preserves 100% of `finding_ids`, `asset_ids`, `evidence_ids`, `stage_names`, and `owned_unit_keys`.
        - Zero dropped units and zero duplicated `owned_unit_keys`.
        - Shared assets referenced by findings in both halves are owned by the first child and passed as
          `shared_context_asset_ids` to the second child (never double-counted).
        - Returns `None` if the batch contains <= 1 finding (and <= 1 asset for non-finding batches).
        """
        gen = max(1, int(split_generation))
        idx_a = batch.batch_index
        idx_b = next_batch_index if next_batch_index is not None else (batch.batch_index + 1)

        def _child_id(suffix: str) -> str:
            raw = f"{batch.batch_id}_s{gen}{suffix}"
            if len(raw) <= 64:
                return raw
            return f"b{idx_a}_{idx_b}_s{gen}{suffix}"[:64]

        owned_set = set(batch.owned_unit_keys)
        ev_by_alias = {e.evidence_alias: e for e in analysis_input.evidence_records}
        finding_by_id = {f.finding_id: f for f in analysis_input.findings}

        if len(batch.finding_ids) >= 2:
            mid = len(batch.finding_ids) // 2
            left_fids = tuple(batch.finding_ids[:mid])
            right_fids = tuple(batch.finding_ids[mid:])

            left_f_objs = [finding_by_id[fid] for fid in left_fids if fid in finding_by_id]
            right_f_objs = [finding_by_id[fid] for fid in right_fids if fid in finding_by_id]

            left_finding_assets = {f.asset_id for f in left_f_objs}
            right_finding_assets = {f.asset_id for f in right_f_objs}
            extra_assets = set(batch.asset_ids) - left_finding_assets - right_finding_assets

            left_assets = tuple(sorted(left_finding_assets | extra_assets))
            right_assets = tuple(sorted(right_finding_assets))

            left_ev_set: Set[str] = set()
            right_ev_set: Set[str] = set()
            for f in left_f_objs:
                for ea in f.evidence_aliases:
                    ev = ev_by_alias.get(ea)
                    if ev is not None and ev.evidence_id in batch.evidence_ids:
                        left_ev_set.add(ev.evidence_id)
            for f in right_f_objs:
                for ea in f.evidence_aliases:
                    ev = ev_by_alias.get(ea)
                    if ev is not None and ev.evidence_id in batch.evidence_ids:
                        right_ev_set.add(ev.evidence_id)
            unassigned_ev = set(batch.evidence_ids) - left_ev_set - right_ev_set
            left_ev_set |= unassigned_ev

            left_owned: Set[str] = set()
            right_owned: Set[str] = set()

            for fid in left_fids:
                uk = make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, fid)
                if uk in owned_set:
                    left_owned.add(uk)
            for fid in right_fids:
                uk = make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, fid)
                if uk in owned_set:
                    right_owned.add(uk)

            left_shared: Set[str] = set(batch.shared_context_asset_ids) & set(left_assets)
            right_shared: Set[str] = set(batch.shared_context_asset_ids) & set(right_assets)
            for aid in sorted(set(left_assets) | set(right_assets)):
                ak = make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, aid)
                if ak not in owned_set:
                    continue
                if aid in left_assets:
                    left_owned.add(ak)
                    if aid in right_assets:
                        right_shared.add(aid)
                elif aid in right_assets:
                    right_owned.add(ak)

            for eid in sorted(left_ev_set | right_ev_set):
                ek = make_unit_key(AnalysisUnitType.EVIDENCE_INTERPRETATION, eid)
                if ek not in owned_set:
                    continue
                if eid in left_ev_set:
                    left_owned.add(ek)
                elif eid in right_ev_set:
                    right_owned.add(ek)

            # Stage units and any residual owned units stay exclusively on the left child
            residual = owned_set - left_owned - right_owned
            left_owned |= residual

            if not left_owned or not right_owned:
                return None

            est_half = max(1, batch.estimated_tokens // 2)
            child_a = PlannedBatch(
                batch_id=_child_id("a"),
                batch_index=idx_a,
                task_type=batch.task_type,
                payload_scope="batch",
                finding_ids=left_fids,
                asset_ids=left_assets,
                shared_context_asset_ids=tuple(sorted(left_shared)),
                evidence_ids=tuple(sorted(left_ev_set)),
                stage_names=batch.stage_names,
                owned_unit_keys=tuple(sorted(left_owned)),
                estimated_tokens=est_half,
                planning_state="planned",
            )
            child_b = PlannedBatch(
                batch_id=_child_id("b"),
                batch_index=idx_b,
                task_type=batch.task_type,
                payload_scope="batch",
                finding_ids=right_fids,
                asset_ids=right_assets,
                shared_context_asset_ids=tuple(sorted(right_shared)),
                evidence_ids=tuple(sorted(right_ev_set)),
                stage_names=(),
                owned_unit_keys=tuple(sorted(right_owned)),
                estimated_tokens=max(1, batch.estimated_tokens - est_half),
                planning_state="planned",
            )
            return child_a, child_b

        if len(batch.finding_ids) == 0 and len(batch.asset_ids) >= 2:
            mid = len(batch.asset_ids) // 2
            left_assets = tuple(batch.asset_ids[:mid])
            right_assets = tuple(batch.asset_ids[mid:])
            left_owned: Set[str] = set()
            right_owned: Set[str] = set()
            for aid in left_assets:
                ak = make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, aid)
                if ak in owned_set:
                    left_owned.add(ak)
            for aid in right_assets:
                ak = make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, aid)
                if ak in owned_set:
                    right_owned.add(ak)
            residual = owned_set - left_owned - right_owned
            left_owned |= residual
            if not left_owned or not right_owned:
                return None

            est_half = max(1, batch.estimated_tokens // 2)
            child_a = PlannedBatch(
                batch_id=_child_id("a"),
                batch_index=idx_a,
                task_type=batch.task_type,
                payload_scope="batch",
                finding_ids=(),
                asset_ids=left_assets,
                shared_context_asset_ids=(),
                evidence_ids=(),
                stage_names=batch.stage_names,
                owned_unit_keys=tuple(sorted(left_owned)),
                estimated_tokens=est_half,
                planning_state="planned",
            )
            child_b = PlannedBatch(
                batch_id=_child_id("b"),
                batch_index=idx_b,
                task_type=batch.task_type,
                payload_scope="batch",
                finding_ids=(),
                asset_ids=right_assets,
                shared_context_asset_ids=(),
                evidence_ids=(),
                stage_names=(),
                owned_unit_keys=tuple(sorted(right_owned)),
                estimated_tokens=max(1, batch.estimated_tokens - est_half),
                planning_state="planned",
            )
            return child_a, child_b

        return None

    @staticmethod
    def rebuild_batch_plan_with_split(
        batch_plan: BatchPlan,
        *,
        original_batch_id: str,
        replacement_batches: Tuple[PlannedBatch, ...],
    ) -> BatchPlan:
        """
        Produces an updated immutable `BatchPlan` replacing `original_batch_id` with
        `replacement_batches` while keeping all unaffected batches, expected unit keys, and
        `SynthesisPlanContract.required_prerequisite_batch_ids` strictly synchronized.
        """
        new_batches: List[PlannedBatch] = []
        replaced = False
        for pb in batch_plan.batches:
            if pb.batch_id == original_batch_id:
                new_batches.extend(replacement_batches)
                replaced = True
            else:
                new_batches.append(pb)
        if not replaced:
            raise BatchPlanningError(
                f"Cannot split unknown batch_id {original_batch_id!r} in BatchPlan."
            )

        new_synth = (
            batch_plan.synthesis_plan.model_copy(
                update={
                    "required_prerequisite_batch_ids": tuple(b.batch_id for b in new_batches),
                }
            )
            if batch_plan.synthesis_plan is not None
            else None
        )
        new_fp = sha256_canonical(
            {
                "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
                "input_fingerprint": batch_plan.input_fingerprint,
                "task_type": batch_plan.task_type.value,
                "expected_unit_keys": list(batch_plan.expected_unit_keys),
                "batches": [
                    (
                        b.batch_id,
                        b.task_type.value,
                        b.payload_scope,
                        list(b.finding_ids),
                        list(b.asset_ids),
                        list(b.owned_unit_keys),
                    )
                    for b in new_batches
                ],
                "synthesis_prereqs": (
                    list(new_synth.required_prerequisite_batch_ids) if new_synth is not None else []
                ),
            }
        )
        return batch_plan.model_copy(
            update={
                "batches": tuple(new_batches),
                "synthesis_plan": new_synth,
                "plan_fingerprint": new_fp,
            }
        )
