"""
Model-Independent Token Budget Manager (Phase 7 — Section 14).

Design guarantees:
- Conservative local heuristic estimation (explicitly tagged `is_provider_verified_count=False`;
  actual provider tokenizer counting and context window verification belong strictly to Phase 8).
- Accounts for the ENTIRE outbound request: System Instructions + Output Schema + Knowledge Snippets +
  Evidence + Payload Structure/Facts + Output Token Reserve + Protocol/Safety Margin.
- Priority preservation: NEVER silently drops mandatory knowledge, findings, evidence links, or
  authoritative references. May drop ONLY `optional` low-relevance knowledge snippets with explicit
  disclosure (`dropped_optional_knowledge_ids`). Raises `TokenBudgetExceededError` if mandatory
  content exceeds budget so caller splits via `BatchPlanner` or fails closed.
"""

from __future__ import annotations

import math
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from pydantic import Field

from core.ai_analysis.contracts.base import StrictImmutableModel, reject_bool_as_int
from core.ai_analysis.contracts.provenance import ExternalKnowledgeSnippet
from core.ai_analysis.exceptions import TokenBudgetExceededError
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.context.contracts import (
    KnowledgeSelectionRecord,
    RelevanceTier,
    TokenBudgetConfig,
    TokenBudgetReport,
)

DEFAULT_DYNAMIC_OUTPUT_TOKEN_BASELINE: int = 16_384
DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS: int = 65_536


class DynamicOutputBudgetDecision(StrictImmutableModel):
    """Auditable per-request dynamic output token budget decision."""

    requested_output_tokens: int = Field(..., gt=256)
    baseline_output_tokens: int = Field(..., gt=256)
    estimated_structured_output_tokens: int = Field(..., ge=0)
    thinking_headroom_tokens: int = Field(..., ge=0)
    model_output_token_limit: Optional[int] = Field(default=None, gt=0)
    operational_max_output_tokens: int = Field(..., gt=256)
    escalation_step: int = Field(default=0, ge=0)
    capped_by_model_limit: bool = False
    rationale: str = Field(..., min_length=5, max_length=400)


def _round_up_token_tier(value: int, step: int = 1_024) -> int:
    if value <= 257:
        return 257
    return int(math.ceil(value / step) * step)


def compute_dynamic_output_token_budget(
    *,
    task_type: AnalysisTaskType,
    findings_count: int = 0,
    assets_count: int = 0,
    evidence_count: int = 0,
    obligations_count: int = 0,
    stage_count: int = 0,
    base_output_tokens: int = DEFAULT_DYNAMIC_OUTPUT_TOKEN_BASELINE,
    model_output_token_limit: Optional[int] = None,
    operational_max_output_tokens: int = DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS,
    supports_thinking: bool = False,
    thinking_enabled: bool = False,
    escalation_step: int = 0,
    is_synthesis: bool = False,
) -> DynamicOutputBudgetDecision:
    """
    Deterministically computes a proportional per-batch or per-synthesis `maxOutputTokens` budget
    based on analytical workload, thinking headroom, and actual model capability limits.

    - Never blindly forces the model maximum on small batches.
    - Respects `min(model_output_token_limit, operational_max_output_tokens)`.
    - Strictly increases on each `escalation_step > 0` until the hard ceiling is reached.
    """
    f_cnt = max(0, reject_bool_as_int(findings_count))
    a_cnt = max(0, reject_bool_as_int(assets_count))
    e_cnt = max(0, reject_bool_as_int(evidence_count))
    o_cnt = max(0, reject_bool_as_int(obligations_count))
    s_cnt = max(0, reject_bool_as_int(stage_count))
    step = max(0, reject_bool_as_int(escalation_step))
    op_cap = max(512, reject_bool_as_int(operational_max_output_tokens))
    model_cap = (
        max(512, reject_bool_as_int(model_output_token_limit))
        if model_output_token_limit is not None
        else None
    )
    ceiling = min(op_cap, model_cap) if model_cap is not None else op_cap
    baseline = min(ceiling, max(512, reject_bool_as_int(base_output_tokens)))

    # Conservative estimate of structured AIAnalysisPayload JSON tokens required
    extra_obligations = max(0, o_cnt - f_cnt - a_cnt)
    if is_synthesis or task_type == AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS:
        est_structured = 2_048 + f_cnt * 260 + a_cnt * 160 + s_cnt * 180 + extra_obligations * 150
    elif task_type == AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT and f_cnt == 0:
        est_structured = 1_024 + a_cnt * 420 + s_cnt * 380 + extra_obligations * 220
    else:
        est_structured = (
            1_024
            + f_cnt * 1_650
            + a_cnt * 450
            + e_cnt * 180
            + s_cnt * 320
            + extra_obligations * 260
        )

    # Thinking models share maxOutputTokens between internal thoughts and visible JSON
    if supports_thinking or thinking_enabled:
        multiplier = 0.75 if thinking_enabled else 0.65
        thinking_headroom = int(min(16_384, max(4_096, math.ceil(est_structured * multiplier))))
    else:
        thinking_headroom = 0

    demand = est_structured + thinking_headroom
    initial_target = min(ceiling, _round_up_token_tier(max(baseline, demand)))

    current = initial_target
    for _ in range(step):
        if current >= ceiling:
            break
        if current < 16_384:
            nxt = max(current * 2, current + 8_192)
        else:
            nxt = max(int(math.ceil(current * 1.5)), current + 8_192)
        current = min(ceiling, _round_up_token_tier(nxt))

    capped = (model_cap is not None and current >= model_cap and (demand > model_cap or step > 0))
    rationale = (
        f"task={task_type.value} findings={f_cnt} assets={a_cnt} ev={e_cnt} units={o_cnt} "
        f"est_json={est_structured} thinking_headroom={thinking_headroom} "
        f"baseline={baseline} step={step} -> max_output_tokens={current} (ceiling={ceiling})"
    )
    return DynamicOutputBudgetDecision(
        requested_output_tokens=current,
        baseline_output_tokens=baseline,
        estimated_structured_output_tokens=est_structured,
        thinking_headroom_tokens=thinking_headroom,
        model_output_token_limit=model_cap,
        operational_max_output_tokens=op_cap,
        escalation_step=step,
        capped_by_model_limit=capped,
        rationale=rationale,
    )


class TokenBudgetManager:
    """Conservative, deterministic, model-independent token budget evaluator."""

    def __init__(self, config: Optional[TokenBudgetConfig] = None) -> None:
        self._cfg = config if config is not None else TokenBudgetConfig()

    @property
    def config(self) -> TokenBudgetConfig:
        return self._cfg

    def estimate_text_tokens(self, text: str) -> int:
        """
        Conservative local heuristic combining character length and punctuation/JSON structural density.
        Never treated as an exact provider tokenizer count.
        """
        if not text:
            return 0
        char_est = len(text) / self._cfg.chars_per_token_conservative
        # Add modest overhead for JSON delimiters/newlines/non-ASCII UTF-8 bytes
        byte_overhead = max(0, len(text.encode("utf-8")) - len(text)) * 0.35
        struct_tokens = (text.count("{") + text.count("}") + text.count("[") + text.count("]") + text.count(":")) * 0.25
        return max(1, int(math.ceil(char_est + byte_overhead + struct_tokens)))

    def available_prompt_budget(self) -> int:
        return self._cfg.max_input_tokens - self._cfg.output_token_reserve - self._cfg.protocol_safety_margin_tokens

    def fit_knowledge_and_evaluate(
        self,
        *,
        system_instruction: str,
        output_schema_json: str,
        payload_without_knowledge_json: str,
        evidence_text_combined: str,
        knowledge_snippets: Sequence[ExternalKnowledgeSnippet],
        selection_records: Sequence[KnowledgeSelectionRecord],
        fail_if_over_budget: bool = True,
    ) -> Tuple[Tuple[ExternalKnowledgeSnippet, ...], TokenBudgetReport]:
        """
        Evaluates full-request budget. If knowledge exceeds `max_knowledge_tokens` or total exceeds
        `available_prompt_budget`, drops ONLY `RelevanceTier.OPTIONAL` snippets from lowest priority
        first with explicit audit disclosure. Never drops MANDATORY, DIRECTLY_RELEVANT, or findings.
        """
        avail = self.available_prompt_budget()
        sys_tok = self.estimate_text_tokens(system_instruction)
        schema_tok = self.estimate_text_tokens(output_schema_json)
        ev_tok = self.estimate_text_tokens(evidence_text_combined)
        full_no_kb_tok = self.estimate_text_tokens(payload_without_knowledge_json)
        facts_struct_tok = max(0, full_no_kb_tok - ev_tok)

        tier_by_id: Dict[str, RelevanceTier] = {r.knowledge_id: r.relevance_tier for r in selection_records}

        kept: List[ExternalKnowledgeSnippet] = list(knowledge_snippets)
        dropped_optional: List[str] = []
        notes: List[str] = [self._cfg.estimation_disclaimer]

        def _kb_tokens(snips: Sequence[ExternalKnowledgeSnippet]) -> int:
            return sum(self.estimate_text_tokens(s.model_dump_json()) for s in snips)

        # Iteratively drop ONLY optional knowledge snippets (from end / lowest ranked) when over KB or total cap
        while kept:
            kb_tok = _kb_tokens(kept)
            total_tok = sys_tok + schema_tok + facts_struct_tok + ev_tok + kb_tok
            if kb_tok <= self._cfg.max_knowledge_tokens and total_tok <= avail:
                break
            # Find last optional snippet to drop
            drop_idx: Optional[int] = None
            for idx in range(len(kept) - 1, -1, -1):
                if tier_by_id.get(kept[idx].knowledge_id) == RelevanceTier.OPTIONAL:
                    drop_idx = idx
                    break
            if drop_idx is None:
                break
            removed = kept.pop(drop_idx)
            dropped_optional.append(removed.knowledge_id)

        if dropped_optional:
            notes.append(
                f"Dropped {len(dropped_optional)} optional low-relevance knowledge snippet(s) to fit budget: "
                f"{', '.join(dropped_optional)}."
            )

        kb_tok_final = _kb_tokens(kept)
        total_final = sys_tok + schema_tok + facts_struct_tok + ev_tok + kb_tok_final
        within = total_final <= avail and kb_tok_final <= self._cfg.max_knowledge_tokens

        if not within:
            notes.append(
                f"Mandatory content exceeded budget (estimated={total_final} vs available={avail}, "
                f"kb={kb_tok_final} vs max_kb={self._cfg.max_knowledge_tokens}); batch splitting or rejection required."
            )

        report = TokenBudgetReport(
            max_input_tokens=self._cfg.max_input_tokens,
            output_token_reserve=self._cfg.output_token_reserve,
            protocol_safety_margin_tokens=self._cfg.protocol_safety_margin_tokens,
            available_prompt_budget=avail,
            system_instructions_tokens=sys_tok,
            output_schema_tokens=schema_tok,
            knowledge_tokens=kb_tok_final,
            evidence_tokens=ev_tok,
            payload_structure_and_facts_tokens=facts_struct_tok,
            total_estimated_input_tokens=total_final,
            within_budget=within,
            dropped_optional_knowledge_ids=tuple(dropped_optional),
            notes=tuple(notes),
        )

        if not within and fail_if_over_budget:
            raise TokenBudgetExceededError(
                f"Mandatory request content exceeded token budget "
                f"(total={total_final} vs available={avail}; kb={kb_tok_final} vs max_kb={self._cfg.max_knowledge_tokens}).",
                reason_codes=("MANDATORY_CONTENT_EXCEEDS_TOKEN_BUDGET",),
            )

        return tuple(kept), report
