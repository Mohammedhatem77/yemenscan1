"""
Versioned, Model-Agnostic Prompt Engineering Foundation for YemScan ISAE (Phase 7 — Sections 12 & 13).

Design invariants:
- Strictly local, immutable, integrity-hashed prompt templates loaded from `core/ai_analysis/prompts/`.
- Path-confined loader blocking path traversal, symlinks, duplicate JSON keys, and tampered content hashes.
- Model-agnostic instructions aligned with Information Trust Model & Atomic Claim Architecture.
- Output contract JSON schema generated strictly from Phase 3 `AIAnalysisPayload` (model-allowed fields ONLY;
  zero system-exclusive fields such as ExecutionMetadata, ValidationReport, CoverageDetails, publishable,
  content_hash, or ComputedStatistics).
- Honest limitation notice: system instructions are behavioral directives and NOT a guarantee against
  model hallucination or prompt injection (enforced further in Phase 10 Validation Gateway).
- Zero Gemini SDK, zero network, zero database, zero user-mutable prompt paths.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, List, Literal, Mapping, Optional, Tuple

from pydantic import Field, ValidationError, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    CONTRACT_VERSION,
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    require_non_blank_str,
    strict_json_loads,
)
from core.ai_analysis.contracts.claims import AIAnalysisPayload
from core.ai_analysis.exceptions import PromptRegistryError
from core.ai_analysis.serialization import CANONICAL_SERIALIZATION_VERSION, sha256_canonical

PROMPT_BUNDLE_VERSION: str = "prompt-1.0.0"
PROMPT_SCHEMA_VERSION: str = "1.0.0"
PROMPT_ID_PATTERN = r"^PROMPT-(?:SYS|TASK)-[A-Z0-9_-]{2,48}$"
DEFAULT_MAX_PROMPT_FILE_BYTES: int = 131_072  # 128 KiB


class AnalysisTaskType(str, Enum):
    """The 10 structured security analysis task types supported by ISAE (Phase 7 — Section 12)."""

    FINDING_ANALYSIS = "finding_analysis"
    ASSET_EXPOSURE_ANALYSIS = "asset_exposure_analysis"
    EVIDENCE_INTERPRETATION = "evidence_interpretation"
    VULNERABILITY_PRECONDITIONS = "vulnerability_preconditions"
    POTENTIAL_IMPACT_ANALYSIS = "potential_impact_analysis"
    REMEDIATION_GUIDANCE = "remediation_guidance"
    RISK_AND_PRIORITY_INTERPRETATION = "risk_and_priority_interpretation"
    CROSS_FINDING_CORRELATION = "cross_finding_correlation"
    SCAN_COVERAGE_ASSESSMENT = "scan_coverage_assessment"
    FINAL_ANALYSIS_SYNTHESIS = "final_analysis_synthesis"


SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS: frozenset[str] = frozenset(
    {
        "execution_status",
        "execution_metadata",
        "validation_decision",
        "validation_report",
        "coverage_status",
        "coverage_details",
        "publishable",
        "content_hash",
        "input_fingerprint",
        "computed_statistics",
        "provider_provenance",
        "privacy_gate_attestation_token",
    }
)


class PromptTemplate(StrictImmutableModel):
    """Immutable, integrity-hashed prompt template (system instruction or task instruction)."""

    prompt_id: str = Field(..., pattern=PROMPT_ID_PATTERN)
    prompt_kind: Literal["system_instruction", "task_instruction"]
    prompt_version: str = Field(..., min_length=3, max_length=64)
    task_type: Optional[AnalysisTaskType] = None
    title: str = Field(..., min_length=3, max_length=200)
    instruction_text: str = Field(..., min_length=40, max_length=12000)
    required_context_sections: Tuple[str, ...] = Field(..., min_length=1)
    required_knowledge_ids: Tuple[str, ...] = ()
    output_contract_name: Literal["AIAnalysisPayload"] = "AIAnalysisPayload"
    output_contract_version: str = Field(default=CONTRACT_VERSION, min_length=3, max_length=32)
    directive_limitation_notice: str = Field(
        default=(
            "Prompt directives guide model behavior only and do not guarantee prevention of "
            "hallucination or prompt injection; Phase 10 Validation Gateway enforces deterministic checks."
        ),
        min_length=20,
        max_length=500,
    )
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)

    @field_validator("prompt_version", "title", "instruction_text", "output_contract_version")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "prompt template field")

    @model_validator(mode="after")
    def _check_kind_vs_task(self) -> "PromptTemplate":
        if self.prompt_kind == "system_instruction" and self.task_type is not None:
            raise ValueError("system_instruction prompts must have task_type=None.")
        if self.prompt_kind == "task_instruction" and self.task_type is None:
            raise ValueError("task_instruction prompts must specify a concrete AnalysisTaskType.")
        return self


class PromptManifestEntry(StrictImmutableModel):
    """Per-prompt entry inside `prompts/manifest.json`."""

    prompt_id: str = Field(..., pattern=PROMPT_ID_PATTERN)
    prompt_kind: Literal["system_instruction", "task_instruction"]
    prompt_version: str = Field(..., min_length=3, max_length=64)
    task_type: Optional[AnalysisTaskType] = None
    file_path: str = Field(..., min_length=5, max_length=256)
    required_context_sections: Tuple[str, ...] = Field(..., min_length=1)
    required_knowledge_ids: Tuple[str, ...] = ()
    output_contract_version: str = Field(..., min_length=3, max_length=32)
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)

    @field_validator("file_path")
    @classmethod
    def _safe_rel_path(cls, v: str) -> str:
        cleaned = require_non_blank_str(v, "file_path")
        if "\\" in cleaned or cleaned.startswith("/") or ".." in cleaned.split("/") or not cleaned.endswith(".json"):
            raise ValueError(f"Prompt manifest file_path must be a relative .json path: {v!r}")
        return cleaned


class PromptManifest(StrictImmutableModel):
    """Local versioned manifest governing all trusted ISAE prompt templates."""

    bundle_id: Literal["yemenscan-isae-prompts"] = "yemenscan-isae-prompts"
    prompt_bundle_version: str = Field(..., min_length=3, max_length=64)
    schema_version: Literal["1.0.0"] = PROMPT_SCHEMA_VERSION  # type: ignore[assignment]
    output_contract_version: str = Field(default=CONTRACT_VERSION, min_length=3, max_length=32)
    created_at: datetime
    schema_compatibility_notice: str = Field(
        default=(
            "Output JSON Schema is derived locally from Phase 3 AIAnalysisPayload; actual provider "
            "JSON Schema dialect compatibility (e.g., Gemini structured outputs) will be verified in Phase 8."
        ),
        min_length=20,
        max_length=500,
    )
    entries: Tuple[PromptManifestEntry, ...] = Field(..., min_length=1)
    bundle_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)

    @model_validator(mode="after")
    def _validate_manifest(self) -> "PromptManifest":
        if self.created_at.tzinfo is None or self.created_at.utcoffset() is None:
            raise ValueError("PromptManifest.created_at must be timezone-aware UTC.")
        seen_ids: set[str] = set()
        seen_tasks: set[AnalysisTaskType] = set()
        sys_count = 0
        for e in self.entries:
            if e.prompt_id in seen_ids:
                raise ValueError(f"Duplicate prompt_id {e.prompt_id!r} in PromptManifest.")
            seen_ids.add(e.prompt_id)
            if e.prompt_kind == "system_instruction":
                sys_count += 1
            elif e.task_type is not None:
                if e.task_type in seen_tasks:
                    raise ValueError(f"Duplicate task_type {e.task_type.value!r} in PromptManifest.")
                seen_tasks.add(e.task_type)
        if sys_count != 1:
            raise ValueError(f"PromptManifest must declare exactly 1 core system_instruction (got {sys_count}).")
        return self


def compute_prompt_integrity_hash(prompt_or_dict: PromptTemplate | Mapping[str, Any]) -> str:
    """Computes non-circular canonical SHA-256 content hash for a `PromptTemplate`."""
    payload = (
        prompt_or_dict.model_dump(mode="json")
        if isinstance(prompt_or_dict, PromptTemplate)
        else dict(prompt_or_dict)
    )
    payload.pop("integrity_hash", None)
    return sha256_canonical(
        {
            "prompt_schema_version": PROMPT_SCHEMA_VERSION,
            "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
            "prompt": payload,
        }
    )


def compute_prompt_bundle_fingerprint(
    *,
    prompt_bundle_version: str,
    schema_version: str,
    output_contract_version: str,
    entries: Tuple[PromptManifestEntry, ...] | List[Dict[str, Any]],
) -> str:
    """Computes deterministic SHA-256 fingerprint across all sorted prompt manifest entries."""
    norm = []
    for e in entries:
        d = e.model_dump(mode="json") if isinstance(e, PromptManifestEntry) else dict(e)
        norm.append(
            {
                "prompt_id": d["prompt_id"],
                "prompt_kind": d["prompt_kind"],
                "prompt_version": d["prompt_version"],
                "task_type": d.get("task_type"),
                "file_path": d["file_path"],
                "output_contract_version": d["output_contract_version"],
                "integrity_hash": d["integrity_hash"],
            }
        )
    norm.sort(key=lambda x: x["prompt_id"])
    return sha256_canonical(
        {
            "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
            "prompt_bundle_version": prompt_bundle_version,
            "schema_version": schema_version,
            "output_contract_version": output_contract_version,
            "entries": norm,
        }
    )


def build_model_output_schema_dict() -> Dict[str, Any]:
    """
    Generates the local JSON Schema strictly from Phase 3's model-only `AIAnalysisPayload` contract.
    Verifies that NO system-exclusive fields (`publishable`, `validation_report`, `execution_metadata`,
    `coverage_details`, `content_hash`, `computed_statistics`) appear in top-level schema properties.
    """
    schema = AIAnalysisPayload.model_json_schema()
    props = set(schema.get("properties", {}).keys())
    forbidden_overlap = props & SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS
    if forbidden_overlap:
        raise PromptRegistryError(
            f"Model output schema illegally includes system-exclusive fields: {sorted(forbidden_overlap)}.",
            reason_codes=("FORBIDDEN_SYSTEM_FIELDS_IN_MODEL_SCHEMA",),
        )
    return schema


def build_model_output_schema_json() -> str:
    """Returns deterministic canonical JSON string of the model-only `AIAnalysisPayload` schema."""
    return json.dumps(build_model_output_schema_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def get_default_prompts_root() -> Path:
    """Returns the local path of YemScan's bundled trusted ISAE prompts."""
    return Path(__file__).resolve().parent


def _resolve_confined_prompt_path(root: Path, rel_path: str) -> Path:
    if not root.exists() or not root.is_dir():
        raise PromptRegistryError(f"Prompts root directory does not exist: {root.name!r}")
    root_resolved = root.resolve(strict=True)
    if "\\" in rel_path or rel_path.startswith("/") or ".." in rel_path.split("/"):
        raise PromptRegistryError(
            f"Unsafe prompt path rejected: {rel_path!r}",
            reason_codes=("PROMPT_PATH_TRAVERSAL_BLOCKED",),
        )
    candidate = root_resolved / rel_path
    if os.path.islink(candidate):
        raise PromptRegistryError(
            f"Symlink prompt file rejected: {rel_path!r}",
            reason_codes=("PROMPT_SYMLINK_BLOCKED",),
        )
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise PromptRegistryError(f"Prompt file not found: {rel_path!r}") from exc
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise PromptRegistryError(
            f"Prompt file escapes root directory: {rel_path!r}",
            reason_codes=("PROMPT_PATH_TRAVERSAL_BLOCKED",),
        ) from exc
    if resolved.suffix.lower() != ".json":
        raise PromptRegistryError(f"Prompt file must be .json: {rel_path!r}")
    return resolved


def _read_strict_prompt_json(path: Path, *, max_bytes: int, label: str) -> Any:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise PromptRegistryError(f"Unable to stat prompt file {label!r}.") from exc
    if size <= 0 or size > max_bytes:
        raise PromptRegistryError(f"Prompt file {label!r} size ({size} bytes) outside allowed limit (1..{max_bytes}).")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PromptRegistryError(f"Failed reading UTF-8 prompt file {label!r}.") from exc
    try:
        return strict_json_loads(raw_text)
    except Exception as exc:
        raise PromptRegistryError(
            f"Prompt file {label!r} failed strict JSON parsing (invalid JSON or duplicate keys).",
            reason_codes=("PROMPT_INVALID_JSON",),
        ) from exc


class PromptRegistry:
    """
    Read-only, integrity-verified registry for trusted ISAE System Instructions, Task Instructions,
    and Model Output Contract Schema (`AIAnalysisPayload`).
    """

    def __init__(
        self,
        *,
        manifest: PromptManifest,
        system_prompt: PromptTemplate,
        task_prompts: Mapping[AnalysisTaskType, PromptTemplate],
    ) -> None:
        self._manifest = manifest
        self._system_prompt = system_prompt
        self._task_prompts: Mapping[AnalysisTaskType, PromptTemplate] = MappingProxyType(dict(task_prompts))
        self._output_schema_json: str = build_model_output_schema_json()
        self._output_schema_sha256: str = sha256_canonical(build_model_output_schema_dict())

    @classmethod
    def from_directory(
        cls,
        prompts_root: Path | str,
        *,
        expected_bundle_version: Optional[str] = None,
        max_file_bytes: int = DEFAULT_MAX_PROMPT_FILE_BYTES,
    ) -> "PromptRegistry":
        root = Path(prompts_root)
        manifest_path = _resolve_confined_prompt_path(root, "manifest.json")
        manifest_raw = _read_strict_prompt_json(manifest_path, max_bytes=max_file_bytes, label="manifest.json")
        if not isinstance(manifest_raw, Mapping):
            raise PromptRegistryError("Prompt manifest.json root must be a JSON object.")
        try:
            manifest = PromptManifest.model_validate(manifest_raw)
        except ValidationError as exc:
            raise PromptRegistryError(
                f"Prompt manifest validation failed ({len(exc.errors())} errors).",
                reason_codes=("PROMPT_MANIFEST_INVALID",),
            ) from exc

        if expected_bundle_version is not None and manifest.prompt_bundle_version != expected_bundle_version:
            raise PromptRegistryError(
                f"Prompt bundle version mismatch: loaded {manifest.prompt_bundle_version!r}, expected {expected_bundle_version!r}.",
                reason_codes=("PROMPT_VERSION_MISMATCH",),
            )

        expected_fp = compute_prompt_bundle_fingerprint(
            prompt_bundle_version=manifest.prompt_bundle_version,
            schema_version=manifest.schema_version,
            output_contract_version=manifest.output_contract_version,
            entries=manifest.entries,
        )
        if manifest.bundle_fingerprint != expected_fp:
            raise PromptRegistryError(
                "Prompt manifest bundle_fingerprint mismatch (tampered or drifted manifest).",
                reason_codes=("PROMPT_BUNDLE_FINGERPRINT_MISMATCH",),
            )

        allowed_files = {e.file_path for e in manifest.entries} | {"manifest.json"}
        root_resolved = root.resolve(strict=True)
        for cand in root_resolved.rglob("*.json"):
            if os.path.islink(cand):
                raise PromptRegistryError(f"Symlink JSON rejected inside prompts root: {cand.name!r}")
            rel = cand.relative_to(root_resolved).as_posix()
            if rel not in allowed_files:
                raise PromptRegistryError(
                    f"Undeclared prompt JSON file rejected: {rel!r}",
                    reason_codes=("UNDECLARED_PROMPT_FILE",),
                )

        sys_prompt: Optional[PromptTemplate] = None
        task_prompts: Dict[AnalysisTaskType, PromptTemplate] = {}

        for entry in manifest.entries:
            fpath = _resolve_confined_prompt_path(root, entry.file_path)
            raw_obj = _read_strict_prompt_json(fpath, max_bytes=max_file_bytes, label=entry.file_path)
            if not isinstance(raw_obj, Mapping):
                raise PromptRegistryError(f"Prompt file {entry.file_path!r} must be a JSON object.")
            try:
                tpl = PromptTemplate.model_validate(raw_obj)
            except ValidationError as exc:
                raise PromptRegistryError(
                    f"Prompt template {entry.prompt_id!r} failed contract validation.",
                    reason_codes=("PROMPT_TEMPLATE_INVALID",),
                ) from exc

            computed_hash = compute_prompt_integrity_hash(tpl)
            if tpl.integrity_hash != computed_hash or tpl.integrity_hash != entry.integrity_hash:
                raise PromptRegistryError(
                    f"Prompt {entry.prompt_id!r} integrity_hash mismatch.",
                    reason_codes=("PROMPT_HASH_MISMATCH",),
                )
            if (
                tpl.prompt_id != entry.prompt_id
                or tpl.prompt_kind != entry.prompt_kind
                or tpl.prompt_version != entry.prompt_version
                or tpl.task_type != entry.task_type
            ):
                raise PromptRegistryError(
                    f"Prompt {entry.prompt_id!r} metadata diverges from manifest.json.",
                    reason_codes=("PROMPT_MANIFEST_PARITY_MISMATCH",),
                )

            if tpl.prompt_kind == "system_instruction":
                sys_prompt = tpl
            else:
                assert tpl.task_type is not None
                task_prompts[tpl.task_type] = tpl

        if sys_prompt is None:
            raise PromptRegistryError("Core system_instruction prompt missing from bundle.")

        return cls(manifest=manifest, system_prompt=sys_prompt, task_prompts=task_prompts)

    @classmethod
    def load_default(cls) -> "PromptRegistry":
        """Loads and verifies the bundled YemScan ISAE prompt suite."""
        return cls.from_directory(get_default_prompts_root(), expected_bundle_version=PROMPT_BUNDLE_VERSION)

    @property
    def manifest(self) -> PromptManifest:
        return self._manifest

    @property
    def prompt_bundle_version(self) -> str:
        return self._manifest.prompt_bundle_version

    @property
    def bundle_fingerprint(self) -> str:
        return self._manifest.bundle_fingerprint

    @property
    def output_schema_json(self) -> str:
        return self._output_schema_json

    @property
    def output_schema_sha256(self) -> str:
        return self._output_schema_sha256

    def get_system_prompt(self) -> PromptTemplate:
        return self._system_prompt

    def get_task_prompt(self, task_type: AnalysisTaskType) -> PromptTemplate:
        if task_type not in self._task_prompts:
            raise PromptRegistryError(
                f"No registered prompt template for task_type={task_type.value!r}.",
                reason_codes=("UNKNOWN_TASK_PROMPT",),
            )
        return self._task_prompts[task_type]

    def list_task_types(self) -> Tuple[AnalysisTaskType, ...]:
        return tuple(sorted(self._task_prompts.keys(), key=lambda t: t.value))

    def compose_trusted_system_instruction(
        self,
        task_type: AnalysisTaskType,
        *,
        trusted_repair_directive: Optional[str] = None,
    ) -> str:
        """
        Deterministically composes the immutable trusted System Instruction combining
        core ISAE guardrails + task-specific instructions (plus an optional control-plane
        `[TARGETED_CLAIM_REPAIR_DIRECTIVE]` block for bounded repair requests).
        NEVER interpolates untrusted scan data.
        """
        task_tpl = self.get_task_prompt(task_type)
        base_instruction = (
            f"[TRUSTED_SYSTEM_INSTRUCTION id={self._system_prompt.prompt_id} version={self._system_prompt.prompt_version}]\n"
            f"{self._system_prompt.instruction_text}\n\n"
            f"[TRUSTED_TASK_DIRECTIVE id={task_tpl.prompt_id} task={task_type.value} version={task_tpl.prompt_version}]\n"
            f"{task_tpl.instruction_text}\n\n"
            f"[OUTPUT_CONTRACT contract=AIAnalysisPayload version={task_tpl.output_contract_version}]\n"
            "Return ONLY valid JSON conforming strictly to AIAnalysisPayload. "
            "Do NOT emit execution_status, validation_decision, coverage_status, publishable, content_hash, "
            "or system-computed statistics. Follow these mandatory rules on EVERY claim object:\n"
            "1. TRUNCATED EVIDENCE RULE (APPLIES TO EVERY CLAIM TYPE — finding_analysis, asset_analysis, remediation_recommendation, remediation_priority, coverage_observation, security_posture_assessment): if ANY EV_xxxx in a claim's evidence_refs has excerpt_truncated=true in the payload, you MUST include the exact string \"Supporting evidence excerpt is truncated.\" inside THAT claim's limitations array AND set uncertainty_level=\"moderate_uncertainty\" with verification_requirement=\"analyst_review_recommended\" (NEVER \"grounded_in_evidence\" or \"none\").\n"
            "2. finding_analysis: subject_refs MUST contain EXACTLY 1 finding_alias (matching F_xxxx from the batch); ALWAYS populate evidence_refs with that finding's evidence_aliases (EV_xxxx) and enrichment_refs with its enrichment_ref_aliases (EREF_xxxx). For vulnerability findings in a finding_analysis batch, emit atomic finding_analysis, potential_impact, risk_interpretation (covering preconditions and applicability boundaries), remediation_recommendation, and remediation_priority claims (use uncertainty_level=\"insufficient_evidence\" honestly when evidence is absent or insufficient—never fabricate; keep potential_impact and risk_interpretation strictly grounded in the observed mechanism/header/configuration without introducing unverified vulnerability classes such as XSS, SQLi, SSRF, RCE, or CSRF that do not appear in the finding/evidence). Also emit asset_analysis for assets in this batch. Do NOT emit coverage_observation or security_posture_assessment inside a finding_analysis batch.\n"
            "3. asset_analysis: emit one asset_analysis claim per asset_alias in this batch; subject_refs MUST contain EXACTLY 1 asset_alias (matching A_xxxx from the batch); populate evidence_refs with any linked EV_xxxx in this batch. If no EV_xxxx exists for that asset in this batch, ground the claim in the authoritative asset metadata (open_ports, status_code, webserver, technologies, scope_status), keep evidence_refs=[], set uncertainty_level=\"moderate_uncertainty\" (or \"insufficient_evidence\" only when facts are genuinely missing), verification_requirement=\"analyst_review_recommended\", and non-empty limitations; do NOT confuse an empty batch evidence array with absence of evidence across the full scan.\n"
            "4. coverage_observation: subject_refs MUST be [\"scan_scope\"] and knowledge_refs >= 1 (from PKB-* knowledge_snippets); ground coverage claims directly in deterministic computed_statistics, tool_executions, scan_status, assets, and data_limitations (individual HTTP evidence_refs are NOT required when the scan_coverage_assessment batch has an empty evidence array—do NOT confuse empty batch evidence with absence of evidence in the full scan). Use uncertainty_level=\"moderate_uncertainty\" (or \"grounded_in_evidence\" when citing only deterministic scan/tool/statistics metadata), verification_requirement=\"analyst_review_recommended\", and non-empty limitations. In a scan_coverage_assessment batch, emit ONLY coverage_observation and asset_analysis (do NOT emit security_posture_assessment). Read total counts from computed_statistics.total_observations and describe scan boundaries neutrally without using \"safe\", \"secure\", or \"free of vulnerabilities\".\n"
            "5. remediation_recommendation: include relevant EV_xxxx in evidence_refs AND (knowledge_refs >= 1 or enrichment_refs >= 1); put actions in remediation_steps and keep code_blocks=[].\n"
            "6. remediation_priority: include EV_xxxx in evidence_refs or EREF_xxxx in enrichment_refs, non-null remediation_priority (MUST be one of \"immediate\", \"high\", \"medium\", \"low\", \"informational_only\" — NEVER null or omitted), and non-empty priority_rationale (never P1-P5 or risk_priority).\n"
            "7. security_posture_assessment (ONLY when task=final_analysis_synthesis): subject_refs MUST be [\"scan_scope\"], keep evidence_refs=[], set uncertainty_level=\"moderate_uncertainty\", verification_requirement=\"analyst_review_recommended\", and state exact scanner-reported observation counts from computed_statistics with non-empty limitations. In a final_analysis_synthesis task, emit ONLY security_posture_assessment (do NOT emit finding_analysis or asset_analysis).\n"
            "8. Always set is_confirmed_attack_path=false; NEVER write \"confirmed\", \"confirmed vulnerability\", \"confirmed exploitation\", or \"exploitable\" (always refer to \"scanner-reported observations\"); NEVER introduce vulnerability classes (e.g. XSS, cross-site scripting, SQLi, SSRF, RCE, CSRF) not explicitly present in the finding/evidence; subject_refs ONLY F_xxxx, A_xxxx, or \"scan_scope\"; evidence_refs ONLY EV_xxxx from this batch; enrichment_refs ONLY EREF_xxxx; knowledge_refs ONLY knowledge_id from knowledge_snippets; keep each disclosure string 3–400 chars."
        )
        if trusted_repair_directive is not None:
            cleaned_dir = trusted_repair_directive.strip()
            if not cleaned_dir.startswith("[TARGETED_CLAIM_REPAIR_DIRECTIVE]") or len(cleaned_dir) > 4000:
                raise PromptRegistryError(
                    "Invalid trusted_repair_directive format.",
                    reason_codes=("INVALID_TRUSTED_REPAIR_DIRECTIVE",),
                )
            return f"{base_instruction}\n\n{cleaned_dir}"
        return base_instruction
