/**
 * YemScan Intelligent Security Analysis Engine (ISAE) — Frontend Type Contracts
 * Aligned with backend runtime APIs (`/api/v2/isae/*`).
 */

export type ISAEExecutionStatus =
  | 'pending'
  | 'preparing'
  | 'analyzing'
  | 'running'
  | 'validating'
  | 'repairing'
  | 'completed'
  | 'failed'
  | 'rejected'
  | 'cancelled';

export type ISAEValidationStatus =
  | 'not_validated'
  | 'accepted'
  | 'accepted_with_warnings'
  | 'review_required'
  | 'rejected'
  | 'validation_error';

export type ISAECoverageStatus =
  | 'not_started'
  | 'complete'
  | 'partial_coverage'
  | 'incomplete'
  | 'zero_findings_completed_scan'
  | 'zero_findings_incomplete_scan'
  | 'zero_findings_failed_scan'
  | 'zero_findings_no_vuln_scanner';

export type ISAEClaimType =
  | 'evidence_interpretation'
  | 'finding_analysis'
  | 'potential_impact'
  | 'risk_interpretation'
  | 'asset_analysis'
  | 'security_observation'
  | 'correlation_hypothesis'
  | 'remediation_recommendation'
  | 'remediation_priority'
  | 'coverage_observation'
  | 'security_posture_assessment'
  | 'vulnerability_interpretation'
  | 'severity_context'
  | 'exposure_assessment'
  | 'attack_preconditions'
  | 'attack_path_hypothesis'
  | 'priority_justification'
  | 'technology_risk_context'
  | 'evidence_gap_disclosure'
  | 'insufficient_evidence';

export type ISAEUncertaintyLevel =
  | 'grounded_in_evidence'
  | 'low'
  | 'moderate_uncertainty'
  | 'moderate'
  | 'high_uncertainty'
  | 'high'
  | 'insufficient_evidence';

export type ISAEVerificationRequirement =
  | 'none'
  | 'analyst_review_recommended'
  | 'manual_verification_required'
  | 'observed_in_scan'
  | 'environment_confirmation_required'
  | 'not_applicable';

export type ISAERemediationPriority =
  | 'immediate'
  | 'high'
  | 'medium'
  | 'low'
  | 'informational_only';

export type ISAEReportOrigin = 'ai_assisted_validated' | 'deterministic_rule_engine';
export type ISAEReportAudience = 'executive' | 'technical';
export type ISAEReportFormat = 'html' | 'markdown' | 'json' | 'pdf';
export type ISAEReportLanguage = 'ar' | 'en';

export interface ISAERemediationCodeBlock {
  language: string;
  snippet: string;
  verification_note: string;
  executable: false;
}

export interface ISAESecurityClaim {
  claim_id: string;
  claim_type: ISAEClaimType;
  subject_refs: string[];
  statement: string;
  evidence_refs: string[];
  enrichment_refs: string[];
  knowledge_refs: string[];
  uncertainty_level: ISAEUncertaintyLevel;
  verification_requirement: ISAEVerificationRequirement;
  limitations: string[];
  remediation_priority: ISAERemediationPriority | null;
  priority_rationale: string | null;
  remediation_steps: string[];
  code_blocks: ISAERemediationCodeBlock[];
  is_confirmed_attack_path: false;
  missing_evidence_to_confirm: string[];
  claim_validation_status: ISAEValidationStatus;
  claim_publishable: boolean;
}

export interface ISAEAnalysisReceipt {
  analysis_id: string;
  scan_id: string;
  status: ISAEExecutionStatus;
  validation_status: ISAEValidationStatus;
  coverage_status: ISAECoverageStatus;
  publishable: boolean;
  celery_task_id: string | null;
  input_fingerprint: string;
  effective_config_hash: string;
  production_mode_blocked: boolean;
}

export interface ISAEAnalysisListItem {
  analysis_id: string;
  scan_id: string;
  provider_name: string;
  model_name: string;
  status: ISAEExecutionStatus;
  validation_status: ISAEValidationStatus;
  coverage_status: ISAECoverageStatus;
  publishable: boolean;
  error_message?: string | null;
  blocking_reason_codes?: string[];
  created_at: string;
  completed_at: string | null;
}

export interface ISAEAnalysisListResponse {
  scan_id: string;
  count: number;
  analyses: ISAEAnalysisListItem[];
  production_mode_blocked: boolean;
}

export interface ISAEAnalysisStatusDetail {
  analysis_id: string;
  scan_id: string;
  owner_id?: number;
  provider_name?: string;
  model_name?: string;
  status: ISAEExecutionStatus;
  validation_status: ISAEValidationStatus;
  coverage_status: ISAECoverageStatus;
  publishable: boolean;
  repair_attempts_used?: number;
  cancel_requested?: boolean;
  celery_task_id?: string | null;
  input_fingerprint?: string;
  effective_config_hash?: string;
  content_hash?: string | null;
  versions_manifest?: Record<string, string> | null;
  created_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  cancelled_at?: string | null;
  error_message?: string | null;
  blocking_reason_codes?: string[];
  missing_mandatory_knowledge_ids?: string[];
  production_mode_blocked?: boolean;
}

export interface ISAECancelResponse {
  analysis_id: string;
  scan_id: string;
  cancellation_outcome: string;
  status: ISAEExecutionStatus;
  publishable: boolean;
}

export interface ISAEGateResultSummary {
  gate_id: string;
  name: string;
  status: 'passed' | 'passed_with_warnings' | 'failed' | 'skipped';
  severity: 'blocking' | 'warning';
  detail: string;
}

export interface ISAESanitizedEvidenceExcerpt {
  evidence_id: string;
  finding_ref: string;
  source_tool: string;
  kind: string;
  excerpt: string;
  redaction_applied: boolean;
  truncated: boolean;
  sha256_prefix: string;
}

export interface ISAEAnalysisFindingSummary {
  finding_alias: string;
  asset_alias: string;
  finding_category: string;
  title: string;
  severity: string;
  scanner_severity: string;
  severity_source: string;
  verification_status: string;
  affected_url: string;
  source_tool: string;
  cve_ids: string[];
  cwe_ids: string[];
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_source: string | null;
  epss_score: number | null;
  is_cisa_kev: boolean;
  owasp_categories: string[];
}

export interface ISAEAnalysisAssetSummary {
  asset_alias: string;
  asset_type: string;
  url: string;
  is_api: boolean;
  open_ports: number[];
  technologies: string[];
  status_code: number | null;
}

export interface ISAEAnalysisResultResponse {
  analysis_id: string;
  scan_id: string;
  provider_name: string;
  model_name: string;
  status: ISAEExecutionStatus;
  validation_status: ISAEValidationStatus;
  coverage_status: ISAECoverageStatus;
  publishable: boolean;
  operational_production_publishable: boolean;
  content_hash: string | null;
  claims: ISAESecurityClaim[];
  uncertainties_summary: string[];
  missing_information: string[];
  analysis_limitations: string[];
  missing_mandatory_knowledge_ids?: string[];
  gate_results?: ISAEGateResultSummary[];
  coverage_metrics?: {
    total_findings_in_scan: number;
    analyzed_findings_count: number;
    total_assets_in_scan: number;
    findings_with_verified_cvss: number;
    findings_without_cvss: number;
    sanitized_evidence_items: number;
  };
  evidence_excerpts?: ISAESanitizedEvidenceExcerpt[];
  findings_summary?: ISAEAnalysisFindingSummary[];
  assets_summary?: ISAEAnalysisAssetSummary[];
}

export interface CreateISAEReportPayload {
  audience: ISAEReportAudience;
  language: ISAEReportLanguage;
  report_format: ISAEReportFormat;
}

export interface ISAEReportMetadata {
  report_id: string;
  owner_id?: number;
  scan_id: string;
  analysis_id: string | null;
  report_origin: ISAEReportOrigin;
  report_type: string;
  report_format: ISAEReportFormat | null;
  audience: ISAEReportAudience | null;
  language: ISAEReportLanguage | null;
  filename: string | null;
  media_type: string | null;
  size_bytes: number | null;
  status: string;
  content_hash: string | null;
  reference_snapshot_digest?: string | null;
  input_fingerprint?: string | null;
  analysis_content_hash?: string | null;
  template_version?: string | null;
  reporting_engine_version?: string | null;
  versions_manifest?: Record<string, string> | null;
  provider_provenance?: Record<string, unknown> | null;
  operational_production_eligible: boolean;
  production_protected?: boolean;
  created_at: string | null;
  completed_at: string | null;
}

export interface ISAEReportListResponse {
  scan_id: string;
  count: number;
  production_mode_blocked: boolean;
  reports: ISAEReportMetadata[];
}
