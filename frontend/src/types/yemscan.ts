export type UserRole = 'user' | 'admin';

export type AuthScreen = 'login' | 'register';

export type PageId =
  | 'dashboard'
  | 'newScan'
  | 'myScans'
  | 'scanDetails'
  | 'assets'
  | 'findings'
  | 'aiAnalysis'
  | 'reports'
  | 'accountSettings'
  | 'adminOverview'
  | 'adminUsers'
  | 'adminSettings'
  | 'adminLogs'
  | 'adminRepo';

export type ScanMode = 'sequential' | 'independent';

export type ToolId = 'origin' | 'subfinder' | 'naabu' | 'httpx' | 'kiterunner' | 'nuclei' | 'wapiti';

export type ScanJobStatus =
  | 'Created'
  | 'Scheduled'
  | 'Running'
  | 'Cancellation Requested'
  | 'Cancelled'
  | 'Scheduling Failed'
  | 'Completed'
  | 'Partially Completed'
  | 'Blocked — No Targets'
  | 'Failed';

export type ScanStageStatus =
  | 'Pending'
  | 'Running'
  | 'Completed'
  | 'Partial'
  | 'Not Applicable'
  | 'Timed Out'
  | 'Failed'
  | 'Blocked'
  | 'Skipped'
  | 'Cancelled';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';

export type ScopeStatus = 'in_scope_full' | 'third_party_passive' | 'external_redirect';

export type AssetType = 'domain' | 'host_port' | 'web_service' | 'api_endpoint';

export interface AuthUser {
  id: string;
  fullName: string;
  username: string;
  email?: string;
  role: UserRole;
  status: 'Active' | 'Disabled';
  createdAt: string;
  updatedAt?: string;
}

export interface StageAssetBreakdownItem {
  origin: string;
  status: string;
  detail: string;
  keptCount?: number;
  rejectedCount?: number;
  findingsCount?: number;
}

export interface StageCoverageMetrics {
  plannedRequests?: number;
  executedRequests?: number;
  skippedRequests?: number;
  failedRequests?: number;
  coveragePct?: number | null;
  targetsTotal?: number;
  targetsResponded?: number;
  confirmed?: number;
  uncertain?: number;
  rejected?: number;
  uniquePorts?: number;
  uniqueHosts?: number;
  findingsCount?: number;
  anomaliesCount?: number;
}

export interface StageDiagnostics {
  stageKey?: string;
  attemptCount?: number;
  startedAt?: string;
  finishedAt?: string;
  durationSec?: number;
  reasons?: string[];
  coverage?: StageCoverageMetrics;
  assetBreakdown?: StageAssetBreakdownItem[];
  evidenceItems?: string[];
  artifactsCount?: number;
}

export interface ScanStageItem {
  id: string;
  name: string;
  tool: string;
  stageKey?: string;
  status: ScanStageStatus;
  startedAt?: string;
  finishedAt?: string;
  durationSec?: number;
  attemptCount: number;
  outputSummary: string;
  outputCount: number;
  reason?: string;
  diagnostics?: StageDiagnostics;
}

export interface ScanJobItem {
  scanId: string;
  target: string;
  mode: ScanMode;
  tool?: ToolId;
  status: ScanJobStatus;
  progressPercentage?: number;
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  assetsCount: number;
  findingsCount: number;
  isPartial?: boolean;
  nucleiVersion?: string;
  reason?: string;
  logs?: string[];
  standaloneResults?: Record<string, unknown>;
  stages: ScanStageItem[];
}

export interface ToolReadinessItem {
  id: ToolId;
  name: string;
  type: string;
  dockerImage?: string;
  imagePresent: boolean;
  ready: boolean;
}

export interface ToolsStatusSummary {
  apiHealthy: boolean;
  dbHealthy: boolean;
  dockerAvailable: boolean;
  readyCount: number;
  totalCount: number;
  tools: Record<ToolId, ToolReadinessItem>;
}

export interface AssetItem {
  id: string;
  scanId: string;
  target: string;
  type: AssetType;
  value: string;
  scopeStatus: ScopeStatus;
  scopeReason: string;
  discoveredStage: string;
  discoveredAt: string;
  parentSource?: string;
  hostIp?: string;
  port?: number;
  protocol?: string;
  service?: string;
  statusCode?: number;
  title?: string;
  technologies?: string[];
  method?: string;
  contentLength?: number;
  provider?: string;
  hostingType?: string;
  cname?: string[];
  redirectUrl?: string;
  dastAllowed?: boolean;
  apiClassification?: 'Confirmed' | 'Uncertain';
  apiReason?: string;
}

export interface FindingItem {
  id: string;
  scanId: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  asset: string;
  sources: string[];
  detectionStatus: 'Verified' | 'Unverified' | 'Observed';
  cveId?: string;
  cveIds?: string[];
  cweId?: string;
  cweIds?: string[];
  cweStatus?: string;
  cweMappingSource?: string;
  cweReviewNotes?: string[];
  owaspCategory?: string;
  owasp2025Categories?: string[];
  owasp2021Categories?: string[];
  owaspApi2023Categories?: string[];
  owaspMappingSource?: string;
  cvssScore?: number;
  cvssVector?: string;
  cvssVersion?: string;
  cvssSource?: string;
  cvssSeverity?: string;
  cvssStatus?: string;
  cvssIsStale?: boolean;
  hasSourceDivergence?: boolean;
  hasInternalConflict?: boolean;
  internalConflictDetails?: string[];
  scannerSeverity?: string;
  effectiveSeverity?: string;
  severitySource?: string;
  isCisaKev?: boolean;
  kevDateAdded?: string;
  kevDueDate?: string;
  kevRansomwareUse?: string;
  kevStatus?: string;
  epssScore?: number;
  epssPercentile?: number;
  epssDate?: string;
  epssStatus?: string;
  enrichmentStatus?: string;
  findingCategory?: string;
  templateId?: string;
  matcherName?: string;
  extractedResults?: string[];
  curlCommand?: string;
  parameter?: string;
  httpMethod?: string;
  wapitiLevel?: number;
  wapitiModule?: string;
  wapitiWstg?: string[];
  stage?: string;
  evidenceRef?: string;
  remediation?: string;
  remediationSource?: 'Reference' | 'AI';
  detectedAt: string;
}

export interface ArtifactItem {
  id: string;
  scanId: string;
  stageKey?: string;
  artifactType:
    | 'Raw Output'
    | 'Selection Manifest'
    | 'Execution Metadata'
    | 'Execution Log'
    | 'Supporting Evidence';
  toolStage: string;
  fileFormat: 'JSON' | 'JSONL' | 'TXT' | 'LOG';
  fileName?: string;
  description?: string;
  size: string;
  createdAt: string;
  attempt: number;
  contentHash: string;
  protectionStatus: 'Server-Side (Encryption Pending)' | 'Redacted Copy' | 'Unavailable';
  previewText?: string;
  isSequentialBackend?: boolean;
  truncatedPreview?: boolean;
}

export interface CoverageDisclosure {
  total_raw_findings: number;
  total_unique_findings: number;
  displayed_findings_count: number;
  omitted_findings_count: number;
  max_detailed_findings: number;
  is_partial_summary: boolean;
  summary_scope: string;
  disclosure_note: string;
}

export interface ReferenceFidelityAudit {
  status: string;
  checked_findings?: number;
  unrecognized_cves?: string[];
  unrecognized_cwes?: string[];
  unmatched_cvss_scores?: string[];
  disallowed_priority_labels?: string[];
}

export interface AiAnalysisItem {
  id: string;
  scanId: string;
  target: string;
  reportType?: 'executive' | 'technical';
  modelName: string;
  recordedModelName?: string | null;
  reportOrigin?: string | null;
  provenanceStatus?: string | null;
  aiBacked?: boolean | null;
  provenanceVerified?: boolean;
  provenanceNote?: string | null;
  storageSource?: string | null;
  legacyExternalAiBlocked?: boolean;
  deterministicSummaryAvailable?: boolean;
  coverageDisclosure?: CoverageDisclosure | null;
  referenceFidelityAudit?: ReferenceFidelityAudit | null;
  status: 'Not Requested' | 'Created / Scheduled' | 'Running' | 'Completed' | 'Failed' | 'No Stored Report';
  createdAt: string;
  completedAt?: string;
  summary?: string;
  riskPriorities?: Array<{ title: string; reason: string; severity: SeverityLevel }>;
  recommendations?: Array<{ text: string; reference?: string }>;
  limitsNote?: string;
}

export interface ReportItem {
  id: string;
  reportId: string;
  scanId: string;
  target: string;
  analysisId: string;
  type: 'Executive' | 'Technical';
  status: 'Created' | 'Scheduled' | 'Running' | 'Completed' | 'Failed';
  createdAt: string;
  completedAt?: string;
  fileSize?: string;
  digest?: string;
  summaryText?: string;
}

export interface NucleiTemplateItem {
  templateId: string;
  name: string;
  severity: SeverityLevel;
  protocols: Array<'http' | 'ssl' | 'ssl/tls' | 'headless' | 'dns' | 'network' | 'javascript'>;
  tags: string[];
  cveIds: string[];
  securityStatus: 'Safe' | 'Review' | 'Blocked';
  sequentialEligible: boolean;
  independentEligible: boolean;
  engineValidationStatus: 'Validated' | 'Requires Headless' | 'Requires DAST' | 'OAST Deferred' | 'Auth Required';
  description: string;
  references: string[];
  requirements: string[];
  requiresHeadless?: boolean;
  requiresInteractsh?: boolean;
  requiresAuthentication?: boolean;
  requiresVariables?: boolean;
}

export interface NucleiTargetEvalTemplateItem {
  template_id: string;
  policy_eligible: boolean;
  engine_validation_status: string;
  engine_validation_reason?: string | null;
  target_compatible: boolean;
  in_scope: boolean;
  execution_ready: boolean;
  overall_ready: boolean;
  blocking_reasons: string[];
  required_execution: Record<string, unknown>;
}

export interface NucleiPreviewResponseDto {
  target: string | null;
  repository_version_id: string;
  repository_version: string;
  policy_version?: string | null;
  repository_status: string;
  is_staging: boolean;
  is_usable_for_scan: boolean;
  scan_mode: string;
  total_selected: number;
  page: number;
  page_size: number;
  total_pages: number;
  by_severity: Record<string, number>;
  by_protocol: Record<string, number>;
  execution_requirements_summary: {
    requires_headless_count: number;
    requires_interactsh_count: number;
    requires_authentication_count: number;
    requires_variables_count: number;
  };
  incompatible_templates: Array<Record<string, unknown>>;
  warnings: string[];
  target_evaluation?: {
    repository_version_id: string;
    target: string;
    target_type: string;
    server_capabilities: {
      headless_available: boolean;
      interactsh_available: boolean;
      auth_credentials_provided: boolean;
      dast_inputs_available: boolean;
      authorized_scopes_configured: boolean;
    };
    summary: {
      total_evaluated: number;
      ready_count: number;
      compatible_but_not_ready_count: number;
      incompatible_target_count: number;
      ineligible_count: number;
      out_of_scope_count: number;
      readiness_breakdown?: Record<string, number>;
    };
    page: number;
    page_size: number;
    total_pages: number;
    templates: NucleiTargetEvalTemplateItem[];
  } | null;
}

export interface AdminUserRecord {
  userId: string;
  fullName: string;
  username: string;
  email?: string;
  role: UserRole;
  status: 'Active' | 'Disabled';
  createdAt: string;
  updatedAt: string;
  activeSessionsCount?: number;
}

export interface AdminLogRecord {
  eventId: string;
  timestamp: string;
  category: 'Security Events' | 'Administrative Actions' | 'Operational Events';
  eventType: string;
  severity: 'Info' | 'Warning' | 'High' | 'Critical';
  actor: string;
  actorRole?: string | null;
  targetType?: string | null;
  targetId?: string | null;
  component: string;
  outcome: 'Success' | 'Denied' | 'Failed';
  summary: string;
  ipAddress?: string | null;
  details?: Record<string, unknown>;
}
