/**
 * YemenScan Frontend Type Definitions
 * Strict TypeScript interfaces matching backend models and API contracts.
 */

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL' | 'INFO' | 'NONE' | 'UNKNOWN';

export type ReportType = 'executive' | 'technical';

export type ScanStage = 
  | 'pending'
  | 'phase1_discovery'
  | 'phase2_probing'
  | 'phase3_vulnerabilities'
  | 'completed'
  | 'failed'
  | 'stopped';

export interface SeveritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  informational?: number;
  unknown?: number;
  none?: number;
}

export interface ScanStats {
  subdomains_count: number;
  open_ports_count: number;
  live_urls_count: number;
  api_endpoints_count: number;
  vulnerabilities_count: number;
  vuln_by_severity?: SeveritySummary;
}

export interface ScanStatusData {
  scan_id: string;
  target_domain: string;
  current_stage: ScanStage | string;
  current_tool: string;
  progress_percentage: number;
  is_completed: boolean;
  error_message: string | null;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
  stats?: ScanStats;
}

export interface ScanStatusResponse {
  status: 'success' | 'error';
  data: ScanStatusData;
}

export interface ScanStartRequest {
  domain: string;
}

export interface ScanStartResponse {
  status: 'success' | 'error';
  scan_id: string;
  target_domain: string;
  message: string;
  phases: string[];
}

export interface ScanStopResponse {
  status: 'success' | 'error';
  scan_id: string;
  message: string;
}

export interface ScanSessionItem {
  scan_id: string;
  target_domain: string;
  created_at: string;
  current_stage: string;
  progress: number;
  is_completed: boolean;
  stats?: ScanStats;
}

export interface ScansListResponse {
  status: 'success' | 'error';
  scans: ScanSessionItem[];
}

export interface DiscoveryResponse {
  status: 'success' | 'error';
  scan_id: string;
  total_subdomains: number;
  subdomains: string[];
  total_open_ports: number;
  open_ports: string[];
}

export interface LiveWebService {
  url: string;
  status_code: number;
  title?: string;
  webserver?: string;
  tech?: string[];
  content_length?: number;
  host?: string;
}

export interface ApiEndpoint {
  url: string;
  path: string;
  status_code: number;
  content_type?: string;
  content_length?: number;
  is_swagger_or_doc?: boolean;
  is_auth_endpoint?: boolean;
  is_actuator?: boolean;
}

export interface EndpointsResponse {
  status: 'success' | 'error';
  scan_id: string;
  total_live_urls: number;
  live_web_services: LiveWebService[];
  total_api_endpoints: number;
  api_endpoints: ApiEndpoint[];
}

export interface VulnerabilityItem {
  id: string;
  title: string;
  severity: SeverityLevel | string | null;
  source?: string | null;
  category?: string | null;
  url: string;
  description?: string | null;
  remediation?: string | null;
  evidence?: string | null;
  cve_id?: string | null;
  cve_ids?: string[] | null;
  cwe_id?: string | null;
  cwe_ids?: string[] | null;
  cvss_score?: number | null;
  cvss_vector?: string | null;
  cvss_version?: string | null;
  cvss_source?: string | null;
  cvss_severity?: string | null;
  cvss_status?: string | null;
  has_source_divergence?: boolean | null;
  has_internal_conflict?: boolean | null;
  internal_conflict_details?: string[] | null;
  cvss_is_stale?: boolean | null;
  scanner_cvss_score?: number | null;
  scanner_cvss_vector?: string | null;
  scanner_cvss_version?: string | null;
  scanner_cvss_source?: string | null;
  scanner_cvss_reference_url?: string | null;
  scanner_cvss_trusted?: boolean | null;
  scanner_cvss_display_eligible?: boolean | null;
  scanner_cvss_validation_status?: string | null;
  template_id?: string | null;
  template_version?: string | null;
  wapiti_level?: number | null;
  scanner_severity?: string | null;
  effective_severity?: string | null;
  severity_source?: string | null;
  owasp_category?: string | null;
  owasp_2025_categories?: string[] | null;
  owasp_2021_categories?: string[] | null;
  owasp_api_category?: string | null;
  owasp_api_2023_categories?: string[] | null;
  owasp_mapping_source?: string | null;
  is_cisa_kev?: boolean | null;
  kev_date_added?: string | null;
  kev_due_date?: string | null;
  kev_ransomware_use?: string | null;
  kev_status?: string | null;
  epss_score?: number | null;
  epss_percentile?: number | null;
  epss_date?: string | null;
  epss_status?: string | null;
  enrichment_status?: string | null;
  finding_category?: string | null;
  discovered_at?: string | null;
  raw_output?: Record<string, any>;
}

export interface VulnerabilitiesResponse {
  status: 'success' | 'error';
  scan_id: string;
  total_vulnerabilities_found: number;
  vulnerability_count?: number;
  technology_detection_count?: number;
  informational_count?: number;
  unknown_severity_count?: number;
  vulnerabilities_with_verified_cvss_count?: number;
  vulnerabilities_without_verified_cvss_count?: number;
  vulnerabilities_with_stale_cvss_count?: number;
  cvss_coverage_percentage?: number;
  quarantined_test_count?: number;
  total_observations?: number;
  vulnerabilities: VulnerabilityItem[];
  data?: VulnerabilityItem[];
}

export interface AIReportResponse {
  status: 'success' | 'error';
  scan_id: string;
  report_type: ReportType;
  model_used: string;
  cached: boolean;
  ai_report_markdown: string;
  reference_fidelity_audit?: {
    status: string;
    checked_findings?: number;
    unrecognized_cves?: string[];
    unrecognized_cwes?: string[];
    unmatched_cvss_scores?: string[];
    disallowed_priority_labels?: string[];
  };
}
