import {
  AssetItem,
  AuthUser,
  FindingItem,
  NucleiTemplateItem,
  ScanJobItem,
  SeverityLevel,
  ToolId,
} from '../types/yemscan';

const ACCESS_TOKEN_KEY = 'yemenscan_access_token';
const REFRESH_TOKEN_KEY = 'yemenscan_refresh_token';
const USER_STORAGE_KEY = 'yemenscan_user';

let _accessToken: string | null = null;

function readStorage(key: string): string | null {
  try {
    return typeof window !== 'undefined' ? window.localStorage.getItem(key) : null;
  } catch {
    return null;
  }
}

function writeStorage(key: string, value: string | null): void {
  try {
    if (typeof window === 'undefined') return;
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    // ignore storage errors
  }
}

export function setAuthToken(token: string | null): void {
  _accessToken = token;
  writeStorage(ACCESS_TOKEN_KEY, token);
}

export function getAuthToken(): string | null {
  if (!_accessToken) {
    _accessToken = readStorage(ACCESS_TOKEN_KEY);
  }
  return _accessToken;
}

export function setRefreshToken(token: string | null): void {
  writeStorage(REFRESH_TOKEN_KEY, token);
}

export function getRefreshToken(): string | null {
  return readStorage(REFRESH_TOKEN_KEY);
}

export function persistAuthUser(user: AuthUser | null): void {
  if (!user) {
    writeStorage(USER_STORAGE_KEY, null);
    return;
  }
  writeStorage(USER_STORAGE_KEY, JSON.stringify(user));
}

export function readStoredAuthUser(): AuthUser | null {
  const raw = readStorage(USER_STORAGE_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object') return null;
    if (typeof parsed.username === 'string') {
      const roleStr = String(parsed.role || 'user').toLowerCase();
      return {
        id: String(parsed.id ?? ''),
        fullName: String(parsed.fullName || parsed.username),
        username: parsed.username,
        role: roleStr === 'admin' ? 'admin' : 'user',
        status: parsed.status === 'Disabled' || parsed.is_active === false ? 'Disabled' : 'Active',
        createdAt: String(parsed.createdAt || parsed.created_at || ''),
      };
    }
    return null;
  } catch {
    return null;
  }
}

export function clearAuthSession(): void {
  _accessToken = null;
  writeStorage(ACCESS_TOKEN_KEY, null);
  writeStorage(REFRESH_TOKEN_KEY, null);
  writeStorage(USER_STORAGE_KEY, null);
}

export function getAuthHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  const token = getAuthToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

let _refreshInFlight: Promise<string | null> | null = null;

export async function refreshAuthToken(): Promise<string | null> {
  if (_refreshInFlight) return _refreshInFlight;
  const refresh = getRefreshToken();
  if (!refresh) return null;
  _refreshInFlight = (async () => {
    const res = await fetch('/api/auth/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refresh }),
    });
    if (!res.ok) return null;
    const payload = (await res.json().catch(() => ({}))) as Partial<LoginResponseDto>;
    if (payload.access_token) {
      setAuthToken(payload.access_token);
      if (payload.refresh_token) setRefreshToken(payload.refresh_token);
      return payload.access_token;
    }
    return null;
  })().finally(() => {
    _refreshInFlight = null;
  });
  return _refreshInFlight;
}

async function fetchWithAuthRetry(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const res = await fetch(input, {
    ...init,
    headers: getAuthHeaders((init?.headers as Record<string, string>) || {}),
  });
  if (res.status === 401) {
    const refreshed = await refreshAuthToken().catch(() => null);
    if (refreshed) {
      return fetch(input, {
        ...init,
        headers: getAuthHeaders((init?.headers as Record<string, string>) || {}),
      });
    }
  }
  return res;
}

export interface BackendUserDto {
  id: number;
  username: string;
  email: string;
  role: string;
  is_active: boolean;
  created_at?: string;
}

export interface LoginResponseDto {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_minutes: number;
  user: BackendUserDto;
}

export function mapBackendUserToAuthUser(u: BackendUserDto, fullNameOverride?: string): AuthUser {
  return {
    id: String(u.id),
    fullName: fullNameOverride || u.username,
    username: u.username,
    role: u.role === 'admin' ? 'admin' : 'user',
    status: u.is_active ? 'Active' : 'Disabled',
    createdAt: u.created_at ? u.created_at.slice(0, 16).replace('T', ' ') : '',
  };
}

export async function loginWithBackend(
  usernameOrEmail: string,
  password: string
): Promise<LoginResponseDto> {
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username_or_email: usernameOrEmail, password }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail =
      typeof payload.detail === 'string'
        ? payload.detail
        : res.status === 401
        ? 'Invalid credentials'
        : res.status === 403
        ? 'Account is disabled'
        : `Service error (HTTP ${res.status})`;
    throw new Error(detail);
  }
  const data = payload as LoginResponseDto;
  setAuthToken(data.access_token);
  if (data.refresh_token) {
    setRefreshToken(data.refresh_token);
  }
  persistAuthUser(mapBackendUserToAuthUser(data.user));
  return data;
}

export async function registerWithBackend(
  username: string,
  email: string,
  password: string
): Promise<BackendUserDto> {
  const res = await fetch('/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, email, password }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    let msg = `Registration failed (HTTP ${res.status})`;
    if (typeof payload.detail === 'string') {
      msg = payload.detail;
    } else if (Array.isArray(payload.detail) && payload.detail[0]?.msg) {
      msg = String(payload.detail[0].msg);
    }
    throw new Error(msg);
  }
  return payload as BackendUserDto;
}

export async function fetchCurrentUser(): Promise<BackendUserDto> {
  const res = await fetchWithAuthRetry('/api/auth/me');
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  return payload as BackendUserDto;
}

export interface StartScanResponse {
  status: string;
  scan_id: string;
  target_domain: string;
  resolved_ips?: string[];
  scan_profile?: string;
  message?: string;
}

export interface BackendScanStatusData {
  scan_id: string;
  target_domain: string;
  status: string;
  current_stage: string;
  current_tool: string;
  progress_percentage: number;
  tool_statuses?: Record<string, string>;
  stage_output_counts?: Record<string, number>;
  stats?: {
    subdomains_count?: number;
    open_ports_count?: number;
    live_urls_count?: number;
    api_endpoints_count?: number;
    wapiti_preliminary_findings_count?: number;
    nuclei_preliminary_findings_count?: number;
    vulnerabilities_count?: number;
    vuln_by_severity?: {
      critical?: number;
      high?: number;
      medium?: number;
      low?: number;
      info?: number;
    };
  };
  logs?: string[];
  is_completed?: boolean;
  has_error?: boolean;
  error_message?: string | null;
}

export interface RegisteredLabTarget {
  id: string;
  description: string;
  aliases: string[];
  allowed_schemes: string[];
  authorized_ports: number[];
  display_target: string;
}

export interface TargetPolicyInfo {
  environment: string;
  local_lab_enabled: boolean;
  registered_lab_targets: RegisteredLabTarget[];
}

export async function fetchTargetPolicy(): Promise<TargetPolicyInfo> {
  const fallback: TargetPolicyInfo = {
    environment: 'production',
    local_lab_enabled: false,
    registered_lab_targets: [],
  };
  try {
    const res = await fetchWithAuthRetry('/api/system/target-policy');
    if (!res.ok) return fallback;
    const payload = (await res.json().catch(() => null)) as Partial<TargetPolicyInfo> | null;
    if (!payload || typeof payload !== 'object') return fallback;
    const enabled = payload.local_lab_enabled === true;
    const targets = enabled && Array.isArray(payload.registered_lab_targets)
      ? payload.registered_lab_targets
      : [];
    return {
      environment: typeof payload.environment === 'string' ? payload.environment : 'production',
      local_lab_enabled: enabled,
      registered_lab_targets: targets,
    };
  } catch {
    return fallback;
  }
}

export async function startBackendScan(
  domain: string,
  scanProfile: 'comprehensive' | 'safe' | 'dast_light' | 'deep' = 'comprehensive'
): Promise<StartScanResponse> {
  const res = await fetchWithAuthRetry('/api/scans/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain, scan_profile: scanProfile }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(payload.detail || payload.message || `HTTP ${res.status}`);
  }
  return payload as StartScanResponse;
}

export async function runBackendIndependentTool(
  tool: ToolId,
  targetInput: string,
  options: Record<string, string> = {}
): Promise<Record<string, unknown>> {
  const bodyMap: Record<ToolId, Record<string, unknown>> = {
    subfinder: { domain: targetInput },
    naabu: { target: targetInput, ...(options.portPreset ? { ports: options.portPreset } : {}) },
    httpx: { targets: [targetInput] },
    kiterunner: { target_url: targetInput },
    nuclei: { target_url: targetInput },
    wapiti: { target_url: targetInput, ...(options.wapitiModules ? { modules: options.wapitiModules } : {}) },
  };
  const res = await fetchWithAuthRetry(`/api/tools/${tool}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(bodyMap[tool]),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg =
      typeof payload.detail === 'string'
        ? payload.detail
        : payload.detail?.message || payload.message || `HTTP ${res.status}`;
    throw new Error(msg);
  }
  return payload as Record<string, unknown>;
}

export async function fetchBackendScanStatus(scanId: string): Promise<BackendScanStatusData> {
  const res = await fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}/status`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok || !payload.data) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  return payload.data as BackendScanStatusData;
}

export async function stopBackendScan(scanId: string): Promise<void> {
  const res = await fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}/stop`, {
    method: 'POST',
  });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
}

function normalizeSeverity(raw: unknown): SeverityLevel {
  const s = String(raw || 'unknown').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') {
    return s;
  }
  return 'unknown';
}

export async function fetchBackendAssets(scanId: string, target: string): Promise<AssetItem[]> {
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const items: AssetItem[] = [];
  const seenKeys = new Set<string>();

  const [discRes, epRes, resFallback] = await Promise.all([
    fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}/discovery`).catch(() => null),
    fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}/endpoints`).catch(() => null),
    fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}/results`).catch(() => null),
  ]);

  if (discRes && discRes.ok) {
    const disc = await discRes.json().catch(() => ({}));
    const subdomains: unknown[] = Array.isArray(disc.subdomains) ? disc.subdomains : [];
    subdomains.forEach((sub, idx) => {
      const val = String(sub);
      if (!val || seenKeys.has(`domain:${val}`)) return;
      seenKeys.add(`domain:${val}`);
      items.push({
        id: `ast-${scanId}-dom-${idx}`,
        scanId,
        target,
        type: 'domain',
        value: val,
        scopeStatus: 'in_scope_full',
        scopeReason: 'Subdomain within authorized root scope',
        discoveredStage: 'Subfinder',
        discoveredAt: now,
      });
    });

    const ports: unknown[] = Array.isArray(disc.open_ports) ? disc.open_ports : [];
    ports.forEach((port, idx) => {
      const val = String(port);
      if (!val || seenKeys.has(`port:${val}`)) return;
      seenKeys.add(`port:${val}`);
      items.push({
        id: `ast-${scanId}-prt-${idx}`,
        scanId,
        target,
        type: 'host_port',
        value: val,
        scopeStatus: 'in_scope_full',
        scopeReason: 'Open port on authorized host',
        discoveredStage: 'Naabu',
        discoveredAt: now,
      });
    });
  }

  if (epRes && epRes.ok) {
    const ep = await epRes.json().catch(() => ({}));
    const activeUrls: Array<Record<string, unknown>> = Array.isArray(ep.active_urls) ? ep.active_urls : [];
    activeUrls.forEach((rec, idx) => {
      const val = String(rec.url || target);
      if (!val || seenKeys.has(`web:${val}`)) return;
      seenKeys.add(`web:${val}`);
      const isTp = Boolean(rec.is_third_party);
      items.push({
        id: `ast-${scanId}-web-${idx}`,
        scanId,
        target,
        type: 'web_service',
        value: val,
        scopeStatus: isTp ? 'third_party_passive' : 'in_scope_full',
        scopeReason: isTp ? String(rec.provider || 'Third-party provider') : 'Primary target origin',
        discoveredStage: 'HTTPX',
        discoveredAt: now,
        statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
        title: rec.title ? String(rec.title) : undefined,
        technologies: Array.isArray(rec.tech) ? rec.tech.map(String) : undefined,
      });
    });

    const apiEps: Array<Record<string, unknown>> = Array.isArray(ep.api_endpoints) ? ep.api_endpoints : [];
    apiEps.forEach((rec, idx) => {
      const val = String(rec.url || rec.path || target);
      if (!val || seenKeys.has(`api:${val}`)) return;
      seenKeys.add(`api:${val}`);
      items.push({
        id: `ast-${scanId}-api-${idx}`,
        scanId,
        target,
        type: 'api_endpoint',
        value: val,
        scopeStatus: 'in_scope_full',
        scopeReason: 'Discovered API route',
        discoveredStage: 'Kiterunner',
        discoveredAt: now,
        statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
      });
    });
  }

  if (resFallback && resFallback.ok) {
    const payload = await resFallback.json().catch(() => ({}));
    const list: Array<Record<string, unknown>> = Array.isArray(payload.data) ? payload.data : [];
    list.forEach((rec, idx) => {
      const val = String(rec.url || rec.input || target);
      if (!val || seenKeys.has(`web:${val}`)) return;
      seenKeys.add(`web:${val}`);
      items.push({
        id: `ast-${scanId}-fb-${idx}`,
        scanId,
        target,
        type: 'web_service',
        value: val,
        scopeStatus: rec.is_third_party ? 'third_party_passive' : 'in_scope_full',
        scopeReason: rec.is_third_party ? 'Third-party provider' : 'Primary target origin',
        discoveredStage: 'HTTPX',
        discoveredAt: now,
        statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
        title: rec.title ? String(rec.title) : undefined,
        technologies: Array.isArray(rec.tech) ? rec.tech.map(String) : undefined,
      });
    });
  }

  return items;
}

export async function fetchBackendFindings(scanId: string): Promise<FindingItem[]> {
  const res = await fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}/vulnerabilities`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  const rawList: Array<Record<string, unknown>> =
    (Array.isArray(payload.vulnerabilities) && payload.vulnerabilities) ||
    (Array.isArray(payload.data) && payload.data) ||
    [];

  return rawList.map((item, idx) => {
    const strList = (v: unknown): string[] | undefined =>
      Array.isArray(v) ? v.map((x) => String(x)).filter(Boolean) : undefined;
    const optStr = (v: unknown): string | undefined =>
      v !== undefined && v !== null && String(v).trim() !== '' ? String(v) : undefined;
    const optNum = (v: unknown): number | undefined =>
      typeof v === 'number' && !Number.isNaN(v) ? v : undefined;

    const toolOrSource = optStr(item.source) || optStr(item.tool) || 'Scanner';
    const cveIds = strList(item.cve_ids);
    const cweIds = strList(item.cwe_ids);

    return {
      id: String(item.id || item.finding_id || `fnd-${scanId}-${idx}`),
      scanId,
      title: String(item.title || item.name || item.template_id || 'Security Finding'),
      description: String(item.description || item.owasp_category || 'Detected security issue'),
      severity: normalizeSeverity(item.effective_severity || item.severity),
      asset: String(item.url || item.matched_at || item.target || 'N/A'),
      sources: [toolOrSource],
      detectionStatus: item.verified ? 'Verified' : 'Observed',
      cveId: optStr(item.cve_id) || (cveIds && cveIds[0]),
      cveIds,
      cweId: optStr(item.cwe_id) || (cweIds && cweIds[0]),
      cweIds,
      owaspCategory: optStr(item.owasp_category),
      owasp2025Categories: strList(item.owasp_2025_categories),
      owasp2021Categories: strList(item.owasp_2021_categories),
      owaspApi2023Categories: strList(item.owasp_api_2023_categories),
      owaspMappingSource: optStr(item.owasp_mapping_source),
      cvssScore: optNum(item.cvss_score),
      cvssVector: optStr(item.cvss_vector),
      cvssVersion: optStr(item.cvss_version),
      cvssSource: optStr(item.cvss_source),
      cvssSeverity: optStr(item.cvss_severity),
      cvssStatus: optStr(item.cvss_status),
      cvssIsStale: typeof item.cvss_is_stale === 'boolean' ? item.cvss_is_stale : undefined,
      hasSourceDivergence:
        typeof item.has_source_divergence === 'boolean' ? item.has_source_divergence : undefined,
      hasInternalConflict:
        typeof item.has_internal_conflict === 'boolean' ? item.has_internal_conflict : undefined,
      internalConflictDetails: strList(item.internal_conflict_details),
      scannerSeverity: optStr(item.scanner_severity),
      effectiveSeverity: optStr(item.effective_severity),
      severitySource: optStr(item.severity_source),
      isCisaKev: typeof item.is_cisa_kev === 'boolean' ? item.is_cisa_kev : undefined,
      kevDateAdded: optStr(item.cisa_kev_date_added ?? item.kev_date_added),
      kevDueDate: optStr(item.cisa_kev_due_date ?? item.kev_due_date),
      kevRansomwareUse: optStr(item.cisa_ransomware_use ?? item.kev_ransomware_use),
      kevStatus: optStr(item.kev_status),
      cweStatus: optStr(item.cwe_status),
      cweMappingSource: optStr(item.cwe_mapping_source),
      cweReviewNotes: strList(item.cwe_review_notes),
      epssScore: optNum(item.epss_score),
      epssPercentile: optNum(item.epss_percentile),
      epssDate: optStr(item.epss_date),
      epssStatus: optStr(item.epss_status),
      enrichmentStatus: optStr(item.enrichment_status),
      findingCategory: optStr(item.finding_category),
      templateId: optStr(item.template_id),
      wapitiLevel: optNum(item.wapiti_level),
      stage: optStr(item.tool) || optStr(item.source),
      evidenceRef: optStr(item.evidence) || optStr(item.matched_at),
      remediation: optStr(item.remediation),
      remediationSource: 'Reference',
      detectedAt: String(item.discovered_at || new Date().toISOString().slice(0, 16).replace('T', ' ')),
    };
  });
}


export function mapBackendScanStatus(rawStatus: unknown, isCompleted?: boolean, hasError?: boolean): ScanJobItem['status'] {
  const s = String(rawStatus || '').toLowerCase().trim();
  if (s === 'stopped' || s === 'cancelled' || s === 'canceled' || s === 'interrupted' || s === 'aborted') {
    return 'Cancelled';
  }
  if (s === 'scheduling_failed') return 'Scheduling Failed';
  if (s === 'blocked' || s === 'blocked_no_targets') return 'Blocked — No Targets';
  if (s === 'failed' || s === 'error' || s === 'timeout' || s === 'timed_out') return 'Failed';
  if (s === 'partial' || s === 'partially_completed') return 'Partially Completed';
  if (s === 'completed' || isCompleted) return hasError ? 'Partially Completed' : 'Completed';
  if (s === 'pending' || s === 'scheduled' || s === 'queued') return 'Scheduled';
  if (s === 'running' || s === 'resuming' || s === 'in_progress' || s.startsWith('phase') || s.startsWith('stage') || s.startsWith('running_')) return 'Running';
  return hasError ? 'Failed' : 'Cancelled';
}

const VALID_TOOL_IDS = new Set<string>(['subfinder', 'naabu', 'httpx', 'kiterunner', 'nuclei', 'wapiti']);

function inferStandaloneTool(scanId: string, rawTool: unknown): ToolId | undefined {
  if (rawTool) {
    const clean = String(rawTool).toLowerCase().trim();
    if (VALID_TOOL_IDS.has(clean)) return clean as ToolId;
  }
  if (scanId.startsWith('standalone_')) {
    const parts = scanId.split('_');
    if (parts.length >= 2 && VALID_TOOL_IDS.has(parts[1].toLowerCase())) {
      return parts[1].toLowerCase() as ToolId;
    }
  }
  return undefined;
}

export async function fetchAllBackendScans(): Promise<ScanJobItem[]> {
  const results: ScanJobItem[] = [];

  try {
    const res = await fetchWithAuthRetry('/api/scans');
    if (res.ok) {
      const payload = await res.json().catch(() => ({}));
      const list: Array<Record<string, unknown>> = Array.isArray(payload.scans) ? payload.scans : [];
      for (const s of list) {
        const stats = (s.stats || {}) as Record<string, unknown>;
        const isCompleted = Boolean(s.is_completed);
        const hasError = Boolean(s.has_error);
        const rawMode = String(s.mode || '').toLowerCase();
        const rawSessionType = String(s.session_type || '').toLowerCase();
        const scanId = String(s.scan_id || '');
        const isIndependent =
          rawMode === 'independent' ||
          rawSessionType === 'standalone' ||
          scanId.startsWith('standalone_') ||
          scanId.startsWith('indep_') ||
          scanId.startsWith('tool_');
        const inferredTool = inferStandaloneTool(scanId, s.tool);
        results.push({
          scanId,
          target: String(s.target_domain || s.target || 'unknown'),
          mode: isIndependent ? 'independent' : 'sequential',
          tool: isIndependent ? inferredTool : undefined,
          status: mapBackendScanStatus(s.status, isCompleted, hasError),
          progressPercentage: Number(s.progress ?? (isCompleted ? 100 : 0)),
          createdAt: String(s.created_at || '').slice(0, 16).replace('T', ' '),
          startedAt: String(s.created_at || '').slice(0, 16).replace('T', ' '),
          assetsCount:
            Number(stats.subdomains_count || 0) +
            Number(stats.open_ports_count || 0) +
            Number(stats.live_urls_count || 0) +
            Number(stats.api_endpoints_count || 0),
          findingsCount: Number(stats.vulnerabilities_count || 0),
          isPartial: String(s.status || '').toLowerCase() === 'partial',
          stages: [],
        });
      }
    }
  } catch {
    // ignore transient fetch errors
  }

  try {
    const nRes = await fetchWithAuthRetry('/api/tools/nuclei/scans');
    if (nRes.ok) {
      const nPayload = await nRes.json().catch(() => ({}));
      const nList: Array<Record<string, unknown>> = Array.isArray(nPayload.scans)
        ? nPayload.scans
        : Array.isArray(nPayload)
        ? nPayload
        : [];
      const seen = new Set(results.map((r) => r.scanId));
      for (const ns of nList) {
        const scanId = String(ns.scan_id || '');
        if (!scanId || seen.has(scanId)) continue;
        const isCompleted = Boolean(ns.is_completed) || String(ns.status || '').toLowerCase() === 'completed';
        results.push({
          scanId,
          target: String(ns.target || 'unknown'),
          mode: 'independent',
          tool: 'nuclei',
          status: mapBackendScanStatus(ns.status, isCompleted, Boolean(ns.has_error)),
          progressPercentage: Number(ns.progress_percentage ?? (isCompleted ? 100 : 0)),
          createdAt: String(ns.created_at || '').slice(0, 16).replace('T', ' '),
          startedAt: String(ns.started_at || ns.created_at || '').slice(0, 16).replace('T', ' '),
          assetsCount: 0,
          findingsCount: Number(ns.total_findings || ns.findings_count || 0),
          stages: [],
        });
      }
    }
  } catch {
    // ignore if nuclei scans endpoint is unavailable
  }

  return results;
}

export interface NucleiFiltersResponseDto {
  version_id: string;
  upstream_version: string;
  repository_status: string;
  severities: string[];
  protocols: string[];
  top_tags: Array<{ tag: string; count: number } | string>;
  total_tags_count: number;
  total_eligible_independent: number;
}

export async function fetchNucleiCatalogFilters(): Promise<NucleiFiltersResponseDto> {
  const res = await fetchWithAuthRetry('/api/tools/nuclei/filters');
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as NucleiFiltersResponseDto;
}

export interface NucleiTemplateQueryParams {
  template_ids?: string[];
  name_search?: string[];
  cve_ids?: string[];
  tags?: string[];
  severities?: string[];
  protocols?: string[];
  page?: number;
  page_size?: number;
}

export interface NucleiTemplateQueryResult {
  total_matching: number;
  total_available: number;
  items: NucleiTemplateItem[];
}

export async function queryNucleiTemplates(
  params: NucleiTemplateQueryParams
): Promise<NucleiTemplateQueryResult> {
  const res = await fetchWithAuthRetry('/api/tools/nuclei/templates/query', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      page: params.page ?? 1,
      page_size: params.page_size ?? 50,
      ...(params.template_ids?.length ? { template_ids: params.template_ids } : {}),
      ...(params.name_search?.length ? { name_search: params.name_search } : {}),
      ...(params.cve_ids?.length ? { cve_ids: params.cve_ids } : {}),
      ...(params.tags?.length ? { tags: params.tags } : {}),
      ...(params.severities?.length ? { severities: params.severities } : {}),
      ...(params.protocols?.length ? { protocols: params.protocols } : {}),
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      typeof payload.detail === 'string'
        ? payload.detail
        : payload.detail?.message || `HTTP ${res.status}`
    );
  }
  const rawItems: Array<Record<string, unknown>> = Array.isArray(payload.templates)
    ? payload.templates
    : Array.isArray(payload.items)
    ? payload.items
    : [];
  const items: NucleiTemplateItem[] = rawItems.map((t) => ({
    templateId: String(t.template_id || t.id || ''),
    name: String(t.name || t.template_id || 'Unnamed Template'),
    severity: normalizeSeverity(t.severity),
    protocols: Array.isArray(t.protocols)
      ? t.protocols.map((p) => String(p).toLowerCase() as 'http' | 'ssl/tls' | 'headless')
      : [String(t.protocol || 'http').toLowerCase() as 'http' | 'ssl/tls' | 'headless'],
    tags: Array.isArray(t.tags) ? t.tags.map(String) : [],
    cveIds: Array.isArray(t.cve_ids) ? t.cve_ids.map(String) : [],
    securityStatus: t.is_safe === false ? 'Review' : 'Safe',
    sequentialEligible: Boolean(t.sequential_eligible ?? true),
    independentEligible: Boolean(t.independent_eligible ?? true),
    engineValidationStatus: ((): NucleiTemplateItem['engineValidationStatus'] => {
      const vs = String(t.validation_status || 'Validated');
      if (
        vs === 'Requires Headless' ||
        vs === 'Requires DAST' ||
        vs === 'OAST Deferred' ||
        vs === 'Auth Required'
      ) {
        return vs;
      }
      return 'Validated';
    })(),
    description: String(t.description || ''),
    references: Array.isArray(t.references) ? t.references.map(String) : [],
    requirements: Array.isArray(t.requirements) ? t.requirements.map(String) : [],
  }));
  const totalCount = Number(
    payload.total_count ?? payload.total_matching ?? payload.total ?? items.length
  );
  return {
    total_matching: totalCount,
    total_available: Number(payload.total_eligible ?? payload.total_available ?? totalCount),
    items,
  };
}

export async function startBackendNucleiScan(
  target: string,
  templateIds: string[],
  versionId?: string
): Promise<{ scan_id: string; target: string; status: string }> {
  let resolvedVersionId = versionId;
  if (!resolvedVersionId) {
    const filters = await fetchNucleiCatalogFilters();
    resolvedVersionId = filters.version_id;
  }
  const res = await fetchWithAuthRetry('/api/tools/nuclei/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      version_id: resolvedVersionId,
      target,
      template_ids: templateIds,
      allow_partial_ready: true,
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg =
      typeof payload.detail === 'string'
        ? payload.detail
        : Array.isArray(payload.detail) && payload.detail[0]?.msg
        ? `${payload.detail[0].loc?.join('.') || 'field'}: ${payload.detail[0].msg}`
        : payload.detail?.message || `HTTP ${res.status}`;
    throw new Error(msg);
  }
  return payload as { scan_id: string; target: string; status: string };
}

export async function fetchBackendNucleiScanStatus(scanId: string): Promise<Record<string, unknown>> {
  const res = await fetchWithAuthRetry(`/api/tools/nuclei/scans/${encodeURIComponent(scanId)}/status`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function fetchBackendNucleiScanResults(scanId: string): Promise<FindingItem[]> {
  const res = await fetchWithAuthRetry(`/api/tools/nuclei/scans/${encodeURIComponent(scanId)}/results`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) return [];
  const rawList: Array<Record<string, unknown>> =
    (Array.isArray(payload.findings) && payload.findings) ||
    (Array.isArray(payload.results) && payload.results) ||
    [];
  return rawList.map((item, idx) => ({
    id: String(item.id || `nuc-${scanId}-${idx}`),
    scanId,
    title: String(item.name || item.title || item.template_id || 'Nuclei Finding'),
    description: String(item.description || 'Detected by independent Nuclei scan'),
    severity: normalizeSeverity(item.severity),
    asset: String(item.matched_at || item.url || item.host || 'N/A'),
    sources: ['Nuclei'],
    detectionStatus: 'Observed',
    cveId: item.cve_id ? String(item.cve_id) : undefined,
    templateId: item.template_id ? String(item.template_id) : undefined,
    stage: 'nuclei',
    evidenceRef: item.matched_at ? String(item.matched_at) : undefined,
    remediationSource: 'Reference',
    detectedAt: String(item.timestamp || new Date().toISOString().slice(0, 16).replace('T', ' ')),
  }));
}

export async function fetchStandaloneToolStatus(scanId: string): Promise<Record<string, unknown>> {
  const res = await fetchWithAuthRetry(`/api/tools/${encodeURIComponent(scanId)}/status`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function fetchStandaloneToolResults(scanId: string): Promise<Record<string, unknown>> {
  const res = await fetchWithAuthRetry(`/api/tools/${encodeURIComponent(scanId)}/results`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function stopBackendNucleiScan(scanId: string): Promise<void> {
  const res = await fetchWithAuthRetry(`/api/tools/nuclei/scans/${encodeURIComponent(scanId)}/stop`, {
    method: 'POST',
  });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(typeof payload.detail === 'string' ? payload.detail : payload.detail?.message || `HTTP ${res.status}`);
  }
}

export async function deleteBackendScan(scanId: string): Promise<void> {
  const res = await fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}`, {
    method: 'DELETE',
  });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
}

export async function resumeBackendScan(scanId: string): Promise<void> {
  const res = await fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}/resume`, {
    method: 'POST',
  });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(typeof payload.detail === 'string' ? payload.detail : payload.detail?.message || `HTTP ${res.status}`);
  }
}

export async function fetchBackendHealth(): Promise<{
  apiHealthy: boolean;
  dockerAvailable: boolean;
  dbHealthy: boolean;
}> {
  const [healthRes, toolsRes] = await Promise.all([
    fetchWithAuthRetry('/api/health').catch(() => null),
    fetchWithAuthRetry('/api/tools/status').catch(() => null),
  ]);
  const toolsData = toolsRes && toolsRes.ok ? await toolsRes.json().catch(() => ({})) : {};
  const healthData = healthRes && healthRes.ok ? await healthRes.json().catch(() => ({})) : {};
  return {
    apiHealthy: Boolean((healthRes && healthRes.ok) || (toolsRes && toolsRes.ok)),
    dockerAvailable: Boolean(toolsData.docker_available),
    dbHealthy: Boolean(healthData.database === 'ok' || healthData.status === 'healthy' || (healthRes && healthRes.ok)),
  };
}

export async function fetchBackendTemplateVersions(): Promise<Array<Record<string, unknown>>> {
  const res = await fetchWithAuthRetry('/api/tools/nuclei/versions');
  if (!res.ok) return [];
  const payload = await res.json().catch(() => ({}));
  return Array.isArray(payload.versions) ? payload.versions : Array.isArray(payload) ? payload : [];
}

export async function fetchBackendTemplatesStatus(): Promise<Record<string, unknown>> {
  const res = await fetchWithAuthRetry('/api/templates/status');
  if (!res.ok) return {};
  return (await res.json().catch(() => ({}))) as Record<string, unknown>;
}

export async function triggerBackendTemplatesUpdate(): Promise<Record<string, unknown>> {
  const res = await fetchWithAuthRetry('/api/templates/update', {
    method: 'POST',
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export interface EnrichmentSourceStatusDto {
  source_url?: string | null;
  source_version?: string | null;
  source_published_at?: string | null;
  last_successful_sync?: string | null;
  last_attempt_at?: string | null;
  record_count?: number | null;
  status: string;
  last_error?: string | null;
}

export interface EnrichmentStatusResponseDto {
  status: string;
  policy: string;
  cvss_selection_policy?: string;
  database_dialect: string;
  nvd_api_key_configured: boolean;
  nvd_rate_tier: string;
  cwe_reference_version: string;
  cwe_reference_date: string;
  cwe_definitions_count: number;
  cisa_kev_entries_count: number;
  cisa_kev_withdrawn_count: number;
  cisa_kev_catalog_version?: string | null;
  cisa_kev_last_synced_at?: string | null;
  sources: Record<string, EnrichmentSourceStatusDto>;
  vulnerability_catalog: {
    total: number;
    total_including_quarantined_test?: number;
    quarantined_test_count?: number;
    by_status: Record<string, number>;
    kev_true: number;
    kev_false: number;
    kev_unknown_or_na: number;
  };
}

export interface EnrichmentSyncActionResponseDto {
  status: string;
  mode?: string;
  task_id?: string;
  triggered_by?: string;
  message?: string;
  [key: string]: unknown;
}

export async function fetchEnrichmentStatus(): Promise<EnrichmentStatusResponseDto> {
  const res = await fetchWithAuthRetry('/api/enrichment/status');
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentStatusResponseDto;
}

export async function syncCisaKev(asyncMode = false): Promise<EnrichmentSyncActionResponseDto> {
  const res = await fetchWithAuthRetry(`/api/enrichment/sync-kev?async_mode=${asyncMode ? 'true' : 'false'}`, {
    method: 'POST',
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentSyncActionResponseDto;
}

export async function syncFirstEpss(asyncMode = false): Promise<EnrichmentSyncActionResponseDto> {
  const res = await fetchWithAuthRetry(`/api/enrichment/sync-epss?async_mode=${asyncMode ? 'true' : 'false'}`, {
    method: 'POST',
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentSyncActionResponseDto;
}

export async function checkMitreCweVersion(): Promise<EnrichmentSyncActionResponseDto> {
  const res = await fetchWithAuthRetry('/api/enrichment/check-cwe-version', {
    method: 'POST',
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentSyncActionResponseDto;
}

export async function syncCweOwaspDataset(asyncMode = false): Promise<EnrichmentSyncActionResponseDto> {
  const res = await fetchWithAuthRetry(`/api/enrichment/sync-cwe-owasp?async_mode=${asyncMode ? 'true' : 'false'}`, {
    method: 'POST',
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentSyncActionResponseDto;
}
