import {
  AssetItem,
  AuthUser,
  FindingItem,
  NucleiPreviewResponseDto,
  NucleiTemplateItem,
  ScanJobItem,
  SeverityLevel,
  ToolId,
} from '../types/yemscan';
import { parseMultiTargetLines } from '../utils/security';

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

export async function refreshAuthToken(): Promise<string | null> {
  const refresh = getRefreshToken();
  if (!refresh) return null;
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
  const res = await fetch('/api/auth/me', {
    headers: getAuthHeaders(),
  });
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
  stats?: {
    subdomains_count?: number;
    open_ports_count?: number;
    live_urls_count?: number;
    api_endpoints_count?: number;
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

export async function startBackendScan(
  domain: string,
  scanProfile: 'safe' | 'dast_light' | 'deep' = 'safe'
): Promise<StartScanResponse> {
  const res = await fetch('/api/scans/start', {
    method: 'POST',
    headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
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
  const endpointMap: Record<ToolId, string> = {
    origin: '/api/tools/origin-ip',
    subfinder: '/api/tools/subfinder',
    naabu: '/api/tools/naabu',
    httpx: '/api/tools/httpx',
    kiterunner: '/api/tools/kiterunner',
    nuclei: '/api/tools/nuclei',
    wapiti: '/api/tools/wapiti',
  };
  const httpxTargets = parseMultiTargetLines(targetInput);
  const naabuPorts = (options.ports || options.portPreset || '').trim();
  const wapitiProfile = (options.wapitiProfile || 'safe').trim().toLowerCase();
  const wapitiMods = (options.wapitiModules || '').trim();

  const bodyMap: Record<ToolId, Record<string, unknown>> = {
    origin: { domain: targetInput },
    subfinder: { domain: targetInput },
    naabu: { target: targetInput, ...(naabuPorts && naabuPorts !== 'default' ? { ports: naabuPorts } : {}) },
    httpx: { targets: httpxTargets.length > 0 ? httpxTargets : [targetInput] },
    kiterunner: { target_url: targetInput },
    nuclei: { target_url: targetInput },
    wapiti: {
      target_url: targetInput,
      profile: wapitiProfile || 'safe',
      ...(wapitiMods ? { modules: wapitiMods } : {}),
    },
  };
  const res = await fetchWithAuthRetry(endpointMap[tool], {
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
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/status`, {
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok || !payload.data) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  return payload.data as BackendScanStatusData;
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
  const s = String(raw || 'unknown').toLowerCase().trim();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') {
    return s;
  }
  if (s === 'informational') {
    return 'info';
  }
  return 'unknown';
}

export async function fetchBackendAssets(scanId: string, target: string): Promise<AssetItem[]> {
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const items: AssetItem[] = [];
  const seenKeys = new Set<string>();

  const [discRes, epRes, resFallback] = await Promise.all([
    fetch(`/api/scans/${encodeURIComponent(scanId)}/discovery`, { headers: getAuthHeaders() }).catch(() => null),
    fetch(`/api/scans/${encodeURIComponent(scanId)}/endpoints`, { headers: getAuthHeaders() }).catch(() => null),
    fetch(`/api/scans/${encodeURIComponent(scanId)}/results`, { headers: getAuthHeaders() }).catch(() => null),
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
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/vulnerabilities`, {
    headers: getAuthHeaders(),
  });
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
      kevDateAdded: optStr(item.kev_date_added),
      kevDueDate: optStr(item.kev_due_date),
      kevRansomwareUse: optStr(item.kev_ransomware_use),
      kevStatus: optStr(item.kev_status),
      epssScore: optNum(item.epss_score),
      epssPercentile: optNum(item.epss_percentile),
      epssDate: optStr(item.epss_date),
      epssStatus: optStr(item.epss_status),
      enrichmentStatus: optStr(item.enrichment_status),
      findingCategory: optStr(item.finding_category),
      templateId: optStr(item.template_id),
      parameter: optStr(item.parameter),
      httpMethod: optStr(item.method || item.http_method),
      wapitiLevel: optNum(item.wapiti_level ?? item.level),
      wapitiModule: optStr(
        item.wapiti_module ||
          item.module ||
          (item.source_evidence && typeof item.source_evidence === 'object'
            ? (item.source_evidence as Record<string, unknown>).module
            : undefined)
      ),
      wapitiWstg:
        strList(item.wapiti_wstg) ||
        strList(item.wstg) ||
        (item.source_evidence && typeof item.source_evidence === 'object'
          ? strList((item.source_evidence as Record<string, unknown>).wstg)
          : undefined),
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
  if (s === 'failed' || s === 'error' || s === 'timeout') return 'Failed';
  if (s === 'partial' || s === 'partially_completed') return 'Partially Completed';
  if (s === 'completed' || isCompleted) return hasError ? 'Partially Completed' : 'Completed';
  if (s === 'pending' || s === 'scheduled' || s === 'queued') return 'Scheduled';
  if (s === 'running' || s === 'resuming' || s === 'in_progress' || s.startsWith('phase') || s.startsWith('stage') || s.startsWith('running_')) return 'Running';
  return hasError ? 'Failed' : 'Cancelled';
}

const VALID_TOOL_IDS = new Set<string>(['origin', 'subfinder', 'naabu', 'httpx', 'kiterunner', 'nuclei', 'wapiti']);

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
    const res = await fetch('/api/scans', { headers: getAuthHeaders() });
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
        let computedAssetsCount: number;
        if (isIndependent && inferredTool) {
          if (inferredTool === 'subfinder') {
            computedAssetsCount = Number(
              stats.subdomains_count || stats.total_assets || stats.live_urls_count || 0
            );
          } else if (inferredTool === 'naabu') {
            computedAssetsCount = Number(
              stats.open_ports_count || stats.total_assets || stats.live_urls_count || 0
            );
          } else if (inferredTool === 'kiterunner') {
            computedAssetsCount = Number(
              stats.api_endpoints_count || stats.total_assets || 0
            );
          } else {
            computedAssetsCount = Number(
              stats.live_urls_count || stats.total_assets || 0
            );
          }
        } else {
          computedAssetsCount =
            Number(stats.subdomains_count || 0) +
            Number(stats.open_ports_count || 0) +
            Number(stats.live_urls_count || 0) +
            Number(stats.api_endpoints_count || 0);
        }
        results.push({
          scanId,
          target: String(s.target_domain || s.target || 'unknown'),
          mode: isIndependent ? 'independent' : 'sequential',
          tool: isIndependent ? inferredTool : undefined,
          status: mapBackendScanStatus(s.status, isCompleted, hasError),
          progressPercentage: Number(s.progress ?? (isCompleted ? 100 : 0)),
          createdAt: String(s.created_at || '').slice(0, 16).replace('T', ' '),
          startedAt: String(s.created_at || '').slice(0, 16).replace('T', ' '),
          assetsCount: computedAssetsCount,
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
    const nRes = await fetch('/api/tools/nuclei/scans', { headers: getAuthHeaders() });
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
          assetsCount: isCompleted ? 1 : 0,
          findingsCount: Number(ns.total_findings || ns.findings_count || 0),
          stages: [],
        });
      }
    }
  } catch {
    // ignore if nuclei scans endpoint is unavailable
  }

  results.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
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

export interface NucleiTagsSearchResult {
  version_id?: string;
  total_tags: number;
  page: number;
  page_size: number;
  total_pages: number;
  tags: Array<string | { tag: string; count?: number }>;
}

export async function searchNucleiCatalogTags(params: {
  version_id?: string;
  search?: string;
  page?: number;
  page_size?: number;
}): Promise<NucleiTagsSearchResult> {
  const qs = new URLSearchParams();
  if (params.version_id) qs.set('version_id', params.version_id);
  if (params.search && params.search.trim()) qs.set('search', params.search.trim());
  qs.set('page', String(params.page ?? 1));
  qs.set('page_size', String(params.page_size ?? 100));
  const res = await fetchWithAuthRetry(`/api/tools/nuclei/tags?${qs.toString()}`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return {
    version_id: typeof payload.version_id === 'string' ? payload.version_id : undefined,
    total_tags: Number(payload.total_tags ?? 0),
    page: Number(payload.page ?? params.page ?? 1),
    page_size: Number(payload.page_size ?? params.page_size ?? 100),
    total_pages: Number(payload.total_pages ?? 1),
    tags: Array.isArray(payload.tags) ? payload.tags : [],
  };
}

export interface NucleiTemplateQueryParams {
  version_id?: string;
  template_ids?: string[];
  name_search?: string[];
  cve_ids?: string[];
  tags?: string[];
  severities?: string[];
  protocols?: string[];
  exclude_requires_headless?: boolean;
  exclude_requires_interactsh?: boolean;
  exclude_requires_authentication?: boolean;
  exclude_requires_variables?: boolean;
  sort_by?: string;
  page?: number;
  page_size?: number;
}

export interface NucleiTemplateQueryResult {
  version_id?: string;
  upstream_version?: string;
  repository_status?: string;
  page: number;
  page_size: number;
  total_pages: number;
  total_matching: number;
  total_available?: number;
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
      ...(params.version_id ? { version_id: params.version_id } : {}),
      ...(params.sort_by ? { sort_by: params.sort_by } : {}),
      ...(params.template_ids?.length ? { template_ids: params.template_ids } : {}),
      ...(params.name_search?.length ? { name_search: params.name_search } : {}),
      ...(params.cve_ids?.length ? { cve_ids: params.cve_ids } : {}),
      ...(params.tags?.length ? { tags: params.tags } : {}),
      ...(params.severities?.length ? { severities: params.severities } : {}),
      ...(params.protocols?.length
        ? { protocols: params.protocols.map((p) => (p.toLowerCase() === 'ssl/tls' ? 'ssl' : p.toLowerCase())) }
        : {}),
      ...(params.exclude_requires_headless ? { exclude_requires_headless: true } : {}),
      ...(params.exclude_requires_interactsh ? { exclude_requires_interactsh: true } : {}),
      ...(params.exclude_requires_authentication ? { exclude_requires_authentication: true } : {}),
      ...(params.exclude_requires_variables ? { exclude_requires_variables: true } : {}),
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
  const items: NucleiTemplateItem[] = rawItems.map((t) => {
    const reqHeadless = Boolean(t.requires_headless);
    const reqOast = Boolean(t.requires_interactsh);
    const reqAuth = Boolean(t.requires_authentication);
    const reqVars = Boolean(t.requires_variables);
    const reqList: string[] = Array.isArray(t.requirements) ? t.requirements.map(String) : [];
    if (reqList.length === 0) {
      if (reqHeadless) reqList.push('Headless browser runtime');
      if (reqOast) reqList.push('Interactsh / OAST server');
      if (reqAuth) reqList.push('Authentication credentials');
      if (reqVars) reqList.push('Custom template variables');
    }
    const secRaw = String(t.security_status || '').toLowerCase();
    const secStatus: NucleiTemplateItem['securityStatus'] =
      secRaw === 'ineligible'
        ? 'Blocked'
        : secRaw === 'conditional' || t.is_safe === false
        ? 'Review'
        : 'Safe';
    const rawProtos = Array.isArray(t.protocols)
      ? t.protocols.map((p) => String(p).toLowerCase())
      : [String(t.protocol || 'http').toLowerCase()];
    const normalizedProtos = rawProtos as NucleiTemplateItem['protocols'];

    return {
      templateId: String(t.template_id || t.id || ''),
      name: String(t.name || t.template_id || 'Unnamed Template'),
      severity: normalizeSeverity(t.severity),
      protocols: normalizedProtos,
      tags: Array.isArray(t.tags) ? t.tags.map(String) : [],
      cveIds: Array.isArray(t.cve_ids) ? t.cve_ids.map(String) : [],
      securityStatus: secStatus,
      sequentialEligible: Boolean(t.sequential_eligible ?? true),
      independentEligible: Boolean(t.independent_eligible ?? true),
      engineValidationStatus: ((): NucleiTemplateItem['engineValidationStatus'] => {
        if (reqHeadless) return 'Requires Headless';
        if (reqOast) return 'OAST Deferred';
        if (reqAuth) return 'Auth Required';
        const vs = String(t.engine_validation_status || t.validation_status || 'Validated');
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
      requirements: reqList,
      requiresHeadless: reqHeadless,
      requiresInteractsh: reqOast,
      requiresAuthentication: reqAuth,
      requiresVariables: reqVars,
    };
  });
  const totalCount = Number(
    payload.total_count ?? payload.total_matching ?? payload.total ?? items.length
  );
  const page = Number(payload.page ?? params.page ?? 1);
  const pageSize = Number(payload.page_size ?? params.page_size ?? 50);
  const totalPages = Number(payload.total_pages ?? Math.max(1, Math.ceil(totalCount / Math.max(1, pageSize))));
  return {
    version_id: typeof payload.version_id === 'string' ? payload.version_id : undefined,
    upstream_version: typeof payload.upstream_version === 'string' ? payload.upstream_version : undefined,
    repository_status: typeof payload.repository_status === 'string' ? payload.repository_status : undefined,
    page,
    page_size: pageSize,
    total_pages: totalPages,
    total_matching: totalCount,
    total_available:
      payload.total_eligible !== undefined
        ? Number(payload.total_eligible)
        : payload.total_available !== undefined
        ? Number(payload.total_available)
        : undefined,
    items,
  };
}

export async function previewNucleiSelection(params: {
  version_id?: string;
  template_ids: string[];
  target?: string;
  page?: number;
  page_size?: number;
}): Promise<NucleiPreviewResponseDto> {
  const res = await fetchWithAuthRetry('/api/tools/nuclei/preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ...(params.version_id ? { version_id: params.version_id } : {}),
      template_ids: params.template_ids,
      ...(params.target && params.target.trim() ? { target: params.target.trim() } : {}),
      page: params.page ?? 1,
      page_size: params.page_size ?? 50,
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg =
      typeof payload.detail === 'string'
        ? payload.detail
        : payload.detail?.message || `HTTP ${res.status}`;
    throw new Error(msg);
  }
  return payload as NucleiPreviewResponseDto;
}

export async function fetchMatchingNucleiTemplateIds(
  params: Omit<NucleiTemplateQueryParams, 'page' | 'page_size' | 'sort_by'>
): Promise<{ template_ids: string[]; total_matching: number; max_selection_size: number; exceeds_selection_limit: boolean }> {
  const res = await fetchWithAuthRetry('/api/tools/nuclei/templates/matching-ids', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ...(params.version_id ? { version_id: params.version_id } : {}),
      ...(params.template_ids?.length ? { template_ids: params.template_ids } : {}),
      ...(params.name_search?.length ? { name_search: params.name_search } : {}),
      ...(params.cve_ids?.length ? { cve_ids: params.cve_ids } : {}),
      ...(params.tags?.length ? { tags: params.tags } : {}),
      ...(params.severities?.length ? { severities: params.severities } : {}),
      ...(params.protocols?.length
        ? { protocols: params.protocols.map((p) => (p.toLowerCase() === 'ssl/tls' ? 'ssl' : p.toLowerCase())) }
        : {}),
      ...(params.exclude_requires_headless ? { exclude_requires_headless: true } : {}),
      ...(params.exclude_requires_interactsh ? { exclude_requires_interactsh: true } : {}),
      ...(params.exclude_requires_authentication ? { exclude_requires_authentication: true } : {}),
      ...(params.exclude_requires_variables ? { exclude_requires_variables: true } : {}),
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      typeof payload.detail === 'string' ? payload.detail : payload.detail?.message || `HTTP ${res.status}`
    );
  }
  return {
    template_ids: Array.isArray(payload.template_ids) ? payload.template_ids.map(String) : [],
    total_matching: Number(payload.total_matching ?? 0),
    max_selection_size: Number(payload.max_selection_size ?? 2000),
    exceeds_selection_limit: Boolean(payload.exceeds_selection_limit),
  };
}

export interface NucleiSelectionStatsDto {
  version_id: string;
  total_matching: number;
  by_severity: Record<string, number>;
  by_protocol: Record<string, number>;
  requires_headless_count: number;
  requires_interactsh_count: number;
  requires_authentication_count: number;
  requires_variables_count: number;
}

export async function fetchNucleiSelectionStats(
  params: Omit<NucleiTemplateQueryParams, 'page' | 'page_size' | 'sort_by'>
): Promise<NucleiSelectionStatsDto> {
  const res = await fetchWithAuthRetry('/api/tools/nuclei/stats', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ...(params.version_id ? { version_id: params.version_id } : {}),
      ...(params.template_ids?.length ? { template_ids: params.template_ids } : {}),
      ...(params.name_search?.length ? { name_search: params.name_search } : {}),
      ...(params.cve_ids?.length ? { cve_ids: params.cve_ids } : {}),
      ...(params.tags?.length ? { tags: params.tags } : {}),
      ...(params.severities?.length ? { severities: params.severities } : {}),
      ...(params.protocols?.length
        ? { protocols: params.protocols.map((p) => (p.toLowerCase() === 'ssl/tls' ? 'ssl' : p.toLowerCase())) }
        : {}),
      ...(params.exclude_requires_headless ? { exclude_requires_headless: true } : {}),
      ...(params.exclude_requires_interactsh ? { exclude_requires_interactsh: true } : {}),
      ...(params.exclude_requires_authentication ? { exclude_requires_authentication: true } : {}),
      ...(params.exclude_requires_variables ? { exclude_requires_variables: true } : {}),
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      typeof payload.detail === 'string' ? payload.detail : payload.detail?.message || `HTTP ${res.status}`
    );
  }
  return {
    version_id: String(payload.version_id || ''),
    total_matching: Number(payload.total_matching ?? 0),
    by_severity: (payload.by_severity && typeof payload.by_severity === 'object' ? payload.by_severity : {}) as Record<string, number>,
    by_protocol: (payload.by_protocol && typeof payload.by_protocol === 'object' ? payload.by_protocol : {}) as Record<string, number>,
    requires_headless_count: Number(payload.requires_headless_count ?? 0),
    requires_interactsh_count: Number(payload.requires_interactsh_count ?? 0),
    requires_authentication_count: Number(payload.requires_authentication_count ?? 0),
    requires_variables_count: Number(payload.requires_variables_count ?? 0),
  };
}

export async function startBackendNucleiScan(
  target: string,
  templateIds: string[],
  versionId?: string,
  options?: { rateLimit?: number; concurrency?: number }
): Promise<{ scan_id: string; target: string; status: string }> {
  let resolvedVersionId = versionId;
  if (!resolvedVersionId) {
    const filters = await fetchNucleiCatalogFilters();
    resolvedVersionId = filters.version_id;
  }
  const safeRateLimit = Math.min(300, Math.max(1, Math.round(options?.rateLimit ?? 150) || 150));
  const safeConcurrency = Math.min(50, Math.max(1, Math.round(options?.concurrency ?? 25) || 25));
  const res = await fetchWithAuthRetry('/api/tools/nuclei/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      version_id: resolvedVersionId,
      target,
      template_ids: templateIds,
      rate_limit: safeRateLimit,
      concurrency: safeConcurrency,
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

function mapRawFindingRecord(
  item: Record<string, unknown>,
  scanId: string,
  idx: number,
  defaultSource = 'Nuclei'
): FindingItem {
  const strList = (v: unknown): string[] | undefined =>
    Array.isArray(v) ? v.map((x) => String(x)).filter(Boolean) : undefined;
  const optStr = (v: unknown): string | undefined =>
    v !== undefined && v !== null && String(v).trim() !== '' ? String(v) : undefined;
  const optNum = (v: unknown): number | undefined =>
    typeof v === 'number' && !Number.isNaN(v) ? v : undefined;

  const cveIds = strList(item.cve_ids);
  const cweIds = strList(item.cwe_ids);
  const toolSrc = optStr(item.source) || optStr(item.tool) || defaultSource;

  return {
    id: String(item.id || item.finding_id || `${defaultSource.toLowerCase()}-${scanId}-${idx}`),
    scanId,
    title: String(item.name || item.title || item.template_id || `${defaultSource} Finding`),
    description: String(item.description || item.info || item.owasp_category || `Detected by ${defaultSource}`),
    severity: normalizeSeverity(item.effective_severity || item.severity),
    asset: String(item.matched_at || item.url || item.affected_url || item.host || 'N/A'),
    sources: [toolSrc],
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
    scannerSeverity: optStr(item.scanner_severity),
    effectiveSeverity: optStr(item.effective_severity),
    severitySource: optStr(item.severity_source),
    isCisaKev: typeof item.is_cisa_kev === 'boolean' ? item.is_cisa_kev : undefined,
    kevDateAdded: optStr(item.kev_date_added),
    kevDueDate: optStr(item.kev_due_date),
    kevRansomwareUse: optStr(item.kev_ransomware_use),
    kevStatus: optStr(item.kev_status),
    epssScore: optNum(item.epss_score),
    epssPercentile: optNum(item.epss_percentile),
    epssDate: optStr(item.epss_date),
    epssStatus: optStr(item.epss_status),
    enrichmentStatus: optStr(item.enrichment_status),
    templateId: optStr(item.template_id),
    matcherName: optStr(item.matcher_name),
    extractedResults: strList(item.extracted_results),
    curlCommand: optStr(item.curl_command),
    parameter: optStr(item.parameter),
    httpMethod: optStr(item.method || item.http_method),
    wapitiLevel: optNum(item.wapiti_level ?? item.level),
    wapitiModule: optStr(
      item.wapiti_module ||
        item.module ||
        (item.source_evidence && typeof item.source_evidence === 'object'
          ? (item.source_evidence as Record<string, unknown>).module
          : undefined)
    ),
    wapitiWstg:
      strList(item.wapiti_wstg) ||
      strList(item.wstg) ||
      (item.source_evidence && typeof item.source_evidence === 'object'
        ? strList((item.source_evidence as Record<string, unknown>).wstg)
        : undefined),
    stage: toolSrc.toLowerCase(),
    evidenceRef: optStr(item.evidence) || optStr(item.matched_at) || optStr(item.http_request),
    remediation: optStr(item.remediation),
    remediationSource: 'Reference',
    detectedAt: String(item.timestamp || item.discovered_at || new Date().toISOString().slice(0, 16).replace('T', ' ')),
  };
}

export async function fetchBackendNucleiScanResultsFull(
  scanId: string
): Promise<{ raw: Record<string, unknown>; findings: FindingItem[] }> {
  const res = await fetchWithAuthRetry(`/api/tools/nuclei/scans/${encodeURIComponent(scanId)}/results`);
  const payload = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    const detail = payload.detail;
    if (detail && typeof detail === 'object') {
      const detObj = detail as Record<string, unknown>;
      const msg = String(detObj.message || `Nuclei scan failed (HTTP ${res.status}).`);
      return {
        raw: {
          scan_id: scanId,
          tool: 'nuclei',
          status: 'failed',
          error_message: msg,
          summary: msg,
          ...(detObj.template_lifecycle ? { template_lifecycle: detObj.template_lifecycle } : {}),
          ...(detObj.repository_version_id ? { repository_version_id: detObj.repository_version_id } : {}),
          findings: [],
        },
        findings: [],
      };
    }
    if (typeof detail === 'string' && detail.trim()) {
      return {
        raw: {
          scan_id: scanId,
          tool: 'nuclei',
          status: 'failed',
          error_message: detail,
          summary: detail,
          findings: [],
        },
        findings: [],
      };
    }
    return { raw: {}, findings: [] };
  }
  const rawList: Array<Record<string, unknown>> =
    (Array.isArray(payload.findings) && (payload.findings as Array<Record<string, unknown>>)) ||
    (Array.isArray(payload.results) && (payload.results as Array<Record<string, unknown>>)) ||
    [];
  return {
    raw: payload,
    findings: rawList.map((item, idx) => mapRawFindingRecord(item, scanId, idx, 'Nuclei')),
  };
}

export async function fetchBackendNucleiScanResults(scanId: string): Promise<FindingItem[]> {
  const full = await fetchBackendNucleiScanResultsFull(scanId);
  return full.findings;
}

export function extractStandaloneFindings(
  scanId: string,
  tool: ToolId,
  rawResults: Record<string, unknown>
): FindingItem[] {
  if (tool === 'wapiti' && Array.isArray(rawResults.findings)) {
    return (rawResults.findings as Array<Record<string, unknown>>).map((item, idx) =>
      mapRawFindingRecord(item, scanId, idx, 'Wapiti')
    );
  }
  if (tool === 'nuclei' && Array.isArray(rawResults.findings)) {
    return (rawResults.findings as Array<Record<string, unknown>>).map((item, idx) =>
      mapRawFindingRecord(item, scanId, idx, 'Nuclei')
    );
  }
  if (tool === 'origin' && Boolean(rawResults.waf_bypassed) && Array.isArray(rawResults.verified_origins)) {
    const wafProv = String(rawResults.waf_provider || 'WAF/CDN');
    const dom = String(rawResults.domain || rawResults.target || 'target');
    const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
    return (rawResults.verified_origins as Array<Record<string, unknown>>).map((item, idx) => {
      const ip = String(item.origin_ip || '');
      const sources = Array.isArray(item.leak_sources) ? item.leak_sources.map(String) : [];
      return {
        id: `origin-bypass-${scanId}-${idx}`,
        scanId,
        title: `Origin Server IP Exposure / WAF Bypass (${wafProv})`,
        description: `Origin server IP (${ip}) for ${dom} is directly reachable from the internet, bypassing ${wafProv}.${sources.length ? ` Leak sources: ${sources.join(', ')}.` : ''}`,
        severity: 'high',
        asset: ip ? `http://${ip}` : `https://${dom}`,
        sources: ['Origin Recon'],
        detectionStatus: 'Verified',
        cweId: 'CWE-200',
        cweIds: ['CWE-200'],
        owaspCategory: 'A05:2021 - Security Misconfiguration',
        stage: 'origin',
        evidenceRef: String(item.evidence || ip),
        remediation: `Restrict direct HTTP/HTTPS ingress on ${ip} to ${wafProv} IP ranges only (or enable Authenticated Origin Pulls / mTLS) and rotate the exposed origin IP.`,
        remediationSource: 'Reference',
        detectedAt: now,
      };
    });
  }
  return [];
}

export function extractStandaloneAssets(
  scanId: string,
  target: string,
  tool: ToolId,
  rawResults: Record<string, unknown>
): AssetItem[] {
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const items: AssetItem[] = [];
  const seen = new Set<string>();

  if (tool === 'subfinder') {
    const details = Array.isArray(rawResults.subdomain_details)
      ? (rawResults.subdomain_details as Array<Record<string, unknown>>)
      : [];
    const fallbackSubs = Array.isArray(rawResults.subdomains)
      ? (rawResults.subdomains as unknown[]).map(String)
      : [];
    const list =
      details.length > 0
        ? details
        : fallbackSubs.map((h) => ({ host: h, dns_status: 'unknown', category_label: 'Subdomain' }));

    list.forEach((entry, idx) => {
      const host = String(entry.host || '').trim();
      if (!host || seen.has(`dom:${host}`)) return;
      seen.add(`dom:${host}`);
      const ips = Array.isArray(entry.resolved_ips) ? entry.resolved_ips.map(String).filter(Boolean) : [];
      const srcs = Array.isArray(entry.sources) ? entry.sources.map(String).filter(Boolean) : [];
      const dnsSt = String(entry.dns_status || 'unknown');
      const cat = String(entry.category_label || entry.category || 'Subdomain');
      const isInternal = Boolean(entry.is_internal_ip);
      items.push({
        id: `indep-${scanId}-sub-${idx}`,
        scanId,
        target,
        type: 'domain',
        value: host,
        parentSource: srcs.length > 0 ? `${target} (${srcs.slice(0, 3).join(', ')})` : target,
        scopeStatus: isInternal ? 'third_party_passive' : 'in_scope_full',
        scopeReason: isInternal
          ? `Internal DNS Leak (${ips.join(', ')})`
          : `${cat} • DNS: ${dnsSt}`,
        discoveredStage: 'Subfinder',
        discoveredAt: now,
        hostIp: ips.length > 0 ? ips.join(', ') : undefined,
        technologies: srcs.length > 0 ? srcs : undefined,
      });
    });
    return items;
  }

  if (tool === 'naabu') {
    const details = Array.isArray(rawResults.port_details)
      ? (rawResults.port_details as Array<Record<string, unknown>>)
      : [];
    const fallbackPorts = Array.isArray(rawResults.open_ports)
      ? (rawResults.open_ports as unknown[]).map(String)
      : [];
    const list =
      details.length > 0
        ? details
        : fallbackPorts.map((ep) => {
            const cut = ep.lastIndexOf(':');
            return {
              host: cut > 0 ? ep.slice(0, cut) : target,
              port: cut > 0 ? ep.slice(cut + 1) : ep,
              protocol: 'tcp',
              service: 'TCP',
            };
          });

    list.forEach((entry, idx) => {
      const host = String(entry.host || target).trim();
      const portNum = Number(entry.port);
      const val = Number.isNaN(portNum) ? `${host}:${String(entry.port || '')}` : `${host}:${portNum}`;
      if (!val || seen.has(`prt:${val}`)) return;
      seen.add(`prt:${val}`);
      items.push({
        id: `indep-${scanId}-prt-${idx}`,
        scanId,
        target,
        type: 'host_port',
        value: val,
        scopeStatus: 'in_scope_full',
        scopeReason: String(entry.exposure_note || `${String(entry.service || 'TCP')} (${String(entry.risk_level || 'low')})`),
        discoveredStage: 'Naabu',
        discoveredAt: now,
        hostIp: entry.ip ? String(entry.ip) : undefined,
        port: Number.isNaN(portNum) ? undefined : portNum,
        protocol: entry.protocol ? String(entry.protocol) : 'tcp',
        service: entry.service ? String(entry.service) : undefined,
      });
    });
    return items;
  }

  if (tool === 'httpx') {
    const wt = Array.isArray(rawResults.web_targets)
      ? (rawResults.web_targets as Array<Record<string, unknown>>)
      : [];
    const fallbackUrls = Array.isArray(rawResults.active_urls)
      ? (rawResults.active_urls as unknown[]).map(String)
      : [];
    const list = wt.length > 0 ? wt : fallbackUrls.map((u) => ({ url: u }));

    list.forEach((entry, idx) => {
      const urlVal = String(entry.url || '').trim();
      if (!urlVal || seen.has(`web:${urlVal}`)) return;
      seen.add(`web:${urlVal}`);
      const isCdn = Boolean(entry.cdn || entry.cdn_name);
      const tech = Array.isArray(entry.tech)
        ? entry.tech.map(String)
        : Array.isArray(entry.technologies)
        ? entry.technologies.map(String)
        : undefined;
      const sc = typeof entry.status_code === 'number' ? entry.status_code : undefined;
      const portNum = entry.port !== undefined ? Number(entry.port) : undefined;
      items.push({
        id: `indep-${scanId}-web-${idx}`,
        scanId,
        target,
        type: 'web_service',
        value: urlVal,
        scopeStatus: isCdn ? 'third_party_passive' : 'in_scope_full',
        scopeReason: isCdn
          ? `CDN / Edge (${String(entry.cdn_name || 'Detected')})`
          : String(entry.webserver || 'Live Web Service'),
        discoveredStage: 'HTTPX',
        discoveredAt: now,
        hostIp: entry.host_ip ? String(entry.host_ip) : undefined,
        port: portNum && !Number.isNaN(portNum) ? portNum : undefined,
        statusCode: sc,
        title: entry.title ? String(entry.title) : undefined,
        technologies: tech,
      });
    });
    return items;
  }

  if (tool === 'kiterunner') {
    const eps = Array.isArray(rawResults.api_endpoints)
      ? (rawResults.api_endpoints as Array<Record<string, unknown>>)
      : [];
    eps.forEach((entry, idx) => {
      const val = String(entry.url || entry.path || '').trim();
      const method = String(entry.method || 'GET').toUpperCase();
      const key = `api:${method}:${val}`;
      if (!val || seen.has(key)) return;
      seen.add(key);
      const tags: string[] = [];
      if (entry.is_swagger_or_doc) tags.push('Swagger/Docs');
      if (entry.is_auth_endpoint) tags.push('Auth');
      if (entry.is_actuator) tags.push('Actuator');
      const sc = typeof entry.status_code === 'number' ? entry.status_code : undefined;
      const clen =
        typeof entry.content_length === 'number'
          ? entry.content_length
          : typeof entry.length === 'number'
          ? entry.length
          : undefined;
      items.push({
        id: `indep-${scanId}-api-${idx}`,
        scanId,
        target,
        type: 'api_endpoint',
        value: val,
        scopeStatus: 'in_scope_full',
        scopeReason: tags.length > 0 ? `Sensitive API (${tags.join(', ')})` : String(entry.category || 'API Endpoint'),
        discoveredStage: 'Kiterunner',
        discoveredAt: now,
        method,
        statusCode: sc,
        contentLength: clen,
      });
    });
    return items;
  }

  if (tool === 'origin') {
    const verified = Array.isArray(rawResults.verified_origins)
      ? (rawResults.verified_origins as Array<Record<string, unknown>>)
      : [];
    const currentIps = Array.isArray(rawResults.current_ips)
      ? (rawResults.current_ips as unknown[]).map(String).filter(Boolean)
      : [];
    const isBehindWaf = Boolean(rawResults.is_behind_waf);
    const wafProv = String(rawResults.waf_provider || (isBehindWaf ? 'WAF/CDN' : 'Direct Hosting'));

    verified.forEach((entry, idx) => {
      const ip = String(entry.origin_ip || '').trim();
      if (!ip || seen.has(`orig:${ip}`)) return;
      seen.add(`orig:${ip}`);
      const srcs = Array.isArray(entry.leak_sources) ? entry.leak_sources.map(String) : [];
      items.push({
        id: `indep-${scanId}-orig-${idx}`,
        scanId,
        target,
        type: 'web_service',
        value: `http://${ip}`,
        scopeStatus: 'in_scope_full',
        scopeReason: String(entry.evidence || `Verified Origin (${String(entry.confidence || 'HIGH')})`),
        discoveredStage: 'Origin Recon',
        discoveredAt: now,
        hostIp: ip,
        title: `Verified Origin (${String(entry.confidence || 'HIGH')})`,
        technologies: srcs.length > 0 ? srcs : [wafProv],
      });
    });

    currentIps.forEach((ip, idx) => {
      if (!ip || seen.has(`orig:${ip}`)) return;
      seen.add(`orig:${ip}`);
      items.push({
        id: `indep-${scanId}-edge-${idx}`,
        scanId,
        target,
        type: 'web_service',
        value: `https://${target}`,
        scopeStatus: isBehindWaf ? 'third_party_passive' : 'in_scope_full',
        scopeReason: isBehindWaf ? `Protected by ${wafProv} (${ip})` : `Direct Server IP (${ip})`,
        discoveredStage: 'Origin Recon',
        discoveredAt: now,
        hostIp: ip,
        title: isBehindWaf ? `WAF/CDN Edge (${ip})` : `Direct Server (${ip})`,
        technologies: [wafProv],
      });
    });
    return items;
  }

  // Wapiti or Nuclei: record the audited target web service asset
  const auditedUrl = String(rawResults.target_url || rawResults.target || target).trim();
  if (auditedUrl) {
    items.push({
      id: `indep-${scanId}-audit-0`,
      scanId,
      target,
      type: 'web_service',
      value: auditedUrl,
      scopeStatus: 'in_scope_full',
      scopeReason: String(rawResults.diagnosis_status || `Standalone ${tool} Audit`),
      discoveredStage: tool === 'wapiti' ? 'Wapiti' : 'Nuclei',
      discoveredAt: now,
      title: String(rawResults.diagnosis_status || (tool === 'wapiti' ? 'Wapiti DAST Target' : 'Nuclei Audit Target')),
      technologies: [tool === 'wapiti' ? 'Wapiti DAST' : 'Nuclei'],
    });
  }
  return items;
}

export async function saveStandaloneResultsToDb(
  tool: ToolId,
  target: string,
  results: Record<string, unknown>
): Promise<{ status: string; scan_id: string; already_persisted?: boolean; message: string }> {
  const res = await fetchWithAuthRetry('/api/tools/save-to-db', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tool, target, results }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      typeof payload.detail === 'string' ? payload.detail : payload.detail?.message || `HTTP ${res.status}`
    );
  }
  return payload as { status: string; scan_id: string; already_persisted?: boolean; message: string };
}

export async function refreshSecurityEnrichment(): Promise<Record<string, unknown>> {
  await Promise.all([
    fetchWithAuthRetry('/api/enrichment/sync-kev', { method: 'POST' }).catch(() => null),
    fetchWithAuthRetry('/api/enrichment/sync-epss', { method: 'POST' }).catch(() => null),
  ]);
  const statusRes = await fetchWithAuthRetry('/api/enrichment/status');
  const payload = await statusRes.json().catch(() => ({}));
  if (!statusRes.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${statusRes.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function fetchStandaloneToolStatus(scanId: string): Promise<Record<string, unknown>> {
  const res = await fetch(`/api/tools/${encodeURIComponent(scanId)}/status`, {
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function fetchStandaloneToolResults(scanId: string): Promise<Record<string, unknown>> {
  const res = await fetch(`/api/tools/${encodeURIComponent(scanId)}/results`, {
    headers: getAuthHeaders(),
  });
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
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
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
    fetch('/api/health', { headers: getAuthHeaders() }).catch(() => null),
    fetch('/api/tools/status', { headers: getAuthHeaders() }).catch(() => null),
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
  const res = await fetch('/api/tools/nuclei/versions', { headers: getAuthHeaders() });
  if (!res.ok) return [];
  const payload = await res.json().catch(() => ({}));
  return Array.isArray(payload.versions) ? payload.versions : Array.isArray(payload) ? payload : [];
}

export async function fetchBackendTemplatesStatus(): Promise<Record<string, unknown>> {
  const res = await fetch('/api/templates/status', { headers: getAuthHeaders() });
  if (!res.ok) return {};
  return (await res.json().catch(() => ({}))) as Record<string, unknown>;
}

export async function triggerBackendTemplatesUpdate(): Promise<Record<string, unknown>> {
  const res = await fetch('/api/templates/update', {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}
