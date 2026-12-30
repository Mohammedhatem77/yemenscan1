import {
  AdminLogRecord,
  AdminUserRecord,
  ArtifactItem,
  AssetItem,
  AuthUser,
  FindingItem,
  NucleiPreviewResponseDto,
  NucleiTemplateItem,
  ScanJobItem,
  ScopeStatus,
  SeverityLevel,
  StageAssetBreakdownItem,
  StageCoverageMetrics,
  StageDiagnostics,
  ToolId,
  UserRole,
  ToolReadinessItem,
  ToolsStatusSummary,
} from '../types/yemscan';
import { parseMultiTargetLines } from '../utils/security';

const CSRF_COOKIE_NAME = 'yemscan_csrf';
const LEGACY_LOCALSTORAGE_KEYS = [
  'yemenscan_access_token',
  'yemenscan_refresh_token',
  'yemenscan_user',
];

let _csrfTokenMemory: string | null = null;

function purgeLegacyLocalStorage(): void {
  try {
    if (typeof window === 'undefined') return;
    for (const key of LEGACY_LOCALSTORAGE_KEYS) {
      window.localStorage.removeItem(key);
    }
  } catch {
    // ignore storage errors
  }
}

function readCookie(name: string): string | null {
  try {
    if (typeof document === 'undefined' || !document.cookie) return null;
    const prefix = `${name}=`;
    const parts = document.cookie.split(';');
    for (const part of parts) {
      const trimmed = part.trim();
      if (trimmed.startsWith(prefix)) {
        return decodeURIComponent(trimmed.slice(prefix.length));
      }
    }
    return null;
  } catch {
    return null;
  }
}

export function setCsrfToken(token: string | null): void {
  _csrfTokenMemory = token && token.trim() ? token.trim() : null;
}

export function getCsrfToken(): string | null {
  const fromCookie = readCookie(CSRF_COOKIE_NAME);
  if (fromCookie) {
    _csrfTokenMemory = fromCookie;
    return fromCookie;
  }
  return _csrfTokenMemory;
}

export function clearAuthSession(): void {
  _csrfTokenMemory = null;
  purgeLegacyLocalStorage();
}

/**
 * Builds request headers for cookie-authenticated API calls.
 * Attaches `X-CSRF-Token` for CSRF protection; NEVER attaches JWT/Bearer headers
 * and NEVER reads authentication tokens from localStorage (IAM.3.7 & IAM.3.8).
 */
export function getAuthHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  const csrf = getCsrfToken();
  if (csrf) {
    headers['X-CSRF-Token'] = csrf;
  }
  return headers;
}

async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const res = await fetch(input, {
    ...init,
    credentials: 'include',
    headers: getAuthHeaders((init.headers as Record<string, string>) || {}),
  });
  const headerCsrf = res.headers.get('X-CSRF-Token');
  if (headerCsrf) {
    setCsrfToken(headerCsrf);
  }
  const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.pathname : input.url;
  if (
    res.status === 401 &&
    typeof window !== 'undefined' &&
    !urlStr.includes('/api/auth/login') &&
    !urlStr.includes('/api/auth/register') &&
    !urlStr.includes('/api/auth/me')
  ) {
    window.dispatchEvent(new CustomEvent('yemscan:session-expired'));
  }
  return res;
}

export interface BackendUserDto {
  id: number;
  username: string;
  email: string;
  full_name?: string | null;
  role: string;
  is_active: boolean;
  created_at?: string;
  updated_at?: string | null;
}

export interface LoginResponseDto {
  authenticated: boolean;
  csrf_token: string;
  session_expires_in_seconds: number;
  user: BackendUserDto;
}

export function mapBackendUserToAuthUser(u: BackendUserDto, fullNameOverride?: string): AuthUser {
  const displayName = (fullNameOverride || u.full_name || '').trim() || u.username;
  return {
    id: String(u.id),
    fullName: displayName,
    username: u.username,
    email: u.email,
    role: u.role === 'admin' ? 'admin' : 'user',
    status: u.is_active ? 'Active' : 'Disabled',
    createdAt: u.created_at ? u.created_at.slice(0, 16).replace('T', ' ') : '',
    updatedAt: u.updated_at ? u.updated_at.slice(0, 16).replace('T', ' ') : undefined,
  };
}

export async function loginWithBackend(
  usernameOrEmail: string,
  password: string
): Promise<LoginResponseDto> {
  purgeLegacyLocalStorage();
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username_or_email: usernameOrEmail, password }),
  });
  const rawText = await res.text().catch(() => '');
  let payload: Record<string, unknown> = {};
  try {
    payload = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {};
  } catch {
    payload = {};
  }
  if (!res.ok) {
    const retryAfter = res.headers.get('Retry-After');
    const isProxyOffline = res.status >= 500 && !payload.detail;
    const detail =
      typeof payload.detail === 'string'
        ? payload.detail
        : res.status === 429
        ? `Too many login attempts.${retryAfter ? ` Try again in ${retryAfter}s.` : ''}`
        : isProxyOffline
        ? 'Failed to fetch'
        : res.status === 401
        ? 'Invalid credentials'
        : res.status === 403
        ? 'Account is disabled'
        : `Service error (HTTP ${res.status})`;
    throw new Error(detail);
  }
  const data = payload as unknown as LoginResponseDto;
  if (data.csrf_token) {
    setCsrfToken(data.csrf_token);
  }
  return data;
}

export async function logoutWithBackend(): Promise<void> {
  try {
    await apiFetch('/api/auth/logout', { method: 'POST' });
  } catch {
    // Always clear client memory state even if network fails
  } finally {
    clearAuthSession();
  }
}

export async function logoutAllSessionsWithBackend(): Promise<void> {
  try {
    await apiFetch('/api/auth/logout-all', { method: 'POST' });
  } catch {
    // Always clear client memory state even if network fails
  } finally {
    clearAuthSession();
  }
}

export async function registerWithBackend(
  username: string,
  email: string,
  password: string,
  fullName?: string
): Promise<BackendUserDto> {
  const body: Record<string, string> = { username, email, password };
  if (fullName && fullName.trim()) {
    body.full_name = fullName.trim();
  }
  const res = await fetch('/api/auth/register', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const rawText = await res.text().catch(() => '');
  let payload: Record<string, unknown> = {};
  try {
    payload = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {};
  } catch {
    payload = {};
  }
  if (!res.ok) {
    if (res.status >= 500 && !payload.detail) {
      throw new Error('Failed to fetch');
    }
    let msg = `Registration failed (HTTP ${res.status})`;
    if (typeof payload.detail === 'string') {
      msg = payload.detail;
    } else if (Array.isArray(payload.detail) && (payload.detail[0] as Record<string, unknown>)?.msg) {
      msg = String((payload.detail[0] as Record<string, unknown>).msg);
    }
    throw new Error(msg);
  }
  return payload as unknown as BackendUserDto;
}

export async function fetchCurrentUser(): Promise<BackendUserDto> {
  purgeLegacyLocalStorage();
  const res = await apiFetch('/api/auth/me');
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  return payload as BackendUserDto;
}

export async function updateMyProfile(
  fullName: string,
  email?: string
): Promise<AuthUser> {
  const body: Record<string, string> = { full_name: fullName };
  if (email && email.trim()) {
    body.email = email.trim();
  }
  const res = await apiFetch('/api/auth/me/profile', {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    let msg = `Failed to update profile (HTTP ${res.status})`;
    if (typeof payload.detail === 'string') {
      msg = payload.detail;
    } else if (Array.isArray(payload.detail) && payload.detail[0]?.msg) {
      msg = String(payload.detail[0].msg);
    }
    throw new Error(msg);
  }
  return mapBackendUserToAuthUser(payload as BackendUserDto);
}

export async function changeMyPassword(
  currentPassword: string,
  newPassword: string,
  confirmPassword: string
): Promise<{ status: string; reauth_required: boolean; revoked_sessions: number; message?: string }> {
  const res = await apiFetch('/api/auth/change-password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      current_password: currentPassword,
      new_password: newPassword,
      confirm_password: confirmPassword,
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    let msg = `Failed to change password (HTTP ${res.status})`;
    if (typeof payload.detail === 'string') {
      msg = payload.detail;
    } else if (Array.isArray(payload.detail) && payload.detail[0]?.msg) {
      msg = String(payload.detail[0].msg);
    }
    throw new Error(msg);
  }
  clearAuthSession();
  return payload as { status: string; reauth_required: boolean; revoked_sessions: number; message?: string };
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
  created_at?: string;
  tool_statuses?: Record<string, string>;
  stage_output_counts?: Record<string, number>;
  stage_diagnostics?: Record<string, StageDiagnostics>;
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
  const res = await apiFetch('/api/scans/start', {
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
  const res = await apiFetch(endpointMap[tool], {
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

function normalizeStageDiagnosticsMap(
  raw: unknown
): Record<string, StageDiagnostics> | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const src = raw as Record<string, unknown>;
  const out: Record<string, StageDiagnostics> = {};
  for (const [k, v] of Object.entries(src)) {
    if (!v || typeof v !== 'object') continue;
    const item = v as Record<string, unknown>;
    const rawCov =
      item.coverage && typeof item.coverage === 'object'
        ? (item.coverage as Record<string, unknown>)
        : undefined;
    const coverage: StageCoverageMetrics | undefined = rawCov
      ? {
          plannedRequests:
            typeof rawCov.planned_requests === 'number'
              ? rawCov.planned_requests
              : typeof rawCov.plannedRequests === 'number'
              ? rawCov.plannedRequests
              : undefined,
          executedRequests:
            typeof rawCov.executed_requests === 'number'
              ? rawCov.executed_requests
              : typeof rawCov.executedRequests === 'number'
              ? rawCov.executedRequests
              : undefined,
          skippedRequests:
            typeof rawCov.skipped_requests === 'number'
              ? rawCov.skipped_requests
              : typeof rawCov.skippedRequests === 'number'
              ? rawCov.skippedRequests
              : undefined,
          failedRequests:
            typeof rawCov.failed_requests === 'number'
              ? rawCov.failed_requests
              : typeof rawCov.failedRequests === 'number'
              ? rawCov.failedRequests
              : undefined,
          coveragePct:
            typeof rawCov.coverage_pct === 'number' || rawCov.coverage_pct === null
              ? (rawCov.coverage_pct as number | null)
              : typeof rawCov.coveragePct === 'number' || rawCov.coveragePct === null
              ? (rawCov.coveragePct as number | null)
              : undefined,
          targetsTotal:
            typeof rawCov.targets_total === 'number'
              ? rawCov.targets_total
              : typeof rawCov.targetsTotal === 'number'
              ? rawCov.targetsTotal
              : undefined,
          targetsResponded:
            typeof rawCov.targets_responded === 'number'
              ? rawCov.targets_responded
              : typeof rawCov.targetsResponded === 'number'
              ? rawCov.targetsResponded
              : undefined,
          confirmed: typeof rawCov.confirmed === 'number' ? rawCov.confirmed : undefined,
          uncertain: typeof rawCov.uncertain === 'number' ? rawCov.uncertain : undefined,
          rejected: typeof rawCov.rejected === 'number' ? rawCov.rejected : undefined,
          uniquePorts:
            typeof rawCov.unique_ports === 'number'
              ? rawCov.unique_ports
              : typeof rawCov.uniquePorts === 'number'
              ? rawCov.uniquePorts
              : undefined,
          uniqueHosts:
            typeof rawCov.unique_hosts === 'number'
              ? rawCov.unique_hosts
              : typeof rawCov.uniqueHosts === 'number'
              ? rawCov.uniqueHosts
              : undefined,
          findingsCount:
            typeof rawCov.findings_count === 'number'
              ? rawCov.findings_count
              : typeof rawCov.findingsCount === 'number'
              ? rawCov.findingsCount
              : undefined,
          anomaliesCount:
            typeof rawCov.anomalies_count === 'number'
              ? rawCov.anomalies_count
              : typeof rawCov.anomaliesCount === 'number'
              ? rawCov.anomaliesCount
              : undefined,
        }
      : undefined;

    const rawBd = Array.isArray(item.asset_breakdown)
      ? item.asset_breakdown
      : Array.isArray(item.assetBreakdown)
      ? item.assetBreakdown
      : [];
    const assetBreakdown: StageAssetBreakdownItem[] = rawBd
      .filter((ab): ab is Record<string, unknown> => Boolean(ab && typeof ab === 'object'))
      .map((ab) => ({
        origin: String(ab.origin || ''),
        status: String(ab.status || ''),
        detail: String(ab.detail || ''),
        keptCount:
          typeof ab.kept_count === 'number'
            ? ab.kept_count
            : typeof ab.keptCount === 'number'
            ? ab.keptCount
            : undefined,
        rejectedCount:
          typeof ab.rejected_count === 'number'
            ? ab.rejected_count
            : typeof ab.rejectedCount === 'number'
            ? ab.rejectedCount
            : undefined,
        findingsCount:
          typeof ab.findings_count === 'number'
            ? ab.findings_count
            : typeof ab.findingsCount === 'number'
            ? ab.findingsCount
            : undefined,
      }));

    const rawReasons = Array.isArray(item.reasons) ? item.reasons.map(String) : undefined;
    const rawEv = Array.isArray(item.evidence_items)
      ? item.evidence_items.map(String)
      : Array.isArray(item.evidenceItems)
      ? item.evidenceItems.map(String)
      : undefined;

    out[k] = {
      stageKey: typeof item.stage_key === 'string' ? item.stage_key : typeof item.stageKey === 'string' ? item.stageKey : k,
      attemptCount:
        typeof item.attempt_count === 'number'
          ? item.attempt_count
          : typeof item.attemptCount === 'number'
          ? item.attemptCount
          : undefined,
      startedAt:
        typeof item.started_at === 'string'
          ? item.started_at
          : typeof item.startedAt === 'string'
          ? item.startedAt
          : undefined,
      finishedAt:
        typeof item.finished_at === 'string'
          ? item.finished_at
          : typeof item.finishedAt === 'string'
          ? item.finishedAt
          : undefined,
      durationSec:
        typeof item.duration_sec === 'number'
          ? item.duration_sec
          : typeof item.durationSec === 'number'
          ? item.durationSec
          : undefined,
      reasons: rawReasons,
      coverage,
      assetBreakdown,
      evidenceItems: rawEv,
      artifactsCount:
        typeof item.artifacts_count === 'number'
          ? item.artifacts_count
          : typeof item.artifactsCount === 'number'
          ? item.artifactsCount
          : undefined,
    };
  }
  return out;
}

export async function fetchBackendScanStatus(scanId: string): Promise<BackendScanStatusData> {
  const res = await apiFetch(`/api/scans/${encodeURIComponent(scanId)}/status`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok || !payload.data) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  const dto = payload.data as BackendScanStatusData;
  if (dto && typeof dto === 'object' && dto.stage_diagnostics) {
    dto.stage_diagnostics = normalizeStageDiagnosticsMap(dto.stage_diagnostics);
  }
  return dto;
}

async function fetchWithAuthRetry(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  return apiFetch(input, init);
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

export async function fetchSequentialScanArtifacts(scanId: string): Promise<ArtifactItem[]> {
  const res = await fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}/artifacts`);
  if (!res.ok) return [];
  const payload = await res.json().catch(() => ({}));
  const list = Array.isArray(payload.artifacts) ? payload.artifacts : [];
  return list.map((raw: Record<string, unknown>) => ({
    id: String(raw.id || ''),
    scanId: String(raw.scanId || scanId),
    stageKey: raw.stageKey ? String(raw.stageKey) : undefined,
    artifactType: (raw.artifactType as ArtifactItem['artifactType']) || 'Raw Output',
    toolStage: String(raw.toolStage || 'Normalizer'),
    fileFormat: (raw.fileFormat as ArtifactItem['fileFormat']) || 'JSON',
    fileName: raw.fileName ? String(raw.fileName) : undefined,
    description: raw.description ? String(raw.description) : undefined,
    size: String(raw.size || '0 B'),
    createdAt: String(raw.createdAt || ''),
    attempt: Number(raw.attempt || 1),
    contentHash: String(raw.contentHash || 'N/A'),
    protectionStatus:
      (raw.protectionStatus as ArtifactItem['protectionStatus']) || 'Redacted Copy',
    isSequentialBackend: true,
  }));
}

export async function fetchSequentialArtifactPreview(
  scanId: string,
  artifactId: string
): Promise<{ previewText: string; truncated: boolean; sizeBytes: number }> {
  const res = await fetchWithAuthRetry(
    `/api/scans/${encodeURIComponent(scanId)}/artifacts/${encodeURIComponent(artifactId)}/preview`
  );
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return {
    previewText: String(payload.preview_text || ''),
    truncated: Boolean(payload.truncated),
    sizeBytes: Number(payload.size_bytes || 0),
  };
}

export async function downloadSequentialArtifact(
  scanId: string,
  artifactId: string,
  fileName?: string
): Promise<void> {
  const res = await fetchWithAuthRetry(
    `/api/scans/${encodeURIComponent(scanId)}/artifacts/${encodeURIComponent(artifactId)}/download`,
    { method: 'GET' }
  );
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName || `${scanId}-${artifactId}.txt`;
  a.click();
  URL.revokeObjectURL(url);
}

function normalizeSeverity(raw: unknown): SeverityLevel {
  const s = String(raw || 'unknown').toLowerCase().trim();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') {
    return s;
  }
  if (s === 'informational') return 'info';
  return 'unknown';
}

function parseHostPort(raw: string, fallbackHost: string): { hostIp: string; port?: number; protocol: string } {
  const trimmed = raw.trim();
  if (/^\d+$/.test(trimmed)) {
    return { hostIp: fallbackHost, port: Number(trimmed), protocol: 'TCP' };
  }
  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon > 0) {
    const portPart = trimmed.slice(lastColon + 1);
    if (/^\d+$/.test(portPart)) {
      return {
        hostIp: trimmed.slice(0, lastColon).replace(/^\[|\]$/g, ''),
        port: Number(portPart),
        protocol: 'TCP',
      };
    }
  }
  return { hostIp: trimmed || fallbackHost, protocol: 'TCP' };
}

function resolveScopeStatus(rec: Record<string, unknown>): AssetItem['scopeStatus'] {
  const tag = String(rec.scope_tag || '').toLowerCase().trim();
  if (tag === 'external_redirect') return 'external_redirect';
  if (tag === 'third_party_passive' || rec.is_third_party) return 'third_party_passive';
  return 'in_scope_full';
}

function formatEvidenceRef(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    return trimmed || undefined;
  }
  if (Array.isArray(raw)) {
    const parts = raw
      .map((entry) => {
        if (typeof entry === 'string') return entry.trim();
        if (entry && typeof entry === 'object') {
          const obj = entry as Record<string, unknown>;
          return [obj.method, obj.path, obj.parameter ? `param=${obj.parameter}` : '', obj.info]
            .filter(Boolean)
            .join(' ');
        }
        return String(entry);
      })
      .filter(Boolean);
    return parts.length > 0 ? parts.join(' | ') : undefined;
  }
  if (typeof raw === 'object') {
    try {
      return JSON.stringify(raw);
    } catch {
      return undefined;
    }
  }
  return String(raw);
}

function mapBackendFindingItem(
  item: Record<string, unknown>,
  scanId: string,
  idx: number,
  defaultSource = 'Scanner'
): FindingItem {
  const strList = (v: unknown): string[] | undefined =>
    Array.isArray(v) ? v.map((x) => String(x)).filter(Boolean) : undefined;
  const optStr = (v: unknown): string | undefined =>
    v !== undefined && v !== null && String(v).trim() !== '' ? String(v) : undefined;
  const optNum = (v: unknown): number | undefined =>
    typeof v === 'number' && !Number.isNaN(v) ? v : undefined;

  const toolOrSource = optStr(item.source) || optStr(item.tool) || defaultSource;
  const cveIds = strList(item.cve_ids);
  const cweIds = strList(item.cwe_ids);
  const detRaw = String(item.detection_status || '').toLowerCase();
  const detectionStatus: FindingItem['detectionStatus'] =
    item.verified || detRaw === 'confirmed' || detRaw === 'verified' ? 'Verified' : 'Observed';

  return {
    id: String(item.id || item.finding_id || `fnd-${scanId}-${idx}`),
    scanId,
    title: String(item.title || item.name || item.template_id || 'Security Finding'),
    description: String(item.description || item.owasp_category || 'Detected security issue'),
    severity: normalizeSeverity(item.effective_severity || item.severity),
    asset: String(item.url || item.matched_at || item.affected_url || item.host || item.target || 'N/A'),
    sources: [toolOrSource],
    detectionStatus,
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
    stage: optStr(item.tool) || optStr(item.source) || defaultSource.toLowerCase(),
    evidenceRef: formatEvidenceRef(item.evidence) || optStr(item.matched_at) || optStr(item.http_request),
    remediation: optStr(item.remediation),
    remediationSource: 'Reference',
    detectedAt: String(
      item.discovered_at || item.timestamp || new Date().toISOString().slice(0, 16).replace('T', ' ')
    ),
  };
}

export function mapStandaloneResultsToData(
  scanId: string,
  tool: ToolId,
  target: string,
  resData: Record<string, unknown>
): {
  assets: AssetItem[];
  findings: FindingItem[];
  assetsCount: number;
  findingsCount: number;
} {
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const assets: AssetItem[] = [];
  const findings: FindingItem[] = [];

  if (tool === 'subfinder') {
    const subs = Array.isArray(resData.subdomains) ? resData.subdomains : [];
    subs.forEach((sub, idx) => {
      const val = String(sub || '').trim();
      if (!val) return;
      assets.push({
        id: `ast-${scanId}-sub-${idx}`,
        scanId,
        target,
        type: 'domain',
        value: val,
        parentSource: target,
        scopeStatus: 'in_scope_full',
        scopeReason: 'Discovered by independent Subfinder scan',
        discoveredStage: 'Subfinder',
        discoveredAt: now,
      });
    });
  } else if (tool === 'naabu') {
    const ports = Array.isArray(resData.open_ports) ? resData.open_ports : [];
    ports.forEach((portEntry, idx) => {
      const val = String(portEntry || '').trim();
      if (!val) return;
      const parsed = parseHostPort(val, target);
      assets.push({
        id: `ast-${scanId}-prt-${idx}`,
        scanId,
        target,
        type: 'host_port',
        value: val,
        hostIp: parsed.hostIp,
        port: parsed.port,
        protocol: parsed.protocol,
        scopeStatus: 'in_scope_full',
        scopeReason: 'Open port discovered by independent Naabu scan',
        discoveredStage: 'Naabu',
        discoveredAt: now,
      });
    });
  } else if (tool === 'httpx') {
    const webTargets = Array.isArray(resData.web_targets)
      ? (resData.web_targets as Array<Record<string, unknown>>)
      : [];
    if (webTargets.length > 0) {
      webTargets.forEach((rec, idx) => {
        const val = String(rec.url || rec.input || target);
        if (!val) return;
        const techs = Array.isArray(rec.tech)
          ? rec.tech.map(String)
          : Array.isArray(rec.technologies)
          ? rec.technologies.map(String)
          : undefined;
        assets.push({
          id: `ast-${scanId}-web-${idx}`,
          scanId,
          target,
          type: 'web_service',
          value: val,
          scopeStatus: resolveScopeStatus(rec),
          scopeReason: 'Probed by independent HTTPX scan',
          discoveredStage: 'HTTPX',
          discoveredAt: now,
          statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
          title: rec.title ? String(rec.title) : undefined,
          technologies: techs,
          contentLength: typeof rec.content_length === 'number' ? rec.content_length : undefined,
        });
      });
    } else if (Array.isArray(resData.active_urls)) {
      resData.active_urls.forEach((u, idx) => {
        const val = String(u || '').trim();
        if (!val) return;
        assets.push({
          id: `ast-${scanId}-web-${idx}`,
          scanId,
          target,
          type: 'web_service',
          value: val,
          scopeStatus: 'in_scope_full',
          scopeReason: 'Probed by independent HTTPX scan',
          discoveredStage: 'HTTPX',
          discoveredAt: now,
        });
      });
    }
  } else if (tool === 'kiterunner') {
    const eps = Array.isArray(resData.api_endpoints)
      ? (resData.api_endpoints as Array<Record<string, unknown>>)
      : [];
    eps.forEach((rec, idx) => {
      const val = String(rec.url || rec.path || target);
      if (!val) return;
      assets.push({
        id: `ast-${scanId}-api-${idx}`,
        scanId,
        target,
        type: 'api_endpoint',
        value: val,
        method: rec.method ? String(rec.method) : undefined,
        statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
        contentLength:
          typeof rec.content_length === 'number'
            ? rec.content_length
            : typeof rec.length === 'number'
            ? rec.length
            : undefined,
        scopeStatus: 'in_scope_full',
        scopeReason: 'Discovered by independent Kiterunner scan',
        discoveredStage: 'Kiterunner',
        discoveredAt: now,
      });
    });
  } else if (tool === 'wapiti' || tool === 'nuclei') {
    const rawFindings = Array.isArray(resData.findings)
      ? (resData.findings as Array<Record<string, unknown>>)
      : [];
    const srcLabel = tool === 'wapiti' ? 'Wapiti' : 'Nuclei';
    rawFindings.forEach((item, idx) => {
      findings.push(mapBackendFindingItem(item, scanId, idx, srcLabel));
    });
  }

  return {
    assets,
    findings,
    assetsCount: assets.length,
    findingsCount:
      findings.length || (typeof resData.total_findings === 'number' ? resData.total_findings : 0),
  };
}

export async function fetchBackendAssets(scanId: string, target: string): Promise<AssetItem[]> {
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const items: AssetItem[] = [];
  const seenKeys = new Set<string>();

  const [discRes, epRes, resFallback] = await Promise.all([
    apiFetch(`/api/scans/${encodeURIComponent(scanId)}/discovery`).catch(() => null),
    apiFetch(`/api/scans/${encodeURIComponent(scanId)}/endpoints`).catch(() => null),
    apiFetch(`/api/scans/${encodeURIComponent(scanId)}/results`).catch(() => null),
  ]);

  const disc = discRes && discRes.ok ? await discRes.json().catch(() => ({})) : null;
  const ep = epRes && epRes.ok ? await epRes.json().catch(() => ({})) : null;
  const fallbackPayload =
    resFallback && resFallback.ok ? await resFallback.json().catch(() => ({})) : null;

  const activeUrls: Array<Record<string, unknown>> = ep
    ? Array.isArray(ep.live_web_services)
      ? ep.live_web_services
      : Array.isArray(ep.active_urls)
      ? ep.active_urls
      : []
    : [];
  const fallbackList: Array<Record<string, unknown>> =
    fallbackPayload && Array.isArray(fallbackPayload.data) ? fallbackPayload.data : [];

  const hostScopeMap = new Map<
    string,
    { scopeStatus: ScopeStatus; provider?: string; cname?: string[]; redirectUrl?: string }
  >();
  const scopePriority = (st: ScopeStatus): number =>
    st === 'in_scope_full' ? 3 : st === 'third_party_passive' ? 2 : 1;

  const registerHostScope = (rec: Record<string, unknown>) => {
    const val = String(rec.url || rec.input || '').trim();
    if (!val) return;
    let hostname = '';
    try {
      hostname = new URL(val).hostname.toLowerCase().replace(/\.$/, '');
    } catch {
      hostname = '';
    }
    if (!hostname) return;
    const scopeStatus = resolveScopeStatus(rec);
    const provider = rec.provider ? String(rec.provider) : undefined;
    const cname = Array.isArray(rec.cname) ? rec.cname.map(String).filter(Boolean) : undefined;
    const redirectUrl =
      rec.redirect_url || rec.location || rec.final_url
        ? String(rec.redirect_url || rec.location || rec.final_url)
        : undefined;
    const prev = hostScopeMap.get(hostname);
    if (!prev || scopePriority(scopeStatus) > scopePriority(prev.scopeStatus)) {
      hostScopeMap.set(hostname, { scopeStatus, provider, cname, redirectUrl });
    }
  };
  activeUrls.forEach(registerHostScope);
  fallbackList.forEach(registerHostScope);

  if (disc) {
    const subdomains: unknown[] = Array.isArray(disc.subdomains) ? disc.subdomains : [];
    subdomains.forEach((sub, idx) => {
      const val = String(sub).trim();
      if (!val || seenKeys.has(`domain:${val}`)) return;
      seenKeys.add(`domain:${val}`);
      const hostInfo = hostScopeMap.get(val.toLowerCase().replace(/\.$/, ''));
      const scopeStatus: ScopeStatus = hostInfo?.scopeStatus || 'in_scope_full';
      const scopeReason =
        scopeStatus === 'third_party_passive'
          ? `Third-Party SaaS subdomain (${hostInfo?.provider || 'External Vendor'}) — Passive inventory only (Zero-Touch)`
          : scopeStatus === 'external_redirect'
          ? `Subdomain redirecting outside target scope -> ${hostInfo?.redirectUrl || 'External Domain'} — Passive inventory only`
          : hostInfo
          ? `Authorized target subdomain (${hostInfo.provider || 'Active web service'})`
          : 'Authorized target subdomain (passive DNS discovery — no HTTP/HTTPS service)';
      items.push({
        id: `ast-${scanId}-dom-${idx}`,
        scanId,
        target,
        type: 'domain',
        value: val,
        parentSource: target,
        scopeStatus,
        scopeReason,
        discoveredStage: 'Subfinder',
        discoveredAt: now,
        provider: hostInfo?.provider,
        cname: hostInfo?.cname,
        redirectUrl: hostInfo?.redirectUrl,
        dastAllowed: scopeStatus === 'in_scope_full',
      });
    });

    const ports: unknown[] = Array.isArray(disc.open_ports) ? disc.open_ports : [];
    ports.forEach((port, idx) => {
      const val = String(port).trim();
      if (!val || seenKeys.has(`port:${val}`)) return;
      seenKeys.add(`port:${val}`);
      const parsed = parseHostPort(val, target);
      const hostInfo = hostScopeMap.get((parsed.hostIp || '').toLowerCase().replace(/\.$/, ''));
      const scopeStatus: ScopeStatus = hostInfo?.scopeStatus || 'in_scope_full';
      const scopeReason =
        scopeStatus === 'third_party_passive'
          ? `Open port on Third-Party SaaS host (${hostInfo?.provider || 'External Vendor'}) — Excluded from active probing`
          : scopeStatus === 'external_redirect'
          ? `Open port on external-redirect host -> ${hostInfo?.redirectUrl || 'External Domain'} — Passive only`
          : 'Open port on authorized host (Naabu)';
      items.push({
        id: `ast-${scanId}-prt-${idx}`,
        scanId,
        target,
        type: 'host_port',
        value: val,
        hostIp: parsed.hostIp,
        port: parsed.port,
        protocol: parsed.protocol,
        scopeStatus,
        scopeReason,
        discoveredStage: 'Naabu',
        discoveredAt: now,
        provider: hostInfo?.provider,
        dastAllowed: scopeStatus === 'in_scope_full',
      });
    });
  }

  const pushWebServiceRecord = (rec: Record<string, unknown>, idx: number, idPrefix: string) => {
    const val = String(rec.url || rec.input || target).trim();
    if (!val || seenKeys.has(`web:${val}`)) return;
    seenKeys.add(`web:${val}`);
    const scopeStatus = resolveScopeStatus(rec);
    const provider = rec.provider ? String(rec.provider) : undefined;
    const hostingType = rec.hosting_type ? String(rec.hosting_type) : undefined;
    const cname = Array.isArray(rec.cname) ? rec.cname.map(String).filter(Boolean) : undefined;
    const redirectUrl =
      rec.redirect_url || rec.location || rec.final_url
        ? String(rec.redirect_url || rec.location || rec.final_url)
        : undefined;
    const scopeReason =
      scopeStatus === 'third_party_passive'
        ? `Third-Party SaaS (${provider || 'External Vendor'}${cname && cname.length > 0 ? ` • CNAME: ${cname[0]}` : ''}) — Excluded from active DAST (Zero-Touch)`
        : scopeStatus === 'external_redirect'
        ? `External Redirect -> ${redirectUrl || 'External Domain'} — Excluded from active DAST (Zero-Touch)`
        : `${provider || 'Authorized Target Origin'} — Eligible for active scanning`;
    items.push({
      id: `ast-${scanId}-${idPrefix}-${idx}`,
      scanId,
      target,
      type: 'web_service',
      value: val,
      scopeStatus,
      scopeReason,
      discoveredStage: 'HTTPX',
      discoveredAt: now,
      statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
      title: rec.title ? String(rec.title) : undefined,
      technologies: Array.isArray(rec.tech) ? rec.tech.map(String) : undefined,
      contentLength: typeof rec.content_length === 'number' ? rec.content_length : undefined,
      provider,
      hostingType,
      cname,
      redirectUrl,
      dastAllowed: scopeStatus === 'in_scope_full',
    });
  };

  if (ep) {
    activeUrls.forEach((rec, idx) => pushWebServiceRecord(rec, idx, 'web'));

    const apiEps: Array<Record<string, unknown>> = Array.isArray(ep.api_endpoints) ? ep.api_endpoints : [];
    apiEps.forEach((rec, idx) => {
      if (rec.classification === 'Rejected') return;
      const val = String(rec.url || rec.path || target).trim();
      const methodUp = String(rec.method || 'GET').toUpperCase();
      const dedupKey = `api:${methodUp}:${val}`;
      if (!val || seenKeys.has(dedupKey)) return;
      seenKeys.add(dedupKey);
      const apiClassification: 'Confirmed' | 'Uncertain' =
        rec.classification === 'Uncertain' ? 'Uncertain' : 'Confirmed';
      const apiReason = rec.classification_reason ? String(rec.classification_reason) : undefined;
      items.push({
        id: `ast-${scanId}-api-${idx}`,
        scanId,
        target,
        type: 'api_endpoint',
        value: val,
        method: methodUp,
        scopeStatus: 'in_scope_full',
        scopeReason:
          apiClassification === 'Uncertain'
            ? `Uncertain API candidate (${apiReason || 'unverified'}) — In-scope`
            : 'Confirmed in-scope API endpoint',
        discoveredStage: 'Kiterunner',
        discoveredAt: now,
        statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
        contentLength:
          typeof rec.content_length === 'number'
            ? rec.content_length
            : typeof rec.length === 'number'
            ? rec.length
            : undefined,
        dastAllowed: true,
        apiClassification,
        apiReason,
      });
    });
  }

  fallbackList.forEach((rec, idx) => pushWebServiceRecord(rec, idx, 'fb'));

  return items;
}

export async function fetchBackendFindings(scanId: string): Promise<FindingItem[]> {
  const res = await apiFetch(`/api/scans/${encodeURIComponent(scanId)}/vulnerabilities`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  const rawList: Array<Record<string, unknown>> =
    (Array.isArray(payload.vulnerabilities) && payload.vulnerabilities) ||
    (Array.isArray(payload.data) && payload.data) ||
    [];

  return rawList.map((item, idx) => mapBackendFindingItem(item, scanId, idx, 'Scanner'));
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
    const res = await apiFetch('/api/scans');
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
    const nRes = await apiFetch('/api/tools/nuclei/scans');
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
        const lifecycle =
          ns.template_lifecycle && typeof ns.template_lifecycle === 'object'
            ? (ns.template_lifecycle as Record<string, unknown>)
            : null;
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
          findingsCount: Number(ns.total_findings ?? ns.findings_count ?? lifecycle?.with_findings ?? 0),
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
  const res = await apiFetch('/api/tools/nuclei/filters');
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
  const normalizedProtocols = params.protocols?.map((p) =>
    p.toLowerCase() === 'ssl/tls' ? 'ssl' : p.toLowerCase()
  );
  const res = await apiFetch('/api/tools/nuclei/templates/query', {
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
      ...(normalizedProtocols?.length ? { protocols: normalizedProtocols } : {}),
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
    const execReq =
      t.execution_requirements && typeof t.execution_requirements === 'object'
        ? (t.execution_requirements as Record<string, unknown>)
        : null;
    const reqHeadless = Boolean(t.requires_headless ?? execReq?.requires_headless);
    const reqOast = Boolean(t.requires_interactsh ?? execReq?.requires_interactsh);
    const reqAuth = Boolean(t.requires_authentication ?? execReq?.requires_authentication);
    const reqVars = Boolean(t.requires_variables ?? execReq?.requires_variables);
    const reqList: string[] = Array.isArray(execReq?.labels)
      ? execReq.labels.map(String)
      : Array.isArray(t.requirements)
      ? t.requirements.map(String)
      : [];
    if (reqList.length === 0) {
      if (reqHeadless) reqList.push('Headless browser runtime');
      if (reqOast) reqList.push('Interactsh / OAST server');
      if (reqAuth) reqList.push('Authentication credentials');
      if (reqVars) reqList.push('Custom template variables');
    }
    const secRaw = String(t.security_status || '').toLowerCase();
    const secStatus: NucleiTemplateItem['securityStatus'] =
      secRaw === 'ineligible' || secRaw === 'blocked'
        ? 'Blocked'
        : secRaw === 'conditional' || secRaw === 'review' || t.is_safe === false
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
        const vs = String(t.engine_validation_status || t.validation_status || '').trim();
        if (
          vs === 'Requires Headless' ||
          vs === 'Requires DAST' ||
          vs === 'OAST Deferred' ||
          vs === 'Auth Required'
        ) {
          return vs;
        }
        if (reqHeadless) return 'Requires Headless';
        if (execReq?.is_dast) return 'Requires DAST';
        if (reqOast) return 'OAST Deferred';
        if (reqAuth) return 'Auth Required';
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
  const rawTotalAvailable = payload.total_eligible ?? payload.total_available;
  return {
    version_id: typeof payload.version_id === 'string' ? payload.version_id : undefined,
    upstream_version: typeof payload.upstream_version === 'string' ? payload.upstream_version : undefined,
    repository_status: typeof payload.repository_status === 'string' ? payload.repository_status : undefined,
    page,
    page_size: pageSize,
    total_pages: totalPages,
    total_matching: totalCount,
    total_available: rawTotalAvailable !== undefined ? Number(rawTotalAvailable) : undefined,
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
  const res = await apiFetch('/api/tools/nuclei/scans', {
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
  const res = await apiFetch(`/api/tools/nuclei/scans/${encodeURIComponent(scanId)}/status`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function fetchBackendNucleiScanResultsFull(
  scanId: string
): Promise<{ raw: Record<string, unknown>; findings: FindingItem[] }> {
  const res = await apiFetch(`/api/tools/nuclei/scans/${encodeURIComponent(scanId)}/results`);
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
    findings: rawList.map((item, idx) => mapBackendFindingItem(item, scanId, idx, 'Nuclei')),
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
      mapBackendFindingItem(item, scanId, idx, 'Wapiti')
    );
  }
  if (tool === 'nuclei' && Array.isArray(rawResults.findings)) {
    return (rawResults.findings as Array<Record<string, unknown>>).map((item, idx) =>
      mapBackendFindingItem(item, scanId, idx, 'Nuclei')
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
  results: Record<string, unknown>,
  scanId?: string
): Promise<{ status: string; scan_id: string; already_persisted?: boolean; message: string }> {
  const resolvedScanId =
    (scanId && scanId.trim()) ||
    (typeof results.scan_id === 'string' && results.scan_id.trim()) ||
    '';
  const res = await apiFetch('/api/tools/save-to-db', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scan_id: resolvedScanId, tool, target, results }),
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
    apiFetch('/api/enrichment/sync-kev', { method: 'POST' }).catch(() => null),
    apiFetch('/api/enrichment/sync-epss', { method: 'POST' }).catch(() => null),
  ]);
  const statusRes = await apiFetch('/api/enrichment/status');
  const payload = await statusRes.json().catch(() => ({}));
  if (!statusRes.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${statusRes.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function fetchStandaloneToolStatus(scanId: string): Promise<Record<string, unknown>> {
  const res = await apiFetch(`/api/tools/${encodeURIComponent(scanId)}/status`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function fetchStandaloneToolResults(scanId: string): Promise<Record<string, unknown>> {
  const res = await apiFetch(`/api/tools/${encodeURIComponent(scanId)}/results`);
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
  const res = await apiFetch(`/api/scans/${encodeURIComponent(scanId)}`, {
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

export async function fetchToolsReadiness(): Promise<ToolsStatusSummary> {
  const [healthRes, toolsRes] = await Promise.all([
    apiFetch('/api/health').catch(() => null),
    apiFetch('/api/tools/status').catch(() => null),
  ]);
  if (toolsRes && toolsRes.status === 401) {
    throw new Error('SESSION_EXPIRED');
  }
  const toolsData = (toolsRes && toolsRes.ok ? await toolsRes.json().catch(() => ({})) : {}) as Record<
    string,
    unknown
  >;
  const healthData = (healthRes && healthRes.ok ? await healthRes.json().catch(() => ({})) : {}) as Record<
    string,
    unknown
  >;

  const apiHealthy = Boolean((healthRes && healthRes.ok) || (toolsRes && toolsRes.ok));
  const dockerAvailable = Boolean(toolsData.docker_available);
  const dbHealthy = Boolean(
    healthData.database === 'connected' ||
      healthData.database === 'ok' ||
      healthData.status === 'healthy' ||
      (healthRes && healthRes.ok)
  );

  const rawTools = (toolsData.tools || {}) as Record<string, Record<string, unknown>>;
  const defaults: Array<{ id: ToolId; name: string; type: string }> = [
    { id: 'subfinder', name: 'Subfinder Recon', type: 'Subdomain Enumeration' },
    { id: 'naabu', name: 'Naabu Port Scan', type: 'Port Discovery' },
    { id: 'httpx', name: 'HTTPX Web Probe', type: 'Web & Tech Probing' },
    { id: 'kiterunner', name: 'Kiterunner API', type: 'API Route Discovery' },
    { id: 'nuclei', name: 'Nuclei Templates', type: 'Template Vulnerability Scan' },
    { id: 'wapiti', name: 'Wapiti DAST', type: 'Dynamic Security Testing' },
  ];

  const mapped = {} as Record<ToolId, ToolReadinessItem>;
  let readyCount = 0;

  for (const def of defaults) {
    const t = rawTools[def.id] || {};
    const ready = apiHealthy ? Boolean(t.ready ?? dockerAvailable) : false;
    if (ready) readyCount += 1;
    mapped[def.id] = {
      id: def.id,
      name: String(t.name || def.name),
      type: String(t.type || def.type),
      dockerImage: t.docker_image ? String(t.docker_image) : undefined,
      imagePresent: Boolean(t.image_present ?? ready),
      ready,
    };
  }

  return {
    apiHealthy,
    dbHealthy,
    dockerAvailable,
    readyCount: Number(toolsData.ready_tools_count ?? readyCount),
    totalCount: Number(toolsData.tools_count ?? 6),
    tools: mapped,
  };
}

export async function exportRawScanJson(
  scanId: string,
  fallbackData?: Record<string, unknown>
): Promise<void> {
  const res = await fetchWithAuthRetry(`/api/scans/${encodeURIComponent(scanId)}/export/json`, {
    method: 'GET',
  }).catch(() => null);

  let blob: Blob;
  if (res && res.ok) {
    blob = await res.blob();
  } else if (fallbackData) {
    blob = new Blob([JSON.stringify(fallbackData, null, 2)], { type: 'application/json' });
  } else {
    const payload = res ? await res.json().catch(() => ({})) : {};
    throw new Error(
      typeof payload.detail === 'string'
        ? payload.detail
        : `JSON export unavailable (${res ? `HTTP ${res.status}` : 'Network error'})`
    );
  }

  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `YemScan_ScanData_${scanId}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export function extractStandaloneEntities(
  scanId: string,
  target: string,
  tool: ToolId,
  resData: Record<string, unknown>
): { assets: AssetItem[]; findings: FindingItem[] } {
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const assets: AssetItem[] = [];
  const findings: FindingItem[] = [];
  const seen = new Set<string>();

  const subdomains =
    (Array.isArray(resData.subdomains) && resData.subdomains) ||
    (Array.isArray(resData.domains) && resData.domains) ||
    [];
  subdomains.forEach((sub, idx) => {
    const val = typeof sub === 'string' ? sub : String((sub as Record<string, unknown>)?.host || sub || '');
    if (!val || seen.has(`dom:${val}`)) return;
    seen.add(`dom:${val}`);
    assets.push({
      id: `ast-${scanId}-sub-${idx}`,
      scanId,
      target,
      type: 'domain',
      value: val,
      scopeStatus: 'in_scope_full',
      scopeReason: 'Discovered by standalone Subfinder',
      discoveredStage: 'Subfinder',
      discoveredAt: now,
    });
  });

  const ports =
    (Array.isArray(resData.open_ports) && resData.open_ports) ||
    (Array.isArray(resData.ports) && resData.ports) ||
    [];
  ports.forEach((prt, idx) => {
    const rec = typeof prt === 'object' && prt !== null ? (prt as Record<string, unknown>) : null;
    const val = rec ? `${rec.host || target}:${rec.port ?? ''}` : String(prt);
    if (!val || seen.has(`prt:${val}`)) return;
    seen.add(`prt:${val}`);
    assets.push({
      id: `ast-${scanId}-prt-${idx}`,
      scanId,
      target,
      type: 'host_port',
      value: val,
      port: rec && typeof rec.port === 'number' ? rec.port : undefined,
      scopeStatus: 'in_scope_full',
      scopeReason: 'Open port discovered by standalone Naabu',
      discoveredStage: 'Naabu',
      discoveredAt: now,
    });
  });

  const webList =
    (Array.isArray(resData.live_hosts) && resData.live_hosts) ||
    (Array.isArray(resData.active_urls) && resData.active_urls) ||
    (tool === 'httpx' && Array.isArray(resData.results) ? resData.results : []);
  webList.forEach((item, idx) => {
    const rec = typeof item === 'object' && item !== null ? (item as Record<string, unknown>) : { url: String(item) };
    const val = String(rec.url || rec.input || rec.host || '');
    if (!val || seen.has(`web:${val}`)) return;
    seen.add(`web:${val}`);
    assets.push({
      id: `ast-${scanId}-web-${idx}`,
      scanId,
      target,
      type: 'web_service',
      value: val,
      statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
      title: rec.title ? String(rec.title) : undefined,
      technologies: Array.isArray(rec.tech)
        ? rec.tech.map(String)
        : Array.isArray(rec.technologies)
        ? rec.technologies.map(String)
        : undefined,
      scopeStatus: rec.is_third_party ? 'third_party_passive' : 'in_scope_full',
      scopeReason: 'Probed by standalone HTTPX',
      discoveredStage: 'HTTPX',
      discoveredAt: now,
    });
  });

  const apiList =
    (Array.isArray(resData.api_endpoints) && resData.api_endpoints) ||
    (Array.isArray(resData.endpoints) && resData.endpoints) ||
    (tool === 'kiterunner' && Array.isArray(resData.results) ? resData.results : []);
  apiList.forEach((ep, idx) => {
    const rec = typeof ep === 'object' && ep !== null ? (ep as Record<string, unknown>) : { url: String(ep) };
    const val = String(rec.url || rec.path || rec.endpoint || '');
    if (!val || seen.has(`api:${val}`)) return;
    seen.add(`api:${val}`);
    assets.push({
      id: `ast-${scanId}-api-${idx}`,
      scanId,
      target,
      type: 'api_endpoint',
      value: val,
      statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
      method: rec.method ? String(rec.method) : undefined,
      scopeStatus: 'in_scope_full',
      scopeReason: 'Discovered by standalone Kiterunner',
      discoveredStage: 'Kiterunner',
      discoveredAt: now,
    });
  });

  const rawFindings =
    (Array.isArray(resData.findings) && resData.findings) ||
    (Array.isArray(resData.vulnerabilities) && resData.vulnerabilities) ||
    [];
  rawFindings.forEach((f, idx) => {
    const rec = typeof f === 'object' && f !== null ? (f as Record<string, unknown>) : { title: String(f) };
    findings.push({
      id: String(rec.id || `st-fnd-${scanId}-${idx}`),
      scanId,
      title: String(rec.title || rec.name || rec.category || `${tool.toUpperCase()} Detection`),
      description: String(rec.description || rec.info || 'Detected during standalone security scan'),
      severity: normalizeSeverity(rec.severity || rec.level),
      asset: String(rec.url || rec.matched_at || rec.path || target),
      sources: [tool.toUpperCase()],
      detectionStatus: 'Observed',
      cveId: rec.cve_id ? String(rec.cve_id) : undefined,
      cweId: rec.cwe_id ? String(rec.cwe_id) : undefined,
      remediation: rec.remediation || rec.solution ? String(rec.remediation || rec.solution) : undefined,
      remediationSource: 'Reference',
      evidenceRef: rec.parameter || rec.curl_command || rec.matched_at
        ? String(rec.curl_command || rec.matched_at || rec.parameter)
        : undefined,
      detectedAt: now,
    });
  });

  return { assets, findings };
}

export async function fetchBackendHealth(): Promise<{
  apiHealthy: boolean;
  dockerAvailable: boolean;
  dbHealthy: boolean;
}> {
  const [healthRes, toolsRes] = await Promise.all([
    apiFetch('/api/health').catch(() => null),
    apiFetch('/api/tools/status').catch(() => null),
  ]);
  const toolsData = toolsRes && toolsRes.ok ? await toolsRes.json().catch(() => ({})) : {};
  const healthData = healthRes && healthRes.ok ? await healthRes.json().catch(() => ({})) : {};
  return {
    apiHealthy: Boolean((healthRes && healthRes.ok) || (toolsRes && toolsRes.ok)),
    dockerAvailable: Boolean(toolsData.docker_available),
    dbHealthy: Boolean(
      healthData.database === 'connected' ||
        healthData.database === 'ok' ||
        healthData.status === 'healthy'
    ),
  };
}

export async function fetchBackendTemplateVersions(): Promise<Array<Record<string, unknown>>> {
  const res = await apiFetch('/api/tools/nuclei/versions');
  if (!res.ok) return [];
  const payload = await res.json().catch(() => ({}));
  return Array.isArray(payload.versions) ? payload.versions : Array.isArray(payload) ? payload : [];
}

export async function fetchBackendTemplatesStatus(): Promise<Record<string, unknown>> {
  const res = await apiFetch('/api/templates/status');
  if (!res.ok) return {};
  return (await res.json().catch(() => ({}))) as Record<string, unknown>;
}

export async function triggerBackendTemplatesUpdate(): Promise<Record<string, unknown>> {
  const res = await apiFetch('/api/templates/update', {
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
  const res = await apiFetch('/api/enrichment/status');
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentStatusResponseDto;
}

export async function syncCisaKev(asyncMode = false): Promise<EnrichmentSyncActionResponseDto> {
  const res = await apiFetch(`/api/enrichment/sync-kev?async_mode=${asyncMode ? 'true' : 'false'}`, {
    method: 'POST',
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentSyncActionResponseDto;
}

export async function syncFirstEpss(asyncMode = false): Promise<EnrichmentSyncActionResponseDto> {
  const res = await apiFetch(`/api/enrichment/sync-epss?async_mode=${asyncMode ? 'true' : 'false'}`, {
    method: 'POST',
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentSyncActionResponseDto;
}

export async function checkMitreCweVersion(): Promise<EnrichmentSyncActionResponseDto> {
  const res = await apiFetch('/api/enrichment/check-cwe-version', {
    method: 'POST',
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentSyncActionResponseDto;
}

export async function syncCweOwaspDataset(asyncMode = false): Promise<EnrichmentSyncActionResponseDto> {
  const res = await apiFetch(`/api/enrichment/sync-cwe-owasp?async_mode=${asyncMode ? 'true' : 'false'}`, {
    method: 'POST',
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as EnrichmentSyncActionResponseDto;
}

export function mapBackendUserToAdminUser(u: BackendUserDto): AdminUserRecord {
  const createdAt = u.created_at ? u.created_at.slice(0, 16).replace('T', ' ') : '';
  const updatedAt = u.updated_at ? u.updated_at.slice(0, 16).replace('T', ' ') : createdAt;
  return {
    userId: String(u.id),
    fullName: (u.full_name || '').trim() || u.username,
    username: u.username,
    email: u.email,
    role: u.role === 'admin' ? 'admin' : 'user',
    status: u.is_active ? 'Active' : 'Disabled',
    createdAt,
    updatedAt,
  };
}

export async function fetchBackendAdminUsers(params?: {
  q?: string;
  role?: string;
  status?: string;
}): Promise<AdminUserRecord[]> {
  const qs = new URLSearchParams();
  if (params?.q && params.q.trim()) qs.set('q', params.q.trim());
  if (params?.role && params.role !== 'all') qs.set('role', params.role);
  if (params?.status && params.status !== 'all') qs.set('status', params.status.toLowerCase());
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  const res = await fetchWithAuthRetry(`/api/admin/users${suffix}`);
  const payload = await res.json().catch(() => []);
  if (!res.ok) {
    const detail =
      payload && typeof payload === 'object' && 'detail' in payload && typeof payload.detail === 'string'
        ? payload.detail
        : `HTTP ${res.status}`;
    throw new Error(detail);
  }
  return Array.isArray(payload) ? (payload as BackendUserDto[]).map(mapBackendUserToAdminUser) : [];
}

export async function fetchBackendAdminUserDetail(userId: string): Promise<AdminUserRecord> {
  const res = await fetchWithAuthRetry(`/api/admin/users/${encodeURIComponent(userId)}`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  const base = mapBackendUserToAdminUser(payload as BackendUserDto);
  return {
    ...base,
    activeSessionsCount:
      typeof payload.active_sessions_count === 'number' ? payload.active_sessions_count : 0,
  };
}

export async function updateBackendUserRole(
  userId: string,
  role: UserRole
): Promise<AdminUserRecord> {
  const res = await fetchWithAuthRetry(`/api/admin/users/${encodeURIComponent(userId)}/role`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ role }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return mapBackendUserToAdminUser(payload as BackendUserDto);
}

export async function updateBackendUserStatus(
  userId: string,
  isActive: boolean
): Promise<AdminUserRecord> {
  const res = await fetchWithAuthRetry(`/api/admin/users/${encodeURIComponent(userId)}/status`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ is_active: isActive }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return mapBackendUserToAdminUser(payload as BackendUserDto);
}

export interface AdminSystemOverviewDto {
  checked_at: string;
  api: { status: string };
  database: {
    status: string;
    dialect: string;
    latency_ms: number | null;
    accounts: {
      total: number;
      active: number;
      disabled: number;
      admins: number;
      standard_users: number;
    };
    audit_events_count: number;
  };
  redis: {
    status: string;
    latency_ms: number | null;
    used_memory_human: string;
    connected_clients: number;
    active_sessions_count: number;
    celery_queue_depth: number | null;
  };
  celery: {
    status: string;
    active_workers: number;
    queue_depth: number | null;
    configured_concurrency_bound: number;
  };
  docker: { status: string; available: boolean };
  storage: {
    status: string;
    total_gb: number | null;
    used_gb: number | null;
    free_gb: number | null;
    used_percent: number | null;
  };
  tools: {
    checked: boolean;
    ready_count: number;
    total_count: number;
    tools: Array<{ id: string; name: string; ready: boolean; image: string }>;
  };
  nuclei_repository: {
    status: string;
    active_version_id: string | null;
    upstream_version: string | null;
    policy_version: string | null;
    versions_count: number;
    total_indexed: number;
    sequential_eligible: number;
    independent_eligible: number;
    ineligible: number;
    validated: number;
    update_status: string;
    last_updated_at: string | null;
  };
  isae: {
    status: string;
    provider_name: string;
    api_key_configured: boolean;
    external_ai_enabled: boolean;
    account_tier: string;
    default_model_id: string | null;
    artifact_encryption_status: string;
  };
}

export async function fetchAdminSystemOverview(): Promise<AdminSystemOverviewDto> {
  const res = await apiFetch('/api/admin/system/overview');
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as AdminSystemOverviewDto;
}

export interface AdminManagedSettingsDto {
  self_registration_enabled: boolean;
  session_idle_ttl_minutes: number;
  worker_queue_concurrency: number;
  nuclei_rate_limit: number;
  nuclei_concurrency: number;
}

export interface AdminSettingsResponseDto {
  settings: AdminManagedSettingsDto;
  bounds: Record<string, { min: number; max: number }>;
  read_only_invariants: {
    ssrf_scope_guard: string;
    ai_provider_name: string;
    ai_provider_configured: boolean;
    artifact_encryption_status: string;
    session_architecture: string;
    audit_log_immutability: string;
  };
  updated_at: string | null;
}

export async function fetchAdminSettings(): Promise<AdminSettingsResponseDto> {
  const res = await apiFetch('/api/admin/settings');
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as AdminSettingsResponseDto;
}

export async function updateAdminSettings(
  patch: Partial<AdminManagedSettingsDto>
): Promise<AdminSettingsResponseDto> {
  const res = await apiFetch('/api/admin/settings', {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(patch),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    let msg = `Failed to save settings (HTTP ${res.status})`;
    if (typeof payload.detail === 'string') msg = payload.detail;
    else if (Array.isArray(payload.detail) && payload.detail[0]?.msg) msg = String(payload.detail[0].msg);
    throw new Error(msg);
  }
  return payload as AdminSettingsResponseDto;
}

export interface AdminAuditLogsPageDto {
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: AdminLogRecord[];
}

export async function fetchAdminAuditLogs(params?: {
  category?: string;
  outcome?: string;
  q?: string;
  page?: number;
  pageSize?: number;
}): Promise<AdminAuditLogsPageDto> {
  const qs = new URLSearchParams();
  if (params?.category && params.category !== 'all') qs.set('category', params.category);
  if (params?.outcome && params.outcome !== 'all') qs.set('outcome', params.outcome);
  if (params?.q && params.q.trim()) qs.set('q', params.q.trim());
  qs.set('page', String(params?.page || 1));
  qs.set('page_size', String(params?.pageSize || 50));
  const res = await apiFetch(`/api/admin/audit-logs?${qs.toString()}`);
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  const rawItems = Array.isArray(payload.items) ? payload.items : [];
  const mapped: AdminLogRecord[] = rawItems.map((r: Record<string, unknown>) => ({
    eventId: String(r.event_id || ''),
    timestamp: String(r.timestamp || '').slice(0, 19).replace('T', ' '),
    category: (r.category as AdminLogRecord['category']) || 'Operational Events',
    eventType: String(r.event_type || ''),
    severity: (r.severity as AdminLogRecord['severity']) || 'Info',
    actor: String(r.actor || 'anonymous'),
    actorRole: (r.actor_role as string | null) ?? null,
    targetType: (r.target_type as string | null) ?? null,
    targetId: (r.target_id as string | null) ?? null,
    component: String(r.component || 'IAM'),
    outcome: (r.outcome as AdminLogRecord['outcome']) || 'Success',
    summary: String(r.summary || ''),
    ipAddress: (r.ip_address as string | null) ?? null,
    details: (r.details as Record<string, unknown>) || {},
  }));
  return {
    total: Number(payload.total || 0),
    page: Number(payload.page || 1),
    page_size: Number(payload.page_size || 50),
    total_pages: Number(payload.total_pages || 1),
    items: mapped,
  };
}

export interface AdminNucleiVersionDto {
  version_id: string;
  upstream_version: string;
  upstream_commit: string;
  policy_version: string | null;
  status: string;
  integrity_hash: string | null;
  error_message: string | null;
  created_at: string | null;
  published_at: string | null;
}

export interface AdminNucleiRepoDto {
  summary: AdminSystemOverviewDto['nuclei_repository'];
  update_status: Record<string, unknown>;
  versions: AdminNucleiVersionDto[];
  catalog_preview: Array<{
    template_id: string;
    name: string;
    severity: SeverityLevel;
    protocols: string[];
    tags: string[];
    cve_ids: string[];
    security_status: string;
    sequential_eligible: boolean;
    independent_eligible: boolean;
    engine_validation_status: string;
  }>;
}

export async function fetchAdminNucleiRepository(): Promise<AdminNucleiRepoDto> {
  const res = await apiFetch('/api/admin/nuclei/repository');
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as AdminNucleiRepoDto;
}

export async function triggerAdminNucleiUpdate(): Promise<Record<string, unknown>> {
  const res = await apiFetch('/api/admin/nuclei/repository/update', { method: 'POST' });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function verifyAdminNucleiVersion(versionId: string): Promise<{
  version_id: string;
  is_valid: boolean;
  file_count?: number;
  error?: string | null;
}> {
  const res = await apiFetch(
    `/api/admin/nuclei/repository/versions/${encodeURIComponent(versionId)}/verify`,
    { method: 'POST' }
  );
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as { version_id: string; is_valid: boolean; file_count?: number; error?: string | null };
}

export async function publishAdminNucleiVersion(versionId: string): Promise<AdminNucleiVersionDto> {
  const res = await apiFetch(
    `/api/admin/nuclei/repository/versions/${encodeURIComponent(versionId)}/publish`,
    { method: 'POST' }
  );
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as AdminNucleiVersionDto;
}
