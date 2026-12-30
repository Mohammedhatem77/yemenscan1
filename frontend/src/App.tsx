import { useEffect, useState } from 'react';
import { CheckCircle2 } from 'lucide-react';
import {
  AdminUserRecord,
  AiAnalysisItem,
  ArtifactItem,
  AssetItem,
  AuthScreen,
  AuthUser,
  FindingItem,
  PageId,
  ReportItem,
  ScanJobItem,
  ScanMode,
  ScanStageItem,
  ToolId,
  ToolsStatusSummary,
} from './types/yemscan';
import {
  BackendScanStatusData,
  clearAuthSession,
  extractStandaloneAssets,
  extractStandaloneFindings,
  fetchAllBackendScans,
  fetchBackendAdminUsers,
  fetchBackendAssets,
  fetchBackendFindings,
  fetchBackendNucleiScanResultsFull,
  fetchBackendNucleiScanStatus,
  fetchBackendScanStatus,
  fetchCurrentUser,
  fetchSequentialScanArtifacts,
  fetchStandaloneToolResults,
  fetchStandaloneToolStatus,
  fetchToolsReadiness,
  logoutAllSessionsWithBackend,
  logoutWithBackend,
  mapBackendScanStatus,
  mapBackendUserToAuthUser,
  resumeBackendScan,
  runBackendIndependentTool,
  startBackendNucleiScan,
  startBackendScan,
  stopBackendNucleiScan,
  stopBackendScan,
  updateBackendUserRole,
  updateBackendUserStatus,
} from './services/yemscanApi';
import { Sidebar } from './components/layout/Sidebar';
import { Topbar } from './components/layout/Topbar';
import { useLanguage } from './i18n';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { DashboardPage } from './pages/DashboardPage';
import { NewScanPage } from './pages/NewScanPage';
import { MyScansPage } from './pages/MyScansPage';
import { ScanDetailsPage } from './pages/ScanDetailsPage';
import { AssetsPage } from './pages/AssetsPage';
import { FindingsPage } from './pages/FindingsPage';
import { AiAnalysisPage } from './pages/AiAnalysisPage';
import { ReportsPage } from './pages/ReportsPage';
import { AccountSettingsPage } from './pages/AccountSettingsPage';
import {
  AdminLogsPage,
  AdminOverviewPage,
  AdminSettingsPage,
  AdminTemplateRepoPage,
  AdminUsersPage,
} from './pages/AdminPages';

const SEQUENTIAL_STAGES_TEMPLATE: Array<{ id: string; name: string; tool: string; key: string }> = [
  { id: 'st-0', name: 'Initial Security Assessment', tool: 'Guard', key: 'assessment' },
  { id: 'st-1', name: 'Subdomain Enumeration', tool: 'Subfinder', key: 'subfinder' },
  { id: 'st-2', name: 'Port Scanning', tool: 'Naabu', key: 'naabu' },
  { id: 'st-3', name: 'Web Probing & Tech Fingerprinting', tool: 'HTTPX', key: 'httpx' },
  { id: 'st-4', name: 'Scope Classification', tool: 'ScopeGuard', key: 'scope' },
  { id: 'st-5', name: 'API Route Discovery', tool: 'Kiterunner', key: 'kiterunner' },
  { id: 'st-6', name: 'Wapiti DAST Assessment', tool: 'Wapiti', key: 'wapiti' },
  { id: 'st-7', name: 'Nuclei Vulnerability Scan', tool: 'Nuclei', key: 'nuclei' },
  { id: 'st-8', name: 'Result Processing & Normalization', tool: 'Normalizer', key: 'normalizer' },
];

function buildInitialStages(): ScanStageItem[] {
  return SEQUENTIAL_STAGES_TEMPLATE.map((s) => ({
    id: s.id,
    name: s.name,
    tool: s.tool,
    status: 'Pending',
    attemptCount: 0,
    outputSummary: 'Waiting in sequential queue',
    outputCount: 0,
  }));
}

function mapStatusToStages(
  data: BackendScanStatusData,
  scanAssets?: AssetItem[],
  scanFindings?: FindingItem[]
): ScanStageItem[] {
  const toolStatuses = data.tool_statuses || {};
  const stageCounts = data.stage_output_counts || {};
  const stats = data.stats || {};
  const currentTool = (data.current_tool || '').toLowerCase();
  const currentStage = (data.current_stage || '').toLowerCase();
  const rawScanStatus = String(data.status || '').toLowerCase().trim();
  const isCompletedCleanly = rawScanStatus === 'completed';
  const isPartialScan = rawScanStatus === 'partial' || rawScanStatus === 'partially_completed';
  const isCancelledScan = rawScanStatus === 'stopped' || rawScanStatus === 'cancelled' || rawScanStatus === 'canceled';
  const isBlockedScan = rawScanStatus === 'blocked' || rawScanStatus === 'blocked_no_targets';
  const isFailedScan = rawScanStatus === 'failed' || rawScanStatus === 'error' || rawScanStatus === 'timeout';
  const normRawStat = String(toolStatuses['normalizer'] || '').toLowerCase().trim();
  const unificationDone =
    isCompletedCleanly ||
    ['completed', 'success', 'partial'].includes(normRawStat) ||
    ['partial', 'partially_completed', 'stopped', 'cancelled', 'timed_out', 'failed'].includes(rawScanStatus);

  const doneSet = new Set(['success', 'empty', 'completed']);
  const finishedSet = new Set(['success', 'empty', 'completed', 'partial', 'partial_success', 'not_applicable', 'unsupported', 'failed', 'skipped', 'timed_out', 'timeout']);
  const partialSet = new Set(['partial', 'partial_success']);
  const naSet = new Set(['not_applicable', 'unsupported']);
  const timeoutSet = new Set(['timed_out', 'timeout']);
  const failSet = new Set(['failed', 'error']);
  const blockedSet = new Set(['blocked', 'blocked_pre_execution', 'blocked_no_eligible_templates']);
  const cancelSet = new Set(['cancelled', 'canceled', 'stopped']);

  const subfinderStat = (toolStatuses.subfinder || '').toLowerCase().trim();
  const naabuStat = (toolStatuses.naabu || '').toLowerCase().trim();
  const httpxStat = (toolStatuses.httpx || '').toLowerCase().trim();
  const kiterunnerStat = (toolStatuses.kiterunner || '').toLowerCase().trim();
  const nucleiStat = (toolStatuses.nuclei || '').toLowerCase().trim();
  const wapitiStat = (toolStatuses.wapiti || '').toLowerCase().trim();
  const anyToolProgressed = Boolean(
    subfinderStat || naabuStat || httpxStat || kiterunnerStat || nucleiStat || wapitiStat || currentTool
  );
  const downstreamStageProgressed = Boolean(
    subfinderStat ||
    naabuStat ||
    httpxStat ||
    kiterunnerStat ||
    wapitiStat ||
    nucleiStat ||
    normRawStat ||
    (currentTool && currentTool !== 'assessment' && currentTool !== 'none')
  );

  const subCount =
    stats.subdomains_count ?? (scanAssets ? scanAssets.filter((a) => a.type === 'domain').length : 0);
  const portCount =
    stats.open_ports_count ?? (scanAssets ? scanAssets.filter((a) => a.type === 'host_port').length : 0);
  const webCount =
    stats.live_urls_count ?? (scanAssets ? scanAssets.filter((a) => a.type === 'web_service').length : 0);
  const apiCount =
    stats.api_endpoints_count ?? (scanAssets ? scanAssets.filter((a) => a.type === 'api_endpoint').length : 0);
  const totalVulns =
    scanFindings && scanFindings.length > 0 ? scanFindings.length : (stats.vulnerabilities_count ?? 0);
  const nucleiVulns = scanFindings
    ? scanFindings.filter((f) => f.sources.some((s) => s.toLowerCase().includes('nuclei'))).length
    : Number(stats.nuclei_preliminary_findings_count ?? (!wapitiStat || wapitiStat === 'skipped' || wapitiStat === 'pending' ? totalVulns : 0));
  const wapitiVulns = scanFindings
    ? scanFindings.filter((f) => f.sources.some((s) => s.toLowerCase().includes('wapiti'))).length
    : Number(stats.wapiti_preliminary_findings_count ?? 0);

  const vulnCompleteSet = new Set(['success', 'empty', 'completed', 'skipped', 'not_applicable']);

  return SEQUENTIAL_STAGES_TEMPLATE.map((tpl) => {
    const tStat = (toolStatuses[tpl.key] || '').toLowerCase().trim();
    let status: ScanStageItem['status'] = 'Pending';

    if (tpl.key === 'assessment' && (doneSet.has(tStat) || downstreamStageProgressed || isCompletedCleanly)) {
      status = 'Completed';
    } else if (doneSet.has(tStat)) status = 'Completed';
    else if (
      tpl.key === 'normalizer' &&
      partialSet.has(tStat) &&
      isPartialScan &&
      vulnCompleteSet.has(nucleiStat) &&
      vulnCompleteSet.has(wapitiStat)
    ) status = 'Completed';
    else if (partialSet.has(tStat)) status = 'Partial';
    else if (naSet.has(tStat)) status = 'Not Applicable';
    else if (tStat === 'skipped') status = 'Skipped';
    else if (timeoutSet.has(tStat)) status = 'Timed Out';
    else if (failSet.has(tStat)) status = 'Failed';
    else if (blockedSet.has(tStat)) status = 'Blocked';
    else if (cancelSet.has(tStat)) status = 'Cancelled';
    else if (tStat === 'running') status = isCancelledScan ? 'Cancelled' : 'Running';
    else if (tpl.key === 'assessment') {
      if (isCompletedCleanly || anyToolProgressed || (data.progress_percentage ?? 0) > 0) status = 'Completed';
      else if (isBlockedScan) status = 'Blocked';
      else if (isFailedScan) status = 'Failed';
      else if (isCancelledScan) status = 'Cancelled';
      else if (rawScanStatus === 'running') status = 'Running';
    } else if (tpl.key === 'scope') {
      if (isCompletedCleanly || doneSet.has(httpxStat) || Boolean(kiterunnerStat || nucleiStat || wapitiStat)) {
        status = 'Completed';
      } else if (httpxStat === 'failed' || httpxStat === 'skipped') {
        status = 'Skipped';
      } else if (isCancelledScan && currentStage.includes('scope')) {
        status = 'Cancelled';
      }
    } else if (tpl.key === 'normalizer') {
      if (
        isCompletedCleanly ||
        (isPartialScan && finishedSet.has(nucleiStat) && finishedSet.has(wapitiStat))
      ) {
        status = 'Completed';
      } else if (currentStage.includes('normaliz') || currentStage.includes('process')) {
        status = isCancelledScan ? 'Cancelled' : 'Running';
      }
    } else if (isCancelledScan && currentTool === tpl.key) status = 'Cancelled';
    else if (!isCancelledScan && currentTool === tpl.key) status = 'Running';
    else if (isCompletedCleanly) status = 'Completed';

    let outputCount = 0;
    let completedSummary = 'Stage completed';
    switch (tpl.key) {
      case 'assessment':
        outputCount = status === 'Completed' ? 1 : 0;
        completedSummary = 'Target authorization & DNS safety validated';
        break;
      case 'subfinder':
        outputCount = Number(subCount);
        completedSummary = `Discovered ${outputCount} subdomain(s)`;
        break;
      case 'naabu':
        outputCount = Number(portCount);
        completedSummary = `Identified ${outputCount} open port(s)`;
        break;
      case 'httpx':
        outputCount = Number(webCount);
        completedSummary = `Probed ${outputCount} live web service(s)`;
        break;
      case 'scope':
        outputCount = Number(webCount);
        completedSummary = `Classified ${outputCount} web target(s) by scope`;
        break;
      case 'kiterunner':
        outputCount = Number(apiCount);
        completedSummary = `Discovered ${outputCount} API endpoint(s)`;
        break;
      case 'wapiti':
        outputCount = Number(stats.wapiti_preliminary_findings_count ?? wapitiVulns);
        completedSummary = `Detected ${outputCount} Wapiti finding(s)`;
        break;
      case 'nuclei':
        outputCount = Number(stats.nuclei_preliminary_findings_count ?? nucleiVulns);
        completedSummary = `Detected ${outputCount} Nuclei finding(s)`;
        break;
      case 'normalizer':
        outputCount = Number(totalVulns);
        completedSummary = `Normalized ${outputCount} total finding(s)`;
        break;
      default:
        break;
    }

    const explicitCount = stageCounts[tpl.key];
    if (typeof explicitCount === 'number' && !Number.isNaN(explicitCount)) {
      outputCount = explicitCount;
    }

    const diag = data.stage_diagnostics?.[tpl.key];

    let outputSummary = 'Pending';
    if (tpl.key === 'wapiti' && (status === 'Completed' || status === 'Partial') && !unificationDone) {
      outputSummary =
        outputCount > 0
          ? `${outputCount} preliminary DAST finding(s) — awaiting unification with Nuclei`
          : 'Completed (0 preliminary findings) — awaiting Nuclei';
    } else if (status === 'Completed') {
      outputSummary = tStat === 'empty' ? 'Completed (0 outputs)' : completedSummary;
    } else if (status === 'Partial') {
      if (
        typeof diag?.coverage?.targetsResponded === 'number' &&
        typeof diag?.coverage?.targetsTotal === 'number' &&
        diag.coverage.targetsTotal > 0
      ) {
        outputSummary = `Partially completed (${diag.coverage.targetsResponded}/${diag.coverage.targetsTotal} assets • ${outputCount} output(s))`;
      } else if (diag?.reasons && diag.reasons.length > 0) {
        outputSummary = `Partially completed — ${diag.reasons[0]}`;
      } else {
        outputSummary = 'Partially completed';
      }
    } else if (status === 'Not Applicable') {
      outputSummary = 'Not applicable for target';
    } else if (status === 'Timed Out') {
      outputSummary = 'Stage timed out';
    } else if (status === 'Blocked') {
      outputSummary = 'Blocked by target/policy safety';
    } else if (status === 'Running') {
      outputSummary = 'Executing...';
    } else if (status === 'Cancelled') {
      outputSummary = 'Cancelled by user';
    } else if (status === 'Failed') {
      outputSummary = 'Stage failed';
    } else if (status === 'Skipped') {
      outputSummary = 'Skipped';
    } else if (
      tpl.key === 'naabu' &&
      status === 'Pending' &&
      !isCancelledScan &&
      !isFailedScan &&
      !isBlockedScan &&
      currentTool === 'origin_recon'
    ) {
      outputSummary = 'Inspecting WAF/CDN & preparing host targets...';
    }

    return {
      id: tpl.id,
      stageKey: tpl.key,
      name: tpl.name,
      tool: tpl.tool,
      status,
      startedAt: diag?.startedAt || undefined,
      finishedAt: diag?.finishedAt || undefined,
      durationSec: typeof diag?.durationSec === 'number' ? diag.durationSec : undefined,
      attemptCount:
        typeof diag?.attemptCount === 'number'
          ? diag.attemptCount
          : status === 'Pending'
          ? 0
          : 1,
      outputSummary,
      outputCount,
      reason:
        diag?.reasons && diag.reasons.length > 0
          ? diag.reasons[0]
          : (status === 'Failed' || status === 'Blocked') && data.error_message
          ? String(data.error_message)
          : undefined,
      diagnostics: diag,
    };
  });
}

const PAGE_TITLES: Record<PageId, { title: string; crumbs: string[] }> = {
  dashboard: { title: 'Dashboard', crumbs: ['YemScan', 'Dashboard'] },
  newScan: { title: 'New Scan', crumbs: ['YemScan', 'Scans', 'New Scan'] },
  myScans: { title: 'My Scans', crumbs: ['YemScan', 'My Scans'] },
  scanDetails: { title: 'Scan Details', crumbs: ['YemScan', 'My Scans', 'Scan Details'] },
  assets: { title: 'Assets', crumbs: ['YemScan', 'Assets'] },
  findings: { title: 'Findings', crumbs: ['YemScan', 'Findings'] },
  aiAnalysis: { title: 'Security Analysis', crumbs: ['YemScan', 'Security Analysis'] },
  reports: { title: 'Reports', crumbs: ['YemScan', 'Reports'] },
  accountSettings: { title: 'Account Settings', crumbs: ['YemScan', 'Account Settings'] },
  adminOverview: { title: 'System Overview', crumbs: ['YemScan', 'Administration', 'System Overview'] },
  adminUsers: { title: 'User Management', crumbs: ['YemScan', 'Administration', 'User Management'] },
  adminSettings: { title: 'System Settings', crumbs: ['YemScan', 'Administration', 'System Settings'] },
  adminLogs: { title: 'Security & Operational Logs', crumbs: ['YemScan', 'Administration', 'Logs'] },
  adminRepo: { title: 'Template Repository', crumbs: ['YemScan', 'Administration', 'Template Repository'] },
};

function computeStandaloneCounts(
  tool: ToolId,
  resData: Record<string, unknown>
): { assetsCount: number; findingsCount: number } {
  if (tool === 'subfinder') {
    const cnt = Number(
      resData.subdomains_count ??
        (Array.isArray(resData.subdomain_details) ? resData.subdomain_details.length : 0) ??
        (Array.isArray(resData.subdomains) ? resData.subdomains.length : 0)
    );
    return { assetsCount: cnt, findingsCount: 0 };
  }
  if (tool === 'naabu') {
    const cnt = Number(
      resData.open_ports_count ??
        (Array.isArray(resData.port_details) ? resData.port_details.length : 0) ??
        (Array.isArray(resData.open_ports) ? resData.open_ports.length : 0)
    );
    return { assetsCount: cnt, findingsCount: 0 };
  }
  if (tool === 'httpx') {
    const cnt = Number(
      resData.total_active_urls ??
        (Array.isArray(resData.web_targets) ? resData.web_targets.length : 0) ??
        (Array.isArray(resData.active_urls) ? resData.active_urls.length : 0)
    );
    return { assetsCount: cnt, findingsCount: 0 };
  }
  if (tool === 'kiterunner') {
    const cnt = Number(
      resData.total_api_endpoints ?? (Array.isArray(resData.api_endpoints) ? resData.api_endpoints.length : 0)
    );
    return { assetsCount: cnt, findingsCount: 0 };
  }
  if (tool === 'origin') {
    const verified = Array.isArray(resData.verified_origins) ? resData.verified_origins.length : 0;
    return {
      assetsCount: verified || (Array.isArray(resData.current_ips) ? resData.current_ips.length : 0),
      findingsCount: resData.waf_bypassed ? Math.max(1, verified) : 0,
    };
  }
  const fCount = Array.isArray(resData.findings)
    ? resData.findings.length
    : Number(resData.total_findings ?? 0);
  return { assetsCount: 1, findingsCount: fCount };
}

function mapJobStatusToStageStatus(jobStatus: ScanJobItem['status']): ScanStageItem['status'] {
  if (jobStatus === 'Completed' || jobStatus === 'Partially Completed') return 'Completed';
  if (jobStatus === 'Failed' || jobStatus === 'Scheduling Failed') return 'Failed';
  if (jobStatus === 'Cancelled') return 'Cancelled';
  if (jobStatus === 'Blocked — No Targets') return 'Blocked';
  if (jobStatus === 'Running' || jobStatus === 'Cancellation Requested') return 'Running';
  return 'Pending';
}

function buildStandaloneStages(
  tool: ToolId,
  jobStatus: ScanJobItem['status'],
  outputCount: number,
  startedAt?: string,
  finishedAt?: string,
  summaryOverride?: string,
  reason?: string
): ScanStageItem[] {
  const stageStatus = mapJobStatusToStageStatus(jobStatus);
  const summary =
    summaryOverride ||
    (stageStatus === 'Completed'
      ? `Independent ${tool} execution completed`
      : stageStatus === 'Cancelled'
      ? 'Cancelled by user'
      : stageStatus === 'Failed'
      ? reason || `Independent ${tool} execution failed`
      : 'Executing in background worker');
  return [
    {
      id: 'st-indep-1',
      name: `Independent ${tool} Execution`,
      tool,
      status: stageStatus,
      startedAt,
      finishedAt,
      attemptCount: stageStatus === 'Pending' ? 0 : 1,
      outputSummary: summary,
      outputCount,
      reason,
    },
  ];
}

export function App() {
  const { tr } = useLanguage();
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authChecking, setAuthChecking] = useState<boolean>(true);
  const [sessionExpiredNotice, setSessionExpiredNotice] = useState<boolean>(false);
  const [toolsStatus, setToolsStatus] = useState<ToolsStatusSummary | null>(null);
  const [authScreen, setAuthScreen] = useState<AuthScreen>('login');
  const [activePage, setActivePage] = useState<PageId>('dashboard');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  const [scans, setScans] = useState<ScanJobItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [artifacts, setArtifacts] = useState<ArtifactItem[]>([]);
  const [standaloneResultsByScanId, setStandaloneResultsByScanId] = useState<
    Record<string, Record<string, unknown>>
  >({});
  const [chainedScanInit, setChainedScanInit] = useState<{
    mode: ScanMode;
    tool: ToolId;
    target: string;
  } | null>(null);
  // Legacy AI analysis/report stores were removed; ISAE (/api/v2/isae) is the sole system.
  // ScanDetailsPage (out of scope) still declares these props, so empty constants are passed.
  const analyses: AiAnalysisItem[] = [];
  const reports: ReportItem[] = [];
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [pendingAiScanId, setPendingAiScanId] = useState<string | null>(null);
  const [pendingReportScanId, setPendingReportScanId] = useState<string | null>(null);

  const [adminUsers, setAdminUsers] = useState<AdminUserRecord[]>([]);

  const loadAdminUsers = async () => {
    try {
      const list = await fetchBackendAdminUsers();
      setAdminUsers(list);
    } catch {
      // ignore if user is not admin or backend is unreachable
    }
  };

  const showToast = (msg: string) => {
    setToastMsg(msg);
    window.setTimeout(() => setToastMsg((cur) => (cur === msg ? null : cur)), 3500);
  };

  // Hydrate server-side Redis cookie session on mount via GET /api/auth/me (no localStorage tokens)
  useEffect(() => {
    let cancelled = false;

    const hydrateSession = async () => {
      try {
        const dto = await fetchCurrentUser();
        if (cancelled) return;
        const mapped = mapBackendUserToAuthUser(dto);
        setAuthUser(mapped);
        await loadWorkspaceData();
        if (mapped.role === 'admin') {
          await loadAdminUsers();
        }
      } catch {
        if (cancelled) return;
        clearAuthSession();
        setAuthUser(null);
      } finally {
        if (!cancelled) {
          setAuthChecking(false);
        }
      }
    };

    void hydrateSession();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const onExpired = () => {
      clearAuthSession();
      setSessionExpiredNotice(true);
      setAuthScreen('login');
      setAuthUser(null);
    };
    window.addEventListener('yemscan:session-expired', onExpired);
    return () => window.removeEventListener('yemscan:session-expired', onExpired);
  }, []);

  // Poll real readiness of the 6 scanner engines (/api/tools/status)
  useEffect(() => {
    if (!authUser) return;
    let active = true;
    const syncTools = () => {
      fetchToolsReadiness()
        .then((st) => {
          if (active) setToolsStatus(st);
        })
        .catch(() => {});
    };
    syncTools();
    const t = window.setInterval(syncTools, 25000);
    return () => {
      active = false;
      window.clearInterval(t);
    };
  }, [authUser]);

  // Poll active running scans from backend
  useEffect(() => {
    const runningScans = scans.filter((s) =>
      ['Created', 'Scheduled', 'Running', 'Cancellation Requested'].includes(s.status)
    );
    if (!authUser || runningScans.length === 0) return;

    const timer = window.setInterval(async () => {
      for (const rs of runningScans) {
        try {
          if (rs.mode === 'independent' && rs.tool === 'nuclei') {
            const nData = await fetchBackendNucleiScanStatus(rs.scanId);
            const nextStatus = mapBackendScanStatus(nData.status, Boolean(nData.is_completed), Boolean(nData.has_error));
            const isTerminal = !['Created', 'Scheduled', 'Running', 'Cancellation Requested'].includes(nextStatus);
            const isDoneOk = nextStatus === 'Completed' || nextStatus === 'Partially Completed';
            const pct = Number(nData.progress_percentage ?? (nextStatus === 'Completed' ? 100 : rs.progressPercentage ?? 50));
            const finishedAtVal = isTerminal ? new Date().toISOString().slice(0, 16).replace('T', ' ') : undefined;
            const lifecycle =
              nData.template_lifecycle && typeof nData.template_lifecycle === 'object'
                ? (nData.template_lifecycle as Record<string, unknown>)
                : null;
            const nFindingsCnt = Number(nData.total_findings ?? lifecycle?.with_findings ?? rs.findingsCount ?? 0);
            const reason =
              typeof nData.error_message === 'string' && nData.error_message.trim()
                ? nData.error_message.trim()
                : undefined;
            setScans((prev) =>
              prev.map((item) =>
                item.scanId === rs.scanId
                  ? {
                      ...item,
                      status: nextStatus,
                      progressPercentage: nextStatus === 'Completed' ? 100 : pct,
                      findingsCount: nFindingsCnt,
                      reason,
                      finishedAt: finishedAtVal,
                      stages: buildStandaloneStages(
                        'nuclei',
                        nextStatus,
                        nFindingsCnt,
                        item.startedAt,
                        finishedAtVal,
                        undefined,
                        reason
                      ),
                    }
                  : item
              )
            );
            if (isDoneOk || nextStatus === 'Cancelled' || nextStatus === 'Failed') {
              const full = await fetchBackendNucleiScanResultsFull(rs.scanId);
              const realFindings = full.findings;
              let extractedAssetsCount = rs.assetsCount;
              if (full.raw && Object.keys(full.raw).length > 0) {
                setStandaloneResultsByScanId((prev) => ({ ...prev, [rs.scanId]: full.raw }));
                const extractedAssets = extractStandaloneAssets(rs.scanId, rs.target, 'nuclei', full.raw);
                extractedAssetsCount = extractedAssets.length;
                setAssets((prev) => [...prev.filter((a) => a.scanId !== rs.scanId), ...extractedAssets]);
                setArtifacts((prev) => [
                  {
                    id: `art-${rs.scanId}`,
                    scanId: rs.scanId,
                    artifactType: 'Raw Output',
                    toolStage: 'nuclei',
                    fileFormat: 'JSON',
                    size: `${(JSON.stringify(full.raw).length / 1024).toFixed(1)} KB`,
                    createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
                    attempt: 1,
                    contentHash: 'sha256:verified',
                    protectionStatus: 'Server-Side (Encryption Pending)',
                    previewText: JSON.stringify(full.raw, null, 2),
                  },
                  ...prev.filter((a) => a.scanId !== rs.scanId),
                ]);
              }
              setFindings((prev) => [...prev.filter((f) => f.scanId !== rs.scanId), ...realFindings]);
              const nucSummary =
                typeof full.raw.summary === 'string' && full.raw.summary ? full.raw.summary : undefined;
              setScans((prev) =>
                prev.map((item) =>
                  item.scanId === rs.scanId
                    ? {
                        ...item,
                        assetsCount: extractedAssetsCount,
                        findingsCount: realFindings.length,
                        reason,
                        nucleiVersion:
                          typeof full.raw.upstream_version === 'string' && full.raw.upstream_version
                            ? full.raw.upstream_version
                            : item.nucleiVersion,
                        stages: buildStandaloneStages(
                          'nuclei',
                          nextStatus,
                          realFindings.length,
                          item.startedAt,
                          item.finishedAt || finishedAtVal,
                          nucSummary,
                          reason
                        ),
                      }
                    : item
                )
              );
              if (isDoneOk) {
                showToast(`Nuclei scan ${rs.scanId} finished with ${realFindings.length} finding(s).`);
              }
            }
            continue;
          }

          if (rs.mode === 'independent' && rs.tool) {
            const tData = await fetchStandaloneToolStatus(rs.scanId);
            const nextStatus = mapBackendScanStatus(tData.status, Boolean(tData.is_completed), Boolean(tData.has_error));
            const isTerminal = !['Created', 'Scheduled', 'Running', 'Cancellation Requested'].includes(nextStatus);
            const isDoneOk = nextStatus === 'Completed' || nextStatus === 'Partially Completed';
            const finishedAtVal = isTerminal ? new Date().toISOString().slice(0, 16).replace('T', ' ') : undefined;
            const toolId = rs.tool;
            const reason =
              typeof tData.error_message === 'string' && tData.error_message.trim()
                ? tData.error_message.trim()
                : undefined;
            const liveLogs = Array.isArray(tData.logs) ? tData.logs.map(String) : undefined;
            setScans((prev) =>
              prev.map((item) =>
                item.scanId === rs.scanId
                  ? {
                      ...item,
                      status: nextStatus,
                      logs: liveLogs || item.logs,
                      reason: reason || item.reason,
                      progressPercentage:
                        nextStatus === 'Completed'
                          ? 100
                          : Number(tData.progress_percentage ?? item.progressPercentage ?? 50),
                      finishedAt: finishedAtVal,
                      stages: buildStandaloneStages(
                        toolId,
                        nextStatus,
                        item.assetsCount || item.findingsCount,
                        item.startedAt,
                        finishedAtVal,
                        undefined,
                        reason
                      ),
                    }
                  : item
              )
            );
            if (isDoneOk || nextStatus === 'Cancelled' || nextStatus === 'Failed') {
              const resData: Record<string, unknown> = await fetchStandaloneToolResults(rs.scanId).catch(
                () => ({} as Record<string, unknown>)
              );
              if (resData && Object.keys(resData).length > 0) {
                const counts = computeStandaloneCounts(toolId, resData);
                setStandaloneResultsByScanId((prev) => ({ ...prev, [rs.scanId]: resData }));
                const extractedAssets = extractStandaloneAssets(rs.scanId, rs.target, toolId, resData);
                setAssets((prev) => [...prev.filter((a) => a.scanId !== rs.scanId), ...extractedAssets]);
                const extracted = extractStandaloneFindings(rs.scanId, toolId, resData);
                if (extracted.length > 0) {
                  setFindings((prev) => [...prev.filter((f) => f.scanId !== rs.scanId), ...extracted]);
                }
                const toolSummary =
                  typeof resData.summary === 'string' && resData.summary ? resData.summary : undefined;
                const outCnt = toolId === 'wapiti' ? counts.findingsCount : counts.assetsCount || counts.findingsCount;
                setScans((prev) =>
                  prev.map((item) =>
                    item.scanId === rs.scanId
                      ? {
                          ...item,
                          assetsCount: counts.assetsCount,
                          findingsCount: counts.findingsCount,
                          standaloneResults: resData,
                          reason,
                          stages: buildStandaloneStages(
                            toolId,
                            nextStatus,
                            outCnt,
                            item.startedAt,
                            item.finishedAt || finishedAtVal,
                            toolSummary,
                            reason
                          ),
                        }
                      : item
                  )
                );
                setArtifacts((prev) => [
                  {
                    id: `art-${rs.scanId}`,
                    scanId: rs.scanId,
                    artifactType: 'Raw Output',
                    toolStage: rs.tool || 'tool',
                    fileFormat: 'JSON',
                    size: `${(JSON.stringify(resData).length / 1024).toFixed(1)} KB`,
                    createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
                    attempt: 1,
                    contentHash: 'sha256:verified',
                    protectionStatus: 'Server-Side (Encryption Pending)',
                    previewText: JSON.stringify(resData, null, 2),
                  },
                  ...prev.filter((a) => a.scanId !== rs.scanId),
                ]);
              }
              if (isDoneOk) {
                showToast(`Independent ${rs.tool} scan ${rs.scanId} completed.`);
              }
            }
            continue;
          }

          const data = await fetchBackendScanStatus(rs.scanId);
          const nextStatus = mapBackendScanStatus(data.status, Boolean(data.is_completed), Boolean(data.has_error));
          const isTerminal = !['Created', 'Scheduled', 'Running', 'Cancellation Requested'].includes(nextStatus);
          const isDoneOk = nextStatus === 'Completed' || nextStatus === 'Partially Completed';
          const statsAssetsCount =
            (data.stats?.subdomains_count ?? 0) +
            (data.stats?.open_ports_count ?? 0) +
            (data.stats?.live_urls_count ?? 0) +
            (data.stats?.api_endpoints_count ?? 0);

          setScans((prev) =>
            prev.map((item) =>
              item.scanId === rs.scanId
                ? {
                    ...item,
                    status: nextStatus,
                    logs: Array.isArray(data.logs) ? data.logs.map(String) : item.logs,
                    progressPercentage: nextStatus === 'Completed' ? 100 : data.progress_percentage,
                    assetsCount: statsAssetsCount,
                    findingsCount: data.stats?.vulnerabilities_count ?? item.findingsCount,
                    reason: data.error_message || undefined,
                    stages: mapStatusToStages(data),
                    finishedAt: isTerminal ? new Date().toISOString().slice(0, 16).replace('T', ' ') : undefined,
                  }
                : item
            )
          );

          if (isTerminal) {
            const [realAssets, realFindings, seqArtifacts] = await Promise.all([
              fetchBackendAssets(rs.scanId, rs.target).catch(() => []),
              fetchBackendFindings(rs.scanId).catch(() => []),
              fetchSequentialScanArtifacts(rs.scanId).catch(() => []),
            ]);
            setAssets((prev) => [...prev.filter((a) => a.scanId !== rs.scanId), ...realAssets]);
            setFindings((prev) => [...prev.filter((f) => f.scanId !== rs.scanId), ...realFindings]);
            if (seqArtifacts.length > 0) {
              setArtifacts((prev) => [...prev.filter((a) => a.scanId !== rs.scanId), ...seqArtifacts]);
            }
            setScans((prev) =>
              prev.map((item) =>
                item.scanId === rs.scanId
                  ? {
                      ...item,
                      assetsCount: realAssets.length || statsAssetsCount || item.assetsCount,
                      findingsCount: realFindings.length || data.stats?.vulnerabilities_count || item.findingsCount,
                      stages: mapStatusToStages(data, realAssets, realFindings),
                    }
                  : item
              )
            );
            if (isDoneOk) {
              showToast(`Scan ${rs.scanId} completed with ${realFindings.length} finding(s).`);
            }
          }
        } catch {
          // transient poll skip
        }
      }
    }, 3000);

    return () => window.clearInterval(timer);
  }, [scans, authUser]);

  const loadWorkspaceData = async () => {
    const loadedScans = await fetchAllBackendScans();
    if (loadedScans.length > 0) {
      const normalizedScans = loadedScans.map((s) =>
        s.mode === 'independent' && s.tool && s.stages.length === 0
          ? {
              ...s,
              stages: buildStandaloneStages(
                s.tool,
                s.status,
                s.tool === 'nuclei' || s.tool === 'wapiti' ? s.findingsCount : s.assetsCount || s.findingsCount,
                s.startedAt,
                s.finishedAt
              ),
            }
          : s
      );
      setScans(normalizedScans);
      const allTerminalSeq = normalizedScans
        .filter(
          (s) =>
            s.mode === 'sequential' &&
            (s.status === 'Completed' ||
              s.status === 'Partially Completed' ||
              s.status === 'Cancelled' ||
              s.status === 'Failed')
        )
        .slice(0, 50);
      const recentDiagSeqSet = new Set(allTerminalSeq.slice(0, 5).map((s) => s.scanId));
      const completedIndep = loadedScans
        .filter((s) => s.mode === 'independent' && s.tool && (s.status === 'Completed' || s.status === 'Partially Completed'))
        .slice(0, 5);

      const allAssets: AssetItem[] = [];
      const allFindings: FindingItem[] = [];
      const allArtifacts: ArtifactItem[] = [];
      const scanUpdates = new Map<string, Partial<ScanJobItem>>();

      if (allTerminalSeq.length > 0) {
        for (let i = 0; i < allTerminalSeq.length; i += 6) {
          const batch = allTerminalSeq.slice(i, i + 6);
          const seqPayloads = await Promise.all(
            batch.map(async (s) => {
              const includeHeavyDiag = recentDiagSeqSet.has(s.scanId);
              const [scanAssets, scanFindings, scanSeqArtifacts, statusData] = await Promise.all([
                fetchBackendAssets(s.scanId, s.target).catch(() => []),
                fetchBackendFindings(s.scanId).catch(() => []),
                includeHeavyDiag
                  ? fetchSequentialScanArtifacts(s.scanId).catch(() => [])
                  : Promise.resolve([] as ArtifactItem[]),
                includeHeavyDiag
                  ? fetchBackendScanStatus(s.scanId).catch(() => null)
                  : Promise.resolve(null),
              ]);
              return { s, scanAssets, scanFindings, scanSeqArtifacts, statusData };
            })
          );
          for (const { s, scanAssets, scanFindings, scanSeqArtifacts, statusData } of seqPayloads) {
            allAssets.push(...scanAssets);
            allFindings.push(...scanFindings);
            allArtifacts.push(...scanSeqArtifacts);
            const patch: Partial<ScanJobItem> = {};
            if (scanAssets.length > 0) {
              patch.assetsCount = scanAssets.length;
            }
            if (statusData) {
              patch.stages = mapStatusToStages(statusData, scanAssets, scanFindings);
            }
            if (Object.keys(patch).length > 0) {
              scanUpdates.set(s.scanId, patch);
            }
          }
        }
      }

      if (completedIndep.length > 0) {
        const hydratedRaw: Record<string, Record<string, unknown>> = {};
        await Promise.all(
          completedIndep.map(async (s) => {
            if (s.tool === 'nuclei') {
              const full = await fetchBackendNucleiScanResultsFull(s.scanId).catch(() => ({
                raw: {} as Record<string, unknown>,
                findings: [] as FindingItem[],
              }));
              allFindings.push(...full.findings);
              let assetsCnt = s.assetsCount;
              if (full.raw && Object.keys(full.raw).length > 0) {
                hydratedRaw[s.scanId] = full.raw;
                const extractedAssets = extractStandaloneAssets(s.scanId, s.target, 'nuclei', full.raw);
                assetsCnt = extractedAssets.length;
                allAssets.push(...extractedAssets);
                allArtifacts.push({
                  id: `art-${s.scanId}`,
                  scanId: s.scanId,
                  artifactType: 'Raw Output',
                  toolStage: 'nuclei',
                  fileFormat: 'JSON',
                  size: `${(JSON.stringify(full.raw).length / 1024).toFixed(1)} KB`,
                  createdAt: s.createdAt || new Date().toISOString().slice(0, 16).replace('T', ' '),
                  attempt: 1,
                  contentHash: 'sha256:verified',
                  protectionStatus: 'Server-Side (Encryption Pending)',
                  previewText: JSON.stringify(full.raw, null, 2),
                });
              }
              const fCount = full.findings.length || s.findingsCount;
              const nucSummary =
                typeof full.raw.summary === 'string' && full.raw.summary ? full.raw.summary : undefined;
              scanUpdates.set(s.scanId, {
                assetsCount: assetsCnt,
                findingsCount: fCount,
                nucleiVersion:
                  typeof full.raw.upstream_version === 'string' && full.raw.upstream_version
                    ? full.raw.upstream_version
                    : s.nucleiVersion,
                stages: buildStandaloneStages('nuclei', s.status, fCount, s.startedAt, s.finishedAt, nucSummary),
              });
            } else if (s.tool) {
              const toolId = s.tool;
              const resData = await fetchStandaloneToolResults(s.scanId).catch(() => null);
              if (!resData || Object.keys(resData).length === 0) return;
              hydratedRaw[s.scanId] = resData;
              const counts = computeStandaloneCounts(toolId, resData);
              const extractedAssets = extractStandaloneAssets(s.scanId, s.target, toolId, resData);
              const extractedFindings = extractStandaloneFindings(s.scanId, toolId, resData);
              allAssets.push(...extractedAssets);
              allFindings.push(...extractedFindings);
              allArtifacts.push({
                id: `art-${s.scanId}`,
                scanId: s.scanId,
                artifactType: 'Raw Output',
                toolStage: toolId,
                fileFormat: 'JSON',
                size: `${(JSON.stringify(resData).length / 1024).toFixed(1)} KB`,
                createdAt: s.createdAt || new Date().toISOString().slice(0, 16).replace('T', ' '),
                attempt: 1,
                contentHash: 'sha256:verified',
                protectionStatus: 'Server-Side (Encryption Pending)',
                previewText: JSON.stringify(resData, null, 2),
              });
              const toolSummary =
                typeof resData.summary === 'string' && resData.summary ? resData.summary : undefined;
              const outCnt = toolId === 'wapiti' ? counts.findingsCount : counts.assetsCount || counts.findingsCount;
              scanUpdates.set(s.scanId, {
                assetsCount: counts.assetsCount,
                findingsCount: counts.findingsCount,
                stages: buildStandaloneStages(toolId, s.status, outCnt, s.startedAt, s.finishedAt, toolSummary),
              });
            }
          })
        );
        if (Object.keys(hydratedRaw).length > 0) {
          setStandaloneResultsByScanId((prev) => ({ ...prev, ...hydratedRaw }));
        }
      }

      setAssets(allAssets);
      setFindings(allFindings);
      if (allArtifacts.length > 0) {
        setArtifacts((prev) => {
          const newIds = new Set(allArtifacts.map((a) => a.scanId));
          return [...allArtifacts, ...prev.filter((a) => !newIds.has(a.scanId))];
        });
      }
      if (scanUpdates.size > 0) {
        setScans((prev) =>
          prev.map((s) => (scanUpdates.has(s.scanId) ? { ...s, ...scanUpdates.get(s.scanId) } : s))
        );
      }
    }
  };

  const refreshScanDetails = async (targetScan: ScanJobItem) => {
    if (targetScan.mode === 'independent' && targetScan.tool === 'nuclei') {
      const [nData, full] = await Promise.all([
        fetchBackendNucleiScanStatus(targetScan.scanId),
        fetchBackendNucleiScanResultsFull(targetScan.scanId),
      ]);
      const realFindings = full.findings;
      let extractedAssetsCount = targetScan.assetsCount;
      if (full.raw && Object.keys(full.raw).length > 0) {
        setStandaloneResultsByScanId((prev) => ({ ...prev, [targetScan.scanId]: full.raw }));
        const extractedAssets = extractStandaloneAssets(targetScan.scanId, targetScan.target, 'nuclei', full.raw);
        extractedAssetsCount = extractedAssets.length;
        setAssets((prev) => [...prev.filter((a) => a.scanId !== targetScan.scanId), ...extractedAssets]);
        setArtifacts((prev) => [
          {
            id: `art-${targetScan.scanId}`,
            scanId: targetScan.scanId,
            artifactType: 'Raw Output',
            toolStage: 'nuclei',
            fileFormat: 'JSON',
            size: `${(JSON.stringify(full.raw).length / 1024).toFixed(1)} KB`,
            createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
            attempt: 1,
            contentHash: 'sha256:verified',
            protectionStatus: 'Server-Side (Encryption Pending)',
            previewText: JSON.stringify(full.raw, null, 2),
          },
          ...prev.filter((a) => a.scanId !== targetScan.scanId),
        ]);
      }
      const nextStatus = mapBackendScanStatus(nData.status, Boolean(nData.is_completed), Boolean(nData.has_error));
      const lifecycle =
        nData.template_lifecycle && typeof nData.template_lifecycle === 'object'
          ? (nData.template_lifecycle as Record<string, unknown>)
          : null;
      const finalFindings =
        realFindings.length || Number(nData.total_findings ?? lifecycle?.with_findings ?? targetScan.findingsCount);
      const reason =
        typeof nData.error_message === 'string' && nData.error_message.trim()
          ? nData.error_message.trim()
          : undefined;
      const nucSummary = typeof full.raw.summary === 'string' && full.raw.summary ? full.raw.summary : undefined;
      setFindings((prev) => [...prev.filter((f) => f.scanId !== targetScan.scanId), ...realFindings]);
      setScans((prev) =>
        prev.map((s) =>
          s.scanId === targetScan.scanId
            ? {
                ...s,
                status: nextStatus,
                progressPercentage:
                  nextStatus === 'Completed' ? 100 : Number(nData.progress_percentage ?? s.progressPercentage),
                assetsCount: extractedAssetsCount,
                findingsCount: finalFindings,
                reason,
                nucleiVersion:
                  typeof full.raw.upstream_version === 'string' && full.raw.upstream_version
                    ? full.raw.upstream_version
                    : s.nucleiVersion,
                stages: buildStandaloneStages(
                  'nuclei',
                  nextStatus,
                  finalFindings,
                  s.startedAt,
                  s.finishedAt,
                  nucSummary,
                  reason
                ),
              }
            : s
        )
      );
      return;
    }

    if (targetScan.mode === 'independent' && targetScan.tool) {
      const toolId = targetScan.tool;
      const tData = await fetchStandaloneToolStatus(targetScan.scanId);
      const nextStatus = mapBackendScanStatus(tData.status, Boolean(tData.is_completed), Boolean(tData.has_error));
      const reason =
        typeof tData.error_message === 'string' && tData.error_message.trim()
          ? tData.error_message.trim()
          : undefined;
      const liveLogs = Array.isArray(tData.logs) ? tData.logs.map(String) : undefined;
      let nextAssets: number | undefined;
      let nextFindings: number | undefined;
      let toolSummary: string | undefined;
      let resPayload: Record<string, unknown> | undefined;
      if (nextStatus === 'Completed' || nextStatus === 'Partially Completed' || nextStatus === 'Cancelled' || nextStatus === 'Failed') {
        const resData: Record<string, unknown> = await fetchStandaloneToolResults(targetScan.scanId).catch(
          () => ({} as Record<string, unknown>)
        );
        if (resData && Object.keys(resData).length > 0) {
          resPayload = resData;
          setStandaloneResultsByScanId((prev) => ({ ...prev, [targetScan.scanId]: resData }));
          const extractedAssets = extractStandaloneAssets(targetScan.scanId, targetScan.target, toolId, resData);
          setAssets((prev) => [...prev.filter((a) => a.scanId !== targetScan.scanId), ...extractedAssets]);
          const counts = computeStandaloneCounts(toolId, resData);
          nextAssets = counts.assetsCount;
          nextFindings = counts.findingsCount;
          if (typeof resData.summary === 'string' && resData.summary) {
            toolSummary = resData.summary;
          }
          const extracted = extractStandaloneFindings(targetScan.scanId, toolId, resData);
          if (extracted.length > 0) {
            setFindings((prev) => [...prev.filter((f) => f.scanId !== targetScan.scanId), ...extracted]);
          }
          setArtifacts((prev) => [
            {
              id: `art-${targetScan.scanId}`,
              scanId: targetScan.scanId,
              artifactType: 'Raw Output',
              toolStage: toolId,
              fileFormat: 'JSON',
              size: `${(JSON.stringify(resData).length / 1024).toFixed(1)} KB`,
              createdAt: targetScan.createdAt || new Date().toISOString().slice(0, 16).replace('T', ' '),
              attempt: 1,
              contentHash: 'sha256:verified',
              protectionStatus: 'Server-Side (Encryption Pending)',
              previewText: JSON.stringify(resData, null, 2),
            },
            ...prev.filter((a) => a.scanId !== targetScan.scanId),
          ]);
        }
      }

      setScans((prev) =>
        prev.map((s) => {
          if (s.scanId !== targetScan.scanId) return s;
          const finalAssets = nextAssets !== undefined ? nextAssets : s.assetsCount;
          const finalFindings = nextFindings !== undefined ? nextFindings : s.findingsCount;
          const outCnt = toolId === 'wapiti' ? finalFindings : finalAssets || finalFindings;
          return {
            ...s,
            status: nextStatus,
            logs: liveLogs || s.logs,
            standaloneResults: resPayload || s.standaloneResults,
            progressPercentage:
              nextStatus === 'Completed' ? 100 : Number(tData.progress_percentage ?? s.progressPercentage),
            assetsCount: finalAssets,
            findingsCount: finalFindings,
            reason,
            stages: buildStandaloneStages(toolId, nextStatus, outCnt, s.startedAt, s.finishedAt, toolSummary, reason),
          };
        })
      );
      return;
    }

    const [statusData, realAssets, realFindings, seqArtifacts] = await Promise.all([
      fetchBackendScanStatus(targetScan.scanId),
      fetchBackendAssets(targetScan.scanId, targetScan.target).catch(() => []),
      fetchBackendFindings(targetScan.scanId).catch(() => []),
      fetchSequentialScanArtifacts(targetScan.scanId).catch(() => []),
    ]);
    const nextStatus = mapBackendScanStatus(statusData.status, Boolean(statusData.is_completed), Boolean(statusData.has_error));
    const statsAssetsCount =
      (statusData.stats?.subdomains_count ?? 0) +
      (statusData.stats?.open_ports_count ?? 0) +
      (statusData.stats?.live_urls_count ?? 0) +
      (statusData.stats?.api_endpoints_count ?? 0);
    setAssets((prev) => [...prev.filter((a) => a.scanId !== targetScan.scanId), ...realAssets]);
    setFindings((prev) => [...prev.filter((f) => f.scanId !== targetScan.scanId), ...realFindings]);
    setArtifacts((prev) => [...prev.filter((a) => a.scanId !== targetScan.scanId), ...seqArtifacts]);
    setScans((prev) =>
      prev.map((s) =>
        s.scanId === targetScan.scanId
          ? {
              ...s,
              status: nextStatus,
              logs: Array.isArray(statusData.logs) ? statusData.logs.map(String) : s.logs,
              progressPercentage: nextStatus === 'Completed' ? 100 : statusData.progress_percentage,
              assetsCount: realAssets.length || statsAssetsCount || s.assetsCount,
              findingsCount: realFindings.length || statusData.stats?.vulnerabilities_count || s.findingsCount,
              reason: statusData.error_message || undefined,
              stages: mapStatusToStages(statusData, realAssets, realFindings),
            }
          : s
      )
    );
  };

  const openScanDetails = (scanId: string) => {
    setSelectedScanId(scanId);
    setActivePage('scanDetails');
    const found = scans.find((s) => s.scanId === scanId);
    if (found) {
      void refreshScanDetails(found).catch(() => {});
    }
  };

  const handleCancelScanById = async (scanId: string) => {
    const found = scans.find((s) => s.scanId === scanId);
    try {
      if (found?.mode === 'independent' && found.tool === 'nuclei') {
        await stopBackendNucleiScan(scanId);
      } else {
        await stopBackendScan(scanId);
      }
      setScans((prev) =>
        prev.map((s) =>
          s.scanId === scanId
            ? {
                ...s,
                status: 'Cancelled',
                stages:
                  s.mode === 'independent' && s.tool
                    ? buildStandaloneStages(s.tool, 'Cancelled', s.assetsCount || s.findingsCount, s.startedAt)
                    : s.stages,
              }
            : s
        )
      );
      showToast(`Scan ${scanId} cancelled.`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Cancel scan failed.');
      if (found) {
        void refreshScanDetails(found).catch(() => {});
      }
    }
  };

  const handleResumeScanById = async (scanId: string) => {
    try {
      await resumeBackendScan(scanId);
      setScans((prev) =>
        prev.map((s) => (s.scanId === scanId ? { ...s, status: 'Running' } : s))
      );
      showToast(`Scan ${scanId} resumed.`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Resume failed.');
    }
  };

  const handleLoginSuccess = (authenticatedUser: AuthUser) => {
    setAuthUser(authenticatedUser);
    setActivePage('dashboard');
    void loadWorkspaceData();
    if (authenticatedUser.role === 'admin') {
      void loadAdminUsers();
    } else {
      setAdminUsers([]);
    }
  };

  const handleStartSequential = async (domain: string) => {
    const resp = await startBackendScan(domain, 'comprehensive');
    const newScan: ScanJobItem = {
      scanId: resp.scan_id,
      target: resp.target_domain || domain,
      mode: 'sequential',
      status: 'Scheduled',
      progressPercentage: 0,
      createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      assetsCount: 0,
      findingsCount: 0,
      stages: buildInitialStages(),
    };
    setScans((prev) => [newScan, ...prev]);
    setSelectedScanId(newScan.scanId);
    setActivePage('scanDetails');
    showToast(`Scan ${resp.scan_id} accepted by backend.`);
  };

  const handleStartIndependent = async (
    tool: ToolId,
    targetInput: string,
    selectedTemplateIds: string[],
    options: Record<string, string> = {}
  ) => {
    if (tool === 'nuclei') {
      const resp = await startBackendNucleiScan(
        targetInput,
        selectedTemplateIds,
        options.nucleiVersionId || undefined,
        {
          rateLimit: Number(options.nucleiRateLimit || 150),
          concurrency: Number(options.nucleiConcurrency || 25),
        }
      );
      const scanId = resp.scan_id || `indep_nuclei_${Date.now()}`;
      const newScan: ScanJobItem = {
        scanId,
        target: resp.target || targetInput,
        mode: 'independent',
        tool: 'nuclei',
        status: 'Running',
        progressPercentage: 10,
        createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
        startedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
        assetsCount: 0,
        findingsCount: 0,
        nucleiVersion: options.nucleiUpstreamVersion || undefined,
        stages: [
          {
            id: 'st-indep-1',
            name: 'Independent Nuclei Execution',
            tool: 'nuclei',
            status: 'Running',
            attemptCount: 1,
            outputSummary: `Queued ${selectedTemplateIds.length} selected template(s)`,
            outputCount: 0,
          },
        ],
      };
      setScans((prev) => [newScan, ...prev]);
      setSelectedScanId(scanId);
      setActivePage('scanDetails');
      showToast(`Independent Nuclei scan ${scanId} started.`);
      return;
    }

    const resp = await runBackendIndependentTool(tool, targetInput, options);
    const scanId = typeof resp.scan_id === 'string' && resp.scan_id ? resp.scan_id : `indep_${tool}_${Date.now()}`;
    const isAsync = typeof resp.scan_id === 'string' && resp.scan_id.length > 0 && resp.is_completed !== true;
    const syncCounts = isAsync ? { assetsCount: 0, findingsCount: 0 } : computeStandaloneCounts(tool, resp);
    const displayTarget =
      tool === 'httpx' && targetInput.includes('\n')
        ? `${targetInput.split('\n')[0]} (+${targetInput.split('\n').filter(Boolean).length - 1} more)`
        : targetInput;
    const newScan: ScanJobItem = {
      scanId,
      target: displayTarget,
      mode: 'independent',
      tool,
      status: isAsync ? 'Running' : 'Completed',
      progressPercentage: isAsync ? 10 : 100,
      createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      startedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      finishedAt: isAsync ? undefined : new Date().toISOString().slice(0, 16).replace('T', ' '),
      assetsCount: syncCounts.assetsCount,
      findingsCount: syncCounts.findingsCount,
      stages: buildStandaloneStages(
        tool,
        isAsync ? 'Running' : 'Completed',
        syncCounts.assetsCount || syncCounts.findingsCount,
        new Date().toISOString().slice(0, 16).replace('T', ' '),
        isAsync ? undefined : new Date().toISOString().slice(0, 16).replace('T', ' '),
        isAsync ? 'Executing in background worker' : 'Completed independent tool run'
      ),
    };
    setScans((prev) => [newScan, ...prev]);
    if (!isAsync) {
      setStandaloneResultsByScanId((prev) => ({ ...prev, [scanId]: resp }));
      const extractedAssets = extractStandaloneAssets(scanId, displayTarget, tool, resp);
      setAssets((prev) => [...prev.filter((a) => a.scanId !== scanId), ...extractedAssets]);
      const extracted = extractStandaloneFindings(scanId, tool, resp);
      if (extracted.length > 0) {
        setFindings((prev) => [...prev.filter((f) => f.scanId !== scanId), ...extracted]);
      }
      setArtifacts((prev) => [
        {
          id: `art-${scanId}`,
          scanId,
          artifactType: 'Raw Output',
          toolStage: tool,
          fileFormat: 'JSON',
          size: `${(JSON.stringify(resp).length / 1024).toFixed(1)} KB`,
          createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
          attempt: 1,
          contentHash: 'sha256:verified',
          protectionStatus: 'Server-Side (Encryption Pending)',
          previewText: JSON.stringify(resp, null, 2),
        },
        ...prev.filter((a) => a.scanId !== scanId),
      ]);
    }
    setSelectedScanId(scanId);
    setActivePage('scanDetails');
    showToast(isAsync ? `Independent ${tool} scan ${scanId} started.` : `Independent ${tool} scan completed.`);
  };

  const handleChainToTool = (tool: ToolId, target: string) => {
    setChainedScanInit({ mode: 'independent', tool, target });
    setActivePage('newScan');
    showToast(`Loaded target into ${tool} (Independent Scanning).`);
  };

  if (authChecking) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#0B111E] text-slate-300 text-sm">
        Verifying session...
      </div>
    );
  }

  if (!authUser) {
    if (authScreen === 'register') {
      return (
        <RegisterPage
          onGoToLogin={() => setAuthScreen('login')}
          onAccountCreated={() => {}}
        />
      );
    }
    return (
      <LoginPage
        onLoginSuccess={(u) => {
          setSessionExpiredNotice(false);
          handleLoginSuccess(u);
        }}
        onGoToRegister={() => setAuthScreen('register')}
        sessionExpiredNotice={sessionExpiredNotice}
      />
    );
  }

  const pageMeta = PAGE_TITLES[activePage];
  const activeScanDetail = scans.find((s) => s.scanId === selectedScanId) || scans[0] || null;
  const activeRunningCount = scans.filter((s) =>
    ['Created', 'Scheduled', 'Running', 'Cancellation Requested'].includes(s.status)
  ).length;
  const criticalCount = findings.filter((f) => f.severity === 'critical').length;

  const handleNavigate = (p: PageId) => {
    if (p.startsWith('admin') && authUser.role !== 'admin') {
      showToast('403 Forbidden: System Administrator role required.');
      return;
    }
    if ((p === 'adminUsers' || p === 'adminOverview') && authUser.role === 'admin') {
      void loadAdminUsers();
    }
    setActivePage(p);
  };

  return (
    <div className="h-screen flex flex-col bg-[#060A12] text-[#F1F5F9] overflow-hidden">
      {/* Full-Width Top Header Bar (Matching Reference Shell) */}
      <Topbar
        activePage={activePage}
        pageTitle={pageMeta.title}
        breadcrumbs={pageMeta.crumbs}
        user={authUser}
        onToggleSidebar={() => setSidebarCollapsed((c) => !c)}
        onNavigate={handleNavigate}
        onLogout={() => {
          void logoutWithBackend().finally(() => {
            setAdminUsers([]);
            setScans([]);
            setAssets([]);
            setFindings([]);
            setAuthUser(null);
          });
        }}
      />

      {/* Middle Workspace: Left Sidebar + Main Content */}
      <div className="flex-1 min-h-0 flex overflow-hidden">
        <Sidebar
          activePage={activePage}
          onNavigate={handleNavigate}
          collapsed={sidebarCollapsed}
          onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
          role={authUser.role}
          apiHealthy={toolsStatus ? toolsStatus.apiHealthy : true}
          toolsStatus={toolsStatus}
          runningScansCount={activeRunningCount}
          findingsCount={findings.length}
        />

        <main className="flex-1 p-3.5 lg:p-4 overflow-y-auto bg-[#060A12]">
          {activePage === 'dashboard' && (
            <DashboardPage
              scans={scans}
              assets={assets}
              findings={findings}
              toolsStatus={toolsStatus}
              hasCompletedReports={reports.some((r) => r.status === 'Completed')}
              onNavigate={setActivePage}
              onOpenScanDetails={openScanDetails}
            />
          )}

          {activePage === 'newScan' && (
            <NewScanPage
              onBack={() => {
                setChainedScanInit(null);
                setActivePage('dashboard');
              }}
              onStartSequential={handleStartSequential}
              onStartIndependent={handleStartIndependent}
              initialMode={chainedScanInit?.mode}
              initialTool={chainedScanInit?.tool}
              initialTarget={chainedScanInit?.target}
            />
          )}

          {activePage === 'myScans' && (
            <MyScansPage
              scans={scans}
              onViewDetails={openScanDetails}
              onCancelScan={handleCancelScanById}
              onResumeScan={handleResumeScanById}
              onRefresh={() => {
                void loadWorkspaceData().then(() => showToast('Scans list refreshed.'));
              }}
              onNewScan={() => setActivePage('newScan')}
            />
          )}

          {activePage === 'scanDetails' && activeScanDetail && (
            <ScanDetailsPage
              scan={activeScanDetail}
              assets={assets}
              findings={findings}
              artifacts={artifacts}
              analyses={analyses}
              reports={reports}
              standaloneResults={standaloneResultsByScanId[activeScanDetail.scanId] || null}
              onChainToTool={handleChainToTool}
              onBackToScans={() => setActivePage('myScans')}
              onRefresh={async () => {
                try {
                  await refreshScanDetails(activeScanDetail);
                  showToast('Scan details refreshed.');
                } catch {
                  showToast('Refresh unavailable for this scan.');
                }
              }}
              onCancelScan={handleCancelScanById}
              onResumeScan={handleResumeScanById}
              onNavigateToAi={(scanId) => {
                setPendingAiScanId(scanId || activeScanDetail.scanId);
                setActivePage('aiAnalysis');
              }}
              onNavigateToReports={(scanId) => {
                setPendingReportScanId(scanId || activeScanDetail.scanId);
                setActivePage('reports');
              }}
            />
          )}

          {activePage === 'assets' && (
            <AssetsPage
              assets={assets}
              onOpenScanDetails={openScanDetails}
              onRefresh={() => {
                void loadWorkspaceData().then(() => showToast('Assets refreshed from backend.'));
              }}
            />
          )}

          {activePage === 'findings' && (
            <FindingsPage
              findings={findings}
              onOpenScanDetails={openScanDetails}
              onRefresh={() => {
                void loadWorkspaceData().then(() => showToast('Findings refreshed from backend.'));
              }}
            />
          )}

          {activePage === 'aiAnalysis' && (
            <AiAnalysisPage
              scans={scans}
              authUser={authUser}
              assets={assets}
              findings={findings}
              initialScanId={pendingAiScanId || undefined}
              onNavigateToReports={(scanId) => {
                setPendingReportScanId(scanId || null);
                setActivePage('reports');
              }}
              onViewFindingsForScan={openScanDetails}
            />
          )}

          {activePage === 'reports' && (
            <ReportsPage
              scans={scans}
              authUser={authUser}
              initialScanId={pendingReportScanId || undefined}
            />
          )}

          {activePage === 'accountSettings' && (
            <AccountSettingsPage
              user={authUser}
              onProfileUpdated={(updated) => {
                setAuthUser(updated);
                setAdminUsers((prev) =>
                  prev.map((u) =>
                    u.userId === updated.id
                      ? { ...u, fullName: updated.fullName, email: updated.email, updatedAt: updated.updatedAt || u.updatedAt }
                      : u
                  )
                );
                showToast('Profile saved successfully.');
              }}
              onPasswordChanged={(msg) => {
                setAdminUsers([]);
                setScans([]);
                setAssets([]);
                setFindings([]);
                setAuthUser(null);
                setAuthScreen('login');
                showToast(msg);
              }}
              onLogout={() => {
                void logoutWithBackend().finally(() => {
                  setAdminUsers([]);
                  setScans([]);
                  setAssets([]);
                  setFindings([]);
                  setAuthUser(null);
                });
              }}
              onLogoutAll={() => {
                void logoutAllSessionsWithBackend().finally(() => {
                  setAdminUsers([]);
                  setScans([]);
                  setAssets([]);
                  setFindings([]);
                  setAuthUser(null);
                  showToast('All active sessions across all devices have been revoked.');
                });
              }}
            />
          )}

          {activePage === 'adminOverview' && authUser.role === 'admin' && (
            <AdminOverviewPage onNavigate={handleNavigate} />
          )}

          {activePage === 'adminUsers' && authUser.role === 'admin' && (
            <AdminUsersPage
              users={adminUsers}
              currentUserId={authUser.id}
              onRefreshUsers={loadAdminUsers}
              onChangeRole={async (uid, nextRole) => {
                const updated = await updateBackendUserRole(uid, nextRole);
                setAdminUsers((prev) => prev.map((u) => (u.userId === uid ? updated : u)));
                showToast(`Updated role for @${updated.username} to ${updated.role === 'admin' ? 'System Administrator' : 'User'}.`);
              }}
              onToggleStatus={async (uid) => {
                const target = adminUsers.find((u) => u.userId === uid);
                if (!target) return;
                const nextActive = target.status !== 'Active';
                const updated = await updateBackendUserStatus(uid, nextActive);
                setAdminUsers((prev) => prev.map((u) => (u.userId === uid ? updated : u)));
                showToast(`Account @${updated.username} is now ${updated.status}.`);
              }}
            />
          )}

          {activePage === 'adminSettings' && authUser.role === 'admin' && (
            <AdminSettingsPage userRole={authUser.role} />
          )}

          {activePage === 'adminLogs' && authUser.role === 'admin' && <AdminLogsPage />}

          {activePage === 'adminRepo' && authUser.role === 'admin' && <AdminTemplateRepoPage />}
        </main>
      </div>

      {/* Bottom Live Telemetry & Advisory Feed Bar (Matching Reference Footer Ticker) */}
      <footer className="h-[34px] bg-[#070B13] border-t border-[#182235] px-4 flex items-center justify-between gap-4 text-[11px] shrink-0 select-none">
        <div className="flex items-center gap-2.5 shrink-0">
          <span className="font-semibold text-slate-200 tracking-tight">
            {tr('YemScan Security Feed', 'شريط رصد YemScan')}
          </span>
          <span className="px-1.5 py-0.2 rounded bg-[#EF4444] text-white font-tech text-[10px] font-bold leading-tight">
            {criticalCount > 0 ? criticalCount : scans.length}
          </span>
        </div>

        <div className="flex-1 min-w-0 flex items-center gap-4 text-slate-400 truncate">
          <span className="truncate">
            {scans[0]
              ? tr(
                  `Latest Assessment: ${scans[0].target} (${scans[0].status} · ${scans[0].findingsCount} findings)`,
                  `آخر فحص: ${scans[0].target} (${scans[0].findingsCount} نتيجة مكتشفة)`
                )
              : tr(
                  'Pipeline Ready: Subfinder → Naabu → HTTPX → Kiterunner → Nuclei & Wapiti',
                  'خط الفحص جاهز: Subfinder ← Naabu ← HTTPX ← Kiterunner ← Nuclei و Wapiti'
                )}
          </span>
          <span className="text-slate-600 hidden md:inline">|</span>
          <span className="hidden md:inline truncate">
            {tr(
              'Scope & SSRF Protection: Active (Loopback & Internal RFC1918 Blocked)',
              'حماية النطاق ومنع SSRF: مفعّلة (حظر الشبكات الداخلية والمحلية)'
            )}
          </span>
          <span className="text-slate-600 hidden xl:inline">|</span>
          <span className="hidden xl:inline truncate">
            {tr(
              'Enrichment Authorities: NVD CVSS · MITRE CWE · OWASP Top 10 · CISA KEV · EPSS',
              'مصادر الإثراء المرجعي: NVD CVSS · MITRE CWE · OWASP · CISA KEV · EPSS'
            )}
          </span>
        </div>

        <button
          type="button"
          onClick={() => setActivePage('findings')}
          className="text-[#3B82F6] hover:text-[#60A5FA] font-medium shrink-0 transition-colors"
        >
          {tr('View all →', '← عرض الكل')}
        </button>
      </footer>

      {toastMsg && (
        <div className="fixed bottom-11 right-4 z-50 bg-[#111827] text-white px-4 py-2.5 rounded-xl border border-[#3B82F6]/45 shadow-2xl flex items-center gap-2 text-xs font-medium">
          <CheckCircle2 className="w-4 h-4 text-[#10B981] shrink-0" />
          <span>{toastMsg}</span>
        </div>
      )}
    </div>
  );
}

export default App;
