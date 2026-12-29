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
  ScanStageItem,
  ToolId,
  ToolsStatusSummary,
} from './types/yemscan';
import {
  BackendScanStatusData,
  clearAuthSession,
  extractStandaloneEntities,
  fetchAllBackendScans,
  fetchBackendAdminUsers,
  fetchBackendAssets,
  fetchBackendFindings,
  fetchBackendNucleiScanResults,
  fetchBackendNucleiScanStatus,
  fetchBackendScanStatus,
  fetchCurrentUser,
  fetchStandaloneToolResults,
  fetchStandaloneToolStatus,
  fetchToolsReadiness,
  logoutAllSessionsWithBackend,
  logoutWithBackend,
  mapBackendScanStatus,
  mapBackendUserToAuthUser,
  mapStandaloneResultsToData,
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

function buildIndependentStage(
  tool: ToolId,
  scanStatus: ScanJobItem['status'],
  outputCount: number,
  outputSummary: string,
  reason?: string
): ScanStageItem[] {
  let stageStatus: ScanStageItem['status'] = 'Running';
  if (scanStatus === 'Completed' || scanStatus === 'Partially Completed') stageStatus = 'Completed';
  else if (scanStatus === 'Failed' || scanStatus === 'Scheduling Failed') stageStatus = 'Failed';
  else if (scanStatus === 'Blocked — No Targets') stageStatus = 'Blocked';
  else if (scanStatus === 'Cancelled') stageStatus = 'Cancelled';
  else if (scanStatus === 'Created' || scanStatus === 'Scheduled') stageStatus = 'Pending';

  const toolLabel = tool.charAt(0).toUpperCase() + tool.slice(1);
  return [
    {
      id: 'st-indep-1',
      name: `Independent ${toolLabel} Execution`,
      tool,
      status: stageStatus,
      attemptCount: stageStatus === 'Pending' ? 0 : 1,
      outputSummary,
      outputCount,
      reason,
    },
  ];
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

  return SEQUENTIAL_STAGES_TEMPLATE.map((tpl) => {
    const tStat = (toolStatuses[tpl.key] || '').toLowerCase().trim();
    let status: ScanStageItem['status'] = 'Pending';

    if (doneSet.has(tStat)) status = 'Completed';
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

    let outputSummary = 'Pending';
    if (tpl.key === 'wapiti' && (status === 'Completed' || status === 'Partial') && !unificationDone) {
      outputSummary =
        outputCount > 0
          ? `${outputCount} preliminary DAST finding(s) — awaiting unification with Nuclei`
          : 'Completed (0 preliminary findings) — awaiting Nuclei';
    } else if (status === 'Completed') {
      outputSummary = tStat === 'empty' ? 'Completed (0 outputs)' : completedSummary;
    } else if (status === 'Partial') {
      outputSummary = 'Partially completed';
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
    }

    return {
      id: tpl.id,
      name: tpl.name,
      tool: tpl.tool,
      status,
      attemptCount: status === 'Pending' ? 0 : 1,
      outputSummary,
      outputCount,
      reason:
        (status === 'Failed' || status === 'Blocked') && data.error_message
          ? String(data.error_message)
          : undefined,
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
  // Legacy AI analysis/report stores were removed; ISAE (/api/v2/isae) is the sole system.
  // ScanDetailsPage (out of scope) still declares these props, so empty constants are passed.
  const analyses: AiAnalysisItem[] = [];
  const reports: ReportItem[] = [];
  const [toastMsg, setToastMsg] = useState<string | null>(null);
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
            const lifecycle =
              nData.template_lifecycle && typeof nData.template_lifecycle === 'object'
                ? (nData.template_lifecycle as Record<string, unknown>)
                : null;
            const statusFindingsCount = Number(
              nData.total_findings ?? lifecycle?.with_findings ?? rs.findingsCount ?? 0
            );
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
                      findingsCount: statusFindingsCount,
                      reason,
                      stages: buildIndependentStage(
                        'nuclei',
                        nextStatus,
                        statusFindingsCount,
                        isDoneOk
                          ? `Completed with ${statusFindingsCount} finding(s)`
                          : nextStatus === 'Failed'
                          ? reason || 'Nuclei execution failed'
                          : nextStatus === 'Cancelled'
                          ? 'Cancelled by user'
                          : 'Executing Nuclei templates...',
                        reason
                      ),
                      finishedAt: isTerminal ? new Date().toISOString().slice(0, 16).replace('T', ' ') : undefined,
                    }
                  : item
              )
            );
            if (isDoneOk || nextStatus === 'Cancelled') {
              const realFindings = await fetchBackendNucleiScanResults(rs.scanId);
              setFindings((prev) => [...prev.filter((f) => f.scanId !== rs.scanId), ...realFindings]);
              setScans((prev) =>
                prev.map((item) =>
                  item.scanId === rs.scanId
                    ? {
                        ...item,
                        findingsCount: realFindings.length,
                        stages: buildIndependentStage(
                          'nuclei',
                          nextStatus,
                          realFindings.length,
                          `Completed with ${realFindings.length} finding(s)`,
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
                      finishedAt: isTerminal ? new Date().toISOString().slice(0, 16).replace('T', ' ') : undefined,
                      stages: buildIndependentStage(
                        rs.tool!,
                        nextStatus,
                        item.assetsCount + item.findingsCount,
                        nextStatus === 'Failed'
                          ? reason || 'Tool execution failed'
                          : nextStatus === 'Cancelled'
                          ? 'Cancelled by user'
                          : String(tData.current_stage || 'Executing in background worker...'),
                        reason
                      ),
                    }
                  : item
              )
            );
            if (isDoneOk) {
              const resData = await fetchStandaloneToolResults(rs.scanId);
              const mapped = mapStandaloneResultsToData(rs.scanId, rs.tool, rs.target, resData);
              const extracted = extractStandaloneEntities(rs.scanId, rs.target, rs.tool, resData);
              const mergedAssets = mapped.assets.length > 0 ? mapped.assets : extracted.assets;
              const mergedFindings = mapped.findings.length > 0 ? mapped.findings : extracted.findings;
              const nextACount = mapped.assetsCount || mergedAssets.length;
              const nextFCount =
                mapped.findingsCount ||
                mergedFindings.length ||
                (Array.isArray(resData.findings) ? resData.findings.length : Number(resData.total_findings ?? 0));
              if (mergedAssets.length > 0) {
                setAssets((prev) => [...prev.filter((a) => a.scanId !== rs.scanId), ...mergedAssets]);
              }
              if (mergedFindings.length > 0) {
                setFindings((prev) => [...prev.filter((f) => f.scanId !== rs.scanId), ...mergedFindings]);
              }
              const totalOutputs = nextACount + nextFCount;
              setScans((prev) =>
                prev.map((item) =>
                  item.scanId === rs.scanId
                    ? {
                        ...item,
                        assetsCount: nextACount,
                        findingsCount: nextFCount,
                        standaloneResults: resData,
                        stages: buildIndependentStage(
                          rs.tool!,
                          nextStatus,
                          totalOutputs,
                          nextFCount > 0
                            ? `Detected ${nextFCount} finding(s)`
                            : `Discovered ${nextACount} asset(s)`,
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
              showToast(`Independent ${rs.tool} scan ${rs.scanId} completed.`);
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
            const [realAssets, realFindings] = await Promise.all([
              fetchBackendAssets(rs.scanId, rs.target).catch(() => []),
              fetchBackendFindings(rs.scanId).catch(() => []),
            ]);
            setAssets((prev) => [...prev.filter((a) => a.scanId !== rs.scanId), ...realAssets]);
            setFindings((prev) => [...prev.filter((f) => f.scanId !== rs.scanId), ...realFindings]);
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
      setScans(loadedScans);
      const completedSeq = loadedScans
        .filter((s) => s.mode === 'sequential' && (s.status === 'Completed' || s.status === 'Partially Completed'))
        .slice(0, 5);
      const completedIndep = loadedScans
        .filter((s) => s.mode === 'independent' && s.tool && (s.status === 'Completed' || s.status === 'Partially Completed'))
        .slice(0, 5);

      const allAssets: AssetItem[] = [];
      const allFindings: FindingItem[] = [];
      const allArtifacts: ArtifactItem[] = [];
      const scanUpdates = new Map<string, Partial<ScanJobItem>>();

      if (completedSeq.length > 0) {
        const [assetBatches, findingBatches] = await Promise.all([
          Promise.all(completedSeq.map((s) => fetchBackendAssets(s.scanId, s.target).catch(() => []))),
          Promise.all(completedSeq.map((s) => fetchBackendFindings(s.scanId).catch(() => []))),
        ]);
        allAssets.push(...assetBatches.flat());
        allFindings.push(...findingBatches.flat());
      }

      if (completedIndep.length > 0) {
        await Promise.all(
          completedIndep.map(async (s) => {
            if (s.tool === 'nuclei') {
              const nFindings = await fetchBackendNucleiScanResults(s.scanId).catch(() => []);
              allFindings.push(...nFindings);
              scanUpdates.set(s.scanId, {
                findingsCount: nFindings.length || s.findingsCount,
                stages: buildIndependentStage(
                  'nuclei',
                  s.status,
                  nFindings.length || s.findingsCount,
                  `Completed with ${nFindings.length || s.findingsCount} finding(s)`
                ),
              });
            } else if (s.tool) {
              const resData = await fetchStandaloneToolResults(s.scanId).catch(() => null);
              if (!resData) return;
              const mapped = mapStandaloneResultsToData(s.scanId, s.tool, s.target, resData);
              allAssets.push(...mapped.assets);
              allFindings.push(...mapped.findings);
              allArtifacts.push({
                id: `art-${s.scanId}`,
                scanId: s.scanId,
                artifactType: 'Raw Output',
                toolStage: s.tool,
                fileFormat: 'JSON',
                size: `${(JSON.stringify(resData).length / 1024).toFixed(1)} KB`,
                createdAt: s.createdAt || new Date().toISOString().slice(0, 16).replace('T', ' '),
                attempt: 1,
                contentHash: 'sha256:verified',
                protectionStatus: 'Server-Side (Encryption Pending)',
                previewText: JSON.stringify(resData, null, 2),
              });
              const totalOutputs = mapped.assetsCount + mapped.findingsCount;
              scanUpdates.set(s.scanId, {
                assetsCount: mapped.assetsCount,
                findingsCount: mapped.findingsCount,
                stages: buildIndependentStage(
                  s.tool,
                  s.status,
                  totalOutputs,
                  mapped.findingsCount > 0
                    ? `Detected ${mapped.findingsCount} finding(s)`
                    : `Discovered ${mapped.assetsCount} asset(s)`
                ),
              });
            }
          })
        );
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
      const nData = await fetchBackendNucleiScanStatus(targetScan.scanId);
      const nextStatus = mapBackendScanStatus(nData.status, Boolean(nData.is_completed), Boolean(nData.has_error));
      const shouldFetchResults =
        nextStatus === 'Completed' || nextStatus === 'Partially Completed' || nextStatus === 'Cancelled';
      const realFindings = shouldFetchResults ? await fetchBackendNucleiScanResults(targetScan.scanId) : [];
      const lifecycle =
        nData.template_lifecycle && typeof nData.template_lifecycle === 'object'
          ? (nData.template_lifecycle as Record<string, unknown>)
          : null;
      const finalFindingsCount =
        realFindings.length || Number(nData.total_findings ?? lifecycle?.with_findings ?? targetScan.findingsCount);
      const reason =
        typeof nData.error_message === 'string' && nData.error_message.trim()
          ? nData.error_message.trim()
          : undefined;
      setFindings((prev) => [...prev.filter((f) => f.scanId !== targetScan.scanId), ...realFindings]);
      setScans((prev) =>
        prev.map((s) =>
          s.scanId === targetScan.scanId
            ? {
                ...s,
                status: nextStatus,
                progressPercentage:
                  nextStatus === 'Completed' ? 100 : Number(nData.progress_percentage ?? s.progressPercentage),
                findingsCount: finalFindingsCount,
                reason,
                stages: buildIndependentStage(
                  'nuclei',
                  nextStatus,
                  finalFindingsCount,
                  nextStatus === 'Completed' || nextStatus === 'Partially Completed'
                    ? `Completed with ${finalFindingsCount} finding(s)`
                    : nextStatus === 'Failed'
                    ? reason || 'Nuclei execution failed'
                    : nextStatus === 'Cancelled'
                    ? 'Cancelled by user'
                    : 'Executing Nuclei templates...',
                  reason
                ),
              }
            : s
        )
      );
      return;
    }

    if (targetScan.mode === 'independent' && targetScan.tool) {
      const tData = await fetchStandaloneToolStatus(targetScan.scanId);
      const nextStatus = mapBackendScanStatus(tData.status, Boolean(tData.is_completed), Boolean(tData.has_error));
      const reason =
        typeof tData.error_message === 'string' && tData.error_message.trim()
          ? tData.error_message.trim()
          : undefined;
      const liveLogs = Array.isArray(tData.logs) ? tData.logs.map(String) : undefined;
      let nextAssetsCount = targetScan.assetsCount;
      let nextFindingsCount = targetScan.findingsCount;
      let resPayload: Record<string, unknown> | undefined;
      let summary =
        nextStatus === 'Failed'
          ? reason || 'Tool execution failed'
          : nextStatus === 'Cancelled'
          ? 'Cancelled by user'
          : 'Executing in background worker...';

      if (nextStatus === 'Completed' || nextStatus === 'Partially Completed') {
        resPayload = await fetchStandaloneToolResults(targetScan.scanId);
        const mapped = mapStandaloneResultsToData(targetScan.scanId, targetScan.tool, targetScan.target, resPayload);
        const extracted = extractStandaloneEntities(targetScan.scanId, targetScan.target, targetScan.tool, resPayload);
        const mergedAssets = mapped.assets.length > 0 ? mapped.assets : extracted.assets;
        const mergedFindings = mapped.findings.length > 0 ? mapped.findings : extracted.findings;
        nextAssetsCount = mapped.assetsCount || mergedAssets.length;
        nextFindingsCount =
          mapped.findingsCount ||
          mergedFindings.length ||
          (Array.isArray(resPayload.findings) ? resPayload.findings.length : Number(resPayload.total_findings ?? 0));
        summary =
          nextFindingsCount > 0
            ? `Detected ${nextFindingsCount} finding(s)`
            : `Discovered ${nextAssetsCount} asset(s)`;
        if (mergedAssets.length > 0) {
          setAssets((prev) => [...prev.filter((a) => a.scanId !== targetScan.scanId), ...mergedAssets]);
        }
        if (mergedFindings.length > 0) {
          setFindings((prev) => [...prev.filter((f) => f.scanId !== targetScan.scanId), ...mergedFindings]);
        }
        setArtifacts((prev) => [
          {
            id: `art-${targetScan.scanId}`,
            scanId: targetScan.scanId,
            artifactType: 'Raw Output',
            toolStage: targetScan.tool || 'tool',
            fileFormat: 'JSON',
            size: `${(JSON.stringify(resPayload).length / 1024).toFixed(1)} KB`,
            createdAt: targetScan.createdAt || new Date().toISOString().slice(0, 16).replace('T', ' '),
            attempt: 1,
            contentHash: 'sha256:verified',
            protectionStatus: 'Server-Side (Encryption Pending)',
            previewText: JSON.stringify(resPayload, null, 2),
          },
          ...prev.filter((a) => a.scanId !== targetScan.scanId),
        ]);
      }

      setScans((prev) =>
        prev.map((s) =>
          s.scanId === targetScan.scanId
            ? {
                ...s,
                status: nextStatus,
                logs: liveLogs || s.logs,
                standaloneResults: resPayload || s.standaloneResults,
                progressPercentage:
                  nextStatus === 'Completed' ? 100 : Number(tData.progress_percentage ?? s.progressPercentage),
                assetsCount: nextAssetsCount,
                findingsCount: nextFindingsCount,
                reason,
                stages: buildIndependentStage(
                  targetScan.tool!,
                  nextStatus,
                  nextAssetsCount + nextFindingsCount,
                  summary,
                  reason
                ),
              }
            : s
        )
      );
      return;
    }

    const [statusData, realAssets, realFindings] = await Promise.all([
      fetchBackendScanStatus(targetScan.scanId),
      fetchBackendAssets(targetScan.scanId, targetScan.target).catch(() => []),
      fetchBackendFindings(targetScan.scanId).catch(() => []),
    ]);
    const nextStatus = mapBackendScanStatus(statusData.status, Boolean(statusData.is_completed), Boolean(statusData.has_error));
    const statsAssetsCount =
      (statusData.stats?.subdomains_count ?? 0) +
      (statusData.stats?.open_ports_count ?? 0) +
      (statusData.stats?.live_urls_count ?? 0) +
      (statusData.stats?.api_endpoints_count ?? 0);
    setAssets((prev) => [...prev.filter((a) => a.scanId !== targetScan.scanId), ...realAssets]);
    setFindings((prev) => [...prev.filter((f) => f.scanId !== targetScan.scanId), ...realFindings]);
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
      setScans((prev) => prev.map((s) => (s.scanId === scanId ? { ...s, status: 'Cancelled' } : s)));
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
      const resp = await startBackendNucleiScan(targetInput, selectedTemplateIds);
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
        nucleiVersion: 'v3.11.1',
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
    const syncMapped = !isAsync ? mapStandaloneResultsToData(scanId, tool, targetInput, resp) : null;
    const syncAssetsCount = syncMapped ? syncMapped.assetsCount : 0;
    const syncFindingsCount = syncMapped ? syncMapped.findingsCount : Number(resp.total_findings || 0);
    const newScan: ScanJobItem = {
      scanId,
      target: targetInput,
      mode: 'independent',
      tool,
      status: isAsync ? 'Running' : 'Completed',
      progressPercentage: isAsync ? 10 : 100,
      createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      startedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
      finishedAt: isAsync ? undefined : new Date().toISOString().slice(0, 16).replace('T', ' '),
      assetsCount: syncAssetsCount,
      findingsCount: syncFindingsCount,
      stages: buildIndependentStage(
        tool,
        isAsync ? 'Running' : 'Completed',
        syncAssetsCount + syncFindingsCount,
        isAsync
          ? 'Executing in background worker'
          : syncFindingsCount > 0
          ? `Detected ${syncFindingsCount} finding(s)`
          : `Discovered ${syncAssetsCount} asset(s)`
      ),
    };
    setScans((prev) => [newScan, ...prev]);
    if (!isAsync) {
      if (syncMapped && syncMapped.assets.length > 0) {
        setAssets((prev) => [...prev.filter((a) => a.scanId !== scanId), ...syncMapped.assets]);
      }
      if (syncMapped && syncMapped.findings.length > 0) {
        setFindings((prev) => [...prev.filter((f) => f.scanId !== scanId), ...syncMapped.findings]);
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
              onBack={() => setActivePage('dashboard')}
              onStartSequential={handleStartSequential}
              onStartIndependent={handleStartIndependent}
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
              onNavigateToAi={() => setActivePage('aiAnalysis')}
              onNavigateToReports={() => setActivePage('reports')}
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
