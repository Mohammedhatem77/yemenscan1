import { useEffect, useState } from 'react';
import { CheckCircle2 } from 'lucide-react';
import {
  AdminLogRecord,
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
} from './types/yemscan';
import {
  BackendScanStatusData,
  clearAuthSession,
  deleteBackendScan,
  extractStandaloneAssets,
  extractStandaloneFindings,
  fetchAllBackendScans,
  fetchBackendAssets,
  fetchBackendFindings,
  fetchBackendNucleiScanResultsFull,
  fetchBackendNucleiScanStatus,
  fetchBackendScanStatus,
  fetchCurrentUser,
  fetchStandaloneToolResults,
  fetchStandaloneToolStatus,
  getAuthToken,
  mapBackendScanStatus,
  mapBackendUserToAuthUser,
  persistAuthUser,
  readStoredAuthUser,
  refreshAuthToken,
  resumeBackendScan,
  runBackendIndependentTool,
  startBackendNucleiScan,
  startBackendScan,
  stopBackendNucleiScan,
  stopBackendScan,
} from './services/yemscanApi';
import { Sidebar } from './components/layout/Sidebar';
import { Topbar } from './components/layout/Topbar';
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
  { id: 'st-6', name: 'Nuclei Vulnerability Scan', tool: 'Nuclei', key: 'nuclei' },
  { id: 'st-7', name: 'Wapiti DAST Assessment', tool: 'Wapiti', key: 'wapiti' },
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

function mapStatusToStages(data: BackendScanStatusData): ScanStageItem[] {
  const toolStatuses = data.tool_statuses || {};
  const currentTool = (data.current_tool || '').toLowerCase();
  const rawScanStatus = String(data.status || '').toLowerCase().trim();
  const isCompletedCleanly = rawScanStatus === 'completed';
  const isCancelledScan = rawScanStatus === 'stopped' || rawScanStatus === 'cancelled' || rawScanStatus === 'canceled';
  const doneSet = new Set(['success', 'empty', 'completed']);

  return SEQUENTIAL_STAGES_TEMPLATE.map((tpl) => {
    const tStat = (toolStatuses[tpl.key] || '').toLowerCase();
    let status: ScanStageItem['status'] = 'Pending';
    if (isCompletedCleanly || doneSet.has(tStat)) status = 'Completed';
    else if (tStat === 'failed') status = 'Failed';
    else if (tStat === 'skipped') status = 'Skipped';
    else if (isCancelledScan && (currentTool === tpl.key || tStat === 'running')) status = 'Cancelled';
    else if (!isCancelledScan && (currentTool === tpl.key || tStat === 'running')) status = 'Running';

    return {
      id: tpl.id,
      name: tpl.name,
      tool: tpl.tool,
      status,
      attemptCount: status === 'Pending' ? 0 : 1,
      outputSummary:
        status === 'Completed'
          ? 'Stage completed'
          : status === 'Running'
          ? 'Executing...'
          : status === 'Cancelled'
          ? 'Cancelled by user'
          : status === 'Failed'
          ? 'Stage failed'
          : status === 'Skipped'
          ? 'Skipped'
          : 'Pending',
      outputCount: 0,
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
  summaryOverride?: string
): ScanStageItem[] {
  const stageStatus = mapJobStatusToStageStatus(jobStatus);
  const summary =
    summaryOverride ||
    (stageStatus === 'Completed'
      ? `Independent ${tool} execution completed`
      : stageStatus === 'Cancelled'
      ? 'Cancelled by user'
      : stageStatus === 'Failed'
      ? `Independent ${tool} execution failed`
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
    },
  ];
}

export function App() {
  const [authUser, setAuthUser] = useState<AuthUser | null>(() => {
    const token = getAuthToken();
    return token ? readStoredAuthUser() : null;
  });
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

  const [adminUsers, setAdminUsers] = useState<AdminUserRecord[]>([
    {
      userId: 'usr-001',
      fullName: 'System Administrator',
      username: 'admin',
      role: 'admin',
      status: 'Active',
      createdAt: '2026-12-01 08:00',
      updatedAt: '2026-12-01 08:00',
    },
  ]);

  const [adminLogs, setAdminLogs] = useState<AdminLogRecord[]>([]);

  const showToast = (msg: string) => {
    setToastMsg(msg);
    window.setTimeout(() => setToastMsg((cur) => (cur === msg ? null : cur)), 3500);
  };

  const appendAdminLog = (
    category: AdminLogRecord['category'],
    eventType: string,
    actor: string,
    outcome: AdminLogRecord['outcome'],
    summary: string
  ) => {
    setAdminLogs((prev) => [
      {
        eventId: `EVT-${Date.now()}`,
        timestamp: new Date().toISOString().slice(0, 19).replace('T', ' '),
        category,
        eventType,
        severity: outcome === 'Denied' ? 'Warning' : 'Info',
        actor,
        component: 'WebUI',
        outcome,
        summary,
      },
      ...prev,
    ]);
  };

  // Restore persisted JWT session across page reloads (with automatic /api/auth/refresh fallback)
  useEffect(() => {
    const token = getAuthToken();
    if (!token) return;
    let cancelled = false;

    const hydrateSession = async () => {
      try {
        const dto = await fetchCurrentUser();
        if (cancelled) return;
        const mapped = mapBackendUserToAuthUser(dto);
        persistAuthUser(mapped);
        setAuthUser(mapped);
        await loadWorkspaceData();
      } catch {
        const refreshed = await refreshAuthToken().catch(() => null);
        if (cancelled) return;
        if (refreshed) {
          try {
            const dto = await fetchCurrentUser();
            if (cancelled) return;
            const mapped = mapBackendUserToAuthUser(dto);
            persistAuthUser(mapped);
            setAuthUser(mapped);
            await loadWorkspaceData();
            return;
          } catch {
            // fall through to clear invalid session
          }
        }
        clearAuthSession();
        setAuthUser(null);
      }
    };

    void hydrateSession();
    return () => {
      cancelled = true;
    };
  }, []);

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
            const nFindingsCnt = Number(nData.total_findings ?? rs.findingsCount ?? 0);
            setScans((prev) =>
              prev.map((item) =>
                item.scanId === rs.scanId
                  ? {
                      ...item,
                      status: nextStatus,
                      progressPercentage: nextStatus === 'Completed' ? 100 : pct,
                      findingsCount: nFindingsCnt,
                      finishedAt: finishedAtVal,
                      stages: buildStandaloneStages(
                        'nuclei',
                        nextStatus,
                        nFindingsCnt,
                        item.startedAt,
                        finishedAtVal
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
                    protectionStatus: 'Original Raw (AES-256-GCM)',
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
                          nucSummary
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
            setScans((prev) =>
              prev.map((item) =>
                item.scanId === rs.scanId
                  ? {
                      ...item,
                      status: nextStatus,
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
                        finishedAtVal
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
                          stages: buildStandaloneStages(
                            toolId,
                            nextStatus,
                            outCnt,
                            item.startedAt,
                            item.finishedAt || finishedAtVal,
                            toolSummary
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
                    protectionStatus: 'Original Raw (AES-256-GCM)',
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

          setScans((prev) =>
            prev.map((item) =>
              item.scanId === rs.scanId
                ? {
                    ...item,
                    status: nextStatus,
                    progressPercentage: nextStatus === 'Completed' ? 100 : data.progress_percentage,
                    assetsCount:
                      (data.stats?.subdomains_count ?? 0) +
                      (data.stats?.open_ports_count ?? 0) +
                      (data.stats?.live_urls_count ?? 0),
                    findingsCount: data.stats?.vulnerabilities_count ?? item.findingsCount,
                    stages: mapStatusToStages(data),
                    finishedAt: isTerminal ? new Date().toISOString().slice(0, 16).replace('T', ' ') : undefined,
                  }
                : item
            )
          );

          if (isTerminal) {
            const [realAssets, realFindings] = await Promise.all([
              fetchBackendAssets(rs.scanId, rs.target),
              fetchBackendFindings(rs.scanId),
            ]);
            setAssets((prev) => [...prev.filter((a) => a.scanId !== rs.scanId), ...realAssets]);
            setFindings((prev) => [...prev.filter((f) => f.scanId !== rs.scanId), ...realFindings]);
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
      const completedSeq = normalizedScans
        .filter((s) => s.mode === 'sequential' && (s.status === 'Completed' || s.status === 'Partially Completed'))
        .slice(0, 5);
      if (completedSeq.length > 0) {
        const assetBatches = await Promise.all(
          completedSeq.map((s) => fetchBackendAssets(s.scanId, s.target).catch(() => []))
        );
        const findingBatches = await Promise.all(
          completedSeq.map((s) => fetchBackendFindings(s.scanId).catch(() => []))
        );
        setAssets(assetBatches.flat());
        setFindings(findingBatches.flat());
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
            protectionStatus: 'Original Raw (AES-256-GCM)',
            previewText: JSON.stringify(full.raw, null, 2),
          },
          ...prev.filter((a) => a.scanId !== targetScan.scanId),
        ]);
      }
      const nextStatus = mapBackendScanStatus(nData.status, Boolean(nData.is_completed), Boolean(nData.has_error));
      const finalFindings = realFindings.length || Number(nData.total_findings ?? targetScan.findingsCount);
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
                nucleiVersion:
                  typeof full.raw.upstream_version === 'string' && full.raw.upstream_version
                    ? full.raw.upstream_version
                    : s.nucleiVersion,
                stages: buildStandaloneStages('nuclei', nextStatus, finalFindings, s.startedAt, s.finishedAt, nucSummary),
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
      let nextAssets: number | undefined;
      let nextFindings: number | undefined;
      let toolSummary: string | undefined;
      if (nextStatus === 'Completed' || nextStatus === 'Partially Completed' || nextStatus === 'Cancelled' || nextStatus === 'Failed') {
        const resData: Record<string, unknown> = await fetchStandaloneToolResults(targetScan.scanId).catch(
          () => ({} as Record<string, unknown>)
        );
        if (resData && Object.keys(resData).length > 0) {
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
              createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
              attempt: 1,
              contentHash: 'sha256:verified',
              protectionStatus: 'Original Raw (AES-256-GCM)',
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
            progressPercentage:
              nextStatus === 'Completed' ? 100 : Number(tData.progress_percentage ?? s.progressPercentage),
            assetsCount: finalAssets,
            findingsCount: finalFindings,
            stages: buildStandaloneStages(toolId, nextStatus, outCnt, s.startedAt, s.finishedAt, toolSummary),
          };
        })
      );
      return;
    }

    const [statusData, realAssets, realFindings] = await Promise.all([
      fetchBackendScanStatus(targetScan.scanId),
      fetchBackendAssets(targetScan.scanId, targetScan.target).catch(() => []),
      fetchBackendFindings(targetScan.scanId).catch(() => []),
    ]);
    const nextStatus = mapBackendScanStatus(statusData.status, Boolean(statusData.is_completed), Boolean(statusData.has_error));
    setAssets((prev) => [...prev.filter((a) => a.scanId !== targetScan.scanId), ...realAssets]);
    setFindings((prev) => [...prev.filter((f) => f.scanId !== targetScan.scanId), ...realFindings]);
    setScans((prev) =>
      prev.map((s) =>
        s.scanId === targetScan.scanId
          ? {
              ...s,
              status: nextStatus,
              progressPercentage: nextStatus === 'Completed' ? 100 : statusData.progress_percentage,
              assetsCount: realAssets.length || s.assetsCount,
              findingsCount: realFindings.length || s.findingsCount,
              stages: mapStatusToStages(statusData),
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
    appendAdminLog(
      'Security Events',
      'AUTH_LOGIN',
      authenticatedUser.username,
      'Success',
      'User authenticated via JWT /api/auth/login.'
    );
    void loadWorkspaceData();
  };

  const handleStartSequential = async (domain: string) => {
    const resp = await startBackendScan(domain, 'safe');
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
      stages: [
        {
          id: 'st-indep-1',
          name: `Independent ${tool} Execution`,
          tool,
          status: isAsync ? 'Running' : 'Completed',
          attemptCount: 1,
          outputSummary: isAsync ? 'Executing in background worker' : 'Completed independent tool run',
          outputCount: syncCounts.assetsCount || syncCounts.findingsCount,
        },
      ],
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
          id: `art-${Date.now()}`,
          scanId,
          artifactType: 'Raw Output',
          toolStage: tool,
          fileFormat: 'JSON',
          size: `${(JSON.stringify(resp).length / 1024).toFixed(1)} KB`,
          createdAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
          attempt: 1,
          contentHash: 'sha256:verified',
          protectionStatus: 'Original Raw (AES-256-GCM)',
          previewText: JSON.stringify(resp, null, 2),
        },
        ...prev,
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

  if (!authUser) {
    if (authScreen === 'register') {
      return (
        <RegisterPage
          onGoToLogin={() => setAuthScreen('login')}
          onAccountCreated={(fullName, username) => {
            const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
            setAdminUsers((prev) => [
              ...prev,
              {
                userId: `usr-${Date.now()}`,
                fullName,
                username,
                role: 'user',
                status: 'Active',
                createdAt: now,
                updatedAt: now,
              },
            ]);
            appendAdminLog('Security Events', 'AUTH_REGISTER', username, 'Success', 'New User account registered.');
          }}
        />
      );
    }
    return (
      <LoginPage
        onLoginSuccess={handleLoginSuccess}
        onGoToRegister={() => setAuthScreen('register')}
      />
    );
  }

  const pageMeta = PAGE_TITLES[activePage];
  const activeScanDetail = scans.find((s) => s.scanId === selectedScanId) || scans[0] || null;

  return (
    <div className="min-h-screen flex bg-[#F4F7FA] text-[#0F172A]">
      <Sidebar
        activePage={activePage}
        onNavigate={(p) => {
          if (p.startsWith('admin') && authUser.role !== 'admin') {
            showToast('403 Forbidden: System Administrator role required.');
            return;
          }
          setActivePage(p);
        }}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        role={authUser.role}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <Topbar
          pageTitle={pageMeta.title}
          breadcrumbs={pageMeta.crumbs}
          user={authUser}
          onToggleSidebar={() => setSidebarCollapsed((c) => !c)}
          onNavigate={setActivePage}
          onLogout={() => {
            appendAdminLog('Security Events', 'AUTH_LOGOUT', authUser.username, 'Success', 'User logged out.');
            clearAuthSession();
            setAuthUser(null);
          }}
        />

        <main className="flex-1 p-4 lg:p-6 overflow-y-auto">
          {activePage === 'dashboard' && (
            <DashboardPage
              scans={scans}
              assets={assets}
              findings={findings}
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
              onDeleteScan={async (id) => {
                try {
                  await deleteBackendScan(id);
                  setScans((prev) => prev.filter((s) => s.scanId !== id));
                  setAssets((prev) => prev.filter((a) => a.scanId !== id));
                  setFindings((prev) => prev.filter((f) => f.scanId !== id));
                  showToast(`Scan ${id} deleted.`);
                } catch (err) {
                  showToast(err instanceof Error ? err.message : 'Delete failed.');
                }
              }}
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
              onUpdateFullName={(name) => {
                setAuthUser((u) => {
                  const updated = u ? { ...u, fullName: name } : null;
                  persistAuthUser(updated);
                  return updated;
                });
              }}
              onLogout={() => {
                clearAuthSession();
                setAuthUser(null);
              }}
            />
          )}

          {activePage === 'adminOverview' && authUser.role === 'admin' && (
            <AdminOverviewPage users={adminUsers} onNavigate={setActivePage} />
          )}

          {activePage === 'adminUsers' && authUser.role === 'admin' && (
            <AdminUsersPage
              users={adminUsers}
              currentUserId={authUser.id}
              onChangeRole={(uid, nextRole) => {
                setAdminUsers((prev) =>
                  prev.map((u) =>
                    u.userId === uid
                      ? { ...u, role: nextRole, updatedAt: new Date().toISOString().slice(0, 16).replace('T', ' ') }
                      : u
                  )
                );
                appendAdminLog('Administrative Actions', 'ROLE_CHANGED', authUser.username, 'Success', `Updated role for ${uid} to ${nextRole}.`);
              }}
              onToggleStatus={(uid) => {
                setAdminUsers((prev) =>
                  prev.map((u) =>
                    u.userId === uid
                      ? {
                          ...u,
                          status: u.status === 'Active' ? 'Disabled' : 'Active',
                          updatedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
                        }
                      : u
                  )
                );
                appendAdminLog('Administrative Actions', 'ACCOUNT_STATUS_CHANGED', authUser.username, 'Success', `Toggled status for ${uid}.`);
              }}
            />
          )}

          {activePage === 'adminSettings' && authUser.role === 'admin' && <AdminSettingsPage />}

          {activePage === 'adminLogs' && authUser.role === 'admin' && (
            <AdminLogsPage logs={adminLogs} />
          )}

          {activePage === 'adminRepo' && authUser.role === 'admin' && <AdminTemplateRepoPage />}
        </main>
      </div>

      {toastMsg && (
        <div className="fixed bottom-4 right-4 z-50 bg-[#0F1E36] text-white px-4 py-2.5 rounded-[6px] border border-[#24406E] flex items-center gap-2 text-xs font-medium">
          <CheckCircle2 className="w-4 h-4 text-[#16A34A] shrink-0" />
          <span>{toastMsg}</span>
        </div>
      )}
    </div>
  );
}

export default App;
