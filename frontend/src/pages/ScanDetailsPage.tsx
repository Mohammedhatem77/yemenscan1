import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Eye,
  FileCode2,
  FileJson,
  Info,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  Terminal,
  X,
  XCircle,
} from 'lucide-react';
import {
  AiAnalysisItem,
  ArtifactItem,
  AssetItem,
  AssetType,
  FindingItem,
  ReportItem,
  ScanJobItem,
} from '../types/yemscan';
import { ScanStatusBadge } from '../components/common/Badges';
import { ConfirmModal } from '../components/modals/ConfirmModal';
import { exportRawScanJson } from '../services/yemscanApi';
import { useLanguage } from '../i18n';
import { AssetsPage } from './AssetsPage';
import { FindingsPage } from './FindingsPage';

interface ScanDetailsPageProps {
  scan: ScanJobItem;
  assets: AssetItem[];
  findings: FindingItem[];
  artifacts: ArtifactItem[];
  analyses: AiAnalysisItem[];
  reports: ReportItem[];
  onBackToScans: () => void;
  onRefresh: () => void;
  onCancelScan: (scanId: string) => Promise<void> | void;
  onResumeScan?: (scanId: string) => Promise<void> | void;
  onNavigateToAi: () => void;
  onNavigateToReports: () => void;
}

export const ScanDetailsPage: React.FC<ScanDetailsPageProps> = ({
  scan,
  assets,
  findings,
  artifacts,
  analyses,
  reports,
  onBackToScans,
  onRefresh,
  onCancelScan,
  onResumeScan,
  onNavigateToAi,
  onNavigateToReports,
}) => {
  const { tr } = useLanguage();
  const [tab, setTab] = useState<'overview' | 'assets' | 'findings' | 'artifacts' | 'ai' | 'reports'>(
    'overview'
  );
  const [assetInitialTab, setAssetInitialTab] = useState<'all' | AssetType>('all');
  const [findingInitialTool, setFindingInitialTool] = useState<string>('all');
  const [expandedStageId, setExpandedStageId] = useState<string | null>(null);
  const [previewArtifact, setPreviewArtifact] = useState<ArtifactItem | null>(null);
  const [metadataArtifact, setMetadataArtifact] = useState<ArtifactItem | null>(null);
  const [artifactTypeFilter, setArtifactTypeFilter] = useState('all');
  const [artifactStageFilter, setArtifactStageFilter] = useState('all');
  const [confirmCancelOpen, setConfirmCancelOpen] = useState(false);
  const [resuming, setResuming] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const stageTimelineRef = useRef<HTMLDivElement | null>(null);
  const [exportingJson, setExportingJson] = useState(false);
  const [showRawStandaloneJson, setShowRawStandaloneJson] = useState(false);
  const [copiedConsole, setCopiedConsole] = useState(false);

  useEffect(() => {
    setTab('overview');
    setAssetInitialTab('all');
    setFindingInitialTool('all');
    setExpandedStageId(null);
  }, [scan.scanId]);

  const scanAssets = useMemo(
    () => assets.filter((a) => a.scanId === scan.scanId),
    [assets, scan.scanId]
  );
  const scanFindings = useMemo(
    () => findings.filter((f) => f.scanId === scan.scanId),
    [findings, scan.scanId]
  );
  const scanArtifacts = useMemo(
    () => artifacts.filter((a) => a.scanId === scan.scanId),
    [artifacts, scan.scanId]
  );
  const scanAnalyses = useMemo(
    () => analyses.filter((a) => a.scanId === scan.scanId),
    [analyses, scan.scanId]
  );
  const scanReports = useMemo(
    () => reports.filter((r) => r.scanId === scan.scanId),
    [reports, scan.scanId]
  );

  const filteredArtifacts = useMemo(() => {
    return scanArtifacts.filter((art) => {
      if (artifactTypeFilter !== 'all' && art.artifactType !== artifactTypeFilter) return false;
      if (artifactStageFilter !== 'all' && art.toolStage !== artifactStageFilter) return false;
      return true;
    });
  }, [scanArtifacts, artifactTypeFilter, artifactStageFilter]);

  const artifactStages = useMemo(
    () => Array.from(new Set(scanArtifacts.map((a) => a.toolStage))),
    [scanArtifacts]
  );

  const isSequential = scan.mode === 'sequential';
  const displayAssetsCount = scanAssets.length > 0 ? scanAssets.length : scan.assetsCount;
  const displayFindingsCount = scanFindings.length > 0 ? scanFindings.length : scan.findingsCount;
  const completedStagesCount = scan.stages.filter((s) => s.status === 'Completed').length;

  const openAssetsFiltered = (nextAssetTab: 'all' | AssetType = 'all') => {
    setAssetInitialTab(nextAssetTab);
    setTab('assets');
  };

  const openFindingsFiltered = (nextToolFilter = 'all') => {
    setFindingInitialTool(nextToolFilter);
    setTab('findings');
  };

  const getSequentialStageTarget = (
    stageId: string
  ): { label: string; onOpen: () => void } | null => {
    if (!isSequential) return null;
    switch (stageId) {
      case 'st-1':
        return { label: 'View Subdomains', onOpen: () => openAssetsFiltered('domain') };
      case 'st-2':
        return { label: 'View Open Ports', onOpen: () => openAssetsFiltered('host_port') };
      case 'st-3':
        return { label: 'View Web Services', onOpen: () => openAssetsFiltered('web_service') };
      case 'st-4':
        return { label: 'View Scoped Services', onOpen: () => openAssetsFiltered('web_service') };
      case 'st-5':
        return { label: 'View API Endpoints', onOpen: () => openAssetsFiltered('api_endpoint') };
      case 'st-6':
        return { label: 'View Nuclei Findings', onOpen: () => openFindingsFiltered('nuclei') };
      case 'st-7':
        return { label: 'View Wapiti Findings', onOpen: () => openFindingsFiltered('wapiti') };
      case 'st-8':
        return { label: 'View All Findings', onOpen: () => openFindingsFiltered('all') };
      default:
        return null;
    }
  };

  const isActiveScan = ['Created', 'Scheduled', 'Running', 'Cancellation Requested'].includes(scan.status);
  const isFailedOrBlocked = ['Failed', 'Blocked — No Targets', 'Scheduling Failed'].includes(scan.status);

  const canCancel = ['Created', 'Scheduled', 'Running'].includes(scan.status);
  const canResume =
    Boolean(onResumeScan) &&
    scan.mode === 'sequential' &&
    ['Cancelled', 'Failed', 'Partially Completed', 'Scheduling Failed'].includes(scan.status);
  const hasKnownProgress = typeof scan.progressPercentage === 'number';

  return (
    <div className="space-y-4">
      {/* Scan Header (Spec p.13) */}
      <div className="bento-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="tabular-tech text-base font-bold text-white">{scan.scanId}</span>
            <ScanStatusBadge status={scan.status} />
            {scan.nucleiVersion && (
              <span className="tabular-tech text-[11px] px-2 py-0.5 bg-[#0D1321] border border-[#1E293B] text-[#38BDF8] rounded-md">
                Nuclei {scan.nucleiVersion}
              </span>
            )}
          </div>

          <div className="text-xs text-slate-400 flex flex-wrap items-center gap-3">
            <span>
              Target: <strong className="tabular-tech text-[#38BDF8]">{scan.target}</strong>
            </span>
            <span>
              Mode: <strong className="capitalize text-slate-200">{scan.mode}</strong>
            </span>
            {scan.mode === 'independent' && scan.tool && (
              <span>
                Tool: <strong className="tabular-tech text-slate-200">{scan.tool}</strong>
              </span>
            )}
            <span>
              Created: <span className="tabular-tech text-slate-300">{scan.createdAt || '—'}</span>
            </span>
            {scan.startedAt && (
              <span>
                Started: <span className="tabular-tech text-slate-300">{scan.startedAt}</span>
              </span>
            )}
            {scan.finishedAt && (
              <span>
                Finished: <span className="tabular-tech text-slate-300">{scan.finishedAt}</span>
              </span>
            )}
          </div>

          {(scan.reason || scan.status === 'Blocked — No Targets') && (
            <div className="text-xs text-[#FACC15] bg-[#EAB308]/10 border border-[#EAB308]/35 px-2.5 py-1.5 rounded-md inline-flex items-center gap-1.5 mt-1">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              <span>
                {scan.reason ||
                  'Blocked — No Targets: No eligible in-scope inputs were produced for downstream stages.'}
              </span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onBackToScans}
            className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:bg-[#162033] hover:text-white flex items-center gap-1.5 transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>{tr('Back to My Scans', 'العودة إلى فحوصاتي')}</span>
          </button>

          <button
            type="button"
            onClick={onRefresh}
            className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1321] border border-[#1E293B] rounded-lg hover:bg-[#162033] hover:text-white flex items-center gap-1.5 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5 text-[#06B6D4]" />
            <span>{tr('Refresh', 'تحديث')}</span>
          </button>

          <button
            type="button"
            disabled={exportingJson}
            onClick={async () => {
              setExportingJson(true);
              try {
                await exportRawScanJson(
                  scan.scanId,
                  scan.standaloneResults || {
                    scan_id: scan.scanId,
                    target: scan.target,
                    mode: scan.mode,
                    tool: scan.tool,
                    status: scan.status,
                    assets: scanAssets,
                    findings: scanFindings,
                    logs: scan.logs || [],
                  }
                );
              } finally {
                setExportingJson(false);
              }
            }}
            className="px-3 py-1.5 text-xs font-semibold text-[#38BDF8] bg-[#0D1321] border border-[#38BDF8]/35 rounded-lg hover:bg-[#162033] hover:text-white disabled:opacity-60 flex items-center gap-1.5 transition-colors"
          >
            <FileJson className="w-3.5 h-3.5" />
            <span>{exportingJson ? tr('Exporting...', 'جاري التصدير...') : tr('Export Raw JSON', 'تصدير JSON الخام')}</span>
          </button>

          {canResume && onResumeScan && (
            <button
              type="button"
              disabled={resuming}
              onClick={async () => {
                setResuming(true);
                try {
                  await onResumeScan(scan.scanId);
                } finally {
                  setResuming(false);
                }
              }}
              className="px-3 py-1.5 text-xs font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-60 rounded-lg flex items-center gap-1.5 transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{resuming ? 'Resuming...' : 'Resume Scan'}</span>
            </button>
          )}

          {canCancel && (
            <button
              type="button"
              disabled={cancelling}
              onClick={() => setConfirmCancelOpen(true)}
              className="px-3 py-1.5 text-xs font-semibold text-[#F87171] bg-[#EF4444]/15 hover:bg-[#EF4444]/25 border border-[#EF4444]/35 disabled:opacity-60 rounded-lg flex items-center gap-1.5 transition-colors"
            >
              <XCircle className="w-3.5 h-3.5" />
              <span>{cancelling ? 'Cancelling...' : 'Cancel Scan'}</span>
            </button>
          )}
        </div>
      </div>

      {/* 6 Sub-Tabs Scoped to This Scan ID (Spec p.13) */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-[#1E293B] pb-2.5">
        {(
          [
            { id: 'overview', label: tr('Overview', 'نظرة عامة') },
            { id: 'assets', label: `${tr('Assets', 'الأصول')} (${scanAssets.length})` },
            { id: 'findings', label: `${tr('Findings', 'الثغرات')} (${scanFindings.length})` },
            { id: 'artifacts', label: `${tr('Artifacts', 'المخرجات')} (${scanArtifacts.length})` },
            { id: 'ai', label: tr('Security Analysis', 'التحليل الأمني') },
            { id: 'reports', label: tr('Reports', 'التقارير') },
          ] as const
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => {
              if (t.id === 'assets') openAssetsFiltered('all');
              else if (t.id === 'findings') openFindingsFiltered('all');
              else setTab(t.id);
            }}
            className={`px-3.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors ${
              tab === t.id
                ? 'bg-[#152238] text-white border-[#3B82F6]/45'
                : 'bg-[#111827] border-[#1E293B] text-slate-400 hover:text-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* ================================================================== */}
      {/* TAB 1: OVERVIEW (Monitoring, Stage Timeline, Results Summary)      */}
      {/* ================================================================== */}
      {tab === 'overview' && (
        <div className="space-y-4">
          {/* Progress (Spec p.13: Real progress or stage ratio; never invent fake %) */}
          <div className="bento-card p-4 space-y-2.5">
            <div className="flex items-center justify-between text-xs font-bold text-white">
              <span>Execution Progress</span>
              <span className="tabular-tech text-[#38BDF8]">
                {hasKnownProgress
                  ? `${scan.progressPercentage}%`
                  : scan.stages.length > 0
                  ? `${completedStagesCount} / ${scan.stages.length} stages completed`
                  : scan.status}
              </span>
            </div>
            <div className="w-full h-2 bg-[#0D1321] rounded-full overflow-hidden border border-[#1E293B]">
              {hasKnownProgress ? (
                <div
                  className="h-full bg-gradient-to-r from-[#3B82F6] to-[#06B6D4] transition-all duration-300"
                  style={{ width: `${scan.progressPercentage}%` }}
                />
              ) : (
                <div
                  className={`h-full bg-[#3B82F6] ${
                    canCancel ? 'w-1/3 animate-pulse' : 'w-full opacity-40'
                  }`}
                />
              )}
            </div>
          </div>

          {/* Results Summary Cards (Spec p.14) */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5 text-xs">
            <button
              type="button"
              onClick={() => openAssetsFiltered('all')}
              className="bento-card p-3.5 text-start hover:border-[#3B82F6]/50 transition-colors cursor-pointer group"
            >
              <div className="flex items-center justify-between text-slate-400">
                <span>Total Assets</span>
                {isSequential && (
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-[#38BDF8]" />
                )}
              </div>
              <div className="tabular-tech text-2xl font-bold text-white mt-1">
                {displayAssetsCount}
              </div>
            </button>

            <button
              type="button"
              onClick={() => openFindingsFiltered('all')}
              className="bento-card p-3.5 text-start hover:border-[#3B82F6]/50 transition-colors cursor-pointer group"
            >
              <div className="flex items-center justify-between text-slate-400">
                <span>Total Findings</span>
                {isSequential && (
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-[#38BDF8]" />
                )}
              </div>
              <div className="tabular-tech text-2xl font-bold text-[#F87171] mt-1">
                {displayFindingsCount}
              </div>
            </button>

            <button
              type="button"
              onClick={() => {
                stageTimelineRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
              }}
              className="bento-card p-3.5 text-start hover:border-[#3B82F6]/50 transition-colors cursor-pointer group"
            >
              <div className="flex items-center justify-between text-slate-400">
                <span>Completed Stages</span>
                {isSequential && (
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-[#38BDF8]" />
                )}
              </div>
              <div className="tabular-tech text-2xl font-bold text-[#34D399] mt-1">
                {completedStagesCount}
                {scan.stages.length > 0 && (
                  <span className="text-sm text-slate-500"> / {scan.stages.length}</span>
                )}
              </div>
            </button>

            <button
              type="button"
              onClick={() => {
                if (scanArtifacts.length > 0) setTab('artifacts');
                else if (displayFindingsCount > 0) openFindingsFiltered('all');
                else openAssetsFiltered('all');
              }}
              className="bento-card p-3.5 text-start hover:border-[#3B82F6]/50 transition-colors cursor-pointer group"
            >
              <div className="flex items-center justify-between text-slate-400">
                <span>Evidence Status</span>
                {isSequential && (
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-[#38BDF8]" />
                )}
              </div>
              <div className="mt-2 font-semibold">
                {scan.status === 'Partially Completed' || scan.status === 'Cancelled' ? (
                  <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-[#EAB308]/15 border border-[#EAB308]/35 text-[#FACC15]">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    <span>Incomplete Evidence</span>
                  </span>
                ) : isActiveScan ? (
                  <span className="text-[#60A5FA]">Collecting...</span>
                ) : isFailedOrBlocked ? (
                  <span className="text-[#F87171]">Unavailable</span>
                ) : (
                  <span className="text-[#34D399]">Verified Execution</span>
                )}
              </div>
            </button>
          </div>

          <div ref={stageTimelineRef} className="p-3 rounded-lg bg-[#0D1321] border border-[#1E293B] text-[11px] text-slate-400 flex items-center gap-2">
            <Info className="w-3.5 h-3.5 text-[#38BDF8] shrink-0" />
            <span>
              Zero findings does not certify scan completion or absence of vulnerabilities on the target; review stage statuses and execution coverage below.
            </span>
          </div>

          {/* Stage Timeline (Spec p.13: Actual stages only; single tool stage for Independent) */}
          <div className="bento-card p-4 space-y-3">
            <h3 className="text-sm font-bold text-white">Stage Timeline</h3>
            {scan.stages.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-400 bg-[#0D1321] border border-[#1E293B] rounded-lg">
                Stage execution records will appear here as reported by the backend session status.
              </div>
            ) : (
              <div className="space-y-2">
                {scan.stages.map((st) => {
                  const isExpanded = expandedStageId === st.id;
                  const stageTarget = getSequentialStageTarget(st.id);
                  return (
                    <div
                      key={st.id}
                      className="border border-[#1E293B] bg-[#0D1321] rounded-xl overflow-hidden"
                    >
                      <div className="p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <ScanStatusBadge status={st.status} />
                          <span className="font-bold text-white">{st.name}</span>
                          <span className="tabular-tech px-2 py-0.5 text-[10.5px] font-semibold bg-[#152238] border border-[#3B82F6]/30 text-[#38BDF8] rounded">
                            {st.tool}
                          </span>
                        </div>

                        <div className="flex items-center gap-3">
                          {stageTarget ? (
                            <button
                              type="button"
                              onClick={stageTarget.onOpen}
                              className="tabular-tech px-2 py-0.5 rounded bg-[#111827] border border-[#1E293B] hover:border-[#3B82F6]/50 text-slate-400 hover:text-[#38BDF8] inline-flex items-center gap-1 transition-colors"
                              title={stageTarget.label}
                            >
                              <span>
                                Outputs: <strong className="text-slate-200">{st.outputCount}</strong>
                              </span>
                              <ArrowUpRight className="w-3 h-3" />
                            </button>
                          ) : (
                            <span className="tabular-tech text-slate-400">
                              Outputs: <strong className="text-slate-200">{st.outputCount}</strong>
                            </span>
                          )}
                          <button
                            type="button"
                            onClick={() => setExpandedStageId(isExpanded ? null : st.id)}
                            className="px-2.5 py-1 text-[11px] font-medium text-slate-300 bg-[#111827] border border-[#1E293B] rounded-md hover:text-white flex items-center gap-1"
                          >
                            <span>Expand Details</span>
                            {isExpanded ? (
                              <ChevronUp className="w-3 h-3" />
                            ) : (
                              <ChevronDown className="w-3 h-3" />
                            )}
                          </button>
                        </div>
                      </div>

                      {isExpanded && (
                        <div className="px-3.5 py-3 bg-[#090D16] border-t border-[#1E293B] text-xs space-y-1.5 text-slate-300">
                          <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-400">
                            <span>
                              Attempt Count:{' '}
                              <strong className="tabular-tech text-slate-200">
                                {st.attemptCount}
                              </strong>
                            </span>
                            <span>
                              Started:{' '}
                              <span className="tabular-tech text-slate-200">
                                {st.startedAt || '—'}
                              </span>
                            </span>
                            <span>
                              Finished:{' '}
                              <span className="tabular-tech text-slate-200">
                                {st.finishedAt || '—'}
                              </span>
                            </span>
                            {st.durationSec !== undefined && (
                              <span>
                                Duration:{' '}
                                <span className="tabular-tech text-slate-200">
                                  {st.durationSec}s
                                </span>
                              </span>
                            )}
                          </div>
                          <div>
                            <span className="text-slate-400">Safe Summary:</span> {st.outputSummary}
                          </div>
                          {st.reason && (
                            <div className="text-[#FACC15]">
                              Stop / Skip Reason: {st.reason}
                            </div>
                          )}
                          <div className="pt-1">
                            <button
                              type="button"
                              onClick={() => {
                                setArtifactStageFilter('all');
                                setTab('artifacts');
                              }}
                              className="text-[11px] font-semibold text-[#38BDF8] hover:text-white"
                            >
                              View Stage Artifacts →
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Standalone Tool Structured Output Viewer (Item 5) */}
          {scan.mode === 'independent' && (
            <div className="bento-card p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <FileCode2 className="w-4 h-4 text-[#38BDF8]" />
                  <h3 className="text-sm font-bold text-white">
                    {tr('Standalone Tool Output', 'مخرجات الأداة المستقلة')} ({(scan.tool || 'tool').toUpperCase()})
                  </h3>
                </div>
                {scan.standaloneResults && (
                  <button
                    type="button"
                    onClick={() => setShowRawStandaloneJson((v) => !v)}
                    className="px-2.5 py-1 text-[11px] font-semibold rounded-md bg-[#0D1321] border border-[#1E293B] text-[#38BDF8] hover:text-white transition-colors"
                  >
                    {showRawStandaloneJson
                      ? tr('Show Structured View', 'عرض الجدول المنظم')
                      : tr('Inspect Raw JSON', 'عرض JSON الخام')}
                  </button>
                )}
              </div>

              {showRawStandaloneJson && scan.standaloneResults ? (
                <pre
                  dir="ltr"
                  className="p-3.5 rounded-xl bg-[#070B13] border border-[#182235] text-emerald-300 font-tech text-xs max-h-80 overflow-auto leading-relaxed"
                >
                  {JSON.stringify(scan.standaloneResults, null, 2)}
                </pre>
              ) : scanAssets.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-start border-collapse text-xs">
                    <thead>
                      <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] text-slate-400">
                        <th className="py-2 px-3 text-start">{tr('Type', 'النوع')}</th>
                        <th className="py-2 px-3 text-start">{tr('Discovered Value', 'القيمة المكتشفة')}</th>
                        <th className="py-2 px-3 text-start">{tr('HTTP / Port', 'الحالة / المنفذ')}</th>
                        <th className="py-2 px-3 text-start">{tr('Technologies / Title', 'التقنيات / العنوان')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E293B]/75">
                      {scanAssets.slice(0, 25).map((a) => (
                        <tr key={a.id} className="hover:bg-[#162033]/60">
                          <td className="py-2 px-3 tabular-tech text-slate-300">{a.type}</td>
                          <td className="py-2 px-3 tabular-tech font-medium text-[#38BDF8] break-all">
                            {a.value}
                          </td>
                          <td className="py-2 px-3 tabular-tech text-slate-200">
                            {a.statusCode ?? a.port ?? '—'}
                          </td>
                          <td className="py-2 px-3 text-slate-300">
                            {a.technologies?.length
                              ? a.technologies.join(', ')
                              : a.title || a.scopeReason}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : scanFindings.length > 0 ? (
                <div className="text-xs text-slate-300">
                  {tr(
                    `${scanFindings.length} security finding(s) extracted. Open the Findings tab above for full CVSS/CVE details.`,
                    `تم استخلاص ${scanFindings.length} نتيجة أمنية. افتح تبويب الثغرات أعلاه لعرض التفاصيل الكاملة.`
                  )}
                </div>
              ) : (
                <div className="p-4 rounded-lg bg-[#0D1321] border border-[#1E293B] text-xs text-slate-400">
                  {canCancel
                    ? tr(
                        'Tool container is currently executing in the background worker...',
                        'حاوية الأداة قيد التنفيذ حاليًا في عامل الخلفية...'
                      )
                    : tr(
                        'No structured records returned for this run. Check execution console logs below.',
                        'لم تُرجع هذه العملية سجلات إضافية؛ راجع سجل التنفيذ أدناه.'
                      )}
                </div>
              )}
            </div>
          )}

          {/* Live Execution Console / Logs Panel (Item 5) */}
          <div className="bento-card overflow-hidden">
            <div className="px-4 py-2.5 bg-[#0D1321] border-b border-[#1E293B] flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-bold text-white">
                <Terminal className="w-3.5 h-3.5 text-[#38BDF8]" />
                <span>{tr('Execution Console & Worker Logs', 'وحدة طرفية وسجل تنفيذ الأدوات')}</span>
              </div>
              {scan.logs && scan.logs.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText((scan.logs || []).join('\n'));
                    setCopiedConsole(true);
                    window.setTimeout(() => setCopiedConsole(false), 2000);
                  }}
                  className="px-2 py-1 rounded bg-[#111827] border border-[#1E293B] text-[11px] text-slate-300 hover:text-white inline-flex items-center gap-1"
                >
                  {copiedConsole ? (
                    <Check className="w-3 h-3 text-[#34D399]" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  <span>{copiedConsole ? tr('Copied', 'تم النسخ') : tr('Copy Logs', 'نسخ السجل')}</span>
                </button>
              )}
            </div>
            <div
              dir="ltr"
              className="p-3.5 bg-[#070B13] font-tech text-[11.5px] max-h-60 overflow-y-auto space-y-1 text-slate-300"
            >
              {scan.logs && scan.logs.length > 0 ? (
                scan.logs.map((line, idx) => (
                  <div key={idx} className="flex items-start gap-2.5 leading-relaxed">
                    <span className="text-slate-600 select-none shrink-0">
                      {String(idx + 1).padStart(2, '0')}
                    </span>
                    <span className="text-emerald-300/95 break-all">{line}</span>
                  </div>
                ))
              ) : (
                <div className="text-slate-500">
                  {canCancel
                    ? '[worker] Execution dispatched to Celery worker queue — awaiting live stream...'
                    : `[session] Scan ${scan.scanId} status: ${scan.status}`}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: ASSETS (Reused Component Fixed to Scan ID per Spec p.13) */}
      {tab === 'assets' && (
        <AssetsPage
          assets={scanAssets}
          fixedScanId={scan.scanId}
          initialTab={assetInitialTab}
          onOpenScanDetails={() => {}}
          onViewRelatedFindings={() => setTab('findings')}
        />
      )}

      {/* TAB 3: FINDINGS (Reused Component Fixed to Scan ID per Spec p.13) */}
      {tab === 'findings' && (
        <FindingsPage
          findings={scanFindings}
          fixedScanId={scan.scanId}
          initialToolFilter={findingInitialTool}
          onOpenScanDetails={() => {}}
          onViewAsset={() => setTab('assets')}
        />
      )}

      {/* TAB 4: ARTIFACTS (Spec p.14: AES-256-GCM Protection, No File System Paths) */}
      {tab === 'artifacts' && (
        <div className="space-y-3">
          <div className="bento-card p-3 flex flex-wrap items-center justify-between gap-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={artifactTypeFilter}
                onChange={(e) => setArtifactTypeFilter(e.target.value)}
                className="px-2.5 py-1.5 bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200"
              >
                <option value="all">Type: All Artifacts</option>
                <option value="Raw Output">Raw Output</option>
                <option value="Selection Manifest">Selection Manifest</option>
                <option value="Execution Metadata">Execution Metadata</option>
                <option value="Execution Log">Execution Log</option>
                <option value="Supporting Evidence">Supporting Evidence</option>
              </select>

              <select
                value={artifactStageFilter}
                onChange={(e) => setArtifactStageFilter(e.target.value)}
                className="px-2.5 py-1.5 bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200"
              >
                <option value="all">Stage / Tool: All</option>
                {artifactStages.map((stg) => (
                  <option key={stg} value={stg}>
                    {stg}
                  </option>
                ))}
              </select>

              <button
                type="button"
                onClick={() => {
                  setArtifactTypeFilter('all');
                  setArtifactStageFilter('all');
                }}
                className="px-2.5 py-1.5 bg-[#0D1321] border border-[#1E293B] rounded-lg text-slate-300 hover:text-white inline-flex items-center gap-1"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Clear Filters</span>
              </button>
            </div>

            <span className="text-[11px] text-slate-400 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-[#10B981]" />
              <span>Authenticated API Retrieval • AES-256-GCM Integrity</span>
            </span>
          </div>

          <div className="bento-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-medium text-slate-400">
                    <th className="py-2.5 px-3.5">Artifact Type</th>
                    <th className="py-2.5 px-3.5">Tool / Stage</th>
                    <th className="py-2.5 px-3.5">File Format</th>
                    <th className="py-2.5 px-3.5">Size</th>
                    <th className="py-2.5 px-3.5">Created At</th>
                    <th className="py-2.5 px-3.5">Attempt</th>
                    <th className="py-2.5 px-3.5">Content Hash</th>
                    <th className="py-2.5 px-3.5">Protection / Availability</th>
                    <th className="py-2.5 px-3.5 text-center">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E293B]/75 text-xs">
                  {filteredArtifacts.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="py-8 text-center text-slate-400">
                        {scanArtifacts.length === 0
                          ? 'No Artifacts recorded for this scan yet.'
                          : 'No Filter Matches.'}
                      </td>
                    </tr>
                  ) : (
                    filteredArtifacts.map((art) => (
                      <tr key={art.id} className="hover:bg-[#162033]/75 transition-colors">
                        <td className="py-3 px-3.5 font-semibold text-white">
                          {art.artifactType}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-[#38BDF8]">
                          {art.toolStage}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-300">
                          {art.fileFormat}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-300">{art.size}</td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-400">
                          {art.createdAt}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-slate-300">
                          #{art.attempt}
                        </td>
                        <td className="py-3 px-3.5 tabular-tech text-[11px] text-slate-400 max-w-[140px] truncate">
                          {art.contentHash || 'N/A'}
                        </td>
                        <td className="py-3 px-3.5">
                          <span
                            className={`px-2 py-0.5 text-[10.5px] font-semibold rounded border ${
                              art.protectionStatus === 'Unavailable'
                                ? 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35'
                                : art.protectionStatus === 'Redacted Copy'
                                ? 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35'
                                : 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35'
                            }`}
                          >
                            {art.protectionStatus}
                          </span>
                        </td>
                        <td className="py-3 px-3.5 text-center">
                          <div className="flex items-center justify-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => setMetadataArtifact(art)}
                              className="px-2 py-1 text-[11px] bg-[#0D1321] border border-[#1E293B] rounded text-slate-300 hover:text-white"
                            >
                              Metadata
                            </button>
                            <button
                              type="button"
                              disabled={art.protectionStatus === 'Unavailable'}
                              onClick={() => setPreviewArtifact(art)}
                              className="p-1.5 bg-[#0D1321] border border-[#1E293B] rounded text-[#38BDF8] hover:border-[#3B82F6]/50 disabled:opacity-40"
                              title="Safe Preview"
                            >
                              <Eye className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={art.protectionStatus === 'Unavailable'}
                              onClick={() => {
                                const blob = new Blob([art.previewText || '{}'], {
                                  type: 'application/json',
                                });
                                const url = URL.createObjectURL(blob);
                                const a = document.createElement('a');
                                a.href = url;
                                a.download = `${art.scanId}-${art.toolStage.toLowerCase()}.${art.fileFormat.toLowerCase()}`;
                                a.click();
                                URL.revokeObjectURL(url);
                              }}
                              className="p-1.5 bg-[#0D1321] border border-[#1E293B] rounded text-slate-200 hover:border-[#3B82F6]/50 disabled:opacity-40"
                              title="Authenticated Download"
                            >
                              <Download className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: AI ANALYSIS */}
      {tab === 'ai' && (
        <div className="bento-card p-5 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-white">Scan Security Analysis</h3>
            <button
              type="button"
              onClick={onNavigateToAi}
              className="px-3.5 py-1.5 font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] rounded-lg transition-colors"
            >
              Open Security Analysis Workspace
            </button>
          </div>
          {scanAnalyses.length === 0 ? (
            <p className="text-slate-400">
              Open the Security Analysis workspace to inspect or initiate validated ISAE security analysis for this scan.
            </p>
          ) : (
            scanAnalyses.map((an) => (
              <div key={an.id} className="p-3 border border-[#1E293B] bg-[#0D1321] rounded-lg space-y-1">
                <div className="font-bold text-white">
                  {an.modelName} — {an.status}
                </div>
                {an.summary && <p className="text-slate-300">{an.summary}</p>}
              </div>
            ))
          )}
        </div>
      )}

      {/* TAB 6: REPORTS */}
      {tab === 'reports' && (
        <div className="bento-card p-5 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-white">Scan Reports</h3>
            <button
              type="button"
              onClick={onNavigateToReports}
              className="px-3.5 py-1.5 font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] rounded-lg transition-colors"
            >
              Open Reports Center
            </button>
          </div>
          {scanReports.length === 0 ? (
            <p className="text-slate-400">
              Open the Reports Center to generate and export Executive or Technical reports for this scan.
            </p>
          ) : (
            scanReports.map((r) => (
              <div key={r.id} className="p-3 border border-[#1E293B] bg-[#0D1321] rounded-lg flex items-center justify-between text-slate-200">
                <span className="tabular-tech font-semibold">{r.reportId} ({r.type})</span>
                <span>{r.status}</span>
              </div>
            ))
          )}
        </div>
      )}

      {/* Artifact Metadata Modal */}
      {metadataArtifact && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4">
          <div
            role="dialog"
            aria-modal="true"
            className="w-full max-w-md bg-[#111827] border border-[#1E293B] rounded-xl p-5 space-y-3 text-xs shadow-2xl"
          >
            <div className="flex items-center justify-between border-b border-[#1E293B] pb-2.5">
              <span className="font-bold text-sm text-white">Artifact Metadata</span>
              <button
                type="button"
                onClick={() => setMetadataArtifact(null)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="space-y-1.5 text-slate-300">
              <div>
                <strong>Scan ID:</strong>{' '}
                <span className="tabular-tech text-white">{metadataArtifact.scanId}</span>
              </div>
              <div>
                <strong>Artifact Type:</strong> {metadataArtifact.artifactType}
              </div>
              <div>
                <strong>Stage / Tool:</strong>{' '}
                <span className="tabular-tech text-[#38BDF8]">{metadataArtifact.toolStage}</span>
              </div>
              <div>
                <strong>Format / Size:</strong>{' '}
                <span className="tabular-tech">
                  {metadataArtifact.fileFormat} • {metadataArtifact.size}
                </span>
              </div>
              <div>
                <strong>Integrity Digest:</strong>{' '}
                <span className="tabular-tech break-all">{metadataArtifact.contentHash}</span>
              </div>
              <div>
                <strong>Protection:</strong> {metadataArtifact.protectionStatus}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Safe Artifact Preview Modal */}
      {previewArtifact && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4">
          <div
            role="dialog"
            aria-modal="true"
            className="w-full max-w-2xl bg-[#111827] border border-[#1E293B] rounded-xl overflow-hidden shadow-2xl"
          >
            <div className="px-4 py-3 bg-[#0D1321] border-b border-[#1E293B] flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-bold text-white">
                <FileCode2 className="w-4 h-4 text-[#38BDF8]" />
                <span>
                  {previewArtifact.artifactType} — {previewArtifact.toolStage} (
                  {previewArtifact.protectionStatus})
                </span>
              </div>
              <button
                type="button"
                onClick={() => setPreviewArtifact(null)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <pre className="p-4 bg-[#090D16] text-emerald-300 tabular-tech text-xs max-h-96 overflow-auto leading-relaxed">
              {previewArtifact.previewText || 'No supported preview available.'}
            </pre>
          </div>
        </div>
      )}

      <ConfirmModal
        isOpen={confirmCancelOpen}
        title="Cancel Active Scan"
        message={`Send cancellation request for ${scan.scanId}? Valid partial findings and artifacts collected so far will remain accessible.`}
        confirmLabel="Cancel Scan"
        onConfirm={() => {
          setConfirmCancelOpen(false);
          setCancelling(true);
          void Promise.resolve(onCancelScan(scan.scanId)).finally(() => setCancelling(false));
        }}
        onCancel={() => setConfirmCancelOpen(false)}
      />
    </div>
  );
};
