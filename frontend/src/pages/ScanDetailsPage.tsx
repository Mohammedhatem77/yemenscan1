import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  ArrowUpRight,
  ChevronDown,
  ChevronUp,
  Cpu,
  Download,
  Eye,
  FileBarChart2,
  FileCode2,
  Lock,
  Play,
  RefreshCw,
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
  ToolId,
} from '../types/yemscan';
import { ScanStatusBadge } from '../components/common/Badges';
import { StandaloneToolResultsPanel } from '../components/standalone/StandaloneToolResultsPanel';
import { AssetsPage } from './AssetsPage';
import { FindingsPage } from './FindingsPage';

interface ScanDetailsPageProps {
  scan: ScanJobItem;
  assets: AssetItem[];
  findings: FindingItem[];
  artifacts: ArtifactItem[];
  analyses: AiAnalysisItem[];
  reports: ReportItem[];
  standaloneResults?: Record<string, unknown> | null;
  onChainToTool?: (tool: ToolId, target: string) => void;
  onBackToScans: () => void;
  onRefresh: () => void;
  onCancelScan: (scanId: string) => Promise<void> | void;
  onResumeScan?: (scanId: string) => Promise<void> | void;
  onNavigateToAi: (scanId?: string) => void;
  onNavigateToReports: (scanId?: string) => void;
}

export const ScanDetailsPage: React.FC<ScanDetailsPageProps> = ({
  scan,
  assets,
  findings,
  artifacts,
  analyses,
  reports,
  standaloneResults,
  onChainToTool,
  onBackToScans,
  onRefresh,
  onCancelScan,
  onResumeScan,
  onNavigateToAi,
  onNavigateToReports,
}) => {
  const [tab, setTab] = useState<'overview' | 'assets' | 'findings' | 'artifacts' | 'ai' | 'reports'>('overview');
  const [assetInitialTab, setAssetInitialTab] = useState<'all' | AssetType>('all');
  const [findingInitialTool, setFindingInitialTool] = useState<string>('all');
  const [expandedStageId, setExpandedStageId] = useState<string | null>(null);
  const [previewArtifact, setPreviewArtifact] = useState<ArtifactItem | null>(null);
  const [resuming, setResuming] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const stageTimelineRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setTab('overview');
    setAssetInitialTab('all');
    setFindingInitialTool('all');
    setExpandedStageId(null);
  }, [scan.scanId]);

  const scanAssets = assets.filter((a) => a.scanId === scan.scanId);
  const scanFindings = findings.filter((f) => f.scanId === scan.scanId);
  const scanArtifacts = artifacts.filter((a) => a.scanId === scan.scanId);
  const scanAnalyses = analyses.filter((a) => a.scanId === scan.scanId);
  const scanReports = reports.filter((r) => r.scanId === scan.scanId);

  const isIndependent = scan.mode === 'independent';
  const isSequential = scan.mode === 'sequential';
  const showFindingsTab =
    !isIndependent ||
    scan.tool === 'wapiti' ||
    scan.tool === 'nuclei' ||
    scanFindings.length > 0;

  useEffect(() => {
    if (tab === 'findings' && !showFindingsTab) {
      setTab('overview');
    } else if (isIndependent && (tab === 'ai' || tab === 'reports')) {
      setTab('overview');
    }
  }, [tab, showFindingsTab, isIndependent, scan.scanId]);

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

  return (
    <div className="space-y-4">
      {/* Scan Header */}
      <div className="enterprise-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="tabular-tech text-base font-bold text-[#0F1E36]">{scan.scanId}</span>
            <ScanStatusBadge status={scan.status} />
            {scan.nucleiVersion && (
              <span className="tabular-tech text-[11px] px-2 py-0.5 bg-slate-100 border border-[#E2E8F0] rounded-[4px]">
                Nuclei {scan.nucleiVersion}
              </span>
            )}
          </div>
          <div className="text-xs text-slate-500 flex flex-wrap items-center gap-3">
            <span>
              Target: <strong className="tabular-tech text-[#2563EB]">{scan.target}</strong>
            </span>
            <span>Mode: <strong className="capitalize text-[#0F1E36]">{scan.mode}</strong></span>
            {scan.tool && <span>Tool: <strong className="tabular-tech">{scan.tool}</strong></span>}
            <span>Created: <span className="tabular-tech">{scan.createdAt}</span></span>
          </div>
          {scan.reason && (
            <div className="text-xs text-amber-700 bg-amber-50 border border-amber-200 px-2.5 py-1 rounded-[4px] inline-block mt-1">
              {scan.reason}
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onBackToScans}
            className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50 flex items-center gap-1"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to My Scans</span>
          </button>
          <button
            type="button"
            onClick={onRefresh}
            className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50 flex items-center gap-1"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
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
              className="px-3 py-1.5 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-60 rounded-[4px] flex items-center gap-1"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{resuming ? 'Resuming...' : 'Resume Scan'}</span>
            </button>
          )}
          {canCancel && (
            <button
              type="button"
              disabled={cancelling}
              onClick={async () => {
                setCancelling(true);
                try {
                  await onCancelScan(scan.scanId);
                } finally {
                  setCancelling(false);
                }
              }}
              className="px-3 py-1.5 text-xs font-semibold text-white bg-[#DC2626] hover:bg-red-700 disabled:opacity-60 rounded-[4px] flex items-center gap-1"
            >
              <XCircle className="w-3.5 h-3.5" />
              <span>{cancelling ? 'Cancelling...' : 'Cancel Scan'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Sub-Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] pb-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(isIndependent
            ? ([
                { id: 'overview', label: 'Overview' },
                { id: 'assets', label: `Assets (${scanAssets.length})` },
                ...(showFindingsTab ? [{ id: 'findings' as const, label: `Findings (${scanFindings.length})` }] : []),
                { id: 'artifacts', label: `Artifacts (${scanArtifacts.length})` },
              ] as const)
            : ([
                { id: 'overview', label: 'Overview' },
                { id: 'assets', label: `Assets (${scanAssets.length})` },
                { id: 'findings', label: `Findings (${scanFindings.length})` },
                { id: 'artifacts', label: `Artifacts (${scanArtifacts.length})` },
                { id: 'ai', label: `AI Analysis (${scanAnalyses.length})` },
                { id: 'reports', label: `Reports (${scanReports.length})` },
              ] as const)
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                if (t.id === 'assets') openAssetsFiltered('all');
                else if (t.id === 'findings') openFindingsFiltered('all');
                else setTab(t.id);
              }}
              className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
                tab === t.id ? 'bg-[#0F1E36] text-white' : 'bg-white border border-[#E2E8F0] text-slate-700'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {isIndependent && (scan.tool === 'nuclei' || scan.tool === 'wapiti') && (
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => onNavigateToAi(scan.scanId)}
              className="px-3 py-1.5 text-xs font-semibold rounded-[4px] border border-blue-200 bg-blue-50 text-[#2563EB] hover:bg-blue-100 inline-flex items-center gap-1.5"
              title="Open AI Analysis Center pre-selected to this scan"
            >
              <Cpu className="w-3.5 h-3.5" />
              <span>AI Analysis</span>
              <ArrowRight className="w-3 h-3" />
            </button>
            <button
              type="button"
              onClick={() => onNavigateToReports(scan.scanId)}
              className="px-3 py-1.5 text-xs font-semibold rounded-[4px] border border-[#E2E8F0] bg-white text-[#0F1E36] hover:bg-slate-50 inline-flex items-center gap-1.5"
              title="Open Reports Center pre-selected to this scan"
            >
              <FileBarChart2 className="w-3.5 h-3.5 text-[#2563EB]" />
              <span>Reports</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>
        )}
      </div>

      {/* OVERVIEW TAB */}
      {tab === 'overview' && (
        <div className="space-y-4">
          {/* Progress */}
          <div className="enterprise-card p-4 space-y-2">
            <div className="flex items-center justify-between text-xs font-bold text-[#0F1E36]">
              <span>Execution Progress</span>
              <span className="tabular-tech text-[#2563EB]">
                {scan.progressPercentage !== undefined
                  ? `${scan.progressPercentage}%`
                  : `${scan.stages.filter((s) => s.status === 'Completed').length} / ${scan.stages.length} stages`}
              </span>
            </div>
            <div className="w-full h-2.5 bg-slate-100 rounded-[4px] overflow-hidden border border-[#E2E8F0]">
              <div
                className="h-full bg-[#2563EB] transition-all duration-300"
                style={{ width: `${scan.progressPercentage ?? 0}%` }}
              />
            </div>
          </div>

          {/* Results Summary */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <button
              type="button"
              onClick={() => openAssetsFiltered('all')}
              className="enterprise-card p-3.5 text-left hover:border-[#2563EB] transition-colors cursor-pointer group"
            >
              <div className="flex items-center justify-between text-slate-500">
                <span>Total Assets</span>
                {isSequential && (
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 group-hover:text-[#2563EB]" />
                )}
              </div>
              <div className="tabular-tech text-2xl font-bold text-[#0F1E36] mt-1">{displayAssetsCount}</div>
            </button>
            <button
              type="button"
              onClick={() => openFindingsFiltered('all')}
              className="enterprise-card p-3.5 text-left hover:border-[#2563EB] transition-colors cursor-pointer group"
            >
              <div className="flex items-center justify-between text-slate-500">
                <span>Total Findings</span>
                {isSequential && (
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 group-hover:text-[#2563EB]" />
                )}
              </div>
              <div className="tabular-tech text-2xl font-bold text-[#DC2626] mt-1">{displayFindingsCount}</div>
            </button>
            <button
              type="button"
              onClick={() => {
                stageTimelineRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                if (scan.stages.length > 0) {
                  const firstInteresting =
                    scan.stages.find((s) => s.status === 'Running' || s.status === 'Failed' || s.outputCount > 0) ||
                    scan.stages[0];
                  setExpandedStageId((cur) => (cur === firstInteresting.id ? null : firstInteresting.id));
                }
              }}
              className="enterprise-card p-3.5 text-left hover:border-[#2563EB] transition-colors cursor-pointer group"
            >
              <div className="flex items-center justify-between text-slate-500">
                <span>Completed Stages</span>
                {isSequential && (
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 group-hover:text-[#2563EB]" />
                )}
              </div>
              <div className="tabular-tech text-2xl font-bold text-[#16A34A] mt-1">
                {completedStagesCount}
                {scan.stages.length > 0 && (
                  <span className="text-xs font-medium text-slate-400 ml-1">/ {scan.stages.length}</span>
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
              className="enterprise-card p-3.5 text-left hover:border-[#2563EB] transition-colors cursor-pointer group"
            >
              <div className="flex items-center justify-between text-slate-500">
                <span>Evidence Status</span>
                {isSequential && (
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 group-hover:text-[#2563EB]" />
                )}
              </div>
              <div className="mt-1.5 font-semibold text-[#0F1E36]">
                {scan.status === 'Partially Completed' || scan.status === 'Cancelled' ? (
                  <span className="text-amber-700 flex items-center gap-1">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    Incomplete Evidence
                  </span>
                ) : isActiveScan ? (
                  <span className="text-[#2563EB]">Collecting...</span>
                ) : isFailedOrBlocked ? (
                  <span className="text-[#DC2626]">Unavailable</span>
                ) : (
                  <span className="text-[#16A34A]">Verified</span>
                )}
              </div>
            </button>
          </div>

          {/* Rich Standalone Tool Diagnostics & Outputs (All 7 Independent Tools) */}
          {scan.mode === 'independent' && scan.tool && (
            <StandaloneToolResultsPanel
              scan={scan}
              rawResults={standaloneResults}
              onChainToTool={onChainToTool}
              onRefreshScan={onRefresh}
            />
          )}

          {/* Stage Timeline */}
          <div ref={stageTimelineRef} className="enterprise-card p-4 space-y-2.5">
            <h3 className="text-sm font-bold text-[#0F1E36]">Stage Timeline</h3>
            <div className="space-y-2">
              {scan.stages.length === 0 ? (
                <div className="py-4 text-center text-xs text-slate-500">
                  No stage telemetry available yet.
                </div>
              ) : (
                scan.stages.map((st) => {
                  const isExpanded = expandedStageId === st.id;
                  const stageTarget = getSequentialStageTarget(st.id);
                  return (
                    <div
                      key={st.id}
                      className={`border rounded-[6px] overflow-hidden transition-colors ${
                        isExpanded ? 'border-[#2563EB]' : 'border-[#E2E8F0]'
                      }`}
                    >
                      <div
                        role="button"
                        tabIndex={0}
                        onClick={() => setExpandedStageId(isExpanded ? null : st.id)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setExpandedStageId(isExpanded ? null : st.id);
                          }
                        }}
                        className="p-3 bg-white hover:bg-slate-50 transition-colors cursor-pointer flex flex-wrap items-center justify-between gap-2 text-xs"
                      >
                        <div className="flex items-center gap-2.5">
                          <ScanStatusBadge status={st.status} />
                          <span className="font-bold text-[#0F1E36]">{st.name}</span>
                          <span className="tabular-tech px-2 py-0.5 text-[10px] font-bold bg-[#0F1E36] text-sky-300 rounded-[4px]">
                            {st.tool}
                          </span>
                        </div>
                        <div className="flex items-center gap-3">
                          {st.outputSummary.includes('awaiting unification') && (
                            <span className="px-2 py-0.5 text-[10px] font-medium bg-amber-50 text-amber-700 border border-amber-200 rounded-[4px]">
                              Awaiting unification with Nuclei
                            </span>
                          )}
                          {stageTarget ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                stageTarget.onOpen();
                              }}
                              className="tabular-tech px-2 py-0.5 rounded-[4px] border border-[#E2E8F0] bg-slate-50 hover:border-[#2563EB] hover:text-[#2563EB] text-slate-600 inline-flex items-center gap-1 transition-colors"
                              title={stageTarget.label}
                            >
                              <span>
                                Outputs: <strong className="text-[#0F1E36]">{st.outputCount}</strong>
                              </span>
                              <ArrowUpRight className="w-3 h-3" />
                            </button>
                          ) : (
                            <span className="tabular-tech text-slate-500">
                              Outputs: <strong className="text-[#0F1E36]">{st.outputCount}</strong>
                            </span>
                          )}
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setExpandedStageId(isExpanded ? null : st.id);
                            }}
                            className="px-2 py-1 text-[11px] font-medium border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100 flex items-center gap-1"
                          >
                            <span>{isExpanded ? 'Hide Details' : 'Expand Details'}</span>
                            {isExpanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
                          </button>
                        </div>
                      </div>
                      {isExpanded && (
                        <div className="px-3.5 py-2.5 bg-slate-50 border-t border-[#E2E8F0] text-xs space-y-1.5 text-slate-600">
                          <div>
                            Attempt Count: <span className="tabular-tech font-semibold">{st.attemptCount}</span> •
                            Started: <span className="tabular-tech">{st.startedAt || '—'}</span> •
                            Finished: <span className="tabular-tech">{st.finishedAt || '—'}</span>
                          </div>
                          <div className="flex flex-wrap items-baseline gap-1.5">
                            <span>Safe Summary:</span>
                            <span dir="auto">{st.outputSummary}</span>
                          </div>
                          {st.reason && <div className="text-amber-700">Reason: {st.reason}</div>}
                          {stageTarget && (
                            <div className="pt-1">
                              <button
                                type="button"
                                onClick={stageTarget.onOpen}
                                className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold text-[#2563EB] bg-white border border-[#2563EB]/30 rounded-[4px] hover:bg-blue-50"
                              >
                                <span>{stageTarget.label}</span>
                                <ArrowUpRight className="w-3 h-3" />
                              </button>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* ASSETS TAB (Reused Component Scoped to Scan ID) */}
      {tab === 'assets' && (
        <AssetsPage
          assets={scanAssets}
          fixedScanId={scan.scanId}
          standaloneTool={isIndependent ? scan.tool : undefined}
          initialTab={assetInitialTab}
          onOpenScanDetails={() => {}}
        />
      )}

      {/* FINDINGS TAB (Reused Component Scoped to Scan ID) */}
      {tab === 'findings' && (
        <FindingsPage
          findings={scanFindings}
          fixedScanId={scan.scanId}
          standaloneTool={isIndependent ? scan.tool : undefined}
          initialToolFilter={findingInitialTool}
          onOpenScanDetails={() => {}}
        />
      )}

      {/* ARTIFACTS TAB */}
      {tab === 'artifacts' && (
        <div className="enterprise-card overflow-hidden">
          <div className="px-4 py-3 border-b border-[#E2E8F0] flex items-center justify-between">
            <h3 className="text-xs font-bold text-[#0F1E36]">Technical Artifacts</h3>
            <span className="text-[11px] text-slate-500 flex items-center gap-1">
              <Lock className="w-3 h-3 text-[#16A34A]" />
              Authenticated Owner-Isolated API Access Only (At-Rest Encryption Pending ADR-007)
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                  <th className="py-2.5 px-3">Artifact Type</th>
                  <th className="py-2.5 px-3">Tool / Stage</th>
                  <th className="py-2.5 px-3">Format</th>
                  <th className="py-2.5 px-3">Size</th>
                  <th className="py-2.5 px-3">Protection</th>
                  <th className="py-2.5 px-3">Content Hash</th>
                  <th className="py-2.5 px-3 text-center">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-xs">
                {scanArtifacts.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-6 text-center text-slate-500">
                      No Artifacts available for this scan yet.
                    </td>
                  </tr>
                ) : (
                  scanArtifacts.map((art) => (
                    <tr key={art.id} className="hover:bg-slate-50">
                      <td className="py-2.5 px-3 font-semibold text-[#0F1E36]">{art.artifactType}</td>
                      <td className="py-2.5 px-3 tabular-tech">{art.toolStage}</td>
                      <td className="py-2.5 px-3 tabular-tech">{art.fileFormat}</td>
                      <td className="py-2.5 px-3 tabular-tech">{art.size}</td>
                      <td className="py-2.5 px-3">
                        <span
                          className={`px-2 py-0.5 text-[10px] font-semibold rounded-[4px] border ${
                            art.protectionStatus === 'Unavailable'
                              ? 'bg-red-50 text-[#DC2626] border-red-200'
                              : 'bg-green-50 text-[#16A34A] border-green-200'
                          }`}
                        >
                          {art.protectionStatus}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 tabular-tech text-[11px] text-slate-500">
                        {art.contentHash}
                      </td>
                      <td className="py-2.5 px-3 text-center">
                        <div className="flex items-center justify-center gap-1.5">
                          <button
                            type="button"
                            disabled={art.protectionStatus === 'Unavailable'}
                            onClick={() => setPreviewArtifact(art)}
                            className="p-1.5 border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100 disabled:opacity-40"
                            title="Preview"
                          >
                            <Eye className="w-3.5 h-3.5 text-[#2563EB]" />
                          </button>
                          <button
                            type="button"
                            disabled={art.protectionStatus === 'Unavailable'}
                            onClick={() => {
                              const blob = new Blob([art.previewText || '{}'], { type: 'text/plain' });
                              const url = URL.createObjectURL(blob);
                              const a = document.createElement('a');
                              a.href = url;
                              a.download = `${art.scanId}-${art.toolStage.toLowerCase()}.${art.fileFormat.toLowerCase()}`;
                              a.click();
                              URL.revokeObjectURL(url);
                            }}
                            className="p-1.5 border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100 disabled:opacity-40"
                            title="Download"
                          >
                            <Download className="w-3.5 h-3.5 text-[#0F1E36]" />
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
      )}

      {/* AI TAB */}
      {tab === 'ai' && (
        <div className="enterprise-card p-5 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#0F1E36]">Scan AI Analysis</h3>
            <button
              type="button"
              onClick={() => onNavigateToAi(scan.scanId)}
              className="px-3 py-1.5 font-semibold text-white bg-[#2563EB] rounded-[4px]"
            >
              Open AI Analysis Center
            </button>
          </div>
          {scanAnalyses.length === 0 ? (
            <p className="text-slate-500">No AI Analysis has been requested for this scan.</p>
          ) : (
            scanAnalyses.map((an) => (
              <div key={an.id} className="p-3 border border-[#E2E8F0] rounded-[6px] space-y-1">
                <div className="font-bold text-[#0F1E36]">
                  {an.modelName} — {an.status}
                </div>
                {an.summary && <p className="text-slate-600">{an.summary}</p>}
              </div>
            ))
          )}
        </div>
      )}

      {/* REPORTS TAB */}
      {tab === 'reports' && (
        <div className="enterprise-card p-5 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#0F1E36]">Scan Reports</h3>
            <button
              type="button"
              onClick={() => onNavigateToReports(scan.scanId)}
              className="px-3 py-1.5 font-semibold text-white bg-[#2563EB] rounded-[4px]"
            >
              Open Reports Center
            </button>
          </div>
          {scanReports.length === 0 ? (
            <p className="text-slate-500">No Reports generated for this scan yet.</p>
          ) : (
            scanReports.map((r) => (
              <div key={r.id} className="p-3 border border-[#E2E8F0] rounded-[6px] flex items-center justify-between">
                <span className="tabular-tech font-semibold">{r.reportId} ({r.type})</span>
                <span>{r.status}</span>
              </div>
            ))
          )}
        </div>
      )}

      {/* Artifact Preview Modal */}
      {previewArtifact && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="w-full max-w-2xl bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden">
            <div className="px-4 py-3 bg-slate-50 border-b border-[#E2E8F0] flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-bold text-[#0F1E36]">
                <FileCode2 className="w-4 h-4 text-[#2563EB]" />
                <span>{previewArtifact.artifactType} — {previewArtifact.toolStage}</span>
              </div>
              <button type="button" onClick={() => setPreviewArtifact(null)}>
                <X className="w-4 h-4 text-slate-500" />
              </button>
            </div>
            <pre className="p-4 bg-[#0A1526] text-emerald-300 tabular-tech text-xs max-h-80 overflow-auto">
              {previewArtifact.previewText || 'No safe preview available.'}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
