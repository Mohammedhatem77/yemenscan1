import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Ban,
  Cpu,
  Eye,
  FileBarChart2,
  Loader2,
  Play,
  RefreshCw,
} from 'lucide-react';
import {
  AssetItem,
  AuthUser,
  FindingItem,
  ScanJobItem,
} from '../types/yemscan';
import {
  ISAEAnalysisListItem,
  ISAEAnalysisResultResponse,
} from '../types/isae';
import {
  cancelIsaeAnalysis,
  createIsaeAnalysis,
  getIsaeAnalysisResult,
  ISAEApiError,
  listIsaeScanAnalyses,
} from '../services/isaeApi';
import {
  CoverageStatusBadge,
  ExecutionStatusBadge,
  ValidationStatusBadge,
} from '../components/isae/IsaeStatusBadges';
import { AnalysisResultsWorkspace } from '../components/isae/AnalysisResultsWorkspace';

interface AiAnalysisPageProps {
  scans: ScanJobItem[];
  onViewFindingsForScan: (scanId: string) => void;
  authUser?: AuthUser | null;
  assets?: AssetItem[];
  findings?: FindingItem[];
  initialScanId?: string;
  onNavigateToReports?: (scanId?: string) => void;
}

type WorkspaceSection = 'analysis' | 'results';

const ACTIVE_RUN_STATUSES = new Set([
  'pending',
  'preparing',
  'analyzing',
  'running',
  'validating',
  'repairing',
]);

export const AiAnalysisPage: React.FC<AiAnalysisPageProps> = ({
  scans,
  authUser,
  assets = [],
  findings = [],
  initialScanId,
  onNavigateToReports,
}) => {
  const [section, setSection] = useState<WorkspaceSection>('analysis');
  const [selectedScanId, setSelectedScanId] = useState<string>(initialScanId || scans[0]?.scanId || '');

  useEffect(() => {
    if (initialScanId) setSelectedScanId(initialScanId);
  }, [initialScanId]);

  const [liveRuns, setLiveRuns] = useState<ISAEAnalysisListItem[]>([]);
  const [activeResult, setActiveResult] = useState<ISAEAnalysisResultResponse | null>(null);
  const [loadingRuns, setLoadingRuns] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [cancellingId, setCancellingId] = useState<string | null>(null);
  const [loadingResultId, setLoadingResultId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<{ code: string; message: string } | null>(null);

  const effectiveScanId = selectedScanId || scans[0]?.scanId || '';
  const selectedScan = useMemo(
    () => scans.find((s) => s.scanId === effectiveScanId) || null,
    [scans, effectiveScanId]
  );

  const selectedScanFindings = useMemo(
    () => findings.filter((f) => f.scanId === effectiveScanId),
    [findings, effectiveScanId]
  );

  const selectedScanAssets = useMemo(
    () => assets.filter((a) => a.scanId === effectiveScanId),
    [assets, effectiveScanId]
  );

  const enrichedFindingsCount = useMemo(
    () =>
      selectedScanFindings.filter(
        (f) =>
          typeof f.cvssScore === 'number' ||
          (f.cveIds && f.cveIds.length > 0) ||
          (f.cweIds && f.cweIds.length > 0) ||
          Boolean(f.owaspCategory)
      ).length,
    [selectedScanFindings]
  );

  const loadRuns = useCallback(async (scanId: string) => {
    if (!scanId) {
      setLiveRuns([]);
      return;
    }
    setLoadingRuns(true);
    try {
      const res = await listIsaeScanAnalyses(scanId);
      setLiveRuns(res.analyses || []);
    } catch (err) {
      setLiveRuns([]);
      if (err instanceof ISAEApiError) {
        setActionError({ code: err.errorCode, message: err.message });
      }
    } finally {
      setLoadingRuns(false);
    }
  }, []);

  useEffect(() => {
    setActionError(null);
    void loadRuns(effectiveScanId);
  }, [effectiveScanId, loadRuns]);

  const hasActiveRun = useMemo(
    () => liveRuns.some((r) => ACTIVE_RUN_STATUSES.has(String(r.status).toLowerCase())),
    [liveRuns]
  );

  const latestRun = liveRuns[0] || null;

  useEffect(() => {
    if (!hasActiveRun || !effectiveScanId) return;
    const timer = window.setInterval(() => {
      void loadRuns(effectiveScanId);
    }, 2500);
    return () => window.clearInterval(timer);
  }, [hasActiveRun, effectiveScanId, loadRuns]);

  const handleStartAnalysis = async () => {
    if (!effectiveScanId) return;
    setSubmitting(true);
    setActionError(null);
    try {
      await createIsaeAnalysis(effectiveScanId);
      await loadRuns(effectiveScanId);
    } catch (err) {
      if (err instanceof ISAEApiError) {
        setActionError({ code: err.errorCode, message: err.message });
      } else {
        setActionError({ code: 'REQUEST_FAILED', message: 'Failed to start security analysis.' });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancelRun = async (analysisId: string) => {
    if (!effectiveScanId) return;
    setCancellingId(analysisId);
    setActionError(null);
    try {
      await cancelIsaeAnalysis(effectiveScanId, analysisId);
      await loadRuns(effectiveScanId);
    } catch (err) {
      if (err instanceof ISAEApiError) {
        setActionError({ code: err.errorCode, message: err.message });
      }
    } finally {
      setCancellingId(null);
    }
  };

  const handleOpenResult = async (analysisId: string) => {
    if (!effectiveScanId) return;
    setLoadingResultId(analysisId);
    setActionError(null);
    try {
      const res = await getIsaeAnalysisResult(effectiveScanId, analysisId);
      setActiveResult(res);
      setSection('results');
    } catch (err) {
      if (err instanceof ISAEApiError) {
        setActionError({ code: err.errorCode, message: err.message });
      }
    } finally {
      setLoadingResultId(null);
    }
  };

  const role = String(authUser?.role || '').toLowerCase();
  const canStart = role === 'admin' || role === 'user';

  return (
    <div className="space-y-4">
      {/* Header Bar */}
      <div className="enterprise-card px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-lg font-bold text-[#0F1E36]">Security Analysis</h1>

        <div className="flex items-center gap-1.5 bg-slate-100 p-1 rounded-[6px] border border-[#E2E8F0]">
          <button
            type="button"
            onClick={() => setSection('analysis')}
            className={`px-3 py-1.5 rounded-[4px] text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
              section === 'analysis' ? 'bg-[#0F1E36] text-white' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>Security Analysis</span>
          </button>
          <button
            type="button"
            disabled={!activeResult}
            onClick={() => activeResult && setSection('results')}
            className={`px-3 py-1.5 rounded-[4px] text-xs font-medium inline-flex items-center gap-1.5 transition-colors disabled:opacity-40 ${
              section === 'results' ? 'bg-[#0F1E36] text-white' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            <span>Analysis Results</span>
          </button>
        </div>
      </div>

      {/* SECTION 1: SECURITY ANALYSIS */}
      {section === 'analysis' && (
        <div className="space-y-4">
          {actionError && (
            <div className="bg-red-50 border border-red-200 rounded-[6px] px-4 py-2.5 flex items-center gap-2 text-xs text-red-900">
              <AlertTriangle className="w-4 h-4 text-red-600 shrink-0" />
              <span className="font-semibold">{actionError.code}:</span>
              <span>{actionError.message}</span>
            </div>
          )}

          {/* Select Scan + Start Analysis + Scan Overview */}
          <div className="enterprise-card p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-xs font-bold uppercase tracking-wider text-slate-500">Select Scan</h2>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => loadRuns(effectiveScanId)}
                  disabled={!effectiveScanId || loadingRuns}
                  className="px-2.5 py-1.5 rounded-[4px] border border-[#CBD5E1] bg-white hover:bg-slate-50 text-xs text-slate-700 inline-flex items-center gap-1.5 disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loadingRuns ? 'animate-spin' : ''}`} />
                  <span>Refresh</span>
                </button>
                <button
                  type="button"
                  onClick={handleStartAnalysis}
                  disabled={!canStart || !effectiveScanId || submitting || hasActiveRun}
                  className="px-4 py-1.5 rounded-[4px] bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-xs font-semibold inline-flex items-center gap-2 disabled:opacity-50"
                >
                  {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                  <span>Start Analysis</span>
                </button>
              </div>
            </div>

            <select
              value={effectiveScanId}
              onChange={(e) => {
                setSelectedScanId(e.target.value);
                setActiveResult(null);
              }}
              aria-label="Select Scan"
              className="w-full px-3 py-2 text-xs bg-white border border-[#CBD5E1] rounded-[4px] focus:outline-none focus:border-[#2563EB]"
            >
              {scans.length === 0 ? (
                <option value="">No scans available</option>
              ) : (
                scans.map((s) => (
                  <option key={s.scanId} value={s.scanId}>
                    {s.target} — {s.scanId} [{s.mode === 'independent' ? `Independent${s.tool ? `: ${s.tool}` : ''}` : 'Sequential'}] ({s.status})
                  </option>
                ))
              )}
            </select>

            <div>
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-2">Scan Overview</h3>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="bg-slate-50 border border-[#E2E8F0] rounded-[6px] p-3">
                  <div className="text-[11px] text-slate-500">Target</div>
                  <div className="text-xs font-semibold text-[#0F1E36] mt-0.5 truncate">
                    {selectedScan?.target || '—'}
                  </div>
                </div>
                <div className="bg-slate-50 border border-[#E2E8F0] rounded-[6px] p-3">
                  <div className="text-[11px] text-slate-500">Assets</div>
                  <div className="text-base font-bold text-[#0F1E36] tabular-tech mt-0.5">
                    {selectedScan?.assetsCount ?? selectedScanAssets.length}
                  </div>
                </div>
                <div className="bg-slate-50 border border-[#E2E8F0] rounded-[6px] p-3">
                  <div className="text-[11px] text-slate-500">Findings</div>
                  <div className="text-base font-bold text-[#0F1E36] tabular-tech mt-0.5">
                    {selectedScan?.findingsCount ?? selectedScanFindings.length}
                  </div>
                </div>
                <div className="bg-slate-50 border border-[#E2E8F0] rounded-[6px] p-3">
                  <div className="text-[11px] text-slate-500">Enriched Refs</div>
                  <div className="text-base font-bold text-[#2563EB] tabular-tech mt-0.5">
                    {enrichedFindingsCount}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Analysis Status */}
          {latestRun && (
            <div className="enterprise-card p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-xs font-bold uppercase tracking-wider text-slate-500">Analysis Status</h2>
                  <ExecutionStatusBadge status={latestRun.status} />
                  <ValidationStatusBadge status={latestRun.validation_status} />
                  <CoverageStatusBadge status={latestRun.coverage_status} />
                </div>

                <div className="flex items-center gap-2">
                  {ACTIVE_RUN_STATUSES.has(String(latestRun.status).toLowerCase()) && canStart && (
                    <button
                      type="button"
                      onClick={() => handleCancelRun(latestRun.analysis_id)}
                      disabled={cancellingId === latestRun.analysis_id}
                      className="px-2.5 py-1 rounded-[4px] border border-red-300 text-red-700 hover:bg-red-50 text-xs font-medium inline-flex items-center gap-1"
                    >
                      <Ban className="w-3.5 h-3.5" />
                      <span>Cancel</span>
                    </button>
                  )}
                  {(latestRun.status === 'completed' || latestRun.status === 'rejected') && (
                    <button
                      type="button"
                      onClick={() => handleOpenResult(latestRun.analysis_id)}
                      disabled={loadingResultId === latestRun.analysis_id}
                      className="px-3 py-1 rounded-[4px] border border-[#CBD5E1] bg-white hover:bg-slate-50 text-[#0F1E36] text-xs font-medium inline-flex items-center gap-1.5"
                    >
                      {loadingResultId === latestRun.analysis_id ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Eye className="w-3.5 h-3.5" />
                      )}
                      <span>Analysis Results</span>
                    </button>
                  )}
                  {latestRun.publishable && onNavigateToReports && (
                    <button
                      type="button"
                      onClick={() => onNavigateToReports(latestRun.scan_id)}
                      className="px-3 py-1 rounded-[4px] bg-[#0F1E36] hover:bg-slate-800 text-white text-xs font-medium inline-flex items-center gap-1.5"
                    >
                      <FileBarChart2 className="w-3.5 h-3.5" />
                      <span>Reports</span>
                    </button>
                  )}
                </div>
              </div>

              {(latestRun.error_message || (latestRun.blocking_reason_codes && latestRun.blocking_reason_codes.length > 0)) && (
                <div className="bg-amber-50 border border-amber-200 rounded-[4px] px-3 py-2 text-xs text-amber-950 space-y-1">
                  {latestRun.error_message && <div className="font-medium">{latestRun.error_message}</div>}
                  {latestRun.blocking_reason_codes && latestRun.blocking_reason_codes.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                      {latestRun.blocking_reason_codes.map((code) => (
                        <span
                          key={code}
                          className="px-1.5 py-0.5 rounded bg-amber-100 border border-amber-300 font-mono text-[10px] text-amber-900"
                        >
                          {code}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Analysis History Table */}
          <div className="enterprise-card overflow-hidden">
            <div className="px-4 py-3 border-b border-[#E2E8F0] flex items-center justify-between">
              <h2 className="text-xs font-bold uppercase tracking-wider text-slate-500">Analysis History</h2>
              <span className="text-[11px] text-slate-500 tabular-tech">{liveRuns.length} runs</span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-semibold text-slate-600">
                    <th className="py-2.5 px-4">Analysis ID</th>
                    <th className="py-2.5 px-4">Status</th>
                    <th className="py-2.5 px-4">Validation</th>
                    <th className="py-2.5 px-4">Coverage</th>
                    <th className="py-2.5 px-4">Created</th>
                    <th className="py-2.5 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0] text-xs">
                  {liveRuns.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-slate-500">
                        {loadingRuns ? 'Loading analysis history...' : 'No analysis runs recorded for this scan yet.'}
                      </td>
                    </tr>
                  ) : (
                    liveRuns.map((run) => {
                      const isActive = ACTIVE_RUN_STATUSES.has(String(run.status).toLowerCase());
                      const hasResult = run.status === 'completed' || run.status === 'rejected';
                      return (
                        <tr key={run.analysis_id} className="hover:bg-slate-50/70">
                          <td className="py-2.5 px-4 font-mono text-[11px] text-[#0F1E36]">
                            <div>{run.analysis_id.slice(0, 14)}...</div>
                            {run.error_message && (
                              <div className="text-[10px] text-red-700 font-sans truncate max-w-xs mt-0.5">
                                {run.error_message}
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-4">
                            <ExecutionStatusBadge status={run.status} />
                          </td>
                          <td className="py-2.5 px-4">
                            <ValidationStatusBadge status={run.validation_status} />
                          </td>
                          <td className="py-2.5 px-4">
                            <CoverageStatusBadge status={run.coverage_status} />
                          </td>
                          <td className="py-2.5 px-4 tabular-tech text-slate-500 text-[11px]">
                            {run.created_at ? new Date(run.created_at).toLocaleString() : '—'}
                          </td>
                          <td className="py-2.5 px-4 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              {isActive && canStart && (
                                <button
                                  type="button"
                                  onClick={() => handleCancelRun(run.analysis_id)}
                                  disabled={cancellingId === run.analysis_id}
                                  className="px-2.5 py-1 rounded-[4px] border border-red-300 text-red-700 hover:bg-red-50 text-[11px] font-medium inline-flex items-center gap-1"
                                >
                                  <Ban className="w-3 h-3" />
                                  <span>Cancel</span>
                                </button>
                              )}
                              {hasResult && (
                                <button
                                  type="button"
                                  onClick={() => handleOpenResult(run.analysis_id)}
                                  disabled={loadingResultId === run.analysis_id}
                                  className="px-2.5 py-1 rounded-[4px] border border-[#CBD5E1] bg-white hover:bg-slate-50 text-[#0F1E36] text-[11px] font-medium inline-flex items-center gap-1"
                                >
                                  {loadingResultId === run.analysis_id ? (
                                    <Loader2 className="w-3 h-3 animate-spin" />
                                  ) : (
                                    <Eye className="w-3 h-3" />
                                  )}
                                  <span>View</span>
                                </button>
                              )}
                              {run.publishable && onNavigateToReports && (
                                <button
                                  type="button"
                                  onClick={() => onNavigateToReports(run.scan_id)}
                                  className="px-2.5 py-1 rounded-[4px] bg-[#0F1E36] text-white hover:bg-slate-800 text-[11px] font-medium inline-flex items-center gap-1"
                                >
                                  <FileBarChart2 className="w-3 h-3" />
                                  <span>Report</span>
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* SECTION 2: ANALYSIS RESULTS */}
      {section === 'results' && activeResult && (
        <AnalysisResultsWorkspace
          result={activeResult}
          scan={selectedScan}
          scanFindings={selectedScanFindings}
          scanAssets={selectedScanAssets}
          onBackToAnalysis={() => setSection('analysis')}
          onCreateReportFromAnalysis={(scanId) => onNavigateToReports?.(scanId)}
        />
      )}
    </div>
  );
};
