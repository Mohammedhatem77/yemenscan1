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
import { useLanguage } from '../i18n';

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
  const { tr } = useLanguage();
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
  const canStart = role === 'admin' || role === 'analyst' || role === 'user';

  return (
    <div className="space-y-4">
      {/* Header Bar */}
      <div className="bento-card px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-white tracking-tight">
            {tr('Security Analysis', 'التحليل الأمني الذكي (ISAE)')}
          </h1>
          <p className="text-xs text-slate-400">
            {tr(
              'Assistive validated security interpretation bound to authoritative scan observations',
              'تفسير أمني استشاري موثّق ومرتبط بالنتائج المرجعية للفحص'
            )}
          </p>
        </div>

        <div className="flex items-center gap-1.5 bg-[#090D16] p-1 rounded-lg border border-[#1E293B]">
          <button
            type="button"
            onClick={() => setSection('analysis')}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold inline-flex items-center gap-1.5 transition-colors ${
              section === 'analysis'
                ? 'bg-[#152238] text-white border border-[#3B82F6]/45'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <Cpu className="w-3.5 h-3.5 text-[#38BDF8]" />
            <span>{tr('Security Analysis', 'التحليل الأمني')}</span>
          </button>
          <button
            type="button"
            disabled={!activeResult}
            onClick={() => activeResult && setSection('results')}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-40 ${
              section === 'results'
                ? 'bg-[#152238] text-white border border-[#3B82F6]/45'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <Activity className="w-3.5 h-3.5 text-[#38BDF8]" />
            <span>{tr('Analysis Results', 'نتائج التحليل')}</span>
          </button>
        </div>
      </div>

      {/* SECTION 1: SECURITY ANALYSIS */}
      {section === 'analysis' && (
        <div className="space-y-4">
          {actionError && (
            <div className="bg-[#EF4444]/10 border border-[#EF4444]/35 rounded-xl px-4 py-2.5 flex items-center gap-2 text-xs text-[#FCA5A5]">
              <AlertTriangle className="w-4 h-4 text-[#F87171] shrink-0" />
              <span className="font-semibold">{actionError.code}:</span>
              <span>{actionError.message}</span>
            </div>
          )}

          {/* Select Scan + Start Analysis + Scan Overview */}
          <div className="bento-card p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-xs font-bold uppercase tracking-wider text-slate-400">Select Scan</h2>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => loadRuns(effectiveScanId)}
                  disabled={!effectiveScanId || loadingRuns}
                  className="px-3 py-1.5 rounded-lg border border-[#1E293B] bg-[#0D1321] hover:bg-[#162033] text-xs text-slate-200 inline-flex items-center gap-1.5 disabled:opacity-50 transition-colors"
                >
                  <RefreshCw className={`w-3.5 h-3.5 text-[#06B6D4] ${loadingRuns ? 'animate-spin' : ''}`} />
                  <span>{tr('Refresh', 'تحديث')}</span>
                </button>
                <button
                  type="button"
                  onClick={handleStartAnalysis}
                  disabled={!canStart || !effectiveScanId || submitting || hasActiveRun}
                  className="px-4 py-1.5 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] text-white text-xs font-semibold inline-flex items-center gap-2 disabled:opacity-50 shadow-[0_0_16px_rgba(59,130,246,0.28)] transition-all"
                >
                  {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                  <span>{tr('Start Analysis', 'بدء التحليل')}</span>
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
              className="w-full px-3 py-2 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-100 focus:outline-none focus:border-[#3B82F6]"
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
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2">Scan Overview</h3>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="bg-[#0D1321] border border-[#1E293B] rounded-xl p-3">
                  <div className="text-[11px] text-slate-400">Target</div>
                  <div className="text-xs font-semibold text-[#38BDF8] tabular-tech mt-0.5 truncate">
                    {selectedScan?.target || '—'}
                  </div>
                </div>
                <div className="bg-[#0D1321] border border-[#1E293B] rounded-xl p-3">
                  <div className="text-[11px] text-slate-400">Assets</div>
                  <div className="text-base font-bold text-white tabular-tech mt-0.5">
                    {selectedScan?.assetsCount ?? selectedScanAssets.length}
                  </div>
                </div>
                <div className="bg-[#0D1321] border border-[#1E293B] rounded-xl p-3">
                  <div className="text-[11px] text-slate-400">Findings</div>
                  <div className="text-base font-bold text-white tabular-tech mt-0.5">
                    {selectedScan?.findingsCount ?? selectedScanFindings.length}
                  </div>
                </div>
                <div className="bg-[#0D1321] border border-[#1E293B] rounded-xl p-3">
                  <div className="text-[11px] text-slate-400">Enriched Refs</div>
                  <div className="text-base font-bold text-[#38BDF8] tabular-tech mt-0.5">
                    {enrichedFindingsCount}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Analysis Status */}
          {latestRun && (
            <div className="bento-card p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-xs font-bold uppercase tracking-wider text-slate-400">Analysis Status</h2>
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
                      className="px-2.5 py-1 rounded-md border border-[#EF4444]/35 bg-[#EF4444]/10 text-[#F87171] hover:bg-[#EF4444]/20 text-xs font-medium inline-flex items-center gap-1 transition-colors"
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
                      className="px-3 py-1 rounded-md border border-[#1E293B] bg-[#0D1321] hover:bg-[#162033] text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 transition-colors"
                    >
                      {loadingResultId === latestRun.analysis_id ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Eye className="w-3.5 h-3.5 text-[#38BDF8]" />
                      )}
                      <span>Analysis Results</span>
                    </button>
                  )}
                  {latestRun.publishable && onNavigateToReports && (
                    <button
                      type="button"
                      onClick={() => onNavigateToReports(latestRun.scan_id)}
                      className="px-3 py-1 rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
                    >
                      <FileBarChart2 className="w-3.5 h-3.5" />
                      <span>Reports</span>
                    </button>
                  )}
                </div>
              </div>

              {(latestRun.error_message || (latestRun.blocking_reason_codes && latestRun.blocking_reason_codes.length > 0)) && (
                <div className="bg-[#EAB308]/10 border border-[#EAB308]/35 rounded-lg px-3 py-2 text-xs text-[#FACC15] space-y-1">
                  {latestRun.error_message && <div className="font-medium">{latestRun.error_message}</div>}
                  {latestRun.blocking_reason_codes && latestRun.blocking_reason_codes.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                      {latestRun.blocking_reason_codes.map((code) => (
                        <span
                          key={code}
                          className="px-1.5 py-0.5 rounded bg-[#090D16] border border-[#EAB308]/35 font-mono text-[10px] text-[#FACC15]"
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
          <div className="bento-card overflow-hidden">
            <div className="px-4 py-3 border-b border-[#1E293B] flex items-center justify-between">
              <h2 className="text-xs font-bold uppercase tracking-wider text-slate-300">Analysis History</h2>
              <span className="text-[11px] text-slate-400 tabular-tech">{liveRuns.length} runs</span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-medium text-slate-400">
                    <th className="py-2.5 px-4">Analysis ID</th>
                    <th className="py-2.5 px-4">Status</th>
                    <th className="py-2.5 px-4">Validation</th>
                    <th className="py-2.5 px-4">Coverage</th>
                    <th className="py-2.5 px-4">Created</th>
                    <th className="py-2.5 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E293B]/75 text-xs">
                  {liveRuns.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-slate-400">
                        {loadingRuns ? 'Loading analysis history...' : 'No analysis runs recorded for this scan yet.'}
                      </td>
                    </tr>
                  ) : (
                    liveRuns.map((run) => {
                      const isActive = ACTIVE_RUN_STATUSES.has(String(run.status).toLowerCase());
                      const hasResult = run.status === 'completed' || run.status === 'rejected';
                      return (
                        <tr key={run.analysis_id} className="hover:bg-[#162033]/75 transition-colors">
                          <td className="py-2.5 px-4 font-mono text-[11px] text-slate-100">
                            <div>{run.analysis_id.slice(0, 14)}...</div>
                            {run.error_message && (
                              <div className="text-[10px] text-[#F87171] font-sans truncate max-w-xs mt-0.5">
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
                          <td className="py-2.5 px-4 tabular-tech text-slate-400 text-[11px]">
                            {run.created_at ? new Date(run.created_at).toLocaleString() : '—'}
                          </td>
                          <td className="py-2.5 px-4 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              {isActive && canStart && (
                                <button
                                  type="button"
                                  onClick={() => handleCancelRun(run.analysis_id)}
                                  disabled={cancellingId === run.analysis_id}
                                  className="px-2.5 py-1 rounded-md border border-[#EF4444]/35 bg-[#EF4444]/10 text-[#F87171] hover:bg-[#EF4444]/20 text-[11px] font-medium inline-flex items-center gap-1 transition-colors"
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
                                  className="px-2.5 py-1 rounded-md border border-[#1E293B] bg-[#0D1321] hover:border-[#3B82F6]/50 text-slate-200 hover:text-white text-[11px] font-semibold inline-flex items-center gap-1 transition-colors"
                                >
                                  {loadingResultId === run.analysis_id ? (
                                    <Loader2 className="w-3 h-3 animate-spin" />
                                  ) : (
                                    <Eye className="w-3 h-3 text-[#38BDF8]" />
                                  )}
                                  <span>View</span>
                                </button>
                              )}
                              {run.publishable && onNavigateToReports && (
                                <button
                                  type="button"
                                  onClick={() => onNavigateToReports(run.scan_id)}
                                  className="px-2.5 py-1 rounded-md bg-[#3B82F6] text-white hover:bg-[#2563EB] text-[11px] font-semibold inline-flex items-center gap-1 transition-colors"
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
