import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Download,
  Eye,
  FilePlus2,
  Loader2,
  RefreshCw,
  Search,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { AuthUser, ScanJobItem } from '../types/yemscan';
import {
  ISAEAnalysisListItem,
  ISAEReportAudience,
  ISAEReportFormat,
  ISAEReportLanguage,
  ISAEReportMetadata,
} from '../types/isae';
import {
  createIsaeReport,
  fetchIsaeReportDownload,
  ISAEApiError,
  listIsaeScanAnalyses,
  listIsaeScanReports,
  triggerBlobDownload,
} from '../services/isaeApi';
import { ReportOriginBadge } from '../components/isae/IsaeStatusBadges';
import { ReportPreviewModal } from '../components/isae/ReportPreviewModal';
import { useLanguage } from '../i18n';

interface ReportsPageProps {
  scans: ScanJobItem[];
  authUser?: AuthUser | null;
  initialScanId?: string;
}

export const ReportsPage: React.FC<ReportsPageProps> = ({
  scans,
  authUser,
  initialScanId,
}) => {
  const { tr } = useLanguage();
  const [selectedScanId, setSelectedScanId] = useState<string>(initialScanId || scans[0]?.scanId || '');

  const [liveReports, setLiveReports] = useState<ISAEReportMetadata[]>([]);
  const [liveAnalyses, setLiveAnalyses] = useState<ISAEAnalysisListItem[]>([]);
  const [loadingList, setLoadingList] = useState(false);

  const [audience, setAudience] = useState<ISAEReportAudience>('executive');
  const [language, setLanguage] = useState<ISAEReportLanguage>('ar');
  const [reportFormat, setReportFormat] = useState<ISAEReportFormat>('html');

  const [generating, setGenerating] = useState(false);
  const [actionError, setActionError] = useState<{ code: string; message: string } | null>(null);
  const [searchTerm, setSearchTerm] = useState('');

  const [previewReport, setPreviewReport] = useState<ISAEReportMetadata | null>(null);
  const [previewText, setPreviewText] = useState<string | null>(null);
  const [previewPdfUrl, setPreviewPdfUrl] = useState<string | null>(null);
  const previewPdfUrlRef = useRef<string | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const revokePreviewPdfUrl = useCallback(() => {
    if (previewPdfUrlRef.current) {
      URL.revokeObjectURL(previewPdfUrlRef.current);
      previewPdfUrlRef.current = null;
    }
    setPreviewPdfUrl(null);
  }, []);

  useEffect(() => {
    return () => {
      if (previewPdfUrlRef.current) {
        URL.revokeObjectURL(previewPdfUrlRef.current);
        previewPdfUrlRef.current = null;
      }
    };
  }, []);

  const effectiveScanId = selectedScanId || scans[0]?.scanId || '';

  useEffect(() => {
    if (initialScanId) setSelectedScanId(initialScanId);
  }, [initialScanId]);

  const loadReportingState = useCallback(async (scanId: string) => {
    if (!scanId) {
      setLiveReports([]);
      setLiveAnalyses([]);
      return;
    }
    setLoadingList(true);
    try {
      const [repRes, anlRes] = await Promise.all([
        listIsaeScanReports(scanId),
        listIsaeScanAnalyses(scanId).catch(() => ({
          scan_id: scanId,
          count: 0,
          analyses: [] as ISAEAnalysisListItem[],
          production_mode_blocked: false,
        })),
      ]);
      setLiveReports(repRes.reports || []);
      setLiveAnalyses(anlRes.analyses || []);
    } catch (err) {
      setLiveReports([]);
      setLiveAnalyses([]);
      if (err instanceof ISAEApiError) {
        setActionError({ code: err.errorCode, message: err.message });
      } else {
        setActionError({ code: 'LOAD_FAILED', message: 'Failed to load reports for the selected scan.' });
      }
    } finally {
      setLoadingList(false);
    }
  }, []);

  useEffect(() => {
    setActionError(null);
    void loadReportingState(effectiveScanId);
  }, [effectiveScanId, loadReportingState]);

  const eligibleAnalysesCount = useMemo(
    () =>
      liveAnalyses.filter(
        (a) =>
          a.publishable &&
          a.status === 'completed' &&
          (a.validation_status === 'accepted' || a.validation_status === 'accepted_with_warnings')
      ).length,
    [liveAnalyses]
  );

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!effectiveScanId) return;
    setGenerating(true);
    setActionError(null);
    try {
      const effectiveFormat: ISAEReportFormat = language === 'ar' ? 'html' : reportFormat;
      await createIsaeReport(effectiveScanId, {
        audience,
        language,
        report_format: effectiveFormat,
      });
      await loadReportingState(effectiveScanId);
    } catch (err) {
      if (err instanceof ISAEApiError) {
        setActionError({ code: err.errorCode, message: err.message });
      } else {
        setActionError({ code: 'REPORT_FAILED', message: 'Failed to generate report.' });
      }
    } finally {
      setGenerating(false);
    }
  };

  const handlePreview = async (rep: ISAEReportMetadata) => {
    revokePreviewPdfUrl();
    setPreviewReport(rep);
    setPreviewText(null);
    setPreviewError(null);
    setLoadingPreview(true);
    const fmt = (rep.report_format || 'html').toLowerCase();
    try {
      const dl = await fetchIsaeReportDownload(rep.scan_id, rep.report_id, rep.filename || undefined);
      if (fmt === 'pdf') {
        const pdfBlob =
          dl.blob.type === 'application/pdf'
            ? dl.blob
            : new Blob([dl.blob], { type: 'application/pdf' });
        const objectUrl = URL.createObjectURL(pdfBlob);
        previewPdfUrlRef.current = objectUrl;
        setPreviewPdfUrl(objectUrl);
      } else {
        const text = await dl.blob.text();
        setPreviewText(text);
      }
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : 'Unable to load preview.');
    } finally {
      setLoadingPreview(false);
    }
  };

  const handleDownload = async (rep: ISAEReportMetadata) => {
    setDownloadingId(rep.report_id);
    setActionError(null);
    try {
      const dl = await fetchIsaeReportDownload(rep.scan_id, rep.report_id, rep.filename || undefined);
      triggerBlobDownload(dl.blob, dl.filename);
    } catch (err) {
      if (err instanceof ISAEApiError) {
        setActionError({ code: err.errorCode, message: err.message });
      } else {
        setActionError({
          code: 'DOWNLOAD_FAILED',
          message: err instanceof Error ? err.message : 'Failed to download report.',
        });
      }
    } finally {
      setDownloadingId(null);
    }
  };

  const filteredReports = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return liveReports;
    return liveReports.filter((r) =>
      `${r.report_id} ${r.report_type} ${r.audience || ''} ${r.report_format || ''}`.toLowerCase().includes(q)
    );
  }, [liveReports, searchTerm]);

  const role = String(authUser?.role || '').toLowerCase();
  const canCreate = role === 'admin' || role === 'analyst' || role === 'user';
  const execCount = liveReports.filter((r) => r.audience === 'executive').length;
  const techCount = liveReports.filter((r) => r.audience === 'technical').length;

  return (
    <div className="space-y-4">
      {/* Header Bar */}
      <div className="bento-card px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-white tracking-tight">
            {tr('Reports & Export', 'التقارير والتصدير')}
          </h1>
          <p className="text-xs text-slate-400">
            {tr(
              'Generate and export validated Executive and Technical reports',
              'توليد وتصدير التقارير التنفيذية والتقنية الموثّقة'
            )}
          </p>
        </div>
        <button
          type="button"
          onClick={() => loadReportingState(effectiveScanId)}
          disabled={!effectiveScanId || loadingList}
          className="px-3 py-1.5 rounded-lg border border-[#1E293B] bg-[#0D1321] hover:bg-[#162033] text-xs text-slate-200 inline-flex items-center gap-1.5 disabled:opacity-50 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#06B6D4] ${loadingList ? 'animate-spin' : ''}`} />
          <span>{tr('Refresh', 'تحديث')}</span>
        </button>
      </div>

      {actionError && (
        <div className="bg-[#EF4444]/10 border border-[#EF4444]/35 rounded-xl px-4 py-2.5 flex items-center gap-2 text-xs text-[#FCA5A5]">
          <AlertTriangle className="w-4 h-4 text-[#F87171] shrink-0" />
          <span className="font-semibold">{actionError.code}:</span>
          <span>{actionError.message}</span>
        </div>
      )}

      {/* Compact KPIs */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="bento-card p-3.5">
          <div className="text-[11px] text-slate-400">{tr('Total Reports', 'إجمالي التقارير')}</div>
          <div className="text-xl font-bold text-white tabular-tech mt-1">{liveReports.length}</div>
        </div>
        <div className="bento-card p-3.5">
          <div className="text-[11px] text-slate-400">{tr('Executive Reports', 'التقارير التنفيذية')}</div>
          <div className="text-xl font-bold text-[#38BDF8] tabular-tech mt-1">{execCount}</div>
        </div>
        <div className="bento-card p-3.5">
          <div className="text-[11px] text-slate-400">{tr('Technical Reports', 'التقارير التقنية')}</div>
          <div className="text-xl font-bold text-white tabular-tech mt-1">{techCount}</div>
        </div>
        <div className="bento-card p-3.5">
          <div className="text-[11px] text-slate-400">{tr('Validated Analyses', 'التحليلات المعتمدة')}</div>
          <div className="text-xl font-bold text-[#34D399] tabular-tech mt-1">{eligibleAnalysesCount}</div>
        </div>
      </div>

      {/* Generate Report Form (Strictly 3 Options: Report Type, Language, Export Format) */}
      <form onSubmit={handleGenerate} className="bento-card p-4 space-y-4">
        <div>
          <label htmlFor="report-scan-select" className="block text-[11px] font-semibold text-slate-300 mb-1">
            Select Scan
          </label>
          <select
            id="report-scan-select"
            value={effectiveScanId}
            onChange={(e) => setSelectedScanId(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-100 focus:outline-none focus:border-[#3B82F6]"
          >
            {scans.length === 0 ? (
              <option value="">No scans available</option>
            ) : (
              scans.map((s) => (
                <option key={s.scanId} value={s.scanId}>
                  {s.target} — {s.scanId} [{s.mode === 'independent' ? `Independent${s.tool ? `: ${s.tool}` : ''}` : 'Sequential'}]
                </option>
              ))
            )}
          </select>
        </div>

        {/* Option 1: Report Type */}
        <div>
          <span className="block text-[11px] font-semibold text-slate-300 mb-1.5">Report Type</span>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => setAudience('executive')}
              className={`text-left p-3.5 rounded-xl border transition-colors flex items-center gap-3 ${
                audience === 'executive'
                  ? 'border-[#3B82F6] bg-[#152238] ring-1 ring-[#3B82F6]/45'
                  : 'border-[#1E293B] bg-[#0D1321] hover:bg-[#162033]'
              }`}
            >
              <div className="p-2 rounded-lg bg-[#3B82F6]/15 border border-[#3B82F6]/35 text-[#38BDF8] shrink-0">
                <ShieldCheck className="w-4 h-4" />
              </div>
              <span className="text-xs font-bold text-white">
                {tr('Executive Report', 'تقرير تنفيذي')}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setAudience('technical')}
              className={`text-start p-3.5 rounded-xl border transition-colors flex items-center gap-3 ${
                audience === 'technical'
                  ? 'border-[#3B82F6] bg-[#152238] ring-1 ring-[#3B82F6]/45'
                  : 'border-[#1E293B] bg-[#0D1321] hover:bg-[#162033]'
              }`}
            >
              <div className="p-2 rounded-lg bg-[#06B6D4]/15 border border-[#06B6D4]/35 text-[#38BDF8] shrink-0">
                <Terminal className="w-4 h-4" />
              </div>
              <span className="text-xs font-bold text-white">
                {tr('Technical Report', 'تقرير تقني مفصل')}
              </span>
            </button>
          </div>
        </div>

        {/* Option 2 & 3: Language + Export Format + Submit */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
          <div>
            <label htmlFor="report-language-select" className="block text-[11px] font-semibold text-slate-300 mb-1">
              Language
            </label>
            <select
              id="report-language-select"
              value={language}
              onChange={(e) => {
                const nextLang = e.target.value as ISAEReportLanguage;
                setLanguage(nextLang);
                if (nextLang === 'ar') {
                  setReportFormat('html');
                }
              }}
              className="w-full px-3 py-2 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-100 focus:outline-none focus:border-[#3B82F6]"
            >
              <option value="ar">Arabic (RTL)</option>
              <option value="en">English (LTR)</option>
            </select>
          </div>

          <div>
            <label htmlFor="report-format-select" className="block text-[11px] font-semibold text-slate-300 mb-1">
              Export Format
            </label>
            <select
              id="report-format-select"
              value={language === 'ar' ? 'html' : reportFormat}
              onChange={(e) => setReportFormat(e.target.value as ISAEReportFormat)}
              className="w-full px-3 py-2 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-100 focus:outline-none focus:border-[#3B82F6]"
            >
              <option value="html">HTML</option>
              {language === 'en' && (
                <>
                  <option value="markdown">Markdown</option>
                  <option value="json">JSON</option>
                  <option value="pdf">PDF</option>
                </>
              )}
            </select>
          </div>

          <button
            type="submit"
            disabled={!canCreate || !effectiveScanId || generating}
            className="w-full px-4 py-2 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] text-white text-xs font-semibold inline-flex items-center justify-center gap-2 disabled:opacity-50 shadow-[0_0_16px_rgba(59,130,246,0.28)] transition-all"
          >
            {generating ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <FilePlus2 className="w-3.5 h-3.5" />}
            <span>{tr('Generate Report', 'توليد التقرير')}</span>
          </button>
        </div>
      </form>

      {/* Report History Table */}
      <div className="bento-card overflow-hidden">
        <div className="px-4 py-3 border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-300">Report History</h2>
          <div className="relative w-56">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Filter reports..."
              className="w-full pl-8 pr-3 py-1 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-medium text-slate-400">
                <th className="py-2.5 px-4">Report ID</th>
                <th className="py-2.5 px-4">Type</th>
                <th className="py-2.5 px-4">Source</th>
                <th className="py-2.5 px-4">Format</th>
                <th className="py-2.5 px-4">Created</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/75 text-xs">
              {filteredReports.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    {loadingList ? 'Loading reports...' : 'No reports generated for this scan yet.'}
                  </td>
                </tr>
              ) : (
                filteredReports.map((rep) => (
                  <tr key={rep.report_id} className="hover:bg-[#162033]/75 transition-colors">
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-100">
                      {rep.report_id.slice(0, 14)}...
                    </td>
                    <td className="py-2.5 px-4 capitalize font-medium text-slate-200">
                      {rep.audience || rep.report_type}
                    </td>
                    <td className="py-2.5 px-4">
                      <ReportOriginBadge origin={rep.report_origin} />
                    </td>
                    <td className="py-2.5 px-4 uppercase font-mono text-[11px] text-[#38BDF8]">
                      {rep.report_format || 'html'} / {(rep.language || 'ar').toUpperCase()}
                    </td>
                    <td className="py-2.5 px-4 tabular-tech text-slate-400 text-[11px]">
                      {rep.created_at ? new Date(rep.created_at).toLocaleString() : '—'}
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => handlePreview(rep)}
                          className="px-2.5 py-1 rounded-md border border-[#1E293B] bg-[#0D1321] hover:border-[#3B82F6]/50 text-slate-200 hover:text-white text-[11px] font-semibold inline-flex items-center gap-1 transition-colors"
                        >
                          <Eye className="w-3 h-3 text-[#38BDF8]" />
                          <span>Preview</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDownload(rep)}
                          disabled={downloadingId === rep.report_id}
                          className="px-2.5 py-1 rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white text-[11px] font-semibold inline-flex items-center gap-1 disabled:opacity-50 transition-colors"
                        >
                          {downloadingId === rep.report_id ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <Download className="w-3 h-3" />
                          )}
                          <span>Download</span>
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

      {previewReport && (
        <ReportPreviewModal
          report={previewReport}
          contentText={previewText}
          pdfUrl={previewPdfUrl}
          loadingContent={loadingPreview}
          previewError={previewError}
          downloading={downloadingId === previewReport.report_id}
          onClose={() => {
            revokePreviewPdfUrl();
            setPreviewReport(null);
            setPreviewText(null);
            setPreviewError(null);
          }}
          onDownload={handleDownload}
        />
      )}
    </div>
  );
};
