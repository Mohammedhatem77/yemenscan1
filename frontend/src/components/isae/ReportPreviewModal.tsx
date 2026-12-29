import React from 'react';
import {
  AlertTriangle,
  Download,
  FileText,
  Printer,
  X,
} from 'lucide-react';
import { ISAEReportMetadata } from '../../types/isae';
import { ReportOriginBadge } from './IsaeStatusBadges';

interface ReportPreviewModalProps {
  report: ISAEReportMetadata;
  contentText: string | null;
  pdfUrl?: string | null;
  loadingContent: boolean;
  previewError: string | null;
  downloading: boolean;
  onClose: () => void;
  onDownload: (report: ISAEReportMetadata) => void;
}

/**
 * Sandboxed Report Preview Modal:
 * - Renders HTML exclusively inside `<iframe sandbox="" srcDoc={contentText} />`
 * - Renders PDF via authenticated in-memory Blob URL inside `<object type="application/pdf" />`
 * - Renders Markdown/JSON as read-only text inside `<pre>`
 */
export const ReportPreviewModal: React.FC<ReportPreviewModalProps> = ({
  report,
  contentText,
  pdfUrl = null,
  loadingContent,
  previewError,
  downloading,
  onClose,
  onDownload,
}) => {
  const fmt = (report.report_format || 'html').toLowerCase();
  const isHtml = fmt === 'html';
  const isPdf = fmt === 'pdf';

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Report Preview"
    >
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl w-full max-w-5xl max-h-[92vh] flex flex-col overflow-hidden shadow-2xl">
        {/* Modal Header */}
        <div className="px-5 py-3 bg-[#0D1321] border-b border-[#1E293B] text-white flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <FileText className="w-4 h-4 text-[#38BDF8]" />
            <h3 className="text-sm font-bold capitalize">
              {report.audience === 'technical' ? 'Technical Report' : 'Executive Report'}
            </h3>
            <ReportOriginBadge origin={report.report_origin} />
            <span className="tabular-tech text-[11px] px-2 py-0.5 rounded bg-[#111827] border border-[#1E293B] text-slate-200 uppercase">
              {fmt} · {(report.language || 'ar').toUpperCase()}
            </span>
          </div>

          <div className="flex items-center gap-2">
            {isHtml && (
              <button
                type="button"
                onClick={() => onDownload(report)}
                disabled={downloading}
                title="Download sanitized HTML to print as UTF-8 RTL PDF from your browser"
                className="px-3 py-1.5 rounded-lg bg-[#111827] border border-[#1E293B] hover:bg-[#162033] text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 transition-colors"
              >
                <Printer className="w-3.5 h-3.5 text-[#38BDF8]" />
                <span>HTML (Print PDF)</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => onDownload(report)}
              disabled={downloading}
              className="px-3 py-1.5 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] text-white text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-50 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 rounded-lg hover:bg-[#162033] text-slate-400 hover:text-white transition-colors"
              aria-label="Close Preview"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-auto bg-[#090D16] p-4">
          {loadingContent && (
            <div className="h-64 flex items-center justify-center text-xs text-slate-400">
              Loading report content...
            </div>
          )}

          {!loadingContent && previewError && (
            <div className="bg-[#EF4444]/10 border border-[#EF4444]/35 rounded-lg p-4 flex items-center gap-2 text-xs text-[#FCA5A5]">
              <AlertTriangle className="w-4 h-4 text-[#F87171] shrink-0" />
              <span>{previewError}</span>
            </div>
          )}

          {!loadingContent && !previewError && isPdf && pdfUrl && (
            <object
              data={pdfUrl}
              type="application/pdf"
              aria-label={`PDF Preview ${report.report_id}`}
              className="w-full h-[68vh] bg-[#111827] border border-[#1E293B] rounded-xl"
            >
              <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-8 text-center space-y-3">
                <FileText className="w-8 h-8 text-[#38BDF8] mx-auto" />
                <div className="text-xs text-slate-300">
                  Inline PDF preview is not supported by this browser. Use Download to open the PDF locally.
                </div>
                <button
                  type="button"
                  onClick={() => onDownload(report)}
                  className="px-4 py-2 rounded-lg bg-[#2563EB] hover:bg-[#3B82F6] text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download PDF</span>
                </button>
              </div>
            </object>
          )}

          {!loadingContent && !previewError && isPdf && !pdfUrl && (
            <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-8 text-center space-y-3">
              <FileText className="w-8 h-8 text-[#38BDF8] mx-auto" />
              <div className="text-xs text-slate-300">
                Use Download to save this binary PDF artifact locally.
              </div>
              <button
                type="button"
                onClick={() => onDownload(report)}
                className="px-4 py-2 rounded-lg bg-[#3B82F6] hover:bg-[#2563EB] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download PDF</span>
              </button>
            </div>
          )}

          {!loadingContent && !previewError && isHtml && contentText !== null && (
            <iframe
              title={`Preview ${report.report_id}`}
              sandbox=""
              srcDoc={contentText}
              className="w-full h-[68vh] bg-white border border-[#1E293B] rounded-lg"
            />
          )}

          {!loadingContent && !previewError && !isHtml && !isPdf && contentText !== null && (
            <pre className="bg-[#0D1321] border border-[#1E293B] text-slate-100 rounded-lg p-4 text-xs overflow-x-auto whitespace-pre-wrap leading-relaxed">
              {contentText}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
};
