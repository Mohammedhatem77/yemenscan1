import React, { useMemo, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Eye,
  Play,
  PlusCircle,
  RefreshCw,
  RotateCcw,
  Search,
  XCircle,
} from 'lucide-react';
import { ScanJobItem, ScanJobStatus, ScanMode, ToolId } from '../types/yemscan';
import { ScanStatusBadge } from '../components/common/Badges';
import { ConfirmModal } from '../components/modals/ConfirmModal';
import { useLanguage } from '../i18n';

interface MyScansPageProps {
  scans: ScanJobItem[];
  onViewDetails: (scanId: string) => void;
  onCancelScan: (scanId: string) => Promise<void> | void;
  onResumeScan?: (scanId: string) => Promise<void> | void;
  onRefresh?: () => void;
  onNewScan: () => void;
}

const ACTIVE_STATUSES = new Set<ScanJobStatus>([
  'Created',
  'Scheduled',
  'Running',
  'Cancellation Requested',
]);

export const MyScansPage: React.FC<MyScansPageProps> = ({
  scans,
  onViewDetails,
  onCancelScan,
  onResumeScan,
  onRefresh,
  onNewScan,
}) => {
  const { tr } = useLanguage();
  const [tab, setTab] = useState<'all' | 'active' | 'finished'>('all');
  const [search, setSearch] = useState('');
  const [modeFilter, setModeFilter] = useState<'all' | ScanMode>('all');
  const [toolFilter, setToolFilter] = useState<'all' | ToolId>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | ScanJobStatus>('all');
  const [timeRange, setTimeRange] = useState<'all' | '7d' | '30d'>('all');
  const [page, setPage] = useState(1);
  const pageSize = 10;
  const [cancelTargetId, setCancelTargetId] = useState<string | null>(null);
  const [resumingId, setResumingId] = useState<string | null>(null);
  const [cancellingId, setCancellingId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const cutoff =
      timeRange === 'all'
        ? 0
        : Date.now() - (timeRange === '7d' ? 7 : 30) * 24 * 60 * 60 * 1000;

    return scans.filter((s) => {
      if (tab === 'active' && !ACTIVE_STATUSES.has(s.status)) return false;
      if (tab === 'finished' && ACTIVE_STATUSES.has(s.status)) return false;
      if (modeFilter !== 'all' && s.mode !== modeFilter) return false;
      if (toolFilter !== 'all' && s.tool !== toolFilter) return false;
      if (statusFilter !== 'all' && s.status !== statusFilter) return false;
      if (cutoff > 0) {
        const ts = Date.parse((s.startedAt || s.createdAt || '').replace(' ', 'T'));
        if (!Number.isNaN(ts) && ts < cutoff) return false;
      }
      if (q && !s.target.toLowerCase().includes(q) && !s.scanId.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [scans, tab, search, modeFilter, toolFilter, statusFilter, timeRange]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const pagedScans = filtered.slice((page - 1) * pageSize, page * pageSize);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-white tracking-tight">
            {tr('My Scans', 'عمليات الفحص')}
          </h1>
          <p className="text-xs text-slate-400">
            {tr(
              'Session-scoped sequential and independent scan operations owned by your account',
              'سجل عمليات الفحص المتسلسلة والمستقلة المرتبطة بحسابك'
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {onRefresh && (
            <button
              type="button"
              onClick={onRefresh}
              className="px-3 py-2 text-xs font-medium text-slate-200 bg-[#111827] border border-[#1E293B] rounded-lg hover:bg-[#162033] hover:text-white flex items-center gap-1.5 transition-colors"
            >
              <RefreshCw className="w-3.5 h-3.5 text-[#06B6D4]" />
              <span>{tr('Refresh', 'تحديث')}</span>
            </button>
          )}
          <button
            type="button"
            onClick={onNewScan}
            className="px-3.5 py-2 text-xs font-semibold text-white bg-[#3B82F6] hover:bg-[#2563EB] rounded-lg flex items-center gap-1.5 shadow-[0_0_16px_rgba(59,130,246,0.28)] transition-all"
          >
            <PlusCircle className="w-3.5 h-3.5" />
            <span>{tr('New Scan', 'فحص جديد')}</span>
          </button>
        </div>
      </div>

      {/* Status View Tabs (Spec p.12: All Scans, Active, Finished) */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[#1E293B] pb-2.5">
        {(
          [
            { id: 'all', label: `${tr('All Scans', 'كل الفحوصات')} (${scans.length})` },
            {
              id: 'active',
              label: `${tr('Active', 'قيد التنفيذ')} (${scans.filter((s) => ACTIVE_STATUSES.has(s.status)).length})`,
            },
            {
              id: 'finished',
              label: `${tr('Finished', 'مكتملة')} (${scans.filter((s) => !ACTIVE_STATUSES.has(s.status)).length})`,
            },
          ] as const
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => {
              setTab(t.id);
              setPage(1);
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

      {/* Filters */}
      <div className="bento-card p-3.5 grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-center">
        <div className="sm:col-span-3 relative">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute top-2.5 left-3" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search target or Scan ID..."
            className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-[#3B82F6]"
          />
        </div>

        <div className="sm:col-span-2">
          <select
            value={modeFilter}
            onChange={(e) => {
              setModeFilter(e.target.value as 'all' | ScanMode);
              setPage(1);
            }}
            className="w-full px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
          >
            <option value="all">Mode: All</option>
            <option value="sequential">Sequential</option>
            <option value="independent">Independent</option>
          </select>
        </div>

        <div className="sm:col-span-2">
          <select
            value={toolFilter}
            onChange={(e) => {
              setToolFilter(e.target.value as 'all' | ToolId);
              setPage(1);
            }}
            className="w-full px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
          >
            <option value="all">Tool: All</option>
            <option value="origin">Origin Recon</option>
            <option value="subfinder">Subfinder</option>
            <option value="naabu">Naabu</option>
            <option value="httpx">HTTPX</option>
            <option value="kiterunner">Kiterunner</option>
            <option value="nuclei">Nuclei</option>
            <option value="wapiti">Wapiti</option>
          </select>
        </div>

        <div className="sm:col-span-2">
          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as 'all' | ScanJobStatus);
              setPage(1);
            }}
            className="w-full px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
          >
            <option value="all">Status: All</option>
            <option value="Created">Created</option>
            <option value="Scheduled">Scheduled</option>
            <option value="Running">Running</option>
            <option value="Cancellation Requested">Cancellation Requested</option>
            <option value="Completed">Completed</option>
            <option value="Partially Completed">Partially Completed</option>
            <option value="Blocked — No Targets">Blocked — No Targets</option>
            <option value="Cancelled">Cancelled</option>
            <option value="Scheduling Failed">Scheduling Failed</option>
            <option value="Failed">Failed</option>
          </select>
        </div>

        <div className="sm:col-span-2">
          <select
            value={timeRange}
            onChange={(e) => {
              setTimeRange(e.target.value as 'all' | '7d' | '30d');
              setPage(1);
            }}
            className="w-full px-2.5 py-1.5 text-xs bg-[#090D16] border border-[#1E293B] rounded-lg text-slate-200 focus:outline-none focus:border-[#3B82F6]"
          >
            <option value="all">Period: All Time</option>
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
          </select>
        </div>

        <div className="sm:col-span-1">
          <button
            type="button"
            onClick={() => {
              setSearch('');
              setModeFilter('all');
              setToolFilter('all');
              setStatusFilter('all');
              setTimeRange('all');
              setPage(1);
            }}
            title="Clear Filters"
            className="w-full py-1.5 flex items-center justify-center bg-[#0D1321] border border-[#1E293B] rounded-lg text-slate-300 hover:text-white transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Operations Table (Spec p.12: View Details & Cancel Scan only — NO Delete / Bulk Delete button) */}
      <div className="bento-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#0D1321] border-b border-[#1E293B] text-[11px] font-medium text-slate-400">
                <th className="py-2.5 px-3.5 text-start">{tr('Scan ID', 'معرّف الفحص')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Target', 'الهدف')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Scan Mode', 'نمط الفحص')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Tool', 'الأداة')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Status', 'الحالة')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Created At', 'تاريخ الإنشاء')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Started / Finished', 'البدء / الانتهاء')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Assets', 'الأصول')}</th>
                <th className="py-2.5 px-3.5 text-start">{tr('Findings', 'الثغرات')}</th>
                <th className="py-2.5 px-3.5 text-center">{tr('Actions', 'الإجراءات')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]/75 text-xs">
              {pagedScans.length === 0 ? (
                <tr>
                  <td colSpan={10} className="py-9 text-center text-slate-400">
                    {scans.length === 0 ? 'No Scans recorded yet.' : 'No Filter Matches.'}
                  </td>
                </tr>
              ) : (
                pagedScans.map((s) => {
                  const canCancel =
                    ACTIVE_STATUSES.has(s.status) && s.status !== 'Cancellation Requested';
                  const canResume =
                    Boolean(onResumeScan) &&
                    s.mode === 'sequential' &&
                    ['Cancelled', 'Failed', 'Partially Completed', 'Scheduling Failed'].includes(s.status);
                  const isPartial = s.isPartial || s.status === 'Partially Completed';

                  return (
                    <tr key={s.scanId} className="hover:bg-[#162033]/75 transition-colors">
                      <td className="py-3 px-3.5 tabular-tech font-semibold text-slate-100">
                        {s.scanId}
                      </td>
                      <td className="py-3 px-3.5 tabular-tech font-medium text-[#38BDF8]">
                        {s.target}
                      </td>
                      <td className="py-3 px-3.5 capitalize text-slate-300">{s.mode}</td>
                      <td className="py-3 px-3.5 tabular-tech text-slate-300">
                        {s.mode === 'independent' ? s.tool || 'N/A' : 'Sequential'}
                      </td>
                      <td className="py-3 px-3.5">
                        <ScanStatusBadge status={s.status} />
                      </td>
                      <td className="py-3 px-3.5 tabular-tech text-slate-400">
                        {s.createdAt || '—'}
                      </td>
                      <td className="py-3 px-3.5 tabular-tech text-slate-400 text-[11px]">
                        <div>{s.startedAt || '—'}</div>
                        {s.finishedAt && (
                          <div className="text-slate-500">→ {s.finishedAt}</div>
                        )}
                      </td>
                      <td className="py-3 px-3.5 tabular-tech font-semibold text-slate-200">
                        {s.assetsCount}
                      </td>
                      <td className="py-3 px-3.5 tabular-tech font-semibold text-white">
                        {s.findingsCount}
                        {isPartial && (
                          <span className="ml-1.5 px-1.5 py-0.5 text-[10px] rounded bg-[#EAB308]/15 text-[#FACC15] border border-[#EAB308]/30">
                            Partial
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-3.5">
                        <div className="flex items-center justify-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onViewDetails(s.scanId)}
                            className="px-2.5 py-1 text-[11px] font-semibold text-slate-200 bg-[#0D1321] border border-[#1E293B] rounded-md hover:border-[#3B82F6]/50 hover:text-white inline-flex items-center gap-1 transition-colors"
                          >
                            <Eye className="w-3 h-3 text-[#38BDF8]" />
                            <span>View Details</span>
                          </button>

                          {canResume && onResumeScan && (
                            <button
                              type="button"
                              disabled={resumingId === s.scanId}
                              onClick={async () => {
                                setResumingId(s.scanId);
                                try {
                                  await onResumeScan(s.scanId);
                                } finally {
                                  setResumingId((cur) => (cur === s.scanId ? null : cur));
                                }
                              }}
                              className="px-2.5 py-1 text-[11px] font-semibold border border-[#3B82F6]/40 bg-[#3B82F6]/15 text-[#60A5FA] rounded-md hover:bg-[#3B82F6]/25 disabled:opacity-60 inline-flex items-center gap-1 transition-colors"
                            >
                              <Play className="w-3 h-3" />
                              <span>{resumingId === s.scanId ? 'Resuming...' : 'Resume'}</span>
                            </button>
                          )}

                          {canCancel && (
                            <button
                              type="button"
                              disabled={cancellingId === s.scanId}
                              onClick={() => setCancelTargetId(s.scanId)}
                              className="px-2.5 py-1 text-[11px] font-semibold border border-[#EF4444]/35 bg-[#EF4444]/10 text-[#F87171] rounded-md hover:bg-[#EF4444]/20 disabled:opacity-60 inline-flex items-center gap-1 transition-colors"
                            >
                              <XCircle className="w-3 h-3" />
                              <span>{cancellingId === s.scanId ? 'Cancelling...' : 'Cancel Scan'}</span>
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

        {totalPages > 1 && (
          <div className="px-4 py-2.5 border-t border-[#1E293B] bg-[#0D1321] flex items-center justify-between text-xs">
            <span className="text-slate-400">
              Showing {pagedScans.length} of {filtered.length} scans
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 rounded bg-[#111827] border border-[#1E293B] text-slate-300 disabled:opacity-40 inline-flex items-center gap-1"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Prev</span>
              </button>
              <span className="tabular-tech text-slate-300">
                {page} / {totalPages}
              </span>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="px-2.5 py-1 rounded bg-[#111827] border border-[#1E293B] text-slate-300 disabled:opacity-40 inline-flex items-center gap-1"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>

      <ConfirmModal
        isOpen={Boolean(cancelTargetId)}
        title="Cancel Scan Operation"
        message={`Send a cancellation request for scan ${cancelTargetId}? Status will display "Cancellation Requested" until worker termination is confirmed, and valid partial outputs remain accessible.`}
        confirmLabel="Cancel Scan"
        onConfirm={() => {
          const targetId = cancelTargetId;
          setCancelTargetId(null);
          if (!targetId) return;
          setCancellingId(targetId);
          void Promise.resolve(onCancelScan(targetId)).finally(() => {
            setCancellingId((cur) => (cur === targetId ? null : cur));
          });
        }}
        onCancel={() => setCancelTargetId(null)}
      />
    </div>
  );
};
