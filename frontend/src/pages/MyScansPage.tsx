import React, { useMemo, useState } from 'react';
import { Eye, Play, PlusCircle, RefreshCw, RotateCcw, Search, Trash2, XCircle } from 'lucide-react';
import { ScanJobItem, ScanJobStatus, ScanMode, ToolId } from '../types/yemscan';
import { ScanStatusBadge } from '../components/common/Badges';
import { ConfirmModal } from '../components/modals/ConfirmModal';

interface MyScansPageProps {
  scans: ScanJobItem[];
  onViewDetails: (scanId: string) => void;
  onCancelScan: (scanId: string) => Promise<void> | void;
  onDeleteScan?: (scanId: string) => void;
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
  onDeleteScan,
  onResumeScan,
  onRefresh,
  onNewScan,
}) => {
  const [tab, setTab] = useState<'all' | 'active' | 'finished'>('all');
  const [search, setSearch] = useState('');
  const [modeFilter, setModeFilter] = useState<'all' | ScanMode>('all');
  const [toolFilter, setToolFilter] = useState<'all' | ToolId>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | ScanJobStatus>('all');
  const [cancelTargetId, setCancelTargetId] = useState<string | null>(null);
  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);
  const [cancellingId, setCancellingId] = useState<string | null>(null);
  const [resumingId, setResumingId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scans.filter((s) => {
      if (tab === 'active' && !ACTIVE_STATUSES.has(s.status)) return false;
      if (tab === 'finished' && ACTIVE_STATUSES.has(s.status)) return false;
      if (modeFilter !== 'all' && s.mode !== modeFilter) return false;
      if (toolFilter !== 'all' && s.tool !== toolFilter) return false;
      if (statusFilter !== 'all' && s.status !== statusFilter) return false;
      if (q && !s.target.toLowerCase().includes(q) && !s.scanId.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [scans, tab, search, modeFilter, toolFilter, statusFilter]);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-[#0F1E36]">My Scans</h1>
          <p className="text-xs text-slate-500">
            Owned sequential and independent scan operations (session-scoped)
          </p>
        </div>
        <div className="flex items-center gap-2">
          {onRefresh && (
            <button
              type="button"
              onClick={onRefresh}
              className="px-3 py-2 text-xs font-medium bg-white border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50 flex items-center gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </button>
          )}
          <button
            type="button"
            onClick={onNewScan}
            className="px-3.5 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-[4px] flex items-center gap-1.5"
          >
            <PlusCircle className="w-3.5 h-3.5" />
            <span>New Scan</span>
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-[#E2E8F0] pb-2">
        {(
          [
            { id: 'all', label: `All Scans (${scans.length})` },
            { id: 'active', label: `Active (${scans.filter((s) => ACTIVE_STATUSES.has(s.status)).length})` },
            { id: 'finished', label: `Finished (${scans.filter((s) => !ACTIVE_STATUSES.has(s.status)).length})` },
          ] as const
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
              tab === t.id ? 'bg-[#0F1E36] text-white' : 'bg-white border border-[#E2E8F0] text-slate-700'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Filters */}
      <div className="enterprise-card p-3 grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-center">
        <div className="sm:col-span-4 relative">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute top-2.5 left-3" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by target or Scan ID..."
            className="w-full pl-8 pr-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px]"
          />
        </div>
        <div className="sm:col-span-2">
          <select
            value={modeFilter}
            onChange={(e) => setModeFilter(e.target.value as 'all' | ScanMode)}
            className="w-full px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
          >
            <option value="all">Mode: All</option>
            <option value="sequential">Sequential</option>
            <option value="independent">Independent</option>
          </select>
        </div>
        <div className="sm:col-span-2">
          <select
            value={toolFilter}
            onChange={(e) => setToolFilter(e.target.value as 'all' | ToolId)}
            className="w-full px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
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
        <div className="sm:col-span-3">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | ScanJobStatus)}
            className="w-full px-2.5 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white"
          >
            <option value="all">Status: All</option>
            <option value="Running">Running</option>
            <option value="Completed">Completed</option>
            <option value="Partially Completed">Partially Completed</option>
            <option value="Cancelled">Cancelled</option>
            <option value="Failed">Failed</option>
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
            }}
            title="Clear Filters"
            className="w-full py-1.5 flex items-center justify-center border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50"
          >
            <RotateCcw className="w-3.5 h-3.5 text-slate-600" />
          </button>
        </div>
      </div>

      {/* Table */}
      <div className="enterprise-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                <th className="py-2.5 px-3">Scan ID</th>
                <th className="py-2.5 px-3">Target</th>
                <th className="py-2.5 px-3">Scan Mode</th>
                <th className="py-2.5 px-3">Tool</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Created At</th>
                <th className="py-2.5 px-3">Assets</th>
                <th className="py-2.5 px-3">Findings</th>
                <th className="py-2.5 px-3 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-slate-500">
                    {scans.length === 0 ? 'No Scans recorded yet.' : 'No Filter Matches.'}
                  </td>
                </tr>
              ) : (
                filtered.map((s) => {
                  const canCancel = ACTIVE_STATUSES.has(s.status) && s.status !== 'Cancellation Requested';
                  return (
                    <tr key={s.scanId} className="hover:bg-slate-50">
                      <td className="py-2.5 px-3 tabular-tech font-semibold text-[#0F1E36]">{s.scanId}</td>
                      <td className="py-2.5 px-3 tabular-tech font-medium text-[#2563EB]">{s.target}</td>
                      <td className="py-2.5 px-3 capitalize">{s.mode}</td>
                      <td className="py-2.5 px-3 tabular-tech">{s.tool || 'All (Sequential)'}</td>
                      <td className="py-2.5 px-3">
                        <ScanStatusBadge status={s.status} />
                      </td>
                      <td className="py-2.5 px-3 tabular-tech text-slate-500">{s.createdAt}</td>
                      <td className="py-2.5 px-3 tabular-tech font-semibold">{s.assetsCount}</td>
                      <td className="py-2.5 px-3 tabular-tech font-semibold">
                        {s.findingsCount}
                        {s.isPartial && (
                          <span className="ml-1 text-[10px] text-amber-700">(Partial)</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="flex items-center justify-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onViewDetails(s.scanId)}
                            className="px-2.5 py-1 text-[11px] font-semibold border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100 inline-flex items-center gap-1"
                          >
                            <Eye className="w-3 h-3 text-[#2563EB]" />
                            <span>View Details</span>
                          </button>
                          {canCancel && (
                            <button
                              type="button"
                              disabled={cancellingId === s.scanId}
                              onClick={() => setCancelTargetId(s.scanId)}
                              className="px-2.5 py-1 text-[11px] font-semibold border border-red-200 bg-red-50 text-[#DC2626] rounded-[4px] hover:bg-red-100 disabled:opacity-60 inline-flex items-center gap-1"
                            >
                              <XCircle className="w-3 h-3" />
                              <span>{cancellingId === s.scanId ? 'Cancelling...' : 'Cancel Scan'}</span>
                            </button>
                          )}
                          {onResumeScan && s.mode === 'sequential' && (s.status === 'Cancelled' || s.status === 'Failed' || s.status === 'Partially Completed' || s.status === 'Scheduling Failed') && (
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
                              className="px-2.5 py-1 text-[11px] font-semibold border border-blue-200 bg-blue-50 text-[#2563EB] rounded-[4px] hover:bg-blue-100 disabled:opacity-60 inline-flex items-center gap-1"
                            >
                              <Play className="w-3 h-3" />
                              <span>{resumingId === s.scanId ? 'Resuming...' : 'Resume'}</span>
                            </button>
                          )}
                          {onDeleteScan && !canCancel && (
                            <button
                              type="button"
                              onClick={() => setDeleteTargetId(s.scanId)}
                              className="px-2 py-1 text-[11px] font-semibold border border-[#E2E8F0] text-slate-600 rounded-[4px] hover:bg-red-50 hover:text-[#DC2626] inline-flex items-center gap-1"
                              title="Delete Scan"
                            >
                              <Trash2 className="w-3 h-3" />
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

      <ConfirmModal
        isOpen={Boolean(cancelTargetId)}
        title="Cancel Scan Operation"
        message={`Are you sure you want to cancel scan ${cancelTargetId}? Valid partial results will be preserved.`}
        onConfirm={() => {
          const targetId = cancelTargetId;
          if (!targetId) return;
          setCancellingId(targetId);
          void Promise.resolve(onCancelScan(targetId)).finally(() => {
            setCancellingId((cur) => (cur === targetId ? null : cur));
          });
        }}
        onCancel={() => setCancelTargetId(null)}
      />

      <ConfirmModal
        isOpen={Boolean(deleteTargetId)}
        title="Delete Scan Record"
        message={`Are you sure you want to permanently delete scan ${deleteTargetId} and its stored data?`}
        onConfirm={() => {
          if (deleteTargetId && onDeleteScan) onDeleteScan(deleteTargetId);
          setDeleteTargetId(null);
        }}
        onCancel={() => setDeleteTargetId(null)}
      />
    </div>
  );
};
