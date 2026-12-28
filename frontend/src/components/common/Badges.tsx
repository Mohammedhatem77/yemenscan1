import React from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Info,
  Loader2,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { ScanJobStatus, ScanStageStatus, ScopeStatus, SeverityLevel } from '../../types/yemscan';

const SEVERITY_MAP: Record<SeverityLevel, { cls: string; label: string }> = {
  critical: { cls: 'bg-[#DC2626] text-white border-[#B91C1C]', label: 'Critical' },
  high: { cls: 'bg-[#EA580C] text-white border-[#C2410C]', label: 'High' },
  medium: { cls: 'bg-[#EAB308] text-[#0F172A] border-[#CA8A04]', label: 'Medium' },
  low: { cls: 'bg-[#16A34A] text-white border-[#15803D]', label: 'Low' },
  info: { cls: 'bg-sky-600 text-white border-sky-700', label: 'Info' },
  unknown: { cls: 'bg-slate-500 text-white border-slate-600', label: 'Unknown' },
};

export const SeverityBadge: React.FC<{ severity: SeverityLevel }> = ({ severity }) => {
  const cfg = SEVERITY_MAP[severity] || SEVERITY_MAP.unknown;
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-semibold border rounded-[4px] ${cfg.cls}`}
    >
      {severity === 'critical' && <ShieldAlert className="w-3 h-3" />}
      {severity === 'high' && <AlertTriangle className="w-3 h-3" />}
      {severity === 'info' && <Info className="w-3 h-3" />}
      <span>{cfg.label}</span>
    </span>
  );
};

export const ScanStatusBadge: React.FC<{ status: ScanJobStatus | ScanStageStatus }> = ({ status }) => {
  const map: Record<string, { cls: string; icon: React.ReactNode }> = {
    Completed: { cls: 'bg-green-50 text-[#16A34A] border-green-200', icon: <CheckCircle2 className="w-3 h-3" /> },
    Partial: { cls: 'bg-amber-50 text-amber-700 border-amber-200', icon: <AlertTriangle className="w-3 h-3" /> },
    'Not Applicable': { cls: 'bg-slate-100 text-slate-500 border-slate-300', icon: <Info className="w-3 h-3" /> },
    'Timed Out': { cls: 'bg-orange-50 text-orange-700 border-orange-200', icon: <Clock className="w-3 h-3" /> },
    'Partially Completed': { cls: 'bg-amber-50 text-amber-700 border-amber-200', icon: <AlertTriangle className="w-3 h-3" /> },
    Running: { cls: 'bg-blue-50 text-[#2563EB] border-blue-200', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    Created: { cls: 'bg-slate-100 text-slate-700 border-slate-300', icon: <Clock className="w-3 h-3" /> },
    Scheduled: { cls: 'bg-indigo-50 text-indigo-700 border-indigo-200', icon: <Clock className="w-3 h-3" /> },
    Pending: { cls: 'bg-slate-100 text-slate-600 border-slate-300', icon: <Clock className="w-3 h-3" /> },
    'Cancellation Requested': { cls: 'bg-amber-50 text-amber-700 border-amber-200', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    Cancelled: { cls: 'bg-slate-100 text-slate-600 border-slate-300', icon: <Ban className="w-3 h-3" /> },
    'Blocked — No Targets': { cls: 'bg-amber-50 text-amber-700 border-amber-200', icon: <Ban className="w-3 h-3" /> },
    Blocked: { cls: 'bg-amber-50 text-amber-700 border-amber-200', icon: <Ban className="w-3 h-3" /> },
    Skipped: { cls: 'bg-slate-100 text-slate-500 border-slate-300', icon: <Ban className="w-3 h-3" /> },
    Failed: { cls: 'bg-red-50 text-[#DC2626] border-red-200', icon: <XCircle className="w-3 h-3" /> },
    'Scheduling Failed': { cls: 'bg-red-50 text-[#DC2626] border-red-200', icon: <XCircle className="w-3 h-3" /> },
  };
  const cfg = map[status] || map.Pending;
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-semibold border rounded-[4px] whitespace-nowrap ${cfg.cls}`}
    >
      {cfg.icon}
      <span>{status}</span>
    </span>
  );
};

export const ScopeBadge: React.FC<{ scopeStatus: ScopeStatus }> = ({ scopeStatus }) => {
  const cfg: Record<ScopeStatus, { cls: string; label: string }> = {
    in_scope_full: { cls: 'bg-green-50 text-[#16A34A] border-green-200', label: 'in_scope_full' },
    third_party_passive: { cls: 'bg-amber-50 text-amber-700 border-amber-200', label: 'third_party_passive' },
    external_redirect: { cls: 'bg-slate-100 text-slate-600 border-slate-300', label: 'external_redirect' },
  };
  const item = cfg[scopeStatus];
  return (
    <span className={`tabular-tech inline-flex px-2 py-0.5 text-[11px] font-semibold border rounded-[4px] ${item.cls}`}>
      {item.label}
    </span>
  );
};
