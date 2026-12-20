import React from 'react';
import {
  Ban,
  CheckCircle2,
  Clock,
  Cpu,
  FileCheck2,
  Loader2,
  ShieldCheck,
  ShieldOff,
  XCircle,
} from 'lucide-react';
import {
  ISAECoverageStatus,
  ISAEExecutionStatus,
  ISAEReportOrigin,
  ISAEValidationStatus,
} from '../../types/isae';

export const ExecutionStatusBadge: React.FC<{ status: ISAEExecutionStatus | string }> = ({ status }) => {
  const s = String(status).toLowerCase();
  const styles: Record<string, { cls: string; label: string; icon: React.ReactNode }> = {
    pending: { cls: 'bg-slate-100 text-slate-700 border-slate-200', label: 'Pending', icon: <Clock className="w-3 h-3" /> },
    preparing: { cls: 'bg-blue-50 text-blue-700 border-blue-200', label: 'Preparing', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    analyzing: { cls: 'bg-blue-50 text-blue-700 border-blue-200', label: 'Analyzing', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    running: { cls: 'bg-blue-50 text-blue-700 border-blue-200', label: 'Running', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    validating: { cls: 'bg-indigo-50 text-indigo-700 border-indigo-200', label: 'Validating', icon: <ShieldCheck className="w-3 h-3" /> },
    repairing: { cls: 'bg-amber-50 text-amber-800 border-amber-200', label: 'Repairing', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    completed: { cls: 'bg-emerald-50 text-emerald-700 border-emerald-200', label: 'Completed', icon: <CheckCircle2 className="w-3 h-3" /> },
    failed: { cls: 'bg-red-50 text-red-700 border-red-200', label: 'Failed', icon: <XCircle className="w-3 h-3" /> },
    rejected: { cls: 'bg-rose-50 text-rose-800 border-rose-200', label: 'Rejected', icon: <ShieldOff className="w-3 h-3" /> },
    cancelled: { cls: 'bg-slate-100 text-slate-600 border-slate-300', label: 'Cancelled', icon: <Ban className="w-3 h-3" /> },
  };
  const cfg = styles[s] || styles.pending;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-[4px] border text-[11px] font-semibold ${cfg.cls}`}>
      {cfg.icon}
      <span>{cfg.label}</span>
    </span>
  );
};

export const ValidationStatusBadge: React.FC<{ status: ISAEValidationStatus | string }> = ({ status }) => {
  const s = String(status).toLowerCase();
  const map: Record<string, { cls: string; label: string }> = {
    accepted: { cls: 'bg-emerald-50 text-emerald-700 border-emerald-200', label: 'Accepted' },
    accepted_with_warnings: { cls: 'bg-amber-50 text-amber-800 border-amber-200', label: 'Accepted w/ Warnings' },
    review_required: { cls: 'bg-orange-50 text-orange-800 border-orange-200', label: 'Review Required' },
    rejected: { cls: 'bg-red-50 text-red-700 border-red-200', label: 'Rejected' },
    validation_error: { cls: 'bg-red-50 text-red-700 border-red-200', label: 'Validation Error' },
    not_validated: { cls: 'bg-slate-100 text-slate-600 border-slate-200', label: 'Not Validated' },
  };
  const cfg = map[s] || map.not_validated;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-[4px] border text-[11px] font-semibold ${cfg.cls}`}>
      <ShieldCheck className="w-3 h-3" />
      <span>{cfg.label}</span>
    </span>
  );
};

export const CoverageStatusBadge: React.FC<{ status: ISAECoverageStatus | string }> = ({ status }) => {
  const s = String(status).toLowerCase();
  const map: Record<string, { cls: string; label: string }> = {
    complete: { cls: 'bg-emerald-50 text-emerald-700 border-emerald-200', label: 'Complete' },
    partial_coverage: { cls: 'bg-amber-50 text-amber-800 border-amber-200', label: 'Partial' },
    incomplete: { cls: 'bg-slate-100 text-slate-600 border-slate-200', label: 'Incomplete' },
    not_started: { cls: 'bg-slate-100 text-slate-600 border-slate-200', label: 'Not Started' },
    zero_findings_completed_scan: { cls: 'bg-blue-50 text-blue-700 border-blue-200', label: 'Zero Findings (Completed)' },
    zero_findings_incomplete_scan: { cls: 'bg-amber-50 text-amber-800 border-amber-200', label: 'Zero Findings (Incomplete)' },
    zero_findings_failed_scan: { cls: 'bg-red-50 text-red-700 border-red-200', label: 'Zero Findings (Failed)' },
    zero_findings_no_vuln_scanner: { cls: 'bg-amber-50 text-amber-800 border-amber-200', label: 'No Vuln Scanner' },
  };
  const cfg = map[s] || map.incomplete;
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-[4px] border text-[11px] font-medium ${cfg.cls}`}>
      {cfg.label}
    </span>
  );
};

export const ReportOriginBadge: React.FC<{ origin: ISAEReportOrigin | string }> = ({ origin }) => {
  if (origin === 'deterministic_rule_engine') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[4px] border bg-slate-100 text-slate-800 border-slate-300 text-[11px] font-semibold">
        <FileCheck2 className="w-3 h-3 text-slate-600" />
        <span>Deterministic (Non-AI)</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[4px] border bg-blue-50 text-[#1E3A8A] border-blue-200 text-[11px] font-semibold">
      <Cpu className="w-3 h-3 text-[#2563EB]" />
      <span>AI Validated</span>
    </span>
  );
};
