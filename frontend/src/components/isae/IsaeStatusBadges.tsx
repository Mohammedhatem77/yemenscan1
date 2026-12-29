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
    pending: { cls: 'bg-slate-500/15 text-slate-300 border-slate-500/30', label: 'Pending', icon: <Clock className="w-3 h-3" /> },
    preparing: { cls: 'bg-[#3B82F6]/15 text-[#60A5FA] border-[#3B82F6]/35', label: 'Preparing', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    analyzing: { cls: 'bg-[#3B82F6]/15 text-[#60A5FA] border-[#3B82F6]/35', label: 'Analyzing', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    running: { cls: 'bg-[#3B82F6]/15 text-[#60A5FA] border-[#3B82F6]/35', label: 'Running', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    validating: { cls: 'bg-[#06B6D4]/15 text-[#38BDF8] border-[#06B6D4]/35', label: 'Validating', icon: <ShieldCheck className="w-3 h-3" /> },
    repairing: { cls: 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35', label: 'Repairing', icon: <Loader2 className="w-3 h-3 animate-spin" /> },
    completed: { cls: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35', label: 'Completed', icon: <CheckCircle2 className="w-3 h-3" /> },
    failed: { cls: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35', label: 'Failed', icon: <XCircle className="w-3 h-3" /> },
    rejected: { cls: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35', label: 'Rejected', icon: <ShieldOff className="w-3 h-3" /> },
    cancelled: { cls: 'bg-slate-500/15 text-slate-400 border-slate-500/30', label: 'Cancelled', icon: <Ban className="w-3 h-3" /> },
  };
  const cfg = styles[s] || styles.pending;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-semibold ${cfg.cls}`}>
      {cfg.icon}
      <span>{cfg.label}</span>
    </span>
  );
};

export const ValidationStatusBadge: React.FC<{ status: ISAEValidationStatus | string }> = ({ status }) => {
  const s = String(status).toLowerCase();
  const map: Record<string, { cls: string; label: string }> = {
    accepted: { cls: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35', label: 'Accepted' },
    accepted_with_warnings: { cls: 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35', label: 'Accepted w/ Warnings' },
    review_required: { cls: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/35', label: 'Review Required' },
    rejected: { cls: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35', label: 'Rejected' },
    validation_error: { cls: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35', label: 'Validation Error' },
    not_validated: { cls: 'bg-slate-500/15 text-slate-400 border-slate-500/30', label: 'Not Validated' },
  };
  const cfg = map[s] || map.not_validated;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-semibold ${cfg.cls}`}>
      <ShieldCheck className="w-3 h-3" />
      <span>{cfg.label}</span>
    </span>
  );
};

export const CoverageStatusBadge: React.FC<{ status: ISAECoverageStatus | string }> = ({ status }) => {
  const s = String(status).toLowerCase();
  const map: Record<string, { cls: string; label: string }> = {
    complete: { cls: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35', label: 'Complete' },
    partial_coverage: { cls: 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35', label: 'Partial' },
    incomplete: { cls: 'bg-slate-500/15 text-slate-400 border-slate-500/30', label: 'Incomplete' },
    not_started: { cls: 'bg-slate-500/15 text-slate-400 border-slate-500/30', label: 'Not Started' },
    zero_findings_completed_scan: { cls: 'bg-[#3B82F6]/15 text-[#60A5FA] border-[#3B82F6]/35', label: 'Zero Findings (Completed)' },
    zero_findings_incomplete_scan: { cls: 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35', label: 'Zero Findings (Incomplete)' },
    zero_findings_failed_scan: { cls: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35', label: 'Zero Findings (Failed)' },
    zero_findings_no_vuln_scanner: { cls: 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35', label: 'No Vuln Scanner' },
  };
  const cfg = map[s] || map.incomplete;
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-md border text-[11px] font-medium ${cfg.cls}`}>
      {cfg.label}
    </span>
  );
};

export const ReportOriginBadge: React.FC<{ origin: ISAEReportOrigin | string }> = ({ origin }) => {
  if (origin === 'deterministic_rule_engine') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border bg-[#0D1321] text-slate-200 border-[#1E293B] text-[11px] font-semibold">
        <FileCheck2 className="w-3 h-3 text-[#38BDF8]" />
        <span>Deterministic (Non-AI)</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border bg-[#3B82F6]/15 text-[#60A5FA] border-[#3B82F6]/35 text-[11px] font-semibold">
      <Cpu className="w-3 h-3 text-[#38BDF8]" />
      <span>AI Validated</span>
    </span>
  );
};
