import React from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  HelpCircle,
  Info,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { ScanJobStatus, ScanStageStatus, ScopeStatus, SeverityLevel } from '../../types/yemscan';
import { useLanguage } from '../../i18n';

const SEVERITY_MAP: Record<
  SeverityLevel,
  { cls: string; dotColor: string; en: string; ar: string; icon: React.ReactNode }
> = {
  critical: {
    cls: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35',
    dotColor: '#EF4444',
    en: 'Critical',
    ar: 'حرجة',
    icon: <ShieldAlert className="w-3 h-3 shrink-0" />,
  },
  high: {
    cls: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/35',
    dotColor: '#F97316',
    en: 'High',
    ar: 'عالية',
    icon: <AlertTriangle className="w-3 h-3 shrink-0" />,
  },
  medium: {
    cls: 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35',
    dotColor: '#EAB308',
    en: 'Medium',
    ar: 'متوسطة',
    icon: <AlertTriangle className="w-3 h-3 shrink-0" />,
  },
  low: {
    cls: 'bg-[#3B82F6]/15 text-[#60A5FA] border-[#3B82F6]/35',
    dotColor: '#3B82F6',
    en: 'Low',
    ar: 'منخفضة',
    icon: <ShieldCheck className="w-3 h-3 shrink-0" />,
  },
  info: {
    cls: 'bg-[#06B6D4]/15 text-[#22D3EE] border-[#06B6D4]/35',
    dotColor: '#06B6D4',
    en: 'Info',
    ar: 'معلوماتية',
    icon: <Info className="w-3 h-3 shrink-0" />,
  },
  unknown: {
    cls: 'bg-slate-800/80 text-slate-300 border-slate-700',
    dotColor: '#94A3B8',
    en: 'Unknown',
    ar: 'غير محددة',
    icon: <HelpCircle className="w-3 h-3 shrink-0" />,
  },
};

export const SeverityBadge: React.FC<{ severity: SeverityLevel }> = ({ severity }) => {
  const { isAr } = useLanguage();
  const cfg = SEVERITY_MAP[severity] || SEVERITY_MAP.unknown;
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 text-[11px] font-semibold border rounded-md whitespace-nowrap ${cfg.cls}`}
    >
      <span
        className="w-1.5 h-1.5 rounded-full shrink-0"
        style={{ backgroundColor: cfg.dotColor, boxShadow: `0 0 6px ${cfg.dotColor}` }}
      />
      {cfg.icon}
      <span>{isAr ? cfg.ar : cfg.en}</span>
    </span>
  );
};

const STATUS_AR: Record<string, string> = {
  Completed: 'مكتمل',
  Partial: 'جزئي',
  'Partially Completed': 'مكتمل جزئيًا',
  'Not Applicable': 'غير منطبق',
  'Timed Out': 'انتهت المهلة',
  Running: 'قيد التنفيذ',
  Created: 'تم الإنشاء',
  Scheduled: 'مجدول',
  Pending: 'بالانتظار',
  'Cancellation Requested': 'جاري الإلغاء',
  Cancelled: 'ملغى',
  'Blocked — No Targets': 'متوقف — لا أهداف',
  Blocked: 'محظور',
  Skipped: 'تم التخطي',
  Failed: 'فشل',
  'Scheduling Failed': 'فشل الجدولة',
};

export const ScanStatusBadge: React.FC<{ status: ScanJobStatus | ScanStageStatus }> = ({
  status,
}) => {
  const { isAr } = useLanguage();
  const map: Record<string, { cls: string; dot: string; icon: React.ReactNode }> = {
    Completed: {
      cls: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35',
      dot: '#10B981',
      icon: <CheckCircle2 className="w-3 h-3 shrink-0" />,
    },
    Partial: {
      cls: 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35',
      dot: '#EAB308',
      icon: <AlertTriangle className="w-3 h-3 shrink-0" />,
    },
    'Partially Completed': {
      cls: 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35',
      dot: '#EAB308',
      icon: <AlertTriangle className="w-3 h-3 shrink-0" />,
    },
    'Not Applicable': {
      cls: 'bg-slate-800/75 text-slate-400 border-slate-700',
      dot: '#64748B',
      icon: <Info className="w-3 h-3 shrink-0" />,
    },
    'Timed Out': {
      cls: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/35',
      dot: '#F97316',
      icon: <Clock className="w-3 h-3 shrink-0" />,
    },
    Running: {
      cls: 'bg-[#3B82F6]/15 text-[#60A5FA] border-[#3B82F6]/40',
      dot: '#3B82F6',
      icon: <Loader2 className="w-3 h-3 animate-spin shrink-0" />,
    },
    Created: {
      cls: 'bg-slate-800/80 text-slate-300 border-slate-700',
      dot: '#94A3B8',
      icon: <Clock className="w-3 h-3 shrink-0" />,
    },
    Scheduled: {
      cls: 'bg-[#06B6D4]/15 text-[#22D3EE] border-[#06B6D4]/35',
      dot: '#06B6D4',
      icon: <Clock className="w-3 h-3 shrink-0" />,
    },
    Pending: {
      cls: 'bg-slate-800/75 text-slate-400 border-slate-700/80',
      dot: '#64748B',
      icon: <Clock className="w-3 h-3 shrink-0" />,
    },
    'Cancellation Requested': {
      cls: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/35',
      dot: '#F97316',
      icon: <Loader2 className="w-3 h-3 animate-spin shrink-0" />,
    },
    Cancelled: {
      cls: 'bg-slate-800/80 text-slate-400 border-slate-700',
      dot: '#64748B',
      icon: <Ban className="w-3 h-3 shrink-0" />,
    },
    'Blocked — No Targets': {
      cls: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/35',
      dot: '#F97316',
      icon: <Ban className="w-3 h-3 shrink-0" />,
    },
    Blocked: {
      cls: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/35',
      dot: '#F97316',
      icon: <Ban className="w-3 h-3 shrink-0" />,
    },
    Skipped: {
      cls: 'bg-slate-800/75 text-slate-400 border-slate-700',
      dot: '#64748B',
      icon: <Ban className="w-3 h-3 shrink-0" />,
    },
    Failed: {
      cls: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35',
      dot: '#EF4444',
      icon: <XCircle className="w-3 h-3 shrink-0" />,
    },
    'Scheduling Failed': {
      cls: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35',
      dot: '#EF4444',
      icon: <XCircle className="w-3 h-3 shrink-0" />,
    },
  };
  const cfg = map[status] || map.Pending;
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 text-[11px] font-semibold border rounded-md whitespace-nowrap ${cfg.cls}`}
    >
      {cfg.icon}
      <span>{isAr ? STATUS_AR[status] || status : status}</span>
    </span>
  );
};

export const ScopeBadge: React.FC<{ scopeStatus: ScopeStatus }> = ({ scopeStatus }) => {
  const { isAr } = useLanguage();
  const cfg: Record<ScopeStatus, { cls: string; dot: string; en: string; ar: string }> = {
    in_scope_full: {
      cls: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/35',
      dot: '#10B981',
      en: 'In-Scope Authorized',
      ar: 'ضمن النطاق المصرح',
    },
    third_party_passive: {
      cls: 'bg-[#EAB308]/15 text-[#FACC15] border-[#EAB308]/35',
      dot: '#EAB308',
      en: 'Third-Party Passive',
      ar: 'طرف ثالث سلبي',
    },
    external_redirect: {
      cls: 'bg-slate-800/80 text-slate-300 border-slate-700',
      dot: '#94A3B8',
      en: 'External Redirect',
      ar: 'تحويل خارجي',
    },
  };
  const item = cfg[scopeStatus] || cfg.external_redirect;
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 text-[11px] font-semibold border rounded-md whitespace-nowrap ${item.cls}`}
    >
      <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: item.dot }} />
      <span>{isAr ? item.ar : item.en}</span>
    </span>
  );
};
