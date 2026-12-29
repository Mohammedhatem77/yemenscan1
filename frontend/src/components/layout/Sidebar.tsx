import React from 'react';
import {
  ArrowLeft,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Database,
  FileBarChart2,
  FileText,
  Globe,
  LayoutGrid,
  ListChecks,
  Radar,
  Server,
  Settings,
  ShieldAlert,
  Sliders,
  Users,
} from 'lucide-react';
import { PageId, ToolId, ToolsStatusSummary, UserRole } from '../../types/yemscan';
import { useLanguage } from '../../i18n';

interface SidebarProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  role: UserRole;
  apiHealthy?: boolean | null;
  toolsStatus?: ToolsStatusSummary | null;
  runningScansCount?: number;
  findingsCount?: number;
}

const TOOL_LABELS: Array<{ id: ToolId; en: string; ar: string }> = [
  { id: 'subfinder', en: 'Subfinder Recon', ar: 'Subfinder الاستطلاع' },
  { id: 'naabu', en: 'Naabu Port Scan', ar: 'Naabu فحص المنافذ' },
  { id: 'httpx', en: 'HTTPX Web Probe', ar: 'HTTPX فحص الويب' },
  { id: 'kiterunner', en: 'Kiterunner API', ar: 'Kiterunner مسارات API' },
  { id: 'nuclei', en: 'Nuclei Templates', ar: 'Nuclei محرك القوالب' },
  { id: 'wapiti', en: 'Wapiti DAST', ar: 'Wapiti الفحص الديناميكي' },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onNavigate,
  collapsed,
  onToggleCollapse,
  role,
  apiHealthy = true,
  toolsStatus = null,
  runningScansCount = 0,
  findingsCount = 0,
}) => {
  const { isAr, tr } = useLanguage();

  const workspaceItems: Array<{
    id: PageId;
    label: string;
    icon: React.ReactNode;
    badge?: number;
    badgeTone?: 'red' | 'blue';
  }> = [
    { id: 'dashboard', label: tr('Overview', 'نظرة عامة'), icon: <LayoutGrid className="w-4 h-4 shrink-0" /> },
    { id: 'newScan', label: tr('Live Scanner', 'فحص جديد'), icon: <Radar className="w-4 h-4 shrink-0" /> },
    {
      id: 'myScans',
      label: tr('Scan Operations', 'عمليات الفحص'),
      icon: <ListChecks className="w-4 h-4 shrink-0" />,
      badge: runningScansCount > 0 ? runningScansCount : undefined,
      badgeTone: 'blue',
    },
    { id: 'assets', label: tr('Attack Surface', 'سطح الهجوم'), icon: <Globe className="w-4 h-4 shrink-0" /> },
    {
      id: 'findings',
      label: tr('Vulnerabilities', 'الثغرات المكتشفة'),
      icon: <ShieldAlert className="w-4 h-4 shrink-0" />,
      badge: findingsCount > 0 ? findingsCount : undefined,
      badgeTone: 'red',
    },
    { id: 'aiAnalysis', label: tr('Security Analysis', 'التحليل الأمني'), icon: <Cpu className="w-4 h-4 shrink-0" /> },
    { id: 'reports', label: tr('Reports & Export', 'التقارير والتصدير'), icon: <FileBarChart2 className="w-4 h-4 shrink-0" /> },
    { id: 'accountSettings', label: tr('Settings', 'الإعدادات'), icon: <Settings className="w-4 h-4 shrink-0" /> },
  ];

  const adminItems: Array<{ id: PageId; label: string; icon: React.ReactNode }> = [
    { id: 'adminOverview', label: tr('System Overview', 'حالة النظام'), icon: <Server className="w-4 h-4 shrink-0" /> },
    { id: 'adminUsers', label: tr('User Management', 'إدارة المستخدمين'), icon: <Users className="w-4 h-4 shrink-0" /> },
    { id: 'adminSettings', label: tr('System Settings', 'إعدادات النظام'), icon: <Sliders className="w-4 h-4 shrink-0" /> },
    { id: 'adminLogs', label: tr('Audit & Sec Logs', 'سجلات الأمان والتدقيق'), icon: <FileText className="w-4 h-4 shrink-0" /> },
    { id: 'adminRepo', label: tr('Nuclei Catalog', 'مستودع قوالب Nuclei'), icon: <Database className="w-4 h-4 shrink-0" /> },
  ];

  const renderItem = (item: {
    id: PageId;
    label: string;
    icon: React.ReactNode;
    badge?: number;
    badgeTone?: 'red' | 'blue';
  }) => {
    const isActive =
      activePage === item.id || (activePage === 'scanDetails' && item.id === 'myScans');
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => onNavigate(item.id)}
        title={collapsed ? item.label : undefined}
        className={`w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-lg text-[12.5px] font-medium transition-all ${
          isActive
            ? 'bg-[#13233F] text-[#60A5FA] font-semibold border border-[#2563EB]/45 shadow-[inset_0_0_14px_rgba(37,99,235,0.16)]'
            : 'text-slate-400 hover:bg-[#111827]/80 hover:text-slate-100 border border-transparent'
        }`}
      >
        <span className="flex items-center gap-2.5 min-w-0">
          <span className={isActive ? 'text-[#3B82F6]' : 'text-slate-400'}>{item.icon}</span>
          {!collapsed && <span className="truncate">{item.label}</span>}
        </span>
        {!collapsed && typeof item.badge === 'number' && item.badge > 0 && (
          <span
            className={`px-1.5 py-0.5 min-w-[22px] rounded-md font-tech text-[10.5px] font-bold text-center leading-tight ${
              item.badgeTone === 'red'
                ? 'bg-[#EF4444] text-white shadow-[0_0_8px_rgba(239,68,68,0.4)]'
                : 'bg-[#2563EB]/25 border border-[#3B82F6]/40 text-[#60A5FA]'
            }`}
          >
            {item.badge}
          </span>
        )}
      </button>
    );
  };

  const readyCount = toolsStatus ? toolsStatus.readyCount : apiHealthy !== false ? 6 : 0;
  const totalCount = toolsStatus ? toolsStatus.totalCount : 6;

  return (
    <aside
      className={`bg-[#080D17] text-slate-200 flex flex-col shrink-0 border-e border-[#182235] transition-[width] duration-200 select-none ${
        collapsed ? 'w-[64px]' : 'w-[224px]'
      }`}
    >
      {/* Navigation Menu */}
      <div className="flex-1 overflow-y-auto py-3 px-2.5 space-y-3">
        <div className="space-y-1">{workspaceItems.map(renderItem)}</div>

        {role === 'admin' && (
          <div className="space-y-1 pt-2.5 border-t border-[#182235]">
            {!collapsed && (
              <div className="px-2.5 pb-1 text-[10px] font-mono font-semibold uppercase tracking-wider text-[#38BDF8]">
                {tr('Administration', 'إدارة المنصة')}
              </div>
            )}
            {adminItems.map(renderItem)}
          </div>
        )}
      </div>

      {/* Bottom Widget: Live SCANNER ENGINES Status (/api/tools/status) */}
      <div className="p-2.5 border-t border-[#182235] space-y-2">
        {!collapsed && (
          <div className="rounded-xl bg-[#0C1220] border border-[#182235] p-3 space-y-2">
            <div className="flex items-center justify-between gap-1">
              <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-slate-400">
                {tr('Scanner Engines', 'محركات الفحص')}
              </span>
              <div className="flex items-center gap-1.5">
                <span className="tabular-tech text-[10px] px-1.5 py-0.5 rounded bg-[#111827] border border-[#1E293B] text-[#34D399]">
                  {readyCount}/{totalCount}
                </span>
                <button
                  type="button"
                  onClick={onToggleCollapse}
                  title={tr('Collapse Sidebar', 'طي القائمة')}
                  className="text-slate-500 hover:text-slate-300"
                >
                  {isAr ? <ChevronRight className="w-3.5 h-3.5" /> : <ChevronLeft className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            <div className="space-y-1.5">
              {TOOL_LABELS.map((item) => {
                const liveTool = toolsStatus?.tools?.[item.id];
                const isReady = liveTool ? liveTool.ready : apiHealthy !== false;
                return (
                  <div
                    key={item.id}
                    title={liveTool?.dockerImage ? `${liveTool.name} (${liveTool.dockerImage})` : item.en}
                    className="flex items-center justify-between text-[11px] leading-tight"
                  >
                    <span className="text-slate-300 truncate pe-1">
                      {isAr ? item.ar : item.en}
                    </span>
                    <span
                      className={`inline-flex items-center gap-1.5 font-medium shrink-0 ${
                        isReady ? 'text-[#10B981]' : 'text-[#F87171]'
                      }`}
                    >
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          isReady
                            ? 'bg-[#10B981] shadow-[0_0_6px_#10B981]'
                            : 'bg-[#EF4444]'
                        }`}
                      />
                      <span>
                        {isReady
                          ? tr('Connected', 'متصل')
                          : tr('Offline', 'متوقف')}
                      </span>
                    </span>
                  </div>
                );
              })}
            </div>

            <button
              type="button"
              onClick={() => onNavigate('newScan')}
              className="pt-1 text-[11px] font-medium text-[#3B82F6] hover:text-[#60A5FA] inline-flex items-center gap-1 transition-colors"
            >
              <span>{tr('Launch scanner', 'بدء فحص جديد')}</span>
              {isAr ? <ArrowLeft className="w-3 h-3" /> : <ArrowRight className="w-3 h-3" />}
            </button>
          </div>
        )}

        {collapsed && (
          <button
            type="button"
            onClick={onToggleCollapse}
            title={tr('Expand Sidebar', 'توسيع القائمة')}
            className="w-full flex items-center justify-center py-2 rounded-lg text-slate-400 hover:text-white bg-[#0C1220] border border-[#182235]"
          >
            {isAr ? <ChevronLeft className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
          </button>
        )}
      </div>
    </aside>
  );
};
