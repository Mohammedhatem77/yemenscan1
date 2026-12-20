import React from 'react';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Database,
  FileBarChart2,
  FileText,
  Globe,
  LayoutDashboard,
  ListChecks,
  PlusCircle,
  Server,
  Settings,
  ShieldAlert,
  Sliders,
  UserCog,
  Users,
} from 'lucide-react';
import { PageId, UserRole } from '../../types/yemscan';
import { YemScanLogo } from '../common/YemScanLogo';

interface SidebarProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  role: UserRole;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onNavigate,
  collapsed,
  onToggleCollapse,
  role,
}) => {
  const workspaceItems: Array<{ id: PageId; label: string; icon: React.ReactNode }> = [
    { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard className="w-4 h-4 shrink-0" /> },
    { id: 'newScan', label: 'New Scan', icon: <PlusCircle className="w-4 h-4 shrink-0" /> },
    { id: 'myScans', label: 'My Scans', icon: <ListChecks className="w-4 h-4 shrink-0" /> },
    { id: 'assets', label: 'Assets', icon: <Globe className="w-4 h-4 shrink-0" /> },
    { id: 'findings', label: 'Findings', icon: <ShieldAlert className="w-4 h-4 shrink-0" /> },
    { id: 'aiAnalysis', label: 'AI Analysis', icon: <Cpu className="w-4 h-4 shrink-0" /> },
    { id: 'reports', label: 'Reports', icon: <FileBarChart2 className="w-4 h-4 shrink-0" /> },
    { id: 'accountSettings', label: 'Account Settings', icon: <UserCog className="w-4 h-4 shrink-0" /> },
  ];

  const adminItems: Array<{ id: PageId; label: string; icon: React.ReactNode }> = [
    { id: 'adminOverview', label: 'System Overview', icon: <Server className="w-4 h-4 shrink-0" /> },
    { id: 'adminUsers', label: 'User Management', icon: <Users className="w-4 h-4 shrink-0" /> },
    { id: 'adminSettings', label: 'System Settings', icon: <Sliders className="w-4 h-4 shrink-0" /> },
    { id: 'adminLogs', label: 'Security & Operational Logs', icon: <FileText className="w-4 h-4 shrink-0" /> },
    { id: 'adminRepo', label: 'Template Repository', icon: <Database className="w-4 h-4 shrink-0" /> },
  ];

  const renderItem = (item: { id: PageId; label: string; icon: React.ReactNode }) => {
    const isActive =
      activePage === item.id || (activePage === 'scanDetails' && item.id === 'myScans');
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => onNavigate(item.id)}
        title={collapsed ? item.label : undefined}
        className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-[4px] text-xs font-medium transition-colors ${
          isActive
            ? 'bg-[#2563EB] text-white'
            : 'text-slate-300 hover:bg-[#162A4A] hover:text-white'
        }`}
      >
        {item.icon}
        {!collapsed && <span className="truncate">{item.label}</span>}
      </button>
    );
  };

  return (
    <aside
      className={`bg-[#0F1E36] text-slate-200 flex flex-col shrink-0 border-r border-[#1E3A63] transition-[width] duration-200 ${
        collapsed ? 'w-[68px]' : 'w-[248px]'
      }`}
    >
      {/* Brand Header */}
      <div className="h-14 px-4 flex items-center border-b border-[#1E3A63] bg-[#0A1526]">
        <YemScanLogo size={28} withText={!collapsed} textClassName="text-white font-bold text-base tracking-tight" />
      </div>

      {/* Navigation */}
      <div className="flex-1 overflow-y-auto py-3 px-2.5 space-y-4">
        <div className="space-y-1">
          {!collapsed && (
            <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              Workspace
            </div>
          )}
          {workspaceItems.map(renderItem)}
        </div>

        {role === 'admin' && (
          <div className="space-y-1 pt-2 border-t border-[#1E3A63]">
            {!collapsed && (
              <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Administration
              </div>
            )}
            {adminItems.map(renderItem)}
          </div>
        )}
      </div>

      {/* Footer Collapse & Status */}
      <div className="p-2.5 border-t border-[#1E3A63] bg-[#0A1526]/70 space-y-2">
        {!collapsed && (
          <div className="px-2.5 py-2 rounded-[4px] bg-[#162A4A] border border-[#24406E] flex items-center justify-between text-[11px]">
            <span className="flex items-center gap-1.5 text-slate-200 font-medium">
              <Activity className="w-3.5 h-3.5 text-[#16A34A]" />
              <span>Engine Ready</span>
            </span>
            <Settings className="w-3 h-3 text-slate-400" />
          </div>
        )}
        <button
          type="button"
          onClick={onToggleCollapse}
          className="w-full flex items-center justify-center gap-1.5 py-1.5 px-2.5 rounded-[4px] text-xs font-medium text-slate-300 hover:bg-[#162A4A] hover:text-white border border-[#1E3A63]"
        >
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          {!collapsed && <span>Collapse</span>}
        </button>
      </div>
    </aside>
  );
};
