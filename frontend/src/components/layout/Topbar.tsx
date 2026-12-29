import React, { useEffect, useRef, useState } from 'react';
import {
  ChevronDown,
  Cpu,
  FileBarChart2,
  Globe,
  Languages,
  LayoutGrid,
  ListChecks,
  Loader2,
  LogOut,
  Menu,
  PlusCircle,
  Settings,
  ShieldAlert,
  UserCog,
} from 'lucide-react';
import { AuthUser, PageId } from '../../types/yemscan';
import { YemScanLogo } from '../common/YemScanLogo';
import { useLanguage } from '../../i18n';

interface TopbarProps {
  activePage: PageId;
  pageTitle: string;
  breadcrumbs: string[];
  isLoading?: boolean;
  user: AuthUser;
  onToggleSidebar: () => void;
  onNavigate: (page: PageId) => void;
  onLogout: () => void;
}

export const Topbar: React.FC<TopbarProps> = ({
  activePage,
  isLoading = false,
  user,
  onToggleSidebar,
  onNavigate,
  onLogout,
}) => {
  const { isAr, toggleLanguage, tr } = useLanguage();
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleOutside = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setAccountMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, []);

  const topNavTabs: Array<{
    id: PageId;
    label: string;
    icon: React.ReactNode;
  }> = [
    { id: 'dashboard', label: tr('Dashboard', 'لوحة القيادة'), icon: <LayoutGrid className="w-3.5 h-3.5" /> },
    { id: 'newScan', label: tr('New Scan', 'فحص جديد'), icon: <PlusCircle className="w-3.5 h-3.5" /> },
    { id: 'myScans', label: tr('My Scans', 'فحوصاتي'), icon: <ListChecks className="w-3.5 h-3.5" /> },
    { id: 'assets', label: tr('Attack Surface', 'سطح الهجوم'), icon: <Globe className="w-3.5 h-3.5" /> },
    { id: 'findings', label: tr('Vulnerabilities', 'الثغرات'), icon: <ShieldAlert className="w-3.5 h-3.5" /> },
    { id: 'aiAnalysis', label: tr('Security Analysis', 'التحليل الأمني'), icon: <Cpu className="w-3.5 h-3.5" /> },
    { id: 'reports', label: tr('Reports', 'التقارير'), icon: <FileBarChart2 className="w-3.5 h-3.5" /> },
  ];

  return (
    <header className="h-[58px] bg-[#070B13] text-white border-b border-[#182235] px-3 lg:px-5 flex items-center justify-between gap-4 shrink-0 z-30 select-none">
      {/* Start: Brand Identity + Sidebar Toggle */}
      <div className="flex items-center gap-3 shrink-0">
        <button
          type="button"
          onClick={onToggleSidebar}
          aria-label="Toggle Sidebar"
          className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-[#111827] border border-transparent hover:border-[#1E293B] transition-colors lg:hidden"
        >
          <Menu className="w-4 h-4" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('dashboard')}
          className="flex items-center text-start focus:outline-none group"
        >
          <YemScanLogo
            size={32}
            withText
            textClassName="text-white font-bold text-[16px] tracking-tight leading-none group-hover:text-[#38BDF8] transition-colors"
            tagline={tr(
              'Yemeni Web Attack Surface & Vulnerability Scanner',
              'ماسح سطح الهجوم والثغرات للويب اليمني'
            )}
          />
        </button>
      </div>

      {/* Center: Primary Horizontal Navigation Tabs */}
      <nav
        aria-label="Primary Navigation"
        className="hidden xl:flex items-center h-full gap-1 overflow-x-auto"
      >
        {topNavTabs.map((tab) => {
          const isActive =
            activePage === tab.id ||
            (activePage === 'scanDetails' && tab.id === 'myScans');
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => onNavigate(tab.id)}
              className={`relative h-full px-3.5 inline-flex items-center gap-2 text-xs font-medium transition-colors whitespace-nowrap ${
                isActive
                  ? 'text-white font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <span className={isActive ? 'text-[#3B82F6]' : 'text-slate-400'}>
                {tab.icon}
              </span>
              <span>{tab.label}</span>
              {isActive && (
                <span className="absolute bottom-0 left-2 right-2 h-[2.5px] rounded-t-full bg-[#3B82F6] shadow-[0_0_10px_#3B82F6]" />
              )}
            </button>
          );
        })}
      </nav>

      {/* End: Language Switcher + Settings Shortcut + Researcher Profile */}
      <div className="flex items-center gap-2 shrink-0">
        {isLoading && (
          <span className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#111827] border border-[#1E293B] text-[11px] text-[#38BDF8]">
            <Loader2 className="w-3 h-3 animate-spin shrink-0" />
            <span>{tr('Syncing', 'مزامنة')}</span>
          </span>
        )}

        {/* Instant Bilingual Language Switcher (العربية / EN) */}
        <button
          type="button"
          onClick={toggleLanguage}
          title={tr('Switch to Arabic (RTL)', 'التبديل إلى الإنجليزية (LTR)')}
          className="px-2.5 py-1.5 rounded-lg bg-[#0D1321] hover:bg-[#162033] border border-[#1E293B] hover:border-[#3B82F6]/45 text-xs font-semibold text-slate-200 hover:text-white inline-flex items-center gap-1.5 transition-colors"
        >
          <Languages className="w-3.5 h-3.5 text-[#38BDF8]" />
          <span>{isAr ? 'EN' : 'العربية'}</span>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('accountSettings')}
          title={tr('Account Settings', 'إعدادات الحساب')}
          className={`p-2 rounded-lg border transition-colors ${
            activePage === 'accountSettings'
              ? 'bg-[#152238] text-[#38BDF8] border-[#3B82F6]/45'
              : 'bg-[#0D1321] text-slate-400 hover:text-white border-[#1E293B] hover:bg-[#162033]'
          }`}
        >
          <Settings className="w-4 h-4" />
        </button>

        <div className="relative" ref={menuRef}>
          <button
            type="button"
            onClick={() => setAccountMenuOpen((o) => !o)}
            className="flex items-center gap-2.5 ps-2 pe-2.5 py-1 rounded-lg hover:bg-[#111827] border border-transparent hover:border-[#1E293B] transition-colors"
          >
            <div className="w-8 h-8 rounded-full bg-gradient-to-br from-[#2563EB] to-[#06B6D4] border border-[#38BDF8]/50 flex items-center justify-center text-xs font-bold text-white uppercase shrink-0 shadow-[0_0_12px_rgba(59,130,246,0.3)]">
              {(user.fullName || user.username).slice(0, 1)}
            </div>
            <div className="hidden sm:block text-start leading-tight">
              <div className="text-xs font-semibold text-white truncate max-w-[150px]">
                {user.fullName || user.username}
              </div>
              <div className="text-[10.5px] text-slate-400">
                {user.role === 'admin'
                  ? tr('System Administrator', 'مدير النظام')
                  : tr('Security Analyst', 'محلل أمني')}
              </div>
            </div>
            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
          </button>

          {accountMenuOpen && (
            <div
              className={`absolute ${
                isAr ? 'left-0' : 'right-0'
              } top-12 z-50 w-56 bg-[#111827] text-slate-100 border border-[#1E293B] rounded-xl shadow-2xl p-1.5`}
            >
              <div className="px-3 py-2.5 border-b border-[#1E293B]">
                <div className="text-xs font-bold text-white truncate">{user.fullName}</div>
                <div className="tabular-tech text-[11px] text-slate-400 truncate">
                  @{user.username}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setAccountMenuOpen(false);
                  onNavigate('accountSettings');
                }}
                className="w-full mt-1 flex items-center gap-2 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-[#162033] hover:text-white rounded-lg transition-colors"
              >
                <UserCog className="w-3.5 h-3.5 text-[#3B82F6]" />
                <span>{tr('Account Settings', 'إعدادات الحساب')}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setAccountMenuOpen(false);
                  onLogout();
                }}
                className="w-full mt-0.5 flex items-center gap-2 px-3 py-2 text-xs font-medium text-[#F87171] hover:bg-[#EF4444]/10 rounded-lg transition-colors"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>{tr('Log Out', 'تسجيل الخروج')}</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
