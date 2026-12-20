import React, { useState } from 'react';
import { ChevronDown, ChevronRight, Loader2, LogOut, Menu, UserCog } from 'lucide-react';
import { AuthUser, PageId } from '../../types/yemscan';

interface TopbarProps {
  pageTitle: string;
  breadcrumbs: string[];
  isLoading?: boolean;
  user: AuthUser;
  onToggleSidebar: () => void;
  onNavigate: (page: PageId) => void;
  onLogout: () => void;
}

export const Topbar: React.FC<TopbarProps> = ({
  pageTitle,
  breadcrumbs,
  isLoading = false,
  user,
  onToggleSidebar,
  onNavigate,
  onLogout,
}) => {
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);

  return (
    <header className="h-14 bg-[#0F1E36] text-white border-b border-[#1E3A63] px-4 lg:px-6 flex items-center justify-between shrink-0">
      {/* Start: Sidebar Toggle + Breadcrumbs & Page Title */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onToggleSidebar}
          aria-label="Toggle Sidebar"
          className="p-1.5 rounded-[4px] text-slate-300 hover:bg-[#162A4A] hover:text-white border border-[#1E3A63]"
        >
          <Menu className="w-4 h-4" />
        </button>

        <div className="min-w-0">
          <div className="flex items-center gap-1 text-[11px] text-slate-400 truncate">
            {breadcrumbs.map((crumb, idx) => (
              <React.Fragment key={`${crumb}-${idx}`}>
                {idx > 0 && <ChevronRight className="w-3 h-3 shrink-0" />}
                <span className={idx === breadcrumbs.length - 1 ? 'text-slate-200 font-medium' : ''}>
                  {crumb}
                </span>
              </React.Fragment>
            ))}
          </div>
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-bold text-white leading-tight truncate">{pageTitle}</h2>
            {isLoading && <Loader2 className="w-3.5 h-3.5 text-sky-400 animate-spin shrink-0" />}
          </div>
        </div>
      </div>

      {/* End: Account Menu Only (No Alert Bell, No Role Switcher) */}
      <div className="relative">
        <button
          type="button"
          onClick={() => setAccountMenuOpen((o) => !o)}
          className="flex items-center gap-2 px-2.5 py-1.5 rounded-[4px] bg-[#162A4A] hover:bg-[#1E3A63] border border-[#24406E]"
        >
          <div className="w-6 h-6 rounded-[4px] bg-[#2563EB] flex items-center justify-center text-xs font-bold text-white uppercase">
            {user.fullName.slice(0, 1) || user.username.slice(0, 1)}
          </div>
          <div className="hidden sm:block text-left leading-tight">
            <div className="text-xs font-semibold text-white">{user.username}</div>
            <div className="text-[10px] text-slate-300">
              {user.role === 'admin' ? 'System Administrator' : 'User'}
            </div>
          </div>
          <ChevronDown className="w-3.5 h-3.5 text-slate-300" />
        </button>

        {accountMenuOpen && (
          <div className="absolute right-0 top-11 z-40 w-52 bg-white text-[#0F172A] border border-[#E2E8F0] rounded-[6px] p-1.5">
            <div className="px-2.5 py-2 border-b border-[#E2E8F0]">
              <div className="text-xs font-bold text-[#0F1E36] truncate">{user.fullName}</div>
              <div className="tabular-tech text-[11px] text-slate-500 truncate">@{user.username}</div>
            </div>
            <button
              type="button"
              onClick={() => {
                setAccountMenuOpen(false);
                onNavigate('accountSettings');
              }}
              className="w-full mt-1 flex items-center gap-2 px-2.5 py-2 text-xs font-medium text-[#0F1E36] hover:bg-slate-100 rounded-[4px]"
            >
              <UserCog className="w-3.5 h-3.5 text-[#2563EB]" />
              <span>Account Settings</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setAccountMenuOpen(false);
                onLogout();
              }}
              className="w-full mt-0.5 flex items-center gap-2 px-2.5 py-2 text-xs font-medium text-[#DC2626] hover:bg-red-50 rounded-[4px]"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Log Out</span>
            </button>
          </div>
        )}
      </div>
    </header>
  );
};
